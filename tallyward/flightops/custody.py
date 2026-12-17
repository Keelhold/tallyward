# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Chain-of-custody evidence package: a selected subset of receipts that still verifies offline.

For incident response, regulators who ask to "reconstruct what happened and why", and legal hold.
The package holds only the selected receipts, yet each one is proven to be in the full run:

    manifest.json        {format: kel-flight-custody, run_id, producer (recorder), exporter, case_id,
                          selection, final_tree_size, files}, signed by the exporter (manifest.sig.json)
    entries.jsonl        the selected signed entries, unchanged (plus the run-start and run-end entries)
    proofs.json          an RFC 6962 inclusion proof for each entry to the final checkpoint, and a
                         consistency proof from every earlier checkpoint to the final one
    checkpoints.jsonl    every signed checkpoint of the run (Ed25519 + ML-DSA-65)
    anchors.jsonl        RFC 3161 tokens, if the run had them
    kel/0001.kel.json    the selected receipts as a KEL 0.2 bundle signed by the exporter
    custody.jsonl        the custody log: who exported it, when, with which tool version, for which
                         case and purpose, and the SHA-256 of every file; each event is hybrid-signed
                         by the exporter and hash-chained to the previous event
    exporter-public-keys.json, recorder-public-keys.json (if known): convenience copies only

The exporter may be a different organisation from the recorder (a custodian): its keys sign the
manifest, the custody log and the KEL bundle; the receipts and checkpoints keep the recorder's
signatures. A verifier needs both producers' public keys in its trust file.
"""
from __future__ import annotations

import datetime as dt
import os
import shutil
from typing import Any, Callable

from .. import __version__ as TOOL_VERSION
from ..kel import core as kel
from ..kel import tlog
from ..recorder import bundle as b
from ..recorder import common as c
from ..recorder.store import ANCHORS, CHECKPOINTS, ENTRIES, _read_lines, parse_entry_line

CUSTODY_FORMAT = "kel-flight-custody"
CUSTODY_SIG_NAME = "kel-flight-custody/{run_id}"
EVENT_SIG_NAME = "kel-flight-custody-event/{run_id}/{n}"
PROOFS = "proofs.json"
CUSTODY_LOG = "custody.jsonl"


def is_custody_package(path: str) -> bool:
    return _manifest_format(path) == CUSTODY_FORMAT


def _manifest_format(path: str) -> str | None:
    try:
        with open(os.path.join(path, b.MANIFEST), "rb") as fh:
            return kel.strict_loads(fh.read(4 * 1024 * 1024)).get("format")
    except (OSError, ValueError, AttributeError):
        return None


def export_custody(source: str, out: str, trust: kel.TrustStore, signers: list, *, exporter: str,
                   select: Callable[[dict], bool] | None = None, selection: dict | None = None,
                   case_id: str = "", purpose: str = "", operator: str = "", org: str = "unknown",
                   allow_unsealed: bool = False, validity_days: int = 400) -> dict:
    """Write a custody package from a verified flight bundle or recorder store. Refuses a source that
    does not verify. `select(record) -> bool` picks receipts (default: all). Returns the package's
    own verification report."""
    if b.is_flight_bundle(source):
        rep = b.new_report()
        man = b.read_manifest(source, trust, c.BUNDLE_FORMAT, None, rep)
        items = b.verify_log(source, trust, rep["producer"], rep["run_id"], allow_unsealed, rep) if man else []
        kind = "flight-bundle"
    else:
        rep = b.new_report()
        with open(os.path.join(source, "run.json"), "rb") as fh:
            run = kel.strict_loads(fh.read(64 * 1024))
        rep["run_id"], rep["producer"] = run["run_id"], run["producer"]
        items = b.verify_log(source, trust, run["producer"], run["run_id"], allow_unsealed, rep)
        kind = "recorder-store"
    if rep["problems"]:
        raise c.RecorderError("source does not verify: " + "; ".join(rep["problems"][:3]))
    run_id, prod, final = rep["run_id"], rep["producer"], rep["covered"]
    if final == 0:
        raise c.RecorderError("source has no checkpointed entries")
    if os.path.exists(out) and os.listdir(out):
        raise c.RecorderError(f"{out} exists and is not empty")
    os.makedirs(os.path.join(out, b.KEL_DIR), exist_ok=True)
    lines, _ = _read_lines(os.path.join(source, ENTRIES))
    lines = lines[:final]
    docs = [parse_entry_line(ln) for ln in lines]
    hashes = [c.entry_leaf_hash(d) for d in docs]
    chosen = [i for i, d in enumerate(docs) if select is None or select(d["entry"]["record"])]
    must = {0, final - 1} if docs[final - 1]["entry"]["record"].get("action") == c.RUN_END else {0}
    picked = sorted(set(chosen) | must)
    with open(os.path.join(out, ENTRIES), "wb") as fh:
        fh.write(b"".join(lines[i] + b"\n" for i in picked))
    cps = rep["_checkpoints"]
    sizes = sorted(s for s in cps if s <= final)
    with open(os.path.join(out, CHECKPOINTS), "wb") as fh:
        fh.write(b"".join(kel.canonical_json({"sth": cps[s]}) + b"\n" for s in sizes))
    if os.path.exists(os.path.join(source, ANCHORS)):
        shutil.copyfile(os.path.join(source, ANCHORS), os.path.join(out, ANCHORS))
    proofs = {"format": "kel-flight-proofs", "final_tree_size": final,
              "inclusion": [{"seq": i, "audit_path": [h.hex() for h in tlog.inclusion_path(i, hashes)]}
                            for i in picked],
              "consistency": [{"from": s, "path": [h.hex() for h in tlog.consistency_path(s, hashes)]}
                              for s in sizes if s < final]}
    with open(os.path.join(out, PROOFS), "wb") as fh:
        fh.write(kel.dumps(proofs))
    records = [docs[i]["entry"]["record"] for i in picked]
    names, previous = [], None
    for k in range(0, len(records), b.MAX_RECORDS_PER_BUNDLE):
        st = kel.new_statement(product=exporter, version=c.RECORDER_VERSION, org=org,
                               records=records[k:k + b.MAX_RECORDS_PER_BUNDLE], scope=f"custody:{run_id}",
                               previous=previous, validity_days=validity_days, instance=run_id)
        name = f"{b.KEL_DIR}/{len(names) + 1:04d}.kel.json"
        with open(os.path.join(out, *name.split("/")), "wb") as fh:
            fh.write(kel.dumps(kel.sign_bundle(st, signers)))
        names.append(name)
        previous = kel.statement_digest(st)
    with open(os.path.join(out, "exporter-public-keys.json"), "wb") as fh:
        fh.write(kel.dumps(kel.public_keys_doc(signers, exporter)))
    if os.path.exists(os.path.join(source, b.PUBLIC_KEYS)):
        shutil.copyfile(os.path.join(source, b.PUBLIC_KEYS), os.path.join(out, "recorder-public-keys.json"))
    files = {}
    for root, _, fnames in os.walk(out):
        for f in fnames:
            rel = os.path.relpath(os.path.join(root, f), out).replace(os.sep, "/")
            if rel not in (b.MANIFEST, b.MANIFEST_SIG, CUSTODY_LOG):
                files[rel] = b._sha(os.path.join(root, f))
    final_root = tlog.root_from_leaf_hashes(hashes).hex()
    event = {"n": 0, "prev": None, "action": "exported", "by": exporter, "operator": operator[:200],
             "at": kel.ts(), "tool": "tallyward-recorder", "tool_version": f"tallyward {TOOL_VERSION}, recorder "
             f"{c.RECORDER_VERSION}, KEL library {kel.KEL_LIB_VERSION}", "case_id": case_id[:200],
             "purpose": purpose[:500], "source": {"kind": kind, "run_id": run_id, "producer": prod,
                                                  "entries": final, "final_root": final_root},
             "selection": c.jsonable(selection or {}), "selected": len(picked), "files": dict(sorted(files.items()))}
    raw_event = kel.canonical_json(event)
    line = {"event": event, "signature": kel.sign_blob(raw_event, signers, exporter,
                                                       EVENT_SIG_NAME.format(run_id=run_id, n=0))}
    with open(os.path.join(out, CUSTODY_LOG), "wb") as fh:
        fh.write(kel.canonical_json(line) + b"\n")
    files[CUSTODY_LOG] = b._sha(os.path.join(out, CUSTODY_LOG))
    manifest = {"format": CUSTODY_FORMAT, "version": c.RECORDER_VERSION, "run_id": run_id, "producer": prod,
                "exporter": exporter, "case_id": case_id[:200], "selection": c.jsonable(selection or {}),
                "entries": len(picked), "source_entries": final, "final_tree_size": final, "kel_bundles": names,
                "exported_at": event["at"], "files": dict(sorted(files.items()))}
    raw = kel.dumps(manifest)
    with open(os.path.join(out, b.MANIFEST), "wb") as fh:
        fh.write(raw)
    with open(os.path.join(out, b.MANIFEST_SIG), "wb") as fh:
        fh.write(kel.dumps(kel.sign_blob(raw, signers, exporter, CUSTODY_SIG_NAME.format(run_id=run_id))))
    t2 = kel.TrustStore.from_doc(trust.to_doc())
    if exporter not in t2.producers():
        t2.add_keys_doc(kel.public_keys_doc(signers, exporter))
    return verify_custody_dir(out, t2, allow_unsealed=allow_unsealed)


def verify_custody_dir(path: str, trust: kel.TrustStore, *, allow_unsealed: bool = False,
                       now: dt.datetime | None = None) -> dict:
    rep = b.new_report()
    rep.update({"kind": "custody", "exporter": None, "case_id": None, "custody_events": 0, "_items": []})
    try:
        _verify_custody(path, trust, allow_unsealed, now, rep)
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        rep["problems"].append(f"package unreadable: {type(exc).__name__}: {str(exc)[:200]}")
    rep["ok"] = not rep["problems"]
    rep.pop("_checkpoints", None)
    return rep


def _hexes(v: Any) -> list[bytes]:
    out = tlog._hexes(v)
    if out is None:
        raise c.RecorderError("malformed proof path")
    return out


def _verify_custody(path, trust, allow_unsealed, now, rep) -> None:
    problems, warnings = rep["problems"], rep["warnings"]
    man = b.read_manifest(path, trust, CUSTODY_FORMAT, None, rep, sig_name=CUSTODY_SIG_NAME, signer_field="exporter")
    if man is None:
        return
    run_id, prod, exporter = rep["run_id"], rep["producer"], man.get("exporter")
    rep["exporter"], rep["case_id"] = exporter, man.get("case_id")
    final = man.get("final_tree_size")
    with open(os.path.join(path, PROOFS), "rb") as fh:
        proofs = kel.strict_loads(fh.read(64 * 1024 * 1024))
    if not isinstance(final, int) or proofs.get("final_tree_size") != final:
        problems.append("proofs and manifest disagree on the final tree size")
        return
    # checkpoints: each verifies; the final one exists; every earlier one is consistent with it
    cps = {}
    for i, raw in enumerate(_read_lines(os.path.join(path, CHECKPOINTS))[0]):
        doc = kel.strict_loads(raw)
        body, sp = tlog.verify_tree_head(doc.get("sth") if isinstance(doc, dict) else None, trust, prod)
        if sp or body["log_id"] != run_id:
            problems.append(f"checkpoint {i}: {sp[0] if sp else 'belongs to another run'}")
            continue
        cps[body["tree_size"]] = (body, doc["sth"])
    rep["checkpoints"] = len(cps)
    if final not in cps:
        problems.append(f"the final checkpoint (size {final}) is missing or does not verify")
        return
    froot = bytes.fromhex(cps[final][0]["root_hash"])
    cons = {x.get("from"): x for x in proofs.get("consistency", []) if isinstance(x, dict)}
    for s, (body, _) in sorted(cps.items()):
        if s == final:
            continue
        if s > final:
            problems.append(f"checkpoint at size {s} is beyond the final checkpoint {final} (tail truncated)")
            continue
        pr = cons.get(s)
        if pr is None or not tlog.verify_consistency(s, final, bytes.fromhex(body["root_hash"]), froot,
                                                     _hexes(pr.get("path"))):
            problems.append(f"checkpoint {s} is not consistent with the final checkpoint (history rewritten)")
    b.check_anchors(path, {s: v[1] for s, v in cps.items()}, rep)
    # entries: signature, schema, inclusion in the final tree
    inc = {x.get("seq"): x for x in proofs.get("inclusion", []) if isinstance(x, dict)}
    items, seen = [], set()
    for raw in _read_lines(os.path.join(path, ENTRIES))[0]:
        doc = parse_entry_line(raw)
        n = doc["entry"]["seq"]
        ep = b.check_entry(doc, n, run_id, False, trust, prod)
        if n in seen:
            ep.append("duplicate entry")
        seen.add(n)
        pr = inc.get(n)
        if pr is None or not tlog.verify_inclusion(c.entry_leaf_hash(doc), n, final, _hexes(pr.get("audit_path")),
                                                   froot):
            ep.append("no valid inclusion proof to the final checkpoint")
        for p in ep:
            problems.append(f"entry {n}: {p}")
        rec = doc["entry"]["record"]
        items.append({"seq": n, "record": rec, "problems": ep, "covered": not ep})
        b._tally(rep, rec)
    rep["entries"] = len(items)
    rep["covered"] = sum(1 for it in items if it["covered"])
    if man.get("entries") != len(items):
        problems.append("manifest entry count differs from the entries present")
    last = next((it for it in items if it["seq"] == final - 1), None)
    if 0 not in seen:
        problems.append("the run-start entry is missing")
    if last is not None and last["record"].get("action") == c.RUN_END and \
            (last["record"].get("data") or {}).get("receipt_count") == final - 1:
        rep["sealed"] = True
    elif allow_unsealed:
        warnings.append("the source run was not sealed: receipts after the final checkpoint cannot be ruled out")
    else:
        problems.append("the source run is not sealed (no run-end entry at the final checkpoint)")
    rep["_items"] = items
    sub = dict(rep, producer=exporter, problems=problems)
    b.check_kel_bundles(path, man, trust, now, [it["record"] for it in sorted(items, key=lambda x: x["seq"])], sub)
    rep["kel_bundles"] = sub["kel_bundles"]
    # custody log
    prev = None
    lines = _read_lines(os.path.join(path, CUSTODY_LOG))[0]
    for i, raw in enumerate(lines):
        line = kel.strict_loads(raw)
        ev = line.get("event") if isinstance(line, dict) else None
        if not isinstance(ev, dict) or ev.get("n") != i or ev.get("prev") != prev:
            problems.append(f"custody event {i}: out of order or chain broken")
            break
        sig = line.get("signature")
        if not isinstance(sig, dict) or sig.get("name") != EVENT_SIG_NAME.format(run_id=run_id, n=i):
            problems.append(f"custody event {i}: signature is for another event")
            break
        problems.extend(f"custody event {i}: {p}" for p in kel.verify_blob(kel.canonical_json(ev), sig, trust,
                                                                             str(ev.get("by")), at=ev.get("at")))
        prev = kel.sha256_hex(raw)
        rep.setdefault("custody", []).append({k: ev.get(k) for k in ("action", "by", "operator", "at", "tool_version",
                                                                     "case_id", "purpose")})
        if i == len(lines) - 1:
            want = {k: v for k, v in (man.get("files") or {}).items() if k != CUSTODY_LOG}
            if ev.get("files") != want:
                problems.append("the last custody event does not list the package's files")
            if (ev.get("source") or {}).get("final_root") != cps[final][0]["root_hash"]:
                problems.append("the custody event names a different source root")
    rep["custody_events"] = len(lines)
    if not lines:
        problems.append("custody.jsonl is empty")
