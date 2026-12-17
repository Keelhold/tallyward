# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Offline flight bundle: export a recorder run and verify it with nothing but public keys.

Bundle folder:

    manifest.json        {format: kel-flight-bundle, version, run_id, producer, counts, files: {name: sha256}}
    manifest.sig.json    KEL hybrid blob signature over manifest.json (name kel-flight-manifest/<run_id>)
    entries.jsonl        the signed entries, exactly as recorded
    checkpoints.jsonl    the signed tree heads (KEL tlog STH, Ed25519 + ML-DSA-65)
    anchors.jsonl        RFC 3161 tokens over checkpoints (only if the run used a time-stamp authority)
    kel/NNNN.kel.json    the same receipts as standard KEL 0.2 bundles, chained with `previous`, so any
                         KEL verifier (`tallyward kel verify --chain`) reads them unchanged
    kel-public-keys.json the producer's public keys (a convenience: trust must come from elsewhere)

The verifier checks every entry signature, sequence numbers and the `prev` hash chain, every
checkpoint's hybrid signature and that its root equals the Merkle root of that many entries, that
no checkpoint covers more entries than the bundle holds (tail truncation), that the run is sealed
(the last entry is the run-end receipt and a checkpoint covers it), that the KEL bundles verify and
hold exactly the same receipts in the same order, the signed manifest and its file hashes, and each
RFC 3161 time-stamp token: its imprint is the checkpoint's digest, the TSA's CMS signature verifies
and its certificate chains to a trusted root (tsa-roots.pem plus --tsa-ca). The report then says
"anchored at <time> by <TSA>" for the largest anchored checkpoint, or "not anchored".
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import shutil
from typing import Any

from ..kel import core as kel
from ..kel import tlog
from . import common as c
from .store import ANCHORS, CHECKPOINTS, ENTRIES, RUN_FILE, SALT_FILE, _read_lines, check_record, parse_entry_line
from . import tsa

MANIFEST = "manifest.json"
MANIFEST_SIG = "manifest.sig.json"
KEL_DIR = "kel"
PUBLIC_KEYS = "kel-public-keys.json"
MAX_STATEMENT_BYTES = 3 * 1024 * 1024
MAX_RECORDS_PER_BUNDLE = 1000


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _complete(path: str) -> bytes:
    lines, _ = _read_lines(path)
    return b"".join(ln + b"\n" for ln in lines)


# ------------------------------------------------------------------ export
def export_bundle(store: str, out: str, signers: list, *, org: str = "unknown", producer: str | None = None,
                  validity_days: int = 365, include_salt: bool = False, issued_at: dt.datetime | None = None) -> dict:
    """Write a bundle folder from a run store (live or closed). Returns the verification report of
    the written bundle against the signers' own public keys (a self-check, not a trust decision)."""
    with open(os.path.join(store, RUN_FILE), "rb") as fh:
        run = kel.strict_loads(fh.read(64 * 1024))
    run_id, prod = run["run_id"], producer or run["producer"]
    if prod != run["producer"]:
        raise c.RecorderError(f"store belongs to producer {run['producer']!r}")
    if os.path.exists(out) and os.listdir(out):
        raise c.RecorderError(f"{out} exists and is not empty")
    os.makedirs(os.path.join(out, KEL_DIR), exist_ok=True)
    files = {}
    for name in (ENTRIES, CHECKPOINTS, ANCHORS):
        src = os.path.join(store, name)
        if not os.path.exists(src):
            continue
        with open(os.path.join(out, name), "wb") as fh:
            fh.write(_complete(src))
    if include_salt:
        shutil.copyfile(os.path.join(store, SALT_FILE), os.path.join(out, SALT_FILE))
    entries, _ = _read_lines(os.path.join(out, ENTRIES))
    with open(os.path.join(out, CHECKPOINTS), "rb") as fh:
        cp_lines = [ln for ln in fh.read().split(b"\n") if ln.strip()]
    last_cp = kel.strict_loads(cp_lines[-1])["sth"]["sth"]["tree_size"] if cp_lines else 0
    # only checkpointed entries are exported: anything after the last checkpoint is not yet hybrid-signed
    entries = entries[:last_cp]
    with open(os.path.join(out, ENTRIES), "wb") as fh:
        fh.write(b"".join(ln + b"\n" for ln in entries))
    records = [parse_entry_line(ln)["entry"]["record"] for ln in entries]
    previous, chunk, size, names = None, [], 0, []
    issued = issued_at or dt.datetime.now(dt.timezone.utc)

    def flush():
        nonlocal previous, chunk, size
        if not chunk:
            return
        st = kel.new_statement(product=prod, version=c.RECORDER_VERSION, org=org, records=chunk,
                               scope=f"flight:{run_id}", previous=previous, validity_days=validity_days,
                               issued_at=issued, instance=run_id)
        doc = kel.sign_bundle(st, signers)
        name = f"{KEL_DIR}/{len(names) + 1:04d}.kel.json"
        with open(os.path.join(out, *name.split("/")), "wb") as fh:
            fh.write(kel.dumps(doc))
        names.append(name)
        previous = kel.statement_digest(st)
        chunk, size = [], 0

    for r in records:
        n = len(kel.canonical_json(r))
        if chunk and (len(chunk) >= MAX_RECORDS_PER_BUNDLE or size + n > MAX_STATEMENT_BYTES):
            flush()
        chunk.append(r)
        size += n
    flush()
    with open(os.path.join(out, PUBLIC_KEYS), "wb") as fh:
        fh.write(kel.dumps(kel.public_keys_doc(signers, prod)))
    for name in sorted(os.listdir(out)) + names:
        p = os.path.join(out, *name.split("/"))
        if os.path.isfile(p) and name not in (MANIFEST, MANIFEST_SIG):
            files[name] = _sha(p)
    manifest = {"format": c.BUNDLE_FORMAT, "version": c.RECORDER_VERSION, "run_id": run_id, "producer": prod,
                "org": org, "exported_at": kel.ts(), "entries": len(entries), "checkpoints": len(cp_lines),
                "kel_bundles": names, "files": dict(sorted(files.items()))}
    raw = kel.dumps(manifest)
    with open(os.path.join(out, MANIFEST), "wb") as fh:
        fh.write(raw)
    with open(os.path.join(out, MANIFEST_SIG), "wb") as fh:
        fh.write(kel.dumps(kel.sign_blob(raw, signers, prod, c.MANIFEST_SIG_NAME.format(run_id=run_id))))
    trust = kel.TrustStore()
    trust.add_keys_doc(kel.public_keys_doc(signers, prod))
    return verify_bundle_dir(out, trust, allow_unsealed=True)


# ------------------------------------------------------------------ verify
def is_flight_bundle(path: str) -> bool:
    p = os.path.join(path, MANIFEST)
    if not os.path.isdir(path) or not os.path.isfile(p):
        return False
    try:
        with open(p, "rb") as fh:
            return json.loads(fh.read(1024 * 1024)).get("format") == c.BUNDLE_FORMAT
    except (OSError, ValueError, AttributeError):
        return False


def _entry_sig_problem(doc: dict, trust: kel.TrustStore, producer: str) -> str | None:
    """Entry signatures are checked like KEL blob signatures: trusted for this producer and not revoked.
    Key validity windows are not applied per entry, because `ran_at` is the event time (ingested events
    can predate the key), not the signing time; the hybrid-signed checkpoints carry the signing time."""
    s = doc["sig"]
    known = trust.lookup(s["kid"])
    if known is None:
        return f"signed by a key that is not trusted ({s['kid'][:40]})"
    if known[0] != producer or known[1] != "Ed25519":
        return f"signed by a key trusted for {known[0]!r} ({known[1]}), not for {producer!r} (Ed25519)"
    if trust.is_revoked(s["kid"]):
        return f"signed by revoked key {s['kid']}"
    try:
        sig = kel.unb64u(s["sig"])
    except ValueError:
        return "signature is not canonical base64url"
    if len(sig) != kel.SIG_LEN["Ed25519"] or not kel._verify_raw(
            "Ed25519", known[2], c.entry_message(doc["entry"], s["kid"]), sig):
        return "Ed25519 signature does not verify (entry changed or forged)"
    return None



def new_report() -> dict:
    return {"ok": False, "problems": [], "warnings": [], "run_id": None, "producer": None, "entries": 0,
            "checkpoints": 0, "covered": 0, "sealed": False, "kel_bundles": 0, "anchors": 0,
            "anchor": None, "anchor_status": UNANCHORED,
            "evidence_classes": {}, "actor_types": {}, "decisions": {}, "aims_coverage": {}}


def verify_bundle_dir(path: str, trust: kel.TrustStore, *, producer: str | None = None,
                      allow_unsealed: bool = False, now: dt.datetime | None = None,
                      tsa_roots: list[str] | None = None) -> dict:
    """Verify a flight bundle folder offline. Never raises on bad input; returns a report dict
    whose `ok` is True only when there are no problems."""
    rep = new_report()
    try:
        _verify(path, trust, producer, allow_unsealed, now, rep, tsa_roots)
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        rep["problems"].append(f"bundle unreadable: {type(exc).__name__}: {str(exc)[:200]}")
    rep["ok"] = not rep["problems"]
    rep.pop("_checkpoints", None)
    return rep


def verify_store_dir(path: str, trust: kel.TrustStore, *, allow_unsealed: bool = True) -> tuple[dict, list]:
    """Verify a recorder store folder in place (read-only). Returns (report, per-entry items)."""
    rep = new_report()
    items: list = []
    try:
        with open(os.path.join(path, RUN_FILE), "rb") as fh:
            run = kel.strict_loads(fh.read(64 * 1024))
        rep["run_id"], rep["producer"] = run["run_id"], run["producer"]
        items = verify_log(path, trust, run["producer"], run["run_id"], allow_unsealed, rep)
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        rep["problems"].append(f"store unreadable: {type(exc).__name__}: {str(exc)[:200]}")
    rep["ok"] = not rep["problems"]
    rep.pop("_checkpoints", None)
    return rep, items


def read_manifest(path: str, trust: kel.TrustStore, fmt: str, producer: str | None, rep: dict,
                  sig_name: str = c.MANIFEST_SIG_NAME, signer_field: str = "producer") -> dict | None:
    """Load manifest.json, check its hybrid signature and every file hash it lists."""
    problems = rep["problems"]
    with open(os.path.join(path, MANIFEST), "rb") as fh:
        mraw = fh.read(4 * 1024 * 1024)
    man = kel.strict_loads(mraw)
    if not isinstance(man, dict) or man.get("format") != fmt or man.get("version") != c.RECORDER_VERSION:
        problems.append(f"not a {fmt} {c.RECORDER_VERSION} manifest")
        return None
    run_id, prod = man.get("run_id"), man.get("producer")
    if not c.valid_run_id(run_id) or not isinstance(prod, str):
        problems.append("manifest run_id or producer is malformed")
        return None
    if producer is not None and prod != producer:
        problems.append(f"bundle is from producer {prod!r}, expected {producer!r}")
        return None
    rep["run_id"], rep["producer"] = run_id, prod
    signer = man.get(signer_field)
    try:
        with open(os.path.join(path, MANIFEST_SIG), "rb") as fh:
            msig = kel.strict_loads(fh.read(1024 * 1024))
        if not isinstance(msig, dict) or msig.get("name") != sig_name.format(run_id=run_id):
            problems.append("manifest signature is for a different run")
        else:
            problems.extend(f"manifest: {p}" for p in kel.verify_blob(mraw, msig, trust, str(signer), at=man.get("exported_at")))
    except FileNotFoundError:
        problems.append("manifest.sig.json is missing")
    files = man.get("files") if isinstance(man.get("files"), dict) else {}
    root = os.path.realpath(path)
    for name, digest in sorted(files.items()):
        p = os.path.realpath(os.path.join(path, *str(name).split("/")))
        if not p.startswith(root + os.sep):
            problems.append(f"manifest names a file outside the bundle: {str(name)[:80]}")
        elif not os.path.isfile(p):
            problems.append(f"{name} listed in the manifest is missing")
        elif _sha(p) != digest:
            problems.append(f"{name} differs from the signed manifest")
    for name in (ENTRIES, CHECKPOINTS):
        if name not in files:
            problems.append(f"manifest does not list {name}")
    unlisted = [n for n in (ANCHORS,) if os.path.exists(os.path.join(path, n)) and n not in files]
    for n in unlisted:
        problems.append(f"{n} is not listed in the signed manifest")
    return man


def _verify(path, trust, producer, allow_unsealed, now, rep, tsa_roots=None) -> None:
    man = read_manifest(path, trust, c.BUNDLE_FORMAT, producer, rep)
    if man is None:
        return
    items = verify_log(path, trust, rep["producer"], rep["run_id"], allow_unsealed, rep, tsa_roots)
    check_kel_bundles(path, man, trust, now, [it["record"] for it in items[:rep["covered"]]], rep)


def check_kel_bundles(path: str, man: dict, trust, now, expected: list, rep: dict) -> None:
    """The KEL bundles listed in the manifest verify, chain, and hold exactly `expected` in order."""
    problems = rep["problems"]
    names = man.get("kel_bundles") if isinstance(man.get("kel_bundles"), list) else []
    sts, kel_records = [], []
    for name in names:
        try:
            raw = kel.read_bundle(os.path.join(path, *str(name).split("/")))
        except OSError:
            problems.append(f"{name}: missing")
            continue
        r = kel.verify_bundle(raw, trust, now=now)
        if not r.ok:
            problems.extend(f"{name}: {p}" for p in r.problems[:5])
            continue
        if r.statement["producer"]["product"] != rep["producer"] or \
                r.statement["producer"].get("instance") != rep["run_id"]:
            problems.append(f"{name}: statement is for another producer or run")
        sts.append(r.statement)
        kel_records.extend(r.statement["records"])
    rep["kel_bundles"] = len(sts)
    if sts:
        ch = kel.verify_chain(sts, ordered=True, require_genesis=True)
        problems.extend(f"KEL chain: {p}" for p in ch["problems"])
    if not names:
        problems.append("manifest lists no KEL bundles")
    elif len(sts) == len(names):
        if len(kel_records) != len(expected) or any(kel.canonical_json(a) != kel.canonical_json(b)
                                                    for a, b in zip(kel_records, expected)):
            problems.append("KEL bundles do not hold exactly the recorded receipts in order")


def check_entry(doc: dict, n: int, run_id: str, prev: str | None, trust, prod: str) -> list[str]:
    """Problems with one parsed entry at position n (sequence, chain, signature, record schema)."""
    e = doc["entry"]
    out = []
    if e["run_id"] != run_id or e["seq"] != n:
        out.append("wrong run or sequence number (entries deleted, reordered or spliced)")
    if prev is not False and e["prev"] != prev:
        out.append("hash chain broken (an earlier entry was changed or removed)")
    why = _entry_sig_problem(doc, trust, prod)
    if why:
        out.append(why)
    rec = e["record"]
    if rec.get("record_id") != f"{run_id}.{n}":
        out.append("record_id does not match its position")
    out += check_record(rec)[:1]
    return out


def _tally(rep: dict, rec: dict) -> None:
    d = rec.get("data") or {}
    for key, val in (("evidence_classes", d.get("evidence_class", "?")), ("actor_types", d.get("actor_type", "?")),
                     ("decisions", rec.get("decision"))):
        rep[key][val] = rep[key].get(val, 0) + 1
    for k, v in c.aims_view(rec).items():
        rep["aims_coverage"][k] = rep["aims_coverage"].get(k, 0) + (v is not None)


def verify_log(path: str, trust, prod: str, run_id: str, allow_unsealed: bool, rep: dict,
               tsa_roots: list[str] | None = None) -> list[dict]:
    """Check entries.jsonl, checkpoints.jsonl and anchors.jsonl in `path`. Fills `rep` and returns one
    item per readable entry: {seq, record, problems, covered}."""
    problems, warnings = rep["problems"], rep["warnings"]
    lines, torn = _read_lines(os.path.join(path, ENTRIES))
    if torn:
        problems.append("entries.jsonl ends with a partial line")
    rng, prev, roots, items = c.CompactRange(), None, {}, []
    sealed_at, bad = None, 0
    for n, raw in enumerate(lines):
        try:
            doc = parse_entry_line(raw)
        except (ValueError, RecursionError) as exc:
            problems.append(f"entry {n}: {str(exc)[:120]}; entries from here on cannot be checked")
            break
        ep = check_entry(doc, n, run_id, prev, trust, prod)
        rec = doc["entry"]["record"]
        if n == 0 and rec.get("action") != c.RUN_START:
            ep.append("the first entry is not the run-start receipt")
        if rec.get("action") == c.RUN_END:
            if sealed_at is not None:
                ep.append("second run-end receipt")
            sealed_at = n
            if (rec.get("data") or {}).get("receipt_count") != n:
                ep.append(f"run-end receipt counts {(rec.get('data') or {}).get('receipt_count')} receipts, but {n} "
                          f"precede it")
        elif sealed_at is not None:
            ep.append("written after the run-end receipt")
        for p in ep:
            problems.append(f"entry {n}: {p}")
        bad += bool(ep)
        lh = c.entry_leaf_hash(doc)
        rng.append(lh)
        roots[rng.size] = rng.root().hex()
        prev = lh.hex()
        items.append({"seq": n, "record": rec, "problems": ep, "covered": False})
        _tally(rep, rec)
        if bad > 50:
            problems.append("too many bad entries; stopped")
            break
    n_entries = rng.size
    rep["entries"] = n_entries
    if not lines:
        problems.append("no entries")
    cps_lines, ctorn = _read_lines(os.path.join(path, CHECKPOINTS))
    if ctorn:
        problems.append("checkpoints.jsonl ends with a partial line")
    last_size, last_ts, cps = 0, "", {}
    for i, raw in enumerate(cps_lines):
        try:
            doc = kel.strict_loads(raw)
        except (ValueError, RecursionError) as exc:
            problems.append(f"checkpoint {i}: unreadable ({str(exc)[:80]})")
            continue
        if not isinstance(doc, dict) or set(doc) != {"sth"}:
            problems.append(f"checkpoint {i}: malformed")
            continue
        body, sp = tlog.verify_tree_head(doc["sth"], trust, prod)
        if sp:
            problems.append(f"checkpoint {i}: {sp[0]}")
            continue
        size = body["tree_size"]
        if body["log_id"] != run_id:
            problems.append(f"checkpoint {i}: belongs to another run ({body['log_id']})")
            continue
        if size <= last_size and i:
            problems.append(f"checkpoint {i}: tree size {size} does not grow (reordered or replayed)")
        if body["timestamp"] < last_ts:
            problems.append(f"checkpoint {i}: timestamp goes backwards")
        if size > n_entries:
            problems.append(f"tail truncated: checkpoint {i} is signed over {size} entries, only {n_entries} "
                            f"are present")
        elif size and roots.get(size) != body["root_hash"]:
            problems.append(f"checkpoint {i}: entries do not hash to its signed root (history rewritten)")
        last_size, last_ts = max(last_size, size), max(last_ts, body["timestamp"])
        cps[size] = doc["sth"]
    rep["checkpoints"] = len(cps)
    covered = min(last_size, n_entries)
    rep["covered"] = covered
    for it in items[:covered]:
        it["covered"] = True
    if not cps:
        problems.append("no valid signed checkpoint")
    elif covered < n_entries:
        msg = (f"{n_entries - covered} entries after the last signed checkpoint are not yet covered by a hybrid "
               f"signature")
        (warnings if allow_unsealed and sealed_at is None else problems).append(msg)
    if sealed_at is not None and sealed_at == n_entries - 1 and last_size == n_entries:
        rep["sealed"] = True
    elif allow_unsealed:
        warnings.append("run is not sealed (no run-end receipt under a final checkpoint): a removed tail cannot be "
                        "ruled out")
    else:
        problems.append("run is not sealed: the last entry is not a run-end receipt covered by a final checkpoint, "
                        "so a removed tail cannot be ruled out (use --allow-unsealed for a live run)")
    check_anchors(path, cps, rep, tsa_roots)
    rep["_checkpoints"] = cps
    return items


UNANCHORED = "not anchored: history could have been rewritten by the key holder"


def _cn(subject: str) -> str:
    return next((p[3:] for p in subject.split(",") if p.startswith("CN=")), subject)


def check_anchors(path: str, cps: dict, rep: dict, tsa_roots: list[str] | None = None) -> None:
    """Check each RFC 3161 token in anchors.jsonl (imprint, TSA signature, chain to a trusted root)
    and set rep["anchor"] / rep["anchor_status"] from the largest checkpoint a trusted token covers."""
    problems, warnings = rep["problems"], rep["warnings"]
    alines, _ = _read_lines(os.path.join(path, ANCHORS))
    roots = tsa.load_roots(tsa_roots) if alines else []
    best = None
    for i, raw in enumerate(alines):
        try:
            a = kel.strict_loads(raw)
            sth = cps.get(a["tree_size"])
            if sth is None:
                warnings.append(f"anchor {i}: no checkpoint of size {a['tree_size']} here")
                continue
            digest = hashlib.sha256(kel.canonical_json(sth)).digest()
            if a.get("imprint_sha256") != digest.hex():
                problems.append(f"anchor {i}: imprint does not match checkpoint {a['tree_size']}")
                continue
            if "error" in a:
                warnings.append(f"anchor {i}: time-stamp request failed at record time ({str(a['error'])[:120]})")
                continue
            token = kel.unb64u(a["token"], 64 * 1024)
            tp = tsa.check_token(token, digest)
            if tp:
                problems.append(f"anchor {i}: {tp[0]}")
                continue
            try:
                got = tsa.verify_token(token, digest, roots)
            except tsa.TSAUntrusted as exc:
                warnings.append(f"anchor {i}: {exc} (add its root with --tsa-ca); not counted as an anchor")
                continue
            except tsa.TSAError as exc:
                problems.append(f"anchor {i}: {exc}")
                continue
            rep["anchors"] += 1
            size = a["tree_size"]
            if best is None or size > best["tree_size"] or (size == best["tree_size"] and
                                                             got["gen_time"] < best["gen_time"]):
                best = {"tree_size": size, "gen_time": got["gen_time"], "tsa": _cn(got["tsa"]),
                        "checkpoint_time": sth["sth"]["timestamp"]}
        except (ValueError, KeyError, TypeError, IndexError) as exc:
            problems.append(f"anchor {i}: malformed ({str(exc)[:80]})")
    rep["anchor"] = best
    if best is None:
        rep["anchor_status"] = UNANCHORED
        return
    status = (f"anchored at {best['gen_time']} by {best['tsa']} (RFC 3161): entries 0-{best['tree_size'] - 1} "
              f"existed in this form by then; a history rewritten later, even by the key holder, cannot carry this time")
    left = max(cps, default=0) - best["tree_size"]
    if left > 0:
        status += f"; the last {left} entries are after the last anchor"
    rep["anchor_status"] = status
    lag = kel.parse_ts(best["gen_time"]) - kel.parse_ts(best["checkpoint_time"])
    if lag.total_seconds() > 3600:
        warnings.append(f"the anchor is {lag} later than the checkpoint's own time: the history is only fixed "
                        f"from {best['gen_time']}, not from the times the receipts claim")


def public_report(rep: dict) -> dict:
    return {k: v for k, v in rep.items() if not k.startswith("_")}
