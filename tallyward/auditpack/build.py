# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Keelhold
"""Build a signed audit pack: KEL bundles + transparency-log proofs + completeness
evidence + indicative control mapping + custody log + manifest. Plain code, no AI.
The pack is checked by the free verifier in tallyward/auditverify (Apache-2.0)."""
from __future__ import annotations

import glob
import hashlib
import json
import os
import shutil

from .. import __version__
from ..auditverify import standalone_verify as sv
from ..kel import core as kel
from ..kel import tlog as tl
from .source import EvidenceSource

PROFILE = os.path.join(os.path.dirname(sv.__file__), "audit-0.1.json")
NOT_AN_OPINION = ("Indicative mapping prepared by the pack builder from the evidence in this pack. It is not an "
                  "assessment, an attestation or an opinion; the auditor draws their own conclusions.")


def _dump(obj) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _write(pack: str, rel: str, data: bytes) -> None:
    p = os.path.join(pack, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as fh:
        fh.write(data)


def write_manifest(pack: str, meta: dict, signers: list, producer: str) -> dict:
    """List and hash every file in the pack (sorted paths), write MANIFEST.json and its hybrid signature."""
    files = []
    for rel in sv._walk(pack):
        if rel in (sv.MANIFEST, sv.MANIFEST_SIG):
            continue
        with open(os.path.join(pack, *rel.split("/")), "rb") as fh:
            data = fh.read()
        files.append({"path": rel, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    manifest = {**meta, "producer": producer, "files": files}
    raw = _dump(manifest)
    _write(pack, sv.MANIFEST, raw)
    _write(pack, sv.MANIFEST_SIG, _dump(kel.sign_blob(raw, signers, producer, sv.MANIFEST)))
    return manifest


def _heads(log_dir: str) -> list:
    out = []
    for p in sorted(glob.glob(os.path.join(log_dir, tl.STH_DIR, "*.json"))):
        with open(p, "rb") as fh:
            out.append(kel.strict_loads(fh.read(1024 * 1024)))
    return out


def _controls(rows: list, stats: dict) -> dict:
    observed = {
        "AIUC-1:E015": f"{stats['by_kind'].get('action_receipt', 0)} agent action receipts over the period",
        "EUAIA:12(1)": f"{stats['records']} recorded events; first {stats['first_ran_at']}, last {stats['last_ran_at']}",
        "EUAIA:12(2)(a)": f"{stats['flagged']} records with decision deny, escalate or error",
        "EUAIA:19(1)": f"evidence in this pack spans {stats['span_days']} days (six-month retention is a policy "
                       f"question outside the pack)",
        "TSC2017:CC7.2": f"log present: {stats['tlog']}; {stats['bundles']} signed bundles",
        "TSC2017:CC7.3": f"{stats['flagged']} denied, escalated or errored actions recorded for evaluation",
    }
    observed["EUAIA:26(6)"] = observed["EUAIA:19(1)"]
    return {"format": "tallyward-auditpack-controls", "indicative": True, "note": NOT_AN_OPINION,
            "rows": [{"req_id": r["req_id"], "framework": r["framework"], "status": r["status"],
                      "test_id": r.get("test_id"), "kel_fields": r.get("kel_fields", []),
                      "observed": observed.get(r["req_id"], "not evaluated"), "gap_note": r.get("gap_note")}
                     for r in rows]}


def _memo(meta: dict, stats: dict, comp: dict, producer: str) -> str:
    return "\n".join([
        "# Information produced by the entity (IPE) memo", "",
        "Prepared by the pack builder to help the auditor plan tests of completeness and accuracy. It describes "
        "how the information was produced; it draws no conclusion.", "",
        f"- Pack id: `{meta['pack_id']}`; period {meta['period']['start']} to {meta['period']['end']}",
        f"- Source system: KEL evidence bundles from `{stats['producers']}`; source label `{meta['source']}`",
        "- Extraction logic: every statement logged in the KEL transparency log between the period-start and "
        "period-end signed tree heads; without a log, every bundle issued inside the period.",
        f"- Population: {stats['bundles']} bundles, {stats['records']} records ({stats['by_kind']})",
        f"- Completeness evidence: sequence breaks {len(comp['chain_problems'])}, log entries without a bundle "
        f"{len(comp['missing_from_source'])}, bundles not in the log {len(comp['unlogged_in_period'])}",
        f"- Accuracy evidence: hybrid Ed25519 + ML-DSA-65 signature on every bundle and on the manifest; "
        f"record index hashes in `index/records.json`",
        f"- Key custody: manifest signed by producer `{producer}`; public keys in `keys/public-keys.json`. The "
        "auditor should obtain them separately and pass them with --trust.",
        f"- Verifier: tallyward auditverify {sv.VERIFIER_VERSION}, KEL library {kel.KEL_LIB_VERSION}; copies in "
        "`verifier/`, SHA-256 in the manifest. Compare with the public release before use.", "",
        "The auditor decides which procedures to perform and what they show.", ""])


def build_pack(source: EvidenceSource, out_dir: str, *, period_start: str, period_end: str, signers: list,
               producer: str, built_at: str | None = None, seed: str | None = None) -> dict:
    kel.parse_ts(period_start)
    kel.parse_ts(period_end)
    if period_end < period_start:
        raise ValueError("period end is before period start")
    if os.path.exists(out_dir) and os.listdir(out_dir):
        raise FileExistsError(f"{out_dir} is not empty; an audit pack is never overwritten")
    os.makedirs(out_dir, exist_ok=True)
    built_at = built_at or kel.ts()

    by_digest, unreadable = {}, []
    for name, raw in source.bundles:
        try:
            st = kel.strict_loads(raw)["statement"]
            if kel.validate_statement(st):
                raise ValueError("invalid statement")
            by_digest[kel.statement_digest(st)] = (raw, st)
        except (ValueError, KeyError, TypeError, RecursionError):
            unreadable.append(name)

    meta_tlog, chosen, missing, unlogged = None, [], [], []
    files: dict = {}
    if source.tlog_dir:
        log = tl.TLog(source.tlog_dir)
        heads = _heads(source.tlog_dir) or [log.latest_sth()]
        before = [h for h in heads if h["sth"]["timestamp"] <= period_start]
        after = [h for h in heads if h["sth"]["timestamp"] >= period_end]
        start = max(before, key=lambda h: h["sth"]["tree_size"]) if before else None
        end = min(after, key=lambda h: h["sth"]["tree_size"]) if after else log.latest_sth()
        s0 = start["sth"]["tree_size"] if start else 0
        s1 = end["sth"]["tree_size"]
        logged = set()
        for i in range(s0, s1):
            e = log.entries[i]
            if e["type"] != "statement":
                continue
            logged.add(e["sha256"])
            if e["sha256"] in by_digest:
                chosen.append(by_digest[e["sha256"]])
            else:
                missing.append({"log_index": i, "bundle_id": e.get("bundle_id"), "sha256": e["sha256"]})
        unlogged = sorted(st["bundle_id"] for d, (_, st) in by_digest.items()
                          if d not in logged and period_start <= st["issued_at"] <= period_end
                          and log.index_of(d) is None)
        files["tlog/entries.jsonl"] = b"".join(kel.canonical_json(e) + b"\n" for e in log.entries[:s1])
        files["tlog/sth-end.json"] = _dump(end)
        meta_tlog = {"entries": "tlog/entries.jsonl", "end_sth": "tlog/sth-end.json", "start_sth": None,
                     "consistency": None}
        if start:
            files["tlog/sth-start.json"] = _dump(start)
            files["tlog/consistency.json"] = _dump({
                "format": tl.CONSISTENCY_FORMAT, "old_size": s0, "new_size": s1,
                "path": [h.hex() for h in tl.consistency_path(s0, log.hashes[:s1])]})
            meta_tlog.update(start_sth="tlog/sth-start.json", consistency="tlog/consistency.json")
        for raw, st in chosen:
            d = kel.statement_digest(st)
            i = log.index_of(d)
            files[f"tlog/inclusion/{st['bundle_id']}.json"] = _dump({
                "format": tl.INCLUSION_FORMAT, "tlog_version": tl.TLOG_VERSION, "leaf_index": i,
                "entry": log.entries[i], "audit_path": [h.hex() for h in tl.inclusion_path(i, log.hashes[:s1])],
                "sth": end})
        anchor = end["sth"]["root_hash"]
    else:
        chosen = sorted((v for v in by_digest.values() if period_start <= v[1]["issued_at"] <= period_end),
                        key=lambda v: (v[1]["issued_at"], v[1]["bundle_id"]))
        anchor = "".join(sorted(by_digest))

    statements = [st for _, st in chosen]
    chain = kel.verify_chain(statements, ordered=True) if statements else {"problems": [], "notes": [], "streams": {}}
    bundle_paths, index = [], []
    for n, (raw, st) in enumerate(chosen, 1):
        rel = f"bundles/{n:06d}-{st['bundle_id']}.kel.json"
        files[rel] = raw
        bundle_paths.append(rel)
        for r in st["records"]:
            index.append({"record_id": r["record_id"], "bundle_id": st["bundle_id"],
                          "kind": r.get("kind", "control_check"), "ran_at": r["ran_at"],
                          "sha256": sv.record_sha256(r)})
    files["index/records.json"] = _dump(index)

    ran = sorted(r["ran_at"] for r in index)
    by_kind: dict = {}
    for r in index:
        by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + 1
    flagged = sum(1 for _, st in chosen for r in st["records"] if r.get("decision") in ("deny", "escalate", "error"))
    span = 0
    if ran:
        span = (kel.parse_ts_ms(ran[-1]) - kel.parse_ts_ms(ran[0])).days
    stats = {"bundles": len(chosen), "records": len(index), "by_kind": by_kind, "flagged": flagged,
             "first_ran_at": ran[0] if ran else None, "last_ran_at": ran[-1] if ran else None, "span_days": span,
             "tlog": bool(source.tlog_dir),
             "producers": ", ".join(sorted({st["producer"]["product"] for st in statements})) or "none"}
    comp = {"format": "tallyward-auditpack-completeness", "note": "Producer-side summary; the verifier recomputes "
            "every figure from the signed bundles and the log.", "period": {"start": period_start, "end": period_end},
            "counts": stats, "chain_problems": chain["problems"], "chain_notes": chain["notes"],
            "streams": chain["streams"], "missing_from_source": missing, "unlogged_in_period": unlogged,
            "unreadable_inputs": unreadable}
    files["completeness/completeness.json"] = _dump(comp)
    with open(PROFILE, "rb") as fh:
        profile = json.load(fh)
    files["controls/controls.json"] = _dump(_controls(profile["rows"], stats))
    files["keys/public-keys.json"] = _dump({"note": "Copies of the producers' public keys. Obtain them separately "
                                            "and verify with --trust.", "keys_docs": source.keys_docs})

    pack_id = "ap-" + hashlib.sha256(f"{producer}|{period_start}|{period_end}|{anchor}".encode()).hexdigest()[:24]
    meta = {"format": sv.PACK_FORMAT, "format_version": sv.PACK_FORMAT_VERSION, "pack_id": pack_id,
            "period": {"start": period_start, "end": period_end}, "built_at": built_at, "source": source.origin,
            "tool": {"name": "tallyward auditpack build", "version": __version__}, "bundles": bundle_paths,
            "tlog": meta_tlog}
    index_sha = hashlib.sha256(files["index/records.json"]).hexdigest()
    custody = [{**e, "source": e.get("source", source.origin)} for e in source.custody]
    custody.append({"at": built_at, "actor": producer, "action": "auditpack-build", "object_sha256": index_sha,
                    "detail": f"pack {pack_id}: {len(chosen)} bundles, {len(index)} records sealed",
                    "source": "auditpack-build"})
    files["custody/custody.json"] = _dump({"format": sv.CUSTODY_FORMAT, "format_version": 1, "entries": custody})
    files["IPE_MEMO.md"] = _memo(meta, stats, comp, producer).encode("utf-8")
    if seed is not None:
        sel = sv.select_sample([r["record_id"] for r in index], seed, sv.sample_size(len(index)))
        rows = ["record_id,bundle_id,kind,ran_at"] + [f"{r['record_id']},{r['bundle_id']},{r['kind']},{r['ran_at']}"
                                                      for r in index if r["record_id"] in set(sel)]
        files["SAMPLE.csv"] = ("\n".join(rows) + "\n").encode("utf-8")
    for rel, data in files.items():
        _write(out_dir, rel, data)
    vdir = os.path.join(out_dir, "verifier")
    os.makedirs(vdir, exist_ok=True)
    shutil.copyfile(os.path.abspath(sv.__file__), os.path.join(vdir, "standalone_verify.py"))
    shutil.copyfile(os.path.abspath(kel.__file__), os.path.join(vdir, "kel_core.py"))
    shutil.copyfile(os.path.join(os.path.dirname(sv.__file__), "LICENSE"), os.path.join(vdir, "LICENSE"))
    manifest = write_manifest(out_dir, meta, signers, producer)
    return {"pack_id": pack_id, "bundles": len(chosen), "records": len(index), "missing": len(missing),
            "chain_problems": len(chain["problems"]), "files": len(manifest["files"]), "out": out_dir}
