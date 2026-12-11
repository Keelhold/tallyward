# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Keelhold
"""Tallyward audit pack verifier: the auditor's side, free and offline.

One file plus the KEL reference library (`kel_core.py`, a byte-identical copy of
tallyward/kel/core.py) next to it. Standard library only, plus `cryptography>=44`
for the Ed25519 and ML-DSA-65 signature checks. No network, no AI.

    python -I standalone_verify.py PACK --trust TRUST.json --seed "auditor seed" --out WORKPAPER_DIR

It re-performs the checks itself (signatures, transparency-log proofs, sequence
continuity, completeness counts, time coverage), selects a sample from a seed the
auditor chooses, and writes the auditor's working paper (Markdown + single-file
HTML). It records procedures performed and results. It never issues an opinion.

Exit codes: 0 every check passed, 1 at least one check failed, 2 the pack could not be read.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import html
import io
import json
import os
import sys

if __package__:
    from ..kel import core as kel  # installed with tallyward
else:  # copied next to kel_core.py: load that exact file, never search sys.path
    import importlib.util as _ilu

    _p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kel_core.py")
    if not os.path.isfile(_p):
        sys.stderr.write("kel_core.py must sit next to standalone_verify.py\n")
        raise SystemExit(2)
    _spec = _ilu.spec_from_file_location("kel_core", _p)
    kel = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(kel)

VERIFIER_VERSION = "0.1.0"
PACK_FORMAT = "tallyward-auditpack"
PACK_FORMAT_VERSION = 1
MANIFEST = "MANIFEST.json"
MANIFEST_SIG = "MANIFEST.sig.json"
CUSTODY_FORMAT = "tallyward-custody"
STH_FORMAT = "kel-tlog-sth"
LEAF_FORMAT = "kel-tlog-leaf"
MAX_FILE = 64 * 1024 * 1024

# Illustrative sample-size table (population upper bound, sample size). The auditor sets the real one
# with --sample-size; this table only gives a starting point and is printed in the workpaper.
SAMPLE_TABLE = ((1, 1), (4, 2), (12, 2), (52, 5), (365, 25), (None, 40))

PASS, FAIL, WARN, INFO = "PASS", "FAIL", "WARN", "INFO"


class PackError(Exception):
    pass


# ------------------------------------------------------------------ Merkle (RFC 6962 / RFC 9162), own copy
def leaf_hash(b: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + b).digest()


def node_hash(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + a + b).digest()


def merkle_root(hashes: list) -> bytes:
    if not hashes:
        return hashlib.sha256(b"").digest()
    level = list(hashes)
    # left-balanced tree computed bottom-up: equal to the RFC 6962 recursive definition
    while len(level) > 1:
        nxt = [node_hash(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0]


def verify_inclusion(lh: bytes, index: int, size: int, path: list, root: bytes) -> bool:
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, lh
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(size1: int, size2: int, root1: bytes, root2: bytes, path: list) -> bool:
    if size1 > size2:
        return False
    if size1 == size2:
        return not path and root1 == root2
    if size1 == 0:
        return not path
    if not path:
        return False
    if size1 & (size1 - 1) == 0:
        path = [root1] + list(path)
    fn, sn = size1 - 1, size2 - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node_hash(c, fr), node_hash(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == root1 and sr == root2


def _hexes(v) -> list | None:
    if not isinstance(v, list) or len(v) > 64 or not all(isinstance(x, str) and len(x) == 64 for x in v):
        return None
    try:
        return [bytes.fromhex(x) for x in v]
    except ValueError:
        return None


# ------------------------------------------------------------------ sampling
def sample_size(population: int, table=SAMPLE_TABLE) -> int:
    if population <= 0:
        return 0
    for upper, n in table:
        if upper is None or population <= upper:
            return min(n, population)
    return population


def select_sample(ids: list, seed: str, size: int) -> list:
    """Deterministic selection: order the population by HMAC-SHA256(seed, id) and take the first `size`.
    The same seed and population always give the same sample; anyone can recompute it."""
    key = seed.encode("utf-8")
    ranked = sorted(set(ids), key=lambda i: (hmac.new(key, i.encode("utf-8"), hashlib.sha256).hexdigest(), i))
    return ranked[:size]


# ------------------------------------------------------------------ helpers
def record_sha256(rec: dict) -> str:
    return kel.sha256_hex(kel.canonical_json(rec))


def _read(pack: str, rel: str, limit: int = MAX_FILE) -> bytes:
    p = os.path.join(pack, *rel.split("/"))
    if os.path.isabs(rel) or ".." in rel.split("/") or not os.path.isfile(p):
        raise PackError(f"{rel} missing or not a plain path")
    with open(p, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise PackError(f"{rel} is too large")
    return data


def _json(pack: str, rel: str):
    try:
        return kel.strict_loads(_read(pack, rel))
    except (ValueError, RecursionError) as exc:
        raise PackError(f"{rel}: not valid JSON ({str(exc)[:80]})") from exc


def _walk(pack: str) -> list:
    out = []
    for d, dirs, names in os.walk(pack):
        dirs.sort()
        for n in sorted(names):
            out.append(os.path.relpath(os.path.join(d, n), pack).replace(os.sep, "/"))
    return out


def _verify_sth(doc, trust) -> tuple:
    """(sth body, producer, problems) for a signed tree head."""
    if not isinstance(doc, dict) or set(doc) != {"sth", "signature"}:
        return None, None, ["not a signed tree head"]
    b, sig = doc["sth"], doc["signature"]
    if (not isinstance(b, dict) or b.get("format") != STH_FORMAT
            or set(b) != {"format", "tlog_version", "log_id", "tree_size", "root_hash", "timestamp"}
            or not isinstance(b["tree_size"], int) or isinstance(b["tree_size"], bool) or b["tree_size"] < 0
            or not isinstance(b["root_hash"], str) or len(b["root_hash"]) != 64 or not isinstance(b["log_id"], str)):
        return None, None, ["malformed tree head"]
    if not isinstance(sig, dict) or not isinstance(sig.get("producer"), str):
        return None, None, ["malformed tree head signature"]
    if sig.get("name") != f"{STH_FORMAT}/{b['log_id']}/{b['tree_size']}":
        return None, None, ["tree head signature is for a different log or size"]
    problems = kel.verify_blob(kel.canonical_json(b), sig, trust, sig["producer"])
    return (b if not problems else None), sig["producer"], problems


def _entry_leaf(e) -> bytes | None:
    if (not isinstance(e, dict) or e.get("format") != LEAF_FORMAT
            or set(e) - {"format", "type", "sha256", "added_at", "bundle_id"}
            or not isinstance(e.get("sha256"), str) or len(e["sha256"]) != 64):
        return None
    return leaf_hash(kel.canonical_json(e))


class Check:
    def __init__(self, cid: str, name: str, procedure: str):
        self.id, self.name, self.procedure = cid, name, procedure
        self.result, self.details = PASS, []

    def fail(self, msg: str):
        self.result = FAIL
        self.details.append(msg)

    def warn(self, msg: str):
        if self.result != FAIL:
            self.result = WARN
        self.details.append(msg)

    def note(self, msg: str):
        self.details.append(msg)

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "procedure": self.procedure, "result": self.result,
                "details": self.details}


def _file_sha(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


# ------------------------------------------------------------------ verification
def verify_pack(pack: str, *, trust_path: str | None = None, seed: str | None = None,
                sample_override: int | None = None, known_sth_path: str | None = None,
                max_gap_hours: float = 48.0) -> dict:
    """Re-perform every check on an audit pack. Never trusts the pack's own summaries:
    counts, sequence, coverage and the sample population are recomputed from the signed bundles."""
    checks: list[Check] = []

    def check(cid, name, procedure):
        c = Check(cid, name, procedure)
        checks.append(c)
        return c

    manifest = _json(pack, MANIFEST)
    if not isinstance(manifest, dict) or manifest.get("format") != PACK_FORMAT:
        raise PackError("MANIFEST.json is not a tallyward-auditpack manifest")
    if manifest.get("format_version") != PACK_FORMAT_VERSION:
        raise PackError(f"unsupported pack format_version {manifest.get('format_version')!r}")
    mraw = _read(pack, MANIFEST)
    period = manifest.get("period") or {}
    pstart, pend = period.get("start"), period.get("end")
    if not (isinstance(pstart, str) and isinstance(pend, str)):
        raise PackError("manifest period is missing")

    # VP-01 trust source
    c = check("VP-01", "key-trust", "Establish which public keys are trusted and which are revoked.")
    if trust_path:
        trust = kel.TrustStore.load(trust_path)
        c.note(f"trust store supplied by the auditor: {os.path.basename(trust_path)} (sha256 {_file_sha(trust_path)})")
    else:
        trust = kel.TrustStore()
        for doc in _json(pack, "keys/public-keys.json").get("keys_docs", []):
            trust.add_keys_doc(doc)
        c.warn("no --trust given: keys were taken from the pack itself (keys/public-keys.json). Obtain the "
               "producer's public keys through a separate channel and pass --trust to remove this weakness.")
    c.note(f"trusted producers: {', '.join(trust.producers()) or '(none)'}")
    revoked = trust.to_doc().get("revoked", [])
    if revoked:
        c.note(f"revoked key ids: {', '.join(r['kid'] for r in revoked)}")

    # VP-02 manifest signature + file hashes
    c = check("VP-02", "manifest-integrity", "Verify the hybrid signature on MANIFEST.json and recompute the "
              "SHA-256 of every file it lists; look for files not listed.")
    try:
        sigdoc = _json(pack, MANIFEST_SIG)
    except PackError as exc:
        sigdoc = None
        c.fail(str(exc))
    if sigdoc is not None:
        mp = manifest.get("producer")
        for p in kel.verify_blob(mraw, sigdoc, trust, mp if isinstance(mp, str) else ""):
            c.fail(f"manifest signature: {p}")
    listed = {}
    for f in manifest.get("files", []):
        listed[f["path"]] = f
        try:
            data = _read(pack, f["path"])
        except PackError as exc:
            c.fail(str(exc))
            continue
        if hashlib.sha256(data).hexdigest() != f["sha256"]:
            c.fail(f"{f['path']}: SHA-256 differs from the manifest (file changed)")
    extra = [p for p in _walk(pack) if p not in listed and p not in (MANIFEST, MANIFEST_SIG)]
    for p in extra:
        c.fail(f"{p}: file is in the pack but not in the manifest")
    c.note(f"{len(listed)} files listed")

    # VP-03 bundle signatures + record index (accuracy)
    c = check("VP-03", "bundle-signatures", "Verify both signatures (Ed25519 and ML-DSA-65) on every KEL bundle "
              "with the trusted keys; compare every record with the signed record index.")
    statements, bundle_ok, bundle_file = [], {}, {}
    records = {}  # record_id -> (record, bundle_id, ok)
    for rel in manifest.get("bundles", []):
        try:
            raw = _read(pack, rel, kel.MAX_BUNDLE_BYTES)
        except PackError as exc:
            c.fail(str(exc))
            continue
        try:
            doc = kel.strict_loads(raw)
            st = doc["statement"]
            at = kel.parse_ts(st["issued_at"])
        except Exception:  # noqa: BLE001 - any malformed bundle is reported, never raised
            res = kel.verify_bundle(raw, trust)
            c.fail(f"{rel}: " + "; ".join(res.problems[:3]))
            continue
        res = kel.verify_bundle(raw, trust, now=at)
        bid = st.get("bundle_id", rel)
        bundle_file[bid] = rel
        bundle_ok[bid] = res.ok
        if not res.ok:
            c.fail(f"bundle {bid}: " + "; ".join(res.problems[:4]))
        if res.statement is not None:
            statements.append(res.statement)
        for r in (st.get("records") or []) if isinstance(st, dict) else []:
            if isinstance(r, dict) and isinstance(r.get("record_id"), str):
                records[r["record_id"]] = (r, bid, res.ok)
    try:
        index = _json(pack, "index/records.json")
    except PackError as exc:
        index = []
        c.fail(str(exc))
    seen = set()
    for row in index if isinstance(index, list) else []:
        rid = row.get("record_id")
        seen.add(rid)
        have = records.get(rid)
        if have is None:
            c.fail(f"record {rid}: listed in the index but not found in any bundle (missing record)")
        elif record_sha256(have[0]) != row.get("sha256"):
            c.fail(f"record {rid} (bundle {have[1]}): content differs from the signed index (record changed)")
    for rid, (_, bid, _) in records.items():
        if rid not in seen:
            c.fail(f"record {rid} (bundle {bid}): not in the record index")
    c.note(f"{len(bundle_ok)} bundles, {sum(bundle_ok.values())} with valid signatures; {len(records)} records")

    # VP-04 sequence continuity
    c = check("VP-04", "sequence-continuity", "Check the hash links between consecutive bundles of each stream: "
              "no missing link, fork, restart or reordering.")
    chain = kel.verify_chain(statements, ordered=True) if statements else {"problems": [], "notes": [], "streams": {}}
    for p in chain["problems"]:
        c.fail(f"sequence gap or break: {p}")
    for n in chain["notes"]:
        c.note(n)
    for s, info in sorted(chain["streams"].items()):
        c.note(f"stream {s}: {info['length']} bundles, {info['linked']} linked, start {info['start']}, head {info['head']}")

    # VP-05 transparency log
    c = check("VP-05", "transparency-log", "Verify the signed tree heads at period start and end, recompute both "
              "roots from the log entries, verify the consistency proof and one inclusion proof per bundle.")
    tl = manifest.get("tlog")
    log_entries: list = []
    end_size = 0
    start_size = 0
    if not tl:
        c.warn("the pack has no transparency log: deletion of the last bundles of a stream cannot be detected")
    else:
        try:
            end_doc = _json(pack, tl["end_sth"])
            end, _, p = _verify_sth(end_doc, trust)
            for x in p:
                c.fail(f"period-end tree head: {x}")
            start = None
            if tl.get("start_sth"):
                start, _, p = _verify_sth(_json(pack, tl["start_sth"]), trust)
                for x in p:
                    c.fail(f"period-start tree head: {x}")
            raw_entries = _read(pack, tl["entries"])
            for n, line in enumerate(raw_entries.splitlines(), 1):
                if line.strip():
                    log_entries.append(kel.strict_loads(line))
            leaves = [_entry_leaf(e) for e in log_entries]
            if any(x is None for x in leaves):
                c.fail("malformed log entry")
                leaves = [x for x in leaves if x is not None]
            if end is not None:
                end_size = end["tree_size"]
                if len(leaves) < end_size:
                    c.fail(f"truncation: the log holds {len(leaves)} entries but the signed period-end tree head "
                           f"covers {end_size}")
                elif merkle_root(leaves[:end_size]).hex() != end["root_hash"]:
                    c.fail("log entries do not reproduce the signed period-end root (history rewritten)")
                if len(leaves) > end_size:
                    c.warn(f"{len(leaves) - end_size} log entries after the period-end tree head are not covered")
            if start is not None:
                start_size = start["tree_size"]
                if len(leaves) < start_size or merkle_root(leaves[:start_size]).hex() != start["root_hash"]:
                    c.fail("log entries do not reproduce the signed period-start root")
                cons = _json(pack, tl["consistency"])
                path = _hexes(cons.get("path"))
                if (end is None or path is None or not verify_consistency(
                        start_size, end_size, bytes.fromhex(start["root_hash"]), bytes.fromhex(end["root_hash"]),
                        path)):
                    c.fail("consistency proof between the period-start and period-end tree heads fails")
                elif end["timestamp"] < start["timestamp"]:
                    c.fail("period-end tree head is older than the period-start tree head")
            if known_sth_path:
                with open(known_sth_path, "rb") as fh:
                    kb, _, p = _verify_sth(kel.strict_loads(fh.read(1024 * 1024)), trust)
                for x in p:
                    c.fail(f"tree head you kept: {x}")
                if kb is not None:
                    if kb["tree_size"] > len(leaves):
                        c.fail(f"truncation: a tree head you kept covers {kb['tree_size']} entries, the pack's log "
                               f"holds {len(leaves)}")
                    elif merkle_root(leaves[:kb["tree_size"]]).hex() != kb["root_hash"]:
                        c.fail("the pack's log does not extend the tree head you kept (history rewritten)")
                    else:
                        c.note(f"the pack's log extends the tree head you kept (size {kb['tree_size']})")
            # inclusion proofs
            for bid, rel in sorted(bundle_file.items()):
                prel = f"tlog/inclusion/{bid}.json"
                if prel not in listed:
                    c.fail(f"bundle {bid}: no inclusion proof")
                    continue
                pr = _json(pack, prel)
                lh = _entry_leaf(pr.get("entry"))
                path = _hexes(pr.get("audit_path"))
                st = next((s for s in statements if s["bundle_id"] == bid), None)
                if end is None or lh is None or path is None or st is None:
                    c.fail(f"bundle {bid}: inclusion proof cannot be checked")
                    continue
                if pr["entry"]["sha256"] != kel.statement_digest(st):
                    c.fail(f"bundle {bid}: inclusion proof is for a different statement")
                elif pr.get("sth") != end_doc or not verify_inclusion(lh, pr.get("leaf_index", -1), end_size, path,
                                                                     bytes.fromhex(end["root_hash"])):
                    c.fail(f"bundle {bid}: inclusion proof does not lead to the signed period-end root")
            if end is not None:
                c.note(f"log {end['log_id']}: period-start size {start_size}, period-end size {end_size} "
                       f"(head signed {end['timestamp']})")
        except (PackError, KeyError, TypeError, ValueError) as exc:
            c.fail(f"transparency log unreadable: {str(exc)[:120]}")

    # VP-06 completeness
    c = check("VP-06", "completeness", "Recompute the population: every statement logged between the two tree "
              "heads must be in the pack, and every bundle in the pack must be logged.")
    digests = {kel.statement_digest(s): s["bundle_id"] for s in statements}
    if tl:
        window = [e for e in log_entries[start_size:end_size] if isinstance(e, dict) and e.get("type") == "statement"]
        logged = {e["sha256"] for e in window}
        for i, e in enumerate(log_entries[start_size:end_size], start_size):
            if isinstance(e, dict) and e.get("type") == "statement" and e["sha256"] not in digests:
                c.fail(f"sequence gap: log entry #{i} (bundle {e.get('bundle_id', '?')}) is not in the pack "
                       f"(deleted or withheld)")
        for d, bid in sorted(digests.items(), key=lambda x: x[1]):
            if d not in logged:
                c.fail(f"bundle {bid} is in the pack but not in the log window")
        c.note(f"log window entries: {len(window)}; bundles in pack: {len(digests)}")
    else:
        c.warn("completeness rests on hash-link continuity only (no transparency log)")
    kinds: dict = {}
    for r, _, _ in records.values():
        kinds[r.get("kind", "control_check")] = kinds.get(r.get("kind", "control_check"), 0) + 1
    c.note("records by kind: " + (", ".join(f"{k}={v}" for k, v in sorted(kinds.items())) or "none"))

    # VP-07 time coverage
    c = check("VP-07", "time-coverage", f"Compare record and bundle times with the period; list gaps longer than "
              f"{max_gap_hours:g} hours between consecutive bundles of a stream.")
    times = sorted(r.get("ran_at", "") for r, _, _ in records.values())
    issued = sorted(s["issued_at"] for s in statements)
    if times:
        c.note(f"records ran from {times[0]} to {times[-1]}; period {pstart} to {pend}")
        out = [rid for rid, (r, _, _) in records.items() if not (pstart <= r.get("ran_at", "")[:19] + "Z" <= pend)]
        if out:
            c.warn(f"{len(out)} records ran outside the period, e.g. {sorted(out)[:3]}")
    else:
        c.warn("no records in the pack")
    if issued:
        if issued[0] > pstart:
            c.note(f"first bundle issued {issued[0]}, after period start")
        if issued[-1] < pend:
            c.note(f"last bundle issued {issued[-1]}, before period end")
    by_stream: dict = {}
    for s in statements:
        by_stream.setdefault(kel._stream(s), []).append(kel.parse_ts(s["issued_at"]))
    for s, ts_ in sorted(by_stream.items()):
        ts_.sort()
        for a, b in zip(ts_, ts_[1:]):
            if (b - a).total_seconds() > max_gap_hours * 3600:
                c.warn(f"stream {s}: no bundle between {kel.ts(a)} and {kel.ts(b)}")

    # VP-08 producer-supplied material (shown, not re-performed)
    c = check("VP-08", "producer-assertions", "Read the producer's indicative control mapping and custody log; "
              "check their format. Their content is the producer's assertion and is not re-performed here.")
    try:
        ctl = _json(pack, "controls/controls.json")
        rows = ctl.get("rows", [])
        c.note(f"{len(rows)} indicative mapping rows (" + ", ".join(sorted({r['status'] for r in rows})) + ")")
    except (PackError, AttributeError, KeyError) as exc:
        c.warn(f"controls/controls.json: {exc}")
    try:
        cust = _json(pack, "custody/custody.json")
        if cust.get("format") != CUSTODY_FORMAT:
            c.fail("custody/custody.json is not a tallyward-custody document")
        else:
            ents = cust.get("entries", [])
            ext = sum(1 for e in ents if e.get("source") != "auditpack-build")
            c.note(f"custody entries: {len(ents)} ({ext} imported from other systems)")
    except (PackError, AttributeError) as exc:
        c.fail(f"custody log: {exc}")

    # VP-09 sampling
    sample_rows = []
    c = check("VP-09", "sample", "Select a sample from the recomputed record population with the auditor's seed "
              "(HMAC-SHA256 ordering) and test each item's attributes.")
    population = sorted(records)
    size = 0
    if seed is None:
        c.result = INFO
        c.note("no --seed given: no sample selected")
    else:
        size = min(sample_override, len(population)) if sample_override is not None else sample_size(len(population))
        inc_fail = {d.split()[1].rstrip(":") for ch in checks if ch.id == "VP-05" for d in ch.details
                    if d.startswith("bundle ")}
        for rid in select_sample(population, seed, size):
            r, bid, ok = records[rid]
            idx = next((x for x in index if x.get("record_id") == rid), None) if isinstance(index, list) else None
            attrs = {
                "signature_valid": ok,
                "matches_index": idx is not None and idx.get("sha256") == record_sha256(r),
                "logged": bool(tl) and bid not in inc_fail,
                "in_period": pstart <= r.get("ran_at", "")[:19] + "Z" <= pend,
            }
            exc_ = [k for k, v in attrs.items() if not v]
            if exc_:
                c.fail(f"sample item {rid}: exception(s) {', '.join(exc_)}")
            sample_rows.append({"record_id": rid, "bundle_id": bid, "kind": r.get("kind", "control_check"),
                                "ran_at": r.get("ran_at", ""),
                                "actor": (r.get("actor") or {}).get("id", "") if isinstance(r.get("actor"), dict) else "",
                                "action": r.get("action", r.get("control_id", "")),
                                "decision": r.get("decision", r.get("result", "")),
                                **{k: "yes" if v else "NO" for k, v in attrs.items()}})
        c.note(f"population {len(population)}, sample size {size} "
               f"({'auditor-set' if sample_override is not None else 'illustrative table'}), "
               f"seed sha256 {hashlib.sha256(seed.encode()).hexdigest()[:16]}")

    ok = all(ch.result != FAIL for ch in checks)
    return {
        "format": "tallyward-auditpack-verification", "format_version": 1,
        "verifier": {"name": "tallyward auditpack verify", "version": VERIFIER_VERSION,
                     "sha256": _file_sha(os.path.abspath(__file__)), "kel_library": kel.KEL_LIB_VERSION,
                     "kel_library_sha256": _file_sha(os.path.abspath(kel.__file__))},
        "pack": {"pack_id": manifest.get("pack_id"), "producer": manifest.get("producer"), "period": period,
                 "built_at": manifest.get("built_at"), "manifest_sha256": hashlib.sha256(mraw).hexdigest()},
        "seed_supplied": seed is not None, "seed": seed,
        "sample_table": [[u, n] for u, n in SAMPLE_TABLE],
        "population": len(population), "sample_size": size, "sample": sample_rows,
        "checks": [ch.to_dict() for ch in checks],
        "all_checks_passed": ok,
    }


# ------------------------------------------------------------------ workpaper
LIMITS = [
    "Signatures show that the holder of the producer's private keys signed the content. They do not show that "
    "the underlying events happened as recorded, or that every event was recorded.",
    "The transparency log is run by the producer. It shows that nothing logged between the two tree heads was "
    "removed or rewritten; it cannot show events that were never logged.",
    "Key trust is only as strong as the channel through which the auditor obtained the public keys.",
    "The control mapping in the pack is the producer's indicative mapping. This verifier does not assess it.",
    "This working paper records procedures performed and their results. It is not an opinion, an attestation "
    "or an assessment of any law or framework, and its issuer is the auditor, not the tool vendor.",
]


def _rows_md(rows: list, cols: list) -> str:
    def esc(v):
        return str(v).replace("|", "\\|").replace("\n", " ")
    out = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    out += ["| " + " | ".join(esc(r.get(k, "")) for k in cols) + " |" for r in rows]
    return "\n".join(out)


def workpaper_md(res: dict) -> str:
    p, v = res["pack"], res["verifier"]
    L = ["# Audit working paper: AI agent evidence pack", "",
         "Prepared by: ______________________  Reviewed by: ______________________  Date: __________", "",
         "## Object of the procedures", "",
         f"- Pack id: `{p['pack_id']}`", f"- Pack producer (manifest signer): `{p['producer']}`",
         f"- Period: {p['period'].get('start')} to {p['period'].get('end')}",
         f"- Pack built at (producer's statement): {p['built_at']}",
         f"- MANIFEST.json SHA-256: `{p['manifest_sha256']}`", "",
         "## Tool used", "",
         f"- {v['name']} {v['version']}, file SHA-256 `{v['sha256']}`",
         f"- KEL library {v['kel_library']}, file SHA-256 `{v['kel_library_sha256']}`",
         "- Ran offline; no network access and no AI.", "",
         "## Procedures performed and results", "",
         _rows_md([{"Ref": c["id"], "Procedure": c["procedure"], "Result": c["result"]} for c in res["checks"]],
                  ["Ref", "Procedure", "Result"]), ""]
    for c in res["checks"]:
        L += [f"### {c['id']} {c['name']}: {c['result']}", ""] + [f"- {d}" for d in c["details"]] + [""]
    L += ["## Sample", ""]
    if res["seed_supplied"]:
        L += [f"Seed chosen by the auditor: `{res['seed']}`. Population {res['population']}, sample size "
              f"{res['sample_size']}. Selection: order by HMAC-SHA256(seed, record_id), take the first n. "
              "Re-run with the same seed to reproduce.", "",
              "Illustrative size table (population up to -> sample): "
              + ", ".join(f"{u if u else 'more'} -> {n}" for u, n in res["sample_table"])
              + ". The auditor sets the size with --sample-size.", "",
              _rows_md(res["sample"], ["record_id", "bundle_id", "ran_at", "actor", "action", "decision",
                                       "signature_valid", "matches_index", "logged", "in_period"]), ""]
    else:
        L += ["No seed supplied; no sample selected.", ""]
    fails = [c for c in res["checks"] if c["result"] == FAIL]
    L += ["## Exceptions", ""] + ([f"- {c['id']}: {d}" for c in fails for d in c["details"]] or ["- None noted."])
    L += ["", "## What these procedures do not establish", ""] + [f"- {x}" for x in LIMITS]
    L += ["", "## Auditor's notes", "", "_(conclusions are the auditor's own)_", ""]
    return "\n".join(L)


CSS = ("body{font:14px/1.5 system-ui,sans-serif;max-width:1100px;margin:2em auto;padding:0 1em;color:#1b1f24}"
       "h1{font-size:22px}h2{font-size:18px;border-bottom:1px solid #d0d7de;padding-bottom:4px;margin-top:28px}"
       "h3{font-size:15px}table{border-collapse:collapse;width:100%;margin:8px 0}"
       "td,th{border:1px solid #d0d7de;padding:4px 6px;text-align:left;vertical-align:top;font-size:13px}"
       "th{background:#f3f4f6}code{font:12px ui-monospace,monospace;word-break:break-all}"
       ".PASS{color:#116329;font-weight:600}.FAIL{color:#a40e26;font-weight:600}.WARN{color:#7d4e00;"
       "font-weight:600}.INFO{color:#444}.box{border:1px solid #d0d7de;padding:8px 12px;background:#fafbfc}")


def workpaper_html(res: dict) -> str:
    e = html.escape
    p, v = res["pack"], res["verifier"]

    def table(rows, cols, cls_col=None):
        h = "<table><tr>" + "".join(f"<th>{e(c)}</th>" for c in cols) + "</tr>"
        for r in rows:
            h += "<tr>" + "".join(
                f"<td class=\"{e(str(r.get(c, '')))}\">{e(str(r.get(c, '')))}</td>" if c == cls_col
                else f"<td>{e(str(r.get(c, '')))}</td>" for c in cols) + "</tr>"
        return h + "</table>"

    b = [f"<h1>Audit working paper: AI agent evidence pack</h1>",
         "<p class=box>Prepared by: ________________ &nbsp; Reviewed by: ________________ &nbsp; Date: ________</p>",
         "<h2>Object of the procedures</h2><ul>",
         f"<li>Pack id: <code>{e(str(p['pack_id']))}</code></li>",
         f"<li>Pack producer: <code>{e(str(p['producer']))}</code></li>",
         f"<li>Period: {e(str(p['period'].get('start')))} to {e(str(p['period'].get('end')))}</li>",
         f"<li>MANIFEST.json SHA-256: <code>{e(p['manifest_sha256'])}</code></li></ul>",
         "<h2>Tool used</h2><ul>",
         f"<li>{e(v['name'])} {e(v['version'])}, SHA-256 <code>{e(v['sha256'])}</code></li>",
         f"<li>KEL library {e(v['kel_library'])}, SHA-256 <code>{e(v['kel_library_sha256'])}</code></li>",
         "<li>Ran offline; no network access and no AI.</li></ul>",
         "<h2>Procedures performed and results</h2>",
         table([{"Ref": c["id"], "Procedure": c["procedure"], "Result": c["result"]} for c in res["checks"]],
               ["Ref", "Procedure", "Result"], "Result")]
    for c in res["checks"]:
        b.append(f"<h3>{e(c['id'])} {e(c['name'])}: <span class=\"{e(c['result'])}\">{e(c['result'])}</span></h3>")
        b.append("<ul>" + "".join(f"<li>{e(d)}</li>" for d in c["details"]) + "</ul>")
    b.append("<h2>Sample</h2>")
    if res["seed_supplied"]:
        b.append(f"<p>Seed chosen by the auditor: <code>{e(str(res['seed']))}</code>. Population "
                 f"{res['population']}, sample size {res['sample_size']}. Selection: order by HMAC-SHA256(seed, "
                 "record_id), take the first n.</p>")
        b.append(table(res["sample"], ["record_id", "bundle_id", "ran_at", "actor", "action", "decision",
                                       "signature_valid", "matches_index", "logged", "in_period"]))
    else:
        b.append("<p>No seed supplied; no sample selected.</p>")
    fails = [(c["id"], d) for c in res["checks"] if c["result"] == FAIL for d in c["details"]]
    b.append("<h2>Exceptions</h2><ul>" + ("".join(f"<li>{e(i)}: {e(d)}</li>" for i, d in fails)
                                          or "<li>None noted.</li>") + "</ul>")
    b.append("<h2>What these procedures do not establish</h2><ul>" + "".join(f"<li>{e(x)}</li>" for x in LIMITS)
             + "</ul><h2>Auditor's notes</h2><p class=box><em>(conclusions are the auditor's own)</em></p>")
    return ("<!doctype html><html lang=en><head><meta charset=utf-8><title>Audit working paper</title>"
            f"<style>{CSS}</style></head><body>" + "".join(b) + "</body></html>\n")


def sample_csv(res: dict) -> str:
    cols = ["record_id", "bundle_id", "kind", "ran_at", "actor", "action", "decision", "signature_valid",
            "matches_index", "logged", "in_period"]
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, lineterminator="\n", extrasaction="ignore")
    w.writeheader()
    for r in res["sample"]:
        w.writerow(r)
    return buf.getvalue()


def write_workpaper(res: dict, out: str) -> list:
    os.makedirs(out, exist_ok=True)
    files = {"WORKPAPER.md": workpaper_md(res), "WORKPAPER.html": workpaper_html(res),
             "results.json": json.dumps(res, indent=2, sort_keys=True) + "\n", "SAMPLE.csv": sample_csv(res)}
    for n, t in files.items():
        with open(os.path.join(out, n), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(t)
    return sorted(files)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="auditpack verify", description="Verify a Tallyward audit pack offline and "
                                 "write the auditor's working paper.")
    ap.add_argument("pack")
    ap.add_argument("--trust", help="kel-trust or kel-public-keys file obtained outside the pack (recommended)")
    ap.add_argument("--seed", help="auditor-chosen sampling seed")
    ap.add_argument("--sample-size", type=int, help="sample size set by the auditor (overrides the table)")
    ap.add_argument("--known-sth", help="a signed tree head the auditor kept earlier; the pack must extend it")
    ap.add_argument("--max-gap-hours", type=float, default=48.0)
    ap.add_argument("--out", help="folder for WORKPAPER.md, WORKPAPER.html, SAMPLE.csv, results.json")
    a = ap.parse_args(argv)
    try:
        res = verify_pack(a.pack, trust_path=a.trust, seed=a.seed, sample_override=a.sample_size,
                          known_sth_path=a.known_sth, max_gap_hours=a.max_gap_hours)
    except (PackError, kel.KELError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for c in res["checks"]:
        print(f"{c['result']:4}  {c['id']} {c['name']}")
        for d in c["details"]:
            if c["result"] in (FAIL, WARN):
                print(f"        {d}")
    if a.out:
        write_workpaper(res, a.out)
        print(f"wrote workpaper to {a.out}")
    print("all checks passed" if res["all_checks_passed"] else "one or more checks FAILED")
    return 0 if res["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
