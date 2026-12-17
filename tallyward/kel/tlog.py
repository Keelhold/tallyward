# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
"""KEL transparency log v0: an append-only Merkle log of KEL statement digests.

Why: a producer that holds its own signing key can back-date `issued_at`, or
quietly drop a bundle and re-sign a different history. Appending each
bundle's statement digest to a log, and handing out signed tree heads (STHs),
makes that visible: an auditor who kept an older STH can demand a consistency
proof, and a bundle shown later must come with an inclusion proof that ties
it to a signed tree head.

Hashing and proofs follow RFC 6962 section 2.1 (the Certificate Transparency
Merkle tree): leaf hash = SHA-256(0x00 || leaf), node hash =
SHA-256(0x01 || left || right). Proofs are checked with the algorithms of
RFC 9162 sections 2.1.3.2 (inclusion) and 2.1.4.2 (consistency). Everything
verifies offline; the tree head is signed with the KEL hybrid blob signature
(Ed25519 AND ML-DSA-65), so a verifier needs only the producer's public keys.

This is a local, single-writer log (v0). It is not a public witness network:
whoever runs the log can still refuse to log, so publish STHs somewhere the
auditor can see (a trust page, an email to the auditor, a git tag message).

Spec: TLOG.md next to this file.

    python -m tallyward.kel.tlog append  --log LOG --keys KEYS --producer P bundle.kel.json ...
    python -m tallyward.kel.tlog prove   --log LOG bundle.kel.json --out inclusion.json
    python -m tallyward.kel.tlog consistency --log LOG --from 3 --out consistency.json
    python -m tallyward.kel.tlog verify  --trust trust.json --producer P --proof inclusion.json bundle.kel.json
    python -m tallyward.kel.tlog verify-consistency --trust trust.json --producer P consistency.json
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from typing import Any

from . import core as kel

TLOG_VERSION = "0"
LEAF_FORMAT = "kel-tlog-leaf"
STH_FORMAT = "kel-tlog-sth"
INCLUSION_FORMAT = "kel-tlog-inclusion"
CONSISTENCY_FORMAT = "kel-tlog-consistency"
ENTRY_TYPES = ("statement", "file")
ENTRIES_FILE = "entries.jsonl"
STH_FILE = "sth.json"
STH_DIR = "sth"
MAX_PROOF_LEN = 64          # enough for 2**63 leaves
MAX_ENTRIES = 10_000_000
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_LOG_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


class TLogError(ValueError):
    """A log, proof or tree head that is malformed, inconsistent or tampered."""


# ------------------------------------------------------------------ RFC 6962 hashing
def leaf_hash(leaf: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + leaf).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    """Largest power of two strictly smaller than n (n >= 2)."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def root_from_leaf_hashes(hashes: list[bytes]) -> bytes:
    """MTH(D[n]) of RFC 6962 2.1, from already-hashed leaves."""
    n = len(hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashes[0]
    k = _split(n)
    return node_hash(root_from_leaf_hashes(hashes[:k]), root_from_leaf_hashes(hashes[k:]))


def inclusion_path(index: int, hashes: list[bytes]) -> list[bytes]:
    """PATH(m, D[n]) of RFC 6962 2.1.1."""
    n = len(hashes)
    if not 0 <= index < n:
        raise TLogError(f"leaf index {index} is outside a tree of size {n}")
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return inclusion_path(index, hashes[:k]) + [root_from_leaf_hashes(hashes[k:])]
    return inclusion_path(index - k, hashes[k:]) + [root_from_leaf_hashes(hashes[:k])]


def _subproof(m: int, hashes: list[bytes], complete: bool) -> list[bytes]:
    n = len(hashes)
    if m == n:
        return [] if complete else [root_from_leaf_hashes(hashes)]
    k = _split(n)
    if m <= k:
        return _subproof(m, hashes[:k], complete) + [root_from_leaf_hashes(hashes[k:])]
    return _subproof(m - k, hashes[k:], False) + [root_from_leaf_hashes(hashes[:k])]


def consistency_path(old_size: int, hashes: list[bytes]) -> list[bytes]:
    """PROOF(m, D[n]) of RFC 6962 2.1.2. Empty when old_size is 0 or equals the tree size."""
    n = len(hashes)
    if not 0 <= old_size <= n:
        raise TLogError(f"old size {old_size} is outside 0..{n}")
    if old_size in (0, n):
        return []
    return _subproof(old_size, hashes, True)


def verify_inclusion(lhash: bytes, index: int, size: int, path: list[bytes], root: bytes) -> bool:
    """RFC 9162 2.1.3.2."""
    if not (isinstance(index, int) and isinstance(size, int)) or index < 0 or index >= size:
        return False
    if len(path) > MAX_PROOF_LEN:
        return False
    fn, sn, r = index, size - 1, lhash
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(size1: int, size2: int, root1: bytes, root2: bytes, path: list[bytes]) -> bool:
    """RFC 9162 2.1.4.2. A tree of size 0 is consistent with any later tree."""
    if not (isinstance(size1, int) and isinstance(size2, int)) or size1 < 0 or size2 < size1:
        return False
    if len(path) > MAX_PROOF_LEN:
        return False
    if size1 == 0:
        return not path
    if size1 == size2:
        return not path and root1 == root2
    if not path:
        return False
    path = list(path)
    if size1 & (size1 - 1) == 0:  # exact power of two
        path.insert(0, root1)
    fn, sn = size1 - 1, size2 - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == root1 and sr == root2


# ------------------------------------------------------------------ entries
def make_entry(sha256: str, *, type_: str = "statement", bundle_id: str | None = None,
               added_at: str | None = None) -> dict:
    if not isinstance(sha256, str) or not _HEX64.fullmatch(sha256):
        raise TLogError("entry sha256 must be 64 lowercase hex characters")
    if type_ not in ENTRY_TYPES:
        raise TLogError(f"entry type must be one of {ENTRY_TYPES}")
    e = {"format": LEAF_FORMAT, "type": type_, "sha256": sha256, "added_at": added_at or kel.ts()}
    if bundle_id is not None:
        e["bundle_id"] = bundle_id
    return e


def _check_entry(e: Any) -> dict:
    if not isinstance(e, dict) or e.get("format") != LEAF_FORMAT:
        raise TLogError("not a kel-tlog-leaf entry")
    extra = set(e) - {"format", "type", "sha256", "added_at", "bundle_id"}
    if extra:
        raise TLogError(f"entry has unknown field(s) {sorted(extra)}")
    if e.get("type") not in ENTRY_TYPES or not isinstance(e.get("sha256"), str) or not _HEX64.fullmatch(e["sha256"]):
        raise TLogError("entry needs a type and a 64-hex sha256")
    kel.parse_ts(e.get("added_at"))
    if "bundle_id" in e and (not isinstance(e["bundle_id"], str) or not kel._BUNDLE_ID.fullmatch(e["bundle_id"])):
        raise TLogError("entry bundle_id is malformed")
    return e


def entry_leaf_hash(entry: dict) -> bytes:
    """The leaf is the canonical JSON of the entry, so its type, digest and time are all covered."""
    return leaf_hash(kel.canonical_json(_check_entry(entry)))


def bundle_entry(raw: bytes, added_at: str | None = None) -> dict:
    """Entry for a KEL bundle: its statement digest (what the signatures cover)."""
    try:
        doc = kel.strict_loads(raw)
    except (ValueError, RecursionError) as exc:
        raise TLogError(f"not valid KEL JSON: {str(exc)[:120]}") from exc
    if not isinstance(doc, dict) or doc.get("kel") != kel.KEL_MAGIC:
        raise TLogError("not a Keelhold Evidence Link bundle")
    st = doc.get("statement")
    problems = kel.validate_statement(st)
    if problems:
        raise TLogError("bundle is not valid KEL: " + "; ".join(problems[:3]))
    return make_entry(kel.statement_digest(st), bundle_id=st["bundle_id"], added_at=added_at)


# ------------------------------------------------------------------ signed tree heads
def _sth_name(log_id: str, size: int) -> str:
    return f"{STH_FORMAT}/{log_id}/{size}"


def sign_tree_head(log_id: str, size: int, root: bytes, signers: list, producer: str,
                   timestamp: str | None = None) -> dict:
    if not _LOG_ID.fullmatch(log_id):
        raise TLogError("log_id must be lowercase letters, digits, '.', '_' or '-' (max 64)")
    body = {"format": STH_FORMAT, "tlog_version": TLOG_VERSION, "log_id": log_id, "tree_size": size,
            "root_hash": root.hex(), "timestamp": timestamp or kel.ts()}
    return {"sth": body, "signature": kel.sign_blob(kel.canonical_json(body), signers, producer,
                                                     _sth_name(log_id, size))}


def _sig_shape_ok(sig: Any) -> bool:
    """Strict shape of a kel-blob-signature before it reaches kel.verify_blob. KEL library 0.2.1 and later check
    the same shape itself; this stays as defence in depth for vendored 0.2.0 copies."""
    if not isinstance(sig, dict) or set(sig) != {"format", "format_version", "kel_version", "producer", "name",
                                                 "sha256", "signatures"}:
        return False
    if sig["format"] != kel.BLOB_SIG_FORMAT or sig["format_version"] != 1 or isinstance(sig["format_version"], bool):
        return False
    sigs = sig["signatures"]
    return (isinstance(sigs, list) and 1 <= len(sigs) <= 4
            and all(isinstance(x, dict) and set(x) == {"alg", "kid", "sig"}
                    and all(isinstance(x[k], str) for k in x) for x in sigs))


def verify_tree_head(doc: Any, trust: kel.TrustStore, producer: str) -> tuple[dict | None, list[str]]:
    """Check an STH document's shape and its hybrid signature. Returns (sth body, problems)."""
    if not isinstance(doc, dict) or set(doc) != {"sth", "signature"}:
        return None, ["not a signed tree head ({sth, signature})"]
    b = doc["sth"]
    if (not isinstance(b, dict) or b.get("format") != STH_FORMAT or b.get("tlog_version") != TLOG_VERSION
            or set(b) != {"format", "tlog_version", "log_id", "tree_size", "root_hash", "timestamp"}):
        return None, ["malformed tree head"]
    if (not isinstance(b["log_id"], str) or not _LOG_ID.fullmatch(b["log_id"]) or not isinstance(b["tree_size"], int)
            or isinstance(b["tree_size"], bool) or not 0 <= b["tree_size"] <= MAX_ENTRIES
            or not isinstance(b["root_hash"], str) or not _HEX64.fullmatch(b["root_hash"])):
        return None, ["malformed tree head"]
    try:
        kel.parse_ts(b["timestamp"])
    except kel.KELError as exc:
        return None, [str(exc)]
    sig = doc["signature"]
    if not _sig_shape_ok(sig):
        return None, ["malformed tree head signature"]
    if sig.get("name") != _sth_name(b["log_id"], b["tree_size"]):
        return None, ["tree head signature is for a different log or size"]
    problems = kel.verify_blob(kel.canonical_json(b), sig, trust, producer, at=b["timestamp"])
    return (b if not problems else None), problems


# ------------------------------------------------------------------ the log on disk
class TLog:
    """A directory holding `entries.jsonl` (one entry per line, never rewritten),
    `sth.json` (latest signed tree head) and `sth/<size>.json` (every head issued)."""

    def __init__(self, path: str, log_id: str | None = None):
        self.path = path
        self.log_id = log_id or os.path.basename(os.path.abspath(path)).lower() or "kel-tlog"
        if not _LOG_ID.fullmatch(self.log_id):
            self.log_id = "kel-tlog"
        self.entries: list[dict] = []
        self.hashes: list[bytes] = []
        self._load()

    def _load(self) -> None:
        p = os.path.join(self.path, ENTRIES_FILE)
        if not os.path.exists(p):
            return
        with open(p, "rb") as fh:
            for n, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    e = _check_entry(kel.strict_loads(line))
                except (ValueError, RecursionError) as exc:
                    raise TLogError(f"{p}:{n}: bad entry ({str(exc)[:80]})") from exc
                self.entries.append(e)
                self.hashes.append(entry_leaf_hash(e))
        latest = self.latest_sth()
        if latest is not None:
            b = latest["sth"]
            if b["tree_size"] > len(self.hashes):
                raise TLogError(f"log was truncated: signed head says {b['tree_size']} entries, file has "
                                f"{len(self.hashes)}")
            if root_from_leaf_hashes(self.hashes[:b["tree_size"]]).hex() != b["root_hash"]:
                raise TLogError("log entries do not match the latest signed tree head (rewritten history)")
            self.log_id = b["log_id"]

    @property
    def size(self) -> int:
        return len(self.hashes)

    def root(self, size: int | None = None) -> bytes:
        return root_from_leaf_hashes(self.hashes[: self.size if size is None else size])

    def latest_sth(self) -> dict | None:
        p = os.path.join(self.path, STH_FILE)
        if not os.path.exists(p):
            return None
        with open(p, "rb") as fh:
            return kel.strict_loads(fh.read(1024 * 1024))

    def sth_at(self, size: int) -> dict | None:
        p = os.path.join(self.path, STH_DIR, f"{int(size)}.json")
        if not os.path.exists(p):
            return None
        with open(p, "rb") as fh:
            return kel.strict_loads(fh.read(1024 * 1024))

    def index_of(self, sha256: str) -> int | None:
        for i, e in enumerate(self.entries):
            if e["sha256"] == sha256:
                return i
        return None

    def append(self, entries: list[dict], signers: list, producer: str, timestamp: str | None = None) -> dict:
        """Append entries (a digest already in the log is skipped) and sign a new tree head."""
        os.makedirs(os.path.join(self.path, STH_DIR), exist_ok=True)
        known = {e["sha256"] for e in self.entries}
        new = []
        for e in entries:
            _check_entry(e)
            if e["sha256"] not in known:
                known.add(e["sha256"])
                new.append(e)
        if self.size + len(new) > MAX_ENTRIES:
            raise TLogError("log is full")
        if new:
            with open(os.path.join(self.path, ENTRIES_FILE), "ab") as fh:
                for e in new:
                    fh.write(kel.canonical_json(e) + b"\n")
                fh.flush()
                os.fsync(fh.fileno())
            for e in new:
                self.entries.append(e)
                self.hashes.append(entry_leaf_hash(e))
        prev = self.latest_sth()
        ts = timestamp or kel.ts()
        if prev is not None and ts < prev["sth"]["timestamp"]:
            raise TLogError("tree head timestamps must not go backwards")
        sth = sign_tree_head(self.log_id, self.size, self.root(), signers, producer, ts)
        data = kel.dumps(sth)
        for p in (os.path.join(self.path, STH_DIR, f"{self.size}.json"), os.path.join(self.path, STH_FILE)):
            tmp = p + ".tmp"
            with open(tmp, "wb") as fh:
                fh.write(data)
            os.replace(tmp, p)
        return sth

    def inclusion_proof(self, sha256: str, sth: dict | None = None) -> dict:
        sth = sth or self.latest_sth()
        if sth is None:
            raise TLogError("log has no signed tree head yet")
        size = sth["sth"]["tree_size"]
        i = self.index_of(sha256)
        if i is None or i >= size:
            raise TLogError("entry is not in the log at that tree size")
        return {"format": INCLUSION_FORMAT, "tlog_version": TLOG_VERSION, "leaf_index": i,
                "entry": self.entries[i], "audit_path": [h.hex() for h in inclusion_path(i, self.hashes[:size])],
                "sth": sth}

    def consistency_proof(self, old_size: int, new_sth: dict | None = None) -> dict:
        new_sth = new_sth or self.latest_sth()
        if new_sth is None:
            raise TLogError("log has no signed tree head yet")
        old = self.sth_at(old_size)
        if old is None:
            raise TLogError(f"no signed tree head was issued at size {old_size}")
        n = new_sth["sth"]["tree_size"]
        return {"format": CONSISTENCY_FORMAT, "tlog_version": TLOG_VERSION, "old_sth": old, "new_sth": new_sth,
                "path": [h.hex() for h in consistency_path(old_size, self.hashes[:n])]}


# ------------------------------------------------------------------ offline verification
def _hexes(v: Any) -> list[bytes] | None:
    if not isinstance(v, list) or len(v) > MAX_PROOF_LEN:
        return None
    if not all(isinstance(x, str) and _HEX64.fullmatch(x) for x in v):
        return None
    return [bytes.fromhex(x) for x in v]


def verify_inclusion_proof(proof: Any, trust: kel.TrustStore, producer: str, *, bundle_raw: bytes | None = None,
                           sha256: str | None = None) -> list[str]:
    """Check that a bundle (or digest) is in the log under a signed tree head. Empty list = verified."""
    if not isinstance(proof, dict) or proof.get("format") != INCLUSION_FORMAT or proof.get("tlog_version") != TLOG_VERSION:
        return ["not a kel-tlog-inclusion proof"]
    sth, problems = verify_tree_head(proof.get("sth"), trust, producer)
    if problems:
        return [f"tree head: {p}" for p in problems]
    try:
        entry = _check_entry(proof.get("entry"))
        lh = entry_leaf_hash(entry)
    except (ValueError, kel.KELError) as exc:
        return [f"entry: {exc}"]
    if bundle_raw is not None:
        try:
            want = bundle_entry(bundle_raw)["sha256"]
        except TLogError as exc:
            return [str(exc)]
    else:
        want = sha256
    if want is not None and entry["sha256"] != want:
        return ["the proof is for a different bundle (statement digest differs)"]
    path = _hexes(proof.get("audit_path"))
    idx = proof.get("leaf_index")
    if path is None or not isinstance(idx, int) or isinstance(idx, bool):
        return ["malformed audit path or leaf index"]
    if not verify_inclusion(lh, idx, sth["tree_size"], path, bytes.fromhex(sth["root_hash"])):
        return ["inclusion proof does not lead to the signed root"]
    return []


def verify_consistency_proof(proof: Any, trust: kel.TrustStore, producer: str,
                             known_sth: dict | None = None) -> list[str]:
    """Check that the newer signed tree head extends the older one (nothing removed or rewritten).
    Pass `known_sth` (a head you kept earlier) to require that the proof starts from it."""
    if not isinstance(proof, dict) or proof.get("format") != CONSISTENCY_FORMAT or proof.get("tlog_version") != TLOG_VERSION:
        return ["not a kel-tlog-consistency proof"]
    old, p1 = verify_tree_head(proof.get("old_sth"), trust, producer)
    new, p2 = verify_tree_head(proof.get("new_sth"), trust, producer)
    if p1 or p2:
        return [f"old tree head: {p}" for p in p1] + [f"new tree head: {p}" for p in p2]
    if known_sth is not None and (not isinstance(known_sth, dict) or known_sth.get("sth") != old):
        return ["the proof does not start from the tree head you kept"]
    if old["log_id"] != new["log_id"]:
        return ["tree heads are from different logs"]
    if new["tree_size"] < old["tree_size"]:
        return ["newer tree head is smaller (the log shrank)"]
    if new["timestamp"] < old["timestamp"]:
        return ["newer tree head has an older timestamp"]
    path = _hexes(proof.get("path"))
    if path is None:
        return ["malformed consistency path"]
    if not verify_consistency(old["tree_size"], new["tree_size"], bytes.fromhex(old["root_hash"]),
                              bytes.fromhex(new["root_hash"]), path):
        return ["consistency proof fails: the log was rewritten or forked between the two tree heads"]
    return []


# ------------------------------------------------------------------ CLI
def _load_json(path: str) -> Any:
    with open(path, "rb") as fh:
        return kel.strict_loads(fh.read(kel.MAX_BUNDLE_BYTES))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="kel-tlog", description="KEL transparency log v0 (append-only, offline proofs).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a1 = sub.add_parser("append", help="append bundles' statement digests and sign a new tree head")
    a1.add_argument("bundles", nargs="+")
    a1.add_argument("--log", required=True)
    a1.add_argument("--keys", required=True)
    a1.add_argument("--producer", required=True)
    a1.add_argument("--log-id")
    a2 = sub.add_parser("prove", help="write an inclusion proof for a bundle")
    a2.add_argument("bundle")
    a2.add_argument("--log", required=True)
    a2.add_argument("--out", required=True)
    a3 = sub.add_parser("consistency", help="write a consistency proof from an earlier tree size to the latest")
    a3.add_argument("--log", required=True)
    a3.add_argument("--from", dest="old", type=int, required=True)
    a3.add_argument("--out", required=True)
    a4 = sub.add_parser("verify", help="verify an inclusion proof offline")
    a4.add_argument("bundle")
    a4.add_argument("--proof", required=True)
    a4.add_argument("--trust", required=True)
    a4.add_argument("--producer", required=True)
    a5 = sub.add_parser("verify-consistency", help="verify a consistency proof offline")
    a5.add_argument("proof")
    a5.add_argument("--trust", required=True)
    a5.add_argument("--producer", required=True)
    a5.add_argument("--known-sth", help="a tree head you kept earlier; the proof must start from it")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "append":
            log = TLog(a.log, a.log_id)
            entries = [bundle_entry(kel.read_bundle(p)) for p in a.bundles]
            sth = log.append(entries, kel.load_signers(a.keys), a.producer)
            print(f"tree size {sth['sth']['tree_size']}, root {sth['sth']['root_hash']}")
            return 0
        if a.cmd == "prove":
            log = TLog(a.log)
            proof = log.inclusion_proof(bundle_entry(kel.read_bundle(a.bundle))["sha256"])
            with open(a.out, "wb") as fh:
                fh.write(kel.dumps(proof))
            print(f"leaf {proof['leaf_index']} of {proof['sth']['sth']['tree_size']}; wrote {a.out}")
            return 0
        if a.cmd == "consistency":
            proof = TLog(a.log).consistency_proof(a.old)
            with open(a.out, "wb") as fh:
                fh.write(kel.dumps(proof))
            print(f"{proof['old_sth']['sth']['tree_size']} -> {proof['new_sth']['sth']['tree_size']}; wrote {a.out}")
            return 0
        trust = kel.TrustStore.load(a.trust)
        if a.cmd == "verify":
            problems = verify_inclusion_proof(_load_json(a.proof), trust, a.producer,
                                              bundle_raw=kel.read_bundle(a.bundle))
        else:
            known = _load_json(a.known_sth) if a.known_sth else None
            problems = verify_consistency_proof(_load_json(a.proof), trust, a.producer, known)
    except (OSError, ValueError, RecursionError) as exc:  # TLogError and KELError are ValueErrors
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for p in problems:
        print(f"FAIL {p}")
    if not problems:
        print("OK   proof verifies against a tree head signed with Ed25519 + ML-DSA-65")
    return 1 if problems else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
