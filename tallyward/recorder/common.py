# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Shared pieces of the flight recorder: format constants, the incremental Merkle
root, salted digests and JSON sanitising.

The Merkle tree is the RFC 6962 tree of `tallyward.kel.tlog` (leaf hash
SHA-256(0x00 || leaf), node hash SHA-256(0x01 || left || right)). `CompactRange`
keeps only the roots of the perfect subtrees (at most 64 hashes), so the root of
a log with millions of entries costs O(log n) instead of re-reading the log.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from typing import Any

from ..kel import core as kel
from ..kel import tlog

RECORDER_VERSION = "0.1"
ENTRY_FORMAT = "kel-recorder-entry"
ENTRY_PURPOSE = "recorder-entry"           # signing_message purpose for per-entry Ed25519 signatures
BUNDLE_FORMAT = "kel-flight-bundle"
MANIFEST_SIG_NAME = "kel-flight-manifest/{run_id}"
DIGEST_ALG = "hmac-sha256"
EVIDENCE_CLASSES = ("intercepted", "observed", "reported", "system")
# Any non-human actor, not only AI agents. Each fine-grained type maps onto a KEL 0.2 actor type
# (tool, human, service, agent); the fine-grained type is kept in data.actor_type.
ACTOR_KINDS = {"ai_agent": "agent", "bot": "service", "rpa_bot": "service", "service_account": "service",
               "workload": "service", "api_key": "service", "ci_job": "service", "scheduled_job": "service",
               "integration": "service", "script": "tool", "tool": "tool", "human_delegated": "human",
               "unknown": "service"}
RUN_START = "recorder.run_start"
RUN_END = "recorder.run_end"
RECOVERED = "recorder.recovered"
RECEIPT_KIND = "flight_receipt"
MAX_LINE_BYTES = 1024 * 1024
MAX_CONTENT_CHARS = 16 * 1024
_RUN_ID = re.compile(r"^fr-[0-9a-f]{32}$")


class RecorderError(ValueError):
    """Bad input, a tampered or locked store, or a recorder that cannot record."""


def valid_run_id(v: Any) -> bool:
    return isinstance(v, str) and bool(_RUN_ID.fullmatch(v))


# ------------------------------------------------------------------ Merkle
class CompactRange:
    """Roots of the perfect subtrees covering leaves [0, size), largest first.

    For RFC 6962 the tree hash of n leaves equals folding these roots from the
    right: node(r0, node(r1, ... node(r_{k-2}, r_{k-1}))). Proven equal to
    `tlog.root_from_leaf_hashes` in tests for every size up to 300."""

    __slots__ = ("size", "_nodes")

    def __init__(self) -> None:
        self.size = 0
        self._nodes: list[tuple[int, bytes]] = []   # (height, hash)

    def append(self, lhash: bytes) -> None:
        h, node = 0, lhash
        while self._nodes and self._nodes[-1][0] == h:
            _, left = self._nodes.pop()
            node = tlog.node_hash(left, node)
            h += 1
        self._nodes.append((h, node))
        self.size += 1

    def root(self) -> bytes:
        if not self._nodes:
            return hashlib.sha256(b"").digest()
        acc = self._nodes[-1][1]
        for _, left in reversed(self._nodes[:-1]):
            acc = tlog.node_hash(left, acc)
        return acc


# ------------------------------------------------------------------ digests
def _num(o: float) -> str:
    """ECMAScript-style number text (as RFC 8785 JCS uses) for the common cases."""
    if math.isnan(o) or math.isinf(o):
        return json.dumps(str(o))
    if o == int(o) and abs(o) < 1e21:
        return str(int(o))
    r = repr(o)
    if "e" in r:
        mant, exp = r.split("e")
        sign = "-" if exp.startswith("-") else "+"
        r = f"{mant}e{sign}{int(exp.lstrip('+-'))}"
    return r


def canonical_bytes(o: Any) -> bytes:
    """Canonical JSON for hashing arbitrary tool input and output: sorted keys, no spaces, UTF-8.

    Equals KEL canonical JSON (RFC 8785 for its integer-only subset) when there are no floats.
    Floats use ECMAScript-style text; values JSON cannot hold (bytes, objects) are hashed as
    their `str()`, and NaN/Infinity as strings, so hashing never fails on odd tool output."""
    def enc(x: Any, depth: int = 0) -> str:
        if depth > 64:
            return json.dumps("<nested too deeply>")
        if x is None or isinstance(x, bool):
            return json.dumps(x)
        if isinstance(x, int):
            return str(x)
        if isinstance(x, float):
            return _num(x)
        if isinstance(x, str):
            return json.dumps(x, ensure_ascii=False)
        if isinstance(x, dict):
            items = sorted((str(k), v) for k, v in x.items())
            return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + enc(v, depth + 1) for k, v in items) + "}"
        if isinstance(x, (list, tuple)):
            return "[" + ",".join(enc(v, depth + 1) for v in x) + "]"
        if isinstance(x, (bytes, bytearray)):
            return json.dumps("base64url:" + kel.b64u(bytes(x)))
        return json.dumps(str(x), ensure_ascii=False)
    return enc(o).encode("utf-8")


def salted_digest(salt: bytes, value: Any) -> str:
    """HMAC-SHA256 under the run salt, so low-entropy arguments cannot be found by guessing."""
    return hmac.new(salt, canonical_bytes(value), hashlib.sha256).hexdigest()


def jsonable(o: Any, depth: int = 0, max_str: int = 2000) -> Any:
    """Make a value fit KEL `data` (no floats, string keys, bounded strings)."""
    if depth > 16:
        return "<nested too deeply>"
    if o is None or isinstance(o, (bool, int)) and abs(int(o)) <= 2 ** 53:
        return o
    if isinstance(o, float):
        return _num(o)
    if isinstance(o, str):
        return o[:max_str]
    if isinstance(o, dict):
        return {str(k)[:120].encode("ascii", "replace").decode(): jsonable(v, depth + 1, max_str)
                for k, v in list(o.items())[:100]}
    if isinstance(o, (list, tuple)):
        return [jsonable(v, depth + 1, max_str) for v in list(o)[:100]]
    return str(o)[:max_str]


def content_text(value: Any) -> tuple[str, bool]:
    """Raw content as bounded text (opt-in only). Returns (text, truncated)."""
    raw = canonical_bytes(value).decode("utf-8", "replace")
    return raw[:MAX_CONTENT_CHARS], len(raw) > MAX_CONTENT_CHARS


# ------------------------------------------------------------------ entries
def entry_leaf(line_doc: dict) -> bytes:
    return kel.canonical_json(line_doc)


def entry_leaf_hash(line_doc: dict) -> bytes:
    return tlog.leaf_hash(entry_leaf(line_doc))


def entry_message(body: dict, kid: str) -> bytes:
    return kel.signing_message(kel.canonical_json(body), "Ed25519", kid, ENTRY_PURPOSE)


AIMS_FIELDS = ("agent_id", "delegated_subject", "resource", "action_and_decision", "time_and_correlation",
               "posture", "remediation")


def aims_view(record: dict) -> dict:
    """The seven audit items of draft-ietf-wimse-aims section 11, read from one receipt.
    `None` means the producer did not know the value (it is recorded as unknown, not left out)."""
    d = record.get("data") or {}
    return {
        "agent_id": (record.get("actor") or {}).get("id"),     # the acting identity, AI or not
        "delegated_subject": (record.get("on_behalf_of") or {}).get("id") if record.get("on_behalf_of") else None,
        "resource": f"{record['resource']['kind']}:{record['resource']['id']}" if record.get("resource") else None,
        "action_and_decision": f"{record.get('action')}:{record.get('decision')}",
        "time_and_correlation": f"{record.get('ran_at')}|{record.get('correlation_id')}",
        "posture": d.get("posture"),
        "remediation": d.get("remediation"),
    }
