# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Check a countersignature: the Evidence Office signed for this organisation, this inventory and this report.

The key is the reviewer's own copy of the Office's public key ({"alg": "Ed25519", "x": ...}); the address
written inside the countersignature file is never trusted or fetched.
"""
from __future__ import annotations

import hashlib
import json
import os

from ..kel import core as kel

MAX = 1 << 20   # a countersignature and a key are a few hundred bytes


def _json(path: str, what: str) -> dict:
    if os.path.getsize(path) > MAX:
        raise ValueError(f"{path}: too large to be {what}")
    with open(path, "rb") as fh:
        d = kel.strict_loads(fh.read().decode("utf-8"))
    if not isinstance(d, dict):
        raise ValueError(f"{path}: not {what}")
    return d


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def check(scan_dir: str, report: str, countersignature: str, key: str) -> tuple[dict, list[str]]:
    """Return (the seal, problems). No problems means every line of the seal holds for these files."""
    doc, k = _json(countersignature, "a countersignature"), _json(key, "a public key")
    text, sig = doc.get("seal"), doc.get("signature", doc.get("sig"))
    if not isinstance(text, str) or not isinstance(sig, str):
        raise ValueError(f"{countersignature}: needs 'seal' and 'signature'")
    if k.get("alg") != "Ed25519":
        raise ValueError(f"{key}: needs an Ed25519 key in the form the Office publishes")
    if not kel._verify_raw("Ed25519", kel.unb64u(k.get("x")), text.encode("utf-8"), kel.unb64u(sig)):
        return {}, ["the signature is not by this key: nothing in the countersignature can be relied on"]
    seal = kel.strict_loads(text)
    if not isinstance(seal, dict) or seal.get("v") != 1:
        raise ValueError(f"{countersignature}: a seal this version does not read")
    bom_path = os.path.join(scan_dir, "aibom.json")
    org = _json(bom_path, "an inventory").get("org")
    bad = []
    if seal.get("inventory_sha256") != _sha(bom_path):
        bad.append("the inventory is not the one countersigned")
    if seal.get("report_sha256") != _sha(report):
        bad.append("the report is not the one countersigned")
    if not isinstance(org, str) or " ".join(org.split()) != seal.get("issued_to"):
        bad.append(f"issued to {seal.get('issued_to')!r}, but the inventory names {org!r}")
    return seal, bad
