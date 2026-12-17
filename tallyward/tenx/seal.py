# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Check a countersignature: the Evidence Office signed for this organisation, this inventory and this report.

The key is the reviewer's own copy of the Office's public key ({"alg": "Ed25519", "x": ...}); the address
written inside the countersignature file is never trusted or fetched.
"""
from __future__ import annotations

import hashlib
import os
import re

from ..kel import core as kel

MAX = 1 << 20              # a countersignature and a key are a few hundred bytes
MAX_INVENTORY = 1 << 30    # an inventory grows with the organisation
_P = 2 ** 255 - 19
_Y8 = int.from_bytes(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), "little") & ~(1 << 255)
_SMALL = {0, 1, _P - 1, _Y8, _P - _Y8}    # y of every point of order 1, 2, 4 or 8: such a key "verifies" forged signatures
_WS = re.compile("[\\t\\n\\v\\f\\r \\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff]+")   # what JS \s matches
_HEX = re.compile(r"[0-9a-f]{64}")


def _name(s) -> str | None:
    """The name as the signing page sends it: trimmed, inner spaces collapsed, compared without case."""
    return _WS.sub(" ", s).strip(" ").lower() if isinstance(s, str) else None


def _json(path: str, what: str, cap: int = MAX) -> dict:
    if os.path.getsize(path) > cap:
        raise ValueError(f"{path}: too large to be {what}")
    with open(path, "rb") as fh:
        d = kel.strict_loads(fh.read().decode("utf-8-sig"))
    if not isinstance(d, dict):
        raise ValueError(f"{path}: not {what}")
    return d


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _key(path: str) -> bytes:
    k = _json(path, "a public key")
    if k.get("alg") != "Ed25519":
        raise ValueError(f"{path}: needs an Ed25519 key in the form the Office publishes")
    x = kel.unb64u(k.get("x"))
    y = int.from_bytes(x, "little") & ~(1 << 255)
    if len(x) != 32 or y >= _P or y in _SMALL:
        raise ValueError(f"{path}: not a usable Ed25519 public key")
    return x


def check(scan_dir: str, report: str, countersignature: str, key: str) -> tuple[dict, list[str]]:
    """Return (the seal, problems). No problems means every line of the seal holds for these files."""
    doc, x = _json(countersignature, "a countersignature"), _key(key)
    text, sig = doc.get("seal"), doc.get("signature")
    if not isinstance(text, str) or not isinstance(sig, str):
        raise ValueError(f"{countersignature}: needs 'seal' and 'signature'")
    if not kel._verify_raw("Ed25519", x, text.encode("utf-8"), kel.unb64u(sig)):
        return {}, ["the signature is not by this key: nothing in the countersignature can be relied on"]
    seal = kel.strict_loads(text)
    if not isinstance(seal, dict) or type(seal.get("v")) is not int or seal["v"] != 1:
        raise ValueError(f"{countersignature}: a seal this version does not read")
    if not all(isinstance(seal.get(k), str) and seal[k].strip() for k in ("office", "issued_to", "on", "ref")) \
            or not all(isinstance(seal.get(k), str) and _HEX.fullmatch(seal[k]) for k in ("inventory_sha256", "report_sha256")) \
            or not isinstance(seal.get("test"), bool):
        raise ValueError(f"{countersignature}: the seal is signed but incomplete")
    bom_path = os.path.join(scan_dir, "aibom.json")
    org = _json(bom_path, "an inventory", MAX_INVENTORY).get("org")
    bad = []
    if seal["inventory_sha256"] != _sha(bom_path):
        bad.append("the inventory is not the one countersigned")
    if seal["report_sha256"] != _sha(report):
        bad.append("the report is not the one countersigned")
    if not _name(seal["issued_to"]) or not _name(org):
        bad.append("the countersignature or the inventory names no organisation")
    elif _name(org) != _name(seal["issued_to"]):
        bad.append(f"issued to {seal['issued_to']!r}, but the inventory names {org!r}")
    if seal["test"]:
        bad.append("made from a test payment: not a real countersignature")
    return seal, bad
