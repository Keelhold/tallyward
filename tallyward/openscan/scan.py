# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Open offline scan: AI-BOM and base control checks from exported platform
configs, with an optional signed KEL bundle. No account, no network.

`tallyward scan` (the full tool) runs this and then adds the toxic-combinations
graph and its checks. `tallyward-scan` runs only this open part.
"""
from __future__ import annotations

import hashlib
import json
import os

from . import checks, exports
from .aibom import AIBOM, TooDeep


def collect(paths: list[str]) -> list[str]:
    files = []
    for p in paths:
        if os.path.isdir(p):
            for name in sorted(os.listdir(p)):
                if name.endswith(".json"):
                    full = os.path.join(p, name)
                    try:
                        exports.load_export(full)
                    except exports.NotAnExport:
                        continue
                    except ValueError as exc:   # it may be an export: skipping it would hide a platform
                        raise ValueError("".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(exc))) from None
                    files.append(full)
        elif os.path.isfile(p):
            files.append(p)
        else:
            raise FileNotFoundError(f"{p} does not exist")
    if not files:
        raise ValueError("no tallyward-export files found in the given paths")
    return files


def _write(path: str, obj) -> bytes:
    data = (json.dumps(obj, indent=2) + "\n").encode("utf-8")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    return data


def store_evidence(out: str, data: bytes) -> str:
    d = os.path.join(out, "evidence")
    os.makedirs(d, exist_ok=True)
    h = hashlib.sha256(data).hexdigest()
    with open(os.path.join(d, h), "wb") as fh:
        fh.write(data)
    return h


def inventory(paths: list[str], out: str, *, org: str | None = None,
              as_of: str | None = None) -> tuple[AIBOM, bytes, str]:
    """Parse the exports, merge with out/aibom.json if present, write it. Returns (bom, aibom bytes, org)."""
    docs = []
    for f in collect(paths):
        doc = exports.load_export(f)
        with open(f, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        docs.append((f, doc, digest))
    as_of = as_of or max(str(d.get("exported_at", ""))[:10] for _, d, _ in docs) or None
    org = org or next((d.get("tenant") for _, d, _ in docs if d.get("tenant")), "unknown")
    bom = AIBOM(org, as_of)
    for f, doc, digest in docs:
        assets = exports.normalize(doc)
        for a in assets:
            bom.add(a)
        bom.sources.append({"platform": doc["platform"], "file": os.path.basename(f), "sha256": digest,
                            "exported_at": doc.get("exported_at"), "assets": len(assets),
                            "fake": bool(doc.get("fake"))})
    prev_path = os.path.join(out, "aibom.json")
    if os.path.exists(prev_path):
        try:
            bom.merge_previous(AIBOM.load(prev_path))
        except TooDeep:     # dropping it would lose every first-seen date
            raise
        except (ValueError, OSError):
            pass
    return bom, bom.save(prev_path), org


def write_controls(out: str, bom: AIBOM, results: list[dict]) -> None:
    _write(os.path.join(out, "controls.json"), {"format": "tallyward-control-results", "as_of": bom.as_of,
                                                "results": results})


def run(paths: list[str], out: str, *, org: str | None = None, as_of: str | None = None,
        key_dir: str | None = None, restart_chain: bool = False) -> dict:
    """Open scan only: aibom.json, controls.json (base checks), evidence/, optional signed bundle."""
    bom, aibom_bytes, org = inventory(paths, out, org=org, as_of=as_of)
    results = checks.evaluate(bom)
    write_controls(out, bom, results)
    store_evidence(out, aibom_bytes)
    summary = {"org": org, "as_of": bom.as_of, "assets": len(bom.assets), "by_kind": bom.by_kind(),
               "by_platform": bom.by_platform(), "changes": {k: len(v) for k, v in bom.changes.items()},
               "controls": results, "bundle": None}
    if key_dir:
        recs = checks.build_records(bom, results, [("aibom.json", aibom_bytes)])
        path, _ = checks.sign_evidence(recs, key_dir, org, out, restart_chain=restart_chain)
        summary["bundle"] = path
    return summary
