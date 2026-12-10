"""`tallyward scan`: offline AI-BOM, toxic-combinations graph and control
checks from exported platform configs. No account, no network."""
from __future__ import annotations

import hashlib
import json
import os

from . import connectors, controls, graph as graph_mod, meter
from .aibom import AIBOM


def collect(paths: list[str]) -> list[str]:
    files = []
    for p in paths:
        if os.path.isdir(p):
            for name in sorted(os.listdir(p)):
                if name.endswith(".json"):
                    full = os.path.join(p, name)
                    try:
                        connectors.load_export(full)
                    except ValueError:
                        continue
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


def run(paths: list[str], out: str, *, org: str | None = None, as_of: str | None = None,
        key_dir: str | None = None, meter_path: str | None = None, tenant: str | None = None) -> dict:
    docs = []
    for f in collect(paths):
        doc = connectors.load_export(f)
        with open(f, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        docs.append((f, doc, digest))
    as_of = as_of or max(str(d.get("exported_at", ""))[:10] for _, d, _ in docs) or None
    org = org or next((d.get("tenant") for _, d, _ in docs if d.get("tenant")), "unknown")
    bom = AIBOM(org, as_of)
    for f, doc, digest in docs:
        assets = connectors.normalize(doc)
        for a in assets:
            bom.add(a)
        bom.sources.append({"platform": doc["platform"], "file": os.path.basename(f), "sha256": digest,
                            "exported_at": doc.get("exported_at"), "assets": len(assets),
                            "fake": bool(doc.get("fake"))})
    prev_path = os.path.join(out, "aibom.json")
    if os.path.exists(prev_path):
        try:
            bom.merge_previous(AIBOM.load(prev_path))
        except (ValueError, OSError):
            pass
    aibom_bytes = bom.save(prev_path)
    g = graph_mod.analyze(bom)
    graph_bytes = _write(os.path.join(out, "graph.json"), g)
    results = controls.evaluate(bom, g)
    _write(os.path.join(out, "controls.json"), {"format": "tallyward-control-results", "as_of": bom.as_of,
                                                "results": results})
    store_evidence(out, aibom_bytes)
    store_evidence(out, graph_bytes)
    summary = {"org": org, "as_of": bom.as_of, "assets": len(bom.assets), "by_kind": bom.by_kind(),
               "by_platform": bom.by_platform(), "changes": {k: len(v) for k, v in bom.changes.items()},
               "graph": g["summary"], "ghost_agent_candidates": g["ghost_agent_candidates"],
               "findings": g["findings"], "controls": results, "bundle": None}
    if key_dir:
        recs = controls.build_records(bom, g, results, aibom_bytes, graph_bytes)
        path, _ = controls.sign_evidence(recs, key_dir, org, out)
        summary["bundle"] = path
    if meter_path:
        meter.record(meter_path, tenant or "default", list(bom.assets), day=bom.as_of)
    return summary
