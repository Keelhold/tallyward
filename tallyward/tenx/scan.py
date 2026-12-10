# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""`tallyward scan`: offline AI-BOM, toxic-combinations graph and control
checks from exported platform configs. No account, no network.

The inventory, export parsers, base checks and signing are the open scan in
tallyward/openscan/ (Apache-2.0). This module adds the toxic-combinations graph,
the graph-based checks and the optional usage meter.
"""
from __future__ import annotations

import os

from . import controls, graph as graph_mod, meter
from ..openscan.scan import _write, collect, inventory, store_evidence, write_controls  # noqa: F401


def run(paths: list[str], out: str, *, org: str | None = None, as_of: str | None = None,
        key_dir: str | None = None, meter_path: str | None = None, tenant: str | None = None,
        restart_chain: bool = False) -> dict:
    bom, aibom_bytes, org = inventory(paths, out, org=org, as_of=as_of)
    g = graph_mod.analyze(bom)
    graph_bytes = _write(os.path.join(out, "graph.json"), g)
    results = controls.evaluate(bom, g)
    write_controls(out, bom, results)
    store_evidence(out, aibom_bytes)
    store_evidence(out, graph_bytes)
    summary = {"org": org, "as_of": bom.as_of, "assets": len(bom.assets), "by_kind": bom.by_kind(),
               "by_platform": bom.by_platform(), "changes": {k: len(v) for k, v in bom.changes.items()},
               "graph": g["summary"], "ghost_agent_candidates": g["ghost_agent_candidates"],
               "findings": g["findings"], "controls": results, "bundle": None}
    if key_dir:
        recs = controls.build_records(bom, g, results, aibom_bytes, graph_bytes)
        path, _ = controls.sign_evidence(recs, key_dir, org, out, restart_chain=restart_chain)
        summary["bundle"] = path
    if meter_path:
        meter.record(meter_path, tenant or "default", list(bom.assets), day=bom.as_of)
    return summary
