# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""SARIF 2.1.0 writer shared by `pin`, `authcheck` and `report`."""
from __future__ import annotations

from . import __version__

SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}
# phases whose evidence paths point into the output directory, not the scanned source tree
OUT_DIR_PHASES = ("prove", "authcheck")


def _framework_tags(mappings, ftype):
    if not mappings:
        return [], None
    from .report import FRAMEWORK_KEYS, controls_for
    ctrls, basis = controls_for(mappings, ftype)
    return [cid for k in FRAMEWORK_KEYS for cid in ctrls.get(k, [])], basis


def build(findings, mappings=None, tool_name="tallyward"):
    """Return a SARIF log dict for the failing findings (passes are not results)."""
    rules, index, results = [], {}, []
    for f in findings:
        if f.status != "fail":
            continue
        if f.type not in index:
            tags, basis = _framework_tags(mappings, f.type)
            entry = (mappings or {}).get("mappings", {}).get(f.type) or {}
            index[f.type] = len(rules)
            rule = {"id": f.type, "name": "".join(w.capitalize() for w in f.type.lower().split("_")),
                    "shortDescription": {"text": f.type.replace("_", " ").lower()},
                    "properties": {"tags": ["security"] + tags,
                                   "security-severity": SECURITY_SEVERITY.get(f.severity, "5.5")}}
            if entry.get("rationale"):
                rule["fullDescription"] = {"text": entry["rationale"]}
            if basis:
                rule["properties"]["mapping-basis"] = basis
            rules.append(rule)
        res = {"ruleId": f.type, "ruleIndex": index[f.type], "level": LEVEL.get(f.severity, "warning"),
               "message": {"text": f.title + (f". {f.detail}" if f.detail else "")},
               "partialFingerprints": {"tallywardFindingId/v1": f.id},
               "properties": {"severity": f.severity, "phase": f.phase}}
        locs = []
        if f.phase not in OUT_DIR_PHASES:
            for e in f.evidence[:5]:
                if not e.path:
                    continue
                phys = {"artifactLocation": {"uri": e.path, "uriBaseId": "%SRCROOT%"}}
                if e.line:
                    phys["region"] = {"startLine": int(e.line)}
                locs.append({"physicalLocation": phys})
        if not locs and f.asset_key:
            locs.append({"logicalLocations": [{"name": f.asset_key, "kind": "resource"}]})
        if locs:
            res["locations"] = locs
        results.append(res)
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": tool_name, "version": __version__, "semanticVersion": __version__,
                            "rules": rules}},
        "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": "root of the scanned directory"}}},
        "results": results}]}
