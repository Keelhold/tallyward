# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""SARIF 2.1.0 for the open scan's base control results (GitHub code scanning).

One result per failing asset per control. Each result points at the export file
that contained the asset (GitHub code scanning needs a physical location) and
names the asset as a logical location. Passing controls are not results.
"""
from __future__ import annotations

import hashlib
import os

from .. import __version__
from .checks import BASE_CONTROL_BY_ID

SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "none": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "none": "0.0"}
HELP_URI = "https://github.com/Keelhold/tallyward/blob/main/LICENSING.md#what-the-open-scan-includes"


def _uri(path: str, base: str) -> str:
    try:
        rel = os.path.relpath(os.path.abspath(path), os.path.abspath(base))
    except ValueError:  # another drive on Windows
        rel = os.path.basename(path)
    if rel.startswith(".."):
        rel = os.path.basename(path)
    return rel.replace(os.sep, "/")


def build(results: list[dict], sources: dict[str, str] | None = None, *, base_dir: str = ".",
          catalogue: dict[str, dict] | None = None) -> dict:
    """`results`: control results from checks.evaluate. `sources`: platform -> export file path,
    used for locations (asset ids start with '<platform>:')."""
    catalogue = catalogue or BASE_CONTROL_BY_ID
    sources = sources or {}
    rules, index, out = [], {}, []
    for r in results:
        if r.get("result") != "fail":
            continue
        cid = r["control"]
        c = catalogue.get(cid, {"id": cid, "title": r.get("title", cid), "severity": r.get("severity", "high")})
        sev = r.get("severity") or c.get("severity", "high")
        if cid not in index:
            tags = ["security", "ai-governance"] + [f"{ns}:{x}" for ns, ids in sorted((c.get("fw") or {}).items())
                                                    for x in ids]
            index[cid] = len(rules)
            rules.append({"id": cid, "name": "".join(ch for ch in c["title"].title() if ch.isalnum())[:100],
                          "shortDescription": {"text": c["title"]},
                          "fullDescription": {"text": c["title"] + ". Framework ids are the maintainers' judgment, "
                                                                   "not an official crosswalk."},
                          "helpUri": HELP_URI,
                          "defaultConfiguration": {"level": LEVEL.get(c.get("severity", "high"), "warning")},
                          "properties": {"tags": tags, "security-severity": SECURITY_SEVERITY.get(sev, "5.5"),
                                         "precision": "high"}})
        for asset in r.get("failing") or ["(whole inventory)"]:
            platform = asset.split(":", 1)[0]
            src = sources.get(platform) or (next(iter(sources.values())) if len(sources) == 1 else None)
            res = {"ruleId": cid, "ruleIndex": index[cid], "level": LEVEL.get(sev, "warning"),
                   "message": {"text": f"{c['title']}: {asset} fails. {r.get('summary', '')}".strip()},
                   "partialFingerprints": {
                       "tallywardControlAsset/v1": hashlib.sha256(f"{cid}|{asset}".encode()).hexdigest()},
                   "properties": {"severity": sev, "asset": asset}}
            loc = {"logicalLocations": [{"name": asset, "kind": "resource"}]}
            if src:
                loc["physicalLocation"] = {"artifactLocation": {"uri": _uri(src, base_dir), "uriBaseId": "%SRCROOT%"},
                                           "region": {"startLine": 1}}
            res["locations"] = [loc]
            out.append(res)
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "tallyward-scan", "version": __version__, "semanticVersion": __version__,
                            "informationUri": "https://github.com/Keelhold/tallyward", "rules": rules}},
        "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": "repository root (working directory)"}}},
        "results": out}]}
