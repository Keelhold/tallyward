# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Compare discovered assets with a declared inventory.

Declared inventory (YAML or JSON):

    ai_systems:
      - id: support-bot
        name: Customer support assistant
        owner: support-engineering
        matches:                 # asset keys (kind:name); fnmatch wildcards allowed
          - model_api_use:openai
          - sdk_dependency:openai
        m25_21:                  # optional OMB M-25-21 style fields, passed through unvalidated
          use_case_name: Customer support assistant
          stage: Operation and Maintenance
          high_impact: false
"""
from __future__ import annotations

from fnmatch import fnmatchcase

from . import miniyaml
from .model import Evidence, Finding

M25_21_FIELDS = ("use_case_name", "agency", "bureau", "topic_area", "stage", "purpose_and_benefits",
                 "outputs", "high_impact", "high_impact_justification", "developed_by")
OVERPERM_TYPES = {"MCP_UNPINNED_PACKAGE", "MCP_INLINE_SECRET", "MCP_INSECURE_TRANSPORT", "MCP_BROAD_FILESYSTEM_ROOT"}


def load_declared(path):
    data = miniyaml.load_file(path)
    if isinstance(data, dict):
        data = data.get("ai_systems") or data.get("inventory") or []
    if not isinstance(data, list):
        raise ValueError("declared inventory must be a list or contain an 'ai_systems' list")
    out = []
    for i, item in enumerate(data):
        if not isinstance(item, dict) or not item.get("matches"):
            raise ValueError(f"declared entry #{i} needs 'id' and a non-empty 'matches' list")
        matches = item["matches"] if isinstance(item["matches"], list) else [item["matches"]]
        out.append({"id": str(item.get("id", f"entry-{i}")), "name": item.get("name"), "owner": item.get("owner"),
                    "matches": [str(m) for m in matches], "m25_21": item.get("m25_21") or {}})
    return out


def compute(inventory, declared, declared_path="declared"):
    """Return (result dict, [Finding]). Also sets asset.owner from matching declared entries."""
    registered, unregistered, no_evidence = {}, [], []
    for entry in declared:
        hit = [k for k in inventory.assets if any(fnmatchcase(k, pat) for pat in entry["matches"])]
        for k in hit:
            registered.setdefault(k, []).append(entry["id"])
            if entry.get("owner") and not inventory.assets[k].owner:
                inventory.assets[k].owner = entry["owner"]
        if not hit:
            no_evidence.append(entry)
    for k in sorted(inventory.assets):
        if k not in registered:
            unregistered.append(k)

    findings = []
    for k in unregistered:
        a = inventory.assets[k]
        findings.append(Finding(type="UNREGISTERED_AI_ASSET", severity="medium", asset_key=k, phase="diff",
                                title=f"{a.kind} '{a.name}' is in use but not in the declared inventory",
                                detail=f"{len(a.evidence)} evidence record(s); first at {a.evidence[0].path}"
                                       if a.evidence else "", evidence=a.evidence[:3]))
    for e in no_evidence:
        findings.append(Finding(type="REGISTERED_NO_EVIDENCE", severity="low", asset_key=f"declared:{e['id']}",
                                phase="diff", title=f"declared system '{e['id']}' has no matching evidence",
                                detail="patterns: " + ", ".join(e["matches"]),
                                evidence=[Evidence(source="declared_inventory", path=declared_path)]))
    risky = {}
    for f in inventory.findings:
        if f.type in OVERPERM_TYPES and f.asset_key:
            risky.setdefault(f.asset_key, []).append(f.type)

    result = {
        "declared_path": declared_path,
        "summary": {"discovered": len(inventory.assets), "declared_entries": len(declared),
                    "registered_assets": len(registered), "running_unregistered": len(unregistered),
                    "registered_no_evidence": len(no_evidence), "risky_or_overpermissioned": len(risky)},
        "running_unregistered": unregistered,
        "registered_no_evidence": [{"id": e["id"], "matches": e["matches"]} for e in no_evidence],
        "risky_or_overpermissioned": [{"asset": k, "registered_as": registered.get(k, []), "checks": sorted(set(v))}
                                      for k, v in sorted(risky.items())],
        "registered": {k: v for k, v in sorted(registered.items())},
        "m25_21": {e["id"]: {f: e["m25_21"].get(f) for f in M25_21_FIELDS if f in e["m25_21"]}
                   for e in declared if e["m25_21"]},
    }
    return result, findings
