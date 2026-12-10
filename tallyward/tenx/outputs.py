# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Outputs: put Tallyward evidence where auditors and SOC teams already work.

Every payload carries a reference to the signed KEL record it comes from
(bundle id, statement SHA-256, record id), so a ticket, SIEM event or GRC
document can always be traced back to evidence that verifies offline.

PROTOTYPE STATUS:
* `cyclonedx` is a real, offline exporter (CycloneDX 1.6 JSON ML-BOM).
* `ocsf`, `vanta`, `sentinel`, `jira`, `slack`, `teams` build payloads only.
  `deliver()` is a stub: no network code, no credentials. Field names for
  OCSF's ai_agent object, Vanta's built-in resource types and the Sentinel
  table must be checked against the vendors' current schemas before use.
"""
from __future__ import annotations

import datetime as dt
import uuid

from .. import __version__
from ..kel import core as kel
from ..openscan.aibom import AIBOM

FORMATS = ("cyclonedx", "ocsf", "vanta", "sentinel", "jira", "slack", "teams")
_RULE_TO_CONTROL = {"GHOST_AGENT_CANDIDATE": "TW-TOXIC-01", "UNVERIFIED_MCP_WITH_WRITE": "TW-SUPPLY-01",
                    "CODE_EXEC_WITHOUT_APPROVAL": "TW-EXEC-01", "UNAUTHENTICATED_AGENT_DELEGATION": "TW-A2A-01",
                    "MEMORY_WRITTEN_FROM_EXTERNAL": "TW-MEM-01", "UNOWNED_AGENT_WITH_WRITE": "TW-OWN-01",
                    "SHARED_AGENT_CREDENTIAL": "TW-OWN-01", "SENSITIVE_DATA_TO_EXTERNAL_TOOL": "TW-TOXIC-01"}
_OCSF_SEV = {"low": 2, "medium": 3, "high": 4, "critical": 5}


class OutputNotBuilt(NotImplementedError):
    """Delivery to an external system is not built in this prototype."""


def kel_ref(bundle: dict | None, control_id: str | None = None) -> dict:
    if not bundle:
        return {"kel": None, "note": "unsigned: run scan with --keys to attach signed evidence"}
    st = bundle["statement"]
    rec = next((r["record_id"] for r in st["records"] if r["control_id"] == control_id), None)
    return {"kel_bundle_id": st["bundle_id"], "statement_sha256": kel.statement_digest(st), "record_id": rec,
            "producer": st["producer"]["product"], "verify": "tallyward kel verify --trust <keys> <bundle>"}


def cyclonedx(bom: AIBOM, bundle: dict | None = None) -> dict:
    comps, services = [], []
    for a in sorted(bom.assets.values(), key=lambda x: x.id):
        props = [{"name": "tallyward:platform", "value": a.platform}, {"name": "tallyward:kind", "value": a.kind}]
        if a.owner:
            props.append({"name": "tallyward:owner", "value": f"{a.owner} ({a.owner_status})"})
        props += [{"name": "tallyward:scope", "value": s} for s in a.scopes]
        props += [{"name": "tallyward:data_class", "value": d} for d in a.data_classes]
        if a.kind in ("tool", "mcp_server", "vendor"):
            s = {"bom-ref": a.id, "name": a.name, "properties": props,
                 "trustZone": "external" if a.external else "internal"}
            if a.source.startswith("http"):
                s["endpoints"] = [a.source]
            if a.vendor:
                s["provider"] = {"name": a.vendor}
            services.append(s)
        else:
            c = {"bom-ref": a.id, "type": "machine-learning-model" if a.kind == "model" else "application",
                 "name": a.name, "properties": props}
            if a.vendor:
                c["supplier"] = {"name": a.vendor}
            deps = [u for u in a.uses if u in bom.assets]
            if deps:
                c["properties"] = props + [{"name": "tallyward:uses", "value": u} for u in deps]
            comps.append(c)
    meta = {"timestamp": f"{bom.as_of}T00:00:00Z",
            "tools": {"components": [{"type": "application", "name": "tallyward", "version": __version__}]},
            "properties": [{"name": "tallyward:org", "value": bom.org}]}
    ref = kel_ref(bundle, "TW-INV-01")
    if ref.get("kel_bundle_id"):
        meta["properties"] += [{"name": "kel:bundle_id", "value": ref["kel_bundle_id"]},
                               {"name": "kel:statement_sha256", "value": ref["statement_sha256"]}]
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": meta, "components": comps, "services": services}


def ocsf(graph: dict, bundle: dict | None = None, now: dt.datetime | None = None) -> list[dict]:
    """OCSF Detection Finding (class 2004) events. The ai_agent object follows the
    OCSF changelog's new ai_agent object; attribute names must be checked."""
    t = int((now or dt.datetime.now(dt.timezone.utc)).timestamp() * 1000)
    out = []
    for f in graph["findings"]:
        out.append({
            "class_uid": 2004, "category_uid": 2, "activity_id": 1, "type_uid": 200401,
            "severity_id": _OCSF_SEV[f["severity"]], "severity": f["severity"].capitalize(), "time": t,
            "metadata": {"product": {"name": "Tallyward", "vendor_name": "Keelhold", "version": __version__},
                         "version": "1.x (check)"},
            "finding_info": {"uid": f"{f['agent']}#{f['rule']}", "title": f["title"], "desc": f["why"],
                             "types": [f["rule"]] + f["owasp_asi"]},
            "ai_agent": {"uid": f["agent"], "name": f["name"], "platform": f["platform"]},
            "unmapped": {"kel": kel_ref(bundle, _RULE_TO_CONTROL.get(f["rule"])), "blast_radius": f["blast_radius"]},
        })
    return out


def vanta(view_or_bom: dict, bundle: dict | None = None) -> dict:
    """Vanta takes partner evidence as built-in resource types and document uploads
    (partners cannot push custom resources or tests). Resource type names: confirm."""
    ref = kel_ref(bundle, "TW-INV-01")
    return {"documents": [{"title": "Tallyward signed AI evidence (KEL bundle)", "file": "bundle.kel.json",
                           "kel": ref},
                          {"title": "Tallyward auditor package", "file": "auditor-package.zip", "kel": ref}],
            "resources": [{"built_in_type": "(confirm: closest Vanta built-in type for AI systems)",
                           "count": view_or_bom.get("summary", {}).get("assets")}],
            "sync": "hourly (planned)", "note": "payload only; delivery not built"}


def _alerts(graph: dict) -> list[dict]:
    return [f for f in graph["findings"] if f["rule"] == "GHOST_AGENT_CANDIDATE" or f["severity"] in ("critical", "high")]


def sentinel(graph: dict, bundle: dict | None = None) -> dict:
    rows = [{"TimeGenerated": kel.ts(), "Agent": f["agent"], "Rule": f["rule"], "Severity": f["severity"],
             "OwaspAsi": ",".join(f["owasp_asi"]), "BlastRadius": f["blast_radius"],
             "KelBundleId": kel_ref(bundle).get("kel_bundle_id"),
             "KelRecordId": kel_ref(bundle, _RULE_TO_CONTROL.get(f["rule"])).get("record_id")}
            for f in graph["findings"]]
    return {"stream": "Custom-TallywardFindings_CL (confirm DCR stream name)", "rows": rows}


def _text(f: dict, ref: dict) -> str:
    return (f"[{f['severity'].upper()}] {f['title']}: {f['name']} ({f['agent']}). {f['why']} "
            f"OWASP {', '.join(f['owasp_asi'])}. Signed evidence: bundle {ref.get('kel_bundle_id')}, "
            f"record {ref.get('record_id')}.")


def jira(graph: dict, bundle: dict | None = None, project: str = "SEC") -> list[dict]:
    return [{"fields": {"project": {"key": project}, "issuetype": {"name": "Task"},
                        "summary": f"{f['title']}: {f['name']}"[:250],
                        "description": _text(f, kel_ref(bundle, _RULE_TO_CONTROL.get(f["rule"]))),
                        "labels": ["tallyward", f["rule"].lower()] + [a.lower() for a in f["owasp_asi"]]}}
            for f in _alerts(graph)]


def slack(graph: dict, bundle: dict | None = None) -> list[dict]:
    return [{"text": _text(f, kel_ref(bundle, _RULE_TO_CONTROL.get(f["rule"])))} for f in _alerts(graph)]


def teams(graph: dict, bundle: dict | None = None) -> list[dict]:
    return [{"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {
        "type": "AdaptiveCard", "version": "1.4",
        "body": [{"type": "TextBlock", "text": _text(f, kel_ref(bundle, _RULE_TO_CONTROL.get(f["rule"]))),
                  "wrap": True}]}}]} for f in _alerts(graph)]


def build(fmt: str, bom: AIBOM, graph: dict, bundle: dict | None = None):
    if fmt == "cyclonedx":
        return cyclonedx(bom, bundle)
    if fmt == "ocsf":
        return ocsf(graph, bundle)
    if fmt == "vanta":
        return vanta({"summary": {"assets": len(bom.assets)}}, bundle)
    if fmt == "sentinel":
        return sentinel(graph, bundle)
    if fmt in ("jira", "slack", "teams"):
        return {"jira": jira, "slack": slack, "teams": teams}[fmt](graph, bundle)
    raise ValueError(f"unknown output format {fmt!r}; choose from {', '.join(FORMATS)}")


def deliver(fmt: str, payload, **_kwargs):
    raise OutputNotBuilt(f"delivery to {fmt} is not built in this prototype; the payload is written to a file "
                         "for you to send with your own tooling")
