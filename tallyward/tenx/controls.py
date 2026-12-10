# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Continuous signed evidence: Tallyward's full control set as KEL records.

The base checks (inventory, owners, stale OAuth, activity), record building and
signing are open and live in tallyward/openscan/checks.py. This module adds the
checks that need the toxic-combinations agent graph (tallyward/tenx/graph.py)
and keeps the original API: evaluate(bom, graph), build_records(...),
sign_evidence(...).

Framework mappings are the maintainers' judgment (basis: judgment), using the
identifiers already checked in mappings/controls.yaml. ISO/IEC 42001 Annex A
numbers are NOT verified against the paywalled standard; see that file's header.
"""
from __future__ import annotations

from ..openscan.aibom import AIBOM
from ..openscan.checks import (  # noqa: F401
    BASE_CONTROL_BY_ID, ISO_NOTE, PRODUCER, evaluate_base, result, sign_evidence,
)
from ..openscan import checks as _open

GRAPH_CONTROLS = [
    {"id": "TW-TOXIC-01", "title": "No ghost-agent candidates (no owner + stale OAuth/sign-in + broad grant)",
     "severity": "critical",
     "fw": {"eu_ai_act": ["Art. 9", "Art. 15"], "iso_42001": ["A.6.2.6"], "nist_ai_rmf": ["MEASURE 2.7", "MANAGE 4.1"],
            "owasp_asi": ["ASI03", "ASI10"]}},
    {"id": "TW-SUPPLY-01", "title": "MCP servers used by agents that can write are pinned or verified",
     "severity": "high",
     "fw": {"eu_ai_act": ["Art. 15"], "iso_42001": ["A.10.3"], "nist_ai_rmf": ["GOVERN 6.1", "MANAGE 3.1"],
            "owasp_asi": ["ASI04"]}},
    {"id": "TW-EXEC-01", "title": "Agents that can run code require human approval", "severity": "high",
     "fw": {"eu_ai_act": ["Art. 14"], "iso_42001": ["A.9.2"], "nist_ai_rmf": ["MEASURE 2.7"], "owasp_asi": ["ASI05"]}},
    {"id": "TW-A2A-01", "title": "Agent-to-agent calls are authenticated", "severity": "medium",
     "fw": {"eu_ai_act": ["Art. 15"], "iso_42001": ["A.6.2.6"], "nist_ai_rmf": ["MEASURE 2.7"],
            "owasp_asi": ["ASI07", "ASI08"]}},
    {"id": "TW-MEM-01", "title": "Agent memory is not written from external sources", "severity": "high",
     "fw": {"eu_ai_act": ["Art. 15"], "iso_42001": ["A.6.2.6"], "nist_ai_rmf": ["MEASURE 2.7"], "owasp_asi": ["ASI06"]}},
    {"id": "TW-CRED-01", "title": "No credential is shared between agents", "severity": "medium",
     "fw": {"eu_ai_act": ["Art. 15"], "iso_42001": ["A.6.2.6"], "nist_ai_rmf": ["MEASURE 2.7"], "owasp_asi": ["ASI03"]}},
    {"id": "TW-DATA-01", "title": "Agents that handle sensitive data cannot call tools outside the organisation",
     "severity": "high",
     "fw": {"eu_ai_act": ["Art. 15"], "iso_42001": [], "nist_ai_rmf": ["MEASURE 2.10"],
            "owasp_asi": ["ASI02"]}},
]
_ORDER = ["TW-INV-01", "TW-OWN-01", "TW-PRIV-01", "TW-TOXIC-01", "TW-SUPPLY-01", "TW-EXEC-01", "TW-A2A-01",
          "TW-MEM-01", "TW-CRED-01", "TW-DATA-01", "TW-LOG-01"]
CONTROL_BY_ID = {c["id"]: c for c in _open.BASE_CONTROLS + GRAPH_CONTROLS}
CONTROLS = [CONTROL_BY_ID[i] for i in _ORDER]
_RULE_FOR = {"TW-TOXIC-01": "GHOST_AGENT_CANDIDATE", "TW-SUPPLY-01": "UNVERIFIED_MCP_WITH_WRITE",
             "TW-EXEC-01": "CODE_EXEC_WITHOUT_APPROVAL", "TW-A2A-01": "UNAUTHENTICATED_AGENT_DELEGATION",
             "TW-MEM-01": "MEMORY_WRITTEN_FROM_EXTERNAL", "TW-CRED-01": "SHARED_AGENT_CREDENTIAL",
             "TW-DATA-01": "SENSITIVE_DATA_TO_EXTERNAL_TOOL"}
# Graph rules that a base (inventory) control already covers: the control's failing list
# includes every agent the rule fires on.
_RULE_COVERED_BY_BASE = {"UNOWNED_AGENT_WITH_WRITE": "TW-OWN-01"}
RULE_TO_CONTROL = {**{r: c for c, r in _RULE_FOR.items()}, **_RULE_COVERED_BY_BASE}


def evaluate(bom: AIBOM, graph: dict) -> list[dict]:
    """Return [{control, result, failing:[ids], summary}] for every control."""
    by_rule: dict[str, list[str]] = {}
    for f in graph["findings"]:
        by_rule.setdefault(f["rule"], []).append(f["agent"])
    out = []
    for c in CONTROLS:
        cid = c["id"]
        if cid in BASE_CONTROL_BY_ID:
            failing, summary = evaluate_base(bom, cid)
        else:
            failing = sorted(set(by_rule.get(_RULE_FOR[cid], [])))
            summary = f"{len(failing)} agent(s) fail: {_RULE_FOR[cid]}"
        out.append(result(c, failing, summary))
    return out


def build_records(bom: AIBOM, graph: dict, results: list[dict], aibom_bytes: bytes, graph_bytes: bytes,
                  ran_at: str | None = None) -> list[dict]:
    def toxic(r: dict, data: dict) -> dict:
        if r["control"] == "TW-TOXIC-01":
            data["ghost_agent_candidates"] = graph["ghost_agent_candidates"]
            data["kind"] = "toxic_combination"
        return data

    return _open.build_records(bom, results, [("aibom.json", aibom_bytes), ("graph.json", graph_bytes)],
                               catalogue=CONTROL_BY_ID, ran_at=ran_at, extra_data=toxic)
