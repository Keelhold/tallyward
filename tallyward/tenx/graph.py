# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Toxic-combinations graph for AI agents.

Builds a graph (agents, tools, models, MCP servers, owners, credentials) from
the AI-BOM and runs fixed rules over each agent's neighbourhood. A rule fires
only when ALL its conditions hold, so single weak signals are not findings.
Every finding carries OWASP Top 10 for Agentic Applications (2026) IDs.

ASI IDs are the maintainers' judgment of the closest risk category, not an
official OWASP mapping. No AI is used: every result comes from these rules.
"""
from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass

from ..openscan.aibom import AIBOM, SENSITIVE, Asset

# tenant-wide or admin grants count as broad even when read-only
_BROAD = re.compile(r"(\.All$|admin|\*|^roles/(owner|editor)$|^repo$)", re.I)

ASI_TITLES = {
    "ASI01": "Agent Goal Hijack", "ASI02": "Tool Misuse and Exploitation", "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities", "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory & Context Poisoning", "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures", "ASI09": "Human-Agent Trust Exploitation", "ASI10": "Rogue Agents",
}


@dataclass
class Facts:
    agent: Asset
    write: bool
    broad_grant: bool
    no_owner: bool
    external_tools: list[str]
    unverified_mcp: list[str]
    stale_oauth: list[str]
    sensitive: list[str]
    code_exec_tools: list[str]
    unauth_delegation: list[str]
    memory_from_external: bool
    shared_credentials: list[str]


# rule id -> (title, conditions, ASI ids, severity, explanation)
RULES = [
    ("GHOST_AGENT_CANDIDATE", "Ghost agent candidate",
     ("no_owner", "stale_oauth", "broad_grant"), ["ASI03", "ASI10"], "critical",
     "No active human owner, an OAuth grant or sign-in unused for 90+ days, and a broad grant (write or "
     "tenant-wide). Nobody is watching it and its access still works. Confirm whether it should exist; revoke "
     "or reassign. An external tool on top (see evidence.external_tools) raises the urgency."),
    ("UNVERIFIED_MCP_WITH_WRITE", "Unverified MCP server on an agent that can write",
     ("write", "unverified_mcp"), ["ASI04", "ASI02"], "high",
     "An unpinned or unverified MCP server can change its tools at any time and steer an agent that can write."),
    ("SENSITIVE_DATA_TO_EXTERNAL_TOOL", "Sensitive data reachable by an external tool",
     ("sensitive", "external_tools"), ["ASI02"], "high",
     "The agent handles sensitive data and can call a tool that runs outside the organisation."),
    ("CODE_EXEC_WITHOUT_APPROVAL", "Code execution without human approval",
     ("code_exec_tools", "no_approval"), ["ASI05"], "high",
     "The agent can run code and no human confirms its actions."),
    ("UNAUTHENTICATED_AGENT_DELEGATION", "Agent calls another agent without authentication",
     ("unauth_delegation",), ["ASI07", "ASI08"], "medium",
     "A compromised or confused caller can drive the downstream agent; failures cascade."),
    ("MEMORY_WRITTEN_FROM_EXTERNAL", "Agent memory written from an external source",
     ("memory_from_external", "write"), ["ASI06"], "high",
     "Content from outside the organisation persists in agent memory and can steer later runs."),
    ("SHARED_AGENT_CREDENTIAL", "Credential shared between agents",
     ("shared_credentials",), ["ASI03"], "medium",
     "Several agents use one credential, so actions cannot be told apart and revoking one breaks all."),
    ("UNOWNED_AGENT_WITH_WRITE", "Agent with write access and no active owner",
     ("write", "no_owner"), ["ASI03", "ASI10"], "medium",
     "No accountable human for an agent that can change data."),
]
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _facts(a: Asset, bom: AIBOM, as_of: dt.date, cred_users: dict[str, list[str]]) -> Facts:
    used = [bom.assets[u] for u in a.uses if u in bom.assets]
    return Facts(
        agent=a, write=a.has_write, broad_grant=a.has_write or any(_BROAD.search(x) for x in a.scopes),
        no_owner=not a.has_owner,
        external_tools=[u.id for u in used if u.kind in ("tool", "mcp_server") and u.external],
        unverified_mcp=[u.id for u in used if u.kind == "mcp_server" and u.verified is not True],
        stale_oauth=a.stale_oauth(as_of),
        sensitive=sorted(set(a.data_classes) & SENSITIVE),
        code_exec_tools=[u.id for u in used if "code_exec" in u.capabilities],
        unauth_delegation=list(a.delegates_to) if a.delegates_to and a.delegation_auth is not True else [],
        memory_from_external="memory_from_external" in a.capabilities,
        shared_credentials=sorted(c["id"] for c in a.credentials if len(cred_users.get(c.get("id"), [])) > 1),
    )


def _holds(f: Facts, cond: str) -> bool:
    if cond == "no_approval":
        return f.agent.human_approval is not True
    return bool(getattr(f, cond))


def blast_radius(f: Facts) -> int:
    """Simple additive score: what the agent can touch and how little anyone watches it."""
    return (3 * f.write + 3 * bool(f.sensitive) + 2 * bool(f.external_tools) + 2 * f.no_owner
            + 2 * bool(f.stale_oauth) + 2 * bool(f.unverified_mcp) + 2 * bool(f.code_exec_tools)
            + len(f.agent.uses) + len(f.agent.delegates_to))


def analyze(bom: AIBOM) -> dict:
    as_of = dt.date.fromisoformat(bom.as_of[:10])
    cred_users: dict[str, list[str]] = {}
    for a in bom.agents():
        for c in a.credentials:
            if c.get("id"):
                cred_users.setdefault(c["id"], []).append(a.id)
    nodes, edges, findings, ranked = [], [], [], []
    for x in sorted(bom.assets.values(), key=lambda v: v.id):
        nodes.append({"id": x.id, "kind": x.kind, "name": x.name, "platform": x.platform})
    owners = set()
    for a in sorted(bom.agents(), key=lambda v: v.id):
        for u in a.uses:
            edges.append({"from": a.id, "to": u, "type": "uses"})
        for d in a.delegates_to:
            edges.append({"from": a.id, "to": d, "type": "delegates_to"})
        if a.owner:
            oid = f"owner:{a.owner}"
            if oid not in owners:
                owners.add(oid)
                nodes.append({"id": oid, "kind": "owner", "name": a.owner, "platform": a.platform,
                              "status": a.owner_status})
            edges.append({"from": a.id, "to": oid, "type": "owned_by"})
        for c in a.credentials:
            cid = f"credential:{c.get('id')}"
            if cid not in {n["id"] for n in nodes}:
                nodes.append({"id": cid, "kind": "credential", "name": str(c.get("id")), "type": c.get("type"),
                              "last_used": c.get("last_used")})
            edges.append({"from": a.id, "to": cid, "type": "holds"})
        f = _facts(a, bom, as_of, cred_users)
        hits = []
        for rid, title, conds, asi, sev, why in RULES:
            if all(_holds(f, c) for c in conds):
                # the ghost rule already covers the weaker unowned-with-write rule
                if rid == "UNOWNED_AGENT_WITH_WRITE" and any(h["rule"] == "GHOST_AGENT_CANDIDATE" for h in hits):
                    continue
                hits.append({"rule": rid, "title": title, "severity": sev, "owasp_asi": asi,
                             "conditions": list(conds), "why": why})
        score = blast_radius(f)
        ranked.append({"agent": a.id, "name": a.name, "blast_radius": score, "findings": [h["rule"] for h in hits]})
        for h in hits:
            evidence = {c: getattr(f, c) for c in h["conditions"] if c != "no_approval" and hasattr(f, c)}
            if "no_owner" in h["conditions"]:
                evidence["no_owner"] = {"owner": a.owner, "owner_status": a.owner_status}
            if "no_approval" in h["conditions"]:
                evidence["no_approval"] = {"human_approval": a.human_approval}
            if h["rule"] == "GHOST_AGENT_CANDIDATE":
                evidence["external_tools"] = f.external_tools
                evidence["aggravated_by_external_tool"] = bool(f.external_tools)
            if "write" in h["conditions"] or "broad_grant" in h["conditions"]:
                evidence["write"] = [s for s in a.scopes if s]
            findings.append({"agent": a.id, "name": a.name, "platform": a.platform, "blast_radius": score,
                             **h, "evidence": evidence})
    findings.sort(key=lambda x: (-SEVERITY_RANK[x["severity"]], -x["blast_radius"], x["agent"], x["rule"]))
    ranked.sort(key=lambda x: (-x["blast_radius"], x["agent"]))
    ghosts = [f["agent"] for f in findings if f["rule"] == "GHOST_AGENT_CANDIDATE"]
    return {"format": "tallyward-agent-graph", "format_version": "0.1", "as_of": bom.as_of,
            "summary": {"agents": len(bom.agents()), "nodes": len(nodes), "edges": len(edges),
                        "findings": len(findings), "ghost_agent_candidates": len(ghosts)},
            "ghost_agent_candidates": ghosts, "findings": findings, "ranked_agents": ranked,
            "nodes": nodes, "edges": edges,
            "note": "ASI IDs are the maintainers' judgment of the closest OWASP Agentic Top 10 (2026) category."}
