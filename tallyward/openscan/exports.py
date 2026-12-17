# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Offline export parsers for `tallyward-export` files (one per platform).

Six platforms have a parser today: entra, okta, github, bedrock, azure_ai and
vertex. `normalize(export)` turns one export into AI-BOM assets. No network
code, no credentials: this module only reads JSON files you exported yourself.

The export field names follow the public API docs as understood on 2026-12-10,
simplified. They have NOT been checked against live tenants.
"""
from __future__ import annotations

import datetime as dt
import json
import os
from urllib.parse import urlparse

from .aibom import Asset

EXPORT_FORMAT = "tallyward-export"
EXPORT_VERSION = "0.1"
MAX_EXPORT_BYTES = 32 * 1024 * 1024

# ------------------------------------------------------------------ helpers
def _host(url: str | None) -> str:
    if not url:
        return ""
    return (urlparse(url).hostname or "").lower()


def _is_external(url: str | None, org_domains: list[str]) -> bool:
    h = _host(url)
    if not h:
        return False
    return not any(h == d or h.endswith("." + d) for d in org_domains)


def _tool_asset(platform: str, t: dict, org_domains: list[str], *, id_key="id", name_key="name", url_key="endpoint",
                verified_key="verified", kind="tool") -> Asset:
    url = t.get(url_key)
    return Asset(id=f"{platform}:{kind}:{t[id_key]}", kind=kind, name=str(t.get(name_key) or t[id_key]),
                 platform=platform, external=_is_external(url, org_domains),
                 verified=t.get(verified_key), capabilities=list(t.get("capabilities", [])),
                 data_classes=list(t.get("dataClasses", [])), vendor=t.get("vendor"),
                 last_activity=t.get("lastUsed"), source=url or "")


def _model_asset(platform: str, mid: str, name: str, vendor: str | None) -> Asset:
    return Asset(id=f"{platform}:model:{mid}", kind="model", name=name, platform=platform, vendor=vendor,
                 external=False, verified=None)


def _vendor_assets(platform: str, models: list[Asset]) -> list[Asset]:
    seen = {}
    for m in models:
        if m.vendor and m.vendor not in seen:
            seen[m.vendor] = Asset(id=f"vendor:{m.vendor.lower().replace(' ', '-')}", kind="vendor", name=m.vendor,
                                   platform=platform, external=True)
    return list(seen.values())


def _day(v) -> str | None:
    """YYYY-MM-DD from an ISO date or timestamp, else None."""
    try:
        return dt.date.fromisoformat(str(v)[:10]).isoformat() if v else None
    except ValueError:
        return None


def _entra_owner(o: dict) -> dict:
    gone = o.get("deletedDateTime")
    return {"owner": o.get("userPrincipalName"),
            "owner_status": "active" if o.get("accountEnabled") and not gone else "departed",
            "left_on": _day(o.get("employeeLeaveDateTime") or gone)}


# Entra consentType: AllPrincipals = admin consent for the tenant, Principal = one user's consent.
_CONSENT = {"allprincipals": "admin", "principal": "user", "admin": "admin", "end_user": "user"}


def _granted_by(grants: list[dict], scope_key: str, how_key: str, who) -> list[dict]:
    """Who consented to each grant; grants that say nothing about it are left out (no bytes change)."""
    out = []
    for g in grants:
        how, w = g.get(how_key), who(g)
        if how or w:
            out.append({"who": w or None, "how": _CONSENT.get(str(how).lower(), "unknown"),
                        "scope": g.get(scope_key) or ""})
    return out


def _ref(platform: str, kind: str, ids) -> list[str]:
    return [f"{platform}:{kind}:{i}" for i in ids or []]


# ------------------------------------------------------------------ normalizers
def _entra(doc: dict, dom: list[str]) -> list[Asset]:
    out = [_tool_asset("entra", t, dom, name_key="displayName", verified_key="verifiedPublisher")
           for t in doc.get("tools", [])]
    models = [_model_asset("entra", m["id"], m.get("displayName", m["id"]), m.get("publisher"))
              for m in doc.get("models", [])]
    for a in doc.get("agents", []):
        owners = [_entra_owner(o) for o in a.get("owners") or []]
        # The agent has an owner if ANY owner is active: the first active one is the owner, the rest co-owners.
        lead = next((o for o in owners if o["owner_status"] == "active"), owners[0] if owners else None)
        co = [o for o in owners if o is not lead]
        last = (a.get("signInActivity") or {}).get("lastSignInDateTime")
        grants = a.get("oauth2PermissionGrants") or []
        out.append(Asset(
            id=f"entra:agent:{a['id']}", kind="agent", name=a.get("displayName", a["id"]), platform="entra",
            owner=lead and lead["owner"], owner_status=lead["owner_status"] if lead else "unknown",
            owner_left_on=lead and lead["left_on"], co_owners=co,
            granted_by=_granted_by(grants, "scope", "consentType", lambda g: g.get("principalId")),
            scopes=[s for g in grants for s in str(g.get("scope", "")).split()],
            data_classes=list(a.get("dataClassifications", [])),
            uses=_ref("entra", "tool", a.get("tools")) + _ref("entra", "model", a.get("models")),
            delegates_to=list(a.get("delegatesTo", [])), human_approval=a.get("requiresApproval"),
            credentials=[{"id": g.get("id", f"grant-{i}"), "type": "oauth", "created": g.get("createdDateTime"),
                          "last_used": last} for i, g in enumerate(grants)],
            last_activity=last, source="graph:servicePrincipals"))
    return out + models + _vendor_assets("entra", models)


def _okta(doc: dict, dom: list[str]) -> list[Asset]:
    out = [_tool_asset("okta", t, dom, name_key="label", url_key="url") for t in doc.get("tools", [])]
    for a in doc.get("apps", []):
        if str(a.get("status", "ACTIVE")).upper() != "ACTIVE":
            continue
        owner = (a.get("profile") or {}).get("owner") or {}
        login = owner.get("login")
        st = str(owner.get("status", "")).upper()
        gone = st in ("DEPROVISIONED", "SUSPENDED")
        status = "unknown" if not login else ("departed" if gone else "active")
        grants = a.get("grants") or []
        out.append(Asset(
            id=f"okta:agent:{a['id']}", kind="agent", name=a.get("label", a["id"]), platform="okta",
            owner=login, owner_status=status, owner_left_on=_day(owner.get("statusChanged")) if gone else None,
            # Okta OAuth2ScopeConsentGrant: source ADMIN | END_USER; userId for a user's consent, else createdBy.
            granted_by=_granted_by(grants, "scopeId", "source",
                                   lambda g: g.get("userId") or (g.get("createdBy") or {}).get("id")),
            scopes=[g.get("scopeId", "") for g in grants],
            data_classes=list(a.get("dataClasses", [])), uses=_ref("okta", "tool", a.get("tools")),
            human_approval=a.get("requiresApproval"),
            credentials=[{"id": g.get("id", f"grant-{i}"), "type": "oauth", "created": g.get("created"),
                          "last_used": g.get("lastUsed")} for i, g in enumerate(grants)],
            last_activity=max([g.get("lastUsed") or "" for g in grants] or [""]) or None, source="okta:apps"))
    return out


def _github(doc: dict, dom: list[str]) -> list[Asset]:
    out: list[Asset] = []
    for repo in doc.get("repos", []):
        rname = repo["full_name"]
        for m in repo.get("mcp_servers", []):
            a = _tool_asset("github", m, dom, id_key="name", url_key="url", verified_key="pinned", kind="mcp_server")
            a.source = f"{rname}/.mcp.json"
            out.append(a)
        for m in repo.get("models", []):
            out.append(_model_asset("github", m["id"], m.get("name", m["id"]), m.get("vendor")))
        for ag in repo.get("agents", []):
            tok = ag.get("token") or {}
            perms = tok.get("permissions") or {}
            out.append(Asset(
                id=f"github:agent:{rname}/{ag['name']}", kind="agent", name=ag["name"], platform="github",
                owner=ag.get("owner"), owner_status=("unknown" if not ag.get("owner") else
                                                     "active" if ag.get("owner_active", True) else "departed"),
                scopes=[f"{k}:{v}" for k, v in sorted(perms.items())],
                data_classes=list(ag.get("dataClasses", [])),
                uses=_ref("github", "mcp_server", ag.get("mcp_servers")) + _ref("github", "model", ag.get("models")),
                human_approval=ag.get("requiresApproval"),
                credentials=([{"id": tok.get("id", "token"), "type": tok.get("type", "oauth"),
                               "created": tok.get("created"), "last_used": tok.get("last_used")}] if tok else []),
                last_activity=tok.get("last_used"), source=f"{rname}/{ag.get('file', '')}"))
    models = [a for a in out if a.kind == "model"]
    return out + _vendor_assets("github", models)


def _bedrock(doc: dict, dom: list[str]) -> list[Asset]:
    models = [_model_asset("bedrock", m["modelId"], m.get("modelName", m["modelId"]), m.get("providerName"))
              for m in doc.get("models", [])]
    out: list[Asset] = []
    for a in doc.get("agents", []):
        tags = a.get("tags") or {}
        uses = []
        for g in a.get("actionGroups", []):
            t = Asset(id=f"bedrock:tool:{g['actionGroupName']}", kind="tool", name=g["actionGroupName"],
                      platform="bedrock", external=_is_external(g.get("apiEndpoint"), dom),
                      verified=g.get("verified"), capabilities=list(g.get("capabilities", [])),
                      source=g.get("executor", ""))
            out.append(t)
            uses.append(t.id)
        if a.get("foundationModel"):
            uses.append(f"bedrock:model:{a['foundationModel']}")
        role = a.get("agentResourceRoleArn", "")
        out.append(Asset(
            id=f"bedrock:agent:{a['agentId']}", kind="agent", name=a.get("agentName", a["agentId"]), platform="bedrock",
            owner=tags.get("owner"), owner_status=tags.get("owner_status", "active" if tags.get("owner") else "unknown"),
            scopes=list(a.get("rolePolicyActions", [])), data_classes=list(a.get("dataClasses", [])), uses=uses,
            human_approval=a.get("userConfirmation"),
            credentials=[{"id": role, "type": "iam_role", "last_used": a.get("roleLastUsed")}] if role else [],
            last_activity=a.get("roleLastUsed") or a.get("updatedAt"), source="bedrock:ListAgents"))
    return out + models + _vendor_assets("bedrock", models)


def _azure(doc: dict, dom: list[str]) -> list[Asset]:
    models = [_model_asset("azure_ai", d["name"], d.get("model", {}).get("name", d["name"]),
                           d.get("model", {}).get("publisher")) for d in doc.get("deployments", [])]
    out: list[Asset] = []
    for a in doc.get("agents", []):
        md = a.get("metadata") or {}
        uses = []
        for t in a.get("tools", []):
            ta = _tool_asset("azure_ai", t, dom, id_key="name")
            if ta.id not in {x.id for x in out}:
                out.append(ta)
            uses.append(ta.id)
        if a.get("model"):
            uses.append(f"azure_ai:model:{a['model']}")
        conns = a.get("connections") or []
        out.append(Asset(
            id=f"azure_ai:agent:{a['id']}", kind="agent", name=a.get("name", a["id"]), platform="azure_ai",
            owner=md.get("owner"), owner_status=md.get("owner_status", "active" if md.get("owner") else "unknown"),
            scopes=[s for c in conns for s in c.get("scopes", [])], data_classes=list(md.get("data_classes", [])),
            uses=uses, delegates_to=[f"{c['platform']}:agent:{c['id']}" for c in a.get("connectedAgents", [])],
            delegation_auth=(all(c.get("auth") for c in a.get("connectedAgents", []))
                             if a.get("connectedAgents") else None),
            human_approval=md.get("requires_approval"),
            credentials=[{"id": c.get("name", "conn"), "type": "oauth" if c.get("authType") == "OAuth2" else "key",
                          "created": c.get("created"), "last_used": c.get("lastUsed")} for c in conns],
            last_activity=max([c.get("lastUsed") or "" for c in conns] or [""]) or None, source="foundry:agents"))
    return out + models + _vendor_assets("azure_ai", models)


def _vertex(doc: dict, dom: list[str]) -> list[Asset]:
    models = []
    for e in doc.get("endpoints", []):
        for m in e.get("deployedModels", []):
            models.append(_model_asset("vertex", m["model"], m.get("displayName", m["model"]), m.get("publisher")))
    out = [_tool_asset("vertex", t, dom, name_key="displayName") for t in doc.get("tools", [])]
    sa_keys = {s["email"]: s.get("keys", []) for s in doc.get("serviceAccounts", [])}
    for a in doc.get("reasoningEngines", []):
        lab = a.get("labels") or {}
        sa = a.get("serviceAccount", "")
        creds = [{"id": f"{sa}/{k['id']}", "type": "sa_key", "last_used": k.get("lastUsed"),
                  "created": k.get("created")} for k in sa_keys.get(sa, [])]
        caps = []
        mem = a.get("memoryBank") or {}
        if mem and any(_is_external(w, dom) for w in mem.get("writtenFrom", [])):
            caps.append("memory_from_external")
        out.append(Asset(
            id=f"vertex:agent:{a['name']}", kind="agent", name=a.get("displayName", a["name"]), platform="vertex",
            owner=lab.get("owner"), owner_status=lab.get("owner-status", "active" if lab.get("owner") else "unknown"),
            scopes=list(a.get("iamRoles", [])), data_classes=list(a.get("dataClasses", [])),
            uses=_ref("vertex", "tool", a.get("tools")) + _ref("vertex", "model", a.get("models")),
            capabilities=caps, human_approval=a.get("requiresApproval"), credentials=creds,
            last_activity=a.get("updateTime"), source="vertex:reasoningEngines"))
    return out + models + _vendor_assets("vertex", models)


NORMALIZERS = {"entra": _entra, "okta": _okta, "github": _github, "bedrock": _bedrock, "azure_ai": _azure,
               "vertex": _vertex}


def load_export(path: str) -> dict:
    if os.path.getsize(path) > MAX_EXPORT_BYTES:
        raise ValueError(f"{path}: export larger than {MAX_EXPORT_BYTES} bytes")
    with open(path, encoding="utf-8") as fh:
        try:
            doc = json.load(fh)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}: not JSON ({exc.msg})") from exc
    if not isinstance(doc, dict) or doc.get("format") != EXPORT_FORMAT:
        raise ValueError(f"{path}: not a {EXPORT_FORMAT} file")
    if doc.get("format_version") != EXPORT_VERSION:
        raise ValueError(f"{path}: unsupported export version {doc.get('format_version')!r}")
    if doc.get("platform") not in NORMALIZERS:
        raise ValueError(f"{path}: unknown platform {doc.get('platform')!r}; known: {', '.join(NORMALIZERS)}")
    return doc


def normalize(doc: dict) -> list[Asset]:
    dom = [d.lower() for d in doc.get("org_domains", [])]
    try:
        return NORMALIZERS[doc["platform"]](doc, dom)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"{doc.get('platform')} export is missing or has a malformed field: {exc}") from exc
