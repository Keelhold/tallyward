"""Read-only connectors, in build order (`priority`): Microsoft Graph (Entra,
Agent 365), Purview/Defender for Cloud Apps, Okta (+ ISPM), Google Workspace,
GitHub Enterprise, AWS AgentCore/Bedrock + CloudTrail, OpenAI and Anthropic
compliance logs, Salesforce, Wiz; plus Azure AI Foundry and Google Vertex AI.

Six have an offline export parser today (entra, okta, github, bedrock,
azure_ai, vertex). The rest are specs only (`offline_normalizer=False`):
scopes and calls are documented, nothing parses or fetches yet.

PROTOTYPE STATUS, read before relying on this file:

* Every connector has two halves.
  - `normalize(export)` is real code. It turns a "tallyward-export" JSON file
    (one per platform, field names modelled on the platform's public API) into
    AI-BOM assets. `tallyward scan` runs only this half, fully offline.
  - `fetch_live()` is a STUB. It raises LiveAdapterNotBuilt and lists the read
    calls a real adapter would make. No network code exists in this module.
* The export field names follow the public API docs as understood on
  2026-12-10, simplified. They have NOT been checked against live tenants.
  Check each one against a real response before building the live adapter.
* Scopes listed under `read_only_scopes` are the least privilege we believe
  is enough. Entries marked "(confirm)" could not be confirmed and must be
  checked against the vendor's current permission reference.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from urllib.parse import urlparse

from .aibom import Asset

EXPORT_FORMAT = "tallyward-export"
EXPORT_VERSION = "0.1"
MAX_EXPORT_BYTES = 32 * 1024 * 1024


class LiveAdapterNotBuilt(NotImplementedError):
    """The live API half of a connector is not built in this prototype."""


@dataclass
class ConnectorSpec:
    platform: str
    title: str
    read_only_scopes: list[str]
    live_calls: list[str]
    never: list[str] = field(default_factory=list)
    notes: str = ""
    priority: int = 99          # build order (1 = first)
    offline_normalizer: bool = True   # False: spec only, no export parser yet

    def fetch_live(self, **_kwargs):
        raise LiveAdapterNotBuilt(
            f"{self.title}: the live adapter is a stub in this prototype. Export the data with your own read-only "
            f"tooling into a {EXPORT_FORMAT} file (platform '{self.platform}') and run `tallyward scan`. "
            f"A live adapter would call: {', '.join(self.live_calls)}")


SPECS: dict[str, ConnectorSpec] = {
    "entra": ConnectorSpec(
        "entra", "Microsoft Agent 365 + Entra Agent ID",
        ["Microsoft Graph application permission Application.Read.All",
         "Microsoft Graph application permission Directory.Read.All",
         "Microsoft Graph application permission AuditLog.Read.All (sign-in activity)",
         "Agent 365 registry read permission (confirm the exact name in Microsoft's Agent 365 docs)"],
        ["GET /servicePrincipals (agent identities)", "GET /servicePrincipals/{id}/owners",
         "GET /oauth2PermissionGrants", "GET /reports/servicePrincipalSignInActivities",
         "Agent 365 registry list (confirm endpoint)"],
        ["any *.ReadWrite.* permission", "admin consent on behalf of users"],
        "Stable Graph v1.0 APIs first. Entra Agent ID and Agent 365 registry APIs are beta: a live adapter must put "
        "them behind an explicit opt-in flag (e.g. --entra-agent-id-beta) and fall back to service principals.",
        priority=1),
    "purview": ConnectorSpec(
        "purview", "Microsoft Purview audit + Defender for Cloud Apps (agent activity)",
        ["Office 365 Management Activity API ActivityFeed.Read (confirm)",
         "Defender for Cloud Apps read-only API token (confirm role name)"],
        ["Management Activity API content blobs (Copilot / agent interaction records)",
         "Defender for Cloud Apps OAuth app inventory (read)"],
        ["any write or remediation permission"], "Activity source for last-activity and incident timelines.",
        priority=2, offline_normalizer=False),
    "okta": ConnectorSpec(
        "okta", "Okta (core API + ISPM AI-flagged OAuth grants)",
        ["okta.apps.read", "okta.users.read", "okta.logs.read", "okta.appGrants.read (confirm)",
         "Okta ISPM read access for AI-agent-flagged OAuth grants (add-on; confirm scope name)"],
        ["GET /api/v1/apps", "GET /api/v1/apps/{id}/grants", "GET /api/v1/users/{id}", "GET /api/v1/logs",
         "ISPM OAuth grant inventory with AI-agent flag (confirm endpoint)"],
        ["okta.*.manage scopes", "API tokens tied to a super-admin"],
        "Core API is the fallback when the customer has no ISPM licence.", priority=3),
    "workspace": ConnectorSpec(
        "workspace", "Google Workspace OAuth tokens + Cloud Logging",
        ["https://www.googleapis.com/auth/admin.directory.user.security (tokens.list; confirm least scope)",
         "https://www.googleapis.com/auth/admin.reports.audit.readonly", "roles/logging.viewer"],
        ["directory.tokens.list per user", "reports.activities.list (token, login)", "logging entries.list"],
        ["tokens.delete", "domain-wide delegation beyond the scopes listed"],
        "Grant data for the ghost-agent rule: which third-party agents hold broad user OAuth grants.",
        priority=4, offline_normalizer=False),
    "github": ConnectorSpec(
        "github", "GitHub Enterprise audit (actor:Copilot) + repo agent/MCP configs",
        ["GitHub App: Contents read-only", "GitHub App: Metadata read-only", "GitHub App: Members read-only (org)",
         "Enterprise audit log read (read:audit_log) for actor:Copilot events",
         "GitHub App: Copilot Business read-only (confirm permission name)"],
        ["GET /orgs/{org}/repos", "GET /repos/{o}/{r}/contents/.mcp.json (and other agent config paths)",
         "GET /enterprises/{e}/audit-log?phrase=actor:Copilot", "GET /orgs/{org}/copilot/billing/seats"],
        ["Contents write", "Administration write", "classic PATs with repo scope"], priority=5),
    "bedrock": ConnectorSpec(
        "bedrock", "AWS AgentCore Agent Registry + Bedrock agents + CloudTrail",
        ["bedrock:ListAgents", "bedrock:GetAgent", "bedrock:ListAgentActionGroups", "bedrock:GetAgentActionGroup",
         "bedrock:ListFoundationModels", "AgentCore registry List*/Get* (confirm action names)",
         "cloudtrail:LookupEvents", "iam:GetRole", "iam:ListAttachedRolePolicies", "iam:GetPolicyVersion"],
        ["ListAgents", "GetAgent", "ListAgentActionGroups", "ListFoundationModels",
         "AgentCore registry list (records, gateways, tools)",
         "CloudTrail LookupEvents for BOTH event sources: bedrock-agentcore and agent-registry",
         "iam:GetRole (RoleLastUsed)"],
        ["bedrock:Invoke*", "bedrock:Create*/Update*/Delete*", "iam:Pass*"],
        "Use a role with an explicit Deny on bedrock:Invoke* so the scanner can never run a model. Read both "
        "CloudTrail event source names; reading only one misses registry or runtime events.", priority=6),
    "openai_compliance": ConnectorSpec(
        "openai_compliance", "OpenAI Compliance Logs (enterprise workspaces)",
        ["Compliance API key with read-only log access (confirm)"], ["compliance logs list/download (confirm)"],
        ["admin keys that can change workspace settings"], priority=7, offline_normalizer=False),
    "anthropic_compliance": ConnectorSpec(
        "anthropic_compliance", "Anthropic Compliance API (enterprise organisations)",
        ["Compliance API read access (confirm)"], ["activity / audit log listing (confirm)"],
        ["admin keys that can change organisation settings"], priority=8, offline_normalizer=False),
    "salesforce": ConnectorSpec(
        "salesforce", "Salesforce Event Monitoring (Agentforce activity)",
        ["View Event Log Files", "API Enabled (read-only integration user)"],
        ["EventLogFile query", "connected app / OAuth token usage (read)"],
        ["Modify All Data", "Customize Application"], priority=9, offline_normalizer=False),
    "wiz": ConnectorSpec(
        "wiz", "Wiz (AI-SPM issues and toxic combinations as an evidence input)",
        ["Wiz partner API read scopes (read:issues, read:inventory; confirm via WIN)"],
        ["GraphQL issues query (AI-SPM)", "inventory query (AI services)"],
        ["any write or remediation scope"], "Input only; Tallyward signs evidence of Wiz findings, it does not "
        "replace them.", priority=10, offline_normalizer=False),
    "azure_ai": ConnectorSpec(
        "azure_ai", "Azure AI Foundry (agents, deployments, connections)",
        ["Azure RBAC built-in role Reader on the AI project's resource group",
         "Data-plane agent listing role (confirm: some agent list APIs need a role that can also invoke)"],
        ["GET agents (Foundry Agent Service)", "GET deployments", "GET connections (metadata only)"],
        ["Contributor or Owner", "listKeys on connections"], priority=11),
    "vertex": ConnectorSpec(
        "vertex", "Google Vertex AI (agent engines, endpoints, models)",
        ["roles/aiplatform.viewer", "roles/iam.securityReviewer"],
        ["projects.locations.reasoningEngines.list", "projects.locations.endpoints.list",
         "projects.getIamPolicy", "iam.serviceAccounts.keys.list"],
        ["roles/aiplatform.user", "roles/editor", "serviceAccountTokenCreator"], priority=12),
}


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


def _ref(platform: str, kind: str, ids) -> list[str]:
    return [f"{platform}:{kind}:{i}" for i in ids or []]


# ------------------------------------------------------------------ normalizers
def _entra(doc: dict, dom: list[str]) -> list[Asset]:
    out = [_tool_asset("entra", t, dom, name_key="displayName", verified_key="verifiedPublisher")
           for t in doc.get("tools", [])]
    models = [_model_asset("entra", m["id"], m.get("displayName", m["id"]), m.get("publisher"))
              for m in doc.get("models", [])]
    for a in doc.get("agents", []):
        owners = a.get("owners") or []
        owner = owners[0].get("userPrincipalName") if owners else None
        status = "unknown" if not owners else ("active" if owners[0].get("accountEnabled") else "departed")
        last = (a.get("signInActivity") or {}).get("lastSignInDateTime")
        grants = a.get("oauth2PermissionGrants") or []
        out.append(Asset(
            id=f"entra:agent:{a['id']}", kind="agent", name=a.get("displayName", a["id"]), platform="entra",
            owner=owner, owner_status=status,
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
        status = "unknown" if not login else ("departed" if st in ("DEPROVISIONED", "SUSPENDED") else "active")
        grants = a.get("grants") or []
        out.append(Asset(
            id=f"okta:agent:{a['id']}", kind="agent", name=a.get("label", a["id"]), platform="okta",
            owner=login, owner_status=status, scopes=[g.get("scopeId", "") for g in grants],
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
