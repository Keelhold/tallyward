# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Read-only connectors, in build order (`priority`): Microsoft Graph (Entra,
Agent 365), Purview/Defender for Cloud Apps, Okta (+ ISPM), Google Workspace,
GitHub Enterprise, AWS AgentCore/Bedrock + CloudTrail, OpenAI and Anthropic
compliance logs, Salesforce, Wiz; plus Azure AI Foundry and Google Vertex AI.

Six have an offline export parser today (entra, okta, github, bedrock,
azure_ai, vertex). The rest are specs only (`offline_normalizer=False`):
scopes and calls are documented, nothing parses or fetches yet.

PROTOTYPE STATUS, read before relying on this file:

* Every connector has two halves.
  - `normalize(export)` is real code (open, in tallyward/openscan/exports.py). It turns a "tallyward-export" JSON file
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

from dataclasses import dataclass, field

# The offline export parsers are open (Apache-2.0) and live in tallyward/openscan/exports.py.
# They are re-exported here so existing imports keep working.
from ..openscan.exports import (  # noqa: F401
    EXPORT_FORMAT, EXPORT_VERSION, MAX_EXPORT_BYTES, NORMALIZERS, load_export, normalize,
)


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
