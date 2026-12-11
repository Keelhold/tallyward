# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Google live read-only connector (Cloud): Agent Platform / Vertex AI agent
engines (reasoningEngines), Gemini Enterprise (Discovery Engine) engines and
agents, the project IAM bindings those agents' service accounts hold, and
user-managed service-account key metadata. Opt-in `--module workspace` reads
Workspace Admin SDK Reports activity (Gemini / Workspace Studio / token events)
with admin.reports.audit.readonly.

Credentials: Application Default Credentials through `google-auth` (pip install
google-auth): Workload Identity Federation (external_account config), an
attached service account on Cloud Run/GKE, or gcloud ADC. No service-account
key files are needed or recommended.

Metadata only. Endpoint and field names were read from Google Cloud docs and
the connector research notes on 2026-12-10; several are marked unverified.
NOT YET TESTED AGAINST A LIVE PROJECT.
"""
from __future__ import annotations

import datetime as dt
import os

from . import preflight as pf
from .base import ConnectorError, Response, Session, dig
from .manifest import AccessManifest, ApiCall, Permission
from .runner import Connector, grant_items

CRM = "https://cloudresourcemanager.googleapis.com/v3"
DE = "https://discoveryengine.googleapis.com"
IAM = "https://iam.googleapis.com/v1"
REPORTS = "https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications"
SCOPE_RO = "https://www.googleapis.com/auth/cloud-platform.read-only"
SCOPE_WS = "https://www.googleapis.com/auth/admin.reports.audit.readonly"
DOCS = "https://docs.cloud.google.com/"
WRITE_PROBES = ["aiplatform.reasoningEngines.update", "aiplatform.reasoningEngines.query",
                "discoveryengine.agents.update", "iam.serviceAccountKeys.create", "iam.serviceAccounts.actAs",
                "resourcemanager.projects.setIamPolicy"]
WORKSPACE_APPS = ["gemini_in_workspace_apps", "workspace_studio", "token"]


def build_manifest() -> AccessManifest:
    P, C = Permission, ApiCall
    perms = [
        P("aiplatform.reasoningEngines.list", "agent engines (roles/aiplatform.viewer)", True,
          DOCS + "iam/docs/roles-permissions/aiplatform"),
        P("discoveryengine.engines.list", "Gemini Enterprise apps (roles/discoveryengine.viewer)", False,
          DOCS + "iam/docs/roles-permissions/discoveryengine"),
        P("discoveryengine.agents.list", "Gemini Enterprise agents (v1alpha; Viewer may see only own agents)",
          False, DOCS + "iam/docs/roles-permissions/discoveryengine"),
        P("resourcemanager.projects.getIamPolicy", "IAM bindings of agent principals; audit-log config "
          "(roles/iam.securityReviewer)", True, DOCS + "resource-manager/reference/rest/v3/projects/getIamPolicy"),
        P("iam.serviceAccountKeys.list", "user-managed key metadata of agent service accounts", True,
          DOCS + "iam/docs/reference/rest/v1/projects.serviceAccounts.keys/list"),
        P("admin.reports.audit.readonly", "Workspace activity for Gemini, Workspace Studio and OAuth tokens", True,
          "https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list",
          module="workspace"),
    ]
    calls = [
        C("token", "SDK", "sdk:google-auth:refresh", "none", "Application Default Credentials (WIF or attached "
          "service account)", True, "https://google-auth.readthedocs.io/"),
        C("reasoning-engines", "GET", "https://{location}-aiplatform.googleapis.com/v1/projects/{project}/locations/"
          "{location}/reasoningEngines", "aiplatform.reasoningEngines.list", "agent engines", True,
          DOCS + "vertex-ai/docs/reference/rest/v1/projects.locations.reasoningEngines/list"),
        C("de-engines", "GET", DE + "/v1/projects/{project}/locations/{location}/collections/default_collection/engines",
          "discoveryengine.engines.list", "Gemini Enterprise apps", False,
          DOCS + "gemini/enterprise/docs/reference/rest"),
        C("de-agents", "GET", DE + "/v1alpha/projects/{project}/locations/{location}/collections/default_collection/"
          "engines/{engine}/assistants/default_assistant/agents", "discoveryengine.agents.list", "agents", False,
          DOCS + "gemini/enterprise/docs/register-and-manage-an-a2a-agent"),
        C("iam-policy", "POST", CRM + "/projects/{project}:getIamPolicy", "resourcemanager.projects.getIamPolicy",
          "bindings and audit configs", True, DOCS + "resource-manager/reference/rest/v3/projects/getIamPolicy"),
        C("test-permissions", "POST", CRM + "/projects/{project}:testIamPermissions", "none",
          "pre-flight: which manifest and write permissions the caller holds (needs no permission)", True,
          DOCS + "resource-manager/reference/rest/v3/projects/testIamPermissions"),
        C("sa-keys", "GET", IAM + "/projects/{project}/serviceAccounts/{email}/keys", "iam.serviceAccountKeys.list",
          "user-managed key ids and dates (never key material)", True,
          DOCS + "iam/docs/reference/rest/v1/projects.serviceAccounts.keys/list"),
        C("workspace-activity", "GET", REPORTS + "/{app}", "admin.reports.audit.readonly",
          "Workspace activity events (names, times, agent attribution)", True,
          "https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list",
          module="workspace"),
    ]
    return AccessManifest(
        platform="google", title="Google Agent Platform, Gemini Enterprise and Workspace audit",
        export_platform="vertex",
        auth_methods=["Application Default Credentials via google-auth: Workload Identity Federation, attached "
                      "service account, or gcloud ADC; no key files"],
        permissions=perms, calls=calls,
        forbidden_permissions=["resourcemanager.projects.setIamPolicy", "iam.serviceAccountKeys.create",
                               "iam.serviceAccounts.getAccessToken", "aiplatform.reasoningEngines.query"],
        modules={"workspace": "Workspace Reports API (admin.reports.audit.readonly; domain-wide delegation to a "
                              "reports-only admin, set TALLYWARD_GOOGLE_WORKSPACE_SUBJECT)"},
        fields_kept=["engine/agent names, display names, labels, service account, create/update times",
                     "IAM roles bound to agent service accounts and agent principals",
                     "service-account key ids, type and validity dates", "which services have Data Access logs on",
                     "Workspace event names and times, agent attribution flags (counts)"],
        never_collected=["prompts, responses, conversation or memory content", "agent instructions",
                         "service-account private keys", "Drive, Gmail, Chat or Meet data (no restricted scopes)"],
        egress=["{location}-aiplatform.googleapis.com", "discoveryengine.googleapis.com",
                "cloudresourcemanager.googleapis.com", "iam.googleapis.com", "sts.googleapis.com (WIF)",
                "admin.googleapis.com (workspace module)"],
        notes=["Google Agent Registry (agentregistry.viewer) is not read in v0.1: its REST paths were not verified.",
               "No AI or LLM is used to collect, normalise or judge anything."])


class GoogleAuth:
    """ADC through google-auth; swapped out in tests."""

    def __init__(self, scopes: list[str], subject: str | None = None):
        try:
            import google.auth
            import google.auth.transport.requests  # noqa: F401
        except ImportError as e:
            raise ConnectorError("the Google connector needs google-auth: pip install google-auth") from e
        self.creds, self.project = google.auth.default(scopes=scopes)
        if subject and hasattr(self.creds, "with_subject"):
            self.creds = self.creds.with_subject(subject)

    def token(self) -> str:
        import google.auth.transport.requests
        self.creds.refresh(google.auth.transport.requests.Request())
        return self.creds.token


class GoogleConnector(Connector):
    platform = "google"
    export_platform = "vertex"
    title = "Google"

    def __init__(self, options: dict | None = None, env: dict | None = None, auth=None):
        super().__init__(options)
        self.env = dict(os.environ if env is None else env)
        self.project = self.options.get("project") or self.env.get("GOOGLE_CLOUD_PROJECT")
        self.locations = list(self.options.get("regions") or ["us-central1"])
        self.de_locations = ["global"]
        self.auth = auth
        self.token: str | None = None
        self.lookback_days = int(self.options.get("lookback_days") or 7)

    def manifest(self) -> AccessManifest:
        return build_manifest()

    def _h(self):
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def authenticate(self, s: Session) -> None:
        if s.dry_run:
            s.call("token", "sdk:google-auth:refresh", lambda: Response(200), method="SDK")
            return
        scopes = [SCOPE_RO] + ([SCOPE_WS] if "workspace" in self.modules else [])
        auth = self.auth or GoogleAuth(scopes, self.env.get("TALLYWARD_GOOGLE_WORKSPACE_SUBJECT"))
        holder: dict = {}

        def refresh():
            try:
                holder["t"] = auth.token()
                return Response(200)
            except Exception as e:  # noqa: BLE001 - google-auth raises several types
                return Response(401, None, {}, f"auth:{type(e).__name__}")
        r = s.call("token", "sdk:google-auth:refresh", refresh, method="SDK")
        if not r.ok:
            raise ConnectorError(f"cannot get Google credentials ({r.error})")
        self.token = holder["t"]
        self.project = self.project or getattr(auth, "project", None)
        if not self.project:
            raise ConnectorError("no project: set --account PROJECT_ID or GOOGLE_CLOUD_PROJECT")

    def discover(self, s: Session) -> dict:
        return {"tenant": self.options.get("org") or self.project or "unknown", "project": self.project or "PROJECT"}

    def _pages(self, s, cid, url, key, params=None):
        out, params = [], dict(params or {})
        for _ in range(100):
            r = s.http_call(cid, "GET", url, params=params, headers=self._h(), count_key=key)
            if not r.ok or not isinstance(r.body, dict):
                break
            out += r.body.get(key) or []
            if not r.body.get("nextPageToken"):
                break
            params["pageToken"] = r.body["nextPageToken"]
        return out

    def collect(self, s: Session, scope: dict) -> dict:
        p = scope["project"]
        raw: dict = {"engines": [], "de_agents": [], "bindings": [], "audit_configs": [], "keys": {}, "workspace": {}}
        for loc in self.locations:
            for e in self._pages(s, "reasoning-engines", f"https://{loc}-aiplatform.googleapis.com/v1/projects/{p}/"
                                 f"locations/{loc}/reasoningEngines", "reasoningEngines", {"pageSize": 100}):
                raw["engines"].append({"name": e.get("name"), "displayName": e.get("displayName"),
                                       "labels": e.get("labels") or {}, "updateTime": e.get("updateTime"),
                                       "serviceAccount": dig(e, "spec.serviceAccount")})
        for loc in self.de_locations:
            base = f"{DE}/v1/projects/{p}/locations/{loc}/collections/default_collection/engines"
            for eng in self._pages(s, "de-engines", base, "engines"):
                eid = str(eng.get("name", "")).rsplit("/", 1)[-1]
                if not eid:
                    continue
                url = (f"{DE}/v1alpha/projects/{p}/locations/{loc}/collections/default_collection/engines/{eid}/"
                       "assistants/default_assistant/agents")
                for a in self._pages(s, "de-agents", url, "agents"):
                    raw["de_agents"].append({"name": a.get("name"), "displayName": a.get("displayName"),
                                             "state": a.get("state"), "engine": eid,
                                             "updateTime": a.get("updateTime")})
        r = s.http_call("iam-policy", "POST", f"{CRM}/projects/{p}:getIamPolicy", headers=self._h(),
                        json_body={"options": {"requestedPolicyVersion": 3}}, count_key="bindings")
        if r.ok and isinstance(r.body, dict):
            raw["bindings"] = [{"role": b.get("role"), "members": b.get("members") or []}
                               for b in r.body.get("bindings") or []]
            raw["audit_configs"] = r.body.get("auditConfigs") or []
        for sa in sorted({e["serviceAccount"] for e in raw["engines"] if e.get("serviceAccount")}):
            k = s.http_call("sa-keys", "GET", f"{IAM}/projects/{p}/serviceAccounts/{sa}/keys",
                            params={"keyTypes": "USER_MANAGED"}, headers=self._h(), count_key="keys")
            raw["keys"][sa] = [{"id": str(x.get("name", "")).rsplit("/", 1)[-1], "created": x.get("validAfterTime"),
                                "expires": x.get("validBeforeTime")} for x in (k.body or {}).get("keys") or []] \
                if k.ok else []
        if "workspace" in self.modules:
            start = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=self.lookback_days)).strftime(
                "%Y-%m-%dT%H:%M:%S.000Z")
            for app in WORKSPACE_APPS:
                items = self._pages(s, "workspace-activity", f"{REPORTS}/{app}", "items",
                                    {"startTime": start, "maxResults": 1000})
                tally: dict[str, int] = {}
                for it in items:
                    for ev in it.get("events") or []:
                        tally[str(ev.get("name"))] = tally.get(str(ev.get("name")), 0) + 1
                raw["workspace"][app] = {"activities": len(items), "by_event": dict(sorted(tally.items())),
                                         "agentic": sum(1 for it in items if it.get("isAgenticAction"))}
        raw["gaps"] = list(s.gaps)
        return raw

    def normalise(self, raw: dict, scope: dict) -> dict:
        doc = self.envelope(scope.get("tenant"))
        roles_of: dict[str, list[str]] = {}
        for b in raw.get("bindings") or []:
            for m in b["members"]:
                key = m.split(":", 1)[1] if m.startswith(("serviceAccount:", "user:", "group:")) else m
                roles_of.setdefault(key, []).append(b["role"])
        engines = []
        for e in raw.get("engines") or []:
            sa = e.get("serviceAccount") or ""
            engines.append({"name": e["name"], "displayName": e.get("displayName") or e["name"],
                            "kind": "agent-engine", "labels": e.get("labels") or {}, "serviceAccount": sa,
                            "iamRoles": sorted(roles_of.get(sa, [])), "updateTime": e.get("updateTime")})
        for a in raw.get("de_agents") or []:
            if a.get("name"):
                engines.append({"name": a["name"], "displayName": a.get("displayName") or a["name"],
                                "kind": "gemini-enterprise-agent", "labels": {}, "iamRoles": [],
                                "updateTime": a.get("updateTime"), "state": a.get("state")})
        doc["reasoningEngines"] = engines
        doc["serviceAccounts"] = [{"email": sa, "keys": keys} for sa, keys in sorted((raw.get("keys") or {}).items())]
        doc["endpoints"] = []
        doc["tools"] = []
        doc["agentPrincipalBindings"] = {m: sorted(r) for m, r in sorted(roles_of.items())
                                         if m.startswith("principal://agents.")}
        doc["workspaceActivity"] = raw.get("workspace") or {}
        doc["evidence_gaps"] = raw.get("gaps") or []
        return doc

    def preflight_checks(self, s: Session) -> tuple[list[pf.Item], str | None]:
        p = self.project
        m = self.manifest()
        gcp = [x for x in m.permission_names(self.modules) if "." in x and not x.startswith("admin.")]
        r = s.http_call("test-permissions", "POST", f"{CRM}/projects/{p}:testIamPermissions", headers=self._h(),
                        json_body={"permissions": gcp + WRITE_PROBES}, count_key="permissions")
        if not r.ok:
            return [pf.Item("identity", "identity", "BLOCK", f"cannot test permissions on {p} "
                                                             f"({r.error or r.status})")], None
        items = [pf.Item("identity", "identity", "PASS", f"credentials work for project {p}")]
        granted = set((r.body or {}).get("permissions") or [])
        ignore = {"admin.reports.audit.readonly"}
        items += [i for i in grant_items(granted | (ignore & set(m.permission_names(self.modules))), m, self.modules,
                                         write_markers=(".update", ".create", ".setIamPolicy", ".actAs", ".query"))]
        pol = s.http_call("iam-policy", "POST", f"{CRM}/projects/{p}:getIamPolicy", headers=self._h(),
                          json_body={"options": {"requestedPolicyVersion": 3}})
        cfgs = (pol.body or {}).get("auditConfigs") or [] if pol.ok else []
        on = {c.get("service") for c in cfgs if any(x.get("logType") == "DATA_READ"
                                                    for x in c.get("auditLogConfigs") or [])}
        missing = [svc for svc in ("aiplatform.googleapis.com", "discoveryengine.googleapis.com")
                   if svc not in on and "allServices" not in on]
        items.append(pf.Item("logging-data-access", "logging", "WARN" if missing else "PASS",
                             "Data Access audit logs are off (default) for: " + ", ".join(missing) +
                             "; agent data reads leave no record" if missing else
                             "Data Access logs are on for Agent Platform and Discovery Engine"))
        items.append(pf.Item("region", "region", "INFO", f"locations read: {', '.join(self.locations)} and global"))
        return items, ",".join(self.locations)
