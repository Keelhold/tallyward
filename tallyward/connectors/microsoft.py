# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Microsoft live read-only connector: Entra Agent ID (agent identities and
blueprints), service principals and their permissions, owners, sign-in and
directory audit logs; opt-in Defender advanced hunting `AgentsInfo`
(`--module defender`) and the Agent 365 package registry (`--module agent365`).

Credentials (no client secrets, ever):
  1. workload identity federation: AZURE_FEDERATED_TOKEN_FILE + AZURE_CLIENT_ID + AZURE_TENANT_ID
     (AKS workload identity, GitHub OIDC, any OIDC issuer you federated);
  2. certificate: AZURE_CLIENT_CERTIFICATE_PATH (PEM with key and certificate) + AZURE_CLIENT_ID +
     AZURE_TENANT_ID (needs the `cryptography` package);
  3. managed identity on an Azure host (IMDS), when TALLYWARD_AZURE_MANAGED_IDENTITY=1.
`templates/entra-setup.ps1` / `entra-setup.sh` create the single-tenant read-only app.

Metadata only: never message, mail, file, chat or Copilot interaction content;
the Defender query projects named metadata columns and never `Instructions`
(system prompt) or `RawAgentInfo`. Names follow Microsoft Learn as read on
2026-12-10; NOT YET TESTED AGAINST A LIVE TENANT.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import re
import time
import uuid

from ..openscan.aibom import parse_json
from . import preflight as pf
from .base import ConnectorError, Session, paginate_odata
from .manifest import AccessManifest, ApiCall, Permission
from .runner import Connector, grant_items

G = "https://graph.microsoft.com"
LOGIN = "https://login.microsoftonline.com"
IMDS = "http://169.254.169.254/metadata/identity/oauth2/token"
LEARN = "https://learn.microsoft.com/en-us/graph/api/"
PERMREF = "https://learn.microsoft.com/en-us/graph/permissions-reference"
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
WRITE_MARKERS = (".ReadWrite", ".Write", ".Send", ".Manage", "FullControl", "Mail.Read", "Files.Read",
                 "Chat.Read", "Sites.Read", "Notes.Read", "Calendars.Read")
FORBIDDEN = ["Directory.ReadWrite.All", "Application.ReadWrite.All", "AgentIdentity.ReadWrite.All",
             "RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All", "Mail.Read",
             "Files.Read.All", "Chat.Read.All", "Sites.Read.All"]
HUNTING_KQL = ("AgentsInfo | summarize arg_max(Timestamp, *) by AgentId | project AgentId, AgentName, Platform, "
               "SourceAgentId, EntraAgentId, EntraBlueprintId, Owners, PublishedStatus, LifecycleStatus, Model, "
               "DeclaredTools, McpServers, ConnectedAgents | take 5000")
SIGNIN_FIELDS = "id,createdDateTime,appId,servicePrincipalId,signInEventTypes,status,agent"


def _perm(name, purpose, src=PERMREF, verified=True, module="core"):
    return Permission(name, purpose, verified, src, module)


def _call(cid, method, url, perm, purpose, src, verified=True, module="core"):
    return ApiCall(cid, method, url, perm, purpose, verified, src, module)


def build_manifest() -> AccessManifest:
    perms = [
        _perm("AgentIdentity.Read.All", "list Entra agent identities", LEARN + "agentidentity-list"),
        _perm("AgentIdentityBlueprint.Read.All", "list agent identity blueprints", LEARN + "agentidentityblueprint-list"),
        _perm("Application.Read.All", "service principals, owners (ids), app role assignments",
              LEARN + "serviceprincipal-list"),
        _perm("User.Read.All", "owner userPrincipalName and accountEnabled (owner-departed check); without it Graph "
              "returns owners as bare ids", LEARN + "serviceprincipal-list-owners"),
        _perm("AuditLog.Read.All", "sign-in activity, service principal sign-ins, directory audits (metadata)",
              LEARN + "directoryaudit-list"),
        _perm("ThreatHunting.Read.All", "Defender advanced hunting, AgentsInfo table only (opt-in; the permission "
              "itself reads every hunting table)", LEARN + "security-security-runhuntingquery", module="defender"),
        _perm("CopilotPackages.Read.All", "Agent 365 package registry (needs an Agent 365 license)",
              "https://learn.microsoft.com/en-us/microsoft-365/copilot/extensibility/api/admin-settings/package/"
              "copilotpackages-list", module="agent365"),
    ]
    tok = "https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow"
    calls = [
        _call("token", "POST", LOGIN + "/{tenant}/oauth2/v2.0/token", "none",
              "exchange a federated token or certificate assertion for a 1-hour Graph token", tok),
        _call("token-managed-identity", "GET", IMDS, "none", "managed identity token on an Azure host",
              "https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/"
              "how-to-use-vm-token"),
        _call("agent-identities", "GET", G + "/v1.0/servicePrincipals/microsoft.graph.agentIdentity",
              "AgentIdentity.Read.All", "agent identities", LEARN + "agentidentity-list"),
        _call("blueprints", "GET", G + "/v1.0/applications/microsoft.graph.agentIdentityBlueprint",
              "AgentIdentityBlueprint.Read.All", "blueprints", LEARN + "agentidentityblueprint-list"),
        _call("service-principals", "GET", G + "/v1.0/servicePrincipals", "Application.Read.All",
              "classic service principals matched by --match", LEARN + "serviceprincipal-list"),
        _call("sp-owners", "GET", G + "/v1.0/servicePrincipals/{id}/owners", "Application.Read.All", "owners",
              LEARN + "serviceprincipal-list-owners"),
        _call("sp-app-roles", "GET", G + "/v1.0/servicePrincipals/{id}/appRoleAssignments", "Application.Read.All",
              "application permissions held", LEARN + "serviceprincipal-list-approleassignments"),
        _call("sp-delegated-grants", "GET", G + "/v1.0/servicePrincipals/{id}/oauth2PermissionGrants",
              "Application.Read.All", "delegated permission grants of this client (least permission not confirmed)",
              LEARN + "serviceprincipal-list-oauth2permissiongrants", verified=False),
        _call("resource-sp", "GET", G + "/v1.0/servicePrincipals/{id}", "Application.Read.All",
              "resolve app role ids to permission names", LEARN + "serviceprincipal-get"),
        _call("signin-activity", "GET", G + "/beta/reports/servicePrincipalSignInActivities", "AuditLog.Read.All",
              "last sign-in per app (beta; Entra ID P1/P2)",
              LEARN + "reportroot-list-serviceprincipalsigninactivities?view=graph-rest-beta"),
        _call("sign-ins", "GET", G + "/beta/auditLogs/signIns", "AuditLog.Read.All",
              "service principal and agent sign-ins (beta; metadata fields only)",
              LEARN + "signin-list?view=graph-rest-beta"),
        _call("directory-audits", "GET", G + "/v1.0/auditLogs/directoryAudits", "AuditLog.Read.All",
              "directory changes touching agents (activity names and target ids)", LEARN + "directoryaudit-list"),
        _call("hunting", "POST", G + "/v1.0/security/runHuntingQuery", "ThreatHunting.Read.All",
              "AgentsInfo metadata columns", LEARN + "security-security-runhuntingquery", module="defender"),
        _call("agent365-packages", "GET", G + "/v1.0/copilot/admin/catalog/packages", "CopilotPackages.Read.All",
              "Agent 365 package registry", "https://learn.microsoft.com/en-us/microsoft-365/copilot/extensibility/"
              "api/admin-settings/package/copilotpackages-list", module="agent365"),
    ]
    return AccessManifest(
        platform="microsoft", title="Microsoft Entra Agent ID, service principals and audit logs",
        export_platform="entra",
        auth_methods=["single-tenant app created by templates/entra-setup.ps1 (customer owns it)",
                      "workload identity federation (federated token file) or certificate assertion; "
                      "managed identity on Azure hosts; client secrets are refused"],
        permissions=perms, calls=calls, forbidden_permissions=FORBIDDEN,
        modules={"defender": "Defender advanced hunting AgentsInfo (ThreatHunting.Read.All, tenant-wide hunting)",
                 "agent365": "Agent 365 package registry (CopilotPackages.Read.All, Agent 365 license)"},
        fields_kept=["agent identity / blueprint / service principal ids, names, appId, enabled flag, tags",
                     "owner ids, userPrincipalName, accountEnabled",
                     "application permission names and delegated grant scopes with dates",
                     "last sign-in time; sign-in counts per principal and agent type; error codes",
                     "directory audit activity names, categories, results and target ids (counts)",
                     "Defender AgentsInfo metadata columns (no Instructions, no RawAgentInfo)",
                     "Agent 365 package ids, names, type, publisher, blocked flag, deployment scope"],
        never_collected=["mail, files, chats, Teams or SharePoint content", "Copilot interaction content",
                         "agent instructions / system prompts (Defender Instructions column)",
                         "IP addresses, locations and device details of sign-ins",
                         "client secrets or certificates of other apps (keyCredentials are not selected)"],
        egress=["login.microsoftonline.com", "graph.microsoft.com", "169.254.169.254 (managed identity only)"],
        notes=["Graph v1.0 first; beta is used only for sign-in data and is labeled as such.",
               "Directory.Read.All is deliberately not requested; GET /oauth2PermissionGrants (tenant-wide) needs it, "
               "so per-client grants are read instead.",
               "Agent sign-in filtering by agent type is beta-only and its documented example value is not in the "
               "enum; sign-ins are filtered by signInEventTypes and the agent block is kept as returned.",
               "No AI or LLM is used to collect, normalize or judge anything: plain API reads and fixed rules."])


# ------------------------------------------------------------------ token helpers
def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def jwt_claims(token: str) -> dict:
    """Payload of a JWT, unverified (used only to read our own token's `roles` and `tid`)."""
    try:
        part = token.split(".")[1]
        return parse_json(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)), "token")
    except (IndexError, ValueError):
        return {}


def certificate_assertion(pem: bytes, client_id: str, audience: str, now: float | None = None) -> str:
    """RS256 client assertion with an x5t#S256 header, from a PEM holding the key and the certificate."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError as e:  # pragma: no cover - cryptography is installed with the kel extra
        raise ConnectorError("certificate auth needs the cryptography package") from e
    key = serialization.load_pem_private_key(pem, password=None)
    m = re.search(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S)
    if not m:
        raise ConnectorError("certificate PEM must contain the certificate as well as the key")
    der = x509.load_pem_x509_certificate(m.group(0)).public_bytes(serialization.Encoding.DER)
    now = int(now if now is not None else time.time())
    header = {"alg": "RS256", "typ": "JWT", "x5t#S256": _b64u(hashlib.sha256(der).digest())}
    claims = {"aud": audience, "iss": client_id, "sub": client_id, "jti": str(uuid.uuid4()), "nbf": now,
              "iat": now, "exp": now + 600}
    signing = f"{_b64u(json.dumps(header).encode())}.{_b64u(json.dumps(claims).encode())}".encode("ascii")
    return signing.decode() + "." + _b64u(key.sign(signing, padding.PKCS1v15(), hashes.SHA256()))


# ------------------------------------------------------------------ connector
class MicrosoftConnector(Connector):
    platform = "microsoft"
    export_platform = "entra"
    title = "Microsoft"

    def __init__(self, options: dict | None = None, env: dict | None = None):
        super().__init__(options)
        self.env = dict(os.environ if env is None else env)
        self.tenant = self.options.get("tenant_id") or self.env.get("AZURE_TENANT_ID")
        self.client_id = self.options.get("client_id") or self.env.get("AZURE_CLIENT_ID")
        self.lookback_days = int(self.options.get("lookback_days") or 7)
        self.match = re.compile(self.options["match"]) if self.options.get("match") else None
        self.token: str | None = None

    def manifest(self) -> AccessManifest:
        return build_manifest()

    # --- auth
    def authenticate(self, s: Session) -> None:
        if s.dry_run:
            s.http_call("token", "POST", f"{LOGIN}/{self.tenant or 'TENANT'}/oauth2/v2.0/token", form={})
            return
        if self.env.get("AZURE_CLIENT_SECRET"):
            raise ConnectorError("AZURE_CLIENT_SECRET is set: client secrets are refused; use a federated "
                                 "credential, a certificate or a managed identity")
        if self.env.get("TALLYWARD_AZURE_MANAGED_IDENTITY") == "1":
            params = {"api-version": "2018-02-01", "resource": G}
            if self.client_id:
                params["client_id"] = self.client_id
            r = s.http_call("token-managed-identity", "GET", IMDS, params=params, headers={"Metadata": "true"})
        else:
            if not (self.tenant and self.client_id):
                raise ConnectorError("set AZURE_TENANT_ID and AZURE_CLIENT_ID (or --tenant-id/--client-id)")
            url = f"{LOGIN}/{self.tenant}/oauth2/v2.0/token"
            fed, cert = self.env.get("AZURE_FEDERATED_TOKEN_FILE"), self.env.get("AZURE_CLIENT_CERTIFICATE_PATH")
            if fed:
                with open(fed, encoding="utf-8") as fh:
                    assertion = fh.read().strip()
            elif cert:
                with open(cert, "rb") as fh:
                    assertion = certificate_assertion(fh.read(), self.client_id, url)
            else:
                raise ConnectorError("no ambient credential: set AZURE_FEDERATED_TOKEN_FILE (workload identity) or "
                                     "AZURE_CLIENT_CERTIFICATE_PATH, or TALLYWARD_AZURE_MANAGED_IDENTITY=1")
            r = s.http_call("token", "POST", url, form={
                "client_id": self.client_id, "grant_type": "client_credentials", "scope": G + "/.default",
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion})
        if not r.ok or not isinstance(r.body, dict) or not r.body.get("access_token"):
            raise ConnectorError(f"token request failed ({r.error or r.status})")
        self.token = r.body["access_token"]
        self.tenant = self.tenant or jwt_claims(self.token).get("tid")

    def _h(self, extra: dict | None = None) -> dict:
        h = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        h.update(extra or {})
        return h

    def _list(self, s, cid, url, params=None, extra=None):
        return list(paginate_odata(s, cid, url, params=params, headers=self._h(extra)))

    # --- discover / collect
    def discover(self, s: Session) -> dict:
        return {"tenant": self.options.get("org") or self.tenant or "unknown", "tenant_id": self.tenant}

    def collect(self, s: Session, scope: dict) -> dict:
        since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=self.lookback_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        raw: dict = {"agents": [], "blueprints": [], "sps": [], "owners": {}, "app_roles": {}, "grants": {},
                     "role_names": {}, "signin_activity": {}, "signins": [], "audits": [], "hunting": [],
                     "packages": []}
        raw["agents"] = self._list(s, "agent-identities", G + "/v1.0/servicePrincipals/microsoft.graph.agentIdentity",
                                   {"$select": "id,displayName,agentIdentityBlueprintId,createdByAppId,"
                                               "accountEnabled,servicePrincipalType,tags", "$top": 100})
        raw["blueprints"] = self._list(s, "blueprints", G + "/v1.0/applications/microsoft.graph.agentIdentityBlueprint",
                                       {"$select": "id,appId,displayName,createdDateTime", "$top": 100})
        if self.match:
            sps = self._list(s, "service-principals", G + "/v1.0/servicePrincipals",
                             {"$select": "id,appId,displayName,servicePrincipalType,tags,accountEnabled", "$top": 100})
            raw["sps"] = [x for x in sps if self.match.search(str(x.get("displayName", "")))]
        for p in raw["agents"] + raw["sps"]:
            pid = p.get("id")
            if not pid:
                continue
            raw["owners"][pid] = self._list(s, "sp-owners", f"{G}/v1.0/servicePrincipals/{pid}/owners",
                                            {"$select": "id,userPrincipalName,accountEnabled"})
            raw["app_roles"][pid] = self._list(s, "sp-app-roles", f"{G}/v1.0/servicePrincipals/{pid}/appRoleAssignments")
            raw["grants"][pid] = self._list(s, "sp-delegated-grants",
                                            f"{G}/v1.0/servicePrincipals/{pid}/oauth2PermissionGrants")
        for rid in sorted({a.get("resourceId") for v in raw["app_roles"].values() for a in v if a.get("resourceId")}):
            r = s.http_call("resource-sp", "GET", f"{G}/v1.0/servicePrincipals/{rid}",
                            params={"$select": "id,appId,displayName,appRoles"}, headers=self._h())
            if r.ok and isinstance(r.body, dict):
                for role in r.body.get("appRoles") or []:
                    raw["role_names"][role.get("id")] = role.get("value")
        for x in self._list(s, "signin-activity", G + "/beta/reports/servicePrincipalSignInActivities"):
            t = (x.get("lastSignInActivity") or {}).get("lastSignInDateTime")
            if x.get("appId") and t:
                raw["signin_activity"][x["appId"]] = t
        raw["signins"] = [{"servicePrincipalId": x.get("servicePrincipalId"), "appId": x.get("appId"),
                           "createdDateTime": x.get("createdDateTime"),
                           "agentType": (x.get("agent") or {}).get("agentType"),
                           "errorCode": (x.get("status") or {}).get("errorCode")}
                          for x in self._list(s, "sign-ins", G + "/beta/auditLogs/signIns", {
                              "$filter": f"createdDateTime ge {since} and signInEventTypes/any(t: t eq "
                                         "'servicePrincipal')", "$select": SIGNIN_FIELDS, "$top": 1000},
                              {"Prefer": "include-unknown-enum-members"})]
        raw["audits"] = [{"activity": x.get("activityDisplayName"), "category": x.get("category"),
                          "result": x.get("result"), "at": x.get("activityDateTime"),
                          "targets": [t.get("id") for t in x.get("targetResources") or [] if t.get("id")]}
                         for x in self._list(s, "directory-audits", G + "/v1.0/auditLogs/directoryAudits",
                                             {"$filter": f"activityDateTime ge {since} and category eq "
                                                         "'ApplicationManagement'", "$top": 999})]
        if "defender" in self.modules:
            r = s.http_call("hunting", "POST", G + "/v1.0/security/runHuntingQuery", headers=self._h(),
                            json_body={"Query": HUNTING_KQL}, count_key="results")
            raw["hunting"] = (r.body or {}).get("results") or [] if r.ok else []
        if "agent365" in self.modules:
            raw["packages"] = [{k: x.get(k) for k in ("id", "displayName", "type", "publisher", "isBlocked",
                                                      "platform", "appId", "agentIdentityId",
                                                      "lastModifiedDateTime", "elementTypes")}
                               for x in self._list(s, "agent365-packages", G + "/v1.0/copilot/admin/catalog/packages")]
        raw["gaps"] = list(s.gaps)
        return raw

    # --- export
    def normalise(self, raw: dict, scope: dict) -> dict:
        doc = self.envelope(scope.get("tenant"))
        names = raw.get("role_names") or {}
        last_signin: dict[str, str] = {}
        counts: dict[str, int] = {}
        for x in raw.get("signins") or []:
            sp = x.get("servicePrincipalId")
            if sp:
                counts[sp] = counts.get(sp, 0) + 1
                if (x.get("createdDateTime") or "") > last_signin.get(sp, ""):
                    last_signin[sp] = x["createdDateTime"]
        hunt = {str(h.get("EntraAgentId")): h for h in raw.get("hunting") or [] if h.get("EntraAgentId")}
        agents = []
        for kind, items in (("agentIdentity", raw.get("agents") or []), ("servicePrincipal", raw.get("sps") or [])):
            for p in items:
                pid = p.get("id")
                if not pid:
                    continue
                grants = [{"id": g.get("id"), "scope": g.get("scope", ""), "createdDateTime": g.get("startTime"),
                           "type": "delegated", "consentType": g.get("consentType")}
                          for g in (raw.get("grants") or {}).get(pid, [])]
                grants += [{"id": a.get("id"), "scope": names.get(a.get("appRoleId")) or a.get("appRoleId", ""),
                            "createdDateTime": a.get("createdDateTime"), "type": "appRole",
                            "resource": a.get("resourceDisplayName")}
                           for a in (raw.get("app_roles") or {}).get(pid, [])]
                owners = []
                for o in (raw.get("owners") or {}).get(pid, []):
                    if o.get("userPrincipalName") is None and o.get("accountEnabled") is None:
                        owners.append({"id": o.get("id"), "type": o.get("@odata.type")})  # service owner or no read
                    else:
                        owners.append({"id": o.get("id"), "userPrincipalName": o.get("userPrincipalName"),
                                       "accountEnabled": o.get("accountEnabled")})
                owners.sort(key=lambda o: "userPrincipalName" not in o)  # a human owner first, if any
                a = {"id": pid, "displayName": p.get("displayName") or pid, "kind": kind,
                     "appId": p.get("appId"), "accountEnabled": p.get("accountEnabled"),
                     "agentIdentityBlueprintId": p.get("agentIdentityBlueprintId"),
                     "owners": [o for o in owners if "userPrincipalName" in o],
                     "nonUserOwners": [o for o in owners if "userPrincipalName" not in o],
                     "oauth2PermissionGrants": grants, "signInCount": counts.get(pid, 0)}
                last = max(filter(None, [(raw.get("signin_activity") or {}).get(p.get("appId") or ""),
                                         last_signin.get(pid)]), default=None)
                if last:
                    a["signInActivity"] = {"lastSignInDateTime": last}
                h = hunt.pop(pid, None)
                if h:
                    a["defender"] = _hunt_view(h)
                agents.append(a)
        for h in raw.get("hunting") or []:  # Defender agents with no Entra identity seen above
            if str(h.get("EntraAgentId")) in hunt or not h.get("EntraAgentId"):
                # Defender gives owner names but not whether the account is enabled: keep them aside so the
                # scan reports the owner as unknown rather than guessing active or departed
                named = [o for o in _as_list(h.get("Owners")) if isinstance(o, str)]
                agents.append({"id": f"defender-{h.get('AgentId')}", "displayName": h.get("AgentName") or
                               str(h.get("AgentId")), "kind": "defenderAgent", "owners": [], "defenderOwners": named,
                               "oauth2PermissionGrants": [], "defender": _hunt_view(h)})
        doc["agents"] = agents
        doc["tools"] = []
        doc["models"] = []
        doc["blueprints"] = [{k: b.get(k) for k in ("id", "appId", "displayName", "createdDateTime")}
                             for b in raw.get("blueprints") or []]
        doc["agent365Packages"] = raw.get("packages") or []
        by_activity: dict[str, int] = {}
        for x in raw.get("audits") or []:
            by_activity[str(x.get("activity"))] = by_activity.get(str(x.get("activity")), 0) + 1
        doc["activity"] = {"lookback_days": self.lookback_days, "signins": len(raw.get("signins") or []),
                           "signin_agent_types": _tally(x.get("agentType") for x in raw.get("signins") or []),
                           "directory_audits": len(raw.get("audits") or []), "by_activity": by_activity}
        doc["evidence_gaps"] = raw.get("gaps") or []
        return doc

    # --- pre-flight
    def preflight_checks(self, s: Session) -> tuple[list[pf.Item], str | None]:
        claims = jwt_claims(self.token or "")
        items = [pf.Item("identity", "identity", "PASS",
                         f"token for app {claims.get('appid') or claims.get('azp') or self.client_id} in tenant "
                         f"{claims.get('tid') or self.tenant}")]
        granted = set(claims.get("roles") or [])
        if not granted:
            items.append(pf.Item("permissions-none", "permissions", "WARN",
                                 "the token carries no application permissions (admin consent missing?)"))
        items += grant_items(granted, self.manifest(), self.modules, write_markers=WRITE_MARKERS)
        r = s.http_call("sign-ins", "GET", G + "/beta/auditLogs/signIns", params={"$top": 1}, headers=self._h())
        if r.ok:
            items.append(pf.Item("licence-signin-logs", "licence", "PASS", "sign-in logs readable (Entra ID P1/P2)"))
        else:
            items.append(pf.Item("licence-signin-logs", "licence", "WARN",
                                 f"sign-in logs not readable ({r.error or r.status}); Graph sign-in logs need Entra "
                                 "ID P1/P2 and AuditLog.Read.All. Agent activity will be an evidence gap."))
        if "agent365" in self.modules:
            r = s.http_call("agent365-packages", "GET", G + "/v1.0/copilot/admin/catalog/packages",
                            params={"$top": 1}, headers=self._h())
            items.append(pf.Item("licence-agent365", "licence", "PASS" if r.ok else "WARN",
                                 "Agent 365 registry readable" if r.ok else
                                 f"Agent 365 registry not readable ({r.error or r.status}); it needs an Agent 365 "
                                 "license and CopilotPackages.Read.All"))
        if "defender" in self.modules:
            items.append(pf.Item("permissions-hunting-scope", "permissions", "WARN",
                                 "ThreatHunting.Read.All can read every advanced hunting table; Tallyward queries "
                                 "only AgentsInfo, but the grant itself is tenant-wide"))
        else:
            items.append(pf.Item("logging-defender", "logging", "INFO",
                                 "Defender AgentsInfo not used (enable with --module defender)"))
        items.append(pf.Item("logging-purview", "logging", "INFO",
                             "Purview audit (CopilotInteraction records) is not read in v0.1; check that unified "
                             "audit logging is on for Copilot Studio and Foundry agents"))
        region = claims.get("tenant_region_scope")
        items.append(pf.Item("region", "region", "INFO", f"tenant region scope: {region or 'not in token'}"))
        return items, region


def _as_list(v):
    if isinstance(v, list):
        return v
    if isinstance(v, str) and v.startswith("["):
        try:
            return parse_json(v, "list")
        except ValueError:
            return []
    return [v] if v else []


def _tally(values) -> dict:
    out: dict[str, int] = {}
    for v in values:
        out[str(v)] = out.get(str(v), 0) + 1
    return dict(sorted(out.items()))


def _hunt_view(h: dict) -> dict:
    return {"agentId": h.get("AgentId"), "platform": h.get("Platform"), "publishedStatus": h.get("PublishedStatus"),
            "lifecycleStatus": h.get("LifecycleStatus"), "model": h.get("Model"),
            "declaredTools": len(_as_list(h.get("DeclaredTools"))), "mcpServers": len(_as_list(h.get("McpServers"))),
            "connectedAgents": len(_as_list(h.get("ConnectedAgents")))}
