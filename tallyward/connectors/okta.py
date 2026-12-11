# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Okta live read-only connector: apps and their OAuth scope grants, the System
Log for agent and token events, and (opt-in, Beta, SUPER_ADMIN today) the AI
Agent Registrations API (`--module ai-agents`).

Credentials: an API Services app using OAuth 2.0 client credentials with
private_key_jwt (OKTA_CLIENT_ID + TALLYWARD_OKTA_KEY_FILE, an RSA private key
whose public JWK is registered on the app), assigned the Read-Only
Administrator role. SSWS API tokens are refused. DPoP-bound apps are not
supported in v0.1 (switch DPoP off for this app).

Metadata only. Names follow developer.okta.com as read on 2026-12-10; NOT YET
TESTED AGAINST A LIVE ORG.
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import os
import time
import uuid

from . import preflight as pf
from .base import ConnectorError, Session, paginate_link
from .manifest import AccessManifest, ApiCall, Permission
from .runner import Connector, grant_items

DOCS = "https://developer.okta.com/docs/api/openapi/okta-management/management/tag/"
LOG_FILTER = 'eventType sw "app.oauth2.token" or eventType sw "agent_gateway" or eventType sw "app.ai_agent" ' \
             'or eventType sw "app.cross_app_access"'


def build_manifest() -> AccessManifest:
    P, C = Permission, ApiCall
    perms = [P("okta.apps.read", "list apps (agents and service apps)", True, DOCS + "Application/"),
             P("okta.appGrants.read", "OAuth scope consent grants per app", True, DOCS + "ApplicationGrants/"),
             P("okta.logs.read", "System Log events for tokens, agent gateway and AI agents", True,
               DOCS + "SystemLog/"),
             P("okta.aiAgents.read", "AI Agent Registrations API (Beta; needs SUPER_ADMIN today)", True,
               "https://developer.okta.com/docs/api/secures-ai/ai-agents", module="ai-agents")]
    calls = [C("token", "POST", "https://{domain}/oauth2/v1/token", "none", "client credentials with "
               "private_key_jwt", True, "https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/"
               "main/"),
             C("apps", "GET", "https://{domain}/api/v1/apps", "okta.apps.read", "apps", True, DOCS + "Application/"),
             C("app-grants", "GET", "https://{domain}/api/v1/apps/{id}/grants", "okta.appGrants.read", "grants", True,
               DOCS + "ApplicationGrants/"),
             C("logs", "GET", "https://{domain}/api/v1/logs", "okta.logs.read", "events (names, times, ids)", True,
               DOCS + "SystemLog/"),
             C("ai-agents", "GET", "https://{domain}/workload-principals/api/v1/ai-agents", "okta.aiAgents.read",
               "AI agent registrations (field names unverified)", False,
               "https://developer.okta.com/docs/api/secures-ai/ai-agents", module="ai-agents")]
    return AccessManifest(
        platform="okta", title="Okta apps, grants, System Log and AI agents", export_platform="okta",
        auth_methods=["API Services app, client credentials with private_key_jwt, Read-Only Administrator role"],
        permissions=perms, calls=calls,
        forbidden_permissions=["okta.apps.manage", "okta.users.manage", "okta.appGrants.manage",
                               "okta.aiAgents.manage", "okta.roles.manage"],
        modules={"ai-agents": "Okta for AI Agents registry (Beta API, subscription, SUPER_ADMIN; Early Access/Beta "
                              "terms may restrict competing products)"},
        fields_kept=["app id, label, status, sign-on mode, OAuth client id, created/updated, profile.owner",
                     "grant id, scope id, issuer, created", "System Log event type, time, actor id/type, target ids",
                     "AI agent id, name, status, owner reference"],
        never_collected=["user profiles beyond owner references", "client secrets or keys of other apps",
                         "System Log request bodies, IP addresses, geolocation, user agents"],
        egress=["{your-org}.okta.com (or your custom Okta domain)"],
        notes=["SSWS API tokens inherit the creating admin's full rights and are refused.",
               "No AI or LLM is used to collect, normalise or judge anything."])


def client_assertion(pem: bytes, client_id: str, audience: str, now: float | None = None) -> str:
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError as e:  # pragma: no cover
        raise ConnectorError("private_key_jwt needs the cryptography package") from e
    key = serialization.load_pem_private_key(pem, password=None)
    now = int(now if now is not None else time.time())
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    msg = f"{enc({'alg': 'RS256', 'typ': 'JWT'})}." + enc({"aud": audience, "iss": client_id, "sub": client_id,
                                                           "iat": now, "exp": now + 300, "jti": str(uuid.uuid4())})
    return msg + "." + base64.urlsafe_b64encode(key.sign(msg.encode(), padding.PKCS1v15(), hashes.SHA256())
                                                ).rstrip(b"=").decode()


class OktaConnector(Connector):
    platform = "okta"
    export_platform = "okta"
    title = "Okta"

    def __init__(self, options: dict | None = None, env: dict | None = None):
        super().__init__(options)
        self.env = dict(os.environ if env is None else env)
        self.domain = (self.options.get("okta_domain") or self.env.get("OKTA_DOMAIN") or "").strip("/")
        self.domain = self.domain.replace("https://", "")
        self.client_id = self.options.get("client_id") or self.env.get("OKTA_CLIENT_ID")
        self.lookback_days = int(self.options.get("lookback_days") or 7)
        self.token: str | None = None
        self.granted: set[str] = set()

    def manifest(self) -> AccessManifest:
        return build_manifest()

    def _base(self) -> str:
        return f"https://{self.domain or 'YOUR-ORG.okta.com'}"

    def _h(self) -> dict:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def authenticate(self, s: Session) -> None:
        if self.env.get("OKTA_API_TOKEN"):
            raise ConnectorError("OKTA_API_TOKEN (SSWS) is refused: use an API Services app with private_key_jwt")
        scopes = " ".join(self.manifest().permission_names(self.modules))
        url = f"{self._base()}/oauth2/v1/token"
        if s.dry_run:
            s.http_call("token", "POST", url, form={})
            return
        key = self.env.get("TALLYWARD_OKTA_KEY_FILE")
        if not (self.domain and self.client_id and key):
            raise ConnectorError("set --okta-domain (or OKTA_DOMAIN), OKTA_CLIENT_ID and TALLYWARD_OKTA_KEY_FILE")
        with open(key, "rb") as fh:
            assertion = client_assertion(fh.read(), self.client_id, url)
        r = s.http_call("token", "POST", url, form={
            "grant_type": "client_credentials", "scope": scopes,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": assertion})
        if not r.ok or not isinstance(r.body, dict) or not r.body.get("access_token"):
            hint = " (the app requires DPoP, which v0.1 does not support)" if "dpop" in str(r.error).lower() else ""
            raise ConnectorError(f"token request failed ({r.error or r.status}){hint}")
        self.token = r.body["access_token"]
        self.granted = set(str(r.body.get("scope") or "").split())

    def discover(self, s: Session) -> dict:
        return {"tenant": self.options.get("org") or self.domain or "unknown"}

    def collect(self, s: Session, scope: dict) -> dict:
        b = self._base()
        apps = list(paginate_link(s, "apps", f"{b}/api/v1/apps", params={"limit": 200}, headers=self._h()))
        raw: dict = {"apps": [], "grants": {}, "events": [], "agents": []}
        for a in apps:
            raw["apps"].append({"id": a.get("id"), "label": a.get("label"), "status": a.get("status"),
                                "signOnMode": a.get("signOnMode"), "created": a.get("created"),
                                "lastUpdated": a.get("lastUpdated"),
                                "client_id": ((a.get("credentials") or {}).get("oauthClient") or {}).get("client_id"),
                                "owner": (a.get("profile") or {}).get("owner") if isinstance(a.get("profile"), dict)
                                else None})
            if a.get("id"):
                raw["grants"][a["id"]] = list(paginate_link(s, "app-grants", f"{b}/api/v1/apps/{a['id']}/grants",
                                                            headers=self._h()))
        since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=self.lookback_days)).strftime(
            "%Y-%m-%dT%H:%M:%S.000Z")
        for e in paginate_link(s, "logs", f"{b}/api/v1/logs", params={"since": since, "filter": LOG_FILTER,
                                                                      "sortOrder": "ASCENDING", "limit": 1000},
                               headers=self._h(), max_pages=20):
            raw["events"].append({"eventType": e.get("eventType"), "published": e.get("published"),
                                  "actor": (e.get("actor") or {}).get("id"),
                                  "targets": [t.get("id") for t in e.get("target") or [] if t.get("id")]})
        if "ai-agents" in self.modules:
            raw["agents"] = [{"id": x.get("id"), "name": x.get("name") or (x.get("profile") or {}).get("name"),
                              "status": x.get("status"), "ownerOrn": x.get("ownerOrn")}
                             for x in paginate_link(s, "ai-agents", f"{b}/workload-principals/api/v1/ai-agents",
                                                    params={"limit": 200}, headers=self._h())]
        raw["gaps"] = list(s.gaps)
        return raw

    def normalise(self, raw: dict, scope: dict) -> dict:
        doc = self.envelope(scope.get("tenant"))
        last: dict[str, str] = {}
        for e in raw.get("events") or []:
            for k in [e.get("actor")] + (e.get("targets") or []):
                if k and (e.get("published") or "") > last.get(k, ""):
                    last[k] = e["published"]
        apps = []
        for a in raw.get("apps") or []:
            used = max(filter(None, [last.get(a.get("id") or ""), last.get(a.get("client_id") or "")]), default=None)
            entry = {"id": a["id"], "label": a.get("label") or a["id"], "status": a.get("status"), "kind": "app",
                     "signOnMode": a.get("signOnMode"),
                     "grants": [{"id": g.get("id"), "scopeId": g.get("scopeId"), "issuer": g.get("issuer"),
                                 "created": g.get("created"), "lastUsed": used}
                                for g in (raw.get("grants") or {}).get(a["id"], [])]}
            if isinstance(a.get("owner"), dict):
                entry["profile"] = {"owner": a["owner"]}
            apps.append(entry)
        for ag in raw.get("agents") or []:
            if ag.get("id"):
                apps.append({"id": f"ai-agent-{ag['id']}", "label": ag.get("name") or ag["id"], "kind": "ai_agent",
                             "status": ag.get("status") or "ACTIVE", "ownerOrn": ag.get("ownerOrn"), "grants": []})
        doc["apps"] = apps
        doc["tools"] = []
        by_type: dict[str, int] = {}
        for e in raw.get("events") or []:
            by_type[str(e.get("eventType"))] = by_type.get(str(e.get("eventType")), 0) + 1
        doc["activity"] = {"lookback_days": self.lookback_days, "events": len(raw.get("events") or []),
                           "by_event_type": dict(sorted(by_type.items()))}
        doc["evidence_gaps"] = raw.get("gaps") or []
        return doc

    def preflight_checks(self, s: Session) -> tuple[list[pf.Item], str | None]:
        items = [pf.Item("identity", "identity", "PASS", f"service app {self.client_id} on {self.domain}")]
        items += grant_items(self.granted, self.manifest(), self.modules, write_markers=(".manage",))
        r = s.http_call("logs", "GET", f"{self._base()}/api/v1/logs", params={"limit": 1}, headers=self._h())
        items.append(pf.Item("logging-system-log", "logging", "PASS" if r.ok else "WARN",
                             "System Log readable" if r.ok else f"System Log not readable ({r.error or r.status}); "
                             "assign the Read-Only Administrator role to the service app"))
        if "ai-agents" in self.modules:
            items.append(pf.Item("licence-ai-agents", "licence", "WARN", "AI Agent Registrations API is Beta, needs "
                                 "an Okta for AI Agents subscription and SUPER_ADMIN on the service app today"))
        return items, None
