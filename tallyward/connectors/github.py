# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""GitHub live read-only connector: org GitHub App installations, fine-grained
PATs with org access, Actions permissions, Copilot settings and seat activity,
the org audit log (Enterprise Cloud) and repository MCP configs you name.

Credentials: a read-only GitHub App (TALLYWARD_GITHUB_APP_ID +
TALLYWARD_GITHUB_APP_KEY_FILE + --installation-id; 1-hour installation tokens)
or an ambient GITHUB_TOKEN (for example the Actions job token). Classic PATs
work but are discouraged; the pre-flight blocks write scopes.

Metadata only: no code, no Copilot prompts or session content, no audit-log
request bodies. Names follow docs.github.com as read on 2026-12-10; NOT YET
TESTED AGAINST A LIVE ORG.
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import os
import time

from ..openscan.recipes import _mcp_servers
from . import preflight as pf
from .base import ConnectorError, Session, paginate_link
from .manifest import AccessManifest, ApiCall, Permission
from .runner import Connector

API = "https://api.github.com"
DOCS = "https://docs.github.com/en/rest/"
VERSION = "2022-11-28"
# Fine-grained permission keys as they appear in an installation token response (key: level).
WANT = {"administration": "read", "organization_personal_access_tokens": "read",
        "organization_copilot_seat_management": "read", "contents": "read", "metadata": "read"}
WRITE_SCOPES = ("repo", "admin:org", "write:org", "workflow", "delete_repo", "admin:enterprise", "write:packages")


def build_manifest() -> AccessManifest:
    P = Permission
    perms = [
        P("Administration: read (organization)", "installations, Actions permissions, audit log, Copilot settings",
          True, DOCS + "authentication/permissions-required-for-github-apps"),
        P("Personal access tokens: read (organization)", "fine-grained PATs with org access (GitHub Apps only)",
          True, DOCS + "orgs/personal-access-tokens"),
        P("GitHub Copilot Business: read (organization)", "Copilot settings and seat activity (with Administration)",
          True, DOCS + "copilot/copilot-user-management"),
        P("Contents: read (repository)", "the .mcp.json files of repositories you name with --mcp-repo", True,
          DOCS + "repos/contents"),
        P("Metadata: read (repository)", "mandatory for every GitHub App", True,
          DOCS + "authentication/permissions-required-for-github-apps"),
    ]
    C = ApiCall
    calls = [
        C("app-token", "POST", API + "/app/installations/{id}/access_tokens", "none",
          "exchange the app JWT for a 1-hour installation token", True, DOCS + "apps/apps"),
        C("installations", "GET", API + "/orgs/{org}/installations", "Administration: read (organization)",
          "GitHub Apps installed in the org", True, DOCS + "orgs/orgs"),
        C("pats", "GET", API + "/orgs/{org}/personal-access-tokens", "Personal access tokens: read (organization)",
          "fine-grained PATs", True, DOCS + "orgs/personal-access-tokens"),
        C("actions-permissions", "GET", API + "/orgs/{org}/actions/permissions", "Administration: read (organization)",
          "allowed actions", True, DOCS + "actions/permissions"),
        C("actions-workflow", "GET", API + "/orgs/{org}/actions/permissions/workflow",
          "Administration: read (organization)", "default GITHUB_TOKEN permissions", True, DOCS + "actions/permissions"),
        C("copilot-billing", "GET", API + "/orgs/{org}/copilot/billing", "GitHub Copilot Business: read (organization)",
          "Copilot org settings (public preview)", True, DOCS + "copilot/copilot-user-management"),
        C("copilot-seats", "GET", API + "/orgs/{org}/copilot/billing/seats",
          "GitHub Copilot Business: read (organization)", "seat activity dates (public preview)", True,
          DOCS + "copilot/copilot-user-management"),
        C("audit-log", "GET", API + "/orgs/{org}/audit-log", "Administration: read (organization)",
          "audit event names, times, actors (Enterprise Cloud only)", True,
          "https://docs.github.com/en/enterprise-cloud@latest/rest/orgs/orgs"),
        C("mcp-config", "GET", API + "/repos/{owner}/{repo}/contents/.mcp.json", "Contents: read (repository)",
          "MCP server config of a named repository", True, DOCS + "repos/contents"),
    ]
    return AccessManifest(
        platform="github", title="GitHub org apps, tokens, Actions, Copilot and audit log", export_platform="github",
        auth_methods=["read-only GitHub App installation token (1 hour) from TALLYWARD_GITHUB_APP_ID + "
                      "TALLYWARD_GITHUB_APP_KEY_FILE", "ambient GITHUB_TOKEN (e.g. the Actions job token)"],
        permissions=perms, calls=calls,
        forbidden_permissions=["Administration: write", "Contents: write", "Members: write", "Workflows: write"],
        fields_kept=["app slugs, installation ids, permissions, repository selection, dates",
                     "fine-grained PAT ids, names, owner login, permissions, expiry, last-used time",
                     "Actions allowed-actions and default workflow permissions", "Copilot settings; seat counts and "
                     "last-activity dates (no editor content)", "audit event action, time, actor, actor_is_agent "
                     "(counts per action)", "MCP server names, URLs or commands, pinned flag"],
        never_collected=["source code and file contents other than .mcp.json of repositories you name",
                         "Copilot prompts, suggestions, session records", "token values",
                         "audit-log request bodies and IP addresses"],
        egress=["api.github.com"],
        notes=["Audit log needs GitHub Enterprise Cloud; elsewhere it is recorded as an evidence gap.",
               "No AI or LLM is used to collect, normalise or judge anything."])


def app_jwt(app_id: str, pem: bytes, now: float | None = None) -> str:
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError as e:  # pragma: no cover
        raise ConnectorError("GitHub App auth needs the cryptography package") from e
    key = serialization.load_pem_private_key(pem, password=None)
    now = int(now if now is not None else time.time())
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    msg = f"{enc({'alg': 'RS256', 'typ': 'JWT'})}.{enc({'iat': now - 60, 'exp': now + 540, 'iss': str(app_id)})}"
    sig = key.sign(msg.encode(), padding.PKCS1v15(), hashes.SHA256())
    return msg + "." + base64.urlsafe_b64encode(sig).rstrip(b"=").decode()


class GithubConnector(Connector):
    platform = "github"
    export_platform = "github"
    title = "GitHub"

    def __init__(self, options: dict | None = None, env: dict | None = None):
        super().__init__(options)
        self.env = dict(os.environ if env is None else env)
        self.org = self.options.get("github_org") or self.options.get("org")
        self.token: str | None = None
        self.granted: dict | None = None
        self.lookback_days = int(self.options.get("lookback_days") or 7)

    def manifest(self) -> AccessManifest:
        return build_manifest()

    def _h(self, accept: str = "application/vnd.github+json") -> dict:
        h = {"Accept": accept, "X-GitHub-Api-Version": VERSION}
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        return h

    def authenticate(self, s: Session) -> None:
        if not self.org:
            raise ConnectorError("--github-org is required")
        app_id, key_file = self.env.get("TALLYWARD_GITHUB_APP_ID") or self.options.get("app_id"), \
            self.env.get("TALLYWARD_GITHUB_APP_KEY_FILE")
        inst = self.options.get("installation_id")
        if app_id and key_file and inst:
            jwt = "dry-run"
            if not s.dry_run:
                with open(key_file, "rb") as fh:
                    jwt = app_jwt(app_id, fh.read())
            r = s.http_call("app-token", "POST", f"{API}/app/installations/{inst}/access_tokens",
                            headers={"Authorization": f"Bearer {jwt}", "Accept": "application/vnd.github+json",
                                     "X-GitHub-Api-Version": VERSION}, json_body={})
            if s.dry_run:
                return
            if not r.ok or not isinstance(r.body, dict) or not r.body.get("token"):
                raise ConnectorError(f"installation token request failed ({r.error or r.status})")
            self.token, self.granted = r.body["token"], dict(r.body.get("permissions") or {})
        elif self.env.get("GITHUB_TOKEN"):
            self.token = self.env["GITHUB_TOKEN"]
        elif not s.dry_run:
            raise ConnectorError("set TALLYWARD_GITHUB_APP_ID, TALLYWARD_GITHUB_APP_KEY_FILE and --installation-id, "
                                 "or GITHUB_TOKEN")

    def discover(self, s: Session) -> dict:
        return {"tenant": self.org}

    def _get(self, s, cid, path, params=None, accept="application/vnd.github+json"):
        return s.http_call(cid, "GET", API + path, params=params, headers=self._h(accept))

    def collect(self, s: Session, scope: dict) -> dict:
        o = self.org
        raw: dict = {"installations": list(paginate_link(s, "installations", f"{API}/orgs/{o}/installations",
                                                         params={"per_page": 100}, headers=self._h(),
                                                         items_key="installations")),
                     "pats": list(paginate_link(s, "pats", f"{API}/orgs/{o}/personal-access-tokens",
                                                params={"per_page": 100}, headers=self._h()))}
        for cid, path in (("actions-permissions", "/actions/permissions"),
                          ("actions-workflow", "/actions/permissions/workflow"), ("copilot-billing", "/copilot/billing")):
            r = self._get(s, cid, f"/orgs/{o}{path}")
            raw[cid] = r.body if r.ok and isinstance(r.body, dict) else None
        raw["seats"] = list(paginate_link(s, "copilot-seats", f"{API}/orgs/{o}/copilot/billing/seats",
                                          params={"per_page": 100}, headers=self._h(), items_key="seats"))
        since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=self.lookback_days)).strftime("%Y-%m-%d")
        raw["audit"] = [{"action": e.get("action"), "at": e.get("@timestamp"), "actor": e.get("actor"),
                         "actor_is_agent": e.get("actor_is_agent")}
                        for e in paginate_link(s, "audit-log", f"{API}/orgs/{o}/audit-log",
                                               params={"phrase": f"created:>={since}", "per_page": 100},
                                               headers=self._h(), max_pages=10)]
        raw["mcp"] = {}
        for full in self.options.get("mcp_repos") or []:
            owner, _, repo = full.partition("/")
            r = self._get(s, "mcp-config", f"/repos/{owner}/{repo}/contents/.mcp.json",
                          accept="application/vnd.github.raw+json")
            raw["mcp"][full] = _mcp_servers(r.body) if r.ok and isinstance(r.body, dict) else []
        raw["gaps"] = list(s.gaps)
        return raw

    def normalise(self, raw: dict, scope: dict) -> dict:
        doc = self.envelope(scope.get("tenant"))
        agents = [{"name": i.get("app_slug") or str(i.get("id")), "owner": None, "kind": "github_app",
                   "repository_selection": i.get("repository_selection"),
                   "token": {"id": f"installation-{i.get('id')}", "type": "github_app",
                             "permissions": dict(i.get("permissions") or {}), "created": i.get("created_at"),
                             "last_used": None}, "file": "org installation"}
                  for i in raw.get("installations") or []]
        agents += [{"name": f"pat:{p.get('token_name') or p.get('id')}", "owner": (p.get("owner") or {}).get("login"),
                    "kind": "fine_grained_pat", "repository_selection": p.get("repository_selection"),
                    "token": {"id": f"pat-{p.get('id')}", "type": "fine_grained_pat",
                              "permissions": _flat(p.get("permissions")), "created": p.get("access_granted_at"),
                              "last_used": p.get("token_last_used_at"), "expires": p.get("token_expires_at"),
                              "expired": p.get("token_expired")}, "file": "org personal access tokens"}
                   for p in raw.get("pats") or []]
        doc["repos"] = [{"full_name": scope.get("tenant"), "agents": agents, "mcp_servers": [], "models": []}]
        doc["repos"] += [{"full_name": k, "agents": [], "mcp_servers": v, "models": []}
                         for k, v in sorted((raw.get("mcp") or {}).items())]
        cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=90)).strftime("%Y-%m-%d")
        seats = raw.get("seats") or []
        bill = raw.get("copilot-billing") or {}
        doc["copilot"] = {"settings": {k: bill.get(k) for k in ("public_code_suggestions", "seat_management_setting",
                                                                "ide_chat", "platform_chat", "cli", "plan_type")}
                          if bill else None, "seats": len(seats),
                          "inactive_90_days": sum(1 for x in seats if (x.get("last_activity_at") or "") < cutoff)}
        doc["actions"] = {"permissions": raw.get("actions-permissions"), "workflow": raw.get("actions-workflow")}
        by_action: dict[str, int] = {}
        for e in raw.get("audit") or []:
            by_action[str(e.get("action"))] = by_action.get(str(e.get("action")), 0) + 1
        doc["activity"] = {"lookback_days": self.lookback_days, "audit_events": len(raw.get("audit") or []),
                           "agent_events": sum(1 for e in raw.get("audit") or [] if e.get("actor_is_agent")),
                           "by_action": dict(sorted(by_action.items()))}
        doc["evidence_gaps"] = raw.get("gaps") or []
        return doc

    def preflight_checks(self, s: Session) -> tuple[list[pf.Item], str | None]:
        items = []
        r = self._get(s, "installations", f"/orgs/{self.org}/installations", params={"per_page": 1})
        items.append(pf.Item("identity", "identity", "PASS" if r.ok else "BLOCK",
                             f"can read org {self.org}" if r.ok else f"cannot read org installations "
                                                                      f"({r.error or r.status})"))
        if self.granted is not None:
            granted = {f"{k}:{v}" for k, v in self.granted.items()}
            wanted = {f"{k}:{v}" for k, v in WANT.items()}
            extra = sorted(g for g in granted - wanted)
            writes = sorted(g for g in granted if g.endswith((":write", ":admin")))
            missing = sorted(wanted - granted)
            items.append(pf.Item("permissions-write", "permissions", "BLOCK" if writes else "PASS",
                                 f"app holds write permissions: {', '.join(writes)}" if writes else "no write "
                                 "permission on the installation token"))
            items.append(pf.Item("permissions-excess", "permissions", "WARN" if [e for e in extra if e not in writes]
                                 else "PASS", "beyond the manifest: " + ", ".join(e for e in extra if e not in writes)
                                 if extra else "no permission beyond the manifest"))
            items.append(pf.Item("permissions-missing", "permissions", "WARN" if missing else "PASS",
                                 "not granted: " + ", ".join(missing) if missing else "all granted"))
        else:
            scopes = {x.strip() for x in (r.header("X-OAuth-Scopes") or "").split(",") if x.strip()}
            bad = sorted(sc for sc in scopes if sc in WRITE_SCOPES)
            items.append(pf.Item("permissions-write", "permissions", "BLOCK" if bad else "WARN",
                                 f"token has write scopes: {', '.join(bad)}" if bad else
                                 "token permissions cannot be listed for fine-grained or Actions tokens; prefer the "
                                 "read-only GitHub App"))
        a = self._get(s, "audit-log", f"/orgs/{self.org}/audit-log", params={"per_page": 1})
        items.append(pf.Item("licence-audit-log", "licence", "PASS" if a.ok else "WARN",
                             "audit log readable (Enterprise Cloud)" if a.ok else
                             f"audit log not readable ({a.error or a.status}); it needs GitHub Enterprise Cloud"))
        items.append(pf.Item("logging-streaming", "logging", "INFO", "UI audit retention is 180 days; enable "
                             "enterprise audit-log streaming for long-term evidence"))
        return items, None


def _flat(perms) -> dict:
    """PAT permissions come grouped ({organization: {...}, repository: {...}}); flatten to key: level."""
    out = {}
    for group, v in (perms or {}).items():
        if isinstance(v, dict):
            out.update({f"{group}.{k}": lv for k, lv in v.items()})
        else:
            out[group] = v
    return out
