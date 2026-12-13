# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""GitHub live connector against SYNTHETIC REST responses shaped after docs.github.com (2026-12-10).

Not tested against a live org. No test calls GitHub or reads local credentials."""
import json
import os
import unittest

from tallyward.connectors import github as gh, runner
from tallyward.connectors.base import ConnectorError, Response
from tallyward.kel import core as kel
from tallyward.openscan import exports, scan

try:
    from connector_fakes import FakeHttp
    from helpers import tmpdir, write
    from jsonschema_mini import validate
except ImportError:  # run as tests.test_connectors_github
    from tests.connector_fakes import FakeHttp
    from tests.helpers import tmpdir, write
    from tests.jsonschema_mini import validate

SCHEMA = os.path.join(os.path.dirname(exports.__file__), "export-0.1.schema.json")
A = "api.github.com"
NEXT = f'<https://{A}/orgs/acme/installations?per_page=100&page=2>; rel="next"'


def routes(perms=None, audit_ok=True):
    return {
        "POST api.github.com/app/installations/42/access_tokens": {
            "token": "ghs_SYNTHETICTOKEN", "expires_at": "2026-12-10T13:00:00Z",
            "permissions": perms if perms is not None else dict(gh.WANT)},
        f"GET {A}/orgs/acme/installations": [
            Response(200, {"total_count": 2, "installations": [
                {"id": 1, "app_slug": "review-bot", "repository_selection": "all", "created_at": "2025-01-01T00:00:00Z",
                 "permissions": {"contents": "write", "pull_requests": "write"}}]}, {"Link": NEXT}),
            Response(200, {"total_count": 2, "installations": [
                {"id": 2, "app_slug": "triage-agent", "permissions": {"issues": "read"}}]},
                {"X-OAuth-Scopes": "read:org, repo"})],
        f"GET {A}/orgs/acme/personal-access-tokens": Response(200, [
            {"id": 7, "token_name": "deploy-bot", "owner": {"login": "ana"}, "repository_selection": "subset",
             "permissions": {"organization": {"members": "read"}, "repository": {"contents": "write"}},
             "token_expired": False, "token_last_used_at": "2026-12-01T00:00:00Z",
             "access_granted_at": "2026-01-01T00:00:00Z"}]),
        f"GET {A}/orgs/acme/actions/permissions": {"enabled_repositories": "all", "allowed_actions": "all"},
        f"GET {A}/orgs/acme/actions/permissions/workflow": {"default_workflow_permissions": "write",
                                                             "can_approve_pull_request_reviews": True},
        f"GET {A}/orgs/acme/copilot/billing": {"public_code_suggestions": "block", "seat_management_setting":
                                                "assign_selected", "plan_type": "business"},
        f"GET {A}/orgs/acme/copilot/billing/seats": {"total_seats": 2, "seats": [
            {"assignee": {"login": "ana"}, "last_activity_at": "2026-12-09T00:00:00Z", "last_activity_editor": "x"},
            {"assignee": {"login": "ben"}, "last_activity_at": None}]},
        f"GET {A}/orgs/acme/audit-log": Response(200, [{"action": "copilot.swe_agent_repo_enabled", "@timestamp": 1765000000000,
                                          "actor": "ana", "actor_is_agent": False},
                                         {"action": "agent_session.task", "actor": "Copilot", "actor_is_agent": True}])
        if audit_ok else Response(404, None, {}, "http-404"),
        f"GET {A}/repos/acme/web/contents/.mcp.json": {"mcpServers": {
            "search": {"command": "npx", "args": ["-y", "@acme/search-mcp@1.4.2"]},
            "remote": {"url": "https://mcp.vendor.example/sse"}}},
    }


class GithubTest(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir(self)
        self.key = None

    def _app_env(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        return {"TALLYWARD_GITHUB_APP_ID": "123", "TALLYWARD_GITHUB_APP_KEY_FILE": write(self.d, "app.pem",
                                                                                         pem.decode())}

    def _conn(self, env, **opts):
        return gh.GithubConnector(dict({"github_org": "acme", "installation_id": "42", "domains": ["acme.example"],
                                        "mcp_repos": ["acme/web"]}, **opts), env=env)

    @unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
    def test_app_auth_export_scan(self):
        conn = self._conn(self._app_env())
        http = FakeHttp(routes())
        out = os.path.join(self.d, "out")
        s = runner.connect(conn, out, session=conn.session(http=http, sleep=lambda x: None))
        with open(s["export"], encoding="utf-8") as fh:
            doc = json.load(fh)
        with open(SCHEMA, encoding="utf-8") as fh:
            validate(doc, json.load(fh))
        org = doc["repos"][0]
        self.assertEqual([a["name"] for a in org["agents"]], ["review-bot", "triage-agent", "pat:deploy-bot"])
        pat = org["agents"][2]
        self.assertEqual(pat["token"]["permissions"], {"organization.members": "read", "repository.contents": "write"})
        self.assertEqual(doc["repos"][1]["mcp_servers"][0]["pinned"], False)  # remote URL
        self.assertTrue(doc["repos"][1]["mcp_servers"][1]["pinned"])
        self.assertEqual(doc["copilot"]["seats"], 2)
        self.assertEqual(doc["copilot"]["inactive_90_days"], 1)
        self.assertEqual(doc["activity"]["agent_events"], 1)
        self.assertEqual(doc["actions"]["workflow"]["default_workflow_permissions"], "write")
        summary = scan.run([s["export"]], os.path.join(self.d, "scan"))
        self.assertEqual(summary["by_platform"]["github"], s["assets"])
        jwt = http.requests[0][2]["Authorization"]
        self.assertTrue(jwt.startswith("Bearer ey"))
        self.assertEqual(http.requests[1][2]["Authorization"], "Bearer ghs_SYNTHETICTOKEN")
        self.assertEqual(http.requests[1][2]["X-GitHub-Api-Version"], gh.VERSION)
        for n in os.listdir(out):
            if os.path.isfile(os.path.join(out, n)):
                with open(os.path.join(out, n), encoding="utf-8") as fh:
                    self.assertNotIn("ghs_SYNTHETICTOKEN", fh.read(), n)
        self.assertEqual(runner.check_log_files(out), [])

    @unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
    def test_preflight_app_permissions(self):
        perms = dict(gh.WANT, contents="write", issues="read")
        perms.pop("organization_copilot_seat_management")
        conn = self._conn(self._app_env())
        rep = runner.preflight(conn, self.d, session=conn.session(http=FakeHttp(routes(perms, audit_ok=False)),
                                                                  sleep=lambda x: None))
        items = {i["id"]: i for i in rep["items"]}
        self.assertEqual(items["permissions-write"]["verdict"], "BLOCK")
        self.assertIn("issues:read", items["permissions-excess"]["detail"])
        self.assertIn("organization_copilot_seat_management", items["permissions-missing"]["detail"])
        self.assertEqual(items["licence-audit-log"]["verdict"], "WARN")
        self.assertEqual(rep["verdict"], "BLOCK")

    def test_token_auth_and_errors(self):
        conn = self._conn({"GITHUB_TOKEN": "ambient"})
        rep = runner.preflight(conn, self.d, session=conn.session(http=FakeHttp(routes()), sleep=lambda x: None))
        items = {i["id"]: i for i in rep["items"]}
        self.assertEqual(items["identity"]["verdict"], "PASS")
        self.assertEqual(items["permissions-write"]["verdict"], "WARN")
        r = routes()
        r[f"GET {A}/orgs/acme/installations"] = Response(200, {"installations": []}, {"X-OAuth-Scopes": "repo, read:org"})
        rep = runner.preflight(conn, self.d, session=conn.session(http=FakeHttp(r)))
        self.assertEqual({i["id"]: i for i in rep["items"]}["permissions-write"]["verdict"], "BLOCK")
        with self.assertRaises(ConnectorError):
            gh.GithubConnector({}, env={}).authenticate(conn.session(http=FakeHttp({})))
        with self.assertRaises(ConnectorError):
            self._conn({}).authenticate(conn.session(http=FakeHttp({})))
        dry = self._conn({"TALLYWARD_GITHUB_APP_ID": "1", "TALLYWARD_GITHUB_APP_KEY_FILE": "unused"})
        http = FakeHttp({})
        s = runner.connect(dry, os.path.join(self.d, "dry"), session=dry.session(http=http, dry_run=True))
        self.assertEqual(http.requests, [])
        self.assertIn("POST https://api.github.com/app/installations/42/access_tokens", s["plan"])

    @unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
    def test_app_token_refused(self):
        conn = self._conn(self._app_env())
        with self.assertRaises(ConnectorError):
            conn.authenticate(conn.session(http=FakeHttp({}), sleep=lambda x: None))
        self.assertEqual(gh._flat({"a": "read", "g": {"b": "write"}}), {"a": "read", "g.b": "write"})


if __name__ == "__main__":
    unittest.main()
