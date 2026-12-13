# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Okta live connector against SYNTHETIC responses shaped after developer.okta.com (2026-12-10).

Not tested against a live org. No test calls Okta or reads local credentials."""
import json
import os
import unittest

from tallyward.connectors import okta, runner
from tallyward.connectors.base import ConnectorError, Response
from tallyward.kel import core as kel
from tallyward.openscan import exports, scan

try:
    from connector_fakes import FakeHttp
    from helpers import tmpdir, write
    from jsonschema_mini import validate
except ImportError:  # run as tests.test_connectors_okta
    from tests.connector_fakes import FakeHttp
    from tests.helpers import tmpdir, write
    from tests.jsonschema_mini import validate

SCHEMA = os.path.join(os.path.dirname(exports.__file__), "export-0.1.schema.json")
O = "example.okta.com"


def routes(scope="okta.apps.read okta.appGrants.read okta.logs.read"):
    return {
        f"POST {O}/oauth2/v1/token": {"access_token": "SYNTHETIC-AT", "token_type": "Bearer", "scope": scope},
        f"GET {O}/api/v1/apps": Response(200, [
            {"id": "0oa1", "label": "Support agent", "status": "ACTIVE", "signOnMode": "OPENID_CONNECT",
             "credentials": {"oauthClient": {"client_id": "client-1"}},
             "profile": {"owner": {"login": "ana@example.org", "status": "ACTIVE"}}},
            {"id": "0oa2", "label": "Old bot", "status": "INACTIVE"}]),
        f"GET {O}/api/v1/apps/0oa1/grants": Response(200, [
            {"id": "g1", "scopeId": "okta.users.read", "issuer": "https://example.okta.com",
             "created": "2026-01-01T00:00:00.000Z"}]),
        f"GET {O}/api/v1/apps/0oa2/grants": Response(200, []),
        f"GET {O}/api/v1/logs": Response(200, [
            {"eventType": "app.oauth2.token.grant.service_account", "published": "2026-12-09T00:00:00.000Z",
             "actor": {"id": "client-1"}, "client": {"ipAddress": "203.0.113.7"}, "target": [{"id": "0oa1"}]}]),
        f"GET {O}/workload-principals/api/v1/ai-agents": Response(200, [
            {"id": "aia1", "name": "Agentforce importer", "status": "ACTIVE", "ownerOrn": "orn:okta:user:u1"}]),
    }


class OktaTest(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir(self)

    def _env(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        return {"OKTA_CLIENT_ID": "svc-app", "TALLYWARD_OKTA_KEY_FILE": write(self.d, "k.pem", pem.decode())}

    def _conn(self, env, **opts):
        return okta.OktaConnector(dict({"okta_domain": "https://" + O}, **opts), env=env)

    @unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
    def test_export_scan_and_request_shape(self):
        conn = self._conn(self._env(), modules=["ai-agents"])
        http = FakeHttp(routes("okta.apps.read okta.appGrants.read okta.logs.read okta.aiAgents.read"))
        out = os.path.join(self.d, "out")
        s = runner.connect(conn, out, session=conn.session(http=http, sleep=lambda x: None))
        with open(s["export"], encoding="utf-8") as fh:
            doc = json.load(fh)
        with open(SCHEMA, encoding="utf-8") as fh:
            validate(doc, json.load(fh))
        apps = {a["id"]: a for a in doc["apps"]}
        self.assertEqual(apps["0oa1"]["grants"][0]["lastUsed"], "2026-12-09T00:00:00.000Z")
        self.assertEqual(apps["ai-agent-aia1"]["kind"], "ai_agent")
        assets = {a.id: a for a in exports.normalize(doc)}
        self.assertEqual(assets["okta:agent:0oa1"].owner, "ana@example.org")
        self.assertNotIn("okta:agent:0oa2", assets)  # inactive
        self.assertEqual(scan.run([s["export"]], os.path.join(self.d, "scan"))["by_platform"]["okta"], len(assets))
        body = http.requests[0][3].decode()
        self.assertIn("client_assertion=ey", body)
        self.assertNotIn("client_secret", body)
        self.assertIn("okta.aiAgents.read", body.replace("+", " ").replace("%20", " "))
        for n in os.listdir(out):
            if os.path.isfile(os.path.join(out, n)):
                with open(os.path.join(out, n), encoding="utf-8") as fh:
                    text = fh.read()
                self.assertNotIn("SYNTHETIC-AT", text)
                self.assertNotIn("203.0.113.7", text)
        self.assertEqual(runner.check_log_files(out), [])

    @unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
    def test_preflight(self):
        conn = self._conn(self._env(), modules=["ai-agents"])
        rep = runner.preflight(conn, self.d, session=conn.session(
            http=FakeHttp(routes("okta.apps.read okta.logs.read okta.apps.manage okta.users.read")),
            sleep=lambda x: None))
        items = {i["id"]: i for i in rep["items"]}
        self.assertEqual(items["permissions-write"]["verdict"], "BLOCK")
        self.assertIn("okta.users.read", items["permissions-excess"]["detail"])
        self.assertIn("okta.appGrants.read", items["permissions-missing"]["detail"])
        self.assertEqual(items["licence-ai-agents"]["verdict"], "WARN")
        self.assertEqual(items["terms-okta"]["verdict"], "WARN")
        r = routes()
        r[f"GET {O}/api/v1/logs"] = Response(403, None, {}, "E0000006")
        c = self._conn(self._env())
        rep = runner.preflight(c, self.d, session=c.session(http=FakeHttp(r)))
        self.assertEqual({i["id"]: i for i in rep["items"]}["logging-system-log"]["verdict"], "WARN")

    def test_refusals_and_dry_run(self):
        with self.assertRaises(ConnectorError):
            self._conn({"OKTA_API_TOKEN": "x"}).authenticate(None)
        c = self._conn({})
        with self.assertRaises(ConnectorError):
            c.authenticate(c.session(http=FakeHttp({})))
        http = FakeHttp({})
        s = runner.connect(c, os.path.join(self.d, "dry"), session=c.session(http=http, dry_run=True))
        self.assertEqual(http.requests, [])
        self.assertIn(f"GET https://{O}/api/v1/apps", s["plan"])

    @unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
    def test_dpop_hint(self):
        c = self._conn(self._env())
        http = FakeHttp({f"POST {O}/oauth2/v1/token": Response(400, None, {}, "invalid_dpop_proof")})
        with self.assertRaises(ConnectorError) as cm:
            c.authenticate(c.session(http=http))
        self.assertIn("DPoP", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
