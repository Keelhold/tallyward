# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Microsoft live connector against SYNTHETIC Graph responses shaped after Microsoft Learn (2026-12-10).

Not tested against a live tenant. No test calls Microsoft or reads local credentials."""
import base64
import json
import os
import re
import unittest

from tallyward.connectors import microsoft as ms, runner
from tallyward.connectors.base import ConnectorError, Response
from tallyward.kel import core as kel
from tallyward.openscan import exports, scan

try:
    from connector_fakes import FakeHttp
    from helpers import tmpdir, write
    from jsonschema_mini import validate
except ImportError:  # run as tests.test_connectors_microsoft
    from tests.connector_fakes import FakeHttp
    from tests.helpers import tmpdir, write
    from tests.jsonschema_mini import validate

SCHEMA = os.path.join(os.path.dirname(exports.__file__), "export-0.1.schema.json")
G = "graph.microsoft.com"
CORE = ["AgentIdentity.Read.All", "AgentIdentityBlueprint.Read.All", "Application.Read.All", "User.Read.All",
        "AuditLog.Read.All"]


def fake_jwt(claims):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    return f"{enc({'alg': 'none'})}.{enc(claims)}.sig"


def routes(roles=CORE, signins_ok=True):
    tok = fake_jwt({"tid": "tenant-guid", "appid": "collector-app", "roles": list(roles),
                    "tenant_region_scope": "EU"})
    return {
        "POST login.microsoftonline.com/tenant-guid/oauth2/v2.0/token": {"access_token": tok, "expires_in": 3599},
        f"GET {G}/v1.0/servicePrincipals/microsoft.graph.agentIdentity": [
            {"value": [{"id": "ai-1", "displayName": "Invoice agent", "agentIdentityBlueprintId": "bp-1",
                        "accountEnabled": True}],
             "@odata.nextLink": f"https://{G}/v1.0/servicePrincipals/microsoft.graph.agentIdentity?$skiptoken=x"},
            {"value": [{"id": "ai-2", "displayName": "Orphan agent", "accountEnabled": True}]}],
        f"GET {G}/v1.0/applications/microsoft.graph.agentIdentityBlueprint": {
            "value": [{"id": "bp-1", "appId": "bp-app", "displayName": "Finance blueprint"}]},
        f"GET {G}/v1.0/servicePrincipals": {"value": [
            {"id": "sp-9", "appId": "app-9", "displayName": "Agent: legacy helper"},
            {"id": "sp-8", "appId": "app-8", "displayName": "Payroll"}]},
        f"GET {G}/v1.0/servicePrincipals/ai-1/owners": {"value": [
            {"@odata.type": "#microsoft.graph.user", "id": "u1", "userPrincipalName": "ana@example.org",
             "accountEnabled": True}]},
        f"GET {G}/v1.0/servicePrincipals/ai-2/owners": {"value": [
            {"@odata.type": "#microsoft.graph.servicePrincipal", "id": "sp-x"}]},
        f"GET {G}/v1.0/servicePrincipals/sp-9/owners": {"value": [
            {"@odata.type": "#microsoft.graph.user", "id": "u2", "userPrincipalName": "gone@example.org",
             "accountEnabled": False}]},
        f"GET {G}/v1.0/servicePrincipals/ai-1/appRoleAssignments": {"value": [
            {"id": "ara-1", "appRoleId": "role-mail", "resourceId": "graph-sp", "resourceDisplayName":
             "Microsoft Graph", "createdDateTime": "2026-01-01T00:00:00Z"}]},
        f"GET {G}/v1.0/servicePrincipals/ai-2/appRoleAssignments": {"value": []},
        f"GET {G}/v1.0/servicePrincipals/sp-9/appRoleAssignments": {"value": []},
        f"GET {G}/v1.0/servicePrincipals/ai-1/oauth2PermissionGrants": {"value": [
            {"id": "g1", "clientId": "ai-1", "scope": "User.Read Files.Read", "consentType": "AllPrincipals",
             "startTime": "2025-02-01T00:00:00Z"}]},
        f"GET {G}/v1.0/servicePrincipals/ai-2/oauth2PermissionGrants": {"value": []},
        f"GET {G}/v1.0/servicePrincipals/sp-9/oauth2PermissionGrants": Response(403, None, {},
                                                                                 "Authorization_RequestDenied"),
        f"GET {G}/v1.0/servicePrincipals/graph-sp": {"id": "graph-sp", "appRoles": [
            {"id": "role-mail", "value": "Mail.Read"}]},
        f"GET {G}/beta/reports/servicePrincipalSignInActivities": {"value": [
            {"appId": "app-9", "lastSignInActivity": {"lastSignInDateTime": "2026-12-01T00:00:00Z"}}]},
        f"GET {G}/beta/auditLogs/signIns": {"value": [
            {"id": "s1", "servicePrincipalId": "ai-1", "appId": "x", "createdDateTime": "2026-12-09T10:00:00Z",
             "agent": {"agentType": "agenticAppInstance"}, "status": {"errorCode": 0},
             "ipAddress": "203.0.113.9", "location": {"city": "MUST NOT APPEAR"}}]} if signins_ok else
        Response(403, None, {}, "Authentication_RequestFromNonPremiumTenantOrB2CTenant"),
        f"GET {G}/v1.0/auditLogs/directoryAudits": {"value": [
            {"activityDisplayName": "Update service principal", "category": "ApplicationManagement",
             "result": "success", "activityDateTime": "2026-12-08T00:00:00Z", "targetResources": [{"id": "ai-1"}]}]},
        f"POST {G}/v1.0/security/runHuntingQuery": {"schema": [], "results": [
            {"AgentId": "cs-1", "AgentName": "Copilot Studio helper", "EntraAgentId": "ai-1", "Platform":
             "CopilotStudio", "DeclaredTools": "[\"a\", \"b\"]", "Instructions": "MUST NOT APPEAR"},
            {"AgentId": "local-1", "AgentName": "Local coding agent", "Owners": ["dev@example.org"],
             "Platform": "Local"}]},
        f"GET {G}/v1.0/copilot/admin/catalog/packages": {"value": [
            {"id": "pkg-1", "displayName": "HR agent", "type": "custom", "isBlocked": False, "secret": "x"}]},
    }


ENV = {"AZURE_TENANT_ID": "tenant-guid", "AZURE_CLIENT_ID": "collector-app"}


class MicrosoftTest(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir(self)
        self.fed = write(self.d, "fed-token", "federated.jwt.value")
        self.env = dict(ENV, AZURE_FEDERATED_TOKEN_FILE=self.fed)

    def _conn(self, options=None, env=None):
        return ms.MicrosoftConnector(dict({"domains": ["example.org"]}, **(options or {})),
                                     env=self.env if env is None else env)

    def _run(self, options=None, http=None, **kw):
        conn = self._conn(options)
        http = http or FakeHttp(routes())
        out = os.path.join(self.d, "out")
        s = runner.connect(conn, out, session=conn.session(http=http, sleep=lambda x: None), **kw)
        return conn, http, s, out

    def test_manifest_and_setup_scripts_agree(self):
        m = ms.build_manifest()
        self.assertEqual(m.permission_names(), CORE)
        self.assertNotIn("Directory.Read.All", m.permission_names({"defender", "agent365"}))
        tdir = os.path.join(os.path.dirname(ms.__file__), "templates")
        for name in ("entra-setup.ps1", "entra-setup.sh"):
            with open(os.path.join(tdir, name), encoding="utf-8") as fh:
                text = fh.read()
            for p in m.permission_names({"defender", "agent365"}):
                self.assertIn(p, text, name)
            self.assertIn("AzureADMyOrg", text)
            self.assertIn("api://AzureADTokenExchange", text)
            self.assertNotRegex(text, r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}".replace(
                "[0-9a-f]{8}", "(?!00000003)[0-9a-f]{8}"))  # no hard-coded permission GUIDs
        with open(os.path.join(tdir, "entra-setup.sh"), encoding="utf-8") as fh:
            self.assertIn("--append", fh.read())

    def test_export_schema_scan_and_no_content(self):
        conn, http, s, out = self._run({"match": "^Agent", "modules": ["defender", "agent365"]})
        with open(s["export"], encoding="utf-8") as fh:
            doc = json.load(fh)
        with open(SCHEMA, encoding="utf-8") as fh:
            validate(doc, json.load(fh))
        self.assertEqual(doc["platform"], "entra")
        a = {x["id"]: x for x in doc["agents"]}
        self.assertEqual(set(a), {"ai-1", "ai-2", "sp-9", "defender-local-1"})   # second page + --match + Defender
        self.assertEqual(a["ai-1"]["owners"], [{"id": "u1", "userPrincipalName": "ana@example.org",
                                               "accountEnabled": True}])
        self.assertEqual({g["scope"] for g in a["ai-1"]["oauth2PermissionGrants"]}, {"User.Read Files.Read",
                                                                                    "Mail.Read"})
        self.assertEqual(a["ai-1"]["signInActivity"]["lastSignInDateTime"], "2026-12-09T10:00:00Z")
        self.assertEqual(a["ai-1"]["defender"]["declaredTools"], 2)
        self.assertEqual(a["ai-2"]["owners"], [])
        self.assertEqual(a["ai-2"]["nonUserOwners"][0]["id"], "sp-x")
        self.assertEqual(a["sp-9"]["signInActivity"]["lastSignInDateTime"], "2026-12-01T00:00:00Z")
        self.assertEqual(a["defender-local-1"]["defenderOwners"], ["dev@example.org"])
        self.assertEqual(doc["agent365Packages"][0]["displayName"], "HR agent")
        self.assertEqual(doc["activity"]["signin_agent_types"], {"agenticAppInstance": 1})
        self.assertEqual([g["call_id"] for g in doc["evidence_gaps"]], ["sp-delegated-grants"])
        assets = {x.id: x for x in exports.normalize(doc)}
        self.assertEqual(assets["entra:agent:sp-9"].owner_status, "departed")
        self.assertEqual(assets["entra:agent:defender-local-1"].owner_status, "unknown")
        self.assertIn("Mail.Read", assets["entra:agent:ai-1"].scopes)
        summary = scan.run([s["export"]], os.path.join(self.d, "scan"))
        self.assertEqual(summary["by_platform"]["entra"], len(assets))
        for name in os.listdir(out):
            p = os.path.join(out, name)
            if os.path.isfile(p):
                with open(p, encoding="utf-8") as fh:
                    text = fh.read()
                for bad in ("MUST NOT APPEAR", "203.0.113.9", "federated.jwt.value", '"secret"', "Bearer"):
                    self.assertNotIn(bad, text, name)
        # request details: token exchange used the federated assertion, Graph calls carried the token
        method, url, headers, body = http.requests[0]
        self.assertIn(b"client_assertion=federated.jwt.value", body)
        self.assertIn(b"jwt-bearer", body)
        self.assertNotIn(b"client_secret", body)
        hunt = [r for r in http.requests if r[1].endswith("runHuntingQuery")][0]
        q = json.loads(hunt[3])["Query"]
        self.assertNotIn("Instructions", q)
        self.assertNotIn("RawAgentInfo", q)
        self.assertEqual(runner.check_log_files(out), [])

    def test_modules_off_by_default(self):
        _, http, s, _ = self._run()
        urls = [r[1] for r in http.requests]
        self.assertFalse(any("runHuntingQuery" in u or "catalog/packages" in u for u in urls))
        self.assertFalse(any(re.search(r"/v1\.0/servicePrincipals\?", u) for u in urls))  # no --match: no list

    def test_auth_refusals_and_variants(self):
        conn = self._conn(env=dict(self.env, AZURE_CLIENT_SECRET="x"))
        with self.assertRaises(ConnectorError):
            conn.authenticate(conn.session(http=FakeHttp({})))
        conn = self._conn(env={"AZURE_TENANT_ID": "t"})
        with self.assertRaises(ConnectorError):
            conn.authenticate(conn.session(http=FakeHttp({})))
        conn = self._conn(env=ENV)
        with self.assertRaises(ConnectorError):
            conn.authenticate(conn.session(http=FakeHttp({})))
        conn = self._conn()
        with self.assertRaises(ConnectorError):  # token endpoint refuses
            conn.authenticate(conn.session(http=FakeHttp({}), sleep=lambda x: None))
        conn = self._conn(env={"TALLYWARD_AZURE_MANAGED_IDENTITY": "1", "AZURE_CLIENT_ID": "mi"})
        http = FakeHttp({"GET 169.254.169.254/metadata/identity/oauth2/token": {
            "access_token": fake_jwt({"tid": "from-token"})}})
        conn.authenticate(conn.session(http=http))
        self.assertEqual(conn.tenant, "from-token")
        self.assertEqual(http.requests[0][2]["Metadata"], "true")

    @unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
    def test_certificate_assertion(self):
        import datetime as dt
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
                .sign(key, hashes.SHA256()))
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM)
        jwt = ms.certificate_assertion(pem, "cid", "https://login.microsoftonline.com/t/oauth2/v2.0/token", now=100)
        claims = ms.jwt_claims(jwt)
        self.assertEqual((claims["iss"], claims["sub"], claims["exp"]), ("cid", "cid", 700))
        header = json.loads(base64.urlsafe_b64decode(jwt.split(".")[0] + "=="))
        self.assertEqual(header["alg"], "RS256")
        self.assertIn("x5t#S256", header)
        with self.assertRaises(ConnectorError):
            ms.certificate_assertion(pem.split(b"-----BEGIN CERTIFICATE")[0], "c", "a")
        certfile = write(self.d, "c.pem", pem.decode())
        conn = self._conn(env=dict(ENV, AZURE_CLIENT_CERTIFICATE_PATH=certfile))
        http = FakeHttp(routes())
        conn.authenticate(conn.session(http=http))
        self.assertIn(b"client_assertion=ey", http.requests[0][3])

    def test_preflight(self):
        conn = self._conn({"modules": ["agent365"]})
        http = FakeHttp(routes(roles=CORE + ["Mail.Read", "Group.Read.All"], signins_ok=False))
        rep = runner.preflight(conn, self.d, session=conn.session(http=http, sleep=lambda x: None))
        items = {i["id"]: i for i in rep["items"]}
        self.assertEqual(items["permissions-write"]["verdict"], "BLOCK")
        self.assertIn("Mail.Read", items["permissions-write"]["detail"])
        self.assertIn("Group.Read.All", items["permissions-excess"]["detail"])
        self.assertIn("CopilotPackages.Read.All", items["permissions-missing"]["detail"])
        self.assertEqual(items["licence-signin-logs"]["verdict"], "WARN")
        self.assertEqual(items["licence-agent365"]["verdict"], "PASS")
        self.assertEqual(items["terms-ms-security"]["verdict"], "WARN")
        self.assertEqual(rep["region"], "EU")
        self.assertEqual(rep["verdict"], "BLOCK")
        conn = self._conn({"modules": ["defender"]})
        rep = runner.preflight(conn, self.d, session=conn.session(http=FakeHttp(routes(roles=[])),
                                                                  sleep=lambda x: None),
                               policy={"allowed_regions": ["US"]})
        items = {i["id"]: i for i in rep["items"]}
        self.assertEqual(items["permissions-none"]["verdict"], "WARN")
        self.assertEqual(items["permissions-hunting-scope"]["verdict"], "WARN")
        self.assertEqual(items["policy-region"]["verdict"], "BLOCK")
        conn = self._conn(env={})
        rep = runner.preflight(conn, self.d, session=conn.session(http=FakeHttp({})))
        self.assertEqual({i["id"]: i for i in rep["items"]}["identity"]["verdict"], "BLOCK")

    def test_dry_run(self):
        conn = self._conn()
        http = FakeHttp({})
        s = runner.connect(conn, os.path.join(self.d, "dry"), session=conn.session(http=http, dry_run=True))
        self.assertEqual(http.requests, [])
        self.assertTrue(s["plan"][0].startswith("POST https://login.microsoftonline.com/tenant-guid/"))

    def test_helpers(self):
        self.assertEqual(ms.jwt_claims("garbage"), {})
        self.assertEqual(ms._as_list("[1]"), [1])
        self.assertEqual(ms._as_list("[bad"), [])
        self.assertEqual(ms._as_list("x"), ["x"])
        self.assertEqual(ms._as_list(None), [])


if __name__ == "__main__":
    unittest.main()
