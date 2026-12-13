# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Google live connector against SYNTHETIC responses shaped after Google Cloud docs (2026-12-10).

Not tested against a live project. No test calls Google or reads local credentials."""
import json
import os
import sys
import unittest
from unittest import mock

from tallyward.connectors import google, runner
from tallyward.connectors.base import ConnectorError, Response
from tallyward.openscan import exports, scan

try:
    from connector_fakes import FakeHttp
    from helpers import tmpdir
    from jsonschema_mini import validate
except ImportError:  # run as tests.test_connectors_google
    from tests.connector_fakes import FakeHttp
    from tests.helpers import tmpdir
    from tests.jsonschema_mini import validate

SCHEMA = os.path.join(os.path.dirname(exports.__file__), "export-0.1.schema.json")
SA = "agent-sa@proj-1.iam.gserviceaccount.com"
DE = "discoveryengine.googleapis.com/v1"


class FakeAuth:
    project = "proj-1"

    def __init__(self, fail=False):
        self.fail = fail

    def token(self):
        if self.fail:
            raise RuntimeError("no ADC")
        return "SYNTHETIC-GTOKEN"


def routes(granted=None, audit=None):
    return {
        "GET us-central1-aiplatform.googleapis.com/v1/projects/proj-1/locations/us-central1/reasoningEngines": [
            {"reasoningEngines": [{"name": "projects/proj-1/locations/us-central1/reasoningEngines/111",
                                   "displayName": "claims-agent", "labels": {"owner": "ana"},
                                   "spec": {"serviceAccount": SA}, "updateTime": "2026-12-01T00:00:00Z"}],
             "nextPageToken": "p2"},
            {"reasoningEngines": [{"name": "projects/proj-1/locations/us-central1/reasoningEngines/222"}]}],
        f"GET {DE}/projects/proj-1/locations/global/collections/default_collection/engines": {
            "engines": [{"name": "projects/proj-1/locations/global/collections/default_collection/engines/app1"}]},
        f"GET {DE}alpha/projects/proj-1/locations/global/collections/default_collection/engines/app1/assistants/"
        "default_assistant/agents": {"agents": [{"name": "agents/a1", "displayName": "HR helper",
                                                 "state": "ENABLED"}]},
        "POST cloudresourcemanager.googleapis.com/v3/projects/proj-1:getIamPolicy": {
            "bindings": [{"role": "roles/bigquery.dataEditor", "members": [f"serviceAccount:{SA}"]},
                         {"role": "roles/storage.objectViewer",
                          "members": ["principal://agents.global.org-1.system.id.goog/resources/x"]}],
            "auditConfigs": audit if audit is not None else []},
        "POST cloudresourcemanager.googleapis.com/v3/projects/proj-1:testIamPermissions": {
            "permissions": granted if granted is not None else [
                p for p in google.build_manifest().permission_names() if not p.startswith("admin.")]},
        f"GET iam.googleapis.com/v1/projects/proj-1/serviceAccounts/{SA}/keys": {"keys": [
            {"name": f"projects/proj-1/serviceAccounts/{SA}/keys/abc", "validAfterTime": "2024-01-01T00:00:00Z",
             "privateKeyData": "MUST NOT APPEAR"}]},
        "GET admin.googleapis.com/admin/reports/v1/activity/users/all/applications/workspace_studio": {"items": [
            {"isAgenticAction": True, "events": [{"name": "flow_run", "parameters": [{"value": "MUST NOT APPEAR"}]}]}]},
    }


class GoogleTest(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir(self)

    def _conn(self, auth=None, **opts):
        return google.GoogleConnector(dict({"domains": ["example.org"]}, **opts), env={}, auth=auth or FakeAuth())

    def test_export_scan_no_content(self):
        conn = self._conn(modules=["workspace"])
        http = FakeHttp(routes())
        out = os.path.join(self.d, "out")
        s = runner.connect(conn, out, session=conn.session(http=http, sleep=lambda x: None))
        with open(s["export"], encoding="utf-8") as fh:
            doc = json.load(fh)
        with open(SCHEMA, encoding="utf-8") as fh:
            validate(doc, json.load(fh))
        eng = {e["name"]: e for e in doc["reasoningEngines"]}
        self.assertEqual(len(eng), 3)  # 2 pages + 1 Gemini Enterprise agent
        first = eng["projects/proj-1/locations/us-central1/reasoningEngines/111"]
        self.assertEqual(first["iamRoles"], ["roles/bigquery.dataEditor"])
        self.assertEqual(doc["serviceAccounts"][0]["keys"][0]["id"], "abc")
        self.assertIn("principal://agents.global.org-1.system.id.goog/resources/x", doc["agentPrincipalBindings"])
        self.assertEqual(doc["workspaceActivity"]["workspace_studio"]["agentic"], 1)
        assets = {a.id: a for a in exports.normalize(doc)}
        self.assertEqual(assets["vertex:agent:projects/proj-1/locations/us-central1/reasoningEngines/111"].owner, "ana")
        self.assertEqual(scan.run([s["export"]], os.path.join(self.d, "scan"))["by_platform"]["vertex"], len(assets))
        for n in os.listdir(out):
            if os.path.isfile(os.path.join(out, n)):
                with open(os.path.join(out, n), encoding="utf-8") as fh:
                    text = fh.read()
                self.assertNotIn("MUST NOT APPEAR", text)
                self.assertNotIn("SYNTHETIC-GTOKEN", text)
        self.assertEqual(runner.check_log_files(out), [])

    def test_preflight(self):
        conn = self._conn()
        rep = runner.preflight(conn, self.d, session=conn.session(http=FakeHttp(routes(
            granted=["aiplatform.reasoningEngines.list", "resourcemanager.projects.setIamPolicy"])),
            sleep=lambda x: None))
        items = {i["id"]: i for i in rep["items"]}
        self.assertEqual(items["permissions-write"]["verdict"], "BLOCK")
        self.assertIn("iam.serviceAccountKeys.list", items["permissions-missing"]["detail"])
        self.assertEqual(items["logging-data-access"]["verdict"], "WARN")
        audit = [{"service": "allServices", "auditLogConfigs": [{"logType": "DATA_READ"}]}]
        rep = runner.preflight(conn, self.d, session=conn.session(http=FakeHttp(routes(audit=audit))))
        items = {i["id"]: i for i in rep["items"]}
        self.assertEqual(items["logging-data-access"]["verdict"], "PASS")
        self.assertEqual(items["permissions-excess"]["verdict"], "PASS")
        r = routes()
        r["POST cloudresourcemanager.googleapis.com/v3/projects/proj-1:testIamPermissions"] = Response(403)
        rep = runner.preflight(conn, self.d, session=conn.session(http=FakeHttp(r)))
        self.assertEqual(rep["verdict"], "BLOCK")

    def test_auth_failures_and_dry_run(self):
        c = self._conn(FakeAuth(fail=True))
        with self.assertRaises(ConnectorError):
            c.authenticate(c.session(http=FakeHttp({}), sleep=lambda x: None))
        c = google.GoogleConnector({}, env={}, auth=type("A", (), {"token": lambda self: "t", "project": None})())
        with self.assertRaises(ConnectorError):
            c.authenticate(c.session(http=FakeHttp({})))
        with mock.patch.dict(sys.modules, {"google": None, "google.auth": None}):
            with self.assertRaises(ConnectorError):
                google.GoogleAuth([google.SCOPE_RO])
        c = self._conn()
        http = FakeHttp({})
        s = runner.connect(c, os.path.join(self.d, "dry"), session=c.session(http=http, dry_run=True))
        self.assertEqual(http.requests, [])
        self.assertIn("SDK sdk:google-auth:refresh", s["plan"])


if __name__ == "__main__":
    unittest.main()
