# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""tallyward-export JSON Schema and the read-only export recipes.

The CLI outputs below are SYNTHETIC: shaped after the public API docs, not
recorded from a real tenant. When the owner runs the recipes on test tenants,
replace them with recorded (redacted) responses and fix any field names."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from tallyward.openscan import exports, recipes, scan

try:
    from jsonschema_mini import validate
except ImportError:  # run as tests.test_export_recipes
    from tests.jsonschema_mini import validate

SCHEMA_PATH = os.path.join(os.path.dirname(exports.__file__), "export-0.1.schema.json")
DOCS = os.path.join(os.path.dirname(exports.__file__), "RECIPES.md")

GH_INSTALLATIONS = [  # two pages, as `gh api --paginate` writes them
    {"total_count": 2, "installations": [{"id": 101, "app_slug": "review-bot", "created_at": "2025-01-01T00:00:00Z",
                                          "permissions": {"contents": "write", "pull_requests": "write"}}]},
    {"total_count": 2, "installations": [{"id": 102, "app_slug": "triage-agent", "created_at": "2026-06-01T00:00:00Z",
                                          "permissions": {"issues": "read"}}]},
]
MCP = {"mcpServers": {"search": {"command": "npx", "args": ["-y", "@acme/search-mcp@1.4.2"]},
                      "crm": {"command": "npx", "args": ["-y", "crm-mcp"]},
                      "remote": {"url": "https://mcp.vendor.example/sse"}}}
SPS = {"value": [{"id": "sp-1", "appId": "app-1", "displayName": "Agent: invoice helper"},
                 {"id": "sp-2", "appId": "app-2", "displayName": "Legacy payroll app"}],
       "@odata.nextLink": "https://graph.microsoft.com/v1.0/servicePrincipals?$skiptoken=x"}
SPS_PAGE2 = {"value": [{"id": "sp-3", "appId": "app-3", "displayName": "Agent: orphan"}]}
OWNERS = {"sp-1": {"value": [{"id": "u1", "userPrincipalName": "ana@example.org", "accountEnabled": True}]},
          "sp-3": {"value": []}}
GRANTS = {"value": [{"id": "g1", "clientId": "sp-1", "scope": "Mail.Send User.Read"},
                    {"id": "g3", "clientId": "sp-3", "scope": "Files.ReadWrite.All"}]}
SIGNINS = {"value": [{"appId": "app-1", "lastSignInActivity": {"lastSignInDateTime": "2026-12-01T09:00:00Z"}}]}
BR_AGENT = {"agent": {"agentId": "AG1", "agentName": "claims-agent", "foundationModel": "anthropic.claude-x",
                      "agentResourceRoleArn": "arn:aws:iam::111122223333:role/claims-agent-role",
                      "updatedAt": "2026-11-01T00:00:00Z", "agentArn": "arn:aws:bedrock:us-east-1:1:agent/AG1"}}
BR_GROUPS = {"actionGroupSummaries": [{"actionGroupId": "x", "actionGroupName": "lookup-claim",
                                       "actionGroupState": "ENABLED"}]}
BR_TAGS = {"tags": {"owner": "bo@example.org"}}
BR_ROLE = {"Role": {"RoleName": "claims-agent-role", "RoleLastUsed": {"LastUsedDate": "2026-12-02T00:00:00Z"}}}
BR_MODELS = {"modelSummaries": [{"modelId": "anthropic.claude-x", "modelName": "Claude X", "providerName": "Anthropic"},
                                {"modelId": "unused.model", "modelName": "Unused", "providerName": "Other"}]}


def _dump(path, *docs):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(json.dumps(d, indent=1) for d in docs))
    return path


class ExportSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(SCHEMA_PATH, encoding="utf-8") as fh:
            cls.schema = json.load(fh)

    def test_schema_matches_the_parsers(self):
        self.assertEqual(self.schema["properties"]["platform"]["enum"], list(exports.NORMALIZERS))
        self.assertEqual(self.schema["properties"]["format"]["const"], exports.EXPORT_FORMAT)
        self.assertEqual(self.schema["properties"]["format_version"]["const"], exports.EXPORT_VERSION)
        self.assertIn("unverified", self.schema["x-field-names-status"])

    def test_schema_rejects_bad_exports(self):
        good = {"format": "tallyward-export", "format_version": "0.1", "platform": "entra", "agents": [{"id": "a"}]}
        self.assertEqual(validate(good, self.schema), [])
        for bad in ({**good, "platform": "myspace"}, {**good, "format_version": "9"}, {**good, "agents": [{}]},
                    {k: v for k, v in good.items() if k != "format"},
                    {"format": "tallyward-export", "format_version": "0.1", "platform": "bedrock",
                     "agents": [{"agentId": "x", "actionGroups": [{"name": "no actionGroupName"}]}]}):
            self.assertTrue(validate(bad, self.schema), bad)


class RecipesTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        with open(SCHEMA_PATH, encoding="utf-8") as fh:
            self.schema = json.load(fh)

    def p(self, *parts):
        return os.path.join(self.d, *parts)

    def check(self, doc):
        self.assertEqual(validate(doc, self.schema), [])
        self.assertEqual(doc["recipe"]["field_names"], recipes.UNVERIFIED)
        return {a.id: a for a in exports.normalize(doc)}

    def test_github(self):
        inst = _dump(self.p("installations.json"), *GH_INSTALLATIONS)
        _dump(self.p("mcp", "acme__web.mcp.json"), MCP)
        doc = recipes.github("acme", inst, self.p("mcp"), domains=["acme.example"],
                             exported_at="2026-12-10T00:00:00Z")
        assets = self.check(doc)
        bot = assets["github:agent:acme/review-bot"]
        self.assertIn("contents:write", bot.scopes)
        self.assertEqual(bot.owner_status, "unknown")
        self.assertTrue(assets["github:mcp_server:search"].verified)  # pinned to a version
        self.assertFalse(assets["github:mcp_server:crm"].verified)
        self.assertTrue(assets["github:mcp_server:remote"].external)
        self.assertEqual(len([a for a in assets.values() if a.kind == "agent"]), 2)

    def test_entra(self):
        sps = _dump(self.p("sps.json"), SPS, SPS_PAGE2)
        for k, v in OWNERS.items():
            _dump(self.p("owners", f"{k}.json"), v)
        doc = recipes.entra("acme", sps, owners_dir=self.p("owners"), grants=_dump(self.p("g.json"), GRANTS),
                            signins=_dump(self.p("s.json"), SIGNINS), match=r"^Agent:", domains=["example.org"],
                            exported_at="2026-12-10T00:00:00Z")
        assets = self.check(doc)
        self.assertEqual(sorted(assets), ["entra:agent:sp-1", "entra:agent:sp-3"])  # payroll app filtered out
        a1, a3 = assets["entra:agent:sp-1"], assets["entra:agent:sp-3"]
        self.assertEqual((a1.owner, a1.owner_status, a1.last_activity),
                         ("ana@example.org", "active", "2026-12-01T09:00:00Z"))
        self.assertEqual(a1.scopes, ["Mail.Send", "User.Read"])
        self.assertEqual((a3.owner_status, a3.last_activity), ("unknown", None))

    def test_bedrock(self):
        _dump(self.p("agents", "AG1.json"), BR_AGENT)
        _dump(self.p("groups", "AG1.json"), BR_GROUPS)
        _dump(self.p("tags", "AG1.json"), BR_TAGS)
        _dump(self.p("roles", "claims-agent-role.json"), BR_ROLE)
        doc = recipes.bedrock("111122223333", self.p("agents"), action_groups_dir=self.p("groups"),
                              tags_dir=self.p("tags"), roles_dir=self.p("roles"),
                              models=_dump(self.p("models.json"), BR_MODELS), exported_at="2026-12-10T00:00:00Z")
        assets = self.check(doc)
        ag = assets["bedrock:agent:AG1"]
        self.assertEqual((ag.owner, ag.last_activity), ("bo@example.org", "2026-12-02T00:00:00Z"))
        self.assertIn("bedrock:tool:lookup-claim", ag.uses)
        self.assertEqual([m["modelId"] for m in doc["models"]], ["anthropic.claude-x"])  # only models in use
        with self.assertRaises(ValueError):
            recipes.bedrock("1", self.p("groups"))  # wrong file type in the agents folder

    def test_cli_end_to_end_into_the_scanner(self):
        inst = _dump(self.p("installations.json"), *GH_INSTALLATIONS)
        out = self.p("exports", "github.json")
        os.makedirs(self.p("exports"))
        with redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(recipes.main(["github", "--org", "acme", "--installations", inst, "--out", out,
                                           "--exported-at", "2026-12-10T00:00:00Z"]), 0)
            self.assertEqual(recipes.main(["commands", "entra"]), 0)
        self.assertIn("unverified", buf.getvalue())
        s = scan.run([self.p("exports")], self.p("scan"))
        self.assertEqual(s["by_kind"]["agent"], 2)
        with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            self.assertEqual(recipes.main(["github", "--org", "acme", "--installations", self.p("nope.json"),
                                           "--out", out]), 2)

    def test_bad_cli_output_is_refused(self):
        bad = self.p("bad.json")
        with open(bad, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        with self.assertRaises(ValueError):
            recipes.read_json_docs(bad)
        empty = self.p("empty.json")
        open(empty, "w").close()
        with self.assertRaises(ValueError):
            recipes.read_json_docs(empty)
        with self.assertRaises(ValueError):
            recipes.entra("t", _dump(self.p("x.json"), {"unexpected": 1}))

    def test_recipes_never_touch_the_network(self):
        with open(recipes.__file__, encoding="utf-8") as fh:
            src = fh.read()
        for banned in ("import socket", "urllib.request", "http.client", "subprocess", "requests"):
            self.assertNotIn(banned, src)

    def test_docs_list_every_command(self):
        with open(DOCS, encoding="utf-8") as fh:
            text = fh.read()
        for platform, cmds in recipes.COMMANDS.items():
            for c in cmds:
                self.assertIn(c, text, platform)
        self.assertIn("unverified until tested on a real tenant", text)


if __name__ == "__main__":
    unittest.main()
