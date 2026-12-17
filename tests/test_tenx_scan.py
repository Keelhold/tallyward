# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
import copy
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from tallyward import cli
from tallyward.kel import core as kel
from tallyward.tenx import connectors, controls, fakeorg, graph, meter, outputs, scan
from tallyward.openscan.aibom import AIBOM, Asset, scope_is_write


def tmp(tc):
    d = tempfile.mkdtemp()
    tc.addCleanup(shutil.rmtree, d, True)
    return d


def fake_bom():
    bom = AIBOM(fakeorg.ORG, fakeorg.AS_OF)
    for doc in fakeorg.exports().values():
        for a in connectors.normalize(doc):
            bom.add(a)
    return bom


class ConnectorTest(unittest.TestCase):
    def test_fake_org_has_40_assets_over_six_platforms(self):
        bom = fake_bom()
        self.assertEqual(len(bom.assets), fakeorg.EXPECTED_ASSETS)
        self.assertEqual(set(bom.by_platform()), {"entra", "okta", "github", "bedrock", "azure_ai", "vertex"})
        self.assertEqual(bom.by_kind()["agent"], 15)

    def test_fake_org_exports_match_the_export_schema(self):
        try:
            from jsonschema_mini import validate
        except ImportError:
            from tests.jsonschema_mini import validate
        from tallyward.openscan import exports
        with open(os.path.join(os.path.dirname(exports.__file__), "export-0.1.schema.json"), encoding="utf-8") as fh:
            schema = json.load(fh)
        for name, doc in fakeorg.exports().items():
            self.assertEqual(validate(doc, schema), [], name)

    def test_normalizers_read_owner_scopes_and_external(self):
        bom = fake_bom()
        fin = bom.assets["entra:agent:finance-recon"]
        self.assertEqual(fin.owner_status, "departed")
        self.assertIn("Files.ReadWrite.All", fin.scopes)
        self.assertTrue(bom.assets["entra:tool:fx-rates-api"].external)
        self.assertFalse(bom.assets["entra:tool:graph-mail"].external)
        self.assertEqual(bom.assets["okta:agent:survey-analyzer"].owner_status, "departed")
        self.assertIsNone(bom.assets["okta:agent:contract-review-bot"].owner)
        self.assertEqual(bom.assets["github:agent:acme/release-tools/release-notes"].scopes, ["contents:write"])
        self.assertIs(bom.assets["github:mcp_server:mcp-web-fetch"].verified, False)
        self.assertEqual(bom.assets["bedrock:agent:CLAIMS01"].credentials[0]["type"], "iam_role")
        self.assertEqual(bom.assets["azure_ai:agent:procurement"].delegates_to, ["entra:agent:finance-recon"])
        self.assertIn("memory_from_external", bom.assets["vertex:agent:data-pipeline"].capabilities)
        self.assertIn("vendor:openai", bom.assets)

    def test_inactive_okta_app_skipped(self):
        doc = copy.deepcopy(fakeorg.exports()["okta"])
        doc["apps"][0]["status"] = "INACTIVE"
        ids = {a.id for a in connectors.normalize(doc)}
        self.assertNotIn("okta:agent:contract-review-bot", ids)

    def test_malformed_export(self):
        doc = copy.deepcopy(fakeorg.exports()["entra"])
        del doc["agents"][0]["id"]
        with self.assertRaises(ValueError):
            connectors.normalize(doc)

    def test_load_export_rejections(self):
        d = tmp(self)
        cases = {"notjson.json": "{", "wrongfmt.json": json.dumps({"format": "x"}),
                 "wrongver.json": json.dumps({"format": "tallyward-export", "format_version": "9"}),
                 "wrongplat.json": json.dumps({"format": "tallyward-export", "format_version": "0.1",
                                               "platform": "myspace"})}
        for name, text in cases.items():
            p = os.path.join(d, name)
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(text)
            with self.assertRaises(ValueError):
                connectors.load_export(p)

    def test_live_adapters_are_stubs_and_specs_are_ordered(self):
        for spec in connectors.SPECS.values():
            with self.assertRaises(connectors.LiveAdapterNotBuilt):
                spec.fetch_live()
            self.assertTrue(spec.read_only_scopes)
        order = [s.platform for s in sorted(connectors.SPECS.values(), key=lambda s: s.priority)]
        self.assertEqual(order[:6], ["entra", "purview", "okta", "workspace", "github", "bedrock"])
        parsers = {p for p, s in connectors.SPECS.items() if s.offline_normalizer}
        self.assertEqual(parsers, set(connectors.NORMALIZERS))
        self.assertIn("bedrock-agentcore and agent-registry", " ".join(connectors.SPECS["bedrock"].live_calls))

    def test_scope_heuristic(self):
        for s in ("Mail.Send", "Files.ReadWrite.All", "s3:PutObject", "contents:write", "roles/bigquery.dataEditor"):
            self.assertTrue(scope_is_write(s), s)
        for s in ("User.Read.All", "s3:GetObject", "contents:read", "roles/aiplatform.viewer"):
            self.assertFalse(scope_is_write(s), s)


class GraphTest(unittest.TestCase):
    def test_exactly_three_ghosts_and_decoys_not_flagged(self):
        g = graph.analyze(fake_bom())
        self.assertEqual(sorted(g["ghost_agent_candidates"]), sorted(fakeorg.EXPECTED_GHOSTS))
        for decoy in ("entra:agent:it-helpdesk", "okta:agent:survey-analyzer", "azure_ai:agent:procurement"):
            self.assertNotIn(decoy, g["ghost_agent_candidates"])
        ghost = next(f for f in g["findings"] if f["rule"] == "GHOST_AGENT_CANDIDATE")
        self.assertEqual(ghost["owasp_asi"], ["ASI03", "ASI10"])
        self.assertTrue(ghost["evidence"]["aggravated_by_external_tool"])
        rules = {f["rule"] for f in g["findings"]}
        for r in ("CODE_EXEC_WITHOUT_APPROVAL", "UNAUTHENTICATED_AGENT_DELEGATION", "MEMORY_WRITTEN_FROM_EXTERNAL",
                  "SHARED_AGENT_CREDENTIAL", "UNVERIFIED_MCP_WITH_WRITE", "UNOWNED_AGENT_WITH_WRITE"):
            self.assertIn(r, rules)
        self.assertFalse(any(f["rule"] == "UNOWNED_AGENT_WITH_WRITE" and f["agent"] in g["ghost_agent_candidates"]
                             for f in g["findings"]))
        for f in g["findings"]:
            self.assertTrue(all(a in graph.ASI_TITLES for a in f["owasp_asi"]))

    def test_ghost_needs_all_three_conditions(self):
        base = Asset(id="x:agent:a", kind="agent", name="a", platform="x", owner=None, scopes=["Files.ReadWrite.All"],
                     credentials=[{"id": "c", "type": "oauth", "last_used": "2026-01-01"}])
        for change in ({"owner": "someone", "owner_status": "active"}, {"scopes": ["User.Read"]},
                       {"credentials": [{"id": "c", "type": "oauth", "last_used": "2026-12-01"}]}):
            bom = AIBOM("o", "2026-12-10")
            a = Asset(**{**base.__dict__, **change})
            bom.add(a)
            self.assertEqual(graph.analyze(bom)["ghost_agent_candidates"], [], change)
        bom = AIBOM("o", "2026-12-10")
        bom.add(Asset(**base.__dict__))
        self.assertEqual(graph.analyze(bom)["ghost_agent_candidates"], ["x:agent:a"])

    def test_broad_read_only_grant_counts(self):
        bom = AIBOM("o", "2026-12-10")
        bom.add(Asset(id="x:agent:b", kind="agent", name="b", platform="x", scopes=["Directory.Read.All"],
                      credentials=[{"id": "c", "type": "oauth", "created": "2025-01-01"}]))
        self.assertEqual(graph.analyze(bom)["ghost_agent_candidates"], ["x:agent:b"])

    def test_stale_oauth_edge_cases(self):
        a = Asset(id="i", kind="agent", name="n", platform="p",
                  credentials=[{"id": "none", "type": "oauth"}, {"id": "bad", "type": "oauth", "last_used": "x"},
                               {"id": "key", "type": "sa_key", "last_used": "2020-01-01"}])
        import datetime as dt
        self.assertEqual(a.stale_oauth(dt.date(2026, 12, 10)), ["none", "bad"])

    def test_unknown_kind_rejected(self):
        with self.assertRaises(ValueError):
            AIBOM().add(Asset(id="a", kind="spaceship", name="a", platform="p"))


class ScanTest(unittest.TestCase):
    def test_scan_signs_chains_and_meters(self):
        d = tmp(self)
        ex = os.path.join(d, "ex")
        fakeorg.write_exports(ex)
        keys = os.path.join(d, "keys")
        kel.keygen(keys, "tallyward")
        out = os.path.join(d, "out")
        usage = os.path.join(d, "usage.jsonl")
        s1 = scan.run([ex], out, key_dir=keys, meter_path=usage, tenant="t1")
        self.assertEqual(s1["assets"], 40)
        self.assertEqual(s1["org"], "acme-demo")
        s2 = scan.run([os.path.join(ex, "entra.export.json")], out, key_dir=keys, org="Acme")
        self.assertEqual(s2["changes"]["removed"], 40 - s2["assets"])
        with open(os.path.join(out, "evidence-chain.json"), encoding="utf-8") as fh:
            chain = json.load(fh)
        self.assertEqual(len(chain), 2)
        with open(s2["bundle"], "rb") as fh:
            b2 = json.loads(fh.read())
        self.assertEqual(b2["statement"]["previous"], chain[0]["digest"])
        trust = kel.TrustStore.load(os.path.join(keys, kel.PUBLIC_FILE))
        with open(s1["bundle"], "rb") as fh:
            r = kel.verify_bundle(fh.read(), trust, evidence_dir=os.path.join(out, "evidence"))
        # bundle 1's aibom.json was overwritten by scan 2, but evidence/ keeps both by hash
        self.assertTrue(r.ok, r.problems)
        self.assertEqual(meter.report(usage, fakeorg.AS_OF[:7])["tenants"]["t1"]["monitored_assets"], 40)

    def test_scan_errors(self):
        d = tmp(self)
        with self.assertRaises(FileNotFoundError):
            scan.run([os.path.join(d, "missing")], d)
        with self.assertRaises(ValueError):
            scan.run([d], d)

    def test_controls_records_are_valid_kel(self):
        bom = fake_bom()
        g = graph.analyze(bom)
        res = controls.evaluate(bom, g)
        self.assertEqual({r["control"] for r in res}, set(controls.CONTROL_BY_ID))
        recs = controls.build_records(bom, g, res, b"{}", b"{}")
        st = kel.new_statement(product="tallyward", version="t", org="o", records=recs)
        self.assertEqual(kel.validate_statement(st), [])
        tox = next(r for r in recs if r["control_id"] == "TW-TOXIC-01")
        self.assertEqual(tox["result"], "fail")
        self.assertEqual(len(tox["data"]["ghost_agent_candidates"]), 3)
        empty = AIBOM("o", "2026-12-10")
        self.assertEqual(controls.evaluate(empty, graph.analyze(empty))[0]["result"], "fail")

    def test_cli_scan_and_connectors(self):
        d = tmp(self)
        ex = os.path.join(d, "ex")
        fakeorg.write_exports(ex)
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli.main(["scan", ex, "--out", os.path.join(d, "o")]), 0)
            self.assertEqual(cli.main(["scan", ex, "--out", os.path.join(d, "o"), "--fail-on-ghost", "--json"]), 1)
            self.assertEqual(cli.main(["connectors", "-v"]), 0)
            self.assertEqual(cli.main(["kel", "keygen", "--keys", os.path.join(d, "k")]), 0)
        self.assertIn("ghost-agent candidates: 3", buf.getvalue())
        self.assertIn("spec only", buf.getvalue())

    @unittest.skipUnless(kel.crypto_available(), "cryptography not installed")
    def test_cli_encrypted_keygen_and_fail_on(self):
        d = tmp(self)
        ex = os.path.join(d, "ex")
        fakeorg.write_exports(ex)
        os.environ["TW_TEST_KEY_PASS"] = "s3cret pass"
        self.addCleanup(os.environ.pop, "TW_TEST_KEY_PASS", None)
        buf = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["kel", "keygen", "--keys", os.path.join(d, "k"), "--passphrase-env",
                                       "TW_TEST_KEY_PASS", "--valid-days", "30"]), 0)
            self.assertEqual(cli.main(["kel", "keygen", "--keys", os.path.join(d, "k2"), "--passphrase-env",
                                       "TW_TEST_UNSET_VAR"]), 2)
            self.assertEqual(cli.main(["kel", "keygen", "--keys", os.path.join(d, "k")]), 2)  # never overwrites
            self.assertEqual(cli.main(["scan", ex, "--out", os.path.join(d, "o"), "--fail-on", "critical"]), 1)
            self.assertEqual(cli.main(["scan", ex, "--out", os.path.join(d, "o2"), "--fail-on", "none"]), 0)
        self.assertNotIn("s3cret", buf.getvalue())
        with open(os.path.join(d, "k", "mldsa65.pem"), "rb") as fh:
            self.assertIn(b"ENCRYPTED", fh.read())


class MeterTest(unittest.TestCase):
    def test_counts_distinct_assets_per_month(self):
        d = tmp(self)
        p = os.path.join(d, "u.jsonl")
        meter.record(p, "a", ["x", "y"], day="2026-12-01")
        meter.record(p, "a", ["y", "z"], day="2026-12-02")
        meter.record(p, "b", ["x"], day="2026-12-02")
        meter.record(p, "a", ["q"], day="2027-01-01")
        with open(p, "a", encoding="utf-8") as fh:
            fh.write("garbage\n")
        r = meter.report(p, "2026-12")
        self.assertEqual(r["tenants"]["a"], {"monitored_assets": 3, "peak_daily": 2, "days_observed": 2})
        self.assertEqual(r["total_monitored_assets"], 4)
        self.assertEqual(r["skipped_lines"], 1)
        with open(p, encoding="utf-8") as fh:
            self.assertNotIn('"x"', fh.read())  # ids are hashed
        with self.assertRaises(ValueError):
            meter.record(p, "bad tenant!", [])
        with self.assertRaises(ValueError):
            meter.report(p, "December")


class OutputsTest(unittest.TestCase):
    @unittest.skipUnless(kel.crypto_available(), "cryptography not installed")
    def test_all_formats_carry_kel_refs(self):
        d = tmp(self)
        kel.keygen(d, "tallyward")
        bom = fake_bom()
        g = graph.analyze(bom)
        recs = controls.build_records(bom, g, controls.evaluate(bom, g), b"{}", b"{}")
        b = kel.sign_bundle(kel.new_statement(product="tallyward", version="t", org="o", records=recs),
                            kel.load_signers(d))
        cdx = outputs.build("cyclonedx", bom, g, b)
        self.assertEqual(cdx["bomFormat"], "CycloneDX")
        self.assertEqual(len(cdx["components"]) + len(cdx["services"]), 40)
        self.assertTrue(any(c["type"] == "machine-learning-model" for c in cdx["components"]))
        self.assertTrue(any(p["name"] == "kel:bundle_id" for p in cdx["metadata"]["properties"]))
        ocsf = outputs.build("ocsf", bom, g, b)
        self.assertEqual(ocsf[0]["class_uid"], 2004)
        self.assertEqual(ocsf[0]["unmapped"]["kel"]["kel_bundle_id"], b["statement"]["bundle_id"])
        self.assertIsNotNone(ocsf[0]["unmapped"]["kel"]["record_id"])
        for fmt in ("jira", "slack", "teams"):
            p = outputs.build(fmt, bom, g, b)
            self.assertTrue(p)
            self.assertIn(b["statement"]["bundle_id"], json.dumps(p))
        self.assertTrue(outputs.build("sentinel", bom, g, b)["rows"])
        self.assertIn("documents", outputs.build("vanta", bom, g, b))
        self.assertIsNone(outputs.kel_ref(None)["kel"])
        with self.assertRaises(ValueError):
            outputs.build("fax", bom, g)
        with self.assertRaises(outputs.OutputNotBuilt):
            outputs.deliver("slack", {})

    def test_every_rule_cites_a_record_that_covers_it(self):
        # every graph rule maps to a control, and that control's signed record lists the agent
        self.assertEqual({r[0] for r in graph.RULES}, set(outputs._RULE_TO_CONTROL))
        self.assertEqual(outputs._RULE_TO_CONTROL["SHARED_AGENT_CREDENTIAL"], "TW-CRED-01")
        self.assertEqual(outputs._RULE_TO_CONTROL["SENSITIVE_DATA_TO_EXTERNAL_TOOL"], "TW-DATA-01")
        bom = fake_bom()
        g = graph.analyze(bom)
        res = {r["control"]: r for r in controls.evaluate(bom, g)}
        recs = controls.build_records(bom, g, list(res.values()), b"{}", b"{}")
        bundle = {"statement": kel.new_statement(product="tallyward", version="t", org="o", records=recs)}
        by_record = {r["record_id"]: r for r in recs}
        rules_seen = set()
        for row in outputs.sentinel(g, bundle)["rows"]:
            rules_seen.add(row["Rule"])
            rec = by_record[row["KelRecordId"]]
            self.assertIn(row["Agent"], rec["data"]["failing"], (row["Rule"], rec["control_id"]))
            self.assertEqual(rec["result"], "fail")
        for ev in outputs.ocsf(g, bundle):
            rec = by_record[ev["unmapped"]["kel"]["record_id"]]
            self.assertIn(ev["ai_agent"]["uid"], rec["data"]["failing"])
        self.assertIn("SHARED_AGENT_CREDENTIAL", rules_seen)
        self.assertIn("SENSITIVE_DATA_TO_EXTERNAL_TOOL", rules_seen)
        # a rule with no covering control cites no record instead of a wrong one
        self.assertIsNone(outputs.kel_ref(bundle, None)["record_id"])
        self.assertIsNone(outputs.kel_ref(bundle, "TW-NOPE-01")["record_id"])


class FakeOrgPersonFactsTest(unittest.TestCase):
    def test_fake_org_carries_person_facts(self):
        a = fake_bom().assets
        self.assertEqual(a["entra:agent:finance-recon"].owner_left_on, "2026-05-15")
        sales = a["entra:agent:sales-summary"]
        self.assertEqual((sales.owner, sales.owner_status), ("bob@acme.example", "active"))
        self.assertEqual(sales.co_owners, [{"owner": "mia@acme.example", "owner_status": "departed",
                                            "left_on": "2026-09-30"}])
        self.assertEqual(a["okta:agent:survey-analyzer"].owner_left_on, "2026-10-01")


if __name__ == "__main__":
    unittest.main()
