# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
import hashlib
import json
import os
import re
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

from tallyward import demo

from helpers import tmpdir

UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
DATETIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
TOKEN = re.compile(r"^[A-Za-z_][\w.\-]*$")


class DemoAndReportTest(unittest.TestCase):
    """Runs the bundled demo once and checks every artifact it produces."""

    @classmethod
    def setUpClass(cls):
        import tempfile
        cls._tmp = tempfile.TemporaryDirectory()
        cls.out = os.path.join(cls._tmp.name, "demo-out")
        t0 = time.monotonic()
        with redirect_stdout(StringIO()) as so, redirect_stderr(StringIO()):
            cls.rc = demo.run(cls.out)
        cls.elapsed = time.monotonic() - t0
        cls.stdout = so.getvalue()

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def load(self, name):
        with open(os.path.join(self.out, name), encoding="utf-8") as fh:
            return json.load(fh)

    def test_demo_end_to_end(self):
        self.assertEqual(self.rc, 0, self.stdout)
        self.assertLess(self.elapsed, 60)
        d = self.load("diff.json")
        self.assertEqual(sorted(d["running_unregistered"]), ["mcp_server:analytics", "model_api_use:anthropic"])
        self.assertEqual([e["id"] for e in d["registered_no_evidence"]], ["legacy-chatbot"])
        p = self.load("prove.json")
        self.assertEqual({r["verdict"] for r in p["results"] if r["target"] == "chat-weak"}, {"fail"})
        self.assertEqual({r["verdict"] for r in p["results"] if r["target"] == "chat-hardened"}, {"pass"})
        self.assertIn("exit code 3", self.stdout)  # unsigned engagement was refused first

    def test_oscal_assessment_results_structure(self):
        doc = self.load("oscal-assessment-results.json")
        ar = doc["assessment-results"]
        self.assertEqual(set(doc), {"assessment-results"})
        self.assertRegex(ar["uuid"], UUID)
        md = ar["metadata"]
        for k in ("title", "last-modified", "version", "oscal-version"):
            self.assertIn(k, md)
        self.assertRegex(md["oscal-version"], r"^1\.1\.\d+$")
        self.assertRegex(md["last-modified"], DATETIME)
        self.assertIn("href", ar["import-ap"])
        self.assertEqual(len(ar["results"]), 1)
        res = ar["results"][0]
        for k in ("uuid", "title", "description", "start", "reviewed-controls"):
            self.assertIn(k, res)
        self.assertRegex(res["start"], DATETIME)
        self.assertTrue(res["reviewed-controls"]["control-selections"])
        obs_ids = set()
        for o in res["observations"]:
            self.assertRegex(o["uuid"], UUID)
            self.assertTrue(set(o["methods"]) <= {"EXAMINE", "INTERVIEW", "TEST", "UNKNOWN"})
            self.assertTrue(set(o["types"]) <= {"ssp-statement-issue", "control-objective", "mitigation", "finding", "historic"})
            self.assertRegex(o["collected"], DATETIME)
            obs_ids.add(o["uuid"])
        states = set()
        for f in res["findings"]:
            self.assertRegex(f["uuid"], UUID)
            self.assertTrue(f["title"] and f["description"])
            self.assertEqual(f["target"]["type"], "objective-id")
            self.assertRegex(f["target"]["target-id"], TOKEN)
            states.add(f["target"]["status"]["state"])
            for ro in f["related-observations"]:
                self.assertIn(ro["observation-uuid"], obs_ids)
            for prop in f["props"]:
                self.assertRegex(prop["name"], TOKEN)
                self.assertTrue(prop["value"])
                self.assertEqual(prop["ns"], "urn:tallyward")
        self.assertEqual(states, {"satisfied", "not-satisfied"})
        for r in ar["back-matter"]["resources"]:
            self.assertRegex(r["uuid"], UUID)
            self.assertEqual(r["rlinks"][0]["hashes"][0]["algorithm"], "SHA-256")

    def test_cyclonedx_structure(self):
        bom = self.load("cyclonedx-mlbom.json")
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.6")
        self.assertRegex(bom["serialNumber"], r"^urn:uuid:[0-9a-f-]{36}$")
        self.assertEqual(bom["version"], 1)
        types = {"application", "framework", "library", "container", "platform", "operating-system", "device",
                 "device-driver", "firmware", "file", "machine-learning-model", "data", "cryptographic-asset"}
        refs = set()
        for c in bom["components"]:
            self.assertIn(c["type"], types)
            self.assertTrue(c["name"])
            refs.add(c["bom-ref"])
        for s in bom.get("services", []):
            refs.add(s["bom-ref"])
        self.assertEqual(len(refs), len(bom["components"]) + len(bom.get("services", [])))
        models = [c for c in bom["components"] if c["type"] == "machine-learning-model"]
        self.assertEqual(len(models), 3)
        libs = {c["name"]: c for c in bom["components"] if c["type"] == "library"}
        self.assertEqual(libs["openai"]["purl"], "pkg:pypi/openai@1.54.4")

    def test_sha256_manifest_matches_files(self):
        with open(os.path.join(self.out, "SHA256SUMS"), encoding="utf-8") as fh:
            lines = [l.split("  ", 1) for l in fh.read().splitlines()]
        names = {n for _, n in lines}
        for required in ("inventory.json", "diff.json", "prove.json", "report.md", "oscal-assessment-results.json",
                         "cyclonedx-mlbom.json", "engagement.yaml"):
            self.assertIn(required, names)
        for digest, name in lines:
            with open(os.path.join(self.out, name), "rb") as fh:
                self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), digest, name)
        m = self.load("manifest.json")
        self.assertTrue(any(s["path"] == ".mcp.json" for s in m["source_evidence"]))

    def test_demo_pin_rug_pull_and_sarif(self):
        self.assertIn("exit code 1", self.stdout)  # pin --check failed on the rug-pull
        p = self.load("pin.json")
        self.assertEqual(p["drift"]["changed"][0]["id"], "tools:weather.tools.json")
        types = {f["type"] for f in p["findings"]}
        self.assertTrue({"PIN_ENTRY_CHANGED", "SKILL_HIDDEN_UNICODE", "SKILL_HIDDEN_INSTRUCTION",
                         "SKILL_INSTRUCTION_OVERRIDE", "SKILL_EXFIL_INSTRUCTION", "SKILL_SILENT_TOOL_CALL",
                         "SKILL_UNKNOWN_URL"} <= types, types)
        self.assertFalse(any("changelog-writer" in f["evidence"][0]["path"] for f in p["findings"]))
        s = self.load("tallyward.sarif")
        self.assertEqual(s["version"], "2.1.0")
        self.assertTrue({"PIN_ENTRY_CHANGED", "MCP_INLINE_SECRET"} <= {r["ruleId"] for r in s["runs"][0]["results"]})
        with open(os.path.join(self.out, "report.md"), encoding="utf-8") as fh:
            self.assertIn("lockfile drift: 0 added, 0 removed, 1 changed", fh.read())
        m = self.load("manifest.json")
        self.assertTrue(any(x["path"] == "skills/pdf-summarizer/SKILL.md" for x in m["source_evidence"]))

    def test_demo_authcheck_weak_fails_hardened_passes(self):
        a = self.load("authcheck.json")
        by = {}
        for r in a["results"]:
            by.setdefault(r["target"], {})[r["check"]] = r["verdict"]
        self.assertEqual(set(by["mcp-hardened"].values()), {"pass"})
        for check in ("missing-token-401", "resource-metadata", "audience-validated", "issuer-validated",
                      "no-token-passthrough"):
            self.assertEqual(by["mcp-weak"][check], "fail", check)
        ar = self.load("oscal-assessment-results.json")["assessment-results"]["results"][0]
        props = {p["value"] for f in ar["findings"] for p in f["props"]}
        self.assertIn("AML.T0091.000", props)
        self.assertTrue(any(o["title"].startswith("Failed: token for another resource") and o["methods"] == ["TEST"]
                            for o in ar["observations"]))
        s = self.load("tallyward.sarif")
        self.assertIn("MCPAUTH_AUDIENCE_NOT_VALIDATED", {r["ruleId"] for r in s["runs"][0]["results"]})
        with open(os.path.join(self.out, "report.md"), encoding="utf-8") as fh:
            self.assertIn("## MCP authorization checks", fh.read())

    def test_no_secret_values_in_bundle(self):
        for dirpath, _, files in os.walk(self.out):
            for f in files:
                with open(os.path.join(dirpath, f), encoding="utf-8", errors="replace") as fh:
                    self.assertNotIn("demo-not-a-real-token-0000", fh.read(), f)

    def test_demo_refuses_foreign_out_dir(self):
        d = tmpdir(self)
        open(os.path.join(d, "keep.txt"), "w").close()
        with self.assertRaises(SystemExit):
            demo.run(d)
        self.assertTrue(os.path.exists(os.path.join(d, "keep.txt")))


if __name__ == "__main__":
    unittest.main()
