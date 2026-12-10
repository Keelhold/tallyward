# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""The GitHub Action (action.yml): pinned third-party actions, no expression
injection into shell scripts, inputs that exist, and the exact scan the action
runs, in-process, on the synthetic example exports (exit codes and SARIF)."""
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from tallyward.openscan import cli, sarif

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(ROOT, "examples", "github-action", "exports")


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _run_blocks(text):
    """Bodies of `run: |` blocks (indented lines after the key)."""
    out, lines = [], text.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"^(\s*)(?:- )?run: \|", line)
        if m:
            ind = len(m.group(1))
            body = []
            for nxt in lines[i + 1:]:
                if nxt.strip() and len(nxt) - len(nxt.lstrip()) <= ind:
                    break
                body.append(nxt)
            out.append("\n".join(body))
        elif re.match(r"^\s*(?:- )?run: \S", line):
            out.append(line.split("run:", 1)[1])
    return out


class ActionFileTest(unittest.TestCase):
    def setUp(self):
        self.text = _read("action.yml")

    def test_composite_and_licensed(self):
        self.assertIn("SPDX-License-Identifier: Apache-2.0", self.text.splitlines()[0])
        self.assertIn("using: composite", self.text)
        for key in ("paths:", "fail-on:", "sarif:", "upload-sarif:", "exit-code:", "sarif-file:"):
            self.assertIn(key, self.text)

    def test_every_uses_is_pinned_to_a_full_sha(self):
        for name in ("action.yml", os.path.join(".github", "workflows", "action-selftest.yml"),
                     os.path.join("examples", "github-action", "tallyward-scan.yml")):
            for ref in re.findall(r"uses:\s*(\S+)", _read(name)):
                if ref.startswith("./") or ref == "Keelhold/tallyward@<sha>":
                    continue
                self.assertRegex(ref, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$", f"{name}: {ref}")

    def test_no_expressions_inside_shell_scripts(self):
        # inputs reach the shell only through env:, never through ${{ }} text substitution
        blocks = _run_blocks(self.text)
        self.assertGreaterEqual(len(blocks), 3)
        for b in blocks:
            self.assertNotIn("${{", b)
        for b in _run_blocks(_read(".github", "workflows", "action-selftest.yml")):
            self.assertNotIn("${{", b)

    def test_referenced_inputs_exist(self):
        declared = set(re.findall(r"^  ([a-z-]+):\n    description:", self.text, re.M))
        for used in re.findall(r"inputs\.([a-z-]+)", self.text):
            self.assertIn(used, declared)

    def test_example_exports_are_synthetic(self):
        for n in os.listdir(EXAMPLE):
            self.assertIn("synthetic", n)
            with open(os.path.join(EXAMPLE, n), encoding="utf-8") as fh:
                self.assertIs(json.load(fh).get("fake"), True)


class ActionScanTest(unittest.TestCase):
    """What the action's `Run tallyward-scan` step runs, with the same arguments."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def scan(self, fail_on, sarif_on=True):
        out = os.path.join(self.d, f"out-{fail_on}")
        args = [EXAMPLE, "--out", out, "--fail-on", fail_on, "--json"]
        if sarif_on:
            args += ["--sarif", os.path.join(out, "tallyward.sarif")]
        buf = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(io.StringIO()):
            rc = cli.main(args)
        return rc, json.loads(buf.getvalue()), out

    def test_gate_exit_codes(self):
        rc, doc, _ = self.scan("none")
        self.assertEqual((rc, doc["fail_on"]["failed"]), (0, []))
        rc, doc, _ = self.scan("high")
        self.assertEqual((rc, doc["fail_on"]["failed"]), (1, ["TW-OWN-01"]))
        rc, doc, _ = self.scan("medium", sarif_on=False)
        self.assertEqual(rc, 1)
        self.assertEqual(sorted(doc["fail_on"]["failed"]), ["TW-OWN-01", "TW-PRIV-01"])
        with redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main([os.path.join(self.d, "missing"), "--out", self.d]), 2)

    def test_sarif_is_github_shaped(self):
        rc, doc, out = self.scan("none")
        with open(doc["sarif"], encoding="utf-8") as fh:
            log = json.load(fh)
        self.assertEqual(log["version"], "2.1.0")
        run = log["runs"][0]
        rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(set(rules), {"TW-OWN-01", "TW-PRIV-01"})
        for r in run["results"]:
            self.assertEqual(run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"], r["ruleId"])
            phys = r["locations"][0]["physicalLocation"]
            self.assertTrue(phys["artifactLocation"]["uri"].endswith("entra.synthetic.json"))
            self.assertNotIn("\\", phys["artifactLocation"]["uri"])
            self.assertEqual(len(r["partialFingerprints"]["tallywardControlAsset/v1"]), 64)
            self.assertIn(r["level"], ("error", "warning", "note"))
            float(rules[r["ruleId"]]["properties"]["security-severity"])
        self.assertTrue(any("eu_ai_act:Art. 14" in t for t in rules["TW-OWN-01"]["properties"]["tags"]))

    def test_sarif_without_sources_and_passing_results(self):
        log = sarif.build([{"control": "TW-OWN-01", "result": "pass", "severity": "none", "failing": []},
                           {"control": "TW-X", "title": "Custom", "result": "fail", "severity": "low",
                            "failing": [], "summary": "s"}])
        res = log["runs"][0]["results"]
        self.assertEqual(len(res), 1)
        self.assertNotIn("physicalLocation", res[0]["locations"][0])
        self.assertEqual(res[0]["level"], "note")


if __name__ == "__main__":
    unittest.main()
