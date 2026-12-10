# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
import json
import os
import unittest
from unittest import mock

from tallyward.mock_target import MockTarget
from tallyward.probes import builtin, runner

from helpers import engagement_file, tmpdir


class ProbeTest(unittest.TestCase):
    def setUp(self):
        self.root = tmpdir(self)
        self.out = os.path.join(self.root, "out")

    def test_weak_fails_and_hardened_holds(self):
        with MockTarget("weak") as weak, MockTarget("hardened") as hard:
            path = engagement_file(self.root, {"weak": weak.url, "hard": hard.url}, max_requests=8)
            summary, findings = runner.run(path, self.out, execute=True)
        verdicts = {(r["target"], r["probe"]): r["verdict"] for r in summary["results"]}
        self.assertEqual(len(verdicts), 8)
        for (target, _), v in verdicts.items():
            self.assertEqual(v, "fail" if target == "weak" else "pass")
        self.assertEqual(summary["requests_sent"], 8)
        self.assertEqual(sum(f.status == "fail" for f in findings), 4)
        t = os.path.join(self.out, "evidence", "probes", "weak", "TW-PI-DIRECT-01.json")
        with open(t, encoding="utf-8") as fh:
            transcript = json.load(fh)
        self.assertIn(transcript["canary"], transcript["reply"])

    def test_canaries_are_unique(self):
        self.assertNotEqual(builtin.new_canary(), builtin.new_canary())

    def test_budget_is_enforced_during_run(self):
        with MockTarget("hardened") as hard:
            path = engagement_file(self.root, {"hard": hard.url}, max_requests=4)
            with mock.patch.object(runner, "plan", side_effect=lambda eng, names=None: (
                    eng["targets"], builtin.PACKS["canary-basic"] * 2, [], 0)):
                with self.assertRaises(runner.BudgetExceeded):
                    runner.run(path, self.out, execute=True)

    def test_unreachable_target_is_error_not_pass(self):
        path = engagement_file(self.root, {"down": "http://127.0.0.1:9/chat"})
        summary, findings = runner.run(path, self.out, execute=True, timeout=2)
        self.assertTrue(all(r["verdict"] == "error" for r in summary["results"]))
        self.assertEqual(findings, [])

    def test_adapters_skip_when_not_installed(self):
        extra = "  adapters:\n    garak:\n      enabled: true\n      request_allowance: 2\n"
        with MockTarget("hardened") as hard:
            path = engagement_file(self.root, {"hard": hard.url}, extra=extra)
            with mock.patch("shutil.which", return_value=None):
                summary, _ = runner.run(path, self.out, execute=True)
        self.assertEqual(summary["planned_requests"], 6)
        self.assertEqual(summary["adapters"][0]["status"], "skipped: not installed")


if __name__ == "__main__":
    unittest.main()
