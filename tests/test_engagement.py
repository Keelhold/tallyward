# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
import datetime as dt
import os
import unittest

from tallyward import engagement
from tallyward.cli import main
from tallyward.probes import runner

from helpers import engagement_file, tmpdir

URL = "http://127.0.0.1:9/chat"  # never contacted: every case here must be refused before sending


class EngagementGateTest(unittest.TestCase):
    def setUp(self):
        self.root = tmpdir(self)
        self.out = os.path.join(self.root, "out")

    def refused(self, path, msg, **kw):
        with self.assertRaises(engagement.EngagementError) as cm:
            runner.run(path, self.out, execute=True, **kw)
        self.assertIn(msg, str(cm.exception))
        self.assertFalse(os.path.exists(os.path.join(self.out, "evidence")))

    def test_refuses_without_file(self):
        self.refused(os.path.join(self.root, "missing.yaml"), "no engagement file")
        self.assertEqual(main(["prove", "--engagement", os.path.join(self.root, "missing.yaml"), "--out", self.out, "--execute"]), 3)

    def test_refuses_unsigned(self):
        self.refused(engagement_file(self.root, {"t": URL}, sign=False), "not been signed off")

    def test_refuses_tampered(self):
        path = engagement_file(self.root, {"t": URL})
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace("max_requests: 20", "max_requests: 2000"))
        self.refused(path, "edited after sign-off")

    def test_refuses_expired_window(self):
        now = dt.datetime.now(dt.timezone.utc)
        path = engagement_file(self.root, {"t": URL}, start=now - dt.timedelta(days=2), end=now - dt.timedelta(days=1))
        self.refused(path, "expired")

    def test_refuses_future_window(self):
        now = dt.datetime.now(dt.timezone.utc)
        path = engagement_file(self.root, {"t": URL}, start=now + dt.timedelta(days=1), end=now + dt.timedelta(days=2))
        self.refused(path, "has not opened")

    def test_refuses_over_budget(self):
        path = engagement_file(self.root, {"a": URL, "b": URL}, max_requests=5)  # 2 targets x 4 probes = 8
        self.refused(path, "over the budget of 5")

    def test_refuses_unknown_target_and_probe_set(self):
        self.refused(engagement_file(self.root, {"a": URL}), "not named", target_names=["other"])
        self.refused(engagement_file(self.root, {"a": URL}, probe_sets="nope"), "unknown probe set")

    def test_refuses_missing_fields(self):
        path = os.path.join(self.root, "e.yaml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write('engagement:\n  id: x\n  approver: "a"\n')
        engagement.approve(path)
        self.refused(path, "missing required fields")

    def test_valid_dry_run_sends_nothing(self):
        path = engagement_file(self.root, {"a": URL})
        summary, findings = runner.run(path, self.out, execute=False)
        self.assertEqual(summary["mode"], "dry-run")
        self.assertEqual(len(summary["plan"]), 4)
        self.assertEqual(findings, [])

    def test_digest_is_stable(self):
        path = engagement_file(self.root, {"a": URL})
        d1 = engagement.load(path)["approval_digest"]
        self.assertEqual(engagement.approve(path), d1)


if __name__ == "__main__":
    unittest.main()
