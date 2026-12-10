# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Findings lifecycle: stable ids, open/acknowledged/suppressed/resolved,
reopen on reappearance and on suppression expiry, ownership, tamper-evident
history, per-rule thresholds, the CI gate, and suppressions signed into KEL."""
import copy
import datetime as dt
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from tallyward.kel import core as kel
from tallyward.tenx import fakeorg, findings, scan

T0 = dt.datetime(2026, 12, 10, 12, 0, tzinfo=dt.timezone.utc)


def later(days):
    return T0 + dt.timedelta(days=days)


class LifecycleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.d, True)
        ex = os.path.join(cls.d, "exports")
        fakeorg.write_exports(ex)
        with redirect_stdout(io.StringIO()):
            cls.summary = scan.run([ex], os.path.join(cls.d, "out"))
        cls.obs = findings.observations(cls.summary)

    def fresh(self, policy=None):
        st = findings.new_state()
        findings.update(st, self.obs, policy, now=T0)
        return st

    def test_ids_are_stable_and_unique(self):
        ids = [o["id"] for o in self.obs]
        self.assertEqual(len(ids), len(set(ids)))
        again = findings.observations(copy.deepcopy(self.summary))
        self.assertEqual(ids, [o["id"] for o in again])
        self.assertEqual(findings.finding_id("R", "a"), findings.finding_id("R", "a"))
        self.assertNotEqual(findings.finding_id("R", "a"), findings.finding_id("R", "b"))
        rules = {o["rule"] for o in self.obs}
        self.assertIn("GHOST_AGENT_CANDIDATE", rules)
        # an agent a graph rule already reports is not reported again by the control that covers that rule
        pairs = {(o["control"], o["subject"]) for o in self.obs if o["rule"] != o["control"]}
        for o in self.obs:
            if o["rule"] == o["control"]:
                self.assertNotIn((o["control"], o["subject"]), pairs)

    def test_open_resolve_reopen(self):
        st = self.fresh()
        self.assertTrue(all(f["status"] == "open" for f in st["findings"].values()))
        gone = self.obs[0]["id"]
        c = findings.update(st, self.obs[1:], now=later(1))
        self.assertEqual(c["resolved"], 1)
        self.assertEqual(st["findings"][gone]["status"], "resolved")
        c = findings.update(st, self.obs, now=later(2))
        self.assertEqual(c["reopened"], 1)
        f = st["findings"][gone]
        self.assertEqual([e["event"] for e in f["history"]], ["detected", "resolved", "reopened"])
        self.assertEqual(f["first_seen"], kel.ts(T0))
        self.assertEqual(f["last_seen"], kel.ts(later(2)))
        self.assertEqual(findings.verify_history(st), [])

    def test_ack_assign_and_gate(self):
        st = self.fresh()
        crit = [f for f in st["findings"].values() if f["severity"] == "critical"]
        self.assertTrue(crit)
        fid = crit[0]["id"]
        findings.acknowledge(st, fid, "alice@example.org", "looking", now=later(1))
        findings.assign(st, fid, "bob@example.org", "alice@example.org", now=later(1))
        self.assertEqual(st["findings"][fid]["owner"], "bob@example.org")
        self.assertIn(fid, [f["id"] for f in findings.gate(st, "critical")])   # acknowledged still fails a gate
        with self.assertRaises(findings.LifecycleError):
            findings.acknowledge(st, fid, "alice@example.org")
        self.assertEqual(findings.gate(st, "none"), [])

    def test_suppression_rules_and_expiry(self):
        st = self.fresh()
        fid = next(f["id"] for f in st["findings"].values() if f["severity"] == "critical")
        bad = dict(reason="accepted risk for the pilot", expires="2027-01-01", requested_by="alice@example.org",
                   approver="carol@example.org", now=later(1))
        for change, msg in (({"approver": "ALICE@example.org"}, "different person"),
                            ({"reason": "ok"}, "reason"),
                            ({"expires": "2026-12-01"}, "future"),
                            ({"expires": "2028-01-01"}, "at most 90 days"),
                            ({"expires": "soon"}, "YYYY-MM-DD")):
            with self.assertRaisesRegex(findings.LifecycleError, msg):
                findings.suppress(st, fid, **{**bad, **change})
        rec = findings.suppress(st, fid, **bad)
        self.assertEqual(rec["actor"], {"type": "human", "id": "carol@example.org"})
        self.assertEqual(rec["kind"], "control_check")
        self.assertTrue(rec["rule_version"].startswith("tallyward-findings-policy@sha256:"))
        self.assertEqual(rec["correlation_id"], fid)
        self.assertNotIn(fid, [f["id"] for f in findings.gate(st, "low")])
        c = findings.update(st, self.obs, now=later(10))
        self.assertEqual(st["findings"][fid]["status"], "suppressed")
        self.assertGreaterEqual(c["suppressed"], 1)
        c = findings.update(st, self.obs, now=dt.datetime(2027, 1, 2, tzinfo=dt.timezone.utc))
        self.assertEqual(c["suppression_expired"], 1)
        self.assertEqual(st["findings"][fid]["status"], "open")
        self.assertIn("suppression_expired", [e["event"] for e in st["findings"][fid]["history"]])
        self.assertEqual(findings.verify_history(st), [])

    def test_per_rule_thresholds(self):
        policy = findings.validate_policy({
            "default": {"min_severity": "high"},
            "rules": {"GHOST_AGENT_CANDIDATE": {"min_blast_radius": 999},
                      "TW-PRIV-01": {"severity": "critical", "max_suppression_days": 7}}})
        st = self.fresh(policy)
        rules = {f["rule"] for f in st["findings"].values()}
        self.assertNotIn("GHOST_AGENT_CANDIDATE", rules)
        self.assertTrue(all(findings.SEVERITIES.index(f["severity"]) >= 3 for f in st["findings"].values()))
        priv = [f for f in st["findings"].values() if f["rule"] == "TW-PRIV-01"]
        self.assertTrue(priv and all(f["severity"] == "critical" for f in priv))
        with self.assertRaisesRegex(findings.LifecycleError, "at most 7 days"):
            findings.suppress(st, priv[0]["id"], reason="vendor migration window", expires="2026-12-31",
                              requested_by="a@x", approver="b@x", policy=policy, now=later(0))
        self.assertNotEqual(findings.policy_version(policy), findings.policy_version(findings.load_policy(None)))
        for bad in ({"rules": {"X": {"min_severity": "huge"}}}, {"rules": {"X": {"oops": 1}}}, {"extra": {}},
                    {"default": {"max_suppression_days": -1}}):
            with self.assertRaises(findings.LifecycleError):
                findings.validate_policy(bad)

    def test_history_tampering_detected(self):
        st = self.fresh()
        fid = next(iter(st["findings"]))
        findings.acknowledge(st, fid, "alice@example.org", now=later(1))
        t = copy.deepcopy(st)
        t["findings"][fid]["history"][0]["at"] = "2020-01-01T00:00:00Z"
        self.assertTrue(findings.verify_history(t))
        t = copy.deepcopy(st)
        del t["findings"][fid]["history"][0]
        self.assertTrue(findings.verify_history(t))
        t = copy.deepcopy(st)
        t["findings"][fid]["status"] = "resolved"
        self.assertTrue(findings.verify_history(t))

    @unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
    def test_cli_and_signed_suppression(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        out = os.path.join(d, "out")
        shutil.copytree(os.path.join(self.d, "out"), out)
        keys = os.path.join(d, "keys")
        kel.keygen(keys, "tallyward")
        state = os.path.join(d, "state.json")
        with redirect_stdout(io.StringIO()) as so, redirect_stderr(io.StringIO()):
            self.assertEqual(findings.main(["update", "--state", state, "--scan-out", out, "--fail-on", "critical"]), 1)
            fid = next(f["id"] for f in json.load(open(state))["findings"].values() if f["severity"] == "critical")
            self.assertEqual(findings.main(["suppress", "--state", state, fid, "--reason", "pilot accepted risk",
                                            "--expires", (dt.date.today() + dt.timedelta(days=30)).isoformat(),
                                            "--requested-by", "alice@example.org", "--approver", "carol@example.org",
                                            "--keys", keys, "--scan-out", out, "--org", "Acme"]), 0)
            self.assertEqual(findings.main(["list", "--state", state, "--status", "suppressed"]), 0)
            self.assertEqual(findings.main(["verify", "--state", state]), 0)
            self.assertEqual(findings.main(["ack", "--state", state, "F-0000", "--by", "x"]), 2)
        self.assertIn(fid, so.getvalue())
        trust = kel.TrustStore.load(os.path.join(keys, kel.PUBLIC_FILE))
        bdir = os.path.join(out, "bundles")
        raw = kel.read_bundle(os.path.join(bdir, sorted(os.listdir(bdir))[-1]))
        r = kel.verify_bundle(raw, trust)
        self.assertTrue(r.ok, r.problems)
        rec = r.statement["records"][0]
        self.assertEqual((rec["control_id"], rec["actor"]["type"]), (findings.SUPPRESSION_CONTROL, "human"))


if __name__ == "__main__":
    unittest.main()
