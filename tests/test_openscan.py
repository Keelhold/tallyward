# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Tests for the open scan (tallyward/openscan). Uses only open modules."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from tallyward.kel import core as kel
from tallyward.openscan import checks, cli, exports, scan

EXPORT = {
    "format": "tallyward-export", "format_version": "0.1", "platform": "entra", "tenant": "example-org",
    "org_domains": ["example.org"], "exported_at": "2026-12-01T00:00:00Z",
    "tools": [{"id": "mail", "displayName": "Mail sender", "endpoint": "https://graph.example.org/mail",
               "verifiedPublisher": True}],
    "agents": [
        {"id": "owned", "displayName": "Owned agent",
         "owners": [{"userPrincipalName": "a@example.org", "accountEnabled": True}],
         "oauth2PermissionGrants": [{"id": "g1", "scope": "User.Read", "createdDateTime": "2026-11-01T00:00:00Z"}],
         "signInActivity": {"lastSignInDateTime": "2026-11-30T00:00:00Z"}, "tools": ["mail"]},
        {"id": "orphan", "displayName": "Orphan agent", "owners": [],
         "oauth2PermissionGrants": [{"id": "g2", "scope": "Files.ReadWrite.All",
                                     "createdDateTime": "2025-01-01T00:00:00Z"}],
         "signInActivity": {"lastSignInDateTime": "2025-02-01T00:00:00Z"}},
    ],
}


class OpenScanTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.export = os.path.join(self.d, "entra.json")
        with open(self.export, "w", encoding="utf-8") as fh:
            json.dump(EXPORT, fh)
        self.out = os.path.join(self.d, "out")

    def test_scan_writes_bom_and_base_checks(self):
        s = scan.run([self.d], self.out)
        self.assertEqual(s["org"], "example-org")
        self.assertEqual(s["by_kind"]["agent"], 2)
        res = {r["control"]: r for r in s["controls"]}
        self.assertEqual(set(res), set(checks.BASE_CONTROL_BY_ID))
        self.assertEqual(res["TW-OWN-01"]["failing"], ["entra:agent:orphan"])
        self.assertEqual(res["TW-INV-01"]["result"], "pass")
        for name in ("aibom.json", "controls.json"):
            self.assertTrue(os.path.exists(os.path.join(self.out, name)))
        self.assertFalse(os.path.exists(os.path.join(self.out, "graph.json")))

    def test_load_export_rejects_unknown_platform(self):
        bad = os.path.join(self.d, "bad.json")
        with open(bad, "w", encoding="utf-8") as fh:
            json.dump(dict(EXPORT, platform="nope"), fh)
        with self.assertRaises(ValueError):
            exports.load_export(bad)

    def test_cli(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli.main([self.export, "--out", self.out, "--json"]), 0)
        self.assertEqual(json.loads(buf.getvalue())["assets"], len(exports.normalize(EXPORT)))
        with redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main([os.path.join(self.d, "missing.json"), "--out", self.out]), 2)

    @unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
    def test_signed_bundle_verifies(self):
        keys = os.path.join(self.d, "keys")
        kel.keygen(keys, "tallyward")
        s = scan.run([self.export], self.out, key_dir=keys)
        with redirect_stdout(io.StringIO()):
            rc = kel.main([s["bundle"], "--trust", os.path.join(keys, kel.PUBLIC_FILE)])
        self.assertEqual(rc, 0)
        b = kel.strict_loads(kel.read_bundle(s["bundle"]))
        self.assertEqual(b["kel_version"], kel.KEL_VERSION)
        recs = b["statement"]["records"]
        self.assertEqual({r["rule_version"] for r in recs}, {checks.rule_version(checks.BASE_CONTROL_BY_ID)})
        self.assertEqual(len({r["correlation_id"] for r in recs}), 1)
        own = next(r for r in recs if r["control_id"] == "TW-OWN-01")
        self.assertEqual(own["severity"], "high")

    def test_fail_on_exit_codes(self):
        # TW-OWN-01 (high) and TW-PRIV-01 (medium) fail on this export; TW-LOG-01 passes
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main([self.export, "--out", self.out]), 0)
            self.assertEqual(cli.main([self.export, "--out", self.out, "--fail-on", "none"]), 0)
            self.assertEqual(cli.main([self.export, "--out", self.out, "--fail-on", "critical"]), 0)
            self.assertEqual(cli.main([self.export, "--out", self.out, "--fail-on", "high"]), 1)
            self.assertEqual(cli.main([self.export, "--out", self.out, "--fail-on", "low"]), 1)
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli.main([self.export, "--out", self.out, "--fail-on", "medium", "--json"]), 1)
        self.assertEqual(sorted(json.loads(buf.getvalue())["fail_on"]["failed"]), ["TW-OWN-01", "TW-PRIV-01"])
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                cli.main([self.export, "--fail-on", "bogus"])

    def test_severity_ranking(self):
        res = [{"control": "A", "result": "fail", "severity": "low"}, {"control": "B", "result": "pass",
                                                                          "severity": "none"}]
        self.assertEqual(checks.at_or_above(res, "low"), res[:1])
        self.assertEqual(checks.at_or_above(res, "medium"), [])
        self.assertEqual(checks.at_or_above(res, "none"), [])

    def test_activity_check_is_not_an_art_12_claim(self):
        log = checks.BASE_CONTROL_BY_ID["TW-LOG-01"]
        self.assertNotIn("Art. 12", log["fw"]["eu_ai_act"])
        self.assertNotIn("A.6.2.8", log["fw"]["iso_42001"])
        self.assertIn("not a logging-capability check", log["title"])
        # no open base control claims Art. 12: none of them checks a logging capability
        for c in checks.BASE_CONTROLS:
            self.assertNotIn("Art. 12", c["fw"].get("eu_ai_act", []), c["id"])

    def test_rule_version_changes_with_the_catalogue(self):
        a = checks.rule_version(checks.BASE_CONTROL_BY_ID)
        changed = {k: dict(v) for k, v in checks.BASE_CONTROL_BY_ID.items()}
        changed["TW-OWN-01"]["severity"] = "low"
        self.assertNotEqual(a, checks.rule_version(changed))
        self.assertRegex(a, r"^tallyward-controls@sha256:[0-9a-f]{16}$")

    @unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
    def test_chain_is_kept_and_never_restarted_silently(self):
        keys = os.path.join(self.d, "keys")
        kel.keygen(keys, "tallyward")
        s1 = scan.run([self.export], self.out, key_dir=keys)
        s2 = scan.run([self.export], self.out, key_dir=keys)
        sts = [kel.strict_loads(kel.read_bundle(x["bundle"]))["statement"] for x in (s1, s2)]
        self.assertTrue(kel.verify_chain(sts, ordered=True, require_genesis=True)["ok"])
        os.remove(os.path.join(self.out, "evidence-chain.json"))
        with self.assertRaises(checks.ChainError):
            scan.run([self.export], self.out, key_dir=keys)
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main([self.export, "--out", self.out, "--keys", keys]), 2)
        s3 = scan.run([self.export], self.out, key_dir=keys, restart_chain=True)
        st3 = kel.strict_loads(kel.read_bundle(s3["bundle"]))["statement"]
        self.assertIsNone(st3["previous"])
        self.assertTrue(any("restarted" in p for p in kel.verify_chain(sts + [st3])["problems"]))

    @unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
    def test_chain_head_must_match_its_bundle(self):
        keys = os.path.join(self.d, "keys")
        kel.keygen(keys, "tallyward")
        s1 = scan.run([self.export], self.out, key_dir=keys)
        doc = kel.strict_loads(kel.read_bundle(s1["bundle"]))
        doc["statement"]["subject"]["org"] = "swapped"
        with open(s1["bundle"], "wb") as fh:
            fh.write(kel.dumps(doc))
        with self.assertRaises(checks.ChainError):
            scan.run([self.export], self.out, key_dir=keys)
        os.remove(s1["bundle"])
        with self.assertRaises(checks.ChainError):
            scan.run([self.export], self.out, key_dir=keys)
        self.assertTrue(scan.run([self.export], self.out, key_dir=keys, restart_chain=True)["bundle"])


if __name__ == "__main__":
    unittest.main()
