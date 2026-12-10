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


if __name__ == "__main__":
    unittest.main()
