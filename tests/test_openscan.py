# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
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
from tallyward.openscan.aibom import AIBOM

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


def _doc(platform: str, **body) -> dict:
    return {"format": "tallyward-export", "format_version": "0.1", "platform": platform, **body}


class PersonFactsTest(unittest.TestCase):
    """Leaver facts survive normalisation: leave dates, co-owners, who granted access, org domains."""

    def _agent(self, doc, aid):
        return next(a for a in exports.normalize(doc) if a.id == aid)

    def test_entra_any_active_owner_keeps_the_agent_owned(self):
        a = self._agent(_doc("entra", agents=[{"id": "x", "owners": [
            {"userPrincipalName": "gone@example.org", "accountEnabled": False,
             "employeeLeaveDateTime": "2026-09-30T00:00:00Z"},
            {"userPrincipalName": "here@example.org", "accountEnabled": True}]}]), "entra:agent:x")
        self.assertEqual((a.owner, a.owner_status, a.owner_left_on), ("here@example.org", "active", None))
        self.assertEqual(a.co_owners, [{"owner": "gone@example.org", "owner_status": "departed",
                                        "left_on": "2026-09-30"}])

    def test_entra_leave_date_and_deleted_owner(self):
        a = self._agent(_doc("entra", agents=[{"id": "x", "owners": [
            {"userPrincipalName": "d@example.org", "accountEnabled": True,
             "deletedDateTime": "2026-08-01T10:00:00Z"}]}]), "entra:agent:x")
        self.assertEqual((a.owner_status, a.owner_left_on, a.co_owners), ("departed", "2026-08-01", []))

    def test_entra_granted_by(self):
        a = self._agent(_doc("entra", agents=[{"id": "x", "oauth2PermissionGrants": [
            {"id": "g1", "scope": "Mail.Send", "consentType": "AllPrincipals", "principalId": None},
            {"id": "g2", "scope": "Files.Read", "consentType": "Principal", "principalId": "u-1"},
            {"id": "g3", "scope": "User.Read"}]}]), "entra:agent:x")
        self.assertEqual(a.granted_by, [{"who": None, "how": "admin", "scope": "Mail.Send"},
                                        {"who": "u-1", "how": "user", "scope": "Files.Read"}])

    def test_okta_leave_date_and_granted_by(self):
        a = self._agent(_doc("okta", apps=[{"id": "x", "profile": {"owner": {
            "login": "p@example.org", "status": "SUSPENDED", "statusChanged": "2026-10-01T09:00:00.000Z"}},
            "grants": [{"id": "g1", "scopeId": "okta.users.read", "source": "ADMIN", "createdBy": {"id": "00u-a"}},
                       {"id": "g2", "scopeId": "drive.write", "source": "END_USER", "userId": "00u-p"},
                       {"id": "g3", "scopeId": "x.read"}]}]), "okta:agent:x")
        self.assertEqual((a.owner_status, a.owner_left_on), ("departed", "2026-10-01"))
        self.assertEqual(a.granted_by, [{"who": "00u-a", "how": "admin", "scope": "okta.users.read"},
                                        {"who": "00u-p", "how": "user", "scope": "drive.write"}])
        active = self._agent(_doc("okta", apps=[{"id": "y", "profile": {"owner": {
            "login": "q@example.org", "status": "ACTIVE", "statusChanged": "2026-10-01T09:00:00.000Z"}}}]),
            "okta:agent:y")
        self.assertIsNone(active.owner_left_on)  # statusChanged on an active user is not a leave date

    def test_unknown_facts_are_omitted_and_org_domains_reach_the_aibom(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        for i, dom in enumerate((["Example.org", "b.example"], ["example.org"])):
            with open(os.path.join(d, f"e{i}.json"), "w", encoding="utf-8") as fh:
                json.dump(dict(EXPORT, org_domains=dom), fh)
        bom, raw, _ = scan.inventory([d], os.path.join(d, "out"))
        doc = json.loads(raw)
        self.assertEqual(doc["org_domains"], ["b.example", "example.org"])
        for a in doc["assets"]:
            self.assertFalse({"owner_left_on", "co_owners", "granted_by"} & set(a), a["id"])
        self.assertEqual(AIBOM.from_dict(doc).org_domains, doc["org_domains"])
        self.assertNotIn("org_domains", AIBOM("o", "2026-12-01").to_dict())

    def test_merge_reports_new_person_facts_as_changes(self):
        prev = AIBOM("o", "2026-12-01")
        prev.add(exports.normalize(EXPORT)[1])
        cur = AIBOM("o", "2026-12-02")
        a = exports.normalize(EXPORT)[1]
        a.owner_left_on = "2026-11-30"
        cur.add(a)
        cur.merge_previous(AIBOM.from_dict(json.loads(json.dumps(prev.to_dict()))))
        self.assertEqual(cur.changes["changed"], [{"id": a.id, "fields": ["owner_left_on"]}])


if __name__ == "__main__":
    unittest.main()
