# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Keelhold
"""ISO/IEC 24970 profile: runs the profile vectors in
tallyward/kel/vectors/profile-iso24970/ against the reference verifier plus
the profile checker, and checks the profile file itself. Offline."""
import contextlib
import io
import json
import os
import tempfile
import unittest

from tallyward.kel import core as kel
from tallyward.kel import profile as kp

PDIR = os.path.join(os.path.dirname(kel.__file__), "vectors", "profile-iso24970")
KDIR = os.path.dirname(kel.__file__)


def _read(name):
    with open(os.path.join(PDIR, name), "rb") as fh:
        return fh.read()


class ProfileFileTest(unittest.TestCase):
    def setUp(self):
        self.prof = kp.load_profile()

    def test_every_rule_has_a_level_and_is_implemented(self):
        self.assertEqual(tuple(r["id"] for r in self.prof["rules"]), kp.IMPLEMENTED)
        for r in self.prof["rules"]:
            self.assertIn(r["level"], ("required", "recommended"), r["id"])

    def test_mapping_rows_name_rules_that_exist_and_say_if_verified(self):
        ids = {r["id"] for r in self.prof["rules"]}
        for m in self.prof["mappings"]:
            self.assertIsInstance(m["verified_against_published_text"], bool, m)
            self.assertTrue(set(m["rules"]) <= ids, m)

    def test_no_iso_24970_row_claims_verification(self):
        # the ISO text is paywalled and was not read: only the public table of contents
        rows = [m for m in self.prof["mappings"] if m["source"] == "ISO/IEC 24970"]
        self.assertGreater(len(rows), 25)
        self.assertFalse(any(m["verified_against_published_text"] for m in rows))

    def test_triggers_cover_every_clause_7_entry_of_the_draft_toc(self):
        refs = {v.get("iso_24970") for v in self.prof["triggers"]["values"].values()}
        for c in ("7.2.1", "7.2.2", "7.2.3", "7.2.4", "7.2.5", "7.2.6", "7.3.1", "7.3.2", "7.3.3", "7.3.4", "7.3.5",
                  "7.4"):
            self.assertIn(c, refs)

    def test_actor_classes_only_use_kel_types(self):
        allowed = set(kel.ACTOR_TYPES_V02) | set(kel.PRINCIPAL_TYPES)
        for name, c in self.prof["actor_classes"]["classes"].items():
            self.assertTrue(set(c["types"]) <= allowed, name)

    def test_markdown_lists_every_rule_and_says_unverified(self):
        with open(os.path.join(KDIR, "PROFILE-ISO24970.md"), encoding="utf-8") as fh:
            md = fh.read()
        for r in self.prof["rules"]:
            self.assertIn(f"| {r['id']} |", md)
        self.assertIn("verified against published text: no", md)

    def test_bad_profile_documents_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "p.json")
            for doc in ({"format": "other"}, {**self.prof, "rules": self.prof["rules"][:-1]}):
                with open(p, "w", encoding="utf-8") as fh:
                    json.dump(doc, fh)
                with self.assertRaises(kel.KELError):
                    kp.load_profile(p)


@unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
class ProfileVectorsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = json.loads(_read("manifest.json"))
        cls.prof = kp.load_profile(os.path.normpath(os.path.join(PDIR, cls.m["profile_file"])))
        cls.trust = kel.TrustStore.from_doc(kel.strict_loads(_read(cls.m["trust"])))
        cls.at = kel.parse_ts(cls.m["verify_at"])

    def test_manifest_shape(self):
        self.assertEqual(self.m["format"], "kel-profile-vectors")
        self.assertEqual(self.m["profile"], f"{self.prof['profile_id']}/{self.prof['profile_version']}")

    def test_every_vector_reaches_its_verdict(self):
        for v in self.m["vectors"]:
            with self.subTest(v["id"]):
                r = kp.verify_profile(_read(v["file"]), self.trust, self.prof, now=self.at)
                e = v["expect"]
                self.assertEqual(r["kel_ok"], e["kel_ok"], r["problems"])
                self.assertEqual(r["ok"], e["ok"], r["problems"])
                if not e["ok"]:
                    # each invalid vector breaks exactly one profile rule
                    self.assertEqual({p[:3] for p in r["problems"]}, {e["rule"]}, r["problems"])
                if "warning" in e:
                    self.assertTrue(any(w.startswith(e["warning"]) for w in r["warnings"]), r["warnings"])

    def test_every_required_rule_has_an_invalid_vector(self):
        required = {r["id"] for r in self.prof["rules"] if r["level"] == "required"}
        covered = {v["expect"].get("rule") for v in self.m["vectors"]}
        self.assertEqual(required - covered, set())

    def test_tampered_vector_fails_as_kel_before_the_profile(self):
        b = json.loads(_read("valid-01-ai-agent-receipt.kel.json"))
        b["statement"]["records"][0]["decision"] = "deny"
        r = kp.verify_profile(kel.dumps(b), self.trust, self.prof, now=self.at)
        self.assertFalse(r["ok"])
        self.assertFalse(r["kel_ok"])

    def test_cli(self):
        trust = os.path.join(PDIR, "trust.json")
        good, bad = os.path.join(PDIR, "valid-01-ai-agent-receipt.kel.json"), os.path.join(PDIR, "invalid-p12.kel.json")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(kp.main(["--trust", trust, "--at", self.m["verify_at"], good]), 0)
            self.assertEqual(kp.main(["--trust", trust, "--at", self.m["verify_at"], good, bad]), 1)
        self.assertIn("P12", out.getvalue())


@unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
class GeneratorTest(unittest.TestCase):
    def test_regenerated_vectors_have_the_committed_verdicts(self):
        from tallyward.kel.vectors import generate_profile
        prof = kp.load_profile()
        with tempfile.TemporaryDirectory() as d:
            m = generate_profile.build(d)
            committed = json.loads(_read("manifest.json"))
            self.assertEqual([(v["id"], v["expect"]) for v in m["vectors"]],
                             [(v["id"], v["expect"]) for v in committed["vectors"]])
            trust = kel.TrustStore.load(os.path.join(d, "trust.json"))
            at = kel.parse_ts(m["verify_at"])
            for v in m["vectors"][:3]:
                with open(os.path.join(d, v["file"]), "rb") as fh:
                    self.assertTrue(kp.verify_profile(fh.read(), trust, prof, now=at)["ok"], v["id"])


if __name__ == "__main__":
    unittest.main()
