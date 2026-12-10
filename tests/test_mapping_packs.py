# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Mapping packs claim only what a Tallyward check verifies, and say where ids are unverified."""
import re
import unittest

from tallyward.openscan import checks as open_checks
from tallyward.tenx import packs


class MappingPacksTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packs = packs.load_packs()
        cls.known = packs.known_checks()

    def test_every_pack_loads_with_source_version_and_date(self):
        self.assertEqual(set(self.packs), set(packs.PACK_IDS))
        for pid, p in self.packs.items():
            meta = p["pack"]
            self.assertEqual(meta["id"], pid)
            self.assertTrue(meta["source"].startswith("https://"), pid)
            self.assertTrue(meta["version"], pid)
            self.assertRegex(str(meta["retrieved"]), r"^\d{4}-\d{2}-\d{2}$", pid)
            self.assertEqual(meta["basis"], "judgment", pid)

    def test_packs_validate(self):
        for pid, p in self.packs.items():
            self.assertEqual(packs.validate_pack(p, self.known), [], pid)

    def test_every_mapped_check_exists(self):
        self.assertIn("TW-LOG-01", self.known)
        self.assertIn("BEDROCK_INVOCATION_LOGGING_DISABLED", self.known)
        for pid, p in self.packs.items():
            for r in p["requirements"]:
                for c in r["checks"]:
                    self.assertIn(c, self.known, f"{pid} {r['id']}")

    def test_every_entry_has_coverage_and_reason(self):
        for pid, p in self.packs.items():
            for r in p["requirements"]:
                self.assertIn(r["coverage"], packs.COVERAGE, f"{pid} {r['id']}")
                self.assertGreater(len(r["reason"]), 10, f"{pid} {r['id']}")

    def test_unverified_ids_are_flagged(self):
        tqa = self.packs["aicpa-tqa-9561"]
        # the TQA PDF was not read, so no entry may claim to be verified
        self.assertTrue(all(r["verified"] is False for r in tqa["requirements"]))
        for p in self.packs.values():
            for r in p["requirements"]:
                if not r["verified"]:
                    self.assertIn(packs.UNVERIFIED_NOTE, r["note"])
        bad = {"pack": {"id": "x", "name": "x", "version": "1", "source": "https://x", "retrieved": "2026-12-10",
                        "basis": "judgment"},
               "requirements": [{"id": "X1", "title": "t", "verified": False, "coverage": "partial",
                                 "checks": ["TW-OWN-01"], "reason": "a reason here"}]}
        self.assertTrue(any("unverified" in x for x in packs.validate_pack(bad, self.known)))

    def test_validator_rejects_overclaims(self):
        base = {"pack": {"id": "x", "name": "x", "version": "1", "source": "https://x", "retrieved": "2026-12-10",
                         "basis": "judgment"}}
        cases = [
            {"id": "X1", "title": "t", "verified": True, "coverage": "full", "checks": [], "reason": "a reason"},
            {"id": "X1", "title": "t", "verified": True, "coverage": "not-covered", "checks": ["TW-OWN-01"],
             "reason": "a reason"},
            {"id": "X1", "title": "t", "verified": True, "coverage": "partial", "checks": ["TW-NOPE-99"],
             "reason": "a reason"},
            {"id": "X1", "title": "t", "verified": True, "coverage": "total", "checks": [], "reason": "a reason"},
            {"id": "X1", "title": "t", "verified": True, "coverage": "partial", "checks": ["TW-OWN-01"]},
        ]
        for c in cases:
            self.assertTrue(packs.validate_pack({**base, "requirements": [c]}, self.known), c)

    def test_eu_pack_never_maps_activity_seen_to_logging_duties(self):
        # LOG_NOTE: TW-LOG-01 sees activity in an export; it is not a logging-capability check
        self.assertIn("not mapped to EU AI Act Art. 12", open_checks.LOG_NOTE)
        eu = self.packs["eu-ai-act-logging"]
        ids = {r["id"] for r in eu["requirements"]}
        self.assertTrue({"Art. 12(1)", "Art. 19(1)", "Art. 26(6)"} <= ids)
        for r in eu["requirements"]:
            self.assertNotIn("TW-LOG-01", r["checks"], r["id"])
            self.assertNotEqual(r["coverage"], "full", r["id"])  # nothing checks retention or log content
        for r in self.packs["aiuc-1"]["requirements"]:
            if r["id"] == "E015":
                self.assertNotIn("TW-LOG-01", r["checks"])

    def test_retention_duties_are_not_claimed(self):
        eu = {r["id"]: r for r in self.packs["eu-ai-act-logging"]["requirements"]}
        self.assertEqual(eu["Art. 19(1)"]["coverage"], "not-covered")
        self.assertIn("retention", eu["Art. 26(6)"]["reason"])

    def test_aiuc_ids_have_the_published_shape(self):
        for r in self.packs["aiuc-1"]["requirements"]:
            self.assertRegex(r["id"], r"^[A-F]\d{3}$")
            if r["title"].startswith("[Retired]"):
                self.assertEqual(r["coverage"], "not-covered")

    def test_coverage_for_and_summary(self):
        hits = packs.coverage_for("TW-OWN-01", self.packs)
        self.assertIn({"pack": "aiuc-1", "id": "E004", "coverage": "partial", "verified": True}, hits)
        self.assertEqual(packs.coverage_for("TW-LOG-01", {"eu-ai-act-logging": self.packs["eu-ai-act-logging"]}), [])
        s = packs.summary(self.packs["aicpa-tqa-9561"])
        self.assertEqual(s["unverified"], s["requirements"])
        self.assertEqual(sum(s["coverage"].values()), s["requirements"])
        with self.assertRaises(ValueError):
            packs.load_pack("nope")

    def test_files_name_their_licence(self):
        from importlib import resources
        for pid in packs.PACK_IDS:
            text = resources.files("tallyward").joinpath(f"mappings/pack-{pid}.yaml").read_text(encoding="utf-8")
            self.assertTrue(re.match(r"# SPDX-License-Identifier: \S+", text), pid)


if __name__ == "__main__":
    unittest.main()
