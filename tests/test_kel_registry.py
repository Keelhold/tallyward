# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Keelhold
"""The KEL registry must match the reference library, and follow the never-reuse rules in STABILITY.md."""
import json
import os
import re
import unittest

from tallyward.kel import core as kel

KEL_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tallyward", "kel")
STATUSES = {"provisional", "active", "deprecated", "historic"}


def load():
    with open(os.path.join(KEL_DIR, "registry.json"), encoding="utf-8") as fh:
        return json.load(fh)


class RegistryTest(unittest.TestCase):
    def test_ids_unique_and_statuses_valid(self):
        reg = load()
        seen = set()
        for table in ("versions", "algorithms", "signing_purposes", "record_kinds", "namespaces"):
            for e in reg[table]:
                self.assertIn(e["status"], STATUSES, (table, e["id"]))
                self.assertNotIn((table, e["id"]), seen, f"{table}:{e['id']} listed twice")
                seen.add((table, e["id"]))
        for r in reg["reserved"]:
            self.assertNotIn((r["table"], r["id"]), seen, f"reserved name {r['id']} already in use")

    def test_matches_reference_library(self):
        reg = load()
        versions = {e["id"]: e["domain"] for e in reg["versions"]}
        self.assertEqual(versions, dict(kel.DOMAINS))
        algs = {e["id"]: e for e in reg["algorithms"] if e["status"] == "active"}
        self.assertEqual(set(algs), set(kel.REQUIRED_ALGS))
        for a in kel.REQUIRED_ALGS:
            self.assertEqual(algs[a]["kid_prefix"], kel.KID_PREFIX[a])
            self.assertEqual(algs[a]["public_key_bytes"], kel.PUB_LEN[a])
            self.assertEqual(algs[a]["signature_bytes"], kel.SIG_LEN[a])
        self.assertEqual({e["id"] for e in reg["record_kinds"] if e["status"] == "active"}, set(kel.RECORD_KINDS))

    def test_namespaces_match_spec(self):
        spec = open(os.path.join(KEL_DIR, "SPEC.md"), encoding="utf-8").read()
        listed = set(re.findall(r"`([a-z0-9_.-]+)`", spec.split("Namespaces in use:")[1].split("A reader")[0]))
        self.assertEqual(listed, {e["id"] for e in load()["namespaces"]})

    def test_stability_policy_present(self):
        text = open(os.path.join(KEL_DIR, "STABILITY.md"), encoding="utf-8").read()
        for must in ("Meanings are frozen", "Old evidence stays checkable", "Evidence renewal", "RFC 4998",
                     "neutral body", "Escrow", "does not promise"):
            self.assertIn(must, text)


if __name__ == "__main__":
    unittest.main()
