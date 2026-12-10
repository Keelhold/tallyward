# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
import os
import re
import unittest

from tallyward import report

ROOT = os.path.join(os.path.dirname(__file__), os.pardir, "tallyward")
ATLAS_EXTRACT = os.path.join(ROOT, "mappings", "atlas-techniques-v2026.11.tsv")


def emitted_types():
    """Every finding type string used in the source code."""
    found = set()
    for dirpath, _, files in os.walk(ROOT):
        if "demo_workspace" in dirpath:
            continue
        for f in files:
            if f.endswith(".py"):
                with open(os.path.join(dirpath, f), encoding="utf-8") as fh:
                    found |= set(re.findall(r'"((?:MCP|MCPAUTH|BEDROCK|PROBE|UNREGISTERED|REGISTERED|SKILL|PIN)_[A-Z_]+)"', fh.read()))
    return found


class MappingsTest(unittest.TestCase):
    def setUp(self):
        self.m = report.load_mappings()

    def test_frameworks_have_source_and_version(self):
        for k in report.FRAMEWORK_KEYS:
            fw = self.m["frameworks"][k]
            self.assertTrue(fw["source"].startswith("https://"), k)
            self.assertTrue(fw["version"], k)
            self.assertRegex(str(fw.get("retrieved")), r"^\d{4}-\d{2}-\d{2}$", k)

    def test_every_emitted_type_is_mapped(self):
        types = emitted_types()
        self.assertGreaterEqual(len(types), 11)
        self.assertEqual(types - set(self.m["mappings"]), set())

    def test_mapped_ids_exist_in_catalog_and_basis_is_declared(self):
        for ftype, entry in self.m["mappings"].items():
            self.assertIn(entry.get("basis"), ("judgment", "official-crosswalk"), ftype)
            self.assertTrue(entry.get("rationale"), ftype)
            for k in report.FRAMEWORK_KEYS:
                self.assertIn(k, entry, f"{ftype} missing {k}")
                for cid in entry[k]:
                    self.assertIn(cid, self.m["controls"][k], f"{ftype}: {cid} not in {k} catalog")

    def test_id_formats(self):
        c = self.m["controls"]
        pats = {"nist_ai_rmf": r"^(GOVERN|MAP|MEASURE|MANAGE) \d+\.\d+$",
                "nist_ai_600_1": r"^(GV|MP|MS|MG)-\d+\.\d+-\d{3}$", "iso_42001": r"^A\.\d+(\.\d+)+$",
                "eu_ai_act": r"^Art\. \d+$", "owasp_llm": r"^LLM(0[1-9]|10)$", "owasp_agentic": r"^ASI(0[1-9]|10)$",
                "mitre_atlas": r"^AML\.T\d{4}(\.\d{3})?$"}
        for k, pat in pats.items():
            for cid in c[k]:
                self.assertRegex(cid, pat)

    def test_catalog_entries_record_verification(self):
        for k in report.FRAMEWORK_KEYS:
            for cid, c in self.m["controls"][k].items():
                self.assertIsInstance(c, dict, f"{k} {cid}")
                self.assertTrue(c.get("title"), f"{k} {cid}")
                self.assertIn(c.get("verified"), (True, False), f"{k} {cid}")
                if c["verified"] is False:
                    self.assertTrue(c.get("note"), f"{k} {cid} is unverified but has no note")

    def test_atlas_ids_exist_in_pinned_release(self):
        valid = load_atlas_extract()
        self.assertGreater(len(valid), 200)
        for cid, c in self.m["controls"]["mitre_atlas"].items():
            self.assertIn(cid, valid, f"{cid} is not a technique in the pinned ATLAS release")
            # stored title is the technique name, or "Parent: Sub" for sub-techniques
            expected = valid[cid] if "." not in cid[4:] else f"{valid[cid.rsplit('.', 1)[0]]}: {valid[cid]}"
            self.assertEqual(c["title"], expected, cid)

    def test_atlas_extract_records_its_source(self):
        with open(ATLAS_EXTRACT, encoding="utf-8") as fh:
            head = fh.read(800)
        self.assertIn("https://github.com/mitre-atlas/atlas-data/blob/v2026.11/", head)
        self.assertIn("Release tag: v2026.11", head)
        self.assertIn(self.m["frameworks"]["mitre_atlas"]["source"].rsplit("/", 1)[-1], head)

    def test_crosswalk_support_pairs_are_inside_the_mapping(self):
        for ftype, entry in self.m["mappings"].items():
            for pair in entry.get("crosswalk_support") or []:
                nist, iso = [x.strip() for x in pair.split("=")]
                self.assertIn(nist, entry["nist_ai_rmf"], ftype)
                self.assertIn(iso, entry["iso_42001"], ftype)


def load_atlas_extract():
    out = {}
    with open(ATLAS_EXTRACT, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("#") or not line.strip():
                continue
            tid, name = line.rstrip("\n").split("\t", 1)
            out[tid] = name
    return out


if __name__ == "__main__":
    unittest.main()
