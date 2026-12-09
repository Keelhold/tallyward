import os
import re
import unittest

from tallyward import report

ROOT = os.path.join(os.path.dirname(__file__), os.pardir, "tallyward")


def emitted_types():
    """Every finding type string used in the source code."""
    found = set()
    for dirpath, _, files in os.walk(ROOT):
        if "demo_workspace" in dirpath:
            continue
        for f in files:
            if f.endswith(".py"):
                with open(os.path.join(dirpath, f), encoding="utf-8") as fh:
                    found |= set(re.findall(r'"((?:MCP|BEDROCK|PROBE|UNREGISTERED|REGISTERED)_[A-Z_]+)"', fh.read()))
    return found


class MappingsTest(unittest.TestCase):
    def setUp(self):
        self.m = report.load_mappings()

    def test_frameworks_have_source_and_version(self):
        for k in report.FRAMEWORK_KEYS:
            fw = self.m["frameworks"][k]
            self.assertTrue(fw["source"].startswith("https://"), k)
            self.assertTrue(fw["version"], k)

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
        pats = {"nist_ai_rmf": r"^(GOVERN|MAP|MEASURE|MANAGE) \d+\.\d+$", "iso_42001": r"^A\.\d+(\.\d+)+$",
                "eu_ai_act": r"^Art\. \d+$", "owasp_llm": r"^LLM(0[1-9]|10)$", "owasp_agentic": r"^ASI(0[1-9]|10)$",
                "mitre_atlas": r"^AML\.T\d{4}(\.\d{3})?$"}
        for k, pat in pats.items():
            for cid in c[k]:
                self.assertRegex(cid, pat)


if __name__ == "__main__":
    unittest.main()
