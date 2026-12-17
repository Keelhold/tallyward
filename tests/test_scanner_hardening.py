# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Invictra
"""Hostile export files against the scanner's readers. Each test says what it proves.

Found by the test lab on 2026-12-17: JSON nested a few thousand deep raised RecursionError out of the scanner, and an
export whose platform was a list or a dict raised TypeError.
"""
import copy
import glob
import json
import os
import random
import shutil
import tempfile
import time
import unittest

from tallyward.openscan import exports, recipes, repo, scan

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLES = sorted(glob.glob(os.path.join(HERE, "..", "examples", "readiness-report", "exports", "*.export.json")))
DEEP = "[" * 100000 + "]" * 100000
BAD = [None, 5, 1.5, True, "x", [], ["a"], {}, {"a": 1}, [[1]], [{"a": []}], "\ud800", 10 ** 400]


class ScannerHardening(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="scan-hard-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def write(self, text, name="e.export.json"):
        p = os.path.join(self.d, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return p

    def test_regression_json_nested_too_deeply_is_a_clear_error_in_every_reader(self):
        """Proves depth is capped: a deep file is refused in words, quickly, and never as RecursionError."""
        head = json.dumps({"format": exports.EXPORT_FORMAT, "format_version": exports.EXPORT_VERSION, "platform": "okta"})[:-1]
        start = time.perf_counter()
        for text in (DEEP, head + ', "apps": ' + DEEP + "}", '{"a":' * 50000 + "1" + "}" * 50000):
            with self.assertRaisesRegex(ValueError, "nested too deeply"):
                exports.load_export(self.write(text))
            with self.assertRaisesRegex(ValueError, "nested too deeply"):
                recipes.read_json_docs(self.write(text))
            self.assertEqual(repo.mcp_servers(text), [])
        self.assertLess(time.perf_counter() - start, 5.0, "nine refusals of a 200 KB deep file take under five seconds")

    def test_recovery_a_good_export_still_loads_after_a_deep_one_was_refused(self):
        with self.assertRaises(ValueError):
            exports.load_export(self.write(DEEP))
        doc = exports.load_export(EXAMPLES[0])
        self.assertTrue(exports.normalize(doc))

    def test_fuzz_no_wrong_typed_field_in_any_platform_export_gets_past_valueerror(self):
        """Proves the whole inventory step answers a wrong type anywhere (the Okta list-for-text case included) with
        ValueError or a result: 120 swaps per example export, drawn from its fields and thirteen hostile values by a fixed seed."""
        self.assertGreaterEqual(len(EXAMPLES), 6)

        def paths(o, p=()):
            if p:
                yield p
            for k, v in (o.items() if isinstance(o, dict) else enumerate(o[:1]) if isinstance(o, list) else ()):
                yield from paths(v, p + (k,))
        rng, n = random.Random(1217), 0
        for src in EXAMPLES:
            with open(src, encoding="utf-8") as fh:
                base = json.load(fh)
            cases = [(p, b) for p in paths(base) for b in BAD]
            for p, b in rng.sample(cases, min(len(cases), 120)) + [(("platform",), b) for b in BAD]:
                doc = copy.deepcopy(base)
                at = doc
                for k in p[:-1]:
                    at = at[k]
                at[p[-1]] = b
                f = self.write(json.dumps(doc))
                try:
                    scan.inventory([f], os.path.join(self.d, "out"))
                except (ValueError, OSError):
                    pass
                n += 1
        self.assertGreater(n, 600)


if __name__ == "__main__":
    unittest.main()
