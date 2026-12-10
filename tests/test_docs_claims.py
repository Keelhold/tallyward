# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Keeps the public documents honest: no stale counts, no claims the code has
outgrown, versions that match the code, and links that resolve."""
import json
import os
import re
import unittest

from tallyward import __version__
from tallyward.kel import core as kel

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _docs():
    out = [os.path.join(ROOT, n) for n in ("README.md", "LICENSING.md", "SECURITY.md", "CONTRIBUTING.md",
                                           "CHANGELOG.md")]
    out += [os.path.join(ROOT, "docs", n) for n in sorted(os.listdir(os.path.join(ROOT, "docs"))) if n.endswith(".md")]
    for sub in ("tallyward/kel", "tallyward/kel/vectors", "tallyward/openscan"):
        d = os.path.join(ROOT, *sub.split("/"))
        out += [os.path.join(d, n) for n in sorted(os.listdir(d)) if n.endswith(".md")]
    return [p for p in out if os.path.isfile(p)]


def _read(p):
    with open(p, encoding="utf-8") as fh:
        return fh.read()


def _rel(p):
    return os.path.relpath(p, ROOT).replace(os.sep, "/")


class DocsClaimsTest(unittest.TestCase):
    def test_no_hard_coded_test_counts(self):
        # a stated count goes stale with the next test; say where the tests are instead
        pat = re.compile(r"\b\d+\s+(?:unit\s+|adversarial\s+)?tests?\b|\b\d+\s+of\s+them\s+are\s+adversarial", re.I)
        for p in _docs():
            for m in pat.finditer(_read(p)):
                self.fail(f"{_rel(p)} states a test count: {m.group(0)!r}")

    def test_no_outdated_statements(self):
        banned = ("feat/10x", "Not merged to `main`", "not merged to main", "does not sign anything",
                  "Signing inside the tool. Today")
        for p in _docs():
            text = _read(p)
            for b in banned:
                self.assertNotIn(b, text, _rel(p))

    def test_versions_match_the_code(self):
        readme = _read(os.path.join(ROOT, "README.md"))
        self.assertIn(f"Status: v{__version__}", readme)
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as fh:
            self.assertIn(f'version = "{__version__}"', fh.read())
        self.assertRegex(_read(os.path.join(ROOT, "CHANGELOG.md")), rf"(?m)^## \[{re.escape(__version__)}\]")
        spec = _read(os.path.join(ROOT, "tallyward", "kel", "SPEC.md"))
        self.assertIn(f"# Keelhold Evidence Link (KEL) v{kel.KEL_VERSION}", spec)
        self.assertIn(f"library version {kel.KEL_LIB_VERSION}", spec)
        self.assertIn(f"KEL library {kel.KEL_LIB_VERSION}", _read(os.path.join(ROOT, "tallyward", "kel",
                                                                              "VENDORING.md")))

    def test_demo_check_count_matches(self):
        tenx = _read(os.path.join(ROOT, "docs", "TENX.md"))
        m = re.search(r"exit 0 only if all (\d+) checks hold", tenx)
        self.assertTrue(m)
        src = _read(os.path.join(ROOT, "tallyward", "tenx", "demo10x.py"))
        self.assertEqual(int(m.group(1)), len(re.findall(r'^\s+check\("', src, re.M)))

    def test_promised_artifacts_exist(self):
        # LICENSING.md promises test vectors; the vectors and their runner must exist
        self.assertIn("test vectors", _read(os.path.join(ROOT, "LICENSING.md")))
        with open(os.path.join(ROOT, "tallyward", "kel", "vectors", "manifest.json"), encoding="utf-8") as fh:
            self.assertGreaterEqual(len(json.load(fh)["vectors"]), 20)
        self.assertTrue(os.path.isfile(os.path.join(ROOT, "tests", "test_kel_vectors.py")))
        for rel in ("docs/THREAT_MODEL.md", "SECURITY.md", ".well-known/security.txt", "CHANGELOG.md",
                    ".github/workflows/release.yml", ".github/workflows/codeql.yml", ".github/dependabot.yml"):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, *rel.split("/"))), rel)

    def test_relative_links_resolve(self):
        link = re.compile(r"\]\(([^)#\s]+)(?:#[^)]*)?\)")
        for p in _docs():
            for target in link.findall(_read(p)):
                if re.match(r"^[a-z]+:", target):
                    continue
                full = os.path.normpath(os.path.join(os.path.dirname(p), target))
                self.assertTrue(os.path.exists(full), f"{_rel(p)} links to missing {target}")


if __name__ == "__main__":
    unittest.main()
