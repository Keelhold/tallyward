# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Release integrity guards: the SBOM script, pinned actions, and a PyPI step
that stays off until the owner turns on trusted publishing."""
import importlib.util
import os
import re
import shutil
import tempfile
import unittest

from tallyward import __version__

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WF = os.path.join(ROOT, ".github", "workflows")


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _sbom_module():
    spec = importlib.util.spec_from_file_location("tw_sbom", os.path.join(ROOT, "scripts", "sbom.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ReleaseToolingTest(unittest.TestCase):
    def test_sbom_lists_artifacts_and_the_kel_extra(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for n in (f"tallyward-{__version__}-py3-none-any.whl", f"tallyward-{__version__}.tar.gz", "notes.txt"):
            with open(os.path.join(d, n), "wb") as fh:
                fh.write(n.encode())
        bom = _sbom_module().build(d)
        self.assertEqual((bom["bomFormat"], bom["specVersion"]), ("CycloneDX", "1.6"))
        self.assertEqual(bom["metadata"]["component"]["version"], __version__)
        files = [c for c in bom["components"] if c["type"] == "file"]
        self.assertEqual(len(files), 2)
        libs = {c["name"]: c for c in bom["components"] if c["type"] == "library"}
        self.assertIn("cryptography", libs)
        self.assertTrue(libs["cryptography"]["hashes"])
        self.assertTrue(all(h["alg"] == "SHA-256" for c in bom["components"] for h in c["hashes"]))
        with self.assertRaises(SystemExit):
            _sbom_module().build(tempfile.mkdtemp())

    def test_every_action_is_pinned_by_sha(self):
        uses = re.compile(r"^\s*-?\s*uses:\s*(\S+)", re.M)
        for n in sorted(os.listdir(WF)):
            for ref in uses.findall(_read(".github", "workflows", n)):
                if ref == "./":  # the repository's own action.yml (action-selftest.yml)
                    continue
                self.assertRegex(ref, r"@[0-9a-f]{40}$", f"{n}: {ref}")
        for ref in uses.findall(_read("action.yml")):
            self.assertRegex(ref, r"@[0-9a-f]{40}$", f"action.yml: {ref}")

    def test_release_attests_and_keeps_pypi_off(self):
        wf = _read(".github", "workflows", "release.yml")
        self.assertIn("actions/attest-build-provenance@", wf)
        self.assertIn("scripts/sbom.py", wf)
        self.assertIn("--require-hashes", wf)
        job = wf[wf.index("publish-pypi:"):]
        self.assertIn("vars.PYPI_PUBLISH == 'true'", job)
        self.assertIn("id-token: write", job)
        self.assertNotIn("password:", job)  # trusted publishing only, never a stored token
        self.assertNotIn("secrets.", wf)
        self.assertRegex(wf, r"(?m)^permissions:\n  contents: read")

    def test_codeql_and_dependabot_configured(self):
        self.assertIn("github/codeql-action/analyze@", _read(".github", "workflows", "codeql.yml"))
        dep = _read(".github", "dependabot.yml")
        for eco in ("github-actions", "pip"):
            self.assertIn(f"package-ecosystem: {eco}", dep)

    def test_release_requirements_are_hash_pinned(self):
        text = _read(".github", "requirements-release.txt")
        pins = re.findall(r"(?m)^([A-Za-z0-9_.-]+)==", text)
        self.assertEqual(len(pins), len(re.findall(r"--hash=sha256:[0-9a-f]{64}", text)))
        self.assertIn("build", pins)


if __name__ == "__main__":
    unittest.main()
