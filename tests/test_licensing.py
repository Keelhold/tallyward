# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""REUSE-style licensing checks: every source file names its licence, the open
parts are Apache-2.0 / CC-BY-4.0, and the open parts never import closed code."""
import ast
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "tallyward")
SKIP = {"demo_fixtures", "demo_workspace", "__pycache__"}
OPEN_DIRS = ("kel", "openscan", "openmcp", "recorder")
OPEN_FILES = {"tallyward/__init__.py", "tests/test_kel.py", "tests/test_kel_v02.py", "tests/test_kel_vectors.py",
              "tests/jsonschema_mini.py", "tests/test_openscan.py", "tests/test_export_recipes.py",
              "tests/test_kel_tlog.py", "tests/test_kel_receipts.py", "tests/test_kel_profile.py", "tests/test_kel_mldsa_mode.py", "tests/test_fuzz_kel.py", "tests/test_openmcp.py",
              "tests/test_action.py", "tests/test_repo_scan.py", "tests/test_recorder.py",
              "tests/test_recorder_integrations.py", "tests/test_recorder_gateway.py", "tests/test_shell_checkpoint.py", "tests/recorder_fakes.py",
              "examples/flight-recorder/demo.py"}
ALLOWED = {"tallyward", "tallyward.kel", "tallyward.openscan", "tallyward.openmcp", "tallyward.recorder"}
SPDX = re.compile(r"SPDX-License-Identifier: (\S+)")


def _files(top, ext):
    for d, dirs, names in os.walk(top):
        dirs[:] = [x for x in dirs if x not in SKIP]
        for n in names:
            if n.endswith(ext):
                yield os.path.join(d, n)


def _rel(p):
    return os.path.relpath(p, ROOT).replace(os.sep, "/")


def _licence(path):
    with open(path, encoding="utf-8") as fh:
        head = "".join(fh.readline() for _ in range(3))
    m = SPDX.search(head)
    return m.group(1) if m else None


def _expected(rel):
    if rel in OPEN_FILES or any(rel.startswith(f"tallyward/{d}/") for d in OPEN_DIRS):
        return "Apache-2.0"
    return "PolyForm-Small-Business-1.0.0"


class LicensingTest(unittest.TestCase):
    def test_every_python_file_has_the_right_spdx_header(self):
        files = list(_files(PKG, ".py")) + list(_files(os.path.join(ROOT, "tests"), ".py"))
        self.assertGreater(len(files), 40)
        for p in files:
            rel = _rel(p)
            self.assertEqual(_licence(p), _expected(rel), rel)

    def test_kel_documents_are_cc_by(self):
        for p in _files(os.path.join(PKG, "kel"), ".md"):
            self.assertEqual(_licence(p), "CC-BY-4.0", _rel(p))
        for rel in ("kel/kel-0.1.schema.json.license", "kel/kel-0.2.schema.json.license",
                    "openscan/export-0.1.schema.json.license"):
            with open(os.path.join(PKG, *rel.split("/")), encoding="utf-8") as fh:
                self.assertIn("SPDX-License-Identifier: Apache-2.0", fh.read(), rel)

    def test_open_data_and_docs_name_their_licence(self):
        # vectors are data files without headers; their README states the licence
        with open(os.path.join(PKG, "kel", "vectors", "README.md"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("are Apache-2.0", text)
        self.assertEqual(_licence(os.path.join(PKG, "openscan", "RECIPES.md")), "Apache-2.0")
        with open(os.path.join(ROOT, "LICENSING.md"), encoding="utf-8") as fh:
            top = fh.read()
        for rel in ("tests/test_kel_vectors.py", "tallyward/kel/vectors/", "kel-0.2.schema.json",
                    "export-0.1.schema.json", "tallyward/recorder/", "docs/FLIGHT_RECORDER.md",
                    "tallyward/flightops/"):
            self.assertIn(rel, top)

    def test_live_connectors_are_polyform(self):
        # the live connectors are part of the platform, not the open scan
        cdir = os.path.join(PKG, "connectors")
        files = list(_files(cdir, ".py"))
        self.assertGreater(len(files), 5)
        for p in files:
            self.assertEqual(_licence(p), "PolyForm-Small-Business-1.0.0", _rel(p))
        tdir = os.path.join(cdir, "templates")
        for n in sorted(os.listdir(tdir)):
            p = os.path.join(tdir, n)
            if n.endswith(".json"):
                p += ".license"
            elif n.endswith(".license"):
                continue
            self.assertEqual(_licence(p), "PolyForm-Small-Business-1.0.0", _rel(p))
        for p in [os.path.join(ROOT, "tests", n) for n in os.listdir(os.path.join(ROOT, "tests"))
                  if n.startswith(("test_connectors_", "connector_fakes"))]:
            self.assertEqual(_licence(p), "PolyForm-Small-Business-1.0.0", _rel(p))
        with open(os.path.join(ROOT, "LICENSING.md"), encoding="utf-8") as fh:
            top = fh.read()
        self.assertIn("`tallyward/connectors/`", top)
        with open(os.path.join(ROOT, "docs", "CONNECTORS.md"), encoding="utf-8") as fh:
            self.assertIn("SPDX-License-Identifier: PolyForm-Small-Business-1.0.0", fh.read())

    def test_licence_texts_present(self):
        for rel, needle in (("LICENSE", "PolyForm Small Business License 1.0.0"),
                            ("tallyward/kel/LICENSE", "Apache License"),
                            ("tallyward/kel/LICENSE-SPEC", "Attribution 4.0 International"),
                            ("tallyward/openscan/LICENSE", "Apache License"),
                            ("tallyward/openmcp/LICENSE", "Apache License"),
                            ("tallyward/recorder/LICENSE", "Apache License"),
                            ("LICENSING.md", "will never be moved to a narrower licence")):
            with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
                self.assertIn(needle, fh.read(), rel)

    def test_open_parts_import_only_open_parts(self):
        for d in OPEN_DIRS:
            for p in _files(os.path.join(PKG, d), ".py"):
                pkg = os.path.relpath(os.path.dirname(p), ROOT).replace(os.sep, ".")  # the file's own package
                with open(p, encoding="utf-8") as fh:
                    tree = ast.parse(fh.read())
                for node in ast.walk(tree):
                    mods = []
                    if isinstance(node, ast.Import):
                        mods = [a.name for a in node.names]
                    elif isinstance(node, ast.ImportFrom):
                        if node.level:
                            base = pkg.split(".")[: len(pkg.split(".")) - node.level + 1]
                            mod = ".".join(base + ([node.module] if node.module else []))
                            mods = [mod] if node.module else [f"{mod}.{a.name}" for a in node.names]
                        else:
                            mods = [node.module or ""]
                    for m in mods:
                        if m.split(".")[0] != "tallyward":
                            continue
                        top = ".".join(m.split(".")[:2])
                        if m == "tallyward" or m.startswith("tallyward.__"):
                            continue
                        self.assertIn(top, ALLOWED | {"tallyward.__version__"}, f"{_rel(p)} imports {m}")


if __name__ == "__main__":
    unittest.main()
