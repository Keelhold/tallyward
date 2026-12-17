# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Missing inputs: a full set is clean; a dropped platform, a pointer to nothing, an empty or old export are named."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from tallyward import cli
from tallyward.tenx import fakeorg, missing, scan


class MissingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tw-missing-")
        cls.exports = fakeorg.write_exports(os.path.join(cls.tmp, "ex"))
        cls.full = os.path.join(cls.tmp, "full")
        scan.run(cls.exports, cls.full)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_full_set_is_clean_and_sheet_lists_every_input(self):
        m = missing.find(self.full)
        self.assertEqual((m["must_fix"], m["must_confirm"]), ([], []))
        md = missing.to_markdown(m)
        for g in m["given"]:
            self.assertIn(g["file"], md)
        self.assertIn(m["inventory_sha256"], md)
        self.assertIn("Anything else", md)

    def test_dropped_platform_must_be_confirmed(self):
        out = os.path.join(self.tmp, "part")
        scan.run([p for p in self.exports if "okta" not in p], out)
        m = missing.find(out)
        self.assertEqual([q["subject"] for q in m["must_confirm"]], ["okta"])
        self.assertIn("We run no AI here", missing.to_markdown(m))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["missing", out]), 0)

    def test_pointer_to_nothing_empty_and_old_exports_must_be_fixed(self):
        d = os.path.join(self.tmp, "holes")
        shutil.copytree(self.full, d)
        p = os.path.join(d, "aibom.json")
        bom = json.load(open(p, encoding="utf-8"))
        assets = bom["assets"]
        used = next(r for a in assets for r in a["uses"])
        bom["assets"] = [a for a in assets if a["id"] != used]
        bom["sources"][0]["assets"] = 0
        bom["sources"][1]["exported_at"] = "2026-01-01T00:00:00Z"
        bom["sources"][2]["exported_at"] = None
        json.dump(bom, open(p, "w", encoding="utf-8"))
        m = missing.find(d)
        kinds = {q["kind"] for q in m["must_fix"]}
        self.assertEqual(kinds, {"points_outside", "empty_export", "old_export", "undated_export"})
        self.assertTrue(any(q["subject"] == used for q in m["must_fix"]))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["missing", d, "--md", os.path.join(d, "sheet.md"), "--json", os.path.join(d, "m.json")])
        self.assertEqual(rc, 1)
        self.assertIn("FIX", buf.getvalue())
        self.assertIn("To fix before the report", open(os.path.join(d, "sheet.md"), encoding="utf-8").read())
        self.assertEqual(json.load(open(os.path.join(d, "m.json"), encoding="utf-8"))["format"], missing.FORMAT)


if __name__ == "__main__":
    unittest.main()
