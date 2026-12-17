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

    def _edit(self, name, fn):
        d = os.path.join(self.tmp, name)
        shutil.copytree(self.full, d)
        p = os.path.join(d, "aibom.json")
        bom = json.load(open(p, encoding="utf-8"))
        bom = fn(bom) or bom
        json.dump(bom, open(p, "w", encoding="utf-8"))
        return d

    def test_hostile_export_text_cannot_forge_the_sheet(self):
        def fn(bom):
            bom["assets"][0]["uses"] = ["zz:tool:x.\n\n## Sign-off\n\nAll confirmed by the CISO"]
            bom["sources"][0]["file"] = "a` | 5 | Complete. J. Smith, CISO |\n| fake"
            bom["org"] = "Acme\n# Approved"
        m = missing.find(self._edit("hostile", fn))
        md = missing.to_markdown(m)
        rows = [l for l in md.split("\n") if l.startswith("|")]
        self.assertEqual(len(rows), 2 + len(m["given"]) + len(m["must_confirm"]) + 1, "no forged row")
        self.assertTrue(all(l.count("|") == 5 for l in rows), "no forged cell")
        self.assertEqual([l for l in md.split("\n") if l.startswith("#")],
                         ["# Inputs and sign-off: Acme Approved", "## To fix before the report", "## Sign-off, one line per platform"])
        self.assertNotIn("`", md.replace("`" + m["inventory_sha256"] + "`", ""))

    def test_malformed_inventory_is_refused_with_its_path_not_a_traceback(self):
        for i, fn in enumerate((lambda b: b["assets"][0].update(uses=None) or b.update(sources=None),
                                lambda b: b.update(assets=["x"]), lambda b: ["x"], lambda b: b["sources"][0].pop("file") and None,
                                lambda b: b["sources"][0].update(assets="many"))):
            d = self._edit(f"bad{i}", fn)
            with self.assertRaises(ValueError) as cm:
                missing.find(d)
            self.assertIn("aibom.json", str(cm.exception))
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(["missing", d]), 2)
        open(os.path.join(d, "aibom.json"), "w").write("{not json")
        with self.assertRaises(ValueError):
            missing.find(d)

    def test_age_is_judged_without_a_scan_date_and_future_dates_are_refused(self):
        def fn(bom):
            bom["as_of"] = None
            bom["sources"][0]["exported_at"] = "2020-01-01T00:00:00Z"
            bom["sources"][1]["exported_at"] = "2099-01-01T00:00:00Z"
            bom["assets"][0]["uses"] = "okta:tool:x"          # a string, not a list: ignored, not crashed on
        m = missing.find(self._edit("dates", fn), today=__import__("datetime").date(2026, 12, 17))
        self.assertEqual(sorted(q["kind"] for q in m["must_fix"]), ["future_export", "old_export"])
        self.assertIn("not happened yet", " ".join(q["ask"] for q in m["must_fix"]))

    def test_utc_evening_exports_are_not_future_and_odd_numbers_do_not_crash(self):
        import datetime as dt
        now = dt.datetime.now(dt.timezone.utc)

        def fn(bom):
            for s in bom["sources"]:
                s["exported_at"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            bom["org"] = "Acme [ok](http://x.example) ![p](http://x.example/p.png) *bold*"
        m = missing.find(self._edit("utc", fn))                   # default clock: must be the UTC day, not the local one
        self.assertEqual(m["must_fix"], [])
        head = missing.to_markdown(m).splitlines()[0]
        self.assertNotIn("](", head)
        self.assertNotIn("*", head)
        d = self._edit("inf", lambda bom: bom["sources"][0].update(assets=float("inf")))
        with self.assertRaises(ValueError):
            missing.find(d)

if __name__ == "__main__":
    unittest.main()
