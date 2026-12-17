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

    def test_documents_name_what_no_export_describes(self):
        docs = os.path.join(self.tmp, "docs")
        os.makedirs(os.path.join(docs, "sub"), exist_ok=True)
        w = lambda n, t: open(os.path.join(docs, n), "w", encoding="utf-8").write(t)
        w("arch.md", "Support bot calls Azure OpenAI. Finance uses ChatGPT and Okta SSO.")
        w("sub/map.drawio", '<mxfile><diagram><mxCell value="Vertex AI [x](http://e.example) | agent"/></diagram></mxfile>')
        w("notes.txt", "Nothing about the opening of the airport, or a cohered plan.")
        w("old.doc", "binary")
        part = os.path.join(self.tmp, "no-vertex")
        scan.run([p for p in self.exports if "vertex" not in p], part)
        q = missing.find(part, docs=[docs])["must_confirm"][0]
        self.assertEqual((q["kind"], q["subject"], q["files"]), ("not_given", "vertex", ["sub/map.drawio"]))
        self.assertIn("Google Vertex AI is named in sub/map.drawio, but no vertex export was given", q["ask"])
        m = missing.find(self.full, docs=[docs])
        by = {q["subject"]: q for q in m["must_confirm"]}
        self.assertEqual(by["OpenAI"]["kind"], "mentioned")
        self.assertEqual(by["OpenAI"]["files"], ["arch.md"])
        self.assertNotIn("Cohere", by)
        self.assertNotIn("Azure AI", by)                          # azure_ai was exported: nothing to confirm
        self.assertEqual([q["kind"] for q in m["must_fix"]], ["unread_document"])
        self.assertEqual(m["documents"], {"read": 3, "unread": 1, "no_text": 0, "named_a_platform": 2})
        sheet = missing.to_markdown(m)
        self.assertIn("| OpenAI (line openai) | named in arch.md; no export read | 0 | What runs there", sheet)
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(cli.main(["missing", self.full, "--docs", docs]), 1)
        self.assertIn("CONFIRM  OpenAI is named in arch.md", buf.getvalue())
        self.assertIn("FIX      Could not read old.doc", buf.getvalue())

    def test_names_are_found_in_the_forms_files_really_use(self):
        import base64, urllib.parse, zlib
        d = os.path.join(self.tmp, "forms")
        os.makedirs(d, exist_ok=True)
        w = lambda n, t: open(os.path.join(d, n), "w", encoding="utf-8").write(t)
        w("env.yaml", "OPENAI_API_KEY: x\nmodel: gpt-4o\nfrom langchain_openai import ChatOpenAI\nANTHROPIC_API_KEY: y")
        w("main.tf", 'resource "aws_bedrock_agent" "a" {}\nresource "google_vertex_ai_endpoint" "b" {}\nresource "aws_sagemaker_endpoint" "c" {}')
        w("net.drawio", '<mxfile><diagram><mxGraphModel><mxCell value="Azure&lt;br&gt;OpenAI"/></mxGraphModel></diagram></mxfile>')
        c = zlib.compressobj(wbits=-15)
        packed = base64.b64encode(c.compress(urllib.parse.quote('<mxGraphModel><mxCell value="ChatGPT Enterprise"/></mxGraphModel>').encode()) + c.flush()).decode()
        w("packed.drawio", f"<mxfile><diagram id='1'>{packed}</diagram></mxfile>")
        w("prose.md", "The bedrock of our culture is that teams must cohere. A copilot seat, mistral winds, the gemini constellation.")
        w("scan.txt", "  \n")
        w(".DS_Store", "x")
        w("Thumbs.db", "x")
        r = missing.mentions([d])
        self.assertEqual(r["seen"]["OpenAI"], ["env.yaml", "packed.drawio"])
        self.assertEqual(r["seen"]["Azure AI"], ["net.drawio"])
        self.assertEqual(r["seen"]["Amazon Bedrock"], ["main.tf"])
        self.assertEqual(r["seen"]["Google Vertex AI"], ["main.tf"])
        self.assertEqual(sorted(r["seen"]), ["Amazon Bedrock", "Amazon SageMaker or Amazon Q", "Anthropic", "Azure AI", "Google Vertex AI", "LangChain", "OpenAI"])
        self.assertEqual((r["unread"], r["empty"], r["read"]), ([], ["scan.txt"], 6))
        m = missing.find(self.full, docs=[d])
        self.assertEqual([q["kind"] for q in m["must_fix"]], ["no_text_document"])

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


from tallyward.kel import core as kel  # noqa: E402


@unittest.skipUnless(kel.crypto_available(), "cryptography not installed")
class SignoffTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tw-signoff-")
        ex = [p for p in fakeorg.write_exports(os.path.join(self.tmp, "ex")) if "okta" not in p]
        self.scan = os.path.join(self.tmp, "scan")
        scan.run(ex, self.scan)
        self.keys = os.path.join(self.tmp, "keys")
        kel.keygen(self.keys, "tallyward")
        self.trust = os.path.join(self.keys, kel.PUBLIC_FILE)
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _all(self):
        m = missing.find(self.scan)
        for g in m["given"]:
            missing.sign_off(self.scan, g["platform"], "Ada L", "Platform owner", self.keys)
        missing.sign_off(self.scan, "okta", "Bo K", "IT lead", self.keys, none=True)
        missing.sign_off(self.scan, missing.OTHER, "Cy M", "CISO", self.keys)

    def test_every_line_signed_is_clean_and_a_changed_scan_reopens_them(self):
        r = missing.check_signoffs(self.scan, self.trust)
        self.assertEqual((r["signed"], len(r["open"])), ([], 7))
        self._all()
        r = missing.check_signoffs(self.scan, self.trust)
        self.assertEqual((len(r["signed"]), r["open"]), (7, []))
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(cli.main(["signoff", self.scan, "--check", "--trust", self.trust]), 0)
        self.assertIn("7 signed, 0 open", buf.getvalue())
        with open(os.path.join(self.scan, "aibom.json"), "ab") as fh:
            fh.write(b" ")                                    # the inventory is no longer the one that was signed
        r = missing.check_signoffs(self.scan, self.trust)
        self.assertEqual({x["why"] for x in r["open"]}, {"signed for an earlier inventory; the scan changed since"})
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["signoff", self.scan, "--check", "--trust", self.trust]), 1)

    def test_forged_moved_and_foreign_signoffs_stay_open(self):
        self._all()
        d = os.path.join(self.scan, "signoffs")
        doc = json.load(open(os.path.join(d, "github.json")))
        doc["statement"]["name"] = "Someone Else"
        json.dump(doc, open(os.path.join(d, "github.json"), "w"))
        shutil.copy(os.path.join(d, "entra.json"), os.path.join(d, "bedrock.json"))
        other = os.path.join(self.tmp, "other-keys")
        kel.keygen(other, "tallyward")
        missing.sign_off(self.scan, "vertex", "Mallory", "Nobody", other, replace=True)
        open(os.path.join(d, "azure_ai.json"), "w").write("{")
        why = {x["platform"]: x["why"] for x in missing.check_signoffs(self.scan, self.trust)["open"]}
        self.assertEqual(why, {"github": "signature does not verify", "bedrock": "signed for something else",
                               "vertex": "signature does not verify", "azure_ai": "unreadable sign-off file"})

    def test_lines_from_documents_must_be_signed_too_and_expired_keys_do_not_count(self):
        docs = os.path.join(self.tmp, "docs")
        os.makedirs(docs)
        open(os.path.join(docs, "a.md"), "w").write("Finance uses ChatGPT. Ops runs Zapier.")
        with contextlib.redirect_stdout(io.StringIO()):
            cli.main(["missing", self.scan, "--docs", docs])
        self._all()
        r = missing.check_signoffs(self.scan, self.trust)
        self.assertEqual({x["platform"]: x["why"] for x in r["open"]}, {"openai": "not signed", "zapier-n8n": "not signed"})
        for line in ("openai", "zapier-n8n"):
            missing.sign_off(self.scan, line, "Dee F", "Finance lead", self.keys)
        with self.assertRaises(ValueError):
            missing.sign_off(self.scan, "openai", "Mallory", "Nobody", self.keys)      # no silent overwrite
        r = missing.check_signoffs(self.scan, self.trust)
        self.assertEqual((len(r["signed"]), r["open"]), (9, []))
        doc = json.load(open(self.trust))
        for k in doc["keys"]:
            k["created"], k["expires"] = "2020-01-01T00:00:00Z", "2021-01-01T00:00:00Z"
        old = os.path.join(self.tmp, "old-trust.json")
        json.dump(doc, open(old, "w"))
        self.assertEqual({x["why"] for x in missing.check_signoffs(self.scan, old)["open"]},
                         {"signed with a key that was not valid at the time it states"})
        open(os.path.join(self.scan, "signoffs", "entra.json"), "w").write("[" * 200000)
        self.assertEqual(missing.check_signoffs(self.scan, self.trust)["open"], [{"platform": "entra", "why": "unreadable sign-off file"}])

    def test_wrong_claims_are_refused_at_signing(self):
        for args, kw in ((("entra", "A", "B"), {"none": True}), (("okta", "A", "B"), {}), (("slack", "A", "B"), {}),
                         (("../x", "A", "B"), {}), (("entra", " ", "B"), {}), ((missing.OTHER, "A", "B"), {"none": True})):
            with self.assertRaises(ValueError, msg=str(args)):
                missing.sign_off(self.scan, *args, self.keys, **kw)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["signoff", self.scan, "--platform", "entra"]), 2)
            self.assertEqual(cli.main(["signoff", self.scan, "--check"]), 2)
            self.assertEqual(cli.main(["signoff", self.scan, "--platform", "entra", "--name", "Ada", "--role", "Owner", "--keys", self.keys]), 0)


if __name__ == "__main__":
    unittest.main()
