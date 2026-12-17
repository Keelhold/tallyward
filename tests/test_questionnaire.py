# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Questionnaire sort: reads each file type, finds the questions, sorts them against the scan, and refuses bad files."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
import zipfile

from tallyward import cli
from tallyward.tenx import fakeorg, questionnaire as qn, scan

QS = ["1. Do you maintain an inventory of all AI systems?",
      "2. Does every AI agent have a named owner?",
      "3.1 Describe your logging and audit trail for agent actions.",
      "What is your policy on staff travel expenses?",
      "Vendor name", "Yes", "Section B"]
SHEET = ('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row>'
         + "".join(f'<c t="s"><v>{i}</v></c>' for i in range(len(QS))) +
         '<c t="inlineStr"><is><t>Are credentials shared between agents?</t></is></c><c><v>42</v></c></row></sheetData></worksheet>')
SHARED = ('<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
          + "".join(f"<si><t>{q}</t></si>" for q in QS) + "</sst>")
DOC = ('<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
       + "".join(f"<w:p><w:r><w:t>{q[:9]}</w:t></w:r><w:r><w:t>{q[9:]}</w:t></w:r></w:p>" for q in QS) + "</w:body></w:document>")
BOM = chr(0xFEFF)       # Excel puts one at the start of a CSV


class QuestionnaireTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tw-qn-")
        cls.scan = os.path.join(cls.tmp, "scan")
        scan.run(fakeorg.write_exports(os.path.join(cls.tmp, "ex")), cls.scan)
        cls.files = {}
        for ext, parts in (("xlsx", {"xl/sharedStrings.xml": SHARED, "xl/worksheets/sheet1.xml": SHEET}), ("docx", {"word/document.xml": DOC})):
            cls.files[ext] = os.path.join(cls.tmp, "q." + ext)
            with zipfile.ZipFile(cls.files[ext], "w") as z:
                for n, t in parts.items():
                    z.writestr(n, t)
        for ext, text in (("txt", "\n".join(QS)), ("csv", BOM + "\n".join(f'"{q}",answer' for q in QS))):
            cls.files[ext] = os.path.join(cls.tmp, "q." + ext)
            with open(cls.files[ext], "w", encoding="utf-8") as fh:
                fh.write(text)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_every_file_type_yields_the_same_questions(self):
        want = ["Do you maintain an inventory of all AI systems?", "Does every AI agent have a named owner?",
                "Describe your logging and audit trail for agent actions.", "What is your policy on staff travel expenses?"]
        for ext in ("txt", "csv", "docx"):
            self.assertEqual(qn.questions(qn.read(self.files[ext])), want, ext)
        self.assertEqual(qn.questions(qn.read(self.files["xlsx"])), want + ["Are credentials shared between agents?"])

    def test_sort_cites_the_control_and_admits_what_it_cannot_answer(self):
        s = qn.sort(self.files["xlsx"], self.scan)
        by = {r["question"]: r for r in s["questions"]}
        results = {r["control"]: r["result"] for r in json.load(open(os.path.join(self.scan, "controls.json")))["results"]}
        inv = by["Do you maintain an inventory of all AI systems?"]
        self.assertEqual([e["control"] for e in inv["evidence"]], ["TW-INV-01"])
        self.assertEqual(inv["state"], "evidence" if results["TW-INV-01"] == "pass" else "gap")
        own = by["Does every AI agent have a named owner?"]
        self.assertEqual((own["evidence"][0]["control"], own["state"]), ("TW-OWN-01", "evidence" if results["TW-OWN-01"] == "pass" else "gap"))
        self.assertEqual(by["What is your policy on staff travel expenses?"], {"question": "What is your policy on staff travel expenses?",
                                                                              "state": "needs_written_answer", "evidence": []})
        self.assertEqual(sum(s["count"].values()), len(s["questions"]))
        self.assertEqual({r["state"] for r in s["questions"]}, {"evidence", "gap", "needs_written_answer"})
        md = qn.to_markdown(s)
        self.assertEqual(sum(1 for l in md.splitlines() if l.startswith("| ")), 1 + len(s["questions"]))
        self.assertIn("A person reads every line", md)

    def test_hostile_and_damaged_files_are_refused_cleanly_and_cheaply(self):
        W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
        bomb = ("<?xml version='1.0'?><!--" + "x" * 6000 + "--><!DOCTYPE d [<!ENTITY a '" + "A" * 100000 + "'>]>"
                f"<w:document xmlns:w='{W}'><w:body><w:p><w:r><w:t>" + "&a;" * 300 + "</w:t></w:r></w:p></w:body></w:document>")
        cases = {"late-doctype.docx": {"word/document.xml": bomb}, "utf16.docx": {"word/document.xml": bomb.replace("<?xml version='1.0'?>", "").encode("utf-16")},
                 "enc.docx": {"word/document.xml": "<?xml version='1.0' encoding='x-nope'?><a/>"},
                 "idx.xlsx": {"xl/worksheets/s.xml": '<worksheet><c t="s"><v>' + "9" * 5000 + '</v></c><c t="s"><v>\u00b2</v></c></worksheet>'}}
        for name, parts in cases.items():
            p = os.path.join(self.tmp, name)
            with zipfile.ZipFile(p, "w") as z:
                for n, t in parts.items():
                    z.writestr(n, t)
            if name == "idx.xlsx":
                self.assertEqual(qn.read(p), [], name)                 # cells that point nowhere are skipped, not crashed on
            else:
                with self.assertRaises(qn.QuestionnaireError, msg=name):
                    qn.read(p)
        p = os.path.join(self.tmp, "cut.docx")
        with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("word/document.xml", "<a>" + "text " * 5000 + "</a>")
        raw = bytearray(open(p, "rb").read())
        raw[60:80] = b"\xff" * 20                                      # a corrupted deflate stream
        open(p, "wb").write(raw)
        with self.assertRaises(qn.QuestionnaireError):
            qn.read(p)
        old, qn.MAX_UNPACKED = qn.MAX_UNPACKED, 1000                   # many sheets share one budget
        try:
            p = os.path.join(self.tmp, "wide.xlsx")
            with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
                for i in range(4):
                    z.writestr(f"xl/worksheets/sheet{i}.xml", "<worksheet>" + '<c t="str"><v>a</v></c>' * 20 + "</worksheet>")
            with self.assertRaises(qn.QuestionnaireError):
                qn.read(p)
        finally:
            qn.MAX_UNPACKED = old

    def test_gaps_win_statements_are_counted_and_off_topic_questions_get_no_evidence(self):
        p = os.path.join(self.tmp, "mixed.txt")
        lines = ["Do you log every use of credentials by AI agents?", "Do you keep visitor logs at your office reception?",
                 "Q1: Describe your logging for agent actions.", "CC6.1 Describe key rotation for AI service accounts.",
                 "The vendor maintains an inventory of all AI systems (Y/N)", "Our company was founded in 1999 and has many offices.",
                 "Is this safe? [Open](http://e.example/x) ![p](http://e.example/b.png)"]
        open(p, "w", encoding="utf-8").write("\n".join(lines))
        s = qn.sort(p, self.scan)
        by = {r["question"]: r for r in s["questions"]}
        results = {r["control"]: r["result"] for r in json.load(open(os.path.join(self.scan, "controls.json")))["results"]}
        both = by["Do you log every use of credentials by AI agents?"]
        self.assertEqual({e["control"] for e in both["evidence"]}, {"TW-CRED-01", "TW-LOG-01"})
        self.assertEqual(both["state"], "gap" if "fail" in (results["TW-CRED-01"], results["TW-LOG-01"]) else "evidence")
        self.assertEqual(by["Do you keep visitor logs at your office reception?"]["state"], "needs_written_answer")
        self.assertIn("Describe your logging for agent actions.", by)
        self.assertIn("Describe key rotation for AI service accounts.", by)
        self.assertIn("The vendor maintains an inventory of all AI systems (Y/N)", by)
        self.assertEqual(s["not_read_as_questions"], {"count": 1, "first": ["Our company was founded in 1999 and has many offices."]})
        self.assertIn("1 other lines were not read as questions", qn.headline(s))
        md = qn.to_markdown(s)
        self.assertNotIn("](", md)
        self.assertIn("Our company was founded", md)

    def test_cli_and_refusals(self):
        out = io.StringIO()
        md = os.path.join(self.tmp, "sort.md")
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["questionnaire", self.files["docx"], self.scan, "--md", md]), 0)
        self.assertIn("4 questions in q.docx", out.getvalue())
        self.assertIn("WRITE    What is your policy on staff travel expenses?", out.getvalue())
        self.assertTrue(os.path.getsize(md) > 200)
        bad = {"q.exe": b"MZ", "broken.xlsx": b"not a zip", "empty.docx": None, "bomb.docx": "<!DOCTYPE x [<!ENTITY a 'b'>]><x/>"}
        for name, data in bad.items():
            p = os.path.join(self.tmp, name)
            if isinstance(data, bytes):
                open(p, "wb").write(data)
            else:
                with zipfile.ZipFile(p, "w") as z:
                    if data:
                        z.writestr("word/document.xml", data)
            with self.assertRaises(qn.QuestionnaireError, msg=name):
                qn.read(p)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(["questionnaire", p, self.scan]), 2)
        pdf = os.path.join(self.tmp, "q.pdf")
        open(pdf, "wb").write(b"%PDF-1.4 not really")
        with self.assertRaises(qn.QuestionnaireError):       # no pypdf: says how to proceed; with pypdf: says it is damaged
            qn.read(pdf)

    def test_hostile_question_text_cannot_break_the_table(self):
        p = os.path.join(self.tmp, "h.txt")
        open(p, "w", encoding="utf-8").write("Do you log | everything `here` # and <script>alert(1)</script> now?")
        md = qn.to_markdown(qn.sort(p, self.scan))
        row = [l for l in md.splitlines() if l.startswith("| 1 ")][0]
        self.assertEqual(row.count("|"), 5)
        self.assertNotIn("<script", md)
        self.assertNotIn("`", md)


if __name__ == "__main__":
    unittest.main()
