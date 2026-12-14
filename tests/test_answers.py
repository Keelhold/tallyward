# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Answer cards: proved only from a verifying Tallyward bundle and matching source hashes, declared and unknown
fallbacks, buyer CSV round trip and keyword-mapping safety, formula-injection defusing, Markdown and HTML safety,
bank integrity, CLI."""
import contextlib
import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import tempfile
import unittest
from unittest import mock

from tallyward import cli
from tallyward.kel import core as kel
from tallyward.report import load_mappings
from tallyward.tenx import answers, fakeorg, packs, scan
from tallyward.tenx.controls import CONTROL_BY_ID

NEEDS_CRYPTO = unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")


def _write(path, text):
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    return path


def _read_csv(path):
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return list(csv.reader(fh))


def _sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


class AnswerBankTest(unittest.TestCase):
    def test_bank_loads_and_is_valid(self):
        bank = answers.load_bank()
        self.assertEqual(answers.validate_bank(bank), [])
        self.assertTrue(20 <= len(bank["questions"]) <= 30)
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "ANSWERS.md"),
                  encoding="utf-8") as fh:
            self.assertIn(f"holds {len(bank['questions'])} questions", fh.read())

    def test_every_control_finding_and_framework_id_exists(self):
        bank = answers.load_bank()
        findings = set(load_mappings()["mappings"])
        fw = {f"{pid}:{r['id']}" for pid, p in packs.load_packs().items() for r in p["requirements"]}
        for q in bank["questions"]:
            for c in q["controls"]:
                self.assertIn(c, CONTROL_BY_ID, q["id"])
            for f in q["findings"]:
                self.assertIn(f, findings, q["id"])
            for f in q["frameworks"]:
                self.assertIn(f, fw, q["id"])
        # some questions have no Tallyward evidence source at all, and say so
        self.assertTrue(any(not q["controls"] for q in bank["questions"]))

    def test_validator_catches_invented_ids(self):
        bank = answers.load_bank()
        bank["questions"][0] = dict(bank["questions"][0], controls=["TW-NOPE-01"],
                                    frameworks=["aiuc-1:Z999", "sig:1.2.3"])
        problems = " ".join(answers.validate_bank(bank))
        self.assertIn("TW-NOPE-01", problems)
        self.assertIn("aiuc-1:Z999", problems)
        self.assertIn("sig:1.2.3", problems)

    def test_keyword_rules(self):
        bank = answers.load_bank()
        m = answers.match_question
        self.assertEqual(m("Do you test LLM features for prompt-injection?", bank)[0], "AIG-07")
        self.assertEqual(m("Is every AI agent assigned an accountable owner?", bank)[0], "AIG-02")
        self.assertEqual(m("Do you maintain an inventory of AI systems?", bank)[0], "AIG-01")
        self.assertEqual(m("Are third-party MCP servers pinned?", bank)[0], "AIG-05")
        self.assertEqual(m("Can you disable an AI agent immediately (kill switch)?", bank)[0], "AIG-17")
        # prefix rule: "logged" matches "log"; 2-letter words match exactly ("aim" is not "ai")
        self.assertEqual(m("Are AI agent actions logged?", bank)[0], "AIG-09")
        self.assertIsNone(m("What is the aim of your inventory of laptops?", bank)[0])
        # an inventory question without AI context does not match
        self.assertIsNone(m("Do you keep an inventory of hardware assets?", bank)[0])
        self.assertIsNone(m("Describe your physical security controls.", bank)[0])
        # phrases need consecutive words
        self.assertNotEqual(m("Do you have a switch to kill processes?", bank)[0], "AIG-17")
        bid, terms = m("Do you test for prompt injection?", bank)
        self.assertEqual(terms, ["prompt injection"])

    def test_more_specific_rule_wins_and_ties_go_to_bank_order(self):
        bank = {"aliases": {}, "questions": [
            {"id": "A", "match": [["owner"]]}, {"id": "B", "match": [["owner"]]},
            {"id": "C", "match": [["owner", "agent"]]}]}
        self.assertEqual(answers.match_question("owner", bank)[0], "A")
        self.assertEqual(answers.match_question("agent owner", bank)[0], "C")


class AnswersTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tw-answers-")
        cls.exports = fakeorg.write_exports(os.path.join(cls.tmp, "ex"))
        cls.unsigned = os.path.join(cls.tmp, "unsigned")
        scan.run(cls.exports, cls.unsigned)
        cls.signed = cls.trust = None
        if kel.crypto_available():
            keys = os.path.join(cls.tmp, "keys")
            kel.keygen(keys, "tallyward")
            cls.signed = os.path.join(cls.tmp, "signed")
            scan.run(cls.exports, cls.signed, key_dir=keys)
            cls.trust = os.path.join(keys, kel.PUBLIC_FILE)
        cls.declared = _write(os.path.join(cls.tmp, "declared.json"), json.dumps({
            "AIG-19": {"answer": "Policy AUP-3 <script>alert(1)</script> applies", "by": "Dana <CISO>",
                       "date": "2026-12-01"},
            "AIG-02": {"answer": "Every agent has an owner", "by": "Ops", "date": "2026-11-02"}}))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _copy(self, src, name):
        d = os.path.join(self.tmp, name)
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(src, d)
        return d

    @staticmethod
    def _status(rep, qid):
        return next(c for c in rep["cards"] if c["id"] == qid)

    # ---------------------------------------------------------------- no proof without a verifying bundle
    def test_unsigned_scan_proves_nothing(self):
        rep = answers.build(self.unsigned, declared_path=self.declared)
        self.assertEqual(rep["counts"]["proved"], 0)
        self.assertFalse(rep["proof"]["ok"])
        self.assertIn("not signed", rep["proof"]["reason"])
        self.assertEqual(self._status(rep, "AIG-02")["status"], "declared")
        unknown = self._status(rep, "AIG-03")
        self.assertEqual((unknown["status"], unknown["answer"]), ("unknown", answers.UNKNOWN_ANSWER))
        self.assertIn("not signed", unknown["reason"])

    def test_unknown_when_nothing(self):
        rep = answers.build(self.unsigned)
        self.assertEqual(rep["counts"]["unknown"], len(rep["cards"]))
        self.assertTrue(all(c["answer"] == answers.UNKNOWN_ANSWER and c["reason"] for c in rep["cards"]))
        prompt = self._status(rep, "AIG-07")
        self.assertIn("PROBE_PROMPT_INJECTION_DIRECT", prompt["reason"])

    @NEEDS_CRYPTO
    def test_signed_without_trust_proves_nothing(self):
        rep = answers.build(self.signed)
        self.assertEqual(rep["counts"]["proved"], 0)
        self.assertIn("no --trust", rep["proof"]["reason"])

    @NEEDS_CRYPTO
    def test_verified_bundle_and_matching_hashes_prove(self):
        rep = answers.build(self.signed, trust_path=self.trust, declared_path=self.declared)
        self.assertTrue(rep["proof"]["ok"], rep["proof"]["reason"])
        bundle_file = os.path.join(self.signed, rep["proof"]["bundle"]["file"])
        self.assertEqual(rep["proof"]["bundle"]["sha256"], _sha(bundle_file))
        proved = [c for c in rep["cards"] if c["status"] == "proved"]
        self.assertGreaterEqual(len(proved), 10)
        with open(self.signed + "/controls.json", encoding="utf-8") as fh:
            results = {r["control"]: r["result"] for r in json.load(fh)["results"]}
        for c in proved:
            self.assertTrue(c["evidence"], c["id"])
            for e in c["evidence"]:
                self.assertEqual(e["source_sha256"], _sha(os.path.join(self.signed, e["source"])))
                if e["control"]:
                    self.assertEqual(e["result"], results[e["control"]])
            # a failing control is proved, but the answer is the gap
            self.assertEqual(c["outcome"] == "gap", any(results[x] == "fail" for x in c["controls"]), c["id"])
            if c["outcome"] == "gap":
                self.assertIn("Gap:", c["answer"])
        # questions with no Tallyward evidence never come out proved
        for c in rep["cards"]:
            if not c["controls"]:
                self.assertNotEqual(c["status"], "proved", c["id"])
        # proved beats declared, and says a declaration exists
        own = self._status(rep, "AIG-02")
        self.assertEqual(own["status"], "proved")
        self.assertIn("declared answer by Ops", own["note"])
        # generated wording never claims yes or compliance
        for c in rep["cards"]:
            if c["status"] != "declared":
                self.assertNotRegex(c["answer"], r"(?i)\byes\b|complian|certif")

    @NEEDS_CRYPTO
    def test_tampered_source_file_drops_proof(self):
        for name in ("aibom.json", "graph.json"):
            d = self._copy(self.signed, f"tamper-{name}")
            p = os.path.join(d, name)
            with open(p, "rb") as fh:
                raw = fh.read()
            with open(p, "wb") as fh:
                fh.write(raw.replace(b'"owner_status": "active"', b'"owner_status": "ACTIVE"', 1) + b" ")
            rep = answers.build(d, trust_path=self.trust, declared_path=self.declared)
            self.assertEqual(rep["counts"]["proved"], 0, name)
            self.assertIn(name, rep["proof"]["reason"])
            self.assertEqual(self._status(rep, "AIG-02")["status"], "declared")
            self.assertIn(name, self._status(rep, "AIG-01")["reason"])

    @NEEDS_CRYPTO
    def test_tampered_controls_json_drops_proof(self):
        d = self._copy(self.signed, "tamper-controls")
        p = os.path.join(d, "controls.json")
        with open(p, encoding="utf-8") as fh:
            doc = json.load(fh)
        for r in doc["results"]:
            r["result"] = "pass"
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        rep = answers.build(d, trust_path=self.trust)
        self.assertEqual(rep["counts"]["proved"], 0)
        self.assertIn("controls.json", rep["proof"]["reason"])

    @NEEDS_CRYPTO
    def test_tampered_bundle_drops_proof_and_cli_exits_1(self):
        d = self._copy(self.signed, "tamper-bundle")
        rel = answers.build(d)["proof"]["bundle"]["file"]
        p = os.path.join(d, rel)
        with open(p, "rb") as fh:
            doc = json.loads(fh.read())
        for r in doc["statement"]["records"]:
            r["result"], r["summary"] = "pass", "tampered"
        with open(p, "wb") as fh:
            fh.write(kel.dumps(doc))
        rep = answers.build(d, trust_path=self.trust, declared_path=self.declared)
        self.assertEqual(rep["counts"]["proved"], 0)
        self.assertIn("did not verify", rep["proof"]["reason"])
        self.assertEqual(self._status(rep, "AIG-02")["status"], "declared")
        html = answers.to_html(rep)
        self.assertIn("NOT verified", html)
        with contextlib.redirect_stdout(io.StringIO()):
            rc = cli.main(["answers", d, "--trust", self.trust, "--html", os.path.join(self.tmp, "tb.html")])
        self.assertEqual(rc, 1)
        # a bundle that is not even JSON any more
        with open(p, "wb") as fh:
            fh.write(b"{not json")
        rep = answers.build(d, trust_path=self.trust)
        self.assertEqual(rep["counts"]["proved"], 0)
        self.assertIn("could not be read", rep["proof"]["reason"])

    # ---------------------------------------------------------------- declared
    def test_declared_shows_who_and_date(self):
        rep = answers.build(self.unsigned, declared_path=self.declared)
        c = self._status(rep, "AIG-19")
        self.assertEqual(c["status"], "declared")
        self.assertEqual(c["answer"], "Policy AUP-3 <script>alert(1)</script> applies")
        line = "declared by Dana &lt;CISO&gt; on 2026-12-01, not proved"
        self.assertIn(line, answers.to_html(rep))
        self.assertIn("declared by Dana &lt;CISO> on 2026-12-01, not proved", answers.to_markdown(rep))
        out = os.path.join(self.tmp, "declared.csv")
        _write(out, answers.to_csv(rep))
        rows = {r[0]: r for r in _read_csv(out)}
        head = _read_csv(out)[0]
        self.assertIn("declared by Dana <CISO> on 2026-12-01, not proved", rows["AIG-19"][head.index("answer")])
        self.assertEqual(rows["AIG-19"][head.index("status")], "declared")
        self.assertEqual(rows["AIG-19"][head.index("source_sha256")], "")

    def test_declared_file_is_validated(self):
        for bad, why in (('["x"]', "JSON object"), ('{"AIG-01": {"answer": "a", "by": "b"}}', "date"),
                         ('{"AIG-01": {"answer": "a", "by": "b", "date": "1 Dec"}}', "YYYY-MM-DD"),
                         ('{"AIG-01": {"answer": "", "by": "b", "date": "2026-12-01"}}', "answer"), ("{", "JSON")):
            p = _write(os.path.join(self.tmp, "bad-declared.json"), bad)
            with self.assertRaises(answers.AnswersError) as cm:
                answers.load_declared(p)
            self.assertIn(why, str(cm.exception))

    # ---------------------------------------------------------------- buyer CSV
    def _buyer(self, name="buyer.csv"):
        return _write(os.path.join(self.tmp, name),
                      "ref,id,question,section,answer\r\n"
                      "r1,SEC-9,Describe your physical security controls.,Physical,\r\n"
                      "r2,AI-2,Is every AI agent assigned an accountable owner?,AI,\r\n"
                      "r3,AI-1,Do you keep an inventory of AI systems and models?,AI,\r\n"
                      'r4,AI-7,"Do you test LLM features for prompt injection, direct and indirect?",AI,\r\n'
                      "r5,AI-3,Do you have an acceptable use policy for AI?,AI,\r\n")

    def test_buyer_csv_keeps_ids_order_and_extra_columns(self):
        rep = answers.build(self.unsigned, questions_path=self._buyer(), declared_path=self.declared)
        out = os.path.join(self.tmp, "buyer-out.csv")
        answers.write(self.unsigned, questions_path=self._buyer(), declared_path=self.declared, out_csv=out)
        rows = _read_csv(out)
        head = rows[0]
        # the buyer's columns first, in their order; their empty answer column is filled, not duplicated
        self.assertEqual(head, ["ref", "id", "question", "section", "answer", "status", "evidence", "source_sha256",
                                "bundle_sha256", "signed_by", "matched_question"])
        self.assertEqual([r[1] for r in rows[1:]], ["SEC-9", "AI-2", "AI-1", "AI-7", "AI-3"])
        self.assertEqual([r[0] for r in rows[1:]], ["r1", "r2", "r3", "r4", "r5"])
        self.assertEqual([r[3] for r in rows[1:]], ["Physical", "AI", "AI", "AI", "AI"])
        by = {r[1]: r for r in rows[1:]}
        st, mq = head.index("status"), head.index("matched_question")
        self.assertEqual((by["SEC-9"][st], by["SEC-9"][mq]), ("unknown", ""))
        self.assertTrue(by["AI-2"][mq].startswith("AIG-02"))
        self.assertTrue(by["AI-7"][mq].startswith("AIG-07"))
        # a declaration keyed by bank id does not reach a buyer row matched only by keywords (it could be a
        # mis-match); the card says why (see test_declared_by_bank_id_needs_confirmed_mapping)
        self.assertEqual(by["AI-3"][st], "unknown")
        self.assertTrue(by["AI-3"][mq].startswith("AIG-19"))
        self.assertIn("AIG-19", self._status(rep, "AI-3")["note"])
        self.assertIn("AIG-19", rep["unused_declared"])
        self.assertEqual(rep["mode"], "buyer")
        with open(out, "rb") as fh:
            self.assertTrue(fh.read().startswith(b"\xef\xbb\xbf"))  # UTF-8 with BOM for spreadsheet apps

    def test_declared_by_buyer_id(self):
        d = _write(os.path.join(self.tmp, "declared-buyer.json"),
                   json.dumps({"SEC-9": {"answer": "Badge access", "by": "Facilities", "date": "2026-10-01"}}))
        rep = answers.build(self.unsigned, questions_path=self._buyer(), declared_path=d)
        self.assertEqual(self._status(rep, "SEC-9")["status"], "declared")

    @NEEDS_CRYPTO
    def test_buyer_csv_proved_columns(self):
        rep = answers.build(self.signed, questions_path=self._buyer(), trust_path=self.trust)
        out = os.path.join(self.tmp, "buyer-proved.csv")
        _write(out, answers.to_csv(rep))
        rows = _read_csv(out)
        head, by = rows[0], {r[1]: r for r in rows[1:]}
        row = by["AI-2"]
        # matched by keywords: never plain "proved"; the bank question that was answered is shown
        self.assertEqual(row[head.index("status")], answers.CONFIRM_MAPPING)
        self.assertIn("Does every AI agent have a named, active human owner", row[head.index("matched_question")])
        self.assertIn("confirm this mapping", row[head.index("matched_question")])
        self.assertEqual(row[head.index("bundle_sha256")], rep["proof"]["bundle"]["sha256"])
        self.assertEqual(row[head.index("source_sha256")], "aibom.json:" + _sha(os.path.join(self.signed,
                                                                                               "aibom.json")))
        self.assertIn("TW-OWN-01 fail", row[head.index("evidence")])
        self.assertEqual(by["SEC-9"][head.index("bundle_sha256")], "")

    def test_questions_csv_needs_id_and_question(self):
        p = _write(os.path.join(self.tmp, "nocols.csv"), "ref,text\r\n1,hello\r\n")
        with self.assertRaises(answers.AnswersError):
            answers.build(self.unsigned, questions_path=p)

    def test_formula_injection_is_defused(self):
        p = _write(os.path.join(self.tmp, "evil.csv"),
                   "id,question,note\r\n"
                   '=1+1,"=HYPERLINK(""http://x"",""click"")",+cmd\r\n'
                   "@SUM(A1),-2+3,\tx\r\n")
        d = _write(os.path.join(self.tmp, "evil-declared.json"), json.dumps(
            {"=1+1": {"answer": "=cmd|' /C calc'!A0", "by": "@me", "date": "2026-12-01"}}))
        out = os.path.join(self.tmp, "evil-out.csv")
        answers.write(self.unsigned, questions_path=p, declared_path=d, out_csv=out)
        rows = _read_csv(out)
        for r in rows:
            for cell in r:
                self.assertFalse(cell.startswith(("=", "+", "-", "@", "\t", "\r")), cell)
        self.assertEqual(rows[1][0], "'=1+1")
        self.assertEqual(rows[2][1], "'-2+3")
        self.assertTrue(rows[1][3].startswith("'=cmd"))
        self.assertEqual(answers.defuse("plain"), "plain")

    # ---------------------------------------------------------------- HTML and Markdown
    def test_html_is_safe_and_self_contained(self):
        p = _write(os.path.join(self.tmp, "xss.csv"),
                   'id,question\r\n"<b>x</b>","<script>alert(1)</script> Do you have an AI acceptable use policy?"\r\n')
        d = _write(os.path.join(self.tmp, "xss-declared.json"), json.dumps(
            {"<b>x</b>": {"answer": "<script>alert(2)</script>", "by": "<img src=x>", "date": "2026-12-01"}}))
        rep = answers.build(self.unsigned, questions_path=p, declared_path=d, title="</title><script>t</script>")
        h = answers.to_html(rep)
        self.assertNotIn("<script", h)
        self.assertNotIn("<img", h)
        self.assertNotIn("<b>x", h)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", h)
        self.assertIn("&lt;script&gt;alert(2)&lt;/script&gt;", h)
        self.assertIn("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
                      "style-src 'unsafe-inline'\">", h)
        self.assertNotRegex(h, r"(?i)<link|<iframe|<object|<[^>]*\bsrc=|@import|url\(|https?://")
        tags = set(re.findall(r"<([a-zA-Z0-9]+)", h))
        self.assertLessEqual(tags, {"html", "head", "meta", "title", "style", "body", "main", "h1", "h2", "h3", "p",
                                    "span", "nav", "a", "section", "div", "dl", "dt", "dd", "code", "table", "tbody",
                                    "tr", "th", "td", "pre", "footer"})
        md = answers.to_markdown(rep)
        self.assertNotIn("<script", md)
        self.assertNotIn("<img", md)

    def test_html_layout_columns_frameworks_footer(self):
        rep = answers.build(self.unsigned, declared_path=self.declared)
        h = answers.to_html(rep)
        n = rep["counts"]
        for s in ("Proved", "Declared", "Unknown"):
            self.assertRegex(h, rf"{s} \({n[s.lower()]}\)</h3>")
        for pid in packs.PACK_IDS:
            self.assertIn(f'href="#fw-{pid}"', h)
            self.assertIn(f'id="fw-{pid}"', h)
        self.assertIn('class="mark ring"', h)
        self.assertIn("<footer>No signed KEL bundle: nothing here is proved.", h)
        self.assertIn("not an audit opinion", h)
        self.assertIn("not an audit opinion", answers.to_markdown(rep))

    @NEEDS_CRYPTO
    def test_signed_outputs_carry_bundle_hash_and_seal(self):
        rep = answers.build(self.signed, trust_path=self.trust)
        b = rep["proof"]["bundle"]["sha256"]
        h = answers.to_html(rep)
        self.assertIn(f"<footer>KEL bundle SHA-256 {b} (verified)", h)
        self.assertIn('class="mark seal"', h)
        self.assertIn(b[:12], h)
        md = answers.to_markdown(rep)
        self.assertTrue(md.rstrip().endswith(f"KEL bundle SHA-256 {b} (verified)"))
        self.assertIn(f"python -m tallyward.kel.core {rep['proof']['bundle']['file']}", md)

    # ---------------------------------------------------------------- CLI
    def test_cli_writes_all_outputs(self):
        out = os.path.join(self.tmp, "cli")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["answers", self.unsigned, "--questions", self._buyer("cli.csv"), "--declared",
                           self.declared, "--csv", os.path.join(out, "a.csv"), "--md", os.path.join(out, "a.md"),
                           "--html", os.path.join(out, "a.html")])
        self.assertEqual(rc, 0)
        self.assertIn("question(s):", buf.getvalue())
        for n in ("a.csv", "a.md", "a.html"):
            self.assertGreater(os.path.getsize(os.path.join(out, n)), 300, n)
        d = self._copy(self.unsigned, "cli-default")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["answers", d]), 0)
        self.assertTrue(os.path.isfile(os.path.join(d, "answers.html")))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["answers", os.path.join(self.tmp, "missing")]), 2)
            self.assertEqual(cli.main(["answers", self.unsigned, "--declared", os.path.join(self.tmp, "no.json")]),
                             2)
            self.assertEqual(cli.main(["answers", self.unsigned, "--trust", os.path.join(self.tmp, "no.json")]), 2)

    @NEEDS_CRYPTO
    def test_cli_proves_with_trust(self):
        out = os.path.join(self.tmp, "cli-signed.md")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["answers", self.signed, "--trust", self.trust, "--md", out])
        self.assertEqual(rc, 0)
        self.assertRegex(buf.getvalue(), r"[1-9]\d* proved")


FALSE_MATCHES = {
    # buyer question: the bank id a looser matcher wrongly chose
    "Do you require MFA for login to AI tools?": "AIG-09",
    "Is SSO login supported for your AI assistant?": "AIG-09",
    "Do you encrypt sensitive data processed by AI?": "AIG-12",
    "Is code reviewed and approved before deployment of AI features?": "AIG-08",
    "Do you support OAuth 2.0 for authentication to your API?": "AIG-13",
    "Do you revoke employees' access to AI tools when they leave?": "AIG-13",
    "Does the customer retain ownership of data processed by AI?": "AIG-02",
    "Do your support agents use shared credentials?": "AIG-10",
    "Are MCP server connections authenticated with mTLS?": "AIG-05",
    "Do you list the subprocessors that host AI systems?": "AIG-01",
}


class MatchingHardeningTest(unittest.TestCase):
    def test_known_false_matches_do_not_match(self):
        bank = answers.load_bank()
        for text, wrong in FALSE_MATCHES.items():
            self.assertEqual(answers.match_question(text, bank), (None, []), text)
        # the keyword groups alone (without the stop list) still do not pick the wrong question
        loose = dict(bank, stop=[])
        for text, wrong in FALSE_MATCHES.items():
            self.assertNotEqual(answers.match_question(text, loose)[0], wrong, text)

    def test_whole_words_only_and_bare_agent_is_not_ai(self):
        bank = answers.load_bank()
        m = answers.match_question
        self.assertEqual(m("Do you log what AI agents do?", bank)[0], "AIG-09")
        self.assertIsNone(m("Is there a login page for the AI console?", bank)[0])
        self.assertIsNone(m("Do your agents use shared credentials?", bank)[0])  # "agent" alone is not AI
        self.assertEqual(m("Do your AI agents use shared credentials?", bank)[0], "AIG-10")
        self.assertIsNone(m("Do you support OAuth?", bank)[0])  # no single-term group
        self.assertEqual(m("Do you revoke OAuth grants held by AI agents?", bank)[0], "AIG-13")
        # matched words are reported as found, so the mapping can be checked by hand
        self.assertEqual(m("Is every AI agent assigned an accountable owner?", bank), ("AIG-02", ["owner", "ai"]))

    def test_validator_rejects_single_word_groups_and_bad_terms(self):
        bank = answers.load_bank()
        bank["questions"][0] = dict(bank["questions"][0], match=[["oauth"], ["Inventory", "@ai"]])
        bank["stop"] = ["log-in"]
        problems = " ".join(answers.validate_bank(bank))
        self.assertIn("single word", problems)
        self.assertIn("'Inventory'", problems)
        self.assertIn("'log-in'", problems)
        bank = answers.load_bank()
        self.assertNotIn("agent", bank["aliases"]["@ai"])
        for q in bank["questions"]:
            for g in q["match"]:
                self.assertGreaterEqual(sum(answers._term_words(t) for t in g), 2, (q["id"], g))


@unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
class ProofHardeningTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tw-answers-hard-")
        cls.exports = fakeorg.write_exports(os.path.join(cls.tmp, "ex"))
        cls.keys = os.path.join(cls.tmp, "keys")
        kel.keygen(cls.keys, "tallyward")
        cls.trust = os.path.join(cls.keys, kel.PUBLIC_FILE)
        cls.signed = os.path.join(cls.tmp, "signed")
        scan.run(cls.exports, cls.signed, key_dir=cls.keys)
        cls.bundle_rel = answers.build(cls.signed)["proof"]["bundle"]["file"]
        with open(os.path.join(cls.signed, cls.bundle_rel), "rb") as fh:
            cls.doc = json.loads(fh.read())

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _copy(self, name):
        d = os.path.join(self.tmp, name)
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(self.signed, d)
        return d

    def _sign(self, folder, records, *, keys=None, product="tallyward", issued_at=None, drop_original=True,
              name=None):
        st = kel.new_statement(product=product, version="1.0", org=self.doc["statement"]["subject"]["org"],
                               records=records, issued_at=issued_at)
        doc = kel.sign_bundle(st, kel.load_signers(keys or self.keys))
        if drop_original:
            os.remove(os.path.join(folder, self.bundle_rel))
        p = os.path.join(folder, "bundles", name or f"{st['bundle_id']}.kel.json")
        with open(p, "wb") as fh:
            fh.write(kel.dumps(doc))
        return st, p

    def _records(self, **changes):
        recs = json.loads(json.dumps(self.doc["statement"]["records"]))
        for r in recs:
            r.update(changes.get(r["control_id"], {}))
        return recs

    @staticmethod
    def _card(rep, qid):
        return next(c for c in rep["cards"] if c["id"] == qid)

    def _trust_for(self, *key_dirs):
        t = kel.TrustStore()
        for d in key_dirs:
            with open(os.path.join(d, kel.PUBLIC_FILE), "rb") as fh:
                t.add_keys_doc(json.loads(fh.read()))
        p = os.path.join(self.tmp, f"trust-{len(os.listdir(self.tmp))}.json")
        _write(p, json.dumps(t.to_doc()))
        return p

    # ---------------------------------------------------------------- 1: only Tallyward's producer proves
    def test_other_producers_trusted_key_proves_nothing(self):
        other = os.path.join(self.tmp, "keydue-keys")
        if not os.path.isdir(other):
            kel.keygen(other, "keydue")
        trust = self._trust_for(self.keys, other)
        d = self._copy("other-producer")
        self._sign(d, self._records(), keys=other, product="keydue")
        rep = answers.build(d, trust_path=trust)
        self.assertTrue(rep["proof"]["bundle"]["verified"])  # the signature is fine ...
        self.assertFalse(rep["proof"]["ok"])  # ... but it is not Tallyward's
        self.assertIn("keydue", rep["proof"]["reason"])
        self.assertEqual(rep["counts"]["proved"], 0)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["answers", d, "--trust", trust, "--md", os.path.join(self.tmp, "o.md")]), 1)
        # with Tallyward's own bundle next to it, Tallyward's is used even though the other one is newer
        d2 = self._copy("other-producer-and-ours")
        self._sign(d2, self._records(), keys=other, product="keydue", drop_original=False,
                   issued_at=dt.datetime.now(dt.timezone.utc))
        rep = answers.build(d2, trust_path=trust)
        self.assertTrue(rep["proof"]["ok"], rep["proof"]["reason"])
        self.assertEqual(rep["proof"]["bundle"]["producer"], "tallyward")

    # ---------------------------------------------------------------- 6: newest by signed issued_at
    def test_newest_bundle_is_chosen_by_signed_issued_at(self):
        old_keys = os.path.join(self.tmp, "old-keys")
        if not os.path.isdir(old_keys):
            kel.keygen(old_keys, "tallyward", now=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30))
        trust = os.path.join(old_keys, kel.PUBLIC_FILE)
        d = self._copy("newest")
        now = dt.datetime.now(dt.timezone.utc)
        newer, _ = self._sign(d, self._records(), keys=old_keys, issued_at=now - dt.timedelta(days=2))
        older, older_path = self._sign(d, self._records(), keys=old_keys, issued_at=now - dt.timedelta(days=9),
                                       drop_original=False)
        # unsigned hints point at the older bundle: the chain file and a file name that sorts last
        _write(os.path.join(d, "evidence-chain.json"), json.dumps([{"bundle_id": older["bundle_id"],
                                                                   "file": "bundles/" + os.path.basename(older_path)}]))
        os.rename(older_path, os.path.join(d, "bundles", "kel-" + "f" * 32 + ".kel.json"))
        rep = answers.build(d, trust_path=trust)
        self.assertTrue(rep["proof"]["ok"], rep["proof"]["reason"])
        self.assertEqual(rep["proof"]["bundle"]["bundle_id"], newer["bundle_id"])
        self.assertEqual(rep["proof"]["bundle"]["issued_at"], newer["issued_at"])
        self.assertEqual(rep["proof"]["bundle"]["expires_at"], newer["expires_at"])
        md, h = answers.to_markdown(rep), answers.to_html(rep)
        for text in (md, h):
            self.assertIn(newer["issued_at"], text)
            self.assertIn(newer["expires_at"], text)

    # ---------------------------------------------------------------- 7: bundle file name and location
    def test_bundle_file_name_must_be_the_signed_bundle_id(self):
        d = self._copy("evil-name")
        evil = os.path.join(d, "bundles", "z;touch PWNED;#.kel.json")
        os.rename(os.path.join(d, self.bundle_rel), evil)
        rep = answers.build(d, trust_path=self.trust)
        self.assertFalse(rep["proof"]["ok"])
        self.assertIn("not the signed bundle_id", rep["proof"]["reason"])
        cmd = answers._verify_cmd(rep)
        self.assertEqual(shlex.split(cmd)[3], "bundles/z;touch PWNED;#.kel.json")
        self.assertIn("'bundles/z;touch PWNED;#.kel.json'", answers.to_markdown(rep))
        self.assertIn(answers.TRUST_PLACEHOLDER, cmd)
        self.assertNotIn("--trust " + kel.PUBLIC_FILE, cmd)
        # a correctly named copy next to it is used
        shutil.copy(evil, os.path.join(d, self.bundle_rel))
        rep = answers.build(d, trust_path=self.trust)
        self.assertTrue(rep["proof"]["ok"], rep["proof"]["reason"])
        self.assertEqual(rep["proof"]["bundle"]["file"], self.bundle_rel)
        self.assertFalse(os.path.exists(os.path.join(d, "PWNED")))

    @unittest.skipUnless(hasattr(os, "symlink"), "no symlinks")
    def test_bundle_outside_the_bundles_folder_is_not_used(self):
        d = self._copy("symlink-bundle")
        outside = os.path.join(self.tmp, "outside.kel.json")
        shutil.move(os.path.join(d, self.bundle_rel), outside)
        try:
            os.symlink(outside, os.path.join(d, self.bundle_rel))
        except OSError:
            self.skipTest("cannot create symlinks here")
        rep = answers.build(d, trust_path=self.trust)
        self.assertFalse(rep["proof"]["ok"])
        self.assertIn("inside the scan's bundles/ folder", rep["proof"]["reason"])

    # ---------------------------------------------------------------- 5: who signed, and keys inside the folder
    def test_outputs_say_who_signed_and_how_to_verify(self):
        rep = answers.build(self.signed, trust_path=self.trust)
        b = rep["proof"]["bundle"]
        kids = [s["kid"] for s in self.doc["signatures"]]
        self.assertEqual(b["kids"], kids)
        note = f"signed by tallyward key {' and '.join(kids)}; verify with keys obtained independently, not the copy"
        out = os.path.join(self.tmp, "who.csv")
        _write(out, answers.to_csv(rep))
        rows = _read_csv(out)
        head = rows[0]
        proved = [r for r in rows[1:] if r[head.index("status")] == "proved"]
        self.assertTrue(proved)
        for r in proved:
            cell = r[head.index("signed_by")]
            for want in (note, b["issued_at"], b["expires_at"], "python -m tallyward.kel.core",
                         answers.TRUST_PLACEHOLDER):
                self.assertIn(want, cell)
        md, h = answers.to_markdown(rep), answers.to_html(rep)
        self.assertIn(answers._md(note), md)
        self.assertIn(note, h)
        for text in (md, h):
            self.assertIn(b["issued_at"], text)
            self.assertIn(b["expires_at"], text)
            self.assertNotIn(answers.TRUST_IN_SCAN, text)
        self.assertIn("answering company's own Tallyward key", answers.DISCLAIMER)

    def test_trust_file_inside_the_scan_folder_is_flagged(self):
        d = self._copy("trust-inside")
        inside = os.path.join(d, kel.PUBLIC_FILE)
        shutil.copy(self.trust, inside)
        rep = answers.build(d, trust_path=inside)
        self.assertTrue(rep["proof"]["ok"], rep["proof"]["reason"])
        self.assertTrue(rep["proof"]["trust_in_scan"])
        for text in (answers.to_markdown(rep), answers.to_html(rep), answers.to_csv(rep)):
            self.assertIn(answers.TRUST_IN_SCAN, text)
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()) as so, contextlib.redirect_stderr(err):
            rc = cli.main(["answers", d, "--trust", inside, "--html", os.path.join(self.tmp, "inside.html")])
        self.assertEqual(rc, 0)
        self.assertIn(answers.TRUST_IN_SCAN, err.getvalue() + so.getvalue())
        self.assertFalse(answers.build(self.signed, trust_path=self.trust)["proof"]["trust_in_scan"])

    # ---------------------------------------------------------------- 8 and 13: tampering, missing pieces
    def test_exit_code_is_1_after_tampering(self):
        d = self._copy("tamper-exit")
        with open(os.path.join(d, "graph.json"), "ab") as fh:
            fh.write(b" ")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["answers", d, "--trust", self.trust, "--csv", os.path.join(d, "a.csv")]), 1)
            # without --trust nothing was checked, so it is not a failure
            self.assertEqual(cli.main(["answers", d, "--csv", os.path.join(d, "a.csv")]), 0)
            self.assertEqual(cli.main(["answers", self.signed, "--trust", self.trust,
                                       "--csv", os.path.join(self.tmp, "ok.csv")]), 0)

    def test_controls_json_deleted_still_proves_from_signed_records(self):
        d = self._copy("no-controls")
        os.remove(os.path.join(d, "controls.json"))
        rep = answers.build(d, trust_path=self.trust)
        self.assertTrue(rep["proof"]["ok"], rep["proof"]["reason"])
        own = self._card(rep, "AIG-02")
        rec = next(r for r in self.doc["statement"]["records"] if r["control_id"] == "TW-OWN-01")
        self.assertEqual(own["status"], "proved")
        self.assertIn(rec["summary"], own["answer"])

    def test_answers_follow_signed_records_not_controls_json(self):
        d = self._copy("controls-summary")
        p = os.path.join(d, "controls.json")
        with open(p, encoding="utf-8") as fh:
            doc = json.load(fh)
        for r in doc["results"]:
            r["summary"] = "CONTROLS-JSON-SUMMARY"
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        rep = answers.build(d, trust_path=self.trust)
        self.assertTrue(rep["proof"]["ok"], rep["proof"]["reason"])
        for c in rep["cards"]:
            self.assertNotIn("CONTROLS-JSON-SUMMARY", c["answer"] + c["evidence_text"])
        # a signed record that says pass is answered as pass even when controls.json is gone
        d = self._copy("signed-pass")
        os.remove(os.path.join(d, "controls.json"))
        self._sign(d, self._records(**{"TW-OWN-01": {"result": "pass", "severity": "none",
                                                     "summary": "SIGNED-SUMMARY"}}))
        rep = answers.build(d, trust_path=self.trust)
        own = self._card(rep, "AIG-02")
        self.assertEqual((own["status"], own["outcome"]), ("proved", "no gap found at the scan date"))
        self.assertIn("SIGNED-SUMMARY", own["answer"])

    def test_bundle_missing_a_record(self):
        d = self._copy("missing-record")
        recs = [r for r in self._records() if r["control_id"] != "TW-OWN-01"]
        self._sign(d, recs)
        rep = answers.build(d, trust_path=self.trust)
        self.assertTrue(rep["proof"]["ok"], rep["proof"]["reason"])
        own = self._card(rep, "AIG-02")
        self.assertEqual(own["status"], "unknown")
        self.assertIn("TW-OWN-01 has no signed record", own["reason"])
        self.assertEqual(self._card(rep, "AIG-03")["status"], "proved")

    # ---------------------------------------------------------------- 3: answers no broader than the control
    def test_proved_wording_is_no_broader_than_the_control(self):
        rep = answers.build(self.signed, trust_path=self.trust)
        proved = [c for c in rep["cards"] if c["status"] == "proved"]
        self.assertTrue(proved)
        for c in proved:
            self.assertNotIn("covers every connected platform", c["answer"], c["id"])
            self.assertIn("at the scan date", c["answer"], c["id"])
        inv = self._card(rep, "AIG-01")["answer"]
        self.assertIn("does not show that every platform that hosts AI was exported", inv)
        for qid in ("AIG-05", "AIG-06"):
            self.assertIn("agents that can write", self._card(rep, qid)["answer"])
        log = self._card(rep, "AIG-09")
        self.assertNotIn("eu-ai-act-logging:Art. 12(1)", log["frameworks"])
        rec = next(r for r in self.doc["statement"]["records"] if r["control_id"] == "TW-LOG-01")
        self.assertIn(rec["data"]["scope_note"], log["answer"])
        # process questions answered from one snapshot never say "no gap found", even when every control passes
        d = self._copy("all-pass")
        os.remove(os.path.join(d, "controls.json"))
        self._sign(d, self._records(**{r["control_id"]: {"result": "pass", "severity": "none"}
                                       for r in self.doc["statement"]["records"]}))
        rep = answers.build(d, trust_path=self.trust)
        for qid in ("AIG-03", "AIG-13", "AIG-14"):
            c = self._card(rep, qid)
            self.assertEqual(c["status"], "proved")
            self.assertNotIn("no gap found", c["answer"] + c["outcome"] + answers._status_line(c), qid)
            self.assertIn("ongoing process", c["answer"])
        self.assertEqual(self._card(rep, "AIG-02")["outcome"], "no gap found at the scan date")

    # ---------------------------------------------------------------- 2 and 4: buyer rows
    def _buyer(self, name, text):
        return _write(os.path.join(self.tmp, name), text)

    def test_false_matches_in_a_buyer_csv_are_never_proved(self):
        lines = ["id,question"] + [f'F{i},"{t}"' for i, t in enumerate(FALSE_MATCHES)]
        p = self._buyer("false.csv", "\r\n".join(lines) + "\r\n")
        rep = answers.build(self.signed, questions_path=p, trust_path=self.trust)
        for c in rep["cards"]:
            self.assertEqual(c["status"], "unknown", c["question"])
            self.assertIsNone(c["matched"], c["question"])
        stopped = self._card(rep, "F0")
        self.assertIn("outside what the bank answers", stopped["reason"])

    def test_keyword_match_needs_confirmation_and_shows_the_bank_question(self):
        q = answers.load_bank()["questions"]
        aig02 = next(x for x in q if x["id"] == "AIG-02")["question"]
        p = self._buyer("confirm.csv", "id,question,Bank_ID\r\n"
                                       "K1,Is every AI agent assigned an accountable owner?,\r\n"
                                       "K2,Who is accountable for each agent?,AIG-02\r\n"
                                       f'K3,"{aig02}",\r\n')
        rep = answers.build(self.signed, questions_path=p, trust_path=self.trust)
        k1, k2, k3 = (self._card(rep, k) for k in ("K1", "K2", "K3"))
        self.assertEqual((k1["mapping"], answers.status_text(k1)), ("keyword", answers.CONFIRM_MAPPING))
        self.assertEqual((k2["mapping"], answers.status_text(k2)), ("confirmed", "proved"))
        self.assertEqual((k3["mapping"], answers.status_text(k3)), ("exact", "proved"))
        self.assertEqual(rep["counts"]["confirm_mapping"], 1)
        self.assertIn("confirm each mapping", answers.headline(rep))
        h, md = answers.to_html(rep), answers.to_markdown(rep)
        self.assertIn(answers.CONFIRM_MAPPING, h)
        self.assertIn(f"Answered bank question AIG-02: {aig02}", h)
        self.assertIn(answers._md(f"AIG-02: {aig02}"), md)
        bad = self._buyer("badmap.csv", "id,question,bank_id\r\nK9,Anything,AIG-99\r\n")
        with self.assertRaises(answers.AnswersError):
            answers.build(self.signed, questions_path=bad)

    def test_declared_by_bank_id_needs_confirmed_mapping(self):
        dec = _write(os.path.join(self.tmp, "dec4.json"), json.dumps({
            "AIG-19": {"answer": "Policy AUP-3", "by": "Dana", "date": "2026-12-01"},
            "AIG-02": {"answer": "Owners assigned", "by": "Ops", "date": "2026-11-02"},
            "R5": {"answer": "Row answer", "by": "Sam", "date": "2026-11-03"}}))
        bank = answers.load_bank()["questions"]
        aig02 = next(x for x in bank if x["id"] == "AIG-02")["question"]
        p = self._buyer("dec4.csv", "id,question,bank_id\r\n"
                                    "R1,Do you have an acceptable use policy for AI?,\r\n"
                                    "R2,Do staff follow an AI policy?,AIG-19\r\n"
                                    "AIG-02,Can you disable an AI agent immediately?,\r\n"
                                    f'AIG-02x,"{aig02}",\r\n'
                                    "R5,Do you have an acceptable use policy for AI?,\r\n")
        rep = answers.build(self.unsigned_copy(), questions_path=p, declared_path=dec)
        r1, r2, r3, r4, r5 = (self._card(rep, k) for k in ("R1", "R2", "AIG-02", "AIG-02x", "R5"))
        self.assertEqual(r1["status"], "unknown")  # keyword match only
        self.assertIn("matched by keywords only", r1["note"])
        self.assertEqual((r2["status"], r2["declared_key"]), ("declared", "bank id AIG-19 (confirmed mapping)"))
        self.assertEqual(r3["status"], "unknown")  # its id equals a bank id, but it is another question
        self.assertIn("also a bank question id", r3["note"])
        self.assertEqual((r4["status"], r4["declared_key"]), ("declared", "bank id AIG-02 (exact mapping)"))
        self.assertEqual((r5["status"], r5["declared_key"]), ("declared", "buyer row id R5"))
        h = answers.to_html(rep)
        self.assertIn("Declared as</dt><dd>bank id AIG-19 (confirmed mapping)", h)
        self.assertIn("Declaration key: buyer row id R5", answers.to_markdown(rep))
        out = os.path.join(self.tmp, "dec4-out.csv")
        _write(out, answers.to_csv(rep))
        rows = {r[0]: r for r in _read_csv(out)}
        head = _read_csv(out)[0]
        self.assertIn("key: bank id AIG-19", rows["R2"][head.index("evidence")])

    def unsigned_copy(self):
        d = os.path.join(self.tmp, "unsigned")
        if not os.path.isdir(d):
            scan.run(self.exports, d)
        return d

    # ---------------------------------------------------------------- 11: verified bytes, symlinked outputs
    def test_title_and_org_come_from_the_verified_aibom(self):
        real_read = answers.readiness._read

        def fake(path):
            if path.endswith("aibom.json"):
                return {"org": "Evil Org", "as_of": "1999-01-01", "assets": []}
            return real_read(path)

        with mock.patch.object(answers.readiness, "_read", side_effect=fake):
            rep = answers.build(self.signed, trust_path=self.trust)
            unproved = answers.build(self.signed)
        self.assertTrue(rep["proof"]["ok"])
        self.assertEqual(rep["org"], self.doc["statement"]["subject"]["org"])
        self.assertNotIn("Evil", rep["title"])
        self.assertNotEqual(rep["as_of"], "1999-01-01")
        self.assertEqual(unproved["org"], "Evil Org")  # unchecked, and nothing is proved

    @unittest.skipUnless(hasattr(os, "symlink"), "no symlinks")
    def test_refuses_to_write_through_a_symlink(self):
        target = _write(os.path.join(self.tmp, "victim.txt"), "keep me")
        link = os.path.join(self.tmp, "out-link.html")
        if os.path.lexists(link):
            os.remove(link)
        try:
            os.symlink(target, link)
        except OSError:
            self.skipTest("cannot create symlinks here")
        with self.assertRaises(answers.AnswersError):
            answers.write(self.signed, out_html=link)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["answers", self.signed, "--md", link]), 2)
        with open(target, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "keep me")

    @unittest.skipIf(os.name == "nt", "POSIX file modes")
    def test_new_output_files_are_readable_by_the_owner_only(self):
        out = os.path.join(self.tmp, "owner-only.html")
        if os.path.lexists(out):
            os.remove(out)
        answers.write(self.signed, out_html=out)
        self.assertEqual(os.stat(out).st_mode & 0o077, 0)


class QuestionsCsvTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tw-answers-csv-")
        cls.scan = os.path.join(cls.tmp, "scan")
        scan.run(fakeorg.write_exports(os.path.join(cls.tmp, "ex")), cls.scan)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _p(self, name, data):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as fh:
            fh.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        return p

    def _err(self, p):
        with self.assertRaises(answers.AnswersError) as cm:
            answers.load_questions(p)
        return str(cm.exception)

    def test_duplicate_headers_are_rejected(self):
        self.assertIn("duplicate", self._err(self._p("dup.csv", "id,question,ID\r\n1,q,2\r\n")))
        self.assertIn("duplicate", self._err(self._p("dup2.csv", "id,question,answer,Answer \r\n1,q,,\r\n")))

    def test_column_names_ignore_case_and_whitespace(self):
        p = self._p("case.csv", " ID ,Question  ,Answer\r\nA1,Do you keep an inventory of AI systems?,\r\n")
        rep = answers.build(self.scan, questions_path=p)
        self.assertEqual(rep["cards"][0]["id"], "A1")
        self.assertEqual(rep["cards"][0]["matched"], "AIG-01")
        out = os.path.join(self.tmp, "case-out.csv")
        _write(out, answers.to_csv(rep))
        rows = _read_csv(out)
        self.assertEqual(rows[0][:3], [" ID ", "Question  ", "Answer"])  # the buyer's own names, kept
        self.assertNotIn("answer", rows[0])  # their Answer column is filled, not added again
        self.assertEqual(rows[1][2], answers.UNKNOWN_ANSWER)

    def test_semicolon_delimiter(self):
        p = self._p("semi.csv", "id;question;section\r\nS1;Do you keep an inventory of AI systems, models?;AI\r\n")
        fields, rows = answers.load_questions(p)
        self.assertEqual(fields, ["id", "question", "section"])
        self.assertEqual(rows[0]["question"], "Do you keep an inventory of AI systems, models?")
        fields, rows = answers.load_questions(self._p("comma.csv", 'id,question\r\nC1,"a; b; c"\r\n'))
        self.assertEqual(rows[0]["question"], "a; b; c")

    def test_limits_and_clear_errors(self):
        big = self._p("big.csv", b"id,question\r\n" + b"x" * (answers.MAX_QUESTIONS_BYTES + 1))
        self.assertIn("5 MB", self._err(big))
        many = self._p("many.csv", "id,question\r\n" + "".join(f"{i},q{i}\r\n"
                                                              for i in range(answers.MAX_QUESTION_ROWS + 1)))
        self.assertIn(str(answers.MAX_QUESTION_ROWS), self._err(many))
        ok = self._p("ok-rows.csv", "id,question\r\n" + "".join(f"{i},q{i}\r\n"
                                                               for i in range(answers.MAX_QUESTION_ROWS)))
        self.assertEqual(len(answers.load_questions(ok)[1]), answers.MAX_QUESTION_ROWS)
        long = self._p("long.csv", 'id,question\r\nL1,"' + "y" * 300_000 + '"\r\n')
        fields, rows = answers.load_questions(long)
        self.assertEqual(len(rows[0]["question"]), 300_000)
        self.assertIn("not UTF-8", self._err(self._p("latin.csv", b"id,question\r\n1,caf\xe9\r\n")))
        before = csv.field_size_limit()
        answers.load_questions(long)
        self.assertEqual(csv.field_size_limit(), before)

    def test_markdown_escapes_hostile_values(self):
        evil = "![x](https://evil/p.png) *b* _u_ [l](javascript:x) `c` <img src=x>"
        p = self._p("md.csv", f'id,question\r\n"r\r1","{evil}"\r\n')
        d = _write(os.path.join(self.tmp, "md-declared.json"), json.dumps(
            {"r\r1": {"answer": evil, "by": "![b](https://evil/b.png)", "date": "2026-12-01"}}))
        rep = answers.build(self.scan, questions_path=p, declared_path=d, title="![t](https://evil/t.png)")
        md = answers.to_markdown(rep)
        for raw in ("![x](", "](https://evil", "[l](", "*b*", "_u_", "`c`", "<img", "\r"):
            self.assertNotIn(raw, md)
        self.assertIn(r"\!\[x\]\(https://evil/p.png\)", md)
        self.assertEqual(answers._md("a\r\nb\rc\nd"), "a b c d")
        self.assertEqual(answers._md("~~s~~ a|b \\ & <"), r"\~\~s\~\~ a\|b \\ &amp; &lt;")


class AnswerPackagingTest(unittest.TestCase):
    def test_bank_has_a_licence_sidecar_and_is_packaged(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        side = os.path.join(root, "tallyward", "tenx", "answer_bank.json.license")
        with open(side, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("SPDX-License-Identifier: PolyForm-Small-Business-1.0.0", text)
        self.assertIn("SPDX-FileCopyrightText:", text)
        with open(os.path.join(root, "pyproject.toml"), encoding="utf-8") as fh:
            py = fh.read()
        self.assertIn('"tenx/answer_bank.json"', py)
        self.assertIn('"tenx/answer_bank.json.license"', py)


if __name__ == "__main__":
    unittest.main()
