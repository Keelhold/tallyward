# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Proof deck: every figure is sealed to a signed scan file, claims are rings and never seals, tampering stops
the build, audiences change wording only, self-contained escaped HTML, Markdown twin, CLI."""
import contextlib
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import tempfile
import unittest
from html.parser import HTMLParser
from unittest import mock

from tallyward import cli
from tallyward.kel import core as kel
from tallyward.tenx import deck, fakeorg, scan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE_SCAN = os.path.join(ROOT, "examples", "readiness-report", "scan")
SAMPLE = os.path.join(ROOT, "examples", "proof-deck")
SAMPLE_AT = "2026-12-10T20:00:00Z"
EVIL = '<script>alert(1)</script>'
EVIL_TITLE = '<script>alert(document.cookie)</script>'  # a title may hold no digits
MD_EVIL = "![x](https://evil/p.png) <img src=x> `tick` *b* _i_ [l](u) # h > q ~s~ | pipe \\ back"
# elements whose text is not a fact about the company: sealed values and their marks, claims (rings), the
# verifier command, the slide footer and navigation, Tallyward fix guidance, and the seal index / source table
# (which list the seals themselves). The presenter's own title is checked like any other text: it may hold no
# figure.
NOT_FACT = {"sv", "mk", "claim", "cmd", "ft", "pn", "guide", "index", "srcs"}
WORDS = ("SHA-256", "Apache-2.0")  # names that hold digits but state no figure


class _Slides(HTMLParser):
    """Collects per slide: sealed spans (seal id, text), claim count, and text outside NOT_FACT elements."""

    VOID = {"meta", "br", "hr", "img", "input", "link"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.slides, self.stack, self.cur = [], [], None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        cls = set((a.get("class") or "").split())
        if tag == "section" and "slide" in cls:
            self.cur = {"id": a.get("id"), "sealed": [], "free": [], "claims": 0, "claim_seals": 0}
            self.slides.append(self.cur)
        if tag in self.VOID:
            return
        self.stack.append((tag, cls, a.get("data-seal")))
        if self.cur is not None:
            if "sv" in cls:
                self.cur["sealed"].append([a.get("data-seal"), ""])
                if any("claim" in c for _, c, _ in self.stack[:-1]):
                    self.cur["claim_seals"] += 1
            if "claim" in cls:
                self.cur["claims"] += 1

    def handle_endtag(self, tag):
        if tag in self.VOID:
            return
        while self.stack:
            t, _, _ = self.stack.pop()
            if t == tag:
                break

    def handle_data(self, data):
        if self.cur is None:
            return
        classes = set().union(*(c for _, c, _ in self.stack)) if self.stack else set()
        if any(c == "sv" for _, cl, _ in self.stack for c in cl):
            self.cur["sealed"][-1][1] += data
        if not classes & NOT_FACT:
            self.cur["free"].append(data)


def _parse(h):
    p = _Slides()
    p.feed(h)
    return p.slides


def _sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _unsealed_numbers(h):
    """(slide id, text) for every slide whose text outside sealed values, claims and the like holds a digit."""
    out = []
    for sl in _parse(h):
        free = "".join(sl["free"])
        for w in WORDS:
            free = free.replace(w, "")
        if re.search(r"\d", free):
            out.append((sl["id"], free))
    return out


def _split_where(path):
    """Split a seal's `where` path on dots outside brackets and JSON strings."""
    segs, cur, depth, inq, esc = [], "", 0, False, False
    for ch in path:
        if inq:
            cur += ch
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                inq = False
            continue
        if ch == '"':
            inq = True
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        elif ch == "." and depth == 0:
            segs.append(cur)
            cur = ""
            continue
        cur += ch
    segs.append(cur)
    return segs


_COND = re.compile(r'(\w*)(!=|=)("(?:[^"\\]|\\.)*"|null|-?\d+)(?:,|$)')


def _conds(text):
    out, pos = [], 0
    while pos < len(text):
        m = _COND.match(text, pos)
        assert m, f"bad filter {text!r}"
        out.append((m.group(1), m.group(2), json.loads(m.group(3))))
        pos = m.end()
    return out


def _recount(doc, where):
    """Evaluate a seal's `where` against the parsed source file, independently of the deck code: a count (int) or
    the list of values found."""
    count = where.endswith(" (count)")
    w = where[:-len(" (count)")] if count else where
    distinct = w.startswith("distinct ")
    w = w[len("distinct "):] if distinct else w
    items = [doc]
    for seg in _split_where(w):
        m = re.fullmatch(r"(\w+)(?:\[(.*)\])?", seg, re.S)
        assert m, f"bad segment {seg!r} in {where!r}"
        name, cond = m.group(1), m.group(2)
        nxt = []
        for it in items:
            if not isinstance(it, dict) or name not in it:
                continue
            v = it[name]
            if cond is None:
                nxt.append(v)
                continue
            conds = _conds(cond)
            for el in v:
                ok = True
                for k, op, val in conds:
                    got = el if k == "" else (el.get(k) if isinstance(el, dict) else None)
                    ok = ok and ((got == val) if op == "=" else (got != val))
                if ok:
                    nxt.append(el)
        items = nxt
    if count:
        return len({json.dumps(x) for x in items if x not in (None, "")}) if distinct else len(items)
    return items


def _resign(d, key_dir, files=None, mutate=None):
    """Rewrite files in a scan folder and sign a fresh bundle over them, as anyone holding the keys could. Keeps
    the bundle id and file name, updates every evidence reference, the evidence copies and the chain digest."""
    files = {k: (v if isinstance(v, bytes) else json.dumps(v).encode()) for k, v in (files or {}).items()}
    for name, data in files.items():
        with open(os.path.join(d, name), "wb") as fh:
            fh.write(data)
        os.makedirs(os.path.join(d, "evidence"), exist_ok=True)
        with open(os.path.join(d, "evidence", hashlib.sha256(data).hexdigest()), "wb") as fh:
            fh.write(data)
    cpath = os.path.join(d, "evidence-chain.json")
    with open(cpath, encoding="utf-8") as fh:
        chain = json.load(fh)
    bpath = os.path.join(d, "bundles", chain[-1]["bundle_id"] + ".kel.json")
    with open(bpath, "rb") as fh:
        st = kel.strict_loads(fh.read())["statement"]
    for r in st["records"]:
        r["evidence"] = [kel.evidence_ref(e["name"], files[e["name"]], e["media_type"]) if e["name"] in files else e
                         for e in r["evidence"]]
    if mutate:
        mutate(st)
    with open(bpath, "wb") as fh:
        fh.write(kel.dumps(kel.sign_bundle(st, kel.load_signers(key_dir))))
    chain[-1]["digest"] = kel.statement_digest(st)
    with open(cpath, "w", encoding="utf-8") as fh:
        json.dump(chain, fh)


def _load(path):
    with open(path, "rb") as fh:
        return json.loads(fh.read())


@unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
class DeckTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tw-deck-")
        cls.exports = fakeorg.write_exports(os.path.join(cls.tmp, "ex"))
        cls.keys = keys = os.path.join(cls.tmp, "keys")
        kel.keygen(keys, "tallyward")
        cls.trust = os.path.join(keys, kel.PUBLIC_FILE)
        cls.signed = os.path.join(cls.tmp, "signed")
        scan.run(cls.exports, cls.signed, key_dir=keys)
        cls.claims = [{"text": "Every production agent is reviewed each quarter by the AI governance group; 12 of "
                               "12 were reviewed.", "by": "Acme security team (demo)", "date": "2026-12-01"}]
        cls.deck = deck.build(cls.signed, trust_path=cls.trust, claims=cls.claims)
        cls.html = deck.to_html(cls.deck)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _copy(self, name):
        d = os.path.join(self.tmp, name)
        shutil.copytree(self.signed, d)
        return d

    def test_slide_count_and_order(self):
        n = len(self.deck["slides"])
        self.assertTrue(8 <= n <= 12, n)
        self.assertEqual(len(_parse(self.html)), n)
        self.assertEqual(self.deck["slides"][-1]["id"], "verify")
        for i, sl in enumerate(self.deck["slides"], 1):
            self.assertIn(f"slide {i} of {n}", self.html)

    def test_every_number_on_a_slide_is_sealed_with_a_matching_source_hash(self):
        seals = {s["id"]: s for s in self.deck["seals"]}
        files = {"aibom.json": _sha(os.path.join(self.signed, "aibom.json")),
                 "graph.json": _sha(os.path.join(self.signed, "graph.json")),
                 self.deck["bundle"]["file"]: _sha(os.path.join(self.signed, self.deck["bundle"]["file"]))}
        total_sealed = 0
        for sl in _parse(self.html):
            free = "".join(sl["free"])
            for w in WORDS:
                free = free.replace(w, "")
            self.assertNotRegex(free, r"\d", f"unsealed number on slide {sl['id']}: {free!r}")
            for sid, text in sl["sealed"]:
                self.assertIn(sid, seals, sl["id"])
                s = seals[sid]
                self.assertEqual(text, s["value"], sid)
                self.assertEqual(s["sha256"], files[s["source"]], sid)
                self.assertEqual(s["bundle_sha256"], files[self.deck["bundle"]["file"]], sid)
                total_sealed += 1
        self.assertGreater(total_sealed, 30)
        # the figures a reviewer looks for are there, and they are the scan's figures
        values = {(s["label"], s["value"]) for s in self.deck["seals"]}
        self.assertIn(("AI assets in the inventory", str(fakeorg.EXPECTED_ASSETS)), values)
        self.assertIn(("Ghost-agent candidates", str(len(fakeorg.EXPECTED_GHOSTS))), values)
        self.assertIn(("Bundle file SHA-256", self.deck["bundle"]["sha256"]), values)
        # short hash beside the mark, full hashes in the sources slide
        for s in self.deck["sources"]:
            self.assertIn(s["sha256"], self.html)
        self.assertIn(f"●<code>{files['aibom.json'][:8]}</code>", self.html)

    def test_the_number_check_catches_an_unsealed_figure(self):
        bad = self.html.replace('<div class="body">', '<div class="body"><p>We run 7 agents.</p>', 1)
        self.assertRegex("".join(_parse(bad)[0]["free"]), r"\d")

    def test_every_slide_with_facts_shows_a_seal_mark(self):
        for sec in re.findall(r'<section class="slide".*?</section>', self.html, re.S):
            if 'class="sv' in sec:
                self.assertIn('class="mk"', sec)
            self.assertIn(self.deck["bundle"]["sha256"], sec)  # every slide footed with the bundle hash

    def test_claims_are_rings_never_seals_and_change_no_number(self):
        slides = _parse(self.html)
        self.assertEqual(sum(s["claims"] for s in slides), len(self.claims))
        self.assertEqual(sum(s["claim_seals"] for s in slides), 0)
        self.assertIn("○", self.html)
        self.assertIn("claim, not proved", self.html)
        for s in self.deck["seals"]:
            self.assertNotIn("12 of 12", s["value"])
        plain = deck.build(self.signed, trust_path=self.trust)
        self.assertEqual(deck.sealed_values(plain), deck.sealed_values(self.deck))
        md = deck.to_markdown(self.deck)
        self.assertIn("○ \"Every production agent", md)
        self.assertIn("**claim, not proved**", md)

    def test_bad_claims_are_refused(self):
        for bad in ({"text": "x"}, [{"text": "x", "by": "y"}], [{"text": "x", "by": "y", "date": "z", "seal": 1}],
                    [{"text": 5, "by": "y", "date": "z"}]):
            with self.assertRaises(deck.DeckError):
                deck.build(self.signed, trust_path=self.trust, claims=bad if isinstance(bad, list) else [bad])
        with self.assertRaises(deck.DeckError):
            deck.check_claims({"text": "x"})

    def test_audience_changes_wording_never_facts(self):
        base = deck.sealed_values(self.deck)
        headings = set()
        for aud in deck.AUDIENCES:
            d = deck.build(self.signed, trust_path=self.trust, claims=self.claims, audience=aud)
            self.assertEqual(deck.sealed_values(d), base, aud)
            h = deck.to_html(d)
            got = sorted((sid, text) for sl in _parse(h) for sid, text in sl["sealed"])
            want = sorted((sid, text) for sl in _parse(self.html) for sid, text in sl["sealed"])
            self.assertEqual(got, want, aud)
            headings.add(tuple(sl["heading"] for sl in d["slides"]))
        self.assertEqual(len(headings), len(deck.AUDIENCES))  # each preset really changes the wording
        with self.assertRaises(deck.DeckError):
            deck.build(self.signed, trust_path=self.trust, audience="regulator")

    def test_every_table_scrolls_in_its_own_box_on_a_phone(self):
        h = self.html
        self.assertIn(".scroll{overflow-x:auto}", h)
        boxes = re.findall(r'<div class="scroll" role="region" tabindex="0" aria-label="[^"]+"><table>', h)
        self.assertEqual(len(boxes), h.count("<table"))
        self.assertGreater(len(boxes), 2)

    def test_html_is_self_contained(self):
        h = self.html
        self.assertNotRegex(h, r"(?i)<script|<link|<img|<iframe|<object|<embed|\bsrc=|@import|url\(")
        self.assertNotIn("http://", h)
        self.assertNotIn("https://", h)
        self.assertIn("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
                      "style-src 'unsafe-inline'\">", h)
        self.assertIn("scroll-snap-type:y", h)
        self.assertIn("scroll-snap-align:start", h)
        self.assertRegex(h, re.compile(r"@media print\{.*?\.slide\{[^}]*break-after:page", re.S))
        for sl in self.deck["slides"][1:]:
            self.assertIn(f'href="#s-{sl["id"]}"', h)  # next / previous anchors

    def test_escaping_of_claims_and_title(self):
        claims = [{"text": EVIL + ' "quoted" & more', "by": "<b>x</b>", "date": "</q><script>"}]
        d = deck.build(self.signed, trust_path=self.trust, claims=claims, title=EVIL_TITLE)
        h = deck.to_html(d)
        self.assertNotIn("<script", h)
        self.assertNotIn("<b>x</b>", h)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", h)
        self.assertIn("&lt;script&gt;alert(document.cookie)&lt;/script&gt;", h)
        with self.assertRaises(deck.DeckError):  # the old hostile title holds a digit, so it is refused outright
            deck.build(self.signed, trust_path=self.trust, title=EVIL)
        self.assertIn("&quot;quoted&quot; &amp; more", h)
        md = deck.to_markdown(d)
        self.assertNotIn("<script", md)

    def test_escaping_of_scan_values(self):
        d = self._copy("hostile-keys")
        keys = os.path.join(self.tmp, "keys2")
        kel.keygen(keys, "tallyward")
        ex = os.path.join(self.tmp, "ex-hostile")
        shutil.copytree(os.path.dirname(self.exports[0]), ex)
        p = os.path.join(ex, "entra.export.json")
        with open(p, encoding="utf-8") as fh:
            doc = json.load(fh)
        for a in doc.get("agents", []):
            a["displayName"] = EVIL
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        shutil.rmtree(d)
        scan.run([ex], d, key_dir=keys)
        with open(os.path.join(d, "aibom.json"), encoding="utf-8") as fh:
            self.assertIn(EVIL, [a.get("name") for a in json.load(fh)["assets"]])
        h = deck.to_html(deck.build(d, trust_path=os.path.join(keys, kel.PUBLIC_FILE)))
        self.assertNotIn("<script", h)

    def test_tampered_source_file_stops_the_build(self):
        d = self._copy("tamper-aibom")
        p = os.path.join(d, "aibom.json")
        with open(p, encoding="utf-8") as fh:
            bom = json.load(fh)
        bom["assets"] = bom["assets"][:-1]
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(bom, fh)
        with self.assertRaises(deck.DeckError) as cm:
            deck.build(d, trust_path=self.trust)
        self.assertIn("aibom.json no longer matches the signed bundle", str(cm.exception))
        out = os.path.join(self.tmp, "tamper-out", "d.html")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["deck", d, "--html", out, "--trust", self.trust]), 2)
        self.assertFalse(os.path.exists(out))  # nothing written, never silently sealed

    def test_tampered_graph_and_evidence_stop_the_build(self):
        d = self._copy("tamper-graph")
        with open(os.path.join(d, "graph.json"), "ab") as fh:
            fh.write(b" ")
        with self.assertRaisesRegex(deck.DeckError, "graph.json no longer matches"):
            deck.build(d, trust_path=self.trust)
        d = self._copy("tamper-evidence")
        ev = os.path.join(d, "evidence")
        victim = os.path.join(ev, sorted(os.listdir(ev))[0])
        with open(victim, "r+b") as fh:
            b = bytearray(fh.read())
            b[10] ^= 1
            fh.seek(0)
            fh.write(b)
        with self.assertRaisesRegex(deck.DeckError, "does not verify"):
            deck.build(d, trust_path=self.trust)

    def test_missing_evidence_file_stops_the_build(self):
        d = self._copy("missing-evidence")
        ev = os.path.join(d, "evidence")
        os.remove(os.path.join(ev, sorted(os.listdir(ev))[0]))
        with self.assertRaisesRegex(deck.DeckError, "not supplied"):
            deck.build(d, trust_path=self.trust)

    def test_default_trust_and_output_path(self):
        d = self._copy("default-trust")
        shutil.copy(self.trust, os.path.join(d, kel.PUBLIC_FILE))
        self.assertEqual(deck.sealed_values(deck.build(d)), deck.sealed_values(self.deck))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["deck", d]), 0)
        self.assertTrue(os.path.isfile(os.path.join(d, "proof-deck.html")))

    def test_tampered_bundle_or_wrong_keys_stop_the_build(self):
        d = self._copy("tamper-bundle")
        p = os.path.join(d, self.deck["bundle"]["file"])
        with open(p, "rb") as fh:
            doc = json.loads(fh.read())
        doc["statement"]["records"][1]["summary"] = "tampered"
        with open(p, "wb") as fh:
            fh.write(kel.dumps(doc))
        with self.assertRaisesRegex(deck.DeckError, "does not verify"):
            deck.build(d, trust_path=self.trust)
        other = os.path.join(self.tmp, "other-keys")
        kel.keygen(other, "tallyward")
        with self.assertRaisesRegex(deck.DeckError, "does not verify"):
            deck.build(self.signed, trust_path=os.path.join(other, kel.PUBLIC_FILE))

    def test_controls_json_must_match_the_signed_records(self):
        d = self._copy("tamper-controls")
        p = os.path.join(d, "controls.json")
        with open(p, encoding="utf-8") as fh:
            ctl = json.load(fh)
        for r in ctl["results"]:
            if r["result"] == "fail":
                r["result"], r["severity"] = "pass", "none"
                break
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(ctl, fh)
        with self.assertRaisesRegex(deck.DeckError, "controls.json disagrees with the signed bundle"):
            deck.build(d, trust_path=self.trust)

    def test_unsigned_scan_and_missing_keys_are_clear_errors(self):
        unsigned = os.path.join(self.tmp, "unsigned")
        scan.run(self.exports, unsigned)
        with self.assertRaisesRegex(deck.DeckError, "not signed"):
            deck.build(unsigned, trust_path=self.trust)
        with self.assertRaisesRegex(deck.DeckError, "--trust"):
            deck.build(self.signed)  # no kel-public-keys.json in the scan folder and none given
        with self.assertRaisesRegex(deck.DeckError, "tallyward scan"):
            deck.build(os.path.join(self.tmp, "nope"), trust_path=self.trust)

    def test_expired_bundle_fails_unless_checked_as_of_a_time(self):
        later = "2031-01-01T00:00:00Z"
        with self.assertRaisesRegex(deck.DeckError, "expired"):
            deck.build(self.signed, trust_path=self.trust, at=later)

    def test_markdown_twin(self):
        md = deck.to_markdown(self.deck)
        for s in self.deck["seals"]:
            self.assertIn(f"| {s['id']} |", md)
        for s in self.deck["sources"]:
            self.assertIn(s["sha256"], md)
        self.assertIn(self.deck["data"]["verify"]["command"], md)
        self.assertEqual(md.count("\n---\n"), len(self.deck["slides"]))
        self.assertIn("not an audit opinion", md)

    def test_honesty_labels(self):
        md = deck.to_markdown(self.deck)
        for text in (self.html, md):
            self.assertIn("not an audit opinion", text)
            self.assertIn("indicative", text)
            self.assertNotRegex(text.lower(), r"auditor[- ]accepted|certified|compliant with")
        cmd = self.deck["data"]["verify"]["command"]
        self.assertTrue(cmd.startswith(f"python -m tallyward.kel.core {self.deck['bundle']['file']} --trust "))
        self.assertIn("--require-evidence", cmd)
        self.assertIn(self.deck["bundle"]["sha256"], self.html.split('id="s-verify"')[1])

    def test_cli_writes_both_files(self):
        out = os.path.join(self.tmp, "cli")
        cpath = os.path.join(self.tmp, "claims.json")
        with open(cpath, "w", encoding="utf-8") as fh:
            json.dump(self.claims, fh)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["deck", self.signed, "--html", os.path.join(out, "d.html"), "--md",
                           os.path.join(out, "d.md"), "--trust", self.trust, "--claims", cpath, "--audience", "bank",
                           "--title", "Proof deck for Example Bank"])
        self.assertEqual(rc, 0)
        self.assertIn("sealed facts", buf.getvalue())
        with open(os.path.join(out, "d.html"), encoding="utf-8") as fh:
            h = fh.read()
        self.assertIn("Proof deck for Example Bank", h)
        self.assertIn("claim, not proved", h)
        self.assertTrue(os.path.getsize(os.path.join(out, "d.md")) > 1000)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["deck", os.path.join(self.tmp, "missing"), "--trust", self.trust]), 2)
            self.assertEqual(cli.main(["deck", self.signed, "--trust", self.trust, "--claims",
                                       os.path.join(self.tmp, "no-claims.json")]), 2)

    # ------------------------------------------------------------------ review fixes
    def _check_recount(self, scan_dir, d):
        """Every sealed value, recomputed from the parsed source file at its `where` path, not from the deck."""
        bsha = _sha(os.path.join(scan_dir, *d["bundle"]["file"].split("/")))
        self.assertTrue(d["seals"])
        for s in d["seals"]:
            path = os.path.join(scan_dir, *s["source"].split("/"))
            with open(path, "rb") as fh:
                raw = fh.read()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), s["sha256"], s["id"])
            self.assertEqual(s["bundle_sha256"], bsha, s["id"])
            doc = json.loads(raw)
            w = s["where"]
            if w == "(file path)":
                self.assertEqual(s["value"], s["source"], s["id"])
            elif w == "(file SHA-256)":
                self.assertEqual(s["value"], hashlib.sha256(raw).hexdigest(), s["id"])
            elif w == "(statement digest)":
                self.assertEqual(s["value"], kel.statement_digest(doc["statement"]), s["id"])
            else:
                got = _recount(doc, w)
                if isinstance(got, int):
                    self.assertEqual(s["value"], str(got), f"{s['id']} {w}")
                else:
                    self.assertTrue(got, f"{s['id']}: nothing at {w}")
                    for g in got:
                        self.assertEqual(s["value"], str(g), f"{s['id']} {w}")

    def test_every_sealed_value_recounts_from_its_source_file(self):
        self._check_recount(self.signed, self.deck)
        # the counts a reviewer recounts first, against the fake org's known answers
        bom = _load(os.path.join(self.signed, "aibom.json"))
        self.assertEqual(_recount(bom, "assets[] (count)"), fakeorg.EXPECTED_ASSETS)
        # ghost rows come from graph.json (where ghost-ness is decided); owner status from aibom.json
        for name, gid, plat, status in self.deck["data"]["owners"]["ghost_rows"]:
            self.assertEqual({name["source"], gid["source"], plat["source"]}, {"graph.json"})
            self.assertEqual(status["source"], "aibom.json")
        # severity buckets add up to the total
        f = self.deck["data"]["findings"]
        self.assertEqual(sum(int(s["value"]) for _, s in f["by_severity"]), int(f["total"]["value"]))

    def test_hostile_bundle_file_name_is_refused(self):
        d = self._copy("hostile-name")
        name = "zz$(touch PWNED)`id`.kel.json"
        os.rename(os.path.join(d, self.deck["bundle"]["file"]), os.path.join(d, "bundles", name))
        os.remove(os.path.join(d, "evidence-chain.json"))
        with self.assertRaisesRegex(deck.DeckError, r"kel-<32 hex digits>\.kel\.json"):
            deck.build(d, trust_path=self.trust)
        out = os.path.join(self.tmp, "hostile-name-out", "d.html")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["deck", d, "--html", out, "--trust", self.trust]), 2)
        self.assertFalse(os.path.exists(out))
        self.assertFalse(os.path.exists("PWNED"))
        # a hostile file beside the real bundle, with no chain to say which is latest: refused, never guessed
        d = self._copy("hostile-beside")
        shutil.copy(os.path.join(d, self.deck["bundle"]["file"]), os.path.join(d, "bundles", name))
        os.remove(os.path.join(d, "evidence-chain.json"))
        with self.assertRaisesRegex(deck.DeckError, "refusing to guess"):
            deck.build(d, trust_path=self.trust)

    def _set_chain_id(self, d, bid):
        p = os.path.join(d, "evidence-chain.json")
        chain = _load(p)
        chain[-1]["bundle_id"] = bid
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(chain, fh)

    def test_chain_bundle_id_must_be_a_bundle_id_and_match_the_file(self):
        for bid in ("../../aibom", "../" + self.deck["bundle"]["bundle_id"], "kel-x; rm -rf ~", 5, None):
            d = self._copy("chain-bad")
            self._set_chain_id(d, bid)
            with self.assertRaisesRegex(deck.DeckError, "not a KEL bundle id"):
                deck.build(d, trust_path=self.trust)
            shutil.rmtree(d)
        # a valid-looking name whose content is another bundle: the file name must be the bundle's own id
        d = self._copy("chain-other-name")
        other = "kel-" + "0" * 32
        shutil.copy(os.path.join(d, self.deck["bundle"]["file"]), os.path.join(d, "bundles", other + ".kel.json"))
        self._set_chain_id(d, other)
        with self.assertRaisesRegex(deck.DeckError, "must be the bundle's own id"):
            deck.build(d, trust_path=self.trust)
        # the chain's recorded digest must be this bundle's
        d = self._copy("chain-digest")
        p = os.path.join(d, "evidence-chain.json")
        chain = _load(p)
        chain[-1]["digest"] = "0" * 64
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(chain, fh)
        with self.assertRaisesRegex(deck.DeckError, "another statement digest"):
            deck.build(d, trust_path=self.trust)

    @unittest.skipUnless(hasattr(os, "symlink"), "no symlinks")
    def test_bundle_outside_bundles_dir_is_refused(self):
        d = self._copy("symlink-out")
        b = os.path.join(d, self.deck["bundle"]["file"])
        outside = os.path.join(self.tmp, "outside.kel.json")
        shutil.move(b, outside)
        try:
            os.symlink(outside, b)
        except OSError:
            self.skipTest("cannot create symlinks here")
        with self.assertRaisesRegex(deck.DeckError, "outside"):
            deck.build(d, trust_path=self.trust)

    def test_verify_command_quotes_paths_and_uses_a_trust_placeholder(self):
        cmd = self.deck["data"]["verify"]["command"]
        self.assertIn(f"--trust {deck.TRUST_PLACEHOLDER} ", cmd)
        self.assertNotIn("--trust kel-public-keys.json", cmd)
        self.assertNotIn("kel-public-keys.json", cmd)
        self.assertEqual(shlex.split(cmd.replace(deck.TRUST_PLACEHOLDER, "K")),
                         ["python", "-m", "tallyward.kel.core", self.deck["bundle"]["file"], "--trust", "K",
                          "--evidence", "evidence/", "--require-evidence"])
        hostile = deck.verify_command("bundles/a b;$(touch x)`id`.kel.json", "2026-12-10T20:00:00Z")
        self.assertEqual(shlex.split(hostile.replace(deck.TRUST_PLACEHOLDER, "K"))[3],
                         "bundles/a b;$(touch x)`id`.kel.json")
        self.assertIn("'bundles/a b;$(touch x)`id`.kel.json'", hostile)

    def test_verify_slide_names_the_signer_keys_and_producer(self):
        with open(self.trust, "rb") as fh:
            keys = json.loads(fh.read())
        verify = self.html.split('id="s-verify"')[1]
        sealed = {text for sl in _parse(self.html) if sl["id"] == "s-verify" for _, text in sl["sealed"]}
        for k in keys["keys"]:
            self.assertIn(k["kid"], sealed)
        self.assertIn(keys["producer"], sealed)
        md = deck.to_markdown(self.deck).split("## Verify it yourself")[1]
        for k in keys["keys"]:
            self.assertIn(k["kid"], md)
        # keys from outside the scan folder: no warning
        self.assertFalse(self.deck["bundle"]["trust_in_scan_folder"])
        self.assertNotIn(deck.SELF_TRUST_WARNING.split(".")[0], verify)

    def test_keys_inside_the_scan_folder_are_marked_as_not_independent_proof(self):
        d = self._copy("self-trust")
        shutil.copy(self.trust, os.path.join(d, kel.PUBLIC_FILE))
        first = deck.SELF_TRUST_WARNING.split(".")[0]
        for kw in ({}, {"trust_path": os.path.join(d, kel.PUBLIC_FILE)}):
            dk = deck.build(d, **kw)
            self.assertTrue(dk["bundle"]["trust_in_scan_folder"])
            h = deck.to_html(dk)
            for sid in ("cover", "verify"):
                sec = re.search(rf'<section class="slide" id="s-{sid}".*?</section>', h, re.S).group(0)
                self.assertIn(f'<p class="warn">{first}', sec)
            md = deck.to_markdown(dk)
            self.assertEqual(md.count(first), 2)
            self.assertIn("not independent proof", deck.trust_note(dk))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cli.main(["deck", d, "--html", os.path.join(self.tmp, "self-trust.html")]), 0)
        self.assertIn("verified only against keys shipped in the scan folder", buf.getvalue())
        self.assertIn("not independent proof", buf.getvalue())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cli.main(["deck", d, "--html", os.path.join(self.tmp, "ext-trust.html"), "--trust",
                                       self.trust]), 0)
        self.assertNotIn("not independent proof", buf.getvalue())

    def test_assets_affected_uses_the_signed_true_count_beyond_fifty(self):
        ex = os.path.join(self.tmp, "ex-many")
        shutil.copytree(os.path.dirname(self.exports[0]), ex)
        p = os.path.join(ex, "entra.export.json")
        doc = _load(p)
        for i in range(57):
            doc["agents"].append({"id": f"bulk-{i:03d}", "displayName": f"Bulk agent {i}", "owners": []})
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        d = os.path.join(self.tmp, "many")
        scan.run([ex], d, key_dir=self.keys)
        rec = [r for r in kel.strict_loads(kel.read_bundle(os.path.join(d, deck._locate_bundle(d)[0])))
               ["statement"]["records"] if r["control_id"] == "TW-OWN-01"][0]
        self.assertEqual(len(rec["data"]["failing"]), 50)
        true_count = rec["data"]["failing_count"]
        self.assertGreater(true_count, 50)
        with mock.patch.object(deck, "TOP_FIXES", 20):
            dk = deck.build(d, trust_path=self.trust)
        row = [x for x in dk["data"]["fixes"]["rows"] if x["control"]["value"] == "TW-OWN-01"][0]
        self.assertEqual(row["affected"]["value"], str(true_count))
        self.assertTrue(row["affected"]["where"].endswith(".data.failing_count"))
        self._check_recount(d, dk)
        # controls.json beyond the signed fifty must still agree with the signed count
        p = os.path.join(d, "controls.json")
        ctl = _load(p)
        for r in ctl["results"]:
            if r["control"] == "TW-OWN-01":
                r["failing"].append("extra:agent:not-signed")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(ctl, fh)
        with self.assertRaisesRegex(deck.DeckError, "controls.json disagrees"):
            deck.build(d, trust_path=self.trust)

    def test_signed_failing_count_must_be_known_and_consistent(self):
        fifty = [f"a{i}" for i in range(50)]
        with self.assertRaisesRegex(deck.DeckError, "true number is unknown"):
            deck._signed_failing("X", {"data": {"failing": fifty}})
        for fc in (3, True, "60", 49):
            with self.assertRaises(deck.DeckError):
                deck._signed_failing("X", {"data": {"failing": fifty[:4] if fc == 3 else fifty, "failing_count": fc}})
        self.assertEqual(deck._signed_failing("X", {"data": {"failing": fifty[:2]}})[1], 2)
        self.assertEqual(deck._signed_failing("X", {"data": {"failing": fifty, "failing_count": 80}})[1], 80)

    def test_custom_title_is_ringed_as_the_presenters_and_states_no_figure(self):
        d = deck.build(self.signed, trust_path=self.trust, title="Proof deck for Example Bank")
        h = deck.to_html(d)
        cover = re.search(r"<h1>.*?</h1>", h, re.S).group(0)
        self.assertIn("Proof deck for Example Bank", cover)
        self.assertIn("○", cover)
        self.assertIn(deck.TITLE_RING_WORDS, cover)
        self.assertNotIn('class="sv', cover)
        self.assertEqual(_unsealed_numbers(h), [])
        self.assertEqual(deck.sealed_values(d), deck.sealed_values(self.deck))
        md = deck.to_markdown(d)
        self.assertTrue(md.startswith(f"# Proof deck for Example Bank ○ ({deck.TITLE_RING_WORDS})"))
        for text in (h, md):
            self.assertIn("not an audit opinion", text)
            self.assertNotRegex(text.lower(), r"auditor[- ]accepted|certified|compliant with")
        # the default title shows the organization as a sealed value, not as free text
        default = re.search(r"<h1>.*?</h1>", self.html, re.S).group(0)
        self.assertIn('class="sv"', default)
        self.assertNotIn(deck.TITLE_RING_WORDS, default)
        for bad in ("Top 10 risks", "SOC 2 ready", "SOC ready", "ISO/IEC aligned", "Certified secure",
                    "Fully compliant", "Audited by us", "Guaranteed safe", "Bell\x07", "x" * 200, " "):
            with self.assertRaises(deck.DeckError, msg=bad):
                deck.build(self.signed, trust_path=self.trust, title=bad)
        out = os.path.join(self.tmp, "bad-title", "d.html")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["deck", self.signed, "--html", out, "--trust", self.trust, "--title",
                                       "Certified deck"]), 2)
        self.assertFalse(os.path.exists(out))

    def _assert_md_safe(self, md):
        self.assertNotIn("![x](", md)
        self.assertNotIn("](https", md)
        self.assertNotIn("https://", md)
        self.assertNotIn("<img", md)
        self.assertNotRegex(md, r"(?<!\\)\*b(?<!\\)\*")
        self.assertNotRegex(md, r"(?<!\\)\| pipe")
        self.assertNotIn("\r", md)
        for line in md.splitlines():
            if re.match(r"\| F\d+ \|", line):
                self.assertEqual(len(re.findall(r"(?<!\\)\|", line)), 7, line)

    def test_markdown_escapes_hostile_values_everywhere(self):
        import copy
        d = copy.deepcopy(self.deck)
        for s in d["seals"]:
            s["value"] = MD_EVIL
        d["claims"] = [{"text": MD_EVIL, "by": MD_EVIL, "date": "a\rb"}]
        md = deck.to_markdown(d)
        self._assert_md_safe(md)
        self.assertIn(r"\!\[x\]\(https\://evil/p.png\)", md)
        self.assertIn(r"\`tick\`", md)
        self.assertIn(r"&lt;img src=x\>", md)
        self.assertIn(r"\| pipe \\ back", md)
        d["seals"][0]["value"] = "red \x1b[31m"
        with self.assertRaisesRegex(deck.DeckError, "control character"):
            deck.to_markdown(d)
        # code fences outgrow any backtick run in their content
        self.assertEqual(deck._code("a`b"), "``a`b``")
        self.assertEqual(deck._fence("x ``` y")[0], "````")

    def test_hostile_scan_values_are_escaped_in_the_markdown_twin(self):
        ex = os.path.join(self.tmp, "ex-md-hostile")
        shutil.copytree(os.path.dirname(self.exports[0]), ex)
        p = os.path.join(ex, "entra.export.json")
        doc = _load(p)
        for a in doc.get("agents", []):
            a["displayName"] = MD_EVIL
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        d = os.path.join(self.tmp, "md-hostile")
        scan.run([ex], d, key_dir=self.keys)
        claims = [{"text": MD_EVIL, "by": "x", "date": "y"}]
        dk = deck.build(d, trust_path=self.trust, claims=claims)
        self.assertIn(MD_EVIL, [s["value"] for s in dk["seals"]])
        self._assert_md_safe(deck.to_markdown(dk))
        self.assertNotIn("<img", deck.to_html(dk))
        self._check_recount(d, dk)
        with self.assertRaisesRegex(deck.DeckError, "control character"):
            deck.check_claims([{"text": "a\x00b", "by": "x", "date": "y"}])

    def test_missing_fields_show_as_absent_without_a_seal(self):
        d = self._copy("absent")
        bom = _load(os.path.join(d, "aibom.json"))
        del bom["org"], bom["as_of"]
        graph = _load(os.path.join(d, "graph.json"))
        top = sorted(graph["findings"], key=lambda f: (f["severity"] != "critical", -f["blast_radius"]))[0]
        del top["blast_radius"]
        graph["findings"].append({"agent": "entra:agent:hr-onboarding", "rule": "EXTRA", "title": "Extra note",
                                  "severity": "info", "blast_radius": 1})
        _resign(d, self.keys, {"aibom.json": bom, "graph.json": graph})
        dk = deck.build(d, trust_path=self.trust)
        labels = {s["label"] for s in dk["seals"]}
        self.assertNotIn("Organization", labels)
        self.assertNotIn("Data as of", labels)
        self.assertTrue(dk["data"]["cover"]["org"]["absent"])
        self.assertEqual(dk["title"], "Proof deck")
        self.assertNotIn("unknown organization", deck.to_html(dk))
        self.assertNotIn(">None<", deck.to_html(dk))
        self.assertTrue(any(row[3].get("absent") for row in dk["data"]["risks"]["rows"]))
        f = dk["data"]["findings"]
        self.assertIn("other or no severity", [k for k, _ in f["by_severity"]])
        self.assertEqual(sum(int(s["value"]) for _, s in f["by_severity"]), int(f["total"]["value"]))
        h = deck.to_html(dk)
        self.assertIn('<span class="absent">absent</span>', h)
        self.assertEqual(_unsealed_numbers(h), [])
        self.assertIn("_absent_", deck.to_markdown(dk))
        self._check_recount(d, dk)

    def test_every_record_must_reference_both_sealed_files(self):
        d = self._copy("partial-refs")

        def drop(st):
            st["records"][1]["evidence"] = [e for e in st["records"][1]["evidence"] if e["name"] != "graph.json"]
        _resign(d, self.keys, mutate=drop)
        with self.assertRaisesRegex(deck.DeckError, "does not reference graph.json"):
            deck.build(d, trust_path=self.trust)

    def test_malformed_input_is_a_deck_error_never_a_crash(self):
        bfile = self.deck["bundle"]["file"]
        cases = [(bfile, b'{"kel":"x"}'), (bfile, b"not json"), ("controls.json", b"[]"),
                 ("controls.json", b'{"results": [{"x": 1}]}'), ("controls.json", b'{"results": "x"}'),
                 ("evidence-chain.json", b'{"links": [{"bundle_id": 5}]}'), ("evidence-chain.json", b"{"),
                 ("evidence-chain.json", b'"x"')]
        for name, data in cases:
            d = self._copy("malformed")
            with open(os.path.join(d, name), "wb") as fh:
                fh.write(data)
            with self.assertRaises(deck.DeckError, msg=f"{name}: {data!r}"):
                deck.build(d, trust_path=self.trust)
            shutil.rmtree(d)
        for name, doc in (("aibom.json", {"assets": "x"}), ("aibom.json", {"assets": [{"kind": "agent"}]}),
                          ("aibom.json", []), ("graph.json", {"findings": [1]}),
                          ("graph.json", {"ghost_agent_candidates": {"a": 1}}),
                          ("graph.json", {"findings": [{"blast_radius": "big"}]}),
                          ("aibom.json", b'{"org": "a", "assets": [], "org": "b"}')):
            d = self._copy("malformed")
            _resign(d, self.keys, {name: doc})
            with self.assertRaises(deck.DeckError, msg=f"{name}: {doc!r}"):
                deck.build(d, trust_path=self.trust)
            shutil.rmtree(d)
        for exc in (KeyError("assets"), TypeError("x"), ValueError("x"), AttributeError("x"), IndexError("x")):
            with mock.patch.object(deck, "_check_bom", side_effect=exc):
                with self.assertRaisesRegex(deck.DeckError, "malformed input"):
                    deck.build(self.signed, trust_path=self.trust)
        d = self._copy("malformed-cli")
        with open(os.path.join(d, bfile), "wb") as fh:
            fh.write(b'{"kel":"x"}')
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["deck", d, "--trust", self.trust]), 2)
        self.assertFalse(os.path.exists(os.path.join(d, "proof-deck.html")))

    def test_a_failure_while_rendering_or_writing_writes_nothing(self):
        out = os.path.join(self.tmp, "atomic")
        html_p, md_p = os.path.join(out, "d.html"), os.path.join(out, "d.md")
        with mock.patch.object(deck, "to_markdown", side_effect=deck.DeckError("boom")):
            with self.assertRaises(deck.DeckError):
                deck.write(self.signed, html_p, md_p, trust_path=self.trust)
        self.assertFalse(os.path.exists(out))
        os.makedirs(out)
        with open(html_p, "w", encoding="utf-8") as fh:
            fh.write("old")
        real_chmod = os.chmod
        calls = []

        def flaky(path, mode):
            calls.append(path)
            if len(calls) == 2:
                raise OSError("disk full")
            real_chmod(path, mode)
        with mock.patch.object(deck.os, "chmod", side_effect=flaky):
            with self.assertRaises(OSError):
                deck.write(self.signed, html_p, md_p, trust_path=self.trust)
        self.assertEqual(sorted(os.listdir(out)), ["d.html"])  # no temp files left, md not written
        with open(html_p, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "old")
        deck.write(self.signed, html_p, md_p, trust_path=self.trust)
        self.assertEqual(sorted(os.listdir(out)), ["d.html", "d.md"])
        with open(html_p, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), deck.to_html(deck.build(self.signed, trust_path=self.trust)))

    def test_wording_says_the_deck_file_is_not_signed(self):
        md = deck.to_markdown(self.deck)
        for text in (self.html, md):
            self.assertIn("The deck file itself is not signed", text)
            self.assertIn("it is proof only once they do", text)
            self.assertIn("not an audit opinion", text)
        cover = re.search(r'<section class="slide" id="s-cover".*?</section>', self.html, re.S).group(0)
        self.assertIn("This deck file is not signed", cover)
        bank = deck.build(self.signed, trust_path=self.trust, audience="bank")
        heads = [sl["heading"] for sl in bank["slides"]]
        self.assertIn("Control check results", heads)
        self.assertIn("Statements by management", heads)
        self.assertNotIn("Control test results", heads)
        self.assertNotIn("Management assertions", heads)
        for sl in self.deck["slides"]:  # rule thresholds are spelled out as wording, never as digits
            text = sl["lead"] + sl["heading"]
            for w in WORDS:
                text = text.replace(w, "")
            self.assertNotRegex(text, r"\d")
        for x in self.deck["data"]["fixes"]["rows"]:  # Tallyward guidance states rule thresholds in words
            self.assertNotRegex(x["action"], r"\d")
        with mock.patch.object(deck, "TOP_FIXES", 20):
            rows = deck.build(self.signed, trust_path=self.trust)["data"]["fixes"]["rows"]
        priv = [x["action"] for x in rows if x["control"]["value"] == "TW-PRIV-01"]
        self.assertEqual(len(priv), 1)
        self.assertIn("ninety days or more", priv[0])


@unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
class SampleDeckTest(unittest.TestCase):
    """examples/proof-deck/ is built from the readiness sample scan and stays consistent with it."""

    def test_sample_matches_its_scan(self):
        with open(os.path.join(SAMPLE, "claims.json"), encoding="utf-8") as fh:
            claims = json.load(fh)
        d = deck.build(SAMPLE_SCAN, trust_path=os.path.join(SAMPLE_SCAN, kel.PUBLIC_FILE), at=SAMPLE_AT,
                       claims=claims)
        with open(os.path.join(SAMPLE, "proof-deck.html"), encoding="utf-8") as fh:
            h = fh.read()
        with open(os.path.join(SAMPLE, "proof-deck.md"), encoding="utf-8") as fh:
            md = fh.read()
        got = sorted((sid, text) for sl in _parse(h) for sid, text in sl["sealed"])
        seals = {s["id"]: s["value"] for s in d["seals"]}
        self.assertTrue(got)
        for sid, text in got:
            self.assertEqual(seals[sid], text, sid)
        self.assertIn(d["bundle"]["sha256"], h)
        self.assertIn(d["bundle"]["sha256"], md)
        self.assertEqual(h.count("claim, not proved</span>"), len(claims))

    def test_sample_is_byte_for_byte_a_fresh_build(self):
        """The README's build command reproduces both sample files exactly (rebuild them if this fails)."""
        with open(os.path.join(SAMPLE, "claims.json"), encoding="utf-8") as fh:
            claims = json.load(fh)
        d = deck.build(SAMPLE_SCAN, trust_path=os.path.join(SAMPLE_SCAN, kel.PUBLIC_FILE), at=SAMPLE_AT,
                       claims=claims)
        for name, text in (("proof-deck.html", deck.to_html(d)), ("proof-deck.md", deck.to_markdown(d))):
            with open(os.path.join(SAMPLE, name), "rb") as fh:
                self.assertEqual(fh.read(), text.encode("utf-8"), name)
        with open(os.path.join(SAMPLE, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        self.assertIn(f"--at {SAMPLE_AT}", readme)
        self.assertIn("--claims examples/proof-deck/claims.json", readme)
        self.assertTrue(d["bundle"]["trust_in_scan_folder"])  # the sample says so on its cover and last slide
        DeckTest._check_recount(self, SAMPLE_SCAN, d)


if __name__ == "__main__":
    unittest.main()
