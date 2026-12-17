# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Read a customer's security questionnaire and say which questions the scan's evidence can answer.

Reads .csv, .tsv, .txt, .md, .xlsx and .docx with the standard library, and .pdf when `pypdf` is
installed. Each question is matched to controls by plain keyword rules, so the result is a first
sort for a person to read, never an answer to send unread. A question no rule matches is listed as
needing a written answer: that list is the honest part of the output.
"""
from __future__ import annotations

import base64
import csv
import json
import os
import re
import urllib.parse
import zipfile
import zlib
from xml.parsers import expat

FORMAT = "tallyward-questionnaire-sort"
MAX_BYTES = 32 * 1024 * 1024        # one file as given
MAX_UNPACKED = 64 * 1024 * 1024     # everything one file unpacks to
MAX_PIECES = 300_000                # cells, paragraphs or lines kept from one file
MAX_QUESTIONS = 5000
TEXT = (".txt", ".md", ".drawio", ".xml", ".mmd", ".puml", ".svg", ".html", ".htm", ".json", ".yaml", ".yml", ".tf", ".toml", ".ini", ".env")
KINDS = ".xlsx, .docx, .pptx, .vsdx, .pdf, .csv, .tsv, " + ", ".join(TEXT)

# control -> words that mean a question is about what that control checks
TOPICS = {
    "TW-INV-01": r"inventor|catalog|register of|list of (all |your |the )?(ai|models?|agents?|systems?)|which (ai|models?|agents?)",
    "TW-OWN-01": r"\bowners?\b|ownership|accountab|responsible (person|party|individual|team)",
    "TW-PRIV-01": r"least privilege|unused (access|permission|grant)|access reviews?|permission reviews?|entitlement|recertif",
    "TW-TOXIC-01": r"orphan|unmanaged|shadow ai|unsanctioned|ghost",
    "TW-SUPPLY-01": r"supply chain|third[- ]party (component|plugin|tool|software|package)|\bmcp\b|plugins?\b|provenance|pinned|open[- ]source",
    "TW-EXEC-01": r"human (oversight|approval|review|in the loop|intervention)|code execution|execute code|approval (step|workflow)",
    "TW-A2A-01": r"agent[- ]to[- ]agent|inter[- ]agent|multi[- ]agent|delegat",
    "TW-MEM-01": r"\bmemory\b|poison|persist(ent|ed) (context|state)",
    "TW-CRED-01": r"credential|secrets?\b|api keys?|shared account|service account|key rotation",
    "TW-DATA-01": r"sensitive data|\bpii\b|\bphi\b|personal data|data (leak|exfiltrat|loss|egress)|external (tool|api|service)s?|leaves? (your|the) (organi[sz]ation|environment)",
    "TW-LOG-01": r"\blogs?\b|logging|audit trail|monitor|record of (activity|actions)|traceab",
}
_TOPIC = {k: re.compile(v, re.I) for k, v in TOPICS.items()}
_ASK = re.compile(r"^(do|does|did|is|are|was|were|has|have|can|could|will|would|should|how|what|which|who|when|where|why|"
                  r"describe|explain|list|provide|please|identify|confirm|detail|specify|outline|state|attach|indicate)\b", re.I)
class QuestionnaireError(ValueError):
    pass


class _Out(list):
    def add(self, text: str) -> None:
        if len(self) >= MAX_PIECES:
            raise QuestionnaireError(f"more than {MAX_PIECES} cells or lines; split the file")
        self.append(text)


def _units(data: bytes, name: str, unit: str, leaves: set, keep) -> None:
    """Call keep(attrs, text) for every <unit>, with the text inside its <leaves>, by local name.

    No tree is built, and a document type declaration anywhere, in any encoding, stops the read:
    that is the only way an XML file can define entities, so none can expand."""
    st = {"attrs": None, "buf": None, "in": 0}

    def no(*_):
        raise QuestionnaireError(f"{name}: document type declarations are not accepted")

    def start(n, a):
        n = n.rsplit("}", 1)[-1]
        if n == unit:
            st["attrs"], st["buf"], st["in"] = a, [], 0
        if n in leaves and st["buf"] is not None:
            st["in"] += 1

    def end(n):
        n = n.rsplit("}", 1)[-1]
        if n in leaves and st["in"]:
            st["in"] -= 1
        if n == unit and st["buf"] is not None:
            keep(st["attrs"], "".join(st["buf"]))
            st["buf"] = None

    def chars(t):
        if st["in"]:
            st["buf"].append(t)

    p = expat.ParserCreate(namespace_separator="}")
    p.buffer_text = True
    p.StartDoctypeDeclHandler = p.EntityDeclHandler = no
    p.StartElementHandler, p.EndElementHandler, p.CharacterDataHandler = start, end, chars
    try:
        p.Parse(data, True)
    except expat.ExpatError:
        raise QuestionnaireError(f"{name}: not well-formed XML") from None


class _Zip:
    """A zip read under one budget for everything it unpacks to."""
    def __init__(self, path: str):
        self.z, self.left = zipfile.ZipFile(path), MAX_UNPACKED

    def names(self, pattern: str) -> list[str]:
        return sorted(n for n in self.z.namelist() if re.fullmatch(pattern, n))

    def read(self, name: str) -> bytes:
        self.left -= self.z.getinfo(name).file_size
        if self.left < 0:
            raise QuestionnaireError(f"unpacks to more than {MAX_UNPACKED} bytes")
        return self.z.read(name)


def _office(path: str, pattern: str, unit: str, leaves: set) -> list[str]:
    z, out = _Zip(path), _Out()
    with z.z:
        names = z.names(pattern)
        if not names:
            raise QuestionnaireError("not the kind of file its name says: the parts that hold its text are absent")
        for n in names:
            _units(z.read(n), n, unit, leaves, lambda _a, t: out.add(t))
    return out


def _xlsx(path: str) -> list[str]:
    z, shared, out = _Zip(path), _Out(), _Out()

    def cell(a, t):
        kind = a.get("t")
        if kind == "s" and t.isascii() and t.isdigit() and len(t) < 10 and int(t) < len(shared):
            out.add(shared[int(t)])
        elif kind in ("inlineStr", "str"):
            out.add(t)
    with z.z:
        for n in z.names(r"xl/sharedStrings\.xml"):
            _units(z.read(n), n, "si", {"t"}, lambda _a, t: shared.add(t))
        sheets = z.names(r"xl/worksheets/[^/]+\.xml")
        if not sheets:
            raise QuestionnaireError("not a spreadsheet: it holds no worksheets")
        for n in sheets:
            _units(z.read(n), n, "c", {"v", "t"}, cell)
    return out


def _pdf(path: str) -> list[str]:
    try:
        from pypdf import PdfReader
    except ImportError:
        raise QuestionnaireError(f"{path}: reading PDF needs `pip install pypdf`; or save it as text, Word or a spreadsheet") from None
    out = _Out()
    for page in PdfReader(path).pages:
        for line in (page.extract_text() or "").splitlines():
            out.add(line)
    return out


def _drawio(text: str) -> str:
    """draw.io stores a page deflated and base64-coded unless told not to; open those so their labels can be read."""
    out = [text]
    for m in re.finditer(r"<diagram\b[^>]*>([A-Za-z0-9+/=\s]{16,})</diagram>", text):
        d = zlib.decompressobj(-15)
        raw = d.decompress(base64.b64decode(m.group(1)), MAX_UNPACKED)
        if d.unconsumed_tail:
            raise QuestionnaireError(f"a diagram page unpacks to more than {MAX_UNPACKED} bytes")
        out.append(urllib.parse.unquote(raw.decode("utf-8", "replace")))
    return "\n".join(out)


def read(path: str) -> list[str]:
    """Every piece of text in the file, in order. Any file that cannot be read safely raises QuestionnaireError, nothing else."""
    if os.path.getsize(path) > MAX_BYTES:
        raise QuestionnaireError(f"{path}: larger than {MAX_BYTES} bytes")
    ext = os.path.splitext(path)[1].lower()
    try:
        if ext == ".xlsx":
            return _xlsx(path)
        if ext == ".docx":
            return _office(path, r"word/(document|footnotes|endnotes|header\d*|footer\d*)\.xml", "p", {"t"})
        if ext == ".pptx":
            return _office(path, r"ppt/(slides|notesSlides)/[^/]+\.xml", "p", {"t"})
        if ext == ".vsdx":
            return _office(path, r"visio/pages/[^/]+\.xml", "Text", {"Text"})
        if ext == ".pdf":
            return _pdf(path)
        if ext in (".csv", ".tsv"):
            out = _Out()
            with open(path, encoding="utf-8-sig", newline="") as fh:
                for row in csv.reader(fh, delimiter="\t" if ext == ".tsv" else ","):
                    for c in row:
                        out.add(c)
            return out
        if ext in TEXT:
            with open(path, encoding="utf-8-sig") as fh:
                text = fh.read()
            out = _Out()
            for line in (_drawio(text) if ext in (".drawio", ".xml") else text).splitlines():
                out.add(line)
            return out
    except QuestionnaireError as exc:
        raise QuestionnaireError(str(exc) if str(exc).startswith(path) else f"{path}: {exc}") from None
    except (Exception, MemoryError) as exc:     # damaged, encrypted or odd files raise many types; none may reach the caller raw
        raise QuestionnaireError(f"{path}: could not read this file ({type(exc).__name__})") from None
    raise QuestionnaireError(f"{path}: unknown file type {ext or '(none)'}; give one of {KINDS}")


_AI = re.compile(r"\b(ai|a\.i\.|artificial intelligence|ml|machine learning|llms?|models?|agents?|agentic|gen ?ai|generative|"
                 r"copilots?|chatbots?|bots?|assistants?|automat\w*|prompts?|mcp)\b", re.I)
_YN = re.compile(r"\((y(es)?\s*/\s*n(o)?|yes or no)\)\s*$", re.I)


def _question(t) -> str | None:
    q = " ".join(str(t).split())
    q = re.sub(r"^(\(?[0-9A-Za-z]{1,4}[.)]|[0-9]+(\.[0-9]+)*|Q\d+[:.)]?|[A-Z]{1,5}[-.]?\d+(\.\d+)*[:.)]?|[-*\u2022])\s+", "", q)   # "3.2 ", "a) ", "Q1: ", "CC6.1 "
    return q if 15 <= len(q) <= 600 and (q.endswith("?") or _ASK.match(q) or _YN.search(q)) else None


def questions(texts: list[str], skipped: list | None = None) -> list[str]:
    """The lines that ask something, once each. Lines of sentence length that do not are put in `skipped`, never dropped unseen."""
    seen, out = set(), []
    for t in texts:
        q = _question(t)
        if q is None:
            if skipped is not None and len(" ".join(str(t).split())) >= 25:
                skipped.append(" ".join(str(t).split())[:200])
        elif q.lower() not in seen:
            seen.add(q.lower())
            out.append(q)
    if len(out) > MAX_QUESTIONS:
        raise QuestionnaireError(f"more than {MAX_QUESTIONS} questions found; split the file")
    return out


def sort(path: str, scan_dir: str) -> dict:
    with open(os.path.join(scan_dir, "controls.json"), encoding="utf-8") as fh:
        results = {r["control"]: r for r in json.load(fh).get("results", [])}
    rows, skipped = [], []
    for q in questions(read(path), skipped):
        hits = [c for c, rx in _TOPIC.items() if rx.search(q) and c in results]
        # a scan of AI systems is no evidence for a question about visitor logs: the question must be about AI or automation
        ev = [{"control": c, "result": results[c]["result"], "summary": results[c].get("summary", "")} for c in hits] if _AI.search(q) else []
        # one failing control is a gap, whatever else passes
        state = "needs_written_answer" if not ev else "gap" if any(e["result"] != "pass" for e in ev) else "evidence"
        rows.append({"question": q, "state": state, "evidence": ev})
    count = {s: sum(1 for r in rows if r["state"] == s) for s in ("evidence", "gap", "needs_written_answer")}
    return {"format": FORMAT, "format_version": 1, "file": os.path.basename(path), "questions": rows, "count": count,
            "not_read_as_questions": {"count": len(skipped), "first": skipped[:20]},
            "note": "Sorted by keyword rules. A person reads every line before anything is sent to a customer."}


def headline(s: dict) -> str:
    c = s["count"]
    return (f"{len(s['questions'])} questions in {s['file']}: {c['evidence']} the scan has evidence for, "
            f"{c['gap']} where the evidence shows a gap, {c['needs_written_answer']} that need a written answer; "
            f"{s['not_read_as_questions']['count']} other lines were not read as questions")


def _c(v) -> str:
    s = str(v).replace("|", "/").replace("`", "'").replace("#", "").replace("<", "&lt;")
    return " ".join(s.replace("[", "(").replace("]", ")").replace("*", "").split())     # no table cell, code, link or image


def to_markdown(s: dict) -> str:
    label = {"evidence": "Evidence", "gap": "Evidence shows a gap", "needs_written_answer": "Needs a written answer"}
    L = [f"# Questionnaire sort: {_c(s['file'])}", "", headline(s) + ".", "", s["note"], "",
         "| # | Question | Sorted as | Evidence |", "|---|---|---|---|"]
    for i, r in enumerate(s["questions"], 1):
        ev = "; ".join(f"{e['control']} {e['result']}: {_c(e['summary'])}" for e in r["evidence"])
        L.append(f"| {i} | {_c(r['question'])} | {label[r['state']]} | {ev} |")
    if s["not_read_as_questions"]["count"]:
        L += ["", "## Lines not read as questions", "", "Check these by eye: a requirement written as a statement is still a question."] + \
             [f"- {_c(t)}" for t in s["not_read_as_questions"]["first"]]
    return "\n".join(L) + "\n"
