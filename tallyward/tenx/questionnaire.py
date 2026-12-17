# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Read a customer's security questionnaire and say which questions the scan's evidence can answer.

Reads .csv, .tsv, .txt, .md, .xlsx and .docx with the standard library, and .pdf when `pypdf` is
installed. Each question is matched to controls by plain keyword rules, so the result is a first
sort for a person to read, never an answer to send unread. A question no rule matches is listed as
needing a written answer: that list is the honest part of the output.
"""
from __future__ import annotations

import csv
import json
import os
import re
import zipfile
from xml.etree import ElementTree as ET

FORMAT = "tallyward-questionnaire-sort"
MAX_BYTES = 32 * 1024 * 1024
MAX_QUESTIONS = 5000
# shortcut: diagram files are read as plain text, so a compressed .drawio shows nothing; inflate it when one turns up
TEXT = (".txt", ".md", ".drawio", ".xml", ".mmd", ".puml", ".svg", ".html", ".json", ".yaml", ".yml")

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
_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


class QuestionnaireError(ValueError):
    pass


def _xml(z: zipfile.ZipFile, name: str):
    info = z.getinfo(name)
    if info.file_size > MAX_BYTES:
        raise QuestionnaireError(f"{name}: larger than {MAX_BYTES} bytes once unpacked")
    data = z.read(info)
    if b"<!DOCTYPE" in data[:4096] or b"<!ENTITY" in data[:4096]:      # no entity tricks from a file we did not write
        raise QuestionnaireError(f"{name}: document type declarations are not accepted")
    return ET.fromstring(data)


def _xlsx(path: str) -> list[str]:
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
        shared = []
        if "xl/sharedStrings.xml" in names:
            shared = ["".join(t.text or "" for t in si.iter(_NS + "t")) for si in _xml(z, "xl/sharedStrings.xml").iter(_NS + "si")]
        out = []
        for n in sorted(x for x in names if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", x)):
            for c in _xml(z, n).iter(_NS + "c"):
                v = c.find(_NS + "v")
                if c.get("t") == "s" and v is not None and (v.text or "").isdigit() and int(v.text) < len(shared):
                    out.append(shared[int(v.text)])
                elif c.get("t") == "inlineStr":
                    out.append("".join(t.text or "" for t in c.iter(_NS + "t")))
                elif c.get("t") == "str" and v is not None:
                    out.append(v.text or "")
        return out


def _docx(path: str) -> list[str]:
    with zipfile.ZipFile(path) as z:
        return ["".join(t.text or "" for t in p.iter(_W + "t")) for p in _xml(z, "word/document.xml").iter(_W + "p")]


def _pdf(path: str) -> list[str]:
    try:
        from pypdf import PdfReader
    except ImportError:
        raise QuestionnaireError(f"{path}: reading PDF needs `pip install pypdf`; or save the questionnaire as text, "
                                 "Word or a spreadsheet") from None
    try:
        return [line for page in PdfReader(path).pages for line in (page.extract_text() or "").splitlines()]
    except Exception as exc:        # pypdf raises many types on a damaged file
        raise QuestionnaireError(f"{path}: could not read this PDF ({type(exc).__name__})") from None


def read(path: str) -> list[str]:
    """Every piece of text in the file, in order."""
    if os.path.getsize(path) > MAX_BYTES:
        raise QuestionnaireError(f"{path}: larger than {MAX_BYTES} bytes")
    ext = os.path.splitext(path)[1].lower()
    try:
        if ext == ".xlsx":
            return _xlsx(path)
        if ext == ".docx":
            return _docx(path)
        if ext == ".pdf":
            return _pdf(path)
        if ext in (".csv", ".tsv"):
            with open(path, encoding="utf-8-sig", newline="") as fh:
                return [cell for row in csv.reader(fh, delimiter="\t" if ext == ".tsv" else ",") for cell in row]
        if ext in TEXT:
            with open(path, encoding="utf-8-sig") as fh:
                return fh.read().splitlines()
    except (zipfile.BadZipFile, KeyError, ET.ParseError, UnicodeDecodeError, csv.Error) as exc:
        raise QuestionnaireError(f"{path}: could not read this file ({type(exc).__name__})") from None
    raise QuestionnaireError(f"{path}: unknown file type {ext or '(none)'}; give .xlsx, .docx, .pdf, .csv, .tsv, .txt or .md")


def questions(texts: list[str]) -> list[str]:
    seen, out = set(), []
    for t in texts:
        q = " ".join(str(t).split())
        q = re.sub(r"^(\(?[0-9A-Za-z]{1,4}[.)]|[0-9]+(\.[0-9]+)*|[-*•])\s+", "", q)      # "3.2 ", "a) ", "- "
        if 15 <= len(q) <= 600 and (q.endswith("?") or _ASK.match(q)) and q.lower() not in seen:
            seen.add(q.lower())
            out.append(q)
    if len(out) > MAX_QUESTIONS:
        raise QuestionnaireError(f"more than {MAX_QUESTIONS} questions found; split the file")
    return out


def sort(path: str, scan_dir: str) -> dict:
    with open(os.path.join(scan_dir, "controls.json"), encoding="utf-8") as fh:
        results = {r["control"]: r for r in json.load(fh).get("results", [])}
    rows = []
    for q in questions(read(path)):
        hits = [c for c, rx in _TOPIC.items() if rx.search(q) and c in results]
        ev = [{"control": c, "result": results[c]["result"], "summary": results[c].get("summary", "")} for c in hits]
        state = "needs_written_answer" if not ev else "evidence" if any(e["result"] == "pass" for e in ev) else "gap"
        rows.append({"question": q, "state": state, "evidence": ev})
    count = {s: sum(1 for r in rows if r["state"] == s) for s in ("evidence", "gap", "needs_written_answer")}
    return {"format": FORMAT, "format_version": 1, "file": os.path.basename(path), "questions": rows, "count": count,
            "note": "Sorted by keyword rules. A person reads every line before anything is sent to a customer."}


def headline(s: dict) -> str:
    c = s["count"]
    return (f"{len(s['questions'])} questions in {s['file']}: {c['evidence']} the scan has evidence for, "
            f"{c['gap']} where the evidence shows a gap, {c['needs_written_answer']} that need a written answer")


def _c(v) -> str:
    return " ".join(str(v).replace("|", "/").replace("`", "'").replace("#", "").replace("<", "&lt;").split())


def to_markdown(s: dict) -> str:
    label = {"evidence": "Evidence", "gap": "Evidence shows a gap", "needs_written_answer": "Needs a written answer"}
    L = [f"# Questionnaire sort: {_c(s['file'])}", "", headline(s) + ".", "", s["note"], "",
         "| # | Question | Sorted as | Evidence |", "|---|---|---|---|"]
    for i, r in enumerate(s["questions"], 1):
        ev = "; ".join(f"{e['control']} {e['result']}: {_c(e['summary'])}" for e in r["evidence"])
        L.append(f"| {i} | {_c(r['question'])} | {label[r['state']]} | {ev} |")
    return "\n".join(L) + "\n"
