# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""`tallyward answers`: answer cards for the AI-governance part of a security
questionnaire, one card per question, built from a `tallyward scan` folder.

Each answer has one of three statuses:

- proved: derived from a signed KEL record for a Tallyward control, in a bundle
  signed by Tallyward's own producer key that verifies against the trust keys
  given, and every scan file the bundle names (aibom.json, graph.json) has the
  SHA-256 the bundle signed. If the control fails, the proved answer says so:
  the answer is the gap. A buyer's row matched to a bank question by keywords
  is shown as "proved for matched question, confirm mapping".
- declared: a person's own answer from --declared, shown as "declared by <who>
  on <date>, not proved".
- unknown: no evidence and no declaration; it needs an owner.

If no bundle verifies, the bundle is another producer's, or any source file or
controls.json disagrees with it, nothing is proved and every card says why.

Outputs: CSV (formula injection defused, UTF-8), Markdown, and one HTML file
with inline CSS only, no scripts, no external resources. Every value is
escaped. Answers are indicative, not an audit opinion.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
import shlex
import unicodedata
from importlib import resources

from .. import __version__
from ..kel import core as kel
from . import packs as packs_mod
from . import readiness
from .controls import BASE_CONTROL_BY_ID, CONTROL_BY_ID, PRODUCER

STATUSES = ("proved", "declared", "unknown")
SOURCE_FILES = ("aibom.json", "graph.json")
ADDED_COLUMNS = ("answer", "status", "evidence", "source_sha256", "bundle_sha256", "signed_by", "matched_question")
NO_FRAMEWORK = "none"
DISCLAIMER = ("Indicative answers built from scan evidence, not an audit opinion; no auditor has accepted them. "
              "\"Proved\" means the answer is derived from a scan file whose SHA-256 is covered by a KEL bundle that "
              "verified against the trust keys given. The bundle is signed by the answering company's own Tallyward "
              "key, so it shows what that company's scan found, not an independent check. It covers only the "
              "systems in the exported platform configuration that was scanned, at the scan date. \"Declared\" "
              "answers are a person's statement and are not proved.")
UNKNOWN_ANSWER = "Unknown: needs an owner."
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
CONFIRM_MAPPING = "proved for matched question, confirm mapping"
TRUST_PLACEHOLDER = "INDEPENDENTLY-OBTAINED-kel-public-keys.json"
TRUST_IN_SCAN = "checked only against keys shipped in the scan folder"
MAX_QUESTIONS_BYTES = 5 * 1024 * 1024
MAX_QUESTION_ROWS = 2000
MAX_BUNDLES = 500
BANK_ID_COLUMN = "bank_id"
_TERM = re.compile(r"^[0-9a-z]+( [0-9a-z]+)*(\|[0-9a-z]+( [0-9a-z]+)*)*$")

# What each control tests, in words no broader than the check itself. The signed record's own summary (and
# data.scope_note when present) is quoted after it.
CONTROL_WORDING = {
    "TW-INV-01": {"pass": "the scanned exports list AI assets (a non-empty inventory)",
                  "fail": "the scanned exports list no AI assets"},
    "TW-OWN-01": {"pass": "every agent in the scanned exports has an active human owner recorded",
                  "fail": "some agents in the scanned exports have no active human owner recorded"},
    "TW-PRIV-01": {"pass": "no agent in the scanned exports holds an OAuth grant unused for 90+ days",
                   "fail": "some agents in the scanned exports hold OAuth grants unused for 90+ days"},
    "TW-TOXIC-01": {"pass": "no ghost-agent candidate (no owner, stale OAuth grant or sign-in, broad grant) was found "
                            "in the scanned exports",
                    "fail": "the scanned exports contain ghost-agent candidates (no owner, stale OAuth grant or "
                            "sign-in, broad grant)"},
    "TW-SUPPLY-01": {"pass": "every MCP server used by agents that can write is pinned or verified; MCP servers "
                             "used only by agents that cannot write are not checked",
                     "fail": "some MCP servers used by agents that can write are neither pinned nor verified"},
    "TW-EXEC-01": {"pass": "every agent in the scanned exports that can run code is configured to require human "
                           "approval",
                   "fail": "some agents that can run code are not configured to require human approval"},
    "TW-A2A-01": {"pass": "no unauthenticated agent-to-agent delegation was found in the scanned exports",
                  "fail": "the scanned exports contain unauthenticated agent-to-agent delegation"},
    "TW-MEM-01": {"pass": "no agent memory written from an external source was found in the scanned exports",
                  "fail": "some agent memory is written from external sources"},
    "TW-CRED-01": {"pass": "no credential shared between agents was found in the scanned exports",
                   "fail": "some credentials are shared between agents"},
    "TW-DATA-01": {"pass": "no agent that handles sensitive data can call a tool outside the organisation in the "
                           "scanned exports",
                   "fail": "some agents that handle sensitive data can call tools outside the organisation"},
    "TW-LOG-01": {"pass": "activity was recorded in the export for every agent",
                  "fail": "some agents have no activity recorded in the export"},
}


class AnswersError(ValueError):
    pass


# ------------------------------------------------------------------ bank
def load_bank() -> dict:
    text = resources.files("tallyward").joinpath("tenx/answer_bank.json").read_text(encoding="utf-8")
    return json.loads(text)


def _pack_ids() -> set[str]:
    return {f"{pid}:{r['id']}" for pid, p in packs_mod.load_packs().items() for r in p["requirements"]}


def _term_words(term: str) -> int:
    """The fewest words any alternative of a term can match with (an @alias counts as one)."""
    return 1 if term.startswith("@") else min(len(a.split()) for a in term.split("|"))


def validate_bank(bank: dict) -> list[str]:
    """Problems with the bank: unknown control, finding or framework ids, bad keyword rules."""
    from ..report import load_mappings
    findings = set(load_mappings()["mappings"])
    fw = _pack_ids()
    aliases = bank.get("aliases") or {}
    problems, seen = [], set()
    for name, terms in aliases.items():
        for t in terms:
            if not isinstance(t, str) or not _TERM.match(t) or "|" in t:
                problems.append(f"alias {name}: bad term {t!r}")
    for t in bank.get("stop") or []:
        if not isinstance(t, str) or not _TERM.match(t):
            problems.append(f"stop list: bad term {t!r}")
    for q in bank.get("questions") or []:
        qid = q.get("id")
        if not qid or qid in seen:
            problems.append(f"{qid}: missing or duplicate id")
        seen.add(qid)
        if not str(q.get("question", "")).strip():
            problems.append(f"{qid}: question text missing")
        for c in q.get("controls", []):
            if c not in CONTROL_BY_ID:
                problems.append(f"{qid}: unknown control {c}")
            elif c not in CONTROL_WORDING:
                problems.append(f"{qid}: no answer wording for control {c}")
        for f in q.get("findings", []):
            if f not in findings:
                problems.append(f"{qid}: unknown finding type {f}")
        for f in q.get("frameworks", []):
            if f not in fw:
                problems.append(f"{qid}: framework id {f} is not in a mapping pack")
        for f in q.get("facts", []):
            if f not in FACTS:
                problems.append(f"{qid}: unknown fact {f}")
        if "process" in q and not isinstance(q["process"], bool):
            problems.append(f"{qid}: process must be true or false")
        if "scope" in q and not (isinstance(q["scope"], str) and q["scope"].strip()):
            problems.append(f"{qid}: scope must be a non-empty string")
        if not q.get("match"):
            problems.append(f"{qid}: no keyword rules")
        for group in q.get("match", []):
            for t in group:
                if t.startswith("@"):
                    if t not in aliases:
                        problems.append(f"{qid}: unknown alias {t}")
                elif not _TERM.match(t):
                    problems.append(f"{qid}: bad term {t!r} (lower-case words; | between word forms)")
            if group and all(t.startswith("@") or _TERM.match(t) for t in group) and \
                    sum(_term_words(t) for t in group) < 2:
                problems.append(f"{qid}: keyword group {group} is a single word; it needs at least two")
    if not problems and not seen:
        problems.append("no questions")
    return problems


# ------------------------------------------------------------------ keyword matching
def tokens(text: str) -> list[str]:
    """Lower-case words: NFKC, then split on anything that is not a letter or digit."""
    text = unicodedata.normalize("NFKC", str(text or "")).lower()
    return [t for t in re.split(r"[^0-9a-z]+", text) if t]


def _alt_hits(alt: str, toks: list[str]) -> int:
    """Words in `alt` if they equal consecutive tokens, else 0. Whole words only: no prefix matching."""
    words = alt.split()
    n = len(words)
    for i in range(len(toks) - n + 1):
        if toks[i:i + n] == words:
            return n
    return 0


def _term_hit(term: str, toks: list[str]) -> tuple[int, str]:
    """A term lists word forms separated by |; each form may be a phrase. Returns (words matched, the form found);
    (0, "") when none is found."""
    best = (0, "")
    for a in term.split("|"):
        n = _alt_hits(a, toks)
        if n > best[0]:
            best = (n, a)
    return best


def _term_hits(term: str, toks: list[str]) -> int:
    return _term_hit(term, toks)[0]


def stop_hit(text: str, bank: dict) -> str | None:
    """The first stop-list term found in `text` (such a question is never matched), or None."""
    toks = tokens(text)
    for t in bank.get("stop") or []:
        if _term_hits(t, toks):
            return t
    return None


def match_question(text: str, bank: dict) -> tuple[str | None, list[str]]:
    """Map a buyer's question to a bank question. Returns (bank id, the words that matched) or (None, []).

    A question containing a stop-list term matches nothing. Each bank question has keyword groups; a group matches
    when every term in it is found as whole words (an @alias is found when any of its terms is). The score of a
    match is the number of words matched (an alias counts as one). The highest score wins; a tie goes to the
    question listed first in the bank."""
    if stop_hit(text, bank):
        return None, []
    toks = tokens(text)
    aliases = bank.get("aliases") or {}
    best: tuple[int, str | None, list[str]] = (0, None, [])
    for q in bank["questions"]:
        for group in q.get("match", []):
            score, found = 0, []
            for t in group:
                if t.startswith("@"):
                    form = next((a for a in aliases.get(t, []) if _term_hits(a, toks)), "")
                    hit = 1 if form else 0
                else:
                    hit, form = _term_hit(t, toks)
                if not hit:
                    score = 0
                    break
                score += hit
                found.append(form)
            if score > best[0]:
                best = (score, q["id"], found)
    return best[1], best[2]


# ------------------------------------------------------------------ inputs
def canon(name) -> str:
    """A column name compared case- and whitespace-insensitively."""
    return " ".join(unicodedata.normalize("NFKC", str(name or "")).split()).lower()


def _delimiter(text: str) -> str:
    """`,` or `;`, from the header line (csv.Sniffer); comma when it cannot tell."""
    first = text.split("\n", 1)[0][:65536]
    try:
        d = csv.Sniffer().sniff(first, delimiters=",;").delimiter
    except csv.Error:
        d = ","
    names = {canon(c) for c in next(csv.reader([first], delimiter=d), [])}
    if not {"id", "question"} <= names:
        other = ";" if d == "," else ","
        if {"id", "question"} <= {canon(c) for c in next(csv.reader([first], delimiter=other), [])}:
            d = other
    return d


def load_questions(path: str) -> tuple[list[str], list[dict]]:
    """Read a buyer questionnaire CSV (comma or semicolon) with at least the columns id and question, matched case-
    and whitespace-insensitively. Keeps every column and row order."""
    try:
        size = os.path.getsize(path)
    except FileNotFoundError:
        raise AnswersError(f"{path} not found") from None
    if size > MAX_QUESTIONS_BYTES:
        raise AnswersError(f"{path} is {size} bytes; questionnaires are limited to {MAX_QUESTIONS_BYTES} bytes (5 MB)")
    with open(path, "rb") as fh:
        raw = fh.read(MAX_QUESTIONS_BYTES + 1)
    if len(raw) > MAX_QUESTIONS_BYTES:
        raise AnswersError(f"{path} is larger than {MAX_QUESTIONS_BYTES} bytes (5 MB)")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise AnswersError(f"{path} is not UTF-8 text (bad byte at offset {exc.start}); save it as CSV UTF-8") \
            from None
    delim = _delimiter(text)
    old = csv.field_size_limit()
    csv.field_size_limit(max(old, MAX_QUESTIONS_BYTES))  # a field can be as long as the file
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delim)
    try:
        fields = next(reader, None) or []
        rows_raw = []
        for cells in reader:
            if not cells:
                continue
            rows_raw.append(cells)
            if len(rows_raw) > MAX_QUESTION_ROWS:
                raise AnswersError(f"{path} has more than {MAX_QUESTION_ROWS} question rows")
    except csv.Error as exc:
        raise AnswersError(f"{path} could not be parsed as CSV (line {reader.line_num}): {exc}") from None
    finally:
        csv.field_size_limit(old)
    names = [canon(f) for f in fields]
    dupes = sorted({n for n in names if names.count(n) > 1})
    if dupes:
        raise AnswersError(f"{path} has duplicate column names: {', '.join(repr(d) for d in dupes)}")
    for need in ("id", "question"):
        if need not in names:
            raise AnswersError(f"{path} needs the columns id and question (found: {', '.join(fields) or 'none'})")
    rows = []
    for cells in rows_raw:
        # cells beyond the header row are dropped; missing cells are empty
        rows.append({f: (cells[i] if i < len(cells) else "") for i, f in enumerate(fields)})
    return fields, rows


def load_declared(path: str | None) -> dict[str, dict]:
    """--declared: JSON object mapping a question id to {"answer", "by", "date" (YYYY-MM-DD)}."""
    if not path:
        return {}
    try:
        with open(path, "rb") as fh:
            doc = json.loads(fh.read())
    except FileNotFoundError:
        raise AnswersError(f"{path} not found") from None
    except ValueError as exc:
        raise AnswersError(f"{path} is not valid JSON: {exc}") from None
    if not isinstance(doc, dict):
        raise AnswersError(f"{path} must be a JSON object of question id -> {{answer, by, date}}")
    out = {}
    for qid, v in doc.items():
        if not isinstance(v, dict):
            raise AnswersError(f"{path}: {qid} must be an object with answer, by and date")
        for k in ("answer", "by", "date"):
            if not isinstance(v.get(k), str) or not v[k].strip():
                raise AnswersError(f"{path}: {qid} needs a non-empty string {k!r}")
        try:
            dt.date.fromisoformat(v["date"].strip())
        except ValueError:
            raise AnswersError(f"{path}: {qid} date must be YYYY-MM-DD, not {v['date']!r}") from None
        out[str(qid)] = {"answer": v["answer"].strip(), "by": v["by"].strip(), "date": v["date"].strip()}
    return out


# ------------------------------------------------------------------ bundles
def _inside(path: str, folder: str) -> bool:
    """True when `path` resolves (symlinks followed) to something strictly inside `folder`."""
    rp, rf = os.path.realpath(path), os.path.realpath(folder)
    try:
        return rp != rf and os.path.commonpath([rp, rf]) == rf
    except ValueError:  # different drives
        return False


def _read_bundle(path: str, scan_dir: str, trust) -> dict:
    """One bundle file: its hash, the (unchecked) statement fields, and with `trust` whether it verifies.

    A bundle is usable only when it verifies, its file resolves inside <scan>/bundles/, and its file name is
    <signed bundle_id>.kel.json."""
    bdir = os.path.join(scan_dir, "bundles")
    info = {"file": os.path.relpath(path, scan_dir).replace(os.sep, "/"), "sha256": None, "digest": None,
            "bundle_id": None, "issued_at": None, "expires_at": None, "producer": None, "kel_version": None,
            "records": 0, "kids": [], "verified": None, "readable": False, "problems": [], "_doc": None}
    if not _inside(path, bdir) or not os.path.isfile(path):
        info["problems"].append(f"{info['file']} does not resolve to a file inside the scan's bundles/ folder")
        info["verified"] = False if trust else None
        return info
    with open(path, "rb") as fh:
        raw = fh.read(kel.MAX_BUNDLE_BYTES + 1)
    info["sha256"] = hashlib.sha256(raw).hexdigest()
    try:
        doc = kel.strict_loads(raw)
        st = doc["statement"]
        info.update(bundle_id=st.get("bundle_id"), issued_at=st.get("issued_at"), expires_at=st.get("expires_at"),
                    producer=(st.get("producer") or {}).get("product"), kel_version=doc.get("kel_version"),
                    records=len(st.get("records") or []), digest=kel.statement_digest(st),
                    kids=[s.get("kid") for s in doc.get("signatures") or [] if isinstance(s, dict)])
        info["readable"], info["_doc"] = True, doc
    except (kel.KELError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        info["problems"].append(f"the KEL bundle could not be read ({str(exc)[:120]})")
    if trust is None:
        return info
    if not info["readable"]:
        info["verified"] = False
        return info
    r = kel.verify_bundle(raw, trust, evidence_dir=os.path.join(scan_dir, "evidence"))
    info["problems"] += list(r.problems)
    if os.path.basename(path) != f"{info['bundle_id']}.kel.json":
        info["problems"].append(f"file name {os.path.basename(path)!r} is not the signed bundle_id "
                                f"{str(info['bundle_id'])[:40]!r} + .kel.json")
    info["verified"] = not info["problems"]
    return info


def _newest(infos: list[dict]) -> dict:
    return max(infos, key=lambda i: (str(i["issued_at"] or ""), str(i["bundle_id"] or ""), i["file"]))


def select_bundle(scan_dir: str, trust) -> tuple[dict | None, str]:
    """Pick the bundle that answers are proved from: among bundles in <scan>/bundles/ that verify and were
    signed by Tallyward, the one with the newest signed issued_at. Returns (bundle info, reason proof is off or "").

    Without trust nothing can be checked, so the newest by its unchecked issued_at is shown for information."""
    bdir = os.path.join(scan_dir, "bundles")
    if not os.path.isdir(bdir):
        return None, ""
    names = sorted(n for n in os.listdir(bdir) if n.endswith(".kel.json"))[:MAX_BUNDLES]
    if not names:
        return None, ""
    infos = [_read_bundle(os.path.join(bdir, n), scan_dir, trust) for n in names]
    readable = [i for i in infos if i["readable"]]
    if trust is None:
        return (_newest(readable) if readable else infos[-1]), ""
    good = [i for i in infos if i["verified"]]
    ours = [i for i in good if i["producer"] == PRODUCER]
    if ours:
        return _newest(ours), ""
    if good:
        b = _newest(good)
        return b, (f"the KEL bundle that verified was signed by producer {str(b['producer'])[:40]!r}, not Tallyward "
                   f"({PRODUCER!r}); only Tallyward's own signed control records can prove an answer")
    shown = _newest(readable) if readable else infos[-1]
    more = f" ({len(infos) - 1} other bundle(s) did not verify either)" if len(infos) > 1 else ""
    if not shown["readable"]:
        return shown, "; ".join(shown["problems"][:2]) + more
    return shown, "the KEL bundle did not verify: " + "; ".join(shown["problems"][:3]) + more


def _public(info: dict) -> dict:
    return {k: v for k, v in info.items() if not k.startswith("_") and k != "readable"}


# ------------------------------------------------------------------ proof
def proof(scan_dir: str, trust_path: str | None) -> dict:
    """Decide whether this scan folder can prove anything.

    Proof needs: --trust, a bundle in <scan>/bundles/ that verifies and is signed by Tallyward's producer (the one
    with the newest signed issued_at is used), every source file named in its records present with the signed
    SHA-256, and controls.json (if present) agreeing with the signed results. Any failure turns proof off for every
    answer, with the reason."""
    st = {"ok": False, "reason": "", "bundle": None, "records": {}, "sources": {}, "aibom": None,
          "trust_in_scan": False, "trust_file": None}
    trust = None
    if trust_path:
        try:
            trust = kel.TrustStore.load(trust_path)
        except (OSError, kel.KELError, ValueError) as exc:
            raise AnswersError(f"cannot load the trust keys {trust_path}: {str(exc)[:160]}") from None
        st["trust_in_scan"] = _inside(trust_path, scan_dir)
        st["trust_file"] = os.path.basename(trust_path)
    info, reason = select_bundle(scan_dir, trust)
    if info is None:
        st["reason"] = "the scan was not signed (no KEL bundle); rerun `tallyward scan` with --keys"
        return st
    st["bundle"] = _public(info)
    if trust is None:
        st["reason"] = "no --trust keys were given, so the KEL bundle was not verified"
        return st
    if reason:
        st["reason"] = reason
        return st
    records = {}
    for r in info["_doc"]["statement"]["records"]:
        cid = r.get("control_id")
        if cid in CONTROL_BY_ID:
            if cid in records:
                st["reason"] = f"the bundle has more than one record for {cid}"
                return st
            records[cid] = r
    signed: dict[str, str] = {}
    for r in records.values():
        for ref in r.get("evidence") or []:
            name = ref.get("name")
            if name in SOURCE_FILES:
                if signed.setdefault(name, ref.get("sha256")) != ref.get("sha256"):
                    st["reason"] = f"the bundle's records name two different SHA-256 values for {name}"
                    return st
    if not signed:
        st["reason"] = "the KEL bundle names no scan source file"
        return st
    for name, want in sorted(signed.items()):
        p = os.path.join(scan_dir, name)
        if not os.path.isfile(p):
            st["reason"] = f"{name} is missing from the scan folder"
            return st
        with open(p, "rb") as fh:
            data = fh.read()
        got = hashlib.sha256(data).hexdigest()
        if got != want:
            st["reason"] = f"{name} SHA-256 {got[:12]} does not match the {want[:12]} signed in the bundle"
            return st
        st["sources"][name] = got
        if name == "aibom.json":
            try:
                st["aibom"] = json.loads(data)
            except ValueError:
                st["reason"] = "aibom.json is not valid JSON"
                return st
    cpath = os.path.join(scan_dir, "controls.json")
    if os.path.isfile(cpath):
        try:
            ctl = readiness._read(cpath)
        except readiness.ReportError:
            st["reason"] = "controls.json is not valid JSON"
            return st
        for c in ctl.get("results", []) if isinstance(ctl, dict) else []:
            rec = records.get(c.get("control")) if isinstance(c, dict) else None
            if rec and rec.get("result") != c.get("result"):
                st["reason"] = (f"controls.json says {c.get('control')} {c.get('result')}, but the signed record "
                                f"says {rec.get('result')}")
                return st
    st["ok"], st["records"] = True, records
    return st


def signed_note(pf: dict) -> str:
    """Who signed the proof, and how to check it: "signed by <producer> key <kid>; verify with keys obtained
    independently, not the copy in the scan folder"."""
    b = pf.get("bundle")
    if not b:
        return ""
    kids = " and ".join(str(k) for k in b.get("kids") or []) or "unknown"
    s = (f"signed by {b.get('producer')} key {kids}; verify with keys obtained independently, not the copy in the "
         f"scan folder. Bundle {b.get('bundle_id')} issued_at {b.get('issued_at')}, expires_at {b.get('expires_at')}")
    if pf.get("trust_in_scan"):
        s += f". WARNING: {TRUST_IN_SCAN}"
    return s


def _source_for(cid: str) -> str:
    return "aibom.json" if cid in BASE_CONTROL_BY_ID else "graph.json"


# ------------------------------------------------------------------ facts (from the hash-checked aibom.json)
def _fact_inventory(bom: dict) -> str:
    assets = bom.get("assets") or []
    kinds: dict[str, int] = {}
    for a in assets:
        kinds[a.get("kind", "other")] = kinds.get(a.get("kind", "other"), 0) + 1
    plats = sorted({a.get("platform") for a in assets if a.get("platform")})
    order = ["agent", "model", "mcp_server", "tool", "vendor"]
    names = {"mcp_server": "MCP server"}
    parts = [f"{kinds[k]} {names.get(k, k.replace('_', ' '))}(s)"
             for k in order + sorted(set(kinds) - set(order)) if k in kinds]
    return (f"At the scan date the inventory lists {len(assets)} AI assets on {len(plats)} exported platform(s): "
            f"{', '.join(parts) or 'none'}.")


def _fact_model_vendors(bom: dict) -> str:
    models = [a for a in bom.get("assets") or [] if a.get("kind") == "model"]
    vendors = sorted({str(a["vendor"]) for a in models if a.get("vendor")})
    none = sum(1 for a in models if not a.get("vendor"))
    return (f"At the scan date the inventory lists {len(models)} model(s); providers named: "
            f"{', '.join(vendors) or 'none'}" + (f"; {none} with no provider recorded." if none else "."))


def _fact_mcp_servers(bom: dict) -> str:
    servers = [a for a in bom.get("assets") or [] if a.get("kind") == "mcp_server"]
    return f"At the scan date the inventory lists {len(servers)} MCP server(s)."


FACTS = {"inventory": _fact_inventory, "model_vendors": _fact_model_vendors, "mcp_servers": _fact_mcp_servers}


# ------------------------------------------------------------------ answers
def _sentence(rec: dict) -> str:
    """What one signed record shows, in words no broader than its control, at the scan date."""
    cid, res, summary = rec["control_id"], rec.get("result"), rec.get("summary", "")
    data = rec.get("data") if isinstance(rec.get("data"), dict) else {}
    w = CONTROL_WORDING.get(cid, {})
    if res == "pass" and "pass" in w:
        s = f"{cid} at the scan date: {w['pass']} (signed summary: {summary})."
    elif res == "fail" and "fail" in w:
        s = f"Gap: {cid} at the scan date: {w['fail']} (signed summary: {summary})."
    else:
        s = f"{cid} at the scan date: result {res} (signed summary: {summary})."
    if isinstance(data.get("scope_note"), str) and data["scope_note"].strip():
        s += f" Scope note from the signed record: {data['scope_note'].strip()}"
    return s


def _declaration(declared: dict, row_id: str, q: dict | None, mapping: str | None, bank_ids: set) -> tuple:
    """(declaration, the key that supplied it, that key described, note). In bank mode the key is the bank id.
    For a buyer's row, a declaration applies when keyed by the row's own id, or by the bank id when the row is that
    bank question exactly or by a confirmed bank_id; never through a keyword match."""
    if mapping == "bank":
        return (declared[row_id], row_id, f"bank id {row_id}", "") if row_id in declared else (None, None, None, "")
    if row_id in declared:
        if row_id in bank_ids and not (q and q["id"] == row_id and mapping in ("exact", "confirmed")):
            return None, None, None, (f"A declaration keyed {row_id} was not applied: {row_id} is also a bank "
                                      "question id and this row is not confirmed as that question.")
        return declared[row_id], row_id, f"buyer row id {row_id}", ""
    if q and q["id"] in declared:
        if mapping in ("exact", "confirmed"):
            return declared[q["id"]], q["id"], f"bank id {q['id']} ({mapping} mapping)", ""
        return None, None, None, (f"A declaration keyed by bank id {q['id']} was not applied: this row was matched "
                                  f"by keywords only. Key it by the row id, or add a {BANK_ID_COLUMN} column to "
                                  "confirm the mapping.")
    return None, None, None, ""


def _answer_one(q: dict | None, row_id: str, pf: dict, declared: dict, mapping: str | None = "bank",
                bank_ids: set | None = None, stop: str | None = None) -> dict:
    """The card for one question. `q` is the bank question (None when a buyer row matched nothing)."""
    dec, key, dec_key, dec_note = _declaration(declared, row_id, q, mapping, bank_ids or set())
    card = {"status": "unknown", "answer": UNKNOWN_ANSWER, "reason": "", "evidence": [], "outcome": None,
            "declared": dec, "declared_key": dec_key, "declared_by_key": key, "note": dec_note,
            "mapping": mapping, "confirm_mapping": False}
    controls = list(q.get("controls", [])) if q else []
    findings = list(q.get("findings", [])) if q else []
    if q is None:
        reason = ("no question in the Tallyward bank matched this question"
                  + (f" (it mentions {stop!r}, which is outside what the bank answers)" if stop else ""))
    elif not controls:
        reason = ("no Tallyward evidence in a scan folder answers this question"
                  + (f"; evidence would come from {', '.join(findings)} (other Tallyward commands)" if findings
                     else ""))
    elif not pf["ok"]:
        reason = "nothing is proved: " + pf["reason"]
    else:
        missing = [c for c in controls if c not in pf["records"]]
        reason = f"{', '.join(missing)} has no signed record in the bundle" if missing else ""
    if q is not None and controls and pf["ok"] and not reason:
        recs = [pf["records"][c] for c in controls]
        text = [_sentence(r) for r in recs]
        if pf["aibom"] is not None:
            text += [FACTS[f](pf["aibom"]) for f in q.get("facts", [])]
        if q.get("scope"):
            text.append(q["scope"])
        as_of = (pf["aibom"] or {}).get("as_of")
        lead = f"From the signed scan of exported platform configuration{f' as of {as_of}' if as_of else ''}: "
        gap = any(r.get("result") == "fail" for r in recs)
        outcome = ("gap" if gap else "snapshot at the scan date; no process shown" if q.get("process")
                   else "no gap found at the scan date")
        card.update(status="proved", answer=lead + " ".join(text), outcome=outcome,
                    confirm_mapping=mapping == "keyword")
        for c, r in zip(controls, recs):
            src = _source_for(c)
            card["evidence"].append({"control": c, "result": r.get("result"), "summary": r.get("summary", ""),
                                     "record_id": r.get("record_id"), "source": src,
                                     "source_sha256": pf["sources"].get(src, "")})
        if q.get("facts") and "aibom.json" in pf["sources"] and not any(e["source"] == "aibom.json"
                                                                         for e in card["evidence"]):
            card["evidence"].append({"control": None, "result": None, "summary": "figures read from aibom.json",
                                     "record_id": None, "source": "aibom.json",
                                     "source_sha256": pf["sources"]["aibom.json"]})
        notes = [card["note"]] if card["note"] else []
        if findings:
            notes.append(f"Not in this scan: {', '.join(findings)} (other Tallyward commands).")
        if dec:
            notes.append(f"A declared answer by {dec['by']} ({dec['date']}, key: {dec_key}) exists; the evidence "
                         "answer is shown.")
        card["note"] = " ".join(notes)
        return card
    card["reason"] = reason
    if dec:
        card.update(status="declared", answer=dec["answer"])
    return card


def status_text(c: dict) -> str:
    """The status as written in the CSV: never plain "proved" for a keyword-matched buyer row."""
    return CONFIRM_MAPPING if c["status"] == "proved" and c.get("confirm_mapping") else c["status"]


def _evidence_text(card: dict, pf: dict) -> str:
    if card["status"] == "proved":
        b = pf["bundle"]
        parts = [f"{e['source']} sha256 {e['source_sha256']}" + (f"; {e['control']} {e['result']}: {e['summary']}"
                                                                 if e["control"] else "")
                 for e in card["evidence"]]
        return "; ".join(parts) + f"; KEL bundle {b['file']} verified"
    if card["status"] == "declared":
        d = card["declared"]
        return f"declared by {d['by']} on {d['date']}, not proved (key: {card['declared_key']}; {card['reason']})"
    return card["reason"]


def build(scan_dir: str, *, questions_path: str | None = None, declared_path: str | None = None,
          trust_path: str | None = None, title: str | None = None) -> dict:
    """Everything the outputs show, as one plain dict."""
    bank = load_bank()
    problems = validate_bank(bank)
    if problems:
        raise AnswersError("answer bank is invalid: " + "; ".join(problems[:5]))
    by_id = {q["id"]: q for q in bank["questions"]}
    bom = readiness._read(os.path.join(scan_dir, "aibom.json"))
    declared = load_declared(declared_path)
    pf = proof(scan_dir, trust_path)
    if pf["ok"] and isinstance(pf["aibom"], dict):
        bom = pf["aibom"]  # title, org and "data as of" from the hash-checked bytes, not a second read
    packs = packs_mod.load_packs()
    pack_names = {pid: p["pack"]["name"] for pid, p in packs.items()}

    if questions_path:
        fields, rows = load_questions(questions_path)
        mode = "buyer"
    else:
        fields, rows = ["id", "question"], [{"id": q["id"], "question": q["question"]} for q in bank["questions"]]
        mode = "bank"
    col = {canon(f): f for f in fields}
    bank_ids = set(by_id)
    cards, applied = [], set()
    for i, row in enumerate(rows):
        rid = str(row.get(col["id"], ""))
        qtext = row.get(col["question"], "")
        stop = None
        if mode == "bank":
            bid, terms, mapping = rid, [], "bank"
        else:
            forced = str(row.get(col.get(BANK_ID_COLUMN, ""), "") or "").strip() if BANK_ID_COLUMN in col else ""
            if forced:
                if forced not in by_id:
                    raise AnswersError(f"{questions_path}: row {rid!r} has {BANK_ID_COLUMN} {forced!r}, which is "
                                       "not a question id in the bank")
                bid, terms, mapping = forced, [], "confirmed"
            elif (ex := next((q["id"] for q in bank["questions"] if tokens(q["question"]) == tokens(qtext)),
                             None)) and tokens(qtext):
                bid, terms, mapping = ex, [], "exact"
            else:
                stop = stop_hit(qtext, bank)
                bid, terms = match_question(qtext, bank)
                mapping = "keyword" if bid else None
        q = by_id.get(bid)
        c = _answer_one(q, rid, pf, declared, mapping, bank_ids, stop)
        if c["declared_by_key"] is not None:
            applied.add(c["declared_by_key"])
        c.update({"n": i, "id": rid, "question": qtext, "row": row, "matched": bid if q else None,
                  "matched_terms": terms, "matched_text": q["question"] if q else None, "stop": stop,
                  "topic": q.get("topic") if q else None, "controls": list(q.get("controls", [])) if q else [],
                  "frameworks": list(q.get("frameworks", [])) if q else []})
        c["evidence_text"] = _evidence_text(c, pf)
        cards.append(c)
    unused_declared = sorted(k for k in declared if k not in applied)
    counts = {s: sum(1 for c in cards if c["status"] == s) for s in STATUSES}
    counts["confirm_mapping"] = sum(1 for c in cards if c["status"] == "proved" and c["confirm_mapping"])
    frameworks = []
    for pid in packs_mod.PACK_IDS:
        ids = [c["n"] for c in cards if any(f.startswith(pid + ":") for f in c["frameworks"])]
        frameworks.append({"id": pid, "name": pack_names[pid], "cards": ids})
    frameworks.append({"id": NO_FRAMEWORK, "name": "No framework topic", "cards":
                       [c["n"] for c in cards if not c["frameworks"]]})
    org = bom.get("org") or "unknown organisation"
    return {"format": "tallyward-answer-cards", "format_version": 1, "generator": f"tallyward {__version__}",
            "title": title or f"AI governance answers: {org}", "org": org, "as_of": bom.get("as_of"),
            "mode": mode, "fields": fields, "cards": cards, "counts": counts, "proof": pf,
            "frameworks": frameworks, "unused_declared": unused_declared, "disclaimer": DISCLAIMER}


def headline(rep: dict) -> str:
    n = rep["counts"]
    s = (f"{len(rep['cards'])} question(s): {n['proved']} proved, {n['declared']} declared, "
         f"{n['unknown']} unknown (need an owner).")
    if n.get("confirm_mapping"):
        s += (f" {n['confirm_mapping']} proved answer(s) are for a bank question matched by keywords: confirm each "
              "mapping.")
    if not rep["proof"]["ok"]:
        s += " Nothing is proved: " + rep["proof"]["reason"] + "."
    if rep["proof"].get("trust_in_scan"):
        s += f" The bundle was {TRUST_IN_SCAN}."
    return s


def _bundle_line(rep: dict) -> str:
    b = rep["proof"]["bundle"]
    if not b:
        return "No signed KEL bundle: nothing here is proved."
    tail = "verified" if rep["proof"]["ok"] else "NOT verified: nothing here is proved"
    if rep["proof"]["ok"] and rep["proof"].get("trust_in_scan"):
        tail += f", {TRUST_IN_SCAN}"
    return f"KEL bundle SHA-256 {b['sha256']} ({tail})"


def _matched_text(c: dict) -> str:
    if not c["matched"]:
        return ""
    how = {"keyword": f"keywords: {', '.join(c['matched_terms'])}; confirm this mapping",
           "exact": "same question text", "confirmed": f"confirmed by the {BANK_ID_COLUMN} column",
           "bank": "bank question"}.get(c["mapping"], "")
    return f"{c['matched']}: {c['matched_text']} ({how})"


# ------------------------------------------------------------------ CSV
def defuse(value) -> str:
    """Spreadsheet formula injection: a cell starting with = + - @ (or tab / CR) gets a leading quote."""
    s = "" if value is None else str(value)
    return "'" + s if s.startswith(FORMULA_PREFIXES) else s


def _verify_cmd(rep: dict) -> str:
    b = rep["proof"]["bundle"]
    if not b:
        return readiness.verify_command({"evidence": None})
    return (f"python -m tallyward.kel.core {shlex.quote(b['file'])} --trust {TRUST_PLACEHOLDER} "
            "--evidence evidence/")


def to_csv(rep: dict) -> str:
    """The questionnaire with its own columns and order, plus the answer columns. A column the buyer already has
    (for example an empty `answer` column, in any case) is filled in place rather than added twice."""
    have = {canon(f) for f in rep["fields"]}
    fields = list(rep["fields"]) + [c for c in ADDED_COLUMNS if c not in have]
    bundle = rep["proof"]["bundle"]
    sig = ""
    if rep["proof"]["ok"] and bundle:
        sig = (signed_note(rep["proof"]) + f". To verify, from the scan folder: {_verify_cmd(rep)} (where "
               f"{TRUST_PLACEHOLDER} is the producer's public keys, obtained from them independently)")
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow([defuse(f) for f in fields])
    for c in rep["cards"]:
        proved = c["status"] == "proved"
        added = {"answer": c["answer"] if c["status"] != "declared"
                 else f"{c['answer']} (declared by {c['declared']['by']} on {c['declared']['date']}, not proved)",
                 "status": status_text(c), "evidence": c["evidence_text"],
                 "source_sha256": " ".join(f"{e['source']}:{e['source_sha256']}" for e in
                                           _uniq_sources(c)) if proved else "",
                 "bundle_sha256": bundle["sha256"] if proved and bundle else "",
                 "signed_by": sig if proved else "",
                 "matched_question": _matched_text(c) if rep["mode"] == "buyer" else (c["matched"] or "")}
        row = {f: c["row"].get(f, "") for f in fields}
        for f in fields:
            if canon(f) in added:
                row[f] = added[canon(f)]
        w.writerow([defuse(row.get(f, "")) for f in fields])
    return buf.getvalue()


def _uniq_sources(card: dict) -> list[dict]:
    seen, out = set(), []
    for e in card["evidence"]:
        if e["source"] not in seen:
            seen.add(e["source"])
            out.append(e)
    return out


# ------------------------------------------------------------------ Markdown
MARK = {"proved": "●", "declared": "○", "unknown": "◌"}  # filled seal, hollow ring, dotted ring
LABEL = {"proved": "Proved", "declared": "Declared", "unknown": "Unknown"}
_MD_SPECIAL = re.compile(r"([\\`*_\[\]()!|~])")


def _md(v) -> str:
    """Plain text for Markdown: one line, no HTML, no emphasis, links, images or code spans."""
    s = "" if v is None else str(v)
    s = s.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    s = s.replace("&", "&amp;").replace("<", "&lt;")
    return _MD_SPECIAL.sub(r"\\\1", s)


def _code(v) -> str:
    """A Markdown code span for a value that may hold anything: backticks and line breaks removed."""
    s = re.sub(r"[\r\n`]+", " ", "" if v is None else str(v))
    return f"`{s}`"


def _status_line(c: dict) -> str:
    if c["status"] == "proved":
        return f"{status_text(c)} ({c['outcome']})"
    if c["status"] == "declared":
        return f"declared by {c['declared']['by']} on {c['declared']['date']}, not proved"
    return "unknown, needs an owner"


def _signed_lines(rep: dict) -> list[str]:
    pf = rep["proof"]
    out = []
    if pf["ok"] and pf["bundle"]:
        out.append("Proved answers are " + signed_note(pf) + ".")
    if pf.get("trust_in_scan"):
        out.append(f"Warning: the --trust file is inside the scan folder, so the bundle was {TRUST_IN_SCAN}. That "
                   "shows only that the folder is consistent with itself, not who signed it.")
    return out


def to_markdown(rep: dict) -> str:
    n = rep["counts"]
    L = [f"# {_md(rep['title'])}", "",
         f"Data as of {_md(rep['as_of'])}. Generated by {rep['generator']} from an offline scan of exported platform "
         "configuration.", "", f"> {_md(DISCLAIMER)}", ""]
    for line in _signed_lines(rep):
        L += [f"> {_md(line)}", ""]
    L += [_md(headline(rep)), "",
          f"{MARK['proved']} proved: {n['proved']} | {MARK['declared']} declared: {n['declared']} | "
          f"{MARK['unknown']} unknown: {n['unknown']}", "", "## By framework topic", ""]
    by_n = {c["n"]: c for c in rep["cards"]}
    for f in rep["frameworks"]:
        ids = ", ".join(_md(by_n[i]["id"]) for i in f["cards"]) or "none"
        L.append(f"- {_md(f['name'])} ({len(f['cards'])}): {ids}")
    L.append("")
    for s in STATUSES:
        L += [f"## {MARK[s]} {LABEL[s]} ({n[s]})", ""]
        cards = [c for c in rep["cards"] if c["status"] == s]
        if not cards:
            L += ["None.", ""]
        for c in cards:
            L += [f"### {_md(c['id'])}: {_md(c['question'])}", "", f"- Status: {MARK[s]} {_md(_status_line(c))}"]
            if c["confirm_mapping"]:
                L.append(f"- Answered bank question: {_md(c['matched'])}: {_md(c['matched_text'])}")
            L.append(f"- Answer: {_md(c['answer'])}")
            if c["declared_key"] and s == "declared":
                L.append(f"- Declaration key: {_md(c['declared_key'])}")
            for e in c["evidence"]:
                L.append(f"- Evidence: {_code(e['source'])} sha256 `{e['source_sha256']}`"
                         + (f"; {_md(e['control'])} {_md(e['result'])}: {_md(e['summary'])}" if e["control"] else ""))
            if s == "proved" and rep["proof"]["bundle"]:
                L.append(f"- Bundle: {_code(rep['proof']['bundle']['file'])} sha256 "
                         f"`{rep['proof']['bundle']['sha256']}`")
            if c["reason"]:
                L.append(f"- Why not proved: {_md(c['reason'])}")
            if c["note"]:
                L.append(f"- Note: {_md(c['note'])}")
            if rep["mode"] == "buyer":
                L.append(f"- Matched: {_md(_matched_text(c) or 'nothing')}")
            if c["frameworks"]:
                L.append(f"- Framework topics: {_md(', '.join(c['frameworks']))}")
            L.append("")
    if rep["unused_declared"]:
        L += [f"Declared answers not applied to any row: {_md(', '.join(rep['unused_declared']))}", ""]
    L += _md_evidence(rep)
    L += ["---", _bundle_line(rep), ""]  # generated text only: hex digest and fixed words
    return "\n".join(L)


def _md_evidence(rep: dict) -> list[str]:
    b = rep["proof"]["bundle"]
    L = ["## Evidence", ""]
    if b:
        L += [f"- Bundle: {_code(b['file'])}", f"- Bundle file SHA-256: `{b['sha256']}`",
              f"- Producer: {_md(b.get('producer'))}",
              f"- Signer key(s): {_md(' and '.join(str(k) for k in b.get('kids') or []))}",
              f"- Issued at: {_md(b.get('issued_at'))}", f"- Expires at: {_md(b.get('expires_at'))}",
              f"- Proof: {'on' if rep['proof']['ok'] else 'off: ' + _md(rep['proof']['reason'])}"]
        if rep["proof"].get("trust_in_scan"):
            L.append(f"- Trust keys: {_md(TRUST_IN_SCAN)}")
        for name, sha in sorted(rep["proof"]["sources"].items()):
            L.append(f"- `{name}` SHA-256 `{sha}` (matches the bundle)")
        L += ["", f"Verify offline from the scan folder, with the producer's public keys obtained from them "
              f"independently in place of {TRUST_PLACEHOLDER} (not a key file from the scan folder):", "", "```",
              _verify_cmd(rep), "```", ""]
    else:
        L += ["No signed KEL bundle in this scan folder. Rerun `tallyward scan` with `--keys`.", ""]
    return L


# ------------------------------------------------------------------ HTML
CSS = """
:root{--paper:#f7f4ec;--ink:#151515;--rule:#cfc8b8;--proved:#1e5b8c;--declared:#9a5b00;--unknown:#8e2a2a}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.5 Georgia,"Iowan Old Style","Times New Roman",serif}
main{max-width:1180px;margin:0 auto;padding:28px 22px 80px}
h1{font-size:25px;margin:0 0 4px;font-weight:600}h2{font-size:18px;margin:30px 0 8px;border-bottom:1px solid var(--ink)}
h3{font-size:15px;margin:0 0 8px;text-transform:uppercase;letter-spacing:.06em;border-bottom:2px solid currentColor}
.sub{font-size:13px}.note{border:1px solid var(--ink);padding:8px 12px;font-size:13px;margin:12px 0}
code,.hash{font-family:ui-monospace,Consolas,"Courier New",monospace;font-size:12px;word-break:break-all}
nav{font-size:14px;margin:14px 0}nav a{color:var(--ink);margin-right:14px}
.view{display:none}.view:target{display:block}#all{display:block}main:has(.fw:target) #all{display:none}
.cols{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}
@media (max-width:820px){.cols{grid-template-columns:1fr}}
.col.proved h3{color:var(--proved)}.col.declared h3{color:var(--declared)}.col.unknown h3{color:var(--unknown)}
.card{border:1px solid var(--rule);background:#fffdf7;padding:10px 12px;margin:0 0 12px;break-inside:avoid}
.card .qid{font-family:ui-monospace,Consolas,monospace;font-size:12px}
.card .q{font-weight:600;margin:2px 0 6px}.card .a{margin:6px 0}.card dl{margin:6px 0 0;font-size:12.5px}
.card dt{float:left;clear:left;width:84px}.card dd{margin:0 0 2px 88px}
.st{font-size:13px}.st.proved{color:var(--proved)}.st.declared{color:var(--declared)}.st.unknown{color:var(--unknown)}
.mark{display:inline-block;width:12px;height:12px;border-radius:50%;vertical-align:-1px;margin-right:6px}
.mark.seal{background:var(--proved);box-shadow:0 0 0 2px var(--paper),0 0 0 3px var(--proved)}
.mark.ring{border:2px solid var(--declared)}.mark.open{border:2px dotted var(--unknown)}
.gap{font-weight:600}.empty{font-size:13px;font-style:italic}
table{border-collapse:collapse;font-size:13px}
th,td{border:1px solid var(--rule);padding:4px 8px;text-align:left;vertical-align:top}
pre{border:1px solid var(--rule);background:#fffdf7;padding:8px;white-space:pre-wrap;word-break:break-all}
footer{position:fixed;left:0;right:0;bottom:0;background:var(--paper);border-top:1px solid var(--ink);
padding:5px 22px;font-size:11px;font-family:ui-monospace,Consolas,monospace;word-break:break-all}
@media print{body{background:#fff}.view{display:none}#all{display:block}nav{display:none}}
"""
MARK_CLASS = {"proved": "seal", "declared": "ring", "unknown": "open"}


def _e(v) -> str:
    return readiness._e(v)


def _card_html(c: dict, rep: dict) -> str:
    s = c["status"]
    P = [f'<div class="card"><div class="qid">{_e(c["id"])}'
         + (f' &middot; {_e(c["topic"])}' if c["topic"] else "") + "</div>",
         f'<div class="q">{_e(c["question"])}</div>',
         f'<div class="st {s}"><span class="mark {MARK_CLASS[s]}"></span>{_e(_status_line(c))}</div>']
    if c["confirm_mapping"]:
        P.append(f'<div class="sub">Answered bank question {_e(c["matched"])}: {_e(c["matched_text"])}</div>')
    P.append(f'<div class="a{" gap" if c["outcome"] == "gap" else ""}">{_e(c["answer"])}</div><dl>')
    for e in c["evidence"]:
        P.append(f"<dt>Source</dt><dd><code>{_e(e['source'])}</code> sha256 "
                 f"<span class=hash title=\"{_e(e['source_sha256'])}\">{_e(e['source_sha256'][:12])}</span></dd>")
        if e["control"]:
            P.append(f"<dt>Decided by</dt><dd><code>{_e(e['control'])}</code> {_e(e['result'])}: "
                     f"{_e(e['summary'])}</dd>")
    if s == "proved" and rep["proof"]["bundle"]:
        b = rep["proof"]["bundle"]
        P.append(f"<dt>Bundle</dt><dd><span class=hash title=\"{_e(b['sha256'])}\">{_e(b['sha256'][:12])}</span> "
                 f"verified; signed by {_e(b.get('producer'))}, issued {_e(b.get('issued_at'))}</dd>")
    if c["declared_key"] and s == "declared":
        P.append(f"<dt>Declared as</dt><dd>{_e(c['declared_key'])}</dd>")
    if c["reason"]:
        P.append(f"<dt>Not proved</dt><dd>{_e(c['reason'])}</dd>")
    if c["note"]:
        P.append(f"<dt>Note</dt><dd>{_e(c['note'])}</dd>")
    if rep["mode"] == "buyer":
        P.append(f"<dt>Matched</dt><dd>{_e(_matched_text(c) or 'nothing')}</dd>")
    if c["frameworks"]:
        P.append(f"<dt>Topics</dt><dd>{_e(', '.join(c['frameworks']))}</dd>")
    P.append("</dl></div>")
    return "".join(P)


def _columns(cards: list[dict], rep: dict) -> str:
    out = ['<div class="cols">']
    for s in STATUSES:
        cs = [c for c in cards if c["status"] == s]
        out.append(f'<section class="col {s}"><h3><span class="mark {MARK_CLASS[s]}"></span>{_e(LABEL[s])} '
                   f"({len(cs)})</h3>" + ("".join(_card_html(c, rep) for c in cs) or '<p class="empty">None.</p>')
                   + "</section>")
    out.append("</div>")
    return "".join(out)


def _anchor(fid: str) -> str:
    return "fw-" + re.sub(r"[^a-z0-9-]", "-", fid.lower())


def to_html(rep: dict) -> str:
    n = rep["counts"]
    by_n = {c["n"]: c for c in rep["cards"]}
    P = ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
         '<meta name="viewport" content="width=device-width, initial-scale=1">',
         "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
         f"<title>{_e(rep['title'])}</title><style>{CSS}</style></head><body><main>",
         f"<h1>{_e(rep['title'])}</h1>",
         f'<p class="sub">Data as of {_e(rep["as_of"])}. Generated by {_e(rep["generator"])} from an offline scan '
         "of exported platform configuration.</p>",
         f'<p class="note">{_e(DISCLAIMER)}</p>']
    P += [f'<p class="note">{_e(line)}</p>' for line in _signed_lines(rep)]
    P += [f"<p>{_e(headline(rep))}</p>",
          '<p class="sub"><span class="mark seal"></span>proved: derived from a signed, verified scan file '
          '&nbsp; <span class="mark ring"></span>declared: a person\'s statement, not proved '
          '&nbsp; <span class="mark open"></span>unknown: needs an owner</p>',
          f'<nav>Framework topic: <a href="#all">All ({len(rep["cards"])})</a>']
    P += [f'<a href="#{_anchor(f["id"])}">{_e(f["name"])} ({len(f["cards"])})</a>' for f in rep["frameworks"]]
    P += ["</nav>", f'<section class="view" id="all"><h2>All questions: {n["proved"]} proved, {n["declared"]} '
          f'declared, {n["unknown"]} unknown</h2>', _columns(rep["cards"], rep), "</section>"]
    for f in rep["frameworks"]:
        P += [f'<section class="view fw" id="{_anchor(f["id"])}"><h2>{_e(f["name"])}</h2>',
              '<p class="sub">Topic tags reuse requirement ids from the mapping packs; a tag is not a coverage '
              'claim. <a href="#all">Show all</a></p>', _columns([by_n[i] for i in f["cards"]], rep), "</section>"]
    if rep["unused_declared"]:
        P.append(f'<p class="sub">Declared answers not applied to any row: '
                 f'{_e(", ".join(rep["unused_declared"]))}</p>')
    b = rep["proof"]["bundle"]
    P.append("<h2>Evidence</h2>")
    if b:
        P += ["<table><tbody>", f"<tr><th>Bundle</th><td><code>{_e(b['file'])}</code></td></tr>",
              f"<tr><th>Bundle file SHA-256</th><td><code>{_e(b['sha256'])}</code></td></tr>",
              f"<tr><th>Producer</th><td>{_e(b.get('producer'))}</td></tr>",
              f"<tr><th>Signer key(s)</th><td><code>{_e(' and '.join(str(k) for k in b.get('kids') or []))}"
              "</code></td></tr>",
              f"<tr><th>Issued at</th><td>{_e(b.get('issued_at'))}</td></tr>",
              f"<tr><th>Expires at</th><td>{_e(b.get('expires_at'))}</td></tr>",
              f"<tr><th>Proof</th><td>{'on' if rep['proof']['ok'] else 'off: ' + _e(rep['proof']['reason'])}"
              "</td></tr>"]
        if rep["proof"].get("trust_in_scan"):
            P.append(f"<tr><th>Trust keys</th><td>{_e(TRUST_IN_SCAN)}</td></tr>")
        P += [f"<tr><th>{_e(name)}</th><td><code>{_e(sha)}</code> (matches the bundle)</td></tr>"
              for name, sha in sorted(rep["proof"]["sources"].items())]
        P += ["</tbody></table>",
              f"<p>Verify offline from the scan folder, with the producer's public keys obtained from them "
              f"independently in place of {_e(TRUST_PLACEHOLDER)} (not a key file from the scan folder):</p>",
              f"<pre>{_e(_verify_cmd(rep))}</pre>"]
    else:
        P.append("<p>No signed KEL bundle in this scan folder. Rerun <code>tallyward scan</code> with "
                 "<code>--keys</code>.</p>")
    P += [f"<footer>{_e(_bundle_line(rep))} &middot; {_e(rep['generator'])}</footer></main></body></html>", ""]
    return "\n".join(P)


# ------------------------------------------------------------------ write
def _write_text(path: str, text: str, encoding: str, newline: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with open(fd, "w", encoding=encoding, newline=newline) as fh:
        fh.write(text)


def write(scan_dir: str, *, questions_path: str | None = None, declared_path: str | None = None,
          trust_path: str | None = None, out_csv: str | None = None, out_md: str | None = None,
          out_html: str | None = None, title: str | None = None) -> dict:
    outs = [(p, fn, enc) for p, fn, enc in ((out_csv, to_csv, "utf-8-sig"), (out_md, to_markdown, "utf-8"),
                                            (out_html, to_html, "utf-8")) if p]
    for path, _, _ in outs:
        if os.path.islink(path):
            raise AnswersError(f"{path} is a symbolic link; refusing to write through it")
    rep = build(scan_dir, questions_path=questions_path, declared_path=declared_path, trust_path=trust_path,
                title=title)
    for path, fn, enc in outs:
        _write_text(path, fn(rep), enc, "" if fn is to_csv else "\n")
    return rep
