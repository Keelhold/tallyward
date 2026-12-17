# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""What the scan was not given.

A scan can only map the exports it receives. This reads the inventory it produced and
names what the inputs themselves say is absent: things an export points to that no
export describes, empty or old exports, and supported platforms nobody exported.
It ends in a sign-off sheet, one line per platform, for the people who own each one.
It cannot know about a system that no input mentions; the sheet is where a person says so.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import html
import os
import re

from ..openscan.aibom import STALE_DAYS
from ..openscan.exports import NORMALIZERS

FORMAT = "tallyward-missing-inputs"

# Names a document, diagram or config file may use for somewhere AI runs: (line id, pattern, export that would describe it).
# Distinct names match anywhere, in any case, so OPENAI_API_KEY, ChatOpenAI and langchain_openai all count. Names that are also
# everyday words (bedrock, gemini, mistral, cohere, claude, copilot) match only capitalised or in code form. It over-reports by
# design: a wrong line is struck out by a person, a missed one is never seen.
MENTIONS = {
    "Amazon Bedrock": ("bedrock", r"(?-i:Bedrock|BEDROCK|bedrock(?=[-_:]|\.[a-z])|(?<=[-_.:])bedrock)", "bedrock"),
    "Google Vertex AI": ("vertex", r"vertex[\s_-]?ai|(?-i:\bVertex\b|Gemini|GEMINI|gemini(?=[-_:\d]|\.[a-z]))", "vertex"),
    "Azure AI": ("azure_ai", r"azure[\s_-]?open[\s_-]?ai|azure[\s_-]ai\b|ai[\s_-]foundry|azure[\s_-]?(ml|machine learning)\b|cognitiveservices", "azure_ai"),
    "Microsoft Entra": ("entra", r"(?-i:\bEntra\b|ENTRA)|azure[\s_-]?ad\b|\baad\b|azuread", "entra"),
    "Okta": ("okta", r"(?<![a-z])okta(?![a-z])", "okta"),
    "GitHub": ("github", r"github", "github"),
    "OpenAI": ("openai", r"(?<!azure)(?<!azure[\s_-])open[\s_-]?ai(?![a-z])|chat[\s-]?gpt|\bgpt-?[345o]", None),
    "Anthropic": ("anthropic", r"anthropic|(?-i:Claude|CLAUDE|claude(?=[-_:\d]|\.[a-z]))", None),
    "Microsoft Copilot": ("copilot", r"(?-i:Copilot|COPILOT)", None),
    "Amazon SageMaker or Amazon Q": ("aws-ai", r"sagemaker|\bamazon q\b", None),
    "Salesforce Agentforce": ("agentforce", r"agentforce|einstein[\s_-](gpt|copilot)", None),
    "ServiceNow": ("servicenow", r"servicenow|now assist", None),
    "Snowflake Cortex": ("cortex", r"snowflake[\s_-]cortex|(?-i:Cortex AI)", None),
    "Databricks": ("databricks", r"databricks", None),
    "IBM watsonx": ("watsonx", r"watsonx", None),
    "Hugging Face": ("huggingface", r"hugging[\s_-]?face", None),
    "Cohere": ("cohere", r"(?-i:\bCohere\b|COHERE|cohere(?=[-_:]|\.[a-z]))", None),
    "Mistral": ("mistral", r"(?-i:Mistral AI|MISTRAL|mistral(?=[-_:]|\.[a-z]))|mistralai", None),
    "Meta Llama, Groq, DeepSeek or Perplexity": ("other-models", r"\bllama[\s-]?\d|llama[-_]|\bgroq\b|deepseek|perplexity", None),
    "Ollama": ("ollama", r"ollama", None),
    "LangChain": ("langchain", r"lang(chain|graph|smith)", None),
    "Zapier or n8n": ("zapier-n8n", r"zapier|\bn8n\b", None),
    "Notion AI or Glean": ("notion-glean", r"notion ai|(?-i:\bGlean\b)", None),
    "Cursor": ("cursor", r"(?-i:\bCursor\b(?= (AI|IDE|editor|rules))|\.cursor/|cursorrules)", None),
}
_MENTION = {k: re.compile(v[1], re.I) for k, v in MENTIONS.items()}
MAX_DOCS = 2000
JUNK = ("thumbs.db", "desktop.ini")     # files an operating system leaves in a folder; not the customer's documents


def _flat(text: str) -> str:
    """Markup and line breaks between two words of one name must not hide it: 'Azure<br>OpenAI' reads as 'Azure OpenAI'."""
    return " ".join(re.sub(r"</?(br|div|span|p|b|i|u|font|tspan|text)\b[^<>]{0,300}>", " ", html.unescape(html.unescape(text)), flags=re.I).split())


def mentions(paths: list[str]) -> dict:
    """Which names the customer's own documents and diagrams use, by file; the files that could not be read; and the
    files that were read and held no text at all (a scanned page reads as nothing, and must not pass for 'checked')."""
    from . import questionnaire
    files = []
    for p in paths:
        if os.path.isdir(p):
            files += [(os.path.join(d, n), os.path.relpath(os.path.join(d, n), p).replace(os.sep, "/"))
                      for d, _, names in os.walk(p) for n in sorted(names)]
        elif os.path.isfile(p):
            files.append((p, os.path.basename(p)))
        else:
            raise ValueError(f"{p} does not exist")
    files = [(f, rel) for f, rel in files if not os.path.basename(f).startswith((".", "~$")) and os.path.basename(f).lower() not in JUNK]
    if len(files) > MAX_DOCS:
        raise ValueError(f"{len(files)} documents given; the limit is {MAX_DOCS}")
    seen, unread, empty = {}, [], []
    for f, rel in files:
        try:
            text = _flat("\n".join(questionnaire.read(f)))
        except (OSError, ValueError) as exc:
            unread.append(f"{rel}: {str(exc).split(': ', 1)[-1]}")
            continue
        if sum(ch.isalnum() for ch in text[:20000]) < 20:
            empty.append(rel)
        for name, rx in _MENTION.items():
            if rx.search(text):
                seen.setdefault(name, []).append(rel)
    return {"read": len(files) - len(unread), "seen": seen, "unread": unread, "empty": empty}



def _day(s) -> dt.date | None:
    try:
        return dt.date.fromisoformat(str(s)[:10])
    except ValueError:
        return None


def _strs(v) -> list[str]:
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def find(scan_dir: str, today: dt.date | None = None, docs: list[str] | None = None) -> dict:
    path = os.path.join(scan_dir, "aibom.json")
    with open(path, "rb") as fh:
        raw = fh.read()
    try:
        bom = json.loads(raw)
        assets = bom.get("assets", [])
        assets = list(assets.values()) if isinstance(assets, dict) else assets
        ids = {a["id"] for a in assets}
        sources = [{"platform": str(s["platform"]), "file": str(s["file"]), "sha256": str(s.get("sha256") or ""),
                    "exported_at": s.get("exported_at"), "assets": max(0, int(s.get("assets") or 0))} for s in bom.get("sources", [])]
        refs = sorted((str(a["id"]), r) for a in assets for r in set(_strs(a.get("uses")) + _strs(a.get("delegates_to"))) - ids)
    except (ValueError, TypeError, AttributeError, KeyError, OverflowError, RecursionError) as exc:
        raise ValueError(f"{path}: not a Tallyward inventory ({type(exc).__name__}: {exc})") from None
    given = {s["platform"] for s in sources}
    dates = [d for d in (_day(s["exported_at"]) for s in sources) if d]
    today = today or dt.datetime.now(dt.timezone.utc).date()    # exports are stamped in UTC
    past = [d for d in dates if d <= today]
    as_of = _day(bom.get("as_of")) or (max(past) if past else None)    # no scan date: judge age against the newest input
    hard, ask = [], []
    for owner, ref in refs:
        plat = ref.split(":", 1)[0]
        why = "that platform was not exported" if plat in NORMALIZERS and plat not in given else \
            "its export does not describe it"
        hard.append({"kind": "points_outside", "subject": ref,
                     "ask": f"{owner} uses {ref}, which is in no export ({why}). Export it or say it is gone."})
    for s in sources:
        d = _day(s["exported_at"])
        if not s["assets"]:
            hard.append({"kind": "empty_export", "subject": s["file"],
                         "ask": f"{s['file']} ({s['platform']}) holds nothing the scan could read. "
                                "Check the export ran with enough rights."})
        if d is None:
            hard.append({"kind": "undated_export", "subject": s["file"],
                         "ask": f"{s['file']} carries no export date, so its age cannot be shown."})
        elif d > today:
            hard.append({"kind": "future_export", "subject": s["file"],
                         "ask": f"{s['file']} is dated {d}, which has not happened yet. Export it again."})
        elif as_of and (as_of - d).days >= STALE_DAYS:
            hard.append({"kind": "old_export", "subject": s["file"],
                         "ask": f"{s['file']} is {(as_of - d).days} days older than the scan date ({as_of}). Export it again."})
    for plat in sorted(set(NORMALIZERS) - given):
        ask.append({"kind": "not_given", "subject": plat,
                    "ask": f"No {plat} export was given. Add one, or have its owner confirm no AI runs there."})
    for q in ask:
        q["line"] = q["subject"]
    documents = None
    if docs:
        d = mentions(docs)
        documents = {"read": d["read"], "unread": len(d["unread"]), "no_text": len(d["empty"]), "named_a_platform": len({f for w in d["seen"].values() for f in w})}
        for u in d["unread"]:
            hard.append({"kind": "unread_document", "subject": u.split(":", 1)[0], "ask": f"Could not read {u}. Give it in another form."})
        for f in d["empty"]:
            hard.append({"kind": "no_text_document", "subject": f,
                         "ask": f"{f} was opened but holds no text the scan can read (a scanned page or a picture?). Give the text, or name what it shows."})
        for name, where in d["seen"].items():
            line, _, plat = MENTIONS[name]
            files = ", ".join(where[:5]) + (f" and {len(where) - 5} more" if len(where) > 5 else "")
            if plat is None:
                ask.append({"kind": "mentioned", "subject": name, "line": line, "files": where,
                            "ask": f"{name} is named in {files}. The scan reads no export for it: its owner lists what runs there."})
            elif plat not in given:
                q = next(x for x in ask if x["subject"] == plat)
                q["files"] = where
                q["ask"] = f"{name} is named in {files}, but no {plat} export was given. Add one, or have its owner confirm no AI runs there."
    return {"format": FORMAT, "format_version": 1, "org": bom.get("org"), "as_of": bom.get("as_of"),
            "inventory_sha256": hashlib.sha256(raw).hexdigest(), "given": sources, "must_fix": hard, "must_confirm": ask,
            "documents": documents}


def _t(v) -> str:
    """Export-controlled text for the sheet: one line, and unable to start a heading, a table cell, code, a link or an image."""
    s = str("" if v is None else v).replace("|", "/").replace("`", "'").replace("#", "").replace("<", "&lt;")
    return " ".join(s.replace("[", "(").replace("]", ")").replace("*", "").split())


def to_markdown(m: dict) -> str:
    L = [f"# Inputs and sign-off: {_t(m['org'])}", "",
         f"Inventory as of {_t(m['as_of'])}, SHA-256 `{m['inventory_sha256']}`. A signature below covers that inventory only.", ""]
    if m["must_fix"]:
        L += ["## To fix before the report", ""] + [f"- {_t(q['ask'])}" for q in m["must_fix"]] + [""]
    L += ["## Sign-off, one line per platform", "",
          "| Platform | Input | Assets found | The list is complete (name, role, date) |", "|---|---|---|---|"]
    L += [f"| {_t(g['platform'])} | {_t(g['file'])} {_t(g['sha256'])[:12]} | {g['assets']} | |" for g in m["given"]]
    for q in m["must_confirm"]:
        named = f"named in {_t(', '.join(q['files'][:5]))}; " if q.get("files") else ""
        L.append(f"| {_t(q['subject'])}{'' if q['line'] == q['subject'] else ' (line ' + q['line'] + ')'} | {named}no export read | 0 | " +
                 ("What runs there, listed by its owner (name, role, date): |" if q["kind"] == "mentioned"
                  else "We run no AI here (name, role, date): |"))
    L += ["", "| Anything else that runs or calls AI and is not in this table | | | Named here, or none (name, role, date): |", "",
          "The scan maps what it is given. A system no input mentions is not in the report until someone names it here.", ""]
    return "\n".join(L)


# ------------------------------------------------------------------ signed sign-off
SIGNOFF_FORMAT = "tallyward-signoff"
SAVED = "missing.json"      # what `tallyward missing` last found, kept in the scan folder so the sign-off check covers the same lines
OTHER = "anything-else"     # the line for what no input mentions
SAYS = {"complete": "The list of AI on this platform is complete.", "none": "We run no AI on this platform.",
        "listed": "What runs there is listed for the reviewer, or nothing runs there.",
        "nothing-else": "Nothing else here runs or calls AI."}


def _safe(line: str) -> str:
    if not isinstance(line, str) or not line or any(not (ch.isalnum() or ch in "_-") for ch in line) or len(line) > 64:
        raise ValueError(f"line name {line!r}: letters, digits, _ and - only")
    return line


def save(scan_dir: str, m: dict) -> None:
    with open(os.path.join(scan_dir, SAVED), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(m, indent=2, sort_keys=True) + "\n")


def lines(scan_dir: str) -> tuple[dict, dict, int]:
    """Every line of the sheet and what its signer must say; plus the count of inputs still to fix.

    Lines that came from documents exist only in what `missing --docs` saved; they count while that file is for this inventory."""
    m = find(scan_dir)
    want = {g["platform"]: "complete" for g in m["given"]}
    want.update({q["line"]: "none" for q in m["must_confirm"]})
    fix = len(m["must_fix"])
    try:
        with open(os.path.join(scan_dir, SAVED), "rb") as fh:
            saved = json.loads(fh.read(8 * 1024 * 1024))
        if saved.get("inventory_sha256") == m["inventory_sha256"]:
            for q in saved.get("must_confirm", []):
                if q.get("kind") == "mentioned" and q.get("line") in {v[0] for v in MENTIONS.values()}:
                    want[q["line"]] = "listed"
            fix += sum(1 for q in saved.get("must_fix", []) if q.get("kind") in ("unread_document", "no_text_document"))
    except FileNotFoundError:
        pass
    except (OSError, ValueError, AttributeError, TypeError, RecursionError):
        raise ValueError(f"{os.path.join(scan_dir, SAVED)}: unreadable; run `tallyward missing` again") from None
    want[OTHER] = "nothing-else"
    for line in want:
        _safe(line)
    return m, want, fix


def sign_off(scan_dir: str, platform: str, name: str, role: str, key_dir: str, *, none: bool = False,
             replace: bool = False, producer: str = "tallyward", at: str | None = None) -> str:
    """One owner signs one line of the sheet, bound to this exact inventory. The key proves who held the key, not who typed."""
    from ..kel import core as kel
    m, want, _ = lines(scan_dir)
    if platform not in want:
        raise ValueError(f"{platform!r} is not a line of this sheet; the lines are: {', '.join(want)}")
    if none != (want[platform] == "none"):
        raise ValueError(f"{platform} was not exported: add an export, or sign with --none" if want[platform] == "none"
                         else f"{platform} cannot be signed as running no AI: {SAYS[want[platform]].lower()[:-1]} is what its line says")
    if not name.strip() or not role.strip():
        raise ValueError("a sign-off needs a name and a role")
    path = os.path.join(scan_dir, "signoffs", f"{platform}.json")
    if os.path.exists(path) and not replace:
        raise ValueError(f"{platform} is already signed ({path}); pass --replace to sign it again")
    st = {"format": SIGNOFF_FORMAT, "format_version": 1, "org": m["org"], "inventory_sha256": m["inventory_sha256"],
          "platform": platform, "says": want[platform], "name": " ".join(name.split())[:120],
          "role": " ".join(role.split())[:120], "at": at or kel.ts()}
    data = kel.canonical_json(st)
    doc = {"statement": st, "signature": kel.sign_blob(data, kel.load_signers(key_dir), producer, f"signoff-{platform}")}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(kel.dumps(doc))
    return path


def check_signoffs(scan_dir: str, trust_path: str, *, producer: str = "tallyward") -> dict:
    """Which lines of the sheet carry a valid signature over THIS inventory, and which are still open."""
    from ..kel import core as kel
    m, want, fix = lines(scan_dir)
    trust = kel.TrustStore.load(trust_path)
    signed, open_ = [], []
    for line, says in want.items():
        why = None
        try:
            with open(os.path.join(scan_dir, "signoffs", f"{line}.json"), "rb") as fh:
                doc = kel.strict_loads(fh.read(1024 * 1024))
            st, sig = doc["statement"], doc["signature"]
            if not all(isinstance(st.get(k), str) and st[k] for k in ("name", "role", "at")):
                why = "unreadable sign-off file"
            elif kel.verify_blob(kel.canonical_json(st), sig, trust, producer):
                why = "signature does not verify"
            elif any(trust.key_problems(x["kid"], st["at"]) for x in sig["signatures"]) or st["at"] > kel.ts():
                why = "signed with a key that was not valid at the time it states"
            elif sig.get("name") != f"signoff-{line}" or st.get("platform") != line or st.get("format") != SIGNOFF_FORMAT:
                why = "signed for something else"
            elif st.get("inventory_sha256") != m["inventory_sha256"]:
                why = "signed for an earlier inventory; the scan changed since"
            elif st.get("says") != says:
                why = "says the wrong thing for this line"
        except FileNotFoundError:
            why = "not signed"
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            why = "unreadable sign-off file"
        if why:
            open_.append({"platform": line, "why": why})
        else:
            signed.append({"platform": line, "says": st["says"], "name": st["name"], "role": st["role"], "at": st["at"]})
    return {"format": "tallyward-signoff-check", "inventory_sha256": m["inventory_sha256"], "signed": signed, "open": open_,
            "must_fix": fix}
