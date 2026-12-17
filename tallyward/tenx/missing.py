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
import os
import re

from ..openscan.aibom import STALE_DAYS
from ..openscan.exports import NORMALIZERS

FORMAT = "tallyward-missing-inputs"

# Names a document or diagram may use for somewhere AI runs, and the export that would describe it (None: no export exists).
MENTIONS = {
    "Amazon Bedrock": (r"\bbedrock\b", "bedrock"),
    "Google Vertex AI": (r"\bvertex\s*ai\b|\bgemini\b", "vertex"),
    "Azure AI": (r"\bazure\s+open\s*ai\b|\bazure\s+ai\b|\bai\s+foundry\b", "azure_ai"),
    "Microsoft Entra": (r"\bentra\b|\bazure\s+ad\b", "entra"),
    "Okta": (r"\bokta\b", "okta"),
    "GitHub": (r"\bgithub\b", "github"),
    "OpenAI": (r"(?<!azure )\bopen\s?ai\b|\bchatgpt\b", None),
    "Anthropic": (r"\banthropic\b|\bclaude\b", None),
    "Microsoft Copilot": (r"\bcopilot\b", None),
    "Salesforce Agentforce": (r"\bagentforce\b|\beinstein\s+(gpt|copilot)\b", None),
    "ServiceNow": (r"\bservicenow\b|\bnow\s+assist\b", None),
    "Snowflake Cortex": (r"\bsnowflake\s+cortex\b|\bcortex\s+ai\b", None),
    "Databricks": (r"\bdatabricks\b", None),
    "Hugging Face": (r"\bhugging\s?face\b", None),
    "Cohere": (r"\bcohere\b", None),
    "Mistral": (r"\bmistral\b", None),
    "Ollama": (r"\bollama\b", None),
    "LangChain": (r"\blang(chain|graph|smith)\b", None),
    "Zapier or n8n": (r"\bzapier\b|\bn8n\b", None),
}
_MENTION = {k: re.compile(v[0], re.I) for k, v in MENTIONS.items()}
MAX_DOCS = 2000


def mentions(paths: list[str]) -> tuple[dict, list[str]]:
    """Which names the customer's own documents and diagrams use, by file; and the files that could not be read."""
    from . import questionnaire
    files = []
    for p in paths:
        if os.path.isdir(p):
            files += [os.path.join(d, n) for d, _, names in os.walk(p) for n in sorted(names)]
        else:
            files.append(p)
    if len(files) > MAX_DOCS:
        raise ValueError(f"{len(files)} documents given; the limit is {MAX_DOCS}")
    seen, unread = {}, []
    for f in files:
        try:
            text = "\n".join(questionnaire.read(f))
        except (OSError, ValueError) as exc:
            unread.append(f"{os.path.basename(f)}: {str(exc).split(': ', 1)[-1]}")
            continue
        for name, rx in _MENTION.items():
            if rx.search(text):
                seen.setdefault(name, []).append(os.path.basename(f))
    return seen, unread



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
    except (ValueError, TypeError, AttributeError, KeyError, OverflowError) as exc:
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
    if docs:
        seen, unread = mentions(docs)
        for u in unread:
            hard.append({"kind": "unread_document", "subject": u.split(":", 1)[0], "ask": f"Could not read {u}. Give it in another form."})
        for name, where in seen.items():
            plat, files = MENTIONS[name][1], ", ".join(where[:5]) + (f" and {len(where) - 5} more" if len(where) > 5 else "")
            if plat is None:
                ask.append({"kind": "mentioned", "subject": name, "files": where,
                            "ask": f"{name} is named in {files}. The scan reads no export for it: its owner lists what runs there."})
            elif plat not in given:
                q = next(x for x in ask if x["subject"] == plat)
                q["files"] = where
                q["ask"] = f"{name} is named in {files}, but no {plat} export was given. Add one, or have its owner confirm no AI runs there."
    return {"format": FORMAT, "format_version": 1, "org": bom.get("org"), "as_of": bom.get("as_of"),
            "inventory_sha256": hashlib.sha256(raw).hexdigest(), "given": sources, "must_fix": hard, "must_confirm": ask}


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
        L.append(f"| {_t(q['subject'])} | {named}no export read | 0 | " +
                 ("What runs there, listed by its owner (name, role, date): |" if q["kind"] == "mentioned"
                  else "We run no AI here (name, role, date): |"))
    L += ["", "| Anything else that runs or calls AI and is not in this table | | | Named here, or none (name, role, date): |", "",
          "The scan maps what it is given. A system no input mentions is not in the report until someone names it here.", ""]
    return "\n".join(L)


# ------------------------------------------------------------------ signed sign-off
SIGNOFF_FORMAT = "tallyward-signoff"
SAYS = {"complete": "The list of AI on this platform is complete.", "none": "We run no AI on this platform."}
OTHER = "anything-else"     # the line for what no input mentions


def _safe(platform: str) -> str:
    if not isinstance(platform, str) or not platform or any(not (ch.isalnum() or ch in "_-") for ch in platform) or len(platform) > 64:
        raise ValueError(f"platform name {platform!r}: letters, digits, _ and - only")
    return platform


def sign_off(scan_dir: str, platform: str, name: str, role: str, key_dir: str, *, none: bool = False,
             producer: str = "tallyward", at: str | None = None) -> str:
    """One owner signs for one platform, bound to this exact inventory. The key proves who held the key, not who typed."""
    from ..kel import core as kel
    m = find(scan_dir)
    given = {g["platform"] for g in m["given"]}
    _safe(platform)
    if platform != OTHER and platform not in NORMALIZERS:
        raise ValueError(f"unknown platform {platform!r}; known: {', '.join(sorted(NORMALIZERS))}, {OTHER}")
    if none and platform in given:
        raise ValueError(f"{platform} was exported and has assets on file; it cannot be signed as running no AI")
    if not none and platform != OTHER and platform not in given:
        raise ValueError(f"no {platform} export was given; add one, or sign with --none")
    if not name.strip() or not role.strip():
        raise ValueError("a sign-off needs a name and a role")
    st = {"format": SIGNOFF_FORMAT, "format_version": 1, "org": m["org"], "inventory_sha256": m["inventory_sha256"],
          "platform": platform, "says": "none" if none else "complete", "name": " ".join(name.split())[:120],
          "role": " ".join(role.split())[:120], "at": at or kel.ts()}
    data = kel.canonical_json(st)
    doc = {"statement": st, "signature": kel.sign_blob(data, kel.load_signers(key_dir), producer, f"signoff-{platform}")}
    d = os.path.join(scan_dir, "signoffs")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, f"{platform}.json")
    with open(path, "wb") as fh:
        fh.write(kel.dumps(doc))
    return path


def check_signoffs(scan_dir: str, trust_path: str, *, producer: str = "tallyward") -> dict:
    """Which lines of the sheet carry a valid signature over THIS inventory, and which are still open."""
    from ..kel import core as kel
    m = find(scan_dir)
    trust = kel.TrustStore.load(trust_path)
    need = [g["platform"] for g in m["given"]] + [q["subject"] for q in m["must_confirm"]] + [OTHER]
    signed, open_ = [], []
    for platform in dict.fromkeys(need):
        path = os.path.join(scan_dir, "signoffs", f"{_safe(platform)}.json")
        why = None
        try:
            with open(path, "rb") as fh:
                doc = kel.strict_loads(fh.read(1024 * 1024))
            st = doc["statement"]
            if kel.verify_blob(kel.canonical_json(st), doc["signature"], trust, producer):
                why = "signature does not verify"
            elif doc["signature"].get("name") != f"signoff-{platform}" or st.get("platform") != platform or st.get("format") != SIGNOFF_FORMAT:
                why = "signed for something else"
            elif st.get("inventory_sha256") != m["inventory_sha256"]:
                why = "signed for an earlier inventory; the scan changed since"
            elif st.get("says") != ("complete" if platform in {g["platform"] for g in m["given"]} or platform == OTHER else "none"):
                why = "says the wrong thing for this platform"
        except FileNotFoundError:
            why = "not signed"
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            why = "unreadable sign-off file"
        if why:
            open_.append({"platform": platform, "why": why})
        else:
            signed.append({"platform": platform, "says": st["says"], "name": st["name"], "role": st["role"], "at": st["at"]})
    return {"format": "tallyward-signoff-check", "inventory_sha256": m["inventory_sha256"], "signed": signed, "open": open_,
            "must_fix": len(m["must_fix"])}
