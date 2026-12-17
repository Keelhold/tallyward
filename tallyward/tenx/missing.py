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

from ..openscan.aibom import STALE_DAYS
from ..openscan.exports import NORMALIZERS

FORMAT = "tallyward-missing-inputs"


def _day(s) -> dt.date | None:
    try:
        return dt.date.fromisoformat(str(s)[:10])
    except ValueError:
        return None


def _strs(v) -> list[str]:
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def find(scan_dir: str, today: dt.date | None = None) -> dict:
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
    L += [f"| {_t(q['subject'])} | none given | 0 | We run no AI here (name, role, date): |" for q in m["must_confirm"]]
    L += ["", "| Anything else that runs or calls AI and is not in this table | | | Named here, or none (name, role, date): |", "",
          "The scan maps what it is given. A system no input mentions is not in the report until someone names it here.", ""]
    return "\n".join(L)
