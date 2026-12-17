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


def find(scan_dir: str) -> dict:
    path = os.path.join(scan_dir, "aibom.json")
    with open(path, "rb") as fh:
        raw = fh.read()
    bom = json.loads(raw)
    assets = bom.get("assets", [])
    assets = list(assets.values()) if isinstance(assets, dict) else assets
    ids = {a["id"] for a in assets}
    sources = bom.get("sources", [])
    given = {s["platform"] for s in sources}
    as_of = _day(bom.get("as_of"))
    hard, ask = [], []
    for a in sorted(assets, key=lambda x: x["id"]):
        for ref in sorted(set(a.get("uses", []) + a.get("delegates_to", [])) - ids):
            plat = ref.split(":", 1)[0]
            why = "that platform was not exported" if plat in NORMALIZERS and plat not in given else \
                "its export does not describe it"
            hard.append({"kind": "points_outside", "subject": ref,
                         "ask": f"{a['id']} uses {ref}, which is in no export ({why}). Export it or say it is gone."})
    for s in sources:
        d = _day(s.get("exported_at"))
        if not s.get("assets"):
            hard.append({"kind": "empty_export", "subject": s["file"],
                         "ask": f"{s['file']} ({s['platform']}) holds nothing the scan could read. "
                                "Check the export ran with enough rights."})
        if d is None:
            hard.append({"kind": "undated_export", "subject": s["file"],
                         "ask": f"{s['file']} carries no export date, so its age cannot be shown."})
        elif as_of and (as_of - d).days >= STALE_DAYS:
            hard.append({"kind": "old_export", "subject": s["file"],
                         "ask": f"{s['file']} was exported {(as_of - d).days} days before the newest input. Export it again."})
    for plat in sorted(set(NORMALIZERS) - given):
        ask.append({"kind": "not_given", "subject": plat,
                    "ask": f"No {plat} export was given. Add one, or have its owner confirm no AI runs there."})
    return {"format": FORMAT, "format_version": 1, "org": bom.get("org"), "as_of": bom.get("as_of"),
            "inventory_sha256": hashlib.sha256(raw).hexdigest(),
            "given": [{"platform": s["platform"], "file": s["file"], "sha256": s.get("sha256"),
                       "exported_at": s.get("exported_at"), "assets": s.get("assets", 0)} for s in sources],
            "must_fix": hard, "must_confirm": ask}


def to_markdown(m: dict) -> str:
    L = [f"# Inputs and sign-off: {m['org']}", "",
         f"Inventory as of {m['as_of']}, SHA-256 `{m['inventory_sha256']}`. A signature below covers that inventory only.", ""]
    if m["must_fix"]:
        L += ["## To fix before the report", ""] + [f"- {q['ask']}" for q in m["must_fix"]] + [""]
    L += ["## Sign-off, one line per platform", "",
          "| Platform | Input | Assets found | The list is complete (name, role, date) |", "|---|---|---|---|"]
    L += [f"| {g['platform']} | `{g['file']}` `{(g['sha256'] or '')[:12]}` | {g['assets']} | |" for g in m["given"]]
    L += [f"| {q['subject']} | none given | 0 | We run no AI here (name, role, date): |" for q in m["must_confirm"]]
    L += ["", "| Anything else that runs or calls AI and is not in this table | | | Named here, or none (name, role, date): |", "",
          "The scan maps what it is given. A system no input mentions is not in the report until someone names it here.", ""]
    return "\n".join(L)
