# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Usage meter: monitored AI assets per tenant per month, for partner billing in
arrears. It only counts; it never charges, stores card data or calls a payment
service.

Billable unit (proposal, to test with partners): a "monitored AI asset-month"
is one distinct AI asset seen in at least one scan of that tenant during the
calendar month. Asset ids are stored as truncated SHA-256 hashes, so the meter
file can go to a partner without naming the client's agents.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re

FORMAT = "tallyward-usage"
_MONTH = re.compile(r"^\d{4}-\d{2}$")
_TENANT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")


def _h(asset_id: str) -> str:
    return hashlib.sha256(asset_id.encode("utf-8")).hexdigest()[:20]


def record(path: str, tenant: str, asset_ids: list[str], day: str | None = None, source: str = "scan") -> dict:
    if not _TENANT.fullmatch(tenant or ""):
        raise ValueError(f"bad tenant name {tenant!r}")
    day = day or dt.date.today().isoformat()
    dt.date.fromisoformat(day)
    entry = {"format": FORMAT, "tenant": tenant, "day": day, "source": source,
             "count": len(set(asset_ids)), "assets": sorted({_h(a) for a in asset_ids})}
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry


def report(path: str, month: str) -> dict:
    if not _MONTH.fullmatch(month or ""):
        raise ValueError("month must be YYYY-MM")
    tenants: dict[str, dict] = {}
    bad = 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                e = json.loads(line)
                if e.get("format") != FORMAT or not str(e.get("day", "")).startswith(month):
                    continue
                t = tenants.setdefault(e["tenant"], {"ids": set(), "days": {}})
                t["ids"].update(e["assets"])
                t["days"][e["day"]] = max(t["days"].get(e["day"], 0), int(e["count"]))
            except (ValueError, KeyError, TypeError):
                bad += 1
    out = {"format": "tallyward-usage-report", "month": month, "unit": "monitored AI asset-month",
           "billing": "in arrears; this report counts only, no payment is taken", "skipped_lines": bad,
           "tenants": {}}
    for name, t in sorted(tenants.items()):
        out["tenants"][name] = {"monitored_assets": len(t["ids"]), "peak_daily": max(t["days"].values()),
                                "days_observed": len(t["days"])}
    out["total_monitored_assets"] = sum(t["monitored_assets"] for t in out["tenants"].values())
    return out
