# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Incident replay: a verified, ordered timeline of what each actor did, and why.

    tallyward replay <bundle | custody package | store> --trust trust.json [--actor ID]
        [--from 2026-12-10T09:00:00Z --to 2026-12-10T10:00:00Z] [--correlation-id ID] --out replay

Reads a flight bundle, a custody package or a recorder store, verifies it first, and writes
`replay.md` and `replay.html` (one file, inline CSS, no scripts, no network). Every line of the
timeline says whether its receipt verified. The report flags: problems found by the verifier
(tail truncation, rewritten history, bad signatures), entries not yet covered by a signed
checkpoint, calls with an attempt but no recorded result, and denied or failed actions.

Plain code: no AI is used to build or summarise the timeline. Times are as recorded by the
producer (`ran_at`); the order is the log order, which the hash chain and checkpoints fix.
"""
from __future__ import annotations

import html
import os
from typing import Any

from ..kel import core as kel
from ..kel.receipts import ReceiptImportError, _ts_ms
from ..recorder import bundle as b
from ..recorder import common as c
from . import custody as cu


def load_verified(path: str, trust: kel.TrustStore, allow_unsealed: bool = True) -> tuple[str, dict, list]:
    """(kind, report, items) for a flight bundle, custody package or store folder."""
    if cu.is_custody_package(path):
        rep = cu.verify_custody_dir(path, trust, allow_unsealed=allow_unsealed)
        return "custody package", rep, sorted(rep.pop("_items", []), key=lambda x: x["seq"])
    if b.is_flight_bundle(path):
        rep = b.new_report()
        try:
            man = b.read_manifest(path, trust, c.BUNDLE_FORMAT, None, rep)
            items = b.verify_log(path, trust, rep["producer"], rep["run_id"], allow_unsealed, rep) if man else []
            if man:
                b.check_kel_bundles(path, man, trust, None, [it["record"] for it in items[:rep["covered"]]], rep)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            rep["problems"].append(f"bundle unreadable: {exc}")
            items = []
        rep.pop("_checkpoints", None)
        rep["ok"] = not rep["problems"]
        return "flight bundle", rep, items
    if os.path.isfile(os.path.join(path, "run.json")):
        rep, items = b.verify_store_dir(path, trust, allow_unsealed=allow_unsealed)
        return "recorder store", rep, items
    raise c.RecorderError(f"{path} is not a flight bundle, custody package or recorder store")


def _norm_time(v: str | None) -> str | None:
    if not v:
        return None
    try:
        return _ts_ms(v)
    except ReceiptImportError as exc:
        raise c.RecorderError(f"bad time {v!r}: use RFC 3339, e.g. 2026-12-10T09:00:00Z") from exc


def build_timeline(kind: str, rep: dict, items: list, *, actor: str | None = None, start: str | None = None,
                   end: str | None = None, correlation_id: str | None = None) -> dict:
    t0, t1 = _norm_time(start), _norm_time(end)
    rows, by_call = [], {}
    for it in items:
        r = it["record"]
        d = r.get("data") or {}
        if d.get("call_id"):
            by_call.setdefault((r["actor"]["id"], d["call_id"]), []).append(d.get("phase"))
        if actor and r["actor"]["id"] != actor:
            continue
        if correlation_id and r.get("correlation_id") != correlation_id:
            continue
        if t0 and r["ran_at"] < t0 or t1 and r["ran_at"] > t1:
            continue
        status = "verified" if not it["problems"] and it["covered"] else (
            "not checkpointed" if not it["problems"] else "UNVERIFIED")
        rows.append({"seq": it["seq"], "time": r["ran_at"], "actor": r["actor"]["id"],
                     "actor_type": d.get("actor_type", r["actor"]["type"]),
                     "on_behalf_of": (r.get("on_behalf_of") or {}).get("id"), "action": r["action"],
                     "resource": f"{r['resource']['kind']}:{r['resource']['id']}", "decision": r["decision"],
                     "outcome": r["outcome"], "phase": d.get("phase"), "why": d.get("reason"),
                     "policy": r.get("policy_ref"), "rule_version": r.get("rule_version"),
                     "evidence_class": d.get("evidence_class"), "correlation_id": r.get("correlation_id"),
                     "call_id": d.get("call_id"), "status": status, "problems": it["problems"],
                     "remediation": d.get("remediation"), "posture": d.get("posture")})
    actors: dict[str, dict] = {}
    for row in rows:
        a = actors.setdefault(row["actor"], {"actor_type": row["actor_type"], "receipts": 0, "denied": 0,
                                             "failed": 0, "first": row["time"], "last": row["time"]})
        a["receipts"] += 1
        a["denied"] += row["decision"] == "deny"
        a["failed"] += row["outcome"] == "failure"
        a["first"], a["last"] = min(a["first"], row["time"]), max(a["last"], row["time"])
    flags = list(rep["problems"]) + [w for w in rep["warnings"]]
    open_calls = [f"{a}: call {cid} has an attempt but no recorded result"
                  for (a, cid), phases in by_call.items() if "attempt" in phases and "result" not in phases
                  and (not actor or a == actor)]
    flags += open_calls[:200]
    unverified = sum(1 for r in rows if r["status"] != "verified")
    return {"source_kind": kind, "run_id": rep.get("run_id"), "producer": rep.get("producer"), "verified": rep["ok"],
            "sealed": rep.get("sealed"), "filters": {"actor": actor, "from": t0, "to": t1,
                                                     "correlation_id": correlation_id},
            "rows": rows, "actors": actors, "flags": flags, "unverified_rows": unverified,
            "custody": rep.get("custody", [])}


# ------------------------------------------------------------------ rendering
def _md_cell(v: Any) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")[:300]


def render_markdown(t: dict) -> str:
    out = [f"# Incident replay: run {t['run_id']}", "",
           f"- Source: {t['source_kind']} from producer `{t['producer']}`",
           f"- Verification: **{'PASSED' if t['verified'] else 'FAILED'}**; run sealed: {t['sealed']}",
           f"- Filters: " + (", ".join(f"{k}={v}" for k, v in t["filters"].items() if v) or "none"),
           f"- Timeline rows: {len(t['rows'])}, of which not fully verified: {t['unverified_rows']}", "",
           "Built by plain code from signed receipts; times are as recorded by the producer.", ""]
    if t["flags"]:
        out += ["## Flags", ""] + [f"- {_md_cell(f)}" for f in t["flags"]] + [""]
    out += ["## Actors", "", "| Actor | Type | Receipts | Denied | Failed | First | Last |", "|---|---|---|---|---|---|---|"]
    for a, v in sorted(t["actors"].items()):
        out.append(f"| {_md_cell(a)} | {v['actor_type']} | {v['receipts']} | {v['denied']} | {v['failed']} | "
                   f"{v['first']} | {v['last']} |")
    out += ["", "## Timeline", "",
            "| # | Time (UTC) | Actor | For | Action | Resource | Decision | Outcome | Why / policy | Evidence | Check |",
            "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in t["rows"]:
        why = " ".join(x for x in (r["why"], r["policy"]) if x) or ""
        out.append(f"| {r['seq']} | {r['time']} | {_md_cell(r['actor'])} | {_md_cell(r['on_behalf_of'])} | "
                   f"{_md_cell(r['action'])} | {_md_cell(r['resource'])} | {r['decision']} | {r['outcome']} | "
                   f"{_md_cell(why)} | {r['evidence_class']} | {r['status']} |")
    if t["custody"]:
        out += ["", "## Custody log", ""] + [
            f"- {e.get('at')}: {e.get('action')} by `{e.get('by')}` {e.get('operator') or ''} "
            f"(case {e.get('case_id') or '-'}; {e.get('tool_version')})" for e in t["custody"]]
    return "\n".join(out) + "\n"


# Keelhold system: Hull White, Deepwater text, Keel Verdigris for verified, Signal Red only for failures.
_CSS = (":root{--bg:#f7f8f6;--ink:#0f2a2e;--dim:#5b6f71;--line:#dde5e2;--keel:#2f7d6d;--red:#d23b2a;--deny:#fbefec}"
        "body{font:14px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif;margin:0;"
        "padding:48px clamp(20px,5vw,64px);color:var(--ink);background:var(--bg);font-variant-numeric:tabular-nums}"
        "h1{font-size:26px;font-weight:600;letter-spacing:-.015em;margin:0 0 10px}"
        "h2{font-size:12px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;color:var(--dim);margin:44px 0 10px}"
        "p{margin:0 0 6px;max-width:72em}small{color:var(--dim)}"
        "table{border-collapse:collapse;width:100%}"
        "th,td{border-bottom:1px solid var(--line);padding:10px 14px 10px 0;text-align:left;vertical-align:top}"
        "th{font-size:11.5px;font-weight:600;color:var(--dim);border-bottom-color:var(--ink)}"
        "td:nth-child(6){overflow-wrap:anywhere}"
        "td:nth-child(2),td:nth-child(4),td:nth-child(n+7):not(:nth-child(9)){white-space:nowrap}"
        ".ok{color:var(--keel);font-weight:600}.bad{color:var(--red);font-weight:600}"
        "tr.deny td{background:var(--deny)}tr.deny td:first-child{box-shadow:inset 3px 0 var(--red);padding-left:10px}"
        "tr.fail td{background:var(--deny)}"
        "code{font:12.5px ui-monospace,SFMono-Regular,Consolas,monospace}"
        "@media (prefers-color-scheme:dark){:root{--bg:#0b1d20;--ink:#e6efed;--dim:#8fa5a6;--line:#1d3438;"
        "--keel:#5fb3a1;--red:#ef6b5c;--deny:#2a1a17}}")


def render_html(t: dict) -> str:
    e = html.escape
    rows = []
    for r in t["rows"]:
        cls = "deny" if r["decision"] == "deny" else ("fail" if r["outcome"] == "failure" else "")
        why = " ".join(x for x in (r["why"], r["policy"]) if x) or ""
        st = f'<span class="{"ok" if r["status"] == "verified" else "bad"}">{e(r["status"])}</span>'
        if r["problems"]:
            st += "<br>" + e("; ".join(r["problems"][:3]))
        rows.append(f'<tr class="{cls}"><td>{r["seq"]}</td><td>{e(r["time"])}</td><td>{e(r["actor"])}<br>'
                    f'<small>{e(str(r["actor_type"]))}</small></td><td>{e(str(r["on_behalf_of"] or ""))}</td>'
                    f'<td>{e(r["action"])}</td><td>{e(r["resource"])}</td><td>{e(r["decision"])}</td>'
                    f'<td>{e(r["outcome"])}</td><td>{e(why)}</td><td>{e(str(r["evidence_class"]))}</td><td>{st}</td></tr>')
    actors = "".join(f"<tr><td>{e(a)}</td><td>{e(str(v['actor_type']))}</td><td>{v['receipts']}</td>"
                     f"<td>{v['denied']}</td><td>{v['failed']}</td><td>{e(v['first'])}</td><td>{e(v['last'])}</td></tr>"
                     for a, v in sorted(t["actors"].items()))
    flags = "".join(f"<li>{e(f)}</li>" for f in t["flags"])
    custody = "".join(f"<li>{e(str(x.get('at')))}: {e(str(x.get('action')))} by {e(str(x.get('by')))} "
                      f"{e(str(x.get('operator') or ''))} (case {e(str(x.get('case_id') or '-'))})</li>"
                      for x in t["custody"])
    verdict = '<span class="ok">PASSED</span>' if t["verified"] else '<span class="bad">FAILED</span>'
    filt = ", ".join(f"{k}={v}" for k, v in t["filters"].items() if v) or "none"
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            f"<title>Incident replay {e(str(t['run_id']))}</title><style>{_CSS}</style></head><body>"
            f"<h1>Incident replay: run <code>{e(str(t['run_id']))}</code></h1>"
            f"<p>Source: {e(t['source_kind'])} from producer <code>{e(str(t['producer']))}</code>. Verification: "
            f"{verdict}. Run sealed: {e(str(t['sealed']))}. Filters: {e(filt)}. Rows: {len(t['rows'])} "
            f"({t['unverified_rows']} not fully verified).</p>"
            f"<p><small>Built by plain code from signed receipts; times are as recorded by the producer.</small></p>"
            + (f"<h2>Flags</h2><ul>{flags}</ul>" if flags else "")
            + f"<h2>Actors</h2><table><tr><th>Actor</th><th>Type</th><th>Receipts</th><th>Denied</th><th>Failed</th>"
              f"<th>First</th><th>Last</th></tr>{actors}</table>"
            + "<h2>Timeline</h2><table><tr><th>#</th><th>Time (UTC)</th><th>Actor</th><th>For</th><th>Action</th>"
              "<th>Resource</th><th>Decision</th><th>Outcome</th><th>Why / policy</th><th>Evidence</th>"
              f"<th>Check</th></tr>{''.join(rows)}</table>"
            + (f"<h2>Custody log</h2><ul>{custody}</ul>" if custody else "") + "</body></html>\n")


def write_replay(path: str, trust: kel.TrustStore, out: str, **filters) -> dict:
    kind, rep, items = load_verified(path, trust)
    t = build_timeline(kind, rep, items, **filters)
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "replay.md"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render_markdown(t))
    with open(os.path.join(out, "replay.html"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render_html(t))
    return t
