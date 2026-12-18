# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""`tallyward readiness-report`: turn a `tallyward scan` output folder into a
shareable single-file HTML report and a Markdown twin.

Sections: executive summary, AI agent/model inventory (ghost-agent candidates
flagged), gap table against the mapping packs, risk register, ranked fix plan,
and the KEL evidence bundle (embedded, with its SHA-256 and offline verify
steps). Mappings are indicative and not a conformity assessment.

Offline and self-contained: inline CSS only, no scripts, no external
resources. Every value read from scan output is HTML-escaped.
"""
from __future__ import annotations

import hashlib
import html
import re
import json
import os

from .. import __version__
from ..kel import core as kel
from . import packs as packs_mod
from .controls import CONTROL_BY_ID, ISO_NOTE

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4, "info": 4}
DISCLAIMER = ("Framework and mapping-pack links are indicative, not a conformity assessment. They show which "
              "Tallyward checks relate to a requirement for the systems in the exports; they are not an audit "
              "opinion and no auditor has accepted them.")
REPO = "invictra.dev"  # the project home, named in report footers
FIX = {
    "TW-INV-01": "Export every platform that hosts AI agents and rerun the scan so the inventory is complete.",
    "TW-OWN-01": "Assign an active human owner to each listed agent in its platform; disable agents nobody claims.",
    "TW-PRIV-01": "Revoke OAuth grants unused for 90+ days; grant again only what is still needed.",
    "TW-TOXIC-01": "For each ghost-agent candidate confirm it should exist, then revoke its grants or assign an "
                   "owner and narrow its scopes.",
    "TW-SUPPLY-01": "Pin or verify the MCP servers used by agents that can write (`tallyward pin`), or remove them.",
    "TW-EXEC-01": "Require human approval before these agents run code.",
    "TW-A2A-01": "Authenticate agent-to-agent calls (signed tokens or mutual TLS).",
    "TW-MEM-01": "Stop writing agent memory from external sources, or validate and isolate what is written.",
    "TW-CRED-01": "Give each agent its own credential and rotate the shared one.",
    "TW-DATA-01": "Block tools outside the organization for agents that handle sensitive data, or route them "
                  "through an approved gateway.",
    "TW-LOG-01": "Turn on activity logging for agents with no recorded activity and include it in the export.",
}


class ReportError(ValueError):
    pass


def _read(path: str):
    try:
        with open(path, "rb") as fh:
            return json.loads(fh.read())
    except FileNotFoundError:
        raise ReportError(f"{path} not found: run `tallyward scan` first and pass its --out folder") from None
    except ValueError as exc:
        raise ReportError(f"{path} is not valid JSON: {exc}") from None


def _latest_bundle(scan_dir: str) -> str | None:
    chain_path = os.path.join(scan_dir, "evidence-chain.json")
    if os.path.isfile(chain_path):
        chain = _read(chain_path)
        links = chain.get("links", chain) if isinstance(chain, dict) else chain
        if isinstance(links, list) and links and isinstance(links[-1], dict):
            p = os.path.join(scan_dir, "bundles", f"{links[-1].get('bundle_id')}.kel.json")
            if os.path.isfile(p):
                return p
    bdir = os.path.join(scan_dir, "bundles")
    if os.path.isdir(bdir):
        names = sorted(n for n in os.listdir(bdir) if n.endswith(".kel.json"))
        if names:
            return os.path.join(bdir, names[-1])
    return None


def _evidence(scan_dir: str, trust_path: str | None) -> dict | None:
    path = _latest_bundle(scan_dir)
    if not path:
        return None
    with open(path, "rb") as fh:
        raw = fh.read()
    doc = kel.strict_loads(raw)
    st = doc["statement"]
    ev = {"file": os.path.relpath(path, scan_dir).replace(os.sep, "/"), "sha256": hashlib.sha256(raw).hexdigest(),
          "digest": kel.statement_digest(st), "bundle_id": st["bundle_id"], "issued_at": st["issued_at"],
          "expires_at": st.get("expires_at"), "kel_version": doc["kel_version"], "records": len(st["records"]),
          "raw": raw.decode("utf-8"), "verified": None, "problems": []}
    if trust_path:
        r = kel.verify_bundle(raw, kel.TrustStore.load(trust_path), evidence_dir=os.path.join(scan_dir, "evidence"))
        ev["verified"], ev["problems"] = r.ok, list(r.problems)
    return ev


def _gaps(results: dict) -> list[dict]:
    rows = []
    for pid, pack in packs_mod.load_packs().items():
        for r in pack["requirements"]:
            tw = [c for c in r["checks"] if c in CONTROL_BY_ID]
            if r["coverage"] == "not-covered":
                continue
            seen = [results[c] for c in tw if c in results]
            if not seen:
                status = "not assessed by this scan"
            elif any(x["result"] == "fail" for x in seen):
                status = "gap"
            elif r["coverage"] == "evidence-only":
                status = "evidence for reviewer"
            else:
                status = "no gap found" if r["coverage"] == "full" else "partly covered, no gap found"
            rows.append({"pack": pack["pack"]["name"], "pack_id": pid, "id": r["id"], "title": r["title"],
                         "verified": r["verified"], "coverage": r["coverage"], "checks": tw, "status": status})
    order = {"gap": 0, "partly covered, no gap found": 1, "no gap found": 2, "evidence for reviewer": 3,
             "not assessed by this scan": 4}
    rows.sort(key=lambda x: (order[x["status"]], x["pack_id"], x["id"]))
    return rows


def build(scan_dir: str, *, trust_path: str | None = None, title: str | None = None) -> dict:
    """Collect everything the report shows into one plain dict (also the JSON form of the report)."""
    bom = _read(os.path.join(scan_dir, "aibom.json"))
    graph = _read(os.path.join(scan_dir, "graph.json"))
    ctl = _read(os.path.join(scan_dir, "controls.json"))
    assets = {a["id"]: a for a in bom.get("assets", [])}
    ghosts = set(graph.get("ghost_agent_candidates", []))
    blast = {f["agent"]: f.get("blast_radius", 0) for f in graph.get("findings", [])}
    results = {r["control"]: r for r in ctl.get("results", [])}

    agents = []
    for a in assets.values():
        if a.get("kind") != "agent":
            continue
        agents.append({"id": a["id"], "name": a.get("name") or a["id"], "platform": a.get("platform"),
                       "owner": a.get("owner"), "owner_status": a.get("owner_status"),
                       "ghost": a["id"] in ghosts, "last_activity": a.get("last_activity"),
                       "scopes": len(a.get("scopes") or []), "external": bool(a.get("external")),
                       "human_approval": a.get("human_approval")})
    agents.sort(key=lambda x: (not x["ghost"], x["platform"] or "", x["id"]))
    models = sorted(({"id": a["id"], "name": a.get("name") or a["id"], "platform": a.get("platform"),
                      "vendor": a.get("vendor")} for a in assets.values() if a.get("kind") == "model"),
                    key=lambda x: x["id"])
    other = {}
    for a in assets.values():
        if a.get("kind") not in ("agent", "model"):
            other[a.get("kind", "other")] = other.get(a.get("kind", "other"), 0) + 1

    risks = []
    for f in sorted(graph.get("findings", []), key=lambda f: (SEV_RANK.get(f.get("severity"), 9),
                                                              -f.get("blast_radius", 0), f.get("agent", ""),
                                                              f.get("rule", ""))):
        a = assets.get(f.get("agent"), {})
        risks.append({"id": f"R-{len(risks) + 1:03d}", "severity": f.get("severity"), "rule": f.get("rule"),
                      "title": f.get("title"), "asset": f.get("agent"), "name": f.get("name") or f.get("agent"),
                      "blast_radius": f.get("blast_radius", 0), "owasp_asi": f.get("owasp_asi", []),
                      "owner": a.get("owner"), "owner_status": a.get("owner_status"), "why": f.get("why", "")})

    fixes = []
    for r in results.values():
        if r["result"] != "fail":
            continue
        failing = list(r.get("failing") or [])
        fixes.append({"control": r["control"], "title": r["title"], "severity": r["severity"],
                      "affected": failing, "max_blast_radius": max([blast.get(x, 0) for x in failing] or [0]),
                      "action": FIX.get(r["control"], "Review the failing assets and remediate."),
                      "summary": r.get("summary", "")})
    fixes.sort(key=lambda x: (SEV_RANK.get(x["severity"], 9), -x["max_blast_radius"], -len(x["affected"]),
                              x["control"]))
    for i, x in enumerate(fixes, 1):
        x["rank"] = i

    frameworks = []
    for cid, r in results.items():
        fw = CONTROL_BY_ID.get(cid, {}).get("fw", {})
        frameworks.append({"control": cid, "result": r["result"], "eu_ai_act": fw.get("eu_ai_act", []),
                           "iso_42001": fw.get("iso_42001", []), "nist_ai_rmf": fw.get("nist_ai_rmf", []),
                           "owasp_asi": fw.get("owasp_asi", [])})

    ctl_list = list(results.values())
    failed = [r for r in ctl_list if r["result"] == "fail"]
    ev = _evidence(scan_dir, trust_path)
    org = bom.get("org") or "unknown organization"
    summary = {"org": org, "as_of": bom.get("as_of"), "assets": len(assets), "agents": len(agents),
               "models": len(models), "other": other, "platforms": sorted({a.get("platform") for a in assets.values()
                                                                           if a.get("platform")}),
               "ghost_agents": len(ghosts), "agents_without_active_owner":
                   sum(1 for a in agents if a["owner_status"] != "active"),
               "controls": len(ctl_list), "controls_failed": len(failed),
               "controls_failed_high": sum(1 for r in failed if SEV_RANK.get(r["severity"], 9) <= 1),
               "risks": len(risks), "risks_critical": sum(1 for r in risks if r["severity"] == "critical"),
               "signed": ev is not None}
    return {"format": "tallyward-readiness-report", "format_version": 1, "generator": f"tallyward {__version__}",
            "title": title or f"AI agent governance readiness: {org}", "summary": summary, "agents": agents,
            "models": models, "controls": ctl_list, "gaps": _gaps(results), "risks": risks, "fixes": fixes,
            "frameworks": frameworks, "evidence": ev, "disclaimer": DISCLAIMER, "iso_note": ISO_NOTE}


def verify_command(rep: dict) -> str:
    ev = rep["evidence"]
    if not ev:
        return "tallyward scan <exports> --keys <key-dir>  (sign the scan, then regenerate this report)"
    return f"python -m tallyward.kel.core {ev['file']} --trust kel-public-keys.json --evidence evidence/"


def headline(rep: dict) -> str:
    s = rep["summary"]
    return (f"{s['assets']} AI assets on {len(s['platforms'])} platform(s): {s['agents']} agents, "
            f"{s['ghost_agents']} ghost-agent candidate(s), {s['agents_without_active_owner']} agent(s) without an "
            f"active owner. {s['controls_failed']} of {s['controls']} controls fail "
            f"({s['controls_failed_high']} high or critical); {s['risks']} risk(s) in the register.")


# ------------------------------------------------------------------ Markdown
def _md(v) -> str:
    return str("" if v is None else v).replace("|", "\\|").replace("\n", " ").replace("<", "&lt;")


def _row(cells) -> str:
    return "| " + " | ".join(_md(c) for c in cells) + " |"


def _review_lines(rep: dict, review: dict | None) -> list[tuple[str, str]]:
    """(kind, text) lines for the review section: kind is "line", "opinion" or "label"."""
    if not rep.get("signoffs"):
        return [("line", "Awaiting human review: nobody has signed this report yet.")]
    if review is None:
        return [("line", f"{len(rep['signoffs'])} sign-off(s) attached, not checked here. Check who signed: "
                         "`tallyward review verify <report.json> --dir <review folder>`.")]
    from .review import signoff_line
    out = [("line", signoff_line(e)) for e in review["signoffs"]]
    out += [("line", f"FAILED {x['code']}: {x['detail']}") for x in review["errors"]]
    for e in review["signoffs"]:
        if e["kind"] == "human":
            out += [("opinion", e["opinion"]["text"]), ("label", f"Opinion {e['opinion']['label']}"
                     + (f"; voice note SHA-256 {e['opinion']['audio_sha256']}" if e["opinion"]["audio_sha256"] else ""))]
    if review["status"].startswith("policy"):
        out.append(("line", "Sealed under the owner's policy; the written opinion is still waiting for a person."))
    return out


def to_markdown(rep: dict, review: dict | None = None) -> str:
    s, ev = rep["summary"], rep["evidence"]
    L = [f"# {_md(rep['title'])}", "", f"Data as of {_md(s['as_of'])}. Generated by {rep['generator']} from an "
         "offline scan of exported platform configuration (no live cloud access).", "",
         "## Executive summary", "", headline(rep), "", f"> {DISCLAIMER}", ""]
    L += ["## AI agent and model inventory", "",
          _row(["Agent", "Platform", "Owner", "Owner status", "Ghost-agent candidate", "Last activity", "Scopes"]),
          "|---|---|---|---|---|---|---|"]
    L += [_row([f"{a['name']} (`{a['id']}`)", a["platform"], a["owner"] or "none", a["owner_status"] or "unknown",
                "YES" if a["ghost"] else "no", a["last_activity"] or "none", a["scopes"]]) for a in rep["agents"]]
    L += ["", f"Models ({len(rep['models'])}): " + ", ".join(_md(m["name"]) for m in rep["models"]), ""]
    if s["other"]:
        L += ["Other assets: " + ", ".join(f"{_md(k)} {v}" for k, v in sorted(s["other"].items())), ""]
    L += ["## Gap table (mapping packs)", "", f"> Indicative, not a conformity assessment. Requirement ids marked "
          f"(unverified) were not confirmed against the published text. {ISO_NOTE}", "",
          _row(["Pack", "Requirement", "Coverage", "Checks", "Status"]), "|---|---|---|---|---|"]
    L += [_row([g["pack"], f"{g['id']}{'' if g['verified'] else ' (unverified)'} {g['title']}", g["coverage"],
                ", ".join(g["checks"]) or "-", g["status"]]) for g in rep["gaps"]]
    L += ["", "Framework references per control (indicative; ISO/IEC 42001 ids unverified):", "",
          _row(["Control", "Result", "EU AI Act", "ISO/IEC 42001 (unverified)", "NIST AI RMF", "OWASP ASI"]),
          "|---|---|---|---|---|---|"]
    L += [_row([f["control"], f["result"], ", ".join(f["eu_ai_act"]), ", ".join(f["iso_42001"]),
                ", ".join(f["nist_ai_rmf"]), ", ".join(f["owasp_asi"])]) for f in rep["frameworks"]]
    L += ["", "## Risk register", "", _row(["Id", "Severity", "Risk", "Asset", "Owner", "Blast radius", "OWASP ASI"]),
          "|---|---|---|---|---|---|---|"]
    L += [_row([r["id"], r["severity"], r["title"], r["name"], f"{r['owner'] or 'none'} ({r['owner_status'] or '?'})",
                r["blast_radius"], ", ".join(r["owasp_asi"])]) for r in rep["risks"]]
    L += ["", "## Fix plan (ranked)", ""]
    L += [f"{x['rank']}. **{_md(x['control'])}** ({_md(x['severity'])}, {len(x['affected'])} asset(s)): "
          f"{_md(x['action'])} Affected: {', '.join('`' + _md(a) + '`' for a in x['affected']) or 'n/a'}."
          for x in rep["fixes"]] or ["No failing controls."]
    L += ["", "## Evidence (KEL bundle)", ""]
    if ev:
        L += [f"- Bundle: `{ev['file']}` (KEL {ev['kel_version']}, {ev['records']} records, id `{ev['bundle_id']}`)",
              f"- Bundle file SHA-256: `{ev['sha256']}`", f"- Statement digest: `{ev['digest']}`",
              f"- Issued {ev['issued_at']}, expires {ev['expires_at']}",
              f"- Checked when this report was generated: {_verified_text(ev)}", "",
              "Verify offline with the free Apache-2.0 verifier (one file, `tallyward/kel/core.py`; Python 3.10+ "
              "and `cryptography>=44`), from the scan folder:", "", "```", verify_command(rep), "```", "",
              "The bundle JSON is embedded in the HTML report; its SHA-256 must equal the value above."]
    else:
        L += ["This scan was not signed, so there is no evidence bundle to verify. Rerun `tallyward scan` with "
              "`--keys` and regenerate the report."]
    L += ["", "## Review and sign-off", ""]
    for kind, text in _review_lines(rep, review):
        L += [f"> {_md(text)}" if kind == "opinion" else (f"*{_md(text)}*" if kind == "label" else f"- {_md(text)}")]
    L += ["", "---", f"Generated by Tallyward ({REPO}) - verify: `{verify_command(rep)}`", ""]
    return "\n".join(L)


def _verified_text(ev: dict) -> str:
    if ev["verified"] is None:
        return "not checked (no --trust given)"
    return "verified OK" if ev["verified"] else "FAILED: " + "; ".join(ev["problems"][:5])


# ------------------------------------------------------------------ HTML
CSS = """
body{overflow-wrap:break-word;font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f6f7f9;color:#1b1f24}
main{max-width:1100px;margin:0 auto;padding:32px 24px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 10px;border-bottom:1px solid #d8dde3;padding-bottom:4px}
.muted{color:#57606a;font-size:13px}.note{background:#fff8e1;border-left:4px solid #c99a06;padding:8px 12px;font-size:13px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:16px 0}
.tile{background:#fff;border:1px solid #d8dde3;border-radius:8px;padding:12px}
.tile b{display:block;font-size:26px}.tile span{font-size:13px;color:#57606a}
.scroll{overflow-x:auto}.scroll:focus-visible{outline:2px solid #4a6a8a;outline-offset:2px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px;margin:8px 0}
th,td{border:1px solid #d8dde3;padding:5px 8px;text-align:left;vertical-align:top}th{background:#eef1f4}
code,pre{font-family:ui-monospace,Consolas,monospace;font-size:12px}
pre{background:#fff;border:1px solid #d8dde3;padding:10px;overflow:auto;white-space:pre-wrap;word-break:break-all}
.sev{font-weight:600;border-radius:4px;padding:0 6px;color:#fff}
.critical{background:#8b1a1a}.high{background:#c4321c}.medium{background:#a86400}.low{background:#4a6a8a}
.none,.info{background:#5b6570}.gap{color:#b3261e;font-weight:600}.ok{color:#1a7f37}
@media screen{.scroll table{min-width:900px}}@media print{.scroll{overflow:visible}}
summary{min-height:44px;box-sizing:border-box;padding:12px 0;cursor:pointer}
.ghost{background:#fdecea}footer{margin-top:40px;font-size:12px;color:#57606a;border-top:1px solid #d8dde3;padding-top:10px}
"""


def _e(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _sev(s) -> str:
    cls = s if s in SEV_RANK else "none"
    return f'<span class="sev {cls}">{_e(s)}</span>'


def _table(head: list[str], rows: list[str]) -> str:
    label = _e("Table: " + ", ".join(head))      # on a phone the table scrolls in its own box, also by keyboard
    return (f'<div class="scroll" role="region" tabindex="0" aria-label="{label}">'
            "<table><thead><tr>" + "".join(f"<th>{_e(h)}</th>" for h in head) + "</tr></thead><tbody>"
            + "".join(rows) + "</tbody></table></div>")


def to_html(rep: dict, review: dict | None = None) -> str:
    s, ev = rep["summary"], rep["evidence"]
    tiles = [(s["assets"], "AI assets"), (s["agents"], "agents"), (s["ghost_agents"], "ghost-agent candidates"),
             (s["agents_without_active_owner"], "agents without active owner"),
             (f"{s['controls_failed']}/{s['controls']}", "controls failing"), (s["risks"], "risks in register")]
    P = ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
         '<meta name="viewport" content="width=device-width, initial-scale=1">',
         "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
         f"<title>{_e(rep['title'])}</title><style>{CSS}</style></head><body><main>",
         f"<h1>{_e(rep['title'])}</h1>",
         f'<p class="muted">Data as of {_e(s["as_of"])}. Generated by {_e(rep["generator"])} from an offline scan of '
         "exported platform configuration (no live cloud access).</p>",
         "<h2>Executive summary</h2>", f"<p>{_e(headline(rep))}</p>", '<div class="tiles">']
    P += [f'<div class="tile"><b>{_e(v)}</b><span>{_e(k)}</span></div>' for v, k in tiles]
    P += ["</div>", f'<p class="note">{_e(DISCLAIMER)}</p>']

    P += ["<h2>AI agent and model inventory</h2>", _table(
        ["Agent", "Platform", "Owner", "Owner status", "Ghost-agent candidate", "Last activity", "Scopes"],
        [f'<tr{" class=ghost" if a["ghost"] else ""}><td>{_e(a["name"])}<br><code>{_e(a["id"])}</code></td>'
         f"<td>{_e(a['platform'])}</td><td>{_e(a['owner'] or 'none')}</td><td>{_e(a['owner_status'] or 'unknown')}</td>"
         f"<td>{'<b class=gap>YES</b>' if a['ghost'] else 'no'}</td><td>{_e(a['last_activity'] or 'none')}</td>"
         f"<td>{_e(a['scopes'])}</td></tr>" for a in rep["agents"]])]
    P += [f"<p>Models ({len(rep['models'])}): " + ", ".join(f"{_e(m['name'])} <span class=muted>({_e(m['platform'])})"
                                                          "</span>" for m in rep["models"]) + "</p>"]
    if s["other"]:
        P += ["<p>Other assets: " + ", ".join(f"{_e(k)} {_e(v)}" for k, v in sorted(s["other"].items())) + "</p>"]

    P += ["<h2>Gap table (mapping packs)</h2>",
          f'<p class="note">Indicative, not a conformity assessment. Requirement ids marked (unverified) were not '
          f"confirmed against the published text. {_e(ISO_NOTE)}</p>",
          _table(["Pack", "Requirement", "Coverage", "Checks", "Status"],
                 [f"<tr><td>{_e(g['pack'])}</td><td><b>{_e(g['id'])}</b>"
                  f"{'' if g['verified'] else ' <i>(unverified)</i>'} {_e(g['title'])}</td><td>{_e(g['coverage'])}</td>"
                  f"<td>{_e(', '.join(g['checks']) or '-')}</td>"
                  f"<td class=\"{'gap' if g['status'] == 'gap' else ('ok' if 'no gap' in g['status'] else '')}\">"
                  f"{_e(g['status'])}</td></tr>" for g in rep["gaps"]]),
          "<p class=muted>Framework references per control (indicative; ISO/IEC 42001 ids unverified):</p>",
          _table(["Control", "Result", "EU AI Act", "ISO/IEC 42001 (unverified)", "NIST AI RMF", "OWASP ASI"],
                 [f"<tr><td>{_e(f['control'])}</td><td class=\"{'gap' if f['result'] == 'fail' else 'ok'}\">"
                  f"{_e(f['result'])}</td><td>{_e(', '.join(f['eu_ai_act']))}</td><td>{_e(', '.join(f['iso_42001']))}"
                  f"</td><td>{_e(', '.join(f['nist_ai_rmf']))}</td><td>{_e(', '.join(f['owasp_asi']))}</td></tr>"
                  for f in rep["frameworks"]])]

    P += ["<h2>Risk register</h2>", _table(
        ["Id", "Severity", "Risk", "Asset", "Owner", "Blast radius", "OWASP ASI", "Why"],
        [f"<tr><td>{_e(r['id'])}</td><td>{_sev(r['severity'])}</td><td>{_e(r['title'])}</td>"
         f"<td>{_e(r['name'])}<br><code>{_e(r['asset'])}</code></td>"
         f"<td>{_e(r['owner'] or 'none')} ({_e(r['owner_status'] or '?')})</td><td>{_e(r['blast_radius'])}</td>"
         f"<td>{_e(', '.join(r['owasp_asi']))}</td><td>{_e(r['why'])}</td></tr>" for r in rep["risks"]])]

    P += ["<h2>Fix plan (ranked)</h2>", "<ol>"]
    P += [f"<li>{_sev(x['severity'])} <b>{_e(x['control'])}</b> {_e(x['title'])}: {_e(x['action'])}<br>"
          f"<span class=muted>{_e(x['summary'])}. Affected: "
          + ", ".join(f"<code>{_e(a)}</code>" for a in x["affected"]) + "</span></li>" for x in rep["fixes"]]
    P += ["</ol>" if rep["fixes"] else "<li>No failing controls.</li></ol>"]

    P += ["<h2>Evidence (KEL bundle)</h2>"]
    if ev:
        P += ['<div class="scroll" role="region" tabindex="0" aria-label="Table: evidence"><table><tbody>',
              f"<tr><th>Bundle</th><td><code>{_e(ev['file'])}</code> (KEL {_e(ev['kel_version'])}, "
              f"{_e(ev['records'])} records)</td></tr>",
              f"<tr><th>Bundle id</th><td><code>{_e(ev['bundle_id'])}</code></td></tr>",
              f"<tr><th>Bundle file SHA-256</th><td><code>{_e(ev['sha256'])}</code></td></tr>",
              f"<tr><th>Statement digest</th><td><code>{_e(ev['digest'])}</code></td></tr>",
              f"<tr><th>Issued / expires</th><td>{_e(ev['issued_at'])} / {_e(ev['expires_at'])}</td></tr>",
              f"<tr><th>Checked at generation</th><td>{_e(_verified_text(ev))}</td></tr></tbody></table></div>",
              "<p>Verify offline with the free Apache-2.0 verifier (one file, <code>tallyward/kel/core.py</code>; "
              "Python 3.10+ and <code>cryptography&gt;=44</code>), from the scan folder:</p>",
              f"<pre>{_e(verify_command(rep))}</pre>",
              "<details><summary>Embedded bundle (save as the file named above; its SHA-256 must match)</summary>"
              f"<pre>{_e(ev['raw'])}</pre></details>"]
    else:
        P += ["<p>This scan was not signed, so there is no evidence bundle to verify. Rerun <code>tallyward scan"
              "</code> with <code>--keys</code> and regenerate the report.</p>"]
    P += ["<h2>Review and sign-off</h2>"]
    for kind, text in _review_lines(rep, review):
        P += [f"<blockquote>{_e(text)}</blockquote>" if kind == "opinion" else
              f'<p class="muted"><i>{_e(text)}</i></p>' if kind == "label" else f"<p>{_e(text)}</p>"]
    P += [f"<footer>Generated by Tallyward ({_e(REPO)}) &mdash; verify: <code>{_e(verify_command(rep))}</code>"
          "</footer></main></body></html>", ""]
    return "\n".join(P)


def write(scan_dir: str, out_html: str | None = None, out_md: str | None = None, out_json: str | None = None, *,
          trust_path: str | None = None, title: str | None = None) -> dict:
    rep = build(scan_dir, trust_path=trust_path, title=title)
    for path, text in ((out_html, to_html(rep) if out_html else None), (out_md, to_markdown(rep) if out_md else None),
                       (out_json, json.dumps({k: v for k, v in rep.items()}, indent=2, sort_keys=True) + "\n"
                        if out_json else None)):
        if path:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
    return rep


def check(scan_dir: str, report: str, *, trust_path: str | None = None, title: str | None = None) -> list[str]:
    """Rebuild the report from the scan folder and name every part of `report` that does not match.

    Runs where the scan lives, so a reader can prove the report in hand says what the evidence says.
    An empty list means every figure in the report is the one the scan produces. Whether the signature
    verified when the report was made is never taken from the report: only --trust tests it, here and now.
    A report from another Tallyward version raises ReportError: its wording differs for reasons other than the scan.
    """
    try:
        with open(report, encoding="utf-8-sig", newline="") as fh:
            text = fh.read().replace("\r\n", "\n")
    except UnicodeDecodeError:
        raise ReportError(f"{report}: not UTF-8 text") from None
    want = build(scan_dir, trust_path=trust_path, title=title)
    ev = want.get("evidence")
    problems = list(ev["problems"]) if ev and ev.get("verified") is False else []
    other = ReportError(f"{report}: made by another Tallyward version (this is {want['generator']}); "
                        "check it with the version named in the report")

    def states(failed=None):    # unchecked, checked and good, and the failure the report itself records (a claim, not a pass)
        failed = problems or failed     # with --trust and a failing check, the true failure, not the report's wording
        for v, probs in ((None, []), (True, []), (False, failed)) if ev else ((None, []),):
            if probs is not None:
                yield {**want, "evidence": {**ev, "verified": v, "problems": probs}} if ev else want

    if report.lower().endswith(".json"):
        try:
            got = json.loads(text)
        except ValueError as exc:
            raise ReportError(f"{report}: not JSON ({exc})") from None
        if not isinstance(got, dict) or got.get("format") != "tallyward-readiness-report":
            raise ReportError(f"{report}: not a Tallyward readiness report")
        if got.get("generator") != want["generator"]:
            raise other
        canon = lambda v: json.dumps(v, sort_keys=True)    # 1, 1.0 and true must not pass for each other
        gev = got.get("evidence")
        failed = gev.get("problems") if isinstance(gev, dict) and gev.get("verified") is False else None
        bad = min(([k for k in sorted(set(got) | set(w)) if k not in got or k not in w or canon(got[k]) != canon(w[k])]
                   for w in states(failed if isinstance(failed, list) else None)), key=len)
        bad = ["title (pass --title if the report was made with one)" if k == "title" else k for k in bad]
    else:
        if f"Generated by {want['generator']} " not in text:
            raise other
        render = to_markdown if report.lower().endswith(".md") else to_html
        # a report made while the check failed says so on its evidence line; rebuild that line too
        said = re.search(r"^- Checked when this report was generated: FAILED: ([^\n]*)$", text, re.M) if render is to_markdown \
            else re.search(r"<th>Checked at generation</th><td>FAILED: ([^<]*)</td>", text)
        failed = [said.group(1) if render is to_markdown else html.unescape(said.group(1))] if said else None
        same = any(text == render(w).replace("\r\n", "\n") for w in states(failed))
        bad = [] if same else ["text (pass --title if the report was made with one)"]
    if problems:
        bad.append("evidence signature (" + "; ".join(list(dict.fromkeys(problems))[:3]) + ")")
    elif trust_path and not ev:
        bad.append("evidence signature (the scan is not signed, so there is nothing to verify)")
    return bad
