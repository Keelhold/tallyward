# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Tallyward hub: ingest KEL bundles from any trusted producer and show one
combined view. Works with zero connected products (Tallyward's own bundles
only), and never needs another product installed: it reads files.

Layout of a hub folder:
  trust.json         keys trusted per producer (kel-trust)
  state.json         replay guard (bundle ids seen, newest issue time per stream)
  bundles/<producer>/<bundle_id>.kel.json   accepted bundles, byte for byte
  evidence/<sha256>  evidence files that matched a signed hash
  rejected.jsonl     why each rejected bundle was refused
"""
from __future__ import annotations

import datetime as dt
import html
import json
import os
import shutil

from ..kel import core as kel
from .products import KNOWN, VIEW_KIND

FW_KEYS = ("eu_ai_act", "iso_42001", "nist_ai_rmf", "owasp_asi", "owasp_aics")
FW_TITLES = {**kel.WELL_KNOWN_FRAMEWORKS, "iso_42001": "ISO/IEC 42001 (ids unverified)"}


def fw_title(k: str) -> str:
    return FW_TITLES.get(k, k)


class Hub:
    def __init__(self, root: str):
        self.root = root
        os.makedirs(os.path.join(root, "bundles"), exist_ok=True)
        os.makedirs(os.path.join(root, "evidence"), exist_ok=True)

    # ---------------------------------------------------------------- trust
    @property
    def trust_path(self) -> str:
        return os.path.join(self.root, "trust.json")

    def trust(self) -> kel.TrustStore:
        if os.path.exists(self.trust_path):
            return kel.TrustStore.load(self.trust_path)
        return kel.TrustStore()

    def trust_add(self, keys_path: str) -> list[str]:
        t = self.trust()
        with open(keys_path, "rb") as fh:
            added = t.add_keys_doc(kel.strict_loads(fh.read(1024 * 1024)))
        with open(self.trust_path, "wb") as fh:
            fh.write(kel.dumps(t.to_doc()))
        return added

    # ---------------------------------------------------------------- replay state
    def _guard(self) -> kel.ReplayGuard:
        p = os.path.join(self.root, "state.json")
        if os.path.exists(p):
            with open(p, encoding="utf-8") as fh:
                return kel.ReplayGuard(json.load(fh))
        return kel.ReplayGuard()

    def _save_guard(self, g: kel.ReplayGuard) -> None:
        with open(os.path.join(self.root, "state.json"), "wb") as fh:
            fh.write(kel.dumps(g.to_state()))

    # ---------------------------------------------------------------- ingest
    def ingest(self, paths: list[str], evidence_dir: str | None = None, now: dt.datetime | None = None) -> list[dict]:
        files = []
        for p in paths:
            if os.path.isdir(p):
                files += [os.path.join(p, n) for n in sorted(os.listdir(p)) if n.endswith(".kel.json")]
            else:
                files.append(p)
        trust, guard, out = self.trust(), self._guard(), []
        for f in files:
            try:
                raw = kel.read_bundle(f)
            except OSError as exc:
                out.append(self._reject(f, [f"cannot read: {exc}"]))
                continue
            r = kel.verify_bundle(raw, trust, now=now, replay=guard, evidence_dir=evidence_dir)
            if not r.ok:
                out.append(self._reject(f, r.problems))
                continue
            st = r.statement
            if st["previous"] is not None and st["previous"] not in set(guard.seen.values()):
                r.warnings.append(f"chain: previous bundle {st['previous'][:16]}... of this stream is not in the hub "
                                  "(ingest it too, or the chain view will show a gap)")
            d = os.path.join(self.root, "bundles", st["producer"]["product"])
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, f"{st['bundle_id']}.kel.json"), "wb") as fh:
                fh.write(raw)
            copied = 0
            if evidence_dir:
                for rec in st["records"]:
                    for e in rec["evidence"]:
                        src = os.path.join(evidence_dir, e["sha256"])
                        dst = os.path.join(self.root, "evidence", e["sha256"])
                        if os.path.isfile(src) and not os.path.exists(dst):
                            shutil.copyfile(src, dst)
                            copied += 1
            guard.accept(st, r.digest)
            out.append({"file": f, "ok": True, "producer": st["producer"]["product"], "bundle_id": st["bundle_id"],
                        "records": len(st["records"]), "evidence_copied": copied, "warnings": r.warnings})
        self._save_guard(guard)
        return out

    def _reject(self, f: str, problems: list[str]) -> dict:
        entry = {"file": os.path.basename(f), "ok": False, "problems": problems[:20], "at": kel.ts()}
        with open(os.path.join(self.root, "rejected.jsonl"), "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(entry) + "\n")
        return entry

    # ---------------------------------------------------------------- reading back
    def stored(self) -> list[tuple[str, dict, str]]:
        """(path, statement, digest) for every stored bundle that still verifies.
        Re-checked as of its own issue time, so expiry does not hide history but
        any change on disk does."""
        trust, out = self.trust(), []
        base = os.path.join(self.root, "bundles")
        for prod in sorted(os.listdir(base)):
            for n in sorted(os.listdir(os.path.join(base, prod))):
                p = os.path.join(base, prod, n)
                raw = kel.read_bundle(p)
                try:
                    issued = kel.parse_ts(kel.strict_loads(raw)["statement"]["issued_at"])
                except (ValueError, KeyError, TypeError):
                    continue
                r = kel.verify_bundle(raw, trust, now=issued)
                if r.ok:
                    out.append((p, r.statement, r.digest))
        return out

    def view(self, org: str | None = None, now: dt.datetime | None = None) -> dict:
        now = now or dt.datetime.now(dt.timezone.utc)
        items = [x for x in self.stored() if org is None or x[1]["subject"]["org"] == org]
        latest: dict[tuple, tuple] = {}
        for p, st, dg in items:
            k = (st["producer"]["product"], st["subject"]["org"], st["subject"].get("scope", ""))
            if k not in latest or st["issued_at"] > latest[k][1]["issued_at"]:
                latest[k] = (p, st, dg)
        sections: dict[str, list] = {s: [] for s in ("aibom", "toxic", "controls", "crypto", "timelines",
                                                      "detections", "vendor_answers", "other")}
        controls, coverage = [], {k: {} for k in FW_KEYS}
        per_producer: dict[str, dict] = {}
        for (prod, o, scope), (p, st, dg) in sorted(latest.items()):
            pp = per_producer.setdefault(prod, {"records": 0, "bundles": 0, "latest": "", "fw": set(), "kinds": set(),
                                                "version": st["producer"]["version"]})
            pp["bundles"] += 1
            pp["records"] += len(st["records"])
            pp["latest"] = max(pp["latest"], st["issued_at"])
            for r in st["records"]:
                rv = kel.record_view(r)
                kind = (r.get("data") or {}).get("kind", "") or (rv["kind"] if rv["kind"] != "control_check" else "")
                if kind:
                    pp["kinds"].add(kind)
                row = {"producer": prod, "org": o, "scope": scope, "control_id": rv["control_id"],
                       "title": rv["title"], "result": rv["result"], "severity": rv["severity"],
                       "summary": rv["summary"], "frameworks": rv["frameworks"], "ran_at": rv["ran_at"],
                       "bundle_id": st["bundle_id"], "target": rv["target"], "data": r.get("data") or {},
                       "record_kind": rv["kind"], "rule_version": rv["rule_version"],
                       "correlation_id": rv["correlation_id"], "kel_version": st["kel_version"]}
                controls.append(row)
                sections[VIEW_KIND.get(kind, "other")].append(row)
                for fk, fids in rv["frameworks"].items():
                    for fid in fids:
                        c = coverage.setdefault(fk, {}).setdefault(fid, {"pass": 0, "fail": 0, "other": 0,
                                                                         "producers": []})
                        c["pass" if r["result"] == "pass" else "fail" if r["result"] == "fail" else "other"] += 1
                        if prod not in c["producers"]:
                            c["producers"].append(prod)
                        pp["fw"].add((fk, fid))
        connected = []
        names = sorted(set(KNOWN) | set(per_producer), key=lambda n: (n not in KNOWN, n != "tallyward", n))
        for name in names:
            meta = KNOWN.get(name, {"title": name, "adds": "Third-party producer (KEL-compatible).", "typical": [],
                                    "export": ""})
            pp = per_producer.get(name)
            entry = {"product": name, "title": meta["title"], "connected": bool(pp), "adds": meta["adds"]}
            if pp:
                others = set().union(*[v["fw"] for k, v in per_producer.items() if k != name]) if len(per_producer) > 1 else set()
                only = sorted(pp["fw"] - others)
                other_kinds = set().union(*[v["kinds"] for k, v in per_producer.items() if k != name])
                entry.update({"version": pp["version"], "bundles": pp["bundles"], "records": pp["records"],
                              "latest": pp["latest"],
                              "extra_coverage": [f"{fw_title(k)} {i}" for k, i in only][:30],
                              "extra_evidence": sorted(pp["kinds"] - other_kinds)})
            else:
                entry.update({"typical_coverage": meta["typical"],
                              "how_to_connect": f"Optional. {meta['title']} is a separate product that works on its "
                                                f"own; to show its evidence here, export a KEL bundle with "
                                                f"{meta['export']} and ingest it."})
            connected.append(entry)
        bundles = []
        chain = kel.verify_chain([st for _, st, _ in sorted(items, key=lambda x: x[1]["issued_at"])])
        for p, st, dg in items:
            bundles.append({"bundle_id": st["bundle_id"], "producer": st["producer"]["product"],
                            "kel_version": st["kel_version"],
                            "version": st["producer"]["version"], "org": st["subject"]["org"],
                            "issued_at": st["issued_at"], "expires_at": st["expires_at"],
                            "expired": kel.parse_ts(st["expires_at"]) <= now, "records": len(st["records"]),
                            "statement_sha256": dg, "previous": st["previous"],
                            "file": os.path.relpath(p, self.root).replace(os.sep, "/")})
        return {"format": "tallyward-hub-view", "format_version": "0.1", "generated_at": kel.ts(now),
                "org": org, "connected": connected, "sections": sections, "controls": controls,
                "coverage": coverage, "bundles": sorted(bundles, key=lambda b: (b["producer"], b["issued_at"])),
                "chain": chain,
                "summary": {"producers": sorted(per_producer), "records": len(controls),
                            "pass": sum(1 for c in controls if c["result"] == "pass"),
                            "fail": sum(1 for c in controls if c["result"] == "fail")}}


# -------------------------------------------------------------------- HTML
CSS = """body{background:#0b0f14;color:#d8e1ea;font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;margin:0}
main{max-width:1100px;margin:0 auto;padding:28px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px;
color:#9fb3c8;text-transform:uppercase;letter-spacing:.06em}table{border-collapse:collapse;width:100%}
td,th{border-bottom:1px solid #1e2a36;padding:6px 8px;text-align:left;vertical-align:top}th{color:#7f93a8;font-weight:600}
.pass{color:#4ade80}.fail{color:#f87171}.other{color:#fbbf24}.muted{color:#7f93a8}.card{background:#111821;
border:1px solid #1e2a36;border-radius:8px;padding:12px 14px;margin:8px 0}.grid{display:grid;
grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:10px}code{color:#93c5fd}"""


def _e(x) -> str:
    return html.escape(str(x if x is not None else ""), quote=True)


def _cls(result: str) -> str:
    return "pass" if result == "pass" else "fail" if result == "fail" else "other"


def render_html(v: dict, title: str = "Tallyward hub") -> str:
    s = v["sections"]
    parts = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' "
             f"content='width=device-width,initial-scale=1'><title>{_e(title)}</title><style>{CSS}</style></head>"
             f"<body><main><h1>{_e(title)}</h1><div class='muted'>Generated {_e(v['generated_at'])} from "
             f"{len(v['bundles'])} verified KEL bundle(s). Every row below comes from a signed record.</div>"]
    parts.append("<h2>Connected products</h2><div class='grid'>")
    for c in v["connected"]:
        if c["connected"]:
            extra = ", ".join(c.get("extra_coverage") or []) or "no framework ids beyond other connected products"
            kinds = ", ".join(k.replace("_", " ") for k in c.get("extra_evidence") or []) or "none"
            parts.append(f"<div class='card'><b>{_e(c['title'])}</b> <span class='pass'>connected</span><br>"
                         f"<span class='muted'>{_e(c['adds'])}</span><br>{_e(c['records'])} records, latest "
                         f"{_e(c['latest'])}<br><span class='muted'>Adds evidence:</span> {_e(kinds)}<br>"
                         f"<span class='muted'>Adds framework ids:</span> {_e(extra)}</div>")
        else:
            parts.append(f"<div class='card'><b>{_e(c['title'])}</b> <span class='muted'>not connected</span><br>"
                         f"<span class='muted'>{_e(c['adds'])}</span><br><span class='muted'>Would add evidence "
                         f"for:</span> {_e('; '.join(c['typical_coverage']))}</div>")
    parts.append("</div>")
    if s["aibom"]:
        d = s["aibom"][-1]["data"]
        parts.append(f"<h2>AI-BOM</h2><div class='card'>{_e(d.get('assets'))} AI assets as of {_e(d.get('as_of'))}: "
                     + ", ".join(f"{_e(k)} {_e(n)}" for k, n in (d.get("by_kind") or {}).items())
                     + "<br><span class='muted'>By platform:</span> "
                     + ", ".join(f"{_e(k)} {_e(n)}" for k, n in (d.get("by_platform") or {}).items()) + "</div>")
    if s["toxic"]:
        g = s["toxic"][-1]["data"].get("ghost_agent_candidates") or []
        parts.append(f"<h2>Ghost-agent candidates ({len(g)})</h2><div class='card'>"
                     + ("<br>".join(_e(x) for x in g) or "none") + "</div>")
    parts.append("<h2>Controls</h2><table><tr><th>Producer</th><th>Control</th><th>Result</th><th>Summary</th>"
                 "<th>Frameworks</th></tr>")
    for c in v["controls"]:
        fw = "; ".join(f"{', '.join(ids)}" for _, ids in sorted(c["frameworks"].items()) if ids)
        parts.append(f"<tr><td>{_e(c['producer'])}</td><td><code>{_e(c['control_id'])}</code><br>{_e(c['title'])}</td>"
                     f"<td class='{_cls(c['result'])}'>{_e(c['result'])}</td><td>{_e(c['summary'])}</td>"
                     f"<td class='muted'>{_e(fw)}</td></tr>")
    parts.append("</table>")
    for key, label in (("crypto", "Crypto findings (Keydue)"), ("timelines", "Agent timelines (agent-ledger)"),
                       ("detections", "Agent detections (agent-ledger)"),
                       ("vendor_answers", "Vendor answers (ai-vendor-kit)")):
        if s[key]:
            parts.append(f"<h2>{_e(label)}</h2><table>")
            for r in s[key][:200]:
                parts.append(f"<tr><td class='{_cls(r['result'])}'>{_e(r['result'])}</td><td>{_e(r['title'])}</td>"
                             f"<td>{_e(r['summary'])}</td></tr>")
            parts.append("</table>")
    ch = v.get("chain") or {"ok": True, "problems": [], "streams": {}}
    parts.append(f"<h2>Evidence chain</h2><div class='card'><span class='{'pass' if ch['ok'] else 'fail'}'>"
                 f"{'intact' if ch['ok'] else 'BROKEN'}</span> across {len(ch['streams'])} stream(s)"
                 + "".join(f"<br><span class='fail'>{_e(p)}</span>" for p in ch["problems"][:20]) + "</div>")
    parts.append("<h2>Evidence bundles</h2><table><tr><th>Producer</th><th>Bundle</th><th>Issued</th>"
                 "<th>Statement SHA-256</th></tr>")
    for b in v["bundles"]:
        parts.append(f"<tr><td>{_e(b['producer'])} {_e(b['version'])}</td><td><code>{_e(b['bundle_id'])}</code></td>"
                     f"<td>{_e(b['issued_at'])}{' (expired)' if b['expired'] else ''}</td>"
                     f"<td><code>{_e(b['statement_sha256'][:24])}...</code></td></tr>")
    parts.append("</table></main></body></html>\n")
    return "".join(parts)
