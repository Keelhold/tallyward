# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Public AI trust page: one static HTML file a customer can publish for its
own buyers. It shows counts and control status only, never asset names,
owners, scopes or findings detail, and lists the signed bundles so a buyer
can ask for them and verify offline. No scripts, no external resources.
"""
from __future__ import annotations

from .hub import CSS, FW_KEYS, FW_TITLES, _cls, _e


def render(view: dict, org: str) -> str:
    s = view["sections"]
    aibom = s["aibom"][-1]["data"] if s["aibom"] else {}
    by_fw = []
    for k in FW_KEYS:
        ids = view["coverage"][k]
        if not ids:
            continue
        passed = sum(1 for c in ids.values() if c["pass"] and not c["fail"])
        by_fw.append((FW_TITLES[k], passed, len(ids)))
    ctrl = {}
    for c in view["controls"]:
        ctrl[(c["producer"], c["control_id"])] = c
    parts = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' "
             f"content='width=device-width,initial-scale=1'><meta http-equiv='Content-Security-Policy' "
             f"content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>{_e(org)}: AI trust</title>"
             f"<style>{CSS}</style></head><body><main><h1>{_e(org)}: AI trust page</h1>"
             f"<div class='muted'>Updated {_e(view['generated_at'])}. Evidence verified by Tallyward from signed "
             f"KEL records (Ed25519 + ML-DSA-65). Ask us for the bundles to check them yourself.</div>"]
    if aibom:
        parts.append(f"<h2>AI inventory</h2><div class='card'>{_e(aibom.get('assets'))} AI assets tracked: "
                     + ", ".join(f"{_e(n)} {_e(k.replace('_', ' '))}" for k, n in (aibom.get('by_kind') or {}).items()
                                 if n) + "</div>")
    parts.append("<h2>Framework coverage</h2><table><tr><th>Framework</th><th>Mapped ids with passing evidence</th>"
                 "</tr>")
    for name, p, n in by_fw:
        parts.append(f"<tr><td>{_e(name)}</td><td>{p} of {n}</td></tr>")
    parts.append("</table><h2>Control status</h2><table><tr><th>Control</th><th>Status</th><th>Source</th></tr>")
    for (prod, cid), c in sorted(ctrl.items()):
        parts.append(f"<tr><td>{_e(c['title'])}</td><td class='{_cls(c['result'])}'>{_e(c['result'])}</td>"
                     f"<td class='muted'>{_e(prod)}</td></tr>")
    parts.append("</table><h2>Signed evidence</h2><table><tr><th>Producer</th><th>Bundle</th><th>Issued</th></tr>")
    for b in view["bundles"]:
        parts.append(f"<tr><td>{_e(b['producer'])}</td><td><code>{_e(b['bundle_id'])}</code></td>"
                     f"<td>{_e(b['issued_at'])}</td></tr>")
    parts.append("</table><p class='muted'>Verified by Tallyward. Mappings are the producers' judgment, not "
                 "certification. ISO/IEC 42001 ids are not verified against the published standard.</p>"
                 "</main></body></html>\n")
    return "".join(parts)
