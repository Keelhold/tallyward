# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""`tallyward demo-10x`: the whole 10x flow on a FAKE organisation, offline.

1. fake org with 40 AI assets across six platforms (exports, no API calls)
2. `scan`: AI-BOM + toxic-combinations graph + signed control evidence
3. hub with ZERO connected products (Tallyward alone still works)
4. Keydue, agent-ledger and ai-vendor-kit each export a KEL bundle from their
   own fixtures, as separate processes that never import Tallyward. If a
   product is not installed, a clearly labelled SIMULATED bundle stands in.
5. hub ingests everything -> combined view, trust page, output payloads
6. auditor package -> offline verify passes
7. tampered bundle, replayed bundle and tampered package are all refused
Exit code 0 only if every expectation holds.
"""
from __future__ import annotations

import datetime as dt
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
import zipfile

from ..kel import core as kel
from . import auditor, fakeorg, meter, outputs, scan, simulated, trustpage
from ..openscan.aibom import AIBOM
from .hub import Hub, render_html

PRODUCTS = {"keydue": "keydue", "agent-ledger": "agent_ledger", "ai-vendor-kit": "ai_vendor_kit"}
MARKER = ".tallyward-demo-10x"


def _step(t: str) -> None:
    print(f"\n=== {t}")


def _prepare(out: str) -> None:
    if os.path.isdir(out) and os.listdir(out) and not os.path.exists(os.path.join(out, MARKER)):
        raise ValueError(f"{out} is not empty and was not made by demo-10x; choose another --out")
    if os.path.isdir(out):
        shutil.rmtree(out)
    os.makedirs(out)
    with open(os.path.join(out, MARKER), "w", encoding="utf-8") as fh:
        fh.write("created by tallyward demo-10x; safe to delete\n")


def _find_product(product: str, with_products: str | None) -> tuple[str | None, str | None]:
    """Return (cwd, how) to run the product's own CLI, or (None, None)."""
    mod = PRODUCTS[product]
    if with_products:
        repo = os.path.join(with_products, product)
        if os.path.isfile(os.path.join(repo, mod, "kel_export.py")):
            return repo, f"repo {repo}"
    spec = importlib.util.find_spec(mod)
    if spec and spec.origin and os.path.isfile(os.path.join(os.path.dirname(spec.origin), "kel_export.py")):
        return os.getcwd(), "installed package"
    return None, None


def _run_product(product: str, out_dir: str, org: str, with_products: str | None) -> tuple[str, bool]:
    cwd, how = _find_product(product, with_products)
    if cwd:
        cmd = [sys.executable, "-m", PRODUCTS[product], "kel-export", "--demo", "--out", out_dir, "--org", org]
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=300, env=env)
        if p.returncode == 0:
            bundles = [n for n in os.listdir(out_dir) if n.endswith(".kel.json")]
            if bundles:
                print(f"  {product}: REAL exporter ({how}), separate process, no Tallyward import -> {bundles[0]}")
                return os.path.join(out_dir, bundles[0]), True
        print(f"  {product}: real exporter failed (exit {p.returncode}): {p.stderr.strip()[-300:]}")
        shutil.rmtree(out_dir, ignore_errors=True)
        os.makedirs(out_dir)
    path = simulated.export(product, out_dir, org)
    print(f"  {product}: not installed -> SIMULATED bundle (labelled as such) {os.path.basename(path)}")
    return path, False


def run(out: str, with_products: str | None = None) -> int:
    _prepare(out)
    checks: list[tuple[str, bool]] = []
    org = fakeorg.ORG

    def check(name: str, ok: bool) -> None:
        checks.append((name, ok))
        print(f"  [{'ok' if ok else 'FAIL'}] {name}")

    _step("1. fake organisation (every name and date is invented)")
    exports = fakeorg.write_exports(os.path.join(out, "exports"))
    print(f"  wrote {len(exports)} exports: " + ", ".join(os.path.basename(p) for p in exports))

    _step("2. tallyward scan (offline, read-only exports)")
    keys = os.path.join(out, "keys", "tallyward")
    kel.keygen(keys, "tallyward")
    meter_path = os.path.join(out, "usage.jsonl")
    t0 = time.perf_counter()
    s = scan.run([os.path.join(out, "exports")], os.path.join(out, "scan"), org=org, key_dir=keys,
                 meter_path=meter_path, tenant="acme-demo")
    secs = time.perf_counter() - t0
    print(f"  {s['assets']} AI assets in {secs:.2f}s: " + ", ".join(f"{k} {v}" for k, v in s["by_kind"].items()))
    print(f"  graph: {s['graph']['nodes']} nodes, {s['graph']['edges']} edges, {s['graph']['findings']} findings")
    for f in s["findings"][:8]:
        print(f"    [{f['severity']}] {f['rule']:<32} {f['agent']:<45} {','.join(f['owasp_asi'])}")
    print(f"  ghost-agent candidates ({len(s['ghost_agent_candidates'])}):")
    for g in s["ghost_agent_candidates"]:
        print(f"    - {g}")
    print("  controls: " + ", ".join(f"{c['control']} {c['result']}" for c in s["controls"]))
    print(f"  signed evidence: {os.path.relpath(s['bundle'], out)}")
    check("40 AI assets found", s["assets"] == fakeorg.EXPECTED_ASSETS)
    check("scan finished in seconds", secs < 10)
    check("exactly the 3 planted ghost-agent candidates", sorted(s["ghost_agent_candidates"]) ==
          sorted(fakeorg.EXPECTED_GHOSTS))

    _step("3. hub with zero connected products")
    solo = Hub(os.path.join(out, "hub-solo"))
    solo.trust_add(os.path.join(keys, kel.PUBLIC_FILE))
    r = solo.ingest([s["bundle"]], evidence_dir=os.path.join(out, "scan", "evidence"))
    v0 = solo.view(org)
    with open(os.path.join(out, "hub-solo.html"), "w", encoding="utf-8") as fh:
        fh.write(render_html(v0, "Tallyward hub (no other products)"))
    print(f"  ingested {sum(x['ok'] for x in r)} bundle; connected: "
          + ", ".join(f"{c['product']}={'yes' if c['connected'] else 'no'}" for c in v0["connected"]))
    check("Tallyward works with zero connected products",
          r[0]["ok"] and v0["summary"]["producers"] == ["tallyward"] and v0["summary"]["records"] > 0)

    _step("4. other products export KEL bundles on their own fixtures")
    prod_bundles = {}
    for product in PRODUCTS:
        d = os.path.join(out, "producers", product)
        os.makedirs(d)
        path, real = _run_product(product, d, org, with_products)
        prod_bundles[product] = (path, d, real)

    _step("5. hub ingests every producer")
    hub = Hub(os.path.join(out, "hub"))
    hub.trust_add(os.path.join(keys, kel.PUBLIC_FILE))
    results = hub.ingest([s["bundle"]], evidence_dir=os.path.join(out, "scan", "evidence"))
    for product, (path, d, real) in prod_bundles.items():
        hub.trust_add(os.path.join(d, kel.PUBLIC_FILE))
        ev = os.path.join(d, "evidence")
        results += hub.ingest([path], evidence_dir=ev if os.path.isdir(ev) else None)
    for x in results:
        print(f"  {'accepted' if x['ok'] else 'REJECTED'} {x.get('producer', x['file'])}: "
              f"{x.get('records', 0)} records, {x.get('evidence_copied', 0)} evidence files")
    v = hub.view(org)
    with open(os.path.join(out, "hub.html"), "w", encoding="utf-8") as fh:
        fh.write(render_html(v, f"Tallyward hub: {org}"))
    with open(os.path.join(out, "trust-page.html"), "w", encoding="utf-8") as fh:
        fh.write(trustpage.render(v, org))
    for c in v["connected"]:
        kinds = ", ".join(c.get("extra_evidence") or []) or "-"
        extra = ", ".join((c.get("extra_coverage") or [])[:4]) or "-"
        print(f"  {c['title']:<14} {'connected' if c['connected'] else 'not connected'}; adds evidence: {kinds}; "
              f"adds framework ids: {extra}")
    sec = v["sections"]
    print(f"  combined view: AI-BOM {len(sec['aibom'])}, crypto {len(sec['crypto'])}, timelines "
          f"{len(sec['timelines'])}, detections {len(sec['detections'])}, vendor answers {len(sec['vendor_answers'])}")
    check("all four producers accepted", all(x["ok"] for x in results) and len(v["summary"]["producers"]) == 4)
    check("combined view has AI-BOM, crypto, timelines and vendor answers",
          all(sec[k] for k in ("aibom", "crypto", "timelines", "vendor_answers")))
    odir = os.path.join(out, "outputs")
    os.makedirs(odir)
    with open(s["bundle"], "rb") as fh:
        tw_bundle = json.loads(fh.read())
    bom = AIBOM.load(os.path.join(out, "scan", "aibom.json"))
    with open(os.path.join(out, "scan", "graph.json"), encoding="utf-8") as fh:
        g = json.load(fh)
    for fmt in outputs.FORMATS:
        with open(os.path.join(odir, f"{fmt}.json"), "w", encoding="utf-8") as fh:
            json.dump(outputs.build(fmt, bom, g, tw_bundle), fh, indent=2)
    print(f"  output payloads (delivery stubbed): {', '.join(outputs.FORMATS)} in outputs/")

    _step("6. auditor package and offline verification")
    pkg = os.path.join(out, "auditor-package.zip")
    info = auditor.build(hub, pkg, org=org, key_dir=keys)
    print(f"  {pkg}: {info['files']} files, {info['bundles']} bundles, {info['days_to_eu_ai_act']} days to "
          f"{auditor.EU_AI_ACT_DATE.isoformat()}")
    vr = auditor.verify_package(pkg, trust_path=hub.trust_path)
    for b in vr["bundles"]:
        print(f"    {'OK  ' if b['ok'] else 'FAIL'} {b['file']}")
    check("auditor package verifies offline", vr["ok"])

    _step("7. attacks are refused")
    with open(prod_bundles["keydue"][0], "rb") as fh:
        doc = json.loads(fh.read())
    doc["statement"]["records"][0]["result"] = "pass" if doc["statement"]["records"][0]["result"] != "pass" else "fail"
    tampered = os.path.join(out, "tampered.kel.json")
    with open(tampered, "wb") as fh:
        fh.write(kel.dumps(doc))
    t = hub.ingest([tampered])
    print(f"  tampered keydue bundle: {'accepted' if t[0]['ok'] else 'refused'}: {t[0].get('problems', [''])[0]}")
    check("tampered bundle fails", not t[0]["ok"])
    rp = hub.ingest([s["bundle"]])
    print(f"  replayed tallyward bundle: {'accepted' if rp[0]['ok'] else 'refused'}: {rp[0].get('problems', [''])[0]}")
    check("replayed bundle fails", not rp[0]["ok"])
    bad_pkg = os.path.join(out, "auditor-package-tampered.zip")
    with zipfile.ZipFile(pkg) as zin, zipfile.ZipFile(bad_pkg, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "reports/gap-report.md":
                data = data.replace(b"fail", b"pass")
            zout.writestr(item, data)
    bv = auditor.verify_package(bad_pkg, trust_path=hub.trust_path)
    print(f"  tampered package: {'verified' if bv['ok'] else 'refused'}: {(bv['problems'] or [''])[0]}")
    check("tampered auditor package fails", not bv["ok"])

    _step("8. usage meter (counts only, no payments)")
    rep = meter.report(meter_path, s["as_of"][:7])
    for tname, tv in rep["tenants"].items():
        print(f"  {tname}: {tv['monitored_assets']} monitored AI assets in {rep['month']}")
    check("meter counts 40 monitored assets", rep["total_monitored_assets"] == fakeorg.EXPECTED_ASSETS)

    real = [p for p, (_, _, r) in prod_bundles.items() if r]
    _step("done")
    print(f"  real product exporters used: {', '.join(real) or 'none (all simulated)'}")
    print(f"  open {os.path.join(out, 'hub.html')} and {os.path.join(out, 'trust-page.html')}")
    passed = sum(ok for _, ok in checks)
    print(f"  {passed} of {len(checks)} checks passed at {kel.ts(dt.datetime.now(dt.timezone.utc))}")
    return 0 if passed == len(checks) else 1
