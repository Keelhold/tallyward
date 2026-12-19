# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""CLI commands for the 10x prototype: scan, kel, hub, package, package-verify,
trust-page, export, meter, connectors, readiness-report, answers, deck, demo-10x."""
from __future__ import annotations

import json
import os
import sys
import time


def _err(msg: str) -> int:
    sys.stdout.flush()
    print(f"error: {msg}", file=sys.stderr)
    return 2


def cmd_scan(a) -> int:
    from . import scan
    from ..openscan.checks import at_or_above
    t0 = time.perf_counter()
    try:
        s = scan.run(a.paths, a.out, org=a.org, as_of=a.as_of, key_dir=a.keys, meter_path=a.meter, tenant=a.tenant,
                     restart_chain=a.restart_chain)
    except (OSError, ValueError) as exc:
        return _err(str(exc))
    secs = time.perf_counter() - t0
    if a.json:
        print(json.dumps({k: v for k, v in s.items() if k != "findings"} | {"seconds": round(secs, 3)}, indent=2))
    else:
        print(f"{s['assets']} AI assets ({', '.join(f'{k} {v}' for k, v in s['by_kind'].items())}) in {secs:.2f}s")
        print(f"toxic combinations: {s['graph']['findings']}; ghost-agent candidates: "
              f"{len(s['ghost_agent_candidates'])}")
        for f in s["findings"]:
            print(f"  [{f['severity']}] {f['rule']} {f['agent']} [{','.join(f['owasp_asi'])}]")
        for c in s["controls"]:
            print(f"  {c['control']:<12} {c['result']:<5} {c['severity']:<8} {c['summary']}")
        print(f"wrote aibom.json, graph.json, controls.json, evidence/ in {a.out}"
              + (f"; signed bundle {s['bundle']}" if s["bundle"] else " (unsigned: add --keys to sign)"))
    if a.fail_on_ghost and s["ghost_agent_candidates"]:
        return 1
    if at_or_above(s["controls"], a.fail_on):
        return 1
    return 0


def cmd_kel(a) -> int:
    from ..kel import core as kel
    if a.kel_cmd == "keygen":
        passphrase = None
        if a.passphrase_env:
            passphrase = os.environ.get(a.passphrase_env)
            if not passphrase:
                return _err("the environment variable named by --passphrase-env is empty or not set")
        try:
            paths = kel.keygen(a.keys, a.producer, passphrase=passphrase, valid_days=a.valid_days)
        except (OSError, kel.KELError) as exc:
            return _err(str(exc))
        print(f"wrote {paths['Ed25519']}, {paths['ML-DSA-65']} (keep private) and {paths['public']} (share)")
        for w in kel.key_file_warnings(a.keys):
            print(f"warning: {w}")
        return 0
    from ..flightops.custody import is_custody_package
    from ..recorder.bundle import is_flight_bundle
    flights = [b for b in a.bundles if is_flight_bundle(b) or is_custody_package(b)]
    if flights:  # flight-recorder bundle folders: checkpoints, tail truncation, custody (tallyward.recorder)
        from ..flightops.cli import main as flightops_main
        from ..recorder.cli import main as recorder_main
        rc = 0
        for b in flights:
            tail = [b, "--trust", a.trust] + (["--at", a.at] if a.at else [])
            rc = max(rc, flightops_main(["custody-verify"] + tail) if is_custody_package(b)
                     else recorder_main(["verify"] + tail))
        rest = [b for b in a.bundles if b not in flights]
        if not rest:
            return rc
        a.bundles = rest
    else:
        rc = 0
    argv = list(a.bundles) + ["--trust", a.trust]
    if a.chain:
        argv.append("--chain")
    if a.min_version:
        argv += ["--min-version", a.min_version]
    if a.evidence:
        argv += ["--evidence", a.evidence]
    if a.require_evidence:
        argv.append("--require-evidence")
    if a.at:
        argv += ["--at", a.at]
    return max(rc, kel.main(argv))


def cmd_hub(a) -> int:
    from .hub import Hub, render_html
    h = Hub(a.hub)
    if a.hub_cmd == "trust-add":
        for k in a.keys:
            added = h.trust_add(k)
            print(f"trusted {len(added)} key(s) from {k}: {', '.join(added)}")
        return 0
    if a.hub_cmd == "ingest":
        res = h.ingest(a.paths, evidence_dir=a.evidence)
        for r in res:
            if r["ok"]:
                print(f"accepted {r['file']}: {r['producer']} {r['bundle_id']} ({r['records']} records)")
            else:
                print(f"REJECTED {r['file']}: {'; '.join(r['problems'][:3])}")
        return 0 if all(r["ok"] for r in res) else 1
    v = h.view(a.org)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(v, fh, indent=2)
    if a.html:
        with open(a.html, "w", encoding="utf-8") as fh:
            fh.write(render_html(v))
    for c in v["connected"]:
        print(f"{c['title']:<14} {'connected' if c['connected'] else 'not connected'}"
              + (f", {c['records']} records" if c["connected"] else f" (adds: {c['adds']})"))
    print(f"records {v['summary']['records']}: pass {v['summary']['pass']}, fail {v['summary']['fail']}")
    return 0


def cmd_package(a) -> int:
    from . import auditor
    from .hub import Hub
    info = auditor.build(Hub(a.hub), a.out, org=a.org, key_dir=a.keys)
    print(f"wrote {info['zip']}: {info['files']} files, {info['bundles']} bundle(s), "
          f"{info['days_to_eu_ai_act']} days to {auditor.EU_AI_ACT_DATE.isoformat()}"
          + ("" if info["signed"] else " (unsigned: add --keys)"))
    if info["evidence_missing"]:
        print(f"note: {len(info['evidence_missing'])} evidence file(s) were not supplied by producers")
    return 0


def cmd_package_verify(a) -> int:
    from ..kel import core as kel
    from . import auditor
    r = auditor.verify_package(a.zip, trust_path=a.trust, at=kel.parse_ts(a.at) if a.at else None)
    for b in r["bundles"]:
        print(f"{'OK  ' if b['ok'] else 'FAIL'} {b['file']}")
    for n in r["notes"]:
        print(f"note: {n}")
    for p in r["problems"][:30]:
        print(f"  - {p}")
    print("package verified" if r["ok"] else "package FAILED verification")
    return 0 if r["ok"] else 1


def cmd_trust_page(a) -> int:
    from . import trustpage
    from .hub import Hub
    v = Hub(a.hub).view(a.org)
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(trustpage.render(v, a.org or "Our organization"))
    print(f"wrote {a.out} (static HTML, aggregate counts only)")
    return 0


def cmd_export(a) -> int:
    from . import outputs
    from ..openscan.aibom import AIBOM
    bom = AIBOM.load(os.path.join(a.scan_dir, "aibom.json"))
    with open(os.path.join(a.scan_dir, "graph.json"), encoding="utf-8") as fh:
        g = json.load(fh)
    bundle = None
    if a.bundle:
        with open(a.bundle, encoding="utf-8") as fh:
            bundle = json.load(fh)
    payload = outputs.build(a.format, bom, g, bundle)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    print(f"wrote {a.format} payload to {a.out}" + ("" if a.format == "cyclonedx" else " (delivery not built)"))
    return 0


def cmd_meter(a) -> int:
    from . import meter
    print(json.dumps(meter.report(a.usage, a.month), indent=2))
    return 0


def cmd_connectors(a) -> int:
    from .connectors import SPECS
    for s in sorted(SPECS.values(), key=lambda x: x.priority):
        print(f"{s.priority:>2}. {s.platform:<20} {s.title}  [{'export parser' if s.offline_normalizer else 'spec only'}]")
        if a.verbose:
            for sc in s.read_only_scopes:
                print(f"      scope: {sc}")
            for n in s.never:
                print(f"      never: {n}")
            if s.notes:
                print(f"      note:  {s.notes}")
    print("live read-only connectors: `tallyward connect list` (docs/CONNECTORS.md)")
    return 0


def cmd_agent_evidence(a) -> int:
    from . import agent_evidence as ae
    if not 0 < a.window <= 3600:
        return _err("--window must be 1 to 3600 seconds")
    try:
        r = ae.run(a.cloudtrail, a.scan, a.out, a.keys, window_s=a.window)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return _err(str(exc))
    c, f = r["counts"], r["findings"]
    print(f"{len(r['records'])} agent action(s) signed into {len(r['bundles'])} bundle(s) in {a.out}; "
          f"{c['invocations']} invocation(s) seen; {len(f)} with nobody behind them")
    if not c["invocations"]:
        print("note: no InvokeAgent or InvokeAgentRuntime events: are data events on for the trail?")
    return 0


def cmd_readiness(a) -> int:
    from . import readiness
    from ..kel import core as kel
    if not (a.html or a.md or a.json_out):
        a.html = os.path.join(a.scan_dir, "readiness-report.html")
    try:
        rep = readiness.write(a.scan_dir, a.html, a.md, a.json_out, trust_path=a.trust, title=a.title)
    except (OSError, ValueError, kel.KELError) as exc:
        return _err(str(exc))
    print(readiness.headline(rep))
    print("wrote " + ", ".join(p for p in (a.html, a.md, a.json_out) if p))
    if rep["evidence"] and rep["evidence"]["verified"] is False:
        return 1
    return 0


def cmd_deck(a) -> int:
    from . import deck
    from ..kel import core as kel
    if not (a.html or a.md):
        a.html = os.path.join(a.scan_dir, "proof-deck.html")
    try:
        claims = deck.load_claims(a.claims)
        d = deck.write(a.scan_dir, a.html, a.md, trust_path=a.trust, at=a.at, audience=a.audience, claims=claims,
                       title=a.title)
    except (OSError, ValueError, kel.KELError) as exc:
        return _err(str(exc))
    print(f"{len(d['slides'])} slides, {len(d['seals'])} sealed facts, {len(d['claims'])} claim(s) (not proved); "
          + deck.trust_note(d))
    print("wrote " + ", ".join(p for p in (a.html, a.md) if p))
    return 0


def cmd_answers(a) -> int:
    from . import answers
    from ..kel import core as kel
    if not (a.html or a.md or a.csv):
        a.html = os.path.join(a.scan_dir, "answers.html")
    try:
        rep = answers.write(a.scan_dir, questions_path=a.questions, declared_path=a.declared, trust_path=a.trust,
                            out_csv=a.csv, out_md=a.md, out_html=a.html, title=a.title)
    except (OSError, ValueError, kel.KELError) as exc:
        return _err(str(exc))
    print(answers.headline(rep))
    if rep["proof"].get("trust_in_scan"):
        print(f"warning: --trust is inside the scan folder: {answers.TRUST_IN_SCAN}; use keys obtained "
              "independently", file=sys.stderr)
    print("wrote " + ", ".join(p for p in (a.csv, a.md, a.html) if p))
    # a bundle exists and --trust was given, but nothing could be proved (bad signature, wrong producer, tampered
    # source file or controls.json): fail, so a pipeline does not ship unproved answers by accident
    if a.trust and rep["proof"]["bundle"] and not rep["proof"]["ok"]:
        return 1
    return 0


def cmd_demo10x(a) -> int:
    from . import demo10x
    return demo10x.run(a.out, a.with_products)


def _review_report(d: str, ref: str):
    """A report by path, or by id in the review folder (approved first, then queue)."""
    from . import review as rv
    if os.path.isfile(ref):
        return ref, rv._read(ref)
    rv.check_id(ref)
    for f in ("approved", "queue"):
        p = os.path.join(d, f, ref + ".json")
        if os.path.isfile(p):
            return p, rv._read(p)
    raise rv.ReviewError("E_QUEUE", f"no report {ref!r} (give a path or an id in {d})")


def cmd_review(a) -> int:
    from . import readiness
    from . import review as rv
    d, tp = a.dir, os.path.join(a.dir, "trust.json")
    try:
        if a.review_cmd in ("enroll", "enrol"):
            if not os.path.exists(a.key):
                rv.LocalEd25519Signer.generate(a.key)
            pub = rv.LocalEd25519Signer.load(a.key, a.hint).public_pem()
            trust = rv.load_trust(tp) if os.path.exists(tp) else rv.new_trust()
            rv.enroll(trust, a.hint, pub, a.role, name=a.name, reviewer_id=a.id)
            rv.save_trust(tp, trust)
            print(f"enrolled {a.hint} as {a.role} in {tp} (private key {a.key}: keep it to yourself)")
            return 0
        trust = rv.load_trust(tp)
        signer = rv.LocalEd25519Signer.load(a.key, a.hint) if getattr(a, "key", None) else None
        if a.review_cmd == "declare":
            clients = [dict(zip(("client", "relationship"), c.split("=", 1))) for c in a.client]
            rv.declare(signer, trust, clients)
            rv.save_trust(tp, trust)
            print(f"declared {len(clients)} relationship(s) for {a.hint}" + ("" if clients else ": none"))
        elif a.review_cmd == "add":
            print(f"queued {rv.enqueue(d, a.scan_dir, kel_trust=a.kel_trust, custom_scope=a.custom_scope)}")
        elif a.review_cmd == "queue":
            rows = rv.queue_rows(d, trust)
            print(rv.queue_text(rows))
            if a.html:
                with open(a.html, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(rv.queue_html(rows))
                print(f"wrote {a.html}")
        elif a.review_cmd == "outline":
            print(rv.outline(_review_report(d, a.report)[1]))
        elif a.review_cmd == "opinion":
            text = a.text
            if a.text_file:
                with open(a.text_file, encoding="utf-8") as fh:
                    text = fh.read()
            op = rv.write_opinion(d, a.report, trust, a.by, text, voice=a.voice)
            print(f"opinion saved for {a.report} ({op['label']})")
        elif a.review_cmd == "sign":
            done, skipped = rv.sign_queue(d, signer, a.ids or None)
            print(f"signed {len(done)} report(s) with one signature" + (": " + ", ".join(done) if done else ""))
            for k, why in skipped.items():
                print(f"  waiting {k}: {why}")
            return 0 if done else 1
        elif a.review_cmd == "policy":
            doc = rv.make_policy(signer, trust, delegate=a.delegate, subjects=a.subject, days=a.days,
                                 max_risk=a.max_risk)
            p = rv.open_policy(doc, trust)
            rv._write(os.path.join(d, "policies", p["policy_id"] + ".json"), doc)
            print(f"signed policy {p['policy_id']}: {a.delegate} may seal routine reports up to {a.max_risk} risk "
                  f"for {', '.join(p['subjects'])} until {p['expires']}")
        elif a.review_cmd == "seal":
            done, skipped = rv.seal_queue(d, signer)
            print(f"sealed {len(done)} report(s) under policy" + (": " + ", ".join(done) if done else ""))
            for k, why in skipped.items():
                print(f"  waiting for a person {k}: {why}")
        elif a.review_cmd == "revoke":
            rv.revoke(signer, trust, a.policy_id, a.reason)
            rv.save_trust(tp, trust)
            print(f"revoked {a.policy_id}; share the updated {tp} with everyone who verifies")
        elif a.review_cmd == "sample":
            draft_path = os.path.join(d, "samples", a.period + ".draft.json")
            if not a.result:
                if not a.log or not a.date:
                    return _err("drawing a sample needs --log (the proof log) and --date (the day whose head seeds it)")
                draft = rv.draw_sample(d, trust, a.period, a.log, a.date, a.size)
                rv._write(draft_path, draft)
                print(f"sample for {a.period} (seed {draft['seed']['head'][:16]}... from the proof log on {a.date}, "
                      f"{len(draft['population'])} policy-sealed): " + (", ".join(draft["sample"]) or "none"))
            else:
                results = {}
                for r in a.result:
                    rid, _, rest = r.partition("=")
                    outcome, _, note = rest.partition(":")
                    results[rid] = (outcome, note)
                rv.sign_sample(d, rv._read(draft_path), results, signer)
                print(f"signed sample review {os.path.join(d, 'samples', a.period + '.json')}")
        elif a.review_cmd == "verify":
            if a.sample:
                if not a.log:
                    return _err("verifying a sample needs --log: without the proof log the seed cannot be checked")
                r = rv.verify_sample(rv._read(a.report), trust, a.log, d)
                print(f"{a.report}: {'VALID' if r['valid'] else 'INVALID'}"
                      + (f"  sample of {len(r['sample'])} for {r['period']} reviewed by {r['reviewer']}" if r["valid"] else ""))
                for e in r["errors"]:
                    print(f"  error {e['code']}: {e['detail']}")
                return 0 if r["valid"] else 1
            path, rep = _review_report(d, a.report)
            r = rv.verify_report(rep, trust)
            print(f"{path}: {'VALID' if r['valid'] else 'INVALID'}  {r['status']}")
            for e in r["signoffs"]:
                print("  " + rv.signoff_line(e))
            for e in r["errors"]:
                print(f"  error {e['code']}: {e['detail']}")
            for w in r["warnings"]:
                print(f"  warning: {w}")
            for out, fn in ((a.html, readiness.to_html), (a.md, readiness.to_markdown)):
                if out:
                    with open(out, "w", encoding="utf-8", newline="\n") as fh:
                        fh.write(fn(rep, r))
            return 0 if r["valid"] else 1
    except (OSError, ValueError) as exc:
        return _err(str(exc))
    return 0


def cmd_missing(a) -> int:
    from . import missing
    try:
        m = missing.find(a.scan_dir)
        for path, text in ((a.md, missing.to_markdown(m)), (a.json_out, json.dumps(m, indent=2, sort_keys=True) + "\n")):
            if path:
                with open(path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(text)
    except (OSError, ValueError, KeyError) as exc:
        return _err(str(exc))
    for q in m["must_fix"] + m["must_confirm"]:    # ascii(): a hostile export cannot break or forge console lines
        print(("FIX      " if q in m["must_fix"] else "CONFIRM  ") + ascii(q["ask"])[1:-1])
    print(f"{len(m['given'])} inputs read, {len(m['must_fix'])} to fix, {len(m['must_confirm'])} to confirm")
    return 1 if m["must_fix"] else 0


def cmd_readiness_check(a) -> int:
    from . import readiness
    from ..kel import core as kel
    try:
        bad = readiness.check(a.scan_dir, a.report, trust_path=a.trust, title=a.title)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, kel.KELError) as exc:
        return _err(f"{type(exc).__name__}: {exc}" if isinstance(exc, (KeyError, TypeError, AttributeError)) else str(exc))
    if bad:
        print("report does NOT match the scan: " + ", ".join(bad))
        return 1
    print("report matches the scan" + ("; signature verified" if a.trust else
                                      "; signature NOT checked, and any 'verified' line in the report is untested: pass --trust"))
    return 0


def cmd_seal_check(a) -> int:
    from . import seal
    from ..kel import core as kel
    try:
        s, bad = seal.check(a.scan_dir, a.report, a.countersignature, a.key)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, kel.KELError) as exc:
        return _err(str(exc))
    if a.allow_test and bad == ["made from a test payment: not a real countersignature"]:
        bad = []
    if bad:    # ascii(): a hostile name cannot break or forge console lines
        print(ascii("countersignature does NOT hold: " + "; ".join(bad))[1:-1])
        return 1
    print(ascii(f"countersigned by {s['office']} for {s['issued_to']} on {s['on']}, ref {s['ref']}")[1:-1]
          + (" (TEST payment: not a real countersignature)" if s["test"] else ""))
    return 0


def add_parsers(sub) -> None:
    s = sub.add_parser("scan", help="free offline scan of exported platform configs: AI-BOM, ghost agents, evidence")
    s.add_argument("paths", nargs="+", help="tallyward-export JSON files or folders of them")
    s.add_argument("--out", default="tallyward-scan")
    s.add_argument("--org")
    s.add_argument("--as-of", help="date to judge staleness (default: newest export date)")
    s.add_argument("--keys", help="sign the evidence with these KEL keys (see `tallyward kel keygen`)")
    s.add_argument("--meter", help="append monitored-asset counts to this usage file")
    s.add_argument("--tenant", help="tenant name for the usage meter")
    s.add_argument("--json", action="store_true")
    s.add_argument("--fail-on-ghost", action="store_true", help="exit 1 if any ghost-agent candidate is found")
    s.add_argument("--fail-on", default="none", choices=("none", "low", "medium", "high", "critical"),
                   help="exit 1 if a control fails with this severity or higher")
    s.add_argument("--restart-chain", action="store_true",
                   help="start a new evidence chain on purpose when evidence-chain.json is missing")
    s.set_defaults(func=cmd_scan)

    k = sub.add_parser("kel", help="Keelhold Evidence Link: keygen and offline verify")
    ks = k.add_subparsers(dest="kel_cmd", required=True)
    kg = ks.add_parser("keygen")
    kg.add_argument("--keys", required=True)
    kg.add_argument("--producer", default="tallyward")
    kg.add_argument("--passphrase-env", help="encrypt the private keys with the passphrase in this environment "
                    "variable (load them later with KEL_KEY_PASSPHRASE)")
    kg.add_argument("--valid-days", type=int, help="record an expiry date in kel-public-keys.json")
    kv = ks.add_parser("verify")
    kv.add_argument("bundles", nargs="+", help="KEL bundle files, or flight-recorder bundle / custody folders")
    kv.add_argument("--trust", required=True)
    kv.add_argument("--evidence")
    kv.add_argument("--require-evidence", action="store_true")
    kv.add_argument("--at")
    kv.add_argument("--chain", action="store_true", help="also check previous-bundle links, in the order given")
    kv.add_argument("--min-version", choices=("0.1", "0.2"))
    k.set_defaults(func=cmd_kel)

    h = sub.add_parser("hub", help="ingest KEL bundles from any producer and show the combined view")
    hs = h.add_subparsers(dest="hub_cmd", required=True)
    ht = hs.add_parser("trust-add")
    ht.add_argument("keys", nargs="+", help="kel-public-keys.json files")
    hi = hs.add_parser("ingest")
    hi.add_argument("paths", nargs="+")
    hi.add_argument("--evidence", help="folder of evidence files named by SHA-256")
    hv = hs.add_parser("view")
    hv.add_argument("--org")
    hv.add_argument("--html")
    hv.add_argument("--json")
    for x in (ht, hi, hv):
        x.add_argument("--hub", default="tallyward-hub")
    h.set_defaults(func=cmd_hub)

    p = sub.add_parser("package", help="one-click auditor package (zip) from the hub")
    p.add_argument("--hub", default="tallyward-hub")
    p.add_argument("--org")
    p.add_argument("--keys", help="sign SHA256SUMS with these tallyward KEL keys")
    p.add_argument("--out", default="auditor-package.zip")
    p.set_defaults(func=cmd_package)

    pv = sub.add_parser("package-verify", help="verify an auditor package offline")
    pv.add_argument("zip")
    pv.add_argument("--trust", help="keys you obtained out of band (default: the keys inside the zip)")
    pv.add_argument("--at")
    pv.set_defaults(func=cmd_package_verify)

    tp = sub.add_parser("trust-page", help="static public AI trust page from the hub")
    tp.add_argument("--hub", default="tallyward-hub")
    tp.add_argument("--org")
    tp.add_argument("--out", default="trust-page.html")
    tp.set_defaults(func=cmd_trust_page)

    ex = sub.add_parser("export", help="CycloneDX ML-BOM, OCSF, Vanta, Sentinel, Jira, Slack or Teams payload")
    ex.add_argument("--format", required=True, choices=["cyclonedx", "ocsf", "vanta", "sentinel", "jira", "slack",
                                                        "teams"])
    ex.add_argument("--scan-dir", default="tallyward-scan")
    ex.add_argument("--bundle", help="the scan's KEL bundle, to attach signed-record references")
    ex.add_argument("--out", required=True)
    ex.set_defaults(func=cmd_export)

    m = sub.add_parser("meter", help="monitored AI assets per tenant for a month (partner billing, no payments)")
    m.add_argument("--usage", required=True)
    m.add_argument("--month", required=True, help="YYYY-MM")
    m.set_defaults(func=cmd_meter)

    c = sub.add_parser("connectors", help="list connectors, build order and read-only scopes")
    c.add_argument("-v", "--verbose", action="store_true")
    c.set_defaults(func=cmd_connectors)

    r = sub.add_parser("readiness-report", help="shareable single-file HTML (and Markdown) readiness report "
                                                "from a `tallyward scan` output folder")
    r.add_argument("scan_dir", help="the --out folder of `tallyward scan`")
    r.add_argument("--html", help="HTML file to write (default: <scan_dir>/readiness-report.html)")
    r.add_argument("--md", help="Markdown file to write")
    r.add_argument("--json", dest="json_out", help="JSON file with the report data")
    r.add_argument("--trust", help="kel-public-keys.json or kel-trust.json: verify the bundle while generating")
    r.add_argument("--title")
    r.set_defaults(func=cmd_readiness)

    ae = sub.add_parser("agent-evidence", help="AWS agent actions from CloudTrail, joined to owner and person, "
                                              "signed as KEL action receipts (offline)")
    ae.add_argument("cloudtrail", nargs="+", help="CloudTrail files: trail .json / .json.gz or JSON lines "
                                                  "(lookup-events output reads, but holds no data events)")
    ae.add_argument("--scan", required=True, help="the --out folder of `tallyward scan` (owners and agent roles)")
    ae.add_argument("--keys", required=True, help="KEL signing keys folder")
    ae.add_argument("--out", default="agent-evidence")
    ae.add_argument("--window", type=int, default=300, help="seconds before an action to look for who invoked it")
    ae.set_defaults(func=cmd_agent_evidence)

    rv = sub.add_parser("review", help="human review of readiness reports: queue, batch sign-off, policies, "
                                       "opinions, sampling, verify")
    rv.add_argument("--dir", default="tallyward-review", help="review folder (trust.json, queue/, approved/ ...)")
    rs = rv.add_subparsers(dest="review_cmd", required=True)

    def signer_args(x, required=True):
        x.add_argument("--key", required=required, help="private key PEM (local Ed25519)")
        x.add_argument("--hint", required=required, help="the key's name in trust.json")

    x = rs.add_parser("enroll", aliases=["enrol"], help="add a reviewer (owner, partner) or the system key to trust.json; makes the key "
                                    "if the file does not exist")
    signer_args(x)
    x.add_argument("--role", required=True, choices=["owner", "partner", "machine"])
    x.add_argument("--name", help="reviewer's display name, e.g. Dana Reyes")
    x.add_argument("--id", help="reviewer id, e.g. reviewer:dana")
    x = rs.add_parser("declare", help="sign your conflict-of-interest declaration (needed before you sign)")
    signer_args(x)
    x.add_argument("--client", action="append", default=[], metavar="CLIENT=RELATIONSHIP")
    x = rs.add_parser("add", help="queue a readiness report built from a scan folder")
    x.add_argument("scan_dir")
    x.add_argument("--kel-trust", help="kel-public-keys.json: verify the scan's evidence while queueing")
    x.add_argument("--custom-scope", help="describe a custom engagement scope (never sealed under a policy)")
    x = rs.add_parser("queue", help="what is waiting: risk flags and what changed since the last approved version")
    x.add_argument("--html", help="also write the queue as one HTML page")
    x = rs.add_parser("outline", help="suggested headings and facts for your opinion (never the opinion itself)")
    x.add_argument("report")
    x = rs.add_parser("opinion", help="save your opinion on a report: typed, or the transcript of a voice note")
    x.add_argument("report")
    x.add_argument("--by", required=True, help="your key hint in trust.json")
    x.add_argument("--text")
    x.add_argument("--text-file", help="file with the opinion text (for example your reviewed transcript)")
    x.add_argument("--voice", help="the voice note the text was transcribed from; its SHA-256 is signed")
    x = rs.add_parser("sign", help="approve waiting reports with one signature (all, or the ids given)")
    signer_args(x)
    x.add_argument("ids", nargs="*")
    x = rs.add_parser("policy", help="owner: sign a delegation policy for routine reports")
    signer_args(x)
    x.add_argument("--delegate", required=True, help="hint of the system key that may seal under it")
    x.add_argument("--subject", action="append", required=True, help="client (organization) it covers; repeat")
    x.add_argument("--days", type=int, default=90)
    x.add_argument("--max-risk", default="medium", choices=["none", "low", "medium"])
    x = rs.add_parser("seal", help="system: seal queued reports an active policy covers; the rest wait")
    signer_args(x)
    x = rs.add_parser("revoke", help="owner: revoke a delegation policy (one signed record)")
    signer_args(x)
    x.add_argument("policy_id")
    x.add_argument("--reason", default="")
    x = rs.add_parser("sample", help="draw this period's random sample from the proof log head, or sign its review")
    signer_args(x, required=False)
    x.add_argument("--period", required=True, help="ISO week, e.g. 2026-W51")
    x.add_argument("--log", help="proof log, JSONL: one block per line with \"date\" and \"hash\"")
    x.add_argument("--date", help="day whose head hash seeds the sample, YYYY-MM-DD")
    x.add_argument("--size", type=int, default=3)
    x.add_argument("--result", action="append", metavar="ID=ok|issue[:note]", help="sign: one per sampled report")
    x = rs.add_parser("verify", help="check a report's sign-offs and name who signed (or a sample review)")
    x.add_argument("report", help="report JSON path or id in the review folder")
    x.add_argument("--sample", action="store_true", help="the file is a signed sample review")
    x.add_argument("--log", help="with --sample: check the seed against this proof log")
    x.add_argument("--html")
    x.add_argument("--md")
    rv.set_defaults(func=cmd_review)
    dk = sub.add_parser("deck", help="Proof deck: slides for a customer security review where every figure is "
                                      "sealed to the signed scan evidence (single-file HTML and Markdown)")
    dk.add_argument("scan_dir", help="the --out folder of a signed `tallyward scan`")
    dk.add_argument("--html", help="HTML file to write (default: <scan_dir>/proof-deck.html)")
    dk.add_argument("--md", help="Markdown file to write")
    dk.add_argument("--audience", default="general", choices=("general", "bank", "insurer", "health"),
                    help="headings and wording only; facts and figures are the same for every audience")
    dk.add_argument("--claims", help='JSON list of {"text", "by", "date"} the company declares (shown as '
                                     '"claim, not proved", never sealed)')
    dk.add_argument("--trust", help="kel-public-keys.json or kel-trust.json to verify the bundle (default: "
                                    "<scan_dir>/kel-public-keys.json; keys inside the scan folder are marked as "
                                    "not independent proof)")
    dk.add_argument("--at", help="verify the bundle as of this UTC time (YYYY-MM-DDTHH:MM:SSZ)")
    dk.add_argument("--title", help="your own title, shown with a ring as chosen by the presenter (no digits, no "
                                    "certification words such as certified, compliant, SOC, ISO, audited)")
    dk.set_defaults(func=cmd_deck)

    an = sub.add_parser("answers", help="answer cards for the AI-governance part of a security questionnaire, "
                                         "proved from signed scan evidence (CSV, Markdown, HTML)")
    an.add_argument("scan_dir", help="the --out folder of `tallyward scan`")
    an.add_argument("--questions", help="the buyer's questionnaire CSV, comma or semicolon (columns id,question; "
                                        "optional bank_id to confirm a mapping; others kept)")
    an.add_argument("--declared", help="JSON: question id -> {answer, by, date} for answers a person declares")
    an.add_argument("--trust", help="the producer's kel-public-keys.json or a kel-trust.json, obtained independently "
                                    "(not from the scan folder); without it nothing is proved")
    an.add_argument("--csv", help="CSV file to write")
    an.add_argument("--md", help="Markdown file to write")
    an.add_argument("--html", help="HTML file to write (default: <scan_dir>/answers.html)")
    an.add_argument("--title")
    an.set_defaults(func=cmd_answers)

    ms = sub.add_parser("missing", help="what the scan was not given: things the inputs point to that no input "
                                        "describes, empty or old exports, platforms to confirm; --md writes a sign-off sheet")
    ms.add_argument("scan_dir", help="the --out folder of `tallyward scan`")
    ms.add_argument("--md", help="sign-off sheet to write (Markdown)")
    ms.add_argument("--json", dest="json_out", help="JSON file with the same findings")
    ms.set_defaults(func=cmd_missing)

    rc = sub.add_parser("readiness-check", help="rebuild a readiness report from its scan folder and fail "
                                                "if any figure in the report differs")
    rc.add_argument("scan_dir", help="the --out folder of `tallyward scan`")
    rc.add_argument("report", help="the report to check (.json data file, .html or .md)")
    rc.add_argument("--trust", help="kel-public-keys.json or kel-trust.json: also verify the bundle signature")
    rc.add_argument("--title", help="the --title the report was made with")
    rc.set_defaults(func=cmd_readiness_check)

    sc = sub.add_parser("seal-check", help="check a countersignature against the scan folder, the report and "
                                           "your own copy of the signing office's public key")
    sc.add_argument("scan_dir", help="the --out folder of `tallyward scan`")
    sc.add_argument("report", help="the report that was countersigned")
    sc.add_argument("countersignature", help="the countersignature file")
    sc.add_argument("--key", required=True, help="the office's public key file, fetched by you from its published address")
    sc.add_argument("--allow-test", action="store_true", help="let a countersignature from a test payment pass (for trying it out)")
    sc.set_defaults(func=cmd_seal_check)

    d = sub.add_parser("demo-10x", help="offline 10x demo: fake org, ghost agents, hub, auditor package")
    d.add_argument("--out", default="tallyward-demo-10x-out")
    d.add_argument("--with-products", help="folder holding keydue/, agent-ledger/, ai-vendor-kit/ checkouts")
    d.set_defaults(func=cmd_demo10x)
