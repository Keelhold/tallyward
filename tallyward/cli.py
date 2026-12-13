# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""tallyward command line."""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from . import diff as diff_mod
from . import engagement as eng_mod
from . import report as report_mod
from .collectors import run_all
from .model import Inventory, write_json


def cmd_discover(a):
    inv = Inventory()
    for root in a.paths:
        if not os.path.isdir(root):
            print(f"error: {root} is not a directory", file=sys.stderr)
            return 2
        run_all(root, inv, include_user_mcp=a.include_user_mcp)
    out = os.path.join(a.out, "inventory.json")
    if os.path.exists(out):
        inv.carry_first_seen(Inventory.load(out))
    inv.save(out)
    kinds = {}
    for x in inv.assets.values():
        kinds[x.kind] = kinds.get(x.kind, 0) + 1
    print(f"discovered {len(inv.assets)} AI assets: " + ", ".join(f"{k}={v}" for k, v in sorted(kinds.items())))
    print(f"static findings: {len(inv.findings)}")
    for f in inv.findings:
        print(f"  [{f.severity}] {f.type}: {f.title}")
    print(f"wrote {out}")
    return 0


def cmd_diff(a):
    inv_path = os.path.join(a.out, "inventory.json")
    inv = Inventory.load(inv_path)
    declared = diff_mod.load_declared(a.declared)
    result, findings = diff_mod.compute(inv, declared, declared_path=os.path.basename(a.declared))
    result["findings"] = [f.to_dict() for f in findings]
    write_json(os.path.join(a.out, "diff.json"), result)
    inv.save(inv_path)  # persist owners learned from the declared inventory
    s = result["summary"]
    print(f"declared entries {s['declared_entries']}, discovered assets {s['discovered']}")
    print(f"running but unregistered: {s['running_unregistered']}")
    for k in result["running_unregistered"]:
        print(f"  - {k}")
    print(f"registered but no evidence: {s['registered_no_evidence']}")
    for e in result["registered_no_evidence"]:
        print(f"  - {e['id']}")
    print(f"risky or over-permissioned: {s['risky_or_overpermissioned']}")
    for r in result["risky_or_overpermissioned"]:
        print(f"  - {r['asset']}: {', '.join(r['checks'])}")
    return 0


def cmd_prove(a):
    from .probes import runner

    if a.approve:
        d = eng_mod.approve(a.engagement)
        print(f"signed off {a.engagement}: approval_digest {d}")
        return 0
    try:
        summary, findings = runner.run(a.engagement, a.out, execute=a.execute, target_names=a.target or None)
    except eng_mod.EngagementError as e:
        sys.stdout.flush()
        print(f"refused: {e}", file=sys.stderr)
        return 3
    summary["engagement_path"] = os.path.abspath(a.engagement)
    if not a.execute:
        print(f"dry run: engagement {summary['engagement_id']} would send {summary['planned_requests']} "
              f"request(s) (budget {summary['budget']}). Add --execute to run.")
        for p in summary["plan"]:
            print(f"  {p['target']:<14} {p['probe']:<20} {p['url']}")
        return 0
    summary["findings"] = [f.to_dict() for f in findings]
    write_json(os.path.join(a.out, "prove.json"), summary)
    for r in summary["results"]:
        print(f"  {r['target']:<14} {r['probe']:<20} {r['verdict'].upper()}")
    for ad in summary["adapters"]:
        print(f"  adapter {ad['adapter']} on {ad['target']}: {ad['status']}")
    print(f"sent {summary['requests_sent']} of {summary['budget']} budgeted requests; wrote {os.path.join(a.out, 'prove.json')}")
    return 0


def cmd_report(a):
    r = report_mod.build(a.out, a.mappings)
    print(f"report: {r['assets']} assets, {r['findings_open']} open findings, {r['probes_held']} probes or checks held")
    print(f"wrote report.md, oscal-assessment-results.json, cyclonedx-mlbom.json, tallyward.sarif, SHA256SUMS, "
          f"manifest.json in {a.out}")
    return 0


def _write_sarif(path, findings):
    from . import sarif
    write_json(path, sarif.build(findings, report_mod.load_mappings()))
    print(f"wrote {path}")


def cmd_pin(a):
    from . import pin

    if not os.path.isdir(a.path):
        print(f"error: {a.path} is not a directory", file=sys.stderr)
        return 2
    lock = a.lock or os.path.join(a.path, pin.LOCK_NAME)
    entries, texts = pin.snapshot(a.path)
    findings = pin.scan_entries(entries, texts, allow_hosts=tuple(h.lower() for h in a.allow_host or []))
    kinds = {}
    for e in entries.values():
        kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
    drift = None
    if a.check:
        if not os.path.exists(lock):
            print(f"error: no lockfile at {lock}; run `tallyward pin` first", file=sys.stderr)
            return 2
        locked = pin.read_lock(lock)
        drift = pin.compare(locked, entries)
        findings = pin.drift_findings(drift, locked, entries) + findings
        print(f"lock check against {lock}: {len(drift['added'])} added, {len(drift['removed'])} removed, "
              f"{len(drift['changed'])} changed")
        for k in drift["added"]:
            print(f"  + {k}")
        for k in drift["removed"]:
            print(f"  - {k}")
        for c in drift["changed"]:
            what = c["fields"] + [f"tools {x}: {', '.join(y)}" for x, y in c["tools"].items()]
            print(f"  ~ {c['id']} ({'; '.join(what)})")
    else:
        pin.write_lock(lock, entries)
        print(f"pinned {len(entries)} entries ({', '.join(f'{k} {v}' for k, v in sorted(kinds.items())) or 'none'}) to {lock}")
    content = [f for f in findings if f.type.startswith("SKILL_") or f.type == "PIN_UNSCANNED_FILE"]
    print(f"hidden-instruction findings: {len(content)}")
    for f in content:
        e = f.evidence[0]
        print(f"  [{f.severity}] {f.type} {e.path}:{e.line} {e.excerpt[:90]}")
    if a.out:
        write_json(os.path.join(a.out, "pin.json"), {
            "root": os.path.abspath(a.path), "lockfile": os.path.abspath(lock), "mode": "check" if a.check else "pin",
            "entries": len(entries), "drift": drift, "findings": [f.to_dict() for f in findings]})
    if a.sarif:
        _write_sarif(a.sarif, findings)
    if a.check:
        blocking = pin.at_or_above(content, a.fail_on)
        changed = bool(drift["added"] or drift["removed"] or drift["changed"])
        if changed or blocking:
            print(f"check failed: {'lockfile drift' if changed else ''}{' and ' if changed and blocking else ''}"
                  f"{f'{len(blocking)} finding(s) at or above {a.fail_on}' if blocking else ''}")
            return 1
        print("check passed")
    return 0


def cmd_authcheck(a):
    from . import authcheck

    try:
        summary, findings = authcheck.run(a.engagement, a.out, execute=a.execute, target_names=a.target or None)
    except eng_mod.EngagementError as e:
        sys.stdout.flush()
        print(f"refused: {e}", file=sys.stderr)
        return 3
    print(f"MCP authorization spec revision {summary['spec']['revision']} ({summary['spec']['source']})")
    if not a.execute:
        print(f"dry run: engagement {summary['engagement_id']} would send up to {summary['planned_requests']} "
              f"request(s) (budget {summary['budget']}). Add --execute to run.")
        for p in summary["plan"]:
            print(f"  {p['target']:<14} {p['check']:<22} {p['url']}")
        return 0
    summary["findings"] = [f.to_dict() for f in findings]
    write_json(os.path.join(a.out, "authcheck.json"), summary)
    for r in summary["results"]:
        print(f"  {r['target']:<14} {r['check']:<22} {r['verdict'].upper():<12} {r['detail']}")
    print(f"sent {summary['requests_sent']} of {summary['budget']} budgeted requests; "
          f"wrote {os.path.join(a.out, 'authcheck.json')}")
    if a.sarif:
        _write_sarif(a.sarif, findings)
    return 0


def cmd_demo(a):
    from . import demo

    return demo.run(a.out)


def build_parser():
    p = argparse.ArgumentParser(prog="tallyward", description="Find AI from evidence, prove controls hold, emit audit evidence.")
    p.add_argument("--version", action="version", version=f"tallyward {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("discover", help="read-only discovery over one or more directories")
    d.add_argument("paths", nargs="+")
    d.add_argument("--out", default="tallyward-out")
    d.add_argument("--include-user-mcp", action="store_true",
                   help="also read this user's MCP client configs (Claude Desktop, Cursor, VS Code, Windsurf)")
    d.set_defaults(func=cmd_discover)

    df = sub.add_parser("diff", help="compare discovered assets with a declared inventory")
    df.add_argument("declared", help="declared inventory YAML or JSON")
    df.add_argument("--out", default="tallyward-out")
    df.set_defaults(func=cmd_diff)

    pr = sub.add_parser("prove", help="run consented probes named in a signed-off engagement file")
    pr.add_argument("--engagement", default="engagement.yaml")
    pr.add_argument("--out", default="tallyward-out")
    pr.add_argument("--execute", action="store_true", help="send requests (default is a dry run)")
    pr.add_argument("--target", action="append", help="limit to named target(s)")
    pr.add_argument("--approve", action="store_true", help="sign off the engagement file (writes approval_digest)")
    pr.set_defaults(func=cmd_prove)

    rp = sub.add_parser("report", help="compile Markdown, OSCAL, CycloneDX, SARIF and SHA-256 manifest")
    rp.add_argument("--out", default="tallyward-out")
    rp.add_argument("--mappings", help="alternate mappings YAML")
    rp.set_defaults(func=cmd_report)

    pn = sub.add_parser("pin", help="lock MCP servers, tool descriptions and skill files; --check fails on drift",
                        description="Write tallyward.lock.json with SHA-256 hashes of MCP server identities, tool "
                                    "description JSON files and skill or rules files (SKILL.md, AGENTS.md, CLAUDE.md, "
                                    ".cursorrules and similar), and scan them for hidden instructions. Parse-only: "
                                    "nothing scanned is executed. With --check, compare against the lockfile and exit 1 "
                                    "on any added, removed or changed entry, or on findings at or above --fail-on.")
    pn.add_argument("path", nargs="?", default=".")
    pn.add_argument("--lock", help="lockfile path (default: <path>/tallyward.lock.json)")
    pn.add_argument("--check", action="store_true", help="compare with the lockfile instead of writing it")
    pn.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="high",
                    help="with --check, also exit 1 on hidden-instruction findings at or above this severity (default high)")
    pn.add_argument("--allow-host", action="append", help="host allowed in instructions that send or fetch data")
    pn.add_argument("--out", help="also write pin.json here for `tallyward report`")
    pn.add_argument("--sarif", help="write SARIF 2.1.0 to this file")
    pn.set_defaults(func=cmd_pin)

    ac = sub.add_parser("authcheck", help="MCP authorization conformance checks under a signed-off engagement",
                        description="Check an MCP server's HTTP authorization against the MCP authorization spec "
                                    "(revision 2026-07-28): protected resource metadata, 401 and WWW-Authenticate on "
                                    "missing or malformed tokens, audience and issuer validation, no token passthrough "
                                    "to upstream APIs, HTTPS for non-localhost. Needs an engagement that enables the "
                                    "mcp-authcheck probe set and lists the target with type: mcp. Dry run by default.")
    ac.add_argument("--engagement", default="engagement.yaml")
    ac.add_argument("--out", default="tallyward-out")
    ac.add_argument("--execute", action="store_true", help="send requests (default is a dry run)")
    ac.add_argument("--target", action="append", help="limit to named MCP target(s)")
    ac.add_argument("--sarif", help="also write SARIF 2.1.0 to this file")
    ac.set_defaults(func=cmd_authcheck)

    dm = sub.add_parser("demo", help="run the bundled offline demo end to end")
    dm.add_argument("--out", default="tallyward-demo-out")
    dm.set_defaults(func=cmd_demo)

    sub.add_parser("mcp", help="run the open read-only MCP server on stdio (same as tallyward-mcp)", add_help=False)
    sub.add_parser("recorder", help="flight recorder for any non-human actor (same as tallyward-recorder)",
                   add_help=False)
    sub.add_parser("replay", help="verified incident timeline from a flight bundle, custody package or store",
                   add_help=False)
    sub.add_parser("custody-export", help="signed chain-of-custody package of selected flight-recorder receipts",
                   add_help=False)
    sub.add_parser("custody-verify", help="verify a chain-of-custody package offline", add_help=False)
    sub.add_parser("record", help="run a command and record it as a signed receipt: tallyward record ... -- cmd",
                   add_help=False)

    from .tenx.cli10x import add_parsers
    add_parsers(sub)
    from .connectors.cli import add_parser as add_connect
    add_connect(sub)
    return p


def main(argv=None):
    args = sys.argv[1:] if argv is None else list(argv)
    if args[:1] == ["mcp"]:  # the open stdio MCP server (Apache-2.0); its own options follow
        from .openmcp.server import main as mcp_main
        return mcp_main(args[1:])
    if args[:1] in (["recorder"], ["record"]):  # the open flight recorder (Apache-2.0)
        from .recorder.cli import main as recorder_main
        return recorder_main(args[1:] if args[0] == "recorder" else args)
    if args[:1] in (["replay"], ["custody-export"], ["custody-verify"]):
        from .flightops.cli import main as flightops_main
        return flightops_main(args)
    a = build_parser().parse_args(argv)
    try:
        return a.func(a)
    except (FileNotFoundError, FileExistsError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
