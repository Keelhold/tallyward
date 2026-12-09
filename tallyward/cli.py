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
    print(f"report: {r['assets']} assets, {r['findings_open']} open findings, {r['probes_held']} probes held")
    print(f"wrote report.md, oscal-assessment-results.json, cyclonedx-mlbom.json, SHA256SUMS, manifest.json in {a.out}")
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

    rp = sub.add_parser("report", help="compile Markdown, OSCAL, CycloneDX and SHA-256 manifest")
    rp.add_argument("--out", default="tallyward-out")
    rp.add_argument("--mappings", help="alternate mappings YAML")
    rp.set_defaults(func=cmd_report)

    dm = sub.add_parser("demo", help="run the bundled offline demo end to end")
    dm.add_argument("--out", default="tallyward-demo-out")
    dm.set_defaults(func=cmd_demo)
    return p


def main(argv=None):
    a = build_parser().parse_args(argv)
    try:
        return a.func(a)
    except (FileNotFoundError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
