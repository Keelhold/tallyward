# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""`tallyward connect ...`

    tallyward connect list
    tallyward connect manifest <platform>            print the access manifest (JSON)
    tallyward connect preflight <platform> --out DIR [--keys K] [--policy profile.yaml]
    tallyward connect <platform> --out DIR [--keys K] [--dry-run]
    tallyward connect check-log DIR                  offline: calls made within the manifest?
    tallyward connect template aws|microsoft         setup template (CloudFormation / setup script)
"""
from __future__ import annotations

import json
import os
import sys

from . import CONNECTORS, PLANNED, get
from .base import ConnectorError
from .manifest import LIVE_STATUS

ACTIONS = ("list", "manifest", "preflight", "check-log", "template")
TEMPLATES = {"aws": "aws-readonly-role.cfn.json", "microsoft": "entra-setup.ps1",
             "microsoft-sh": "entra-setup.sh"}
TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")


def add_parser(sub) -> None:
    c = sub.add_parser("connect", help="live read-only connectors: preflight, collect, signed access manifest",
                       description="Live read-only connectors (v0.1, " + LIVE_STATUS + "). Emits the same "
                                   "tallyward-export files `tallyward scan` reads, plus access-manifest.json and "
                                   "call-log.json. See docs/CONNECTORS.md.")
    c.add_argument("action", help=f"a platform ({', '.join(sorted(CONNECTORS))}) or one of {', '.join(ACTIONS)}")
    c.add_argument("target", nargs="?", help="platform (for manifest/preflight/template) or folder (check-log)")
    c.add_argument("--out", default="tallyward-connect")
    c.add_argument("--keys", help="sign the access record / pre-flight report with these KEL keys")
    c.add_argument("--dry-run", action="store_true", help="send nothing; the call log is the plan")
    c.add_argument("--policy", help="customer policy profile (YAML/JSON): forbidden_platforms, "
                                    "forbidden_permissions, allowed_regions")
    c.add_argument("--domain", action="append", default=[], help="your organisation's domains (repeatable)")
    c.add_argument("--module", action="append", default=[], help="enable an opt-in module (see the manifest)")
    c.add_argument("--org", help="organisation name for the KEL subject")
    g = c.add_argument_group("aws")
    g.add_argument("--role-arn")
    g.add_argument("--external-id")
    g.add_argument("--region", action="append", default=[])
    g.add_argument("--account", help="AWS account label, or the Google Cloud project id")
    g.add_argument("--lookback-days", type=int, default=7)
    g = c.add_argument_group("microsoft / okta")
    g.add_argument("--tenant-id")
    g.add_argument("--client-id")
    g.add_argument("--match", help="regex on displayName: also treat matching service principals as agents")
    g.add_argument("--okta-domain")
    g = c.add_argument_group("github")
    g.add_argument("--github-org")
    g.add_argument("--installation-id")
    g.add_argument("--app-id")
    g.add_argument("--mcp-repo", action="append", default=[], help="OWNER/REPO whose .mcp.json to read")
    c.set_defaults(func=run)


def _options(a) -> dict:
    return {"out": a.out, "domains": a.domain, "modules": a.module, "org": a.org, "role_arn": a.role_arn,
            "external_id": a.external_id, "regions": a.region, "account": a.account, "project": a.account,
            "lookback_days": a.lookback_days, "tenant_id": a.tenant_id, "client_id": a.client_id, "match": a.match,
            "okta_domain": a.okta_domain, "github_org": a.github_org, "installation_id": a.installation_id,
            "app_id": a.app_id, "mcp_repos": a.mcp_repo}


def _err(msg: str, code: int = 2) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return code


def run(a) -> int:
    from . import runner
    act = a.action
    if act == "list":
        for p in sorted(CONNECTORS):
            m = get(p).manifest()
            print(f"{p:<10} built    {m.title}  [{len(m.calls)} calls, {len(m.unverified())} unverified names; "
                  f"{LIVE_STATUS}]")
        for p, why in sorted(PLANNED.items()):
            print(f"{p:<10} planned  {why}")
        return 0
    if act == "check-log":
        if not a.target:
            return _err("check-log needs a folder")
        problems = runner.check_log_files(a.target)
        for p in problems:
            print(f"  outside manifest: {p}")
        print("call log is within the manifest" if not problems else f"{len(problems)} problem(s)")
        return 1 if problems else 0
    if act == "template":
        name = TEMPLATES.get(a.target or "")
        if not name:
            return _err(f"templates: {', '.join(TEMPLATES)}")
        with open(os.path.join(TEMPLATE_DIR, name), encoding="utf-8") as fh:
            sys.stdout.write(fh.read())
        return 0
    platform = a.target if act in ("manifest", "preflight") else act
    if not platform:
        return _err(f"{act} needs a platform")
    try:
        conn = get(platform, _options(a))
    except KeyError as e:
        return _err(str(e.args[0]))
    if act == "manifest":
        print(json.dumps(conn.manifest().to_dict(), indent=2))
        return 0
    try:
        if act == "preflight":
            rep = runner.preflight(conn, a.out, key_dir=a.keys, dry_run=a.dry_run, policy=runner.load_policy(a.policy))
            for it in rep["items"]:
                print(f"  {it['verdict']:<5} {it['area']:<11} {it['id']}: {it['detail']}")
            print(f"pre-flight {platform}: {rep['verdict']} ({rep['calls']} call(s)); wrote "
                  f"{os.path.join(a.out, 'preflight.json')}" + (f" and {rep['bundle']}" if rep.get("bundle") else ""))
            return {"PASS": 0, "WARN": 0, "BLOCK": 1}[rep["verdict"]]
        s = runner.connect(conn, a.out, key_dir=a.keys, dry_run=a.dry_run)
    except ConnectorError as e:
        return _err(str(e), 3)
    if s["dry_run"]:
        print(f"dry run: {platform} would make these calls (first page of each list; details depend on results):")
        for p in s["plan"]:
            print(f"  {p}")
    else:
        print(f"{platform}: {s['assets']} asset(s), {s['calls']} call(s), {len(s['gaps'])} gap(s); wrote {s['export']}")
        for g in s["gaps"][:20]:
            print(f"  gap: {g['call_id']} {g['status']} {g['error']}")
    print(f"access manifest {s['manifest_sha256'][:12]}; call log {os.path.join(a.out, 'call-log.json')}"
          + (f"; signed {s['bundle']}" if s.get("bundle") else ""))
    print(f"note: {LIVE_STATUS}")
    return 0
