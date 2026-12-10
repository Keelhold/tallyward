# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""`tallyward-scan`: the open offline scan on its own.

Reads tallyward-export files, writes aibom.json, controls.json (base checks) and
evidence/, and with --keys a hybrid-signed KEL bundle. No account, no network.
The full `tallyward scan` command adds the toxic-combinations graph.

Repository mode (`--github owner/repo`, `--github-list FILE`, `--repo-dir PATH`): static AI-agent governance
scan of source files; see tallyward/openscan/repo.py.

Exit codes: 0 = scan ran and nothing at or above --fail-on failed;
1 = at least one control failed at or above --fail-on; 2 = error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .. import __version__


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if any(x.split("=", 1)[0] in ("--github", "--github-list", "--repo-dir") for x in args):
        from . import repo
        return repo.main(args)
    ap = argparse.ArgumentParser(prog="tallyward-scan", description=__doc__.splitlines()[0])
    ap.add_argument("--version", action="version", version=f"tallyward-scan {__version__}")
    ap.add_argument("paths", nargs="+", help="tallyward-export JSON files or folders of them")
    ap.add_argument("--out", default="tallyward-scan")
    ap.add_argument("--org")
    ap.add_argument("--as-of", help="date to judge staleness (default: newest export date)")
    ap.add_argument("--keys", help="sign the evidence with these KEL keys")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fail-on", default="none", choices=("none", "low", "medium", "high", "critical"),
                    help="exit 1 if a control fails with this severity or higher (for CI); default: never")
    ap.add_argument("--sarif", metavar="PATH", help="also write the failing controls as SARIF 2.1.0 (GitHub code scanning)")
    ap.add_argument("--restart-chain", action="store_true",
                    help="start a new evidence chain on purpose when evidence-chain.json is missing")
    a = ap.parse_args(argv)
    from . import checks, scan
    try:
        s = scan.run(a.paths, a.out, org=a.org, as_of=a.as_of, key_dir=a.keys, restart_chain=a.restart_chain)
    except (OSError, ValueError) as exc:  # KELError is a ValueError
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if a.sarif:
        from . import exports, sarif
        sources = {}
        for f in scan.collect(a.paths):
            sources.setdefault(exports.load_export(f)["platform"], f)
        os.makedirs(os.path.dirname(os.path.abspath(a.sarif)), exist_ok=True)
        with open(a.sarif, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(sarif.build(s["controls"], sources), fh, indent=2)
            fh.write("\n")
        s["sarif"] = a.sarif
    gate = checks.at_or_above(s["controls"], a.fail_on)
    s["fail_on"] = {"threshold": a.fail_on, "failed": [r["control"] for r in gate]}
    if a.json:
        print(json.dumps(s, indent=2))
        return 1 if gate else 0
    print(f"{s['assets']} AI assets ({', '.join(f'{k} {v}' for k, v in s['by_kind'].items())})")
    for c in s["controls"]:
        print(f"  {c['control']:<12} {c['result']:<5} {c['severity']:<8} {c['summary']}")
    print(f"wrote aibom.json, controls.json, evidence/ in {a.out}" + (f"; SARIF {a.sarif}" if a.sarif else "")
          + (f"; signed bundle {s['bundle']}" if s["bundle"] else " (unsigned: add --keys to sign)"))
    if gate:
        print(f"--fail-on {a.fail_on}: {len(gate)} control(s) failed at or above {a.fail_on}: "
              + ", ".join(r["control"] for r in gate), file=sys.stderr)
        return 1
    return 0
