# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""`tallyward-scan`: the open offline scan on its own.

Reads tallyward-export files, writes aibom.json, controls.json (base checks) and
evidence/, and with --keys a hybrid-signed KEL bundle. No account, no network.
The full `tallyward scan` command adds the toxic-combinations graph.
"""
from __future__ import annotations

import argparse
import json
import sys

from .. import __version__


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="tallyward-scan", description=__doc__.splitlines()[0])
    ap.add_argument("--version", action="version", version=f"tallyward-scan {__version__}")
    ap.add_argument("paths", nargs="+", help="tallyward-export JSON files or folders of them")
    ap.add_argument("--out", default="tallyward-scan")
    ap.add_argument("--org")
    ap.add_argument("--as-of", help="date to judge staleness (default: newest export date)")
    ap.add_argument("--keys", help="sign the evidence with these KEL keys")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    from . import scan
    try:
        s = scan.run(a.paths, a.out, org=a.org, as_of=a.as_of, key_dir=a.keys)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(s, indent=2))
        return 0
    print(f"{s['assets']} AI assets ({', '.join(f'{k} {v}' for k, v in s['by_kind'].items())})")
    for c in s["controls"]:
        print(f"  {c['control']:<12} {c['result']:<5} {c['summary']}")
    print(f"wrote aibom.json, controls.json, evidence/ in {a.out}"
          + (f"; signed bundle {s['bundle']}" if s["bundle"] else " (unsigned: add --keys to sign)"))
    return 0
