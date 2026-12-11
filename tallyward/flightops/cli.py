# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""`tallyward replay`, `tallyward custody-export` and `tallyward custody-verify`."""
from __future__ import annotations

import argparse
import os
import sys

from ..kel import core as kel
from ..recorder.cli import print_report


def _select(a):
    from .replay import _norm_time
    t0, t1 = _norm_time(a.from_), _norm_time(a.to)
    seqs = {int(x) for x in a.seq.split(",")} if getattr(a, "seq", None) else None

    def pick(r: dict) -> bool:
        if a.actor and r["actor"]["id"] != a.actor:
            return False
        if a.correlation_id and r.get("correlation_id") != a.correlation_id:
            return False
        if t0 and r["ran_at"] < t0 or t1 and r["ran_at"] > t1:
            return False
        return seqs is None or int(r["record_id"].rsplit(".", 1)[1]) in seqs
    sel = {k: v for k, v in (("actor", a.actor), ("correlation_id", a.correlation_id), ("from", t0), ("to", t1),
                             ("seq", getattr(a, "seq", None))) if v}
    return pick, sel


def cmd_replay(a) -> int:
    from .replay import write_replay
    t = write_replay(a.source, kel.TrustStore.load(a.trust), a.out, actor=a.actor, start=a.from_, end=a.to,
                     correlation_id=a.correlation_id)
    print(f"{'verified' if t['verified'] else 'VERIFICATION FAILED'}: {len(t['rows'])} timeline rows, "
          f"{len(t['actors'])} actor(s), {len(t['flags'])} flag(s); wrote {os.path.join(a.out, 'replay.md')} and "
          f"replay.html")
    return 0 if t["verified"] else 1


def cmd_custody_export(a) -> int:
    from .custody import export_custody
    pick, sel = _select(a)
    rep = export_custody(a.source, a.out, kel.TrustStore.load(a.trust), kel.load_signers(a.keys),
                         exporter=a.exporter, select=pick, selection=sel, case_id=a.case_id, purpose=a.purpose,
                         operator=a.operator, org=a.org, allow_unsealed=a.allow_unsealed)
    return print_report(rep, a.json, a.out)


def cmd_custody_verify(a) -> int:
    from .custody import verify_custody_dir
    rep = verify_custody_dir(a.package, kel.TrustStore.load(a.trust), allow_unsealed=a.allow_unsealed,
                             now=kel.parse_ts(a.at) if a.at else None)
    return print_report(rep, a.json, a.package)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="tallyward", description="Incident replay and chain-of-custody export for "
                                 "flight-recorder runs.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, helptext, fn in (("replay", "verified timeline of what each actor did (Markdown + HTML)", cmd_replay),
                               ("custody-export", "signed chain-of-custody package of selected receipts",
                                cmd_custody_export)):
        p = sub.add_parser(name, help=helptext)
        p.add_argument("source", help="flight bundle, custody package (replay) or run store")
        p.add_argument("--trust", required=True)
        p.add_argument("--out", required=True)
        p.add_argument("--actor")
        p.add_argument("--from", dest="from_")
        p.add_argument("--to")
        p.add_argument("--correlation-id")
        if name == "custody-export":
            p.add_argument("--keys", required=True, help="the exporter's (custodian's) KEL key folder")
            p.add_argument("--exporter", required=True, help="the exporter's producer name")
            p.add_argument("--seq", help="comma-separated entry numbers to include")
            p.add_argument("--case-id", default="")
            p.add_argument("--purpose", default="")
            p.add_argument("--operator", default="", help="who ran the export (team or role)")
            p.add_argument("--org", default="unknown")
            p.add_argument("--allow-unsealed", action="store_true")
            p.add_argument("--json", action="store_true")
        p.set_defaults(func=fn)
    p = sub.add_parser("custody-verify", help="verify a chain-of-custody package offline")
    p.add_argument("package")
    p.add_argument("--trust", required=True)
    p.add_argument("--allow-unsealed", action="store_true")
    p.add_argument("--at")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_custody_verify)
    return ap


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return a.func(a)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
