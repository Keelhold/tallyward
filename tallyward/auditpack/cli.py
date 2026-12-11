# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Keelhold
"""`tallyward auditpack build | verify | demo`."""
from __future__ import annotations

import os

from ..kel import core as kel


def _period(s: str) -> tuple[str, str]:
    a, sep, b = s.partition("..")
    if not sep:
        raise ValueError("--period must look like 2026-10-01..2026-12-31")
    a = a if "T" in a else a + "T00:00:00Z"
    b = b if "T" in b else b + "T23:59:59Z"
    return a, b


def cmd_build(a) -> int:
    from .build import build_pack
    from .source import from_directory
    start, end = _period(a.period)
    with open(os.path.join(a.keys, kel.PUBLIC_FILE), "rb") as fh:
        producer = a.producer or kel.strict_loads(fh.read())["producer"]
    r = build_pack(from_directory(a.source), a.out, period_start=start, period_end=end,
                   signers=kel.load_signers(a.keys), producer=producer, built_at=a.built_at, seed=a.seed)
    print(f"audit pack {r['pack_id']}: {r['bundles']} bundles, {r['records']} records, {r['files']} files")
    if r["missing"] or r["chain_problems"]:
        print(f"warning: {r['missing']} logged bundles missing from the source, {r['chain_problems']} sequence breaks "
              f"(the verifier will report them)")
    print(f"wrote {a.out}; the auditor runs: tallyward auditpack verify {a.out} --trust <keys> --seed <seed> --out <dir>")
    return 0


def cmd_verify(a) -> int:
    from ..auditverify.standalone_verify import main
    argv = [a.pack] + sum(([f"--{k.replace('_', '-')}", str(v)] for k, v in
                           (("trust", a.trust), ("seed", a.seed), ("sample_size", a.sample_size),
                            ("known_sth", a.known_sth), ("out", a.out)) if v is not None), [])
    return main(argv)


def cmd_demo(a) -> int:
    from .build import build_pack
    from .demo import PERIOD, make_source
    from .source import from_directory
    info = make_source(os.path.join(a.out, "demo-input"))
    pack = os.path.join(a.out, "pack")
    build_pack(from_directory(info["src"]), pack, period_start=PERIOD[0], period_end=PERIOD[1],
               signers=kel.load_signers(info["keys"]), producer="tallyward", built_at="2027-01-02T00:00:00Z")
    from ..auditverify.standalone_verify import main
    return main([pack, "--trust", info["trust"], "--seed", "demo-auditor-seed",
                 "--out", os.path.join(a.out, "workpaper")])


def add_parsers(sub) -> None:
    ap = sub.add_parser("auditpack", help="build or verify an auditor-verifiable evidence pack")
    s = ap.add_subparsers(dest="auditpack_cmd", required=True)
    b = s.add_parser("build", help="build a signed audit pack from KEL bundles and a transparency log")
    b.add_argument("--from", dest="source", required=True, help="source folder (bundles/, tlog/, keys/, custody/)")
    b.add_argument("--period", required=True, help="2026-10-01..2026-12-31")
    b.add_argument("--keys", required=True, help="KEL key folder that signs the manifest")
    b.add_argument("--producer")
    b.add_argument("--seed", help="optional producer-side pre-selection (SAMPLE.csv); the auditor picks their own")
    b.add_argument("--built-at", help="fixed build time (UTC, for reproducible packs)")
    b.add_argument("--out", required=True)
    b.set_defaults(func=cmd_build)
    v = s.add_parser("verify", help="verify a pack offline and write the auditor's working paper")
    v.add_argument("pack")
    v.add_argument("--trust")
    v.add_argument("--seed")
    v.add_argument("--sample-size", type=int)
    v.add_argument("--known-sth")
    v.add_argument("--out")
    v.set_defaults(func=cmd_verify)
    d = s.add_parser("demo", help="build and verify a synthetic pack")
    d.add_argument("--out", required=True)
    d.set_defaults(func=cmd_demo)
