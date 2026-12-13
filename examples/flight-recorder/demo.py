# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Flight recorder demo: record a service account, a CI command, an RPA event and an AI agent's denied
call; export an offline bundle; verify it; then show that removing the last receipts is detected.

    python examples/flight-recorder/demo.py [--out flight-demo-out]

Everything is local and synthetic. Exit code 0 only if the bundle verifies and the tampered copy fails.
"""
import argparse
import os
import shutil
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))  # run from a checkout

from tallyward.kel import core as kel  # noqa: E402
from tallyward.recorder import Recorder
from tallyward.recorder.bundle import export_bundle, verify_bundle_dir
from tallyward.recorder.integrations.generic import ingest_event, recorded, run_command
from tallyward.recorder.policy import Policy


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="flight-demo-out")
    a = ap.parse_args(argv)
    if os.path.exists(a.out):
        shutil.rmtree(a.out)
    keys = os.path.join(a.out, "keys")
    kel.keygen(keys, "acme-ops")
    rec = Recorder.in_process(os.path.join(a.out, "run"), keys=keys, producer="acme-ops", actor="svc-payroll",
                              actor_type="service_account", on_behalf_of="finance-team",
                              timestamper=None)  # synthetic and offline, so the verifier reports it unanchored

    @recorded(rec, tool="payroll.calculate")
    def calculate(month):
        return {"employees": 42, "month": month}

    calculate("2026-12")
    run_command(rec, [sys.executable, "-c", "print('ci step ok')"])
    ingest_event(rec, {"actor": "rpa-invoice-bot", "actor_type": "rpa_bot", "tool": "erp:post_invoice",
                       "action": "post", "outcome": "success", "args": {"invoice": "INV-1"}})
    policy = Policy({"format": "tallyward-recorder-policy", "version": 1, "default": "allow",
                     "rules": [{"id": "no-drop", "tool": "drop_*", "decision": "deny", "reason": "needs approval"}]})
    decision, ref, why = policy.decide("drop_table")
    rec.deny("drop_table", reason=why, policy_ref=ref, rule_version=policy.version, agent="ops-agent",
             actor_type="ai_agent", args={"table": "payroll"})
    rec.close()

    bundle = os.path.join(a.out, "bundle")
    export_bundle(os.path.join(a.out, "run"), bundle, kel.load_signers(keys), org="Acme (synthetic)")
    trust = kel.TrustStore.load(os.path.join(keys, "kel-public-keys.json"))
    rep = verify_bundle_dir(bundle, trust)
    print(f"bundle: ok={rep['ok']} entries={rep['entries']} checkpoints={rep['checkpoints']} sealed={rep['sealed']}"
          f" actor types={rep['actor_types']}")
    print(rep["anchor_status"])

    tampered = os.path.join(a.out, "bundle-tampered")
    shutil.copytree(bundle, tampered)
    ep = os.path.join(tampered, "entries.jsonl")
    with open(ep, "rb") as fh:
        lines = fh.read().splitlines()
    with open(ep, "wb") as fh:
        fh.write(b"\n".join(lines[:-2]) + b"\n")
    bad = verify_bundle_dir(tampered, trust)
    print(f"tampered copy (last 2 receipts removed): ok={bad['ok']}")
    for p in bad["problems"][:3]:
        print(f"  - {p}")
    print(f"verify yourself: tallyward kel verify --trust {os.path.join(keys, 'kel-public-keys.json')} {bundle}")
    return 0 if rep["ok"] and not bad["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
