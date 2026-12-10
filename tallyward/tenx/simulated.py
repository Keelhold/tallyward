# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""SIMULATED producer bundles for the demo, used ONLY when the real product is
not installed (for example in Tallyward's public CI, where the other products'
private repos are not available).

A simulated bundle is labelled in two places so nobody mistakes it for real
output: producer.instance = "SIMULATED by tallyward demo-10x: <product> not
installed", and every record summary starts with "[SIMULATED]". It is signed
with a throwaway demo key generated for that run.
"""
from __future__ import annotations

import os

from ..kel import core as kel

ORG_ACTOR = {"type": "tool", "id": "tallyward/demo-10x-simulator"}


def _rec(cid, title, result, fw, kind, summary, data, sev="none"):
    return kel.make_record(cid, title, result, frameworks=fw, actor=ORG_ACTOR,
                           target={"kind": "organization", "id": "Acme Fabrication (demo)"},
                           summary=f"[SIMULATED] {summary}", data={"kind": kind, **data}, severity=sev,
                           record_id=cid)


RECORDS = {
    "keydue": lambda: [
        _rec("KD-CBOM-01", "Cryptographic inventory (CBOM) produced", "pass",
             {"eu_ai_act": ["Art. 15"], "iso_42001": ["A.6.2.6"], "nist_ai_rmf": ["MEASURE 2.7", "GOVERN 1.6"]},
             "crypto_summary", "26 crypto assets; 18 quantum-vulnerable", {}),
        _rec("KD-FINDING-001", "RSA-2048 on api.acme.example", "fail",
             {"eu_ai_act": ["Art. 15"], "iso_42001": ["A.6.2.6"], "nist_ai_rmf": ["MEASURE 2.7"]},
             "crypto_finding", "ACT NOW (P1): RSA-2048 key exchange is quantum-vulnerable",
             {"algorithm": "RSA-2048", "status": "vulnerable"}, "critical")],
    "agent-ledger": lambda: [
        _rec("AL-LEDGER-01", "Agent activity ledger is intact", "pass",
             {"eu_ai_act": ["Art. 12", "Art. 19"], "iso_42001": ["A.6.2.8"], "nist_ai_rmf": ["MEASURE 2.4"]},
             "ledger_integrity", "30 entries, 3 checkpoints, signatures valid", {}),
        _rec("AL-TIMELINE-case-demo", "Agent timeline case-demo", "info",
             {"eu_ai_act": ["Art. 12"], "iso_42001": ["A.6.2.8"], "nist_ai_rmf": ["MEASURE 2.4"]},
             "agent_timeline", "7 events; agent support-agent", {"agents": ["support-agent"]})],
    "ai-vendor-kit": lambda: [
        _rec("AVK-VENDOR-001", "Vendor AI disclosure reviewed: Example Clinical Scribe", "warn",
             {"eu_ai_act": ["Art. 26"], "iso_42001": ["A.10.3"], "nist_ai_rmf": ["GOVERN 6.1", "MANAGE 3.1"],
              "owasp_asi": ["ASI04"]},
             "vendor_answer", "50 answered, 18 partial, 12 gaps", {"vendor_product": "Example Clinical Scribe"},
             "medium")],
}


def export(product: str, out_dir: str, org: str) -> str:
    key_dir = os.path.join(out_dir, "keys")
    kel.keygen(key_dir, product)
    signers = kel.load_signers(key_dir)
    st = kel.new_statement(product=product, version="simulated", org=org, records=RECORDS[product](),
                           instance=f"SIMULATED by tallyward demo-10x: {product} not installed")
    with open(os.path.join(out_dir, kel.PUBLIC_FILE), "wb") as fh:
        fh.write(kel.dumps(kel.public_keys_doc(signers, product)))
    path = os.path.join(out_dir, f"{st['bundle_id']}.kel.json")
    with open(path, "wb") as fh:
        fh.write(kel.dumps(kel.sign_bundle(st, signers)))
    return path
