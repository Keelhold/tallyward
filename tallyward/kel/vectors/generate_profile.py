# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Keelhold
"""Regenerate the ISO/IEC 24970 profile conformance vectors.

    python -m tallyward.kel.vectors.generate_profile [--out DIR]

Writes profile-iso24970/ next to this file: one valid bundle per actor class
family and one invalid bundle per required profile rule. Every bundle is a
valid KEL 0.2 bundle (signed with throw-away keys whose public halves are in
trust.json); invalid ones break exactly one profile rule. ML-DSA signing is
randomised, so a rerun changes bytes but not verdicts.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import os
import shutil
import tempfile

from .. import core as kel

AT = "2026-12-10T00:00:00Z"
ISSUED = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
PRODUCER = "vector-profile"
MARK = {"kel-profile": ["iso-iec-24970/0.1"]}
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "profile-iso24970")


def receipt(**kw) -> dict:
    args = dict(actor={"type": "agent", "id": "ai-agent:claims-triage", "platform": "example-platform"},
                on_behalf_of={"type": "human", "id": "person:u-123"},
                resource={"kind": "mcp_tool", "id": "crm.update_record"}, action="tools/call", decision="allow",
                outcome="success", correlation_id="4bf92f3577b34da6a3ce929d0e0e4736", rule_version="policy-set@7",
                ran_at="2026-12-01T00:00:00.250Z", record_id="rcpt-1", args={"record": 42},
                enforcement_point={"type": "service", "id": "workload:gateway-1"},
                frameworks={**MARK, "aiuc-1": ["E015"], "iso-iec-24970": ["7.2.4"]},
                data={"log_event": {"trigger": "user_request", "risk_state": "low"}}, summary="agent updated a record")
    args.update(kw)
    return kel.make_receipt(**args)


def check(**kw) -> dict:
    args = dict(frameworks={**MARK, "iso-iec-24970": ["7.2.1"]}, record_id="rec-1",
                actor={"type": "tool", "id": "script:nightly-backup.sh"},
                target={"kind": "dataset", "id": "backup-set-7"}, summary="nightly backup job failed",
                ran_at="2026-12-01T01:00:00Z", severity="medium", rule_version="backup-checks@3",
                correlation_id="run-2026-12-01-backup", data={"log_event": {"trigger": "software_error"}})
    args.update(kw)
    return kel.make_record("OPS-BACKUP-01", "backup job", "error", **args)


def statement(records: list, *, instance: str | None = "logger-eu-1", validity_days: int = 200,
              kel_version: str = "0.2") -> dict:
    return kel.new_statement(product=PRODUCER, version="1.0", org="example-org", records=records,
                             issued_at=ISSUED, validity_days=validity_days, instance=instance, kel_version=kel_version)


def cases() -> list[tuple[str, str, dict, str | None]]:
    """(id, description, statement, rule broken or None)."""
    every_actor = [
        receipt(),
        receipt(record_id="rcpt-2", actor={"type": "service", "id": "api-key:sha256:9f86d081884c7d65"},
                on_behalf_of={"type": "organization", "id": "org:example-org"}, decision="deny", outcome="blocked",
                policy_ref="policy:deny-bulk-export", data={"log_event": {"trigger": "authorization_decision",
                                                                           "risk_state": "high"}}),
        receipt(record_id="rcpt-3", actor={"type": "service", "id": "service-account:billing-sync"},
                on_behalf_of=None, data={"log_event": {"trigger": "user_request_result", "risk_state": "unknown",
                                                       "output_sha256": "ab" * 32}}),
        receipt(record_id="rcpt-4", actor={"type": "agent", "id": "bot:invoice-rpa", "platform": "example-rpa"},
                action="session/end", data={"log_event": {"trigger": "session_end", "risk_state": "low", "period": {
                    "start": "2026-12-01T00:00:00Z", "end": "2026-12-01T00:00:00.250Z"}}}),
        receipt(record_id="rcpt-5", actor={"type": "tool", "id": "ci-job:release-42"}, on_behalf_of=None,
                action="token/revoke", data={"log_event": {"trigger": "revocation", "risk_state": "critical",
                                                           "cause": "token seen in a public log"}}),
        receipt(record_id="rcpt-6", actor={"type": "human", "id": "person:reviewer-9"}, decision="escalate",
                policy_ref="policy:human-review", data={"log_event": {"trigger": "human_oversight",
                                                                      "risk_state": "medium",
                                                                      "human": "person:reviewer-9"}}),
    ]
    good = receipt()
    out = [
        ("valid-01-ai-agent-receipt", "AI agent acting for a person; every required rule holds",
         statement([good]), None),
        ("valid-02-every-actor-class", "agent, API key, service account, bot session, CI job revocation and human "
         "oversight in one bundle", statement(every_actor), None),
        ("valid-03-script-control-check", "a non-AI script's failure logged as a control_check",
         statement([check()]), None),
        ("valid-04-missing-risk-state-warns", "receipt without risk_state: conforms, with a P17 warning",
         statement([receipt(data={"log_event": {"trigger": "user_request"}})]), None),
    ]
    bad = [
        ("P01", "a KEL 0.1 bundle", statement([kel.make_record("OPS-1", "t", "pass", kel_version="0.1",
                                                                actor={"type": "tool", "id": "script:a"},
                                                                ran_at="2026-12-01T00:00:00Z")], kel_version="0.1")),
        ("P02", "record without the profile marker", statement([receipt(frameworks={"aiuc-1": ["E015"]})])),
        ("P03", "producer.instance missing", statement([good], instance=None)),
        ("P04", "bundle verifiable for only 90 days", statement([good], validity_days=90)),
        ("P05", "control_check without correlation_id", statement([check(correlation_id=None)])),
        ("P06", "rule_version 'unversioned'", statement([receipt(rule_version="unversioned")])),
        ("P07", "actor id without an actor class", statement([receipt(actor={"type": "agent", "id": "claims-triage",
                                                                            "platform": "example-platform"})])),
        ("P07", "class person used with type service",
         statement([receipt(actor={"type": "service", "id": "person:u-1"})]), "b"),
        ("P08", "API key named by a non-fingerprint id",
         statement([receipt(actor={"type": "service", "id": "api-key:prod-key"})])),
        ("P09", "an API key secret in the summary",
         statement([receipt(summary="called with sk-ABCDEFGHIJKLMNOPQRSTUV")])),
        ("P10", "AI agent without platform", statement([receipt(actor={"type": "agent", "id": "ai-agent:x"})])),
        ("P11", "unknown trigger", statement([receipt(data={"log_event": {"trigger": "vibes", "risk_state": "low"}})])),
        ("P11", "no log_event at all", statement([check(data=None)]), "b"),
        ("P12", "deny without policy_ref", statement([receipt(decision="deny", outcome="blocked")])),
        ("P13", "revocation without cause",
         statement([receipt(data={"log_event": {"trigger": "revocation", "risk_state": "high"}})])),
        ("P14", "raw prompt stored in data", statement([receipt(data={"log_event": {
            "trigger": "user_request", "risk_state": "low"}, "prompt": "summarise the customer file"})])),
        ("P15", "human oversight without the person",
         statement([receipt(data={"log_event": {"trigger": "human_oversight", "risk_state": "low"}})])),
        ("P16", "session end before session start", statement([receipt(data={"log_event": {
            "trigger": "session_end", "risk_state": "low",
            "period": {"start": "2026-12-01T02:00:00Z", "end": "2026-12-01T01:00:00Z"}}})])),
        ("P18", "unknown risk_state",
         statement([receipt(data={"log_event": {"trigger": "user_request", "risk_state": "spicy"}})])),
    ]
    for item in bad:
        rule, desc, st = item[0], item[1], item[2]
        suffix = item[3] if len(item) > 3 else ""
        out.append((f"invalid-{rule.lower()}{suffix}", desc, st, rule))
    return out


def build(out: str = OUT) -> dict:
    tmp = tempfile.mkdtemp(prefix="kel-profile-vectors-")
    try:
        d = os.path.join(tmp, PRODUCER)
        kel.keygen(d, PRODUCER, now=dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
        signers = kel.load_signers(d)
        with open(os.path.join(d, kel.PUBLIC_FILE), "rb") as fh:
            trust = kel.TrustStore()
            trust.add_keys_doc(kel.strict_loads(fh.read()))
        os.makedirs(out, exist_ok=True)
        vectors = []
        for vid, desc, st, rule in cases():
            name = f"{vid}.kel.json"
            with open(os.path.join(out, name), "wb") as fh:
                fh.write(kel.dumps(kel.sign_bundle(copy.deepcopy(st), signers)))
            expect = {"kel_ok": True, "ok": rule is None}
            if rule:
                expect["rule"] = rule
            if vid.startswith("valid-04"):
                expect["warning"] = "P17"
            vectors.append({"id": vid, "file": name, "description": desc, "expect": expect})
        with open(os.path.join(out, "trust.json"), "wb") as fh:
            fh.write(kel.dumps(trust.to_doc()))
        manifest = {"format": "kel-profile-vectors", "format_version": 1, "profile": "iso-iec-24970/0.1",
                    "profile_file": "../../profiles/iso-iec-24970.profile.json", "trust": "trust.json",
                    "verify_at": AT, "vectors": vectors}
        with open(os.path.join(out, "manifest.json"), "wb") as fh:
            fh.write(kel.dumps(manifest))
        return manifest
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> None:  # pragma: no cover
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=OUT)
    m = build(ap.parse_args().out)
    print(f"wrote {len(m['vectors'])} profile vectors")


if __name__ == "__main__":  # pragma: no cover
    main()
