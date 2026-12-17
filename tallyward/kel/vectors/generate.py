# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Regenerate the KEL conformance vectors in this folder.

    python -m tallyward.kel.vectors.generate [--out DIR]

The committed files ARE the vectors; this script only documents how they were
made. ML-DSA signing is randomised and keys are fresh each run, so a rerun
produces different bytes with the same verdicts. Private keys are created in a
temporary folder and deleted: only public keys are written (trust.json).
Verification-only implementations need nothing but the files and manifest.json.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
import os
import shutil
import tempfile

from .. import core as kel

AT = "2026-12-10T00:00:00Z"
ISSUED = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
KEY_CREATED = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
PRODUCER = "vector-producer"
OTHER = "vector-other"
EXPIRING = "vector-expiring"
REVOKED = "vector-revoked"
BLOB_DATA = "KEL conformance blob payload\n"


def _keys(tmp: str, producer: str, **kw) -> tuple[list, dict]:
    d = os.path.join(tmp, producer)
    kel.keygen(d, producer, now=KEY_CREATED, **kw)
    with open(os.path.join(d, kel.PUBLIC_FILE), "rb") as fh:
        return kel.load_signers(d), kel.strict_loads(fh.read())


def _control(version: str, **kw) -> dict:
    args = dict(frameworks={"eu_ai_act": ["Art. 15"], "owasp_asi": ["ASI03"]}, record_id="rec-1",
                actor={"type": "tool", "id": "vector-tool/1"}, target={"kind": "organization", "id": "example-org"},
                evidence=[kel.evidence_ref("evidence.json", b'{"checked":true}\n')], summary="vector record",
                ran_at="2026-12-01T00:00:00Z", severity="none", kel_version=version)
    if version != "0.1":
        args["rule_version"] = "vector-rules@1"
    args.update(kw)
    return kel.make_record("VEC-01", "vector control", "pass", **args)


def _receipt(**kw) -> dict:
    args = dict(actor={"type": "agent", "id": "agent-7", "platform": "example-platform"},
                on_behalf_of={"type": "human", "id": "user-123"},
                resource={"kind": "mcp_tool", "id": "crm.update_record"}, action="tools/call", decision="allow",
                outcome="success", correlation_id="4bf92f3577b34da6a3ce929d0e0e4736", rule_version="policy-set@7",
                ran_at="2026-12-01T00:00:00.250Z", record_id="rcpt-1", args={"record": 42, "field": "email"},
                policy_ref="policy:allow-crm-write", enforcement_point={"type": "service", "id": "gateway-1"},
                frameworks={"aiuc-1": ["E015"], "owasp_asi": ["ASI02"]}, summary="agent updated a CRM record")
    args.update(kw)
    return kel.make_receipt(**args)


def _st(records: list, version: str = kel.KEL_VERSION, product: str = PRODUCER, issued: dt.datetime = ISSUED,
        **kw) -> dict:
    kw.setdefault("validity_days", 90)
    return kel.new_statement(product=product, version="1.0", org="example-org", records=records, issued_at=issued,
                             kel_version=version, **kw)


def build(out: str) -> dict:
    tmp = tempfile.mkdtemp(prefix="kel-vectors-")
    try:
        main, main_doc = _keys(tmp, PRODUCER)
        other, other_doc = _keys(tmp, OTHER)
        expiring, exp_doc = _keys(tmp, EXPIRING, valid_days=300)  # expires 2026-10-28
        revoked, rev_doc = _keys(tmp, REVOKED)
        stranger, _ = _keys(tmp, "vector-stranger")
        trust = kel.TrustStore()
        for d in (main_doc, other_doc, exp_doc, rev_doc):
            trust.add_keys_doc(d)
        for s in revoked:
            trust.revoke(s.kid, "2026-11-15T00:00:00Z", "vector: key compromise")
        files: dict[str, bytes] = {"trust.json": kel.dumps(trust.to_doc())}
        vectors, sequences, chains = [], [], []

        def put(name: str, obj) -> str:
            files[name] = obj if isinstance(obj, bytes) else kel.dumps(obj)
            return name

        def vec(vid: str, desc: str, obj, ok: bool, problem: str | None = None, also: list | None = None):
            name = put(f"{vid}.kel.json", obj)
            v = {"id": vid, "file": name, "description": desc, "expect": {"ok": ok}}
            if problem:
                v["expect"]["problem"] = problem
            if also:
                v["also"] = also
            vectors.append(v)

        v01 = kel.sign_bundle(_st([_control("0.1")], "0.1"), main)
        v02 = kel.sign_bundle(_st([_control("0.2", correlation_id="run-2026-12-01")]), main)
        v03 = kel.sign_bundle(_st([_receipt(), _receipt(record_id="rcpt-2", decision="deny", outcome="blocked",
                                                        on_behalf_of=None, parent_id="rcpt-1", args=None)]), main)
        v04 = kel.sign_bundle(_st([_control("0.2", frameworks={"aiuc-1": ["E015", "B001"], "soc2-tsc": ["CC7.2"],
                                                                "iso-27001": ["A.8.15"],
                                                                "nist_ai_rmf": ["MEASURE 2.7"]})]), main)
        refuse01 = [{"options": {"accept_versions": ["0.1"]}, "ok": False, "problem": "unsupported or downgraded"}]
        vec("valid-01-kel-0.1", "a KEL 0.1 bundle; 0.2 verifiers must still accept it", v01, True,
            also=[{"options": {"min_version": "0.2"}, "ok": False, "problem": "downgrade refused"}])
        vec("valid-02-kel-0.2-control-check", "KEL 0.2 control_check with rule_version and correlation_id", v02,
            True, also=refuse01)
        vec("valid-03-kel-0.2-action-receipts", "two action_receipt records (allow; autonomous deny)", v03, True,
            also=refuse01)
        vec("valid-04-kel-0.2-namespaced-frameworks", "AIUC-1, SOC 2 and ISO 27001 ids in open namespaces", v04,
            True)

        b = copy.deepcopy(v02)
        b["statement"]["records"][0]["result"] = "fail"
        vec("attack-01-tampered-record", "a signed record's result changed after signing", b, False,
            "signature does not verify")
        b = copy.deepcopy(v02)
        ed = next(s for s in b["signatures"] if s["alg"] == "Ed25519")
        ed["sig"] = kel.b64u(stranger[0].sign(kel.signing_message(kel.canonical_json(b["statement"]), "Ed25519",
                                                                     ed["kid"])))
        vec("attack-02-forged-signature", "Ed25519 signature made by another key under the trusted key id", b,
            False, "Ed25519 signature does not verify")
        b = copy.deepcopy(v02)
        b["signatures"] = [s for s in b["signatures"] if s["alg"] == "Ed25519"]
        vec("attack-03-missing-pq-signature", "the ML-DSA-65 signature was removed", b, False,
            "no valid ML-DSA-65 signature")
        b = copy.deepcopy(v02)
        b["signatures"][0]["alg"], b["signatures"][1]["alg"] = b["signatures"][1]["alg"], b["signatures"][0]["alg"]
        vec("attack-04-swapped-algorithms", "the alg labels of the two signatures were swapped", b, False,
            "does not match key")
        vec("attack-05-wrong-producer-key", "signed by another trusted producer's keys, claims vector-producer",
            kel.sign_bundle(_st([_control("0.2")]), other), False, "wrong producer key")
        vec("attack-06-untrusted-key", "signed by keys nobody trusts", kel.sign_bundle(_st([_control("0.2")]), stranger),
            False, "not trusted")
        b = copy.deepcopy(v02)
        b["kel_version"] = "0.1"
        vec("attack-07-outer-version-downgrade", "outer kel_version says 0.1, the signed statement says 0.2", b,
            False, "does not match the signed statement")
        b = copy.deepcopy(v02)
        b["kel_version"] = "0.0"
        vec("attack-08-unknown-version", "a version this verifier does not support", b, False,
            "unsupported or downgraded")
        st = _st([_control("0.2")])
        payload = kel.canonical_json(st)
        b = {"kel": kel.KEL_MAGIC, "kel_version": "0.2", "statement": st,
             "signatures": [{"alg": s.alg, "kid": s.kid,
                             "sig": kel.b64u(s.sign(kel.signing_message(payload, s.alg, s.kid, "statement", "0.1")))}
                            for s in main]}
        vec("attack-09-cross-version-signature", "a 0.2 statement signed under the 0.1 domain string", b, False,
            "signature does not verify")
        b = copy.deepcopy(v02)
        b["approved"] = True
        vec("attack-10-unknown-bundle-field", "an unsigned field added next to the statement", b, False,
            "unknown field")
        st = _st([_control("0.2")])
        st["records"][0]["approved_by_auditor"] = True
        payload = kel.canonical_json(st)
        b = {"kel": kel.KEL_MAGIC, "kel_version": "0.2", "statement": st,
             "signatures": [{"alg": s.alg, "kid": s.kid,
                             "sig": kel.b64u(s.sign(kel.signing_message(payload, s.alg, s.kid)))} for s in main]}
        vec("attack-11-unknown-record-field", "a signed record with a field the format does not define", b, False,
            "unknown field")
        raw = kel.dumps(v02).replace(b'"issued_at"', b'"score": 1.5,\n    "issued_at"', 1)
        vec("attack-12-float", "a float inside the statement", raw, False, "not valid KEL JSON")
        raw = kel.dumps(v02).replace(b'"kel": "keelhold-evidence-link"',
                                     b'"kel": "keelhold-evidence-link", "kel": "keelhold-evidence-link"', 1)
        vec("attack-13-duplicate-key", "a duplicated JSON key", raw, False, "duplicate JSON key")
        st = _st([_control("0.2", data={"kind": "control_check", "blob": "x" * (kel.MAX_DATA_BYTES + 1)})])
        payload = kel.canonical_json(st)
        b = {"kel": kel.KEL_MAGIC, "kel_version": "0.2", "statement": st,
             "signatures": [{"alg": s.alg, "kid": s.kid,
                             "sig": kel.b64u(s.sign(kel.signing_message(payload, s.alg, s.kid)))} for s in main]}
        vec("attack-14-oversize-data", "record data larger than 64 KiB", b, False, "larger than 65536 bytes")
        vectors.append({"id": "attack-15-oversize-bundle", "construct": {"pad_byte": " ",
                                                                         "length": kel.MAX_BUNDLE_BYTES + 1},
                        "description": "4 MiB + 1 byte of input; must be refused before parsing (built by the "
                                       "runner, not stored)",
                        "expect": {"ok": False, "problem": "larger than 4194304 bytes"}})
        vec("attack-16-expired-bundle", "valid signatures, but expired before the verification time",
            kel.sign_bundle(_st([_control("0.2")], issued=dt.datetime(2026, 8, 1, tzinfo=dt.timezone.utc),
                                validity_days=30), main), False, "expired at 2026-08-31T00:00:00Z")
        vec("attack-17-issued-in-future", "issued_at more than 5 minutes after the verification time",
            kel.sign_bundle(_st([_control("0.2")], issued=dt.datetime(2026, 12, 11, tzinfo=dt.timezone.utc)), main),
            False, "in the future")
        vec("attack-18-expired-key", "signed after the signing key's published expiry",
            kel.sign_bundle(_st([_control("0.2")], product=EXPIRING), expiring), False, "expired at 2026-10-28")
        vec("attack-19-revoked-key", "signed by keys the trust store lists as revoked",
            kel.sign_bundle(_st([_control("0.2")], product=REVOKED), revoked), False, "is revoked")
        rc = _receipt()
        del rc["correlation_id"]
        st = _st([rc])
        payload = kel.canonical_json(st)
        b = {"kel": kel.KEL_MAGIC, "kel_version": "0.2", "statement": st,
             "signatures": [{"alg": s.alg, "kid": s.kid,
                             "sig": kel.b64u(s.sign(kel.signing_message(payload, s.alg, s.kid)))} for s in main]}
        vec("attack-20-receipt-without-correlation", "an action_receipt without its correlation_id", b, False,
            "missing ['correlation_id']")
        rc = _receipt()
        rc["args"] = {"record": 42, "field": "email"}
        st = _st([rc])
        payload = kel.canonical_json(st)
        b = {"kel": kel.KEL_MAGIC, "kel_version": "0.2", "statement": st,
             "signatures": [{"alg": s.alg, "kid": s.kid,
                             "sig": kel.b64u(s.sign(kel.signing_message(payload, s.alg, s.kid)))} for s in main]}
        vec("attack-21-receipt-with-raw-arguments", "raw tool arguments stored instead of their hash", b, False,
            "unknown field(s) ['args']")

        # ---------------------------------------------------------------- replay sequences
        a = kel.sign_bundle(_st([_control("0.2")], scope="replay"), main)
        put("seq-replay-a.kel.json", a)
        sequences.append({"id": "sequence-01-replay", "description": "the same bundle twice",
                          "files": ["seq-replay-a.kel.json", "seq-replay-a.kel.json"],
                          "expect": [{"ok": True}, {"ok": False, "problem": "replay: bundle"}]})
        newer = kel.sign_bundle(_st([_control("0.2")], scope="rollback",
                                    issued=ISSUED + dt.timedelta(days=1)), main)
        older = kel.sign_bundle(_st([_control("0.2")], scope="rollback"), main)
        put("seq-rollback-newer.kel.json", newer)
        put("seq-rollback-older.kel.json", older)
        sequences.append({"id": "sequence-02-rollback", "description": "an older bundle after a newer one",
                          "files": ["seq-rollback-newer.kel.json", "seq-rollback-older.kel.json"],
                          "expect": [{"ok": True}, {"ok": False, "problem": "rollback"}]})
        v2 = kel.sign_bundle(_st([_control("0.2")], scope="downgrade"), main)
        v1 = kel.sign_bundle(_st([_control("0.1")], "0.1", scope="downgrade", issued=ISSUED + dt.timedelta(days=1)),
                             main)
        put("seq-downgrade-0.2.kel.json", v2)
        put("seq-downgrade-0.1.kel.json", v1)
        sequences.append({"id": "sequence-03-version-downgrade",
                          "description": "a newer 0.1 bundle after a 0.2 bundle on the same stream",
                          "files": ["seq-downgrade-0.2.kel.json", "seq-downgrade-0.1.kel.json"],
                          "expect": [{"ok": True}, {"ok": False, "problem": "version downgrade"}]})
        st = _st([_control("0.2")], scope="reuse")
        first = kel.sign_bundle(st, main)
        st2 = copy.deepcopy(st)
        st2["records"][0]["summary"] = "different content, same bundle id"
        put("seq-reuse-a.kel.json", first)
        put("seq-reuse-b.kel.json", kel.sign_bundle(st2, main))
        sequences.append({"id": "sequence-04-bundle-id-reuse", "description": "a bundle id reused for new content",
                          "files": ["seq-reuse-a.kel.json", "seq-reuse-b.kel.json"],
                          "expect": [{"ok": True}, {"ok": False, "problem": "different content"}]})

        # ---------------------------------------------------------------- chains
        prev, links = None, []
        for i in range(3):
            st = _st([_control("0.2")], scope="chain", previous=prev, issued=ISSUED + dt.timedelta(hours=i))
            prev = kel.statement_digest(st)
            links.append(put(f"chain-{i + 1}.kel.json", kel.sign_bundle(st, main)))
        fork = _st([_control("0.2", summary="fork")], scope="chain",
                   previous=kel.statement_digest(kel.strict_loads(files["chain-1.kel.json"])["statement"]),
                   issued=ISSUED + dt.timedelta(hours=1, minutes=30))
        put("chain-2-fork.kel.json", kel.sign_bundle(fork, main))
        restart = _st([_control("0.2", summary="restart")], scope="chain", issued=ISSUED + dt.timedelta(hours=3))
        put("chain-restart.kel.json", kel.sign_bundle(restart, main))
        chains += [
            {"id": "chain-01-intact", "files": links, "expect": {"ok": True}},
            {"id": "chain-02-deleted-link", "files": [links[0], links[2]],
             "expect": {"ok": False, "problem": "missing link"}},
            {"id": "chain-03-reordered", "files": [links[1], links[0], links[2]],
             "expect": {"ok": False, "problem": "not in chain order"}},
            {"id": "chain-04-fork", "files": links[:2] + ["chain-2-fork.kel.json"],
             "expect": {"ok": False, "problem": "fork"}},
            {"id": "chain-05-restart", "files": links + ["chain-restart.kel.json"],
             "expect": {"ok": False, "problem": "chain restarted"}},
        ]
        # detached blob signatures (KEL library 0.2.1): malformed documents are refused with a clear problem
        blobs = []
        data = BLOB_DATA.encode("utf-8")
        good = kel.sign_blob(data, main, PRODUCER, "SHA256SUMS")

        def bvec(vid: str, desc: str, doc, ok: bool, problem: str | None = None, blob_data: str = BLOB_DATA,
                 producer: str = PRODUCER):
            name = put(f"{vid}.sig.json", doc)
            b = {"id": vid, "file": name, "description": desc, "data": blob_data, "producer": producer,
                 "expect": {"ok": ok}}
            if problem:
                b["expect"]["problem"] = problem
            blobs.append(b)

        def mut(fn):
            d = copy.deepcopy(good)
            fn(d)
            return d

        ed = next(i for i, x in enumerate(good["signatures"]) if x["alg"] == "Ed25519")
        pq = 1 - ed
        bvec("blob-01-valid", "Valid hybrid blob signature.", good, True)
        bvec("blob-02-unknown-format-version", "format_version 2 is an unknown major version.",
             mut(lambda d: d.update(format_version=2)), False, "format_version")
        bvec("blob-03-format-version-not-integer", "format_version is the string \"1\".",
             mut(lambda d: d.update(format_version="1")), False, "format_version")
        bvec("blob-04-missing-format-version", "format_version is absent.",
             mut(lambda d: d.pop("format_version")), False, "format_version")
        bvec("blob-05-missing-pq-half", "Only the Ed25519 half of the hybrid signature.",
             mut(lambda d: d.update(signatures=[d["signatures"][ed]])), False, "no valid ML-DSA-65")
        bvec("blob-06-missing-classical-half", "Only the ML-DSA-65 half of the hybrid signature.",
             mut(lambda d: d.update(signatures=[d["signatures"][pq]])), False, "no valid Ed25519")
        bvec("blob-07-truncated-signature", "Ed25519 signature cut to 32 bytes (canonical base64url).",
             mut(lambda d: d["signatures"][ed].update(sig=kel.b64u(kel.unb64u(d["signatures"][ed]["sig"])[:32]))),
             False, "wrong length")
        bvec("blob-08-padded-base64", "Signature with base64 padding, which is not canonical base64url.",
             mut(lambda d: d["signatures"][ed].update(sig=d["signatures"][ed]["sig"] + "==")), False, "base64url")
        bvec("blob-09-signatures-not-list", "signatures is an object.",
             mut(lambda d: d.update(signatures={"alg": "Ed25519"})), False, "list of 1..8")
        bvec("blob-10-malformed-entry", "A signature entry without its sig field.",
             mut(lambda d: d["signatures"][ed].pop("sig")), False, "malformed blob signature entry")
        bvec("blob-11-unknown-field", "An extra top-level field.",
             mut(lambda d: d.update(note="x")), False, "unknown field")
        bvec("blob-12-changed-data", "The signed file was changed after signing.", good, False, "SHA-256 differs",
             blob_data=BLOB_DATA + "!")
        # KEL library 0.2.2: key expiry is honoured, and input that cannot be encoded or printed is a problem, not a crash
        bvec("blob-13-expired-key", "Valid signatures by keys whose published expiry is before the verification time.",
             kel.sign_blob(data, expiring, EXPIRING, "SHA256SUMS"), False, "expired at 2026-10-28", producer=EXPIRING)
        bvec("blob-14-lone-surrogate-name", "name holds a lone surrogate (\\ud800), which is not Unicode text.",
             (json.dumps(mut(lambda d: d.update(name="SHA256\ud800SUMS")), indent=2, sort_keys=True) + "\n").encode("ascii"),
             False, "not valid Unicode text")
        manifest = {"format": "kel-conformance-vectors", "format_version": 1,
                    "kel_versions": list(kel.SUPPORTED_VERSIONS), "generated_with": f"KEL library {kel.KEL_LIB_VERSION}",
                    "verify_at": AT, "trust": "trust.json",
                    "rules": "Verify each vector as of verify_at with the trust file. A verdict matches when ok is "
                             "equal and, for failures, one reported problem contains the expected text. Sequences "
                             "use one replay guard, accepting each bundle that verifies. Chains verify every file, "
                             "then check previous links in the order given (ordered, genesis not required). Blobs verify the "
                             "detached signature file over the UTF-8 bytes of data for the named producer, as of verify_at.",
                    "vectors": vectors, "sequences": sequences, "chains": chains,
                    "blobs": blobs}
        files["manifest.json"] = kel.dumps(manifest)
        os.makedirs(out, exist_ok=True)
        for name, data in files.items():
            with open(os.path.join(out, name), "wb") as fh:
                fh.write(data)
        return manifest
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:  # pragma: no cover - run by hand
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=os.path.dirname(os.path.abspath(__file__)))
    a = ap.parse_args(argv)
    m = build(a.out)
    print(json.dumps({"vectors": len(m["vectors"]), "sequences": len(m["sequences"]), "chains": len(m["chains"]),
                      "blobs": len(m["blobs"])}))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
