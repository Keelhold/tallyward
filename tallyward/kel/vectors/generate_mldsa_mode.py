# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Keelhold
"""Regenerate the ML-DSA mode vectors (SPEC.md section 4.1).

    python -m tallyward.kel.vectors.generate_mldsa_mode [--out DIR]

KEL signs with ML-DSA-65 in PURE mode (FIPS 204 ML-DSA.Sign, not HashML-DSA)
with an EMPTY context string, over the exact signing-message bytes. These
vectors keep a valid Ed25519 signature and change only how the ML-DSA-65 half
was made, so a verifier that passes a context, or signs/verifies a digest of
the message instead of the message, gets the wrong verdict.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import os
import shutil
import tempfile

from .. import core as kel

AT = "2026-12-10T00:00:00Z"
PRODUCER = "vector-mldsa"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mldsa-mode")


def _statement() -> dict:
    rec = kel.make_record("VEC-MLDSA-01", "ML-DSA mode vector", "pass", record_id="rec-1",
                          actor={"type": "tool", "id": "vector-tool/1"}, ran_at="2026-12-01T00:00:00Z",
                          rule_version="vector-rules@1")
    return kel.new_statement(product=PRODUCER, version="1.0", org="example-org", records=[rec],
                             issued_at=dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc), validity_days=90)


def build(out: str = OUT) -> dict:
    tmp = tempfile.mkdtemp(prefix="kel-mldsa-vectors-")
    try:
        d = os.path.join(tmp, PRODUCER)
        kel.keygen(d, PRODUCER, now=dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
        signers = {s.alg: s for s in kel.load_signers(d)}
        with open(os.path.join(d, kel.PUBLIC_FILE), "rb") as fh:
            trust = kel.TrustStore()
            trust.add_keys_doc(kel.strict_loads(fh.read()))
        st = _statement()
        good = kel.sign_bundle(st, list(signers.values()))
        ml = signers["ML-DSA-65"]
        msg = kel.signing_message(kel.canonical_json(st), ml.alg, ml.kid, "statement", st["kel_version"])
        variants = {
            "mldsa-01-pure-empty-context": (None, "pure ML-DSA-65, empty context, exact message bytes", True),
            "mldsa-02-nonempty-context": (ml._k.sign(msg, b"keelhold-evidence-link"),
                                          "ML-DSA-65 signed with context 'keelhold-evidence-link'", False),
            "mldsa-03-one-byte-context": (ml._k.sign(msg, b"\x00"), "ML-DSA-65 signed with context 0x00", False),
            "mldsa-04-signed-sha512-digest": (ml._k.sign(hashlib.sha512(msg).digest()),
                                              "ML-DSA-65 over SHA-512(message) instead of the message (pre-hash)",
                                              False),
        }
        os.makedirs(out, exist_ok=True)
        vectors = []
        for vid, (sig, desc, ok) in variants.items():
            b = kel.strict_loads(kel.dumps(good))
            if sig is not None:
                for s in b["signatures"]:
                    if s["alg"] == "ML-DSA-65":
                        s["sig"] = kel.b64u(sig)
            name = f"{vid}.kel.json"
            with open(os.path.join(out, name), "wb") as fh:
                fh.write(kel.dumps(b))
            expect = {"ok": ok}
            if not ok:
                expect["problem"] = "ML-DSA-65 signature does not verify"
            vectors.append({"id": vid, "file": name, "description": desc, "expect": expect})
        with open(os.path.join(out, "trust.json"), "wb") as fh:
            fh.write(kel.dumps(trust.to_doc()))
        manifest = {"format": "kel-conformance-vectors-mldsa-mode", "format_version": 1, "trust": "trust.json",
                    "verify_at": AT, "mldsa": {"mode": "pure", "context": "", "message": "signing message bytes"},
                    "vectors": vectors}
        with open(os.path.join(out, "manifest.json"), "wb") as fh:
            fh.write(kel.dumps(manifest))
        return manifest
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> None:  # pragma: no cover
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=OUT)
    print(f"wrote {len(build(ap.parse_args().out)['vectors'])} ML-DSA mode vectors")


if __name__ == "__main__":  # pragma: no cover
    main()
