# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Keelhold Evidence Link (KEL): the shared signed evidence format.

The reference implementation is the single file `core.py`; products copy it
unchanged (see VENDORING.md). Spec: SPEC.md. Schema: kel-0.1.schema.json.
"""
from .core import (  # noqa: F401
    KEL_LIB_VERSION, KEL_VERSION, KELError, ReplayGuard, Signer, TrustStore, VerifyResult, canonical_json,
    dumps, evidence_ref, keygen, load_signers, make_record, new_statement, read_bundle, sha256_hex, sign_blob,
    sign_bundle, statement_digest, strict_loads, ts, parse_ts, validate_statement, verify_blob, verify_bundle,
)
