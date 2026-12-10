# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Keelhold Evidence Link (KEL): the shared signed evidence format.

The reference implementation is the single file `core.py`; products copy it
unchanged (see VENDORING.md). Spec: SPEC.md. Schemas: kel-0.2.schema.json (current) and
kel-0.1.schema.json (still verified). Conformance vectors: vectors/.
Companion modules: tlog.py (transparency log v0, TLOG.md) and receipts.py
(decision-log importer, RECEIPTS.md).
"""
from .core import (  # noqa: F401
    KEL_LIB_VERSION, KEL_VERSION, SUPPORTED_VERSIONS, KELError, ReplayGuard, Signer, TrustStore, VerifyResult,
    canonical_json, dumps, evidence_ref, key_file_warnings, keygen, load_signers, make_receipt, make_record,
    new_statement, parse_ts, parse_ts_ms, read_bundle, record_view, sha256_hex, sign_blob, sign_bundle,
    statement_digest, strict_loads, ts, ts_ms, validate_statement, verify_blob, verify_bundle, verify_chain,
)
