# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Tallyward flight recorder: signed, tamper-evident receipts for agent tool calls.

Each tool call or decision becomes a KEL 0.2 `action_receipt`, signed with Ed25519 as it is
written, chained into an RFC 6962 Merkle log, and covered by hybrid-signed (Ed25519 + ML-DSA-65)
checkpoints. `export_bundle` writes an offline bundle; `verify_bundle_dir` (and
`tallyward kel verify <bundle-dir>`) checks it. Docs: docs/FLIGHT_RECORDER.md.
"""
from .api import Recorder, ToolCall, ToolDenied  # noqa: F401
from .common import EVIDENCE_CLASSES, RECORDER_VERSION, RecorderError, aims_view  # noqa: F401
