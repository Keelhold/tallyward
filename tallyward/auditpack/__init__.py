# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Keelhold
"""`tallyward auditpack`: build a signed, auditor-verifiable evidence pack (build side).
The auditor's verifier is tallyward/auditverify (Apache-2.0)."""
from .build import build_pack, write_manifest
from .source import EvidenceSource, check_custody_doc, from_directory

__all__ = ["EvidenceSource", "build_pack", "check_custody_doc", "from_directory", "write_manifest"]
