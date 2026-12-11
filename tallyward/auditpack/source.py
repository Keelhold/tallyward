# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Keelhold
"""Input interface for `tallyward auditpack build`.

Anything that can hand over these four things can feed an audit pack:

* `bundles`: raw KEL bundle bytes (each one verifies on its own)
* `tlog_dir`: a KEL transparency log folder (entries.jsonl, sth/*.json), or None
* `keys_docs`: kel-public-keys documents for every producer involved
* `custody`: chain-of-custody entries in the `tallyward-custody` format (below)

`from_directory()` reads the folder layout documented in docs/AUDITPACK.md. Other
systems (for example a flight-recorder export) plug in by writing that layout or by
building an `EvidenceSource` directly; nothing here depends on their code.

tallyward-custody, format_version 1:
    {"format": "tallyward-custody", "format_version": 1,
     "entries": [{"at": "2026-12-01T10:00:00Z", "actor": "...", "action": "...",
                  "object_sha256": "<64 hex, optional>", "detail": "<optional>", "source": "<system name>"}]}
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

from ..kel import core as kel

CUSTODY_FORMAT = "tallyward-custody"
CUSTODY_FIELDS = {"at", "actor", "action", "object_sha256", "detail", "source"}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


@dataclass
class EvidenceSource:
    bundles: list = field(default_factory=list)      # [(name, raw bytes)]
    tlog_dir: str | None = None
    keys_docs: list = field(default_factory=list)    # kel-public-keys documents
    custody: list = field(default_factory=list)      # tallyward-custody entries
    origin: str = "unknown"


def check_custody_doc(doc) -> list[dict]:
    """Validate a tallyward-custody document and return its entries."""
    if not isinstance(doc, dict) or doc.get("format") != CUSTODY_FORMAT or doc.get("format_version") != 1:
        raise ValueError("not a tallyward-custody format_version 1 document")
    ents = doc.get("entries")
    if not isinstance(ents, list):
        raise ValueError("custody entries must be a list")
    out = []
    for e in ents:
        if not isinstance(e, dict) or set(e) - CUSTODY_FIELDS or not {"at", "actor", "action"} <= set(e):
            raise ValueError("custody entry needs at, actor, action (and only known fields)")
        kel.parse_ts(e["at"])
        if "object_sha256" in e and not (isinstance(e["object_sha256"], str) and _HEX64.fullmatch(e["object_sha256"])):
            raise ValueError("custody object_sha256 must be 64 lowercase hex characters")
        if not all(isinstance(v, str) and len(v) <= 500 for v in e.values()):
            raise ValueError("custody fields must be strings of at most 500 characters")
        out.append(dict(e))
    return out


def from_directory(path: str) -> EvidenceSource:
    """Layout: bundles/**/*.kel.json, tlog/ (optional), keys/*.json (kel-public-keys), custody/*.json (optional)."""
    if not os.path.isdir(path):
        raise FileNotFoundError(f"{path} is not a folder")
    src = EvidenceSource(origin=os.path.basename(os.path.abspath(path)))
    bdir = os.path.join(path, "bundles")
    for d, dirs, names in os.walk(bdir):
        dirs.sort()
        for n in sorted(names):
            if n.endswith(".kel.json"):
                src.bundles.append((n, kel.read_bundle(os.path.join(d, n))))
    t = os.path.join(path, "tlog")
    src.tlog_dir = t if os.path.isfile(os.path.join(t, "entries.jsonl")) else None
    kdir = os.path.join(path, "keys")
    for n in sorted(os.listdir(kdir)) if os.path.isdir(kdir) else []:
        if n.endswith(".json"):
            with open(os.path.join(kdir, n), "rb") as fh:
                src.keys_docs.append(kel.strict_loads(fh.read(1024 * 1024)))
    cdir = os.path.join(path, "custody")
    for n in sorted(os.listdir(cdir)) if os.path.isdir(cdir) else []:
        if n.endswith(".json"):
            with open(os.path.join(cdir, n), "rb") as fh:
                src.custody.extend(check_custody_doc(kel.strict_loads(fh.read(4 * 1024 * 1024))))
    return src
