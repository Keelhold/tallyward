# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Open control checks for `tallyward scan`, and their signed KEL records.

These checks need only the AI-BOM: inventory coverage, active human owners,
stale OAuth grants and recorded activity. Each result can be written as a KEL
record and hybrid-signed into one bundle that links to the previous bundle by
hash, so the evidence trail is a chain an auditor can walk offline.

Framework mappings are the maintainers' judgment (basis: judgment). ISO/IEC
42001 Annex A numbers are NOT verified against the paywalled standard.
"""
from __future__ import annotations

import datetime as dt
import json
import os
from typing import Callable

from .. import __version__
from ..kel import core as kel
from .aibom import AIBOM

PRODUCER = "tallyward"
ISO_NOTE = "ISO/IEC 42001 Annex A ids inferred from the NIST crosswalk (Annex B numbering); not verified."

BASE_CONTROLS = [
    {"id": "TW-INV-01", "title": "AI inventory exists and covers every connected platform",
     "fw": {"eu_ai_act": ["Art. 11", "Art. 26"], "iso_42001": ["A.4.2"], "nist_ai_rmf": ["GOVERN 1.6", "MAP 4.1"],
            "owasp_asi": []}},
    {"id": "TW-OWN-01", "title": "Every agent has an active human owner",
     "fw": {"eu_ai_act": ["Art. 14", "Art. 26"], "iso_42001": ["A.3.2"], "nist_ai_rmf": ["GOVERN 2.1"],
            "owasp_asi": ["ASI03", "ASI10"]}},
    {"id": "TW-PRIV-01", "title": "No agent holds an OAuth grant unused for 90+ days",
     "fw": {"eu_ai_act": ["Art. 15"], "iso_42001": ["A.6.2.6"], "nist_ai_rmf": ["MEASURE 2.7"],
            "owasp_asi": ["ASI03"]}},
    {"id": "TW-LOG-01", "title": "Every agent has recorded activity",
     "fw": {"eu_ai_act": ["Art. 12"], "iso_42001": ["A.6.2.8"], "nist_ai_rmf": ["MEASURE 2.4"], "owasp_asi": ["ASI10"]}},
]
BASE_CONTROL_BY_ID = {c["id"]: c for c in BASE_CONTROLS}


def evaluate_base(bom: AIBOM, control_id: str) -> tuple[list[str], str]:
    """Return (failing ids, summary) for one of BASE_CONTROLS."""
    as_of = dt.date.fromisoformat(bom.as_of[:10])
    agents = sorted(bom.agents(), key=lambda a: a.id)
    if control_id == "TW-INV-01":
        failing = [] if bom.assets else ["(empty inventory)"]
        return failing, f"{len(bom.assets)} AI assets across {len(bom.by_platform())} platform(s)"
    if control_id == "TW-OWN-01":
        failing = [a.id for a in agents if not a.has_owner]
        return failing, f"{len(agents) - len(failing)} of {len(agents)} agents have an active owner"
    if control_id == "TW-PRIV-01":
        failing = [a.id for a in agents if a.stale_oauth(as_of)]
        return failing, f"{len(failing)} agent(s) hold OAuth grants unused for 90+ days"
    if control_id == "TW-LOG-01":
        failing = [a.id for a in agents if not a.last_activity]
        return failing, f"{len(agents) - len(failing)} of {len(agents)} agents have recorded activity"
    raise KeyError(control_id)


def result(control: dict, failing: list[str], summary: str) -> dict:
    return {"control": control["id"], "title": control["title"], "result": "fail" if failing else "pass",
            "failing": failing, "summary": summary}


def evaluate(bom: AIBOM) -> list[dict]:
    """Return [{control, title, result, failing:[ids], summary}] for every base control."""
    return [result(c, *evaluate_base(bom, c["id"])) for c in BASE_CONTROLS]


def build_records(bom: AIBOM, results: list[dict], evidence: list[tuple[str, bytes]], *,
                  catalogue: dict[str, dict] | None = None, ran_at: str | None = None,
                  extra_data: Callable[[dict, dict], dict] | None = None) -> list[dict]:
    """One KEL record per control result. `evidence` is [(file name, bytes)] hashed into every record."""
    catalogue = catalogue or BASE_CONTROL_BY_ID
    ran_at = ran_at or kel.ts()
    ev = [kel.evidence_ref(name, data) for name, data in evidence]
    actor = {"type": "tool", "id": f"tallyward/{__version__}", "name": "tallyward scan"}
    recs = []
    for r in results:
        c = catalogue[r["control"]]
        fw = dict(c["fw"])
        data = {"kind": "control_check", "failing": r["failing"][:50], "failing_count": len(r["failing"]),
                "mapping_basis": "judgment", "iso_note": ISO_NOTE}
        if r["control"] == "TW-INV-01":
            data = {"kind": "aibom_summary", "assets": len(bom.assets), "by_kind": bom.by_kind(),
                    "by_platform": bom.by_platform(), "as_of": bom.as_of, "mapping_basis": "judgment",
                    "iso_note": ISO_NOTE}
        if extra_data:
            data = extra_data(r, data)
        recs.append(kel.make_record(
            r["control"], c["title"], r["result"], frameworks=fw, actor=actor,
            target={"kind": "organization", "id": bom.org or "unknown"}, evidence=ev, summary=r["summary"],
            data=data, ran_at=ran_at, severity="none" if r["result"] == "pass" else "high",
            record_id=f"{r['control']}-{ran_at.replace(':', '').replace('-', '')}"))
    return recs


def sign_evidence(records: list[dict], key_dir: str, org: str, out_dir: str, *, scope: str | None = None,
                  validity_days: int = 90) -> tuple[str, dict]:
    """Sign a bundle and chain it to the previous one in out_dir/evidence-chain.json."""
    signers = kel.load_signers(key_dir)
    chain_path = os.path.join(out_dir, "evidence-chain.json")
    chain = []
    if os.path.exists(chain_path):
        with open(chain_path, encoding="utf-8") as fh:
            chain = json.load(fh)
    previous = chain[-1]["digest"] if chain else None
    st = kel.new_statement(product=PRODUCER, version=__version__, org=org, records=records, scope=scope,
                           previous=previous, validity_days=validity_days)
    bundle = kel.sign_bundle(st, signers)
    os.makedirs(os.path.join(out_dir, "bundles"), exist_ok=True)
    path = os.path.join(out_dir, "bundles", f"{st['bundle_id']}.kel.json")
    with open(path, "wb") as fh:
        fh.write(kel.dumps(bundle))
    chain.append({"bundle_id": st["bundle_id"], "issued_at": st["issued_at"], "digest": kel.statement_digest(st),
                  "file": os.path.relpath(path, out_dir).replace(os.sep, "/")})
    with open(chain_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(chain, fh, indent=2)
        fh.write("\n")
    return path, bundle
