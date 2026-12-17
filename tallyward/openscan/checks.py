# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Open control checks for `tallyward scan`, and their signed KEL records.

These checks need only the AI-BOM: inventory coverage, active human owners,
stale OAuth grants and recorded activity. Each result can be written as a KEL
record and hybrid-signed into one bundle that links to the previous bundle by
hash, so the evidence trail is a chain an auditor can walk offline. Every
record names the exact control catalogue that produced it (`rule_version`,
a hash of the controls, their mappings and thresholds) and the scan run
(`correlation_id`).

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
from .aibom import AIBOM, SENSITIVE, STALE_DAYS, parse_json

PRODUCER = "tallyward"
ISO_NOTE = "ISO/IEC 42001 Annex A ids inferred from the NIST crosswalk (Annex B numbering); not verified."
LOG_NOTE = ("TW-LOG-01 only checks that activity was seen for each agent in the export. It does not check that "
            "the platform keeps automatic logs, so it is not mapped to EU AI Act Art. 12.")
SEVERITY_ORDER = ("none", "low", "medium", "high", "critical")

BASE_CONTROLS = [
    {"id": "TW-INV-01", "title": "AI inventory exists and covers every connected platform", "severity": "high",
     "fw": {"eu_ai_act": ["Art. 11", "Art. 26"], "iso_42001": ["A.4.2"], "nist_ai_rmf": ["GOVERN 1.6", "MAP 4.1"],
            "owasp_asi": []}},
    {"id": "TW-OWN-01", "title": "Every agent has an active human owner", "severity": "high",
     "fw": {"eu_ai_act": ["Art. 14", "Art. 26"], "iso_42001": ["A.3.2"], "nist_ai_rmf": ["GOVERN 2.1"],
            "owasp_asi": ["ASI03", "ASI10"]}},
    {"id": "TW-PRIV-01", "title": f"No agent holds an OAuth grant unused for {STALE_DAYS}+ days", "severity": "medium",
     "fw": {"eu_ai_act": ["Art. 15"], "iso_42001": ["A.6.2.6"], "nist_ai_rmf": ["MEASURE 2.7"],
            "owasp_asi": ["ASI03"]}},
    # Activity seen is not a logging capability: no Art. 12 / A.6.2.8 claim here (see LOG_NOTE).
    {"id": "TW-LOG-01", "title": "Agent activity is recorded in the export (not a logging-capability check)",
     "severity": "low",
     "fw": {"eu_ai_act": [], "iso_42001": [], "nist_ai_rmf": ["MEASURE 2.4"], "owasp_asi": ["ASI10"]}},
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
            "severity": control.get("severity", "high") if failing else "none", "failing": failing,
            "summary": summary}


def rule_version(catalogue: dict[str, dict], name: str = "tallyward-controls") -> str:
    """Identify the exact control catalogue (ids, titles, severities, mappings and
    thresholds) that produced a result, so a changed rule never looks like the old one."""
    body = {"controls": [{k: c[k] for k in ("id", "title", "severity", "fw") if k in c}
                         for _, c in sorted(catalogue.items())],
            "thresholds": {"stale_days": STALE_DAYS, "sensitive": sorted(SENSITIVE)}}
    return f"{name}@sha256:{kel.sha256_hex(kel.canonical_json(body))[:16]}"


def at_or_above(results: list[dict], threshold: str) -> list[dict]:
    """Failing results whose severity is at or above `threshold` (none = never)."""
    if threshold == "none":
        return []
    t = SEVERITY_ORDER.index(threshold)
    return [r for r in results if r["result"] == "fail" and SEVERITY_ORDER.index(r.get("severity", "high")) >= t]


def evaluate(bom: AIBOM) -> list[dict]:
    """Return [{control, title, result, failing:[ids], summary}] for every base control."""
    return [result(c, *evaluate_base(bom, c["id"])) for c in BASE_CONTROLS]


def build_records(bom: AIBOM, results: list[dict], evidence: list[tuple[str, bytes]], *,
                  catalogue: dict[str, dict] | None = None, ran_at: str | None = None,
                  extra_data: Callable[[dict, dict], dict] | None = None) -> list[dict]:
    """One KEL record per control result. `evidence` is [(file name, bytes)] hashed into every record."""
    catalogue = catalogue or BASE_CONTROL_BY_ID
    ran_at = ran_at or kel.ts()
    rv = rule_version(catalogue)
    run_id = f"tallyward-scan-{ran_at.replace(':', '').replace('-', '')}"
    ev = [kel.evidence_ref(name, data) for name, data in evidence]
    actor = {"type": "tool", "id": f"tallyward/{__version__}", "name": "tallyward scan"}
    recs = []
    for r in results:
        c = catalogue[r["control"]]
        fw = dict(c["fw"])
        data = {"kind": "control_check", "failing": r["failing"][:50], "failing_count": len(r["failing"]),
                "mapping_basis": "judgment", "iso_note": ISO_NOTE}
        if r["control"] == "TW-LOG-01":
            data["scope_note"] = LOG_NOTE
        if r["control"] == "TW-INV-01":
            data = {"kind": "aibom_summary", "assets": len(bom.assets), "by_kind": bom.by_kind(),
                    "by_platform": bom.by_platform(), "as_of": bom.as_of, "mapping_basis": "judgment",
                    "iso_note": ISO_NOTE}
        if extra_data:
            data = extra_data(r, data)
        recs.append(kel.make_record(
            r["control"], c["title"], r["result"], frameworks=fw, actor=actor,
            target={"kind": "organization", "id": bom.org or "unknown"}, evidence=ev, summary=r["summary"],
            data=data, ran_at=ran_at, severity=r.get("severity") or ("none" if r["result"] == "pass" else "high"),
            record_id=f"{r['control']}-{ran_at.replace(':', '').replace('-', '')}", rule_version=rv,
            correlation_id=run_id))
    return recs


class ChainError(kel.KELError):
    """The local evidence chain is missing or does not match the bundles on disk."""


def _chain_head(out_dir: str, restart_chain: bool) -> tuple[list, str | None]:
    chain_path = os.path.join(out_dir, "evidence-chain.json")
    bdir = os.path.join(out_dir, "bundles")
    existing = sorted(n for n in os.listdir(bdir) if n.endswith(".kel.json")) if os.path.isdir(bdir) else []
    if not os.path.exists(chain_path):
        if existing and not restart_chain:
            raise ChainError(f"{chain_path} is missing but {len(existing)} signed bundle(s) exist in {bdir}; "
                             "refusing to start a new chain silently. Restore the file, or pass "
                             "--restart-chain to start a new chain on purpose (verifiers will report the restart).")
        return [], None
    with open(chain_path, encoding="utf-8") as fh:
        chain = parse_json(fh.read(), chain_path)
    if not chain:
        return [], None
    last = chain[-1]
    p = os.path.join(out_dir, *str(last.get("file", "")).split("/"))
    if os.path.isfile(p):
        st = kel.strict_loads(kel.read_bundle(p)).get("statement")
        if not isinstance(st, dict) or kel.statement_digest(st) != last.get("digest"):
            raise ChainError(f"{p} does not match the digest recorded in {chain_path}")
    elif not restart_chain:
        raise ChainError(f"{p}, the newest bundle in {chain_path}, is missing; pass --restart-chain to continue")
    return chain, last.get("digest")


def sign_evidence(records: list[dict], key_dir: str, org: str, out_dir: str, *, scope: str | None = None,
                  validity_days: int = 90, restart_chain: bool = False) -> tuple[str, dict]:
    """Sign a bundle and chain it to the previous one in out_dir/evidence-chain.json."""
    signers = kel.load_signers(key_dir)
    chain_path = os.path.join(out_dir, "evidence-chain.json")
    chain, previous = _chain_head(out_dir, restart_chain)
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
