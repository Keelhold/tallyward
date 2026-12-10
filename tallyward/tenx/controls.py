"""Continuous signed evidence: Tallyward's own control checks as KEL records.

Every scan runs these checks over the AI-BOM and the agent graph, writes one
KEL bundle (hybrid-signed), and links it to the previous bundle by hash, so the
evidence trail is a chain an auditor can walk offline.

Framework mappings are the maintainers' judgment (basis: judgment), using the
identifiers already checked in mappings/controls.yaml. ISO/IEC 42001 Annex A
numbers are NOT verified against the paywalled standard; see that file's header.
"""
from __future__ import annotations

import datetime as dt
import json
import os

from .. import __version__
from ..kel import core as kel
from .aibom import AIBOM

PRODUCER = "tallyward"
ISO_NOTE = "ISO/IEC 42001 Annex A ids inferred from the NIST crosswalk (Annex B numbering); not verified."

CONTROLS = [
    {"id": "TW-INV-01", "title": "AI inventory exists and covers every connected platform",
     "fw": {"eu_ai_act": ["Art. 11", "Art. 26"], "iso_42001": ["A.4.2"], "nist_ai_rmf": ["GOVERN 1.6", "MAP 4.1"],
            "owasp_asi": []}},
    {"id": "TW-OWN-01", "title": "Every agent has an active human owner",
     "fw": {"eu_ai_act": ["Art. 14", "Art. 26"], "iso_42001": ["A.3.2"], "nist_ai_rmf": ["GOVERN 2.1"],
            "owasp_asi": ["ASI03", "ASI10"]}},
    {"id": "TW-PRIV-01", "title": "No agent holds an OAuth grant unused for 90+ days",
     "fw": {"eu_ai_act": ["Art. 15"], "iso_42001": ["A.6.2.6"], "nist_ai_rmf": ["MEASURE 2.7"],
            "owasp_asi": ["ASI03"]}},
    {"id": "TW-TOXIC-01", "title": "No ghost-agent candidates (no owner + stale OAuth/sign-in + broad grant)",
     "fw": {"eu_ai_act": ["Art. 9", "Art. 15"], "iso_42001": ["A.6.2.6"], "nist_ai_rmf": ["MEASURE 2.7", "MANAGE 4.1"],
            "owasp_asi": ["ASI03", "ASI10"]}},
    {"id": "TW-SUPPLY-01", "title": "MCP servers used by agents that can write are pinned or verified",
     "fw": {"eu_ai_act": ["Art. 15"], "iso_42001": ["A.10.3"], "nist_ai_rmf": ["GOVERN 6.1", "MANAGE 3.1"],
            "owasp_asi": ["ASI04"]}},
    {"id": "TW-EXEC-01", "title": "Agents that can run code require human approval",
     "fw": {"eu_ai_act": ["Art. 14"], "iso_42001": ["A.9.2"], "nist_ai_rmf": ["MEASURE 2.7"], "owasp_asi": ["ASI05"]}},
    {"id": "TW-A2A-01", "title": "Agent-to-agent calls are authenticated",
     "fw": {"eu_ai_act": ["Art. 15"], "iso_42001": ["A.6.2.6"], "nist_ai_rmf": ["MEASURE 2.7"],
            "owasp_asi": ["ASI07", "ASI08"]}},
    {"id": "TW-MEM-01", "title": "Agent memory is not written from external sources",
     "fw": {"eu_ai_act": ["Art. 15"], "iso_42001": ["A.6.2.6"], "nist_ai_rmf": ["MEASURE 2.7"], "owasp_asi": ["ASI06"]}},
    {"id": "TW-LOG-01", "title": "Every agent has recorded activity",
     "fw": {"eu_ai_act": ["Art. 12"], "iso_42001": ["A.6.2.8"], "nist_ai_rmf": ["MEASURE 2.4"], "owasp_asi": ["ASI10"]}},
]
CONTROL_BY_ID = {c["id"]: c for c in CONTROLS}
_RULE_FOR = {"TW-TOXIC-01": "GHOST_AGENT_CANDIDATE", "TW-SUPPLY-01": "UNVERIFIED_MCP_WITH_WRITE",
             "TW-EXEC-01": "CODE_EXEC_WITHOUT_APPROVAL", "TW-A2A-01": "UNAUTHENTICATED_AGENT_DELEGATION",
             "TW-MEM-01": "MEMORY_WRITTEN_FROM_EXTERNAL"}


def evaluate(bom: AIBOM, graph: dict) -> list[dict]:
    """Return [{control, result, failing:[ids], summary}] for every control."""
    as_of = dt.date.fromisoformat(bom.as_of[:10])
    agents = sorted(bom.agents(), key=lambda a: a.id)
    by_rule: dict[str, list[str]] = {}
    for f in graph["findings"]:
        by_rule.setdefault(f["rule"], []).append(f["agent"])
    out = []
    for c in CONTROLS:
        cid = c["id"]
        if cid == "TW-INV-01":
            failing = [] if bom.assets else ["(empty inventory)"]
            summary = f"{len(bom.assets)} AI assets across {len(bom.by_platform())} platform(s)"
        elif cid == "TW-OWN-01":
            failing = [a.id for a in agents if not a.has_owner]
            summary = f"{len(agents) - len(failing)} of {len(agents)} agents have an active owner"
        elif cid == "TW-PRIV-01":
            failing = [a.id for a in agents if a.stale_oauth(as_of)]
            summary = f"{len(failing)} agent(s) hold OAuth grants unused for 90+ days"
        elif cid == "TW-LOG-01":
            failing = [a.id for a in agents if not a.last_activity]
            summary = f"{len(agents) - len(failing)} of {len(agents)} agents have recorded activity"
        else:
            failing = sorted(set(by_rule.get(_RULE_FOR[cid], [])))
            summary = f"{len(failing)} agent(s) fail: {_RULE_FOR[cid]}"
        out.append({"control": cid, "title": c["title"], "result": "fail" if failing else "pass",
                    "failing": failing, "summary": summary})
    return out


def build_records(bom: AIBOM, graph: dict, results: list[dict], aibom_bytes: bytes, graph_bytes: bytes,
                  ran_at: str | None = None) -> list[dict]:
    ran_at = ran_at or kel.ts()
    ev = [kel.evidence_ref("aibom.json", aibom_bytes), kel.evidence_ref("graph.json", graph_bytes)]
    actor = {"type": "tool", "id": f"tallyward/{__version__}", "name": "tallyward scan"}
    recs = []
    for r in results:
        c = CONTROL_BY_ID[r["control"]]
        fw = dict(c["fw"])
        data = {"kind": "control_check", "failing": r["failing"][:50], "failing_count": len(r["failing"]),
                "mapping_basis": "judgment", "iso_note": ISO_NOTE}
        if r["control"] == "TW-INV-01":
            data = {"kind": "aibom_summary", "assets": len(bom.assets), "by_kind": bom.by_kind(),
                    "by_platform": bom.by_platform(), "as_of": bom.as_of, "mapping_basis": "judgment",
                    "iso_note": ISO_NOTE}
        if r["control"] == "TW-TOXIC-01":
            data["ghost_agent_candidates"] = graph["ghost_agent_candidates"]
            data["kind"] = "toxic_combination"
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
