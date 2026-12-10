# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Mapping packs: an outside framework's requirements -> the Tallyward checks
that verify them, with an honest coverage level for each.

Packs live in tallyward/mappings/pack-<id>.yaml. Coverage levels:
full, partial, evidence-only, not-covered. `checks` names Tallyward control
ids (TW-*) or finding types (keys of mappings/controls.yaml). Requirement ids
that were not confirmed against the published text carry `verified: false`
and a note saying so. See docs/MAPPING_PACKS.md.
"""
from __future__ import annotations

from importlib import resources

from .. import miniyaml

PACK_IDS = ("aiuc-1", "eu-ai-act-logging", "aicpa-tqa-9561")
COVERAGE = ("full", "partial", "evidence-only", "not-covered")
UNVERIFIED_NOTE = "unverified against published text"
_PACK_KEYS = ("id", "name", "version", "source", "retrieved", "basis")


def load_pack(pack_id: str) -> dict:
    if pack_id not in PACK_IDS:
        raise ValueError(f"unknown mapping pack {pack_id!r}; known: {', '.join(PACK_IDS)}")
    text = resources.files("tallyward").joinpath(f"mappings/pack-{pack_id}.yaml").read_text(encoding="utf-8")
    return miniyaml.loads(text, builtin=True)


def load_packs() -> dict[str, dict]:
    return {p: load_pack(p) for p in PACK_IDS}


def known_checks() -> set[str]:
    """Every id a pack may name: Tallyward control ids and mapped finding types."""
    from ..report import load_mappings
    from .controls import CONTROL_BY_ID
    return set(CONTROL_BY_ID) | set(load_mappings()["mappings"])


def validate_pack(pack: dict, checks: set[str] | None = None) -> list[str]:
    checks = known_checks() if checks is None else checks
    problems = []
    meta = pack.get("pack") or {}
    for k in _PACK_KEYS:
        if not meta.get(k):
            problems.append(f"pack.{k} missing")
    if not str(meta.get("source", "")).startswith("https://"):
        problems.append("pack.source must be an https URL")
    reqs = pack.get("requirements") or []
    if not reqs:
        problems.append("no requirements")
    seen = set()
    for r in reqs:
        rid = r.get("id")
        w = f"{meta.get('id')}:{rid}"
        if not rid or rid in seen:
            problems.append(f"{w}: missing or duplicate id")
        seen.add(rid)
        if r.get("coverage") not in COVERAGE:
            problems.append(f"{w}: coverage must be one of {COVERAGE}")
        if not r.get("reason"):
            problems.append(f"{w}: reason missing")
        if not isinstance(r.get("verified"), bool):
            problems.append(f"{w}: verified must be true or false")
        elif not r["verified"] and UNVERIFIED_NOTE not in str(r.get("note", "")):
            problems.append(f"{w}: unverified id needs a note saying '{UNVERIFIED_NOTE}'")
        cs = r.get("checks")
        if not isinstance(cs, list):
            problems.append(f"{w}: checks must be a list")
            continue
        if r.get("coverage") == "not-covered" and cs:
            problems.append(f"{w}: not-covered entries name no checks")
        if r.get("coverage") in ("full", "partial", "evidence-only") and not cs:
            problems.append(f"{w}: {r.get('coverage')} needs at least one check")
        for c in cs:
            if c not in checks:
                problems.append(f"{w}: unknown Tallyward check {c}")
    return problems


def coverage_for(check_id: str, packs: dict[str, dict] | None = None) -> list[dict]:
    """Which pack requirements a Tallyward check contributes to (for reports)."""
    out = []
    for pid, pack in (packs or load_packs()).items():
        for r in pack["requirements"]:
            if check_id in r["checks"]:
                out.append({"pack": pid, "id": r["id"], "coverage": r["coverage"], "verified": r["verified"]})
    return out


def summary(pack: dict) -> dict:
    counts = {c: 0 for c in COVERAGE}
    for r in pack["requirements"]:
        counts[r["coverage"]] += 1
    return {"pack": pack["pack"]["id"], "requirements": len(pack["requirements"]), "coverage": counts,
            "unverified": sum(1 for r in pack["requirements"] if not r["verified"])}
