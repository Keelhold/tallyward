# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Keelhold
"""KEL profiles: extra rules on top of KEL 0.2, read from a profile JSON file.

A profile never changes the bundle format. A bundle conforms to a profile when
it verifies as KEL (signatures, keys, schema) AND every required profile rule
holds. Recommended rules only produce warnings.

    python -m tallyward.kel.profile --trust trust.json [--profile P] [--at T] bundle.kel.json ...

The default profile is profiles/iso-iec-24970.profile.json (see
PROFILE-ISO24970.md). Rule ids in problems ("P07 ...") match the profile file.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
from typing import Any

from . import core as kel

PROFILE_FORMAT = "kel-profile"
DEFAULT_PROFILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "profiles", "iso-iec-24970.profile.json")
IMPLEMENTED = tuple(f"P{n:02d}" for n in range(1, 19))
_PARTIES = ("actor", "on_behalf_of", "enforcement_point")


def load_profile(path: str = DEFAULT_PROFILE) -> dict:
    with open(path, "rb") as fh:
        doc = kel.strict_loads(fh.read(1024 * 1024))
    if not isinstance(doc, dict) or doc.get("format") != PROFILE_FORMAT or doc.get("format_version") != 1:
        raise kel.KELError(f"{path}: not a kel-profile document (format_version 1)")
    ids = tuple(r["id"] for r in doc["rules"])
    if ids != IMPLEMENTED:
        raise kel.KELError(f"{path}: rules {list(ids)} do not match the implemented rules {list(IMPLEMENTED)}")
    return doc


def _strings(o: Any):
    if isinstance(o, str):
        yield o
    elif isinstance(o, dict):
        for k, v in o.items():
            yield k
            yield from _strings(v)
    elif isinstance(o, list):
        for v in o:
            yield from _strings(v)


def _keys(o: Any):
    if isinstance(o, dict):
        for k, v in o.items():
            yield k
            yield from _keys(v)
    elif isinstance(o, list):
        for v in o:
            yield from _keys(v)


def _party_problems(p: dict, where: str, prof: dict, out: list[str]) -> None:
    classes = prof["actor_classes"]["classes"]
    pid, ptype = p.get("id", ""), p.get("type")
    cls, sep, local = pid.partition(":")
    if not sep or not local or cls not in classes:
        out.append(f"P07 {where}.id {pid!r} must be '<class>:<id>' with a class in {sorted(classes)}")
    elif ptype not in classes[cls]["types"]:
        out.append(f"P07 {where}: class {cls!r} cannot be used with type {ptype!r} (allowed: {classes[cls]['types']})")
    if cls == "api-key" and not re.match(prof["actor_classes"]["api_key_id"], pid):
        out.append(f"P08 {where}.id must name an API key by fingerprint or key id (api-key:sha256:<hex> or api-key:kid:<id>)")
    if where.endswith("actor") and (ptype == "agent" or cls in ("ai-agent", "ai-system")) and not p.get("platform"):
        out.append(f"P10 {where}: AI agents and AI systems must name their platform")


def _record_problems(r: dict, w: str, prof: dict, secret_res: list, errors: list[str], warnings: list[str]) -> None:
    marker = prof["marker"]
    if marker["id"] not in (r.get("frameworks") or {}).get(marker["namespace"], []):
        errors.append(f"P02 {w}.frameworks lacks the profile marker {marker['namespace']}: [{marker['id']}]")
    if not r.get("correlation_id"):
        errors.append(f"P05 {w}.correlation_id is required by this profile")
    if r.get("rule_version") == "unversioned":
        errors.append(f"P06 {w}.rule_version must name the exact rule or model version, not 'unversioned'")
    for name in _PARTIES:
        if isinstance(r.get(name), dict):
            _party_problems(r[name], f"{w}.{name}", prof, errors)
    data = r.get("data") or {}
    hits = sorted({s for s in _strings({k: r.get(k) for k in ("record_id", "summary", "title", "data", "actor",
                                                               "on_behalf_of", "resource", "target")})
                   if any(x.search(s) for x in secret_res)})
    if hits:
        errors.append(f"P09 {w} contains {len(hits)} secret-looking string(s); name keys by fingerprint instead")
    bad = sorted({k for k in _keys(data) if k in prof["forbidden_data_keys"]})
    if bad:
        errors.append(f"P14 {w}.data stores raw content under {bad}; store SHA-256 hashes instead")
    ev = data.get("log_event") if isinstance(data, dict) else None
    ev = ev if isinstance(ev, dict) else {}
    trig = ev.get("trigger")
    if trig not in prof["triggers"]["values"]:
        errors.append(f"P11 {w}.data.log_event.trigger {trig!r} is missing or unknown")
    if r.get("kind") == "action_receipt" and r.get("decision") in ("deny", "escalate", "error") and not r.get("policy_ref"):
        errors.append(f"P12 {w}: decision {r.get('decision')!r} needs policy_ref")
    if trig in ("remediation", "revocation") and not (isinstance(ev.get("cause"), str) and ev["cause"].strip()):
        errors.append(f"P13 {w}.data.log_event.cause is required for trigger {trig!r}")
    if trig == "human_oversight" and not (isinstance(ev.get("human"), str) and ev["human"].startswith("person:")
                                          and len(ev["human"]) > 7):
        errors.append(f"P15 {w}.data.log_event.human must be a person: id for trigger 'human_oversight'")
    if trig == "session_end":
        per = ev.get("period")
        try:
            ok = isinstance(per, dict) and kel.parse_ts_ms(per["start"]) <= kel.parse_ts_ms(per["end"])
        except (KeyError, TypeError, ValueError):
            ok = False
        if not ok:
            errors.append(f"P16 {w}.data.log_event.period must be {{start, end}} UTC timestamps with start <= end")
    if "risk_state" in ev and ev["risk_state"] not in prof["risk_states"]:
        errors.append(f"P18 {w}.data.log_event.risk_state must be one of {prof['risk_states']}")
    if r.get("kind") == "action_receipt" and "risk_state" not in ev:
        warnings.append(f"P17 {w}.data.log_event.risk_state is recommended on action receipts")


def check_statement(st: dict, prof: dict) -> tuple[list[str], list[str]]:
    """Profile problems (required rules) and warnings (recommended rules) for a
    statement that already verified as KEL."""
    errors: list[str] = []
    warnings: list[str] = []
    if st.get("kel_version") not in prof["kel_versions"]:
        errors.append(f"P01 kel_version {st.get('kel_version')!r} is not allowed by this profile {prof['kel_versions']}")
        return errors, warnings  # the other rules read 0.2 fields
    if not (st.get("producer") or {}).get("instance"):
        errors.append("P03 producer.instance must name the logging component instance")
    days = (kel.parse_ts(st["expires_at"]) - kel.parse_ts(st["issued_at"])).total_seconds() / 86400
    if days < prof["min_validity_days"]:
        errors.append(f"P04 bundle is verifiable for {days:g} days; the profile needs at least {prof['min_validity_days']}")
    secret_res = [re.compile(p) for p in prof["actor_classes"]["secret_patterns"]]
    for i, r in enumerate(st.get("records") or []):
        _record_problems(r, f"records[{i}]", prof, secret_res, errors, warnings)
    return errors, warnings


def verify_profile(raw: bytes, trust: kel.TrustStore, prof: dict, *, now: dt.datetime | None = None) -> dict:
    """Verify a bundle as KEL, then against the profile. Returns
    {ok, kel_ok, problems, warnings, profile}."""
    res = kel.verify_bundle(raw, trust, now=now)
    out = {"profile": f"{prof['profile_id']}/{prof['profile_version']}", "kel_ok": res.ok,
           "problems": list(res.problems), "warnings": list(res.warnings)}
    if res.ok:
        errors, warnings = check_statement(res.statement, prof)
        out["problems"] += errors
        out["warnings"] += warnings
    out["ok"] = not out["problems"]
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m tallyward.kel.profile", description=__doc__.splitlines()[0])
    ap.add_argument("--trust", required=True, help="kel-trust or kel-public-keys file")
    ap.add_argument("--profile", default=DEFAULT_PROFILE)
    ap.add_argument("--at", help="verify as of this UTC time (YYYY-MM-DDTHH:MM:SSZ)")
    ap.add_argument("bundles", nargs="+")
    a = ap.parse_args(argv)
    prof = load_profile(a.profile)
    trust = kel.TrustStore.load(a.trust)
    now = kel.parse_ts(a.at) if a.at else None
    rc = 0
    for path in a.bundles:
        with open(path, "rb") as fh:
            res = verify_profile(fh.read(kel.MAX_BUNDLE_BYTES + 1), trust, prof, now=now)
        print(json.dumps({"file": path, **res}, indent=2))
        rc = rc or (0 if res["ok"] else 1)
    return rc


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
