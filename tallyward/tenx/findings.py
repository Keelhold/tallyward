# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Findings lifecycle: stable ids, status, ownership, history, suppressions and
per-rule thresholds across scans.

A finding is one rule firing on one subject (an agent, or an asset a base
control lists as failing). Its id is stable across scans:
`F-` + the first 16 hex characters of sha256("<rule>|<subject>").

Status: `open` -> `acknowledged` -> `resolved`, or `suppressed` (reason, expiry
and an approver who is not the requester). A resolved finding that is seen
again reopens; a suppression that expires reopens the finding. Every change is
appended to the finding's history, and each history entry carries a hash over
the previous one, so an edited or deleted entry is detected
(`verify_history`). Suppressions are also written as KEL records with
`actor.type: human` (the approver) and can be signed into the evidence chain
with `sign_suppressions`.

Per-rule thresholds come from a policy document (YAML or JSON):

    default: {min_severity: low, max_suppression_days: 90}
    rules:
      TW-PRIV-01: {min_severity: medium, max_suppression_days: 30}
      GHOST_AGENT_CANDIDATE: {min_blast_radius: 2, severity: critical}

`min_severity` and `min_blast_radius` decide whether an observation opens a
finding (below the threshold it is recorded as `below_threshold`, not
opened); `severity` overrides the rule's severity; `max_suppression_days` caps
how long a suppression may last. The policy hash is the `rule_version` of every
suppression record, so a later reader knows which thresholds applied.

    python -m tallyward.tenx.findings update  --state S --scan-out OUT [--policy P]
    python -m tallyward.tenx.findings list    --state S [--status open]
    python -m tallyward.tenx.findings ack     --state S F-... --by alice@example.org
    python -m tallyward.tenx.findings assign  --state S F-... --owner bob@example.org --by alice@example.org
    python -m tallyward.tenx.findings suppress --state S F-... --reason "..." --expires 2027-01-31 \\
        --requested-by alice@example.org --approver carol@example.org
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import sys
from typing import Any

from ..kel import core as kel
from ..openscan import checks as open_checks

FORMAT = "tallyward-findings"
FORMAT_VERSION = "0.1"
STATUSES = ("open", "acknowledged", "suppressed", "resolved")
SEVERITIES = ("none", "low", "medium", "high", "critical")
DEFAULT_POLICY = {"default": {"min_severity": "low", "max_suppression_days": 90}, "rules": {}}
_POLICY_KEYS = {"min_severity", "min_blast_radius", "severity", "max_suppression_days"}
SUPPRESSION_CONTROL = "TW-FINDING-SUPPRESSION"


class LifecycleError(ValueError):
    """A transition that is not allowed (unknown id, missing approver, expiry too long, ...)."""


def finding_id(rule: str, subject: str) -> str:
    return "F-" + hashlib.sha256(f"{rule}|{subject}".encode()).hexdigest()[:16]


# ------------------------------------------------------------------ policy
def load_policy(path: str | None) -> dict:
    if not path:
        return validate_policy(DEFAULT_POLICY)
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if path.endswith(".json"):
        doc = json.loads(text)
    else:
        from .. import miniyaml
        doc = miniyaml.loads(text)
    return validate_policy(doc or {})


def validate_policy(doc: Any) -> dict:
    if not isinstance(doc, dict) or set(doc) - {"default", "rules"}:
        raise LifecycleError("policy must be {default: {...}, rules: {<rule or control id>: {...}}}")
    default = {**DEFAULT_POLICY["default"], **(doc.get("default") or {})}
    rules = doc.get("rules") or {}
    if not isinstance(rules, dict):
        raise LifecycleError("policy rules must be a mapping")
    for name, r in [("default", default)] + list(rules.items()):
        if not isinstance(r, dict) or set(r) - _POLICY_KEYS:
            raise LifecycleError(f"policy {name}: allowed keys are {sorted(_POLICY_KEYS)}")
        for k in ("min_severity", "severity"):
            if k in r and r[k] not in SEVERITIES:
                raise LifecycleError(f"policy {name}.{k} must be one of {SEVERITIES}")
        for k in ("min_blast_radius", "max_suppression_days"):
            if k in r and (not isinstance(r[k], int) or isinstance(r[k], bool) or r[k] < 0 or r[k] > 3650):
                raise LifecycleError(f"policy {name}.{k} must be an integer 0..3650")
    return {"default": default, "rules": {str(k): dict(v) for k, v in rules.items()}}


def policy_version(policy: dict) -> str:
    return f"tallyward-findings-policy@sha256:{kel.sha256_hex(kel.canonical_json(policy))[:16]}"


def rule_policy(policy: dict, rule: str, control: str | None = None) -> dict:
    out = dict(policy["default"])
    if control and control in policy["rules"]:
        out.update(policy["rules"][control])
    out.update(policy["rules"].get(rule, {}))
    return out


# ------------------------------------------------------------------ observations
def observations(scan_summary: dict) -> list[dict]:
    """Findings seen in one scan: graph findings (rule x agent) and failing base/graph controls (control x asset).
    A control whose failing list repeats a graph rule's agents is skipped for those agents."""
    from .controls import RULE_TO_CONTROL
    out, covered = [], set()
    for f in scan_summary.get("findings") or []:
        ctrl = RULE_TO_CONTROL.get(f["rule"])
        out.append({"id": finding_id(f["rule"], f["agent"]), "rule": f["rule"], "control": ctrl,
                    "subject": f["agent"], "title": f["title"], "severity": f["severity"],
                    "blast_radius": f.get("blast_radius"), "platform": f.get("platform")})
        if ctrl:
            covered.add((ctrl, f["agent"]))
    for c in scan_summary.get("controls") or []:
        if c.get("result") != "fail":
            continue
        for subject in c.get("failing") or ["(organisation)"]:
            if (c["control"], subject) in covered:
                continue
            out.append({"id": finding_id(c["control"], subject), "rule": c["control"], "control": c["control"],
                        "subject": subject, "title": c["title"], "severity": c.get("severity", "high"),
                        "blast_radius": None, "platform": subject.split(":", 1)[0] if ":" in subject else None})
    return out


# ------------------------------------------------------------------ state
def new_state() -> dict:
    return {"format": FORMAT, "format_version": FORMAT_VERSION, "findings": {}}


def load_state(path: str) -> dict:
    if not os.path.exists(path):
        return new_state()
    with open(path, encoding="utf-8") as fh:
        st = json.load(fh)
    if not isinstance(st, dict) or st.get("format") != FORMAT or not isinstance(st.get("findings"), dict):
        raise LifecycleError(f"{path} is not a {FORMAT} state file")
    return st


def save_state(state: dict, path: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(state, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def _event(f: dict, at: str, event: str, by: str, **extra) -> None:
    hist = f.setdefault("history", [])
    prev = hist[-1]["hash"] if hist else ""
    e = {"at": at, "event": event, "by": by, "status": f["status"], **{k: v for k, v in extra.items() if v is not None}}
    e["hash"] = hashlib.sha256((prev + json.dumps(e, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()
    hist.append(e)


def verify_history(state: dict) -> list[str]:
    """Problems with any finding's history hash chain (an edited, inserted or deleted entry)."""
    problems = []
    for fid, f in sorted(state.get("findings", {}).items()):
        prev = ""
        for i, e in enumerate(f.get("history", [])):
            body = {k: v for k, v in e.items() if k != "hash"}
            want = hashlib.sha256((prev + json.dumps(body, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()
            if e.get("hash") != want:
                problems.append(f"{fid}: history entry {i} was changed or an earlier entry was removed")
                break
            prev = e["hash"]
        if f.get("history") and f["history"][-1].get("status") != f.get("status"):
            problems.append(f"{fid}: status {f.get('status')!r} does not match its last history entry")
    return problems


def _now(now: dt.datetime | None) -> dt.datetime:
    return (now or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)


def _expired(f: dict, now: dt.datetime) -> bool:
    s = f.get("suppression")
    return bool(s) and kel.parse_ts(s["expires_at"]) <= now


def update(state: dict, obs: list[dict], policy: dict | None = None, *, now: dt.datetime | None = None,
           by: str = "tallyward-scan") -> dict:
    """Apply one scan's observations. Returns counts of what changed."""
    policy = policy or validate_policy(DEFAULT_POLICY)
    t = _now(now)
    at = kel.ts(t)
    counts = {"opened": 0, "reopened": 0, "resolved": 0, "still_open": 0, "suppressed": 0, "below_threshold": 0,
              "suppression_expired": 0}
    seen = set()
    for o in obs:
        rp = rule_policy(policy, o["rule"], o.get("control"))
        sev = rp.get("severity", o["severity"])
        below = SEVERITIES.index(sev) < SEVERITIES.index(rp["min_severity"]) or (
            "min_blast_radius" in rp and o.get("blast_radius") is not None and o["blast_radius"] < rp["min_blast_radius"])
        f = state["findings"].get(o["id"])
        if below:
            counts["below_threshold"] += 1
            if f is None:
                continue
        seen.add(o["id"])
        if f is None:
            f = {"id": o["id"], "rule": o["rule"], "control": o.get("control"), "subject": o["subject"],
                 "title": o["title"], "severity": sev, "status": "open", "owner": None, "first_seen": at,
                 "last_seen": at, "platform": o.get("platform"), "blast_radius": o.get("blast_radius")}
            state["findings"][o["id"]] = f
            _event(f, at, "detected", by, severity=sev)
            counts["opened"] += 1
            continue
        f.update(last_seen=at, title=o["title"], severity=sev, blast_radius=o.get("blast_radius"))
        if f["status"] == "resolved":
            f["status"] = "open"
            _event(f, at, "reopened", by, reason="seen again by a scan")
            counts["reopened"] += 1
        elif f["status"] == "suppressed" and _expired(f, t):
            f["status"] = "open"
            _event(f, at, "suppression_expired", by, expired_at=f["suppression"]["expires_at"])
            f["suppression"] = None
            counts["suppression_expired"] += 1
        elif f["status"] == "suppressed":
            counts["suppressed"] += 1
        else:
            counts["still_open"] += 1
    for fid, f in state["findings"].items():
        if fid in seen or f["status"] == "resolved":
            continue
        f["status"] = "resolved"
        f["resolved_at"] = at
        _event(f, at, "resolved", by, reason="not detected by the latest scan")
        counts["resolved"] += 1
    state["updated_at"] = at
    state["policy_version"] = policy_version(policy)
    return counts


def _get(state: dict, fid: str) -> dict:
    f = state["findings"].get(fid)
    if f is None:
        raise LifecycleError(f"unknown finding {fid}")
    return f


def _who(v: Any, what: str) -> str:
    if not isinstance(v, str) or not v.strip() or len(v) > 200:
        raise LifecycleError(f"{what} must name a person (1-200 characters)")
    return v.strip()


def acknowledge(state: dict, fid: str, by: str, note: str | None = None, now: dt.datetime | None = None) -> dict:
    f = _get(state, fid)
    if f["status"] != "open":
        raise LifecycleError(f"{fid} is {f['status']}; only an open finding can be acknowledged")
    f["status"] = "acknowledged"
    _event(f, kel.ts(_now(now)), "acknowledged", _who(by, "by"), note=note)
    return f


def assign(state: dict, fid: str, owner: str, by: str, now: dt.datetime | None = None) -> dict:
    f = _get(state, fid)
    old = f.get("owner")
    f["owner"] = _who(owner, "owner")
    _event(f, kel.ts(_now(now)), "assigned", _who(by, "by"), owner=f["owner"], previous_owner=old)
    return f


def suppress(state: dict, fid: str, *, reason: str, expires: str, requested_by: str, approver: str,
             policy: dict | None = None, now: dt.datetime | None = None) -> dict:
    """Suppress with a reason, an expiry no later than the rule's max_suppression_days, and an approver
    who is not the requester. Returns the KEL record to sign (actor.type human = the approver)."""
    policy = policy or validate_policy(DEFAULT_POLICY)
    f = _get(state, fid)
    if f["status"] == "resolved":
        raise LifecycleError(f"{fid} is resolved; nothing to suppress")
    if not isinstance(reason, str) or len(reason.strip()) < 10 or len(reason) > 1000:
        raise LifecycleError("a suppression needs a reason of 10-1000 characters")
    requested_by, approver = _who(requested_by, "requested_by"), _who(approver, "approver")
    if requested_by.lower() == approver.lower():
        raise LifecycleError("the approver must be a different person from the requester")
    t = _now(now)
    try:
        exp = (dt.datetime.fromisoformat(expires + "T00:00:00+00:00") if len(expires) == 10
               else kel.parse_ts(expires))
    except (ValueError, TypeError) as exc:
        raise LifecycleError("expires must be YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ") from exc
    if exp <= t:
        raise LifecycleError("expires must be in the future")
    max_days = rule_policy(policy, f["rule"], f.get("control"))["max_suppression_days"]
    if exp > t + dt.timedelta(days=max_days):
        raise LifecycleError(f"{f['rule']} suppressions may last at most {max_days} days")
    at = kel.ts(t)
    f["status"] = "suppressed"
    f["suppression"] = {"reason": reason.strip(), "expires_at": kel.ts(exp), "requested_by": requested_by,
                        "approver": approver, "approved_at": at, "policy_version": policy_version(policy)}
    _event(f, at, "suppressed", approver, reason=reason.strip(), expires_at=kel.ts(exp), requested_by=requested_by)
    return suppression_record(f, policy)


def unsuppress(state: dict, fid: str, by: str, reason: str, now: dt.datetime | None = None) -> dict:
    f = _get(state, fid)
    if f["status"] != "suppressed":
        raise LifecycleError(f"{fid} is not suppressed")
    f["status"] = "open"
    f["suppression"] = None
    _event(f, kel.ts(_now(now)), "unsuppressed", _who(by, "by"), reason=reason)
    return f


def suppression_record(f: dict, policy: dict) -> dict:
    s = f["suppression"]
    return kel.make_record(
        SUPPRESSION_CONTROL, f"Finding suppressed: {f['title']}"[:300], "info",
        actor={"type": "human", "id": s["approver"][:200]},
        target={"kind": "finding", "id": f["id"], "name": f"{f['rule']} on {f['subject']}"[:300]},
        summary=f"Suppressed until {s['expires_at']} by {s['approver']} at the request of {s['requested_by']}: "
                f"{s['reason']}"[:2000],
        data={"kind": "finding_suppression", "finding_id": f["id"], "rule": f["rule"], "subject": f["subject"],
              "reason": s["reason"], "expires_at": s["expires_at"], "requested_by": s["requested_by"],
              "approver": s["approver"]},
        ran_at=s["approved_at"], record_id=f"SUP-{f['id']}-{s['approved_at'].replace(':', '').replace('-', '')}",
        rule_version=policy_version(policy), correlation_id=f["id"])


def sign_suppressions(records: list[dict], key_dir: str, org: str, out_dir: str) -> str:
    """Sign suppression records into the scan output's evidence chain (out_dir/evidence-chain.json)."""
    path, _ = open_checks.sign_evidence(records, key_dir, org, out_dir)
    return path


def gate(state: dict, fail_on: str) -> list[dict]:
    """Open or acknowledged findings at or above `fail_on` (suppressed and resolved never fail a gate)."""
    if fail_on == "none":
        return []
    t = SEVERITIES.index(fail_on)
    return [f for f in state["findings"].values()
            if f["status"] in ("open", "acknowledged") and SEVERITIES.index(f["severity"]) >= t]


# ------------------------------------------------------------------ CLI
def _scan_summary(scan_out: str) -> dict:
    summary = {"findings": [], "controls": []}
    gp = os.path.join(scan_out, "graph.json")
    if os.path.exists(gp):
        with open(gp, encoding="utf-8") as fh:
            summary["findings"] = json.load(fh).get("findings", [])
    with open(os.path.join(scan_out, "controls.json"), encoding="utf-8") as fh:
        summary["controls"] = json.load(fh)["results"]
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="tallyward-findings", description="Findings lifecycle across scans.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def p(name, help_):
        x = sub.add_parser(name, help=help_)
        x.add_argument("--state", required=True)
        x.add_argument("--policy")
        return x
    u = p("update", "apply a scan output folder (controls.json, graph.json)")
    u.add_argument("--scan-out", required=True)
    u.add_argument("--fail-on", default="none", choices=SEVERITIES)
    ls = p("list", "list findings")
    ls.add_argument("--status", choices=STATUSES)
    ak = p("ack", "acknowledge an open finding")
    ak.add_argument("id")
    ak.add_argument("--by", required=True)
    ak.add_argument("--note")
    asg = p("assign", "set the owner")
    asg.add_argument("id")
    asg.add_argument("--owner", required=True)
    asg.add_argument("--by", required=True)
    su = p("suppress", "suppress with reason, expiry and an approver")
    su.add_argument("id")
    su.add_argument("--reason", required=True)
    su.add_argument("--expires", required=True)
    su.add_argument("--requested-by", required=True)
    su.add_argument("--approver", required=True)
    su.add_argument("--keys", help="sign the suppression into the evidence chain in --scan-out")
    su.add_argument("--scan-out")
    su.add_argument("--org", default="unknown")
    vh = p("verify", "check every finding's history hash chain")
    del vh
    a = ap.parse_args(argv)
    try:
        policy = load_policy(a.policy)
        state = load_state(a.state)
        if a.cmd == "update":
            counts = update(state, observations(_scan_summary(a.scan_out)), policy)
            save_state(state, a.state)
            print(", ".join(f"{k} {v}" for k, v in counts.items()))
            failed = gate(state, a.fail_on)
            if failed:
                print(f"--fail-on {a.fail_on}: {len(failed)} open finding(s)", file=sys.stderr)
                return 1
            return 0
        if a.cmd == "list":
            for f in sorted(state["findings"].values(), key=lambda x: (-SEVERITIES.index(x["severity"]), x["id"])):
                if a.status and f["status"] != a.status:
                    continue
                print(f"{f['id']}  {f['status']:<12} {f['severity']:<8} {f['rule']:<28} {f['subject']}"
                      + (f"  owner={f['owner']}" if f.get("owner") else ""))
            return 0
        if a.cmd == "verify":
            problems = verify_history(state)
            for x in problems:
                print(f"FAIL {x}")
            print("history intact" if not problems else "")
            return 1 if problems else 0
        if a.cmd == "ack":
            acknowledge(state, a.id, a.by, a.note)
        elif a.cmd == "assign":
            assign(state, a.id, a.owner, a.by)
        elif a.cmd == "suppress":
            rec = suppress(state, a.id, reason=a.reason, expires=a.expires, requested_by=a.requested_by,
                           approver=a.approver, policy=policy)
            if a.keys:
                if not a.scan_out:
                    raise LifecycleError("--keys needs --scan-out (the evidence chain folder)")
                print(f"signed {sign_suppressions([rec], a.keys, a.org, a.scan_out)}")
        save_state(state, a.state)
        print(f"{a.id}: {state['findings'][a.id]['status']}")
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
