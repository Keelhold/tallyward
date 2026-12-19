# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
"""AWS agent evidence: each Bedrock or AgentCore agent action in CloudTrail, joined to the agent's owner and to the
person who triggered it, signed as one KEL 0.2 action receipt that `tallyward kel verify` checks offline.

Offline and read-only: reads CloudTrail files and a `tallyward scan` folder; no network, no AWS credentials.
Spec: specs/001-aws-agent-evidence/spec.md.

    agent action   an event made by an agent's execution role (sessionIssuer.arn == the role ARN in the scan)
    trigger        InvokeAgent / InvokeInlineAgent / InvokeAgentRuntime on that agent's alias or runtime
    link           onBehalfOf on the action itself; else the one person who invoked the agent in the window
                   before it. Zero people is a `no-trigger` finding, several is `ambiguous`; no guess is made.

Joins use the full role ARN, which carries the account, and an alias or runtime ARN whose account must equal
the agent role's account: an event from another account is never joined to this account's owner.
"""
from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
from typing import Any

from .. import __version__
from ..kel import core as kel
from ..kel.receipts import _args_hash, _ident, _text, _ts_ms

MAX_BYTES = 64 * 1024 * 1024
MAX_EVENTS = 200_000
WINDOW_S = 300
INVOKE = ("InvokeAgent", "InvokeInlineAgent", "InvokeAgentRuntime")
DENIED = ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Client.UnauthorizedOperation")
PROVISIONAL = "AgentCore runtime ARN and runtimeUserId: field names not yet checked against a real trail"
_ROLE = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):role/[\w+=,.@/-]{1,512}$")
_ALIAS = re.compile(r"^arn:aws[a-z-]*:bedrock:[a-z0-9-]+:(\d{12}):agent-alias/([A-Z0-9]{1,20})/[A-Z0-9]{1,20}$")
_RUNTIME = re.compile(r"^arn:aws[a-z-]*:bedrock-agentcore:[a-z0-9-]+:(\d{12}):runtime/([A-Za-z0-9_-]{1,100})$")
_SSO_PATH = ":role/aws-reserved/sso.amazonaws.com/"  # IAM Identity Center's own roles; nobody else can make this path


class AgentEvidenceError(ValueError):
    pass


# ------------------------------------------------------------------ input
def _unwrap(doc: Any) -> list:
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict) and isinstance(doc.get("Records"), list):       # trail delivery file
        return doc["Records"]
    if isinstance(doc, dict) and isinstance(doc.get("Events"), list):        # `aws cloudtrail lookup-events`
        return [_loads(e["CloudTrailEvent"]) if isinstance(e, dict) and isinstance(e.get("CloudTrailEvent"), str)
                else e for e in doc["Events"]]
    return [doc]


def _loads(text: str) -> Any:
    # duplicate keys and NaN are refused: two parsers must never read one event two ways
    return json.loads(text, object_pairs_hook=kel._no_dupes, parse_constant=kel._reject_constant)


def inflate(raw: bytes, name: str, limit: int | None = None) -> bytes:
    """The file's bytes, decompressed if gzip, refused past `limit` so a small bomb cannot fill memory."""
    limit = MAX_BYTES if limit is None else limit
    try:
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.GzipFile(fileobj=io.BytesIO(raw)).read(limit + 1)
    except (OSError, EOFError) as exc:
        raise AgentEvidenceError(f"{name}: unreadable gzip ({exc})"[:300]) from None
    if len(raw) > limit:
        raise AgentEvidenceError(f"{name}: CloudTrail input over {MAX_BYTES} bytes in total once decompressed")
    if raw[:2] == b"\x1f\x8b":  # gzip in gzip would slip past the run's limit
        raise AgentEvidenceError(f"{name}: gzip inside gzip is not read")
    return raw


def parse(raw: bytes, name: str) -> list[dict]:
    """Events in one file (trail delivery file, lookup-events output, a list, one event, or JSON lines)."""
    raw = inflate(raw, name)
    try:
        text = raw.decode("utf-8-sig")
        try:
            items = _unwrap(_loads(text))
        except json.JSONDecodeError:
            items = []
            for n, line in enumerate(text.splitlines(), 1):
                if line.strip():
                    try:
                        items += _unwrap(_loads(line))
                    except json.JSONDecodeError as exc:
                        raise AgentEvidenceError(f"{name} line {n}: not JSON ({exc.msg})") from exc
    except AgentEvidenceError:
        raise
    except (UnicodeDecodeError, RecursionError, kel.KELError) as exc:
        raise AgentEvidenceError(f"{name}: unreadable ({type(exc).__name__}: {exc})"[:300]) from None
    if not all(isinstance(e, dict) for e in items):
        raise AgentEvidenceError(f"{name}: every CloudTrail event must be a JSON object")
    return items


def read_events(paths: list[str]) -> tuple[list[dict], list[dict]]:
    """Events from every file, and a hashed evidence reference per file (the files themselves are not copied)."""
    # shortcut: whole files in memory (peak a few times MAX_BYTES); stream if a run must read more
    events, refs, left = [], [], MAX_BYTES
    for p in paths:
        with open(p, "rb") as fh:
            raw = fh.read(left + 1)
        plain = inflate(raw, os.path.basename(p), left)
        left -= len(plain)
        events += parse(plain, os.path.basename(p))
        refs.append(kel.evidence_ref(_text(os.path.basename(p)), raw, "application/json"))
        if len(events) > MAX_EVENTS:
            raise AgentEvidenceError(f"more than {MAX_EVENTS} CloudTrail events: split the run by day or account")
    return events, refs


def load_agents(scan_dir: str) -> tuple[dict, dict, str]:
    """{role ARN: [agents]}, {(account, agent ref): agent}, org. Only AWS agents with an IAM role are joinable."""
    with open(os.path.join(scan_dir, "aibom.json"), encoding="utf-8") as fh:
        bom = json.load(fh)
    if not isinstance(bom, dict):
        raise AgentEvidenceError("aibom.json must be a JSON object")
    by_role: dict[str, list] = {}
    by_ref: dict[tuple, dict] = {}
    for a in bom["assets"] if isinstance(bom.get("assets"), list) else []:
        if (not isinstance(a, dict) or a.get("kind") != "agent" or a.get("platform") != "bedrock"
                or not isinstance(a.get("id"), str) or not a["id"]):
            continue
        for c in a["credentials"] if isinstance(a.get("credentials"), list) else []:
            m = _ROLE.match(str(c.get("id") or "")) if isinstance(c, dict) and c.get("type") == "iam_role" else None
            if m:
                by_role.setdefault(c["id"], []).append(a)
                ref = a["id"].split(":", 2)[-1]  # bedrock:agent:<id> or agentcore-runtime/<id>
                by_ref[(m.group(1), ref)] = a
    return by_role, by_ref, bom.get("org") or "unknown"


# ------------------------------------------------------------------ identities
def _ui(e: dict) -> dict:
    return e.get("userIdentity") if isinstance(e.get("userIdentity"), dict) else {}


def _issuer(e: dict) -> dict:
    ctx = _ui(e).get("sessionContext")
    si = ctx.get("sessionIssuer") if isinstance(ctx, dict) else None
    return si if isinstance(si, dict) else {}


def role_of(e: dict) -> str | None:
    """The role ARN an assumed-role event was made with, only when every account field agrees with it."""
    ui, si = _ui(e), _issuer(e)
    m = _ROLE.match(str(si.get("arn") or "")) if ui.get("type") == "AssumedRole" else None
    if not m or str(si.get("accountId")) != m.group(1) or str(ui.get("accountId", m.group(1))) != m.group(1):
        return None
    return si["arn"]


def person(e: dict) -> tuple[dict | None, str, str]:
    """(principal, link kind, strength) for whoever made event `e`; (None, 'service', '') for a machine caller."""
    ui = _ui(e)
    obo = ui.get("onBehalfOf") if isinstance(ui.get("onBehalfOf"), dict) else {}
    if isinstance(obo.get("userId"), str) and obo["userId"]:
        store = str(obo.get("identityStoreArn") or "").rsplit("/", 1)[-1]
        return ({"type": "human", "id": _ident(f"idc:{store + '/' if store else ''}{obo['userId']}", 200)},
                "identity-center", "verified")
    issuer = str(_issuer(e).get("arn") or "")
    if ui.get("type") == "AssumedRole" and _SSO_PATH in issuer and role_of(e):
        session = str(ui.get("arn") or "").rsplit("/", 1)[-1]
        if session:  # the account is part of the id: alice in one account is not alice in another
            return ({"type": "human", "id": _ident(f"sso:{issuer.split(':')[4]}/{session}", 200),
                     "name": _text(session)}, "sso-session", "verified")
    if ui.get("type") == "IAMUser" and ui.get("arn"):  # long-lived keys may be automation: inferred, not verified
        return {"type": "human", "id": _ident(str(ui["arn"]), 200)}, "iam-user", "inferred"
    rp = e.get("requestParameters") if isinstance(e.get("requestParameters"), dict) else {}
    if isinstance(rp.get("runtimeUserId"), str) and rp["runtimeUserId"]:  # AWS: the header path "does not verify the userId" (runtime-oauth.html)
        return {"type": "human", "id": _ident(f"runtime-user:{rp['runtimeUserId']}", 200)}, "runtime-user-id", "asserted"
    return None, "service", ""


def _resources(e: dict) -> list[dict]:
    return [r for r in e["resources"] if isinstance(r, dict)] if isinstance(e.get("resources"), list) else []


def invoked_agent(e: dict, by_ref: dict) -> tuple[dict | None, str, bool]:
    """(agent, account, provisional) for an invocation, matched by alias or runtime ARN within one account."""
    arns = [r.get("ARN") for r in _resources(e)]
    rp = e.get("requestParameters") if isinstance(e.get("requestParameters"), dict) else {}
    arns += [rp.get("agentRuntimeArn"), rp.get("agentAliasArn")]
    for arn in arns:
        s = str(arn or "")
        m = _ALIAS.match(s)
        if m and (m.group(1), m.group(2)) in by_ref:
            return by_ref[(m.group(1), m.group(2))], m.group(1), False
        m = _RUNTIME.match(s)
        if m and (m.group(1), f"agentcore-runtime/{m.group(2)}") in by_ref:
            return by_ref[(m.group(1), f"agentcore-runtime/{m.group(2)}")], m.group(1), True
    return None, "", False


# ------------------------------------------------------------------ join
def _when(e: dict) -> dt.datetime:
    return kel.parse_ts_ms(_ts_ms(e.get("eventTime")))


def build(events: list[dict], by_role: dict, by_ref: dict, *, window_s: int = WINDOW_S,
          evidence: list | None = None) -> dict:
    """Records (one receipt per agent action), findings, and counts."""
    seen, triggers, actions, ids = set(), {}, [], set()
    counts = {"events": len(events), "duplicates": 0, "unreadable": 0, "invocations": 0, "agent_actions": 0,
              "shared_role": 0, "ignored": 0}
    findings: list[dict] = []
    for e in events:
        eid = str(e.get("eventID") or "")
        if eid and eid in seen:
            counts["duplicates"] += 1  # overlapping files deliver the same event twice
            continue
        seen.add(eid)
        role = role_of(e)
        try:
            t = _when(e)
        except (ValueError, TypeError, kel.KELError):
            counts["unreadable"] += 1
            if role in by_role:  # an agent's own action is never dropped silently
                one = by_role[role][0] if len(by_role[role]) == 1 else None
                findings.append(_finding(e, one, role, "unreadable-time", "eventTime cannot be read: not signed"))
            continue
        if e.get("eventName") in INVOKE:
            agent, acct, prov = invoked_agent(e, by_ref)
            if agent is not None and not e.get("errorCode"):
                counts["invocations"] += 1
                triggers.setdefault((acct, agent["id"]), []).append((t, e, prov))
        # an invocation made by an agent's own role is also that agent's action
        if role in by_role:
            actions.append((t, e, role))
        elif e.get("eventName") not in INVOKE:
            counts["ignored"] += 1
    actions.sort(key=lambda x: (x[0], str(x[1].get("eventID"))))
    records = []
    for t, e, role in actions:
        agents = by_role[role]
        rid = _record_id(e, ids)
        if len(agents) > 1:  # one role behind several agents: the actor cannot be told apart, so nobody is guessed
            counts["shared_role"] += 1
            names = ", ".join(sorted(a["id"] for a in agents))
            findings.append(_finding(e, None, role, "shared-role", f"role used by {len(agents)} agents: {names}"))
            shared = {"id": role, "name": f"role shared by {len(agents)} agents", "owner": "none",
                      "owner_status": "shared-role"}
            records.append(_receipt(e, shared, role, None, "none", "", None, False, evidence or [], rid))
            continue
        agent = agents[0]
        counts["agent_actions"] += 1
        who, link, strength = person(e)
        trigger, prov = None, False
        if who is None or link != "identity-center":
            who, link, strength = None, "none", ""
            acct = role.split(":")[4]  # only invocations in the role's own account count
            near = [(tt, te, tp) for tt, te, tp in triggers.get((acct, agent["id"]), [])
                    if dt.timedelta(0) <= t - tt <= dt.timedelta(seconds=window_s)
                    and role_of(te) != role]  # an agent invoking itself is not who started it
            people = {}
            for tt, te, tp in near:
                p, k, s = person(te)
                people[p["id"] if p else f"service:{_ident(_ui(te).get('arn') or _ui(te).get('type'))}"] = (p, k, s, te, tp)
            if len(people) == 1:
                p, k, s, trigger, prov = next(iter(people.values()))
                if p is not None:
                    who, link, strength = p, f"time-window:{k}", "inferred" if s == "verified" else s
            reason = ("no-trigger" if not near else "ambiguous" if len(people) > 1 else
                      "service-trigger" if who is None else "")
            if reason:
                findings.append(_finding(e, agent, role, reason, {
                    "no-trigger": f"no invocation of this agent in the {window_s} s before the action",
                    "ambiguous": f"{len(people)} different callers invoked this agent in the {window_s} s before it",
                    "service-trigger": "the agent was invoked by a service, not a person"}[reason]))
        records.append(_receipt(e, agent, role, who, link, strength, trigger, prov, evidence or [], rid))
    return {"records": records, "findings": findings, "counts": counts}


def _record_id(e: dict, used: set) -> str:
    """rcpt-ct-<eventID>; a missing or clashing id falls back to the event's hash, so one event cannot sink the run."""
    eid = e.get("eventID")
    rid = _ident(f"rcpt-ct-{eid}") if isinstance(eid, str) and eid else ""
    if not rid or rid in used:
        rid = "rcpt-ct-sha256-" + hashlib.sha256(json.dumps(e, sort_keys=True, default=str).encode()).hexdigest()[:40]
    n, base = 2, rid
    while rid in used:
        rid, n = f"{base}-{n}", n + 1
    used.add(rid)
    return rid


def _finding(e: dict, agent: dict | None, role: str, reason: str, detail: str) -> dict:
    return {"event_id": _text(e.get("eventID"), 128), "at": _text(e.get("eventTime"), 40),
            "agent": agent["id"] if agent else None, "owner": (agent or {}).get("owner") or None, "role": role,
            "action": _text(f"{str(e.get('eventSource', '')).split('.')[0]}:{e.get('eventName')}", 120),
            "reason": reason, "detail": detail}


def _receipt(e, agent, role, who, link, strength, trigger, prov, evidence, record_id) -> dict:
    svc = str(e.get("eventSource") or "unknown").split(".")[0]
    res = [r.get("ARN") for r in _resources(e) if r.get("ARN")]
    code = e.get("errorCode")
    args_sha, why = _args_hash(e.get("requestParameters"))
    ui = _ui(e)
    data = {"owner": agent.get("owner") or "none", "owner_status": agent.get("owner_status") or "unknown",
            "role": role, "account": str(ui.get("accountId") or ""), "region": _text(e.get("awsRegion"), 40),
            "recipient_account": str(e.get("recipientAccountId") or ""), "link": link, "link_strength": strength,
            "read_only": str(e.get("readOnly")).lower() == "true" if e.get("readOnly") is not None else None,
            "request_id": _text(e.get("requestID"), 128), "error_code": _text(code, 80) if code else None,
            "trigger_event": _text(trigger.get("eventID"), 128) if trigger else None}
    if why:
        data["note"] = why
    if prov:
        data["provisional"] = PROVISIONAL
    data = {k: v for k, v in data.items() if v is not None}
    action = _ident(f"{svc}:{e.get('eventName')}")
    title = f"{agent.get('name') or agent['id']} {action}" + (f" for {who['id']}" if who else ", nobody behind it")
    return kel.make_receipt(
        record_id=record_id, ran_at=_ts_ms(e.get("eventTime")),
        actor={"type": "agent", "id": _ident(agent["id"], 200), "name": _text(agent.get("name") or agent["id"]),
               "platform": "aws"},
        on_behalf_of=who, resource={"kind": _ident(svc, 60), "id": _text(res[0] if res else e.get("eventSource"), 300)},
        action=action, decision="deny" if code in DENIED else "error" if code else "allow",
        outcome="failure" if code else "success", correlation_id=_ident(e.get("eventID") or e.get("requestID"), 128),
        rule_version=_text(f"cloudtrail:{e.get('eventVersion') or 'unknown'}", 80), args_sha256=args_sha,
        severity=None if who else "high", title=_text(title, 300), evidence=evidence, data=data,
        summary=("From CloudTrail. The person is linked by "
                 + ({"identity-center": "IAM Identity Center (onBehalfOf on the event itself)."}.get(link)
                    or (f"time: the only caller of this agent in the window before it ({link.split(':', 1)[1]}, "
                        f"{strength})." if who else "nobody: see the agent-evidence findings."))))


# ------------------------------------------------------------------ signed output
def producer_of(keys: str) -> str:
    """The producer the keys were made for: the verifier trusts them only for that name."""
    with open(os.path.join(keys, kel.PUBLIC_FILE), encoding="utf-8") as fh:
        return json.load(fh)["producer"]


def write(result: dict, out_dir: str, signers: list, org: str, producer: str) -> list[str]:
    """Sign the records in bundles of at most KEL's record limit, chained by `previous`; write the summary."""
    os.makedirs(out_dir, exist_ok=True)
    paths, hashes, prev, recs = [], [], None, result["records"]
    for i in range(0, max(len(recs), 1), kel.MAX_RECORDS):
        st = kel.new_statement(product=producer, version=__version__, org=_text(org, 200),
                               records=recs[i:i + kel.MAX_RECORDS], scope="aws-agent-actions", previous=prev)
        path = os.path.join(out_dir, f"agent-evidence-{i // kel.MAX_RECORDS + 1:03d}.kel.json")
        raw = kel.dumps(kel.sign_bundle(st, signers))
        with open(path, "wb") as fh:
            fh.write(raw)
        prev, paths, hashes = kel.statement_digest(st), paths + [path], hashes + [kel.sha256_hex(raw)]
    summary = {"format": "tallyward-agent-evidence", "format_version": 1, "generator": f"tallyward {__version__}",
               "counts": result["counts"], "records": len(recs), "findings": result["findings"],
               "bundles": [{"file": os.path.basename(p), "sha256": h} for p, h in zip(paths, hashes)]}
    with open(os.path.join(out_dir, "agent-evidence.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    return paths


def run(cloudtrail: list[str], scan_dir: str, out_dir: str, keys: str, *, window_s: int = WINDOW_S) -> dict:
    by_role, by_ref, org = load_agents(scan_dir)
    if not by_role:
        raise AgentEvidenceError("the scan has no AWS agent with an IAM role: run `tallyward connect aws` first")
    events, refs = read_events(cloudtrail)
    result = build(events, by_role, by_ref, window_s=window_s, evidence=refs)
    if not result["records"]:
        raise AgentEvidenceError(f"no agent action found in {len(events)} event(s); counts: {result['counts']}")
    result["bundles"] = write(result, out_dir, kel.load_signers(keys), org, producer_of(keys))
    return result
