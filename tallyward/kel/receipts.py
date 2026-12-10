# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Import policy decision logs as KEL 0.2 `action_receipt` records.

Gateways and policy engines already log "who asked to do what, and what the
policy said". This module maps those logs, read-only and offline, into KEL
action receipts so they can be signed, chained and shown next to control
checks. Raw inputs, arguments and prompts are never copied into a record:
only their SHA-256 (`args_sha256`) and the names needed to read the receipt.

Formats (mapping tables in RECEIPTS.md next to this file):

- `opa`: Open Policy Agent decision logs (one JSON object per line, or a JSON
  array), as described in the OPA "Decision Logs" documentation: decision_id,
  path, input, result, timestamp, labels, bundles, trace_id.
- `cedar`: a Cedar authorization request with its response
  ({"request": {principal, action, resource, context}, "response": {decision,
  diagnostics: {reason, errors}}}), as the Cedar CLI and SDKs produce it.
- `avp`: Amazon Verified Permissions IsAuthorized request/response pairs
  ({"request": {policyStoreId, principal: {entityType, entityId}, action:
  {actionType, actionId}, resource, context}, "response": {decision, determiningPolicies, errors}}).
- `agentcore`: PROVISIONAL. Policy decisions from an agent gateway that
  evaluates Cedar policies (for example Amazon Bedrock AgentCore Gateway with
  Policy). The field names here are this module's assumption and are NOT
  verified against AWS documentation; check them against real log output
  before relying on this format.

Decision logs say what the policy decided, not what the tool then did, so
`outcome` is `blocked` for deny and `unknown` otherwise, unless the log has an
explicit outcome field.

    python -m tallyward.kel.receipts decisions.jsonl --format opa --keys KEYS --producer acme-gw \\
        --org "Acme" --out receipts.kel.json
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
from typing import Any

from . import core as kel

FORMATS = ("opa", "cedar", "avp", "agentcore")
PROVISIONAL = {"agentcore": "field names assumed, not verified against AWS documentation"}
MAX_INPUT_BYTES = 32 * 1024 * 1024
_BAD = re.compile(r"[^A-Za-z0-9._:/@+-]+")
_CEDAR_UID = re.compile(r'^(?P<type>[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)::"(?P<id>(?:[^"\\]|\\.)*)"$')
_RFC3339 = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})?$", re.I)


class ReceiptImportError(ValueError):
    """The input is not a decision log this importer understands."""


# ------------------------------------------------------------------ helpers
def _ident(v: Any, maxlen: int = 120, fallback: str = "unknown") -> str:
    """Make a value fit KEL's identifier pattern (letters, digits and ._:/@+-)."""
    s = _BAD.sub("-", str(v if v is not None else "")).strip("-._:/@+")[:maxlen]
    return s or fallback


def _text(v: Any, maxlen: int = 200) -> str:
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", str(v if v is not None else ""))[:maxlen]
    return s or "unknown"


def _ts_ms(v: Any) -> str:
    """RFC 3339 (any precision, any offset) or epoch seconds/ms/ns -> KEL ms timestamp."""
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        x = float(v)
        for div in (1, 1e3, 1e6, 1e9):        # seconds, ms, us, ns
            if 0 <= x / div < 1e10:
                try:
                    return kel.ts_ms(dt.datetime.fromtimestamp(x / div, dt.timezone.utc))
                except (OverflowError, OSError, ValueError) as exc:
                    raise ReceiptImportError(f"unreadable timestamp {str(v)[:40]!r}") from exc
    if isinstance(v, str):
        m = _RFC3339.match(v.strip())
        if m:
            date, clock, frac, tz = m.groups()
            try:
                t = dt.datetime.fromisoformat(f"{date}T{clock}").replace(tzinfo=dt.timezone.utc)
            except ValueError as exc:
                raise ReceiptImportError(f"unreadable timestamp {v[:40]!r}") from exc
            if frac:
                t = t.replace(microsecond=int((frac[1:] + "000000")[:6]))
            if tz and tz.upper() != "Z":
                sign = 1 if tz[0] == "+" else -1
                t -= sign * dt.timedelta(hours=int(tz[1:3]), minutes=int(tz[4:6]))
            return kel.ts_ms(t)
    raise ReceiptImportError(f"unreadable timestamp {str(v)[:40]!r}")


def _args_hash(v: Any) -> tuple[str | None, str | None]:
    """SHA-256 of the canonical JSON of the input, or why it could not be hashed canonically."""
    if v is None:
        return None, None
    try:
        return kel.sha256_hex(kel.canonical_json(v)), None
    except kel.KELError as exc:
        return None, f"input not hashed: {str(exc)[:100]} (KEL canonical JSON has no floats)"


def _principal_type(type_name: str) -> str:
    t = type_name.lower()
    if "agent" in t or "bot" in t or "workload" in t:
        return "agent"
    if "user" in t or "person" in t or "human" in t or "employee" in t:
        return "human"
    return "service"


def _get(d: Any, *paths: str) -> Any:
    """First non-empty value among dotted paths."""
    for p in paths:
        cur = d
        for part in p.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        if cur not in (None, "", [], {}):
            return cur
    return None


def _cedar_uid(v: Any) -> tuple[str, str] | None:
    """Cedar entity uid as `Type::"id"`, {"type", "id"}, {"__entity": {...}} or AVP {"entityType", "entityId"}."""
    if isinstance(v, dict):
        v = v.get("__entity", v)
        t = v.get("type", v.get("entityType", v.get("actionType")))
        i = v.get("id", v.get("entityId", v.get("actionId")))
        if isinstance(t, str) and isinstance(i, str):
            return t, i
        return None
    if isinstance(v, str):
        m = _CEDAR_UID.match(v.strip())
        if m:
            return m.group("type"), m.group("id").replace('\\"', '"')
    return None


def _party(uid: tuple[str, str] | None, platform: str | None = None) -> dict:
    if not uid:
        return {"type": "service", "id": "unknown"}
    p = {"type": _principal_type(uid[0]), "id": _text(uid[1]), "name": _text(f'{uid[0]}::"{uid[1]}"')}
    if platform:
        p["platform"] = _text(platform, 60)
    return p


def _resource(uid: tuple[str, str] | None, default_kind: str = "resource") -> dict:
    if not uid:
        return {"kind": default_kind, "id": "unknown"}
    return {"kind": _ident(uid[0], 60, default_kind), "id": _text(uid[1], 300)}


def _decision(v: Any) -> str:
    if isinstance(v, bool):
        return "allow" if v else "deny"
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("allow", "allowed", "permit", "true"):
            return "allow"
        if s in ("deny", "denied", "forbid", "false"):
            return "deny"
        if s in ("escalate", "review", "ask", "require_approval"):
            return "escalate"
    return "error"


def _outcome(decision: str, explicit: Any = None) -> str:
    if isinstance(explicit, str) and explicit.lower() in kel.OUTCOMES:
        return explicit.lower()
    return "blocked" if decision == "deny" else "unknown"


def _corr(*cands: Any, seed: str) -> str:
    for c in cands:
        if isinstance(c, (str, int)) and str(c):
            return _ident(c, 128)
    return "imported-" + hashlib.sha256(seed.encode()).hexdigest()[:24]


# ------------------------------------------------------------------ format mappers
def _from_opa(e: dict, rule_version: str | None) -> dict:
    inp = e.get("input") if isinstance(e.get("input"), dict) else {}
    result = e.get("result")
    if isinstance(result, dict):
        dec_raw = result.get("allow", result.get("allowed", result.get("decision")))
    else:
        dec_raw = result
    if "error" in e:
        dec_raw = None
    decision = _decision(dec_raw)
    agent = _get(inp, "agent.id", "agent", "subject.id", "principal.id", "principal", "subject", "user.id", "user")
    agent_type = "agent" if _get(inp, "agent.id", "agent") is not None else (
        "human" if _get(inp, "user.id", "user") is not None and agent == _get(inp, "user.id", "user") else "service")
    actor = {"type": agent_type, "id": _text(agent or e.get("requested_by") or "unknown"), "platform": "opa"}
    obo_id = _get(inp, "on_behalf_of.id", "on_behalf_of", "user.id", "user") if agent_type == "agent" else None
    on_behalf_of = {"type": "human", "id": _text(obo_id)} if obo_id else None
    res = _get(inp, "resource.id", "resource", "tool.name", "tool", "request.path", "path")
    kind = "mcp_tool" if _get(inp, "tool.name", "tool") is not None else "resource"
    action = _get(inp, "action", "method", "request.method", "operation") or e.get("path") or "decide"
    bundles = e.get("bundles") if isinstance(e.get("bundles"), dict) else {}
    revs = sorted(f"{n}@{(b or {}).get('revision', '?')}" for n, b in bundles.items() if isinstance(b, dict))
    rv = rule_version or (_text("opa:" + ",".join(revs), 80) if revs else "unversioned")
    labels = e.get("labels") if isinstance(e.get("labels"), dict) else {}
    ep = {"type": "service", "id": _text(labels.get("id") or "opa"),
          "name": _text(f"OPA {labels['version']}" if labels.get("version") else "OPA")}
    args, note = _args_hash(inp if inp else None)
    data = {"kind": "imported_decision", "source_format": "opa", "decision_id": _text(e.get("decision_id"), 120),
            "policy_path": _text(e.get("path"), 300)}
    if e.get("erased") or e.get("masked"):
        data["redacted_by_source"] = sorted(str(x)[:120] for x in (e.get("erased") or []) + (e.get("masked") or []))[:40]
    if note:
        data["note"] = note
    return dict(actor=actor, on_behalf_of=on_behalf_of, resource={"kind": kind, "id": _text(res or "unknown", 300)},
                action=_ident(action), decision=decision, outcome=_outcome(decision, inp.get("outcome")),
                correlation_id=_corr(e.get("trace_id"), e.get("decision_id"), e.get("req_id"), seed=json.dumps(e, sort_keys=True, default=str)),
                rule_version=rv, ran_at=_ts_ms(e.get("timestamp")), policy_ref=_text(e.get("path") or "opa", 300),
                enforcement_point=ep, args_sha256=args, data=data)


def _cedar_common(req: dict, resp: dict, fmt: str, rule_version: str | None, platform: str) -> dict:
    principal = _cedar_uid(req.get("principal"))
    action = _cedar_uid(req.get("action"))
    resource = _cedar_uid(req.get("resource"))
    ctx = req.get("context") if isinstance(req.get("context"), dict) else {}
    decision = _decision(resp.get("decision"))
    diag = resp.get("diagnostics") if isinstance(resp.get("diagnostics"), dict) else {}
    reasons = diag.get("reason", diag.get("reasons"))
    if reasons is None:
        reasons = [p.get("policyId") for p in resp.get("determiningPolicies") or [] if isinstance(p, dict)]
    errors = diag.get("errors", resp.get("errors")) or []
    if errors and decision == "deny" and not reasons:
        decision = "error"
    reasons = [str(r)[:100] for r in (reasons or []) if r][:20]
    obo = _get(ctx, "on_behalf_of", "onBehalfOf", "user", "delegated_user")
    obo_uid = _cedar_uid(obo) if obo is not None else None
    on_behalf_of = (_party(obo_uid) if obo_uid else {"type": "human", "id": _text(obo)}) if obo else None
    if on_behalf_of is not None:
        on_behalf_of.pop("platform", None)
    args, note = _args_hash(ctx if ctx else None)
    store = req.get("policyStoreId")
    rv = rule_version or _text(_get(ctx, "policy_version", "policyVersion")
                               or (f"avp:{store}" if store else "unversioned"), 80)
    data = {"kind": "imported_decision", "source_format": fmt, "determining_policies": reasons,
            "errors": [str(x.get("errorDescription", x) if isinstance(x, dict) else x)[:200] for x in errors][:10]}
    if fmt in PROVISIONAL:
        data["provisional_format"] = PROVISIONAL[fmt]
    if note:
        data["note"] = note
    ep_id = _get(req, "gateway.id", "gatewayId", "policyEngineId") or store or fmt
    return dict(actor=_party(principal, platform), on_behalf_of=on_behalf_of,
                resource=_resource(resource, "mcp_tool" if fmt == "agentcore" else "resource"),
                action=_ident(action[1] if action else "unknown"), decision=decision,
                outcome=_outcome(decision, resp.get("outcome")),
                correlation_id=_corr(_get(req, "requestId", "request_id", "traceId", "trace_id"),
                                     _get(ctx, "trace_id", "traceId", "requestId", "request_id"),
                                     seed=json.dumps([req, resp], sort_keys=True, default=str)),
                rule_version=rv, policy_ref=_text(",".join(reasons) or f"{fmt}:no determining policy", 300),
                enforcement_point={"type": "service", "id": _text(ep_id), "name": platform},
                args_sha256=args, data=data)


def _from_pair(e: dict, fmt: str, rule_version: str | None) -> dict:
    req = e.get("request") if isinstance(e.get("request"), dict) else {}
    resp = e.get("response") if isinstance(e.get("response"), dict) else {}
    platform = {"cedar": "cedar", "avp": "aws-verified-permissions", "agentcore": "aws-agentcore"}[fmt]
    out = _cedar_common(req, resp, fmt, rule_version, platform)
    when = e.get("timestamp") or e.get("time") or req.get("timestamp") or resp.get("timestamp")
    if when is None:
        raise ReceiptImportError(f"{fmt} entry has no timestamp")
    out["ran_at"] = _ts_ms(when)
    return out


def detect(entry: dict) -> str:
    if "decision_id" in entry and "result" in entry or ("decision_id" in entry and "path" in entry):
        return "opa"
    req = entry.get("request")
    if isinstance(req, dict):
        if entry.get("source") in ("agentcore", "bedrock-agentcore") or "gatewayId" in req or "gateway" in req:
            return "agentcore"
        if "policyStoreId" in req or isinstance(req.get("principal"), dict) and "entityType" in req["principal"]:
            return "avp"
        if "principal" in req and "action" in req:
            return "cedar"
    raise ReceiptImportError("unrecognised decision log entry (expected OPA, Cedar, AVP or AgentCore shape)")


# ------------------------------------------------------------------ public API
def parse_entries(raw: bytes) -> list[dict]:
    """A JSON array, a single object, or JSON lines."""
    if len(raw) > MAX_INPUT_BYTES:
        raise ReceiptImportError(f"input larger than {MAX_INPUT_BYTES} bytes")
    text = raw.decode("utf-8-sig")
    try:
        doc = json.loads(text)
        items = doc if isinstance(doc, list) else [doc]
    except json.JSONDecodeError:
        items = []
        for n, line in enumerate(text.splitlines(), 1):
            if line.strip():
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise ReceiptImportError(f"line {n}: not JSON ({exc.msg})") from exc
    if not all(isinstance(x, dict) for x in items):
        raise ReceiptImportError("every entry must be a JSON object")
    return items


def import_entries(entries: list[dict], *, fmt: str = "auto", rule_version: str | None = None,
                   source: tuple[str, bytes] | None = None, frameworks: dict | None = None,
                   limit: int = kel.MAX_RECORDS) -> tuple[list[dict], list[str]]:
    """Map entries to action_receipt records. Returns (records, skipped-entry messages).
    `source` = (file name, bytes) is attached to every record as hashed evidence."""
    if fmt != "auto" and fmt not in FORMATS:
        raise ReceiptImportError(f"format must be auto or one of {FORMATS}")
    ev = [kel.evidence_ref(_text(source[0]), source[1], "application/x-ndjson")] if source else []
    recs, skipped, ids = [], [], set()
    for i, e in enumerate(entries):
        if len(recs) >= limit:
            skipped.append(f"entries after #{i} not imported: one bundle holds at most {limit} records")
            break
        try:
            f = detect(e) if fmt == "auto" else fmt
            fields = _from_opa(e, rule_version) if f == "opa" else _from_pair(e, f, rule_version)
        except (ReceiptImportError, ValueError, TypeError, AttributeError) as exc:
            skipped.append(f"entry #{i}: {str(exc)[:160]}")
            continue
        digest = hashlib.sha256(json.dumps(e, sort_keys=True, default=str).encode()).hexdigest()
        rid = f"rcpt-{f}-{digest[:24]}"
        if rid in ids:
            rid = f"{rid}-{i}"
        ids.add(rid)
        title = f"{fields['actor']['id']} {fields['action']} {fields['resource']['id']}: {fields['decision']}"
        rec = kel.make_receipt(record_id=rid, frameworks=frameworks, evidence=ev, title=_text(title, 300),
                               summary=f"Imported from a {f} decision log; the outcome is "
                                       f"{fields['outcome']} because a decision log records the decision only."
                               if fields["outcome"] == "unknown" else f"Imported from a {f} decision log.",
                               **{k: v for k, v in fields.items() if v is not None or k == "on_behalf_of"})
        recs.append(rec)
    return recs, skipped


def import_file(path: str, *, fmt: str = "auto", rule_version: str | None = None,
                frameworks: dict | None = None) -> tuple[list[dict], list[str], bytes]:
    with open(path, "rb") as fh:
        raw = fh.read(MAX_INPUT_BYTES + 1)
    recs, skipped = import_entries(parse_entries(raw), fmt=fmt, rule_version=rule_version,
                                   source=(os.path.basename(path), raw), frameworks=frameworks)
    return recs, skipped, raw


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="kel-receipts", description="Import policy decision logs as KEL 0.2 "
                                 "action receipts (offline, read-only).")
    ap.add_argument("log", help="decision log: JSON lines, a JSON array or one JSON object")
    ap.add_argument("--format", default="auto", choices=("auto",) + FORMATS)
    ap.add_argument("--rule-version", help="policy set version to record (default: from the log, else 'unversioned')")
    ap.add_argument("--org", default="unknown")
    ap.add_argument("--producer", default="kel-receipts")
    ap.add_argument("--keys", help="sign the receipts into a KEL bundle with these keys")
    ap.add_argument("--out", help="bundle path (with --keys) or unsigned statement path (without)")
    a = ap.parse_args(argv)
    try:
        recs, skipped, raw = import_file(a.log, fmt=a.format, rule_version=a.rule_version)
        if not recs:
            raise ReceiptImportError("no entry could be imported")
        st = kel.new_statement(product=a.producer, version=kel.KEL_LIB_VERSION, org=a.org, records=recs)
        problems = kel.validate_statement(st)
        if problems:
            raise ReceiptImportError("; ".join(problems[:3]))
        doc = kel.sign_bundle(st, kel.load_signers(a.keys)) if a.keys else st
        out = a.out or (f"{st['bundle_id']}.kel.json" if a.keys else "receipts.statement.json")
        with open(out, "wb") as fh:
            fh.write(kel.dumps(doc))
        if a.keys:
            ev_dir = os.path.join(os.path.dirname(os.path.abspath(out)), "evidence")
            os.makedirs(ev_dir, exist_ok=True)
            with open(os.path.join(ev_dir, kel.sha256_hex(raw)), "wb") as fh:
                fh.write(raw)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    by = {}
    for r in recs:
        by[r["decision"]] = by.get(r["decision"], 0) + 1
    print(f"{len(recs)} receipt(s) ({', '.join(f'{k} {v}' for k, v in sorted(by.items()))}); wrote {out}"
          + ("" if a.keys else " (unsigned statement: add --keys to sign)"))
    for s in skipped[:20]:
        print(f"skipped {s}", file=sys.stderr)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
