# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""The Recorder API: turn any non-human actor's action or decision into a signed KEL `action_receipt`.

Actors are AI agents, bots, RPA bots, service accounts, API keys, scripts, CI and scheduled jobs:
anything that acts with delegated authority (`actor_type`, see common.ACTOR_KINDS).

    from tallyward.recorder import Recorder
    rec = Recorder.in_process("runs/run-1", keys="keys", producer="acme-ops", actor="nightly-billing",
                              actor_type="service_account")
    with rec.tool_call("search_tickets", args={"q": "refund"}) as call:
        call.result(do_search("refund"))
    rec.close()                     # run-end receipt + final hybrid-signed checkpoint

Every receipt carries the seven audit items of draft-ietf-wimse-aims section 11 (agent, delegated
subject, resource/tool, action + decision, time + correlation id, posture, remediation). Arguments,
results and errors are stored only as HMAC-SHA256 digests under a per-run salt; raw content is
written only with `include_content=True`.

A sink is where receipts go: `LocalSink` (a RecorderCore in this process, keys in memory: for
development) or `RemoteSink` (a separate `tallyward-recorder serve` process that holds the keys).
"""
from __future__ import annotations

import secrets
import threading
import time
from typing import Any

from ..kel import core as kel
from ..kel.receipts import _ident as _kel_ident
from . import common as c

_MISSING = object()


class ToolDenied(PermissionError):
    """A policy denied the call; a signed deny receipt was written."""

    def __init__(self, tool: str, reason: str, record_id: str | None):
        super().__init__(f"tool {tool!r} denied by policy: {reason}")
        self.tool, self.reason, self.record_id = tool, reason, record_id


# ------------------------------------------------------------------ sinks
class LocalSink:
    """Keys and store in this process (development, tests, single-process agents)."""

    def __init__(self, core):
        self.core = core

    def hello(self) -> dict:
        return dict(self.core.info(), salt=self.core.salt.hex())

    def append(self, record: dict) -> dict:
        return self.core.append(record)

    def checkpoint(self) -> None:
        self.core.checkpoint()

    def close(self, seal: bool = True, reason: str = "run finished") -> None:
        self.core.close(seal=seal, reason=reason)


def _party(v: Any, default_type: str) -> dict | None:
    if v is None:
        return None
    if isinstance(v, str):
        return {"type": default_type, "id": v[:200] or "unknown"}
    if isinstance(v, dict):
        out = {"type": v.get("type", default_type), "id": str(v.get("id") or "unknown")[:200]}
        for k in ("name", "platform"):
            if v.get(k):
                out[k] = str(v[k])[:200]
        return out
    raise c.RecorderError("a party is a string id or {type, id, name?, platform?}")


def _actor(v: Any, actor_type: str | None) -> tuple[dict, str]:
    """(KEL actor, fine-grained actor type). A dict may carry its own `actor_type`."""
    if isinstance(v, dict) and v.get("actor_type"):
        actor_type = v["actor_type"]
        v = {k: x for k, x in v.items() if k != "actor_type"}
    at = actor_type or "unknown"
    if at not in c.ACTOR_KINDS:
        raise c.RecorderError(f"actor_type must be one of {sorted(c.ACTOR_KINDS)}")
    party = _party(v if v is not None else "unknown", c.ACTOR_KINDS[at])
    if isinstance(v, dict) and v.get("type") not in kel.ACTOR_TYPES_V02:
        party["type"] = c.ACTOR_KINDS[at]
    return party, at


def _ident(v: Any, fallback: str = "unknown") -> str:
    return _kel_ident(v, 120, fallback)


def _corr(v: Any, fallback: str) -> str:
    return _kel_ident(v, 128, fallback) if v not in (None, "") else fallback


# ------------------------------------------------------------------ recorder
class Recorder:
    """Builds receipts and hands them to a sink. Thread-safe (the sink serialises appends).

    actor:           AIMS item 1, the authenticated identity that acts (string or {id, name?, platform?})
    actor_type:      ai_agent, bot, rpa_bot, service_account, workload, api_key, ci_job, scheduled_job,
                     integration, script, tool, human_delegated or unknown (common.ACTOR_KINDS)
    on_behalf_of:    AIMS item 2, the delegated subject (None = autonomous run)
    evidence_class:  "intercepted" (proxy/hook saw the call before it ran), "observed" (after the fact,
                     e.g. from telemetry) or "reported" (the agent's own code called the API)
    rule_version:    version of the policy that decides (AIMS item 4)
    posture:         AIMS item 6, e.g. {"risk": "low", "attestation": "..."}; None = not known
    include_content: also store raw arguments/results (bounded to 16 KiB each). Off by default.
    """

    def __init__(self, sink, *, actor: Any = None, actor_type: str | None = None, agent: Any = None,
                 on_behalf_of: Any = None,
                 enforcement_point: Any = None, evidence_class: str = "reported",
                 rule_version: str = "unversioned", correlation_id: str | None = None, posture: Any = None,
                 include_content: bool = False, frameworks: dict | None = None):
        if evidence_class not in c.EVIDENCE_CLASSES:
            raise c.RecorderError(f"evidence_class must be one of {c.EVIDENCE_CLASSES}")
        self.sink = sink
        try:
            info = sink.hello()
        except Exception:
            closer = getattr(sink, "_closer", None)
            if closer:
                closer()
            raise
        self.run_id = info["run_id"]
        self._salt = bytes.fromhex(info["salt"])
        if agent is not None and actor is None:      # `agent=` is shorthand for an AI agent actor
            actor, actor_type = agent, actor_type or "ai_agent"
        self.agent, self.actor_type = _actor(actor, actor_type)
        self.on_behalf_of = _party(on_behalf_of, "human")
        self.enforcement_point = _party(enforcement_point, "service") if enforcement_point else None
        self.evidence_class = evidence_class
        self.rule_version = str(rule_version)[:80] or "unversioned"
        self.correlation_id = _corr(correlation_id, self.run_id)
        self.posture = c.jsonable(posture) if posture is not None else None
        self.include_content = include_content
        # framework ids are the producer's judgment; only AI agents get the OWASP agentic ids by default
        self.frameworks = frameworks if frameworks is not None else (
            {"owasp_asi": ["ASI02", "ASI10"]} if self.actor_type == "ai_agent" else {})
        self._closed = False
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- constructors
    @classmethod
    def in_process(cls, store: str, *, keys: str | None = None, signers: list | None = None,
                   producer: str = "tallyward-recorder", passphrase: str | None = None,
                   checkpoint_every: int = 256, checkpoint_seconds: float | None = 5.0, fsync: str = "checkpoint",
                   timestamper="default", **kw) -> "Recorder":
        """Dev mode: the keys are loaded into this process. Checkpoints are time-stamped by a public
        RFC 3161 authority (tsa.default_timestamper) unless timestamper=None (offline, unanchored)."""
        from .store import RecorderCore
        if timestamper == "default":
            from .tsa import default_timestamper
            timestamper = default_timestamper()
        if signers is None:
            if keys is None:
                raise c.RecorderError("pass keys= (a KEL key folder) or signers=")
            signers = kel.load_signers(keys, passphrase)
        core = RecorderCore(store, signers, producer, checkpoint_every=checkpoint_every,
                            checkpoint_seconds=checkpoint_seconds, fsync=fsync, timestamper=timestamper)
        return cls(LocalSink(core), **kw)

    @classmethod
    def connect(cls, address: str, *, token: str | None = None, token_file: str | None = None, **kw) -> "Recorder":
        """Isolated mode: talk to `tallyward-recorder serve --listen ADDRESS`; this process never sees the keys."""
        from .signer import RemoteSink
        return cls(RemoteSink.connect(address, token=token, token_file=token_file), **kw)

    @classmethod
    def spawn(cls, serve_args: list[str], **kw) -> "Recorder":
        """Isolated mode over stdio: start `tallyward-recorder serve --stdio ...` as a child process."""
        from .signer import RemoteSink
        return cls(RemoteSink.spawn(serve_args), **kw)

    # ---------------------------------------------------------------- recording
    def digest(self, value: Any) -> str:
        return c.salted_digest(self._salt, value)

    def record(self, *, tool: str, args: Any = _MISSING, result: Any = _MISSING, error: Any = _MISSING,
               action: str = "tools/call", decision: str = "allow", outcome: str = "success",
               resource_kind: str = "tool", phase: str = "decision", call_id: str | None = None,
               correlation_id: str | None = None, parent_id: str | None = None, policy_ref: str | None = None,
               reason: str | None = None, rule_version: str | None = None, posture: Any = _MISSING,
               remediation: Any = None, evidence_class: str | None = None, agent: Any = _MISSING,
               actor_type: str | None = None, on_behalf_of: Any = _MISSING, ran_at: str | None = None, duration_ms: int | None = None,
               extra: dict | None = None, summary: str = "") -> str:
        """Write one receipt and return its record id."""
        ec = evidence_class or self.evidence_class
        if ec not in c.EVIDENCE_CLASSES:
            raise c.RecorderError(f"evidence_class must be one of {c.EVIDENCE_CLASSES}")
        if agent is _MISSING:
            actor, at = self.agent, actor_type or self.actor_type
            if actor_type:
                actor, at = _actor(dict(actor, type=c.ACTOR_KINDS.get(actor_type, actor["type"])), actor_type)
        else:
            actor, at = _actor(agent, actor_type or (agent.get("actor_type") if isinstance(agent, dict) else None)
                               or self.actor_type)
        data: dict = {"kind": c.RECEIPT_KIND, "evidence_class": ec, "actor_type": at, "phase": phase,
                      "posture": self.posture if posture is _MISSING else (c.jsonable(posture) if posture is not None
                                                                           else None),
                      "remediation": c.jsonable(remediation) if remediation is not None else None}
        if call_id:
            data["call_id"] = str(call_id)[:200]
        if reason:
            data["reason"] = str(reason)[:500]
        if duration_ms is not None:
            data["duration_ms"] = int(duration_ms)
        content: dict = {}
        for name, v in (("args", args), ("result", result), ("error", error)):
            if v is _MISSING:
                continue
            data[f"{name}_digest"] = self.digest(v)
            if self.include_content:
                text, cut = c.content_text(v)
                content[name] = text
                if cut:
                    content[f"{name}_truncated"] = True
        if any(k.endswith("_digest") for k in data):
            data["digest_alg"] = c.DIGEST_ALG
        if content:
            data["content"] = content
        if extra:
            data["extra"] = c.jsonable(extra)
        rec = kel.make_receipt(
            actor=actor,
            on_behalf_of=self.on_behalf_of if on_behalf_of is _MISSING else _party(on_behalf_of, "human"),
            resource={"kind": _ident(resource_kind, "tool"), "id": str(tool)[:300] or "unknown"},
            action=_ident(action, "tools/call"), decision=decision, outcome=outcome,
            correlation_id=_corr(correlation_id, self.correlation_id),
            rule_version=(rule_version or self.rule_version)[:80], ran_at=ran_at or kel.ts_ms(),
            record_id="pending", policy_ref=str(policy_ref)[:300] if policy_ref else None,
            enforcement_point=self.enforcement_point, parent_id=_corr(parent_id, "") or None,
            frameworks=self.frameworks, summary=summary[:2000], data=data)
        if self._closed:
            raise c.RecorderError("recorder is closed")
        return self.sink.append(rec)["record_id"]

    def deny(self, tool: str, *, reason: str, args: Any = _MISSING, policy_ref: str | None = None, **kw) -> str:
        """A blocked call: decision deny, outcome blocked."""
        return self.record(tool=tool, args=args, decision="deny", outcome="blocked", phase="decision",
                           reason=reason, policy_ref=policy_ref, **kw)

    def remediation(self, event: str, cause: str, *, target: str = "actor", **kw) -> str:
        """AIMS item 7: a remediation or revocation event and its cause (e.g. a key or token revoked)."""
        return self.record(tool=target, action=_ident(f"remediation.{event}"), phase="event", resource_kind="identity",
                           remediation={"event": event, "cause": cause}, **kw)

    def tool_call(self, tool: str, *, args: Any = _MISSING, decision: str = "allow", **kw) -> "ToolCall":
        """Context manager: an attempt receipt now, a result (or failure) receipt when the block ends."""
        return ToolCall(self, tool, args, decision, kw)

    def checkpoint(self) -> None:
        self.sink.checkpoint()

    def close(self, seal: bool = True, reason: str = "run finished") -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self.sink.close(seal=seal, reason=reason)

    def __enter__(self) -> "Recorder":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close(seal=True, reason="run finished" if exc[0] is None else f"run ended with {exc[0].__name__}")


class ToolCall:
    def __init__(self, rec: Recorder, tool: str, args: Any, decision: str, kw: dict):
        self.rec, self.tool, self.args, self.decision, self.kw = rec, tool, args, decision, kw
        self.call_id = kw.pop("call_id", None) or f"call-{secrets.token_hex(8)}"
        self._result: Any = _MISSING
        self.attempt_id: str | None = None
        self.result_id: str | None = None

    def __enter__(self) -> "ToolCall":
        self._t0 = time.perf_counter()
        if self.decision == "deny":
            self.attempt_id = self.rec.deny(self.tool, args=self.args, call_id=self.call_id,
                                            reason=self.kw.pop("reason", "denied"), **self.kw)
            raise ToolDenied(self.tool, "denied", self.attempt_id)
        self.attempt_id = self.rec.record(tool=self.tool, args=self.args, decision=self.decision, outcome="pending",
                                          phase="attempt", call_id=self.call_id, **self.kw)
        return self

    def result(self, value: Any) -> None:
        self._result = value

    def __exit__(self, et, ev, tb) -> None:
        ms = int((time.perf_counter() - self._t0) * 1000)
        kw = {k: v for k, v in self.kw.items() if k not in ("reason", "policy_ref")}
        if et is None:
            self.result_id = self.rec.record(tool=self.tool, result=self._result, outcome="success", phase="result",
                                             call_id=self.call_id, parent_id=self.attempt_id, duration_ms=ms, **kw)
        else:
            self.result_id = self.rec.record(tool=self.tool, error=f"{et.__name__}: {ev}", outcome="failure",
                                             phase="result", call_id=self.call_id, parent_id=self.attempt_id,
                                             duration_ms=ms, extra={"error_type": et.__name__}, **kw)
