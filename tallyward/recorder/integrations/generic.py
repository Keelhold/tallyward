# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""AI-free integrations: record any function, command or event from any system.

- `recorded(rec, ...)`: decorator for sync and async functions (attempt + result receipts).
- `run_command(rec, argv)`: run a command and record it (argv hashed, exit code, duration); this is
  what `tallyward-record -- <command>` does. Output is passed through, never stored.
- `ingest_event(rec, event)` / `ingest_lines(rec, stream)`: JSON events from any system (a bot
  platform, an RPA tool, a CI system, an API gateway log) as receipts.
- `IngestServer`: a loopback HTTP receiver (POST /events, bearer token) for webhooks.

None of these needs an AI framework or network access beyond loopback.
"""
from __future__ import annotations

import functools
import hmac
import inspect
import json
import os
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Iterable

from ...kel.receipts import ReceiptImportError, _ts_ms
from .. import common as c
from ..api import _MISSING, Recorder, ToolDenied

MAX_EVENT_BYTES = 256 * 1024


# ------------------------------------------------------------------ decorator
def recorded(rec: Recorder, *, tool: str | None = None, hash_args: bool = True, policy=None,
             **record_kw) -> Callable:
    """Record every call of the decorated function. Positional and keyword arguments are hashed
    (salted) unless hash_args=False; the return value is hashed; an exception is a failure receipt
    and is re-raised. With a policy, a denied call raises ToolDenied without running."""
    def wrap(fn: Callable) -> Callable:
        name = tool or f"{fn.__module__}.{fn.__qualname__}"

        def args_of(a, k):
            return {"args": list(a), "kwargs": k} if hash_args else _MISSING

        def decide():
            if policy is None:
                return "allow", None, None, None
            d, ref, why = policy.decide(name)
            return d, ref, why, policy.version

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def awrapper(*a, **k):
                d, ref, why, rv = decide()
                with rec.tool_call(name, args=args_of(a, k), decision=d, policy_ref=ref, reason=why,
                                   rule_version=rv, **record_kw) as call:
                    out = await fn(*a, **k)
                    call.result(out)
                    return out
            return awrapper

        @functools.wraps(fn)
        def wrapper(*a, **k):
            d, ref, why, rv = decide()
            with rec.tool_call(name, args=args_of(a, k), decision=d, policy_ref=ref, reason=why,
                               rule_version=rv, **record_kw) as call:
                out = fn(*a, **k)
                call.result(out)
                return out
        return wrapper
    return wrap


# ------------------------------------------------------------------ command wrapper
def run_command(rec: Recorder, argv: list[str], *, policy=None, timeout: float | None = None,
                env: dict | None = None, cwd: str | None = None) -> int:
    """Run a command with inherited stdin/stdout/stderr and record it. Returns its exit code
    (126 when the policy denies it, 127 when it cannot be started)."""
    if not argv:
        raise c.RecorderError("give the command to run after --")
    name = os.path.basename(argv[0])
    args = {"argv": list(argv), "cwd": os.path.abspath(cwd or os.getcwd())}
    decision, ref, why, rv = "allow", None, None, None
    if policy is not None:
        decision, ref, why = policy.decide(name)
        rv = policy.version
    if decision == "deny":
        rec.deny(name, reason=why or "denied", args=args, policy_ref=ref, rule_version=rv, resource_kind="command",
                 action="exec", evidence_class="intercepted")
        return 126
    attempt = rec.record(tool=name, args=args, action="exec", resource_kind="command", outcome="pending",
                         phase="attempt", policy_ref=ref, rule_version=rv, evidence_class="intercepted")
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(argv, env=env, cwd=cwd, timeout=timeout, check=False)
        code, err = proc.returncode, None
    except FileNotFoundError as exc:
        code, err = 127, f"FileNotFoundError: {exc}"
    except subprocess.TimeoutExpired:
        code, err = 124, f"timed out after {timeout}s"
    ms = int((time.perf_counter() - t0) * 1000)
    kw: dict = {"error": err} if err else {"result": {"exit_code": code}}
    rec.record(tool=name, action="exec", resource_kind="command", outcome="success" if code == 0 else "failure",
               phase="result", parent_id=attempt, duration_ms=ms, evidence_class="intercepted",
               extra={"exit_code": code}, **kw)
    return code


# ------------------------------------------------------------------ event ingest
_EVENT_FIELDS = {"actor", "actor_type", "on_behalf_of", "tool", "resource_kind", "action", "decision", "outcome",
                 "args", "result", "error", "correlation_id", "parent_id", "call_id", "policy_ref", "reason",
                 "rule_version", "posture", "remediation", "time", "duration_ms", "extra"}


def ingest_event(rec: Recorder, ev: Any) -> str:
    """One JSON event -> one receipt (evidence_class `reported`: the source system says it happened).

    {"actor": "svc-billing" | {"id", "name"?, "platform"?}, "actor_type": "service_account",
     "on_behalf_of": "alice@example.com", "tool": "s3://bucket/key", "resource_kind": "object",
     "action": "s3:PutObject", "decision": "allow", "outcome": "success", "args": {...}, "result": {...},
     "correlation_id": "...", "time": "2026-12-10T12:00:00Z", "posture": {...}, "remediation": {...}}

    `args`, `result` and `error` are hashed with the run salt like every other receipt."""
    if not isinstance(ev, dict):
        raise c.RecorderError("an event must be a JSON object")
    unknown = set(ev) - _EVENT_FIELDS
    if unknown:
        raise c.RecorderError(f"event has unknown field(s) {sorted(unknown)[:5]}")
    if not ev.get("tool") or not ev.get("actor"):
        raise c.RecorderError("an event needs at least actor and tool")
    from ...kel import core as kel
    decision = ev.get("decision", "allow")
    outcome = ev.get("outcome", "unknown")
    if decision not in kel.DECISIONS or outcome not in kel.OUTCOMES:
        raise c.RecorderError(f"decision must be one of {kel.DECISIONS}, outcome one of {kel.OUTCOMES}")
    try:
        ran_at = _ts_ms(ev["time"]) if ev.get("time") is not None else None
    except ReceiptImportError as exc:
        raise c.RecorderError(str(exc)) from exc
    kw = {k: ev[k] for k in ("args", "result", "error") if k in ev}
    for k in ("correlation_id", "parent_id", "call_id", "policy_ref", "reason", "rule_version", "posture",
              "remediation", "extra", "on_behalf_of"):
        if k in ev:
            kw[k] = ev[k]
    if "duration_ms" in ev:
        kw["duration_ms"] = int(ev["duration_ms"])
    return rec.record(tool=str(ev["tool"]), agent=ev["actor"], actor_type=ev.get("actor_type", "unknown"),
                      resource_kind=str(ev.get("resource_kind", "resource")), action=str(ev.get("action", "call")),
                      decision=decision, outcome=outcome, phase="event", evidence_class="reported",
                      ran_at=ran_at, **kw)


def ingest_lines(rec: Recorder, lines: Iterable[bytes | str]) -> tuple[int, list[str]]:
    """JSON lines -> receipts. Returns (count recorded, problems with line numbers)."""
    n, problems = 0, []
    for i, line in enumerate(lines, 1):
        if not str(line).strip():
            continue
        if len(line) > MAX_EVENT_BYTES:
            problems.append(f"line {i}: larger than {MAX_EVENT_BYTES} bytes")
            continue
        try:
            ingest_event(rec, json.loads(line))
            n += 1
        except (ValueError, TypeError) as exc:
            problems.append(f"line {i}: {str(exc)[:160]}")
    return n, problems


class IngestServer:
    """Loopback HTTP receiver: POST /events with `Authorization: Bearer <token>` and a JSON object,
    a JSON array or JSON lines. Replies {"recorded": n, "problems": [...]}."""

    def __init__(self, rec: Recorder, token: str, host: str = "127.0.0.1", port: int = 0):
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise c.RecorderError("the ingest server listens on loopback only; put a reverse proxy in front")
        rec_, tok = rec, token
        lock = threading.Lock()

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # silence default stderr logging
                pass

            def _send(self, code, doc):
                body = json.dumps(doc).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):  # noqa: N802
                if self.path != "/events":
                    return self._send(404, {"error": "POST /events"})
                auth = self.headers.get("Authorization", "")
                if not hmac.compare_digest(auth, f"Bearer {tok}"):
                    return self._send(401, {"error": "bad or missing bearer token"})
                n = int(self.headers.get("Content-Length") or 0)
                if n <= 0 or n > 8 * 1024 * 1024:
                    return self._send(413, {"error": "body must be 1 byte to 8 MiB"})
                raw = self.rfile.read(n)
                try:
                    doc = json.loads(raw)
                    items = [json.dumps(x) for x in (doc if isinstance(doc, list) else [doc])]
                except ValueError:
                    items = raw.decode("utf-8", "replace").splitlines()
                with lock:
                    count, problems = ingest_lines(rec_, items)
                return self._send(200 if not problems else 207, {"recorded": count, "problems": problems[:50]})

        self.httpd = ThreadingHTTPServer((host, port), H)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self._t: threading.Thread | None = None

    def start(self) -> "IngestServer":
        self._t = threading.Thread(target=self.httpd.serve_forever, name="flight-recorder-ingest", daemon=True)
        self._t.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


__all__ = ["recorded", "run_command", "ingest_event", "ingest_lines", "IngestServer", "ToolDenied"]
