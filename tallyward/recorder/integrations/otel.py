# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""OpenTelemetry SpanProcessor: turn finished GenAI `execute_tool` spans into receipts.

    provider.add_span_processor(FlightRecorderSpanProcessor(rec))

Uses the OTel GenAI semantic conventions (status: Development): gen_ai.operation.name =
execute_tool, gen_ai.tool.name, gen_ai.tool.call.id, gen_ai.agent.name / gen_ai.agent.id,
gen_ai.conversation.id, error.type, and the opt-in gen_ai.tool.call.arguments / .result (hashed,
never stored raw). The trace id is the correlation id.

Receipts are `evidence_class: observed`: the span is read after the tool ran, it cannot block a call,
and spans can be sampled out or dropped before they reach this processor. Use the proxy or a hook
where a complete, enforceable record is needed. `opentelemetry-sdk` is optional.
"""
from __future__ import annotations

import datetime as dt
from typing import Any

from ...kel import core as kel
from ..api import _MISSING, Recorder

try:  # pragma: no cover - depends on the environment
    from opentelemetry.sdk.trace import SpanProcessor as _Base
except Exception:  # noqa: BLE001
    _Base = object


def _ns_to_ts(ns: int | None) -> str | None:
    if not ns:
        return None
    return kel.ts_ms(dt.datetime.fromtimestamp(ns / 1e9, dt.timezone.utc))


class FlightRecorderSpanProcessor(_Base):  # type: ignore[misc, valid-type]
    def __init__(self, rec: Recorder, operations: tuple = ("execute_tool",)):
        self.rec = rec
        self.operations = operations
        self.errors = 0

    def on_start(self, span: Any, parent_context: Any = None) -> None:
        return None

    def on_end(self, span: Any) -> None:
        try:
            self._on_end(span)
        except Exception:  # noqa: BLE001 - telemetry must never break the app
            self.errors += 1

    def _on_end(self, span: Any) -> None:
        a = dict(getattr(span, "attributes", None) or {})
        if a.get("gen_ai.operation.name") not in self.operations:
            return
        ctx = span.get_span_context() if hasattr(span, "get_span_context") else getattr(span, "context", None)
        trace_id = f"{ctx.trace_id:032x}" if ctx is not None else None
        span_id = f"{ctx.span_id:016x}" if ctx is not None else None
        parent = getattr(span, "parent", None)
        status = getattr(getattr(span, "status", None), "status_code", None)
        failed = bool(a.get("error.type")) or getattr(status, "name", str(status)) == "ERROR"
        agent = a.get("gen_ai.agent.id") or a.get("gen_ai.agent.name")
        kw: dict = {}
        if "gen_ai.tool.call.arguments" in a:
            kw["args"] = a["gen_ai.tool.call.arguments"]
        if "gen_ai.tool.call.result" in a:
            kw["result"] = a["gen_ai.tool.call.result"]
        if a.get("error.type"):
            kw["error"] = a["error.type"]
        start, end = getattr(span, "start_time", None), getattr(span, "end_time", None)
        self.rec.record(
            tool=str(a.get("gen_ai.tool.name") or getattr(span, "name", "tool")), evidence_class="observed",
            outcome="failure" if failed else "success", phase="result",
            call_id=a.get("gen_ai.tool.call.id"), correlation_id=trace_id or a.get("gen_ai.conversation.id"),
            parent_id=f"{parent.span_id:016x}" if parent is not None else None,
            agent=({"id": str(agent), "name": str(a.get("gen_ai.agent.name") or agent), "platform": "otel"}
                   if agent else _MISSING),
            actor_type="ai_agent" if agent else None, ran_at=_ns_to_ts(end),
            duration_ms=int((end - start) / 1e6) if start and end else None,
            extra={"span_id": span_id, "tool_type": a.get("gen_ai.tool.type"),
                   "conversation_id": a.get("gen_ai.conversation.id")}, **kw)

    def shutdown(self) -> None:
        return None

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        try:
            self.rec.checkpoint()
        except Exception:  # noqa: BLE001
            return False
        return True
