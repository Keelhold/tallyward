# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""LangChain / LangGraph callback handler: one attempt and one result receipt per tool run.

    handler = FlightRecorderCallbackHandler(rec, policy=Policy.load("policy.json"))
    agent.invoke({...}, config={"callbacks": [handler]})

Receipts are `evidence_class: intercepted` (the callback runs before the tool). With a policy, a
denied tool raises ToolDenied from `on_tool_start`; `raise_error = True` makes LangChain propagate it
so the tool does not run. `langchain-core` is optional: without it the class is a plain object with
the same callback methods (enough for tests and duck-typed callers).
"""
from __future__ import annotations

from typing import Any
from uuid import UUID

from ..api import Recorder, ToolDenied

try:  # pragma: no cover - depends on the environment
    from langchain_core.callbacks import BaseCallbackHandler as _Base
except Exception:  # noqa: BLE001
    _Base = object


class FlightRecorderCallbackHandler(_Base):  # type: ignore[misc, valid-type]
    raise_error = True
    run_inline = True

    def __init__(self, rec: Recorder, policy=None, actor_type: str = "ai_agent"):
        if _Base is not object:  # pragma: no cover
            super().__init__()
        self.rec, self.policy, self.actor_type = rec, policy, actor_type
        self._runs: dict[str, tuple[str | None, str]] = {}

    def on_tool_start(self, serialized: dict[str, Any] | None, input_str: str, *, run_id: UUID,
                      parent_run_id: UUID | None = None, inputs: dict[str, Any] | None = None, **kwargs: Any) -> None:
        name = str((serialized or {}).get("name") or kwargs.get("name") or "tool")
        args = inputs if inputs is not None else input_str
        corr = str(parent_run_id or run_id)
        decision, ref, why, rv = "allow", None, None, None
        if self.policy is not None:
            decision, ref, why = self.policy.decide(name)
            rv = self.policy.version
        common = {"tool": name, "args": args, "call_id": str(run_id), "correlation_id": corr,
                  "evidence_class": "intercepted", "policy_ref": ref, "rule_version": rv,
                  "actor_type": self.actor_type}
        if decision == "deny":
            rid = self.rec.record(decision="deny", outcome="blocked", phase="decision", reason=why, **common)
            raise ToolDenied(name, why or "denied", rid)
        rid = self.rec.record(decision="allow", outcome="pending", phase="attempt", **common)
        self._runs[str(run_id)] = (rid, name)

    def _finish(self, run_id: UUID, **kw: Any) -> None:
        rid, name = self._runs.pop(str(run_id), (None, "tool"))
        self.rec.record(tool=name, phase="result", call_id=str(run_id), parent_id=rid, evidence_class="intercepted",
                        actor_type=self.actor_type, **kw)

    def on_tool_end(self, output: Any, *, run_id: UUID, **kwargs: Any) -> None:
        status = getattr(output, "status", None)
        content = getattr(output, "content", output)
        self._finish(run_id, outcome="failure" if status == "error" else "success", result=content)

    def on_tool_error(self, error: BaseException, *, run_id: UUID, **kwargs: Any) -> None:
        self._finish(run_id, outcome="failure", error=f"{type(error).__name__}: {error}",
                     extra={"error_type": type(error).__name__})
