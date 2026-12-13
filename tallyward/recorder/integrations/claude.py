# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Claude Code command hook and Claude Agent SDK hooks (PreToolUse / PostToolUse / PostToolUseFailure).

Claude Code (settings.json), with the signer running separately so the hook never holds keys:

    {"hooks": {
      "PreToolUse":         [{"hooks": [{"type": "command", "command": "tallyward-recorder claude-hook --connect tcp:127.0.0.1:7341 --token-file ~/.tallyward/signer.token --policy policy.json"}]}],
      "PostToolUse":        [{"hooks": [{"type": "command", "command": "tallyward-recorder claude-hook --connect tcp:127.0.0.1:7341 --token-file ~/.tallyward/signer.token"}]}],
      "PostToolUseFailure": [{"hooks": [{"type": "command", "command": "tallyward-recorder claude-hook --connect tcp:127.0.0.1:7341 --token-file ~/.tallyward/signer.token"}]}]}}

Hook input (stdin JSON, per the Claude Code hooks reference and the Agent SDK types): session_id,
transcript_path, cwd, permission_mode, hook_event_name, tool_name, tool_input, tool_use_id;
PostToolUse adds tool_response (and duration_ms); PostToolUseFailure adds error (and is_interrupt);
agent_id / agent_type appear inside subagents. A deny is returned as
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
"permissionDecisionReason": ...}} with exit code 0. An allowed call prints nothing, so Claude Code's
own permission rules still apply (the hook never grants "allow").

Fail-open: if recording fails the hook writes to stderr and exits 0 (the call proceeds). With
--fail-closed a PreToolUse hook that cannot record exits 2, which blocks the call.
"""
from __future__ import annotations

import json
import sys
from typing import Any

from . import shell_checkpoint
from ..api import _MISSING, Recorder

EVENTS = ("PreToolUse", "PostToolUse", "PostToolUseFailure")


def _actor(inp: dict) -> dict:
    if inp.get("agent_id"):
        return {"type": "agent", "id": str(inp["agent_id"])[:200], "name": str(inp.get("agent_type") or "subagent")[:200],
                "platform": "claude-code"}
    return {"type": "agent", "id": "claude-code", "platform": "claude-code"}


def _tool(inp: dict) -> str:
    name = str(inp.get("tool_name") or "unknown")
    srv = inp.get("mcp_server")
    if isinstance(srv, dict) and srv.get("name") and not name.startswith("mcp__"):
        return f"{srv['name']}/{name}"
    return name


def handle(rec: Recorder, inp: dict, policy=None, shell: dict | None = None) -> dict | None:
    """Record one hook event. Returns the JSON to print (a PreToolUse deny or ask) or None.

    shell: when given ({"rules_file": ..., "trusted_file": ...}, either may be None), shell commands also go through
    the shell checkpoint: deny blocks, ask makes Claude Code ask the person first; each finding is in the receipt."""
    ev = inp.get("hook_event_name")
    if ev not in EVENTS:
        return None
    tool = _tool(inp)
    common = {"tool": tool, "call_id": inp.get("tool_use_id"), "correlation_id": inp.get("session_id"),
              "agent": _actor(inp), "actor_type": "ai_agent", "evidence_class": "intercepted",
              "args": inp.get("tool_input", _MISSING)}
    if ev == "PreToolUse":
        decision, ref, why, rv = "allow", None, None, None
        if policy is not None:
            decision, ref, why = policy.decide(tool)
            rv = policy.version
        if decision == "deny":
            rec.record(decision="deny", outcome="blocked", phase="decision", policy_ref=ref, reason=why,
                       rule_version=rv, **common)
            return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                           "permissionDecisionReason": f"Blocked by policy: {why}"}}
        cmd = shell_checkpoint.command_of(inp.get("tool_name"), inp.get("tool_input")) if shell is not None else None
        if cmd is not None:
            chk = shell_checkpoint.inspect(cmd, **shell)
            if chk["verdict"] != "allow":
                said = "; ".join(f["reason"] for f in chk["findings"] if f["verdict"] == chk["verdict"])
                rec.record(decision="deny" if chk["verdict"] == "deny" else "allow",
                           outcome="blocked" if chk["verdict"] == "deny" else "pending", phase="decision",
                           policy_ref="shell-checkpoint#" + ",".join(f["rule"] for f in chk["findings"]),
                           reason=said, extra={"shell_checkpoint": chk}, **common)
                return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": chk["verdict"],
                                               "permissionDecisionReason": f"Shell checkpoint: {said}"}}
        rec.record(decision="allow", outcome="pending", phase="attempt", policy_ref=ref, rule_version=rv,
                   extra={"permission_mode": inp.get("permission_mode")}, **common)
        return None
    if ev == "PostToolUse":
        rec.record(outcome="success", phase="result", result=inp.get("tool_response"),
                   duration_ms=inp.get("duration_ms"), **common)
    else:
        rec.record(outcome="failure", phase="result", error=inp.get("error"), duration_ms=inp.get("duration_ms"),
                   extra={"is_interrupt": bool(inp.get("is_interrupt"))}, **common)
    return None


def main_hook(make_recorder, policy=None, *, fail_closed: bool = False, stdin=None, stdout=None,
              stderr=None, shell: dict | None = None) -> int:
    """Entry point for one hook invocation. `make_recorder()` returns a Recorder."""
    stdin, stdout, stderr = stdin or sys.stdin, stdout or sys.stdout, stderr or sys.stderr
    try:
        inp = json.loads(stdin.read(16 * 1024 * 1024))
        if not isinstance(inp, dict):
            raise ValueError("hook input must be a JSON object")
    except ValueError as exc:
        print(f"tallyward-recorder claude-hook: bad hook input: {exc}", file=stderr)
        return 2 if fail_closed else 0
    try:
        rec = make_recorder()
        try:
            out = handle(rec, inp, policy, shell)
        finally:
            rec.close(seal=False)
    except Exception as exc:  # noqa: BLE001 - never crash the agent's tool loop
        print(f"tallyward-recorder claude-hook: could not record: {type(exc).__name__}: {str(exc)[:200]}",
              file=stderr)
        cmd = shell_checkpoint.command_of(inp.get("tool_name"), inp.get("tool_input")) if shell is not None else None
        if cmd is not None and inp.get("hook_event_name") == "PreToolUse":
            chk = shell_checkpoint.inspect(cmd, **shell)   # a shell deny never depends on the receipt being written
            if chk["verdict"] != "allow":
                said = "; ".join(f["reason"] for f in chk["findings"] if f["verdict"] == chk["verdict"])
                stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": chk["verdict"],
                                                                "permissionDecisionReason": f"Shell checkpoint (not recorded): {said}"}}))
                stdout.flush()
                return 0
        return 2 if fail_closed and inp.get("hook_event_name") == "PreToolUse" else 0
    if out is not None:
        stdout.write(json.dumps(out))
        stdout.flush()
    return 0


def sdk_hooks(rec: Recorder, policy=None, matcher: str | None = None) -> dict:
    """Hooks for `ClaudeAgentOptions(hooks=sdk_hooks(rec))` in the Claude Agent SDK (Python).
    Needs `claude-agent-sdk`; imported lazily so the recorder core has no dependency on it."""
    from claude_agent_sdk import HookMatcher  # optional dependency

    async def _cb(input_data: dict[str, Any], tool_use_id: str | None, context: Any) -> dict:
        inp = dict(input_data)
        if tool_use_id and not inp.get("tool_use_id"):
            inp["tool_use_id"] = tool_use_id
        out = handle(rec, inp, policy)
        return out or {}

    return {ev: [HookMatcher(matcher=matcher, hooks=[_cb])] for ev in EVENTS}
