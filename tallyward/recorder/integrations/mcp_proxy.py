# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""MCP stdio proxy: sits between an MCP client and an MCP server and records every `tools/call`.

    tallyward-recorder mcp-proxy --connect tcp:127.0.0.1:7341 --token-file signer.token \\
        --policy policy.json -- npx -y @modelcontextprotocol/server-filesystem /data

The client starts the proxy instead of the server (same command line, prefixed). Messages are
newline-delimited JSON-RPC (MCP stdio transport) and are forwarded byte for byte. For each
`tools/call` request the proxy writes an attempt receipt (decision allow, outcome pending) and, when
the response arrives, a result receipt (success, or failure for a JSON-RPC error or
`result.isError`) linked by `parent_id`. A call the policy denies is never forwarded: the proxy
writes a deny receipt (outcome blocked) and answers the client itself with a tool result whose
`isError` is true. Receipts are `evidence_class: intercepted`.

Fail-open by default: if the recorder fails, the call is forwarded and the error goes to stderr.
With `fail_closed=True` a call that cannot be recorded is refused instead.
"""
from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from typing import Any, BinaryIO

from .. import common as c
from ..api import Recorder

MAX_MESSAGE = 16 * 1024 * 1024


def _key(i: Any) -> str:
    return json.dumps(i, sort_keys=True)


class McpProxy:
    def __init__(self, recorder: Recorder, server_cmd: list[str], *, policy=None, server_name: str | None = None,
                 client_in: BinaryIO | None = None, client_out: BinaryIO | None = None, fail_closed: bool = False,
                 log: BinaryIO | None = None):
        if not server_cmd:
            raise c.RecorderError("give the MCP server command after --")
        self.rec = recorder
        self.cmd = server_cmd
        self.policy = policy
        self.server_name = server_name
        self.cin = client_in or sys.stdin.buffer
        self.cout = client_out or sys.stdout.buffer
        self.fail_closed = fail_closed
        self.log = log or sys.stderr
        self.agent: dict | None = None
        self._out_lock = threading.Lock()
        self._pending: dict[str, tuple[str | None, str, float, str]] = {}
        self._init_ids: set[str] = set()
        self.stats = {"calls": 0, "denied": 0, "results": 0, "record_errors": 0}

    # ---------------------------------------------------------------- helpers
    def _warn(self, msg: str) -> None:
        try:
            print(f"tallyward-recorder mcp-proxy: {msg}", file=self.log, flush=True)
        except (OSError, ValueError):  # pragma: no cover
            pass

    def _to_client(self, data: bytes) -> None:
        with self._out_lock:
            self.cout.write(data if data.endswith(b"\n") else data + b"\n")
            self.cout.flush()

    def _record(self, **kw) -> str | None:
        try:
            if self.agent is not None:
                kw.setdefault("agent", self.agent)
            return self.rec.record(evidence_class="intercepted", resource_kind="mcp_tool", **kw)
        except Exception as exc:  # noqa: BLE001 - recorder failure must be visible but not crash the session
            self.stats["record_errors"] += 1
            self._warn(f"could not record a receipt: {type(exc).__name__}: {str(exc)[:200]}")
            if self.fail_closed:
                raise
            return None

    def _tool_id(self, tool: str) -> str:
        return f"{self.server_name}/{tool}" if self.server_name else tool

    # ---------------------------------------------------------------- client -> server
    def _handle_request(self, msg: dict) -> dict | None:
        """Returns the message to forward, or None if the proxy answered it itself."""
        method = msg.get("method")
        if method == "initialize" and "id" in msg:
            self._init_ids.add(_key(msg["id"]))
            info = (msg.get("params") or {}).get("clientInfo") or {}
            if isinstance(info, dict) and info.get("name"):
                self.agent = {"type": "agent", "id": str(info["name"])[:200], "platform": "mcp-client"}
                if info.get("version"):
                    self.agent["name"] = f"{str(info['name'])[:100]} {str(info['version'])[:40]}"
            return msg
        if method != "tools/call" or "id" not in msg:
            return msg
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        tool = str(params.get("name") or "unknown")
        args = params.get("arguments", {})
        call_id = f"mcp:{_key(msg['id'])[:120]}"
        self.stats["calls"] += 1
        decision, ref, reason = ("allow", None, None)
        rule_version = None
        if self.policy is not None:
            decision, ref, reason = self.policy.decide(tool, self.server_name)
            rule_version = self.policy.version
        try:
            if decision == "deny":
                self.stats["denied"] += 1
                self._record(tool=self._tool_id(tool), args=args, decision="deny", outcome="blocked",
                             phase="decision", call_id=call_id, policy_ref=ref, reason=reason,
                             rule_version=rule_version)
                self._deny_reply(msg["id"], f"Blocked by policy: {reason}")
                return None
            attempt = self._record(tool=self._tool_id(tool), args=args, decision="allow", outcome="pending",
                                   phase="attempt", call_id=call_id, policy_ref=ref, rule_version=rule_version)
        except Exception:  # noqa: BLE001 - fail closed
            self._deny_reply(msg["id"], "Blocked: the flight recorder is unavailable and the proxy fails closed")
            return None
        self._pending[_key(msg["id"])] = (attempt, tool, time.perf_counter(), call_id)
        return msg

    def _deny_reply(self, req_id: Any, text: str) -> None:
        self._to_client(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {
            "content": [{"type": "text", "text": text}], "isError": True}}).encode("utf-8"))

    def _pump_client(self, server_in: BinaryIO) -> None:
        try:
            for line in iter(lambda: self.cin.readline(MAX_MESSAGE), b""):
                fwd = line
                try:
                    msg = json.loads(line)
                except ValueError:
                    msg = None
                if isinstance(msg, dict):
                    out = self._handle_request(msg)
                    if out is None:
                        continue
                elif isinstance(msg, list):
                    keep = [m for m in msg if not isinstance(m, dict) or self._handle_request(m) is not None]
                    if not keep:
                        continue
                    if len(keep) != len(msg):
                        fwd = json.dumps(keep).encode("utf-8") + b"\n"
                server_in.write(fwd)
                server_in.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass
        finally:
            try:
                server_in.close()
            except OSError:  # pragma: no cover
                pass

    # ---------------------------------------------------------------- server -> client
    def _handle_response(self, msg: dict) -> None:
        if "id" not in msg or ("result" not in msg and "error" not in msg):
            return
        k = _key(msg["id"])
        if k in self._init_ids:
            self._init_ids.discard(k)
            info = (msg.get("result") or {}).get("serverInfo") or {}
            if not self.server_name and isinstance(info, dict) and info.get("name"):
                self.server_name = str(info["name"])[:100]
            return
        p = self._pending.pop(k, None)
        if p is None:
            return
        attempt, tool, t0, call_id = p
        self.stats["results"] += 1
        res = msg.get("result")
        failed = "error" in msg or (isinstance(res, dict) and res.get("isError") is True)
        kw: dict = {"tool": self._tool_id(tool), "outcome": "failure" if failed else "success", "phase": "result",
                    "call_id": call_id, "parent_id": attempt, "duration_ms": int((time.perf_counter() - t0) * 1000)}
        if "error" in msg:
            kw["error"] = msg["error"]
            err = msg["error"] if isinstance(msg["error"], dict) else {}
            kw["extra"] = {"jsonrpc_error_code": err.get("code")}
        else:
            kw["result"] = res
        try:
            self._record(**kw)
        except Exception:  # noqa: BLE001 - result already happened; fail-closed cannot undo it
            pass

    def _pump_server(self, server_out: BinaryIO) -> None:
        try:
            for line in iter(lambda: server_out.readline(MAX_MESSAGE), b""):
                try:
                    msg = json.loads(line)
                except ValueError:
                    msg = None
                for m in (msg if isinstance(msg, list) else [msg]):
                    if isinstance(m, dict):
                        self._handle_response(m)
                self._to_client(line)
        except (BrokenPipeError, OSError, ValueError):
            pass

    # ---------------------------------------------------------------- run
    def run(self, seal: bool = True) -> int:
        proc = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        down = threading.Thread(target=self._pump_server, args=(proc.stdout,), name="mcp-proxy-down", daemon=True)
        down.start()
        self._pump_client(proc.stdin)
        try:
            code = proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.terminate()
            code = proc.wait(timeout=10)
        down.join(timeout=10)
        proc.stdout.close()
        for k, (attempt, tool, t0, call_id) in list(self._pending.items()):
            self._pending.pop(k, None)
            try:
                self._record(tool=self._tool_id(tool), outcome="unknown", phase="result", call_id=call_id,
                             parent_id=attempt, reason="the server never answered this call")
            except Exception:  # noqa: BLE001
                pass
        self.rec.close(seal=seal, reason=f"MCP session ended (server exit code {code})")
        return code
