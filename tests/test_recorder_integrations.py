# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Flight recorder front-ends, all offline: MCP stdio proxy with policy, generic decorator / command
wrapper / event ingest / HTTP receiver, Claude Code hook and Agent SDK hooks, LangChain callback and
OpenTelemetry span processor (frameworks mocked when not installed)."""
import asyncio
import io
import json
import os
import sys
import types
import unittest
import urllib.error
import urllib.request
import uuid

from tallyward.kel import core as kel
from tallyward.recorder import Recorder, RecorderError, ToolDenied
from tallyward.recorder.bundle import verify_store_dir
from tallyward.recorder.integrations import claude, generic
from tallyward.recorder.integrations.langchain import FlightRecorderCallbackHandler
from tallyward.recorder.integrations.mcp_proxy import McpProxy
from tallyward.recorder.integrations.otel import FlightRecorderSpanProcessor
from tallyward.recorder.policy import Policy

from recorder_fakes import FakeSpan, TempDir, fake_mcp_server_cmd, keys, trust


def _read(path, mode="rb", **kw):
    with open(path, mode, **kw) as fh:
        return fh.read()


def _write(path, data, mode="wb"):
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as fh:
        fh.write(data)

P = "acme-ops"
POLICY = {"format": "tallyward-recorder-policy", "version": 1, "default": "allow",
          "rules": [{"id": "no-delete", "tool": "delete_*", "decision": "deny", "reason": "deletes need a human"},
                    {"id": "fs-only", "tool": "*", "server": "other-*", "decision": "deny"}]}


def _rec(path, **kw):
    kw.setdefault("actor", "agent-1")
    kw.setdefault("actor_type", "ai_agent")
    return Recorder.in_process(path, signers=kel.load_signers(keys(P)), producer=P, checkpoint_seconds=None,
                                timestamper=kw.pop("timestamper", None), **kw)


def _records(path):
    rep, items = verify_store_dir(path, trust(P))
    assert rep["ok"], rep["problems"]
    return [it["record"] for it in items[1:-1] if it["record"]["action"] != "recorder.run_end"]


class PolicyTest(unittest.TestCase):
    def test_policy_decisions_and_validation(self):
        p = Policy(POLICY)
        self.assertEqual(p.decide("delete_file")[0], "deny")
        self.assertEqual(p.decide("read_file", "filesystem")[0], "allow")
        self.assertEqual(p.decide("read_file", "other-x")[1], f"{p.version}#fs-only")
        self.assertTrue(p.version.startswith("policy@sha256:"))
        for bad in ({}, dict(POLICY, extra=1), dict(POLICY, default="maybe"), dict(POLICY, rules={}),
                    dict(POLICY, rules=[{"decision": "x"}]), dict(POLICY, rules=[{"decision": "allow", "id": "!"}]),
                    dict(POLICY, rules=[{"decision": "allow", "tool": 3}]), dict(POLICY, rules=[{"bogus": 1}])):
            with self.assertRaises(RecorderError):
                Policy(bad)
        with TempDir() as d:
            f = os.path.join(d, "p.json")
            _write(f, "{bad", "w")
            with self.assertRaises(RecorderError):
                Policy.load(f)
            _write(f, json.dumps(POLICY), "w")
            self.assertEqual(Policy.load(f).version, p.version)


class McpProxyTest(unittest.TestCase):
    def test_proxy_records_calls_and_blocks_denied(self):
        with TempDir() as d:
            msgs = [{"jsonrpc": "2.0", "id": 0, "method": "initialize",
                     "params": {"clientInfo": {"name": "desktop-client", "version": "1.2"}}},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file",
                                                                                   "arguments": {"path": "/a"}}},
                    {"jsonrpc": "2.0", "id": "x2", "method": "tools/call", "params": {"name": "delete_file",
                                                                                      "arguments": {"path": "/a"}}},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fails"}},
                    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "explode"}},
                    [{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "delete_all"}},
                     {"jsonrpc": "2.0", "id": 6, "method": "tools/list"}]]
            cin = io.BytesIO(b"".join(json.dumps(m).encode() + b"\n" for m in msgs) + b"not json\n")
            cout, log = io.BytesIO(), io.StringIO()
            # the test client does not wait for the initialize reply, so name the server explicitly
            proxy = McpProxy(_rec(os.path.join(d, "r")), fake_mcp_server_cmd(d), policy=Policy(POLICY),
                             server_name="fake-fs",
                             client_in=cin, client_out=cout, log=log)
            self.assertEqual(proxy.run(), 0)
            out = [json.loads(x) for x in cout.getvalue().splitlines() if x.startswith((b"{", b"["))]
            by_id = {m.get("id"): m for m in out if isinstance(m, dict)}
            self.assertTrue(by_id["x2"]["result"]["isError"])
            self.assertIn("deletes need a human", by_id["x2"]["result"]["content"][0]["text"])
            self.assertEqual(by_id[1]["result"]["content"][0]["text"], "ok read_file")
            self.assertEqual(proxy.stats["denied"], 2)
            recs = _records(os.path.join(d, "r"))
            self.assertTrue(all(r["data"]["evidence_class"] == "intercepted" for r in recs))
            self.assertEqual(recs[0]["actor"]["id"], "desktop-client")
            self.assertEqual(recs[0]["resource"], {"kind": "mcp_tool", "id": "fake-fs/read_file"})
            deny = [r for r in recs if r["decision"] == "deny"]
            self.assertEqual({r["outcome"] for r in deny}, {"blocked"})
            self.assertTrue(all(r["rule_version"].startswith("policy@sha256:") for r in deny))
            outcomes = {(r["resource"]["id"], r["data"]["phase"]): r["outcome"] for r in recs}
            self.assertEqual(outcomes[("fake-fs/read_file", "result")], "success")
            self.assertEqual(outcomes[("fake-fs/fails", "result")], "failure")
            self.assertEqual(outcomes[("fake-fs/explode", "result")], "failure")
            self.assertNotIn("/a", _read(os.path.join(d, "r", "entries.jsonl"), "r", encoding="utf-8"))

    def test_fail_closed_and_open(self):
        class Broken:
            def record(self, **kw):
                raise RecorderError("signer down")

            def close(self, **kw):
                pass
        with TempDir() as d:
            call = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "x"}}).encode()
            for closed in (True, False):
                cout = io.BytesIO()
                p = McpProxy(Broken(), fake_mcp_server_cmd(d), client_in=io.BytesIO(call + b"\n"), client_out=cout,
                             fail_closed=closed, log=io.StringIO())
                p.run()
                text = json.loads(cout.getvalue().splitlines()[0])["result"]["content"][0]["text"]
                self.assertEqual("fails closed" in text, closed)
        with self.assertRaises(RecorderError):
            McpProxy(Broken(), [])


class GenericTest(unittest.TestCase):
    def test_decorator_sync_async_and_policy(self):
        with TempDir() as d:
            rec = _rec(os.path.join(d, "r"), actor="svc-payroll", actor_type="service_account")

            @generic.recorded(rec, tool="payroll.run")
            def run(month, dry=False):
                return {"paid": 3}

            @generic.recorded(rec)
            async def fetch(x):
                return x * 2

            @generic.recorded(rec, tool="delete_users", policy=Policy(POLICY))
            def delete_users():
                raise AssertionError("must not run")
            self.assertEqual(run("2026-12", dry=True), {"paid": 3})
            self.assertEqual(asyncio.run(fetch(2)), 4)
            with self.assertRaises(ToolDenied):
                delete_users()
            rec.close()
            recs = _records(os.path.join(d, "r"))
            self.assertEqual(recs[0]["data"]["actor_type"], "service_account")
            self.assertEqual(recs[0]["actor"]["type"], "service")
            self.assertTrue(recs[2]["resource"]["id"].endswith("fetch"))
            self.assertEqual(recs[-1]["decision"], "deny")

    def test_command_wrapper(self):
        with TempDir() as d:
            rec = _rec(os.path.join(d, "r"), actor="nightly-backup", actor_type="script")
            self.assertEqual(generic.run_command(rec, [sys.executable, "-c", "raise SystemExit(3)"]), 3)
            self.assertEqual(generic.run_command(rec, ["definitely-not-a-command-xyz"]), 127)
            pol = Policy(dict(POLICY, rules=[{"tool": "rm*", "decision": "deny"}]))
            self.assertEqual(generic.run_command(rec, ["rm", "-rf", "/"], policy=pol), 126)
            self.assertEqual(generic.run_command(rec, [sys.executable, "-c", "import time; time.sleep(5)"],
                                                 timeout=0.2), 124)
            with self.assertRaises(RecorderError):
                generic.run_command(rec, [])
            rec.close()
            recs = _records(os.path.join(d, "r"))
            self.assertEqual(recs[1]["data"]["extra"]["exit_code"], 3)
            self.assertEqual(recs[1]["outcome"], "failure")
            self.assertEqual(recs[4]["outcome"], "blocked")

    def test_ingest_lines_and_http(self):
        with TempDir() as d:
            rec = _rec(os.path.join(d, "r"), actor="ingest", actor_type="integration")
            events = [{"actor": "rpa-invoice-bot", "actor_type": "rpa_bot", "tool": "sap:FB60", "action": "post",
                       "outcome": "success", "args": {"amount": "12.50"}, "time": "2026-12-10T09:00:00+01:00",
                       "on_behalf_of": "ap-team", "duration_ms": 40},
                      {"actor": {"id": "key-123"}, "actor_type": "api_key", "tool": "GET /v1/users",
                       "decision": "deny", "outcome": "blocked", "reason": "scope"},
                      {"actor": "x"}, {"actor": "x", "tool": "t", "bogus": 1}, {"actor": "x", "tool": "t",
                                                                                "time": "yesterday"},
                      {"actor": "x", "tool": "t", "decision": "perhaps"}, [1]]
            n, problems = generic.ingest_lines(rec, [json.dumps(e) for e in events] + ["", "{"])
            self.assertEqual(n, 2)
            self.assertEqual(len(problems), 6)
            srv = generic.IngestServer(rec, "tok").start()
            url = f"http://127.0.0.1:{srv.port}/events"

            def post(body, token="tok", path=url):
                req = urllib.request.Request(path, data=body, method="POST",
                                             headers={"Authorization": f"Bearer {token}"})
                try:
                    with urllib.request.urlopen(req, timeout=10) as r:
                        return r.status, json.loads(r.read())
                except urllib.error.HTTPError as e:
                    return e.code, None
            self.assertEqual(post(json.dumps([{"actor": "gh-actions", "actor_type": "ci_job", "tool": "deploy"}])
                                  .encode())[1]["recorded"], 1)
            self.assertEqual(post(b'{"actor":"a","tool":"b"}\n{"actor":"a"}')[0], 207)
            self.assertEqual(post(b"{}", token="bad")[0], 401)
            self.assertEqual(post(b"{}", path=url.replace("/events", "/x"))[0], 404)
            srv.stop()
            with self.assertRaises(RecorderError):
                generic.IngestServer(rec, "t", host="0.0.0.0")
            rec.close()
            recs = _records(os.path.join(d, "r"))
            self.assertEqual(recs[0]["ran_at"], "2026-12-10T08:00:00.000Z")
            self.assertEqual(recs[0]["data"]["actor_type"], "rpa_bot")
            self.assertEqual(recs[1]["actor"]["type"], "service")
            self.assertEqual(recs[2]["data"]["actor_type"], "ci_job")


class ClaudeTest(unittest.TestCase):
    BASE = {"session_id": "s-1", "transcript_path": "/t", "cwd": "/w", "permission_mode": "default",
            "tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_use_id": "toolu_1"}

    def test_command_hook_events(self):
        with TempDir() as d:
            path = os.path.join(d, "r")
            mk = lambda: _rec(path)  # noqa: E731 - a new recorder per hook process, as in Claude Code
            pol = Policy(dict(POLICY, rules=[{"id": "no-rm", "tool": "*Bash", "decision": "deny", "reason": "no"}]))
            out = io.StringIO()
            for ev, extra, policy in (("PreToolUse", {}, None), ("PostToolUse", {"tool_response": {"stdout": "a"},
                                                                                   "duration_ms": 5}, None),
                                      ("PostToolUseFailure", {"error": "Exit code 1", "is_interrupt": False}, None),
                                      ("PreToolUse", {"agent_id": "sub-1", "agent_type": "Explore",
                                                      "mcp_server": {"name": "gh"}}, pol),
                                      ("Stop", {}, None)):
                inp = dict(self.BASE, hook_event_name=ev, **extra)
                rc = claude.main_hook(mk, policy, stdin=io.StringIO(json.dumps(inp)), stdout=out, stderr=io.StringIO())
                self.assertEqual(rc, 0)
            deny = json.loads(out.getvalue())
            self.assertEqual(deny["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertEqual(deny["hookSpecificOutput"]["hookEventName"], "PreToolUse")
            self.assertEqual(claude.main_hook(mk, stdin=io.StringIO("[]"), stderr=io.StringIO()), 0)
            self.assertEqual(claude.main_hook(mk, fail_closed=True, stdin=io.StringIO("x"), stderr=io.StringIO()), 2)

            def broken():
                raise RecorderError("no signer")
            pre = json.dumps(dict(self.BASE, hook_event_name="PreToolUse"))
            self.assertEqual(claude.main_hook(broken, stdin=io.StringIO(pre), stderr=io.StringIO()), 0)
            self.assertEqual(claude.main_hook(broken, fail_closed=True, stdin=io.StringIO(pre), stderr=io.StringIO()), 2)
            core = mk()
            core.close()
            rep, items = verify_store_dir(path, trust(P))
            self.assertTrue(rep["ok"], rep["problems"])
            recs = [it["record"] for it in items if it["record"]["action"] == "tools/call"]
            self.assertEqual([r["outcome"] for r in recs], ["pending", "success", "failure", "blocked"])
            self.assertEqual(recs[0]["correlation_id"], "s-1")
            self.assertEqual(recs[3]["actor"]["id"], "sub-1")
            self.assertEqual(recs[3]["resource"]["id"], "gh/Bash")

    def test_agent_sdk_hooks(self):
        try:
            import claude_agent_sdk  # noqa: F401
            fake = None
        except ImportError:
            fake = types.ModuleType("claude_agent_sdk")

            class HookMatcher:
                def __init__(self, matcher=None, hooks=None, timeout=None):
                    self.matcher, self.hooks = matcher, hooks or []
            fake.HookMatcher = HookMatcher
            sys.modules["claude_agent_sdk"] = fake
        try:
            with TempDir() as d:
                rec = _rec(os.path.join(d, "r"))
                hooks = claude.sdk_hooks(rec, policy=Policy(dict(POLICY, rules=[{"tool": "Write", "decision": "deny"}])))
                self.assertEqual(set(hooks), set(claude.EVENTS))
                cb = hooks["PreToolUse"][0].hooks[0]
                inp = {k: v for k, v in self.BASE.items() if k != "tool_use_id"}
                out = asyncio.run(cb(dict(inp, hook_event_name="PreToolUse", tool_name="Write"), "toolu_9", {}))
                self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
                self.assertEqual(asyncio.run(cb(dict(self.BASE, hook_event_name="PreToolUse", tool_use_id=""), "t2",
                                                {})), {})
                rec.close()
                self.assertEqual(_records(os.path.join(d, "r"))[0]["data"]["call_id"], "toolu_9")
        finally:
            if fake is not None:
                del sys.modules["claude_agent_sdk"]


class LangChainOtelTest(unittest.TestCase):
    def test_langchain_callback(self):
        with TempDir() as d:
            rec = _rec(os.path.join(d, "r"))
            h = FlightRecorderCallbackHandler(rec, policy=Policy(POLICY))
            r1, r2, r3 = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
            h.on_tool_start({"name": "search"}, "refund", run_id=r1, inputs={"q": "refund"})
            h.on_tool_end(types.SimpleNamespace(content="3 hits", status="success"), run_id=r1)
            h.on_tool_start({"name": "calc"}, "1/0", run_id=r2, parent_run_id=r1)
            h.on_tool_error(ZeroDivisionError("x"), run_id=r2)
            with self.assertRaises(ToolDenied):
                h.on_tool_start({"name": "delete_db"}, "", run_id=r3)
            h.on_tool_end("plain", run_id=uuid.uuid4())
            rec.close()
            recs = _records(os.path.join(d, "r"))
            self.assertEqual([r["outcome"] for r in recs], ["pending", "success", "pending", "failure", "blocked",
                                                            "success"])
            self.assertEqual(recs[1]["parent_id"], recs[0]["record_id"])
            self.assertEqual(recs[2]["correlation_id"], str(r1))

    def test_otel_span_processor(self):
        with TempDir() as d:
            rec = _rec(os.path.join(d, "r"))
            sp = FlightRecorderSpanProcessor(rec)
            sp.on_start(None)
            sp.on_end(FakeSpan({"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "get_weather",
                                "gen_ai.tool.call.id": "call_1", "gen_ai.agent.name": "planner",
                                "gen_ai.tool.call.arguments": '{"city":"x"}', "gen_ai.tool.call.result": "sunny"}))
            sp.on_end(FakeSpan({"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "pay",
                                "error.type": "Timeout"}, error=True))
            sp.on_end(FakeSpan({"gen_ai.operation.name": "chat"}))
            sp.on_end(object())
            self.assertEqual(sp.errors, 0)
            self.assertTrue(sp.force_flush())
            sp.shutdown()
            rec.close()
            recs = _records(os.path.join(d, "r"))
            self.assertEqual(len(recs), 2)
            self.assertEqual(recs[0]["data"]["evidence_class"], "observed")
            self.assertEqual(recs[0]["correlation_id"], f"{0x1234:032x}")
            self.assertEqual(recs[0]["actor"]["id"], "planner")
            self.assertEqual(recs[0]["data"]["duration_ms"], 250)
            self.assertIn("args_digest", recs[0]["data"])
            self.assertEqual(recs[1]["outcome"], "failure")


if __name__ == "__main__":
    unittest.main()
