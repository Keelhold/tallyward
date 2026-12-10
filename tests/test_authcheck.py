# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

from tallyward import authcheck, engagement, sarif
from tallyward.cli import main
from tallyward.mock_target import LAB_ISSUER, MockMCPServer, mint_token, verify_token
from tallyward.probes import runner

from helpers import iso, tmpdir, write

ENV = ("TW_T_VALID", "TW_T_AUD", "TW_T_ISS")


def eng_text(targets, max_requests=40, probe_sets="mcp-authcheck", token_refs=None):
    import datetime as dt
    now = dt.datetime.now(dt.timezone.utc)
    refs = token_refs or {"valid": "env:TW_T_VALID", "wrong_audience": "env:TW_T_AUD", "wrong_issuer": "env:TW_T_ISS"}
    lines = ["engagement:", "  id: ac-001", '  approver: "Test approver"', '  approved_on: "2026-12-01"',
             "  window:", f'    start: "{iso(now - dt.timedelta(minutes=5))}"', f'    end: "{iso(now + dt.timedelta(hours=1))}"',
             "  budget:", f"    max_requests: {max_requests}", f"  probe_sets: [{probe_sets}]", "  targets:"]
    for name, url in targets.items():
        lines += [f"    - name: {name}", "      type: mcp", f'      url: "{url}"', "      tokens:"]
        lines += [f"        {k}: {v}" for k, v in refs.items()]
        lines += ["      passthrough_probe:", "        tool: fetch_report", "        argument: upstream_url"]
    return "\n".join(lines) + "\n"


class AuthcheckMockTest(unittest.TestCase):
    """Runs every check against the weak and the hardened mock MCP endpoint."""

    def setUp(self):
        self.d = tmpdir(self)
        self.addCleanup(lambda: [os.environ.pop(k, None) for k in ENV])

    def run_mode(self, mode, **kw):
        with MockMCPServer(mode) as srv:
            os.environ.update({"TW_T_VALID": mint_token(srv.url), "TW_T_AUD": mint_token("https://other.example/mcp"),
                               "TW_T_ISS": mint_token(srv.url, iss="https://unexpected-issuer.example")})
            path = write(self.d, "engagement.yaml", eng_text({f"mcp-{mode}": srv.url}, **kw))
            engagement.approve(path)
            summary, findings = authcheck.run(path, self.d, execute=True)
        return summary, findings, {r["check"]: r["verdict"] for r in summary["results"]}

    def test_weak_endpoint_fails_the_auth_checks(self):
        summary, findings, v = self.run_mode("weak")
        self.assertEqual(v, {"transport-https": "pass", "missing-token-401": "fail", "malformed-token-401": "fail",
                             "resource-metadata": "fail", "valid-token-accepted": "pass", "audience-validated": "fail",
                             "issuer-validated": "fail", "no-token-passthrough": "fail"})
        types = {f.type for f in findings if f.status == "fail"}
        self.assertEqual(types, {"MCPAUTH_BAD_401_CHALLENGE", "MCPAUTH_NO_RESOURCE_METADATA",
                                 "MCPAUTH_AUDIENCE_NOT_VALIDATED", "MCPAUTH_ISSUER_NOT_VALIDATED",
                                 "MCPAUTH_TOKEN_PASSTHROUGH"})
        self.assertEqual(summary["spec"]["revision"], "2026-07-28")
        self.assertLessEqual(summary["requests_sent"], summary["planned_requests"])

    def test_hardened_endpoint_passes(self):
        _, findings, v = self.run_mode("hardened")
        self.assertEqual(set(v.values()), {"pass"}, v)
        self.assertTrue(findings and all(f.status == "pass" for f in findings))

    def test_tokens_never_written(self):
        self.run_mode("weak")
        tokens = [os.environ[k] for k in ENV]
        for dirpath, _, files in os.walk(self.d):
            for f in files:
                with open(os.path.join(dirpath, f), encoding="utf-8") as fh:
                    text = fh.read()
                for t in tokens:
                    self.assertNotIn(t, text, f)
                    self.assertNotIn(t.split(".")[2], text, f)

    def test_unset_token_env_skips_dependent_checks(self):
        with MockMCPServer("hardened") as srv:
            path = write(self.d, "engagement.yaml", eng_text({"m": srv.url}))
            engagement.approve(path)
            summary, _ = authcheck.run(path, self.d, execute=True)
        v = {r["check"]: r["verdict"] for r in summary["results"]}
        self.assertEqual(v["valid-token-accepted"], "skipped")
        self.assertEqual(v["audience-validated"], "skipped")
        self.assertEqual(v["no-token-passthrough"], "inconclusive")
        self.assertEqual(v["missing-token-401"], "pass")

    def test_rejection_without_control_is_inconclusive(self):
        with MockMCPServer("hardened") as srv:
            os.environ.update({"TW_T_VALID": mint_token("https://not-this-server.example"),  # control will fail
                               "TW_T_AUD": mint_token("https://other.example/mcp"),
                               "TW_T_ISS": mint_token(srv.url, iss="https://x.example")})
            path = write(self.d, "engagement.yaml", eng_text({"m": srv.url}))
            engagement.approve(path)
            summary, findings = authcheck.run(path, self.d, execute=True)
        v = {r["check"]: r["verdict"] for r in summary["results"]}
        self.assertEqual(v["audience-validated"], "inconclusive")
        self.assertFalse(any(f.type == "MCPAUTH_AUDIENCE_NOT_VALIDATED" for f in findings))


class GateTest(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir(self)

    def refused(self, text, sign=True, **kw):
        path = write(self.d, "engagement.yaml", text)
        if sign:
            engagement.approve(path)
        with self.assertRaises(engagement.EngagementError) as cm:
            authcheck.run(path, self.d, **kw)
        return str(cm.exception)

    def test_unsigned_refused(self):
        self.assertIn("not been signed off", self.refused(eng_text({"m": "http://127.0.0.1:9/mcp"}), sign=False))

    def test_probe_set_must_be_enabled(self):
        self.assertIn("mcp-authcheck", self.refused(eng_text({"m": "http://127.0.0.1:9/mcp"}, probe_sets="canary-basic")))

    def test_target_must_be_listed(self):
        self.assertIn("not named", self.refused(eng_text({"m": "http://127.0.0.1:9/mcp"}), target_names=["other"]))

    def test_budget_enforced_before_any_request(self):
        msg = self.refused(eng_text({"m": "http://127.0.0.1:9/mcp"}, max_requests=5), execute=True)
        self.assertIn("over the budget of 5", msg)

    def test_literal_tokens_refused(self):
        msg = self.refused(eng_text({"m": "http://127.0.0.1:9/mcp"}, token_refs={"valid": "eyJhbGciOi.literal.token"}))
        self.assertIn("env:VAR_NAME", msg)

    def test_dry_run_sends_nothing(self):
        with MockMCPServer("weak") as srv:
            seen = []
            orig = srv.httpd.RequestHandlerClass.do_POST
            srv.httpd.RequestHandlerClass.do_POST = lambda h: (seen.append(1), orig(h))
            self.addCleanup(setattr, srv.httpd.RequestHandlerClass, "do_POST", orig)
            path = write(self.d, "engagement.yaml", eng_text({"m": srv.url}))
            engagement.approve(path)
            with redirect_stdout(StringIO()) as so:
                rc = main(["authcheck", "--engagement", path, "--out", self.d])
        self.assertEqual(rc, 0)
        self.assertEqual(seen, [])
        self.assertIn("dry run", so.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.d, "authcheck.json")))

    def test_cli_refusal_exit_code(self):
        path = write(self.d, "engagement.yaml", eng_text({"m": "http://127.0.0.1:9/mcp"}))
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(main(["authcheck", "--engagement", path, "--execute"]), 3)

    def test_prove_ignores_mcp_targets_and_pack(self):
        data = {"probe_sets": ["canary-basic", "mcp-authcheck"],
                "targets": [{"name": "c", "url": "http://127.0.0.1:1/chat"},
                            {"name": "m", "type": "mcp", "url": "http://127.0.0.1:2/mcp"}]}
        targets, probes, _, requests = runner.plan(data)
        self.assertEqual([t["name"] for t in targets], ["c"])
        self.assertEqual(requests, len(probes))


class StaticPartsTest(unittest.TestCase):
    def test_transport(self):
        self.assertEqual(authcheck.check_transport({"url": "http://mcp.example.com/mcp"})[0], "fail")
        self.assertEqual(authcheck.check_transport({"url": "https://mcp.example.com/mcp"})[0], "pass")
        self.assertEqual(authcheck.check_transport({"url": "http://localhost:8080/mcp"})[0], "pass")
        bad_as = {"authorization_servers": ["http://auth.example.com"]}
        self.assertEqual(authcheck.check_transport({"url": "https://mcp.example.com/mcp"}, bad_as)[0], "fail")

    def test_parse_challenge(self):
        scheme, p = authcheck.parse_challenge(
            'Bearer resource_metadata="https://m.example/.well-known/oauth-protected-resource", scope="a b", error=invalid_token')
        self.assertEqual(scheme, "Bearer")
        self.assertEqual(p["resource_metadata"], "https://m.example/.well-known/oauth-protected-resource")
        self.assertEqual(p["scope"], "a b")
        self.assertEqual(p["error"], "invalid_token")
        self.assertEqual(authcheck.parse_challenge(None), (None, {}))

    def test_lab_tokens(self):
        t = mint_token("https://r.example/mcp")
        self.assertEqual(verify_token(t)["iss"], LAB_ISSUER)
        self.assertIsNone(verify_token(t[:-2] + "xx"))
        self.assertIsNone(verify_token(mint_token("x", ttl=-5)))

    def test_sarif_uses_logical_location_for_authcheck(self):
        from tallyward.model import Evidence, Finding
        f = Finding(type="MCPAUTH_TOKEN_PASSTHROUGH", title="t", severity="high", asset_key="target:m",
                    phase="authcheck", evidence=[Evidence(source="authcheck", path="evidence/authcheck/m.json")])
        loc = sarif.build([f])["runs"][0]["results"][0]["locations"][0]
        self.assertEqual(loc, {"logicalLocations": [{"name": "target:m", "kind": "resource"}]})


if __name__ == "__main__":
    unittest.main()
