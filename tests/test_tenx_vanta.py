# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Vanta integration library against synthetic fixtures. No network: every call
goes through FixtureTransport."""
import json
import logging
import os
import unittest

from tallyward.kel import core as kel
from tallyward.tenx import vanta

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "vanta")
SECRET = "synthetic-client-secret-DO-NOT-LOG"


def _fix(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
        return json.load(fh)


R = _fix("responses.json")
FINDINGS = _fix("graph_findings.json")["findings"]


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def _setup(clock=None, token_responses=("token_ok",)):
    t = vanta.FixtureTransport()
    for name in token_responses:
        t.add("POST", vanta.TOKEN_PATH, 200, R[name])
    creds = vanta.Credentials("synthetic-client-id", SECRET)
    return t, vanta.TokenSource(creds, t, clock=clock or Clock())


class TokenTest(unittest.TestCase):
    def test_client_credentials_json_body_and_cache(self):
        clock = Clock()
        t, ts = _setup(clock, ("token_ok", "token_ok_2"))
        self.assertEqual(ts.token(), "synthetic-access-token-1")
        self.assertEqual(ts.token(), "synthetic-access-token-1")  # cached
        self.assertEqual(len(t.calls), 1)
        call = t.calls[0]
        self.assertEqual(call["url"], "https://api.vanta.com/oauth/token")
        self.assertEqual(call["headers"]["Content-Type"], "application/json")
        self.assertEqual(call["body"]["grant_type"], "client_credentials")
        self.assertEqual(call["body"]["scope"], vanta.SCOPE_WRITE)
        clock.t += 3600 - 60  # inside the refresh margin
        self.assertEqual(ts.token(), "synthetic-access-token-2")
        self.assertEqual(len(t.calls), 2)

    def test_token_failure_hides_secret(self):
        t = vanta.FixtureTransport()
        t.add("POST", vanta.TOKEN_PATH, 401, R["token_error"])
        ts = vanta.TokenSource(vanta.Credentials("id", SECRET), t)
        with self.assertRaises(vanta.VantaError) as cm:
            ts.token()
        self.assertIn("401", str(cm.exception))
        self.assertNotIn(SECRET, str(cm.exception))
        self.assertNotIn(SECRET, repr(ts) + repr(ts.creds))

    def test_credentials_from_env_only(self):
        c = vanta.Credentials.from_env({"VANTA_CLIENT_ID": "a", "VANTA_CLIENT_SECRET": "b"})
        self.assertEqual(c.client_id, "a")
        with self.assertRaises(vanta.VantaError):
            vanta.Credentials.from_env({})
        ts, rid = vanta.from_env(vanta.FixtureTransport(), {"VANTA_CLIENT_ID": "a", "VANTA_CLIENT_SECRET": "b",
                                                            "VANTA_RESOURCE_ID": "res-1"})
        self.assertEqual(rid, "res-1")

    def test_authorization_code_state_and_refresh(self):
        state = vanta.new_state()
        self.assertGreaterEqual(len(state), 32)
        self.assertNotEqual(state, vanta.new_state())
        url = vanta.authorize_url("cid", "https://example.test/cb", state, region="eu")
        self.assertTrue(url.startswith("https://app.eu.vanta.com/oauth/authorize?"))
        self.assertIn("state=" + state, url)
        self.assertTrue(vanta.check_state(state, state))
        self.assertFalse(vanta.check_state(state, state[:-1] + "x"))
        self.assertFalse(vanta.check_state(state, None))
        self.assertFalse(vanta.check_state("", ""))
        with self.assertRaises(vanta.VantaError):
            vanta.authorize_url("cid", "https://example.test/cb", "short")
        with self.assertRaises(vanta.VantaError):
            vanta.authorize_url("cid", "https://example.test/cb", state, region="mars")

        clock = Clock()
        t = vanta.FixtureTransport()
        t.add("POST", vanta.TOKEN_PATH, 200, R["token_code_ok"])
        t.add("POST", vanta.TOKEN_PATH, 200, R["token_refresh_ok"])
        ts = vanta.TokenSource(vanta.Credentials("cid", SECRET), t, clock=clock)
        ts.exchange_code("code-1", "https://example.test/cb", "source-1")
        body = t.calls[0]["body"]
        self.assertEqual(body["grant_type"], "authorization_code")
        self.assertEqual(body["source_id"], "source-1")
        self.assertEqual(ts.token(), "synthetic-access-token-code")
        clock.t += 4000
        self.assertEqual(ts.token(), "synthetic-access-token-refreshed")
        self.assertEqual(t.calls[1]["body"]["grant_type"], "refresh_token")
        self.assertEqual(t.calls[1]["body"]["refresh_token"], "synthetic-refresh-1")
        self.assertEqual(ts._refresh_token, "synthetic-refresh-2")  # rotated

    def test_suspend(self):
        t, ts = _setup()
        t.add("POST", vanta.SUSPEND_PATH, 200, {})
        ts.suspend()
        self.assertEqual(t.calls[-1]["path"], "/v1/oauth/token/suspend")
        self.assertEqual(t.calls[-1]["headers"]["Authorization"], "Bearer synthetic-access-token-1")
        t2, ts2 = _setup()
        t2.add("POST", vanta.SUSPEND_PATH, 500, {})
        with self.assertRaises(vanta.VantaError):
            ts2.suspend()


class MappingTest(unittest.TestCase):
    def test_graph_findings_have_every_documented_required_field(self):
        items = vanta.from_graph_findings(FINDINGS, kel_refs={"GHOST_AGENT_CANDIDATE": {
            "kel_bundle_id": "kel-" + "a" * 32, "record_id": "TW-TOXIC-01", "statement_sha256": "b" * 64}})
        self.assertEqual(len(items), 4)
        required = {"displayName", "uniqueId", "externalUrl", "occurrences", "severity", "confidence", "isResolvable",
                    "vulnerableComponentUniqueId", "description", "remediationInstructions"}
        for sev, res in items:
            self.assertEqual(set(res), required)
            self.assertIsInstance(res["severity"], int)
            self.assertIsInstance(res["confidence"], int)
            for o in res["occurrences"]:
                self.assertEqual(set(o), {"path", "beginLine", "endLine", "beginColumn", "endColumn"})
        ghost = items[0][1]
        self.assertIn("kel-" + "a" * 32, ghost["description"])
        self.assertIn("TW-TOXIC-01", ghost["description"])
        self.assertTrue(ghost["externalUrl"].startswith("https://"))

    def test_unique_ids_are_stable_and_distinct(self):
        a = vanta.from_graph_findings(FINDINGS)
        b = vanta.from_graph_findings(list(reversed(FINDINGS)))
        self.assertEqual(sorted(r["uniqueId"] for _, r in a), sorted(r["uniqueId"] for _, r in b))
        self.assertEqual(len({r["uniqueId"] for _, r in a}), 4)  # same agent, two rules -> two ids
        self.assertEqual(vanta.unique_id("R", "x"), vanta.unique_id("R", "x"))

    def test_kel_bundle_failing_records_only(self):
        recs = [kel.make_record("TW-OWN-01", "Every agent has an active human owner", "fail", severity="high",
                                record_id="r1", rule_version="test", target={"kind": "organization", "id": "acme"}),
                kel.make_record("TW-INV-01", "Inventory", "pass", severity="none", record_id="r2", rule_version="t"),
                kel.make_receipt(actor={"type": "agent", "id": "a"}, resource={"kind": "tool", "id": "t"},
                                 action="call", decision="deny", outcome="blocked", correlation_id="c1",
                                 rule_version="t")]
        st = kel.new_statement(product="tallyward", version="0.2.0", org="Acme (synthetic)", records=recs)
        items = vanta.from_kel_bundle({"statement": st})
        self.assertEqual(len(items), 1)
        sev, res = items[0]
        self.assertEqual(sev, "high")
        self.assertIn(st["bundle_id"], res["description"])
        self.assertIn(kel.statement_digest(st), res["description"])

    def test_select_filters_dedupes_and_orders(self):
        items = vanta.from_graph_findings(FINDINGS + FINDINGS[:1])
        res, notes = vanta.select(items)
        self.assertEqual(len(res), 3)  # critical + 2 high, duplicate dropped
        self.assertEqual(res[0]["severity"], vanta.SEVERITY_SCORE["critical"])
        self.assertEqual(notes["dropped_by_severity"], 1)
        res_all, _ = vanta.select(items, ("low", "medium", "high", "critical"))
        self.assertEqual(len(res_all), 4)
        with self.assertRaises(vanta.VantaError):
            vanta.select(items, ("urgent",))

    def test_select_caps_at_vanta_limit(self):
        many = [("high", {**vanta.from_graph_findings(FINDINGS[1:2])[0][1], "uniqueId": f"tw-{i}"})
                for i in range(vanta.MAX_RESOURCES_PER_PUT + 5)]
        res, notes = vanta.select(many)
        self.assertEqual(len(res), vanta.MAX_RESOURCES_PER_PUT)
        self.assertEqual(notes["truncated"], 5)

    def test_unconfirmed_fields_are_listed(self):
        for f in ("severity", "confidence", "vulnerableComponentUniqueId", "occurrences", "externalUrl"):
            self.assertIn(f, vanta.UNCONFIRMED_FIELDS)
        self.assertIn("check against Vanta API docs before go-live", vanta.__doc__)


class SyncTest(unittest.TestCase):
    def _put_path(self):
        return f"/v1/resources/{vanta.RESOURCE_TYPE}"

    def test_sync_once_full_set_single_put(self):
        t, ts = _setup()
        t.add("PUT", self._put_path(), 200, R["put_ok"])
        items = vanta.from_graph_findings(FINDINGS)
        s1 = vanta.sync_once(items, tokens=ts, transport=t, resource_id="res-1", sleep=lambda _: None)
        puts = [c for c in t.calls if c["method"] == "PUT"]
        self.assertEqual(len(puts), 1)
        self.assertEqual(puts[0]["url"], "https://api.vanta.com" + self._put_path())
        self.assertEqual(puts[0]["body"]["resourceId"], "res-1")
        self.assertEqual(len(puts[0]["body"]["resources"]), 3)
        self.assertEqual(puts[0]["headers"]["Authorization"], "Bearer synthetic-access-token-1")
        self.assertEqual((s1["sent"], s1["accepted"], s1["rejected"]), (3, 3, 0))
        # idempotent: same findings, same payload
        s2 = vanta.sync_once(list(reversed(items)), tokens=ts, transport=t, resource_id="res-1", sleep=lambda _: None)
        self.assertEqual(s1["payload_sha256"], s2["payload_sha256"])
        self.assertEqual(len([c for c in t.calls if c["path"] == vanta.TOKEN_PATH]), 1)  # token reused

    def test_retries_429_and_5xx_with_backoff_and_retry_after(self):
        t, ts = _setup()
        t.add("PUT", self._put_path(), 429, R["rate_limited"], {"Retry-After": "30"})
        t.add("PUT", self._put_path(), 503, {})
        t.add("PUT", self._put_path(), 200, R["put_ok"])
        slept = []
        s = vanta.sync_once(vanta.from_graph_findings(FINDINGS), tokens=ts, transport=t, resource_id="r",
                            sleep=slept.append, base_delay=2.0)
        self.assertEqual(slept, [30.0, 4.0])
        self.assertEqual(s["accepted"], 3)

    def test_gives_up_after_max_attempts(self):
        t, ts = _setup()
        t.add("PUT", self._put_path(), 500, {})
        with self.assertRaises(vanta.VantaError):
            vanta.sync_once(vanta.from_graph_findings(FINDINGS), tokens=ts, transport=t, resource_id="r",
                            sleep=lambda _: None, max_attempts=3)
        self.assertEqual(len([c for c in t.calls if c["method"] == "PUT"]), 3)

    def test_401_refreshes_token_once(self):
        t, ts = _setup(token_responses=("token_ok", "token_ok_2"))
        t.add("PUT", self._put_path(), 401, {})
        t.add("PUT", self._put_path(), 200, R["put_ok"])
        vanta.sync_once(vanta.from_graph_findings(FINDINGS), tokens=ts, transport=t, resource_id="r",
                        sleep=lambda _: None)
        puts = [c for c in t.calls if c["method"] == "PUT"]
        self.assertEqual(puts[-1]["headers"]["Authorization"], "Bearer synthetic-access-token-2")

    def test_needs_resource_id(self):
        t, ts = _setup()
        with self.assertRaises(vanta.VantaError):
            vanta.sync_once([], tokens=ts, transport=t, resource_id="")

    def test_no_secret_or_token_in_logs(self):
        t, ts = _setup()
        t.add("PUT", self._put_path(), 429, {})
        t.add("PUT", self._put_path(), 200, R["put_ok"])
        with self.assertLogs("tallyward.vanta", level=logging.INFO) as cm:
            vanta.sync_once(vanta.from_graph_findings(FINDINGS), tokens=ts, transport=t, resource_id="r",
                            sleep=lambda _: None)
        text = "\n".join(cm.output)
        self.assertNotIn(SECRET, text)
        self.assertNotIn("synthetic-access-token", text)

    def test_run_hourly_two_iterations_survives_an_error(self):
        t, ts = _setup()
        t.add("PUT", self._put_path(), 400, {})
        t.add("PUT", self._put_path(), 200, R["put_ok"])
        clock, slept, errors = Clock(0.0), [], []

        def sleep(s):
            slept.append(s)
            clock.t += s

        with self.assertLogs("tallyward.vanta", level=logging.ERROR):
            out = vanta.run_hourly(lambda: vanta.from_graph_findings(FINDINGS), tokens=ts, transport=t,
                                   resource_id="r", iterations=2, sleep=sleep, clock=clock, on_error=errors.append)
        self.assertIn("error", out[0])
        self.assertEqual(out[1]["accepted"], 3)
        self.assertEqual(slept, [float(vanta.SYNC_INTERVAL_SECONDS)])
        self.assertEqual(len(errors), 1)


if __name__ == "__main__":
    unittest.main()
