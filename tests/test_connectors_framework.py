# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Connector framework: manifest enforcement, call log, retry/backoff, rate limits, pagination, pre-flight."""
import json
import os
import unittest

from tallyward.connectors import base, manifest as tam, preflight as pf, runner
from tallyward.connectors.base import ManifestViolation, Response, Session
from tallyward.kel import core as kel

try:
    from connector_fakes import FakeHttp
    from helpers import tmpdir
except ImportError:  # run as tests.test_connectors_framework
    from tests.connector_fakes import FakeHttp
    from tests.helpers import tmpdir

H = "https://api.example.test"


def _manifest(**kw):
    perms = [tam.Permission("read.things", "list things", True, "https://docs.example.test/things"),
             tam.Permission("read.extra", "opt-in", False, "", module="extra")]
    calls = [tam.ApiCall("things", "GET", H + "/v1/things", "read.things", "list", True),
             tam.ApiCall("thing", "GET", H + "/v1/things/{id}", "read.things", "one", True, min_interval_ms=500),
             tam.ApiCall("query", "POST", H + "/v1/query", "read.things", "query", False),
             tam.ApiCall("extra", "GET", H + "/v1/extra", "read.extra", "extra", False, module="extra")]
    args = dict(platform="test", title="Test", export_platform="okta", auth_methods=["none"], permissions=perms,
                calls=calls, fields_kept=["ids"], never_collected=["content"], egress=["api.example.test"],
                forbidden_permissions=["write.things"], modules={"extra": "extra calls"})
    args.update(kw)
    return tam.AccessManifest(**args)


class Clock:
    def __init__(self):
        self.t = 1000.0
        self.slept = []

    def sleep(self, s):
        self.slept.append(round(s, 3))
        self.t += s

    def mono(self):
        return self.t


def _session(routes, **kw):
    c = Clock()
    s = Session(_manifest(), http=FakeHttp(routes), sleep=c.sleep, clock=c.mono, wall=c.mono,
                jitter=lambda: 0.0, **kw)
    return s, c


class ManifestTest(unittest.TestCase):
    def test_validation(self):
        with self.assertRaises(ValueError):
            _manifest(calls=[tam.ApiCall("a", "GET", H, "read.things", "", True)] * 2)
        with self.assertRaises(ValueError):
            _manifest(calls=[tam.ApiCall("a", "GET", H, "nope", "", True)])
        with self.assertRaises(ValueError):
            _manifest(calls=[tam.ApiCall("a", "GET", H, "read.things", "", True, module="ghost")])
        with self.assertRaises(ValueError):
            _manifest(forbidden_permissions=["read.things"])

    def test_digest_matching_and_unverified(self):
        m = _manifest()
        self.assertEqual(m.digest(), kel.sha256_hex(kel.canonical_json(m.to_dict())))
        self.assertEqual(m.to_dict()["live_tenant_status"], tam.LIVE_STATUS)
        c = m.call("thing")
        self.assertTrue(c.matches(H + "/v1/things/abc"))
        self.assertFalse(c.matches(H + "/v1/things/abc/delete"))
        self.assertFalse(c.matches("https://evil.test/v1/things/abc"))
        self.assertEqual(m.unverified(), ["permission read.extra", "call query", "call extra"])
        self.assertEqual(m.permission_names(), ["read.things"])
        self.assertEqual(m.permission_names({"extra"}), ["read.things", "read.extra"])

    def test_check_call_log_detects_tampering(self):
        m = _manifest().to_dict()
        log = {"manifest_sha256": kel.sha256_hex(kel.canonical_json(m)), "calls": [
            {"seq": 1, "call_id": "things", "method": "GET", "endpoint": H + "/v1/things", "status": 200}]}
        self.assertEqual(tam.check_call_log(m, log), [])
        log["calls"] += [{"seq": 2, "call_id": "delete", "method": "DELETE", "endpoint": H + "/v1/things/1"},
                         {"seq": 3, "call_id": "things", "method": "POST", "endpoint": H + "/v1/things"},
                         {"seq": 4, "call_id": "thing", "method": "GET", "endpoint": H + "/v2/x"}]
        probs = tam.check_call_log(m, log)
        self.assertEqual(len(probs), 3)
        log["manifest_sha256"] = "0" * 64
        self.assertIn("different manifest", tam.check_call_log(m, log)[0])
        rec, ev = tam.access_record(_manifest(), log, org="o")
        self.assertEqual(rec["result"], "fail")
        self.assertEqual(rec["severity"], "high")
        self.assertEqual([n for n, _ in ev], ["access-manifest.json", "call-log.json"])


class SessionTest(unittest.TestCase):
    def test_refuses_undeclared_calls_before_sending(self):
        s, _ = _session({})
        for cid, method, url in (("nope", "GET", H + "/v1/things"), ("things", "POST", H + "/v1/things"),
                                 ("things", "GET", H + "/v1/other"), ("extra", "GET", H + "/v1/extra")):
            with self.assertRaises(ManifestViolation):
                s.http_call(cid, method, url)
        self.assertEqual(s.http.requests, [])
        s2 = Session(_manifest(), http=FakeHttp({"GET /v1/extra": {}}), enabled_modules={"extra"})
        self.assertTrue(s2.http_call("extra", "GET", H + "/v1/extra").ok)

    def test_log_has_no_payload_or_query_values(self):
        s, _ = _session({"GET /v1/things": {"items": [{"secret": "VALUE-X"}, {}]}})
        r = s.http_call("things", "GET", H + "/v1/things", params={"filter": "owner eq 'VALUE-Q'", "skip": None},
                        headers={"Authorization": "Bearer TOKEN-Z"}, count_key="items")
        self.assertTrue(r.ok)
        text = json.dumps(s.call_log())
        for bad in ("VALUE-X", "VALUE-Q", "TOKEN-Z"):
            self.assertNotIn(bad, text)
        e = s.call_log()["calls"][0]
        self.assertEqual((e["count"], e["query_keys"], e["endpoint"]), (2, ["filter"], H + "/v1/things"))
        sent_headers = s.http.requests[0][2]
        self.assertTrue(sent_headers["User-Agent"].startswith("tallyward-connect/"))
        self.assertIn("manifest/", sent_headers["User-Agent"])

    def test_retry_after_backoff_and_give_up(self):
        s, c = _session({"GET /v1/things": [Response(429, None, {"Retry-After": "7"}), Response(503),
                                            Response(200, {"items": []})]})
        self.assertTrue(s.http_call("things", "GET", H + "/v1/things").ok)
        self.assertEqual(c.slept, [7.0, 2.0])
        s, c = _session({"GET /v1/things": [Response(500)]}, max_retries=2)
        r = s.http_call("things", "GET", H + "/v1/things")
        self.assertEqual(r.status, 500)
        self.assertEqual([e.attempt for e in s.log], [1, 2, 3])
        self.assertEqual(s.gaps[0]["error"], "http-500")
        s, c = _session({"GET /v1/things": [Response(429, None, {"Retry-After": "Wed, 21 Oct"}), Response(200, {})]},
                        max_delay=30)
        s.http_call("things", "GET", H + "/v1/things")
        self.assertEqual(c.slept, [1.0])

    def test_rate_limit_headers_are_respected(self):
        reset = str(1000.0 + 12)
        s, c = _session({"GET /v1/things": [
            Response(403, None, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": reset}),
            Response(200, {}, {"X-Rate-Limit-Remaining": "0", "X-Rate-Limit-Reset": str(1000.0 + 20)})]})
        s.http_call("things", "GET", H + "/v1/things")
        self.assertEqual(s.log[0].status, 403)
        s, c = _session({"GET /v1/things": [Response(429, None, {"x-ratelimit-remaining": "0",
                                                                  "x-ratelimit-reset": reset}), Response(200, {})]})
        s.http_call("things", "GET", H + "/v1/things")
        self.assertEqual(c.slept, [12.0])
        s, c = _session({"GET /v1/things": [Response(200, {}, {"X-Rate-Limit-Remaining": "0",
                                                                "X-Rate-Limit-Reset": str(1000.0 + 20)})]})
        s.http_call("things", "GET", H + "/v1/things")
        self.assertEqual(c.slept, [20.0])

    def test_min_interval_pacing(self):
        s, c = _session({"GET /v1/things/a": {}, "GET /v1/things/b": {}})
        s.http_call("thing", "GET", H + "/v1/things/a")
        s.http_call("thing", "GET", H + "/v1/things/b")
        self.assertEqual(c.slept, [0.5])

    def test_dry_run_and_bodies(self):
        s, _ = _session({}, dry_run=True)
        r = s.http_call("query", "POST", H + "/v1/query", json_body={"q": "x"})
        self.assertTrue(r.ok)
        self.assertIsNone(r.body)
        self.assertEqual(s.log[0].status, "dry-run")
        self.assertEqual(s.http.requests, [])
        s, _ = _session({"POST /v1/query": {}})
        s.http_call("query", "POST", H + "/v1/query", form={"a": "1"})
        self.assertEqual(s.http.requests[0][3], b"a=1")

    def test_pagination_helpers(self):
        page2 = H + "/v1/things?after=2"
        s, _ = _session({"GET /v1/things": [Response(200, [{"id": 1}], {"Link": f'<{page2}>; rel="next"'}),
                                            Response(200, [{"id": 2}], {"Link": '<https://evil.test/x>; rel="next"'})]})
        self.assertEqual([x["id"] for x in base.paginate_link(s, "things", H + "/v1/things")], [1, 2])
        s, _ = _session({"GET /v1/things": [{"value": [1], "@odata.nextLink": H + "/v1/things?$skiptoken=a"},
                                            {"value": [2], "@odata.nextLink": "https://evil.test/v1/things"}]})
        self.assertEqual(list(base.paginate_odata(s, "things", H + "/v1/things")), [1, 2])
        s, _ = _session({"GET /v1/things": [{"data": [1], "has_more": True, "last_id": "a"},
                                            {"data": [2], "has_more": False, "last_id": "b"}]})
        self.assertEqual(list(base.paginate_cursor(s, "things", H + "/v1/things", params={"limit": 1})), [1, 2])
        self.assertIn("after=a", s.http.requests[1][1])
        s, _ = _session({"GET /v1/things": Response(403)})
        self.assertEqual(list(base.paginate_odata(s, "things", H + "/v1/things")), [])
        self.assertEqual(list(base.paginate_link(s, "things", H + "/v1/things")), [])
        self.assertEqual(list(base.paginate_cursor(s, "things", H + "/v1/things")), [])
        pages = iter([Response(200, {"x": [1], "nextToken": "t"}), Response(200, {"x": [2]})])
        self.assertEqual(list(base.paginate_token(lambda tok: next(pages), "x")), [1, 2])
        self.assertEqual(list(base.paginate_token(lambda tok: Response(500), "x")), [])

    def test_transport_and_helpers(self):
        with self.assertRaises(base.ConnectorError):
            base.HttpTransport().request("GET", "http://example.test/", {}, None)
        self.assertEqual(base._error_code({"error": {"code": "Authorization_RequestDenied"}}, 403),
                         "Authorization_RequestDenied")
        self.assertEqual(base._error_code({"error": {"type": "permission_error"}}, 403), "permission_error")
        self.assertEqual(base._error_code({"error": "invalid_client"}, 401), "invalid_client")
        self.assertEqual(base._error_code({"errorCode": "E0000006"}, 403), "E0000006")
        self.assertEqual(base._error_code("x", 418), "http-418")
        self.assertIsNone(base._json_or_none(b"not json"))
        self.assertIsNone(base._json_or_none(b""))
        self.assertEqual(base.dig({"a": {"b": 1}}, "a.b"), 1)
        self.assertIsNone(base.dig({"a": 1}, "a.b"))
        self.assertRegex(base.now_ms(), r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
        self.assertIsNone(base.link_next(Response(200)))


class DocsTest(unittest.TestCase):
    def test_connectors_doc_lists_every_manifest_name(self):
        from tallyward.connectors import CONNECTORS, get
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "docs", "CONNECTORS.md"), encoding="utf-8") as fh:
            doc = fh.read()
        self.assertIn("Not yet tested against a live tenant", doc)
        for p in CONNECTORS:
            m = get(p).manifest()
            for perm in m.permissions:
                self.assertIn(f"`{perm.name}`", doc, p)
            for c in m.calls:
                self.assertIn(f"`{c.endpoint}`", doc, p)


class PreflightTest(unittest.TestCase):
    def test_verdicts_and_record(self):
        m = _manifest()
        items = runner.grant_items({"read.things", "read.more", "write.things", "x.ReadWrite.All"}, m, set(),
                                   write_markers=(".ReadWrite.",))
        v = {i.id: i for i in items}
        self.assertEqual(v["permissions-missing"].verdict, "PASS")
        self.assertEqual(v["permissions-write"].verdict, "BLOCK")
        self.assertEqual(v["permissions-excess"].detail.split(": ")[1], "read.more")
        items = runner.grant_items(set(), m, {"extra"})
        self.assertIn("read.extra", {i.id: i for i in items}["permissions-missing"].detail)
        rep = pf.build("test", items + [pf.Item("t", "terms", "INFO", "x")], m)
        self.assertEqual(rep["verdict"], "WARN")
        self.assertEqual(rep["counts"]["INFO"], 1)
        rec, ev = pf.record(rep, org="example")
        self.assertEqual((rec["result"], rec["severity"]), ("warn", "medium"))
        self.assertEqual(ev[0][0], "preflight.json")
        self.assertEqual(pf.build("t", [], m)["verdict"], "PASS")
        with self.assertRaises(ValueError):
            pf.Item("x", "terms", "MAYBE", "")
        self.assertEqual(pf.unverified_item(_manifest(permissions=[m.permissions[0]], calls=[m.calls[0]],
                                                      modules={})).verdict, "PASS")
        self.assertEqual(pf.policy_items("test", m, None, None, set())[0].verdict, "INFO")
        self.assertEqual(pf.policy_items("test", m, None, {"allowed_regions": ["eu"]}, set())[0].verdict, "WARN")

    def test_policy_loader(self):
        d = tmpdir(self)
        p = os.path.join(d, "p.yaml")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("forbidden_platforms: [slack]\nallowed_regions:\n  - eu-west-1\n")
        self.assertEqual(runner.load_policy(p)["allowed_regions"], ["eu-west-1"])
        pj = os.path.join(d, "p.json")
        with open(pj, "w", encoding="utf-8") as fh:
            fh.write("[1]")
        with self.assertRaises(ValueError):
            runner.load_policy(pj)
        self.assertIsNone(runner.load_policy(None))


if __name__ == "__main__":
    unittest.main()
