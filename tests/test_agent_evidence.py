# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
"""AWS agent evidence: CloudTrail agent actions joined to owner and person, signed, verified offline."""
import copy
import gzip
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from tallyward import cli
from tallyward.kel import core as kel
from tallyward.tenx import agent_evidence as ae

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "agent_evidence")
TRAIL = os.path.join(FIX, "cloudtrail-synthetic.json")
SCAN = os.path.join(FIX, "scan")


def _build(events=None, window_s=ae.WINDOW_S):
    by_role, by_ref, _ = ae.load_agents(SCAN)
    if events is None:
        events, _ = ae.read_events([TRAIL])
    return ae.build(events, by_role, by_ref, window_s=window_s)


class JoinTest(unittest.TestCase):
    def setUp(self):
        self.r = _build()
        self.by = {x["correlation_id"]: x for x in self.r["records"]}

    def test_each_action_names_agent_owner_and_person(self):
        rec = self.by["act-linked"]
        self.assertEqual((rec["actor"]["id"], rec["data"]["owner"]), ("bedrock:agent:CLAIMS01", "erin@acme.example"))
        self.assertEqual(rec["on_behalf_of"]["id"], "sso:111122223333/alice@acme.example")
        self.assertEqual((rec["data"]["link"], rec["data"]["link_strength"]), ("time-window:sso-session", "inferred"))
        self.assertEqual(rec["data"]["trigger_event"], "inv-alice-1")
        self.assertEqual(rec["resource"]["id"], "arn:aws:s3:::claims-docs/2026/claim-17.pdf")
        self.assertNotIn("claims-docs", json.dumps({k: v for k, v in rec.items() if k != "resource"}))  # params hashed
        idc = self.by["act-idc"]
        self.assertEqual((idc["data"]["link"], idc["data"]["link_strength"]), ("identity-center", "verified"))
        run = self.by["act-runtime"]
        self.assertEqual((run["on_behalf_of"]["id"], run["data"]["link_strength"]), ("runtime-user:customer-42", "asserted"))
        self.assertIn("provisional", run["data"])  # AgentCore field names are not yet checked against a real trail
        self.assertEqual((self.by["act-denied"]["decision"], self.by["act-denied"]["outcome"]), ("deny", "failure"))
        self.assertEqual(self.r["counts"]["duplicates"], 1)
        self.assertEqual(len(self.r["records"]), self.r["counts"]["agent_actions"])

    def test_action_with_no_person_is_a_finding(self):
        reasons = {f["event_id"]: f["reason"] for f in self.r["findings"]}
        self.assertEqual(reasons["act-no-trigger"], "no-trigger")
        self.assertEqual(reasons["act-ambiguous"], "ambiguous")  # alice and bob both invoked it: no guess
        for eid in ("act-no-trigger", "act-ambiguous"):
            self.assertIsNone(self.by[eid]["on_behalf_of"])
            self.assertEqual(self.by[eid]["severity"], "high")
        unlinked = {x["correlation_id"] for x in self.r["records"] if x["on_behalf_of"] is None}
        self.assertEqual(unlinked, set(reasons))  # every unlinked action is a finding, none dropped
        self.assertEqual(_build(window_s=10)["findings"][0]["event_id"], "act-linked")  # 30 s gap, 10 s window

    def test_service_trigger_is_a_finding(self):
        events, _ = ae.read_events([TRAIL])
        for e in events:
            if e["eventID"] == "inv-runtime":
                e["requestParameters"] = {}
        reasons = {f["event_id"]: f["reason"] for f in _build(events)["findings"]}
        self.assertEqual(reasons["act-runtime"], "service-trigger")

    def test_cross_account_event_never_joins_the_wrong_owner(self):
        self.assertNotIn("x-same-name-role", self.by)    # same role name, account 444455556666
        self.assertNotIn("x-issuer-mismatch", self.by)   # issuer account disagrees with its role ARN
        self.assertIsNone(self.by["act-after-b"]["on_behalf_of"])  # mallory invoked account B's CLAIMS01
        self.assertNotIn("mallory", json.dumps(self.r))
        self.assertEqual({f["event_id"]: f["reason"] for f in self.r["findings"]}["act-after-b"], "no-trigger")

    def test_a_role_shared_by_two_agents_names_nobody(self):
        by_role, by_ref, _ = ae.load_agents(SCAN)
        by_role = {k: v * 2 if "claims" in k else v for k, v in by_role.items()}
        events, _ = ae.read_events([TRAIL])
        r = ae.build(events, by_role, by_ref)
        self.assertFalse([x for x in r["records"] if x["actor"]["id"] == "bedrock:agent:CLAIMS01"])
        self.assertIn("shared-role", {f["reason"] for f in r["findings"]})
        shared = [x for x in r["records"] if x["data"]["owner_status"] == "shared-role"]
        self.assertTrue(shared)  # still signed, so deleting one is detectable
        for x in shared:
            self.assertEqual((x["actor"]["id"], x["on_behalf_of"], x["severity"]),
                             ("arn:aws:iam::111122223333:role/claims-agent", None, "high"))


def _events():
    return ae.read_events([TRAIL])[0]


def _ev(events, eid):
    return next(e for e in events if e["eventID"] == eid)


class ReviewFindingsTest(unittest.TestCase):
    """Each case broke the join before the review of 4832f3e."""

    def test_an_agent_with_a_role_in_two_accounts_keeps_each_accounts_callers_apart(self):
        by_role, by_ref, _ = ae.load_agents(SCAN)
        claims = by_role["arn:aws:iam::111122223333:role/claims-agent"][0]
        other = "arn:aws:iam::444455556666:role/claims-agent"
        by_role[other], by_ref[("444455556666", "CLAIMS01")] = [claims], claims
        r = ae.build(_events(), by_role, by_ref)
        rec = next(x for x in r["records"] if x["correlation_id"] == "act-after-b")
        self.assertIsNone(rec["on_behalf_of"])  # mallory invoked it in account B; the action ran in account A
        self.assertNotIn("mallory", json.dumps(rec))

    def test_an_agent_invoking_another_agent_is_signed_as_an_action(self):
        events = _events()
        inv = _ev(events, "inv-runtime")
        inv["userIdentity"] = copy.deepcopy(_ev(events, "act-no-trigger")["userIdentity"])  # claims-agent's session
        r = _build(events)
        rec = next(x for x in r["records"] if x["correlation_id"] == "inv-runtime")
        self.assertEqual(rec["actor"]["id"], "bedrock:agent:CLAIMS01")
        run = next(x for x in r["records"] if x["correlation_id"] == "act-runtime")
        self.assertEqual(run["data"]["link_strength"], "asserted")  # the claims agent passed the user id on

    def test_an_agent_invoking_itself_does_not_hide_the_person_who_started_it(self):
        events = _events()
        me = copy.deepcopy(_ev(events, "inv-alice-1"))
        me.update(eventID="self", eventTime="2026-12-01T10:00:20Z",
                  userIdentity=copy.deepcopy(_ev(events, "act-no-trigger")["userIdentity"]))
        rec = next(x for x in _build(events + [me])["records"] if x["correlation_id"] == "act-linked")
        self.assertEqual(rec["on_behalf_of"]["id"], "sso:111122223333/alice@acme.example")

    def test_an_agent_action_with_an_unreadable_time_is_a_finding(self):
        for bad in ([1], {}, "yesterday"):
            events = _events()
            _ev(events, "act-no-trigger")["eventTime"] = bad
            r = _build(events)
            self.assertEqual({f["event_id"]: f["reason"] for f in r["findings"]}["act-no-trigger"], "unreadable-time")

    def test_a_role_named_like_sso_outside_the_sso_path_is_not_a_person(self):
        events = _events()
        inv = _ev(events, "inv-alice-1")
        inv["userIdentity"]["sessionContext"]["sessionIssuer"]["arn"] = "arn:aws:iam::111122223333:role/AWSReservedSSO_Fake"
        inv["userIdentity"]["sessionContext"]["sessionIssuer"]["userName"] = "AWSReservedSSO_Fake"
        self.assertEqual(ae.person(inv)[1], "service")
        rec = next(x for x in _build(events)["records"] if x["correlation_id"] == "act-linked")
        self.assertIsNone(rec["on_behalf_of"])

    def test_ids_from_odd_fields_do_not_pass_as_verified_people(self):
        e = copy.deepcopy(_ev(_events(), "act-idc"))
        e["userIdentity"]["onBehalfOf"]["userId"] = {"x": 1}
        self.assertNotEqual(ae.person(e)[2], "verified")
        e["requestParameters"] = {"runtimeUserId": ["a"]}
        self.assertEqual(ae.person(e)[1], "service")

    def test_a_user_identity_account_that_disagrees_with_the_role_is_not_joined(self):
        events = _events()
        _ev(events, "act-no-trigger")["userIdentity"]["accountId"] = "444455556666"
        self.assertNotIn("act-no-trigger", {x["correlation_id"] for x in _build(events)["records"]})

    def test_missing_or_clashing_event_ids_still_sign_every_action(self):
        events = _events()
        a, b = copy.deepcopy(_ev(events, "act-no-trigger")), copy.deepcopy(_ev(events, "act-no-trigger"))
        del a["eventID"]
        b.pop("eventID")
        b["requestID"] = "other"
        c, d = (dict(copy.deepcopy(_ev(events, "act-denied")), eventID=x) for x in ("x y", "x-y"))
        r = _build(events + [a, b, c, d])
        ids = [x["record_id"] for x in r["records"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(ids), r["counts"]["agent_actions"])


class InputTest(unittest.TestCase):
    def test_trail_gzip_lines_and_lookup_events_read_the_same(self):
        with open(TRAIL, "rb") as fh:
            raw = fh.read()
        recs = json.loads(raw)["Records"]
        lines = "\n".join(json.dumps(e) for e in recs).encode()
        lookup = json.dumps({"Events": [{"EventId": e["eventID"], "CloudTrailEvent": json.dumps(e)} for e in recs]})
        for form in (gzip.compress(raw), lines, lookup.encode()):
            self.assertEqual(ae.parse(form, "x"), recs)

    def test_limits_and_bad_input(self):
        with self.assertRaises(ae.AgentEvidenceError):
            ae.parse(b'{"Records": [1]}', "x")
        with self.assertRaises(ae.AgentEvidenceError):
            ae.parse(b'{"a": 1}\nnot json', "x")
        dup = json.dumps({"Events": [{"CloudTrailEvent": '{"eventID": "a", "eventID": "b"}'}]}).encode()
        for bad in (dup, b'{"a": 1, "a": 2}', b'{"a": NaN}', b"[" * 100_000, gzip.compress(b'{"Records": []}')[:-6],
                    b"\xff\xfe"):
            with self.assertRaises(ae.AgentEvidenceError, msg=bad[:20]):
                ae.parse(bad, "x")
        old = ae.MAX_BYTES
        ae.MAX_BYTES = 1000
        try:
            with self.assertRaises(ae.AgentEvidenceError):  # a small gzip that inflates past the limit
                ae.parse(gzip.compress(b'{"Records": [' + b'{"a": 1},' * 500 + b'{}]}'), "bomb")
            d = tempfile.mkdtemp()
            try:  # the run's limit counts decompressed bytes across files, not compressed ones
                for n in range(2):
                    with open(os.path.join(d, f"{n}.json.gz"), "wb") as fh:
                        fh.write(gzip.compress(b'{"Records": [' + b'{"a": 1},' * 70 + b'{}]}'))
                with self.assertRaises(ae.AgentEvidenceError):
                    ae.read_events([os.path.join(d, "0.json.gz"), os.path.join(d, "1.json.gz")])
            finally:
                shutil.rmtree(d)
        finally:
            ae.MAX_BYTES = old
            with self.assertRaises(ae.AgentEvidenceError):  # gzip in gzip would dodge the run's limit
                ae.parse(gzip.compress(gzip.compress(b'{"Records": []}')), "nested")
        old = ae.MAX_EVENTS
        ae.MAX_EVENTS = 3
        try:
            with self.assertRaises(ae.AgentEvidenceError):
                ae.read_events([TRAIL])
        finally:
            ae.MAX_EVENTS = old


@unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
class SignedTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.keys = os.path.join(cls.d, "keys")
        kel.keygen(cls.keys, "acme-evidence")
        cls.trust = os.path.join(cls.keys, kel.PUBLIC_FILE)
        cls.out = os.path.join(cls.d, "out")
        with redirect_stdout(io.StringIO()) as so:
            cls.rc = cli.main(["agent-evidence", TRAIL, "--scan", SCAN, "--keys", cls.keys, "--out", cls.out])
        cls.said = so.getvalue()
        cls.bundle = os.path.join(cls.out, "agent-evidence-001.kel.json")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d, ignore_errors=True)

    def _verify(self, path):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return cli.main(["kel", "verify", path, "--trust", self.trust])

    def _tampered(self, change):
        doc = json.loads(open(self.bundle, encoding="utf-8").read())
        change(doc)
        path = os.path.join(self.d, f"t-{id(change)}.kel.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        return path

    def test_cli_writes_a_bundle_the_open_verifier_accepts(self):
        self.assertEqual(self.rc, 0, self.said)
        self.assertIn("7 agent action(s)", self.said)
        self.assertEqual(self._verify(self.bundle), 0)
        summary = json.load(open(os.path.join(self.out, "agent-evidence.json"), encoding="utf-8"))
        self.assertEqual(summary["records"], 7)
        self.assertEqual(len(summary["findings"]), 4)
        self.assertEqual(summary["bundles"][0]["sha256"], kel.sha256_hex(open(self.bundle, "rb").read()))

    def test_a_tampered_record_fails_to_verify(self):
        def owner(d):
            d["statement"]["records"][0]["data"]["owner"] = "someone-else@acme.example"

        def person(d):
            r = next(x for x in d["statement"]["records"] if x["on_behalf_of"] is None)
            r["on_behalf_of"] = {"type": "human", "id": "sso:alice@acme.example"}

        def drop(d):
            d["statement"]["records"].pop()

        def sig(d):
            s = d["signatures"][0]["sig"]
            d["signatures"][0]["sig"] = ("A" if s[0] != "A" else "B") + s[1:]
        for change in (owner, person, drop, sig):
            self.assertNotEqual(self._verify(self._tampered(change)), 0, change.__name__)

    def test_large_runs_split_into_chained_bundles(self):
        events, refs = ae.read_events([TRAIL])
        base = next(e for e in events if e["eventID"] == "act-no-trigger")
        many = [dict(copy.deepcopy(base), eventID=f"bulk-{i}") for i in range(kel.MAX_RECORDS + 1)]
        by_role, by_ref, org = ae.load_agents(SCAN)
        out = os.path.join(self.d, "bulk")
        paths = ae.write(ae.build(many, by_role, by_ref), out, kel.load_signers(self.keys), org,
                         ae.producer_of(self.keys))
        self.assertEqual(len(paths), 2)
        sts = [json.loads(open(p, encoding="utf-8").read())["statement"] for p in paths]
        self.assertEqual(sts[1]["previous"], kel.statement_digest(sts[0]))
        self.assertTrue(kel.verify_chain(sts, require_genesis=True)["ok"])

    def test_bad_input_is_a_clean_error_not_a_traceback(self):
        bom = os.path.join(self.d, "list-scan")
        os.makedirs(bom, exist_ok=True)
        with open(os.path.join(bom, "aibom.json"), "w", encoding="utf-8") as fh:
            json.dump([], fh)
        trail = json.load(open(TRAIL, encoding="utf-8"))
        for e in trail["Records"]:
            e["resources"] = 5
        odd = os.path.join(self.d, "odd.json")
        with open(odd, "w", encoding="utf-8") as fh:
            json.dump(trail, fh)
        cut = os.path.join(self.d, "cut.json.gz")
        with open(cut, "wb") as fh:
            fh.write(gzip.compress(open(TRAIL, "rb").read())[:-10])
        odd_bom = os.path.join(self.d, "odd-scan")
        os.makedirs(odd_bom, exist_ok=True)
        with open(os.path.join(odd_bom, "aibom.json"), "w", encoding="utf-8") as fh:
            json.dump({"assets": [{"id": "a", "kind": "agent", "platform": "bedrock", "credentials": 5}]}, fh)
        for files, scan, want in (([odd], SCAN, 0), ([cut], SCAN, 2), ([TRAIL], bom, 2), ([TRAIL], odd_bom, 2)):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = cli.main(["agent-evidence", *files, "--scan", scan, "--keys", self.keys, "--out", self.d + "/y"])
            self.assertEqual(rc, want, (files, scan))

    def test_refuses_a_scan_without_aws_agents(self):
        empty = os.path.join(self.d, "empty-scan")
        os.makedirs(empty, exist_ok=True)
        with open(os.path.join(empty, "aibom.json"), "w", encoding="utf-8") as fh:
            json.dump({"assets": []}, fh)
        with redirect_stderr(io.StringIO()) as se:
            rc = cli.main(["agent-evidence", TRAIL, "--scan", empty, "--keys", self.keys, "--out", self.d + "/x"])
        self.assertEqual(rc, 2)
        self.assertIn("no AWS agent", se.getvalue())


if __name__ == "__main__":
    unittest.main()
