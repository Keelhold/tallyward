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
        self.assertEqual(rec["on_behalf_of"]["id"], "sso:alice@acme.example")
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
        old = ae.MAX_BYTES
        ae.MAX_BYTES = 1000
        try:
            with self.assertRaises(ae.AgentEvidenceError):  # a small gzip that inflates past the limit
                ae.parse(gzip.compress(b'{"Records": [' + b'{"a": 1},' * 500 + b'{}]}'), "bomb")
        finally:
            ae.MAX_BYTES = old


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
