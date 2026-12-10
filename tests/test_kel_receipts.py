# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Decision-log importer: OPA, Cedar, Amazon Verified Permissions and the
provisional AgentCore shape become valid KEL 0.2 action receipts that never
carry raw inputs. Fixtures in tests/fixtures/receipts are SYNTHETIC."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from tallyward.kel import core as kel
from tallyward.kel import receipts

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "receipts")
HAVE = kel.crypto_available()


def _imp(name, **kw):
    recs, skipped, raw = receipts.import_file(os.path.join(FIX, name), **kw)
    st = kel.new_statement(product="acme-gw", version="1", org="Acme", records=recs)
    return recs, skipped, raw, kel.validate_statement(st)


class ReceiptImportTest(unittest.TestCase):
    def test_fixtures_are_marked_synthetic(self):
        for n in os.listdir(FIX):
            if n.endswith((".json", ".jsonl")):
                self.assertIn("synthetic", n)
                for e in receipts.parse_entries(open(os.path.join(FIX, n), "rb").read()):
                    self.assertIs(e.get("synthetic"), True, n)

    def test_opa_decision_log(self):
        recs, skipped, raw, problems = _imp("opa-synthetic.jsonl")
        self.assertEqual(problems, [])
        self.assertEqual(skipped, [])
        a, d, s = recs
        self.assertEqual((a["decision"], a["outcome"]), ("allow", "unknown"))
        self.assertEqual((d["decision"], d["outcome"]), ("deny", "blocked"))
        self.assertEqual(a["actor"], {"type": "agent", "id": "support-bot", "platform": "opa"})
        self.assertEqual(a["on_behalf_of"], {"type": "human", "id": "alice@example.org"})
        self.assertEqual(a["resource"], {"kind": "mcp_tool", "id": "crm.update_ticket"})
        self.assertEqual(a["ran_at"], "2026-12-01T10:15:30.123Z")
        self.assertEqual(d["ran_at"], "2026-12-01T05:16:00.000Z")
        self.assertEqual(a["correlation_id"], "0af7651916cd43dd8448eb211c80319c")
        self.assertEqual(a["rule_version"], "opa:agents@r-2026-11-30")
        self.assertEqual(a["policy_ref"], "agents/tools/allow")
        self.assertEqual(a["enforcement_point"]["id"], "opa-sidecar-1")
        self.assertEqual(len(a["args_sha256"]), 64)
        self.assertEqual(d["data"]["redacted_by_source"], ["/input/args"])
        # a float in the input cannot be hashed canonically: no hash, and the record says why
        self.assertNotIn("args_sha256", s)
        self.assertIn("no floats", s["data"]["note"])
        self.assertEqual((s["actor"]["type"], s["on_behalf_of"]), ("service", None))
        self.assertEqual(s["rule_version"], "unversioned")
        self.assertEqual(a["evidence"][0]["sha256"], kel.sha256_hex(raw))

    def test_raw_inputs_never_copied(self):
        for name in os.listdir(FIX):
            if not name.endswith((".json", ".jsonl")):
                continue
            recs, _, _, _ = _imp(name)
            blob = json.dumps(recs)
            for secret in ("rm -rf", "closed", "contextMap", "\"sku\"", "amount"):
                self.assertNotIn(secret, blob, name)

    def test_cedar_pairs(self):
        recs, skipped, _, problems = _imp("cedar-synthetic.json")
        self.assertEqual((problems, skipped), ([], []))
        a, d = recs
        self.assertEqual(a["actor"]["type"], "agent")
        self.assertEqual(a["actor"]["id"], "travel-agent")
        self.assertEqual(a["on_behalf_of"]["type"], "human")
        self.assertEqual(a["on_behalf_of"]["id"], "bob")
        self.assertEqual(a["action"], "book_flight")
        self.assertEqual(a["policy_ref"], "policy-booking-limit")
        self.assertEqual(a["correlation_id"], "trace-cedar-0001")
        self.assertEqual(a["ran_at"], "2026-12-02T08:00:00.250Z")
        self.assertEqual((d["decision"], d["outcome"], d["on_behalf_of"]), ("deny", "blocked", None))
        self.assertTrue(d["correlation_id"].startswith("imported-"))

    def test_avp_error_and_agentcore_provisional(self):
        recs, _, _, problems = _imp("avp-synthetic.json")
        self.assertEqual(problems, [])
        self.assertEqual(recs[0]["decision"], "error")   # DENY with an error and no determining policy
        self.assertEqual(recs[0]["rule_version"], "avp:PSEXAMPLEabcdefg111111")
        self.assertEqual(recs[0]["resource"], {"kind": "Acme::Report", "id": "q4-board"})
        self.assertEqual(recs[0]["data"]["errors"], ["entity not found"])
        recs, _, _, problems = _imp("agentcore-synthetic.json")
        self.assertEqual(problems, [])
        r = recs[0]
        self.assertEqual(r["data"]["source_format"], "agentcore")
        self.assertIn("not verified", r["data"]["provisional_format"])
        self.assertEqual(r["action"], "InventoryTool__get_stock")
        self.assertEqual(r["enforcement_point"]["id"], "gw-acme-demo")
        self.assertEqual(r["correlation_id"], "req-7f3a")

    def test_bad_input_is_skipped_or_refused(self):
        recs, skipped = receipts.import_entries([{"what": 1}, {"decision_id": "x", "result": True,
                                                               "timestamp": "yesterday"}])
        self.assertEqual(recs, [])
        self.assertEqual(len(skipped), 2)
        with self.assertRaises(receipts.ReceiptImportError):
            receipts.parse_entries(b'{"a": 1}\n{oops\n')
        with self.assertRaises(receipts.ReceiptImportError):
            receipts.parse_entries(b"[1, 2]")
        with self.assertRaises(receipts.ReceiptImportError):
            receipts.import_entries([], fmt="nope")
        recs, skipped = receipts.import_entries([{"decision_id": str(i), "path": "p", "result": True,
                                                  "timestamp": 1764583200 + i} for i in range(5)], limit=3)
        self.assertEqual(len(recs), 3)
        self.assertIn("at most 3", skipped[0])
        self.assertTrue(recs[0]["ran_at"].startswith("2025-12-01T10:00:00"))

    def test_hostile_identifiers_are_sanitised(self):
        e = {"decision_id": "d\n1", "path": "a b", "timestamp": "2026-12-01T00:00:00Z", "result": True,
             "input": {"agent": "evil\x00agent" + "x" * 500, "action": "../../etc/passwd;rm", "tool": "t"}}
        recs, skipped = receipts.import_entries([e])
        st = kel.new_statement(product="acme-gw", version="1", org="Acme", records=recs)
        self.assertEqual(kel.validate_statement(st), [])
        self.assertLessEqual(len(recs[0]["actor"]["id"]), 200)

    @unittest.skipUnless(HAVE, "cryptography>=44 not installed")
    def test_cli_signs_a_bundle_that_verifies(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        keys = os.path.join(d, "keys")
        kel.keygen(keys, "acme-gw")
        out = os.path.join(d, "r.kel.json")
        with redirect_stdout(io.StringIO()) as so:
            rc = receipts.main([os.path.join(FIX, "opa-synthetic.jsonl"), "--keys", keys, "--producer", "acme-gw",
                                "--org", "Acme", "--out", out])
        self.assertEqual(rc, 0)
        self.assertIn("3 receipt(s)", so.getvalue())
        trust = kel.TrustStore.load(os.path.join(keys, kel.PUBLIC_FILE))
        r = kel.verify_bundle(kel.read_bundle(out), trust, evidence_dir=os.path.join(d, "evidence"),
                              require_evidence=True)
        self.assertTrue(r.ok, r.problems)
        self.assertTrue(all(x["kind"] == "action_receipt" for x in r.statement["records"]))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(receipts.main([os.path.join(FIX, "cedar-synthetic.json"), "--out",
                                            os.path.join(d, "st.json")]), 0)
        with redirect_stderr(io.StringIO()):
            self.assertEqual(receipts.main([os.path.join(FIX, "README.md")]), 2)


if __name__ == "__main__":
    unittest.main()
