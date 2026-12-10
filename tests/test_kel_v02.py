# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""KEL 0.2 (namespaced frameworks, rule_version, correlation ids, action
receipts, version negotiation), key handling (encrypted keys, key validity,
revocation) and chain verification."""
import copy
import datetime as dt
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout

from tallyward.kel import core as kel

HAVE = kel.crypto_available()
EPOCH = dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc)
NOW = dt.datetime(2026, 12, 10, tzinfo=dt.timezone.utc)


def _keys(producer, **kw):
    d = tempfile.mkdtemp()
    kw.setdefault("now", EPOCH)
    kel.keygen(d, producer, **kw)
    return d


def _trust(*dirs):
    t = kel.TrustStore()
    for d in dirs:
        with open(os.path.join(d, kel.PUBLIC_FILE), "rb") as fh:
            t.add_keys_doc(kel.strict_loads(fh.read()))
    return t


def receipt(**kw):
    args = dict(actor={"type": "agent", "id": "agent-42", "platform": "bedrock"},
                on_behalf_of={"type": "human", "id": "alice@example.org"},
                resource={"kind": "mcp_tool", "id": "crm.update_record"}, action="tools/call", decision="allow",
                outcome="success", correlation_id="4bf92f3577b34da6a3ce929d0e0e4736", rule_version="policy/7",
                ran_at="2026-12-01T10:00:00.123Z", record_id="rc-1", args={"id": 7, "field": "email"},
                policy_ref="cedar:policy/allow-crm-write", frameworks={"aiuc-1": ["E015"], "owasp_asi": ["ASI02"]})
    args.update(kw)
    return kel.make_receipt(**args)


@unittest.skipUnless(HAVE, "cryptography>=44 not installed")
class V02Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kdir = _keys("tallyward")
        cls.signers = kel.load_signers(cls.kdir)
        cls.trust = _trust(cls.kdir)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.kdir, ignore_errors=True)

    def test_blob_verifier_refuses_malformed_input_without_raising(self):
        good = kel.sign_blob(b"x", self.signers, "tallyward", "SUMS")
        self.assertEqual(kel.verify_blob(b"x", good, self.trust, "tallyward"), [])
        bad_values = {"format_version": [2, "1", True, None, 1.0], "signatures": [None, 5, "ab", {}, [], [1] * 9],
                      "name": [None, 7, "", "a\x00b", "n" * 201], "sha256": [None, 3, "ABC"]}
        for field, values in bad_values.items():
            for v in values:
                doc = dict(good, **{field: v})
                with self.subTest(field=field, value=repr(v)[:30]):
                    problems = kel.verify_blob(b"x", doc, self.trust, "tallyward")
                    self.assertTrue(problems)
                    self.assertTrue(all(isinstance(p, str) for p in problems))
        for entry in (None, 1, {"alg": "Ed25519"}, {"alg": 1, "kid": 2, "sig": 3},
                      {"alg": "RSA", "kid": "k", "sig": "AA"}):
            doc = dict(good, signatures=[entry])
            self.assertTrue(kel.verify_blob(b"x", doc, self.trust, "tallyward"))
        no_version = {k: v for k, v in good.items() if k != "format_version"}
        self.assertIn("format_version", kel.verify_blob(b"x", no_version, self.trust, "tallyward")[0])
        unknown = kel.verify_blob(b"x", dict(good, format_version=2), self.trust, "tallyward")
        self.assertIn("unsupported blob signature format_version 2", unknown[0])
        one_half = dict(good, signatures=[s for s in good["signatures"] if s["alg"] == "Ed25519"])
        self.assertTrue(any("no valid ML-DSA-65" in p for p in kel.verify_blob(b"x", one_half, self.trust, "tallyward")))

    def st(self, records=None, version=kel.KEL_VERSION, **kw):
        if records is None:
            records = [kel.make_record("C-1", "a control", "pass", record_id="r-1", kel_version=version,
                                       frameworks={"owasp_asi": ["ASI03"]},
                                       **({} if version == "0.1" else {"rule_version": "rules@1"}))]
        kw.setdefault("issued_at", NOW - dt.timedelta(days=1))
        return kel.new_statement(product="tallyward", version="1", org="Acme", records=records, kel_version=version,
                                 **kw)

    def verify(self, b, **kw):
        kw.setdefault("now", NOW)
        return kel.verify_bundle(kel.dumps(b), self.trust, **kw)

    # ---------------------------------------------------------------- format
    def test_v02_control_check_round_trip(self):
        rec = kel.make_record("C-1", "t", "fail", rule_version="tallyward-controls@sha256:abcd",
                              correlation_id="run-2026-12-01", ran_at="2026-12-01T00:00:00.500Z",
                              frameworks={"soc2-tsc": ["CC7.2"], "aiuc-1": ["E015"], "eu_ai_act": [],
                                          "iso-27001": ["A.8.15"]})
        self.assertEqual(rec["kind"], "control_check")
        self.assertNotIn("eu_ai_act", rec["frameworks"])  # empty namespaces are dropped
        b = kel.sign_bundle(self.st([rec]), self.signers)
        self.assertEqual(b["kel_version"], "0.2")
        r = self.verify(b)
        self.assertTrue(r.ok, r.problems)
        v = kel.record_view(r.statement["records"][0])
        self.assertEqual(v["frameworks"]["soc2-tsc"], ["CC7.2"])
        self.assertEqual(v["frameworks"]["owasp_aics"], [])
        self.assertEqual(v["rule_version"], "tallyward-controls@sha256:abcd")

    def test_action_receipt_round_trip(self):
        rc = receipt()
        self.assertEqual(rc["args_sha256"], kel.sha256_hex(kel.canonical_json({"id": 7, "field": "email"})))
        self.assertNotIn("args", rc)
        auto = receipt(record_id="rc-2", on_behalf_of=None, decision="deny", outcome="blocked",
                       parent_id="rc-1", enforcement_point={"type": "service", "id": "gateway-1"})
        r = self.verify(kel.sign_bundle(self.st([rc, auto]), self.signers))
        self.assertTrue(r.ok, r.problems)
        v = kel.record_view(r.statement["records"][1])
        self.assertEqual((v["kind"], v["result"], v["control_id"]), ("action_receipt", "warn", "receipt:tools/call"))
        self.assertIn("agent-42", v["title"])

    def test_receipt_field_rules(self):
        bad = receipt(decision="maybe", outcome="done", correlation_id="has space", args_sha256="xyz", args=None)
        bad["on_behalf_of"] = {"type": "robot", "id": "x"}
        bad["actor"]["type"] = "daemon"
        bad["ran_at"] = "2026-12-01T10:00:00.12Z"
        bad["raw_prompt"] = "never stored"
        p = " | ".join(kel.validate_statement(self.st([bad])))
        for needle in ("decision must be", "outcome must be", "correlation_id", "args_sha256",
                       "on_behalf_of.type", "actor.type", "ran_at", "unknown field(s) ['raw_prompt']"):
            self.assertIn(needle, p)
        missing = receipt()
        del missing["correlation_id"]
        self.assertTrue(any("missing ['correlation_id']" in x for x in kel.validate_statement(self.st([missing]))))
        st = self.st([receipt()])
        st["records"][0]["kind"] = "other"
        self.assertTrue(any("kind must be" in x for x in kel.validate_statement(st)))
        st["records"] = ["not a record"]
        self.assertTrue(any("must be an object" in x for x in kel.validate_statement(st)))

    def test_framework_namespaces(self):
        rec = kel.make_record("C", "t", "pass", rule_version="r")
        rec["frameworks"] = {"Bad NS": ["x"]}
        self.assertTrue(any("namespace" in p for p in kel.validate_statement(self.st([rec]))))
        rec["frameworks"] = {f"ns{i}": ["x"] for i in range(kel.MAX_FRAMEWORK_NAMESPACES + 1)}
        self.assertTrue(any("namespaces" in p for p in kel.validate_statement(self.st([rec]))))
        rec["frameworks"] = {"owasp_asi": ["ASI11"], "aiuc-1": "E015"}
        p = " | ".join(kel.validate_statement(self.st([rec])))
        self.assertIn("owasp_asi", p)
        self.assertIn("aiuc-1 must be a list", p)
        with self.assertRaises(kel.KELError):
            kel.make_record("C", "t", "pass", frameworks={"aiuc-1": ["E015"]}, kel_version="0.1")
        with self.assertRaises(kel.KELError):
            kel.make_record("C", "t", "pass", rule_version="r", kel_version="0.1")

    def test_v02_record_needs_rule_version_and_kind(self):
        rec = kel.make_record("C", "t", "pass")
        self.assertEqual(rec["rule_version"], "unversioned")
        del rec["rule_version"]
        self.assertTrue(any("rule_version" in p for p in kel.validate_statement(self.st([rec]))))
        # a 0.1-shaped record inside a 0.2 statement is refused
        old = kel.make_record("C", "t", "pass", kel_version="0.1")
        self.assertTrue(kel.validate_statement(self.st([old])))
        # and a 0.2 record inside a 0.1 statement is refused
        self.assertTrue(kel.validate_statement(self.st([kel.make_record("C", "t", "pass")], version="0.1")))

    # ---------------------------------------------------------------- versions
    def test_v01_bundles_still_verify(self):
        b = kel.sign_bundle(self.st(version="0.1"), self.signers)
        self.assertEqual(b["kel_version"], "0.1")
        self.assertTrue(self.verify(b).ok)

    def test_v01_only_verifier_refuses_v02(self):
        b = kel.sign_bundle(self.st(), self.signers)
        r = self.verify(b, accept_versions=("0.1",))
        self.assertFalse(r.ok)
        self.assertIn("unsupported or downgraded", r.problems[0])

    def test_min_version_refuses_v01(self):
        b = kel.sign_bundle(self.st(version="0.1"), self.signers)
        r = self.verify(b, min_version="0.2")
        self.assertIn("downgrade refused", r.problems[0])

    def test_signature_cannot_move_between_versions(self):
        # Build identical statements under 0.1 and 0.2 rules is impossible (records differ), so check
        # the domain directly: a 0.1-domain signature over the 0.2 payload must not verify.
        st = self.st()
        payload = kel.canonical_json(st)
        sigs = [{"alg": s.alg, "kid": s.kid,
                 "sig": kel.b64u(s.sign(kel.signing_message(payload, s.alg, s.kid, "statement", "0.1")))}
                for s in self.signers]
        r = self.verify({"kel": kel.KEL_MAGIC, "kel_version": "0.2", "statement": st, "signatures": sigs})
        self.assertFalse(r.ok)
        self.assertTrue(any("does not verify" in p for p in r.problems))
        with self.assertRaises(kel.KELError):
            kel.signing_message(b"x", "Ed25519", "k", "statement", "9.9")

    def test_replay_guard_refuses_version_downgrade_on_a_stream(self):
        g = kel.ReplayGuard()
        new = kel.sign_bundle(self.st(), self.signers)
        r = self.verify(new, replay=g)
        g.accept(r.statement, r.digest)
        old = kel.sign_bundle(self.st(version="0.1", issued_at=NOW - dt.timedelta(hours=1)), self.signers)
        r2 = self.verify(old, replay=g)
        self.assertTrue(any("version downgrade" in p for p in r2.problems), r2.problems)
        g2 = kel.ReplayGuard(json.loads(json.dumps(g.to_state())))
        self.assertEqual(g2.versions, g.versions)
        other_scope = kel.sign_bundle(self.st(version="0.1", scope="eu", issued_at=NOW - dt.timedelta(hours=1)),
                                      self.signers)
        self.assertTrue(self.verify(other_scope, replay=g).ok)

    def test_ts_ms(self):
        t = dt.datetime(2026, 1, 2, 3, 4, 5, 678901, tzinfo=dt.timezone.utc)
        self.assertEqual(kel.ts_ms(t), "2026-01-02T03:04:05.678Z")
        self.assertEqual(kel.parse_ts_ms("2026-01-02T03:04:05.678Z").microsecond, 678000)
        self.assertEqual(kel.parse_ts_ms("2026-01-02T03:04:05Z").microsecond, 0)
        with self.assertRaises(kel.KELError):
            kel.parse_ts_ms("2026-01-02T03:04:05.6Z")


@unittest.skipUnless(HAVE, "cryptography>=44 not installed")
class KeyHandlingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def bundle(self, signers, issued=NOW - dt.timedelta(days=1)):
        st = kel.new_statement(product="tallyward", version="1", org="Acme", issued_at=issued,
                               records=[kel.make_record("C", "t", "pass", rule_version="r")])
        return kel.sign_bundle(st, signers)

    def test_encrypted_keys_round_trip(self):
        d = os.path.join(self.tmp, "k")
        kel.keygen(d, "tallyward", passphrase="correct horse", now=EPOCH)
        with open(os.path.join(d, "ed25519.pem"), "rb") as fh:
            self.assertIn(b"ENCRYPTED PRIVATE KEY", fh.read())
        old = os.environ.pop(kel.PASSPHRASE_ENV, None)
        try:
            with self.assertRaises(kel.KELError) as ctx:
                kel.load_signers(d)
            self.assertIn("passphrase-encrypted", str(ctx.exception))
            with self.assertRaises(kel.KELError):
                kel.load_signers(d, passphrase="wrong")
            signers = kel.load_signers(d, passphrase="correct horse")
            self.assertTrue(kel.verify_bundle(kel.dumps(self.bundle(signers)), _trust(d), now=NOW).ok)
            os.environ[kel.PASSPHRASE_ENV] = "correct horse"
            self.assertEqual(len(kel.load_signers(d)), 2)
        finally:
            if old is None:
                del os.environ[kel.PASSPHRASE_ENV]
            else:
                os.environ[kel.PASSPHRASE_ENV] = old
        self.assertFalse(any("not passphrase-encrypted" in w for w in kel.key_file_warnings(d)))

    def test_plain_keys_warn_and_reject_stray_passphrase(self):
        d = _keys("tallyward")
        self.addCleanup(shutil.rmtree, d, True)
        warnings = kel.key_file_warnings(d)
        self.assertTrue(any("not passphrase-encrypted" in w for w in warnings))
        if os.name == "nt":
            self.assertTrue(any("Windows" in w for w in warnings))
        with open(os.path.join(d, "ed25519.pem"), "rb") as fh:
            with self.assertRaises(kel.KELError):
                kel.Signer.from_pem(fh.read(), "unexpected")

    def test_key_metadata_expired_and_not_yet_created(self):
        d = _keys("tallyward", valid_days=30)
        self.addCleanup(shutil.rmtree, d, True)
        signers = kel.load_signers(d)
        trust = _trust(d)
        meta = trust.key_meta(signers[0].kid)
        self.assertEqual((meta["created"], meta["expires"]), ("2020-01-01T00:00:00Z", "2020-01-31T00:00:00Z"))
        r = kel.verify_bundle(kel.dumps(self.bundle(signers)), trust, now=NOW)
        self.assertTrue(any("expired at 2020-01-31" in p for p in r.problems), r.problems)
        ok = self.bundle(signers, issued=dt.datetime(2020, 1, 10, tzinfo=dt.timezone.utc))
        self.assertTrue(kel.verify_bundle(kel.dumps(ok), trust, now=dt.datetime(2020, 1, 11, tzinfo=dt.timezone.utc)).ok)
        early = self.bundle(signers, issued=dt.datetime(2019, 6, 1, tzinfo=dt.timezone.utc))
        r = kel.verify_bundle(kel.dumps(early), trust, now=dt.datetime(2019, 6, 2, tzinfo=dt.timezone.utc))
        self.assertTrue(any("was created at" in p for p in r.problems), r.problems)
        doc = trust.to_doc()
        self.assertEqual(doc["format_version"], 2)
        self.assertEqual(kel.TrustStore.from_doc(doc).key_meta(signers[0].kid), meta)

    def test_revoked_key_refused(self):
        d = _keys("tallyward")
        self.addCleanup(shutil.rmtree, d, True)
        signers = kel.load_signers(d)
        trust = _trust(d)
        b = kel.dumps(self.bundle(signers))
        self.assertTrue(kel.verify_bundle(b, trust, now=NOW).ok)
        trust.revoke(signers[1].kid, "2026-11-01T00:00:00Z", "key compromise")
        r = kel.verify_bundle(b, trust, now=NOW)
        self.assertTrue(any("is revoked since 2026-11-01" in p and "key compromise" in p for p in r.problems))
        sums = kel.sign_blob(b"x", signers, "tallyward", "SUMS")
        self.assertTrue(any("revoked" in p for p in kel.verify_blob(b"x", sums, trust, "tallyward")))
        # revocation survives a save and load, and can come from the producer's own keys file
        t2 = kel.TrustStore.from_doc(json.loads(json.dumps(trust.to_doc())))
        self.assertTrue(t2.is_revoked(signers[1].kid))
        with open(os.path.join(d, kel.PUBLIC_FILE), "rb") as fh:
            doc = kel.strict_loads(fh.read())
        doc["revoked"] = [{"kid": signers[0].kid, "reason": "rotated"}]
        self.assertTrue(kel.TrustStore.from_doc(doc).is_revoked(signers[0].kid))
        for bad in ([{"kid": 5}], "x", [{"kid": "k", "extra": 1}], [{"kid": "k", "revoked_at": "yesterday"}]):
            with self.assertRaises(kel.KELError):
                kel.TrustStore.from_doc(dict(doc, revoked=bad))

    def test_keys_doc_v2_rules(self):
        d = _keys("tallyward")
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, kel.PUBLIC_FILE), "rb") as fh:
            doc = kel.strict_loads(fh.read())
        self.assertEqual(doc["format_version"], 2)
        bad = copy.deepcopy(doc)
        bad["keys"][0]["owner"] = "x"
        with self.assertRaises(kel.KELError):
            kel.TrustStore().add_keys_doc(bad)
        v1 = copy.deepcopy(bad)
        v1["format_version"] = 1  # format 1 documents from older producers keep working
        kel.TrustStore().add_keys_doc(v1)
        bad = copy.deepcopy(doc)
        bad["keys"][0]["expires"] = "2019-01-01T00:00:00Z"
        with self.assertRaises(kel.KELError):
            kel.TrustStore().add_keys_doc(bad)


@unittest.skipUnless(HAVE, "cryptography>=44 not installed")
class ChainTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kdir = _keys("tallyward")
        cls.signers = kel.load_signers(cls.kdir)
        cls.trust = _trust(cls.kdir)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.kdir, ignore_errors=True)

    def chain(self, n=4, scope=None):
        out, prev = [], None
        for i in range(n):
            st = kel.new_statement(product="tallyward", version="1", org="Acme", previous=prev, scope=scope,
                                   issued_at=NOW - dt.timedelta(days=n - i),
                                   records=[kel.make_record("C", "t", "pass", rule_version="r")])
            prev = kel.statement_digest(st)
            out.append(st)
        return out

    def test_good_chain(self):
        c = kel.verify_chain(self.chain(), ordered=True, require_genesis=True)
        self.assertTrue(c["ok"], c["problems"])
        s = c["streams"]["tallyward|Acme|"]
        self.assertEqual((s["length"], s["linked"]), (4, 4))

    def test_deleted_bundle_is_a_missing_link(self):
        ch = self.chain()
        c = kel.verify_chain([ch[0], ch[1], ch[3]])
        self.assertFalse(c["ok"])
        self.assertTrue(any("missing link" in p for p in c["problems"]))

    def test_deleted_first_bundle(self):
        ch = self.chain()
        c = kel.verify_chain(ch[1:])
        self.assertTrue(c["ok"])
        self.assertTrue(c["notes"])
        self.assertFalse(kel.verify_chain(ch[1:], require_genesis=True)["ok"])

    def test_fork(self):
        ch = self.chain(2)
        twin = kel.new_statement(product="tallyward", version="1", org="Acme", previous=ch[1]["previous"],
                                 issued_at=NOW, records=[kel.make_record("C", "t", "fail", rule_version="r")])
        c = kel.verify_chain(ch + [twin])
        self.assertTrue(any("fork" in p for p in c["problems"]), c["problems"])

    def test_restart(self):
        ch = self.chain(2)
        fresh = self.chain(1)[0]
        fresh["issued_at"] = kel.ts(NOW)
        c = kel.verify_chain(ch + [fresh])
        self.assertTrue(any("restarted" in p for p in c["problems"]), c["problems"])

    def test_reorder(self):
        ch = self.chain(3)
        self.assertTrue(kel.verify_chain([ch[1], ch[0], ch[2]])["ok"])  # order is not required by default
        c = kel.verify_chain([ch[1], ch[0], ch[2]], ordered=True)
        self.assertTrue(any("not in chain order" in p for p in c["problems"]))

    def test_backdated_child(self):
        ch = self.chain(2)
        ch[1]["issued_at"] = kel.ts(NOW - dt.timedelta(days=30))
        c = kel.verify_chain(ch)
        self.assertTrue(any("issued before its predecessor" in p for p in c["problems"]))

    def test_duplicate_and_streams(self):
        ch = self.chain(2)
        eu = self.chain(2, scope="eu")
        c = kel.verify_chain(ch + eu + [ch[0]])
        self.assertTrue(any("more than once" in p for p in c["problems"]))
        self.assertEqual(set(c["streams"]), {"tallyward|Acme|", "tallyward|Acme|eu"})

    def test_cli_chain(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        paths = []
        for i, st in enumerate(self.chain(3)):
            p = os.path.join(d, f"{i}.kel.json")
            with open(p, "wb") as fh:
                fh.write(kel.dumps(kel.sign_bundle(st, self.signers)))
            paths.append(p)
        trust = os.path.join(d, "trust.json")
        with open(trust, "wb") as fh:
            fh.write(kel.dumps(self.trust.to_doc()))
        at = ["--at", kel.ts(NOW)]
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(kel.main(paths + ["--trust", trust, "--chain", "--require-genesis"] + at), 0)
            self.assertEqual(kel.main([paths[0], paths[2], "--trust", trust, "--chain"] + at), 1)
            self.assertEqual(kel.main([paths[1], paths[0], paths[2], "--trust", trust, "--chain"] + at), 1)
            self.assertEqual(kel.main(paths + ["--trust", trust, "--min-version", "0.2"] + at), 0)
        out = buf.getvalue()
        self.assertIn("missing link", out)
        self.assertIn("not in chain order", out)


if __name__ == "__main__":
    unittest.main()
