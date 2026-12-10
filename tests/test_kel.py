# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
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


KEY_EPOCH = dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc)


def _keys(producer, **kw):
    d = tempfile.mkdtemp()
    kw.setdefault("now", KEY_EPOCH)
    kel.keygen(d, producer, **kw)
    return d, kel.load_signers(d, kw.get("passphrase"))


@unittest.skipUnless(HAVE, "cryptography>=44 not installed")
class KELTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kdir, cls.signers = _keys("tallyward")
        cls.odir, cls.other = _keys("keydue")
        cls.trust = kel.TrustStore()
        with open(os.path.join(cls.kdir, kel.PUBLIC_FILE), "rb") as fh:
            cls.trust.add_keys_doc(json.loads(fh.read()))
        with open(os.path.join(cls.odir, kel.PUBLIC_FILE), "rb") as fh:
            cls.trust.add_keys_doc(json.loads(fh.read()))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.kdir, ignore_errors=True)
        shutil.rmtree(cls.odir, ignore_errors=True)

    def statement(self, product="tallyward", n=1, **kw):
        recs = [kel.make_record(f"C-{i}", "a control", "pass", frameworks={"owasp_asi": ["ASI03"],
                                "eu_ai_act": ["Art. 15"]}, evidence=[kel.evidence_ref("e.json", b"{}")],
                                record_id=f"r-{i}") for i in range(n)]
        return kel.new_statement(product=product, version="1.0", org="Acme", records=recs, **kw)

    def bundle(self, st=None, signers=None):
        return kel.sign_bundle(st or self.statement(), signers or self.signers)

    def verify(self, b, **kw):
        raw = b if isinstance(b, bytes) else kel.dumps(b)
        return kel.verify_bundle(raw, self.trust, **kw)

    # ---------------------------------------------------------------- happy path
    def test_round_trip(self):
        r = self.verify(self.bundle())
        self.assertTrue(r.ok, r.problems)
        self.assertEqual(r.digest, kel.statement_digest(r.statement))
        self.assertTrue(r.to_dict()["ok"])

    def test_other_producer_with_own_key(self):
        st = self.statement("keydue")
        self.assertTrue(self.verify(kel.sign_bundle(st, self.other)).ok)

    def test_canonical_json_is_sorted_and_compact(self):
        self.assertEqual(kel.canonical_json({"b": 1, "a": [True, None, "x"]}), b'{"a":[true,null,"x"],"b":1}')
        with self.assertRaises(kel.KELError):
            kel.canonical_json({"a": 1.5})
        with self.assertRaises(kel.KELError):
            kel.canonical_json({"a": 2 ** 60})
        with self.assertRaises(kel.KELError):
            kel.canonical_json({"a": object()})

    # ---------------------------------------------------------------- adversarial
    def test_tampered_record_fails(self):
        b = self.bundle()
        b["statement"]["records"][0]["result"] = "fail"
        r = self.verify(b)
        self.assertFalse(r.ok)
        self.assertTrue(any("does not verify" in p for p in r.problems))

    def test_forged_signature_fails(self):
        b = self.bundle()
        forged = kel.Signer.generate("Ed25519")
        b["signatures"][0] = {"alg": "Ed25519", "kid": b["signatures"][0]["kid"],
                              "sig": kel.b64u(forged.sign(b"anything"))}
        self.assertFalse(self.verify(b).ok)

    def test_untrusted_key_fails(self):
        _, stranger = _keys("tallyward")
        r = self.verify(kel.sign_bundle(self.statement(), stranger))
        self.assertFalse(r.ok)
        self.assertTrue(any("not trusted" in p for p in r.problems))

    def test_wrong_producer_key_fails(self):
        # keydue's real key signs a bundle that claims to come from tallyward
        r = self.verify(kel.sign_bundle(self.statement("tallyward"), self.other))
        self.assertFalse(r.ok)
        self.assertTrue(any("wrong producer key" in p for p in r.problems))

    def test_missing_pq_signature_fails(self):
        b = self.bundle()
        b["signatures"] = [s for s in b["signatures"] if s["alg"] == "Ed25519"]
        r = self.verify(b)
        self.assertIn("no valid ML-DSA-65 signature (KEL requires Ed25519 AND ML-DSA-65)", r.problems)

    def test_algorithm_swap_fails(self):
        b = self.bundle()
        b["signatures"][0]["alg"], b["signatures"][1]["alg"] = b["signatures"][1]["alg"], b["signatures"][0]["alg"]
        self.assertFalse(self.verify(b).ok)

    def test_signature_bad_encoding_and_length(self):
        b = self.bundle()
        b["signatures"][0]["sig"] = "!!!"
        self.assertFalse(self.verify(b).ok)
        b = self.bundle()
        b["signatures"][0]["sig"] = kel.b64u(b"\x00" * 10)
        self.assertTrue(any("wrong length" in p for p in self.verify(b).problems))
        b = self.bundle()
        b["signatures"] = "nope"
        self.assertFalse(self.verify(b).ok)
        b["signatures"] = [{"alg": "Ed25519"}]
        self.assertTrue(any("malformed" in p for p in self.verify(b).problems))

    def test_schema_downgrade_outer_version(self):
        b = self.bundle()
        b["kel_version"] = "0.0"
        r = self.verify(b)
        self.assertTrue(any("unsupported or downgraded" in p for p in r.problems))

    def test_schema_downgrade_mismatch(self):
        b = self.bundle()
        st = copy.deepcopy(b["statement"])
        st["kel_version"] = "0.9"
        b2 = {**b, "statement": st}
        self.assertTrue(any("not supported" in p for p in self.verify(b2).problems))
        # a 0.2 statement relabelled 0.1 on the outside: refused, never read as 0.1
        b3 = {**b, "kel_version": "0.1"}
        r = self.verify(b3)
        self.assertFalse(r.ok)
        self.assertTrue(any("does not match" in p for p in r.problems), r.problems)

    def test_unknown_fields_rejected(self):
        b = self.bundle()
        b["extra"] = 1
        self.assertTrue(any("unknown field" in p for p in self.verify(b).problems))
        st = self.statement()
        st["records"][0]["approved_by_auditor"] = True
        with self.assertRaises(kel.KELError):
            kel.sign_bundle(st, self.signers)

    def test_oversize_bundle_rejected_before_parse(self):
        r = kel.verify_bundle(b" " * (kel.MAX_BUNDLE_BYTES + 1), self.trust)
        self.assertIn("larger than", r.problems[0])

    def test_too_many_records_rejected(self):
        st = self.statement()
        st["records"] = st["records"] * (kel.MAX_RECORDS + 1)
        self.assertTrue(any("1..2000" in p for p in kel.validate_statement(st)))

    def test_oversize_data_rejected(self):
        st = self.statement()
        st["records"][0]["data"] = {"blob": "x" * (kel.MAX_DATA_BYTES + 10)}
        self.assertTrue(any("larger than" in p for p in kel.validate_statement(st)))

    def test_malformed_json(self):
        for raw in (b"not json", b"[1,2]", b'{"kel":"keelhold-evidence-link","kel":"x"}', b'{"a": NaN}',
                    b'{"a": 1.5}', b'{"kel":"other"}'):
            self.assertFalse(kel.verify_bundle(raw, self.trust).ok, raw)
        self.assertFalse(kel.verify_bundle("text", self.trust).ok)

    def test_replay_same_bundle(self):
        g = kel.ReplayGuard()
        b = self.bundle()
        r = self.verify(b, replay=g)
        self.assertTrue(r.ok)
        g.accept(r.statement, r.digest)
        r2 = self.verify(b, replay=g)
        self.assertTrue(any(p.startswith("replay") for p in r2.problems))
        g2 = kel.ReplayGuard(json.loads(json.dumps(g.to_state())))
        self.assertFalse(self.verify(b, replay=g2).ok)

    def test_replay_bundle_id_reuse(self):
        g = kel.ReplayGuard()
        st = self.statement()
        r = self.verify(kel.sign_bundle(st, self.signers), replay=g)
        g.accept(r.statement, r.digest)
        st2 = copy.deepcopy(st)
        st2["records"][0]["summary"] = "different"
        r2 = self.verify(kel.sign_bundle(st2, self.signers), replay=g)
        self.assertTrue(any("different content" in p for p in r2.problems))

    def test_rollback_older_bundle(self):
        g = kel.ReplayGuard()
        now = dt.datetime.now(dt.timezone.utc)
        new = kel.sign_bundle(self.statement(issued_at=now), self.signers)
        old = kel.sign_bundle(self.statement(issued_at=now - dt.timedelta(days=2)), self.signers)
        r = self.verify(new, replay=g)
        g.accept(r.statement, r.digest)
        self.assertTrue(any("rollback" in p for p in self.verify(old, replay=g).problems))
        # a different scope is a different stream
        other = kel.sign_bundle(self.statement(issued_at=now - dt.timedelta(days=2), scope="eu"), self.signers)
        self.assertTrue(self.verify(other, replay=g).ok)

    def test_expired_and_future(self):
        now = dt.datetime.now(dt.timezone.utc)
        old = kel.sign_bundle(self.statement(issued_at=now - dt.timedelta(days=100), validity_days=30), self.signers)
        self.assertTrue(any("expired" in p for p in self.verify(old).problems))
        self.assertTrue(self.verify(old, now=now - dt.timedelta(days=99)).ok)
        fut = kel.sign_bundle(self.statement(issued_at=now + dt.timedelta(days=1)), self.signers)
        self.assertTrue(any("future" in p for p in self.verify(fut).problems))

    def test_validity_rules(self):
        st = self.statement(validity_days=kel.MAX_VALIDITY_DAYS + 1)
        self.assertTrue(any("longer than" in p for p in kel.validate_statement(st)))
        st = self.statement()
        st["expires_at"] = st["issued_at"]
        self.assertTrue(any("after issued_at" in p for p in kel.validate_statement(st)))

    def test_field_validation(self):
        st = self.statement()
        r = st["records"][0]
        r["result"] = "maybe"
        r["severity"] = "huge"
        r["frameworks"]["owasp_asi"] = ["ASI11"]
        r["actor"]["type"] = "robot"
        r["evidence"][0]["sha256"] = "abc"
        r["evidence"][0]["size"] = -1
        r["ran_at"] = "yesterday"
        r["title"] = "bad\x00title"
        st["producer"]["product"] = "Bad Name"
        st["previous"] = "zz"
        p = " | ".join(kel.validate_statement(st))
        for needle in ("result must be", "severity must be", "owasp_asi", "actor.type", "sha256", "size must",
                       "ran_at", "control characters", "producer.product", "previous"):
            self.assertIn(needle, p)
        st2 = self.statement(n=2)
        st2["records"][1]["record_id"] = st2["records"][0]["record_id"]
        self.assertTrue(any("not unique" in x for x in kel.validate_statement(st2)))
        self.assertEqual(kel.validate_statement("x"), ["statement must be an object"])

    def test_evidence_check(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        b = self.bundle()
        r = self.verify(b, evidence_dir=d)
        self.assertTrue(r.ok)
        self.assertTrue(r.warnings)
        self.assertFalse(self.verify(b, evidence_dir=d, require_evidence=True).ok)
        h = kel.sha256_hex(b"{}")
        with open(os.path.join(d, h), "wb") as fh:
            fh.write(b"{}")
        self.assertTrue(self.verify(b, evidence_dir=d, require_evidence=True).ok)
        with open(os.path.join(d, h), "wb") as fh:
            fh.write(b"[]")
        self.assertTrue(any("does not match" in p for p in self.verify(b, evidence_dir=d).problems))
        with open(os.path.join(d, h), "wb") as fh:
            fh.write(b"{ }")
        self.assertTrue(any("size differs" in p for p in self.verify(b, evidence_dir=d).problems))

    # ---------------------------------------------------------------- keys and trust
    def test_trust_store_rules(self):
        with open(os.path.join(self.kdir, kel.PUBLIC_FILE), "rb") as fh:
            doc = json.loads(fh.read())
        t = kel.TrustStore()
        t.add_keys_doc(doc)
        stolen = dict(doc, producer="keydue")
        with self.assertRaises(kel.KELError):
            t.add_keys_doc(stolen)
        bad = copy.deepcopy(doc)
        bad["keys"][0]["kid"] = "ed25519:" + "0" * 32
        with self.assertRaises(kel.KELError):
            kel.TrustStore().add_keys_doc(bad)
        bad = copy.deepcopy(doc)
        bad["keys"][0]["public_key"] = kel.b64u(b"short")
        with self.assertRaises(kel.KELError):
            kel.TrustStore().add_keys_doc(bad)
        for junk in ({"format": "x"}, dict(doc, producer="BAD!"), dict(doc, keys=[{"alg": "RSA"}])):
            with self.assertRaises(kel.KELError):
                kel.TrustStore().add_keys_doc(junk)
        t2 = kel.TrustStore.from_doc(t.to_doc())
        self.assertEqual(t2.producers(), ["tallyward"])
        self.assertEqual(kel.TrustStore.from_doc(doc).producers(), ["tallyward"])
        with self.assertRaises(kel.KELError):
            kel.TrustStore.from_doc({"format": "nope"})

    def test_keygen_never_overwrites_and_needs_both_keys(self):
        with self.assertRaises(FileExistsError):
            kel.keygen(self.kdir, "tallyward")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with self.assertRaises(kel.KELError):
            kel.load_signers(d)
        with self.assertRaises(kel.KELError):
            kel.keygen(os.path.join(d, "x"), "Not Valid")
        with self.assertRaises(kel.KELError):
            kel.Signer.generate("RSA")
        with self.assertRaises(kel.KELError):
            kel.sign_bundle(self.statement(), self.signers[:1])

    def test_blob_signature(self):
        sig = kel.sign_blob(b"data", self.signers, "tallyward", "SUMS")
        self.assertEqual(kel.verify_blob(b"data", sig, self.trust, "tallyward"), [])
        self.assertTrue(kel.verify_blob(b"datA", sig, self.trust, "tallyward"))
        self.assertTrue(kel.verify_blob(b"data", sig, self.trust, "keydue"))
        self.assertTrue(kel.verify_blob(b"data", {"format": "x"}, self.trust, "tallyward"))
        other = kel.sign_blob(b"data", self.other, "tallyward", "SUMS")
        self.assertTrue(kel.verify_blob(b"data", other, self.trust, "tallyward"))

    def test_base64_and_timestamps(self):
        with self.assertRaises(ValueError):
            kel.unb64u("a")
        with self.assertRaises(ValueError):
            kel.unb64u("AB")  # non-zero trailing bits
        with self.assertRaises(kel.KELError):
            kel.parse_ts("2026-01-01")
        self.assertEqual(kel.ts(dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.timezone.utc)), "2026-01-02T03:04:05Z")

    def test_standalone_cli(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        good = os.path.join(d, "good.kel.json")
        with open(good, "wb") as fh:
            fh.write(kel.dumps(self.bundle()))
        bad = os.path.join(d, "bad.kel.json")
        b = self.bundle()
        b["statement"]["subject"]["org"] = "Evil"
        with open(bad, "wb") as fh:
            fh.write(kel.dumps(b))
        trust = os.path.join(d, "trust.json")
        with open(trust, "wb") as fh:
            fh.write(kel.dumps(self.trust.to_doc()))
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(kel.main([good, "--trust", trust]), 0)
            self.assertEqual(kel.main([good, good, "--trust", trust]), 1)  # duplicate id
            self.assertEqual(kel.main([good, bad, os.path.join(d, "missing"), "--trust", trust]), 1)
            self.assertEqual(kel.main([good, "--trust", os.path.join(d, "nope.json")]), 2)
            self.assertEqual(kel.main([good, "--trust", trust, "--at", "2099-01-01T00:00:00Z"]), 1)
        self.assertIn("OK", buf.getvalue())
        self.assertIn("duplicate bundle id", buf.getvalue())


class SchemaFileTest(unittest.TestCase):
    @staticmethod
    def load(name):
        with open(os.path.join(os.path.dirname(kel.__file__), name), encoding="utf-8") as fh:
            return json.load(fh)

    def test_schema_matches_validator_fields(self):
        s = self.load("kel-0.1.schema.json")
        self.assertEqual(s["properties"]["kel_version"]["enum"], ["0.1"])
        rec = s["$defs"]["record"]
        self.assertEqual(set(rec["properties"]["result"]["enum"]), set(kel.RESULTS))
        self.assertEqual(set(rec["properties"]["frameworks"]["required"]), set(kel.FRAMEWORK_KEYS))
        self.assertEqual(rec["properties"]["evidence"]["maxItems"], kel.MAX_EVIDENCE_PER_RECORD)
        self.assertEqual(s["$defs"]["statement"]["properties"]["records"]["maxItems"], kel.MAX_RECORDS)

    def test_schema_02_matches_validator_fields(self):
        s = self.load("kel-0.2.schema.json")
        self.assertEqual(s["properties"]["kel_version"]["const"], kel.KEL_VERSION)
        d = s["$defs"]
        cc, ar = d["control_check"], d["action_receipt"]
        self.assertEqual(set(cc["required"]), set(kel._CC_REQ) | {"kind", "rule_version"})
        self.assertEqual(set(cc["properties"]), set(kel._CC_REQ) | {"kind", "rule_version", "severity", "data",
                                                                     "correlation_id"})
        self.assertEqual(set(ar["required"]), set(kel._AR_REQ))
        self.assertEqual(set(ar["properties"]), set(kel._AR_REQ) | set(kel._AR_OPT))
        self.assertEqual(ar["properties"]["decision"]["enum"], list(kel.DECISIONS))
        self.assertEqual(ar["properties"]["outcome"]["enum"], list(kel.OUTCOMES))
        self.assertEqual(d["party"]["properties"]["type"]["enum"], list(kel.ACTOR_TYPES_V02))
        self.assertEqual(d["principal"]["properties"]["type"]["enum"], list(kel.PRINCIPAL_TYPES))
        self.assertEqual(d["frameworks"]["maxProperties"], kel.MAX_FRAMEWORK_NAMESPACES)
        self.assertEqual(d["frameworks"]["propertyNames"]["pattern"], kel._NS.pattern)
        self.assertEqual(d["correlation"]["pattern"], kel._CORR.pattern)
        self.assertEqual(d["timestamp_ms"]["pattern"], kel._TS_MS.pattern)


if __name__ == "__main__":
    unittest.main()
