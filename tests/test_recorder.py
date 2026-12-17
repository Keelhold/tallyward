# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Flight recorder core: receipts, Merkle checkpoints, crash safety, tamper and truncation detection,
signer process, RFC 3161 hook, offline bundle and the extended verifier."""
import contextlib
import hashlib
import io
import json
import os
import socket
import threading
import unittest

from tallyward.kel import core as kel
from tallyward.kel import tlog
from tallyward.recorder import Recorder, RecorderError, ToolDenied, aims_view, common as c, tsa
from tallyward.recorder.bundle import export_bundle, is_flight_bundle, verify_bundle_dir, verify_store_dir
from tallyward.recorder.signer import RemoteSink, SignerServer, serve_stream, parse_address
from tallyward.recorder.store import RecorderCore, RunSealed, StoreLocked, check_record

from recorder_fakes import FakeCA, FakeTSA, TempDir, fake_token, keys, trust


def _read(path, mode="rb", **kw):
    with open(path, mode, **kw) as fh:
        return fh.read()


def _write(path, data, mode="wb"):
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as fh:
        fh.write(data)

P = "acme-ops"


def _signers():
    return kel.load_signers(keys(P))


def _run(path, n=5, **kw):
    kw.setdefault("timestamper", None)
    rec = Recorder.in_process(path, signers=_signers(), producer=P, actor="billing-bot", actor_type="bot",
                              checkpoint_every=kw.pop("checkpoint_every", 4), checkpoint_seconds=None, **kw)
    for i in range(n):
        rec.record(tool="db.query", args={"q": i, "pi": 3.5}, result={"rows": i})
    return rec


class MerkleTest(unittest.TestCase):
    def test_compact_range_equals_rfc6962_root(self):
        hs = [tlog.leaf_hash(bytes([i % 256, i // 256])) for i in range(300)]
        r = c.CompactRange()
        self.assertEqual(r.root(), tlog.root_from_leaf_hashes([]))
        for i, h in enumerate(hs):
            r.append(h)
            self.assertEqual(r.root(), tlog.root_from_leaf_hashes(hs[: i + 1]), i)

    def test_canonical_bytes_and_digests(self):
        self.assertEqual(c.canonical_bytes({"b": 1, "a": [True, None, "x"]}), kel.canonical_json({"a": [True, None, "x"], "b": 1}))
        self.assertEqual(c.canonical_bytes(1.0), b"1")
        self.assertEqual(c.canonical_bytes(1e-7), b"1e-7")
        self.assertEqual(c.canonical_bytes(float("nan")), b'"nan"')
        self.assertIn(b"base64url:", c.canonical_bytes(b"\x00"))
        self.assertEqual(c.canonical_bytes(ValueError("e")), b'"e"')
        s1, s2 = b"a" * 32, b"b" * 32
        self.assertNotEqual(c.salted_digest(s1, "x"), c.salted_digest(s2, "x"))
        self.assertEqual(c.jsonable({"f": 1.5, 2: [object]})["f"], "1.5")
        self.assertTrue(c.content_text("x" * 20000)[1])


class CoreTest(unittest.TestCase):
    def test_receipts_have_aims_fields_and_no_raw_content(self):
        with TempDir() as d:
            rec = _run(os.path.join(d, "run"), n=3, on_behalf_of="alice@example.com", posture={"risk": "low"})
            rid = rec.remediation("token_revoked", "key leaked in CI log")
            rec.close()
            rep, items = verify_store_dir(os.path.join(d, "run"), trust(P))
            self.assertTrue(rep["ok"], rep["problems"])
            self.assertTrue(rep["sealed"])
            r = items[1]["record"]
            self.assertEqual(r["actor"], {"type": "service", "id": "billing-bot"})
            self.assertEqual(r["data"]["actor_type"], "bot")
            self.assertEqual(r["data"]["digest_alg"], "hmac-sha256")
            self.assertNotIn("content", r["data"])
            raw = _read(os.path.join(d, "run", "entries.jsonl"), "r", encoding="utf-8")
            self.assertNotIn('"pi"', raw)
            v = aims_view(r)
            self.assertEqual(set(v), set(c.AIMS_FIELDS))
            self.assertEqual(v["delegated_subject"], "alice@example.com")
            self.assertEqual(v["posture"], {"risk": "low"})
            rem = next(it["record"] for it in items if it["record"]["record_id"] == rid)
            self.assertEqual(aims_view(rem)["remediation"]["event"], "token_revoked")
            self.assertEqual(check_record(r), [])

    def test_content_opt_in_and_ai_agent_frameworks(self):
        with TempDir() as d:
            rec = Recorder.in_process(os.path.join(d, "r"), signers=_signers(), producer=P, agent="support-bot",
                                      include_content=True, checkpoint_seconds=None, timestamper=None)
            rec.record(tool="search", args={"q": "refund"})
            rec.close()
            _, items = verify_store_dir(os.path.join(d, "r"), trust(P))
            r = items[1]["record"]
            self.assertIn("refund", r["data"]["content"]["args"])
            self.assertEqual(r["frameworks"], {"owasp_asi": ["ASI02", "ASI10"]})
            self.assertEqual(r["actor"]["type"], "agent")

    def test_tool_call_context_manager_and_deny(self):
        with TempDir() as d:
            rec = _run(os.path.join(d, "r"), n=0)
            with rec.tool_call("http.get", args={"url": "x"}) as call:
                call.result({"status": 200})
            self.assertIsNotNone(call.result_id)
            with self.assertRaises(ZeroDivisionError):
                with rec.tool_call("calc", args={}):
                    1 / 0
            with self.assertRaises(ToolDenied):
                with rec.tool_call("rm", args={}, decision="deny", reason="no deletes"):
                    self.fail("must not run")
            rec.close()
            _, items = verify_store_dir(os.path.join(d, "r"), trust(P))
            recs = [it["record"] for it in items]
            self.assertEqual([r["outcome"] for r in recs[1:-1]], ["pending", "success", "pending", "failure", "blocked"])
            self.assertEqual(recs[2]["parent_id"], recs[1]["record_id"])
            self.assertEqual(recs[5]["decision"], "deny")

    def test_bad_inputs(self):
        with TempDir() as d:
            with self.assertRaises(RecorderError):
                RecorderCore(d, _signers()[:1], P)
            with self.assertRaises(RecorderError):
                RecorderCore(d, _signers(), "Bad Name")
            with self.assertRaises(RecorderError):
                RecorderCore(d, _signers(), P, fsync="sometimes")
            rec = _run(os.path.join(d, "r"), n=0)
            with self.assertRaises(RecorderError):
                rec.record(tool="x", actor_type="martian")
            with self.assertRaises(RecorderError):
                rec.record(tool="x", evidence_class="hearsay")
            with self.assertRaises(RecorderError):
                rec.sink.core.append({"action": c.RUN_END})
            rec.close()
            with self.assertRaises(RecorderError):
                rec.record(tool="x")

    def test_lock_resume_seal(self):
        with TempDir() as d:
            path = os.path.join(d, "r")
            core = RecorderCore(path, _signers(), P, checkpoint_seconds=None, timer=False)
            with self.assertRaises(StoreLocked):
                RecorderCore(path, _signers(), P, lock_timeout=0)
            core.close()
            with self.assertRaises(RecorderError):
                RecorderCore(path, _signers(), "other-producer")
            core = RecorderCore(path, _signers(), P, timer=False)   # resume
            run_id = core.run_id
            core.seal("done")
            with self.assertRaises(RunSealed):
                core.seal()
            core.close()
            core = RecorderCore(path, _signers(), P, timer=False)
            self.assertTrue(core.sealed)
            self.assertEqual(core.run_id, run_id)
            with self.assertRaises(RunSealed):
                core.append(core._system_record("x.y", "", {}))
            core.close()

    def test_torn_write_is_quarantined_and_recorded(self):
        with TempDir() as d:
            path = os.path.join(d, "r")
            rec = _run(path, n=4)
            rec.sink.core.close(seal=False)
            with open(os.path.join(path, "entries.jsonl"), "ab") as fh:
                fh.write(b'{"entry":{"format":"kel-recor')            # crash mid-write
            with open(os.path.join(path, "checkpoints.jsonl"), "ab") as fh:
                fh.write(b'{"sth":')
            core = RecorderCore(path, _signers(), P, timer=False)
            self.assertEqual({r["file"] for r in core.recovered}, {"entries.jsonl", "checkpoints.jsonl"})
            core.close(seal=True)
            self.assertTrue(os.listdir(os.path.join(path, "quarantine")))
            rep, items = verify_store_dir(path, trust(P))
            self.assertTrue(rep["ok"], rep["problems"])
            self.assertIn(c.RECOVERED, [it["record"]["action"] for it in items])

    def test_tampering_is_refused_on_reopen(self):
        for mode in ("edit-middle", "truncate", "rewrite-sig"):
            with TempDir() as d:
                path = os.path.join(d, "r")
                rec = _run(path, n=8)
                rec.sink.core.close(seal=False)
                ep = os.path.join(path, "entries.jsonl")
                lines = _read(ep, "rb").split(b"\n")
                if mode == "edit-middle":
                    lines[3] = lines[3].replace(b'"db.query"', b'"db.dropall"')
                elif mode == "truncate":
                    lines = lines[:3] + [b""]
                else:
                    doc = json.loads(lines[3])
                    doc["entry"]["record"]["outcome"] = "failure"
                    lines[3] = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode()
                _write(ep, b"\n".join(lines), "wb")
                with self.assertRaises(RecorderError, msg=mode):
                    RecorderCore(path, _signers(), P, timer=False)

    def test_timer_checkpoint_and_fsync_always(self):
        with TempDir() as d:
            core = RecorderCore(os.path.join(d, "r"), _signers(), P, checkpoint_seconds=0.05, fsync="always")
            core.append(core._system_record("app.x", "", {}) | {"action": "app.x"})
            for _ in range(100):
                if core._last_cp_size == core.size:
                    break
                threading.Event().wait(0.05)
            self.assertEqual(core._last_cp_size, core.size)
            core.close()


class SignerTest(unittest.TestCase):
    def test_tcp_signer_isolates_keys_and_validates(self):
        with TempDir() as d:
            core = RecorderCore(os.path.join(d, "r"), _signers(), P, checkpoint_seconds=None, timer=False)
            srv = SignerServer(core, "tcp:127.0.0.1:0", "tok", allow_seal=True).start()
            tf = os.path.join(d, "tok.txt")
            _write(tf, "tok", "w")
            rec = Recorder.connect(srv.address, token_file=tf, actor="ci-deploy", actor_type="ci_job")
            self.assertFalse(hasattr(rec.sink, "core"))
            rid = rec.record(tool="kubectl apply", args={"f": "x.yaml"})
            self.assertTrue(rid.endswith(".1"))
            rec.checkpoint()
            with self.assertRaises(RecorderError):        # server validates the KEL schema
                rec.sink.append({"kind": "action_receipt", "action": "bad action!"})
            with self.assertRaises(RecorderError):
                Recorder.connect(srv.address, token="wrong")
            raw = socket.create_connection(("127.0.0.1", int(srv.address.rsplit(":", 1)[1])))
            raw.sendall(b'{"op":"append","record":{}}\n')
            with raw, raw.makefile("rb") as rf:
                self.assertIn(b"hello", rf.readline())
            rec.close(seal=True)
            srv.stop()
            core.close()
            rep, _ = verify_store_dir(os.path.join(d, "r"), trust(P))
            self.assertTrue(rep["ok"] and rep["sealed"], rep["problems"])

    def test_stream_protocol_errors_and_addresses(self):
        with TempDir() as d:
            core = RecorderCore(os.path.join(d, "r"), _signers(), P, checkpoint_seconds=None, timer=False)
            reqs = b"\n".join([b"not json", b"[]", b'{"op":"hello"}', b'{"op":"nope"}', b'{"op":"checkpoint"}',
                               b'{"op":"seal","reason":"x"}', b'{"op":"bye"}']) + b"\n"
            out = io.BytesIO()
            self.assertEqual(serve_stream(core, io.BytesIO(reqs), out, allow_seal=False), "bye")
            resp = [json.loads(x) for x in out.getvalue().splitlines()]
            self.assertEqual([r["ok"] for r in resp], [False, False, True, False, True, False, True])
            self.assertEqual(serve_stream(core, io.BytesIO(b'{"op":"append"}\n'), io.BytesIO(), token="t"),
                             "unauthorised")
            core.close()
        for bad in ("tcp:10.0.0.1:80", "http://x"):
            with self.assertRaises(RecorderError):
                parse_address(bad)
        self.assertEqual(parse_address("unix:/tmp/x"), ("unix", "/tmp/x"))

    def test_stdio_signer_subprocess(self):
        with TempDir() as d:
            rec = Recorder.spawn(["--store", os.path.join(d, "r"), "--keys", keys(P), "--producer", P],
                                 actor="nightly-etl", actor_type="scheduled_job")
            rec.record(tool="s3:PutObject", args={"key": "a"})
            rec.close(seal=True)
            rep, _ = verify_store_dir(os.path.join(d, "r"), trust(P))
            self.assertTrue(rep["ok"] and rep["sealed"], rep["problems"])

    @unittest.skipUnless(hasattr(socket, "AF_UNIX") and os.name != "nt", "unix sockets")
    def test_unix_signer(self):  # pragma: no cover - POSIX only
        with TempDir() as d:
            core = RecorderCore(os.path.join(d, "r"), _signers(), P, checkpoint_seconds=None, timer=False)
            srv = SignerServer(core, "unix:" + os.path.join(d, "s.sock"), "t").start()
            rec = Recorder.connect(srv.address, token="t")
            rec.record(tool="x")
            rec.close(seal=False)
            srv.stop()
            core.close()


class TSATest(unittest.TestCase):
    def test_request_response_and_imprint(self):
        dg = hashlib.sha256(b"x").digest()
        req = tsa.build_request(dg, nonce=5)
        self.assertEqual(req[0], 0x30)
        self.assertIn(dg, req)
        with self.assertRaises(tsa.TSAError):
            tsa.build_request(b"short")
        tok = fake_token(dg)
        self.assertEqual(tsa.token_imprint(tok), (dg, "20261210120000Z"))
        self.assertEqual(tsa.check_token(tok, dg), [])
        self.assertTrue(tsa.check_token(tok, b"\x00" * 32))
        self.assertTrue(tsa.check_token(b"\x30\x03\x02\x01\x01", dg))
        self.assertEqual(tsa.token_imprint(b"\x30\x05\x01"), (None, None))
        status_ok = tsa._tlv(0x30, tsa._int(0))
        self.assertEqual(tsa.parse_response(tsa._tlv(0x30, status_ok + tok)), tok)
        for bad in (tsa._tlv(0x30, tsa._tlv(0x30, tsa._int(2))), tsa._tlv(0x30, status_ok), b"\x04\x00",
                    tsa._tlv(0x30, b""), tsa._tlv(0x30, tsa._tlv(0x30, b"\x04\x00"))):
            with self.assertRaises(tsa.TSAError):
                tsa.parse_response(bad)
        with self.assertRaises(tsa.TSAError):
            tsa.RFC3161Timestamper("ftp://x")
        self.assertEqual(tsa._len(300), b"\x82\x01\x2c")

    def test_rfc3161_client_against_local_fake_tsa(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                dg = body[body.index(b"\x04\x20") + 2:][:32]
                resp = tsa._tlv(0x30, tsa._tlv(0x30, tsa._int(0)) + fake_token(dg))
                self.send_response(200)
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            dg = hashlib.sha256(b"cp").digest()
            tok = tsa.RFC3161Timestamper(f"http://127.0.0.1:{srv.server_address[1]}/")(dg)
            self.assertEqual(tsa.check_token(tok, dg), [])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_anchors_in_store_and_bundle(self):
        with TempDir() as d:
            fake = FakeTSA()
            rec = _run(os.path.join(d, "r"), n=6, timestamper=fake)
            rec.close()
            self.assertTrue(fake.calls)
            rep = export_bundle(os.path.join(d, "r"), os.path.join(d, "b"), _signers(), org="Acme")
            self.assertTrue(rep["ok"], rep["problems"])
            self.assertEqual(rep["anchors"], len(fake.calls))
            # a failing TSA never stops recording; the failure is noted
            rec = _run(os.path.join(d, "r2"), n=2, timestamper=FakeTSA(fail=True))
            rec.close()
            rep, _ = verify_store_dir(os.path.join(d, "r2"), trust(P))
            self.assertTrue(rep["ok"])
            self.assertTrue(any("time-stamp request failed" in w for w in rep["warnings"]))
            # a token for another checkpoint is caught
            ap = os.path.join(d, "r", "anchors.jsonl")
            lines = _read(ap, "rb").splitlines()
            a = json.loads(lines[0])
            a["token"] = kel.b64u(fake_token(b"\x01" * 32))
            _write(ap, kel.canonical_json(a) + b"\n" + b"\n".join(lines[1:]) + b"\n", "wb")
            rep, _ = verify_store_dir(os.path.join(d, "r"), trust(P))
            self.assertTrue(any("different checkpoint" in p for p in rep["problems"]), rep["problems"])


FIX_TSA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "tsa")


class AnchorTest(unittest.TestCase):
    def test_real_tsa_tokens_verify_offline_with_default_roots(self):
        # tokens fetched once from the two default TSAs over SHA-256("hello"); no network here
        dg, roots = hashlib.sha256(b"hello").digest(), tsa.load_roots()
        for name, who in (("digicert", "DigiCert"), ("sectigo", "Sectigo")):
            tok = _read(os.path.join(FIX_TSA, name + ".tst"), "rb")
            got = tsa.verify_token(tok, dg, roots)
            self.assertIn(who, got["tsa"])
            self.assertTrue(got["gen_time"].startswith("2026-12-13T"))
            with self.assertRaisesRegex(tsa.TSAError, "different checkpoint"):
                tsa.verify_token(tok, b"\x00" * 32, roots)
            with self.assertRaises(tsa.TSAUntrusted):
                tsa.verify_token(tok, dg, [])
            bad = bytearray(tok)
            i = bad.find(b"\x18\x0f2026")
            bad[i + 5] ^= 1                                   # one bit of genTime
            with self.assertRaisesRegex(tsa.TSAError, "token altered"):
                tsa.verify_token(bytes(bad), dg, roots)

    def test_fake_token_signature_and_eku_are_checked(self):
        dg = b"\x07" * 32
        tok = bytearray(FakeTSA()(dg))
        tok[-10] ^= 1                                         # inside the ECDSA signature
        with self.assertRaises(tsa.TSAError):
            tsa.verify_token(bytes(tok), dg, tsa.load_roots())
        with self.assertRaisesRegex(tsa.TSAError, "CMS SignedData"):
            tsa.verify_token(fake_token(dg), dg, tsa.load_roots())

    def test_a_non_ca_certificate_cannot_vouch_for_a_tsa(self):
        # someone with an ordinary TLS leaf under a trusted root issues themselves a "TSA" certificate
        import datetime as dt
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
        dg, fc = b"\x09" * 32, FakeCA("Leaf Abuse")
        root, now = fc.ca, dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
        self.assertIn("Leaf Abuse TSA", tsa.verify_token(fc.token(dg), dg, [root])["tsa"])   # control
        name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])  # noqa: E731
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        base = lambda b: b.not_valid_before(now).not_valid_after(now + dt.timedelta(days=365))  # noqa: E731
        leaf = (base(x509.CertificateBuilder()).subject_name(name("shop.example")).issuer_name(root.subject)
                .public_key(leaf_key.public_key()).serial_number(77)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(fc.ca_key, hashes.SHA256()))
        fc.cert = (base(x509.CertificateBuilder()).subject_name(name("Forged TSA")).issuer_name(leaf.subject)
                   .public_key(fc.key.public_key()).serial_number(78)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
                   .sign(leaf_key, hashes.SHA256()))
        fc.ca = leaf                                          # the token now carries forged TSA + leaf
        with self.assertRaisesRegex(tsa.TSAUntrusted, "not a CA"):
            tsa.verify_token(fc.token(dg), dg, [root])

    def _verify(self, d, timestamper, n=6, **kw):
        rec = _run(os.path.join(d, "r"), n=n, timestamper=timestamper, **kw)
        rec.close()
        return export_bundle(os.path.join(d, "r"), os.path.join(d, "b"), _signers(), org="Acme")

    def test_anchored_report(self):
        with TempDir() as d:
            rep = self._verify(d, FakeTSA())
            self.assertTrue(rep["ok"], rep["problems"])
            self.assertEqual(rep["anchor"]["tsa"], "Fake Witness TSA")
            self.assertEqual(rep["anchor"]["tree_size"], rep["entries"])
            self.assertRegex(rep["anchor_status"], r"^anchored at 20\d\d-\d\d-\d\dT.*Z by Fake Witness TSA \(RFC 3161\)")
            self.assertNotIn("after the last anchor", rep["anchor_status"])
            tf = os.path.join(d, "trust.json")
            _write(tf, kel.dumps(trust(P).to_doc()), "wb")
            from tallyward.recorder.cli import main
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["verify", os.path.join(d, "b"), "--trust", tf]), 0)
            self.assertIn("anchored at", out.getvalue())

    def test_offline_failed_and_untrusted_are_unanchored(self):
        for ts in (None, FakeTSA(fail=True), FakeTSA(ca="Someone Else")):
            with TempDir() as d:
                rep = self._verify(d, ts)
                self.assertTrue(rep["ok"], rep["problems"])          # unanchored is labelled, not a failure
                self.assertIsNone(rep["anchor"])
                self.assertEqual(rep["anchor_status"],
                                 "not anchored: history could have been rewritten by the key holder")
        with TempDir() as d:                                          # --tsa-ca makes the other root trusted
            self._verify(d, FakeTSA(ca="Someone Else"))
            rep = verify_bundle_dir(os.path.join(d, "b"), trust(P), tsa_roots=[FakeTSA(ca="Someone Else").ca.root_pem])
            self.assertEqual(rep["anchor"]["tsa"], "Someone Else TSA")

    def test_rewritten_history_does_not_keep_its_anchor(self):
        with TempDir() as d:
            self._verify(d, FakeTSA())
            ap = os.path.join(d, "r", "anchors.jsonl")
            # the key holder re-signs a new history; old tokens no longer match, new ones carry the later time
            late = FakeTSA(gen_time="20300101000000Z")
            lines = []
            for raw in _read(ap, "rb").splitlines():
                a = json.loads(raw)
                a["token"] = kel.b64u(late(bytes.fromhex(a["imprint_sha256"])))
                lines.append(kel.canonical_json(a))
            _write(ap, b"\n".join(lines) + b"\n", "wb")
            rep, _ = verify_store_dir(os.path.join(d, "r"), trust(P))
            self.assertTrue(rep["anchor_status"].startswith("anchored at 2030-01-01T00:00:00Z"))
            self.assertTrue(any("only fixed from 2030" in w for w in rep["warnings"]), rep["warnings"])

    def test_anchor_rate_limit_and_last_checkpoint(self):
        with TempDir() as d:
            fake = FakeTSA()
            from tallyward.recorder.api import LocalSink
            core = RecorderCore(os.path.join(d, "r"), _signers(), P, checkpoint_seconds=None, timer=False,
                                timestamper=fake, anchor_seconds=3600)
            rec = Recorder(LocalSink(core), actor="bot", actor_type="bot")
            rec.record(tool="a")
            rec.checkpoint()                # first checkpoint: anchored
            rec.record(tool="b")
            rec.checkpoint()                # within anchor_seconds: not anchored
            self.assertEqual(len(fake.calls), 1)
            core.close()                    # the last checkpoint is anchored on close
            self.assertEqual(len(fake.calls), 2)
            rep, _ = verify_store_dir(os.path.join(d, "r"), trust(P))
            self.assertEqual(rep["anchor"]["tree_size"], rep["entries"])

    def test_fallback_tries_the_next_witness(self):
        good, bad = FakeTSA(), FakeTSA(fail=True)
        good.url, bad.url = "http://good", "http://bad"
        fb = tsa.FallbackTimestamper(("http://a", "http://b"))
        fb.tsas = [bad, good]
        self.assertTrue(fb(b"\x01" * 32))
        self.assertEqual((len(bad.calls), len(good.calls)), (1, 1))
        fb.tsas = [bad, bad]
        with self.assertRaisesRegex(tsa.TSAError, "http://bad"):
            fb(b"\x01" * 32)
        self.assertEqual([t.url for t in tsa.default_timestamper().tsas], list(tsa.DEFAULT_TSAS))

    def test_cli_anchors_by_default(self):
        from unittest import mock
        from tallyward.recorder.cli import main
        with TempDir() as d:
            k = os.path.join(d, "k")
            main(["keygen", "--keys", k, "--producer", "cli-co"])
            with mock.patch.object(tsa, "default_timestamper", FakeTSA):
                for name, extra in (("on", []), ("off", ["--no-anchor"])):
                    store, out = os.path.join(d, "r-" + name), os.path.join(d, "b-" + name)
                    self.assertEqual(main(["record", "--store", store, "--keys", k, "--producer", "cli-co", "--seal",
                                           *extra, "--", "python", "-c", "print(1)"]), 0)
                    self.assertEqual(main(["export", "--store", store, "--keys", k, "--out", out]), 0)
                    with contextlib.redirect_stdout(io.StringIO()) as o:
                        main(["verify", out, "--trust", os.path.join(k, "kel-public-keys.json")])
                    self.assertIn("anchored at" if name == "on" else "not anchored", o.getvalue())


class BundleTest(unittest.TestCase):
    def _bundle(self, d, n=12):
        rec = _run(os.path.join(d, "r"), n=n)
        rec.close()
        rep = export_bundle(os.path.join(d, "r"), os.path.join(d, "b"), _signers(), org="Acme")
        self.assertTrue(rep["ok"], rep["problems"])
        return os.path.join(d, "b")

    def test_export_verifies_with_kel_and_flight_verifier(self):
        with TempDir() as d:
            b = self._bundle(d)
            self.assertTrue(is_flight_bundle(b))
            self.assertFalse(is_flight_bundle(d))
            rep = verify_bundle_dir(b, trust(P))
            self.assertTrue(rep["ok"] and rep["sealed"], rep["problems"])
            self.assertEqual(rep["entries"], 14)
            # the KEL bundles verify with the unchanged KEL verifier
            kb = os.path.join(b, "kel", "0001.kel.json")
            tf = os.path.join(d, "trust.json")
            _write(tf, kel.dumps(trust(P).to_doc()), "wb")
            self.assertEqual(kel.main([kb, "--trust", tf, "--chain"]), 0)
            from tallyward.recorder.cli import main
            self.assertEqual(main(["verify", b, "--trust", tf, "--json"]), 0)
            from tallyward.cli import main as tw_main
            self.assertEqual(tw_main(["kel", "verify", "--trust", tf, b, kb]), 0)
            with self.assertRaises(RecorderError):
                export_bundle(os.path.join(d, "r"), b, _signers())
            # a revoked key is refused
            t = trust(P)
            t.revoke(_signers()[0].kid, reason="test")
            self.assertTrue(any("revoked" in p for p in verify_bundle_dir(b, t)["problems"]))
            # wrong trust: another producer's keys
            self.assertFalse(verify_bundle_dir(b, trust("other-org"))["ok"])
            self.assertFalse(verify_bundle_dir(b, trust(P), producer="someone-else")["ok"])

    def test_tamper_cases_are_detected(self):
        cases = {
            "tail truncated": lambda L: L[:-2],
            "hash chain broken": lambda L: L[:3] + L[4:],
            "does not verify": lambda L: L[:5] + [L[5].replace(b'"allow"', b'"deny"')] + L[6:],
            "not sealed": lambda L: L[:-1],
        }
        for needle, fn in cases.items():
            with TempDir() as d:
                b = self._bundle(d)
                ep = os.path.join(b, "entries.jsonl")
                L = _read(ep, "rb").splitlines()
                _write(ep, b"\n".join(fn(L)) + b"\n", "wb")
                rep = verify_bundle_dir(b, trust(P))
                self.assertFalse(rep["ok"])
                self.assertTrue(any(needle in p for p in rep["problems"]), (needle, rep["problems"]))
                self.assertTrue(any("differs from the signed manifest" in p for p in rep["problems"]))

    def test_checkpoint_and_manifest_tampering(self):
        with TempDir() as d:
            b = self._bundle(d)
            cp = os.path.join(b, "checkpoints.jsonl")
            L = _read(cp, "rb").splitlines()
            _write(cp, b"\n".join(L[:1] + L[2:]) + b"\n", "wb")   # drop a checkpoint: manifest catches it
            self.assertFalse(verify_bundle_dir(b, trust(P))["ok"])
            _write(os.path.join(b, "manifest.json"), b" ", "ab")
            self.assertTrue(any("manifest" in p for p in verify_bundle_dir(b, trust(P))["problems"]))
            os.remove(os.path.join(b, "manifest.sig.json"))
            self.assertTrue(any("missing" in p for p in verify_bundle_dir(b, trust(P))["problems"]))
            _write(os.path.join(b, "manifest.json"), b"{}", "wb")
            self.assertFalse(verify_bundle_dir(b, trust(P))["ok"])
            _write(os.path.join(b, "manifest.json"), b"not json", "wb")
            self.assertFalse(verify_bundle_dir(b, trust(P))["ok"])

    def test_live_unsealed_run_export(self):
        with TempDir() as d:
            rec = _run(os.path.join(d, "r"), n=9)
            rec.checkpoint()
            rep = export_bundle(os.path.join(d, "r"), os.path.join(d, "b"), _signers())
            rec.close()
            self.assertTrue(rep["ok"], rep["problems"])
            self.assertFalse(rep["sealed"])
            strict = verify_bundle_dir(os.path.join(d, "b"), trust(P))
            self.assertTrue(any("not sealed" in p for p in strict["problems"]))

    def test_example_demo(self):
        import runpy
        demo = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples",
                            "flight-recorder", "demo.py")
        with TempDir() as d:
            g = runpy.run_path(demo, run_name="demo")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(g["main"](["--out", os.path.join(d, "o")]), 0)
            self.assertIn("tail truncated", out.getvalue())

    def test_cli_flow(self):
        from tallyward.recorder.cli import bench, main
        with TempDir() as d:
            k = os.path.join(d, "k")
            self.assertEqual(main(["keygen", "--keys", k, "--producer", "cli-co"]), 0)
            store = os.path.join(d, "r")
            self.assertEqual(main(["record", "--store", store, "--keys", k, "--producer", "cli-co", "--actor",
                                   "cron-backup", "--no-anchor", "--", "python", "-c", "print(1)"]), 0)
            self.assertEqual(main(["seal", "--store", store, "--keys", k, "--producer", "cli-co", "--no-anchor"]), 0)
            self.assertEqual(main(["seal", "--store", store, "--keys", k, "--producer", "cli-co", "--no-anchor"]), 0)
            out = os.path.join(d, "b")
            self.assertEqual(main(["export", "--store", store, "--keys", k, "--out", out]), 0)
            self.assertEqual(main(["verify", out, "--trust", os.path.join(k, "kel-public-keys.json")]), 0)
            self.assertEqual(main(["verify", out, "--trust", os.path.join(d, "missing.json")]), 2)
            self.assertEqual(main(["record", "--", "true"]), 2)
            r = bench(60)
            self.assertLess(r["p50_ms"], 50)
            self.assertEqual(bench(30, remote=True)["mode"], "remote-tcp")


if __name__ == "__main__":
    unittest.main()
