# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Human review: one signature over the report root, batches, policies, opinions, conflicts, sampling, CLI."""
import base64
import contextlib
import copy
import datetime as dt
import hashlib
import io
import json
import os
import shutil
import tempfile
import unittest

from tallyward import cli
from tallyward.kel import core as kel
from tallyward.tenx import fakeorg, readiness, scan
from tallyward.tenx import review as rv

T0 = dt.datetime(2026, 12, 14, 9, 0, tzinfo=dt.timezone.utc)


def ts(hours=0, days=0):
    return rv.now_ts(T0 + dt.timedelta(hours=hours, days=days))


@unittest.skipUnless(kel.crypto_available(), "needs cryptography")
class ReviewTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tw-review-")
        exports = fakeorg.write_exports(os.path.join(cls.tmp, "ex"))
        kel.keygen(os.path.join(cls.tmp, "kel"), "tallyward")
        cls.scan = os.path.join(cls.tmp, "scan")
        scan.run(exports, cls.scan, key_dir=os.path.join(cls.tmp, "kel"))
        cls.signed_rep = readiness.build(cls.scan)
        cls.keys = {}
        for h in ("dana", "partner", "system", "stranger"):
            p = os.path.join(cls.tmp, h + ".pem")
            rv.LocalEd25519Signer.generate(p)
            cls.keys[h] = p

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.d = tempfile.mkdtemp(dir=self.tmp)
        self.tp = os.path.join(self.d, "trust.json")
        t = rv.new_trust()
        self.s = {h: rv.LocalEd25519Signer.load(p, h) for h, p in self.keys.items()}
        rv.enroll(t, "dana", self.s["dana"].public_pem(), "owner", name="Dana Reyes", reviewer_id="reviewer:dana")
        rv.enroll(t, "partner", self.s["partner"].public_pem(), "partner", name="P.R.", reviewer_id="reviewer:pr")
        rv.enroll(t, "system", self.s["system"].public_pem(), "machine")
        rv.declare(self.s["dana"], t, [], time=ts(-24))
        rv.declare(self.s["partner"], t, [{"client": "client-b", "relationship": "former employer"}], time=ts(-24))
        with open(os.path.join(self.tmp, "kel", kel.PUBLIC_FILE), encoding="utf-8") as fh:
            rv.set_kel_trust(t, json.load(fh))
        rv.save_trust(self.tp, t)

    def trust(self):
        return rv.load_trust(self.tp)

    def routine(self, org, verified=True, **over):
        """A low-risk report for `org`: its evidence is a fresh KEL bundle signed with the scan's key, or with
        verified=False no evidence at all, so its id comes from its body."""
        rep = copy.deepcopy(self.signed_rep)
        rep["evidence"] = None
        rep["risks"] = []
        for c in rep["controls"]:
            c["result"] = "pass"
        rep["summary"].update(org=org, controls_failed=0, controls_failed_high=0, risks=0, risks_critical=0,
                              ghost_agents=0)
        rep.update(over)
        if verified:
            st = json.loads(self.signed_rep["evidence"]["raw"])["statement"]
            st = kel.new_statement(product=st["producer"]["product"], version=st["producer"]["version"], org=org,
                                   records=st["records"])
            raw = kel.dumps(kel.sign_bundle(st, kel.load_signers(os.path.join(self.tmp, "kel")))).decode("utf-8")
            rep["evidence"] = dict(self.signed_rep["evidence"], raw=raw, verified=True, bundle_id=st["bundle_id"])
        return rep

    def opinion(self, rid, by="dana", text="We checked the inventory against the exports; nothing is missing."):
        return rv.write_opinion(self.d, rid, self.trust(), by, text)

    def approved(self, rid):
        return rv._read(os.path.join(self.d, "approved", rid + ".json"))

    def codes(self, rep):
        return [e["code"] for e in rv.verify_report(rep, self.trust())["errors"]]

    # ---------------------------------------------------------------- one signature over the root
    def test_root_covers_every_record_and_the_report(self):
        rep = copy.deepcopy(self.signed_rep)
        root, n = rv.report_root(rep)
        self.assertEqual(n, json.loads(rep["evidence"]["raw"])["statement"]["records"].__len__() + 1)
        rep["signoffs"] = [{"anything": 1}]
        self.assertEqual(rv.report_root(rep)[0], root)  # attaching sign-offs changes nothing they cover
        raw = json.loads(rep["evidence"]["raw"])
        raw["statement"]["records"][0]["result"] = "pass" if raw["statement"]["records"][0]["result"] != "pass" else "fail"
        rep["evidence"]["raw"] = json.dumps(raw)
        self.assertNotEqual(rv.report_root(rep)[0], root)
        rep = copy.deepcopy(self.signed_rep)
        rep["fixes"][0]["action"] = "Do nothing."
        self.assertNotEqual(rv.report_root(rep)[0], root)

    def test_batch_one_signature_names_the_signer(self):
        ids = [rv.enqueue_report(self.d, self.routine(f"client-{c}")) for c in "acd"]
        ids.append(rv.enqueue(self.d, self.scan))  # the real signed scan too
        for rid in ids:
            self.opinion(rid)
        done, skipped = rv.sign_queue(self.d, self.s["dana"], time=ts())
        self.assertEqual((sorted(done), skipped), (sorted(ids), {}))
        envs = {json.dumps(self.approved(r)["signoffs"][0]["dsseEnvelope"]) for r in ids}
        self.assertEqual(len(envs), 1)  # one signature for the whole batch
        for rid in ids:
            r = rv.verify_report(self.approved(rid), self.trust())
            self.assertTrue(r["valid"], r["errors"])
            self.assertEqual((r["status"], r["signoffs"][0]["by"], r["signoffs"][0]["role"]), ("human", "Dana Reyes", "owner"))
            self.assertIn("signed off by Dana Reyes (owner)", rv.signoff_line(r["signoffs"][0]))
        self.assertEqual(os.listdir(os.path.join(self.d, "queue")), [])

    def test_any_change_after_signoff_breaks_it(self):
        rid = rv.enqueue(self.d, self.scan)
        self.opinion(rid)
        rv.sign_queue(self.d, self.s["dana"], time=ts())
        rep = self.approved(rid)
        self.assertEqual(self.codes(rep), [])
        bad = copy.deepcopy(rep)
        bad["summary"]["risks_critical"] = 0
        self.assertEqual(self.codes(bad), ["E_SIGNOFF"])
        bad = copy.deepcopy(rep)
        raw = json.loads(bad["evidence"]["raw"])
        raw["statement"]["records"][-1]["title"] += " (edited)"
        bad["evidence"]["raw"] = json.dumps(raw)
        self.assertEqual(self.codes(bad), ["E_SIGNOFF"])

    def test_batch_inclusion_proof_is_checked(self):
        ids = [rv.enqueue_report(self.d, self.routine(f"client-{c}")) for c in "ac"]
        for rid in ids:
            self.opinion(rid)
        rv.sign_queue(self.d, self.s["dana"], time=ts())
        rep = self.approved(ids[0])
        other = self.approved(ids[1])["signoffs"][0]
        rep["signoffs"][0] = dict(rep["signoffs"][0], index=other["index"], path=other["path"])
        self.assertEqual(self.codes(rep), ["E_SIGNOFF"])

    def test_no_signoff_is_not_valid(self):
        r = rv.verify_report(self.routine("client-a"), self.trust())
        self.assertEqual((r["valid"], r["status"], r["errors"][0]["code"]), (False, "awaiting review", "E_NO_SIGNOFF"))

    # ---------------------------------------------------------------- keys
    def test_machine_key_cannot_sign_a_human_approval(self):
        rid = rv.enqueue_report(self.d, self.routine("client-a"))
        self.opinion(rid)
        with self.assertRaises(rv.ReviewError) as cm:
            rv.sign_queue(self.d, self.s["system"])
        self.assertEqual(cm.exception.code, "E_SIGNOFF_MACHINE")
        rep = self.routine("client-a")
        op = rv._read(os.path.join(self.d, "opinions", rid + ".json"))
        rep["signoffs"] = rv.sign_batch([rv.item(rep, opinion=op)], self.s["system"],
                                        {"id": "reviewer:dana", "kind": "human"}, ts())
        self.assertEqual(self.codes(rep), ["E_SIGNOFF_MACHINE"])

    def test_untrusted_or_wrong_reviewer_key_fails(self):
        rep = self.routine("client-a")
        op = {"text": "x", "written_by": {"id": "reviewer:dana", "kind": "human"}, "method": "typed"}
        rep["signoffs"] = rv.sign_batch([rv.item(rep, opinion=op)], self.s["stranger"],
                                        {"id": "reviewer:dana", "kind": "human"}, ts())
        self.assertEqual(self.codes(rep), ["E_SIGNOFF_KEY"])
        rep["signoffs"] = rv.sign_batch([rv.item(rep, opinion=op)], self.s["partner"],
                                        {"id": "reviewer:dana", "kind": "human"}, ts())  # partner's key, owner named
        self.assertEqual(self.codes(rep), ["E_SIGNOFF_KEY"])

    def test_enroll_rules(self):
        t = self.trust()
        with self.assertRaises(rv.ReviewError):
            rv.enroll(t, "dana", self.s["dana"].public_pem(), "owner", name="x", reviewer_id="y")  # hint taken
        with self.assertRaises(rv.ReviewError):
            rv.enroll(t, "new", self.s["dana"].public_pem(), "auditor", name="x", reviewer_id="y")
        with self.assertRaises(rv.ReviewError):
            rv.enroll(t, "new", self.s["dana"].public_pem(), "partner")  # no name or id

    def test_one_key_or_person_is_enrolled_once(self):
        t = self.trust()
        with self.assertRaisesRegex(rv.ReviewError, "already enrolled as 'dana'"):
            rv.enroll(t, "dana2", self.s["dana"].public_pem(), "partner", name="Dana again", reviewer_id="reviewer:d2")
        with self.assertRaisesRegex(rv.ReviewError, "already enrolled as 'dana'"):
            rv.enroll(t, "box", self.s["dana"].public_pem(), "machine")  # a person's key as the system key
        with self.assertRaisesRegex(rv.ReviewError, "already enrolled as 'system'"):
            rv.enroll(t, "sys2", self.s["system"].public_pem(), "partner", name="S", reviewer_id="reviewer:s")
        with self.assertRaisesRegex(rv.ReviewError, "reviewer id 'reviewer:dana'"):
            rv.enroll(t, "dana2", self.s["stranger"].public_pem(), "partner", name="Dana", reviewer_id="reviewer:dana")
        # an old trust file that already lists one key twice still cannot make that person a second signer
        t["reviewers"]["dana2"] = dict(t["reviewers"]["partner"], key=self.s["dana"].public_pem(), id="reviewer:d2")
        del t["reviewers"]["partner"]
        doc = rv.make_policy(self.s["dana"], t, delegate="system", subjects=["client-a"], now=T0)
        with self.assertRaisesRegex(rv.ReviewError, "second reviewer"):
            rv.open_policy(rv.cosign_policy(doc, rv.LocalEd25519Signer.load(self.keys["dana"], "dana2"), t), t)

    # ---------------------------------------------------------------- the opinion
    def test_opinion_is_required_and_signed_by_its_author(self):
        a = rv.enqueue_report(self.d, self.routine("client-a"))
        c = rv.enqueue_report(self.d, self.routine("client-c"))
        self.opinion(c, by="partner")
        done, skipped = rv.sign_queue(self.d, self.s["dana"], time=ts())
        self.assertEqual(done, [])
        self.assertIn("own words", skipped[a])
        self.assertIn("another reviewer", skipped[c])
        done, _ = rv.sign_queue(self.d, self.s["partner"], [c], time=ts())
        self.assertEqual(done, [c])
        self.assertEqual(rv.verify_report(self.approved(c), self.trust())["signoffs"][0]["by"], "P.R.")
        rep = self.routine("client-a")  # forged: a human sign-off with no opinion
        rep["signoffs"] = rv.sign_batch([rv.item(rep)], self.s["dana"], {"id": "reviewer:dana", "kind": "human"}, ts())
        self.assertEqual(self.codes(rep), ["E_OPINION"])
        op = {"text": "x", "written_by": {"id": "reviewer:pr", "kind": "human"}, "method": "typed"}
        rep["signoffs"] = rv.sign_batch([rv.item(rep, opinion=op)], self.s["dana"],
                                        {"id": "reviewer:dana", "kind": "human"}, ts())
        self.assertEqual(self.codes(rep), ["E_OPINION"])

    def test_voice_opinion_hash_is_signed(self):
        rid = rv.enqueue_report(self.d, self.routine("client-a"))
        voice = os.path.join(self.d, "note.m4a")
        with open(voice, "wb") as fh:
            fh.write(b"fake audio bytes")
        op = rv.write_opinion(self.d, rid, self.trust(), "dana", "Transcript: the owners list is complete.", voice=voice)
        sha = hashlib.sha256(b"fake audio bytes").hexdigest()
        self.assertEqual((op["method"], op["audio"]["sha256"]), ("voice-transcribed", sha))
        self.assertEqual(op["label"], "transcribed from voice, reviewed by Dana Reyes")
        self.assertTrue(os.path.exists(os.path.join(self.d, "audio", sha + ".m4a")))
        rv.sign_queue(self.d, self.s["dana"], time=ts())
        r = rv.verify_report(self.approved(rid), self.trust())
        self.assertEqual(r["signoffs"][0]["opinion"]["audio_sha256"], sha)
        md = readiness.to_markdown(self.approved(rid), r)
        self.assertIn("> Transcript: the owners list is complete.", md)
        self.assertIn("transcribed from voice, reviewed by Dana Reyes", md)
        with self.assertRaises(rv.ReviewError):  # only a person writes the opinion
            rv.write_opinion(self.d, rid, self.trust(), "system", "Looks fine.")
        with self.assertRaises(rv.ReviewError):
            rv.write_opinion(self.d, rid, self.trust(), "dana", "   ")

    def test_outline_suggests_headings_never_text(self):
        rid = rv.enqueue(self.d, self.scan)
        text = rv.outline(rv._read(os.path.join(self.d, "queue", rid + ".json")))
        for h in rv.OUTLINE:
            self.assertIn(h + ":", text)
        self.assertIn("in your own words", text)
        self.assertFalse(os.path.exists(os.path.join(self.d, "opinions", rid + ".json")))

    # ---------------------------------------------------------------- delegation policy
    def policy(self, days=90, subjects=("client-a",), now=T0):
        doc = rv.make_policy(self.s["dana"], self.trust(), delegate="system", subjects=list(subjects), days=days, now=now)
        doc = rv.cosign_policy(doc, self.s["partner"], self.trust())
        pid = rv.open_policy(doc, self.trust())["policy_id"]
        rv._write(os.path.join(self.d, "policies", pid + ".json"), doc)
        return doc, pid

    def test_policy_never_seals_unverified_evidence(self):
        self.policy()
        rid = rv.enqueue_report(self.d, self.routine("client-a", verified=False))
        sealed, skipped = rv.seal_queue(self.d, self.s["system"], time=ts(1))
        self.assertEqual(sealed, [])
        self.assertIn("does not verify against the KEL keys", skipped[rid])
        r = rv.verify_report(self.routine("client-a", verified=False), self.trust())
        self.assertTrue(any("does not verify" in w for w in r["warnings"]))

    def test_policy_needs_a_second_person(self):
        t = self.trust()
        doc = rv.make_policy(self.s["dana"], t, delegate="system", subjects=["client-a"], now=T0)
        with self.assertRaisesRegex(rv.ReviewError, "second reviewer"):
            rv.open_policy(doc, t)  # the owner alone
        pid = json.loads(base64.b64decode(doc["dsseEnvelope"]["payload"]))["predicate"]["policy_id"]
        rv._write(os.path.join(self.d, "policies", pid + ".json"), doc)
        rid = rv.enqueue_report(self.d, self.routine("client-a"))
        self.assertEqual(rv.seal_queue(self.d, self.s["system"], time=ts(1)), ([], {rid: "no active policy delegates to this key"}))
        with self.assertRaisesRegex(rv.ReviewError, "cannot also be its second signer"):
            rv.cosign_policy(copy.deepcopy(doc), self.s["dana"], t)
        # the owner's own signature relabelled with the partner's hint, or a repeat, does not count
        own = doc["dsseEnvelope"]["signatures"][0]["sig"]
        fake = copy.deepcopy(doc)
        fake["dsseEnvelope"]["signatures"] += [{"keyid": "partner", "sig": own}, {"keyid": "dana", "sig": own}]
        with self.assertRaisesRegex(rv.ReviewError, "second reviewer"):
            rv.open_policy(fake, t)
        with self.assertRaises(rv.ReviewError):
            rv.cosign_policy(copy.deepcopy(doc), self.s["system"], t)  # a machine key is not a person
        self.assertEqual(rv.open_policy(rv.cosign_policy(doc, self.s["partner"], t), t)["cosigned_by"], "P.R.")

    def test_evidence_verified_flag_is_recomputed_not_trusted(self):
        self.policy()
        forged = self.routine("client-a", verified=False)
        forged["evidence"] = dict(self.signed_rep["evidence"], raw="", verified=True,
                                  bundle_id="kel-" + "ab" * 16)  # claims verified, carries no bundle
        swapped = self.routine("client-a")
        swapped["evidence"]["bundle_id"] = "kel-" + "cd" * 16  # a genuine bundle, but not the one it names
        other = self.routine("client-a")
        for rep in (forged, swapped):
            self.assertFalse(rv.evidence_verified(rep, self.trust()))
        self.assertTrue(rv.evidence_verified(other, self.trust()))
        no_kel = self.trust()
        no_kel["kel_trust"] = None
        self.assertFalse(rv.evidence_verified(other, no_kel))  # no trusted producer keys, nothing verifies
        ids = [rv.enqueue_report(self.d, r) for r in (forged, swapped)]
        sealed, skipped = rv.seal_queue(self.d, self.s["system"], time=ts(1))
        self.assertEqual(sealed, [])
        for rid in ids:
            self.assertIn("does not verify against the KEL keys", skipped[rid])

    def test_report_ids_cannot_leave_the_review_folder(self):
        rep = self.routine("client-a")
        rep["evidence"]["bundle_id"] = "../../outside"
        with self.assertRaisesRegex(rv.ReviewError, "not a report id"):
            rv.enqueue_report(self.d, rep)
        with self.assertRaisesRegex(rv.ReviewError, "not a report id"):
            rv.write_opinion(self.d, "../x", self.trust(), "dana", "text")
        self.assertFalse(os.path.exists(os.path.join(self.d, "..", "outside.json")))

    def test_policy_seals_only_routine_reports(self):
        _, pid = self.policy()
        ok = rv.enqueue_report(self.d, self.routine("client-a"))
        new_client = rv.enqueue_report(self.d, self.routine("client-z"))
        custom = rv.enqueue_report(self.d, self.routine("client-a", custom_scope="board pack"))
        high = rv.enqueue_report(self.d, self.routine("client-a", risks=[dict(self.signed_rep["risks"][0], severity="high")]))
        rows = {r["id"]: r for r in rv.queue_rows(self.d, self.trust(), ts(1))}
        self.assertEqual(rows[ok]["policy"], pid)
        self.assertIsNone(rows[high]["policy"])
        sealed, skipped = rv.seal_queue(self.d, self.s["system"], time=ts(1))
        self.assertEqual(sealed, [ok])
        self.assertIn("new client", skipped[new_client])
        self.assertIn("custom scope", skipped[custom])
        self.assertIn("above the policy limit", skipped[high])
        r = rv.verify_report(self.approved(ok), self.trust())
        self.assertTrue(r["valid"], r["errors"])
        self.assertEqual(r["status"], "policy (opinion pending)")
        line = rv.signoff_line(r["signoffs"][0])
        self.assertIn(f"sealed under policy {pid} (signed by Dana Reyes, expires {ts(days=90)}", line)
        rows = {r["id"]: r for r in rv.queue_rows(self.d, self.trust(), ts(2))}
        self.assertIn("sealed under policy, opinion pending", rows[ok]["flags"])  # the opinion still waits
        self.opinion(ok)
        rv.sign_queue(self.d, self.s["dana"], [ok], time=ts(3))
        r = rv.verify_report(self.approved(ok), self.trust())
        self.assertEqual((r["valid"], r["status"], len(r["signoffs"])), (True, "human", 2))

    def test_policy_expired(self):
        doc, _ = self.policy(days=1)
        rv.enqueue_report(self.d, self.routine("client-a"))
        self.assertEqual(rv.seal_queue(self.d, self.s["system"], time=ts(days=2))[0], [])
        rep = self.routine("client-a")
        rep["signoffs"] = [rv.policy_signoff(rep, doc, self.s["system"], ts(days=2))]
        self.assertEqual(self.codes(rep), ["E_POLICY_EXPIRED"])

    def test_policy_revoked(self):
        doc, pid = self.policy()
        before = self.routine("client-a")
        before["signoffs"] = [rv.policy_signoff(before, doc, self.s["system"], ts(1))]
        t = self.trust()
        rv.revoke(self.s["dana"], t, pid, "client changed scope", time=ts(2))
        rv.save_trust(self.tp, t)
        self.assertEqual(self.codes(before), ["E_POLICY_REVOKED"])  # revocation is absolute: sign-off times are signer-chosen
        after = self.routine("client-a")
        after["signoffs"] = [rv.policy_signoff(after, doc, self.s["system"], ts(3))]
        self.assertEqual(self.codes(after), ["E_POLICY_REVOKED"])
        rv.enqueue_report(self.d, self.routine("client-c"))
        self.assertEqual(rv.seal_queue(self.d, self.s["system"], time=ts(3))[0], [])
        with self.assertRaises(rv.ReviewError):
            rv.revoke(self.s["partner"], self.trust(), pid)

    def test_signed_claims_must_match_the_report(self):
        # a policy seal that understates risk or names another client must not verify
        doc, pid = self.policy()
        rep = self.routine("client-a")
        real = rv.item(rep, policy=pid)
        for k, v in (("risk", "critical" if real["risk"] != "critical" else "none"), ("subject", "client-b"),
                     ("classes", ["custom"]), ("conclusion", "Ready. Nothing to fix.")):
            self.assertNotEqual(real[k], v)
            it = dict(real, **{k: v})
            pred = {"scope": "bundle", "approver": {"id": "service:system", "kind": "service"},
                    "decision": "approved", "time": ts(1), **it}
            rep["signoffs"] = [dict(rv.sign_statement("approval", pred, self.s["system"], it["bundle_id"], it["root"]),
                                    policy=doc)]
            self.assertEqual(self.codes(rep), ["E_SIGNOFF"], k)

    def test_malformed_signoff_is_an_error_not_a_crash(self):
        rep = self.routine("client-a")
        good = rv.policy_signoff(rep, self.policy()[0], self.s["system"], ts(1))
        for bad in ({}, [], "x", dict(good, publicKey={"hint": ["a"]}), dict(good, dsseEnvelope={"payload": "@@"})):
            rep["signoffs"] = [bad]
            self.assertEqual(self.codes(rep), ["E_SIGNOFF"], bad if not isinstance(bad, dict) else list(bad))

    def test_waiting_ignores_an_unverified_human_claim(self):
        doc, pid = self.policy()
        rid = rv.enqueue_report(self.d, self.routine("client-a"))
        rv.seal_queue(self.d, self.s["system"], time=ts(1))
        rep = self.approved(rid)
        fake = {"scope": "bundle", "approver": {"id": "reviewer:dana", "kind": "human"}, "decision": "approved",
                "time": ts(1), **rv.item(rep)}
        rep["signoffs"].append(rv.sign_statement("approval", fake, self.s["stranger"], "x", "0" * 64))
        rv._write(os.path.join(self.d, "approved", rid + ".json"), rep)
        self.assertIn(rid, [rv.report_id(r) for r in rv.waiting(self.d)])

    def test_policy_never_covers_the_opinion(self):
        doc, pid = self.policy()
        rep = self.routine("client-a")
        op = {"text": "Fine.", "written_by": {"id": "service:system", "kind": "service"}, "method": "typed"}
        it = rv.item(rep, policy=pid, opinion=op)
        pred = {"scope": "bundle", "approver": {"id": "service:system", "kind": "service"}, "decision": "approved",
                "time": ts(1), **it}
        rep["signoffs"] = [dict(rv.sign_statement("approval", pred, self.s["system"], it["bundle_id"], it["root"]),
                                policy=doc)]
        self.assertEqual(self.codes(rep), ["E_POLICY_SCOPE"])

    def test_policy_rules(self):
        t = self.trust()
        with self.assertRaises(rv.ReviewError):
            rv.make_policy(self.s["partner"], t, delegate="system", subjects=["client-a"])  # owner only
        with self.assertRaises(rv.ReviewError):
            rv.make_policy(self.s["dana"], t, delegate="system", subjects=["client-a"], max_risk="high")
        with self.assertRaises(rv.ReviewError):
            rv.make_policy(self.s["dana"], t, delegate="partner", subjects=["client-a"])  # delegate is a machine key
        doc, _ = self.policy()
        rep = self.routine("client-a")
        rep["signoffs"] = [rv.policy_signoff(rep, doc, self.s["stranger"], ts(1))]
        self.assertEqual(self.codes(rep), ["E_SIGNOFF_KEY"])
        forged = rv.sign_statement("delegation-policy", json.loads(base64.b64decode(
            doc["dsseEnvelope"]["payload"]))["predicate"], self.s["partner"], "p", "0" * 64)
        rep["signoffs"] = [rv.policy_signoff(rep, forged, self.s["system"], ts(1))]
        self.assertEqual(self.codes(rep), ["E_POLICY"])

    # ---------------------------------------------------------------- conflicts of interest
    def test_conflict_of_interest(self):
        b = rv.enqueue_report(self.d, self.routine("client-b"))
        self.opinion(b, by="partner")
        done, skipped = rv.sign_queue(self.d, self.s["partner"], time=ts())
        self.assertEqual(done, [])
        self.assertIn("declared a relationship with client-b", skipped[b])
        rep = self.routine("client-b")
        op = {"text": "x", "written_by": {"id": "reviewer:pr", "kind": "human"}, "method": "typed"}
        rep["signoffs"] = rv.sign_batch([rv.item(rep, opinion=op)], self.s["partner"],
                                        {"id": "reviewer:pr", "kind": "human"}, ts())
        self.assertEqual(self.codes(rep), ["E_COI"])
        a = rv.enqueue_report(self.d, self.routine("client-a"))
        self.opinion(a)
        rv.sign_queue(self.d, self.s["dana"], [a], time=ts())
        self.assertEqual(self.codes(self.approved(a)), [])
        t = self.trust()
        t["declarations"] = [x for x in t["declarations"] if json.loads(base64.b64decode(
            x["dsseEnvelope"]["payload"]))["predicate"]["reviewer"]["id"] != "reviewer:dana"]
        rv.declare(self.s["dana"], t, [], time=ts(1))  # declared only after signing: does not count
        rv.save_trust(self.tp, t)
        self.assertEqual(self.codes(self.approved(a)), ["E_COI"])
        t["declarations"] = []
        rv.save_trust(self.tp, t)
        with self.assertRaises(rv.ReviewError) as cm:
            rv.sign_queue(self.d, self.s["dana"], time=ts())
        self.assertEqual(cm.exception.code, "E_COI")
        with self.assertRaises(rv.ReviewError):
            rv.declare(self.s["dana"], t, [{"client": "client-b"}])  # what the relationship is must be said

    def test_backdating_cannot_dodge_a_declared_client(self):
        t = self.trust()
        rv.declare(self.s["dana"], t, [{"client": "client-a", "relationship": "advisor"}], time=ts(5))
        rv.save_trust(self.tp, t)
        rep = self.routine("client-a")
        op = {"text": "Looked fine.", "written_by": {"id": "reviewer:dana", "kind": "human"}, "method": "typed"}
        rep["signoffs"] = rv.sign_batch([rv.item(rep, opinion=op)], self.s["dana"],
                                        {"id": "reviewer:dana", "kind": "human"}, ts(1))  # dated before the declaration
        self.assertEqual(self.codes(rep), ["E_COI"])

    # ---------------------------------------------------------------- queue page
    def test_queue_shows_what_changed_since_last_approved(self):
        v1 = self.routine("client-a")
        rid = rv.enqueue_report(self.d, v1)
        self.opinion(rid)
        rv.sign_queue(self.d, self.s["dana"], time=ts())
        v2 = self.routine("client-a", as_of="next")
        v2["risks"] = [dict(self.signed_rep["risks"][0], severity="medium")]
        rid2 = rv.enqueue_report(self.d, v2)
        row = rv.queue_rows(self.d, self.trust(), ts(1))[0]
        self.assertEqual(row["id"], rid2)
        self.assertNotIn("new client", row["flags"])
        self.assertTrue(any(c.startswith("new risk [medium]") for c in row["changes"]), row["changes"])
        html = rv.queue_html([row])
        self.assertIn("client-a", html)
        self.assertNotIn("<script", html)
        self.assertIn("1 report(s) waiting", rv.queue_text([row]))

    # ---------------------------------------------------------------- sampling
    def prooflog(self, path, days):
        prev, lines = "0" * 64, []
        for day in days:
            b = {"date": day, "entries": [], "prev_hash": prev}
            b["hash"] = hashlib.sha256(rv.canon(b)).hexdigest()
            lines.append(rv.canon(b).decode())
            prev = b["hash"]
        with open(path, "w") as fh:
            fh.write("\n".join(lines) + "\n")

    def test_sample_is_fixed_by_the_proof_log(self):
        doc, _ = self.policy(subjects=[f"client-{i}" for i in range(6)])
        for i in range(6):
            rv.enqueue_report(self.d, self.routine(f"client-{i}"))
        rv.seal_queue(self.d, self.s["system"], time=ts(1))
        log = os.path.join(self.d, "log.jsonl")
        self.prooflog(log, ["2026-12-20", "2026-12-21", "2026-12-22"])
        period = rv.iso_week(ts())  # week 51 closes on 2026-12-20; the seed is the 2026-12-21 block
        draft = rv.draw_sample(self.d, self.trust(), period, log, "2026-12-21", 2)
        self.assertEqual(len(draft["population"]), 6)
        self.assertEqual(draft["sample"], rv.select_sample(draft["seed"]["head"], draft["population"], 2))
        self.assertEqual(draft, rv.draw_sample(self.d, self.trust(), period, log, "2026-12-21", 2))
        for day in ("2026-12-20", "2026-12-22"):  # inside the week, or a later block shopped for a friendlier head
            with self.assertRaises(rv.ReviewError) as cm:
                rv.draw_sample(self.d, self.trust(), period, log, day, 2)
            self.assertEqual(cm.exception.code, "E_SAMPLE_SEED")
        results = {x: ("ok", "read in full") for x in draft["sample"]}
        sdoc = rv.sign_sample(self.d, draft, results, self.s["dana"], ts(5))
        r = rv.verify_sample(sdoc, self.trust(), log, self.d)
        self.assertTrue(r["valid"], r["errors"])
        self.assertTrue(r["population_checked"])
        self.assertEqual(r["reviewer"], "Dana Reyes")
        with self.assertRaises(rv.ReviewError):
            rv.sign_sample(self.d, draft, {draft["population"][0]: ("ok", "")}, self.s["dana"])
        with self.assertRaises(rv.ReviewError):
            rv.sign_sample(self.d, draft, results, self.s["system"])
        p = dict(json.loads(base64.b64decode(sdoc["dsseEnvelope"]["payload"]))["predicate"])
        machine = rv.sign_statement("sample-review", p, self.s["system"], "s", "0" * 64)
        self.assertEqual(rv.verify_sample(machine, self.trust())["errors"][0]["code"], "E_SIGNOFF_MACHINE")
        chosen = [x for x in draft["population"] if x not in draft["sample"]][:2]
        picked = dict(p, sample=chosen, results=[{"bundle_id": x, "outcome": "ok"} for x in chosen])
        bad = rv.sign_statement("sample-review", picked, self.s["dana"], "s", "0" * 64)
        self.assertEqual(rv.verify_sample(bad, self.trust())["errors"][0]["code"], "E_SAMPLE")
        for day in ("2026-12-20", "2026-12-22"):
            moved = dict(p, seed=dict(p["seed"], date=day))
            bad = rv.sign_statement("sample-review", moved, self.s["dana"], "s", "0" * 64)
            self.assertEqual(rv.verify_sample(bad, self.trust(), log)["errors"][0]["code"], "E_SAMPLE_SEED")
        # a population with one sealed report left out still samples "correctly" from what it lists
        short = p["population"][1:]
        hidden = dict(p, population=short, sample=rv.select_sample(p["seed"]["head"], short, p["size"]))
        hidden["results"] = [{"bundle_id": x, "outcome": "ok", "note": ""} for x in hidden["sample"]]
        bad = rv.sign_statement("sample-review", hidden, self.s["dana"], "s", "0" * 64)
        self.assertTrue(rv.verify_sample(bad, self.trust(), log)["valid"])
        self.assertEqual(rv.verify_sample(bad, self.trust(), log, self.d)["errors"][0]["code"], "E_SAMPLE")

    def test_sample_rule_matches_aeb_conformance(self):
        # the same rule as AEB SPEC 18 (verifier/aeb_verify.py select_sample)
        head = "ab" * 32
        pop = sorted(f"b{i}" for i in range(5))
        want = sorted(pop, key=lambda b: hashlib.sha256((head + "\n" + b).encode()).hexdigest())[:3]
        self.assertEqual(rv.select_sample(head, pop, 3), want)

    # ---------------------------------------------------------------- report and CLI
    def test_report_shows_review_status(self):
        rep = self.routine("client-a")
        self.assertIn("Awaiting human review", readiness.to_markdown(rep))
        self.assertIn("Awaiting human review", readiness.to_html(rep))
        rep["signoffs"] = [{}]
        self.assertIn("not checked here", readiness.to_markdown(rep))

    def run_cli(self, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            code = cli.main(["review", "--dir", self.d, *args])
        return code, buf.getvalue()

    def test_cli_queue_sign_verify(self):
        d = self.d = tempfile.mkdtemp(dir=self.tmp)
        k = self.keys
        self.assertEqual(self.run_cli("enroll", "--key", os.path.join(d, "dana.pem"), "--hint", "dana", "--role", "owner",
                                      "--name", "Dana Reyes", "--id", "reviewer:dana")[0], 0)
        self.assertEqual(self.run_cli("enroll", "--key", k["system"], "--hint", "system", "--role", "machine")[0], 0)
        self.assertEqual(self.run_cli("declare", "--key", os.path.join(d, "dana.pem"), "--hint", "dana")[0], 0)
        code, out = self.run_cli("add", self.scan)
        rid = out.split()[-1]
        code, out = self.run_cli("queue", "--html", os.path.join(d, "q.html"))
        self.assertIn("critical risk", out)
        self.assertIn("new client", out)
        code, out = self.run_cli("sign", "--key", os.path.join(d, "dana.pem"), "--hint", "dana")
        self.assertEqual(code, 1)
        self.assertIn("needs an opinion", out)
        self.assertEqual(self.run_cli("opinion", rid, "--by", "dana", "--text", "Remove the three ghost agents.")[0], 0)
        code, out = self.run_cli("sign", "--key", os.path.join(d, "dana.pem"), "--hint", "dana")
        self.assertEqual(code, 0, out)
        md = os.path.join(d, "r.md")
        code, out = self.run_cli("verify", rid, "--md", md)
        self.assertEqual(code, 0, out)
        self.assertIn("VALID  human", out)
        self.assertIn("signed off by Dana Reyes (owner)", out)
        with open(md) as fh:
            self.assertIn("> Remove the three ghost agents.", fh.read())
        code, out = self.run_cli("policy", "--key", os.path.join(d, "dana.pem"), "--hint", "dana", "--delegate", "system",
                                 "--subject", "acme-demo", "--days", "90")
        self.assertEqual(code, 0, out)
        self.assertIn("once a second reviewer runs: tallyward review cosign", out)
        pid = out.split()[2].rstrip(":")
        self.assertEqual(self.run_cli("enroll", "--key", k["partner"], "--hint", "partner", "--role", "partner",
                                      "--name", "P.R.", "--id", "reviewer:pr")[0], 0)
        code, out = self.run_cli("cosign", pid, "--key", k["partner"], "--hint", "partner")
        self.assertEqual(code, 0, out)
        self.assertIn(f"co-signed policy {pid} (issued by Dana Reyes)", out)
        self.assertEqual(self.run_cli("cosign", "../x", "--key", k["partner"], "--hint", "partner")[0], 2)
        self.assertEqual(self.run_cli("kel-trust", os.path.join(self.tmp, "kel", kel.PUBLIC_FILE))[0], 0)
        self.assertTrue(rv.load_trust(os.path.join(d, "trust.json"))["kel_trust"])
        code, out = self.run_cli("sample", "--period", "2026-W51")
        self.assertEqual(code, 2)
        self.assertIn("needs --log", out)


if __name__ == "__main__":
    unittest.main()
