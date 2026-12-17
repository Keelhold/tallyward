# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Invictra
"""KEL library 0.2.2 and the export loader: regression tests for the test-lab review of 2026-12-17.
Each test's name says what it proves."""
import contextlib
import copy
import datetime as dt
import hashlib
import io
import json
import os
import random
import shutil
import tempfile
import time
import unittest

from tallyward.kel import core as kel
from tallyward.openscan import exports

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Bump KEL_LIB_VERSION whenever core.py's bytes change, then set this pair to the new version and hash.
PIN = ("0.2.2", "db85a103a77be359bfd28a508c1bb8ba3fbf96e75fcc0b26d5f38a7793bec335")


def _keys(**kw):
    d = tempfile.mkdtemp(prefix="kel-blob-")
    kel.keygen(d, "tallyward", **kw)
    return d


def _trust(d):
    t = kel.TrustStore()
    with open(os.path.join(d, kel.PUBLIC_FILE), "rb") as fh:
        t.add_keys_doc(kel.strict_loads(fh.read()))
    return t


class BlobHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kdir = _keys()
        cls.signers = kel.load_signers(cls.kdir)
        cls.trust = _trust(cls.kdir)
        cls.good = kel.sign_blob(b"x", cls.signers, "tallyward", "SUMS")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.kdir, ignore_errors=True)

    def check(self, doc, **kw):
        out = kel.verify_blob(b"x", doc, self.trust, "tallyward", **kw)
        self.assertIsInstance(out, list)
        for p in out:
            p.encode("utf-8")    # a problem must itself be printable text
        return out

    def test_regression_a_lone_surrogate_name_is_a_problem_not_a_crash(self):
        for name in ("\ud800", "SUMS\udfff", "a\ud83d", "\udc00b"):
            out = self.check(dict(self.good, name=name))
            self.assertTrue(any("not valid Unicode text" in p for p in out), out)

    def test_regression_a_huge_format_version_is_a_problem_not_a_crash(self):
        for fv in (10 ** 5000, -(10 ** 5000), 10 ** 6, 2):
            out = self.check(dict(self.good, format_version=fv))
            self.assertTrue(any("format_version" in p for p in out), out)

    def test_hostile_field_names_and_values_never_raise_or_reach_the_problem_text_raw(self):
        self.assertTrue(self.check(dict(self.good, **{"\ud800": 1})))
        self.assertTrue(self.check({**self.good, 7: 1, "z": 2}))
        self.assertTrue(self.check(dict(self.good, producer="\ud800")))
        for s in self.good["signatures"]:
            bad = copy.deepcopy(self.good)
            next(x for x in bad["signatures"] if x["kid"] == s["kid"]).update(kid="\ud800", alg=s["alg"])
            self.assertTrue(self.check(bad))

    def test_fuzz_no_mutation_of_a_signed_blob_document_raises_or_verifies(self):
        rng = random.Random(20261217)
        junk = [None, True, 0, -1, 10 ** 5000, "", "\ud800", "x" * 300, [], {}, [None], {"a": 1}, "\x00", 1.5]
        for _ in range(1500):
            doc = copy.deepcopy(self.good)
            where = rng.choice(["top", "sig", "drop", "at"])
            kw = {}
            if where == "top":
                doc[rng.choice(list(doc) + ["extra"])] = rng.choice(junk)
            elif where == "sig":
                rng.choice(doc["signatures"])[rng.choice(["alg", "kid", "sig", "more"])] = rng.choice(junk)
            elif where == "drop":
                doc.pop(rng.choice(list(doc)))
            else:
                kw["at"] = rng.choice([j for j in junk if j is not None])
            self.assertTrue(self.check(doc, **kw), (where, doc))

    def test_regression_review_a_surrogate_producer_a_huge_field_name_and_a_day_that_does_not_exist(self):
        out = kel.verify_blob(b"x", dict(self.good, producer="\ud800"), self.trust, "\ud800")
        self.assertTrue(any("producer" in p for p in out), out)
        self.assertTrue(self.check({**self.good, 10 ** 5000: 1}))
        for at in ("2026-13-01T00:00:00Z", "2026-02-31T00:00:00Z", "0000-01-01T00:00:00Z", "x" * 1000000, [[[]]]):
            out = self.check(self.good, at=at)
            self.assertTrue(any("cannot be dated" in p for p in out) and all(len(p) < 200 for p in out), out)
            with self.assertRaises(kel.KELError):
                kel.parse_ts(at)

    def test_a_tree_head_is_judged_by_its_own_signed_time_and_a_bad_date_in_it_is_a_problem(self):
        from tallyward.kel import tlog
        d = _keys(valid_days=30, now=dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
        self.addCleanup(shutil.rmtree, d, True)
        trust, signers = _trust(d), kel.load_signers(d)
        inside = tlog.sign_tree_head("log", 1, b"\x00" * 32, signers, "tallyward", "2026-01-15T00:00:00Z")
        self.assertEqual(tlog.verify_tree_head(inside, trust, "tallyward")[1], [], "the key has expired since, but was valid then")
        after = tlog.sign_tree_head("log", 1, b"\x00" * 32, signers, "tallyward", "2026-03-01T00:00:00Z")
        self.assertTrue(any("expired at" in p for p in tlog.verify_tree_head(after, trust, "tallyward")[1]))
        bad = copy.deepcopy(inside)
        bad["sth"]["timestamp"] = "2026-13-01T00:00:00Z"
        self.assertTrue(tlog.verify_tree_head(bad, trust, "tallyward")[1])

    def test_regression_an_expired_key_cannot_sign_a_blob(self):
        d = _keys(valid_days=30, now=dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
        self.addCleanup(shutil.rmtree, d, True)
        trust = _trust(d)
        sig = kel.sign_blob(b"x", kel.load_signers(d), "tallyward", "SUMS")
        verify = lambda **kw: kel.verify_blob(b"x", sig, trust, "tallyward", **kw)    # noqa: E731
        self.assertEqual(verify(at="2026-01-15T00:00:00Z"), [], "valid inside the key's life")
        now = verify()
        self.assertTrue(any("expired at 2026-01-31T00:00:00Z" in p for p in now), now)
        self.assertTrue(any("no valid Ed25519" in p for p in now) and any("no valid ML-DSA-65" in p for p in now), now)
        self.assertTrue(verify(at="2026-01-31T00:00:00Z"), "the expiry instant itself is already too late")
        self.assertEqual(verify(at="2026-01-30T23:59:59Z"), [])
        self.assertTrue(any("was created at" in p for p in verify(at="2025-12-31T23:59:59Z")))

    def test_a_time_that_is_not_a_kel_timestamp_is_a_problem(self):
        for at in ("soon", "2026-13-40T00:00:00Z", "2026-01-15", 5, ["2026-01-15T00:00:00Z"], "2026-01-15T00:00:00Z\n"):
            out = self.check(self.good, at=at)
            self.assertTrue(any("cannot be dated" in p for p in out), (at, out))

    def test_regression_review_the_given_time_is_compared_as_given_and_only_ascii_digits_are_a_time(self):
        """Second review 2026-12-17: re-printing `at` can drop a year's leading zeros on glibc, which sorts 0999 after 2026.
        Proves the given text is never re-printed, that digits from other scripts are refused, and that a long producer
        cannot make a megabyte problem line."""
        from unittest import mock
        with mock.patch.object(kel, "ts", side_effect=AssertionError("at was re-printed")):
            self.check(self.good, at="0999-01-01T00:00:00Z")
        for odd in ("\u0662\u0660\u0662\u0666-01-15T00:00:00Z", "2026-01-15T00:00:0\uff10Z"):
            self.assertRaises(kel.KELError, kel.parse_ts, odd)
            self.assertRaises(kel.KELError, kel.parse_ts_ms, odd)
            self.assertTrue(any("cannot be dated" in p for p in self.check(self.good, at=odd)))
        out = kel.verify_blob(b"x", dict(self.good), self.trust if hasattr(self, "trust") else None, "p" * 100000)
        self.assertLess(len(out[0]), 300)

    def test_a_key_without_an_expiry_still_verifies_and_verifying_stays_fast(self):
        self.assertEqual(self.check(self.good), [])
        start = time.perf_counter()
        for _ in range(200):
            self.check(dict(self.good, name="\ud800"))
        self.assertLess(time.perf_counter() - start, 2.0, "200 refusals of malformed input take under two seconds")


class DeepJson(unittest.TestCase):
    def test_regression_a_deeply_nested_trust_file_is_a_clear_error_and_exit_code_2(self):
        """Proves kel-verify answers a hostile --trust file in words, never with a traceback, wherever the nesting sits."""
        bundle = os.path.join(ROOT, "tallyward", "kel", "vectors", "valid-01-kel-0.1.kel.json")
        d = tempfile.mkdtemp(prefix="kel-deep-")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "trust.json")
        for text in ("[" * 100000 + "]" * 100000, '{"a":' * 50000 + "1" + "}" * 50000,
                     '{"format": "%s", "producer": "tallyward", "keys": %s}' % (kel.KEYS_FORMAT, "[" * 100000 + "]" * 100000)):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(kel.main([bundle, "--trust", path]), 2)
            self.assertEqual(out.getvalue(), "error: JSON nested too deeply\n")
            with self.assertRaisesRegex(kel.KELError, "nested too deeply"):
                kel.TrustStore.load(path)


class VersionPin(unittest.TestCase):
    def test_core_bytes_cannot_change_without_a_new_library_version(self):
        with open(os.path.join(ROOT, "tallyward", "kel", "core.py"), "rb") as fh:
            sha = hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()
        self.assertEqual((kel.KEL_LIB_VERSION, sha), PIN,
                         "core.py changed: bump KEL_LIB_VERSION, add a VENDORING.md note, then update PIN in this test")

    def test_the_vendoring_note_names_the_current_version(self):
        with open(os.path.join(ROOT, "tallyward", "kel", "VENDORING.md"), encoding="utf-8") as fh:
            self.assertIn(f"## Version note (KEL library {kel.KEL_LIB_VERSION},", fh.read())


class ExportLoader(unittest.TestCase):
    def load(self, doc):
        d = tempfile.mkdtemp(prefix="kel-exp-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "e.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        return exports.load_export(p)

    def base(self, **kw):
        return {"format": exports.EXPORT_FORMAT, "format_version": exports.EXPORT_VERSION, "platform": "entra", **kw}

    def test_regression_a_platform_that_is_not_text_is_refused_with_valueerror(self):
        for bad in ([], {}, ["entra"], 5, None, True):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.load(self.base(platform=bad))
            with self.assertRaises(ValueError, msg=repr(bad)):
                exports.normalize(self.base(platform=bad))

    def test_a_format_version_that_is_not_the_known_text_is_refused(self):
        self.assertEqual(self.load(self.base())["platform"], "entra")
        for bad in (True, 0.1, 1, None, [], [exports.EXPORT_VERSION], exports.EXPORT_VERSION + "0", "9" * 5000):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.load(self.base(format_version=bad))

    def test_regression_org_domains_must_be_a_list_of_text(self):
        for bad in ("acme.example", 5, {"a": 1}, [5], [None], [["acme.example"]], None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                exports.normalize(self.base(org_domains=bad))


if __name__ == "__main__":
    unittest.main()
