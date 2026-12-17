# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Countersignature check: holds for the exact files and name, fails for any other file, name or key."""
import contextlib
import hashlib
import io
import json
import os
import shutil
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric import ed25519

from tallyward import cli
from tallyward.kel import core as kel


def _sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


class SealTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="tw-seal-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.scan = os.path.join(self.d, "scan")
        os.mkdir(self.scan)
        self.bom, self.rep = os.path.join(self.scan, "aibom.json"), os.path.join(self.d, "report.html")
        json.dump({"org": "Acme  Health", "assets": []}, open(self.bom, "w"))
        open(self.rep, "w").write("<p>report</p>")
        self.sk = ed25519.Ed25519PrivateKey.generate()
        self.key = self.write("key.json", {"alg": "Ed25519", "x": kel.b64u(self.sk.public_key().public_bytes_raw())})

    def write(self, name, obj):
        p = os.path.join(self.d, name)
        json.dump(obj, open(p, "w"))
        return p

    def seal(self, sk=None, **over):
        s = {"v": 1, "office": "The Evidence Office, Invictra", "issued_to": "Acme Health", "inventory_sha256": _sha(self.bom),
             "report_sha256": _sha(self.rep), "for": "Starter", "on": "2026-12-17", "ref": "0123456789abcdef", "test": False}
        text = json.dumps({**s, **over})
        return self.write("cs.json", {"seal": text, "signature": kel.b64u((sk or self.sk).sign(text.encode())), "key": "https://x/key"})

    def run_cli(self, cs, *extra, key=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = cli.main(["seal-check", self.scan, self.rep, cs, "--key", key or self.key, *extra])
        return rc, out.getvalue()

    def test_holds_for_the_exact_files_and_says_when_the_payment_was_a_test(self):
        rc, out = self.run_cli(self.seal())
        self.assertEqual(rc, 0, out)
        self.assertIn("for Acme Health on 2026-12-17", out)
        self.assertNotIn("TEST", out)
        rc, out = self.run_cli(self.seal(test=True))
        self.assertEqual(rc, 1, out)                                  # a test seal never passes a gate by accident
        self.assertIn("test payment", out)
        rc, out = self.run_cli(self.seal(test=True), "--allow-test")
        self.assertEqual(rc, 0, out)
        self.assertIn("TEST payment", out)
        self.assertEqual(self.run_cli(self.seal(issued_to=" acme\u00a0HEALTH "))[0], 0)    # as the page sends it: trimmed, spaces collapsed, any case

    def test_another_file_name_or_key_fails(self):
        cs = self.seal()
        open(self.rep, "a").write(" ")
        rc, out = self.run_cli(cs)
        self.assertEqual(rc, 1)
        self.assertIn("report is not the one countersigned", out)
        self.assertNotIn("inventory", out)
        cs = self.seal()
        json.dump({"org": "Other Co", "assets": []}, open(self.bom, "w"))
        out = self.run_cli(cs)[1]
        self.assertIn("inventory is not the one countersigned", out)
        self.assertIn("issued to 'Acme Health'", out)
        rc, out = self.run_cli(self.seal(sk=ed25519.Ed25519PrivateKey.generate(), issued_to="Other Co"))
        self.assertEqual(rc, 1)
        self.assertIn("not by this key", out)

    def test_bad_files_are_refused_without_a_traceback(self):
        for name, obj in (("a.json", []), ("b.json", {"seal": 1}), ("c.json", {"seal": "{}", "signature": "!!"})):
            rc, out = self.run_cli(self.write(name, obj))
            self.assertEqual(rc, 2, out)
            self.assertNotIn("Traceback", out)
        for x in (b"\x01" + bytes(31), bytes(32), b"\x01" * 31, b"\x01" * 33):     # small-order points and wrong lengths are bad keys, not bad signatures
            k = self.write("k.json", {"alg": "Ed25519", "x": kel.b64u(x)})
            forged = self.write("f.json", {"seal": '{"v": 1}', "signature": kel.b64u(b"\x01" + bytes(63))})
            self.assertEqual(self.run_cli(forged, key=k)[0], 2, x)
        rc, out = self.run_cli(self.seal(), key=self.write("k2.json", {"alg": "RSA", "x": "AA"}))
        self.assertEqual(rc, 2, out)
        for over in ({"office": None}, {"v": True}, {"issued_to": " "}, {"inventory_sha256": "A" * 64}, {"test": "no"}):
            rc, out = self.run_cli(self.seal(**over))
            self.assertEqual(rc, 2, (over, out))
        self.assertEqual(self.run_cli(self.seal(issued_to="\ufeff"))[0] in (1, 2), True)     # a name that is only spacing never holds
        rc, out = self.run_cli(self.seal(issued_to="\u0410cme Health"))     # a look-alike name fails cleanly, whatever the console encoding
        self.assertEqual(rc, 1, out)


if __name__ == "__main__":
    unittest.main()
