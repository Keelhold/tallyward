# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Keelhold
"""ML-DSA-65 mode (SPEC.md 4.1): pure FIPS 204 ML-DSA, empty context, exact
message bytes. Runs vectors/mldsa-mode/ and checks the reference code's
crypto calls directly. Offline."""
import json
import os
import tempfile
import unittest

from tallyward.kel import core as kel

MDIR = os.path.join(os.path.dirname(kel.__file__), "vectors", "mldsa-mode")


def _read(name, d=MDIR):
    with open(os.path.join(d, name), "rb") as fh:
        return fh.read()


@unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
class MLDSAModeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = json.loads(_read("manifest.json"))
        cls.trust = kel.TrustStore.from_doc(kel.strict_loads(_read(cls.m["trust"])))
        cls.at = kel.parse_ts(cls.m["verify_at"])

    def test_manifest_states_the_mode(self):
        self.assertEqual(self.m["mldsa"], {"mode": "pure", "context": "", "message": "signing message bytes"})

    def test_vectors(self):
        for v in self.m["vectors"]:
            with self.subTest(v["id"]):
                r = kel.verify_bundle(_read(v["file"]), self.trust, now=self.at)
                self.assertEqual(r.ok, v["expect"]["ok"], r.problems)
                if not v["expect"]["ok"]:
                    self.assertTrue(any(v["expect"]["problem"] in p for p in r.problems), r.problems)
                    # the Ed25519 half is intact: only the ML-DSA mode is wrong
                    self.assertFalse(any(p.startswith(("Ed25519", "no valid Ed25519")) for p in r.problems),
                                     r.problems)

    def test_signer_uses_empty_context_and_exact_message(self):
        signer = kel.Signer.generate("ML-DSA-65")
        msg = kel.signing_message(b"{}", signer.alg, signer.kid)
        sig = signer.sign(msg)
        pub = signer._k.public_key()
        pub.verify(sig, msg, b"")  # empty context: raises if the signer used another one
        self.assertTrue(kel._verify_raw("ML-DSA-65", signer.public_raw(), msg, sig))
        with self.assertRaises(Exception):
            pub.verify(sig, msg, b"keelhold-evidence-link")

    def test_verifier_refuses_context_signatures(self):
        signer = kel.Signer.generate("ML-DSA-65")
        msg = b"keelhold-evidence-link/v0.2\nstatement\n"
        self.assertTrue(kel._verify_raw("ML-DSA-65", signer.public_raw(), msg, signer._k.sign(msg, b"")))
        self.assertFalse(kel._verify_raw("ML-DSA-65", signer.public_raw(), msg, signer._k.sign(msg, b"x")))

    def test_regenerated_vectors_keep_their_verdicts(self):
        from tallyward.kel.vectors import generate_mldsa_mode
        with tempfile.TemporaryDirectory() as d:
            m = generate_mldsa_mode.build(d)
            self.assertEqual([(v["id"], v["expect"]) for v in m["vectors"]],
                             [(v["id"], v["expect"]) for v in self.m["vectors"]])
            trust = kel.TrustStore.load(os.path.join(d, "trust.json"))
            for v in m["vectors"]:
                r = kel.verify_bundle(_read(v["file"], d), trust, now=self.at)
                self.assertEqual(r.ok, v["expect"]["ok"], v["id"])


if __name__ == "__main__":
    unittest.main()
