# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Runs the KEL conformance vectors in tallyward/kel/vectors/ against the
reference verifier. Another implementation passes when it reaches the same
verdicts (see vectors/README.md)."""
import json
import os
import shutil
import tempfile
import unittest

from tallyward.kel import core as kel

try:
    from jsonschema_mini import validate
except ImportError:  # run as tests.test_kel_vectors
    from tests.jsonschema_mini import validate

VDIR = os.path.join(os.path.dirname(kel.__file__), "vectors")
KDIR = os.path.dirname(kel.__file__)


def load(name, vdir=VDIR):
    with open(os.path.join(vdir, name), "rb") as fh:
        return fh.read()


def matches(r, expect):
    if r.ok != expect["ok"]:
        return False
    return expect["ok"] or any(expect.get("problem", "") in p for p in r.problems)


@unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
class VectorsTest(unittest.TestCase):
    vdir = VDIR

    @classmethod
    def setUpClass(cls):
        cls.m = json.loads(load("manifest.json", cls.vdir))
        cls.trust = kel.TrustStore.from_doc(kel.strict_loads(load(cls.m["trust"], cls.vdir)))
        cls.at = kel.parse_ts(cls.m["verify_at"])

    def load(self, name):
        return load(name, self.vdir)

    def raw_for(self, v):
        if "construct" in v:
            c = v["construct"]
            return c["pad_byte"].encode("ascii") * c["length"]
        return self.load(v["file"])

    def verify(self, raw, **options):
        if "accept_versions" in options:
            options["accept_versions"] = tuple(options["accept_versions"])
        return kel.verify_bundle(raw, self.trust, now=self.at, **options)

    def test_manifest_shape(self):
        self.assertEqual(self.m["format"], "kel-conformance-vectors")
        self.assertEqual(self.m["kel_versions"], list(kel.SUPPORTED_VERSIONS))
        ids = [v["id"] for v in self.m["vectors"] + self.m["sequences"] + self.m["chains"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(self.m["vectors"]), 20)
        # every attack class named in LICENSING.md's promise and the spec has a vector
        for needle in ("tampered", "forged", "missing-pq", "swapped", "wrong-producer", "unknown-version",
                       "unknown-bundle-field", "unknown-record-field", "float", "duplicate-key", "oversize-data",
                       "oversize-bundle", "expired-bundle", "expired-key", "revoked-key", "cross-version"):
            self.assertTrue(any(needle in i for i in ids), needle)
        for needle in ("replay", "rollback", "version-downgrade", "deleted-link", "reordered", "fork", "restart"):
            self.assertTrue(any(needle in i for i in ids), needle)

    def test_single_vectors(self):
        for v in self.m["vectors"]:
            with self.subTest(v["id"]):
                r = self.verify(self.raw_for(v))
                self.assertTrue(matches(r, v["expect"]), (v["id"], r.problems))
                for extra in v.get("also", []):
                    r2 = self.verify(self.raw_for(v), **extra["options"])
                    self.assertTrue(matches(r2, extra), (v["id"], extra, r2.problems))

    def test_sequences(self):
        for s in self.m["sequences"]:
            with self.subTest(s["id"]):
                g = kel.ReplayGuard()
                for name, expect in zip(s["files"], s["expect"]):
                    r = kel.verify_bundle(self.load(name), self.trust, now=self.at, replay=g)
                    self.assertTrue(matches(r, expect), (s["id"], name, r.problems))
                    if r.ok:
                        g.accept(r.statement, r.digest)

    def test_chains(self):
        for c in self.m["chains"]:
            with self.subTest(c["id"]):
                sts = []
                for name in c["files"]:
                    r = self.verify(self.load(name))
                    self.assertTrue(r.ok, (name, r.problems))
                    sts.append(r.statement)
                res = kel.verify_chain(sts, ordered=True)
                self.assertEqual(res["ok"], c["expect"]["ok"], (c["id"], res["problems"]))
                if not c["expect"]["ok"]:
                    self.assertTrue(any(c["expect"]["problem"] in p for p in res["problems"]), res["problems"])

    def test_blob_signatures(self):
        blobs = self.m["blobs"]
        ids = [b["id"] for b in blobs]
        for needle in ("valid", "unknown-format-version", "missing-pq-half", "missing-classical-half",
                       "truncated-signature", "padded-base64", "signatures-not-list", "malformed-entry"):
            self.assertTrue(any(needle in i for i in ids), needle)
        for b in blobs:
            with self.subTest(b["id"]):
                doc = kel.strict_loads(self.load(b["file"]))
                problems = kel.verify_blob(b["data"].encode("utf-8"), doc, self.trust, b["producer"], at=self.m["verify_at"])
                self.assertEqual(not problems, b["expect"]["ok"], (b["id"], problems))
                if not b["expect"]["ok"]:
                    self.assertTrue(any(b["expect"]["problem"] in p for p in problems), (b["id"], problems))

    def test_no_orphan_files(self):
        named = {self.m["trust"], "manifest.json"}
        named.update(b["file"] for b in self.m["blobs"])
        for v in self.m["vectors"]:
            named.add(v.get("file"))
        for x in self.m["sequences"] + self.m["chains"]:
            named.update(x["files"])
        on_disk = {n for n in os.listdir(self.vdir) if n.endswith(".json")}
        self.assertEqual(on_disk - named, set())
        self.assertEqual({n for n in named if n} - on_disk, set())

    def test_valid_bundles_match_the_json_schemas(self):
        schemas = {}
        for ver in kel.SUPPORTED_VERSIONS:
            with open(os.path.join(KDIR, f"kel-{ver}.schema.json"), encoding="utf-8") as fh:
                schemas[ver] = json.load(fh)
        names = [v["file"] for v in self.m["vectors"] if v["expect"]["ok"]]
        names += [f for x in self.m["sequences"] + self.m["chains"] for f in x["files"]]
        for name in sorted(set(names)):
            doc = json.loads(self.load(name))
            with self.subTest(name):
                self.assertEqual(validate(doc, schemas[doc["kel_version"]]), [])
        # and the schema catches what the verifier catches, where JSON Schema can express it
        for vid in ("attack-10-unknown-bundle-field", "attack-11-unknown-record-field",
                    "attack-20-receipt-without-correlation", "attack-21-receipt-with-raw-arguments"):
            doc = json.loads(self.load(f"{vid}.kel.json"))
            self.assertTrue(validate(doc, schemas["0.2"]), vid)


@unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
class RegeneratedVectorsTest(VectorsTest):
    """The generator still produces vectors with the committed verdicts."""

    @classmethod
    def setUpClass(cls):
        from tallyward.kel.vectors import generate
        cls.vdir = tempfile.mkdtemp(prefix="kel-vec-")
        generate.build(cls.vdir)
        super().setUpClass()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.vdir, ignore_errors=True)

    def test_same_manifest_as_committed(self):
        committed = json.loads(load("manifest.json"))
        for k in ("vectors", "sequences", "chains", "blobs", "verify_at", "kel_versions"):
            self.assertEqual(self.m[k], committed[k], k)


if __name__ == "__main__":
    unittest.main()
