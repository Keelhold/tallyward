# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""KEL transparency log v0: RFC 6962 known-answer roots, inclusion and
consistency proofs for every small tree, signed tree heads, and tampering
(rewritten leaf, truncated log, forked history, swapped proof, wrong key)."""
import copy
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from tallyward.kel import core as kel
from tallyward.kel import tlog

HAVE = kel.crypto_available()

# RFC 6962 test inputs and roots used by the Certificate Transparency reference implementations.
RFC6962_LEAVES = [b"", b"\x00", b"\x10", b"\x20\x21", b"\x30\x31", b"\x40\x41\x42\x43",
                  b"\x50\x51\x52\x53\x54\x55\x56\x57", bytes(range(0x60, 0x70))]
RFC6962_ROOTS = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]


class MerkleTest(unittest.TestCase):
    def test_known_answer_roots(self):
        hashes = [tlog.leaf_hash(x) for x in RFC6962_LEAVES]
        self.assertEqual(tlog.root_from_leaf_hashes([]).hex(),
                         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        for n, want in enumerate(RFC6962_ROOTS, 1):
            self.assertEqual(tlog.root_from_leaf_hashes(hashes[:n]).hex(), want, n)

    def test_every_inclusion_and_consistency_proof_up_to_33_leaves(self):
        for n in range(1, 34):
            h = [tlog.leaf_hash(bytes([i, n])) for i in range(n)]
            root = tlog.root_from_leaf_hashes(h)
            for m in range(n):
                path = tlog.inclusion_path(m, h)
                self.assertTrue(tlog.verify_inclusion(h[m], m, n, path, root), (m, n))
                if m + 1 < n:
                    self.assertFalse(tlog.verify_inclusion(h[m], m + 1, n, path, root), (m, n))
                if path:
                    bad = list(path)
                    bad[-1] = bytes(32)
                    self.assertFalse(tlog.verify_inclusion(h[m], m, n, bad, root))
            for m in range(n + 1):
                old = tlog.root_from_leaf_hashes(h[:m])
                path = tlog.consistency_path(m, h)
                self.assertTrue(tlog.verify_consistency(m, n, old, root, path), (m, n))
                if 0 < m < n:
                    self.assertFalse(tlog.verify_consistency(m, n, bytes(32), root, path), (m, n))
                    self.assertFalse(tlog.verify_consistency(m, n, old, bytes(32), path), (m, n))
                    self.assertFalse(tlog.verify_consistency(m, n, old, root, path[:-1]), (m, n))

    def test_bad_arguments(self):
        h = [tlog.leaf_hash(b"a")]
        with self.assertRaises(tlog.TLogError):
            tlog.inclusion_path(1, h)
        with self.assertRaises(tlog.TLogError):
            tlog.consistency_path(2, h)
        self.assertFalse(tlog.verify_inclusion(h[0], 0, 0, [], h[0]))
        self.assertFalse(tlog.verify_inclusion(h[0], -1, 1, [], h[0]))
        self.assertFalse(tlog.verify_consistency(2, 1, h[0], h[0], []))
        self.assertFalse(tlog.verify_consistency(1, 1, h[0], bytes(32), []))
        self.assertFalse(tlog.verify_consistency(1, 2, h[0], h[0], []))
        self.assertFalse(tlog.verify_inclusion(h[0], 0, 1, [h[0]] * 65, h[0]))
        with self.assertRaises(tlog.TLogError):
            tlog.make_entry("ABC")
        with self.assertRaises(tlog.TLogError):
            tlog.make_entry("a" * 64, type_="other")


@unittest.skipUnless(HAVE, "cryptography>=44 not installed")
class SignedLogTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = tempfile.mkdtemp()
        kel.keygen(cls.keys, "acme-tlog")
        cls.signers = kel.load_signers(cls.keys)
        cls.trust = kel.TrustStore.load(os.path.join(cls.keys, kel.PUBLIC_FILE))
        other = tempfile.mkdtemp()
        kel.keygen(other, "acme-tlog")
        cls.other_signers = kel.load_signers(other)
        cls.addClassCleanup(shutil.rmtree, cls.keys, True)
        cls.addClassCleanup(shutil.rmtree, other, True)

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.log_dir = os.path.join(self.dir, "acme-log")

    def bundle(self, i):
        rec = kel.make_record("TW-X-01", f"check {i}", "pass", rule_version="r1", record_id=f"r-{i}")
        st = kel.new_statement(product="acme-tlog", version="1", org="Acme", records=[rec])
        raw = kel.dumps(kel.sign_bundle(st, self.signers))
        path = os.path.join(self.dir, f"b{i}.kel.json")
        with open(path, "wb") as fh:
            fh.write(raw)
        return path, raw

    def grow(self, n, start=0):
        log = tlog.TLog(self.log_dir)
        out = []
        for i in range(start, start + n):
            path, raw = self.bundle(i)
            log.append([tlog.bundle_entry(raw)], self.signers, "acme-tlog")
            out.append((path, raw))
        return log, out

    def test_inclusion_round_trip_and_wrong_bundle(self):
        log, bundles = self.grow(5)
        for path, raw in bundles:
            proof = log.inclusion_proof(tlog.bundle_entry(raw)["sha256"])
            self.assertEqual(tlog.verify_inclusion_proof(proof, self.trust, "acme-tlog", bundle_raw=raw), [])
        proof = log.inclusion_proof(tlog.bundle_entry(bundles[0][1])["sha256"])
        probs = tlog.verify_inclusion_proof(proof, self.trust, "acme-tlog", bundle_raw=bundles[1][1])
        self.assertIn("different bundle", probs[0])
        # tampered audit path, entry and index
        for mutate in (lambda p: p["audit_path"].__setitem__(0, "0" * 64),
                       lambda p: p["entry"].__setitem__("added_at", "2001-01-01T00:00:00Z"),
                       lambda p: p.__setitem__("leaf_index", 1),
                       lambda p: p["sth"]["sth"].__setitem__("root_hash", "1" * 64)):
            bad = copy.deepcopy(proof)
            mutate(bad)
            self.assertNotEqual(tlog.verify_inclusion_proof(bad, self.trust, "acme-tlog"), [])

    def test_wrong_signer_and_wrong_producer(self):
        log, bundles = self.grow(2)
        proof = log.inclusion_proof(tlog.bundle_entry(bundles[1][1])["sha256"])
        self.assertNotEqual(tlog.verify_inclusion_proof(proof, self.trust, "someone-else"), [])
        forged = copy.deepcopy(proof)
        forged["sth"] = tlog.sign_tree_head(log.log_id, 2, log.root(), self.other_signers, "acme-tlog")
        self.assertTrue(any("not trusted" in p for p in
                            tlog.verify_inclusion_proof(forged, self.trust, "acme-tlog")))
        # a signature for size 2 cannot be relabelled as size 1
        relabel = copy.deepcopy(proof)
        relabel["sth"]["sth"]["tree_size"] = 1
        self.assertNotEqual(tlog.verify_inclusion_proof(relabel, self.trust, "acme-tlog"), [])

    def test_consistency_detects_rewrite_and_fork(self):
        log, _ = self.grow(3)
        kept = log.latest_sth()
        log, _ = self.grow(4, start=3)
        proof = log.consistency_proof(3)
        self.assertEqual(tlog.verify_consistency_proof(proof, self.trust, "acme-tlog", known_sth=kept), [])
        # a fork: another log with the same id and keys but a different third entry
        fork_dir = os.path.join(self.dir, "fork")
        os.makedirs(fork_dir)
        fork = tlog.TLog(fork_dir, log.log_id)
        fork.append(log.entries[:2] + [tlog.make_entry("ab" * 32)], self.signers, "acme-tlog")
        fork.append(log.entries[3:], self.signers, "acme-tlog")
        forked = fork.consistency_proof(3)
        probs = tlog.verify_consistency_proof(forked, self.trust, "acme-tlog", known_sth=kept)
        self.assertTrue(probs and "tree head you kept" in probs[0])
        spliced = copy.deepcopy(forked)
        spliced["old_sth"] = kept
        self.assertIn("rewritten or forked", tlog.verify_consistency_proof(spliced, self.trust, "acme-tlog")[0])
        shrink = {**proof, "old_sth": proof["new_sth"], "new_sth": proof["old_sth"]}
        self.assertIn("smaller", tlog.verify_consistency_proof(shrink, self.trust, "acme-tlog")[0])

    def test_on_disk_tampering_is_detected(self):
        log, bundles = self.grow(3)
        entries = os.path.join(self.log_dir, tlog.ENTRIES_FILE)
        with open(entries, "rb") as fh:
            lines = fh.read().splitlines(keepends=True)
        doc = json.loads(lines[1])
        doc["added_at"] = "2001-01-01T00:00:00Z"   # back-date a logged bundle
        with open(entries, "wb") as fh:
            fh.write(lines[0] + kel.canonical_json(doc) + b"\n" + lines[2])
        with self.assertRaisesRegex(tlog.TLogError, "rewritten history"):
            tlog.TLog(self.log_dir)
        with open(entries, "wb") as fh:
            fh.write(b"".join(lines[:2]))
        with self.assertRaisesRegex(tlog.TLogError, "truncated"):
            tlog.TLog(self.log_dir)
        with open(entries, "wb") as fh:
            fh.write(b"".join(lines) + b"{not json\n")
        with self.assertRaisesRegex(tlog.TLogError, "bad entry"):
            tlog.TLog(self.log_dir)

    def test_duplicates_skipped_and_time_cannot_go_back(self):
        log, bundles = self.grow(2)
        log.append([tlog.bundle_entry(bundles[0][1])], self.signers, "acme-tlog")
        self.assertEqual(log.size, 2)
        with self.assertRaisesRegex(tlog.TLogError, "backwards"):
            log.append([], self.signers, "acme-tlog", timestamp="2001-01-01T00:00:00Z")
        with self.assertRaises(tlog.TLogError):
            tlog.bundle_entry(b'{"kel": "nope"}')
        with self.assertRaises(tlog.TLogError):
            tlog.bundle_entry(b"[1, 2")
        with self.assertRaises(tlog.TLogError):
            tlog.TLog(os.path.join(self.dir, "empty")).inclusion_proof("a" * 64)

    def test_cli_round_trip(self):
        paths = [self.bundle(i)[0] for i in range(3)]
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(tlog.main(["append", "--log", self.log_dir, "--keys", self.keys, "--producer",
                                        "acme-tlog"] + paths[:2]), 0)
            self.assertEqual(tlog.main(["append", "--log", self.log_dir, "--keys", self.keys, "--producer",
                                        "acme-tlog", paths[2]]), 0)
            proof = os.path.join(self.dir, "inc.json")
            self.assertEqual(tlog.main(["prove", "--log", self.log_dir, paths[1], "--out", proof]), 0)
            cons = os.path.join(self.dir, "cons.json")
            self.assertEqual(tlog.main(["consistency", "--log", self.log_dir, "--from", "2", "--out", cons]), 0)
            trust = os.path.join(self.keys, kel.PUBLIC_FILE)
            self.assertEqual(tlog.main(["verify", paths[1], "--proof", proof, "--trust", trust,
                                        "--producer", "acme-tlog"]), 0)
            self.assertEqual(tlog.main(["verify", paths[0], "--proof", proof, "--trust", trust,
                                        "--producer", "acme-tlog"]), 1)
            self.assertEqual(tlog.main(["verify-consistency", cons, "--trust", trust, "--producer", "acme-tlog",
                                        "--known-sth", os.path.join(self.log_dir, "sth", "2.json")]), 0)
        self.assertIn("OK", out.getvalue())
        with redirect_stderr(io.StringIO()):
            self.assertEqual(tlog.main(["consistency", "--log", self.log_dir, "--from", "1", "--out", cons]), 2)


if __name__ == "__main__":
    unittest.main()
