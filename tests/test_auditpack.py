# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Keelhold
"""Acceptance tests T1-T13 for the audit evidence pack (spec: keelhold-drafts Bottlenecks section 8).

All data is synthetic (tallyward.auditpack.demo). Heavy test T12 runs only with TALLYWARD_SLOW=1.
"""
import datetime as dt
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from tallyward.auditpack import demo
from tallyward.auditpack.build import build_pack
from tallyward.auditpack.source import from_directory
from tallyward.auditverify import standalone_verify as sv
from tallyward.kel import core as kel

REPO = Path(__file__).resolve().parents[1]
BUILT_AT = "2027-01-02T00:00:00Z"
KEYS_CACHE: dict = {}


def _keys(root: str) -> str:
    """Producer keys are slow-ish to make (ML-DSA); make them once and copy."""
    if "dir" not in KEYS_CACHE:
        d = tempfile.mkdtemp(prefix="tw-keys-")
        kel.keygen(d, demo.PRODUCER, now=dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
        KEYS_CACHE["dir"] = d
    dst = os.path.join(root, "producer-keys")
    shutil.copytree(KEYS_CACHE["dir"], dst)
    return dst


def make_pack(root: str, *, bundles=6, per_bundle=5, seed="s1", mutate_src=None) -> dict:
    src = demo.make_source(root, bundles=bundles, per_bundle=per_bundle, keys_dir=_keys(root))
    if mutate_src:
        mutate_src(src)
    out = os.path.join(root, "pack")
    build_pack(from_directory(src["src"]), out, period_start=demo.PERIOD[0], period_end=demo.PERIOD[1],
               signers=kel.load_signers(src["keys"]), producer=demo.PRODUCER, built_at=BUILT_AT, seed=seed)
    src["pack"] = out
    return src


def verify(info, **kw) -> dict:
    return sv.verify_pack(info["pack"], trust_path=kw.pop("trust", info["trust"]), seed=kw.pop("seed", "auditor"), **kw)


def result(res, check_id):
    return next(c for c in res["checks"] if c["id"] == check_id)


def failed(res):
    return {c["id"] for c in res["checks"] if c["result"] == sv.FAIL}


class AuditPack(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="tw-ap-")
        self.addCleanup(shutil.rmtree, self.root, True)

    # T1 happy path, with the network switched off
    def test_t1_happy_path_offline(self):
        info = make_pack(self.root)
        real = socket.socket

        def no_net(*a, **k):
            raise AssertionError("verifier tried to use the network")
        socket.socket = no_net
        try:
            res = verify(info)
        finally:
            socket.socket = real
        self.assertTrue(res["all_checks_passed"], failed(res))
        self.assertGreater(res["population"], 0)

    # T2 tamper: one byte in one record
    def test_t2_tampered_record_is_named(self):
        info = make_pack(self.root)
        b = sorted(Path(info["pack"], "bundles").glob("*.kel.json"))[2]
        raw = b.read_text(encoding="utf-8")
        m = re.search(r'"action":"([a-z_]+)"', raw) or re.search(r'"action": "([a-z_]+)"', raw)
        self.assertIsNotNone(m)
        b.write_text(raw.replace(m.group(0), m.group(0).replace(m.group(1), m.group(1)[:-1] + "X"), 1), encoding="utf-8")
        res = verify(info)
        self.assertFalse(res["all_checks_passed"])
        self.assertTrue(failed(res) & {"VP-02", "VP-03"})
        details = " ".join(d for c in res["checks"] if c["result"] == sv.FAIL for d in c["details"])
        self.assertIn(b.name, details)

    # T3 deletion of one bundle inside the pack
    def test_t3_deleted_bundle_detected(self):
        info = make_pack(self.root)
        sorted(Path(info["pack"], "bundles").glob("*.kel.json"))[3].unlink()
        res = verify(info)
        self.assertFalse(res["all_checks_passed"])
        self.assertTrue(failed(res) & {"VP-02", "VP-04", "VP-06"})

    # T4 truncation at the source: last bundle dropped before the pack is built, log still has it
    def test_t4_truncated_source_fails_completeness(self):
        def drop_last(src):
            sorted(Path(src["src"], "bundles").glob("*.kel.json"))[-1].unlink()
        info = make_pack(self.root, mutate_src=drop_last)
        res = verify(info)
        self.assertFalse(res["all_checks_passed"])
        self.assertIn("VP-06", failed(res))

    # T5 post-quantum downgrade: a bundle with only the Ed25519 signature
    def test_t5_missing_pq_signature_fails(self):
        def downgrade(src):
            p = sorted(Path(src["src"], "bundles").glob("*.kel.json"))[2]
            doc = json.loads(p.read_text(encoding="utf-8"))
            sigs = doc.get("signatures")
            self.assertIsInstance(sigs, list)
            doc["signatures"] = [s for s in sigs if s.get("alg") == "Ed25519"]
            p.write_bytes(kel.dumps(doc))
        info = make_pack(self.root, mutate_src=downgrade)
        res = verify(info)
        self.assertFalse(res["all_checks_passed"])
        self.assertIn("VP-03", failed(res))

    # T6 revoked key: refused whatever the bundle date
    def test_t6_revoked_key_fails(self):
        info = make_pack(self.root)
        doc = json.loads(Path(info["trust"]).read_text(encoding="utf-8"))
        kid = next(k["kid"] for k in doc["keys"] if k["alg"] == "Ed25519")
        doc["revoked"] = [{"kid": kid, "revoked_at": "2026-01-01T00:00:00Z", "reason": "test"}]
        t = Path(self.root, "trust-revoked.json")
        t.write_text(json.dumps(doc), encoding="utf-8")
        res = verify(info, trust=str(t))
        self.assertFalse(res["all_checks_passed"])
        self.assertTrue(failed(res) & {"VP-02", "VP-03"})

    # T7 determinism: same inputs + seed give a byte-identical manifest
    def test_t7_deterministic_manifest(self):
        a = make_pack(os.path.join(self.root, "a"))
        b_root = os.path.join(self.root, "b")
        shutil.copytree(os.path.join(self.root, "a", "src"), os.path.join(b_root, "src"))
        out = os.path.join(b_root, "pack")
        build_pack(from_directory(os.path.join(b_root, "src")), out, period_start=demo.PERIOD[0],
                   period_end=demo.PERIOD[1], signers=kel.load_signers(a["keys"]), producer=demo.PRODUCER,
                   built_at=BUILT_AT, seed="s1")
        self.assertEqual(Path(a["pack"], "MANIFEST.json").read_bytes(), Path(out, "MANIFEST.json").read_bytes())
        s1 = verify(a, seed="x")["sample"]
        self.assertEqual(s1, verify(a, seed="x")["sample"])
        self.assertNotEqual([r["record_id"] for r in s1], [r["record_id"] for r in verify(a, seed="y")["sample"]])

    # T8 sampling table and selection
    def test_t8_sampling(self):
        self.assertEqual(sv.sample_size(1), 1)
        self.assertEqual(sv.sample_size(50), 5)
        self.assertEqual(sv.sample_size(10_000), 40)
        pop = [f"r{i}" for i in range(10_000)]
        s = sv.select_sample(pop, "seed", 40)
        self.assertEqual(len(s), 40)
        self.assertTrue(set(s) <= set(pop))
        self.assertEqual(s, sv.select_sample(pop, "seed", 40))
        self.assertNotEqual(s, sv.select_sample(pop, "other", 40))

    # T9 requirement map coverage
    def test_t9_profile_rows(self):
        prof = json.loads((REPO / "tallyward" / "auditverify" / "audit-0.1.json").read_text(encoding="utf-8"))
        self.assertTrue(prof["rows"])
        for r in prof["rows"]:
            self.assertIn(r["status"], {"mapped", "partial", "gap", "pending-standard-text"}, r["req_id"])
            if r["status"] in {"mapped", "partial"}:
                self.assertTrue(r.get("kel_fields") and r.get("test_id"), r["req_id"])
            if r.get("source_url"):
                self.assertRegex(r.get("source_sha256", ""), r"^[0-9a-f]{64}$", r["req_id"])
            if r["req_id"].startswith("ISO24970"):
                self.assertEqual(r["status"], "pending-standard-text", "no ISO 24970 field mapping before the text is bought")

    # T10 wording: no claims an auditor would object to
    def test_t10_no_overclaiming_words(self):
        info = make_pack(self.root)
        wp = os.path.join(self.root, "wp")
        sv.main([info["pack"], "--trust", info["trust"], "--seed", "a", "--out", wp])
        texts = [Path(info["pack"], "IPE_MEMO.md"), Path(wp, "WORKPAPER.md"), Path(wp, "WORKPAPER.html"),
                 REPO / "tallyward" / "auditverify" / "audit-0.1.json"]
        for p in texts:
            t = p.read_text(encoding="utf-8").lower()
            for bad in ("compliant", "certified", "guarantee of audit", "audit-proof"):
                self.assertNotIn(bad, t, f"{p.name} says {bad!r}")

    # T11 the auditor's single-file verifier, run isolated with no tallyward import
    def test_t11_standalone_verifier(self):
        info = make_pack(self.root)
        tool = Path(self.root, "auditor-tool")
        shutil.copytree(Path(info["pack"], "verifier"), tool)
        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH",)}
        r = subprocess.run([sys.executable, "-I", str(tool / "standalone_verify.py"), info["pack"], "--trust",
                            info["trust"], "--seed", "auditor"], capture_output=True, text=True, cwd=str(tool),
                           env=env, timeout=300)
        self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-2000:])
        self.assertIn("all checks passed", r.stdout)
        src = (tool / "standalone_verify.py").read_text(encoding="utf-8")
        self.assertNotRegex(src, r"(?m)^\s*(from|import)\s+tallyward", "the auditor tool must not need tallyward")

    # T12 scale: 10,000 receipts build + verify under 60 s
    @unittest.skipUnless(os.environ.get("TALLYWARD_SLOW") == "1", "set TALLYWARD_SLOW=1 for the scale test")
    def test_t12_scale(self):
        t0 = time.perf_counter()
        info = make_pack(self.root, bundles=100, per_bundle=100)
        res = verify(info)
        took = time.perf_counter() - t0
        self.assertTrue(res["all_checks_passed"], failed(res))
        self.assertGreaterEqual(res["population"], 10_000)
        self.assertLess(took, 60, f"took {took:.1f}s")

    # T13 no AI and no network packages in the audit pack code; core deps stay empty
    def test_t13_no_ai_no_network_imports(self):
        code = "import sys, tallyward.auditpack.build, tallyward.auditpack.cli, tallyward.auditverify.standalone_verify;" \
               "print(','.join(sorted(sys.modules)))"
        mods = set(subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=str(REPO),
                                  check=True, timeout=120).stdout.strip().split(","))
        for bad in ("anthropic", "openai", "requests", "httpx", "urllib3", "aiohttp", "torch", "transformers",
                    "langchain", "ollama", "urllib.request", "http.client"):
            self.assertNotIn(bad, mods)
        self.assertRegex((REPO / "pyproject.toml").read_text(encoding="utf-8"), r"(?m)^dependencies = \[\]")


if __name__ == "__main__":
    unittest.main()
