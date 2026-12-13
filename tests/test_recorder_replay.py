# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Incident replay and chain-of-custody packages (tallyward.flightops), offline."""
import json
import os
import unittest

from tallyward.flightops import custody as cu
from tallyward.flightops import replay as rp
from tallyward.flightops.cli import main as ops_main
from tallyward.kel import core as kel
from tallyward.recorder import Recorder, RecorderError
from tallyward.recorder.bundle import export_bundle

from recorder_fakes import FakeTSA, TempDir, keys, trust


def _read(path, mode="rb", **kw):
    with open(path, mode, **kw) as fh:
        return fh.read()


def _write(path, data, mode="wb"):
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as fh:
        fh.write(data)

P, X = "acme-ops", "ir-custodian"


def _make_run(d, sealed=True):
    rec = Recorder.in_process(os.path.join(d, "r"), signers=kel.load_signers(keys(P)), producer=P,
                              actor="svc-deploy", actor_type="service_account", checkpoint_every=3,
                              checkpoint_seconds=None, timestamper=FakeTSA())
    rec.record(tool="git pull", args={"ref": "main"}, correlation_id="inc-42", ran_at="2026-12-10T09:00:00.000Z")
    with rec.tool_call("deploy", args={"env": "prod"}, correlation_id="inc-42"):
        pass
    rec.deny("drop_table", reason="destructive SQL needs approval", agent="ops-agent", actor_type="ai_agent",
             correlation_id="inc-42", policy_ref="policy@sha256:abc#no-drop")
    rec.record(tool="rotate", agent="ops-agent", actor_type="ai_agent", outcome="pending", phase="attempt",
               call_id="c-open")
    rec.record(tool="<script>alert(1)</script>", agent="bot|pipe", actor_type="bot")
    rec.close(seal=sealed)
    return os.path.join(d, "r")


class ReplayTest(unittest.TestCase):
    def test_replay_store_bundle_and_filters(self):
        with TempDir() as d:
            store = _make_run(d)
            t = rp.write_replay(store, trust(P), os.path.join(d, "out"))
            self.assertTrue(t["verified"])
            self.assertEqual(t["source_kind"], "recorder store")
            self.assertEqual(set(t["actors"]), {"svc-deploy", "ops-agent", "bot|pipe", f"recorder:{P}"})
            self.assertEqual(t["actors"]["ops-agent"]["denied"], 1)
            self.assertTrue(any("c-open" in f for f in t["flags"]))
            md = _read(os.path.join(d, "out", "replay.md"), "r", encoding="utf-8")
            html = _read(os.path.join(d, "out", "replay.html"), "r", encoding="utf-8")
            self.assertIn("destructive SQL needs approval", md)
            self.assertIn("bot\\|pipe", md)
            self.assertNotIn("<script>", html)
            self.assertNotIn("<script", html.replace("&lt;script", ""))
            self.assertIn("default-src 'none'", html)
            f = rp.build_timeline(*rp.load_verified(store, trust(P)), actor="ops-agent")
            self.assertEqual({r["actor"] for r in f["rows"]}, {"ops-agent"})
            f = rp.build_timeline(*rp.load_verified(store, trust(P)), correlation_id="inc-42",
                                  start="2026-12-10T10:00:00Z")
            self.assertTrue(all(r["correlation_id"] == "inc-42" for r in f["rows"]))
            self.assertNotIn("git pull", [r["resource"].split(":", 1)[1] for r in f["rows"]])
            b = os.path.join(d, "b")
            export_bundle(store, b, kel.load_signers(keys(P)))
            tb = rp.load_verified(b, trust(P))
            self.assertEqual(tb[0], "flight bundle")
            self.assertTrue(tb[1]["ok"], tb[1]["problems"])
            with self.assertRaises(RecorderError):
                rp.load_verified(d, trust(P))
            with self.assertRaises(RecorderError):
                rp.build_timeline(*tb, start="last tuesday")

    def test_replay_flags_tampering(self):
        with TempDir() as d:
            store = _make_run(d)
            ep = os.path.join(store, "entries.jsonl")
            L = _read(ep).splitlines()
            L[2] = L[2].replace(b'"allow"', b'"deny"', 1)
            _write(ep, b"\n".join(L[:-1]) + b"\n")
            tf = os.path.join(d, "t.json")
            _write(tf, kel.dumps(trust(P).to_doc()))
            self.assertEqual(ops_main(["replay", store, "--trust", tf, "--out", os.path.join(d, "o")]), 1)
            t = rp.build_timeline(*rp.load_verified(store, trust(P)))
            self.assertFalse(t["verified"])
            self.assertGreaterEqual(t["unverified_rows"], 1)
            self.assertIn("UNVERIFIED", rp.render_html(t))
            self.assertTrue(any("truncated" in f for f in t["flags"]))


class CustodyTest(unittest.TestCase):
    def test_export_verify_and_tamper(self):
        with TempDir() as d:
            store = _make_run(d)
            tr = trust(P, X)
            out = os.path.join(d, "pkg")
            rep = cu.export_custody(store, out, trust(P), kel.load_signers(keys(X)), exporter=X,
                                    select=lambda r: r["actor"]["id"] == "ops-agent",
                                    selection={"actor": "ops-agent"}, case_id="INC-42", purpose="regulator request",
                                    operator="IR on-call")
            self.assertTrue(rep["ok"], rep["problems"])
            self.assertTrue(rep["sealed"])
            self.assertEqual(rep["entries"], 4)           # run start + 2 selected + run end
            self.assertGreater(rep["anchors"], 0)
            self.assertTrue(cu.is_custody_package(out))
            v = cu.verify_custody_dir(out, tr)
            self.assertTrue(v["ok"], v["problems"])
            self.assertEqual(v["custody"][0]["operator"], "IR on-call")
            # the KEL bundle verifies with the unchanged KEL verifier
            tf = os.path.join(d, "t.json")
            _write(tf, kel.dumps(tr.to_doc()))
            self.assertEqual(kel.main([os.path.join(out, "kel", "0001.kel.json"), "--trust", tf]), 0)
            from tallyward.cli import main as tw
            self.assertEqual(tw(["kel", "verify", "--trust", tf, out]), 0)
            self.assertEqual(tw(["custody-verify", out, "--trust", tf, "--json"]), 0)
            t = rp.build_timeline(*rp.load_verified(out, tr))
            self.assertEqual(t["source_kind"], "custody package")
            self.assertTrue(t["custody"])
            # without the custodian's keys the package fails
            self.assertFalse(cu.verify_custody_dir(out, trust(P))["ok"])
            # tamper: edit a selected entry
            ep = os.path.join(out, "entries.jsonl")
            raw = _read(ep)
            _write(ep, raw.replace(b"destructive SQL", b"approved SQL"))
            bad = cu.verify_custody_dir(out, tr)
            self.assertFalse(bad["ok"])
            self.assertTrue(any("inclusion" in p or "does not verify" in p for p in bad["problems"]))
            _write(ep, raw)
            # tamper: rewrite the custody log
            cp = os.path.join(out, "custody.jsonl")
            line = json.loads(_read(cp))
            line["event"]["operator"] = "someone else"
            _write(cp, kel.canonical_json(line) + b"\n")
            self.assertFalse(cu.verify_custody_dir(out, tr)["ok"])

    def test_cli_and_refusals(self):
        with TempDir() as d:
            store = _make_run(d)
            tf = os.path.join(d, "t.json")
            _write(tf, kel.dumps(trust(P).to_doc()))
            out = os.path.join(d, "pkg")
            self.assertEqual(ops_main(["custody-export", store, "--trust", tf, "--out", out, "--keys", keys(X),
                                       "--exporter", X, "--seq", "1,2", "--case-id", "C-1"]), 0)
            self.assertEqual(ops_main(["custody-export", store, "--trust", tf, "--out", out, "--keys", keys(X),
                                       "--exporter", X]), 2)          # out not empty
            # a source that does not verify is refused
            ep = os.path.join(store, "entries.jsonl")
            L = _read(ep).splitlines()
            _write(ep, b"\n".join(L[:-2]) + b"\n")
            with self.assertRaises(RecorderError):
                cu.export_custody(store, os.path.join(d, "p2"), trust(P), kel.load_signers(keys(X)), exporter=X)

    def test_unsealed_run(self):
        with TempDir() as d:
            store = _make_run(d, sealed=False)
            rep = cu.export_custody(store, os.path.join(d, "p"), trust(P), kel.load_signers(keys(X)), exporter=X,
                                    allow_unsealed=True)
            self.assertTrue(rep["ok"], rep["problems"])
            self.assertFalse(rep["sealed"])
            self.assertFalse(cu.verify_custody_dir(os.path.join(d, "p"), trust(P, X))["ok"])


if __name__ == "__main__":
    unittest.main()
