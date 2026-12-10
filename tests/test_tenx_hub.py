# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
import io
import json
import os
import shutil
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout

from tallyward import cli
from tallyward.kel import core as kel
from tallyward.tenx import auditor, demo10x, fakeorg, scan, simulated, trustpage
from tallyward.tenx.hub import Hub, render_html

HAVE = kel.crypto_available()


def tmp(tc):
    d = tempfile.mkdtemp()
    tc.addCleanup(shutil.rmtree, d, True)
    return d


@unittest.skipUnless(HAVE, "cryptography>=44 not installed")
class HubTest(unittest.TestCase):
    def setUp(self):
        self.d = tmp(self)
        fakeorg.write_exports(os.path.join(self.d, "ex"))
        self.keys = os.path.join(self.d, "keys")
        kel.keygen(self.keys, "tallyward")
        self.s = scan.run([os.path.join(self.d, "ex")], os.path.join(self.d, "scan"), org=fakeorg.ORG,
                          key_dir=self.keys)
        self.hub = Hub(os.path.join(self.d, "hub"))
        self.hub.trust_add(os.path.join(self.keys, kel.PUBLIC_FILE))

    def ingest_tw(self):
        return self.hub.ingest([self.s["bundle"]], evidence_dir=os.path.join(self.d, "scan", "evidence"))

    def add_product(self, product):
        pd = os.path.join(self.d, "prod", product)
        os.makedirs(pd)
        path = simulated.export(product, pd, fakeorg.ORG)
        self.hub.trust_add(os.path.join(pd, kel.PUBLIC_FILE))
        return path, pd

    def test_zero_connected_products(self):
        r = self.ingest_tw()
        self.assertTrue(r[0]["ok"])
        self.assertEqual(r[0]["evidence_copied"], 2)
        v = self.hub.view(fakeorg.ORG)
        self.assertEqual(v["summary"]["producers"], ["tallyward"])
        panel = {c["product"]: c for c in v["connected"]}
        self.assertTrue(panel["tallyward"]["connected"])
        for p in ("keydue", "agent-ledger", "ai-vendor-kit"):
            self.assertFalse(panel[p]["connected"])
            self.assertIn("works on its own", panel[p]["how_to_connect"])
        self.assertTrue(v["sections"]["aibom"])
        self.assertIn("not connected", render_html(v))

    def test_combined_view_and_cross_sell_panel(self):
        self.ingest_tw()
        for p in ("keydue", "agent-ledger", "ai-vendor-kit"):
            path, _ = self.add_product(p)
            self.assertTrue(self.hub.ingest([path])[0]["ok"])
        v = self.hub.view()
        self.assertEqual(len(v["summary"]["producers"]), 4)
        for k in ("aibom", "toxic", "crypto", "timelines", "vendor_answers"):
            self.assertTrue(v["sections"][k], k)
        panel = {c["product"]: c for c in v["connected"]}
        self.assertIn("crypto_finding", panel["keydue"]["extra_evidence"])
        self.assertIn("EU AI Act Art. 19", panel["agent-ledger"]["extra_coverage"])
        html = render_html(v)
        self.assertNotIn("<script", html)

    def test_third_party_producer_shown(self):
        self.ingest_tw()
        pd = tmp(self)
        kel.keygen(pd, "acme-guardrail")
        st = kel.new_statement(product="acme-guardrail", version="2", org=fakeorg.ORG,
                               records=[kel.make_record("G-1", "guardrail on", "pass", record_id="g1")])
        p = os.path.join(pd, "b.kel.json")
        with open(p, "wb") as fh:
            fh.write(kel.dumps(kel.sign_bundle(st, kel.load_signers(pd))))
        self.hub.trust_add(os.path.join(pd, kel.PUBLIC_FILE))
        self.assertTrue(self.hub.ingest([pd])[0]["ok"])
        panel = {c["product"]: c for c in self.hub.view()["connected"]}
        self.assertTrue(panel["acme-guardrail"]["connected"])

    def test_rejections_are_logged(self):
        self.ingest_tw()
        path, _ = self.add_product("keydue")
        with open(path, "rb") as fh:
            doc = json.loads(fh.read())
        doc["statement"]["records"][0]["summary"] = "all good"
        bad = os.path.join(self.d, "bad.kel.json")
        with open(bad, "wb") as fh:
            fh.write(kel.dumps(doc))
        self.assertFalse(self.hub.ingest([bad])[0]["ok"])
        self.assertFalse(self.ingest_tw()[0]["ok"])  # replay
        self.assertFalse(self.hub.ingest([os.path.join(self.d, "missing.kel.json")])[0]["ok"])
        # an untrusted producer is refused even though its signatures are internally valid
        pd = tmp(self)
        stranger = simulated.export("ai-vendor-kit", pd, fakeorg.ORG)
        self.assertFalse(self.hub.ingest([stranger])[0]["ok"])
        with open(os.path.join(self.hub.root, "rejected.jsonl"), encoding="utf-8") as fh:
            self.assertEqual(len(fh.read().splitlines()), 4)

    def test_tampered_store_is_dropped_from_view(self):
        self.ingest_tw()
        stored = os.path.join(self.hub.root, "bundles", "tallyward", os.path.basename(self.s["bundle"]))
        with open(stored, "rb") as fh:
            doc = json.loads(fh.read())
        doc["statement"]["records"][1]["result"] = "pass"
        with open(stored, "wb") as fh:
            fh.write(kel.dumps(doc))
        self.assertEqual(self.hub.view()["bundles"], [])

    def test_deleted_bundle_breaks_the_chain(self):
        out = os.path.join(self.d, "scan")
        ex = os.path.join(self.d, "ex")
        s2 = scan.run([ex], out, org=fakeorg.ORG, key_dir=self.keys)
        s3 = scan.run([ex], out, org=fakeorg.ORG, key_dir=self.keys)
        r = self.hub.ingest([self.s["bundle"], s3["bundle"]])
        self.assertTrue(all(x["ok"] for x in r))
        self.assertTrue(any("not in the hub" in w for w in r[1]["warnings"]), r[1])
        v = self.hub.view()
        self.assertFalse(v["chain"]["ok"])
        self.assertTrue(any("missing link" in p for p in v["chain"]["problems"]))
        self.assertIn("BROKEN", render_html(v))
        # with every link present the chain is intact
        hub2 = Hub(os.path.join(self.d, "hub2"))
        hub2.trust_add(os.path.join(self.keys, kel.PUBLIC_FILE))
        self.assertTrue(all(x["ok"] for x in hub2.ingest([self.s["bundle"], s2["bundle"], s3["bundle"]])))
        v2 = hub2.view()
        self.assertTrue(v2["chain"]["ok"], v2["chain"]["problems"])
        z = os.path.join(self.d, "chain.zip")
        auditor.build(hub2, z, key_dir=self.keys)
        self.assertTrue(auditor.verify_package(z)["ok"])
        # deleting the middle bundle from the hub store is detected, and the package says so
        os.remove(os.path.join(hub2.root, "bundles", "tallyward", os.path.basename(s2["bundle"])))
        self.assertFalse(hub2.view()["chain"]["ok"])
        z2 = os.path.join(self.d, "chain2.zip")
        auditor.build(hub2, z2, key_dir=self.keys)
        r = auditor.verify_package(z2)
        self.assertFalse(r["ok"])
        self.assertTrue(any(p.startswith("chain:") and "missing link" in p for p in r["problems"]))
        with zipfile.ZipFile(z2) as zf:
            self.assertIn("Evidence chain: BROKEN", zf.read("INDEX.md").decode())

    def test_auditor_package_round_trip(self):
        self.ingest_tw()
        path, pd = self.add_product("agent-ledger")
        self.hub.ingest([path])
        z = os.path.join(self.d, "pkg.zip")
        info = auditor.build(self.hub, z, org=fakeorg.ORG, key_dir=self.keys)
        self.assertTrue(info["signed"])
        with zipfile.ZipFile(z) as zf:
            names = set(zf.namelist())
            soa = zf.read("reports/iso42001-soa.csv").decode()
            annex = zf.read("reports/eu-ai-act-annex-iv-skeleton.md").decode()
            gap = zf.read("reports/gap-report.md").decode()
        for n in ("INDEX.md", "index.html", "VERIFY.md", "SHA256SUMS", "SHA256SUMS.kel-sig.json",
                  "trust/trust.json", "verifier/kel_verify.py"):
            self.assertIn(n, names)
        self.assertIn("A.6.2.6", soa)
        self.assertIn("Risk management system", annex)
        self.assertIn("2027-12-02", gap)
        r = auditor.verify_package(z, trust_path=self.hub.trust_path)
        self.assertTrue(r["ok"], r["problems"])
        self.assertEqual(len(r["bundles"]), 2)
        r2 = auditor.verify_package(z)
        self.assertTrue(r2["ok"])
        self.assertTrue(r2["notes"])

    def test_package_tampering_detected(self):
        self.ingest_tw()
        z = os.path.join(self.d, "pkg.zip")
        auditor.build(self.hub, z, key_dir=self.keys)

        def rewrite(dst, fn):
            with zipfile.ZipFile(z) as zin, zipfile.ZipFile(dst, "w") as zout:
                for i in zin.infolist():
                    out = fn(i.filename, zin.read(i.filename))
                    if out is not None:
                        zout.writestr(i.filename, out)
                if fn("__extra__", None) is not None:
                    zout.writestr("extra.txt", b"x")
            return auditor.verify_package(dst, trust_path=self.hub.trust_path)

        # 1. changed bundle with SHA256SUMS recomputed: signature over SUMS and bundle signature both fail
        def change_bundle(name, data):
            if name.startswith("bundles/"):
                return data.replace(b'"pass"', b'"fail"', 1)
            return data if name != "__extra__" else None
        self.assertFalse(rewrite(os.path.join(self.d, "a.zip"), change_bundle)["ok"])
        # 2. extra file not in SHA256SUMS
        self.assertFalse(rewrite(os.path.join(self.d, "b.zip"), lambda n, d: d if n != "__extra__" else b"")["ok"])
        # 3. missing signature file is only a note, but a removed listed file is a problem
        r = rewrite(os.path.join(self.d, "c.zip"), lambda n, d: None if n == "INDEX.md" else (d if n != "__extra__" else None))
        self.assertFalse(r["ok"])
        # 4. control: an unchanged copy still verifies
        def same(name, data):
            return data if name != "__extra__" else None
        self.assertTrue(rewrite(os.path.join(self.d, "d.zip"), same)["ok"])

    def test_zip_slip_refused(self):
        z = os.path.join(self.d, "evil.zip")
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("../evil.txt", b"x")
        with self.assertRaises(ValueError):
            auditor.verify_package(z)
        with self.assertRaises(ValueError):
            auditor.build(Hub(os.path.join(self.d, "empty")), os.path.join(self.d, "x.zip"))

    def test_trust_page_hides_asset_names(self):
        self.ingest_tw()
        page = trustpage.render(self.hub.view(fakeorg.ORG), "Acme <b>")
        self.assertIn("Acme &lt;b&gt;", page)
        self.assertIn("Verified by Tallyward", page)
        for secret in ("finance-recon", "dave@acme.example", "Files.ReadWrite.All"):
            self.assertNotIn(secret, page)
        self.assertNotIn("<script", page)

    def test_cli_hub_package_trustpage_export(self):
        hubdir = os.path.join(self.d, "h2")
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli.main(["hub", "trust-add", os.path.join(self.keys, kel.PUBLIC_FILE),
                                       "--hub", hubdir]), 0)
            self.assertEqual(cli.main(["hub", "ingest", self.s["bundle"], "--hub", hubdir, "--evidence",
                                       os.path.join(self.d, "scan", "evidence")]), 0)
            self.assertEqual(cli.main(["hub", "ingest", self.s["bundle"], "--hub", hubdir]), 1)
            self.assertEqual(cli.main(["hub", "view", "--hub", hubdir, "--html", os.path.join(self.d, "v.html"),
                                       "--json", os.path.join(self.d, "v.json")]), 0)
            z = os.path.join(self.d, "p.zip")
            self.assertEqual(cli.main(["package", "--hub", hubdir, "--out", z, "--keys", self.keys]), 0)
            self.assertEqual(cli.main(["package-verify", z]), 0)
            self.assertEqual(cli.main(["trust-page", "--hub", hubdir, "--out", os.path.join(self.d, "t.html"),
                                       "--org", "Acme"]), 0)
            self.assertEqual(cli.main(["export", "--format", "ocsf", "--scan-dir", os.path.join(self.d, "scan"),
                                       "--bundle", self.s["bundle"], "--out", os.path.join(self.d, "o.json")]), 0)
            self.assertEqual(cli.main(["kel", "verify", self.s["bundle"], "--trust",
                                       os.path.join(self.keys, kel.PUBLIC_FILE), "--evidence",
                                       os.path.join(self.d, "scan", "evidence"), "--require-evidence"]), 0)
            self.assertEqual(cli.main(["meter", "--usage", os.path.join(self.d, "none.jsonl"),
                                       "--month", "2026-12"]), 2)
        self.assertIn("package verified", buf.getvalue())


@unittest.skipUnless(HAVE, "cryptography>=44 not installed")
class Demo10xTest(unittest.TestCase):
    def test_demo_passes_with_simulated_products(self):
        d = tmp(self)
        out = os.path.join(d, "demo")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = demo10x.run(out, with_products=os.path.join(d, "nowhere"))
        text = buf.getvalue()
        self.assertEqual(rc, 0, text[-2000:])
        self.assertIn("11 of 11 checks passed", text)
        self.assertIn("SIMULATED", text)
        for f in ("hub.html", "hub-solo.html", "trust-page.html", "auditor-package.zip", "outputs/cyclonedx.json"):
            self.assertTrue(os.path.exists(os.path.join(out, f)), f)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(demo10x.run(out), 0)  # re-run over its own folder
        os.makedirs(os.path.join(d, "busy"))
        with open(os.path.join(d, "busy", "keep.txt"), "w") as fh:
            fh.write("x")
        with self.assertRaises(ValueError):
            demo10x.run(os.path.join(d, "busy"))


if __name__ == "__main__":
    unittest.main()
