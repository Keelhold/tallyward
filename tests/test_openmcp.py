# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Open MCP server: JSON-RPC over in-process pipes, tool listing with read-only
annotations, each tool on real files, root confinement, malformed input, and
the MCP Registry metadata (server.json) that is NOT published from here."""
import io
import json
import os
import shutil
import tempfile
import unittest

from tallyward import __version__
from tallyward.kel import core as kel
from tallyward.kel import tlog
from tallyward.openmcp import server

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(ROOT, "examples", "github-action", "exports")
HAVE = kel.crypto_available()


def rpc(srv, method, params=None, mid=1):
    msg = {"jsonrpc": "2.0", "id": mid, "method": method}
    if params is not None:
        msg["params"] = params
    return srv.handle(msg)


def call(srv, name, **args):
    return rpc(srv, "tools/call", {"name": name, "arguments": args})["result"]


class ProtocolTest(unittest.TestCase):
    def setUp(self):
        self.srv = server.Server([ROOT])

    def test_stdio_round_trip(self):
        lines = [{"jsonrpc": "2.0", "id": 1, "method": "initialize",
                  "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                             "clientInfo": {"name": "t", "version": "1"}}},
                 {"jsonrpc": "2.0", "method": "notifications/initialized"},
                 {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                 {"jsonrpc": "2.0", "id": 3, "method": "ping"}]
        inp = io.BytesIO(b"\n".join(json.dumps(x).encode() for x in lines) + b"\n\nnot json\n")
        out = io.BytesIO()
        self.srv.serve(inp, out)
        resps = [json.loads(x) for x in out.getvalue().splitlines()]
        self.assertEqual([r.get("id") for r in resps], [1, 2, 3, None])
        init = resps[0]["result"]
        self.assertEqual(init["protocolVersion"], "2025-06-18")
        self.assertEqual(init["serverInfo"]["version"], __version__)
        self.assertTrue(self.srv.initialized)
        self.assertEqual(resps[3]["error"]["code"], -32700)

    def test_unknown_version_gets_latest(self):
        r = rpc(self.srv, "initialize", {"protocolVersion": "1999-01-01"})
        self.assertEqual(r["result"]["protocolVersion"], server.PROTOCOL_VERSIONS[0])

    def test_tools_are_read_only_and_titled(self):
        tools = rpc(self.srv, "tools/list")["result"]["tools"]
        self.assertEqual({t["name"] for t in tools},
                         {"scan_exports", "kel_verify", "tlog_verify_inclusion", "explain_control"})
        for t in tools:
            self.assertTrue(t["title"])
            a = t["annotations"]
            self.assertTrue(a["readOnlyHint"])
            self.assertFalse(a["destructiveHint"])
            self.assertFalse(a["openWorldHint"])
            self.assertFalse(t["inputSchema"]["additionalProperties"])

    def test_errors(self):
        self.assertEqual(rpc(self.srv, "nope")["error"]["code"], -32601)
        self.assertEqual(rpc(self.srv, "tools/call", {"name": "rm"})["error"]["code"], -32602)
        self.assertEqual(rpc(self.srv, "tools/call", {"name": "explain_control", "arguments": {}})["error"]["code"],
                         -32602)
        self.assertEqual(rpc(self.srv, "tools/call", {"name": "explain_control",
                                                      "arguments": {"control_id": "x", "evil": 1}})["error"]["code"],
                         -32602)
        self.assertEqual(self.srv.handle([1])["error"]["code"], -32600)
        self.assertEqual(rpc(self.srv, "ping", params=[1])["error"]["code"], -32602)
        self.assertIsNone(self.srv.handle({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}}))
        r = call(self.srv, "explain_control", control_id="TW-NOPE")
        self.assertTrue(r["isError"])

    def test_explain(self):
        r = call(self.srv, "explain_control", control_id="tw-log-01", asset="entra:agent:x")
        self.assertFalse(r["isError"])
        s = r["structuredContent"]
        self.assertEqual(s["control_id"], "TW-LOG-01")
        self.assertNotIn("eu_ai_act", s["frameworks"])          # never claimed for Art. 12
        self.assertIn("not mapped to EU AI Act Art. 12", " ".join(s["notes"]))
        self.assertIn("entra:agent:x", r["content"][0]["text"])

    def test_scan_exports_reads_only(self):
        before = sorted(os.listdir(EXAMPLE))
        r = call(self.srv, "scan_exports", paths=[EXAMPLE])
        self.assertFalse(r["isError"], r)
        s = r["structuredContent"]
        self.assertEqual(s["assets"], 3)
        fails = {c["control"] for c in s["controls"] if c["result"] == "fail"}
        self.assertEqual(fails, {"TW-OWN-01", "TW-PRIV-01"})
        self.assertEqual(sorted(os.listdir(EXAMPLE)), before)

    def test_paths_outside_roots_are_refused(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        srv = server.Server([os.path.join(ROOT, "examples")])
        for p in (os.path.join(ROOT, "README.md"), os.path.join(ROOT, "examples", "..", "README.md"), d, "", None):
            r = call(srv, "scan_exports", paths=[p])
            self.assertTrue(r["isError"], p)
        r = call(srv, "scan_exports", paths=["github-action/exports/missing.json"])
        self.assertIn("does not exist", r["content"][0]["text"])
        self.assertEqual(server.main(["--root", os.path.join(d, "nope")]), 2)


@unittest.skipUnless(HAVE, "cryptography>=44 not installed")
class VerifyToolsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.d, True)
        keys = os.path.join(cls.d, "keys")
        kel.keygen(keys, "acme")
        signers = kel.load_signers(keys)
        cls.trust = os.path.join(keys, kel.PUBLIC_FILE)
        prev, cls.bundles = None, []
        for i in range(2):
            rec = kel.make_record("TW-OWN-01", "owners", "fail" if i else "pass", rule_version="r1",
                                  record_id=f"r{i}")
            st = kel.new_statement(product="acme", version="1", org="Acme", records=[rec], previous=prev)
            prev = kel.statement_digest(st)
            p = os.path.join(cls.d, f"b{i}.kel.json")
            with open(p, "wb") as fh:
                fh.write(kel.dumps(kel.sign_bundle(st, signers)))
            cls.bundles.append(p)
        log = tlog.TLog(os.path.join(cls.d, "log"))
        log.append([tlog.bundle_entry(kel.read_bundle(p)) for p in cls.bundles], signers, "acme")
        cls.proof = os.path.join(cls.d, "proof.json")
        with open(cls.proof, "wb") as fh:
            fh.write(kel.dumps(log.inclusion_proof(tlog.bundle_entry(kel.read_bundle(cls.bundles[1]))["sha256"])))
        cls.srv = server.Server([cls.d])

    def test_kel_verify_and_chain(self):
        r = call(self.srv, "kel_verify", bundles=self.bundles, trust=self.trust, chain=True)
        self.assertFalse(r["isError"], r)
        s = r["structuredContent"]
        self.assertEqual((s["verified"], s["total"]), (2, 2))
        self.assertTrue(s["chain"]["ok"])
        self.assertEqual(s["bundles"][1]["failing"], ["TW-OWN-01"])
        r = call(self.srv, "kel_verify", bundles=[self.bundles[1]], trust=self.trust, chain=True,
                 at="2001-01-01T00:00:00Z")
        self.assertTrue(r["isError"])

    def test_tampered_bundle_fails(self):
        doc = json.loads(kel.read_bundle(self.bundles[0]))
        doc["statement"]["records"][0]["result"] = "fail"
        p = os.path.join(self.d, "tampered.kel.json")
        with open(p, "wb") as fh:
            fh.write(kel.dumps(doc))
        r = call(self.srv, "kel_verify", bundles=[p], trust=self.trust)
        self.assertTrue(r["isError"])
        self.assertFalse(r["structuredContent"]["bundles"][0]["ok"])

    def test_tlog_inclusion(self):
        r = call(self.srv, "tlog_verify_inclusion", bundle=self.bundles[1], proof=self.proof, trust=self.trust,
                 producer="acme")
        self.assertFalse(r["isError"], r)
        self.assertEqual(r["structuredContent"]["tree_size"], 2)
        r = call(self.srv, "tlog_verify_inclusion", bundle=self.bundles[0], proof=self.proof, trust=self.trust,
                 producer="acme")
        self.assertTrue(r["isError"])


class RegistryMetadataTest(unittest.TestCase):
    def test_server_json(self):
        with open(os.path.join(ROOT, "server.json"), encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertTrue(doc["$schema"].startswith("https://static.modelcontextprotocol.io/schemas/"))
        self.assertRegex(doc["name"], r"^io\.github\.[A-Za-z0-9-]+/[a-z0-9-]+$")
        self.assertEqual(doc["version"], __version__)
        pkg = doc["packages"][0]
        self.assertEqual((pkg["registryType"], pkg["identifier"], pkg["version"]), ("pypi", "tallyward", __version__))
        self.assertEqual(pkg["transport"], {"type": "stdio"})
        self.assertLessEqual(len(doc["description"]), 200)
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            self.assertIn(f"mcp-name: {doc['name']} -->", fh.read())

    def test_tallyward_mcp_subcommand_dispatches(self):
        from tallyward import cli
        with self.assertRaises(SystemExit) as cm, \
                __import__("contextlib").redirect_stdout(io.StringIO()) as out:
            cli.main(["mcp", "--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("tallyward-mcp", out.getvalue())


if __name__ == "__main__":
    unittest.main()
