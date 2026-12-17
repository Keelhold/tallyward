# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Invictra
"""Hostile export files against the scanner's readers. Each test says what it proves.

Found by the test lab on 2026-12-17: JSON nested a few thousand deep raised RecursionError out of the scanner, and an
export whose platform was a list or a dict raised TypeError.
"""
import base64
import contextlib
import copy
import glob
import io
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from tallyward.connectors import aws, base, microsoft, okta, runner
from tallyward.openscan import aibom, cli, exports, recipes, repo, scan
from tallyward.openscan.aibom import AIBOM

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLES = sorted(glob.glob(os.path.join(HERE, "..", "examples", "readiness-report", "exports", "*.export.json")))
OKTA = next(p for p in EXAMPLES if "okta" in p)
DEEP = "[" * 100000 + "]" * 100000
BAD = [None, 5, 1.5, True, "x", [], ["a"], {}, {"a": 1}, [[1]], [{"a": []}], "\ud800", 10 ** 400]


class ScannerHardening(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="scan-hard-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def write(self, text, name="e.export.json"):
        p = os.path.join(self.d, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return p

    def test_regression_json_nested_too_deeply_is_a_clear_error_in_every_reader(self):
        """Proves depth is capped: a deep file is refused in words, quickly, and never as RecursionError."""
        head = json.dumps({"format": exports.EXPORT_FORMAT, "format_version": exports.EXPORT_VERSION, "platform": "okta"})[:-1]
        start = time.perf_counter()
        for text in (DEEP, head + ', "apps": ' + DEEP + "}", '{"a":' * 50000 + "1" + "}" * 50000):
            with self.assertRaisesRegex(ValueError, "nested too deeply"):
                exports.load_export(self.write(text))
            with self.assertRaisesRegex(ValueError, "nested too deeply"):
                recipes.read_json_docs(self.write(text))
            self.assertIsNone(repo.mcp_servers(text))
        self.assertLess(time.perf_counter() - start, 5.0, "nine refusals of a 200 KB deep file take under five seconds")

    def test_nesting_the_parser_accepts_is_still_refused(self):
        """Proves a value nested 600 deep inside one field, which json.loads reads without complaint, is refused at the
        door and does not become a RecursionError in a later step."""
        with open(OKTA, encoding="utf-8") as fh:
            doc = json.load(fh)
        for depth in (70, 600, 900):
            doc["tools"][0]["verified"] = json.loads("[" * depth + "]" * depth)
            f = self.write(json.dumps(doc))
            for read in (exports.load_export, recipes.read_json_docs, lambda f: scan.inventory([f], self.d)):
                with self.assertRaisesRegex(ValueError, "nested too deeply"):
                    read(f)
        deep = "[" * 600 + "]" * 600
        self.assertIsNone(base._json_or_none(deep.encode()))
        self.assertEqual(aws.policy_actions('{"Statement": ' + deep + "}"), [])
        self.assertEqual(microsoft._as_list(deep), [])
        self.assertIsNone(repo.mcp_servers('{"mcpServers": ' + deep + "}"))
        token = "h." + base64.urlsafe_b64encode(DEEP.encode()).decode().rstrip("=") + ".s"
        self.assertEqual(microsoft.jwt_claims(token), {})
        for read in (AIBOM.load, runner.load_policy):
            with self.assertRaisesRegex(ValueError, "nested too deeply"):
                read(self.write(deep))

    def test_regression_a_folder_with_a_deep_export_stops_the_scan_and_names_the_file(self):
        """Proves one extra field cannot drop a whole platform from the inventory without a word."""
        folder = os.path.join(self.d, "exports")
        os.mkdir(folder)
        for p in EXAMPLES:
            shutil.copy(p, folder)
        self.write("{}", os.path.join("exports", "unrelated.json"))
        self.assertEqual(len(scan.collect([folder])), len(EXAMPLES), "a JSON file that is not an export is still skipped")
        with open(OKTA, encoding="utf-8") as fh:
            doc = json.load(fh)
        doc["note"] = json.loads("[" * 70 + "]" * 70)
        name = os.path.basename(OKTA)
        self.write(json.dumps(doc), os.path.join("exports", name))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli.main([folder, "--out", os.path.join(self.d, "out")])
        self.assertEqual(rc, 2)
        self.assertIn(name, err.getvalue())
        self.assertIn("nested too deeply", err.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.d, "out", "aibom.json")))
        del doc["note"]
        good = json.dumps(doc)
        long_number = good[:-1] + ', "n": ' + "9" * 5000 + "}"
        for text in (long_number, json.dumps(dict(doc, format_version="9")), json.dumps(dict(doc, platform="other"))):
            self.write(text, os.path.join("exports", name))
            with self.subTest(text=text[-30:]), self.assertRaisesRegex(ValueError, name.replace(".", "[.]")):
                scan.collect([folder])

    def test_regression_a_file_name_cannot_write_control_codes_to_the_terminal(self):
        """Proves a hostile name found in a folder is printed escaped. The name is faked: Windows cannot store it."""
        bad = "x\x1b[2J\u202e.json"
        with mock.patch.object(scan.os, "listdir", return_value=[bad]), \
                mock.patch.object(scan.exports, "load_export", side_effect=lambda p: aibom.parse_json(DEEP, p)), \
                self.assertRaises(ValueError) as caught:
            scan.collect([self.d])
        self.assertTrue(str(caught.exception).isprintable())
        self.assertIn("x\\x1b[2J\\u202e.json: JSON nested too deeply", str(caught.exception))

    def test_regression_a_deep_saved_inventory_is_not_overwritten(self):
        """Proves a re-scan stops instead of dropping the first-seen dates of an inventory it cannot read."""
        saved = self.write('{"note": ' + "[" * 140 + "1" + "]" * 140 + "}", "aibom.json")
        with self.assertRaisesRegex(ValueError, "nested too deeply"):
            scan.inventory([OKTA], self.d)
        with open(saved, encoding="utf-8") as fh:
            self.assertIn("note", fh.read())

    def test_regression_a_repo_file_that_cannot_be_read_is_reported(self):
        """Proves an unreadable MCP config is named, in the result and on stderr, and a deep workflow is unparsed."""
        os.makedirs(os.path.join(self.d, ".github", "workflows"))
        self.write('{"mcpServers": {"a": {"command": "npx", "args": ["some-pkg"]}}, "x": ' + "[" * 70 + "]" * 70 + "}", ".mcp.json")
        for text, extra in (("on: push\njobs: " + "[" * 2000 + "]" * 2000 + "\n", []),
                            ("on: push\njobs:\n" + "".join(" " * i + "a:\n" for i in range(1, 1000)), ["--builtin-yaml"])):
            self.write(text, os.path.join(".github", "workflows", "w.yml"))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(cli.main(["--repo-dir", self.d, *extra]), 0)
            r = json.loads(out.getvalue())
            self.assertEqual(r["details"]["mcp_configs_unreadable"], [".mcp.json"])
            self.assertEqual(r["details"]["workflows_unparsed"], [".github/workflows/w.yml"])
            self.assertIn("warning: '.mcp.json' is not readable JSON", err.getvalue())

    def test_regression_a_response_that_cannot_be_read_is_recorded_as_a_gap(self):
        """Proves a 200 whose body is too deep, or is not JSON, shows up in the call log's gaps; an empty one does not."""
        for raw, gaps in (("[" * 70 + "1" + "]" * 70, 1), ("<html>", 1), ("", 0), ("null", 0), ("{}", 0)):
            reply = mock.MagicMock(status=200)
            reply.__enter__.return_value = reply
            reply.read.return_value = raw.encode()
            reply.headers.items.return_value = []
            s = base.Session(okta.build_manifest(), http=base.HttpTransport())
            with self.subTest(raw=raw[:10]), mock.patch.object(base.urllib.request, "urlopen", return_value=reply):
                s.http_call("logs", "GET", "https://acme.okta.com/api/v1/logs")
                self.assertEqual([g["error"] for g in s.call_log()["gaps"]], ["unreadable-body"] * gaps)

    def test_an_export_at_the_depth_limit_is_read_back_from_its_own_inventory(self):
        with open(OKTA, encoding="utf-8") as fh:
            doc = json.load(fh)
        doc["tools"][0]["verified"] = json.loads("[" * 61 + "]" * 61)      # 64 with the export, list and tool around it
        f = self.write(json.dumps(doc))
        bom, _, _ = scan.inventory([f], self.d)
        self.assertEqual(AIBOM.load(os.path.join(self.d, "aibom.json")).to_dict()["assets"], bom.to_dict()["assets"])

    def test_recovery_a_good_export_still_loads_after_a_deep_one_was_refused(self):
        with self.assertRaises(ValueError):
            exports.load_export(self.write(DEEP))
        doc = exports.load_export(EXAMPLES[0])
        self.assertTrue(exports.normalize(doc))

    def test_fuzz_no_wrong_typed_field_in_any_platform_export_gets_past_valueerror(self):
        """Proves the inventory step answers a wrong type in any field of any example export (the Okta list-for-text case
        included) with ValueError or a result. Every swap runs in memory; top-level fields also go through the files."""
        self.assertGreaterEqual(len(EXAMPLES), 6)

        def paths(o, p=()):
            if p:
                yield p
            for k, v in (o.items() if isinstance(o, dict) else enumerate(o) if isinstance(o, list) else ()):
                yield from paths(v, p + (k,))
        n = 0
        for src in EXAMPLES:
            with open(src, encoding="utf-8") as fh:
                text = fh.read()
            for p in paths(json.loads(text)):
                for b in BAD:
                    doc = json.loads(text)
                    at = doc
                    for k in p[:-1]:
                        at = at[k]
                    at[p[-1]] = copy.deepcopy(b)
                    with self.subTest(export=os.path.basename(src), field=p, value=str(b)[:20]):
                        try:
                            bom = AIBOM("org", "2026-12-10")
                            for a in exports.normalize(doc):
                                bom.add(a)
                            json.dumps(bom.to_dict())
                        except ValueError:
                            pass
                        if len(p) == 1:
                            try:
                                scan.inventory([self.write(json.dumps(doc))], os.path.join(self.d, "out"))
                            except ValueError:
                                pass
                    n += 1
        self.assertGreater(n, 5000)


if __name__ == "__main__":
    unittest.main()
