# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Repository scan and AI Agent Governance Index: offline, synthetic repositories only."""
import contextlib
import io
import json
import os
import shutil
import tarfile
import tempfile
import unittest
import urllib.error

from tallyward.openscan import cli, repo

FILES = {
    "AGENTS.md": "# agent rules\n",
    ".claude/agents/reviewer.md": "reviewer\n",
    ".mcp.json": json.dumps({"mcpServers": {
        "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]},
        "pinned": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@1.2.3"]},
        "remote": {"type": "http", "url": "https://example.invalid/mcp"},
        "img": {"command": "docker", "args": ["run", "-i", "ghcr.io/x/y:latest"]}}}),
    ".github/workflows/ai.yml": "on:\n  pull_request_target:\njobs:\n  a:\n    runs-on: x\n    permissions:\n"
                                "      contents: write\n    steps:\n      - uses: anthropics/claude-code-action@v1\n",
    ".github/workflows/ci.yml": "on: push\npermissions:\n  contents: read\njobs: {}\n",
    ".github/workflows/rel.yaml": "on: push\npermissions: write-all\njobs: {}\n",
    ".github/CODEOWNERS": "# owners\n/.claude/ @team\n",
    ".env": "SECRET=do-not-read\n",
    "src/app.py": "print(1)\n",
}


def make_tarball(path, files, top="repo-abc", symlink=True):
    with tarfile.open(path, "w:gz", pax_headers={"comment": "a" * 40}, format=tarfile.PAX_FORMAT) as tf:
        for name, text in files.items():
            data = text.encode()
            ti = tarfile.TarInfo(f"{top}/{name}")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        if symlink:
            ti = tarfile.TarInfo(f"{top}/CLAUDE.md")
            ti.type, ti.linkname = tarfile.SYMTYPE, "/etc/passwd"
            tf.addfile(ti)
        ti = tarfile.TarInfo(f"{top}/../AGENTS.md")
        ti.size = 1
        tf.addfile(ti, io.BytesIO(b"x"))


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class RepoScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tw-reposcan-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.tar = os.path.join(self.tmp, "r.tar.gz")
        make_tarball(self.tar, FILES)
        self.requests = []

    def opener(self, req, timeout=None):
        self.requests.append(req)
        if "missing" in req.full_url:
            raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, None)
        if "limited" in req.full_url:
            raise urllib.error.HTTPError(req.full_url, 429, "rl", {}, None)
        with open(self.tar, "rb") as fh:
            return FakeResp(fh.read())

    def test_analysis_counts(self):
        files, commit = repo.read_tarball(self.tar)
        self.assertEqual(commit, "a" * 40)
        self.assertNotIn(".env", files)  # secret-looking files are never read
        self.assertNotIn("src/app.py", files)
        self.assertNotIn("CLAUDE.md", files)  # symlink skipped
        r = repo.analyze(files, "o/r", commit)
        c = r["counts"]
        self.assertEqual(c["agent_config_files"], 2)
        self.assertEqual(c["mcp_servers"], 4)
        self.assertEqual(c["mcp_servers_unpinned"], 2)  # npx without version, docker :latest
        self.assertEqual(c["workflows"], 3)
        self.assertEqual(c["workflows_without_top_level_permissions"], 1)
        self.assertEqual(c["workflows_write_all"], 1)
        self.assertEqual(c["workflows_pull_request_target"], 1)
        self.assertEqual(c["ai_agent_workflows_with_write"], 1)
        self.assertEqual(sorted(r["details"]["agent_configs_without_owner"]), [".mcp.json", "AGENTS.md"])
        self.assertEqual(r["issues"], 2 + 1 + 1 + 1 + 2)

    def test_codeowners_matching(self):
        self.assertTrue(repo.owned("AGENTS.md", ["*"]))
        self.assertTrue(repo.owned(".claude/agents/x.md", ["/.claude/"]))
        self.assertTrue(repo.owned("a/AGENTS.md", ["AGENTS.md"]))
        self.assertTrue(repo.owned("docs/x/CLAUDE.md", ["docs/"]))
        self.assertFalse(repo.owned("AGENTS.md", ["/docs/", "*.py"]))

    def test_badge(self):
        self.assertEqual(repo.badge({"issues": 0})["color"], "brightgreen")
        b = repo.badge({"issues": 7})
        self.assertEqual((b["schemaVersion"], b["message"], b["color"]), (1, "7 findings", "orange"))

    def test_download_is_unauthenticated_and_validated(self):
        r = repo.scan_github("octo/demo", self.opener)
        req = self.requests[0]
        self.assertEqual(req.full_url, "https://codeload.github.com/octo/demo/tar.gz/HEAD")
        self.assertFalse(any(k.lower() == "authorization" for k in req.headers))
        self.assertEqual(r["repo"], "octo/demo")
        for bad in ("../x", "a/b/c", "https://x/y", "-a/b"):
            with self.assertRaises(ValueError):
                repo.download(bad, self.tmp, self.opener)

    def test_batch_index_and_rate_limit_stop(self):
        out = os.path.join(self.tmp, "ix")
        slept = []
        ix = repo.run_batch(["octo/one", "octo/missing", "octo/limited", "octo/never"], out, opener=self.opener,
                            generated_on="2026-12-10", sleep=slept.append, delay=1.5)
        self.assertEqual(ix["repos_scanned"], 1)
        self.assertEqual([e["repo"] for e in ix["errors"]], ["octo/missing", "octo/limited"])
        self.assertEqual(len(self.requests), 3)  # stopped after 429
        self.assertEqual(slept, [1.5, 1.5])
        for n in ("index.json", "INDEX.md", "badges/octo__one.json", "repos/octo__one.json"):
            self.assertTrue(os.path.isfile(os.path.join(out, n)), n)
        md = open(os.path.join(out, "INDEX.md"), encoding="utf-8").read()
        self.assertIn("AI Agent Governance Index", md)
        self.assertIn("not a security audit", md)

    def test_cli_repo_dir_and_list_validation(self):
        d = os.path.join(self.tmp, "checkout")
        for name, text in FILES.items():
            p = os.path.join(d, *name.split("/"))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(text)
        out = os.path.join(self.tmp, "one")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["--repo-dir", d, "--out", out]), 0)
        with open(os.path.join(out, "repo-scan.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["counts"]["mcp_servers"], 4)
        lst = os.path.join(self.tmp, "list.txt")
        with open(lst, "w", encoding="utf-8") as fh:
            fh.write("ok/repo  # comment\n../../etc\n")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["--github-list", lst]), 2)


class DemoIndexTest(unittest.TestCase):
    def test_committed_demo_is_consistent(self):
        d = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples", "index-demo")
        if not os.path.isdir(d):
            self.skipTest("no demo index")
        with open(os.path.join(d, "index.json"), encoding="utf-8") as fh:
            ix = json.load(fh)
        self.assertEqual(ix["format"], repo.INDEX_FORMAT)
        self.assertLessEqual(ix["repos_scanned"] + len(ix["errors"]), 5)
        for k in repo.INDEX_COUNTS:
            self.assertEqual(ix["totals"][k], sum(r["counts"][k] for r in ix["repos"]))
        for r in ix["repos"]:
            with open(os.path.join(d, "badges", r["repo"].replace("/", "__") + ".json"), encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["schemaVersion"], 1)


if __name__ == "__main__":
    unittest.main()
