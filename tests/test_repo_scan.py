# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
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
    ".github/workflows/ci.yml": "on: push\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: x\n",
    ".github/workflows/rel.yaml": "on: push\npermissions: write-all\njobs:\n  r:\n    runs-on: x\n",
    ".github/workflows/bare.yml": "on: push\njobs:\n  t:\n    runs-on: x\n    steps:\n      - run: |\n"
                                 "          echo permissions: write-all\n",
    "docs/agents.md": "a documentation page about agents, not an instruction file\n",
    "templates/AGENTS.md": "shipped to users\n",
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
        self.assertEqual(c["agent_config_files"], 2)  # AGENTS.md, .claude/agents/reviewer.md
        self.assertEqual(c["agent_config_files_in_examples"], 1)  # templates/AGENTS.md; docs/agents.md not at all
        self.assertEqual(c["mcp_servers"], 4)
        self.assertEqual(c["mcp_servers_unpinned"], 2)  # npx without version, docker :latest
        self.assertEqual(c["workflows"], 4)
        self.assertEqual(c["workflows_top_level_permissions"], 2)
        self.assertEqual(c["workflows_without_top_level_permissions"], 2)
        self.assertEqual(c["workflows_job_level_permissions_only"], 1)  # ai.yml
        self.assertEqual(c["workflows_default_token_permissions"], 1)  # bare.yml (text in run: | is ignored)
        self.assertEqual((c["jobs"], c["jobs_with_job_level_permissions"]), (4, 1))
        self.assertEqual(c["workflows_write_all"], 1)
        self.assertEqual(c["workflows_pull_request_target"], 1)
        self.assertEqual(c["ai_agent_workflows_with_write"], 1)
        self.assertEqual(sorted(r["details"]["agent_configs_without_owner"]), [".mcp.json", "AGENTS.md"])
        self.assertEqual(r["issues"], 2 + 1 + 1 + 1 + 2)
        self.assertEqual(r["analysis_version"], repo.ANALYSIS_VERSION)
        self.assertTrue(r["yaml_parser"])
        b = repo.analyze(files, "o/r", commit, builtin_yaml=True)
        self.assertEqual(b["yaml_parser"], "builtin line reader")
        self.assertEqual((b["counts"], b["details"]), (c, r["details"]))

    def test_codeowners_matching(self):
        self.assertTrue(repo.owned("AGENTS.md", ["*"]))
        self.assertTrue(repo.owned("a/b/AGENTS.md", ["*"]))
        self.assertTrue(repo.owned(".claude/agents/x.md", ["/.claude/"]))
        self.assertTrue(repo.owned("a/AGENTS.md", ["AGENTS.md"]))
        self.assertTrue(repo.owned("docs/x/CLAUDE.md", ["docs/"]))
        self.assertTrue(repo.owned("x/docs/CLAUDE.md", ["docs/"]))  # unanchored directory: any depth
        self.assertFalse(repo.owned("x/docs/CLAUDE.md", ["/docs/"]))
        self.assertFalse(repo.owned("AGENTS.md", ["/docs/", "*.py"]))
        self.assertFalse(repo.owned("docs", ["docs/"]))  # trailing slash: only inside the directory
        self.assertTrue(repo.owned("docs/AGENTS.md", ["docs/*"]))
        self.assertFalse(repo.owned("docs/a/AGENTS.md", ["docs/*"]))  # GitHub: docs/* is not recursive
        self.assertTrue(repo.owned("AGENTS.md", ["/*"]))
        self.assertFalse(repo.owned("a/AGENTS.md", ["/*"]))
        self.assertTrue(repo.owned("src/a/b/CLAUDE.md", ["src/**/CLAUDE.md"]))
        self.assertTrue(repo.owned("src/CLAUDE.md", ["src/**/CLAUDE.md"]))
        self.assertTrue(repo.owned("deep/x/logs/AGENTS.md", ["**/logs"]))
        self.assertTrue(repo.owned("apps/github/AGENTS.md", ["/apps/github"]))  # directory match covers contents
        self.assertFalse(repo.owned("apps/githubx/AGENTS.md", ["/apps/github"]))
        self.assertTrue(repo.owned("a/CLAUDE.md", ["?/CLAUDE.md"]))
        self.assertFalse(repo.owned("ab/CLAUDE.md", ["?/CLAUDE.md"]))
        self.assertFalse(repo.owned("agents.md", ["AGENTS.md"]))  # case-sensitive
        self.assertFalse(repo.owned("AGENTS.md", ["!AGENTS.md", "[A]GENTS.md"]))  # unsupported syntax
        rules = repo.codeowners_rules("# c\n*  @all  # trailing comment\n/.claude/\n/x/ @a @b\n")
        self.assertEqual(rules, [("*", ["@all"]), ("/.claude/", []), ("/x/", ["@a", "@b"])])
        self.assertEqual(repo.owner_of("AGENTS.md", rules), ["@all"])
        self.assertEqual(repo.owner_of(".claude/settings.json", rules), [])  # last match has no owner
        self.assertEqual(repo.owner_of("x/CLAUDE.md", rules), ["@a", "@b"])  # last match wins
        self.assertEqual(repo.codeowners_patterns("a @x\nb\n"), ["a", "b"])
        self.assertIsNone(repo.codeowners_regex("/"))

    def test_file_classification(self):
        for p in ("AGENTS.md", "x/CLAUDE.md", "CLAUDE.local.md", "GEMINI.md", ".github/copilot-instructions.md",
                  ".github/instructions/py.instructions.md", ".claude/skills/a/SKILL.md", ".cursor/rules/a.mdc"):
            self.assertTrue(repo.is_agent_config(p), p)
        for p in ("docs/agents.md", "docs/gemini.md", "x/copilot-instructions.md", ".claude/agents/", "README.md"):
            self.assertFalse(repo.is_agent_config(p), p)
        self.assertTrue(repo.is_example("examples/a/AGENTS.md"))
        self.assertTrue(repo.is_example("lib/cli/Templates/CLAUDE.md"))
        self.assertFalse(repo.is_example("tests/AGENTS.md"))
        self.assertFalse(repo.is_example("examples.md"))

    def test_mcp_launchers(self):
        def one(cmd, args, repo_name="other"):
            doc = json.dumps({"mcpServers": {"s": {"command": cmd, "args": args}}})
            s = repo.mcp_servers(doc, repo_name)[0]
            return s["pinned"], s["own_package"]
        self.assertEqual(one("npx", ["--prefix", "${PLUGIN_DATA}", "chrome-devtools-mcp@1.16.0"]), (True, False))
        self.assertEqual(one("uvx", ["--from", "${ROOT}/vendor/m-2.5.2-py3-none-any.whl", "m"]), (None, False))
        self.assertEqual(one("pnpx", ["tsx", "./packages/mcp/stdio.ts"]), (None, False))  # local script
        self.assertEqual(one("uvx", ["-p", "3.12", "mcp-server-fetch"]), (False, False))  # -p is uvx's python
        self.assertEqual(one("uvx", ["--from", "pkg==1.2", "cmd"]), (True, False))
        self.assertEqual(one("npx", ["--package=foo@2.0.0", "foo"]), (True, False))
        self.assertEqual(one("npx", ["-y", "@playwright/mcp@latest"]), (False, False))
        self.assertEqual(one("npx", ["-y", "@agentmemory/mcp"], "agentmemory"), (False, True))
        self.assertEqual(one("uvx", ["code-review-graph", "serve"], "code-review-graph"), (False, True))
        files = {".mcp.json": json.dumps({"mcpServers": {
            "own": {"command": "uvx", "args": ["tool-x"]}, "third": {"command": "npx", "args": ["-y", "other"]}}})}
        c = repo.analyze(files, "o/tool_x")["counts"]
        self.assertEqual((c["mcp_servers_unpinned"], c["mcp_servers_unpinned_own_package"]), (1, 1))

    def test_skills_and_id_token(self):
        self.assertTrue(repo.is_agent_config(".claude/skills/pdf/SKILL.md"))
        self.assertFalse(repo.is_agent_config(".claude/skills/pdf/scripts/fill.py"))
        self.assertFalse(repo.is_agent_config(".gemini/skills/x/assets/logo.svg"))
        self.assertTrue(repo.is_agent_config(".gemini/settings.json"))
        wf = ("on: issue_comment\njobs:\n  claude:\n    permissions:\n      contents: read\n      id-token: write\n"
              "    runs-on: x\n    steps:\n      - uses: anthropics/claude-code-action@v1\n")
        for builtin in (True, False):
            if not builtin and repo._pyyaml is None:
                continue
            self.assertEqual(repo.workflow(wf, builtin)["ai_jobs_with_write"], [])  # OIDC only, no repo write
            self.assertEqual(repo.workflow(wf.replace("contents: read", "contents: write"), builtin)
                             ["ai_jobs_with_write"], ["claude"])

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
        self.assertEqual([e["repo"] for e in ix["errors"]], ["octo/missing", "octo/limited", "octo/never"])
        self.assertIn("not attempted", ix["errors"][2]["error"])
        self.assertEqual(len(self.requests), 3)  # stopped after 429
        self.assertEqual(slept, [1.5, 1.5])
        self.assertEqual((ix["repos_listed"], ix["results_reused_from_earlier_run"]), (4, 0))
        # resume: octo/one is reused from repos/, the others are tried again
        self.requests.clear()
        ix = repo.run_batch(["octo/one", "octo/two"], out, opener=self.opener, generated_on="2026-12-10",
                            sleep=slept.append)
        self.assertEqual([r.full_url.split("/")[4] for r in self.requests], ["two"])
        self.assertEqual((ix["repos_scanned"], ix["results_reused_from_earlier_run"]), (2, 1))
        # a config that could not be read is named in the log, for a reused result too
        cached = os.path.join(out, "repos", "octo__one.json")
        with open(cached, encoding="utf-8") as fh:
            old = json.load(fh)
        old["details"]["mcp_configs_unreadable"] = [".mcp.json"]
        with open(cached, "w", encoding="utf-8") as fh:
            json.dump(old, fh)
        said = []
        repo.run_batch(["octo/one", "octo/two"], out, opener=self.opener, sleep=slept.append, log=said.append)
        self.assertEqual([m for m in said if "warning" in m],
                         ["warning: octo/one: '.mcp.json' is not readable JSON; its MCP servers are not counted"])
        # a cached result of another analysis version is not reused; --fresh ignores the cache
        cached = os.path.join(out, "repos", "octo__one.json")
        with open(cached, encoding="utf-8") as fh:
            old = json.load(fh)
        old["analysis_version"] = 1
        with open(cached, "w", encoding="utf-8") as fh:
            json.dump(old, fh)
        self.requests.clear()
        repo.run_batch(["octo/one", "octo/two"], out, opener=self.opener, sleep=slept.append)
        self.assertEqual(len(self.requests), 1)
        self.requests.clear()
        repo.run_batch(["octo/one", "octo/two"], out, opener=self.opener, sleep=slept.append, resume=False)
        self.assertEqual(len(self.requests), 2)
        for n in ("index.json", "INDEX.md", "badges/octo__one.json", "repos/octo__one.json"):
            self.assertTrue(os.path.isfile(os.path.join(out, n)), n)
        with open(os.path.join(out, "INDEX.md"), encoding="utf-8") as fh:
            md = fh.read()
        self.assertIn("AI Agent Governance Index", md)
        self.assertIn("not an audit", md)
        self.assertIn("request a correction via an issue in this repo", md)
        self.assertIn("## Top recommended fixes", md)
        self.assertNotIn("compliant", md.lower())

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


WORKFLOWS = {
    "flow+quoted": "name: x\n'on': [push, pull_request]\npermissions: {contents: read, pull-requests: write}\n"
                   "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
    "block scalars": "on:\n  workflow_dispatch:\njobs:\n  a:\n    if: >-\n      github.event_name == 'x'\n"
                     "    runs-on: x\n    steps:\n      - name: s\n        run: |\n          permissions: write-all\n"
                     "          uses: anthropics/claude-code-action@v1\n        shell: bash\n"
                     "  b:\n    permissions:\n      contents: read # comment\n    runs-on: x\n",
    "reusable": "on:\n  workflow_call:\n    inputs:\n      x:\n        type: string\njobs:\n  t:\n    runs-on: x\n",
    "ai read-only job": "on: issue_comment\npermissions: {}\njobs:\n  agent:\n    permissions:\n"
                        "      contents: read\n    runs-on: x\n    steps:\n"
                        "      - uses: anthropics/claude-code-action@abc # v1\n  apply:\n    needs: agent\n"
                        "    permissions:\n      issues: write\n    runs-on: x\n",
    "ai default token": "on:\n- pull_request_target\njobs:\n  review:\n    runs-on: x\n    steps:\n"
                        "    - name: r\n      uses: \"openai/codex-action@v1\"\n",
    "job write-all": "on: push\npermissions: read-all\njobs:\n  r:\n    permissions: write-all\n    runs-on: x\n",
    "call job": "on: push\njobs:\n  call:\n    uses: ./.github/workflows/reusable.yml\n",
    "no jobs": "on: push\n",
}
EXPECTED = {
    "flow+quoted": dict(top_level_permissions=True, top_write_scopes=["pull-requests"], default_token_jobs=[],
                        triggers=["push", "pull_request"]),
    "block scalars": dict(top_level_permissions=False, default_token_jobs=["a"], write_all=False, ai_actions=[],
                          jobs=2, jobs_with_permissions=1),
    "reusable": dict(reusable_only=True, default_token_jobs=[]),
    "ai read-only job": dict(ai_actions=["anthropics/claude-code-action"], ai_jobs_with_write=[]),
    "ai default token": dict(ai_jobs_with_write=["review"], pull_request_target=True, default_token_jobs=["review"]),
    "job write-all": dict(write_all=True, top_value="read-all", default_token_jobs=[]),
    "call job": dict(default_token_jobs=["call"], jobs=1),
}


class WorkflowParserTest(unittest.TestCase):
    def check(self, builtin):
        for name, text in WORKFLOWS.items():
            w = repo.workflow(text, builtin=builtin)
            if name == "no jobs":
                self.assertFalse(w["parsed"])
                continue
            self.assertTrue(w["parsed"], name)
            for k, v in EXPECTED[name].items():
                self.assertEqual(w[k], v, f"{name}: {k} (builtin={builtin})")

    def test_builtin_line_reader(self):
        self.check(True)

    def test_pyyaml_when_installed(self):
        if repo._pyyaml is None:
            self.skipTest("PyYAML not installed (optional extra)")
        self.check(False)
        self.assertFalse(repo.workflow("on: push\njobs: [unclosed\n")["parsed"])
        for text in WORKFLOWS.values():  # both readers agree
            self.assertEqual(repo.workflow(text), repo.workflow(text, builtin=True))

    def test_parser_name(self):
        self.assertEqual(repo.yaml_parser_name(builtin=True), "builtin line reader")


class PublishedIndexTest(unittest.TestCase):
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def check(self, d, max_listed=None):
        if not os.path.isdir(d):
            self.skipTest(f"no index in {d}")
        with open(os.path.join(d, "index.json"), encoding="utf-8") as fh:
            ix = json.load(fh)
        self.assertEqual(ix["format"], repo.INDEX_FORMAT)
        self.assertEqual(ix["analysis_version"], repo.ANALYSIS_VERSION)
        self.assertEqual(ix["repos_scanned"] + len(ix["errors"]), ix["repos_listed"])
        self.assertEqual(ix["repos_listed"], len(repo.read_list(os.path.join(d, "repos.txt"))))
        if max_listed:
            self.assertLessEqual(ix["repos_listed"], max_listed)
        for k in repo.INDEX_COUNTS:
            self.assertEqual(ix["totals"][k], sum(r["counts"][k] for r in ix["repos"]))
        for r in ix["repos"]:
            self.assertEqual(r["issues"], sum(r["counts"][k] for k in repo.FINDING_COUNTS), r["repo"])
            with open(os.path.join(d, "badges", r["repo"].replace("/", "__") + ".json"), encoding="utf-8") as fh:
                self.assertEqual(json.load(fh), repo.badge(r))
            self.assertTrue(os.path.isfile(os.path.join(d, "repos", r["repo"].replace("/", "__") + ".json")))
        with open(os.path.join(d, "INDEX.md"), encoding="utf-8") as fh:
            md = fh.read()
        self.assertIn("not an audit", md)
        self.assertIn("request a correction via an issue in this repo", md)
        self.assertNotIn("compliant", md.lower())
        return ix

    def test_committed_demo_is_consistent(self):
        self.check(os.path.join(self.ROOT, "examples", "index-demo"), max_listed=5)

    def test_published_index_is_consistent(self):
        ix = self.check(os.path.join(self.ROOT, "index"))
        self.assertGreaterEqual(ix["repos_scanned"], 150)


if __name__ == "__main__":
    unittest.main()
