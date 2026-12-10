# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Static AI-agent governance scan of a source repository, and the batch
"AI Agent Governance Index".

    tallyward-scan --github owner/repo [--out DIR]
    tallyward-scan --github-list repos.txt --out DIR      (index.json, INDEX.md, badges/)
    tallyward-scan --repo-dir PATH                         (a local checkout, fully offline)

`--github` downloads the PUBLIC repository's default-branch tarball from
codeload.github.com without credentials (no token is read or sent) into a
temporary folder, reads matching small text files straight from the archive
(nothing is extracted, symlinks and special files are skipped, sizes are
capped) and deletes the download. Batch mode waits between repositories and
stops on HTTP 403/429 (rate limit).

What it counts (heuristics over file contents):
agent configuration files, MCP server definitions (and those launched without a
pinned version), GitHub Actions workflows without a top-level `permissions:`
block or with write-all / write scopes, workflows that run an AI agent action
with write permissions, and agent/MCP config files no CODEOWNERS rule covers.
It does not run code, call any AI service or read secrets.
"""
from __future__ import annotations

import fnmatch
import json
import os
import posixpath
import re
import shutil
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

from .. import __version__

INDEX_FORMAT = "tallyward-agent-governance-index"
REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
MAX_DOWNLOAD = 300 * 1024 * 1024
MAX_FILE = 512 * 1024
USER_AGENT = f"tallyward-scan/{__version__} (+https://github.com/Keelhold/tallyward)"

AGENT_CONFIG_NAMES = {"agents.md", "claude.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules",
                      "copilot-instructions.md"}
AGENT_CONFIG_GLOBS = (".claude/agents/*", ".claude/commands/*", ".claude/settings.json", ".cursor/rules/*",
                      ".github/agents/*", ".github/chatmodes/*", ".github/prompts/*.prompt.md", ".gemini/*")
MCP_FILE_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json"}
SECRET_NAME = re.compile(r"(^|/)(\.env[^/]*|[^/]*\.(pem|key|p12|pfx)|credentials[^/]*|id_rsa[^/]*)$", re.I)
AI_ACTIONS = ("anthropics/claude-code-action", "anthropics/claude-code-base-action", "openai/codex-action",
              "google-github-actions/run-gemini-cli", "github/copilot", "coderabbitai/", "qodo-ai/pr-agent",
              "codium-ai/pr-agent", "sourcegraph/cody", "continuedev/")
_PIN = re.compile(r"@\d+(\.\d+)*|==\d")


def is_agent_config(path: str) -> bool:
    p = path.lower()
    return posixpath.basename(p) in AGENT_CONFIG_NAMES or any(fnmatch.fnmatch(p, g) for g in AGENT_CONFIG_GLOBS)


def is_mcp_file(path: str) -> bool:
    p = path.lower()
    return posixpath.basename(p) in MCP_FILE_NAMES or p in (".vscode/mcp.json", ".cursor/mcp.json")


def is_workflow(path: str) -> bool:
    return bool(re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path))


def is_codeowners(path: str) -> bool:
    return path in ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS")


def wanted(path: str) -> bool:
    if SECRET_NAME.search(path):
        return False  # never read files that may hold secrets
    return is_agent_config(path) or is_mcp_file(path) or is_workflow(path) or is_codeowners(path)


# ------------------------------------------------------------------ analysers
def mcp_servers(text: str) -> list[dict]:
    try:
        doc = json.loads(text)
    except ValueError:
        return []
    if not isinstance(doc, dict):
        return []
    servers = doc.get("mcpServers", doc.get("servers"))
    if not isinstance(servers, dict):
        return []
    out = []
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = cfg.get("command") if isinstance(cfg.get("command"), str) else ""
        args = [a for a in cfg.get("args", []) if isinstance(a, str)] if isinstance(cfg.get("args"), list) else []
        remote = isinstance(cfg.get("url"), str) or cfg.get("type") in ("http", "sse", "streamable-http")
        pinned = None
        if cmd in ("npx", "uvx", "pipx", "bunx", "pnpx") or (cmd == "docker" and "run" in args):
            pkgs = [a for a in args if not a.startswith("-") and a not in ("run", "dlx")]
            pkg = pkgs[0] if pkgs else ""
            if cmd == "docker":
                pkg = next((a for a in reversed(pkgs) if "/" in a or ":" in a), pkg)
                pinned = "@sha256:" in pkg or bool(re.search(r":[\w.]*\d[\w.-]*$", pkg))
            else:
                pinned = bool(_PIN.search(pkg.lstrip("@").split("/", 1)[-1])) and "@latest" not in pkg
        out.append({"name": str(name)[:80], "command": cmd[:40], "remote": remote, "pinned": pinned,
                    "has_env": bool(cfg.get("env"))})
    return out


def workflow(text: str) -> dict:
    """Line-based reading of a workflow's permissions (no YAML library; documented heuristic)."""
    lines = text.splitlines()
    top, top_value, write_scopes, block = False, None, [], False
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            block = False
            m = re.match(r"permissions\s*:\s*(.*?)\s*(#.*)?$", line)
            if m:
                top, top_value = True, m.group(1).strip("'\"") or None
                block = top_value is None
            continue
        if block:
            m = re.match(r"\s+([\w-]+)\s*:\s*['\"]?(\w+)", line)
            if m and m.group(2) == "write":
                write_scopes.append(m.group(1))
    any_write_all = bool(re.search(r"permissions\s*:\s*['\"]?write-all", text))
    job_writes = sorted(set(re.findall(r"^\s+([\w-]+)\s*:\s*['\"]?write\b", text, re.M)))
    ai = sorted({a.rstrip("/") for a in AI_ACTIONS if re.search(r"uses\s*:\s*['\"]?" + re.escape(a), text, re.I)})
    return {"top_level_permissions": top, "top_value": top_value, "top_write_scopes": write_scopes,
            "write_all": any_write_all or top_value == "write-all", "any_write_scopes": job_writes,
            "pull_request_target": bool(re.search(r"^\s*pull_request_target\s*:?", text, re.M)), "ai_actions": ai}


def codeowners_patterns(text: str) -> list[str]:
    pats = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            parts = line.split()
            if len(parts) >= 2:
                pats.append(parts[0])
    return pats


def owned(path: str, patterns: list[str]) -> bool:
    for p in patterns:
        anchored = p.startswith("/")
        q = p.strip("/")
        if p in ("*", "/*", "**", "/**"):
            return True
        if p.endswith("/"):
            if (path.startswith(q + "/") if anchored else ("/" + path).find("/" + q + "/") >= 0):
                return True
            continue
        if anchored or "/" in q:
            if fnmatch.fnmatch(path, q) or fnmatch.fnmatch(path, q + "/*") or path.startswith(q + "/"):
                return True
        elif fnmatch.fnmatch(posixpath.basename(path), q) or any(part == q for part in path.split("/")[:-1]):
            return True
    return False


def analyze(files: dict[str, str], repo: str, commit: str | None = None) -> dict:
    """files: repo-relative POSIX path -> text, already filtered by wanted()."""
    agent_files = sorted(p for p in files if is_agent_config(p))
    servers, mcp_files = [], sorted(p for p in files if is_mcp_file(p))
    for p in mcp_files:
        for s in mcp_servers(files[p]):
            servers.append(dict(s, file=p))
    wfs = {p: workflow(files[p]) for p in sorted(files) if is_workflow(p)}
    co_file = next((p for p in ("/".join(x) for x in ((".github", "CODEOWNERS"), ("CODEOWNERS",),
                                                       ("docs", "CODEOWNERS"))) if p in files), None)
    patterns = codeowners_patterns(files[co_file]) if co_file else []
    unowned = [p for p in agent_files + mcp_files if not owned(p, patterns)]
    no_perm = [p for p, w in wfs.items() if not w["top_level_permissions"]]
    write_all = [p for p, w in wfs.items() if w["write_all"]]
    ai_wf = [p for p, w in wfs.items() if w["ai_actions"]]
    ai_write = [p for p in ai_wf if wfs[p]["write_all"] or wfs[p]["any_write_scopes"]
                or not wfs[p]["top_level_permissions"]]
    counts = {"agent_config_files": len(agent_files), "mcp_config_files": len(mcp_files),
              "mcp_servers": len(servers), "mcp_servers_unpinned": sum(1 for s in servers if s["pinned"] is False),
              "workflows": len(wfs), "workflows_without_top_level_permissions": len(no_perm),
              "workflows_write_all": len(write_all), "workflows_pull_request_target": sum(
                  1 for w in wfs.values() if w["pull_request_target"]),
              "ai_agent_workflows": len(ai_wf), "ai_agent_workflows_with_write": len(ai_write),
              "agent_configs_without_owner": len(unowned), "codeowners": 1 if co_file else 0}
    issues = (counts["mcp_servers_unpinned"] + counts["workflows_write_all"] + counts["ai_agent_workflows_with_write"]
              + counts["agent_configs_without_owner"] + counts["workflows_without_top_level_permissions"])
    return {"repo": repo, "commit": commit, "counts": counts, "issues": issues,
            "details": {"agent_config_files": agent_files, "mcp_servers": servers,
                        "workflows_without_top_level_permissions": no_perm, "workflows_write_all": write_all,
                        "ai_agent_workflows_with_write": ai_write, "agent_configs_without_owner": unowned,
                        "codeowners_file": co_file}}


def badge(result: dict) -> dict:
    """shields.io endpoint JSON (https://shields.io/badges/endpoint-badge), generated locally."""
    n = result["issues"]
    color = "brightgreen" if n == 0 else ("yellow" if n <= 3 else ("orange" if n <= 10 else "red"))
    return {"schemaVersion": 1, "label": "AI agent governance",
            "message": "no findings" if n == 0 else f"{n} finding{'s' if n != 1 else ''}", "color": color}


# ------------------------------------------------------------------ sources
def read_dir(root: str) -> dict[str, str]:
    files = {}
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in (".git", "node_modules", ".venv", "venv", "__pycache__")]
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if wanted(rel) and not os.path.islink(full) and os.path.getsize(full) <= MAX_FILE:
                with open(full, "rb") as fh:
                    files[rel] = fh.read().decode("utf-8", "replace")
    return files


def read_tarball(path: str) -> tuple[dict[str, str], str | None]:
    files = {}
    with tarfile.open(path, "r:gz") as tf:
        commit = tf.pax_headers.get("comment") if tf.pax_headers else None
        for m in tf:
            if not m.isfile() or m.size > MAX_FILE:
                continue  # skip symlinks, hard links, devices, directories and large files
            parts = m.name.split("/", 1)
            if len(parts) != 2 or ".." in parts[1].split("/"):
                continue
            rel = parts[1]
            if wanted(rel):
                fh = tf.extractfile(m)
                if fh is not None:
                    files[rel] = fh.read(MAX_FILE + 1).decode("utf-8", "replace")
    if commit and not re.fullmatch(r"[0-9a-f]{40}", commit):
        commit = None
    return files, commit


class RateLimited(RuntimeError):
    pass


def download(repo: str, dest_dir: str, opener=urllib.request.urlopen) -> str:
    if not REPO_RE.fullmatch(repo):
        raise ValueError(f"not an owner/repo name: {repo!r}")
    url = f"https://codeload.github.com/{repo}/tar.gz/HEAD"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # no Authorization header, ever
    path = os.path.join(dest_dir, "repo.tar.gz")
    try:
        with opener(req, timeout=60) as resp, open(path, "wb") as out:
            total = 0
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_DOWNLOAD:
                    raise ValueError(f"{repo}: archive larger than {MAX_DOWNLOAD // (1 << 20)} MiB, skipped")
                out.write(chunk)
    except urllib.error.HTTPError as exc:
        if exc.code in (403, 429):
            raise RateLimited(f"{repo}: HTTP {exc.code} (rate limited or blocked); stopping") from None
        raise ValueError(f"{repo}: HTTP {exc.code} (not found or not public?)") from None
    return path


def scan_github(repo: str, opener=urllib.request.urlopen) -> dict:
    tmp = tempfile.mkdtemp(prefix="tw-repo-")
    try:
        files, commit = read_tarball(download(repo, tmp, opener))
        return analyze(files, repo, commit)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ index
INDEX_COUNTS = ("agent_config_files", "mcp_servers", "mcp_servers_unpinned", "workflows",
                "workflows_without_top_level_permissions", "workflows_write_all", "workflows_pull_request_target",
                "ai_agent_workflows", "ai_agent_workflows_with_write", "agent_configs_without_owner")
LABELS = {"agent_config_files": "AI agent config files", "mcp_servers": "MCP servers defined",
          "mcp_servers_unpinned": "MCP servers launched without a pinned version",
          "workflows": "GitHub Actions workflows",
          "workflows_without_top_level_permissions": "workflows without a top-level permissions block",
          "workflows_write_all": "workflows with write-all permissions",
          "workflows_pull_request_target": "workflows triggered by pull_request_target",
          "ai_agent_workflows": "workflows running an AI agent action",
          "ai_agent_workflows_with_write": "AI agent workflows with write (or default) permissions",
          "agent_configs_without_owner": "agent/MCP config files with no CODEOWNERS owner"}


def build_index(results: list[dict], errors: list[dict], generated_on: str) -> dict:
    totals = {k: sum(r["counts"][k] for r in results) for k in INDEX_COUNTS}
    repos_with = {k: sum(1 for r in results if r["counts"][k]) for k in INDEX_COUNTS}
    return {"format": INDEX_FORMAT, "format_version": 1, "generator": f"tallyward-scan {__version__}",
            "generated_on": generated_on, "repos_scanned": len(results), "errors": errors, "totals": totals,
            "repos_with": repos_with, "repos": [{k: r[k] for k in ("repo", "commit", "issues", "counts")}
                                                for r in results],
            "method": "Static reading of the default branch's files at the recorded commit; heuristics, not a "
                      "security audit. A count is a prompt to look, not proof of a vulnerability."}


def index_markdown(ix: dict) -> str:
    n = ix["repos_scanned"]
    L = ["# AI Agent Governance Index", "", f"{n} public repositories, scanned {ix['generated_on']} by "
         f"{ix['generator']} (static, read-only, unauthenticated download). {ix['method']}", "",
         "| Measure | Total | Repos with any |", "|---|---|---|"]
    L += [f"| {LABELS[k]} | {ix['totals'][k]} | {ix['repos_with'][k]} of {n} |" for k in INDEX_COUNTS]
    L += ["", "| Repository | Commit | Agent configs | MCP servers (unpinned) | Workflows (no top-level perms) "
          "| AI agent workflows with write | Unowned agent/MCP configs | Findings |", "|---|---|---|---|---|---|---|---|"]
    for r in ix["repos"]:
        c = r["counts"]
        L.append(f"| {r['repo']} | {(r['commit'] or 'unknown')[:12]} | {c['agent_config_files']} | "
                 f"{c['mcp_servers']} ({c['mcp_servers_unpinned']}) | {c['workflows']} "
                 f"({c['workflows_without_top_level_permissions']}) | {c['ai_agent_workflows_with_write']} | "
                 f"{c['agent_configs_without_owner']} | {r['issues']} |")
    if ix["errors"]:
        L += ["", "Not scanned: " + "; ".join(f"{e['repo']} ({e['error']})" for e in ix["errors"])]
    L += ["", "Findings = unpinned MCP servers + workflows without top-level permissions + write-all workflows + "
          "AI agent workflows with write + unowned agent/MCP configs.", "",
          "Generated by Tallyward (github.com/Keelhold/tallyward) - reproduce: "
          "`tallyward-scan --github-list repos.txt --out <dir>`", ""]
    return "\n".join(L)


def _safe_name(repo: str) -> str:
    return repo.replace("/", "__")


def run_batch(repos: list[str], out: str, *, delay: float = 2.0, opener=urllib.request.urlopen,
              generated_on: str | None = None, sleep=time.sleep) -> dict:
    results, errors = [], []
    os.makedirs(os.path.join(out, "repos"), exist_ok=True)
    os.makedirs(os.path.join(out, "badges"), exist_ok=True)
    for i, repo in enumerate(repos):
        if i:
            sleep(delay)
        try:
            r = scan_github(repo, opener)
        except RateLimited as exc:
            errors.append({"repo": repo, "error": str(exc)})
            break
        except (ValueError, OSError, tarfile.TarError) as exc:
            errors.append({"repo": repo, "error": str(exc)[:200]})
            continue
        results.append(r)
        _dump(os.path.join(out, "repos", _safe_name(repo) + ".json"), r)
        _dump(os.path.join(out, "badges", _safe_name(repo) + ".json"), badge(r))
    ix = build_index(results, errors, generated_on or time.strftime("%Y-%m-%d", time.gmtime()))
    _dump(os.path.join(out, "index.json"), ix)
    with open(os.path.join(out, "INDEX.md"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(index_markdown(ix))
    return ix


def _dump(path: str, obj) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True)
        fh.write("\n")


def read_list(path: str) -> list[str]:
    with open(path, encoding="utf-8") as fh:
        repos = [ln.split("#", 1)[0].strip() for ln in fh]
    repos = [r for r in repos if r]
    bad = [r for r in repos if not REPO_RE.fullmatch(r)]
    if bad:
        raise ValueError(f"not owner/repo names: {', '.join(bad[:5])}")
    return repos


def main(argv: list[str]) -> int:
    import argparse
    import sys
    ap = argparse.ArgumentParser(prog="tallyward-scan", description="static AI-agent governance scan of a repository")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--github", metavar="OWNER/REPO", help="download a public repository (no credentials) and scan it")
    g.add_argument("--github-list", metavar="FILE", help="file with one owner/repo per line: build the index")
    g.add_argument("--repo-dir", metavar="PATH", help="scan a local checkout (offline)")
    ap.add_argument("--out", help="output folder (default: print JSON for a single repo)")
    ap.add_argument("--delay", type=float, default=2.0, help="seconds between repositories in batch mode")
    a = ap.parse_args(argv)
    try:
        if a.github_list:
            ix = run_batch(read_list(a.github_list), a.out or "tallyward-index", delay=max(a.delay, 0.5))
            print(f"{ix['repos_scanned']} repositories scanned, {len(ix['errors'])} not scanned; "
                  f"wrote index.json, INDEX.md, badges/ in {a.out or 'tallyward-index'}")
            return 1 if ix["errors"] and not ix["repos_scanned"] else 0
        if a.github:
            r = scan_github(a.github)
        else:
            if not os.path.isdir(a.repo_dir):
                raise ValueError(f"{a.repo_dir} is not a folder")
            r = analyze(read_dir(a.repo_dir), os.path.basename(os.path.abspath(a.repo_dir)))
    except (ValueError, OSError, RateLimited, tarfile.TarError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if a.out:
        os.makedirs(a.out, exist_ok=True)
        _dump(os.path.join(a.out, "repo-scan.json"), r)
        _dump(os.path.join(a.out, "badge.json"), badge(r))
        print(f"{r['repo']}: {r['issues']} finding(s); wrote repo-scan.json, badge.json in {a.out}")
    else:
        print(json.dumps(r, indent=2, sort_keys=True))
    return 0
