# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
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
stops on HTTP 403/429 (rate limit); a re-run resumes.

What it counts (heuristics over file contents; definitions in docs/INDEX_METHOD.md):
agent instruction/config files (AGENTS.md, CLAUDE.md, .claude/, .cursor/rules/ ... matched case-sensitively;
copies inside example/template folders are counted apart), MCP server definitions and those launched without a
pinned version, GitHub Actions token permissions at the top level and per job (workflows with a job left on the
repository's default token, reusable workflows that inherit the caller's token, write-all), AI agent actions
running in a job that can write, and agent/MCP config files whose last matching CODEOWNERS rule names no owner.
Workflows are read with PyYAML safe_load when installed, else a conservative built-in line reader; each result
records which. It does not run code, call any AI service or read secrets.
"""
from __future__ import annotations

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
from .aibom import parse_json

INDEX_FORMAT = "tallyward-agent-governance-index"
REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
MAX_DOWNLOAD = 300 * 1024 * 1024
MAX_FILE = 512 * 1024
USER_AGENT = f"tallyward-scan/{__version__} (+https://github.com/Keelhold/tallyward)"

ANALYSIS_VERSION = 3  # bump when counts change meaning; cached batch results of another version are re-scanned

# Agent instruction files are matched case-sensitively, as the tools that read them do: `docs/agents.md` is a
# documentation page about agents, `AGENTS.md` is an instruction file.
AGENT_CONFIG_NAMES = {"AGENTS.md", "AGENT.md", "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md", ".cursorrules",
                      ".windsurfrules", ".clinerules"}
AGENT_CONFIG_PATHS = {".github/copilot-instructions.md", ".claude/settings.json", ".claude/settings.local.json"}
AGENT_CONFIG_DIRS = (".claude/agents/", ".claude/commands/", ".claude/skills/", ".cursor/rules/", ".github/agents/",
                     ".github/chatmodes/", ".github/instructions/", ".gemini/", ".clinerules/", ".windsurf/rules/")
MCP_FILE_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json"}
# Files under these folders are samples shipped to users (project templates, examples, test fixtures), not the
# repository's own agent set-up. They are counted separately and never count as findings.
EXAMPLE_DIRS = {"example", "examples", "template", "templates", "sample", "samples", "fixtures", "__fixtures__",
                "testdata", "test_data", "demo", "demos", "cookbook", "cookbooks", "starter", "starters",
                "boilerplate", "scaffold", "scaffolds"}
SECRET_NAME = re.compile(r"(^|/)(\.env[^/]*|[^/]*\.(pem|key|p12|pfx)|credentials[^/]*|id_rsa[^/]*)$", re.I)
AI_ACTIONS = ("anthropics/claude-code-action", "anthropics/claude-code-base-action", "openai/codex-action",
              "google-github-actions/run-gemini-cli", "github/copilot", "coderabbitai/", "qodo-ai/pr-agent",
              "codium-ai/pr-agent", "sourcegraph/cody", "continuedev/")
_PIN = re.compile(r"@\d+(\.\d+)*|==\d")


def is_agent_config(path: str) -> bool:
    if posixpath.basename(path) in AGENT_CONFIG_NAMES or path in AGENT_CONFIG_PATHS:
        return True
    for d in AGENT_CONFIG_DIRS:
        if path.startswith(d) and len(path) > len(d):
            # a skill is one folder: count its SKILL.md, not every script or asset beside it
            return "/skills/" not in "/" + path or posixpath.basename(path) == "SKILL.md"
    return False


def is_mcp_file(path: str) -> bool:
    return posixpath.basename(path).lower() in MCP_FILE_NAMES or path.lower() in (".vscode/mcp.json",
                                                                                  ".cursor/mcp.json")


def is_example(path: str) -> bool:
    return any(part.lower() in EXAMPLE_DIRS for part in path.split("/")[:-1])


def is_workflow(path: str) -> bool:
    return bool(re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path))


CODEOWNERS_LOCATIONS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")  # GitHub's search order


def is_codeowners(path: str) -> bool:
    return path in CODEOWNERS_LOCATIONS


def wanted(path: str) -> bool:
    if SECRET_NAME.search(path):
        return False  # never read files that may hold secrets
    return is_agent_config(path) or is_mcp_file(path) or is_workflow(path) or is_codeowners(path)


# ------------------------------------------------------------------ MCP
# launcher options that take a value (the value is not the package)
_OPT_WITH_VALUE = {"--prefix", "--from", "-p", "--package", "--spec", "--with", "--python", "--registry", "--cache",
                   "--index-url", "--extra-index-url", "-c", "--call", "--userconfig", "--node-options"}
_RUNNERS = {"tsx", "ts-node", "node", "bun", "deno", "python", "python3", "esno", "vite-node"}


def _launch_target(args: list[str], cmd: str = "npx") -> tuple[str, str | None]:
    """(package, --from/--package/--spec value) from npx/uvx-style args, skipping options and their values."""
    src_flags = {"--from", "--package", "--spec"} | ({"-p"} if cmd in ("npx", "pnpx", "bunx") else set())
    pkgs, source, skip = [], None, False
    for a in args:
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            name, eq, val = a.partition("=")
            if name in _OPT_WITH_VALUE:
                if name in src_flags:
                    source = val if eq else ""  # "" is filled by the next arg
                else:
                    skip = not eq
            continue
        if source == "":
            source = a
            continue
        if a not in ("run", "dlx", "exec"):
            pkgs.append(a)
    return (pkgs[0] if pkgs else ""), source


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower())


def _pkg_name(pkg: str) -> str:
    p = pkg.split("==", 1)[0]
    if p.startswith("@"):
        scope, _, rest = p[1:].partition("/")
        return scope + "/" + rest.split("@", 1)[0]
    return p.split("@", 1)[0]


def mcp_servers(text: str, repo_name: str | None = None) -> list[dict] | None:
    """The servers an MCP config defines, or None when the file cannot be read as JSON."""
    try:
        doc = parse_json(text, "MCP config")
    except ValueError:
        return None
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
        pinned, own = None, False
        if cmd == "docker" and "run" in args:
            pkgs = [a for a in args if not a.startswith("-") and a != "run"]
            pkg = next((a for a in reversed(pkgs) if "/" in a or ":" in a), pkgs[0] if pkgs else "")
            pinned = "@sha256:" in pkg or bool(re.search(r":[\w.]*\d[\w.-]*$", pkg))
        elif cmd in ("npx", "uvx", "pipx", "bunx", "pnpx"):
            pkg, source = _launch_target(args, cmd)
            target = source or pkg
            if not target or target.startswith(("$", ".", "/", "~")) or re.search(r"\.(whl|tgz|tar\.gz)$", target) \
                    or (not source and pkg in _RUNNERS):
                pinned = None  # a local file, folder or script: no registry version to pin
            else:
                pinned = bool(_PIN.search(target.lstrip("@").split("/", 1)[-1])) and "@latest" not in target
                if repo_name:
                    n, r = _norm(_pkg_name(target)), _norm(repo_name)
                    own = n == r or n.split("/", 1)[0] == r or n.rsplit("/", 1)[-1] == r
        out.append({"name": str(name)[:80], "command": cmd[:40], "remote": remote, "pinned": pinned,
                    "own_package": own, "has_env": bool(cfg.get("env"))})
    return out


# ------------------------------------------------------------------ workflow YAML
# tallyward/miniyaml.py (the repository's stdlib YAML subset) is not used here: it is PolyForm-licensed (this
# module is Apache-2.0) and it rejects block scalars (`run: |`), which nearly every workflow has. PyYAML's
# safe_load is used when it is installed (`pip install tallyward[yaml]`); otherwise a conservative line reader
# that extracts only the keys this scan needs. Every result records which parser produced it.
try:  # optional
    import yaml as _pyyaml  # type: ignore
except Exception:  # pragma: no cover - depends on the environment
    _pyyaml = None


def yaml_parser_name(builtin: bool = False) -> str:
    if _pyyaml is not None and not builtin:
        return f"pyyaml {getattr(_pyyaml, '__version__', '?')} safe_load"
    return "builtin line reader"


_KEY = re.compile(r"""^("[^"]*"|'[^']*'|[^\s"'#][^:]*?)\s*:(?:\s+(.*))?$""")
_BLOCK_SCALAR = re.compile(r"^[|>][-+0-9]*$")


def _strip_comment(line: str) -> str:
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in ("'", '"') and (i == 0 or line[i - 1] in " \t:[{,-"):
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    return v


def _flow(v: str):
    """`[a, b]` -> list, `{a: b}` -> dict (flat, scalars only), else the unquoted scalar."""
    v = v.strip()
    if v[:1] == "[" and v[-1:] == "]":
        return [_unquote(x) for x in v[1:-1].split(",") if x.strip()]
    if v[:1] == "{" and v[-1:] == "}":
        out = {}
        for item in v[1:-1].split(","):
            if ":" in item:
                k, _, val = item.partition(":")
                out[_unquote(k)] = _unquote(val)
        return out
    return _unquote(v)


def _tree(text: str) -> list[dict]:
    """Indentation tree of `key: value` / `- item` lines; block-scalar and multi-line quoted bodies skipped."""
    root = {"col": -1, "key": None, "value": "", "children": []}
    stack, skip = [root], None
    for raw in text.splitlines():
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if skip is not None:
            if indent > skip:
                continue
            skip = None
        line = _strip_comment(raw)
        m = re.match(r"^( *)((?:- +|-$)*)(.*)$", line)
        body = m.group(3)
        if not body and not m.group(2) or body in ("---", "..."):
            continue
        col = len(m.group(1)) + len(m.group(2))
        km = _KEY.match(body)
        key, value = (_unquote(km.group(1)), (km.group(2) or "").strip()) if km else (None, body.strip())
        if _BLOCK_SCALAR.match(value) or (value and value[0] in "'\"" and (len(value) < 2 or value[-1] != value[0])):
            skip, value = col, "<multi-line>"
        while stack[-1]["col"] >= col:
            stack.pop()
        node = {"col": col, "key": key, "value": value, "children": []}
        stack[-1]["children"].append(node)
        stack.append(node)
    return root["children"]


def _child(nodes: list[dict], *names: str):
    return next((n for n in nodes if n["key"] in names), None)


def _perms_node(node):
    if node is None:
        return None
    if node["value"]:
        return _flow(node["value"])
    return {n["key"]: _unquote(n["value"]) for n in node["children"] if n["key"]}


def _descendant_values(node, key: str) -> list[str]:
    out = []
    for n in node["children"]:
        if n["key"] == key and n["value"]:
            out.append(_unquote(n["value"]))
        out += _descendant_values(n, key)
    return out


def _model_builtin(text: str) -> dict | None:
    top = _tree(text)
    jobs_node = _child(top, "jobs")
    if jobs_node is None or not jobs_node["children"]:
        return None
    on = _child(top, "on", "true", "True")
    if on is None:
        triggers = []
    elif on["value"]:
        t = _flow(on["value"])
        triggers = t if isinstance(t, list) else [t] if isinstance(t, str) else list(t)
    else:
        triggers = [n["key"] or _unquote(n["value"]) for n in on["children"]]
    jobs = {}
    for j in jobs_node["children"]:
        if not j["key"]:
            continue
        uses = _child(j["children"], "uses")
        jobs[j["key"]] = {"permissions": _perms_node(_child(j["children"], "permissions")),
                          "uses": _unquote(uses["value"]) if uses else None,
                          "actions": _descendant_values(j, "uses")}
    return {"triggers": [str(t) for t in triggers], "permissions": _perms_node(_child(top, "permissions")),
            "jobs": jobs}


def _perms_py(v):
    if v is None:
        return None
    if isinstance(v, dict):
        return {str(k): str(x) for k, x in v.items()}
    return str(v)


def _model_pyyaml(text: str) -> dict | None:
    doc = _pyyaml.safe_load(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict) or not doc["jobs"]:
        return None
    on = doc["on"] if "on" in doc else doc.get(True)  # YAML 1.1 reads a bare `on` key as boolean true
    triggers = list(on) if isinstance(on, (dict, list)) else [on] if on is not None else []
    jobs = {}
    for name, job in doc["jobs"].items():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps") if isinstance(job.get("steps"), list) else []
        actions = [s["uses"] for s in steps if isinstance(s, dict) and isinstance(s.get("uses"), str)]
        uses = job.get("uses") if isinstance(job.get("uses"), str) else None
        jobs[str(name)] = {"permissions": _perms_py(job.get("permissions")) if "permissions" in job else None,
                           "uses": uses, "actions": actions + ([uses] if uses else [])}
    perms = _perms_py(doc.get("permissions")) if "permissions" in doc else None
    return {"triggers": [str(t) for t in triggers], "permissions": perms, "jobs": jobs}


def workflow_model(text: str, builtin: bool = False) -> dict | None:
    """{"triggers", "permissions" (None = not set), "jobs": {id: {"permissions", "uses", "actions"}}} or None."""
    try:
        if _pyyaml is None or builtin:
            return _model_builtin(text)
        try:
            return _model_pyyaml(text)
        except _pyyaml.YAMLError:
            return None  # GitHub rejects a workflow that is not valid YAML; it is reported as unparsed
    except RecursionError:
        return None


def _writes(p) -> bool:
    """A repository write scope. `id-token: write` only lets the job request an OIDC token, so it is not one."""
    return p == "write-all" or (isinstance(p, dict) and any(v == "write" and k != "id-token" for k, v in p.items()))


def workflow(text: str, builtin: bool = False) -> dict:
    """Token permissions of one workflow, top level and per job.

    A job's token gets the job's `permissions:` if it has one, else the workflow's top-level block, else (for
    a workflow callable only with `workflow_call`) the caller's, else the repository's default, which this scan
    cannot see (it may be read-only or read/write).
    """
    m = workflow_model(text, builtin)
    if m is None:
        return {"parsed": False}
    top = m["permissions"]
    reusable = bool(m["triggers"]) and set(m["triggers"]) <= {"workflow_call"}
    jobs = {}
    for name, j in m["jobs"].items():
        eff = j["permissions"] if j["permissions"] is not None else (
            top if top is not None else ("inherited" if reusable else "default"))
        ai = sorted({a.rstrip("/") for a in AI_ACTIONS for u in j["actions"] if u.lower().startswith(a)})
        jobs[name] = {"job_permissions": j["permissions"] is not None, "effective": eff, "ai_actions": ai,
                      "writes": _writes(eff)}
    unscoped = [n for n, j in jobs.items() if not j["job_permissions"]]
    return {"parsed": True, "triggers": m["triggers"], "top_level_permissions": top is not None,
            "top_value": top if isinstance(top, str) else None, "reusable_only": reusable,
            "jobs": len(jobs), "jobs_with_permissions": len(jobs) - len(unscoped),
            "default_token_jobs": unscoped if top is None and not reusable else [],
            "write_all": top == "write-all" or any(j["effective"] == "write-all" for j in jobs.values()),
            "top_write_scopes": sorted(k for k, v in top.items() if v == "write") if isinstance(top, dict) else [],
            "pull_request_target": "pull_request_target" in m["triggers"],
            "ai_actions": sorted({a for j in jobs.values() for a in j["ai_actions"]}),
            "ai_jobs_with_write": sorted(n for n, j in jobs.items() if j["ai_actions"]
                                         and (j["writes"] or j["effective"] == "default"))}


# ------------------------------------------------------------------ CODEOWNERS
def codeowners_rules(text: str) -> list[tuple[str, list[str]]]:
    """(pattern, owners) per rule, in file order. A rule with no owners un-owns what it matches."""
    rules = []
    for line in text.splitlines():
        parts = line.strip().split()
        if not parts or parts[0].startswith("#"):
            continue
        owners = []
        for tok in parts[1:]:
            if tok.startswith("#"):
                break
            owners.append(tok)
        rules.append((parts[0], owners))
    return rules


def codeowners_patterns(text: str) -> list[str]:
    return [p for p, _ in codeowners_rules(text)]


def codeowners_regex(pattern: str):
    """gitignore-style CODEOWNERS pattern -> compiled regex over a repo-relative path (case-sensitive).

    `/x` and `a/b` are anchored at the root, `x` matches at any depth; a trailing `/` matches only inside that
    directory; a pattern matching a directory also matches everything in it, except that a final `*` segment
    (`docs/*`, `/*`) matches only that directory's own files; `*` and `?` stay within one path segment, `**` spans
    segments. `!` negation and `[ ]` ranges are not supported by GitHub CODEOWNERS; such rules match nothing.
    """
    if pattern.startswith("!") or "[" in pattern or "\\" in pattern:
        return None
    dir_only = pattern.endswith("/")
    core = pattern.strip("/")
    if not core:
        return None
    anchored = pattern.startswith("/") or "/" in core
    rx, i = [], 0
    while i < len(core):
        if core.startswith("**/", i):
            rx.append("(?:.*/)?")
            i += 3
        elif core.startswith("**", i):
            rx.append(".*")
            i += 2
        elif core[i] == "*":
            rx.append("[^/]*")
            i += 1
        elif core[i] == "?":
            rx.append("[^/]")
            i += 1
        else:
            rx.append(re.escape(core[i]))
            i += 1
    body = "".join(rx)
    prefix = "" if anchored else "(?:.*/)?"
    if dir_only:
        suffix = "/.*"
    elif core == "*" or core.endswith("/*"):
        suffix = ""  # `docs/*` and `/*`: that directory's own files; a bare `*` still matches at any depth
    else:
        suffix = "(?:/.*)?"
    return re.compile(f"^{prefix}{body}{suffix}$", re.S)


def owner_of(path: str, rules: list[tuple[str, list[str]]]) -> list[str]:
    """Owners of path: the LAST matching rule wins; [] if no rule matches or the last match lists no owner."""
    owners = []
    for pattern, who in rules:
        rx = codeowners_regex(pattern)
        if rx is not None and rx.match(path):
            owners = who
    return owners


def owned(path: str, rules) -> bool:
    """rules: [(pattern, owners)] from codeowners_rules(), or bare patterns (each treated as having an owner)."""
    norm = [(r, ["@owner"]) if isinstance(r, str) else r for r in rules]
    return bool(owner_of(path, norm))


# ------------------------------------------------------------------ analysis
def analyze(files: dict[str, str], repo: str, commit: str | None = None, builtin_yaml: bool = False) -> dict:
    """files: repo-relative POSIX path -> text, already filtered by wanted()."""
    all_agent = sorted(p for p in files if is_agent_config(p))
    agent_files = [p for p in all_agent if not is_example(p)]
    all_mcp = sorted(p for p in files if is_mcp_file(p))
    mcp_files = [p for p in all_mcp if not is_example(p)]
    servers, example_servers, unreadable = [], 0, []
    for p in all_mcp:
        found = mcp_servers(files[p], repo.split("/")[-1])
        if found is None:
            unreadable.append(p)
        elif is_example(p):
            example_servers += len(found)
        else:
            servers += [dict(s, file=p) for s in found]
    wfs = {p: workflow(files[p], builtin_yaml) for p in sorted(files) if is_workflow(p)}
    parsed = {p: w for p, w in wfs.items() if w["parsed"]}
    co_file = next((p for p in CODEOWNERS_LOCATIONS if p in files), None)
    rules = codeowners_rules(files[co_file]) if co_file else []
    unowned = [p for p in agent_files + mcp_files if not owner_of(p, rules)]
    no_top = [p for p, w in parsed.items() if not w["top_level_permissions"]]
    default_token = [p for p, w in parsed.items() if w["default_token_jobs"]]
    write_all = [p for p, w in parsed.items() if w["write_all"]]
    ai_wf = [p for p, w in parsed.items() if w["ai_actions"]]
    ai_write = [p for p in ai_wf if parsed[p]["ai_jobs_with_write"]]
    counts = {"agent_config_files": len(agent_files), "agent_config_files_in_examples": len(all_agent) - len(
                  agent_files), "mcp_config_files": len(mcp_files), "mcp_servers": len(servers),
              "mcp_servers_unpinned": sum(1 for s in servers if s["pinned"] is False and not s["own_package"]),
              "mcp_servers_unpinned_own_package": sum(1 for s in servers if s["pinned"] is False and s["own_package"]),
              "mcp_servers_in_examples": example_servers,
              "workflows": len(wfs), "workflows_unparsed": len(wfs) - len(parsed),
              "workflows_top_level_permissions": len(parsed) - len(no_top),
              "workflows_without_top_level_permissions": len(no_top),
              "workflows_job_level_permissions_only": sum(
                  1 for p in no_top if not parsed[p]["reusable_only"] and not parsed[p]["default_token_jobs"]),
              "workflows_reusable_inheriting": sum(1 for p in no_top if parsed[p]["reusable_only"]),
              "workflows_default_token_permissions": len(default_token),
              "jobs": sum(w["jobs"] for w in parsed.values()),
              "jobs_with_job_level_permissions": sum(w["jobs_with_permissions"] for w in parsed.values()),
              "workflows_write_all": len(write_all),
              "workflows_pull_request_target": sum(1 for w in parsed.values() if w["pull_request_target"]),
              "ai_agent_workflows": len(ai_wf), "ai_agent_workflows_with_write": len(ai_write),
              "agent_configs_without_owner": len(unowned), "codeowners": 1 if co_file else 0}
    issues = sum(counts[k] for k in FINDING_COUNTS)
    return {"repo": repo, "commit": commit, "analysis_version": ANALYSIS_VERSION,
            "yaml_parser": yaml_parser_name(builtin_yaml), "counts": counts, "issues": issues,
            "details": {"agent_config_files": agent_files,
                        "agent_config_files_in_examples": [p for p in all_agent if is_example(p)],
                        "mcp_servers": servers, "mcp_configs_unreadable": unreadable,
                        "workflows_unparsed": [p for p, w in wfs.items() if not w["parsed"]],
                        "workflows_default_token_permissions": {p: parsed[p]["default_token_jobs"]
                                                                for p in default_token},
                        "workflows_reusable_inheriting": [p for p in no_top if parsed[p]["reusable_only"]],
                        "workflows_write_all": write_all,
                        "ai_agent_workflows_with_write": {p: parsed[p]["ai_jobs_with_write"] for p in ai_write},
                        "agent_configs_without_owner": unowned, "codeowners_file": co_file}}


# Counts that add up to a repository's "findings". Everything else in `counts` is context.
FINDING_COUNTS = ("mcp_servers_unpinned", "workflows_default_token_permissions", "workflows_write_all",
                  "ai_agent_workflows_with_write", "agent_configs_without_owner")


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


def scan_github(repo: str, opener=urllib.request.urlopen, builtin_yaml: bool = False) -> dict:
    tmp = tempfile.mkdtemp(prefix="tw-repo-")
    try:
        files, commit = read_tarball(download(repo, tmp, opener))
        return analyze(files, repo, commit, builtin_yaml)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ index
INDEX_COUNTS = ("agent_config_files", "agent_config_files_in_examples", "mcp_servers", "mcp_servers_unpinned",
                "mcp_servers_unpinned_own_package", "mcp_servers_in_examples", "workflows", "workflows_unparsed", "workflows_top_level_permissions",
                "workflows_job_level_permissions_only", "workflows_reusable_inheriting",
                "workflows_default_token_permissions", "jobs", "jobs_with_job_level_permissions",
                "workflows_write_all", "workflows_pull_request_target", "ai_agent_workflows",
                "ai_agent_workflows_with_write", "agent_configs_without_owner", "codeowners")
LABELS = {"agent_config_files": "AI agent instruction/config files",
          "agent_config_files_in_examples": "agent config files inside example/template folders (not findings)",
          "mcp_servers": "MCP servers defined", "mcp_servers_unpinned": "MCP servers launched without a pinned version",
          "mcp_servers_unpinned_own_package": "unpinned MCP servers that launch the repository's own package (not findings)",
          "mcp_servers_in_examples": "MCP servers inside example/template folders (not findings)",
          "workflows": "GitHub Actions workflows", "workflows_unparsed": "workflow files that could not be parsed or define no jobs",
          "workflows_top_level_permissions": "workflows with a top-level permissions block",
          "workflows_job_level_permissions_only": "workflows scoped per job only (every job sets permissions)",
          "workflows_reusable_inheriting": "reusable workflows (workflow_call only) inheriting the caller's token",
          "workflows_default_token_permissions": "workflows with a job on the repository's default token permissions",
          "jobs": "workflow jobs", "jobs_with_job_level_permissions": "jobs with a job-level permissions block",
          "workflows_write_all": "workflows granting write-all",
          "workflows_pull_request_target": "workflows triggered by pull_request_target",
          "ai_agent_workflows": "workflows running an AI agent action",
          "ai_agent_workflows_with_write": "AI agent workflows whose agent job can write (or uses the default token)",
          "agent_configs_without_owner": "agent/MCP config files no CODEOWNERS rule assigns an owner",
          "codeowners": "repositories with a CODEOWNERS file"}
FIXES = {
    "workflows_default_token_permissions": "Add a top-level `permissions: contents: read` (or `permissions: {}`) to "
                                           "each workflow and grant write scopes only on the jobs that need them.",
    "agent_configs_without_owner": "Add CODEOWNERS rules for agent instruction files (AGENTS.md, CLAUDE.md, "
                                   ".claude/, .cursor/rules/, .github/copilot-instructions.md) and MCP configs, so "
                                   "changes to what an agent is told and can reach get a named reviewer.",
    "ai_agent_workflows_with_write": "Run AI agent steps in a job with read-only token permissions and move "
                                     "write actions (comments, labels, pushes) to a separate job that checks the "
                                     "agent's output first.",
    "mcp_servers_unpinned": "Pin third-party MCP servers launched with npx/uvx/docker to an exact version or image "
                            "digest.",
    "workflows_write_all": "Replace `permissions: write-all` with the specific scopes the workflow needs.",
}


def build_index(results: list[dict], errors: list[dict], generated_on: str, *, listed: int | None = None,
                reused: int = 0) -> dict:
    totals = {k: sum(r["counts"].get(k, 0) for r in results) for k in INDEX_COUNTS}
    repos_with = {k: sum(1 for r in results if r["counts"].get(k)) for k in INDEX_COUNTS}
    fixes = sorted(({"count": k, "fix": FIXES[k], "repos": repos_with[k], "total": totals[k]} for k in FIXES
                    if repos_with[k]), key=lambda f: (-f["repos"], -f["total"]))
    parsers = sorted({r.get("yaml_parser", "unknown") for r in results})
    return {"format": INDEX_FORMAT, "format_version": 2, "analysis_version": ANALYSIS_VERSION,
            "generator": f"tallyward-scan {__version__}", "generated_on": generated_on,
            "repos_listed": listed if listed is not None else len(results) + len(errors),
            "repos_scanned": len(results), "results_reused_from_earlier_run": reused, "yaml_parsers": parsers,
            "errors": errors, "totals": totals, "repos_with": repos_with, "finding_counts": list(FINDING_COUNTS),
            "recommended_fixes": fixes,
            "repos": [{k: r.get(k) for k in ("repo", "commit", "issues", "counts", "yaml_parser")} for r in results],
            "method": "Static reading of the default branch's files at the recorded commit; automated heuristic "
                      "checks, not an audit. A count is a prompt to look, not proof of a vulnerability."}


CORRECTIONS = "https://github.com/Keelhold/tallyward/issues"
METHOD_DOC = "https://github.com/Keelhold/tallyward/blob/main/docs/INDEX_METHOD.md"


def index_markdown(ix: dict, intro: str = "") -> str:
    n = ix["repos_scanned"]
    L = ["# AI Agent Governance Index", "",
         f"Generated {ix['generated_on']} by {ix['generator']}: {n} of {ix.get('repos_listed', n)} listed public "
         f"repositories scanned (static, read-only, unauthenticated download of the default branch; YAML parser: "
         f"{', '.join(ix.get('yaml_parsers', [])) or 'n/a'}).", ""]
    if intro:
        L += [intro, ""]
    L += [f"> **Automated heuristic checks, not an audit.** Each number counts files that match a documented "
          f"pattern at the recorded commit; it is a prompt to look, not proof of a vulnerability, and says nothing "
          f"about a project's overall security. Owners can request a correction via an issue in this repo: "
          f"{CORRECTIONS}", "",
          f"Method, definitions and known limits: {METHOD_DOC}", "",
          "## Aggregate", "", "| Measure | Total | Repos with any |", "|---|---|---|"]
    L += [f"| {LABELS[k]} | {ix['totals'][k]} | {ix['repos_with'][k]} of {n} |" for k in INDEX_COUNTS]
    if ix.get("recommended_fixes"):
        L += ["", "## Top recommended fixes", "", "Ordered by how many scanned repositories they apply to.", ""]
        L += [f"{i}. {f['fix']} (applies to {f['repos']} of {n} repositories; {f['total']} items)"
              for i, f in enumerate(ix["recommended_fixes"], 1)]
    L += ["", "## Per repository", "",
          "Findings = " + " + ".join(LABELS[k] for k in FINDING_COUNTS) + ".", "",
          "| Repository | Commit | Agent configs | MCP servers (unpinned) | Workflows: total / top-level perms / "
          "default-token | AI agent workflows with write | Agent/MCP configs without owner | Findings |",
          "|---|---|---|---|---|---|---|---|"]
    for r in sorted(ix["repos"], key=lambda r: r["repo"].lower()):
        c = r["counts"]
        L.append(f"| [{r['repo']}](https://github.com/{r['repo']}) | {(r['commit'] or 'unknown')[:12]} | "
                 f"{c['agent_config_files']} | {c['mcp_servers']} ({c['mcp_servers_unpinned']}) | "
                 f"{c['workflows']} / {c['workflows_top_level_permissions']} / "
                 f"{c['workflows_default_token_permissions']} | {c['ai_agent_workflows_with_write']} | "
                 f"{c['agent_configs_without_owner']} | {r['issues']} |")
    if ix["errors"]:
        L += ["", "## Not scanned", ""] + [f"- {e['repo']}: {e['error']}" for e in ix["errors"]]
    L += ["", "Reproduce: `pip install tallyward[yaml]` then `tallyward-scan --github-list repos.txt --out <dir>`. "
          "Per-repository details (file paths behind each count) are in `repos/`.", ""]
    return "\n".join(L)


def _safe_name(repo: str) -> str:
    return repo.replace("/", "__")


def _cached(path: str) -> dict | None:
    try:
        with open(path, encoding="utf-8") as fh:
            r = parse_json(fh.read(), path)
    except (OSError, ValueError):
        return None
    ok = isinstance(r, dict) and r.get("analysis_version") == ANALYSIS_VERSION and isinstance(r.get("counts"), dict)
    return r if ok else None


def run_batch(repos: list[str], out: str, *, delay: float = 2.0, opener=urllib.request.urlopen,
              generated_on: str | None = None, sleep=time.sleep, resume: bool = True, intro: str = "",
              log=None) -> dict:
    """Scan each repository, waiting `delay` seconds between downloads; stop at the first HTTP 403/429.

    Resumable: a repository whose result (same analysis version) is already in OUT/repos/ is not downloaded
    again, so re-running after a stop continues where it left off. Failed repositories are retried.
    """
    results, errors, reused, downloaded = [], [], 0, 0
    os.makedirs(os.path.join(out, "repos"), exist_ok=True)
    os.makedirs(os.path.join(out, "badges"), exist_ok=True)
    stopped = False
    for repo in repos:
        path = os.path.join(out, "repos", _safe_name(repo) + ".json")
        r = _cached(path) if resume else None
        if r is not None and r.get("repo") == repo:
            results.append(r)
            reused += 1
            continue
        if stopped:
            errors.append({"repo": repo, "error": "not attempted (stopped after a rate limit)"})
            continue
        if downloaded:
            sleep(delay)
        downloaded += 1
        try:
            r = scan_github(repo, opener)
        except RateLimited as exc:
            errors.append({"repo": repo, "error": str(exc)})
            stopped = True
            continue
        except (ValueError, OSError, tarfile.TarError) as exc:
            errors.append({"repo": repo, "error": str(exc)[:200]})
            continue
        results.append(r)
        _dump(path, r)
        _dump(os.path.join(out, "badges", _safe_name(repo) + ".json"), badge(r))
        if log:
            log(f"{repo}: {r['issues']} finding(s)")
    for r in results:  # badges of reused results too (the badge format may have changed)
        _dump(os.path.join(out, "badges", _safe_name(r["repo"]) + ".json"), badge(r))
        for p in (r.get("details") or {}).get("mcp_configs_unreadable", []) if log else ():
            log(f"warning: {r['repo']}: {p!r} is not readable JSON; its MCP servers are not counted")
    ix = build_index(results, errors, generated_on or time.strftime("%Y-%m-%d", time.gmtime()),
                     listed=len(repos), reused=reused)
    _dump(os.path.join(out, "index.json"), ix)
    with open(os.path.join(out, "INDEX.md"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(index_markdown(ix, intro))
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
    seen = set()
    return [r for r in repos if not (r.lower() in seen or seen.add(r.lower()))]


def main(argv: list[str]) -> int:
    import argparse
    import sys
    ap = argparse.ArgumentParser(prog="tallyward-scan", description="static AI-agent governance scan of a repository")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--github", metavar="OWNER/REPO", help="download a public repository (no credentials) and scan it")
    g.add_argument("--github-list", metavar="FILE", help="file with one owner/repo per line: build the index")
    g.add_argument("--repo-dir", metavar="PATH", help="scan a local checkout (offline)")
    ap.add_argument("--out", help="output folder (default: print JSON for a single repo)")
    ap.add_argument("--delay", type=float, default=2.0, help="seconds between downloads in batch mode (min 0.5)")
    ap.add_argument("--fresh", action="store_true", help="batch mode: re-scan repositories already in OUT/repos/")
    ap.add_argument("--date", help="batch mode: date to print in the index (default: today, UTC)")
    ap.add_argument("--intro-file", help="batch mode: Markdown paragraph to put under the index title")
    ap.add_argument("--builtin-yaml", action="store_true", help="use the built-in line reader even if PyYAML is installed")
    a = ap.parse_args(argv)
    try:
        if a.github_list:
            intro = ""
            if a.intro_file:
                with open(a.intro_file, encoding="utf-8") as fh:
                    intro = fh.read().strip()
            out = a.out or "tallyward-index"
            ix = run_batch(read_list(a.github_list), out, delay=max(a.delay, 0.5), resume=not a.fresh,
                           generated_on=a.date, intro=intro, log=lambda m: print(m, file=sys.stderr, flush=True))
            print(f"{ix['repos_scanned']} of {ix['repos_listed']} repositories scanned "
                  f"({ix['results_reused_from_earlier_run']} reused), {len(ix['errors'])} not scanned; "
                  f"wrote index.json, INDEX.md, badges/, repos/ in {out}")
            return 1 if ix["errors"] and not ix["repos_scanned"] else 0
        if a.github:
            r = scan_github(a.github, builtin_yaml=a.builtin_yaml)
        else:
            if not os.path.isdir(a.repo_dir):
                raise ValueError(f"{a.repo_dir} is not a folder")
            r = analyze(read_dir(a.repo_dir), os.path.basename(os.path.abspath(a.repo_dir)),
                        builtin_yaml=a.builtin_yaml)
    except (ValueError, OSError, RateLimited, tarfile.TarError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for p in r["details"]["mcp_configs_unreadable"]:
        print(f"warning: {p!r} is not readable JSON; its MCP servers are not counted", file=sys.stderr)
    if a.out:
        os.makedirs(a.out, exist_ok=True)
        _dump(os.path.join(a.out, "repo-scan.json"), r)
        _dump(os.path.join(a.out, "badge.json"), badge(r))
        print(f"{r['repo']}: {r['issues']} finding(s); wrote repo-scan.json, badge.json in {a.out}")
    else:
        print(json.dumps(r, indent=2, sort_keys=True))
    return 0
