# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Parse-only MCP client config collector with static risk checks.

Servers are never started. Env var values and inline secrets are never stored:
only env var NAMES are recorded, and flagged args are redacted.
"""
from __future__ import annotations

import json
import os
import re
from urllib.parse import urlsplit, urlunsplit

from ..model import Asset, Evidence, Finding, rel
from . import read_text, walk

# file name (lowercase) -> client label; matched against the path tail
PROJECT_CONFIGS = {
    ".mcp.json": "project",
    "claude_desktop_config.json": "claude-desktop",
    ".cursor/mcp.json": "cursor",
    ".vscode/mcp.json": "vscode",
    "mcp_config.json": "windsurf",
    ".vscode/settings.json": "vscode-settings",
}


def user_config_paths():
    """Well-known per-user MCP config locations (read only if present)."""
    home = os.path.expanduser("~")
    appdata = os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming"))
    return [
        (os.path.join(appdata, "Claude", "claude_desktop_config.json"), "claude-desktop"),
        (os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"), "claude-desktop"),
        (os.path.join(home, ".config", "Claude", "claude_desktop_config.json"), "claude-desktop"),
        (os.path.join(home, ".cursor", "mcp.json"), "cursor"),
        (os.path.join(home, ".codeium", "windsurf", "mcp_config.json"), "windsurf"),
        (os.path.join(appdata, "Code", "User", "mcp.json"), "vscode"),
        (os.path.join(home, ".config", "Code", "User", "mcp.json"), "vscode"),
        (os.path.join(home, ".claude.json"), "claude-code"),
    ]


SECRET_FLAG_RE = re.compile(r"^--?[\w-]*(key|token|secret|password|passwd|pat|auth|credential)[\w-]*$", re.I)
SECRET_INLINE_FLAG_RE = re.compile(r"^(--?[\w-]*(?:key|token|secret|password|passwd|auth|credential)[\w-]*)=(.+)$", re.I)
SECRET_VALUE_RE = re.compile(
    r"^(sk-[\w-]{8,}|sk-ant-[\w-]{8,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|xox[abpr]-[\w-]{10,}|"
    r"AKIA[0-9A-Z]{16}|AIza[\w-]{30,}|Bearer\s+\S{10,}|eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]+)$")
SECRET_NAME_RE = re.compile(r"(key|token|secret|password|passwd|pat|credential|auth)", re.I)
ENV_REF_RE = re.compile(r"^\$\{?[\w:.-]+\}?$|^\$\{(env|input):[\w.-]+\}$|^%[\w]+%$")
LOOPBACK = {"localhost", "127.0.0.1", "::1", "[::1]"}
BROAD_ROOTS = {"/", "~", "~/", "$HOME", "${HOME}", "%USERPROFILE%", "*", "/*", "**", "c:\\", "c:/", "c:", "/home",
               "/users", "/root", "/etc", "\\\\"}
RUNNERS = {"npx": "npm", "bunx": "npm", "pnpx": "npm", "uvx": "pypi", "pipx": "pypi"}


def _redact_url(url: str) -> str:
    try:
        p = urlsplit(url)
    except ValueError:
        return "<unparseable-url>"
    netloc = p.hostname or ""
    if p.port:
        netloc += f":{p.port}"
    return urlunsplit((p.scheme, netloc, p.path, "<redacted>" if p.query else "", ""))


def _package_arg(command: str, args: list):
    """Return (ecosystem, package spec) for npx/uvx-style launches, else None."""
    cmd = os.path.basename(command).lower()
    for suffix in (".cmd", ".exe", ".ps1"):
        if cmd.endswith(suffix):
            cmd = cmd[: -len(suffix)]
    rest = list(args)
    if cmd in ("pnpm", "bun", "npm") and rest and rest[0] in ("dlx", "exec", "x"):
        cmd, rest = "npx", rest[1:]
    if cmd == "pipx" and rest and rest[0] == "run":
        rest = rest[1:]
    if cmd not in RUNNERS:
        return None
    skip_next = False
    for a in rest:
        if skip_next:
            skip_next = False
            continue
        if a in ("--from", "--with", "-p", "--package", "--python"):
            if a in ("--from", "-p", "--package"):
                idx = rest.index(a)
                return RUNNERS[cmd], rest[idx + 1] if idx + 1 < len(rest) else ""
            skip_next = True
            continue
        if a.startswith("-"):
            continue
        return RUNNERS[cmd], a
    return None


def is_pinned(ecosystem: str, spec: str) -> bool:
    if ecosystem == "npm":
        body = spec[1:] if spec.startswith("@") else spec
        if "@" not in body:
            return False
        version = body.split("@", 1)[1]
        return bool(re.match(r"^\d+\.\d+\.\d+", version))
    m = re.search(r"(==|@)\s*([\w.]+)$", spec)
    return bool(m and re.match(r"^\d+(\.\d+)+", m.group(2)))


def _servers(data: dict):
    if not isinstance(data, dict):
        return {}
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            return data[key]
    mcp = data.get("mcp")
    if isinstance(mcp, dict) and isinstance(mcp.get("servers"), dict):
        return mcp["servers"]
    return {}


def _line_of(text, name):
    for n, line in enumerate(text.splitlines(), 1):
        if f'"{name}"' in line:
            return n
    return None


def analyze_server(name: str, cfg: dict, relpath: str, line, client: str):
    """Return (Asset, [Finding]) for one server entry. Pure function, no I/O."""
    cfg = cfg if isinstance(cfg, dict) else {}
    command = str(cfg.get("command") or "")
    raw_args = [str(a) for a in (cfg.get("args") or []) if a is not None]
    url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl")
    env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
    headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
    transport = cfg.get("type") or cfg.get("transport") or ("http" if url else "stdio")
    ev = Evidence(source=f"mcp.{client}", path=relpath, line=line)
    key = f"mcp_server:{name}"
    findings = []

    def add(ftype, title, sev, detail):
        findings.append(Finding(type=ftype, title=title, severity=sev, asset_key=key,
                                detail=detail, evidence=[ev], phase="discover"))

    # redact args and look for inline secrets
    args, secret_hits, prev_flag = [], [], False
    for i, a in enumerate(raw_args):
        m = SECRET_INLINE_FLAG_RE.match(a)
        if prev_flag and not a.startswith("-"):
            if not ENV_REF_RE.match(a):
                secret_hits.append(f"arg[{i}] after {raw_args[i-1]}")
            args.append("<redacted>")
        elif m:
            if not ENV_REF_RE.match(m.group(2)):
                secret_hits.append(f"arg[{i}] {m.group(1)}=")
            args.append(f"{m.group(1)}=<redacted>")
        elif SECRET_VALUE_RE.match(a) or re.search(r"[?&](api_?key|token|access_token|key)=", a, re.I):
            secret_hits.append(f"arg[{i}] secret-shaped value")
            args.append("<redacted>")
        elif a.startswith(("http://", "https://")):
            args.append(_redact_url(a))
        else:
            args.append(a)
        prev_flag = bool(SECRET_FLAG_RE.match(a))
    for k, v in env.items():
        if SECRET_NAME_RE.search(str(k)) and isinstance(v, str) and v.strip() and not ENV_REF_RE.match(v.strip()):
            secret_hits.append(f"env {k} has a literal value")
    for k, v in headers.items():
        if isinstance(v, str) and v.strip() and not re.search(r"\$\{(env|input):", v) and \
                (k.lower() in ("authorization", "x-api-key") or SECRET_NAME_RE.search(k)):
            secret_hits.append(f"header {k} has a literal value")
    if url and re.search(r"[?&](api_?key|token|access_token|key)=", str(url), re.I):
        secret_hits.append("url query carries a credential")
    if secret_hits:
        add("MCP_INLINE_SECRET", f"MCP server '{name}' carries a secret inline in its config", "high",
            "; ".join(secret_hits))

    pkg = _package_arg(command, raw_args) if command else None
    if pkg:
        eco, spec = pkg
        if not is_pinned(eco, spec):
            add("MCP_UNPINNED_PACKAGE", f"MCP server '{name}' runs an unpinned {eco} package", "medium",
                f"{os.path.basename(command)} {spec} resolves to whatever version is latest at launch")

    if url:
        p = urlsplit(str(url))
        if p.scheme == "http" and (p.hostname or "").lower() not in LOOPBACK:
            add("MCP_INSECURE_TRANSPORT", f"MCP server '{name}' uses plain http to a remote host", "high",
                f"remote endpoint {p.hostname} without TLS")

    broad = [a for a in raw_args if a.strip().rstrip("\\").lower() in BROAD_ROOTS or a.strip().lower() in BROAD_ROOTS
             or re.match(r"^[a-zA-Z]:\\?$", a.strip())]
    looks_fs = "filesystem" in " ".join([command] + raw_args).lower() or "fs" == name.lower()
    if broad and looks_fs:
        add("MCP_BROAD_FILESYSTEM_ROOT", f"MCP server '{name}' is granted a broad filesystem root", "high",
            "roots: " + ", ".join(sorted(set(broad))))

    asset = Asset(kind="mcp_server", name=name, provider=client, details={
        "client": client,
        "transport": transport,
        "command": os.path.basename(command) if command else None,
        "args": args,
        "env_var_names": sorted(env.keys()),
        "header_names": sorted(headers.keys()),
        "url": _redact_url(str(url)) if url else None,
        "package": pkg[1] if pkg else None,
    }, evidence=[ev])
    return asset, findings


def parse_config(inv, text: str, relpath: str, client: str):
    try:
        data = json.loads(text)
    except ValueError:
        # VS Code settings and some configs allow comments; strip full-line // comments and retry
        cleaned = "\n".join(l for l in text.splitlines() if not l.strip().startswith("//"))
        try:
            data = json.loads(cleaned)
        except ValueError:
            return 0
    servers = _servers(data)
    # Claude Code ~/.claude.json keeps per-project servers under projects.<path>.mcpServers
    if client == "claude-code" and isinstance(data.get("projects"), dict):
        for proj in data["projects"].values():
            if isinstance(proj, dict) and isinstance(proj.get("mcpServers"), dict):
                servers = {**servers, **proj["mcpServers"]}
    for name, cfg in servers.items():
        asset, findings = analyze_server(str(name), cfg, relpath, _line_of(text, name), client)
        inv.add(asset)
        for f in findings:
            inv.add_finding(f)
    return len(servers)


def _client_for(relpath: str):
    low = relpath.lower()
    for tail, client in PROJECT_CONFIGS.items():
        if low == tail or low.endswith("/" + tail):
            return client
    return None


def collect(root, inv, include_user_configs=False):
    for path in walk(root):
        relpath = rel(path, root)
        client = _client_for(relpath)
        if client:
            text = read_text(path)
            if text:
                parse_config(inv, text, relpath, client)
    if include_user_configs:
        for path, client in user_config_paths():
            if os.path.isfile(path):
                text = read_text(path)
                if text:
                    parse_config(inv, text, path.replace(os.sep, "/"), client)
