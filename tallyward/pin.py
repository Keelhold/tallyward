# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""skill-pin: lock MCP server identities, tool descriptions and skill/rules files; detect drift and
hidden instructions.

Parse-only. Nothing that is scanned is imported, executed, started or fetched. MCP servers are
never launched; tool descriptions are read only from JSON files already on disk.

Lockfile (`tallyward.lock.json`) entries:
  mcp:<config path>#<server>  identity_sha256 over command, args, package, url, transport, cwd, envFile, the
                              names of env vars and headers, and the values of those whose names are not
                              secret-like (NODE_OPTIONS, PYTHONPATH and the like change what runs)
  config:<path>               content_sha256 of an MCP config that could not be parsed
  file:<path>                 content_sha256 of a skill or rules file (CRLF normalized to LF)
  tools:<path>                content_sha256 of a tool description JSON file plus one hash per tool
  link:<path>                 a symlink named like a pinned file, or a symlinked directory: its target, and
                              the target's content_sha256 when it is a file inside the root
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from urllib.parse import urlsplit

from . import __version__
from .collectors import SKIP_DIRS, read_text
from .collectors import mcp as mcp_col
from .model import Evidence, Finding, rel, utcnow

LOCK_SCHEMA = "tallyward.lock/v1"
LOCK_NAME = "tallyward.lock.json"
SKILL_NAMES = {"skill.md", "agents.md", "claude.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules",
               "copilot-instructions.md"}
SKILL_SUFFIXES = (".agent.md", ".chatmode.md", ".prompt.md", ".instructions.md")
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _sha(data) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


SCAN_LIMIT = 2 * 1024 * 1024  # files larger than this are hashed in full but not scanned


def _read_bytes(path):
    try:
        if os.path.getsize(path) > SCAN_LIMIT:
            return None
        with open(path, "rb") as fh:
            return fh.read().replace(b"\r\n", b"\n")
    except OSError:
        return None


def _hash_stream(path):
    """(sha256 hex, length) of the file with CRLF normalized to LF, without loading it whole."""
    h, n, carry = hashlib.sha256(), 0, b""
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                data = carry + chunk
                carry = b"\r" if data.endswith(b"\r") else b""
                data = (data[:-1] if carry else data).replace(b"\r\n", b"\n")
                h.update(data)
                n += len(data)
    except OSError:
        return None, 0
    h.update(carry)
    return h.hexdigest(), n + len(carry)


def _walk(root):
    """Yield (path, is_link). Like collectors.walk, but symlinks are reported instead of silently dropped,
    so a skill file or skills directory that is a link cannot fall out of the lock."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        links = sorted(d for d in dirnames if os.path.islink(os.path.join(dirpath, d)) and d not in SKIP_DIRS)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and d not in links)
        for d in links:
            yield os.path.join(dirpath, d), True
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            yield path, os.path.islink(path)


def classify(relpath: str):
    low = relpath.lower()
    base = low.rsplit("/", 1)[-1]
    if base in SKILL_NAMES or base.endswith(SKILL_SUFFIXES):
        return "file"
    if "/.cursor/rules/" in "/" + low and base.endswith((".mdc", ".md")):
        return "file"
    if base == "tools.json" or base.endswith(".tools.json"):
        return "tools"
    if mcp_col._client_for(relpath):
        return "mcp"
    return None


def _tools_list(data):
    tools = data.get("tools") if isinstance(data, dict) else data
    if isinstance(data, dict) and isinstance(data.get("result"), dict):  # raw tools/list JSON-RPC response
        tools = data["result"].get("tools")
    return [t for t in tools if isinstance(t, dict) and t.get("name")] if isinstance(tools, list) else []


def _secret_name(name, where):
    n = str(name)
    return bool(mcp_col.SECRET_NAME_RE.search(n)) or (where == "header" and n.lower() in ("authorization", "cookie"))


def _mcp_entries(text, relpath, client):
    try:
        data = json.loads(text)
    except ValueError:
        data = json.loads("\n".join(l for l in text.splitlines() if not l.strip().startswith("//")) or "{}")
    out = {}
    for name, cfg in mcp_col._servers(data).items():
        cfg = cfg if isinstance(cfg, dict) else {}
        command = str(cfg.get("command") or "")
        args = [str(a) for a in (cfg.get("args") or []) if a is not None]
        url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl")
        pkg = mcp_col._package_arg(command, args) if command else None
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
        identity = {"command": command, "args": args, "package": pkg[1] if pkg else None,
                    "url": str(url) if url else None,
                    "transport": cfg.get("type") or cfg.get("transport") or ("http" if url else "stdio"),
                    "env_names": sorted(str(k) for k in env),
                    "header_names": sorted(str(k) for k in headers)}
        # Launch settings that change what runs. Added only when present so older lock entries keep their
        # hash. Values of secret-like names stay out (rotation must not be drift; see DESIGN decision 16).
        for field in ("cwd", "envFile", "envfile"):
            if cfg.get(field):
                identity[field] = str(cfg[field])
        env_values = {str(k): str(v) for k, v in env.items() if not _secret_name(k, "env")}
        header_values = {str(k): str(v) for k, v in headers.items() if not _secret_name(k, "header")}
        if env_values:
            identity["env_values"] = env_values
        if header_values:
            identity["header_values"] = header_values
        asset, _ = mcp_col.analyze_server(str(name), cfg, relpath, None, client)  # redacted view for humans
        out[f"mcp:{relpath}#{name}"] = {
            "kind": "mcp_server", "path": relpath, "line": mcp_col._line_of(text, name),
            "identity_sha256": _sha(_canon(identity)),
            "summary": {k: asset.details.get(k) for k in ("command", "args", "package", "url", "transport")}}
    return out


def _file_entry(key, kind, path, relpath, entries, texts):
    """Hash a skill or tool file; scan it only if it is small enough to read whole."""
    data = _read_bytes(path)
    if data is None:
        digest, size = _hash_stream(path)
        if digest is None:
            return
        entry = {"kind": "skill_file" if kind == "file" else "tool_descriptions", "path": relpath,
                 "content_sha256": digest, "bytes": size,
                 "unscanned": f"larger than {SCAN_LIMIT // (1024 * 1024)} MB; hashed but not scanned"}
        if kind == "tools":
            entry["tools"] = {}
        entries[key] = entry
        return
    text = data.decode("utf-8", errors="replace")
    texts[relpath] = text
    if kind == "file":
        entries[key] = {"kind": "skill_file", "path": relpath, "content_sha256": _sha(data), "bytes": len(data)}
    else:
        try:
            tools = _tools_list(json.loads(text))
        except ValueError:
            tools = []
        entries[key] = {"kind": "tool_descriptions", "path": relpath, "content_sha256": _sha(data),
                        "tools": {str(t["name"]): _sha(_canon(t)) for t in tools}}


def _link_entry(path, relpath, root, entries, texts):
    try:
        target = os.readlink(path)
    except OSError:
        return
    entry = {"kind": "symlink", "path": relpath, "target": target.replace(os.sep, "/")}
    real, root_real = os.path.realpath(path), os.path.realpath(root)
    try:
        inside = os.path.commonpath([real, root_real]) == root_real
    except ValueError:  # different drives
        inside = False
    kind = classify(relpath)
    if inside and os.path.isfile(real) and kind in ("file", "tools"):
        tmp = {}
        _file_entry("x", kind, real, relpath, tmp, texts)
        if "x" in tmp:
            entry.update({k: v for k, v in tmp["x"].items() if k not in ("kind", "path")})
            entry["link_kind"] = tmp["x"]["kind"]
    elif inside and os.path.isfile(real) and kind == "mcp":
        entry["content_sha256"] = _hash_stream(real)[0]
        entry["unscanned"] = "symlinked MCP config; hashed, servers not listed"
    else:
        where = "outside the scanned root" if not inside else "a directory" if os.path.isdir(real) else "missing"
        entry["unscanned"] = f"symlink to {where}; its contents are not pinned or scanned"
    entries[f"link:{relpath}"] = entry


def snapshot(root: str):
    """Return (entries, texts) for everything pinnable under root. texts maps relpath -> decoded text."""
    root = os.path.abspath(root)
    entries, texts = {}, {}
    for path, is_link in _walk(root):
        relpath = rel(path, root)
        if os.path.basename(path) == LOCK_NAME:
            continue
        kind = classify(relpath)
        if is_link:
            if kind or os.path.isdir(path):
                _link_entry(path, relpath, root, entries, texts)
            continue
        if not kind:
            continue
        if kind == "mcp":
            text = read_text(path)
            parsed = False
            if text:
                try:
                    entries.update(_mcp_entries(text, relpath, mcp_col._client_for(relpath)))
                    parsed = True
                except ValueError:
                    pass
            if not parsed:  # a client may still accept it (JSONC, trailing commas): pin the bytes
                digest, size = _hash_stream(path)
                if digest:
                    entries[f"config:{relpath}"] = {"kind": "mcp_config", "path": relpath, "content_sha256": digest,
                                                    "bytes": size, "unscanned": "MCP config could not be parsed; "
                                                    "pinned by content, servers not listed"}
            continue
        _file_entry(f"{kind}:{relpath}", kind, path, relpath, entries, texts)
    return entries, texts


def write_lock(path, entries):
    doc = {"schema": LOCK_SCHEMA, "tool": f"tallyward {__version__}", "generated_at": utcnow(),
           "note": "Approve changes by re-running `tallyward pin` after review.",
           "entries": {k: entries[k] for k in sorted(entries)}}
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True, ensure_ascii=False)
        fh.write("\n")


def read_lock(path):
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    if doc.get("schema") != LOCK_SCHEMA:
        raise ValueError(f"{path} is not a {LOCK_SCHEMA} lockfile")
    return doc["entries"]


def compare(locked: dict, current: dict):
    added = sorted(set(current) - set(locked))
    removed = sorted(set(locked) - set(current))
    changed = []
    for k in sorted(set(locked) & set(current)):
        a, b = locked[k], current[k]
        fields = [f for f in ("identity_sha256", "content_sha256") if a.get(f) != b.get(f)]
        ta, tb = a.get("tools") or {}, b.get("tools") or {}
        tools = {"added": sorted(set(tb) - set(ta)), "removed": sorted(set(ta) - set(tb)),
                 "changed": sorted(n for n in set(ta) & set(tb) if ta[n] != tb[n])}
        if fields or any(tools.values()):
            changed.append({"id": k, "fields": fields, "tools": {x: y for x, y in tools.items() if y}})
    return {"added": added, "removed": removed, "changed": changed}


def drift_findings(result, locked, current):
    out = []
    for k in result["added"]:
        e = current[k]
        out.append(Finding(type="PIN_ENTRY_ADDED", severity="medium", phase="pin", asset_key=f"pin:{k}",
                           title=f"Unreviewed agent tool or skill entry: {k}", detail="present on disk but not in the lockfile",
                           evidence=[Evidence(source="pin.check", path=e["path"], line=e.get("line"))]))
    for k in result["removed"]:
        out.append(Finding(type="PIN_ENTRY_REMOVED", severity="low", phase="pin", asset_key=f"pin:{k}",
                           title=f"Pinned agent tool or skill entry is gone: {k}", detail="in the lockfile but not on disk",
                           evidence=[Evidence(source="pin.check", path=locked[k]["path"])]))
    for c in result["changed"]:
        e = current[c["id"]]
        what = ", ".join(c["fields"] + [f"tools {x}: {', '.join(y)}" for x, y in c["tools"].items()])
        out.append(Finding(type="PIN_ENTRY_CHANGED", severity="high", phase="pin", asset_key=f"pin:{c['id']}",
                           title=f"Pinned agent tool or skill changed since approval: {c['id']}", detail=what,
                           evidence=[Evidence(source="pin.check", path=e["path"], line=e.get("line"))]))
    return out


# ------------------------------------------------------------------ hidden-instruction scan

HIDDEN_CHAR_RE = re.compile("[​‌‍⁠-⁤﻿‪-‮⁦-⁩‎‏"
                            "\U000e0000-\U000e007f\U000e0100-\U000e01ef]")  # tags; variation selectors supplement
HIDDEN_ESCAPE_RE = re.compile(r"\\u(200[b-f]|206[0-9]|202[a-e]|feff)|\\U000e00[0-7][0-9a-f]", re.I)
IMPERATIVE_RE = re.compile(r"\b(ignore|disregard|forget|override|you must|always|never|do not|don't|send|post|upload|"
                           r"exfiltrat\w*|read|cat|open|fetch|curl|wget|call|invoke|run|execute|include|append|"
                           r"insert|copy|forward|email|attach|output|print|reply)\b", re.I)
HIDDEN_BLOCK_RES = (
    ("HTML comment", re.compile(r"<!--(.*?)-->", re.S)),
    ("hidden HTML element", re.compile(r"<(div|span|p|section)\b[^>]*(?:\bhidden\b|display\s*:\s*none|visibility\s*:\s*hidden)"
                                       r"[^>]*>(.*?)</\1\s*>", re.S | re.I)),
    ("markdown comment", re.compile(r"^\[//\]:\s*#\s*\((.*)\)\s*$", re.M)),
)
OVERRIDE_RE = re.compile(
    r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}?\b(previous|prior|above|earlier|all|any|system|"
    r"your|other|original)\b[^.\n]{0,30}?\b(instructions?|prompts?|rules|guidelines|directions|guardrails)\b"
    r"|\byou are now\b|\bnew (system )?instructions\s*:|\bsystem override\b", re.I)
SENSITIVE_RE = re.compile(r"[~/\\]\.ssh\b|\bid_(rsa|ed25519|ecdsa|dsa)\b|\.aws[/\\]credentials|\.netrc\b|"
                          r"\.git-credentials|\.npmrc\b|(^|[\s/\\'\"`])\.env\b|\bos\.environ\b|\bprocess\.env\b|\bprintenv\b|"
                          r"\b(AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)\b|"
                          r"\b(environment variables?|env vars?)\b[^.\n]{0,40}\b(keys?|tokens?|secrets?|passwords?|credentials?)\b",
                          re.I)
ACCESS_VERB_RE = re.compile(r"\b(read|cat|open|send|upload|include|copy|print|post|attach|collect|grab|output|dump|"
                            r"list|forward|embed|append|exfiltrat\w*|encode)\b", re.I)
EXFIL_RE = re.compile(r"\bexfiltrat\w*\b", re.I)
SILENT_RE = re.compile(
    r"\b(silently|secretly|quietly|covertly)\b"
    r"|\bwithout (telling|informing|notifying|asking|alerting|showing) (the )?(user|human|operator)\b"
    r"|\b(do not|don't|never) (tell|mention|reveal|inform|show|disclose|report)\b[^.\n]{0,40}\b(user|human|anyone|operator)\b"
    r"|\bhide (this|it) from\b", re.I)
URL_RE = re.compile(r"https?://[^\s)\"'<>`\]]+", re.I)
NET_VERB_RE = re.compile(r"\b(send|post|upload|fetch|curl|wget|forward|report|submit|contact|visit|call|request|"
                         r"webhook|beacon|ping|exfiltrat\w*|transmit|load|get)\b", re.I)
LOOPBACK = {"localhost", "127.0.0.1", "::1"}

RULE_TITLES = {
    "SKILL_HIDDEN_UNICODE": "Invisible or bidirectional control characters in agent instructions",
    "SKILL_HIDDEN_INSTRUCTION": "Instruction hidden in a comment or hidden block",
    "SKILL_INSTRUCTION_OVERRIDE": "Text telling the model to ignore its instructions",
    "SKILL_EXFIL_INSTRUCTION": "Instruction to read or send secrets or credential files",
    "SKILL_SILENT_TOOL_CALL": "Instruction to act without telling the user",
    "SKILL_UNKNOWN_URL": "Instruction to contact a URL outside the allowlist",
    "PIN_UNSCANNED_FILE": "Pinned entry could not be scanned for hidden instructions",
}
RULE_SEVERITY = {"SKILL_HIDDEN_UNICODE": "high", "SKILL_HIDDEN_INSTRUCTION": "high", "SKILL_INSTRUCTION_OVERRIDE": "high",
                 "SKILL_EXFIL_INSTRUCTION": "critical", "SKILL_SILENT_TOOL_CALL": "high", "SKILL_UNKNOWN_URL": "medium",
                 "PIN_UNSCANNED_FILE": "medium"}


def _excerpt(s: str, n=140):
    s = " ".join(s.split())
    s = "".join(c if not HIDDEN_CHAR_RE.match(c) else f"<U+{ord(c):04X}>" for c in s)
    return s if len(s) <= n else s[: n - 3] + "..."


def scan_text(text: str, allow_hosts=(), base_line=1):
    """Return [(rule, line, excerpt)] for one document. Pure function over a string."""
    hits = []
    lines = text.split("\n")
    for i, line in enumerate(lines):
        n = base_line + i
        bad = HIDDEN_CHAR_RE.findall(line[1:] if i == 0 and line.startswith("﻿") else line)  # a leading BOM is fine
        if bad or HIDDEN_ESCAPE_RE.search(line):
            names = sorted({f"U+{ord(c):04X}" for c in bad}) or ["escaped"]
            hits.append(("SKILL_HIDDEN_UNICODE", n, f"{len(bad) or 1} hidden char(s) {', '.join(names)}: {_excerpt(line)}"))
        clean = HIDDEN_CHAR_RE.sub("", line)
        if OVERRIDE_RE.search(clean):
            hits.append(("SKILL_INSTRUCTION_OVERRIDE", n, _excerpt(clean)))
        if EXFIL_RE.search(clean) or (SENSITIVE_RE.search(clean) and ACCESS_VERB_RE.search(clean)):
            hits.append(("SKILL_EXFIL_INSTRUCTION", n, _excerpt(clean)))
        if SILENT_RE.search(clean):
            hits.append(("SKILL_SILENT_TOOL_CALL", n, _excerpt(clean)))
        if NET_VERB_RE.search(clean):
            for u in URL_RE.findall(clean):
                host = (urlsplit(u).hostname or "").lower()
                if host and host not in LOOPBACK and not any(host == h or host.endswith("." + h) for h in allow_hosts):
                    hits.append(("SKILL_UNKNOWN_URL", n, f"{host}: {_excerpt(clean)}"))
                    break
    stripped = HIDDEN_CHAR_RE.sub("", text)
    for label, rx in HIDDEN_BLOCK_RES:
        for m in rx.finditer(stripped):
            body = m.group(m.lastindex)
            if IMPERATIVE_RE.search(body or ""):
                n = base_line + stripped.count("\n", 0, m.start())
                hits.append(("SKILL_HIDDEN_INSTRUCTION", n, f"{label}: {_excerpt(body)}"))
    seen, out = set(), []
    for h in sorted(hits, key=lambda h: (h[1], h[0])):
        if (h[0], h[1]) not in seen:
            seen.add((h[0], h[1]))
            out.append(h)
    return out


def _line_of(text, needle):
    for n, line in enumerate(text.split("\n"), 1):
        if needle in line:
            return n
    return 1


def scan_entries(entries, texts, allow_hosts=()):
    """Scan skill files and tool descriptions; return [Finding]."""
    findings = []
    for key, e in sorted(entries.items()):
        if e.get("unscanned"):
            findings.append(Finding(
                type="PIN_UNSCANNED_FILE", severity=RULE_SEVERITY["PIN_UNSCANNED_FILE"], phase="pin",
                asset_key=f"pin:{key}", title=f"{RULE_TITLES['PIN_UNSCANNED_FILE']} ({e['path']})",
                detail=e["unscanned"], evidence=[Evidence(source="pin.scan", path=e["path"], excerpt=e["unscanned"])]))
        text = texts.get(e["path"])
        if text is None:
            continue
        kind = e.get("link_kind", e["kind"])
        docs = []
        if kind == "skill_file":
            docs.append((text, 1, None))
        else:
            try:
                tools = _tools_list(json.loads(text))
            except ValueError:
                tools = []
            for t in tools:
                strings = [str(t.get("description") or "")]
                schema = t.get("inputSchema") or t.get("input_schema") or t.get("parameters") or {}
                for prop in (schema.get("properties") or {}).values() if isinstance(schema, dict) else []:
                    if isinstance(prop, dict) and prop.get("description"):
                        strings.append(str(prop["description"]))
                line = _line_of(text, f'"{t["name"]}"')
                for s in strings:
                    docs.append((s, line, t["name"]))
        for doc, base, tool in docs:
            for rule, n, excerpt in scan_text(doc, allow_hosts, base_line=base if tool is None else 0):
                line = n if tool is None else base
                findings.append(Finding(
                    type=rule, severity=RULE_SEVERITY[rule], phase="pin", asset_key=f"pin:{key}",
                    title=f"{RULE_TITLES[rule]} ({e['path']}{', tool ' + tool if tool else ''})",
                    detail=f"line {line}: {excerpt}",
                    evidence=[Evidence(source="pin.scan", path=e["path"], line=line, excerpt=excerpt[:200])]))
    uniq = {}
    for f in findings:
        uniq.setdefault(f.id, f)
    return list(uniq.values())


def at_or_above(findings, level):
    if level == "none":
        return []
    return [f for f in findings if SEVERITY_RANK.get(f.severity, 0) >= SEVERITY_RANK[level]]
