# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Code, dependency manifest, model file and agent config discovery (read-only)."""
from __future__ import annotations

import hashlib
import json
import os
import re

from ..model import Asset, Evidence, rel
from . import read_text, walk

# Python import prefix -> (provider, sdk name)
PY_IMPORTS = {
    "openai": ("openai", "openai"),
    "anthropic": ("anthropic", "anthropic"),
    "google.genai": ("google", "google-genai"),
    "google.generativeai": ("google", "google-generativeai"),
    "vertexai": ("google", "vertexai"),
    "google.cloud.aiplatform": ("google", "google-cloud-aiplatform"),
    "azure.ai": ("azure", "azure-ai"),
    "langchain": ("langchain", "langchain"),
    "langchain_core": ("langchain", "langchain"),
    "langchain_openai": ("langchain", "langchain"),
    "langchain_anthropic": ("langchain", "langchain"),
    "langchain_aws": ("langchain", "langchain"),
    "langgraph": ("langchain", "langgraph"),
    "llama_index": ("llamaindex", "llama-index"),
    "transformers": ("huggingface", "transformers"),
    "huggingface_hub": ("huggingface", "huggingface-hub"),
    "sentence_transformers": ("huggingface", "sentence-transformers"),
    "mistralai": ("mistral", "mistralai"),
    "cohere": ("cohere", "cohere"),
    "litellm": ("litellm", "litellm"),
    "ollama": ("ollama", "ollama"),
    "mcp": ("mcp", "mcp"),
    "crewai": ("crewai", "crewai"),
    "autogen": ("microsoft", "autogen"),
}

# npm package -> provider
JS_PACKAGES = {
    "openai": "openai",
    "@anthropic-ai/sdk": "anthropic",
    "@google/genai": "google",
    "@google/generative-ai": "google",
    "@google-cloud/vertexai": "google",
    "@aws-sdk/client-bedrock-runtime": "aws-bedrock",
    "@aws-sdk/client-bedrock-agent-runtime": "aws-bedrock",
    "@azure/openai": "azure",
    "@azure-rest/ai-inference": "azure",
    "langchain": "langchain",
    "llamaindex": "llamaindex",
    "ai": "vercel-ai",
    "@modelcontextprotocol/sdk": "mcp",
    "ollama": "ollama",
    "cohere-ai": "cohere",
    "@mistralai/mistralai": "mistral",
    "@huggingface/inference": "huggingface",
}
JS_PREFIXES = {"@langchain/": "langchain", "@ai-sdk/": "vercel-ai"}

# PyPI distribution -> provider (manifest/lockfile names are normalized: lowercase, _ -> -)
PY_PACKAGES = {
    "openai": "openai", "anthropic": "anthropic", "google-genai": "google",
    "google-generativeai": "google", "google-cloud-aiplatform": "google", "vertexai": "google",
    "langchain": "langchain", "langgraph": "langchain", "llama-index": "llamaindex",
    "transformers": "huggingface", "huggingface-hub": "huggingface",
    "sentence-transformers": "huggingface", "mistralai": "mistral", "cohere": "cohere",
    "litellm": "litellm", "ollama": "ollama", "mcp": "mcp", "crewai": "crewai",
    "pyautogen": "microsoft", "autogen-agentchat": "microsoft", "openai-agents": "openai",
    "claude-agent-sdk": "anthropic",
}
PY_PREFIXES = {"langchain-": "langchain", "llama-index-": "llamaindex", "azure-ai-": "azure"}

PY_IMPORT_RE = re.compile(r"^\s*(?:from\s+([A-Za-z_][\w.]*)\s+import|import\s+([A-Za-z_][\w.]*))")
JS_IMPORT_RE = re.compile(r"""(?:from\s+|require\(\s*|import\(\s*)['"]([@\w./-]+)['"]""")
BEDROCK_CLIENT_RE = re.compile(r"""client\(\s*(?:service_name\s*=\s*)?['"](bedrock-runtime|bedrock-agent-runtime|bedrock)['"]""")
MODEL_ID_RE = re.compile(
    r"""['"]((?:gpt-[\w.-]+|o[134](?:-mini)?|claude-[\w.-]+|gemini-[\w.-]+|"""
    r"""(?:us\.|eu\.|apac\.)?(?:anthropic|amazon|meta|mistral|cohere|ai21)\.[\w.:-]+))['"]""")
REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(==|>=|~=|<=|>|<|!=)\s*([\w.*+-]+))?")
TOML_NAME_RE = re.compile(r'^name\s*=\s*"([^"]+)"')
TOML_VERSION_RE = re.compile(r'^version\s*=\s*"([^"]+)"')
PYPROJECT_DEP_RE = re.compile(r'"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(==|>=|~=)\s*([\w.*+-]+))?[^"]*"')

MODEL_EXTS = {".safetensors", ".gguf", ".onnx", ".pt", ".pth", ".ckpt", ".tflite", ".mlmodel", ".keras", ".h5"}
MODEL_DIR_HINTS = {"model", "models", "checkpoints", "weights", "hf", "huggingface"}
AGENT_CONFIG_NAMES = {"agents.md", "claude.md", ".cursorrules", ".windsurfrules", "copilot-instructions.md",
                      "agents.yaml", "agents.yml", "crew.yaml", "agent.yaml", "agent.yml"}
HASH_LIMIT = 512 * 1024 * 1024


def norm_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def py_provider(dist: str):
    n = norm_pkg(dist)
    if n in PY_PACKAGES:
        return PY_PACKAGES[n]
    for p, prov in PY_PREFIXES.items():
        if n.startswith(p):
            return prov
    return None


def js_provider(pkg: str):
    if pkg in JS_PACKAGES:
        return JS_PACKAGES[pkg]
    for p, prov in JS_PREFIXES.items():
        if pkg.startswith(p):
            return prov
    return None


def _dep(inv, name, provider, version, path, line, source, ecosystem):
    inv.add(Asset(kind="sdk_dependency", name=name, provider=provider, version=version,
                  details={"ecosystem": ecosystem},
                  evidence=[Evidence(source=source, path=path, line=line)]))


def _use(inv, provider, sdk, path, line, source, excerpt, model_ids=None):
    details = {"sdks": [sdk]}
    if model_ids:
        details["model_ids"] = sorted(set(model_ids))
    inv.add(Asset(kind="model_api_use", name=provider, provider=provider, details=details,
                  evidence=[Evidence(source=source, path=path, line=line, excerpt=excerpt[:160])]))


def scan_python_source(inv, text, relpath):
    model_ids = MODEL_ID_RE.findall(text)
    for n, line in enumerate(text.splitlines(), 1):
        m = PY_IMPORT_RE.match(line)
        if m:
            mod = m.group(1) or m.group(2)
            for prefix, (prov, sdk) in PY_IMPORTS.items():
                if mod == prefix or mod.startswith(prefix + "."):
                    _use(inv, prov, sdk, relpath, n, "code.python_import", line.strip(), model_ids)
                    break
        b = BEDROCK_CLIENT_RE.search(line)
        if b:
            ids = [i for i in model_ids if "." in i]
            _use(inv, "aws-bedrock", f"boto3:{b.group(1)}", relpath, n, "code.boto3_client", line.strip(), ids)


def scan_js_source(inv, text, relpath):
    model_ids = MODEL_ID_RE.findall(text)
    for n, line in enumerate(text.splitlines(), 1):
        for pkg in JS_IMPORT_RE.findall(line):
            prov = js_provider(pkg)
            if prov:
                _use(inv, prov, pkg, relpath, n, "code.js_import", line.strip(), model_ids)


def scan_requirements(inv, text, relpath):
    for n, line in enumerate(text.splitlines(), 1):
        s = line.split("#", 1)[0].strip()
        if not s or s.startswith(("-", "git+", "http")):
            continue
        m = REQ_LINE_RE.match(s)
        if m and py_provider(m.group(1)):
            ver = m.group(3) if m.group(2) == "==" else None
            _dep(inv, norm_pkg(m.group(1)), py_provider(m.group(1)), ver, relpath, n, "deps.requirements", "pypi")


def scan_pyproject(inv, text, relpath):
    in_deps = False
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.startswith("["):
            in_deps = "dependencies" in s or s.startswith("[project.optional") or s.startswith("[dependency-groups")
            continue
        if s.startswith("dependencies") or s.startswith("dev-dependencies"):
            in_deps = True
        if not in_deps:
            continue
        # poetry style: name = "^1.2"
        pm = re.match(r'^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*["{]', s)
        if pm and py_provider(pm.group(1)) and pm.group(1).lower() != "python":
            _dep(inv, norm_pkg(pm.group(1)), py_provider(pm.group(1)), None, relpath, n, "deps.pyproject", "pypi")
        for name, op, ver in PYPROJECT_DEP_RE.findall(s):
            if py_provider(name):
                _dep(inv, norm_pkg(name), py_provider(name), ver if op == "==" else None,
                     relpath, n, "deps.pyproject", "pypi")


def scan_toml_lock(inv, text, relpath, source):
    """uv.lock and poetry.lock both use [[package]] tables with name/version keys."""
    name = name_line = None
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s == "[[package]]":
            name = None
            continue
        m = TOML_NAME_RE.match(s)
        if m and name is None:
            name, name_line = m.group(1), n
            continue
        v = TOML_VERSION_RE.match(s)
        if v and name and py_provider(name):
            _dep(inv, norm_pkg(name), py_provider(name), v.group(1), relpath, name_line, source, "pypi")
            name = "__done__"


def _line_of(text, needle):
    for n, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return n
    return None


def scan_package_json(inv, text, relpath):
    try:
        data = json.loads(text)
    except ValueError:
        return
    if not isinstance(data, dict):
        return
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(section)
        for pkg, spec in deps.items() if isinstance(deps, dict) else ():
            prov = js_provider(pkg)
            if prov:
                ver = spec if re.match(r"^\d+\.\d+\.\d+", str(spec)) else None
                _dep(inv, pkg, prov, ver, relpath, _line_of(text, f'"{pkg}"'), "deps.package_json", "npm")


def scan_package_lock(inv, text, relpath):
    try:
        data = json.loads(text)
    except ValueError:
        return
    packages = data.get("packages") if isinstance(data, dict) else None
    for key, meta in packages.items() if isinstance(packages, dict) else ():
        if not key.startswith("node_modules/"):
            continue
        pkg = key.split("node_modules/")[-1]
        prov = js_provider(pkg)
        if prov:
            _dep(inv, pkg, prov, meta.get("version") if isinstance(meta, dict) else None, relpath, _line_of(text, f'"{key}"'),
                 "deps.package_lock", "npm")


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_model_file(inv, path, relpath):
    ext = os.path.splitext(path)[1].lower()
    parts = {p.lower() for p in relpath.split("/")[:-1]}
    if ext == ".bin":
        if not parts & MODEL_DIR_HINTS:
            return
    elif ext not in MODEL_EXTS:
        return
    size = os.path.getsize(path)
    details = {"format": ext.lstrip("."), "size_bytes": size}
    if size <= HASH_LIMIT:
        details["sha256"] = _sha256(path)
    risky = ext in {".pt", ".pth", ".ckpt", ".bin"}
    if risky:
        details["note"] = "pickle-capable format; load only from trusted sources"
    inv.add(Asset(kind="model_file", name=relpath, details=details,
                  evidence=[Evidence(source="files.model_extension", path=relpath)]))


def scan_agent_config(inv, path, relpath):
    base = os.path.basename(path).lower()
    if base in AGENT_CONFIG_NAMES or base.endswith((".agent.md", ".agent.yaml", ".chatmode.md")):
        inv.add(Asset(kind="agent_config", name=relpath,
                      details={"format": base},
                      evidence=[Evidence(source="files.agent_config", path=relpath)]))


def collect(root, inv):
    for path in walk(root):
        relpath = rel(path, root)
        base = os.path.basename(path).lower()
        ext = os.path.splitext(base)[1]
        scan_model_file(inv, path, relpath)
        scan_agent_config(inv, path, relpath)
        if ext not in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".txt", ".toml", ".lock", ".json", ".in"}:
            continue
        text = read_text(path)
        if text is None:
            continue
        if ext == ".py":
            scan_python_source(inv, text, relpath)
        elif ext in {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}:
            scan_js_source(inv, text, relpath)
        elif base.startswith("requirements") and ext in {".txt", ".in"}:
            scan_requirements(inv, text, relpath)
        elif base == "pyproject.toml":
            scan_pyproject(inv, text, relpath)
        elif base == "uv.lock":
            scan_toml_lock(inv, text, relpath, "deps.uv_lock")
        elif base == "poetry.lock":
            scan_toml_lock(inv, text, relpath, "deps.poetry_lock")
        elif base == "package.json":
            scan_package_json(inv, text, relpath)
        elif base == "package-lock.json":
            scan_package_lock(inv, text, relpath)
