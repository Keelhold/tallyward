# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Small YAML subset loader so Tallyward runs on the standard library.

Supported: block mappings, block sequences (including sequences of mappings),
plain/single/double-quoted scalars, flow sequences of scalars ([a, b]), the
empty flow mapping ({}), comments, int/float/bool/null. Anchors, multi-line
scalars, tags and multiple documents are not supported and raise ValueError.

If PyYAML is importable it is used instead (safe_load only).
"""
from __future__ import annotations

import json
import re

try:  # optional
    import yaml as _pyyaml  # type: ignore
except Exception:  # pragma: no cover - depends on environment
    _pyyaml = None

_INT = re.compile(r"^[-+]?\d+$")
_FLOAT = re.compile(r"^[-+]?\d+\.\d+$")


def _strip_comment(line: str) -> str:
    out, quote = [], None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _scalar(text: str):
    t = text.strip()
    if t == "" or t in ("~", "null", "Null", "NULL"):
        return None
    if t.startswith('"') and t.endswith('"') and len(t) >= 2:
        return json.loads(t)
    if t.startswith("'") and t.endswith("'") and len(t) >= 2:
        return t[1:-1].replace("''", "'")
    if t.startswith("[") and t.endswith("]"):
        inner = t[1:-1].strip()
        if not inner:
            return []
        return [_scalar(p) for p in _split_flow(inner)]
    if t == "{}":
        return {}
    if t.startswith(("{", "&", "*", "!", "|", ">")):
        raise ValueError(f"unsupported YAML construct: {t[:20]}")
    if t in ("true", "True", "TRUE"):
        return True
    if t in ("false", "False", "FALSE"):
        return False
    if _INT.match(t):
        return int(t)
    if _FLOAT.match(t):
        return float(t)
    return t


def _split_flow(inner: str):
    parts, buf, quote = [], [], None
    for ch in inner:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
            buf.append(ch)
        elif ch == ",":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return [p for p in (x.strip() for x in parts) if p != ""]


def _split_key(text: str):
    """Return (key, rest) if text is 'key: rest' or 'key:', else None."""
    quote = None
    for i, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == ":" and (i + 1 == len(text) or text[i + 1] in " \t"):
            key = text[:i].strip()
            if key.startswith(("'", '"')):
                key = _scalar(key)
            return key, text[i + 1:].strip()
    return None


def _lines(text: str):
    out = []
    for raw in text.splitlines():
        if raw.strip() in ("---", "...") and not raw.startswith(" "):
            continue
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise ValueError("tabs are not allowed for indentation")
        line = _strip_comment(raw)
        if line.strip():
            out.append((len(line) - len(line.lstrip(" ")), line.strip()))
    return out


def _parse_block(lines, i, indent):
    if lines[i][1].startswith("- ") or lines[i][1] == "-":
        return _parse_seq(lines, i, indent)
    return _parse_map(lines, i, indent)


def _parse_map(lines, i, indent):
    result = {}
    while i < len(lines):
        ind, text = lines[i]
        if ind < indent:
            break
        if ind > indent:
            raise ValueError(f"bad indentation near: {text}")
        kv = _split_key(text)
        if kv is None:
            raise ValueError(f"expected 'key: value' near: {text}")
        key, rest = kv
        i += 1
        if rest:
            result[key] = _scalar(rest)
        elif i < len(lines) and (lines[i][0] > ind or (lines[i][0] == ind and lines[i][1].startswith("-"))):
            child_indent = lines[i][0]
            result[key], i = _parse_block(lines, i, child_indent)
        else:
            result[key] = None
    return result, i


def _parse_seq(lines, i, indent):
    result = []
    while i < len(lines):
        ind, text = lines[i]
        if ind < indent or not (text.startswith("- ") or text == "-"):
            if ind > indent:
                raise ValueError(f"bad indentation near: {text}")
            break
        body = text[1:].strip()
        i += 1
        if not body:
            if i < len(lines) and lines[i][0] > ind:
                val, i = _parse_block(lines, i, lines[i][0])
            else:
                val = None
            result.append(val)
            continue
        kv = _split_key(body)
        if kv is not None and not body.startswith("["):
            # sequence item that is a mapping: re-feed the body as a virtual line
            item_indent = ind + 2
            virtual = [(item_indent, body)]
            j = i
            while j < len(lines) and lines[j][0] >= item_indent:
                virtual.append(lines[j])
                j += 1
            val, _ = _parse_map(virtual, 0, item_indent)
            result.append(val)
            i = j
        else:
            result.append(_scalar(body))
    return result, i


def loads(text: str, builtin: bool = False):
    if _pyyaml is not None and not builtin:
        return _pyyaml.safe_load(text)
    lines = _lines(text)
    if not lines:
        return None
    val, i = _parse_block(lines, 0, lines[0][0])
    if i != len(lines):
        raise ValueError(f"could not parse near: {lines[i][1]}")
    return val


def load_file(path, builtin: bool = False):
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    if str(path).lower().endswith(".json"):
        return json.loads(text)
    return loads(text, builtin=builtin)
