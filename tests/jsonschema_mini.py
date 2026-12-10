# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""A small JSON Schema (draft 2020-12) checker for the keywords Tallyward's own
schemas use, so tests can validate documents without a third-party package.

Supported: type, const, enum, required, properties, additionalProperties,
propertyNames, maxProperties, items, minItems, maxItems, minLength,
maxLength, pattern, minimum, maximum, $ref (local #/$defs/...), oneOf, anyOf,
allOf, if/then. Unknown keywords make it fail loudly, so a schema never
silently claims a check it does not get.
"""
from __future__ import annotations

import re

_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}
_ANNOTATIONS = {"$schema", "$id", "title", "description", "$comment", "default", "examples", "$defs",
                "x-field-names-status", "x-unverified"}
KNOWN = _ANNOTATIONS | {"type", "const", "enum", "required", "properties", "additionalProperties", "propertyNames",
                        "maxProperties", "items", "minItems", "maxItems", "minLength", "maxLength", "pattern",
                        "minimum", "maximum", "$ref", "oneOf", "anyOf", "allOf", "if", "then"}


def _is_type(v, t: str) -> bool:
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return isinstance(v, _TYPES[t])


def validate(doc, schema: dict, root: dict | None = None, path: str = "$") -> list[str]:
    root = root if root is not None else schema
    errs: list[str] = []
    unknown = set(schema) - KNOWN
    if unknown:
        raise ValueError(f"unsupported schema keyword(s) {sorted(unknown)} at {path}")
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/"):
            raise ValueError(f"only local $ref is supported: {ref}")
        target = root
        for part in ref[2:].split("/"):
            target = target[part]
        errs += validate(doc, target, root, path)
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_is_type(doc, t) for t in types):
            return errs + [f"{path}: expected {schema['type']}"]
    if "const" in schema and doc != schema["const"]:
        errs.append(f"{path}: must be {schema['const']!r}")
    if "enum" in schema and doc not in schema["enum"]:
        errs.append(f"{path}: {doc!r} not in {schema['enum']}")
    if isinstance(doc, dict):
        for k in schema.get("required", []):
            if k not in doc:
                errs.append(f"{path}: missing {k!r}")
        props = schema.get("properties", {})
        if "maxProperties" in schema and len(doc) > schema["maxProperties"]:
            errs.append(f"{path}: more than {schema['maxProperties']} properties")
        for k, v in doc.items():
            if "propertyNames" in schema:
                errs += validate(k, schema["propertyNames"], root, f"{path}.{k}(name)")
            if k in props:
                errs += validate(v, props[k], root, f"{path}.{k}")
            elif schema.get("additionalProperties") is False:
                errs.append(f"{path}: unknown property {k!r}")
            elif isinstance(schema.get("additionalProperties"), dict):
                errs += validate(v, schema["additionalProperties"], root, f"{path}.{k}")
    if isinstance(doc, list):
        if "minItems" in schema and len(doc) < schema["minItems"]:
            errs.append(f"{path}: fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(doc) > schema["maxItems"]:
            errs.append(f"{path}: more than {schema['maxItems']} items")
        if "items" in schema:
            for i, v in enumerate(doc):
                errs += validate(v, schema["items"], root, f"{path}[{i}]")
    if isinstance(doc, str):
        if "minLength" in schema and len(doc) < schema["minLength"]:
            errs.append(f"{path}: shorter than {schema['minLength']}")
        if "maxLength" in schema and len(doc) > schema["maxLength"]:
            errs.append(f"{path}: longer than {schema['maxLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], doc):
            errs.append(f"{path}: does not match {schema['pattern']}")
    if _is_type(doc, "number"):
        if "minimum" in schema and doc < schema["minimum"]:
            errs.append(f"{path}: below {schema['minimum']}")
        if "maximum" in schema and doc > schema["maximum"]:
            errs.append(f"{path}: above {schema['maximum']}")
    for sub in schema.get("allOf", []):
        errs += validate(doc, sub, root, path)
    if "anyOf" in schema and not any(not validate(doc, s, root, path) for s in schema["anyOf"]):
        errs.append(f"{path}: matches none of anyOf")
    if "oneOf" in schema:
        n = sum(1 for s in schema["oneOf"] if not validate(doc, s, root, path))
        if n != 1:
            errs.append(f"{path}: matches {n} of oneOf (need exactly 1)")
    if "if" in schema and not validate(doc, schema["if"], root, path):
        errs += validate(doc, schema.get("then", {}), root, path)
    return errs
