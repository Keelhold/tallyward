# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""A small allow/deny policy for tool calls (JSON, first matching rule wins).

    {"format": "tallyward-recorder-policy", "version": 1, "default": "allow",
     "rules": [{"id": "no-deletes", "tool": "delete_*", "decision": "deny", "reason": "deletes need a human"},
               {"id": "fs-read", "tool": "read_file", "server": "filesystem", "decision": "allow"}]}

`tool` and `server` are case-sensitive shell-style patterns (`*`, `?`, `[abc]`); a missing pattern
matches everything. The policy's version recorded on each receipt is `policy@sha256:<16 hex>` of the
canonical policy, so an auditor can tell exactly which policy decided.
"""
from __future__ import annotations

import fnmatch
import json
import re

from ..kel import core as kel
from . import common as c

POLICY_FORMAT = "tallyward-recorder-policy"
DECISIONS = ("allow", "deny")
_RULE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")


class Policy:
    def __init__(self, doc: dict):
        if not isinstance(doc, dict) or doc.get("format") != POLICY_FORMAT or doc.get("version") != 1:
            raise c.RecorderError(f"policy must be {{format: {POLICY_FORMAT}, version: 1, ...}}")
        extra = set(doc) - {"format", "version", "default", "rules", "description"}
        if extra:
            raise c.RecorderError(f"policy has unknown field(s) {sorted(extra)}")
        self.default = doc.get("default", "allow")
        if self.default not in DECISIONS:
            raise c.RecorderError("policy default must be allow or deny")
        rules = doc.get("rules", [])
        if not isinstance(rules, list) or len(rules) > 1000:
            raise c.RecorderError("policy rules must be a list of up to 1000 rules")
        self.rules = []
        for i, r in enumerate(rules):
            if not isinstance(r, dict) or set(r) - {"id", "tool", "server", "decision", "reason"}:
                raise c.RecorderError(f"rule {i}: fields are id, tool, server, decision, reason")
            if r.get("decision") not in DECISIONS:
                raise c.RecorderError(f"rule {i}: decision must be allow or deny")
            rid = r.get("id", f"rule-{i}")
            if not isinstance(rid, str) or not _RULE_ID.fullmatch(rid):
                raise c.RecorderError(f"rule {i}: id must match {_RULE_ID.pattern}")
            for k in ("tool", "server", "reason"):
                if k in r and not isinstance(r[k], str):
                    raise c.RecorderError(f"rule {i}: {k} must be a string")
            self.rules.append(dict(r, id=rid))
        try:
            self.version = "policy@sha256:" + kel.sha256_hex(kel.canonical_json(doc))[:16]
        except kel.KELError as exc:
            raise c.RecorderError(f"policy: {exc}") from exc

    @classmethod
    def load(cls, path: str) -> "Policy":
        with open(path, "rb") as fh:
            raw = fh.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise c.RecorderError("policy file larger than 1 MiB")
        try:
            return cls(kel.strict_loads(raw))
        except (ValueError, json.JSONDecodeError) as exc:
            if isinstance(exc, c.RecorderError):
                raise
            raise c.RecorderError(f"policy is not valid JSON: {str(exc)[:100]}") from exc

    def decide(self, tool: str, server: str | None = None) -> tuple[str, str, str]:
        """(decision, policy_ref, reason) for a tool call."""
        for r in self.rules:
            if "tool" in r and not fnmatch.fnmatchcase(tool or "", r["tool"]):
                continue
            if "server" in r and not fnmatch.fnmatchcase(server or "", r["server"]):
                continue
            return r["decision"], f"{self.version}#{r['id']}", r.get("reason", f"rule {r['id']}")
        return self.default, f"{self.version}#default", f"policy default ({self.default})"
