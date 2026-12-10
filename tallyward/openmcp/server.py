# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""`tallyward-mcp`: a local stdio MCP server with read-only tools.

Tools (every one is read-only, idempotent and closed-world; none calls the network):

- `scan_exports`: run the open offline scan on tallyward-export files and return
  the AI-BOM summary and base control results (written to a temporary folder
  that is deleted afterwards; your files are only read).
- `kel_verify`: verify KEL bundles offline against a trust file, optionally
  with their evidence files and the previous-bundle chain.
- `tlog_verify_inclusion`: verify a KEL transparency-log inclusion proof.
- `explain_control`: what a base control checks, why, its framework ids and how
  to fix a failure.

File access is limited to the folders given with --root (default: the current
folder); paths outside them are refused, after resolving links.

Transport: JSON-RPC 2.0, one message per line on stdin/stdout (MCP stdio).
Logs go to stderr only.

    tallyward-mcp --root /path/to/exports
    python -m tallyward.openmcp --root .
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from typing import Any, Callable

from .. import __version__
from ..kel import core as kel
from ..kel import tlog
from ..openscan import checks, scan

SERVER_NAME = "tallyward"
PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
MAX_LINE = 4 * 1024 * 1024
MAX_PATHS = 50

READ_ONLY = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}

REMEDIATION = {
    "TW-INV-01": "Export every platform that hosts AI agents (see RECIPES.md for read-only export recipes) and "
                 "scan them together, so the inventory covers each connected platform.",
    "TW-OWN-01": "Assign an active human owner to each listed agent in its platform (owners or sponsors field). "
                 "Disabled or departed owners do not count.",
    "TW-PRIV-01": "Revoke OAuth grants the agent has not used for the stale period, or record why the grant "
                  "must stay; re-scan to confirm.",
    "TW-LOG-01": "Check why the agent shows no activity in the export: retire unused agents, or turn on the "
                 "platform's sign-in or activity logs. This check does not prove that logging is enabled.",
}


class ToolError(Exception):
    """Reported to the client as a tool result with isError: true."""


class Server:
    def __init__(self, roots: list[str] | None = None):
        self.roots = [os.path.realpath(r) for r in (roots or [os.getcwd()])]
        self.initialized = False
        self.tools: dict[str, tuple[dict, Callable[[dict], dict]]] = {
            "scan_exports": (self._scan_def(), self.scan_exports),
            "kel_verify": (self._verify_def(), self.kel_verify),
            "tlog_verify_inclusion": (self._tlog_def(), self.tlog_verify_inclusion),
            "explain_control": (self._explain_def(), self.explain_control),
        }

    # -------------------------------------------------------------- paths
    def path(self, p: Any, *, kind: str = "path") -> str:
        if not isinstance(p, str) or not p or "\x00" in p or len(p) > 4096:
            raise ToolError(f"{kind} must be a non-empty string")
        full = os.path.realpath(p if os.path.isabs(p) else os.path.join(self.roots[0], p))
        for r in self.roots:
            if full == r or full.startswith(r.rstrip(os.sep) + os.sep):
                if not os.path.exists(full):
                    raise ToolError(f"{kind} {p!r} does not exist")
                return full
        raise ToolError(f"{kind} {p!r} is outside the allowed roots")

    # -------------------------------------------------------------- tool definitions
    @staticmethod
    def _scan_def() -> dict:
        return {"name": "scan_exports", "title": "Scan AI platform exports",
                "description": "Run Tallyward's open offline scan on tallyward-export JSON files or folders: AI "
                               "asset inventory plus base control checks (active human owners, stale OAuth "
                               "grants, recorded activity). Read-only; nothing is written next to your files.",
                "inputSchema": {"type": "object", "additionalProperties": False, "required": ["paths"],
                                "properties": {
                                    "paths": {"type": "array", "items": {"type": "string"}, "minItems": 1,
                                              "maxItems": MAX_PATHS},
                                    "as_of": {"type": "string", "description": "YYYY-MM-DD to judge staleness"},
                                    "org": {"type": "string"}}},
                "annotations": {"title": "Scan AI platform exports", **READ_ONLY}}

    @staticmethod
    def _verify_def() -> dict:
        return {"name": "kel_verify", "title": "Verify KEL evidence bundles",
                "description": "Verify Keelhold Evidence Link bundles offline: hybrid Ed25519 + ML-DSA-65 "
                               "signatures against a trust file, expiry, optional evidence-file hashes and the "
                               "previous-bundle chain (missing, forked, restarted or reordered bundles).",
                "inputSchema": {"type": "object", "additionalProperties": False, "required": ["bundles", "trust"],
                                "properties": {
                                    "bundles": {"type": "array", "items": {"type": "string"}, "minItems": 1,
                                                "maxItems": MAX_PATHS},
                                    "trust": {"type": "string", "description": "kel-trust.json or a producer's "
                                                                                "kel-public-keys.json"},
                                    "evidence_dir": {"type": "string"},
                                    "chain": {"type": "boolean", "default": False},
                                    "at": {"type": "string", "description": "verify as of YYYY-MM-DDTHH:MM:SSZ"}}},
                "annotations": {"title": "Verify KEL evidence bundles", **READ_ONLY}}

    @staticmethod
    def _tlog_def() -> dict:
        return {"name": "tlog_verify_inclusion", "title": "Verify a transparency-log inclusion proof",
                "description": "Check that a KEL bundle is in a KEL transparency log under a signed tree head "
                               "(RFC 6962 hashing, hybrid-signed head). Offline.",
                "inputSchema": {"type": "object", "additionalProperties": False,
                                "required": ["bundle", "proof", "trust", "producer"],
                                "properties": {"bundle": {"type": "string"}, "proof": {"type": "string"},
                                               "trust": {"type": "string"}, "producer": {"type": "string"}}},
                "annotations": {"title": "Verify a transparency-log inclusion proof", **READ_ONLY}}

    @staticmethod
    def _explain_def() -> dict:
        return {"name": "explain_control", "title": "Explain a control or finding",
                "description": "Explain a Tallyward base control (TW-INV-01, TW-OWN-01, TW-PRIV-01, TW-LOG-01): "
                               "what it checks, its severity, framework ids (maintainers' judgment) and how to "
                               "fix a failing asset.",
                "inputSchema": {"type": "object", "additionalProperties": False, "required": ["control_id"],
                                "properties": {"control_id": {"type": "string"},
                                               "asset": {"type": "string", "description": "a failing asset id"}}},
                "annotations": {"title": "Explain a control or finding", **READ_ONLY}}

    # -------------------------------------------------------------- tools
    def scan_exports(self, args: dict) -> dict:
        paths = [self.path(p, kind="export path") for p in args.get("paths") or []]
        if not paths or len(paths) > MAX_PATHS:
            raise ToolError(f"give 1 to {MAX_PATHS} paths")
        work = tempfile.mkdtemp(prefix="tallyward-mcp-")
        try:
            s = scan.run(paths, work, org=args.get("org"), as_of=args.get("as_of"))
        except (OSError, ValueError) as exc:
            raise ToolError(str(exc)[:300]) from exc
        finally:
            shutil.rmtree(work, ignore_errors=True)
        failing = [c for c in s["controls"] if c["result"] == "fail"]
        text = (f"{s['assets']} AI assets ({', '.join(f'{k} {v}' for k, v in s['by_kind'].items() if v)}); "
                f"{len(failing)} of {len(s['controls'])} base controls fail"
                + "".join(f"\n- {c['control']} ({c['severity']}): {c['summary']}" for c in failing))
        return {"text": text, "structured": {k: s[k] for k in ("org", "as_of", "assets", "by_kind", "by_platform",
                                                                "controls")}}

    def kel_verify(self, args: dict) -> dict:
        trust_path = self.path(args.get("trust"), kind="trust file")
        bundles = [self.path(b, kind="bundle") for b in args.get("bundles") or []]
        if not bundles or len(bundles) > MAX_PATHS:
            raise ToolError(f"give 1 to {MAX_PATHS} bundles")
        ev = self.path(args["evidence_dir"], kind="evidence_dir") if args.get("evidence_dir") else None
        try:
            trust = kel.TrustStore.load(trust_path)
            now = kel.parse_ts(args["at"]) if args.get("at") else None
        except (ValueError, OSError) as exc:
            raise ToolError(str(exc)[:300]) from exc
        results, good = [], []
        for b in bundles:
            r = kel.verify_bundle(kel.read_bundle(b), trust, now=now, evidence_dir=ev, require_evidence=bool(ev))
            entry = {"bundle": os.path.basename(b), "ok": r.ok, "problems": r.problems[:20],
                     "warnings": r.warnings[:10]}
            if r.ok:
                st = r.statement
                good.append(st)
                entry.update(producer=st["producer"]["product"], kel_version=st["kel_version"],
                             records=len(st["records"]), issued_at=st["issued_at"], bundle_id=st["bundle_id"],
                             failing=[kel.record_view(x)["control_id"] for x in st["records"]
                                      if kel.record_view(x)["result"] == "fail"][:50])
            results.append(entry)
        out = {"verified": sum(1 for r in results if r["ok"]), "total": len(results), "bundles": results}
        if args.get("chain"):
            out["chain"] = kel.verify_chain(good, ordered=True)
        lines = [f"{'OK  ' if r['ok'] else 'FAIL'} {r['bundle']}" + (f": {'; '.join(r['problems'][:3])}"
                                                                    if not r["ok"] else
                                                                    f" ({r['producer']}, {r['records']} records)")
                 for r in results]
        if "chain" in out:
            lines.append("chain OK" if out["chain"]["ok"] else "chain FAIL: " + "; ".join(out["chain"]["problems"][:3]))
        return {"text": "\n".join(lines), "structured": out, "error": out["verified"] != out["total"]
                or ("chain" in out and not out["chain"]["ok"])}

    def tlog_verify_inclusion(self, args: dict) -> dict:
        bundle = self.path(args.get("bundle"), kind="bundle")
        proof = self.path(args.get("proof"), kind="proof")
        trust_path = self.path(args.get("trust"), kind="trust file")
        producer = args.get("producer")
        if not isinstance(producer, str) or not producer:
            raise ToolError("producer must be a non-empty string")
        try:
            trust = kel.TrustStore.load(trust_path)
            with open(proof, "rb") as fh:
                pdoc = kel.strict_loads(fh.read(kel.MAX_BUNDLE_BYTES))
        except (ValueError, OSError) as exc:
            raise ToolError(str(exc)[:300]) from exc
        problems = tlog.verify_inclusion_proof(pdoc, trust, producer, bundle_raw=kel.read_bundle(bundle))
        ok = not problems
        sth = (pdoc.get("sth") or {}).get("sth", {}) if isinstance(pdoc, dict) else {}
        return {"text": "inclusion proof verifies" if ok else "FAIL: " + "; ".join(problems),
                "structured": {"ok": ok, "problems": problems, "tree_size": sth.get("tree_size"),
                               "log_id": sth.get("log_id")}, "error": not ok}

    def explain_control(self, args: dict) -> dict:
        cid = str(args.get("control_id") or "").strip().upper()
        c = checks.BASE_CONTROL_BY_ID.get(cid)
        if not c:
            raise ToolError(f"unknown control {cid!r}; known: {', '.join(checks.BASE_CONTROL_BY_ID)}")
        fw = {k: v for k, v in c["fw"].items() if v}
        notes = [checks.ISO_NOTE] + ([checks.LOG_NOTE] if cid == "TW-LOG-01" else [])
        asset = args.get("asset")
        text = (f"{cid}: {c['title']} (severity when failing: {c['severity']}).\n"
                + (f"Asset {asset} fails this control.\n" if asset else "")
                + f"How to fix: {REMEDIATION[cid]}\n"
                + "Framework ids (maintainers' judgment, not an official crosswalk): "
                + "; ".join(f"{k} {', '.join(v)}" for k, v in fw.items()) + "\n" + "\n".join(notes))
        return {"text": text, "structured": {"control_id": cid, "title": c["title"], "severity": c["severity"],
                                             "frameworks": fw, "remediation": REMEDIATION[cid], "notes": notes,
                                             "mapping_basis": "judgment",
                                             "rule_version": checks.rule_version(checks.BASE_CONTROL_BY_ID)}}

    # -------------------------------------------------------------- JSON-RPC
    def handle(self, msg: Any) -> dict | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method", ""), str):
            return _error(msg.get("id") if isinstance(msg, dict) else None, -32600, "invalid request")
        method, mid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
        is_note = "id" not in msg
        if method is None:
            return None  # a response from the client; this server sends no requests
        if not isinstance(params, dict):
            return None if is_note else _error(mid, -32602, "params must be an object")
        if is_note:
            if method == "notifications/initialized":
                self.initialized = True
            return None
        if method == "initialize":
            asked = params.get("protocolVersion")
            ver = asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
            return _ok(mid, {"protocolVersion": ver, "capabilities": {"tools": {"listChanged": False}},
                             "serverInfo": {"name": SERVER_NAME, "title": "Tallyward (open scan and KEL verifier)",
                                            "version": __version__},
                             "instructions": "Read-only tools. Paths must be inside the server's --root folders."})
        if method == "ping":
            return _ok(mid, {})
        if method == "tools/list":
            return _ok(mid, {"tools": [d for d, _ in self.tools.values()]})
        if method == "tools/call":
            name = params.get("name")
            if name not in self.tools:
                return _error(mid, -32602, f"unknown tool {str(name)[:60]!r}")
            args = params.get("arguments") or {}
            if not isinstance(args, dict):
                return _error(mid, -32602, "arguments must be an object")
            definition, fn = self.tools[name]
            allowed = set(definition["inputSchema"]["properties"])
            missing = [k for k in definition["inputSchema"]["required"] if k not in args]
            extra = sorted(set(args) - allowed)
            if missing or extra:
                return _error(mid, -32602, f"missing {missing} / unknown {extra} arguments")
            try:
                r = fn(args)
            except ToolError as exc:
                return _ok(mid, {"content": [{"type": "text", "text": str(exc)}], "isError": True})
            except Exception as exc:  # noqa: BLE001 - never crash the server on one call
                print(f"tallyward-mcp: {name} failed: {type(exc).__name__}", file=sys.stderr)
                return _ok(mid, {"content": [{"type": "text", "text": f"internal error ({type(exc).__name__})"}],
                                 "isError": True})
            return _ok(mid, {"content": [{"type": "text", "text": r["text"]}],
                             "structuredContent": r["structured"], "isError": bool(r.get("error"))})
        if method in ("resources/list", "prompts/list"):
            return _error(mid, -32601, f"{method} is not supported (tools only)")
        return _error(mid, -32601, f"method not found: {method[:60]}")

    def serve(self, inp=None, out=None) -> None:
        inp = inp or sys.stdin.buffer
        out = out or sys.stdout.buffer
        while True:
            line = inp.readline(MAX_LINE + 1)
            if not line:
                return
            if len(line) > MAX_LINE:
                resp = _error(None, -32600, "message too large")
                while line and not line.endswith(b"\n"):  # discard the rest of the oversized line
                    line = inp.readline(MAX_LINE)
            elif not line.strip():
                continue
            else:
                try:
                    msg = json.loads(line)
                except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
                    resp = _error(None, -32700, "parse error")
                else:
                    resp = self.handle(msg)
            if resp is not None:
                out.write(json.dumps(resp, separators=(",", ":")).encode("utf-8") + b"\n")
                out.flush()


def _ok(mid: Any, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _error(mid: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="tallyward-mcp", description="Tallyward open MCP server (stdio, read-only).")
    ap.add_argument("--version", action="version", version=f"tallyward-mcp {__version__}")
    ap.add_argument("--root", action="append", help="folder the tools may read (repeatable; default: current folder)")
    a = ap.parse_args(argv)
    roots = a.root or [os.getcwd()]
    for r in roots:
        if not os.path.isdir(r):
            print(f"error: --root {r} is not a folder", file=sys.stderr)
            return 2
    Server(roots).serve()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
