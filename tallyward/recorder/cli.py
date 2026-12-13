# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""`tallyward-recorder` (also `python -m tallyward.recorder`) and `tallyward-record -- <command>`."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import statistics
import sys
import tempfile
import time

from ..kel import core as kel
from . import common as c


def _add_sink(p: argparse.ArgumentParser, actor_default: str | None = None) -> None:
    g = p.add_argument_group("where receipts go (one of)")
    g.add_argument("--connect", help="signer address (unix:/path or tcp:127.0.0.1:PORT); keys stay in the signer")
    g.add_argument("--token-file", help="the signer's token file (with --connect)")
    g.add_argument("--store", help="run folder, recorded in this process (development mode)")
    g.add_argument("--keys", help="KEL key folder (with --store)")
    p.add_argument("--producer", default="tallyward-recorder", help="producer name the keys are trusted for")
    p.add_argument("--actor", default=actor_default, help="the acting identity (AIMS agent id)")
    p.add_argument("--actor-type", choices=sorted(c.ACTOR_KINDS), help="kind of actor (default depends on command)")
    p.add_argument("--on-behalf-of", help="the delegated subject (AIMS item 2)")
    p.add_argument("--include-content", action="store_true", help="also store raw arguments/results (off by default)")
    _add_anchor(p)


def _add_anchor(p: argparse.ArgumentParser) -> None:
    p.add_argument("--no-anchor", action="store_true", help="offline: do not time-stamp checkpoints (the run is "
                   "then unanchored: the key holder could rewrite it)")
    p.add_argument("--tsa-url", action="append", help="RFC 3161 time-stamp authority, tried in order "
                   "(default: DigiCert, then Sectigo)")


def _timestamper(a):
    from . import tsa
    if a.no_anchor:
        return None
    return tsa.FallbackTimestamper(a.tsa_url) if a.tsa_url else tsa.default_timestamper()


def _recorder(a, actor_type: str, evidence_class: str = "reported", checkpoint_seconds=5.0):
    from .api import Recorder
    kw = dict(actor=a.actor or "unknown", actor_type=a.actor_type or actor_type, on_behalf_of=a.on_behalf_of,
              evidence_class=evidence_class, include_content=a.include_content)
    if a.connect:
        return Recorder.connect(a.connect, token_file=a.token_file, **kw)
    if a.store and a.keys:
        return Recorder.in_process(a.store, keys=a.keys, producer=a.producer, checkpoint_seconds=checkpoint_seconds,
                                   timestamper=_timestamper(a), **kw)
    raise c.RecorderError("give --connect ADDRESS (with --token-file) or --store DIR with --keys DIR")


def _policy(a):
    if getattr(a, "policy", None):
        from .policy import Policy
        return Policy.load(a.policy)
    return None


def _trust(path: str) -> kel.TrustStore:
    return kel.TrustStore.load(path)


def print_report(rep: dict, as_json: bool, label: str) -> int:
    pub = {k: v for k, v in rep.items() if not k.startswith("_")}
    if as_json:
        print(json.dumps(pub, indent=2, sort_keys=True))
    else:
        verdict = "OK  " if rep["ok"] else "FAIL"
        print(f"{verdict} {label}: run {rep.get('run_id')} from {rep.get('producer')}: {rep['entries']} entries, "
              f"{rep['covered']} under {rep['checkpoints']} hybrid-signed checkpoint(s), sealed={rep['sealed']}, "
              f"KEL bundles {rep['kel_bundles']}, time-stamps {rep['anchors']}")
        if rep.get("anchor_status"):
            print(f"     {rep['anchor_status']}")
        for p in rep["problems"][:30]:
            print(f"     - {p}")
        for w in rep["warnings"][:10]:
            print(f"     note: {w}")
    return 0 if rep["ok"] else 1


# ------------------------------------------------------------------ commands
def cmd_keygen(a) -> int:
    paths = kel.keygen(a.keys, a.producer)
    print(f"wrote {paths['Ed25519']}, {paths['ML-DSA-65']} (private) and {paths['public']} (share with verifiers)")
    return 0


def cmd_serve(a) -> int:
    from .signer import SignerServer, serve_stream, write_token
    from .store import RecorderCore
    ts = _timestamper(a)
    core = RecorderCore(a.store, kel.load_signers(a.keys), a.producer, checkpoint_every=a.checkpoint_every,
                        checkpoint_seconds=a.checkpoint_seconds, fsync=a.fsync, timestamper=ts, validate=True)
    if a.stdio:
        try:
            serve_stream(core, sys.stdin.buffer, sys.stdout.buffer)
        finally:
            core.close(seal=False)
        return 0
    if not a.listen or not a.token_file:
        core.close()
        raise c.RecorderError("serve needs --stdio, or --listen ADDRESS with --token-file PATH")
    token = write_token(a.token_file)
    srv = SignerServer(core, a.listen, token, allow_seal=a.allow_client_seal)
    print(f"signer listening on {srv.address} (run {core.run_id}); token in {a.token_file}; Ctrl+C seals the run",
          file=sys.stderr, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server.server_close()
        core.close(seal=not core.sealed, reason="signer stopped")
    return 0


def cmd_seal(a) -> int:
    from .store import RecorderCore
    core = RecorderCore(a.store, kel.load_signers(a.keys), a.producer, timer=False, timestamper=_timestamper(a))
    if core.sealed:
        core.close()
        print(f"run {core.run_id} was already sealed")
        return 0
    core.close(seal=True, reason=a.reason)
    print(f"sealed run {core.run_id} at {core.size} entries")
    return 0


def cmd_export(a) -> int:
    from .bundle import export_bundle
    rep = export_bundle(a.store, a.out, kel.load_signers(a.keys), org=a.org, producer=a.producer,
                        include_salt=a.include_salt)
    return print_report(rep, a.json, a.out)


def cmd_verify(a) -> int:
    from .bundle import verify_bundle_dir
    now = kel.parse_ts(a.at) if a.at else None
    trust = _trust(a.trust)
    return print_report(verify_bundle_dir(a.bundle, trust, producer=a.producer, allow_unsealed=a.allow_unsealed,
                                           now=now, tsa_roots=a.tsa_ca), a.json, a.bundle)


def cmd_record(a) -> int:
    from .integrations.generic import run_command
    argv = list(a.command)
    if argv and argv[0] == "--":
        argv = argv[1:]
    rec = _recorder(a, "script", "intercepted")
    try:
        return run_command(rec, argv, policy=_policy(a), timeout=a.timeout)
    finally:
        rec.close(seal=a.seal)


def cmd_ingest(a) -> int:
    from .integrations.generic import ingest_lines
    rec = _recorder(a, "unknown")
    try:
        if a.file == "-":
            n, problems = ingest_lines(rec, sys.stdin.buffer)
        else:
            with open(a.file, "rb") as fh:
                n, problems = ingest_lines(rec, fh)
    finally:
        rec.close(seal=a.seal)
    print(f"recorded {n} event(s)")
    for p in problems[:50]:
        print(f"skipped {p}", file=sys.stderr)
    return 0 if not problems else 1


def cmd_ingest_server(a) -> int:
    from .integrations.generic import IngestServer
    from .signer import write_token
    rec = _recorder(a, "unknown")
    srv = IngestServer(rec, write_token(a.ingest_token_file), port=a.port).start()
    print(f"POST http://127.0.0.1:{srv.port}/events (Authorization: Bearer <token in {a.ingest_token_file}>); "
          f"Ctrl+C stops",
          file=sys.stderr, flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        srv.stop()
        rec.close(seal=True, reason="ingest server stopped")
    return 0


def cmd_browser_gateway(a) -> int:
    from .integrations.browser_gateway import BrowserGateway
    rec = _recorder(a, "ai_agent", "intercepted")
    gw = BrowserGateway(rec, policy=_policy(a), port=a.port).start()
    print(f"proxy http://127.0.0.1:{gw.port} (point any browser or agent at it); Ctrl+C stops", file=sys.stderr, flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        gw.stop()
        rec.close(seal=not a.connect, reason="browser gateway stopped")
    return 0


def cmd_mcp_proxy(a) -> int:
    from .integrations.mcp_proxy import McpProxy
    cmd = list(a.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    rec = _recorder(a, "ai_agent", "intercepted")
    return McpProxy(rec, cmd, policy=_policy(a), server_name=a.server_name, fail_closed=a.fail_closed).run(
        seal=not a.connect)


def cmd_claude_hook(a) -> int:
    from .integrations.claude import main_hook
    shell = {"rules_file": a.shell_rules, "trusted_file": a.shell_trusted} if a.shell_checkpoint else None
    return main_hook(lambda: _recorder(a, "ai_agent", "intercepted", checkpoint_seconds=None), _policy(a),
                     fail_closed=a.fail_closed, shell=shell)


def cmd_shell_check(a) -> int:
    """Exit 0 allow, 1 ask, 2 deny; prints the findings as JSON."""
    from .integrations.shell_checkpoint import inspect
    r = inspect(a.command, rules_file=a.rules, trusted_file=a.trusted)
    print(json.dumps(r, ensure_ascii=False, indent=1))
    return {"allow": 0, "ask": 1, "deny": 2}[r["verdict"]]


def cmd_shell_trust(a) -> int:
    from .integrations.shell_checkpoint import trust
    try:
        trust(a.command, a.trusted)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print("trusted: this exact command will no longer ask")
    return 0


def bench(n: int = 2000, fsync: str = "checkpoint", remote: bool = False) -> dict:
    """Per-receipt latency (seconds) of Recorder.record in this process."""
    from .api import Recorder
    d = tempfile.mkdtemp(prefix="fr-bench-")
    try:
        kel.keygen(os.path.join(d, "keys"), "bench")
        signers = kel.load_signers(os.path.join(d, "keys"))
        srv = None
        if remote:
            from .signer import SignerServer
            from .store import RecorderCore
            core = RecorderCore(os.path.join(d, "run"), signers, "bench", fsync=fsync)
            srv = SignerServer(core, "tcp:127.0.0.1:0", "t").start()
            rec = Recorder.connect(srv.address, token="t", actor="bench-bot", actor_type="bot")
        else:
            rec = Recorder.in_process(os.path.join(d, "run"), signers=signers, producer="bench", fsync=fsync,
                                      timestamper=None,
                                      actor="bench-bot", actor_type="bot")
        for i in range(50):
            rec.record(tool="warmup", args={"i": i})
        lat = []
        for i in range(n):
            t = time.perf_counter()
            rec.record(tool="search", args={"query": f"q{i}", "limit": 10}, result={"hits": [1, 2, 3]})
            lat.append(time.perf_counter() - t)
        rec.close(seal=not remote)
        if srv:
            srv.stop()
            core.close()
        lat.sort()
        q = statistics.quantiles(lat, n=100)
        return {"n": n, "fsync": fsync, "mode": "remote-tcp" if remote else "in-process", "p50_ms": round(q[49] * 1e3, 3),
                "p95_ms": round(q[94] * 1e3, 3), "p99_ms": round(q[98] * 1e3, 3), "max_ms": round(lat[-1] * 1e3, 3)}
    finally:
        shutil.rmtree(d, ignore_errors=True)


def cmd_bench(a) -> int:
    print(json.dumps(bench(a.n, a.fsync, a.remote), indent=2))
    return 0


# ------------------------------------------------------------------ parser
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="tallyward-recorder", description="Flight recorder for any non-human actor "
                                 "(AI agents, bots, service accounts, scripts, CI jobs): signed, tamper-evident "
                                 "receipts, offline bundles and verification.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("keygen", help="create an Ed25519 + ML-DSA-65 key pair (KEL key folder)")
    p.add_argument("--keys", required=True)
    p.add_argument("--producer", required=True)
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("serve", help="run the signer: holds the keys and the store; agents connect to it")
    p.add_argument("--store", required=True)
    p.add_argument("--keys", required=True)
    p.add_argument("--producer", required=True)
    p.add_argument("--stdio", action="store_true", help="serve one client on stdin/stdout")
    p.add_argument("--listen", help="unix:/path/to.sock or tcp:127.0.0.1:PORT")
    p.add_argument("--token-file", help="where to write the client token (0600)")
    p.add_argument("--allow-client-seal", action="store_true", help="let a client end the run")
    p.add_argument("--checkpoint-every", type=int, default=256)
    p.add_argument("--checkpoint-seconds", type=float, default=5.0)
    p.add_argument("--fsync", choices=("checkpoint", "always", "never"), default="checkpoint")
    _add_anchor(p)
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("seal", help="end a run: run-end receipt and final checkpoint")
    p.add_argument("--store", required=True)
    p.add_argument("--keys", required=True)
    p.add_argument("--producer", required=True)
    p.add_argument("--reason", default="run finished")
    _add_anchor(p)
    p.set_defaults(func=cmd_seal)

    p = sub.add_parser("export", help="write an offline flight bundle from a run store")
    p.add_argument("--store", required=True)
    p.add_argument("--keys", required=True)
    p.add_argument("--producer")
    p.add_argument("--org", default="unknown")
    p.add_argument("--out", required=True)
    p.add_argument("--include-salt", action="store_true", help="ship the digest salt (lets the reader test guesses)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("verify", help="verify a flight bundle offline")
    p.add_argument("bundle")
    p.add_argument("--trust", required=True)
    p.add_argument("--producer")
    p.add_argument("--allow-unsealed", action="store_true")
    p.add_argument("--at", help="verify as of this UTC time (YYYY-MM-DDTHH:MM:SSZ)")
    p.add_argument("--tsa-ca", action="append", help="extra PEM root(s) to trust for time-stamp tokens")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("record", help="run a command and record it: tallyward-recorder record ... -- cmd args")
    _add_sink(p)
    p.add_argument("--policy")
    p.add_argument("--timeout", type=float)
    p.add_argument("--seal", action="store_true", help="end the run after this command (in-process mode)")
    p.add_argument("command", nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_record)

    p = sub.add_parser("ingest", help="record JSON-lines events from any system (file or - for stdin)")
    _add_sink(p)
    p.add_argument("file")
    p.add_argument("--seal", action="store_true")
    p.set_defaults(func=cmd_ingest)

    p = sub.add_parser("ingest-server", help="loopback HTTP receiver for events (POST /events)")
    _add_sink(p)
    p.add_argument("--port", type=int, default=7342)
    p.add_argument("--ingest-token-file", required=True, help="where to write the bearer token (0600)")
    p.set_defaults(func=cmd_ingest_server)

    p = sub.add_parser("browser-gateway", help="local proxy for any browser or agent: a signed receipt per request, policy blocks")
    _add_sink(p)
    p.add_argument("--policy")
    p.add_argument("--port", type=int, default=8899)
    p.set_defaults(func=cmd_browser_gateway)

    p = sub.add_parser("mcp-proxy", help="MCP stdio proxy that records every tools/call: ... -- server cmd")
    _add_sink(p)
    p.add_argument("--policy")
    p.add_argument("--server-name")
    p.add_argument("--fail-closed", action="store_true")
    p.add_argument("command", nargs=argparse.REMAINDER)
    p.set_defaults(func=cmd_mcp_proxy)

    p = sub.add_parser("claude-hook", help="Claude Code PreToolUse/PostToolUse/PostToolUseFailure command hook")
    _add_sink(p)
    p.add_argument("--policy")
    p.add_argument("--fail-closed", action="store_true")
    p.add_argument("--shell-checkpoint", action="store_true", help="also inspect shell commands: deny, ask or allow")
    p.add_argument("--shell-rules", help="extra rules JSON {rules: [{id, verdict, pattern, reason}]}")
    p.add_argument("--shell-trusted", help="trusted-commands JSON written by shell-trust")
    p.set_defaults(func=cmd_claude_hook)

    p = sub.add_parser("shell-check", help="inspect one shell command: exit 0 allow, 1 ask, 2 deny")
    p.add_argument("command")
    p.add_argument("--rules")
    p.add_argument("--trusted")
    p.set_defaults(func=cmd_shell_check)

    p = sub.add_parser("shell-trust", help="approve an 'ask' command so it no longer asks (never a deny)")
    p.add_argument("command")
    p.add_argument("--trusted", required=True)
    p.set_defaults(func=cmd_shell_trust)

    p = sub.add_parser("bench", help="measure per-receipt latency")
    p.add_argument("--n", type=int, default=2000)
    p.add_argument("--fsync", choices=("checkpoint", "always", "never"), default="checkpoint")
    p.add_argument("--remote", action="store_true", help="through a local TCP signer instead of in-process")
    p.set_defaults(func=cmd_bench)
    return ap


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return a.func(a)
    except (OSError, ValueError) as exc:  # RecorderError and KELError are ValueErrors
        print(f"error: {exc}", file=sys.stderr)
        return 2


def record_main(argv: list[str] | None = None) -> int:
    """`tallyward-record [--store S --keys K | --connect A --token-file F] -- <command>`"""
    return main(["record"] + list(sys.argv[1:] if argv is None else argv))
