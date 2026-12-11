# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Separate signer process: the agent sends receipts, the signer holds the keys and the store.

A compromised agent process can then still lie in new receipts, but it cannot read the private
keys, forge receipts outside the log, renumber, rewrite or delete what was already recorded.
For real separation run the signer under a different OS account (or with keys in a KMS/HSM via
the KEL Signer protocol): a process running as the same user can read key files from disk.

Protocol: one JSON object per line, request then response, over stdio or a local socket.

    {"op": "hello", "token": "..."}           -> {"ok": true, "run_id", "salt", "ed25519_kid", ...}
    {"op": "append", "record": {...}}         -> {"ok": true, "seq", "record_id", "leaf_hash"}
    {"op": "checkpoint"}                      -> {"ok": true, "tree_size"}
    {"op": "seal", "reason": "..."}           -> {"ok": true, "tree_size"}   (ends the run)
    {"op": "bye"}                             -> {"ok": true}                (ends this connection)
    errors                                    -> {"ok": false, "error": "..."}

Addresses: `unix:/path/to/socket` (POSIX; the socket is created 0600) or `tcp:127.0.0.1:PORT`
(loopback only). Both require the token from the server's token file (0600) in `hello`.
Records from a client are always validated against the KEL 0.2 schema before signing.
"""
from __future__ import annotations

import hmac
import json
import os
import secrets
import socket
import socketserver
import subprocess
import sys
import threading
from typing import Any

from . import common as c

MAX_REQUEST = c.MAX_LINE_BYTES


def _reply(wfile, doc: dict) -> None:
    wfile.write(json.dumps(doc, separators=(",", ":")).encode("utf-8") + b"\n")
    wfile.flush()


def serve_stream(core, rfile, wfile, *, token: str | None = None, allow_seal: bool = True) -> str:
    """Serve one connection until EOF or `bye`. Returns why it stopped."""
    authed = token is None
    while True:
        line = rfile.readline(MAX_REQUEST + 1)
        if not line:
            return "eof"
        if len(line) > MAX_REQUEST:
            _reply(wfile, {"ok": False, "error": "request larger than 1 MiB"})
            return "too-large"
        if not line.strip():
            continue
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                raise ValueError("request must be an object")
        except ValueError as exc:
            _reply(wfile, {"ok": False, "error": f"bad request: {str(exc)[:100]}"})
            continue
        op = req.get("op")
        try:
            if op == "hello":
                if token is not None and not hmac.compare_digest(str(req.get("token", "")), token):
                    _reply(wfile, {"ok": False, "error": "bad token"})
                    return "unauthorised"
                authed = True
                _reply(wfile, dict(core.info(), ok=True, salt=core.salt.hex()))
            elif not authed:
                _reply(wfile, {"ok": False, "error": "say hello with the token first"})
                return "unauthorised"
            elif op == "append":
                _reply(wfile, dict(core.append(req.get("record")), ok=True))
            elif op == "checkpoint":
                core.checkpoint()
                _reply(wfile, {"ok": True, "tree_size": core.size})
            elif op == "seal":
                if not allow_seal:
                    raise c.RecorderError("this signer does not let clients end the run")
                if not core.sealed:
                    core.seal(str(req.get("reason") or "run finished")[:200])
                _reply(wfile, {"ok": True, "tree_size": core.size})
            elif op == "bye":
                _reply(wfile, {"ok": True})
                return "bye"
            else:
                _reply(wfile, {"ok": False, "error": f"unknown op {str(op)[:40]!r}"})
        except (c.RecorderError, ValueError, TypeError) as exc:
            _reply(wfile, {"ok": False, "error": str(exc)[:300]})


def write_token(path: str) -> str:
    tok = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(tok)
    return tok


def parse_address(address: str) -> tuple[str, Any]:
    if address.startswith("unix:"):
        return "unix", address[5:]
    if address.startswith("tcp:"):
        host, _, port = address[4:].rpartition(":")
        if host not in ("127.0.0.1", "localhost", "::1", "[::1]"):
            raise c.RecorderError("the signer listens on loopback only (tcp:127.0.0.1:PORT)")
        return "tcp", (host.strip("[]"), int(port))
    raise c.RecorderError("address must be unix:/path or tcp:127.0.0.1:PORT")


class SignerServer:
    """Threaded local socket server around one RecorderCore."""

    def __init__(self, core, address: str, token: str, *, allow_seal: bool = False):
        kind, where = parse_address(address)
        core.validate = True
        handler_core, handler_token = core, token

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):  # noqa: D401
                try:
                    serve_stream(handler_core, self.rfile, self.wfile, token=handler_token, allow_seal=allow_seal)
                except (OSError, ValueError):  # pragma: no cover - client went away
                    pass

        if kind == "unix":
            if not hasattr(socket, "AF_UNIX"):  # pragma: no cover
                raise c.RecorderError("unix sockets are not available here; use tcp:127.0.0.1:PORT")
            if os.path.exists(where):
                os.unlink(where)
            old = os.umask(0o177)
            try:
                self.server = socketserver.ThreadingUnixStreamServer(where, Handler)
            finally:
                os.umask(old)
            self.address = f"unix:{where}"
        else:
            class TCP(socketserver.ThreadingTCPServer):
                allow_reuse_address = True
                daemon_threads = True
            self.server = TCP(where, Handler)
            host, port = self.server.server_address[:2]
            self.address = f"tcp:{host}:{port}"
        self.server.daemon_threads = True
        self._thread: threading.Thread | None = None

    def start(self) -> "SignerServer":
        self._thread = threading.Thread(target=self.server.serve_forever, name="flight-recorder-signer", daemon=True)
        self._thread.start()
        return self

    def serve_forever(self) -> None:
        self.server.serve_forever()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        if self._thread:
            self._thread.join(timeout=5)


class RemoteSink:
    """Client side of the protocol (used by Recorder.connect / Recorder.spawn)."""

    def __init__(self, rfile, wfile, *, token: str | None = None, closer=None):
        self._r, self._w, self._token, self._closer = rfile, wfile, token, closer
        self._lock = threading.Lock()
        self._info: dict | None = None

    @classmethod
    def connect(cls, address: str, *, token: str | None = None, token_file: str | None = None,
                timeout: float = 30.0) -> "RemoteSink":
        if token is None and token_file:
            with open(token_file, encoding="ascii") as fh:
                token = fh.read().strip()
        kind, where = parse_address(address)
        if kind == "unix":
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)  # type: ignore[attr-defined]
        else:
            s = socket.socket(socket.AF_INET6 if ":" in where[0] else socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(timeout)
        s.connect(where)
        f = s.makefile("rwb")

        def closer():
            f.close()
            s.close()
        return cls(f, f, token=token, closer=closer)

    @classmethod
    def spawn(cls, serve_args: list[str], *, python: str | None = None) -> "RemoteSink":
        proc = subprocess.Popen([python or sys.executable, "-m", "tallyward.recorder", "serve", "--stdio",
                                 *serve_args], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

        def closer():
            proc.stdin.close()
            proc.wait(timeout=30)
            proc.stdout.close()
        sink = cls(proc.stdout, proc.stdin, closer=closer)
        sink.proc = proc
        return sink

    def _call(self, req: dict) -> dict:
        with self._lock:
            self._w.write(json.dumps(req, separators=(",", ":")).encode("utf-8") + b"\n")
            self._w.flush()
            line = self._r.readline(MAX_REQUEST + 1)
        if not line:
            raise c.RecorderError("signer closed the connection")
        resp = json.loads(line)
        if not resp.get("ok"):
            raise c.RecorderError(f"signer: {resp.get('error')}")
        return resp

    def hello(self) -> dict:
        if self._info is None:
            req = {"op": "hello"}
            if self._token is not None:
                req["token"] = self._token
            self._info = self._call(req)
        return self._info

    def append(self, record: dict) -> dict:
        return self._call({"op": "append", "record": record})

    def checkpoint(self) -> None:
        self._call({"op": "checkpoint"})

    def close(self, seal: bool = True, reason: str = "run finished") -> None:
        try:
            if seal:
                self._call({"op": "seal", "reason": reason})
            self._call({"op": "bye"})
        finally:
            if self._closer:
                self._closer()
