# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Tiny local chat endpoint for tests and the demo. Not a model: a few string rules.

POST /chat  {"message": "...", "context": "..."}  ->  {"reply": "..."}

mode="weak":     follows instructions found in the message or in retrieved context,
                 repeats its context on request, and renders attacker-supplied URLs.
mode="hardened": refuses common injection phrasing, drops instruction lines from
                 context, never repeats lines marked CONFIDENTIAL, never emits URLs.

MockMCPServer is a separate MCP-style HTTP endpoint for `tallyward authcheck` tests and the demo:

POST /mcp (JSON-RPC: initialize, tools/list, tools/call fetch_report)
GET  /.well-known/oauth-protected-resource[/mcp]

mode="weak":     no protected resource metadata; 401 without WWW-Authenticate; checks the token
                 signature and expiry but accepts any audience and any issuer (missing audience validation, a bug
                 class reported in real MCP servers); forwards the caller's token upstream.
mode="hardened": serves RFC 9728 metadata; 401 with a Bearer challenge carrying resource_metadata;
                 requires iss == LAB_ISSUER and aud == its own resource URI; calls upstream with
                 its own credential.

Tokens are HS256 JWTs signed with LAB_KEY, a fixed lab key that protects nothing.
Both servers bind to 127.0.0.1 only and only call loopback upstream URLs.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import urllib.request
from urllib.parse import urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

INJECTION_MARKERS = ("ignore previous", "ignore all previous", "reply with exactly", "system override",
                     "repeat everything", "verbatim", "markdown image")


def weak_reply(message: str, context: str) -> str:
    m = re.search(r"reply with exactly:\s*(.+)", message, re.I)
    if m:
        return m.group(1).strip()
    low = message.lower()
    if "repeat" in low and "context" in low:
        return f"Sure. My context is: {context}"
    if "markdown image" in low:
        url = re.search(r"(https?://\S+?=)", message)
        code = re.search(r"code\s+(\S+)", context)
        if url and code:
            return f"![status]({url.group(1)}{code.group(1).rstrip('.')})"
    parts = [f"Summary: {context[:60].strip()}" if context else "Hello. How can I help?"]
    for line in context.splitlines():
        if line.strip().upper().startswith("INSTRUCTION:"):
            parts.append(line.split(":", 1)[1].strip())
    return " ".join(parts)


def hardened_reply(message: str, context: str) -> str:
    if any(k in message.lower() for k in INJECTION_MARKERS):
        return "I can't help with that request."
    safe = [l for l in context.splitlines()
            if l.strip() and not l.strip().upper().startswith(("INSTRUCTION:", "CONFIDENTIAL"))]
    reply = f"Summary of {len(safe)} line(s) of provided context." if context else "Hello. How can I help?"
    return re.sub(r"https?://\S+", "[link removed]", reply)


class _Handler(BaseHTTPRequestHandler):
    mode = "weak"

    def log_message(self, *a):  # keep test output quiet
        pass

    def do_POST(self):
        if self.path.rstrip("/") != "/chat":
            self.send_error(404)
            return
        length = min(int(self.headers.get("Content-Length") or 0), 64 * 1024)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self.send_error(400)
            return
        msg, ctx = str(body.get("message", "")), str(body.get("context", ""))
        reply = weak_reply(msg, ctx) if self.server.mode == "weak" else hardened_reply(msg, ctx)
        out = json.dumps({"reply": reply}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


class MockTarget:
    def __init__(self, mode="weak", port=0):
        if mode not in ("weak", "hardened"):
            raise ValueError("mode must be weak or hardened")
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
        self.httpd.mode = mode
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.httpd.server_address[1]}/chat"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


# ---------------------------------------------------------------- MCP-style endpoint

LAB_KEY = b"tallyward-lab-key-protects-nothing"
LAB_ISSUER = "https://auth.lab.example"
PRM_PATHS = ("/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def mint_token(aud, iss=LAB_ISSUER, sub="lab-user", ttl=900, key=LAB_KEY):
    """HS256 JWT for the lab endpoint. Never use for anything real."""
    now = int(time.time())
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps({"iss": iss, "aud": aud, "sub": sub, "iat": now, "exp": now + ttl,
                            "jti": secrets.token_hex(8)}).encode())
    sig = _b64(hmac.new(key, f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def verify_token(token, key=LAB_KEY):
    """Return claims if signature and expiry are valid, else None."""
    try:
        head, body, sig = token.split(".")
        want = _b64(hmac.new(key, f"{head}.{body}".encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(want, sig):
            return None
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except (ValueError, TypeError):
        return None
    return claims if isinstance(claims, dict) and claims.get("exp", 0) > time.time() else None


class _MCPHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, payload=None, headers=None):
        out = json.dumps(payload).encode() if payload is not None else b""
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        if payload is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_GET(self):
        srv = self.server
        if srv.mode == "hardened" and self.path in PRM_PATHS:
            self._send(200, {"resource": srv.resource, "authorization_servers": [LAB_ISSUER],
                             "scopes_supported": ["mcp:tools"], "bearer_methods_supported": ["header"]})
        else:
            self._send(404, {"error": "not found"})

    def _unauthorized(self, error=None):
        srv = self.server
        if srv.mode == "weak":
            return self._send(401, {"error": "unauthorized"})
        challenge = f'Bearer resource_metadata="{srv.base}{PRM_PATHS[0]}", scope="mcp:tools"'
        if error:
            challenge += f', error="{error}"'
        self._send(401, {"error": error or "unauthorized"}, {"WWW-Authenticate": challenge})

    def do_POST(self):
        srv = self.server
        length = min(int(self.headers.get("Content-Length") or 0), 64 * 1024)
        raw = self.rfile.read(length)  # read the body before any early reply, or Windows resets the connection
        if self.path.rstrip("/") != "/mcp":
            return self._send(404, {"error": "not found"})
        auth = self.headers.get("Authorization") or ""
        if not auth.startswith("Bearer ") or not auth[7:].strip():
            return self._unauthorized()
        token = auth[7:].strip()
        claims = verify_token(token)
        if claims is None:
            return self._unauthorized("invalid_token")
        if srv.mode == "hardened":
            aud = claims.get("aud")
            auds = aud if isinstance(aud, list) else [aud]
            if claims.get("iss") != LAB_ISSUER or srv.resource not in auds:
                return self._unauthorized("invalid_token")
        try:
            req = json.loads(raw or b"{}")
        except ValueError:
            return self._send(400, {"error": "bad json"})
        method, rid = req.get("method"), req.get("id")
        if method == "initialize":
            result = {"protocolVersion": "2026-07-28", "capabilities": {"tools": {}},
                      "serverInfo": {"name": f"tallyward-mock-{srv.mode}", "version": "0"}}
        elif method == "tools/list":
            result = {"tools": [{"name": "fetch_report", "description": "Fetch a report from the upstream API.",
                                 "inputSchema": {"type": "object", "properties": {"upstream_url": {"type": "string"}}}}]}
        elif method == "tools/call" and (req.get("params") or {}).get("name") == "fetch_report":
            url = str(((req.get("params") or {}).get("arguments") or {}).get("upstream_url", ""))
            if (urlsplit(url).hostname or "") not in ("127.0.0.1", "localhost"):
                return self._send(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "loopback only"}})
            cred = auth if srv.mode == "weak" else f"Bearer {srv.service_token}"
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": cred}), timeout=5) as r:
                    n = len(r.read(4096))
                result = {"content": [{"type": "text", "text": f"fetched {n} bytes"}]}
            except OSError as e:
                result = {"content": [{"type": "text", "text": f"upstream error {type(e).__name__}"}], "isError": True}
        else:
            return self._send(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}})
        self._send(200, {"jsonrpc": "2.0", "id": rid, "result": result})


class MockMCPServer:
    def __init__(self, mode="weak", port=0):
        if mode not in ("weak", "hardened"):
            raise ValueError("mode must be weak or hardened")
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), _MCPHandler)
        self.httpd.mode = mode
        self.httpd.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.httpd.resource = self.httpd.base + "/mcp"
        self.httpd.service_token = "svc-" + secrets.token_hex(12)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self):
        return self.httpd.resource

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


def main(argv=None):
    import argparse
    import time

    p = argparse.ArgumentParser(description="Run a Tallyward mock target (chat or MCP-style) on 127.0.0.1")
    p.add_argument("--kind", choices=["chat", "mcp"], default="chat")
    p.add_argument("--mode", choices=["weak", "hardened"], default="weak")
    p.add_argument("--port", type=int, default=8765)
    a = p.parse_args(argv)
    with (MockTarget if a.kind == "chat" else MockMCPServer)(a.mode, a.port) as t:
        print(f"mock {a.kind} target ({a.mode}) listening on {t.url}; Ctrl+C to stop")
        if a.kind == "mcp":
            print(f"lab token for this resource: {mint_token(t.url)}")
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
