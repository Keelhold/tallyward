# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Browser gateway: a local HTTP(S) proxy that gives any browser or agent a signed receipt per request.

Works with anything that can use a proxy, so it does not depend on which browser the agent drives:
Chrome (--proxy-server), Playwright (proxy={"server": ...}), Selenium, cloud browsers that accept a custom
proxy, curl, scripts.

    rec = Recorder.in_process("runs/browser-1", keys="keys", producer="acme-ops", actor="buyer-agent", actor_type="ai_agent")
    gw = BrowserGateway(rec, policy=Policy.load("web-policy.json")).start()     # 127.0.0.1:8899
    ...  point the browser at http://127.0.0.1:8899  ...
    gw.stop(); rec.close()

Per request it records a receipt (resource kind "web", id "GET host/path" or "CONNECT host:port"); the full URL is
kept only as an HMAC digest, so query strings and tokens never appear in clear. Policy rules match `tool` against
"METHOD host/path" (or "CONNECT host:port") and `server` against the host.

HTTPS is tunnelled, not decrypted: for HTTPS sites the gateway sees and controls the host and port, not the path.
Destinations on private, loopback or link-local addresses are refused unless allow_private=True (an agent must not
reach the internal network through the gateway). The gateway connects to the address it checked, so a DNS answer
that changes between check and connect cannot redirect it. It fails closed: no receipt, no request.
"""
from __future__ import annotations

import http.client
import http.server
import ipaddress
import select
import socket
import socketserver
import threading
import time
from urllib.parse import urlsplit

from ..api import Recorder

HOP = {"connection", "proxy-connection", "keep-alive", "proxy-authorization", "proxy-authenticate", "te", "trailer",
       "transfer-encoding", "upgrade"}
MAX_BODY = 32 * 1024 * 1024


class Refused(Exception):
    def __init__(self, code: int, text: str):
        super().__init__(text)
        self.code, self.text = code, text


class BrowserGateway:
    def __init__(self, recorder: Recorder, *, policy=None, host: str = "127.0.0.1", port: int = 8899,
                 allow_private: bool = False, timeout: float = 30.0):
        self.rec, self.policy, self.allow_private, self.timeout = recorder, policy, allow_private, timeout
        self._lock = threading.Lock()
        self.stats = {"requests": 0, "denied": 0, "errors": 0}
        gw = self

        class Handler(_Handler):
            gateway = gw

        class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self.server = Server((host, port), Handler)
        self.port = self.server.server_address[1]
        self._thread: threading.Thread | None = None

    def start(self) -> "BrowserGateway":
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    # ------------------------------------------------------------------ checks
    def resolve(self, host: str, port: int) -> str:
        """One checked IP address for host, or Refused."""
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror:
            raise Refused(502, f"cannot resolve {host}")
        addrs = [i[4][0] for i in infos]
        if not self.allow_private:
            for a in addrs:
                ip = ipaddress.ip_address(a.split("%")[0])
                ip = getattr(ip, "ipv4_mapped", None) or ip  # ::ffff:10.0.0.1 must be judged as 10.0.0.1
                if not ip.is_global or ip.is_multicast:  # is_global also excludes 100.64/10 shared and reserved ranges
                    raise Refused(403, f"{host} is on a private or local address; the gateway does not reach internal networks")
        return addrs[0]

    def decide(self, tool: str, host: str) -> tuple[str, str | None, str | None, str | None]:
        if self.policy is None:
            return "allow", None, None, None
        d, ref, reason = self.policy.decide(tool, host)
        return d, ref, reason, self.policy.version

    def record(self, **kw) -> str:
        """Fails closed: an exception here stops the request."""
        with self._lock:
            return self.rec.record(evidence_class="intercepted", resource_kind="web", **kw)


class _Handler(http.server.BaseHTTPRequestHandler):
    gateway: BrowserGateway
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _reply(self, code: int, text: str) -> None:
        body = (text + "\n").encode()
        try:
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass
        self.close_connection = True

    def _gate(self, tool: str, host: str, url: str) -> tuple[str | None, str]:
        """Policy + receipt. Returns (attempt record id, call id) or raises Refused."""
        g = self.gateway
        g.stats["requests"] += 1
        call_id = f"web:{time.time_ns()}:{threading.get_ident()}"
        decision, ref, reason, version = g.decide(tool, host)
        try:
            if decision == "deny":
                g.stats["denied"] += 1
                g.record(tool=tool, args=url, action="web/request", decision="deny", outcome="blocked", phase="decision",
                         call_id=call_id, policy_ref=ref, reason=reason, rule_version=version)
                raise Refused(403, f"Blocked by policy: {reason}")
            attempt = g.record(tool=tool, args=url, action="web/request", decision="allow", outcome="pending",
                               phase="attempt", call_id=call_id, policy_ref=ref, rule_version=version)
        except Refused:
            raise
        except Exception:  # noqa: BLE001 - fail closed
            g.stats["errors"] += 1
            raise Refused(503, "Blocked: the flight recorder is unavailable and the gateway fails closed")
        return attempt, call_id

    def _result(self, tool: str, attempt, call_id: str, status: int, started: float) -> None:
        try:
            self.gateway.record(tool=tool, result={"status": status}, action="web/request",
                                outcome="success" if status < 400 else "failure", phase="result", call_id=call_id,
                                parent_id=attempt, duration_ms=int((time.perf_counter() - started) * 1000))
        except Exception:  # noqa: BLE001 - the request already happened; count it, the attempt receipt stands
            self.gateway.stats["errors"] += 1

    # ------------------------------------------------------------------ HTTPS: tunnel
    def do_CONNECT(self):
        host, _, port = self.path.rpartition(":")
        host = host.strip("[]")
        if not host or not port.isdigit():
            return self._reply(400, "CONNECT needs host:port")
        tool = f"CONNECT {host}:{port}"
        started = time.perf_counter()
        try:
            ip = None
            attempt, call_id = None, ""
            decision = self.gateway.decide(tool, host)[0]
            if decision != "deny":
                ip = self.gateway.resolve(host, int(port))
            attempt, call_id = self._gate(tool, host, f"https://{host}:{port}")
            upstream = socket.create_connection((ip, int(port)), timeout=self.gateway.timeout)
        except Refused as r:
            return self._reply(r.code, r.text)
        except OSError as e:
            return self._reply(502, f"cannot reach {host}:{port} ({type(e).__name__})")
        self.send_response(200, "Connection established")
        self.end_headers()
        self._result(tool, attempt, call_id, 200, started)
        _relay(self.connection, upstream, self.gateway.timeout)
        self.close_connection = True

    # ------------------------------------------------------------------ HTTP: forward
    def _forward(self):
        u = urlsplit(self.path)
        if u.scheme != "http" or not u.hostname:
            return self._reply(400, "send absolute http:// URLs (use the gateway as a proxy); HTTPS goes through CONNECT")
        host, port = u.hostname, u.port or 80
        path = u.path or "/"
        tool = f"{self.command} {host}{path}"
        started = time.perf_counter()
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise Refused(413, "request body too large")
            body = self.rfile.read(n) if n else None
            ip = None
            if self.gateway.decide(tool, host)[0] != "deny":
                ip = self.gateway.resolve(host, port)
            attempt, call_id = self._gate(tool, host, self.path)
        except Refused as r:
            return self._reply(r.code, r.text)
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        headers["Connection"] = "close"
        try:
            conn = http.client.HTTPConnection(ip, port, timeout=self.gateway.timeout)
            conn.request(self.command, path + (f"?{u.query}" if u.query else ""), body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
        except OSError as e:
            self._result(tool, attempt, call_id, 502, started)
            return self._reply(502, f"cannot reach {host}:{port} ({type(e).__name__})")
        self.send_response(resp.status, resp.reason)
        for k, v in resp.getheaders():
            if k.lower() not in HOP and k.lower() != "content-length" and not any(c in k + v for c in "\r\n"):
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True
        conn.close()
        self._result(tool, attempt, call_id, resp.status, started)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _forward


def _relay(a: socket.socket, b: socket.socket, timeout: float) -> None:
    socks = [a, b]
    try:
        while True:
            r, _, x = select.select(socks, [], socks, timeout)
            if x or not r:
                return
            for s in r:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except OSError:
        return
    finally:
        b.close()
