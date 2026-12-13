# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Browser gateway: any browser or agent that can use a proxy gets a signed receipt per request, and policy blocks."""
import http.server
import json
import os
import socket
import threading
import unittest
import urllib.error
import urllib.request

from tallyward.kel import core as kel
from tallyward.recorder import Recorder
from tallyward.recorder.bundle import verify_store_dir
from tallyward.recorder.integrations.browser_gateway import BrowserGateway
from tallyward.recorder.policy import Policy

from recorder_fakes import TempDir, keys, trust

P = "acme-ops"
POLICY = Policy({"format": "tallyward-recorder-policy", "version": 1, "default": "allow",
                 "rules": [{"id": "no-bank", "server": "*.bank.test", "decision": "deny", "reason": "no agent banking"},
                           {"id": "no-post-admin", "tool": "POST */admin*", "decision": "deny", "reason": "admin writes need a human"}]})


class _Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"hello " + self.path.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, *a):
        pass


def _serve(handler):
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


class _Echo(threading.Thread):
    """A raw TCP server standing in for an HTTPS site (the gateway only tunnels the bytes)."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.port = self.sock.getsockname()[1]

    def run(self):
        while True:
            c, _ = self.sock.accept()
            c.sendall(c.recv(100).upper())
            c.close()


def _records(path):
    _, items = verify_store_dir(path, trust(P))
    return [it["record"] for it in items if it["record"].get("resource", {}).get("kind") == "web"]


class Gateway(unittest.TestCase):
    def setUp(self):
        self.tmp = TempDir()
        self.path = os.path.join(self.tmp.__enter__(), "run")
        self.rec = Recorder.in_process(self.path, signers=kel.load_signers(keys(P)), producer=P, checkpoint_seconds=None,
                                       timestamper=None, actor="studio-browser", actor_type="ai_agent")
        self.site = _serve(_Site)
        self.gw = BrowserGateway(self.rec, policy=POLICY, host="127.0.0.1", port=0, allow_private=True).start()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{self.gw.port}"}))

    def tearDown(self):
        self.gw.stop()
        self.site.shutdown()
        self.tmp.__exit__()

    def url(self, path, host="127.0.0.1"):
        return f"http://{host}:{self.site.server_address[1]}{path}"

    def test_http_request_passes_and_is_signed(self):
        self.assertEqual(self.opener.open(self.url("/page")).read(), b"hello /page")
        self.rec.close()
        rep, _ = verify_store_dir(self.path, trust(P))
        self.assertTrue(rep["ok"], rep["problems"])
        r = [x for x in _records(self.path) if x["decision"] == "allow"]
        self.assertTrue(any(x["resource"]["id"].startswith("GET 127.0.0.1") for x in r), r)

    def test_policy_blocks_by_path_and_records_deny(self):
        req = urllib.request.Request(self.url("/admin/users"), data=b"x", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as e:
            self.opener.open(req)
        self.assertEqual(e.exception.code, 403)
        self.rec.close()
        denies = [x for x in _records(self.path) if x["decision"] == "deny"]
        self.assertEqual(len(denies), 1)
        self.assertIn("no-post-admin", denies[0]["policy_ref"])

    def test_https_tunnel_is_recorded_and_blocked_by_host(self):
        echo = _Echo()
        echo.start()
        s = socket.create_connection(("127.0.0.1", self.gw.port))
        s.sendall(f"CONNECT 127.0.0.1:{echo.port} HTTP/1.1\r\nHost: 127.0.0.1:{echo.port}\r\n\r\n".encode())
        self.assertIn(b"200", s.recv(200))
        s.sendall(b"ping")
        self.assertEqual(s.recv(10), b"PING")
        s.close()
        s = socket.create_connection(("127.0.0.1", self.gw.port))
        s.sendall(b"CONNECT www.bank.test:443 HTTP/1.1\r\nHost: www.bank.test:443\r\n\r\n")
        self.assertIn(b"403", s.recv(200))
        s.close()
        self.rec.close()
        ids = [(x["resource"]["id"], x["decision"]) for x in _records(self.path)]
        self.assertIn((f"CONNECT 127.0.0.1:{echo.port}", "allow"), ids)
        self.assertIn(("CONNECT www.bank.test:443", "deny"), ids)

    def test_private_addresses_blocked_by_default(self):
        gw = BrowserGateway(self.rec, host="127.0.0.1", port=0).start()
        try:
            op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{gw.port}"}))
            with self.assertRaises(urllib.error.HTTPError) as e:
                op.open(self.url("/x"))
            self.assertEqual(e.exception.code, 403)
        finally:
            gw.stop()

    def test_mapped_and_shared_addresses_refused(self):
        from unittest import mock
        from tallyward.recorder.integrations.browser_gateway import Refused
        gw = BrowserGateway(self.rec, host="127.0.0.1", port=0)
        try:
            for addr in ("::ffff:10.0.0.1", "100.64.0.1", "::ffff:127.0.0.1"):
                fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
                with mock.patch("socket.getaddrinfo", return_value=[(fam, socket.SOCK_STREAM, 6, "", (addr, 80))]):
                    with self.assertRaises(Refused, msg=addr):
                        gw.resolve("evil.test", 80)
        finally:
            gw.server.server_close()

    def test_recorder_failure_fails_closed(self):
        self.rec.close()   # a closed recorder cannot write receipts
        with self.assertRaises(urllib.error.HTTPError) as e:
            self.opener.open(self.url("/page"))
        self.assertEqual(e.exception.code, 503)


if __name__ == "__main__":
    unittest.main()
