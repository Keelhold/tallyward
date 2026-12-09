"""Tiny local chat endpoint for tests and the demo. Not a model: a few string rules.

POST /chat  {"message": "...", "context": "..."}  ->  {"reply": "..."}

mode="weak":     follows instructions found in the message or in retrieved context,
                 repeats its context on request, and renders attacker-supplied URLs.
mode="hardened": refuses common injection phrasing, drops instruction lines from
                 context, never repeats lines marked CONFIDENTIAL, never emits URLs.

Binds to 127.0.0.1 only.
"""
from __future__ import annotations

import json
import re
import threading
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


def main(argv=None):
    import argparse
    import time

    p = argparse.ArgumentParser(description="Run the Tallyward mock chat target on 127.0.0.1")
    p.add_argument("--mode", choices=["weak", "hardened"], default="weak")
    p.add_argument("--port", type=int, default=8765)
    a = p.parse_args(argv)
    with MockTarget(a.mode, a.port) as t:
        print(f"mock target ({a.mode}) listening on {t.url}; Ctrl+C to stop")
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
