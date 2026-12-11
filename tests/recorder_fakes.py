# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Offline fakes for the flight recorder tests: keys, a fake RFC 3161 TSA, a fake MCP server, fake spans."""
import os
import shutil
import sys
import tempfile

from tallyward.kel import core as kel
from tallyward.recorder import tsa

_KEYS = {}


def keys(producer="acme-ops"):
    """A cached key folder per producer (key generation is the slow part of these tests)."""
    if producer not in _KEYS:
        d = tempfile.mkdtemp(prefix="fr-keys-")
        kel.keygen(os.path.join(d, "k"), producer)
        _KEYS[producer] = os.path.join(d, "k")
    return _KEYS[producer]


def trust(*producers):
    t = kel.TrustStore()
    for p in producers:
        t.add_keys_doc(kel.public_keys_doc(kel.load_signers(keys(p)), p))
    return t


class TempDir:
    def __enter__(self):
        self.path = tempfile.mkdtemp(prefix="fr-test-")
        return self.path

    def __exit__(self, *a):
        shutil.rmtree(self.path, ignore_errors=True)


def fake_token(digest: bytes, gen_time: str = "20261210120000Z") -> bytes:
    """A DER structure shaped like a TimeStampToken: ContentInfo wrapping an OCTET STRING whose
    content is a TSTInfo-like SEQUENCE with the messageImprint and genTime (no real CMS signature)."""
    alg = tsa._tlv(0x30, tsa.SHA256_OID + b"\x05\x00")
    imprint = tsa._tlv(0x30, alg + tsa._tlv(0x04, digest))
    tst = tsa._tlv(0x30, tsa._int(1) + tsa._tlv(0x06, b"\x2a\x03") + imprint + tsa._int(7)
                   + tsa._tlv(0x18, gen_time.encode()))
    return tsa._tlv(0x30, tsa._tlv(0x06, b"\x2a\x86\x48") + tsa._tlv(0xA0, tsa._tlv(0x04, tst)))


class FakeTSA:
    def __init__(self, fail=False):
        self.calls, self.fail = [], fail

    def __call__(self, digest):
        self.calls.append(digest)
        if self.fail:
            raise OSError("TSA unreachable")
        return fake_token(digest)


FAKE_MCP_SERVER = r'''
import json, sys
for line in sys.stdin:
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    if not isinstance(msg, dict) or "id" not in msg:
        continue
    if msg.get("method") == "initialize":
        out = {"protocolVersion": "2025-06-18", "serverInfo": {"name": "fake-fs", "version": "1"}, "capabilities": {}}
    elif msg.get("method") == "tools/call":
        name = msg["params"]["name"]
        if name == "explode":
            print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32000, "message": "boom"}}), flush=True)
            continue
        out = {"content": [{"type": "text", "text": "ok " + name}], "isError": name == "fails"}
    else:
        out = {}
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": out}), flush=True)
'''


def fake_mcp_server_cmd(tmp):
    p = os.path.join(tmp, "fake_mcp_server.py")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(FAKE_MCP_SERVER)
    return [sys.executable, p]


class _Ctx:
    def __init__(self, trace_id, span_id):
        self.trace_id, self.span_id = trace_id, span_id


class _Status:
    def __init__(self, name):
        self.status_code = type("Code", (), {"name": name})()


class FakeSpan:
    def __init__(self, attributes, name="execute_tool search", error=False):
        self.attributes, self.name = attributes, name
        self.context = _Ctx(0x1234, 0x99)
        self.parent = _Ctx(0x1234, 0x42)
        self.status = _Status("ERROR" if error else "OK")
        self.start_time, self.end_time = 1_765_000_000_000_000_000, 1_765_000_000_250_000_000

    def get_span_context(self):
        return self.context
