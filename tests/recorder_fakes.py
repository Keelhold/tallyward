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


class FakeCA:
    """A test CA and a time-stamping certificate it issued (EC P-256, made once per name)."""
    _made = {}

    def __new__(cls, name="Fake Witness"):
        if name not in cls._made:
            cls._made[name] = super().__new__(cls)
            cls._made[name]._init(name)
        return cls._made[name]

    def _init(self, name):
        import datetime as dt
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
        now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
        self.ca_key, self.key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{name} Root")])
        self.ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
                   .public_key(self.ca_key.public_key()).serial_number(1).not_valid_before(now)
                   .not_valid_after(now + dt.timedelta(days=3650))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                   .sign(self.ca_key, hashes.SHA256()))
        self.cert = (x509.CertificateBuilder()
                     .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{name} TSA")]))
                     .issuer_name(ca_name).public_key(self.key.public_key()).serial_number(4242)
                     .not_valid_before(now).not_valid_after(now + dt.timedelta(days=3650))
                     .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
                     .sign(self.ca_key, hashes.SHA256()))
        self.root_pem = os.path.join(tempfile.mkdtemp(prefix="fr-ca-"), "root.pem")
        with open(self.root_pem, "wb") as fh:
            fh.write(self.ca.public_bytes(serialization.Encoding.PEM))

    def token(self, digest: bytes, gen_time: str = "20261210120000Z") -> bytes:
        """A real RFC 3161 TimeStampToken (CMS SignedData, signed attributes, ECDSA-SHA256)."""
        import hashlib
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        T, oid = tsa._tlv, lambda o: tsa._tlv(0x06, o)
        sha = T(0x30, tsa.SHA256_OID + b"\x05\x00")
        tst = T(0x30, tsa._int(1) + oid(b"\x2a\x03") + T(0x30, sha + T(0x04, digest)) + tsa._int(7)
                + T(0x18, gen_time.encode()))
        attrs = (T(0x30, oid(tsa.OID_CONTENT_TYPE) + T(0x31, oid(tsa.OID_TSTINFO)))
                 + T(0x30, oid(tsa.OID_MESSAGE_DIGEST) + T(0x31, T(0x04, hashlib.sha256(tst).digest()))))
        sig = self.key.sign(T(0x31, attrs), ec.ECDSA(hashes.SHA256()))
        sid = T(0x30, self.cert.issuer.public_bytes() + tsa._int(self.cert.serial_number))
        si = T(0x30, tsa._int(1) + sid + sha + T(0xA0, attrs) + T(0x30, oid(bytes.fromhex("2a8648ce3d040302")))
               + T(0x04, sig))
        certs = self.cert.public_bytes(serialization.Encoding.DER) + self.ca.public_bytes(serialization.Encoding.DER)
        sd = T(0x30, tsa._int(3) + T(0x31, sha) + T(0x30, oid(tsa.OID_TSTINFO) + T(0xA0, T(0x04, tst)))
               + T(0xA0, certs) + T(0x31, si))
        return T(0x30, oid(tsa.OID_SIGNED_DATA) + T(0xA0, sd))


def _trust_fake_witness():
    """Tests trust the default roots plus FakeCA() (one combined PEM file in place of tsa-roots.pem)."""
    path = os.path.join(tempfile.mkdtemp(prefix="fr-roots-"), "roots.pem")
    with open(tsa.ROOTS_FILE, "rb") as a, open(FakeCA().root_pem, "rb") as b, open(path, "wb") as out:
        out.write(a.read() + b"\n" + b.read())
    tsa.ROOTS_FILE = path


_trust_fake_witness()


class FakeTSA:
    """The fake witness: signs real RFC 3161 tokens with FakeCA(name); no network."""

    def __init__(self, fail=False, ca="Fake Witness", gen_time=None):
        self.calls, self.fail, self.ca, self.gen_time = [], fail, FakeCA(ca), gen_time

    def __call__(self, digest):
        self.calls.append(digest)
        if self.fail:
            raise OSError("TSA unreachable")
        import time
        return self.ca.token(digest, self.gen_time or time.strftime("%Y%m%d%H%M%SZ", time.gmtime()))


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
