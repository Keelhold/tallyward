# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
"""RFC 3161 time-stamp anchor for checkpoints: the outside witness the producer does not control.

A timestamper is any callable `digest(32 bytes) -> token bytes`. The recorder calls it on a
background thread, with digest = SHA-256 of the canonical JSON of the signed tree head, and writes
the token to anchors.jsonl. Failures are recorded there, never raised.

`RFC3161Timestamper(url)` sends a DER TimeStampReq (RFC 3161 section 2.4.1, SHA-256, certReq) over
HTTP POST (`application/timestamp-query`) and returns the TimeStampToken from the response.
`default_timestamper()` asks DigiCert, then Sectigo: public services, no account.

`verify_token` checks a token offline: the TSTInfo imprint, the CMS signature over the signed
attributes, the time-stamping EKU and the chain to a trusted root (tsa-roots.pem plus any extra).
`check_token` / `token_imprint` only compare the imprint.
"""
from __future__ import annotations

import os
import secrets
import urllib.request
from typing import Iterator

SHA256_OID = bytes.fromhex("0609608648016503040201")      # DER of OID 2.16.840.1.101.3.4.2.1


class TSAError(ValueError):
    pass


# ------------------------------------------------------------------ DER helpers
def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def _int(v: int) -> bytes:
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big")
    return _tlv(0x02, b)


def build_request(digest: bytes, nonce: int | None = None, cert_req: bool = True) -> bytes:
    """DER TimeStampReq {version 1, messageImprint {sha256, digest}, nonce, certReq}."""
    if len(digest) != 32:
        raise TSAError("digest must be 32 bytes (SHA-256)")
    alg = _tlv(0x30, SHA256_OID + b"\x05\x00")
    imprint = _tlv(0x30, alg + _tlv(0x04, digest))
    body = _int(1) + imprint + _int(nonce if nonce is not None else secrets.randbits(63))
    if cert_req:
        body += b"\x01\x01\xff"
    return _tlv(0x30, body)


def _read(buf: bytes, i: int) -> tuple[int, int, int]:
    """(tag, content start, content end) of the TLV at i."""
    if i + 2 > len(buf):
        raise TSAError("truncated DER")
    tag, ln = buf[i], buf[i + 1]
    j = i + 2
    if ln & 0x80:
        k = ln & 0x7F
        if k == 0 or k > 4 or j + k > len(buf):
            raise TSAError("bad DER length")
        ln = int.from_bytes(buf[j:j + k], "big")
        j += k
    if j + ln > len(buf):
        raise TSAError("truncated DER")
    return tag, j, j + ln


def _children(buf: bytes, start: int, end: int) -> Iterator[tuple[int, int, int]]:
    i = start
    while i < end:
        tag, s, e = _read(buf, i)
        yield tag, s, e
        i = e


def _tlvs(buf: bytes, start: int, end: int) -> list[bytes]:
    """Complete TLV bytes of each child between start and end."""
    out, i = [], start
    while i < end:
        _, _, e = _read(buf, i)
        out.append(buf[i:e])
        i = e
    return out


def _walk(buf: bytes, start: int, end: int, depth: int = 0) -> Iterator[tuple[int, bytes, list]]:
    """Yield (tag, content, child list) for every element, descending into constructed elements and
    into OCTET STRINGs that hold DER (the TSTInfo sits inside eContent)."""
    if depth > 24:
        return
    for tag, s, e in _children(buf, start, end):
        content = buf[s:e]
        kids = []
        if tag & 0x20:
            try:
                kids = list(_tlvs(buf, s, e))
                yield tag, content, kids
                yield from _walk(buf, s, e, depth + 1)
                continue
            except TSAError:
                kids = []
        yield tag, content, []
        if tag == 0x04 and content[:1] == b"\x30":
            try:
                yield from _walk(content, 0, len(content), depth + 1)
            except TSAError:
                pass


def parse_response(resp: bytes) -> bytes:
    """TimeStampResp -> TimeStampToken bytes (status granted or grantedWithMods)."""
    tag, s, e = _read(resp, 0)
    if tag != 0x30:
        raise TSAError("not a TimeStampResp")
    kids = list(_children(resp, s, e))
    if not kids:
        raise TSAError("empty TimeStampResp")
    st_tag, ss, se = kids[0]
    status = list(_children(resp, ss, se))
    if not status or status[0][0] != 0x02:
        raise TSAError("TimeStampResp has no status")
    code = int.from_bytes(resp[status[0][1]:status[0][2]], "big")
    if code not in (0, 1):
        raise TSAError(f"TSA refused the request (PKIStatus {code})")
    if len(kids) < 2:
        raise TSAError("TSA granted but sent no token")
    return resp[kids[0][2]:kids[1][2]]   # the token TLV starts where the status ends


def token_imprint(token: bytes) -> tuple[bytes | None, str | None]:
    """(SHA-256 messageImprint, genTime text) found in a TimeStampToken, or (None, None)."""
    imprint, gen = None, None
    try:
        tag, s, e = _read(token, 0)
        for t, content, kids in _walk(token, 0, e):
            if t == 0x30 and len(kids) == 2 and kids[0].startswith(b"\x30") and SHA256_OID in kids[0][:16] \
                    and kids[1][:1] == b"\x04" and imprint is None:
                _, a, b = _read(kids[1], 0)
                if b - a == 32:
                    imprint = kids[1][a:b]
            if t == 0x18 and gen is None:
                gen = content.decode("ascii", "replace")
    except TSAError:
        return None, None
    return imprint, gen


def check_token(token: bytes, digest: bytes) -> list[str]:
    imp, _ = token_imprint(token)
    if imp is None:
        return ["time-stamp token has no SHA-256 message imprint"]
    if imp != digest:
        return ["time-stamp token is for a different checkpoint (message imprint differs)"]
    return []


# ------------------------------------------------------------------ full token check (CMS signature + chain)
_OID = {bytes.fromhex(k): v for k, v in {
    "608648016503040201": "sha256", "608648016503040202": "sha384", "608648016503040203": "sha512"}.items()}
OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")
OID_TSTINFO = bytes.fromhex("2a864886f70d0109100104")
OID_MESSAGE_DIGEST = bytes.fromhex("2a864886f70d010904")
OID_CONTENT_TYPE = bytes.fromhex("2a864886f70d010903")
OID_RSA_PSS = bytes.fromhex("2a864886f70d01010a")
ROOTS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tsa-roots.pem")


class TSAUntrusted(TSAError):
    """The token is well formed and signed, but not by a TSA that chains to a trusted root."""


def _kids(buf: bytes, tag: int | None = None) -> list[tuple[int, bytes, bytes]]:
    """(tag, content, whole TLV) of each child of the TLV at the start of buf."""
    t, s, e = _read(buf, 0)
    if tag is not None and t != tag:
        raise TSAError(f"expected DER tag {tag:#x}, got {t:#x}")
    out = []
    for whole in _tlvs(buf, s, e):
        ct, cs, ce = _read(whole, 0)
        out.append((ct, whole[cs:ce], whole))
    return out


def load_roots(extra: list[str] | None = None) -> list:
    """Default roots (DigiCert Trusted Root G4, USERTrust RSA) plus any PEM files given."""
    from cryptography import x509
    out = []
    for p in [ROOTS_FILE] + list(extra or []):
        with open(p, "rb") as fh:
            out += x509.load_pem_x509_certificates(fh.read())
    return out


def _gen_time(text: str):
    """GeneralizedTime (YYYYMMDDHHMMSS[.fff]Z) -> aware datetime."""
    import datetime as dt
    if not text.endswith("Z") or len(text) < 15:
        raise TSAError(f"bad genTime {text!r}")
    return dt.datetime.strptime(text[:14], "%Y%m%d%H%M%S").replace(tzinfo=dt.timezone.utc)


def verify_token(token: bytes, digest: bytes, roots: list) -> dict:
    """Check an RFC 3161 TimeStampToken fully: its TSTInfo is over `digest`, the CMS signature
    (RFC 5652 signed attributes) verifies with the signer certificate, that certificate has the
    timeStamping EKU (critical, the only purpose), and it chains through CA certificates in the
    token to one of `roots`, every certificate valid at genTime. Returns {gen_time (ISO 8601), tsa (signer subject)}; raises
    TSAUntrusted for an unknown root and TSAError for anything else.
    shortcut: the ESS signing-certificate attribute and revocation are not checked; add them if a
    verifier must reject a token from a TSA key that was later revoked."""
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    ci = _kids(token, 0x30)
    if len(ci) != 2 or ci[0][1] != OID_SIGNED_DATA:
        raise TSAError("not a CMS SignedData token")
    sd = _kids(ci[1][1], 0x30)
    encap = _kids(sd[2][2], 0x30)
    if encap[0][1] != OID_TSTINFO:
        raise TSAError("token does not hold a TSTInfo")
    tst_der = _kids(encap[1][2])[0][1]                       # [0] EXPLICIT OCTET STRING
    tst = _kids(tst_der, 0x30)
    imprint = _kids(tst[2][2], 0x30)
    if _kids(imprint[0][2], 0x30)[0][1] != SHA256_OID[2:] or imprint[1][1] != digest:
        raise TSAError("time-stamp token is for a different checkpoint (message imprint differs)")
    if tst[4][0] != 0x18:
        raise TSAError("TSTInfo has no genTime")
    gen = _gen_time(tst[4][1].decode("ascii", "replace"))
    certs = [x509.load_der_x509_certificate(t[2]) for t in _kids(sd[3][2])] if sd[3][0] == 0xA0 else []
    infos = _kids(sd[-1][2], 0x31)
    if len(infos) != 1:
        raise TSAError("token must have exactly one signer")
    si = _kids(infos[0][2], 0x30)
    sid, alg = si[1], _OID.get(_kids(si[2][2], 0x30)[0][1])
    if alg is None:
        raise TSAError("unsupported digest algorithm in signer info")
    h = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}[alg]
    if si[3][0] != 0xA0:
        raise TSAError("signer info has no signed attributes")
    attrs = {}
    for _, _, a in _kids(si[3][2]):
        k = _kids(a, 0x30)
        attrs[k[0][1]] = _kids(k[1][2], 0x31)[0][1]
    if attrs.get(OID_CONTENT_TYPE) != OID_TSTINFO:
        raise TSAError("signed content type is not TSTInfo")
    hh = hashes.Hash(h())
    hh.update(tst_der)
    if attrs.get(OID_MESSAGE_DIGEST) != hh.finalize():
        raise TSAError("signed message digest does not match the TSTInfo (token altered)")
    if _kids(si[4][2], 0x30)[0][1] == OID_RSA_PSS:
        raise TSAError("RSASSA-PSS signer info is not supported")
    if sid[0] == 0x30:                                       # issuerAndSerialNumber
        ias = _kids(sid[2])
        serial = int.from_bytes(ias[1][1], "big", signed=True)
        signer = next((x for x in certs if x.serial_number == serial and x.issuer.public_bytes() == ias[0][2]), None)
    else:                                                    # [0] subjectKeyIdentifier
        signer = next((x for x in certs if _ski(x) == sid[1]), None)
    if signer is None:
        raise TSAError("token does not carry its signer certificate")
    signed = b"\x31" + si[3][2][1:]                          # signature is over the attributes as a SET
    try:
        pub = signer.public_key()
    except Exception:  # noqa: BLE001 - UnsupportedAlgorithm or a malformed key: never let a token crash verify
        raise TSAError("TSA certificate key cannot be read") from None
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(si[5][1], signed, padding.PKCS1v15(), h())
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(si[5][1], signed, ec.ECDSA(h()))
        else:
            raise TSAError("unsupported TSA key type")
    except InvalidSignature:
        raise TSAError("TSA signature does not verify (token altered or forged)") from None
    try:
        eku = signer.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    except x509.ExtensionNotFound:
        eku = None
    # RFC 3161 section 2.3: the EKU is critical and names timeStamping only
    if eku is None or not eku.critical or list(eku.value) != [x509.oid.ExtendedKeyUsageOID.TIME_STAMPING]:
        raise TSAError("signer certificate is not a time-stamping certificate")
    _chain(signer, certs, roots, gen)
    return {"gen_time": gen.strftime("%Y-%m-%dT%H:%M:%SZ"), "tsa": signer.subject.rfc4514_string()}


def _ski(cert) -> bytes | None:
    from cryptography import x509
    try:
        return cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    except x509.ExtensionNotFound:
        return None


def _chain(cert, certs: list, roots: list, at) -> None:
    from cryptography.hazmat.primitives import serialization as ser
    spki = lambda x: x.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)  # noqa: E731
    root_keys = {spki(r) for r in roots}
    depth = 0                                                # CA certificates between `cert` and the TSA
    for _ in range(8):
        if spki(cert) in root_keys:                          # a root, or a cross-signed copy of one
            return
        if not cert.not_valid_before_utc <= at <= cert.not_valid_after_utc:
            raise TSAError(f"certificate {cert.subject.rfc4514_string()[:80]} was not valid at genTime")
        for parent in roots + certs:
            if parent is cert or parent.subject != cert.issuer:
                continue
            try:
                cert.verify_directly_issued_by(parent)
            except Exception:  # noqa: BLE001 - InvalidSignature, or an algorithm we cannot check
                continue
            if not _may_issue(parent, depth):
                raise TSAUntrusted(f"{parent.subject.rfc4514_string()[:80]} is not a CA allowed to issue "
                                   "this certificate (a TLS or code-signing certificate cannot vouch for a TSA)")
            cert, depth = parent, depth + 1
            break
        else:
            raise TSAUntrusted(f"TSA {cert.subject.rfc4514_string()[:80]} does not chain to a trusted root")
    raise TSAUntrusted("certificate chain too long")


def _may_issue(ca, below: int) -> bool:
    """RFC 5280 4.2.1.3, 4.2.1.9: an issuer must be a CA with keyCertSign, and `below` intermediates
    may sit under it only if its path length allows."""
    from cryptography import x509
    try:
        bc = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return False
    if not bc.ca or (bc.path_length is not None and below > bc.path_length):
        return False
    try:
        return ca.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
    except x509.ExtensionNotFound:
        return True


DEFAULT_TSAS = ("http://timestamp.digicert.com", "http://timestamp.sectigo.com")


class FallbackTimestamper:
    """Ask each TSA in turn; the first token wins. Tokens are signed, so plain http is fine."""

    def __init__(self, urls=DEFAULT_TSAS, timeout: float = 10.0):
        self.tsas = [RFC3161Timestamper(u, timeout) for u in urls]

    def __call__(self, digest: bytes) -> bytes:
        errors = []
        for t in self.tsas:
            try:
                return t(digest)
            except Exception as exc:  # noqa: BLE001 - try the next witness
                errors.append(f"{t.url}: {type(exc).__name__}: {str(exc)[:80]}")
        raise TSAError("; ".join(errors))


def default_timestamper() -> FallbackTimestamper:
    """DigiCert, then Sectigo: public RFC 3161 services, no account, only a SHA-256 digest is sent."""
    return FallbackTimestamper()


class RFC3161Timestamper:
    """POST a TimeStampReq to a TSA. Runs on the recorder's anchor thread, never on the hot path."""

    def __init__(self, url: str, timeout: float = 10.0):
        if not url.startswith(("https://", "http://")):
            raise TSAError("TSA url must be http(s)")
        self.url, self.timeout = url, timeout

    def __call__(self, digest: bytes) -> bytes:
        req = urllib.request.Request(self.url, data=build_request(digest), method="POST",
                                     headers={"Content-Type": "application/timestamp-query",
                                              "Accept": "application/timestamp-reply"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 - url is operator-configured
            return parse_response(r.read(1024 * 1024))
