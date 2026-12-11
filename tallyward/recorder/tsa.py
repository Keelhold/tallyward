# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Optional RFC 3161 time-stamp anchor for checkpoints (pluggable).

A timestamper is any callable `digest(32 bytes) -> token bytes`. The recorder calls it on a
background thread for every checkpoint, with digest = SHA-256 of the canonical JSON of the signed
tree head, and writes the token to anchors.jsonl. Failures are recorded there, never raised.

`RFC3161Timestamper(url)` sends a DER TimeStampReq (RFC 3161 section 2.4.1, SHA-256, certReq) over
HTTP POST (`application/timestamp-query`) and returns the TimeStampToken from the response.

Offline checking here is deliberately limited and says so: `token_imprint` walks the DER and
confirms the token's TSTInfo messageImprint equals the checkpoint digest and reads genTime. It does
NOT verify the TSA's CMS signature or certificate chain; do that with the TSA's CA certificate, e.g.
`openssl ts -verify -digest <hex> -in token.tsr -token_in -CAfile tsa-ca.pem`.
"""
from __future__ import annotations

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
