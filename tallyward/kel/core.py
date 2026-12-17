# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
# Keelhold Evidence Link (KEL) reference library and offline verifier, licensed under the
# Apache License 2.0 (https://www.apache.org/licenses/LICENSE-2.0). Products vendor this file
# unchanged (see VENDORING.md); every vendored copy is a copy of this Apache-2.0 library and
# stays under Apache-2.0, whatever the licence of the product that contains it.
"""Keelhold Evidence Link (KEL) v0.2: reference library and offline verifier.

KEL is a small signed JSON format that says "a control ran, here is the proof".
One bundle = one signed *statement* from one *producer* (a product such as
Tallyward, Keydue, agent-ledger or ai-vendor-kit) about one *subject* (an
organisation), holding one or more control *records*. Each record names the
control, who ran it, what it checked, when, the result, framework mappings and
SHA-256 hashes of the evidence files.

This file is the reference implementation. It is deliberately ONE file with no
imports from any Keelhold product, so a product can copy (vendor) it unchanged
and never depend on another product at install time. Only `cryptography` (>=44,
for ML-DSA, FIPS 204) is needed, and only for signing and verifying.

Signatures are hybrid: Ed25519 AND ML-DSA-65. A bundle is valid only when both
verify with keys the verifier trusts *for that producer*. Each signature covers
a message that binds the KEL domain and version, the algorithm and the key id,
so it cannot be moved to another algorithm, key or format version.

KEL 0.2 adds open, namespaced framework mappings, a rule/policy version and an
optional correlation id on every record, and a second record kind,
`action_receipt`, for "an agent did X on behalf of Y and policy said Z". It
signs under a new domain string. This verifier still accepts 0.1 bundles; a
caller can raise the minimum version, and a replay guard refuses a lower
version on a stream that already sent a higher one (no silent downgrade).

Run it directly to verify bundles offline:

    python core.py --trust trust.json bundle.kel.json [more.kel.json ...]
    python core.py --trust trust.json --chain b1.kel.json b2.kel.json b3.kel.json

Spec: SPEC.md next to this file. Keep the copies in sync: the KEL_LIB_VERSION
string below changes whenever this file changes.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import sys
from typing import Any

KEL_LIB_VERSION = "0.2.2"
KEL_MAGIC = "keelhold-evidence-link"
KEL_VERSION = "0.2"
SUPPORTED_VERSIONS = ("0.1", "0.2")
DOMAINS = {"0.1": "keelhold-evidence-link/v0.1", "0.2": "keelhold-evidence-link/v0.2"}
DOMAIN = DOMAINS[KEL_VERSION]
KEYS_FORMAT = "kel-public-keys"
TRUST_FORMAT = "kel-trust"
BLOB_SIG_FORMAT = "kel-blob-signature"
REQUIRED_ALGS = ("Ed25519", "ML-DSA-65")
PUB_LEN = {"Ed25519": 32, "ML-DSA-65": 1952}
SIG_LEN = {"Ed25519": 64, "ML-DSA-65": 3309}
KID_PREFIX = {"Ed25519": "ed25519", "ML-DSA-65": "mldsa65"}

MAX_BUNDLE_BYTES = 4 * 1024 * 1024
MAX_RECORDS = 2000
MAX_EVIDENCE_PER_RECORD = 32
MAX_DATA_BYTES = 64 * 1024
MAX_EVIDENCE_FILE_BYTES = 64 * 1024 * 1024
MAX_VALIDITY_DAYS = 400
MAX_IDS_PER_FRAMEWORK = 40
CLOCK_SKEW_SECONDS = 300

RESULTS = ("pass", "fail", "warn", "info", "not_applicable", "error")
SEVERITIES = ("none", "low", "medium", "high", "critical")
ACTOR_TYPES = ("tool", "human", "service")
FRAMEWORK_KEYS = ("eu_ai_act", "iso_42001", "nist_ai_rmf", "owasp_asi", "owasp_aics")

# KEL 0.2
RECORD_KINDS = ("control_check", "action_receipt")
ACTOR_TYPES_V02 = ("tool", "human", "service", "agent")
PRINCIPAL_TYPES = ("human", "service", "agent", "organization")
DECISIONS = ("allow", "deny", "escalate", "error")
OUTCOMES = ("success", "failure", "blocked", "pending", "unknown")
MAX_FRAMEWORK_NAMESPACES = 16
# Namespaces any producer may use without coordination; ids are checked only for shape.
# Add new frameworks as new lowercase namespaces (e.g. "aiuc-1", "soc2-tsc", "iso-27001"); no version bump needed.
WELL_KNOWN_FRAMEWORKS = {"eu_ai_act": "EU AI Act", "iso_42001": "ISO/IEC 42001", "nist_ai_rmf": "NIST AI RMF",
                         "owasp_asi": "OWASP Agentic Top 10", "owasp_aics": "OWASP agent control standard",
                         "aiuc-1": "AIUC-1", "soc2-tsc": "AICPA SOC 2 Trust Services Criteria",
                         "iso-27001": "ISO/IEC 27001", "nist-csf-2": "NIST CSF 2.0"}

_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_TS_MS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$")
_NS = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,39}$")
_CORR = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_PRODUCT = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
_IDENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,119}$")
_FWID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()/:-]{0,39}$")
_ASI = re.compile(r"^ASI(0[1-9]|10)$")
_BUNDLE_ID = re.compile(r"^kel-[0-9a-f]{32}$")
_B64URL = re.compile(r"^[A-Za-z0-9_-]*$")
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


class KELError(ValueError):
    """Bad input, bad key material or a missing dependency."""


# ------------------------------------------------------------------ crypto
def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise KELError("KEL signing and verifying need `cryptography>=44` (ML-DSA); "
                       "install it with: pip install 'cryptography>=44'") from exc
    return InvalidSignature, serialization, ed25519, mldsa


def crypto_available() -> bool:
    try:
        _crypto()
        return True
    except KELError:  # pragma: no cover
        return False


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64u(s: Any, max_len: int = 16 * 1024) -> bytes:
    if not isinstance(s, str) or len(s) > max_len or not _B64URL.fullmatch(s) or len(s) % 4 == 1:
        raise ValueError("not valid unpadded base64url")
    out = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64u(out) != s:
        raise ValueError("not canonical base64url")
    return out


def compute_kid(alg: str, public_raw: bytes) -> str:
    digest = hashlib.sha256(alg.encode("ascii") + b"\x00" + public_raw).hexdigest()[:32]
    return f"{KID_PREFIX[alg]}:{digest}"


def version_key(v: str) -> tuple:
    try:
        return tuple(int(x) for x in str(v).split("."))
    except ValueError:
        return (-1,)


def signing_message(payload: bytes, alg: str, kid: str, purpose: str = "statement",
                    version: str = KEL_VERSION) -> bytes:
    if version not in DOMAINS:
        raise KELError(f"no signing domain for kel_version {version!r}")
    return "\n".join([DOMAINS[version], purpose, alg, kid, hashlib.sha512(payload).hexdigest()]).encode("ascii")


class Signer:
    """A local private key.

    Signer protocol: anything with `alg` ("Ed25519" or "ML-DSA-65"), `kid`
    (see compute_kid) and `sign(message: bytes) -> bytes` can sign bundles, so a
    KMS or HSM signer can replace this class without changing the format."""

    def __init__(self, alg: str, key: Any):
        self.alg = alg
        self._k = key

    @classmethod
    def generate(cls, alg: str) -> "Signer":
        _, _, ed25519, mldsa = _crypto()
        if alg == "Ed25519":
            return cls(alg, ed25519.Ed25519PrivateKey.generate())
        if alg == "ML-DSA-65":
            return cls(alg, mldsa.MLDSA65PrivateKey.generate())
        raise KELError(f"unsupported algorithm {alg!r}")

    @classmethod
    def from_pem(cls, pem: bytes, passphrase: str | bytes | None = None) -> "Signer":
        _, serialization, ed25519, mldsa = _crypto()
        pw = passphrase.encode("utf-8") if isinstance(passphrase, str) else passphrase
        try:
            k = serialization.load_pem_private_key(pem, password=pw or None)
        except TypeError as exc:
            if b"ENCRYPTED" in pem[:64]:
                raise KELError("private key is passphrase-encrypted: set KEL_KEY_PASSPHRASE or pass a passphrase") from exc
            raise KELError("a passphrase was given but the private key is not encrypted") from exc
        except ValueError as exc:
            raise KELError(f"cannot load private key (wrong passphrase or not a PEM key): {exc}") from exc
        if isinstance(k, ed25519.Ed25519PrivateKey):
            return cls("Ed25519", k)
        if isinstance(k, mldsa.MLDSA65PrivateKey):
            return cls("ML-DSA-65", k)
        raise KELError("unsupported private key type (need Ed25519 or ML-DSA-65)")

    def public_raw(self) -> bytes:
        return self._k.public_key().public_bytes_raw()

    @property
    def kid(self) -> str:
        return compute_kid(self.alg, self.public_raw())

    def sign(self, message: bytes) -> bytes:
        return self._k.sign(message)

    def pem(self, passphrase: str | bytes | None = None) -> bytes:
        _, serialization, _, _ = _crypto()
        pw = passphrase.encode("utf-8") if isinstance(passphrase, str) else passphrase
        enc = serialization.BestAvailableEncryption(pw) if pw else serialization.NoEncryption()
        return self._k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)


def _verify_raw(alg: str, pub: bytes, msg: bytes, sig: bytes) -> bool:
    InvalidSignature, _, ed25519, mldsa = _crypto()
    try:
        if alg == "Ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        elif alg == "ML-DSA-65":
            mldsa.MLDSA65PublicKey.from_public_bytes(pub).verify(sig, msg)
        else:
            return False
        return True
    except (InvalidSignature, ValueError):
        return False


def public_keys_doc(signers: list[Signer], producer: str, *, created: str | None = None,
                    expires: str | None = None, revoked: list[dict] | None = None) -> dict:
    """kel-public-keys format_version 2: each key may carry `created` and `expires`
    (UTC timestamps); `revoked` lists key ids the producer has withdrawn."""
    if not _PRODUCT.fullmatch(producer or ""):
        raise KELError(f"bad producer name {producer!r} (lowercase letters, digits, '-'; up to 40)")
    keys = []
    for s in signers:
        k = {"alg": s.alg, "kid": s.kid, "public_key": b64u(s.public_raw())}
        if created:
            k["created"] = created
        if expires:
            k["expires"] = expires
        keys.append(k)
    doc = {"format": KEYS_FORMAT, "format_version": 2, "producer": producer, "keys": keys}
    if revoked:
        doc["revoked"] = list(revoked)
    return doc


KEY_FILES = {"Ed25519": "ed25519.pem", "ML-DSA-65": "mldsa65.pem"}
PUBLIC_FILE = "kel-public-keys.json"
PASSPHRASE_ENV = "KEL_KEY_PASSPHRASE"


def keygen(key_dir: str, producer: str, *, passphrase: str | None = None,
           valid_days: int | None = None, now: dt.datetime | None = None) -> dict[str, str]:
    """Write ed25519.pem, mldsa65.pem and kel-public-keys.json. Never overwrites.
    With `passphrase` the private keys are encrypted (PKCS#8, best available
    encryption). The public-keys file records when the keys were created and,
    with `valid_days`, when verifiers must stop accepting them."""
    os.makedirs(key_dir, exist_ok=True)
    paths = {a: os.path.join(key_dir, f) for a, f in KEY_FILES.items()}
    paths["public"] = os.path.join(key_dir, PUBLIC_FILE)
    for p in paths.values():
        if os.path.exists(p):
            raise FileExistsError(f"{p} exists; KEL never overwrites keys")
    now = (now or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    signers = [Signer.generate(a) for a in REQUIRED_ALGS]
    doc = public_keys_doc(signers, producer, created=ts(now),
                          expires=ts(now + dt.timedelta(days=valid_days)) if valid_days else None)
    for s in signers:
        fd = os.open(paths[s.alg], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(s.pem(passphrase))
    with open(paths["public"], "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    return paths


def load_signers(key_dir: str, passphrase: str | None = None) -> list[Signer]:
    """Load both private keys. Works with any key folder that holds ed25519.pem
    and mldsa65.pem (the layout keydue and agent-ledger already use). Encrypted
    keys need `passphrase`, or the KEL_KEY_PASSPHRASE environment variable."""
    if passphrase is None:
        passphrase = os.environ.get(PASSPHRASE_ENV) or None
    out = []
    for alg in REQUIRED_ALGS:
        p = os.path.join(key_dir, KEY_FILES[alg])
        if not os.path.exists(p):
            raise KELError(f"{p} missing: KEL needs both an Ed25519 and an ML-DSA-65 key")
        with open(p, "rb") as fh:
            pem = fh.read(64 * 1024)
        # a passphrase from the environment is ignored for keys that are not encrypted
        s = Signer.from_pem(pem, passphrase if b"ENCRYPTED" in pem[:64] else None)
        if s.alg != alg:
            raise KELError(f"{p} holds a {s.alg} key, expected {alg}")
        out.append(s)
    return out


def key_file_warnings(key_dir: str) -> list[str]:
    """Plain-language warnings about how the private keys are stored."""
    out = []
    for alg in REQUIRED_ALGS:
        p = os.path.join(key_dir, KEY_FILES[alg])
        if not os.path.isfile(p):
            continue
        with open(p, "rb") as fh:
            head = fh.read(64)
        if b"ENCRYPTED" not in head:
            out.append(f"{p}: private key is not passphrase-encrypted (use keygen --passphrase-env or a KMS signer)")
        if os.name == "nt":
            out.append(f"{p}: file permissions are not checked on Windows; restrict the folder's ACL "
                       f"(e.g. icacls) or keep keys encrypted")
        else:
            mode = os.stat(p).st_mode & 0o777
            if mode & 0o077:
                out.append(f"{p}: readable or writable by group/others (mode {oct(mode)}); run chmod 600")
    return out


# ------------------------------------------------------------------ JSON
def _check_canon(o: Any, depth: int = 0) -> None:
    if depth > 32:
        raise KELError("nested too deeply")
    if isinstance(o, float):
        raise KELError("floats are not allowed; use strings or integers")
    if isinstance(o, dict):
        for k, v in o.items():
            if not isinstance(k, str) or not k.isascii():
                raise KELError("object keys must be ASCII strings")
            _check_canon(v, depth + 1)
    elif isinstance(o, list):
        for v in o:
            _check_canon(v, depth + 1)
    elif isinstance(o, bool) or o is None or isinstance(o, str):
        return
    elif isinstance(o, int):
        if abs(o) > 2 ** 53:
            raise KELError("integers must fit in 53 bits")
    else:
        raise KELError(f"unsupported JSON value type {type(o).__name__}")


def canonical_json(obj: Any) -> bytes:
    """Sorted keys, no spaces, UTF-8, integers only. Equals RFC 8785 (JCS) for this subset."""
    _check_canon(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise KELError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def _reject_constant(name):
    raise KELError(f"JSON constant {name} is not allowed")


def _reject_float(text):
    raise KELError("floats are not allowed in KEL documents")


def strict_loads(raw: bytes | str) -> Any:
    """Parse JSON, rejecting duplicate keys, NaN/Infinity, floats and nesting deeper than Python can read."""
    try:
        return json.loads(raw, object_pairs_hook=_no_dupes, parse_constant=_reject_constant, parse_float=_reject_float)
    except RecursionError:
        raise KELError("JSON nested too deeply") from None


def dumps(obj: Any) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


# ------------------------------------------------------------------ time
def ts(t: dt.datetime | None = None) -> str:
    t = t or dt.datetime.now(dt.timezone.utc)
    return t.astimezone(dt.timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _bad_ts(s: Any, want: str) -> KELError:
    return KELError(f"bad timestamp {s[:40] if isinstance(s, str) else '(not text)'!a} (want {want})")


def parse_ts(s: str) -> dt.datetime:
    if not isinstance(s, str) or not s.isascii() or not _TS.fullmatch(s):
        raise _bad_ts(s, "YYYY-MM-DDTHH:MM:SSZ")
    try:
        return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except ValueError:    # the shape of a time but no such day: month 13, 31 February, year 0
        raise _bad_ts(s, "YYYY-MM-DDTHH:MM:SSZ") from None


def ts_ms(t: dt.datetime | None = None) -> str:
    """UTC time with milliseconds, allowed for record times (ran_at) in KEL 0.2."""
    t = (t or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def parse_ts_ms(s: str) -> dt.datetime:
    if not isinstance(s, str) or not s.isascii() or not _TS_MS.fullmatch(s):
        raise _bad_ts(s, "YYYY-MM-DDTHH:MM:SS[.mmm]Z")
    try:
        return dt.datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").replace(
            tzinfo=dt.timezone.utc, microsecond=int(s[20:23]) * 1000 if len(s) == 24 else 0)
    except ValueError:
        raise _bad_ts(s, "YYYY-MM-DDTHH:MM:SS[.mmm]Z") from None


# ------------------------------------------------------------------ building
def evidence_ref(name: str, data: bytes, media_type: str = "application/json") -> dict:
    return {"name": name, "sha256": sha256_hex(data), "size": len(data), "media_type": media_type}


def _frameworks(frameworks: dict | None, kel_version: str) -> dict:
    if kel_version == "0.1":
        extra = sorted(set(frameworks or {}) - set(FRAMEWORK_KEYS))
        if extra:
            raise KELError(f"KEL 0.1 records cannot carry framework namespaces {extra}; use KEL 0.2")
        return {k: list((frameworks or {}).get(k, [])) for k in FRAMEWORK_KEYS}
    return {k: list(v) for k, v in sorted((frameworks or {}).items()) if v}


def make_record(control_id: str, title: str, result: str, *, frameworks: dict | None = None,
                actor: dict | None = None, target: dict | None = None, evidence: list | None = None,
                summary: str = "", data: dict | None = None, ran_at: str | None = None,
                severity: str | None = None, record_id: str | None = None, rule_version: str | None = None,
                correlation_id: str | None = None, kel_version: str = KEL_VERSION) -> dict:
    """A control_check record. `rule_version` names the exact rule or control
    catalogue that produced the result (KEL 0.2; required there, 'unversioned'
    if the producer cannot say). Framework namespaces are open in 0.2."""
    rec = {
        "record_id": record_id or f"rec-{secrets.token_hex(8)}",
        "control_id": control_id,
        "title": title,
        "result": result,
        "ran_at": ran_at or ts(),
        "actor": actor or {"type": "tool", "id": "unknown"},
        "target": target or {"kind": "organization", "id": "unknown"},
        "frameworks": _frameworks(frameworks, kel_version),
        "evidence": list(evidence or []),
        "summary": summary,
    }
    if kel_version == "0.1":
        if rule_version is not None or correlation_id is not None:
            raise KELError("rule_version and correlation_id need KEL 0.2")
    else:
        rec["kind"] = "control_check"
        rec["rule_version"] = rule_version or "unversioned"
        if correlation_id is not None:
            rec["correlation_id"] = correlation_id
    if severity is not None:
        rec["severity"] = severity
    if data is not None:
        rec["data"] = data
    return rec


def make_receipt(*, actor: dict, resource: dict, action: str, decision: str, outcome: str, correlation_id: str,
                 rule_version: str, on_behalf_of: dict | None = None, ran_at: str | None = None,
                 record_id: str | None = None, args: Any = None, args_sha256: str | None = None,
                 policy_ref: str | None = None, enforcement_point: dict | None = None, parent_id: str | None = None,
                 frameworks: dict | None = None, evidence: list | None = None, summary: str = "",
                 severity: str | None = None, data: dict | None = None, title: str | None = None,
                 control_id: str | None = None) -> dict:
    """An action_receipt record (KEL 0.2): who acted (actor, usually an agent),
    for whom (on_behalf_of, or None for autonomous runs), on which tool or
    resource, which action, what the policy decided and what happened, tied
    together by correlation_id. Arguments are never stored, only their hash:
    pass `args` (canonical JSON is hashed) or a precomputed `args_sha256`."""
    rec = {
        "record_id": record_id or f"rcpt-{secrets.token_hex(8)}",
        "kind": "action_receipt",
        "ran_at": ran_at or ts_ms(),
        "actor": actor,
        "on_behalf_of": on_behalf_of,
        "resource": resource,
        "action": action,
        "decision": decision,
        "outcome": outcome,
        "correlation_id": correlation_id,
        "rule_version": rule_version,
        "frameworks": _frameworks(frameworks, "0.2"),
        "evidence": list(evidence or []),
        "summary": summary,
    }
    if args is not None:
        args_sha256 = sha256_hex(canonical_json(args))
    for k, v in (("args_sha256", args_sha256), ("policy_ref", policy_ref), ("enforcement_point", enforcement_point),
                 ("parent_id", parent_id), ("severity", severity), ("data", data), ("title", title),
                 ("control_id", control_id)):
        if v is not None:
            rec[k] = v
    return rec


def record_view(r: dict) -> dict:
    """Uniform reading of a 0.1 or 0.2 record for displays: control_id, title,
    result, severity, summary and frameworks (every well-known 0.1 key present)."""
    fw = {k: list(v) for k, v in (r.get("frameworks") or {}).items()}
    for k in FRAMEWORK_KEYS:
        fw.setdefault(k, [])
    kind = r.get("kind", "control_check")
    if kind == "action_receipt":
        cid = r.get("control_id") or f"receipt:{r.get('action')}"
        title = r.get("title") or f"{r['actor']['id']} {r['action']} {r['resource']['id']}: {r['decision']}"
        result = {"allow": "info", "deny": "warn", "escalate": "warn"}.get(r.get("decision"), "error")
    else:
        cid, title, result = r["control_id"], r["title"], r["result"]
    return {"kind": kind, "control_id": cid, "title": title, "result": result, "severity": r.get("severity"),
            "summary": r.get("summary", ""), "frameworks": fw, "ran_at": r["ran_at"],
            "target": r.get("target") or r.get("resource") or {}, "rule_version": r.get("rule_version"),
            "correlation_id": r.get("correlation_id")}


def new_statement(*, product: str, version: str, org: str, records: list[dict], scope: str | None = None,
                  previous: str | None = None, validity_days: int = 90, issued_at: dt.datetime | None = None,
                  instance: str | None = None, kel_version: str = KEL_VERSION) -> dict:
    issued = (issued_at or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    producer = {"product": product, "version": version}
    if instance:
        producer["instance"] = instance
    subject = {"org": org}
    if scope:
        subject["scope"] = scope
    return {
        "kel_version": kel_version,
        "bundle_id": f"kel-{secrets.token_hex(16)}",
        "issued_at": ts(issued),
        "expires_at": ts(issued + dt.timedelta(days=validity_days)),
        "producer": producer,
        "subject": subject,
        "previous": previous,
        "records": records,
    }


def statement_digest(statement: dict) -> str:
    return sha256_hex(canonical_json(statement))


def sign_bundle(statement: dict, signers: list) -> dict:
    problems = validate_statement(statement)
    if problems:
        raise KELError("statement is not valid KEL: " + "; ".join(problems[:5]))
    algs = sorted(s.alg for s in signers)
    if algs != sorted(REQUIRED_ALGS):
        raise KELError("KEL needs exactly one Ed25519 and one ML-DSA-65 signer")
    v = statement["kel_version"]
    payload = canonical_json(statement)
    sigs = [{"alg": s.alg, "kid": s.kid, "sig": b64u(s.sign(signing_message(payload, s.alg, s.kid, "statement", v)))}
            for s in signers]
    return {"kel": KEL_MAGIC, "kel_version": v, "statement": statement, "signatures": sigs}


def sign_blob(data: bytes, signers: list, producer: str, name: str) -> dict:
    """Detached hybrid signature over any file (used for package checksum files)."""
    payload = canonical_json({"name": name, "producer": producer, "sha256": sha256_hex(data)})
    return {"format": BLOB_SIG_FORMAT, "format_version": 1, "kel_version": KEL_VERSION, "producer": producer,
            "name": name, "sha256": sha256_hex(data),
            "signatures": [{"alg": s.alg, "kid": s.kid,
                            "sig": b64u(s.sign(signing_message(payload, s.alg, s.kid, "blob", KEL_VERSION)))}
                           for s in signers]}


# ------------------------------------------------------------------ trust
class TrustStore:
    """Which public keys are trusted, and for which producer. A key trusted for
    one producer is never accepted for another. Keys may carry `created` and
    `expires` times; revoked key ids are refused whatever the bundle's date
    (a stolen key can back-date a bundle, so revocation is not time-bounded)."""

    def __init__(self):
        self._by_kid: dict[str, tuple[str, str, bytes]] = {}
        self._meta: dict[str, dict] = {}
        self._revoked: dict[str, dict] = {}

    @classmethod
    def load(cls, path: str) -> "TrustStore":
        with open(path, "rb") as fh:
            raw = fh.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise KELError(f"{path}: trust file too large")
        return cls.from_doc(strict_loads(raw))

    @classmethod
    def from_doc(cls, doc: Any) -> "TrustStore":
        t = cls()
        if isinstance(doc, dict) and doc.get("format") == KEYS_FORMAT:
            t.add_keys_doc(doc)
            return t
        if not isinstance(doc, dict) or doc.get("format") != TRUST_FORMAT or not isinstance(doc.get("producers"), dict):
            raise KELError("not a kel-trust or kel-public-keys document")
        for producer, keys in doc["producers"].items():
            t.add_keys_doc({"format": KEYS_FORMAT, "format_version": 2, "producer": producer, "keys": keys})
        t._add_revoked(doc.get("revoked"))
        return t

    def _add_revoked(self, revoked: Any) -> None:
        if revoked is None:
            return
        if not isinstance(revoked, list) or len(revoked) > 1000:
            raise KELError("revoked must be a list of up to 1000 entries")
        for r in revoked:
            if not isinstance(r, dict) or not isinstance(r.get("kid"), str) or set(r) - {"kid", "revoked_at", "reason"}:
                raise KELError("revoked entries are {kid, revoked_at?, reason?}")
            if "revoked_at" in r:
                parse_ts(r["revoked_at"])
            self.revoke(r["kid"], r.get("revoked_at"), str(r.get("reason", ""))[:200])

    def add_keys_doc(self, doc: Any) -> list[str]:
        if not isinstance(doc, dict) or doc.get("format") != KEYS_FORMAT or not isinstance(doc.get("keys"), list):
            raise KELError("not a kel-public-keys document")
        producer = doc.get("producer")
        if not isinstance(producer, str) or not _PRODUCT.fullmatch(producer):
            raise KELError(f"bad producer name {producer!r}")
        added = []
        for k in doc["keys"]:
            if not isinstance(k, dict) or k.get("alg") not in REQUIRED_ALGS:
                raise KELError("key entry with an unsupported algorithm")
            if doc.get("format_version") != 1 and set(k) - {"alg", "kid", "public_key", "created", "expires"}:
                raise KELError(f"key entry has unknown field(s) {sorted(set(k) - {'alg', 'kid', 'public_key', 'created', 'expires'})}")
            pub = unb64u(k.get("public_key"))
            if len(pub) != PUB_LEN[k["alg"]]:
                raise KELError(f"{k['alg']} public key has the wrong length")
            kid = compute_kid(k["alg"], pub)
            if k.get("kid") != kid:
                raise KELError(f"key id {k.get('kid')!r} does not match its public key")
            have = self._by_kid.get(kid)
            if have and have[0] != producer:
                raise KELError(f"key {kid} is already trusted for producer {have[0]!r}; refusing to bind it to {producer!r}")
            meta = {}
            for f in ("created", "expires"):
                if f in k:
                    parse_ts(k[f])
                    meta[f] = k[f]
            if "created" in meta and "expires" in meta and meta["expires"] <= meta["created"]:
                raise KELError(f"key {kid} expires before it was created")
            self._by_kid[kid] = (producer, k["alg"], pub)
            if meta:
                self._meta[kid] = meta
            added.append(kid)
        self._add_revoked(doc.get("revoked"))
        return added

    def revoke(self, kid: str, revoked_at: str | None = None, reason: str = "") -> None:
        entry = {"kid": kid}
        if revoked_at:
            entry["revoked_at"] = revoked_at
        if reason:
            entry["reason"] = reason
        self._revoked[kid] = entry

    def is_revoked(self, kid: str) -> dict | None:
        return self._revoked.get(kid)

    def key_meta(self, kid: str) -> dict:
        return dict(self._meta.get(kid, {}))

    def key_problems(self, kid: str, issued_at: str) -> list[str]:
        """Why this key may not sign a bundle issued at `issued_at` (empty if it may)."""
        out = []
        r = self._revoked.get(kid)
        if r:
            out.append(f"key {kid} is revoked" + (f" since {r['revoked_at']}" if r.get("revoked_at") else "")
                       + (f" ({r['reason']})" if r.get("reason") else ""))
        m = self._meta.get(kid, {})
        if "expires" in m and issued_at >= m["expires"]:
            out.append(f"key {kid} expired at {m['expires']}, before the bundle was issued ({issued_at})")
        if "created" in m and issued_at < m["created"]:
            out.append(f"key {kid} was created at {m['created']}, after the bundle's issued_at ({issued_at})")
        return out

    def lookup(self, kid: str) -> tuple[str, str, bytes] | None:
        return self._by_kid.get(kid)

    def producers(self) -> list[str]:
        return sorted({p for p, _, _ in self._by_kid.values()})

    def to_doc(self) -> dict:
        prods: dict[str, list] = {}
        for kid, (p, alg, pub) in sorted(self._by_kid.items()):
            prods.setdefault(p, []).append({"alg": alg, "kid": kid, "public_key": b64u(pub), **self._meta.get(kid, {})})
        doc = {"format": TRUST_FORMAT, "format_version": 2, "producers": prods}
        if self._revoked:
            doc["revoked"] = [self._revoked[k] for k in sorted(self._revoked)]
        return doc


# ------------------------------------------------------------------ replay
class ReplayGuard:
    """Remembers accepted bundles. Rejects a bundle id seen before, a bundle
    older than the newest one already accepted for the same producer, org and
    scope, and a bundle in an older KEL version than one already accepted on
    that stream (no silent downgrade)."""

    def __init__(self, state: dict | None = None):
        state = state or {}
        self.seen: dict[str, str] = dict(state.get("seen", {}))
        self.newest: dict[str, str] = dict(state.get("newest", {}))
        self.versions: dict[str, str] = dict(state.get("versions", {}))

    @staticmethod
    def _key(st: dict) -> str:
        return "|".join([st["producer"]["product"], st["subject"]["org"], st["subject"].get("scope", "")])

    def check(self, st: dict, digest: str) -> list[str]:
        bid = st["bundle_id"]
        if bid in self.seen:
            if self.seen[bid] == digest:
                return [f"replay: bundle {bid} was already accepted"]
            return [f"bundle id {bid} was already used for different content"]
        k = self._key(st)
        newest = self.newest.get(k)
        if newest and st["issued_at"] < newest:
            return [f"replay or rollback: issued {st['issued_at']}, older than the newest accepted bundle "
                    f"({newest}) from {st['producer']['product']} for this org and scope"]
        hv = self.versions.get(k)
        if hv and version_key(st["kel_version"]) < version_key(hv):
            return [f"version downgrade: kel_version {st['kel_version']} after this stream already sent {hv}"]
        return []

    def accept(self, st: dict, digest: str) -> None:
        self.seen[st["bundle_id"]] = digest
        k = self._key(st)
        if st["issued_at"] > self.newest.get(k, ""):
            self.newest[k] = st["issued_at"]
        if version_key(st["kel_version"]) > version_key(self.versions.get(k, "0")):
            self.versions[k] = st["kel_version"]

    def to_state(self) -> dict:
        out = {"seen": dict(sorted(self.seen.items())), "newest": dict(sorted(self.newest.items()))}
        if self.versions:
            out["versions"] = dict(sorted(self.versions.items()))
        return out


# ------------------------------------------------------------------ validation
def _obj(o: Any, where: str, required: tuple, optional: tuple, problems: list[str]) -> bool:
    if not isinstance(o, dict):
        problems.append(f"{where} must be an object")
        return False
    extra = sorted(set(o) - set(required) - set(optional))
    if extra:
        problems.append(f"{where} has unknown field(s) {extra}")
    missing = [k for k in required if k not in o]
    if missing:
        problems.append(f"{where} is missing {missing}")
    return not missing


def _str(v: Any, where: str, problems: list[str], maxlen: int, pattern: re.Pattern | None = None,
         allow_empty: bool = False) -> None:
    if not isinstance(v, str):
        problems.append(f"{where} must be a string")
    elif len(v) > maxlen:
        problems.append(f"{where} is longer than {maxlen} characters")
    elif not v and not allow_empty:
        problems.append(f"{where} is empty")
    elif pattern is not None and not pattern.fullmatch(v):
        problems.append(f"{where} has a bad format: {v[:60]!r}")
    elif pattern is None and _CTRL.search(v):
        problems.append(f"{where} contains control characters")


def _ts_field(v: Any, where: str, problems: list[str], ms: bool = False) -> dt.datetime | None:
    try:
        return parse_ts_ms(v) if ms else parse_ts(v)
    except KELError:
        problems.append(f"{where} is not a UTC timestamp YYYY-MM-DDTHH:MM:SS{'[.mmm]' if ms else ''}Z")
        return None


def _party(o: Any, where: str, types: tuple, problems: list[str], optional: tuple = ("name",)) -> None:
    if _obj(o, where, ("type", "id"), optional, problems):
        if o["type"] not in types:
            problems.append(f"{where}.type must be one of {list(types)}")
        _str(o["id"], f"{where}.id", problems, 200)
        for f in optional:
            if f in o:
                _str(o[f], f"{where}.{f}", problems, 200)


def _thing(o: Any, where: str, problems: list[str]) -> None:
    if _obj(o, where, ("kind", "id"), ("name",), problems):
        _str(o["kind"], f"{where}.kind", problems, 60, _IDENT)
        _str(o["id"], f"{where}.id", problems, 300)
        if "name" in o:
            _str(o["name"], f"{where}.name", problems, 300)


def _fw_ids(ids_: Any, where: str, pattern: re.Pattern, problems: list[str]) -> None:
    if not isinstance(ids_, list) or len(ids_) > MAX_IDS_PER_FRAMEWORK:
        problems.append(f"{where} must be a list of up to {MAX_IDS_PER_FRAMEWORK} ids")
        return
    for x in ids_:
        _str(x, f"{where}[]", problems, 40, pattern)


def _frameworks_check(fw: Any, w: str, version: str, problems: list[str]) -> None:
    if version == "0.1":
        if _obj(fw, f"{w}.frameworks", FRAMEWORK_KEYS, (), problems):
            for k in FRAMEWORK_KEYS:
                _fw_ids(fw[k], f"{w}.frameworks.{k}", _ASI if k == "owasp_asi" else _FWID, problems)
        return
    if not isinstance(fw, dict):
        problems.append(f"{w}.frameworks must be an object")
        return
    if len(fw) > MAX_FRAMEWORK_NAMESPACES:
        problems.append(f"{w}.frameworks has more than {MAX_FRAMEWORK_NAMESPACES} namespaces")
    for k, ids_ in fw.items():
        if not _NS.fullmatch(k):
            problems.append(f"{w}.frameworks namespace {k[:40]!r} must match {_NS.pattern}")
            continue
        _fw_ids(ids_, f"{w}.frameworks.{k}", _ASI if k == "owasp_asi" else _FWID, problems)


def _evidence_check(ev: Any, w: str, problems: list[str]) -> None:
    if not isinstance(ev, list) or len(ev) > MAX_EVIDENCE_PER_RECORD:
        problems.append(f"{w}.evidence must be a list of up to {MAX_EVIDENCE_PER_RECORD} items")
        return
    for j, e in enumerate(ev):
        we = f"{w}.evidence[{j}]"
        if _obj(e, we, ("name", "sha256", "size", "media_type"), (), problems):
            _str(e["name"], f"{we}.name", problems, 200)
            _str(e["sha256"], f"{we}.sha256", problems, 64, _HEX64)
            _str(e["media_type"], f"{we}.media_type", problems, 100)
            if not isinstance(e["size"], int) or isinstance(e["size"], bool) or not 0 <= e["size"] <= MAX_EVIDENCE_FILE_BYTES:
                problems.append(f"{we}.size must be an integer 0..{MAX_EVIDENCE_FILE_BYTES}")


def _data_check(r: dict, w: str, problems: list[str]) -> None:
    if "data" in r:
        if not isinstance(r["data"], dict):
            problems.append(f"{w}.data must be an object")
        else:
            try:
                if len(canonical_json(r["data"])) > MAX_DATA_BYTES:
                    problems.append(f"{w}.data is larger than {MAX_DATA_BYTES} bytes")
            except KELError as exc:
                problems.append(f"{w}.data: {exc}")


_CC_REQ = ("record_id", "control_id", "title", "result", "ran_at", "actor", "target", "frameworks", "evidence",
           "summary")
_AR_REQ = ("record_id", "kind", "ran_at", "actor", "on_behalf_of", "resource", "action", "decision", "outcome",
           "correlation_id", "rule_version", "frameworks", "evidence", "summary")
_AR_OPT = ("title", "control_id", "severity", "data", "args_sha256", "policy_ref", "enforcement_point", "parent_id")


def _record(r: Any, i: int, problems: list[str], ids: set, version: str = "0.1") -> None:
    w = f"records[{i}]"
    if not isinstance(r, dict):
        problems.append(f"{w} must be an object")
        return
    v02 = version != "0.1"
    kind = r.get("kind") if v02 else "control_check"
    if v02 and kind not in RECORD_KINDS:
        problems.append(f"{w}.kind must be one of {list(RECORD_KINDS)}")
        return
    if kind == "action_receipt":
        if not _obj(r, w, _AR_REQ, _AR_OPT, problems):
            return
    elif v02:
        if not _obj(r, w, _CC_REQ + ("kind", "rule_version"), ("severity", "data", "correlation_id"), problems):
            return
    elif not _obj(r, w, _CC_REQ, ("severity", "data"), problems):
        return
    _str(r["record_id"], f"{w}.record_id", problems, 120, _IDENT)
    if isinstance(r["record_id"], str):
        if r["record_id"] in ids:
            problems.append(f"{w}.record_id {r['record_id']!r} is not unique")
        ids.add(r["record_id"])
    if "control_id" in r:
        _str(r["control_id"], f"{w}.control_id", problems, 120, _IDENT)
    if "title" in r:
        _str(r["title"], f"{w}.title", problems, 300)
    _str(r["summary"], f"{w}.summary", problems, 2000, allow_empty=True)
    if "result" in r and r["result"] not in RESULTS:
        problems.append(f"{w}.result must be one of {list(RESULTS)}")
    if "severity" in r and r["severity"] not in SEVERITIES:
        problems.append(f"{w}.severity must be one of {list(SEVERITIES)}")
    _ts_field(r["ran_at"], f"{w}.ran_at", problems, ms=v02)
    _party(r["actor"], f"{w}.actor", ACTOR_TYPES_V02 if v02 else ACTOR_TYPES, problems,
           ("name", "platform") if v02 else ("name",))
    if "target" in r:
        _thing(r["target"], f"{w}.target", problems)
    if v02:
        _str(r["rule_version"], f"{w}.rule_version", problems, 80)
        if "correlation_id" in r:
            _str(r["correlation_id"], f"{w}.correlation_id", problems, 128, _CORR)
    if kind == "action_receipt":
        if r["on_behalf_of"] is not None:
            _party(r["on_behalf_of"], f"{w}.on_behalf_of", PRINCIPAL_TYPES, problems)
        _thing(r["resource"], f"{w}.resource", problems)
        _str(r["action"], f"{w}.action", problems, 120, _IDENT)
        if r["decision"] not in DECISIONS:
            problems.append(f"{w}.decision must be one of {list(DECISIONS)}")
        if r["outcome"] not in OUTCOMES:
            problems.append(f"{w}.outcome must be one of {list(OUTCOMES)}")
        if "args_sha256" in r:
            _str(r["args_sha256"], f"{w}.args_sha256", problems, 64, _HEX64)
        if "policy_ref" in r:
            _str(r["policy_ref"], f"{w}.policy_ref", problems, 300)
        if "enforcement_point" in r:
            _party(r["enforcement_point"], f"{w}.enforcement_point", ACTOR_TYPES_V02, problems)
        if "parent_id" in r:
            _str(r["parent_id"], f"{w}.parent_id", problems, 128, _CORR)
    _frameworks_check(r["frameworks"], w, version, problems)
    _evidence_check(r["evidence"], w, problems)
    _data_check(r, w, problems)


def validate_statement(st: Any) -> list[str]:
    """Strict schema check. Unknown fields are errors, so a newer or older
    format cannot slip through as this one."""
    p: list[str] = []
    if not _obj(st, "statement", ("kel_version", "bundle_id", "issued_at", "expires_at", "producer", "subject",
                                  "previous", "records"), (), p):
        return p
    version = st["kel_version"]
    if version not in SUPPORTED_VERSIONS:
        p.append(f"statement.kel_version {str(version)[:20]!r} is not supported (supported: {list(SUPPORTED_VERSIONS)})")
        version = KEL_VERSION
    _str(st["bundle_id"], "statement.bundle_id", p, 36, _BUNDLE_ID)
    issued = _ts_field(st["issued_at"], "statement.issued_at", p)
    expires = _ts_field(st["expires_at"], "statement.expires_at", p)
    if issued and expires:
        if expires <= issued:
            p.append("statement.expires_at must be after issued_at")
        elif expires - issued > dt.timedelta(days=MAX_VALIDITY_DAYS):
            p.append(f"statement validity is longer than {MAX_VALIDITY_DAYS} days")
    if _obj(st["producer"], "statement.producer", ("product", "version"), ("instance",), p):
        _str(st["producer"]["product"], "statement.producer.product", p, 40, _PRODUCT)
        _str(st["producer"]["version"], "statement.producer.version", p, 40)
        if "instance" in st["producer"]:
            _str(st["producer"]["instance"], "statement.producer.instance", p, 120)
    if _obj(st["subject"], "statement.subject", ("org",), ("scope",), p):
        _str(st["subject"]["org"], "statement.subject.org", p, 200)
        if "scope" in st["subject"]:
            _str(st["subject"]["scope"], "statement.subject.scope", p, 200)
    if st["previous"] is not None:
        _str(st["previous"], "statement.previous", p, 64, _HEX64)
    recs = st["records"]
    if not isinstance(recs, list) or not 1 <= len(recs) <= MAX_RECORDS:
        p.append(f"statement.records must be a list of 1..{MAX_RECORDS} records")
    else:
        ids: set = set()
        for i, r in enumerate(recs):
            _record(r, i, p, ids, version)
            if len(p) > 50:
                p.append("too many problems; stopped")
                break
    if not p:
        try:
            canonical_json(st)
        except KELError as exc:
            p.append(f"statement: {exc}")
    return p


# ------------------------------------------------------------------ verifying
class VerifyResult:
    def __init__(self, problems: list[str], statement: dict | None, digest: str | None, warnings: list[str]):
        self.problems = problems
        self.statement = statement
        self.digest = digest
        self.warnings = warnings

    @property
    def ok(self) -> bool:
        return not self.problems

    def to_dict(self) -> dict:
        st = self.statement or {}
        return {"ok": self.ok, "problems": self.problems, "warnings": self.warnings, "digest": self.digest,
                "bundle_id": st.get("bundle_id"), "producer": (st.get("producer") or {}).get("product")}


def _check_signatures(st: dict, sigs: Any, trust: TrustStore, problems: list[str]) -> None:
    product = st["producer"]["product"]
    version = st["kel_version"]
    payload = canonical_json(st)
    good = set()
    if not isinstance(sigs, list) or not sigs or len(sigs) > 8:
        problems.append("signatures must be a list of 1..8 entries")
        return
    for s in sigs:
        if not isinstance(s, dict) or set(s) != {"alg", "kid", "sig"}:
            problems.append("malformed signature entry")
            continue
        kid, alg = s["kid"], s["alg"]
        known = trust.lookup(kid) if isinstance(kid, str) else None
        if known is None:
            problems.append(f"signature by a key that is not trusted: {str(kid)[:60]!r}")
            continue
        kprod, kalg, pub = known
        if kprod != product:
            problems.append(f"wrong producer key: {kid} is trusted for {kprod!r}, but the bundle claims {product!r}")
            continue
        if alg != kalg:
            problems.append(f"signature algorithm {str(alg)[:20]!r} does not match key {kid} ({kalg})")
            continue
        kp = trust.key_problems(kid, st["issued_at"])
        if kp:
            problems.extend(kp)
            continue
        try:
            sig = unb64u(s["sig"])
        except ValueError:
            problems.append(f"{alg} signature is not canonical base64url")
            continue
        if len(sig) != SIG_LEN[alg]:
            problems.append(f"{alg} signature has the wrong length")
            continue
        if _verify_raw(alg, pub, signing_message(payload, alg, kid, "statement", version), sig):
            good.add(alg)
        else:
            problems.append(f"{alg} signature does not verify (bundle changed or forged)")
    for alg in REQUIRED_ALGS:
        if alg not in good:
            problems.append(f"no valid {alg} signature (KEL requires Ed25519 AND ML-DSA-65)")


def _check_evidence(st: dict, evidence_dir: str, problems: list[str], warnings: list[str], require: bool) -> None:
    for r in st["records"]:
        for e in r["evidence"]:
            p = os.path.join(evidence_dir, e["sha256"])
            if not os.path.isfile(p):
                (problems if require else warnings).append(f"evidence {e['name']} ({e['sha256'][:12]}...) not supplied")
                continue
            if os.path.getsize(p) != e["size"]:
                problems.append(f"evidence {e['name']}: size differs from the signed size")
                continue
            h = hashlib.sha256()
            with open(p, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            if h.hexdigest() != e["sha256"]:
                problems.append(f"evidence {e['name']}: content does not match the signed SHA-256")


def verify_bundle(raw: bytes, trust: TrustStore, *, now: dt.datetime | None = None,
                  replay: ReplayGuard | None = None, evidence_dir: str | None = None,
                  require_evidence: bool = False, accept_versions: tuple = SUPPORTED_VERSIONS,
                  min_version: str | None = None) -> VerifyResult:
    """Verify one bundle offline. `raw` is the file's bytes. Never raises on bad input.

    Version negotiation: only versions in `accept_versions` (default: every
    version this library knows) are accepted, and none older than
    `min_version`. Each version signs under its own domain string, so a
    signature never verifies as another version."""
    problems: list[str] = []
    warnings: list[str] = []
    if not isinstance(raw, (bytes, bytearray)):
        return VerifyResult(["bundle must be bytes"], None, None, warnings)
    if len(raw) > MAX_BUNDLE_BYTES:
        return VerifyResult([f"bundle is larger than {MAX_BUNDLE_BYTES} bytes"], None, None, warnings)
    try:
        doc = strict_loads(raw)
    except (KELError, ValueError, RecursionError) as exc:
        return VerifyResult([f"not valid KEL JSON: {str(exc)[:120]}"], None, None, warnings)
    if not isinstance(doc, dict):
        return VerifyResult(["bundle must be a JSON object"], None, None, warnings)
    if doc.get("kel") != KEL_MAGIC:
        return VerifyResult(["not a Keelhold Evidence Link bundle"], None, None, warnings)
    accepted = [v for v in accept_versions if v in SUPPORTED_VERSIONS]
    if doc.get("kel_version") not in accepted:
        return VerifyResult([f"unsupported or downgraded kel_version {str(doc.get('kel_version'))[:20]!r} "
                             f"(supported: {accepted})"], None, None, warnings)
    if min_version and version_key(doc["kel_version"]) < version_key(min_version):
        return VerifyResult([f"kel_version {doc['kel_version']} is older than the minimum {min_version} this "
                             f"verifier requires (downgrade refused)"], None, None, warnings)
    extra = sorted(set(doc) - {"kel", "kel_version", "statement", "signatures"})
    if extra:
        problems.append(f"bundle has unknown field(s) {extra}")
    st = doc.get("statement")
    sp = validate_statement(st)
    if sp:
        return VerifyResult(problems + sp, None, None, warnings)
    if st["kel_version"] != doc["kel_version"]:
        problems.append("outer kel_version does not match the signed statement (downgrade attempt)")
    digest = statement_digest(st)
    _check_signatures(st, doc.get("signatures"), trust, problems)
    now = now or dt.datetime.now(dt.timezone.utc)
    if parse_ts(st["issued_at"]) > now + dt.timedelta(seconds=CLOCK_SKEW_SECONDS):
        problems.append(f"issued_at {st['issued_at']} is in the future")
    if parse_ts(st["expires_at"]) <= now:
        problems.append(f"expired at {st['expires_at']} (verify with --at <time> to check as of an earlier date)")
    if evidence_dir:
        _check_evidence(st, evidence_dir, problems, warnings, require_evidence)
    if replay is not None and not problems:
        problems.extend(replay.check(st, digest))
    return VerifyResult(problems, st, digest, warnings)


BLOB_SIG_FIELDS = frozenset({"format", "format_version", "kel_version", "producer", "name", "sha256", "signatures"})
BLOB_SIG_FORMAT_VERSIONS = (1,)
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _is_text(s: Any) -> bool:
    if not isinstance(s, str):
        return False
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def verify_blob(data: bytes, sigdoc: Any, trust: TrustStore, producer: str, *, at: str | None = None) -> list[str]:
    """Verify a detached `kel-blob-signature` over `data`. Returns a list of problems (empty = valid).

    Since library 0.2.2 a key's published `created` and `expires` times are honoured. A blob signature
    carries no time of its own, so the keys must be valid at `at` (a KEL timestamp; default: now). Pass
    the time the signed content itself states when it has one, the way a bundle is judged by `issued_at`.

    Since library 0.2.1 the document's shape is checked before any cryptography: exact field set,
    `format_version` (an unknown major version is refused), a list of 1..8 well-formed signature
    entries, canonical base64url signatures of the exact length for their algorithm, and both hybrid
    halves (Ed25519 AND ML-DSA-65). Malformed input yields a clear problem, never an exception."""
    if not isinstance(sigdoc, dict) or sigdoc.get("format") != BLOB_SIG_FORMAT:
        return ["not a kel-blob-signature document"]
    if not _is_text(producer):
        return ["the producer to verify for is not valid Unicode text"]
    fv = sigdoc.get("format_version")
    if not isinstance(fv, int) or isinstance(fv, bool):
        return ["blob signature format_version is missing or not an integer"]
    if fv not in BLOB_SIG_FORMAT_VERSIONS:
        shown = fv if -10**6 < fv < 10**6 else "(a number too large to print)"    # str() of a huge int raises
        return [f"unsupported blob signature format_version {shown} (this verifier knows "
                f"{', '.join(map(str, BLOB_SIG_FORMAT_VERSIONS))})"]
    extra, missing = set(sigdoc) - BLOB_SIG_FIELDS, BLOB_SIG_FIELDS - set(sigdoc)
    if missing:
        return [f"blob signature is missing field(s): {', '.join(sorted(missing))}"]
    if extra:
        names = ", ".join(sorted(ascii(x[:40]) if isinstance(x, str) else "(not text)" for x in extra))
        return [f"blob signature has unknown field(s): {names}"]
    version = sigdoc["kel_version"]
    if version not in SUPPORTED_VERSIONS:
        return ["unsupported kel_version in blob signature"]
    if sigdoc["producer"] != producer:
        named = sigdoc["producer"][:40] if isinstance(sigdoc["producer"], str) else "(not text)"
        return [f"blob signature names producer {named!r}, expected {producer[:40]!r}"]
    name = sigdoc["name"]
    if not isinstance(name, str) or not name or len(name) > 200 or _CTRL.search(name):
        return ["blob signature name must be a non-empty string of at most 200 characters"]
    if not _is_text(name):    # a lone surrogate cannot be hashed or signed, so it cannot be a signed name
        return ["blob signature name is not valid Unicode text"]
    try:
        if at is None:
            at = ts()
        else:
            parse_ts(at)    # checked, then compared as given: re-printing a year below 1000 drops its zeros on some systems
    except KELError as exc:
        return [f"blob signature cannot be dated: {exc}"]
    if not isinstance(sigdoc["sha256"], str) or not _HEX64.fullmatch(sigdoc["sha256"]):
        return ["blob signature sha256 must be 64 lowercase hex characters"]
    if sigdoc["sha256"] != sha256_hex(data):
        return ["signed file changed: SHA-256 differs"]
    sigs = sigdoc["signatures"]
    if not isinstance(sigs, list) or not sigs or len(sigs) > 8:
        return ["blob signatures must be a list of 1..8 entries"]
    problems: list[str] = []
    payload = canonical_json({"name": name, "producer": producer, "sha256": sha256_hex(data)})
    good = set()
    for s in sigs:
        if not isinstance(s, dict) or set(s) != {"alg", "kid", "sig"} or not all(isinstance(v, str) for v in s.values()):
            problems.append("malformed blob signature entry (needs string alg, kid, sig)")
            continue
        if s["alg"] not in REQUIRED_ALGS:
            problems.append(f"unsupported blob signature algorithm {s['alg'][:20]!r}")
            continue
        known = trust.lookup(s["kid"])
        if not known or known[0] != producer or known[1] != s["alg"]:
            problems.append("blob signature by a key not trusted for this producer")
            continue
        if trust.is_revoked(s["kid"]):
            problems.append(f"blob signature by revoked key {s['kid']}")
            continue
        meta = trust.key_meta(s["kid"])
        if "expires" in meta and at >= meta["expires"]:
            problems.append(f"blob signature by key {s['kid']}, which expired at {meta['expires']} (checked as of {at})")
            continue
        if "created" in meta and at < meta["created"]:
            problems.append(f"blob signature by key {s['kid']}, which was created at {meta['created']} (checked as of {at})")
            continue
        try:
            sig = unb64u(s["sig"])
        except ValueError:
            problems.append(f"{s['alg']} blob signature is not canonical base64url")
            continue
        if len(sig) != SIG_LEN[s["alg"]]:
            problems.append(f"{s['alg']} blob signature has the wrong length")
            continue
        if _verify_raw(known[1], known[2], signing_message(payload, known[1], s["kid"], "blob", version), sig):
            good.add(known[1])
        else:
            problems.append(f"{known[1]} blob signature does not verify")
    for alg in REQUIRED_ALGS:
        if alg not in good:
            problems.append(f"no valid {alg} blob signature (KEL requires Ed25519 AND ML-DSA-65)")
    return problems


# ------------------------------------------------------------------ chains
def _stream(st: dict) -> str:
    return "|".join([st["producer"]["product"], st["subject"]["org"], st["subject"].get("scope", "")])


def verify_chain(statements: list[dict], *, ordered: bool = False, require_genesis: bool = False) -> dict:
    """Check the `previous` hash links across verified statements.

    Statements are grouped into streams (producer, org, scope). Within a stream
    every statement must link to another one in the set, except one start.
    Reports: a missing link (a bundle was deleted or withheld), a second start
    (the chain was restarted), a fork (two statements claim the same
    predecessor), time going backwards along the chain, and, with
    `ordered=True`, input that is not in chain order (reordering). With
    `require_genesis=True` the start must have `previous: null`.
    Returns {"ok", "problems", "notes", "streams": {stream: {...}}}."""
    problems: list[str] = []
    notes: list[str] = []
    streams: dict[str, list] = {}
    for i, st in enumerate(statements):
        streams.setdefault(_stream(st), []).append((i, st, statement_digest(st)))
    out: dict[str, dict] = {}
    for key, items in sorted(streams.items()):
        by_digest: dict[str, tuple[int, dict]] = {}
        for i, st, d in items:
            if d in by_digest:
                problems.append(f"{key}: bundle {st['bundle_id']} appears more than once")
                continue
            by_digest[d] = (i, st)
        children: dict[str, list] = {}
        roots = []
        for d, (i, st) in by_digest.items():
            prev = st["previous"]
            if prev is not None and prev in by_digest:
                children.setdefault(prev, []).append(d)
            else:
                roots.append(d)
        # the start is the earliest genesis (previous=null) if there is one, else the earliest root
        roots.sort(key=lambda d: (by_digest[d][1]["previous"] is not None, by_digest[d][1]["issued_at"], d))
        for parent, kids in sorted(children.items()):
            if len(kids) > 1:
                ids = sorted(by_digest[k][1]["bundle_id"] for k in kids)
                problems.append(f"{key}: fork: {len(kids)} bundles ({', '.join(ids)}) link to the same previous "
                                f"bundle {by_digest[parent][1]['bundle_id']}")
        for d in roots[1:]:
            st = by_digest[d][1]
            if st["previous"] is None:
                problems.append(f"{key}: chain restarted: {st['bundle_id']} has previous=null although earlier "
                                f"bundles exist (history may have been deleted or forked)")
            else:
                problems.append(f"{key}: missing link: {st['bundle_id']} points to previous {st['previous'][:16]}..., "
                                f"which is not present (a bundle was deleted or withheld)")
        start = roots[0] if roots else None
        if start is not None and by_digest[start][1]["previous"] is not None:
            msg = (f"{key}: chain starts at {by_digest[start][1]['bundle_id']}, whose previous bundle is not present")
            (problems if require_genesis else notes).append(msg)
        # walk the main line
        order, d, seen = [], start, set()
        while d is not None and d not in seen:
            seen.add(d)
            order.append(d)
            kids = sorted(children.get(d, []), key=lambda k: (by_digest[k][1]["issued_at"], k))
            d = kids[0] if kids else None
        for a, b in zip(order, order[1:]):
            if by_digest[b][1]["issued_at"] < by_digest[a][1]["issued_at"]:
                problems.append(f"{key}: {by_digest[b][1]['bundle_id']} is issued before its predecessor "
                                f"{by_digest[a][1]['bundle_id']} (reordered or back-dated)")
        if ordered:
            idx = [by_digest[x][0] for x in order]
            if idx != sorted(idx):
                problems.append(f"{key}: bundles are not in chain order (reordered)")
        out[key] = {"length": len(by_digest), "linked": len(order),
                    "start": by_digest[start][1]["bundle_id"] if start else None,
                    "head": by_digest[order[-1]][1]["bundle_id"] if order else None,
                    "head_digest": order[-1] if order else None}
    return {"ok": not problems, "problems": problems, "notes": notes, "streams": out}


def read_bundle(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(MAX_BUNDLE_BYTES + 1)


# ------------------------------------------------------------------ standalone CLI
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="kel-verify", description="Verify Keelhold Evidence Link bundles offline.")
    ap.add_argument("bundles", nargs="+")
    ap.add_argument("--trust", required=True, help="kel-trust.json or a producer's kel-public-keys.json")
    ap.add_argument("--evidence", help="folder of evidence files named by SHA-256")
    ap.add_argument("--require-evidence", action="store_true")
    ap.add_argument("--at", help="verify as of this UTC time (YYYY-MM-DDTHH:MM:SSZ), e.g. the package date")
    ap.add_argument("--min-version", choices=SUPPORTED_VERSIONS, help="refuse bundles older than this KEL version")
    ap.add_argument("--chain", action="store_true",
                    help="also check the previous-bundle links across the given bundles, in the order given")
    ap.add_argument("--require-genesis", action="store_true", help="with --chain: each stream must start at "
                    "a bundle with previous=null")
    a = ap.parse_args(argv)
    try:
        trust = TrustStore.load(a.trust)
        now = parse_ts(a.at) if a.at else None
    except (KELError, ValueError, OSError, RecursionError) as exc:
        print(f"error: {exc}")
        return 2
    seen: dict[str, str] = {}
    good: list[dict] = []
    bad = 0
    for path in a.bundles:
        try:
            raw = read_bundle(path)
        except OSError as exc:
            print(f"FAIL {path}: {exc}")
            bad += 1
            continue
        r = verify_bundle(raw, trust, now=now, evidence_dir=a.evidence, require_evidence=a.require_evidence,
                          min_version=a.min_version)
        if r.ok and r.statement["bundle_id"] in seen:
            r.problems.append(f"duplicate bundle id {r.statement['bundle_id']} (also in {seen[r.statement['bundle_id']]})")
        if r.ok:
            seen[r.statement["bundle_id"]] = path
            st = r.statement
            good.append(st)
            print(f"OK   {path}: {st['producer']['product']} {st['producer']['version']}, KEL {st['kel_version']}, "
                  f"{len(st['records'])} record(s), issued {st['issued_at']}, Ed25519 + ML-DSA-65 valid")
        else:
            bad += 1
            print(f"FAIL {path}:")
            for p in r.problems[:20]:
                print(f"     - {p}")
        for w in r.warnings[:10]:
            print(f"     note: {w}")
    print(f"{len(a.bundles) - bad} of {len(a.bundles)} bundle(s) verified")
    if a.chain:
        c = verify_chain(good, ordered=True, require_genesis=a.require_genesis)
        for p in c["problems"]:
            print(f"CHAIN FAIL {p}")
        for n in c["notes"]:
            print(f"chain note: {n}")
        for k, v in c["streams"].items():
            print(f"chain {k}: {v['linked']} of {v['length']} bundle(s) linked, head {v['head']}")
        if not c["ok"]:
            return 1
    return 0 if bad == 0 else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
