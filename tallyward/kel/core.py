# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
# Keelhold Evidence Link (KEL) reference library and offline verifier, licensed under the
# Apache License 2.0 (https://www.apache.org/licenses/LICENSE-2.0). Products vendor this file
# unchanged (see VENDORING.md); every vendored copy is a copy of this Apache-2.0 library and
# stays under Apache-2.0, whatever the licence of the product that contains it.
"""Keelhold Evidence Link (KEL) v0.1: reference library and offline verifier.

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

Run it directly to verify bundles offline:

    python core.py --trust trust.json bundle.kel.json [more.kel.json ...]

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

KEL_LIB_VERSION = "0.1.1"
KEL_MAGIC = "keelhold-evidence-link"
KEL_VERSION = "0.1"
SUPPORTED_VERSIONS = ("0.1",)
DOMAIN = "keelhold-evidence-link/v0.1"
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

_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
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


def signing_message(payload: bytes, alg: str, kid: str, purpose: str = "statement") -> bytes:
    return "\n".join([DOMAIN, purpose, alg, kid, hashlib.sha512(payload).hexdigest()]).encode("ascii")


class Signer:
    """A local private key. Swap for a KMS/HSM signer with the same two methods."""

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
    def from_pem(cls, pem: bytes) -> "Signer":
        _, serialization, ed25519, mldsa = _crypto()
        k = serialization.load_pem_private_key(pem, password=None)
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

    def pem(self) -> bytes:
        _, serialization, _, _ = _crypto()
        return self._k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())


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


def public_keys_doc(signers: list[Signer], producer: str) -> dict:
    if not _PRODUCT.fullmatch(producer or ""):
        raise KELError(f"bad producer name {producer!r} (lowercase letters, digits, '-'; up to 40)")
    return {"format": KEYS_FORMAT, "format_version": 1, "producer": producer,
            "keys": [{"alg": s.alg, "kid": s.kid, "public_key": b64u(s.public_raw())} for s in signers]}


KEY_FILES = {"Ed25519": "ed25519.pem", "ML-DSA-65": "mldsa65.pem"}
PUBLIC_FILE = "kel-public-keys.json"


def keygen(key_dir: str, producer: str) -> dict[str, str]:
    """Write ed25519.pem, mldsa65.pem and kel-public-keys.json. Never overwrites."""
    os.makedirs(key_dir, exist_ok=True)
    paths = {a: os.path.join(key_dir, f) for a, f in KEY_FILES.items()}
    paths["public"] = os.path.join(key_dir, PUBLIC_FILE)
    for p in paths.values():
        if os.path.exists(p):
            raise FileExistsError(f"{p} exists; KEL never overwrites keys")
    signers = [Signer.generate(a) for a in REQUIRED_ALGS]
    doc = public_keys_doc(signers, producer)
    for s in signers:
        fd = os.open(paths[s.alg], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(s.pem())
    with open(paths["public"], "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    return paths


def load_signers(key_dir: str) -> list[Signer]:
    """Load both private keys. Works with any key folder that holds ed25519.pem
    and mldsa65.pem (the layout keydue and agent-ledger already use)."""
    out = []
    for alg in REQUIRED_ALGS:
        p = os.path.join(key_dir, KEY_FILES[alg])
        if not os.path.exists(p):
            raise KELError(f"{p} missing: KEL needs both an Ed25519 and an ML-DSA-65 key")
        with open(p, "rb") as fh:
            s = Signer.from_pem(fh.read(64 * 1024))
        if s.alg != alg:
            raise KELError(f"{p} holds a {s.alg} key, expected {alg}")
        out.append(s)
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
    """Parse JSON, rejecting duplicate keys, NaN/Infinity and floats."""
    return json.loads(raw, object_pairs_hook=_no_dupes, parse_constant=_reject_constant, parse_float=_reject_float)


def dumps(obj: Any) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


# ------------------------------------------------------------------ time
def ts(t: dt.datetime | None = None) -> str:
    t = t or dt.datetime.now(dt.timezone.utc)
    return t.astimezone(dt.timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(s: str) -> dt.datetime:
    if not isinstance(s, str) or not _TS.fullmatch(s):
        raise KELError(f"bad timestamp {s!r} (want YYYY-MM-DDTHH:MM:SSZ)")
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


# ------------------------------------------------------------------ building
def evidence_ref(name: str, data: bytes, media_type: str = "application/json") -> dict:
    return {"name": name, "sha256": sha256_hex(data), "size": len(data), "media_type": media_type}


def make_record(control_id: str, title: str, result: str, *, frameworks: dict | None = None,
                actor: dict | None = None, target: dict | None = None, evidence: list | None = None,
                summary: str = "", data: dict | None = None, ran_at: str | None = None,
                severity: str | None = None, record_id: str | None = None) -> dict:
    fw = {k: list((frameworks or {}).get(k, [])) for k in FRAMEWORK_KEYS}
    rec = {
        "record_id": record_id or f"rec-{secrets.token_hex(8)}",
        "control_id": control_id,
        "title": title,
        "result": result,
        "ran_at": ran_at or ts(),
        "actor": actor or {"type": "tool", "id": "unknown"},
        "target": target or {"kind": "organization", "id": "unknown"},
        "frameworks": fw,
        "evidence": list(evidence or []),
        "summary": summary,
    }
    if severity is not None:
        rec["severity"] = severity
    if data is not None:
        rec["data"] = data
    return rec


def new_statement(*, product: str, version: str, org: str, records: list[dict], scope: str | None = None,
                  previous: str | None = None, validity_days: int = 90, issued_at: dt.datetime | None = None,
                  instance: str | None = None) -> dict:
    issued = (issued_at or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    producer = {"product": product, "version": version}
    if instance:
        producer["instance"] = instance
    subject = {"org": org}
    if scope:
        subject["scope"] = scope
    return {
        "kel_version": KEL_VERSION,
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


def sign_bundle(statement: dict, signers: list[Signer]) -> dict:
    problems = validate_statement(statement)
    if problems:
        raise KELError("statement is not valid KEL: " + "; ".join(problems[:5]))
    algs = sorted(s.alg for s in signers)
    if algs != sorted(REQUIRED_ALGS):
        raise KELError("KEL needs exactly one Ed25519 and one ML-DSA-65 signer")
    payload = canonical_json(statement)
    sigs = [{"alg": s.alg, "kid": s.kid, "sig": b64u(s.sign(signing_message(payload, s.alg, s.kid)))}
            for s in signers]
    return {"kel": KEL_MAGIC, "kel_version": statement["kel_version"], "statement": statement, "signatures": sigs}


def sign_blob(data: bytes, signers: list[Signer], producer: str, name: str) -> dict:
    """Detached hybrid signature over any file (used for package checksum files)."""
    payload = canonical_json({"name": name, "producer": producer, "sha256": sha256_hex(data)})
    return {"format": BLOB_SIG_FORMAT, "format_version": 1, "kel_version": KEL_VERSION, "producer": producer,
            "name": name, "sha256": sha256_hex(data),
            "signatures": [{"alg": s.alg, "kid": s.kid,
                            "sig": b64u(s.sign(signing_message(payload, s.alg, s.kid, "blob")))} for s in signers]}


# ------------------------------------------------------------------ trust
class TrustStore:
    """Which public keys are trusted, and for which producer. A key trusted for
    one producer is never accepted for another."""

    def __init__(self):
        self._by_kid: dict[str, tuple[str, str, bytes]] = {}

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
            t.add_keys_doc({"format": KEYS_FORMAT, "format_version": 1, "producer": producer, "keys": keys})
        return t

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
            pub = unb64u(k.get("public_key"))
            if len(pub) != PUB_LEN[k["alg"]]:
                raise KELError(f"{k['alg']} public key has the wrong length")
            kid = compute_kid(k["alg"], pub)
            if k.get("kid") != kid:
                raise KELError(f"key id {k.get('kid')!r} does not match its public key")
            have = self._by_kid.get(kid)
            if have and have[0] != producer:
                raise KELError(f"key {kid} is already trusted for producer {have[0]!r}; refusing to bind it to {producer!r}")
            self._by_kid[kid] = (producer, k["alg"], pub)
            added.append(kid)
        return added

    def lookup(self, kid: str) -> tuple[str, str, bytes] | None:
        return self._by_kid.get(kid)

    def producers(self) -> list[str]:
        return sorted({p for p, _, _ in self._by_kid.values()})

    def to_doc(self) -> dict:
        prods: dict[str, list] = {}
        for kid, (p, alg, pub) in sorted(self._by_kid.items()):
            prods.setdefault(p, []).append({"alg": alg, "kid": kid, "public_key": b64u(pub)})
        return {"format": TRUST_FORMAT, "format_version": 1, "producers": prods}


# ------------------------------------------------------------------ replay
class ReplayGuard:
    """Remembers accepted bundles. Rejects a bundle id seen before, and a bundle
    older than the newest one already accepted for the same producer, org and scope."""

    def __init__(self, state: dict | None = None):
        state = state or {}
        self.seen: dict[str, str] = dict(state.get("seen", {}))
        self.newest: dict[str, str] = dict(state.get("newest", {}))

    @staticmethod
    def _key(st: dict) -> str:
        return "|".join([st["producer"]["product"], st["subject"]["org"], st["subject"].get("scope", "")])

    def check(self, st: dict, digest: str) -> list[str]:
        bid = st["bundle_id"]
        if bid in self.seen:
            if self.seen[bid] == digest:
                return [f"replay: bundle {bid} was already accepted"]
            return [f"bundle id {bid} was already used for different content"]
        newest = self.newest.get(self._key(st))
        if newest and st["issued_at"] < newest:
            return [f"replay or rollback: issued {st['issued_at']}, older than the newest accepted bundle "
                    f"({newest}) from {st['producer']['product']} for this org and scope"]
        return []

    def accept(self, st: dict, digest: str) -> None:
        self.seen[st["bundle_id"]] = digest
        k = self._key(st)
        if st["issued_at"] > self.newest.get(k, ""):
            self.newest[k] = st["issued_at"]

    def to_state(self) -> dict:
        return {"seen": dict(sorted(self.seen.items())), "newest": dict(sorted(self.newest.items()))}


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


def _ts_field(v: Any, where: str, problems: list[str]) -> dt.datetime | None:
    try:
        return parse_ts(v)
    except KELError:
        problems.append(f"{where} is not a UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
        return None


def _record(r: Any, i: int, problems: list[str], ids: set) -> None:
    w = f"records[{i}]"
    if not _obj(r, w, ("record_id", "control_id", "title", "result", "ran_at", "actor", "target", "frameworks",
                       "evidence", "summary"), ("severity", "data"), problems):
        return
    _str(r["record_id"], f"{w}.record_id", problems, 120, _IDENT)
    if r["record_id"] in ids:
        problems.append(f"{w}.record_id {r['record_id']!r} is not unique")
    ids.add(r["record_id"])
    _str(r["control_id"], f"{w}.control_id", problems, 120, _IDENT)
    _str(r["title"], f"{w}.title", problems, 300)
    _str(r["summary"], f"{w}.summary", problems, 2000, allow_empty=True)
    if r["result"] not in RESULTS:
        problems.append(f"{w}.result must be one of {list(RESULTS)}")
    if "severity" in r and r["severity"] not in SEVERITIES:
        problems.append(f"{w}.severity must be one of {list(SEVERITIES)}")
    _ts_field(r["ran_at"], f"{w}.ran_at", problems)
    if _obj(r["actor"], f"{w}.actor", ("type", "id"), ("name",), problems):
        if r["actor"]["type"] not in ACTOR_TYPES:
            problems.append(f"{w}.actor.type must be one of {list(ACTOR_TYPES)}")
        _str(r["actor"]["id"], f"{w}.actor.id", problems, 200)
        if "name" in r["actor"]:
            _str(r["actor"]["name"], f"{w}.actor.name", problems, 200)
    if _obj(r["target"], f"{w}.target", ("kind", "id"), ("name",), problems):
        _str(r["target"]["kind"], f"{w}.target.kind", problems, 60, _IDENT)
        _str(r["target"]["id"], f"{w}.target.id", problems, 300)
        if "name" in r["target"]:
            _str(r["target"]["name"], f"{w}.target.name", problems, 300)
    fw = r["frameworks"]
    if _obj(fw, f"{w}.frameworks", FRAMEWORK_KEYS, (), problems):
        for k in FRAMEWORK_KEYS:
            ids_ = fw[k]
            if not isinstance(ids_, list) or len(ids_) > MAX_IDS_PER_FRAMEWORK:
                problems.append(f"{w}.frameworks.{k} must be a list of up to {MAX_IDS_PER_FRAMEWORK} ids")
                continue
            for x in ids_:
                _str(x, f"{w}.frameworks.{k}[]", problems, 40, _ASI if k == "owasp_asi" else _FWID)
    ev = r["evidence"]
    if not isinstance(ev, list) or len(ev) > MAX_EVIDENCE_PER_RECORD:
        problems.append(f"{w}.evidence must be a list of up to {MAX_EVIDENCE_PER_RECORD} items")
    else:
        for j, e in enumerate(ev):
            we = f"{w}.evidence[{j}]"
            if _obj(e, we, ("name", "sha256", "size", "media_type"), (), problems):
                _str(e["name"], f"{we}.name", problems, 200)
                _str(e["sha256"], f"{we}.sha256", problems, 64, _HEX64)
                _str(e["media_type"], f"{we}.media_type", problems, 100)
                if not isinstance(e["size"], int) or isinstance(e["size"], bool) or not 0 <= e["size"] <= MAX_EVIDENCE_FILE_BYTES:
                    problems.append(f"{we}.size must be an integer 0..{MAX_EVIDENCE_FILE_BYTES}")
    if "data" in r:
        if not isinstance(r["data"], dict):
            problems.append(f"{w}.data must be an object")
        else:
            try:
                if len(canonical_json(r["data"])) > MAX_DATA_BYTES:
                    problems.append(f"{w}.data is larger than {MAX_DATA_BYTES} bytes")
            except KELError as exc:
                problems.append(f"{w}.data: {exc}")


def validate_statement(st: Any) -> list[str]:
    """Strict schema check. Unknown fields are errors, so a newer or older
    format cannot slip through as this one."""
    p: list[str] = []
    if not _obj(st, "statement", ("kel_version", "bundle_id", "issued_at", "expires_at", "producer", "subject",
                                  "previous", "records"), (), p):
        return p
    if st["kel_version"] not in SUPPORTED_VERSIONS:
        p.append(f"statement.kel_version {st['kel_version']!r} is not supported (supported: {list(SUPPORTED_VERSIONS)})")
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
            _record(r, i, p, ids)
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
        try:
            sig = unb64u(s["sig"])
        except ValueError:
            problems.append(f"{alg} signature is not canonical base64url")
            continue
        if len(sig) != SIG_LEN[alg]:
            problems.append(f"{alg} signature has the wrong length")
            continue
        if _verify_raw(alg, pub, signing_message(payload, alg, kid), sig):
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
                  require_evidence: bool = False) -> VerifyResult:
    """Verify one bundle offline. `raw` is the file's bytes. Never raises on bad input."""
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
    if doc.get("kel_version") not in SUPPORTED_VERSIONS:
        return VerifyResult([f"unsupported or downgraded kel_version {str(doc.get('kel_version'))[:20]!r} "
                             f"(supported: {list(SUPPORTED_VERSIONS)})"], None, None, warnings)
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


def verify_blob(data: bytes, sigdoc: Any, trust: TrustStore, producer: str) -> list[str]:
    problems: list[str] = []
    if not isinstance(sigdoc, dict) or sigdoc.get("format") != BLOB_SIG_FORMAT:
        return ["not a kel-blob-signature document"]
    if sigdoc.get("kel_version") not in SUPPORTED_VERSIONS:
        return ["unsupported kel_version in blob signature"]
    if sigdoc.get("producer") != producer:
        return [f"blob signature names producer {str(sigdoc.get('producer'))[:40]!r}, expected {producer!r}"]
    if sigdoc.get("sha256") != sha256_hex(data):
        return ["signed file changed: SHA-256 differs"]
    payload = canonical_json({"name": sigdoc.get("name"), "producer": producer, "sha256": sha256_hex(data)})
    good = set()
    for s in sigdoc.get("signatures") or []:
        known = trust.lookup(s.get("kid")) if isinstance(s, dict) and isinstance(s.get("kid"), str) else None
        if not known or known[0] != producer or known[1] != s.get("alg"):
            problems.append("blob signature by a key not trusted for this producer")
            continue
        try:
            sig = unb64u(s.get("sig"))
        except ValueError:
            problems.append("blob signature is not base64url")
            continue
        if _verify_raw(known[1], known[2], signing_message(payload, known[1], s["kid"], "blob"), sig):
            good.add(known[1])
        else:
            problems.append(f"{known[1]} blob signature does not verify")
    for alg in REQUIRED_ALGS:
        if alg not in good:
            problems.append(f"no valid {alg} blob signature")
    return problems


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
    a = ap.parse_args(argv)
    try:
        trust = TrustStore.load(a.trust)
        now = parse_ts(a.at) if a.at else None
    except (KELError, ValueError, OSError) as exc:
        print(f"error: {exc}")
        return 2
    seen: dict[str, str] = {}
    bad = 0
    for path in a.bundles:
        try:
            raw = read_bundle(path)
        except OSError as exc:
            print(f"FAIL {path}: {exc}")
            bad += 1
            continue
        r = verify_bundle(raw, trust, now=now, evidence_dir=a.evidence, require_evidence=a.require_evidence)
        if r.ok and r.statement["bundle_id"] in seen:
            r.problems.append(f"duplicate bundle id {r.statement['bundle_id']} (also in {seen[r.statement['bundle_id']]})")
        if r.ok:
            seen[r.statement["bundle_id"]] = path
            st = r.statement
            print(f"OK   {path}: {st['producer']['product']} {st['producer']['version']}, {len(st['records'])} record(s), "
                  f"issued {st['issued_at']}, Ed25519 + ML-DSA-65 valid")
        else:
            bad += 1
            print(f"FAIL {path}:")
            for p in r.problems[:20]:
                print(f"     - {p}")
        for w in r.warnings[:10]:
            print(f"     note: {w}")
    print(f"{len(a.bundles) - bad} of {len(a.bundles)} bundle(s) verified")
    return 0 if bad == 0 else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
