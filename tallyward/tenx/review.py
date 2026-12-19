# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""`tallyward review`: a person stands behind every readiness report.

Machine evidence stays machine-made: the KEL bundle is signed by the system key when the scan runs. A reviewer
then signs ONE approval over the report's Merkle root and its conclusion, so one signature covers every evidence
record and the report text, and any later change breaks it. The formats follow the sign-off and sample review
profiles of the Agent Evidence Bundle spec (SPEC sections 17 and 18), applied to a readiness report:

- report root: RFC 9162 Merkle root over one leaf per KEL record (canonical JSON) and one leaf for the report
  body (canonical JSON of the report without its `signoffs`), so editing anything changes the root;
- batch: one signature over a Merkle tree of report items; each report keeps its item and inclusion path;
- delegation policy: the owner signs once which routine reports the system key may seal, for which clients,
  up to which risk, until when. Out of scope (high risk, new client, custom scope, the opinion) waits for a human;
- sample review: each period the sample of policy-sealed reports is fixed by the proof log's head hash that
  day, and the person's review of it is itself signed;
- reviewers (owner, partner) have their own keys in trust.json and must have a signed conflict-of-interest
  declaration on file; nobody may sign for a client they declared a relationship with.

Review folder (`--dir`): trust.json, queue/, approved/, opinions/, audio/, policies/, samples/.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import re
import shutil

from ..kel import core as kel
from ..kel import tlog
from . import readiness

NS = "https://github.com/Keelhold/tallyward/review/v1/"
PRED = {k: NS + k for k in ("approval", "delegation-policy", "policy-revocation", "sample-review", "coi-declaration")}
PT = b"application/vnd.in-toto+json"
RISKS = ("none", "low", "medium", "high", "critical")
ROUTINE, CUSTOM = "routine-readiness", "custom-scope"
TRUST_FORMAT = "tallyward-review-trust"
ROLES = ("owner", "partner")
MAX_OPINION = 3000  # a short opinion, not a second report
OUTLINE = ("What we looked at", "What worries us", "What to fix first")


class ReviewError(ValueError):
    def __init__(self, code: str, msg: str):
        super().__init__(f"{code}: {msg}")
        self.code = code


def now_ts(t: dt.datetime | None = None) -> str:
    return (t or dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as exc:  # pragma: no cover
        raise ReviewError("E_CRYPTO", "signing needs `pip install tallyward[kel]` (cryptography>=44)") from exc
    return InvalidSignature, serialization, ed25519


# ------------------------------------------------------------------ signers
class LocalEd25519Signer:
    """A reviewer's (or the system's) Ed25519 key in a local PEM file.

    Signer interface, for anything that signs reviews: `hint` (the name trust.json knows the key by) and
    `sign(message: bytes) -> bytes`, where message is the DSSE encoding of the statement. A passkey (WebAuthn)
    or hardware-key signer implements the same two members; see docs/REVIEW.md for what its verifier must add.
    """
    kind = "ed25519-local"

    def __init__(self, hint: str, key):
        self.hint, self._k = hint, key

    @classmethod
    def load(cls, path: str, hint: str) -> "LocalEd25519Signer":
        _, serialization, ed25519 = _crypto()
        with open(path, "rb") as fh:
            k = serialization.load_pem_private_key(fh.read(), password=None)
        if not isinstance(k, ed25519.Ed25519PrivateKey):
            raise ReviewError("E_KEY", f"{path} is not an Ed25519 private key")
        return cls(hint, k)

    @staticmethod
    def generate(path: str) -> None:
        _, serialization, ed25519 = _crypto()
        pem = ed25519.Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)

    def public_pem(self) -> str:
        _, serialization, _ = _crypto()
        return self._k.public_key().public_bytes(serialization.Encoding.PEM,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def sign(self, message: bytes) -> bytes:
        return self._k.sign(message)


def _pae(payload: bytes) -> bytes:
    return b"DSSEv1 %d %b %d %b" % (len(PT), PT, len(payload), payload)


def sign_statement(kind: str, predicate: dict, signer, subject: str, digest: str) -> dict:
    st = {"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": subject, "digest": {"sha256": digest}}],
          "predicateType": PRED[kind], "predicate": predicate}
    payload = canon(st)
    return {"dsseEnvelope": {"payload": _b64(payload), "payloadType": PT.decode(),
                             "signatures": [{"sig": _b64(signer.sign(_pae(payload)))}]},
            "publicKey": {"hint": signer.hint}}


def open_statement(doc, kind: str, trust: dict) -> tuple[dict, dict | None, str]:
    """(predicate, reviewer entry or None when a machine key signed, hint); raises ReviewError."""
    InvalidSignature, serialization, _ = _crypto()
    try:
        env, hint = doc["dsseEnvelope"], doc["publicKey"]["hint"]
        if not isinstance(hint, str):
            raise TypeError("hint")
        payload = base64.b64decode(env["payload"], validate=True)
        st = json.loads(payload.decode("utf-8"))
        sigs = [base64.b64decode(s["sig"]) for s in env["signatures"]]
    except (KeyError, TypeError, ValueError, UnicodeDecodeError):
        raise ReviewError("E_SIGNOFF", f"not a signed {kind} file") from None
    if not isinstance(st, dict) or st.get("predicateType") != PRED[kind] or not isinstance(st.get("predicate"), dict):
        raise ReviewError("E_SIGNOFF", f"not a {kind} statement")
    reviewer = trust["reviewers"].get(hint)
    pem = reviewer["key"] if reviewer else trust["keys"].get(hint)
    if not pem:
        raise ReviewError("E_SIGNOFF_KEY", f"key {hint!r} is not a trusted reviewer or machine key")
    key = serialization.load_pem_public_key(pem.encode())
    for s in sigs:
        try:
            key.verify(s, _pae(payload))
            return st["predicate"], reviewer, hint
        except InvalidSignature:
            continue
    raise ReviewError("E_SIGNATURE", f"{kind} signature does not verify with key {hint!r}")


# ------------------------------------------------------------------ trust
def new_trust() -> dict:
    return {"format": TRUST_FORMAT, "format_version": 1, "reviewers": {}, "keys": {}, "revocations": [],
            "declarations": [], "kel_trust": None}


def load_trust(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        t = json.load(fh)
    if not isinstance(t, dict) or t.get("format") != TRUST_FORMAT:
        raise ReviewError("E_TRUST", f"{path} is not a {TRUST_FORMAT} file")
    for k, v in new_trust().items():
        t.setdefault(k, v)
    return t


def save_trust(path: str, trust: dict) -> None:
    _write(path, trust)


def enroll(trust: dict, hint: str, public_pem: str, role: str, *, name: str | None = None,
          reviewer_id: str | None = None) -> None:
    """Add a reviewer key (role owner or partner) or a machine key (role machine). A hint names one key only,
    a key has one hint only and a reviewer id one key only, so one person never counts as two signers."""
    if hint in trust["reviewers"] or hint in trust["keys"]:
        raise ReviewError("E_TRUST", f"key hint {hint!r} is already enrolled")
    raw = _raw_key(public_pem)
    for h, pem in [(h, r["key"]) for h, r in trust["reviewers"].items()] + list(trust["keys"].items()):
        if _raw_key(pem) == raw:
            raise ReviewError("E_TRUST", f"this public key is already enrolled as {h!r}")
    if reviewer_id and any(r["id"] == reviewer_id for r in trust["reviewers"].values()):
        raise ReviewError("E_TRUST", f"reviewer id {reviewer_id!r} is already enrolled with another key")
    if role == "machine":
        trust["keys"][hint] = public_pem
    elif role in ROLES:
        if not name or not reviewer_id:
            raise ReviewError("E_TRUST", "a reviewer needs --name and --id")
        trust["reviewers"][hint] = {"key": public_pem, "id": reviewer_id, "name": name, "role": role}
    else:
        raise ReviewError("E_TRUST", f"role must be owner, partner or machine, not {role!r}")


def _raw_key(pem: str) -> bytes:
    _, serialization, _ = _crypto()
    try:
        return serialization.load_pem_public_key(pem.encode()).public_bytes(serialization.Encoding.Raw,
                                                                           serialization.PublicFormat.Raw)
    except ValueError:
        raise ReviewError("E_TRUST", "not an Ed25519 public key PEM") from None


def set_kel_trust(trust: dict, doc: dict) -> None:
    """Trust these KEL producer keys (a kel-trust or kel-public-keys document) for scan evidence."""
    try:
        kel.TrustStore.from_doc(doc)
    except kel.KELError as exc:
        raise ReviewError("E_TRUST", f"not a KEL trust document: {exc}") from None
    trust["kel_trust"] = doc


def _reviewer(trust: dict, signer) -> dict:
    r = trust["reviewers"].get(signer.hint)
    if not r:
        raise ReviewError("E_SIGNOFF_MACHINE" if signer.hint in trust["keys"] else "E_SIGNOFF_KEY",
                          f"key {signer.hint!r} is not an enrolled human reviewer")
    return r


# ------------------------------------------------------------------ conflicts of interest
def declare(signer, trust: dict, clients: list[dict], time: str | None = None) -> dict:
    """A reviewer's signed list of clients they have a relationship with ([] = none). Latest one counts."""
    r = _reviewer(trust, signer)
    for c in clients:
        if not c.get("client") or not c.get("relationship"):
            raise ReviewError("E_COI", "each declared relationship needs a client and what the relationship is")
    pred = {"reviewer": {"id": r["id"], "kind": "human"}, "clients": clients, "time": time or now_ts()}
    doc = sign_statement("coi-declaration", pred, signer, r["id"], hashlib.sha256(canon(clients)).hexdigest())
    trust["declarations"].append(doc)
    return doc


def conflicts(trust: dict, reviewer_id: str, at: str) -> set[str] | None:
    """Every client the reviewer has ever declared a relationship with, in any declaration; None when they had
    no declaration on file at or before `at` (then they may not sign). The union ignores declaration times on
    purpose: a sign-off's time is chosen by its signer, so it cannot be trusted to place it before a declaration."""
    mine = []
    for doc in trust["declarations"]:
        try:
            p, r, _ = open_statement(doc, "coi-declaration", trust)
        except ReviewError:
            continue
        if r and r["id"] == reviewer_id == p["reviewer"]["id"]:
            mine.append(p)
    if not any(p["time"] <= at for p in mine):
        return None
    return {c["client"] for p in mine for c in p["clients"]}


# ------------------------------------------------------------------ what a sign-off covers
def _body(rep: dict) -> dict:
    return {k: v for k, v in rep.items() if k != "signoffs"}


def report_leaves(rep: dict) -> list[bytes]:
    ev = rep.get("evidence") or {}
    records = json.loads(ev["raw"])["statement"]["records"] if ev.get("raw") else []
    return [tlog.leaf_hash(canon(r)) for r in records] + [tlog.leaf_hash(canon(_body(rep)))]


def report_root(rep: dict) -> tuple[str, int]:
    leaves = report_leaves(rep)
    return tlog.root_from_leaf_hashes(leaves).hex(), len(leaves)


_ID = re.compile(r"(kel|rpt)-[0-9a-f]{32}")


def check_id(rid) -> str:
    """Report ids name files in the review folder, so only the two generated shapes are accepted."""
    if not isinstance(rid, str) or not _ID.fullmatch(rid):
        raise ReviewError("E_QUEUE", f"{str(rid)[:80]!r} is not a report id (kel- or rpt- and 32 hex digits)")
    return rid


def report_id(rep: dict) -> str:
    ev = rep.get("evidence")
    return check_id(ev["bundle_id"] if ev else "rpt-" + hashlib.sha256(canon(_body(rep))).hexdigest()[:32])


def evidence_verified(rep: dict, trust: dict) -> bool:
    """Recompute: the report's KEL bundle verifies against the KEL keys in trust.json and is the bundle the
    report names. The report's own `evidence.verified` flag is input, never trusted."""
    ev = rep.get("evidence") or {}
    if not trust.get("kel_trust") or not isinstance(ev.get("raw"), str) or not ev["raw"]:
        return False
    try:
        raw = ev["raw"].encode("utf-8")
        issued = kel.parse_ts(kel.strict_loads(raw)["statement"]["issued_at"])
        # checked as of the bundle's own issue time, so a report sealed today still verifies after it expires
        r = kel.verify_bundle(raw, kel.TrustStore.from_doc(trust["kel_trust"]), now=issued)
    except (kel.KELError, KeyError, TypeError, ValueError):
        return False
    return r.ok and r.statement["bundle_id"] == ev.get("bundle_id")


def subject(rep: dict) -> str:
    return rep["summary"]["org"]


def risk_level(rep: dict) -> str:
    sev = [r["severity"] for r in rep["risks"]] + [c["severity"] for c in rep["controls"] if c["result"] == "fail"]
    if any(s not in RISKS for s in sev):
        return "critical"  # an unknown severity never makes a report routine
    return max(sev, key=RISKS.index, default="none")


def classes(rep: dict) -> list[str]:
    return [CUSTOM] if rep.get("custom_scope") else [ROUTINE]


def conclusion(rep: dict) -> str:
    s = rep["summary"]
    verdict = ("Not ready" if s["controls_failed_high"] or s["risks_critical"] else
               "Ready with fixes" if s["controls_failed"] else "Ready")
    return f"{verdict}. {readiness.headline(rep)}"


def item(rep: dict, *, opinion: dict | None = None, policy: str | None = None) -> dict:
    root, n = report_root(rep)
    it = {"bundle_id": report_id(rep), "leaf_count": n, "root": root, "conclusion": conclusion(rep),
          "classes": classes(rep), "risk": risk_level(rep), "subject": subject(rep)}
    if opinion:
        it["opinion"] = opinion
    if policy:
        it["policy"] = policy
    return it


def sign_batch(items: list[dict], signer, approver: dict, time: str | None = None) -> list[dict]:
    """One signature over a Merkle tree of items; one sign-off file per item with its inclusion path."""
    texts = [canon(i) for i in items]
    leaves = [tlog.leaf_hash(x) for x in texts]
    root = tlog.root_from_leaf_hashes(leaves).hex()
    pred = {"scope": "batch", "approver": approver, "decision": "approved", "time": time or now_ts(), "root": root,
            "size": len(items)}
    env = sign_statement("approval", pred, signer, "batch", root)
    return [dict(env, item=x.decode("utf-8"), index=i, path=[h.hex() for h in tlog.inclusion_path(i, leaves)])
            for i, x in enumerate(texts)]


# ------------------------------------------------------------------ delegation policies
def make_policy(signer, trust: dict, *, delegate: str, subjects: list[str], days: int = 90,
                max_risk: str = "medium", policy_classes: tuple = (ROUTINE,), now: dt.datetime | None = None) -> dict:
    r = _reviewer(trust, signer)
    if r["role"] != "owner":
        raise ReviewError("E_POLICY", "only the owner may sign a delegation policy")
    if delegate not in trust["keys"]:
        raise ReviewError("E_POLICY", f"delegate {delegate!r} is not an enrolled machine key")
    if max_risk not in RISKS or RISKS.index(max_risk) >= RISKS.index("high"):
        raise ReviewError("E_POLICY", "a policy may cover risk up to medium; high and critical always need a person")
    if not subjects or not 1 <= days <= 366:
        raise ReviewError("E_POLICY", "a policy names at least one client and lasts 1 to 366 days")
    t = now or dt.datetime.now(dt.timezone.utc)
    pred = {"issuer": {"id": r["id"], "kind": "human"}, "delegate": delegate, "classes": list(policy_classes),
            "max_risk": max_risk, "subjects": sorted(subjects), "not_before": now_ts(t),
            "expires": now_ts(t + dt.timedelta(days=days))}
    pred["policy_id"] = "P-" + t.strftime("%Y%m%d") + "-" + hashlib.sha256(canon(pred)).hexdigest()[:8]
    return sign_statement("delegation-policy", pred, signer, pred["policy_id"],
                          hashlib.sha256(pred["policy_id"].encode()).hexdigest())


def revoke(signer, trust: dict, policy_id: str, reason: str = "", time: str | None = None) -> dict:
    if _reviewer(trust, signer)["role"] != "owner":
        raise ReviewError("E_POLICY", "only the owner may revoke a policy")
    doc = sign_statement("policy-revocation", {"policy_id": policy_id, "time": time or now_ts(), "reason": reason},
                         signer, policy_id, hashlib.sha256(policy_id.encode()).hexdigest())
    trust["revocations"].append(doc)
    return doc


def revocations(trust: dict) -> dict[str, str]:
    out = {}
    for doc in trust["revocations"]:
        try:
            p, r, _ = open_statement(doc, "policy-revocation", trust)
        except ReviewError:
            continue
        if r and r["role"] == "owner":
            out[p["policy_id"]] = min(p["time"], out.get(p["policy_id"], p["time"]))
    return out


def cosign_policy(doc: dict, signer, trust: dict) -> dict:
    """A second reviewer adds their signature to an owner's policy; a policy is in force only with both."""
    r = _reviewer(trust, signer)
    p, owner, _ = open_statement(doc, "delegation-policy", trust)
    if owner and owner["id"] == r["id"]:
        raise ReviewError("E_POLICY", "the policy's issuer cannot also be its second signer")
    payload = base64.b64decode(doc["dsseEnvelope"]["payload"])
    doc["dsseEnvelope"]["signatures"].append({"keyid": signer.hint, "sig": _b64(signer.sign(_pae(payload)))})
    return doc


def _cosigners(doc: dict, trust: dict, issuer: dict) -> list[dict]:
    """Enrolled human reviewers other than the issuer whose `keyid` signature verifies over the policy."""
    InvalidSignature, serialization, _ = _crypto()
    payload, out = base64.b64decode(doc["dsseEnvelope"]["payload"]), []
    seen_ids, seen_keys = {issuer["id"]}, {_raw_key(issuer["key"])}
    for s in doc["dsseEnvelope"]["signatures"]:
        r = trust["reviewers"].get(s.get("keyid")) if isinstance(s, dict) and isinstance(s.get("keyid"), str) else None
        if not r or r["id"] in seen_ids or _raw_key(r["key"]) in seen_keys:
            continue
        try:
            serialization.load_pem_public_key(r["key"].encode()).verify(base64.b64decode(s["sig"]), _pae(payload))
        except (InvalidSignature, KeyError, TypeError, ValueError):
            continue
        seen_ids.add(r["id"])
        seen_keys.add(_raw_key(r["key"]))
        out.append(r)
    return out


def open_policy(doc, trust: dict) -> dict:
    p, owner, _ = open_statement(doc, "delegation-policy", trust)
    if not owner or owner["role"] != "owner" or p["issuer"]["id"] != owner["id"]:
        raise ReviewError("E_POLICY", f"policy {p.get('policy_id')!r} is not signed by its issuer as the owner")
    # a policy lets the machine seal without a person, so it needs two people (two keys, two reviewer ids)
    co = _cosigners(doc, trust, owner)
    if not co:
        raise ReviewError("E_POLICY", f"policy {p.get('policy_id')!r} needs a second reviewer's signature "
                                      "(tallyward review cosign)")
    return dict(p, signed_by=owner["name"], cosigned_by=co[0]["name"])


def policy_problems(it: dict, p: dict, time: str, revoked: dict, verified: bool) -> list[tuple[str, str]]:
    """Why policy `p` does not cover item `it` at `time` ([] = it does), as (code, reason).
    `verified`: the report's scan evidence verified against KEL trust keys when it was queued."""
    out = []
    if not verified:
        out.append(("E_POLICY_SCOPE", "the scan evidence does not verify against the KEL keys in trust.json; a person reviews it"))
    if not p["not_before"] <= time < p["expires"]:
        out.append(("E_POLICY_EXPIRED", f"policy {p['policy_id']} runs {p['not_before']} to {p['expires']}"))
    if p["policy_id"] in revoked:  # absolute: a sign-off's time is signer-chosen, so "sealed before" proves nothing
        out.append(("E_POLICY_REVOKED", f"policy {p['policy_id']} was revoked at {revoked[p['policy_id']]}"))
    for why, bad in (("the opinion needs a person", "opinion" in it),
                     ("custom scope", not set(it.get("classes") or ["?"]) <= set(p["classes"])),
                     (f"risk {it.get('risk')} is above the policy limit {p['max_risk']}",
                      RISKS.index(it.get("risk", "critical")) > RISKS.index(p["max_risk"])),
                     ("new client, not named in the policy", it.get("subject") not in p["subjects"])):
        if bad:
            out.append(("E_POLICY_SCOPE", why))
    return out


def policy_signoff(rep: dict, policy_doc: dict, signer, time: str | None = None) -> dict:
    p = json.loads(base64.b64decode(policy_doc["dsseEnvelope"]["payload"]))["predicate"]
    it = item(rep, policy=p["policy_id"])
    pred = {"scope": "bundle", "approver": {"id": f"service:{signer.hint}", "kind": "service"}, "decision": "approved",
            "time": time or now_ts(), **it}
    return dict(sign_statement("approval", pred, signer, it["bundle_id"], it["root"]), policy=policy_doc)


# ------------------------------------------------------------------ verify
def check_signoff(doc: dict, rep: dict, trust: dict, revoked: dict | None = None) -> dict:
    """Check one sign-off against the report as it is now; returns who signed what, or raises ReviewError."""
    revoked = revocations(trust) if revoked is None else revoked
    try:
        pred, reviewer, hint = open_statement(doc, "approval", trust)
        it = pred
        if pred["scope"] == "batch":
            ib = doc["item"].encode("utf-8")
            it = json.loads(ib)
            if not tlog.verify_inclusion(tlog.leaf_hash(ib), doc["index"], pred["size"],
                                         [bytes.fromhex(x) for x in doc["path"]], bytes.fromhex(pred["root"])):
                raise ReviewError("E_SIGNOFF", "this report's item is not in the signed batch (bad inclusion proof)")
        root, n = report_root(rep)
        if (it["bundle_id"], it["leaf_count"], it["root"]) != (report_id(rep), n, root):
            raise ReviewError("E_SIGNOFF", "the report or its evidence changed after it was signed off")
        for k, f in (("risk", risk_level), ("classes", classes), ("subject", subject), ("conclusion", conclusion)):
            if it.get(k) != f(rep):
                raise ReviewError("E_SIGNOFF", f"the signed {k} does not match the report")
        entry = {"scope": pred["scope"], "decision": pred["decision"], "time": pred["time"],
                 "conclusion": it["conclusion"], "subject": it.get("subject"), "records": n}
        if "policy" in it:
            if "policy" not in doc:
                raise ReviewError("E_POLICY", f"names policy {it['policy']} but does not carry it")
            p = open_policy(doc["policy"], trust)
            if p["policy_id"] != it["policy"] or reviewer is not None or hint != p["delegate"] \
                    or pred["approver"]["kind"] == "human":
                raise ReviewError("E_POLICY", f"not sealed by the machine key policy {p['policy_id']} delegates to")
            probs = policy_problems(it, p, pred["time"], revoked, evidence_verified(rep, trust))
            if probs:
                raise ReviewError(probs[0][0], "; ".join(w for _, w in probs))
            entry.update(kind="policy", by=hint, policy={"id": p["policy_id"], "signed_by": p["signed_by"],
                                                         "expires": p["expires"]})
            return entry
        if reviewer is None:
            raise ReviewError("E_SIGNOFF_MACHINE", f"machine key {hint!r} cannot sign a human approval")
        if pred["approver"] != {"id": reviewer["id"], "kind": "human"}:
            raise ReviewError("E_SIGNOFF_KEY", f"key {hint!r} belongs to {reviewer['id']}, not the named approver")
        op = it.get("opinion")
        if not op or not str(op.get("text", "")).strip():
            raise ReviewError("E_OPINION", "a human sign-off must carry the reviewer's written opinion")
        if op.get("written_by") != {"id": reviewer["id"], "kind": "human"}:
            raise ReviewError("E_OPINION", "the opinion must be written by the reviewer who signs it")
        conf = conflicts(trust, reviewer["id"], pred["time"])
        if conf is None:
            raise ReviewError("E_COI", f"{reviewer['name']} had no conflict-of-interest declaration on file")
        if subject(rep) in conf:
            raise ReviewError("E_COI", f"{reviewer['name']} declared a relationship with {subject(rep)}")
    except (KeyError, TypeError, ValueError) as exc:
        if isinstance(exc, ReviewError):
            raise
        raise ReviewError("E_SIGNOFF", f"malformed sign-off: {exc!r}") from None
    entry.update(kind="human", by=reviewer["name"], role=reviewer["role"], reviewer=reviewer["id"],
                 opinion={"by": reviewer["name"], "text": op["text"], "method": op.get("method"), "label": op.get("label"),
                          "audio_sha256": (op.get("audio") or {}).get("sha256")})
    return entry


def verify_report(rep: dict, trust: dict) -> dict:
    """valid: at least one sign-off and every sign-off verifies. status: human | policy (opinion pending)."""
    out = {"report": report_id(rep), "signoffs": [], "errors": [], "warnings": []}
    revoked = revocations(trust)
    for i, doc in enumerate(rep.get("signoffs") or []):
        try:
            e = check_signoff(doc, rep, trust, revoked)
        except ReviewError as exc:
            out["errors"].append({"code": exc.code, "detail": f"sign-off {i}: {str(exc).split(': ', 1)[1]}"})
            continue
        out["signoffs"].append(e)
    if not rep.get("signoffs"):
        out["errors"].append({"code": "E_NO_SIGNOFF", "detail": "no sign-off: this report awaits human review"})
    if not evidence_verified(rep, trust):
        out["warnings"].append("the scan evidence in this report does not verify against the KEL keys in trust.json; "
                               "a sign-off covers what the report says, not that its evidence is genuine")
    out["valid"] = not out["errors"]
    out["status"] = ("human" if any(e["kind"] == "human" for e in out["signoffs"]) else
                     "policy (opinion pending)" if out["signoffs"] else "awaiting review")
    return out


def signoff_line(e: dict) -> str:
    what = f"{e['decision']} {e['subject']} ({e['scope']}, {e['records']} records)"
    if e["kind"] == "policy":
        p = e["policy"]
        return (f"sealed under policy {p['id']} (signed by {p['signed_by']}, expires {p['expires']}"
                f") on {e['time']}; {what}, "
                f"opinion pending. Conclusion: {e['conclusion']}")
    o = e["opinion"]
    return (f"signed off by {e['by']} ({e['role']}) on {e['time']}; {what}, with an opinion in their own words"
            + (f" ({o['label']})" if o.get("label") else "") + f". Conclusion: {e['conclusion']}")


# ------------------------------------------------------------------ the review folder
def _write(path: str, obj) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    os.replace(tmp, path)  # never a half-written report or trust file


def _read(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _p(d: str, *parts: str) -> str:
    return os.path.join(d, *parts)


def _reports(folder: str) -> list[dict]:
    if not os.path.isdir(folder):
        return []
    return [_read(os.path.join(folder, n)) for n in sorted(os.listdir(folder)) if n.endswith(".json")]


def enqueue_report(d: str, rep: dict) -> str:
    rid = report_id(rep)
    if os.path.exists(_p(d, "approved", rid + ".json")):
        raise ReviewError("E_QUEUE", f"{rid} is already approved; a new scan makes a new report")
    _write(_p(d, "queue", rid + ".json"), rep)
    return rid


def enqueue(d: str, scan_dir: str, *, kel_trust: str | None = None, custom_scope: str | None = None) -> str:
    rep = readiness.build(scan_dir, trust_path=kel_trust)
    if custom_scope:
        rep["custom_scope"] = custom_scope
    return enqueue_report(d, rep)


def _human_signed(rep: dict, trust: dict) -> bool:
    for doc in rep.get("signoffs") or []:
        try:
            if check_signoff(doc, rep, trust)["kind"] == "human":
                return True
        except ReviewError:
            continue
    return False


def waiting(d: str) -> list[dict]:
    """Reports that still need a person: everything in the queue, and policy-sealed reports without an opinion."""
    trust = load_trust(_p(d, "trust.json"))
    return _reports(_p(d, "queue")) + [r for r in _reports(_p(d, "approved")) if not _human_signed(r, trust)]


def _signed_time(rep: dict) -> str:
    times = []
    for doc in rep.get("signoffs") or []:
        try:
            times.append(json.loads(base64.b64decode(doc["dsseEnvelope"]["payload"]))["predicate"]["time"])
        except (KeyError, TypeError, ValueError):
            continue
    return max(times, default="")


def last_approved(d: str, subj: str, exclude: str | None = None) -> dict | None:
    reps = [r for r in _reports(_p(d, "approved")) if subject(r) == subj and report_id(r) != exclude]
    return max(reps, key=_signed_time, default=None)


def changes(prev: dict | None, rep: dict) -> list[str]:
    """One screen: what changed since the last approved version for this client."""
    if prev is None:
        return ["new client: no approved version yet"]
    out = []
    pr = {(r["rule"], r["asset"]): r for r in prev["risks"]}
    cr = {(r["rule"], r["asset"]): r for r in rep["risks"]}
    out += [f"new risk [{cr[k]['severity']}] {cr[k]['title']} ({k[1]})" for k in sorted(cr.keys() - pr.keys())]
    out += [f"resolved risk {pr[k]['title']} ({k[1]})" for k in sorted(pr.keys() - cr.keys())]
    pc = {c["control"]: c["result"] for c in prev["controls"]}
    for c in rep["controls"]:
        if pc.get(c["control"]) != c["result"]:
            out.append(f"control {c['control']}: {pc.get(c['control'], 'absent')} -> {c['result']}")
    for k in ("assets", "agents", "ghost_agents", "agents_without_active_owner", "controls_failed"):
        a, b = prev["summary"].get(k), rep["summary"].get(k)
        if a != b:
            out.append(f"{k.replace('_', ' ')}: {a} -> {b}")
    return out or ["no change in findings since the last approved version"]


def active_policies(d: str, trust: dict, at: str) -> list[tuple[dict, dict]]:
    revoked, out = revocations(trust), []
    for doc in _reports(_p(d, "policies")):
        try:
            p = open_policy(doc, trust)
        except ReviewError:
            continue
        if p["not_before"] <= at < p["expires"] and p["policy_id"] not in revoked:
            out.append((doc, p))
    return out


def queue_rows(d: str, trust: dict, at: str | None = None) -> list[dict]:
    at = at or now_ts()
    pols, rows = active_policies(d, trust, at), []
    for rep in waiting(d):
        rid, it = report_id(rep), item(rep)
        prev = last_approved(d, subject(rep), exclude=rid)
        sealed = bool(rep.get("signoffs"))
        flags = []
        if RISKS.index(it["risk"]) >= RISKS.index("high"):
            flags.append(f"{it['risk']} risk")
        if rep["summary"]["ghost_agents"]:
            flags.append(f"{rep['summary']['ghost_agents']} ghost agent(s)")
        if prev is None:
            flags.append("new client")
        if rep.get("custom_scope"):
            flags.append("custom scope")
        ev = rep.get("evidence")
        if not ev:
            flags.append("evidence not signed")
        elif not evidence_verified(rep, trust):
            flags.append("evidence FAILED verification")
        if sealed:
            flags.append("sealed under policy, opinion pending")
        if not os.path.exists(_p(d, "opinions", rid + ".json")):
            flags.append("no opinion yet")
        ok = evidence_verified(rep, trust)
        why = [w for _, w in policy_problems(it, pols[0][1], at, {}, ok)] if pols else ["no active policy"]
        cover = next((p["policy_id"] for doc, p in pols if not policy_problems(it, p, at, {}, ok)), None)
        rows.append({"id": rid, "subject": subject(rep), "risk": it["risk"], "flags": flags,
                     "changes": changes(prev, rep), "conclusion": it["conclusion"], "policy": cover,
                     "needs_person": [] if cover or sealed else why})
    return rows


def queue_text(rows: list[dict]) -> str:
    if not rows:
        return "Nothing is waiting for review."
    L = [f"{len(rows)} report(s) waiting for review"]
    for r in rows:
        L += ["", f"{r['id']}  {r['subject']}  risk {r['risk']}"
              + (f"  [policy {r['policy']} covers it]" if r["policy"] else ""),
              f"  flags: {', '.join(r['flags']) or 'none'}", f"  conclusion: {r['conclusion']}"]
        if r["needs_person"]:
            L.append(f"  needs a person: {'; '.join(r['needs_person'])}")
        L += [f"  - {c}" for c in r["changes"][:8]] + ([f"  - ... {len(r['changes']) - 8} more"]
                                                       if len(r["changes"]) > 8 else [])
    return "\n".join(L)


def queue_html(rows: list[dict]) -> str:
    e = readiness._e
    P = ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
         "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
         f"<title>Review queue</title><style>{readiness.CSS}</style></head><body><main>",
         f"<h1>Review queue</h1><p class=muted>{len(rows)} report(s) waiting. Approve a batch with "
         "<code>tallyward review sign</code>; one signature covers every report you approve.</p>"]
    for r in rows:
        P += [f"<h2>{e(r['subject'])} <span class=muted>{e(r['id'])}</span></h2>",
              f"<p>{readiness._sev(r['risk'])} {''.join(f' <b class=gap>{e(f)}</b>' for f in r['flags'])}</p>",
              f"<p>{e(r['conclusion'])}</p>",
              (f"<p class=ok>Policy {e(r['policy'])} covers it.</p>" if r["policy"] else
               f"<p class=note>Needs a person: {e('; '.join(r['needs_person']))}</p>" if r["needs_person"] else ""),
              "<ul>" + "".join(f"<li>{e(c)}</li>" for c in r["changes"]) + "</ul>"]
    return "\n".join(P + ["</main></body></html>", ""])


def outline(rep: dict) -> str:
    """Headings and facts to help a reviewer start. Never opinion text: the reviewer writes that."""
    s = rep["summary"]
    worries = [f"[{r['severity']}] {r['title']} ({r['name']})" for r in rep["risks"][:3]] or ["no risks in the register"]
    fixes = [f"{x['control']}: {x['action']}" for x in rep["fixes"][:3]] or ["no failing controls"]
    looked = [f"{s['assets']} AI assets on {len(s['platforms'])} platform(s), {s['controls']} controls, evidence "
              + ("signed" if rep.get("evidence") else "NOT signed")]
    L = ["Suggested outline: headings and facts only. Write the opinion yourself, in your own words; this outline "
         "is not copied into the report."]
    for head, facts in zip(OUTLINE, (looked, worries, fixes)):
        L += ["", head + ":"] + [f"  - {f}" for f in facts]
    return "\n".join(L)


def write_opinion(d: str, rid: str, trust: dict, hint: str, text: str, voice: str | None = None) -> dict:
    """Store the reviewer's own words for a report. With a voice note the text is its transcript, reviewed by the
    reviewer; the audio's SHA-256 goes into the signed item and a copy is kept in audio/."""
    check_id(rid)
    r = trust["reviewers"].get(hint)
    if not r:
        raise ReviewError("E_OPINION", f"{hint!r} is not an enrolled human reviewer: only a person writes the opinion")
    text = (text or "").strip()
    if not text or len(text) > MAX_OPINION:
        raise ReviewError("E_OPINION", f"the opinion must be 1 to {MAX_OPINION} characters")
    if not any(os.path.exists(_p(d, f, rid + ".json")) for f in ("queue", "approved")):
        raise ReviewError("E_QUEUE", f"no report {rid} in the review folder")
    op = {"text": text, "written_by": {"id": r["id"], "kind": "human"}, "method": "typed",
          "label": f"written by {r['name']}"}
    if voice:
        with open(voice, "rb") as fh:
            audio = fh.read()
        sha = hashlib.sha256(audio).hexdigest()
        dst = _p(d, "audio", sha + os.path.splitext(voice)[1].lower()[:8])
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if not os.path.exists(dst):
            shutil.copyfile(voice, dst)
        op.update(method="voice-transcribed", audio={"sha256": sha},
                  label=f"transcribed from voice, reviewed by {r['name']}")
    _write(_p(d, "opinions", rid + ".json"), op)
    return op


def _move_to_approved(d: str, rep: dict, doc: dict) -> None:
    rid = report_id(rep)
    rep["signoffs"] = (rep.get("signoffs") or []) + [doc]
    _write(_p(d, "approved", rid + ".json"), rep)  # written before the queue copy goes: nothing is lost
    q = _p(d, "queue", rid + ".json")
    if os.path.exists(q):
        os.remove(q)


def sign_queue(d: str, signer, ids: list[str] | None = None, time: str | None = None) -> tuple[list[str], dict]:
    """Approve waiting reports with ONE signature. Returns (signed ids, {id: why it was skipped})."""
    trust = load_trust(_p(d, "trust.json"))
    r = _reviewer(trust, signer)
    time = time or now_ts()
    conf = conflicts(trust, r["id"], time)
    if conf is None:
        raise ReviewError("E_COI", f"{r['name']} must sign a conflict-of-interest declaration first "
                                   "(tallyward review declare)")
    picked, items, skipped = [], [], {}
    for rep in waiting(d):
        rid = report_id(rep)
        if ids is not None and rid not in ids:
            continue
        op_path = _p(d, "opinions", rid + ".json")
        op = _read(op_path) if os.path.exists(op_path) else None
        if subject(rep) in conf:
            skipped[rid] = f"{r['name']} declared a relationship with {subject(rep)}"
        elif not op:
            skipped[rid] = "needs an opinion in your own words (tallyward review opinion)"
        elif op["written_by"]["id"] != r["id"]:
            skipped[rid] = "the opinion was written by another reviewer; they sign it"
        else:
            picked.append(rep)
            items.append(item(rep, opinion=op))
    for rid in ids or []:
        if rid not in skipped and rid not in {report_id(x) for x in picked}:
            skipped[rid] = "not waiting for review"
    if items:
        for rep, doc in zip(picked, sign_batch(items, signer, {"id": r["id"], "kind": "human"}, time)):
            _move_to_approved(d, rep, doc)
    return [report_id(x) for x in picked], skipped


def seal_queue(d: str, signer, time: str | None = None) -> tuple[list[str], dict]:
    """The system seals queued reports that an active policy delegating to `signer` covers; the rest wait."""
    trust = load_trust(_p(d, "trust.json"))
    time = time or now_ts()
    pols = [(doc, p) for doc, p in active_policies(d, trust, time) if p["delegate"] == signer.hint]
    sealed, skipped = [], {}
    for rep in _reports(_p(d, "queue")):
        it, rid = item(rep), report_id(rep)
        ok = evidence_verified(rep, trust)
        fit = next((doc for doc, p in pols if not policy_problems(it, p, time, {}, ok)), None)
        if fit is None:
            skipped[rid] = ("; ".join(w for _, w in policy_problems(it, pols[0][1], time, {}, ok))
                            if pols else "no active policy delegates to this key")
            continue
        _move_to_approved(d, rep, policy_signoff(rep, fit, signer, time))
        sealed.append(rid)
    return sealed, skipped


# ------------------------------------------------------------------ verifiable random sampling
def iso_week(ts: str) -> str:
    y, w, _ = dt.date.fromisoformat(ts[:10]).isocalendar()
    return f"{y}-W{w:02d}"


def log_head(log_path: str, date: str) -> str:
    """Head hash of the proof log block for `date` (JSONL: one block per line, each with "date" and "hash")."""
    with open(log_path, "rb") as fh:
        for ln in fh.read().split(b"\n"):
            if ln.strip():
                b = json.loads(ln.decode("utf-8"))
                if b.get("date") == date:
                    return b["hash"]
    raise ReviewError("E_SAMPLE_SEED", f"the proof log has no block for {date}")


def week_end(period: str) -> str:
    y, w = period.split("-W")
    return dt.date.fromisocalendar(int(y), int(w), 7).isoformat()


def check_seed(period: str, date: str, log_path: str | None = None) -> None:
    """The seed is the first proof-log block dated after the week closes, so nobody can pick a friendly head."""
    end = week_end(period)
    if not date > end:
        raise ReviewError("E_SAMPLE_SEED", f"seed date {date} is not after week {period} closes ({end})")
    if log_path:
        with open(log_path, "rb") as fh:
            dates = sorted(json.loads(ln)["date"] for ln in fh.read().split(b"\n") if ln.strip())
        first = next((x for x in dates if x > end), None)
        if date != first:
            raise ReviewError("E_SAMPLE_SEED", f"seed must be the first proof-log block after {end} ({first}), not {date}")


def select_sample(head: str, population: list[str], size: int) -> list[str]:
    """Same rule as AEB SPEC 18: the `size` ids with the lowest SHA-256(head "\\n" id)."""
    return sorted(population, key=lambda b: hashlib.sha256(f"{head}\n{b}".encode()).hexdigest())[:size]


def policy_sealed(d: str, trust: dict, period: str) -> list[str]:
    out = []
    for rep in _reports(_p(d, "approved")):
        for doc in rep.get("signoffs") or []:
            try:
                e = check_signoff(doc, rep, trust)
            except ReviewError:
                continue
            if e["kind"] == "policy" and iso_week(e["time"]) == period:
                out.append(report_id(rep))
                break
    return sorted(out)


def draw_sample(d: str, trust: dict, period: str, log_path: str, date: str, size: int = 3) -> dict:
    check_seed(period, date, log_path)
    head = log_head(log_path, date)
    pop = policy_sealed(d, trust, period)
    return {"period": period, "seed": {"log": "proof log", "date": date, "head": head},
            "population": pop, "size": size, "sample": select_sample(head, pop, size)}


def sign_sample(d: str, draft: dict, results: dict[str, tuple[str, str]], signer, time: str | None = None) -> dict:
    """results: {report id: (ok | issue, note)} for exactly the drawn sample."""
    trust = load_trust(_p(d, "trust.json"))
    r = _reviewer(trust, signer)
    if sorted(results) != sorted(draft["sample"]) or any(o not in ("ok", "issue") for o, _ in results.values()):
        raise ReviewError("E_SAMPLE", "give an ok or issue result for each sampled report, and only those")
    pred = dict(draft, results=[{"bundle_id": k, "outcome": o, "note": n} for k, (o, n) in sorted(results.items())],
                reviewer={"id": r["id"], "kind": "human"}, time=time or now_ts())
    doc = sign_statement("sample-review", pred, signer, f"sample {draft['period']}", draft["seed"]["head"])
    _write(_p(d, "samples", draft["period"] + ".json"), doc)
    return doc


def verify_sample(doc: dict, trust: dict, log_path: str | None = None, review_dir: str | None = None) -> dict:
    out = {"valid": False, "errors": [], "reviewer": None}
    try:
        p, r, hint = open_statement(doc, "sample-review", trust)
        out.update(period=p["period"], sample=p["sample"])
        if r is None:
            raise ReviewError("E_SIGNOFF_MACHINE", f"machine key {hint!r} cannot sign a sample review")
        if p["reviewer"] != {"id": r["id"], "kind": "human"}:
            raise ReviewError("E_SIGNOFF_KEY", f"key {hint!r} belongs to {r['id']}, not the named reviewer")
        if p["population"] != sorted(set(p["population"])) or \
                p["sample"] != select_sample(p["seed"]["head"], p["population"], p["size"]):
            raise ReviewError("E_SAMPLE", "the sample is not the one the seed picks from the population")
        if sorted(x["bundle_id"] for x in p["results"]) != sorted(p["sample"]):
            raise ReviewError("E_SAMPLE", "results do not cover exactly the sample")
        check_seed(p["period"], p["seed"]["date"], log_path)
        if review_dir and p["population"] != policy_sealed(review_dir, trust, p["period"]):
            raise ReviewError("E_SAMPLE", "the population is not every policy-sealed report of the week")
        if log_path and log_head(log_path, p["seed"]["date"]) != p["seed"]["head"]:
            raise ReviewError("E_SAMPLE_SEED", f"seed is not the proof log's head for {p['seed']['date']}")
        out.update(valid=True, reviewer=r["name"], seed_checked=bool(log_path), population_checked=bool(review_dir),
                   issues=[x for x in p["results"] if x["outcome"] == "issue"])
    except ReviewError as exc:
        out["errors"].append({"code": exc.code, "detail": str(exc).split(": ", 1)[1]})
    except (KeyError, TypeError, ValueError) as exc:
        out["errors"].append({"code": "E_SAMPLE", "detail": f"malformed sample review: {exc!r}"})
    return out
