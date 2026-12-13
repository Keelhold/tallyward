# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""The recorder's append-only, crash-safe local store (one folder per run).

    run.json            run id, producer, Ed25519 key id, created time (convenience copy;
                        the same facts are in the signed run-start receipt)
    salt.key            32 random bytes for the salted digests (keep private; 0600)
    entries.jsonl       one signed entry per line, only ever appended
    checkpoints.jsonl   one signed tree head (KEL tlog STH, Ed25519 + ML-DSA-65) per line
    anchors.jsonl       external timestamps (RFC 3161 tokens) over checkpoints, if configured
    quarantine/         torn trailing writes found after a crash, kept for inspection
    writer.lock         held while a writer has the store open

Entry line: {"entry": {format, recorder_version, run_id, seq, prev, record}, "sig": {alg, kid, sig}}.
`record` is a KEL 0.2 `action_receipt`. `prev` is the leaf hash of the previous entry (a hash
chain inside the Merkle log); `sig` is Ed25519 over
signing_message(canonical_json(entry), "Ed25519", kid, "recorder-entry"). The Merkle leaf is the
canonical JSON of the whole line, so the signature is covered by every checkpoint.

Crash safety: each line is written with one write() and flushed before append() returns, so a
process crash loses at most the line being written. On reopen a torn last line (no newline or
unparsable) is moved to quarantine/ and a signed `recorder.recovered` receipt says so. A damaged
line in the middle, a log shorter than its newest checkpoint, or entries that do not hash to the
checkpointed root are refused as tampering. fsync policy: "checkpoint" (default: fsync at every
checkpoint, so power loss can drop only the receipts since the last checkpoint), "always" or "never".
"""
from __future__ import annotations

import datetime as dt
import hashlib
import os
import secrets
import threading
import time
from typing import Any, Callable

from ..kel import core as kel
from ..kel import tlog
from . import common as c

ENTRIES = "entries.jsonl"
CHECKPOINTS = "checkpoints.jsonl"
ANCHORS = "anchors.jsonl"
RUN_FILE = "run.json"
SALT_FILE = "salt.key"
LOCK_FILE = "writer.lock"
QUARANTINE = "quarantine"
FSYNC_POLICIES = ("checkpoint", "always", "never")


class StoreLocked(c.RecorderError):
    """Another writer has this store open."""


class RunSealed(c.RecorderError):
    """The run has ended (run-end receipt and final checkpoint written); nothing more can be appended."""


# ------------------------------------------------------------------ file lock
class _FileLock:
    def __init__(self, path: str, timeout: float = 0.0):
        self.path = path
        self._fh = open(path, "a+b")
        deadline = time.monotonic() + timeout
        while True:
            try:
                self._lock()
                return
            except OSError:
                if time.monotonic() >= deadline:
                    self._fh.close()
                    raise StoreLocked(f"{os.path.dirname(path)} is open in another recorder process") from None
                time.sleep(0.02)

    def _lock(self) -> None:
        if os.name == "nt":  # pragma: no cover - platform specific
            import msvcrt
            self._fh.seek(0)
            msvcrt.locking(self._fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def release(self) -> None:
        if self._fh.closed:
            return
        try:
            if os.name == "nt":  # pragma: no cover
                import msvcrt
                self._fh.seek(0)
                msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
        finally:
            self._fh.close()


# ------------------------------------------------------------------ reading
def _read_lines(path: str) -> tuple[list[bytes], bytes]:
    """Complete lines and the torn tail (bytes after the last newline)."""
    if not os.path.exists(path):
        return [], b""
    with open(path, "rb") as fh:
        raw = fh.read()
    cut = raw.rfind(b"\n") + 1
    return [ln for ln in raw[:cut].split(b"\n") if ln.strip()], raw[cut:]


def _quarantine(store: str, name: str, data: bytes) -> str:
    qdir = os.path.join(store, QUARANTINE)
    os.makedirs(qdir, exist_ok=True)
    p = os.path.join(qdir, f"{name}.{time.strftime('%Y%m%dT%H%M%S')}.{secrets.token_hex(4)}.torn")
    with open(p, "wb") as fh:
        fh.write(data)
    return p


def _truncate_to(path: str, size: int) -> None:
    with open(path, "r+b") as fh:
        fh.truncate(size)
        fh.flush()
        os.fsync(fh.fileno())


def parse_entry_line(raw: bytes) -> dict:
    """Parse and shape-check one entry line (no signature check)."""
    if len(raw) > c.MAX_LINE_BYTES:
        raise c.RecorderError("entry line is larger than 1 MiB")
    doc = kel.strict_loads(raw)
    if not isinstance(doc, dict) or set(doc) != {"entry", "sig"}:
        raise c.RecorderError("entry line must be {entry, sig}")
    e, s = doc["entry"], doc["sig"]
    if (not isinstance(e, dict) or set(e) != {"format", "recorder_version", "run_id", "seq", "prev", "record"}
            or e["format"] != c.ENTRY_FORMAT or e["recorder_version"] != c.RECORDER_VERSION):
        raise c.RecorderError("not a kel-recorder-entry 0.1")
    if not c.valid_run_id(e["run_id"]) or not isinstance(e["seq"], int) or isinstance(e["seq"], bool) or e["seq"] < 0:
        raise c.RecorderError("entry run_id or seq is malformed")
    if e["prev"] is not None and (not isinstance(e["prev"], str) or not tlog._HEX64.fullmatch(e["prev"])):
        raise c.RecorderError("entry prev must be null or 64 hex")
    if not isinstance(s, dict) or set(s) != {"alg", "kid", "sig"} or s.get("alg") != "Ed25519" \
            or not all(isinstance(v, str) for v in s.values()):
        raise c.RecorderError("entry signature must be {alg: Ed25519, kid, sig}")
    if not isinstance(e["record"], dict):
        raise c.RecorderError("entry record must be an object")
    return doc


def check_record(record: Any) -> list[str]:
    """KEL 0.2 schema check of one action_receipt (the full KEL validator on a one-record statement)."""
    if not isinstance(record, dict) or record.get("kind") != "action_receipt":
        return ["record must be a KEL 0.2 action_receipt"]
    st = {"kel_version": "0.2", "bundle_id": "kel-" + "0" * 32, "issued_at": "2026-01-01T00:00:00Z",
          "expires_at": "2026-01-02T00:00:00Z", "producer": {"product": "recorder", "version": "0"},
          "subject": {"org": "check"}, "previous": None, "records": [record]}
    return [p.replace("records[0]", "record") for p in kel.validate_statement(st)]


# ------------------------------------------------------------------ the store
class RecorderCore:
    """Holds the keys, numbers and signs entries, writes them and issues checkpoints.

    Run it in the agent's process for development, or inside `tallyward-recorder serve` so the
    agent never holds the keys. Thread-safe. `signers` are KEL signers (Ed25519 AND ML-DSA-65;
    any object with alg, kid and sign() works, e.g. a KMS signer). `timestamper(digest) -> token`
    is an optional external anchor (see tsa.py); it runs on a background thread and its failures
    are recorded, never raised into the agent. It is asked at most once per `anchor_seconds`, at
    the seal, and for the last checkpoint on close: each checkpoint covers every entry before it."""

    def __init__(self, path: str, signers: list, producer: str, *, checkpoint_every: int = 256,
                 checkpoint_seconds: float | None = 5.0, fsync: str = "checkpoint",
                 timestamper: Callable[[bytes], bytes] | None = None, anchor_seconds: float = 60.0,
                 validate: bool = False,
                 verify_on_open: bool = True, lock_timeout: float = 5.0, timer: bool = True,
                 run_info: dict | None = None):
        if fsync not in FSYNC_POLICIES:
            raise c.RecorderError(f"fsync must be one of {FSYNC_POLICIES}")
        if not kel._PRODUCT.fullmatch(producer or ""):
            raise c.RecorderError(f"bad producer name {producer!r} (lowercase letters, digits, '-'; up to 40)")
        algs = sorted(s.alg for s in signers)
        if algs != sorted(kel.REQUIRED_ALGS):
            raise c.RecorderError("the recorder needs exactly one Ed25519 and one ML-DSA-65 signer")
        if checkpoint_every < 1:
            raise c.RecorderError("checkpoint_every must be at least 1")
        self.path = path
        self.producer = producer
        self.signers = list(signers)
        self.ed = next(s for s in signers if s.alg == "Ed25519")
        self.ed_kid = self.ed.kid
        self.checkpoint_every = checkpoint_every
        self.checkpoint_seconds = checkpoint_seconds
        self.fsync = fsync
        self.timestamper = timestamper
        self.anchor_seconds = anchor_seconds
        self._last_anchor_time: float | None = None
        self._last_sth: dict | None = None
        self._anchored_size = 0
        self.validate = validate
        self.recovered: list[dict] = []
        self.anchor_errors: list[str] = []
        self._lock = threading.RLock()
        self._closed = False
        self._sealed = False
        self._range = c.CompactRange()
        self._prev: str | None = None
        self._last_cp_size = 0
        self._last_cp_ts = ""
        self._last_cp_time = time.monotonic()
        self._anchor_threads: list[threading.Thread] = []
        os.makedirs(path, exist_ok=True)
        self._flock = _FileLock(os.path.join(path, LOCK_FILE), lock_timeout)
        try:
            self._open(run_info or {}, verify_on_open)
        except BaseException:
            self._flock.release()
            raise
        self._fh = open(os.path.join(path, ENTRIES), "ab")
        self._cfh = open(os.path.join(path, CHECKPOINTS), "ab")
        if self._fresh:
            self._append_locked(self._system_record(c.RUN_START, "Flight recorder run started.", {
                "run_id": self.run_id, "producer": producer, "salt_sha256": kel.sha256_hex(self._salt),
                "recorder_version": c.RECORDER_VERSION, "checkpoint_every": checkpoint_every,
                "checkpoint_seconds": str(checkpoint_seconds), "fsync": fsync,
                **{k: c.jsonable(v) for k, v in (run_info or {}).items() if k not in ("run_id", "producer")}}))
            self.checkpoint(force=True)
        for rec in self.recovered:
            self._append_locked(self._system_record(c.RECOVERED, "Recovered after a crash: a torn write was "
                                                    "quarantined.", {}, remediation=rec))
        if self.recovered:
            self.checkpoint(force=True)
        self._timer_stop = threading.Event()
        self._timer = None
        if timer and checkpoint_seconds and not self._sealed:
            self._timer = threading.Thread(target=self._tick, name="flight-recorder-checkpoint", daemon=True)
            self._timer.start()

    # ---------------------------------------------------------------- open / resume
    def _open(self, run_info: dict, verify: bool) -> None:
        run_path = os.path.join(self.path, RUN_FILE)
        epath = os.path.join(self.path, ENTRIES)
        self._fresh = not os.path.exists(run_path)
        if self._fresh:
            if os.path.exists(epath) and os.path.getsize(epath):
                raise c.RecorderError(f"{self.path} has entries but no run.json; refusing to guess the run")
            self.run_id = "fr-" + secrets.token_hex(16)
            self._salt = secrets.token_bytes(32)
            fd = os.open(os.path.join(self.path, SALT_FILE), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(self._salt)
            info = {"format": "kel-recorder-run", "recorder_version": c.RECORDER_VERSION, "run_id": self.run_id,
                    "producer": self.producer, "ed25519_kid": self.ed_kid, "created": kel.ts()}
            tmp = run_path + ".tmp"
            with open(tmp, "wb") as fh:
                fh.write(kel.dumps(info))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, run_path)
            return
        with open(run_path, "rb") as fh:
            info = kel.strict_loads(fh.read(64 * 1024))
        if not isinstance(info, dict) or not c.valid_run_id(info.get("run_id")):
            raise c.RecorderError(f"{run_path} is not a recorder run file")
        if info.get("producer") != self.producer:
            raise c.RecorderError(f"store belongs to producer {info.get('producer')!r}, not {self.producer!r}")
        self.run_id = info["run_id"]
        with open(os.path.join(self.path, SALT_FILE), "rb") as fh:
            self._salt = fh.read(64)
        # entries
        lines, torn = _read_lines(epath)
        if torn:
            q = _quarantine(self.path, ENTRIES, torn)
            _truncate_to(epath, os.path.getsize(epath) - len(torn))
            self.recovered.append({"event": "torn_write_quarantined", "file": ENTRIES, "bytes": len(torn),
                                   "cause": "the process stopped while writing the last entry",
                                   "quarantine": os.path.basename(q)})
        hashes_at: dict[int, bytes] = {}
        cps = self._load_checkpoints()
        want = {cp["sth"]["tree_size"] for cp in cps}
        for n, raw in enumerate(lines):
            try:
                doc = parse_entry_line(raw)
            except (ValueError, RecursionError) as exc:
                if n == len(lines) - 1 and (not cps or cps[-1]["sth"]["tree_size"] <= n):
                    # last complete line unreadable and not covered by a checkpoint: a torn write that ended in "\n"
                    q = _quarantine(self.path, ENTRIES, raw + b"\n")
                    _truncate_to(epath, os.path.getsize(epath) - len(raw) - 1)
                    self.recovered.append({"event": "torn_write_quarantined", "file": ENTRIES,
                                           "bytes": len(raw) + 1, "cause": f"unreadable last entry ({str(exc)[:80]})",
                                           "quarantine": os.path.basename(q)})
                    break
                raise c.RecorderError(f"{epath}:{n + 1}: damaged entry ({str(exc)[:80]}): refusing to continue "
                                      f"a log that may have been tampered with") from exc
            e = doc["entry"]
            if e["run_id"] != self.run_id or e["seq"] != n or e["prev"] != self._prev:
                raise c.RecorderError(f"{epath}:{n + 1}: entry is out of sequence (deleted, reordered or "
                                      f"spliced entries)")
            if verify:
                self._verify_entry_sig(doc, f"{epath}:{n + 1}")
            lh = c.entry_leaf_hash(doc)
            self._range.append(lh)
            self._prev = lh.hex()
            if self._range.size in want:
                hashes_at[self._range.size] = self._range.root()
            if e["record"].get("action") == c.RUN_END:
                self._sealed = True
        for cp in cps:
            size = cp["sth"]["tree_size"]
            if size > self._range.size:
                raise c.RecorderError(f"log was truncated: checkpoint covers {size} entries, the file has "
                                      f"{self._range.size}")
            if size and hashes_at.get(size, b"").hex() != cp["sth"]["root_hash"]:
                raise c.RecorderError(f"entries do not match the checkpoint at size {size} (rewritten history)")
        if cps:
            self._last_cp_size = cps[-1]["sth"]["tree_size"]
            self._last_cp_ts = cps[-1]["sth"]["timestamp"]

    def _load_checkpoints(self) -> list[dict]:
        cpath = os.path.join(self.path, CHECKPOINTS)
        lines, torn = _read_lines(cpath)
        if torn:
            _quarantine(self.path, CHECKPOINTS, torn)
            _truncate_to(cpath, os.path.getsize(cpath) - len(torn))
            self.recovered.append({"event": "torn_write_quarantined", "file": CHECKPOINTS, "bytes": len(torn),
                                   "cause": "the process stopped while writing a checkpoint"})
        out = []
        for n, raw in enumerate(lines):
            try:
                doc = kel.strict_loads(raw)
            except (ValueError, RecursionError) as exc:
                raise c.RecorderError(f"{cpath}:{n + 1}: damaged checkpoint ({str(exc)[:80]})") from exc
            if not isinstance(doc, dict) or "sth" not in doc:
                raise c.RecorderError(f"{cpath}:{n + 1}: not a checkpoint")
            body, problems = tlog.verify_tree_head(doc["sth"], _self_trust(self.signers, self.producer),
                                                   self.producer)
            if problems:
                raise c.RecorderError(f"{cpath}:{n + 1}: checkpoint does not verify: {problems[0]}")
            if body["log_id"] != self.run_id or (out and body["tree_size"] <= out[-1]["sth"]["tree_size"]):
                raise c.RecorderError(f"{cpath}:{n + 1}: checkpoint is for another run or out of order")
            out.append({"sth": body})
        return out

    def _verify_entry_sig(self, doc: dict, where: str) -> None:
        s = doc["sig"]
        if s["kid"] != self.ed_kid:
            raise c.RecorderError(f"{where}: entry signed by another key ({s['kid'][:40]})")
        try:
            sig = kel.unb64u(s["sig"])
        except ValueError as exc:
            raise c.RecorderError(f"{where}: entry signature is not base64url") from exc
        if not kel._verify_raw("Ed25519", self.ed.public_raw(), c.entry_message(doc["entry"], s["kid"]), sig):
            raise c.RecorderError(f"{where}: entry signature does not verify (entry changed)")

    # ---------------------------------------------------------------- properties
    @property
    def salt(self) -> bytes:
        return self._salt

    @property
    def size(self) -> int:
        return self._range.size

    @property
    def sealed(self) -> bool:
        return self._sealed

    def info(self) -> dict:
        return {"run_id": self.run_id, "producer": self.producer, "ed25519_kid": self.ed_kid, "size": self.size,
                "checkpointed": self._last_cp_size, "sealed": self._sealed, "recorder_version": c.RECORDER_VERSION}

    # ---------------------------------------------------------------- appending
    def _system_record(self, action: str, summary: str, extra: dict, remediation: dict | None = None) -> dict:
        return kel.make_receipt(
            actor={"type": "service", "id": f"recorder:{self.producer}", "platform": "tallyward-recorder"},
            on_behalf_of=None, resource={"kind": "flight_recorder", "id": self.run_id}, action=action,
            decision="allow", outcome="success", correlation_id=self.run_id, rule_version="unversioned",
            summary=summary, record_id="pending",
            data={"kind": c.RECEIPT_KIND, "evidence_class": "system", "actor_type": "workload", "phase": "event",
                  "posture": None,
                  "remediation": c.jsonable(remediation) if remediation else None, **extra})

    def append(self, record: dict) -> dict:
        """Number, sign and write one action_receipt. Returns {seq, record_id, leaf_hash}.
        The store assigns `record_id` (<run_id>.<seq>), so ids are unique and predictable."""
        if not isinstance(record, dict):
            raise c.RecorderError("record must be an object")
        if record.get("action") in (c.RUN_START, c.RUN_END, c.RECOVERED):
            raise c.RecorderError(f"action {record.get('action')!r} is reserved for the recorder")
        with self._lock:
            out = self._append_locked(record)
            due = self._range.size - self._last_cp_size >= self.checkpoint_every or (
                self.checkpoint_seconds is not None
                and time.monotonic() - self._last_cp_time >= self.checkpoint_seconds)
            if due:
                self.checkpoint()
            return out

    def _append_locked(self, record: dict) -> dict:
        if self._closed:
            raise c.RecorderError("recorder is closed")
        if self._sealed:
            raise RunSealed(f"run {self.run_id} has ended; start a new run (new store folder)")
        seq = self._range.size
        record = dict(record)
        record["record_id"] = f"{self.run_id}.{seq}"
        if self.validate:
            problems = check_record(record)
            if problems:
                raise c.RecorderError("not a valid action_receipt: " + "; ".join(problems[:3]))
        body = {"format": c.ENTRY_FORMAT, "recorder_version": c.RECORDER_VERSION, "run_id": self.run_id,
                "seq": seq, "prev": self._prev, "record": record}
        try:
            sig = kel.b64u(self.ed.sign(c.entry_message(body, self.ed_kid)))
        except kel.KELError as exc:
            raise c.RecorderError(f"record is not canonical JSON: {exc}") from exc
        doc = {"entry": body, "sig": {"alg": "Ed25519", "kid": self.ed_kid, "sig": sig}}
        leaf = c.entry_leaf(doc)
        if len(leaf) > c.MAX_LINE_BYTES:
            raise c.RecorderError("entry is larger than 1 MiB")
        self._fh.write(leaf + b"\n")
        self._fh.flush()
        if self.fsync == "always":
            os.fsync(self._fh.fileno())
        lh = tlog.leaf_hash(leaf)
        self._range.append(lh)
        self._prev = lh.hex()
        if record.get("action") == c.RUN_END:
            self._sealed = True
        return {"seq": seq, "record_id": record["record_id"], "leaf_hash": lh.hex()}

    # ---------------------------------------------------------------- checkpoints
    def checkpoint(self, force: bool = False) -> dict | None:
        """Sign a tree head over every entry so far (hybrid). Returns the STH doc, or None if nothing new."""
        with self._lock:
            if self._closed:
                return None
            if self._range.size == self._last_cp_size and not force:
                self._last_cp_time = time.monotonic()
                return None
            if self.fsync != "never":
                os.fsync(self._fh.fileno())
            now = kel.ts()
            stamp = max(now, self._last_cp_ts)
            sth = tlog.sign_tree_head(self.run_id, self._range.size, self._range.root(), self.signers,
                                      self.producer, stamp)
            self._cfh.write(kel.canonical_json({"sth": sth}) + b"\n")
            self._cfh.flush()
            if self.fsync != "never":
                os.fsync(self._cfh.fileno())
            self._last_cp_size = self._range.size
            self._last_cp_ts = stamp
            self._last_cp_time = time.monotonic()
            self._last_sth = sth
            if self.timestamper is not None and (force or self._last_anchor_time is None or
                                                 time.monotonic() - self._last_anchor_time >= self.anchor_seconds):
                self._start_anchor(sth)
            return sth

    def _start_anchor(self, sth: dict) -> None:
        self._last_anchor_time = time.monotonic()
        self._anchored_size = sth["sth"]["tree_size"]
        t = threading.Thread(target=self._anchor, args=(sth,), name="flight-recorder-anchor", daemon=True)
        self._anchor_threads.append(t)
        t.start()

    def _anchor(self, sth: dict) -> None:
        digest = hashlib.sha256(kel.canonical_json(sth)).digest()
        entry = {"type": "rfc3161", "tree_size": sth["sth"]["tree_size"], "imprint_sha256": digest.hex()}
        try:
            token = self.timestamper(digest)
            if not isinstance(token, (bytes, bytearray)) or not token:
                raise c.RecorderError("timestamper returned no token")
            entry["token"] = kel.b64u(bytes(token))
        except Exception as exc:  # noqa: BLE001 - an anchor failure must never stop recording
            entry["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
            self.anchor_errors.append(entry["error"])
        with self._lock:
            with open(os.path.join(self.path, ANCHORS), "ab") as fh:
                fh.write(kel.canonical_json(entry) + b"\n")
                fh.flush()
                os.fsync(fh.fileno())

    def _tick(self) -> None:
        while not self._timer_stop.wait(min(1.0, self.checkpoint_seconds or 1.0)):
            try:
                with self._lock:
                    if self._closed:
                        return
                    if time.monotonic() - self._last_cp_time >= (self.checkpoint_seconds or 0):
                        self.checkpoint()
            except Exception:  # noqa: BLE001 - the timer must not kill the process  # pragma: no cover
                pass

    # ---------------------------------------------------------------- end
    def seal(self, reason: str = "run finished") -> dict:
        """Append the run-end receipt and a final checkpoint covering it. A verifier then knows the
        run is complete: any later removal of receipts (tail truncation) is detected."""
        with self._lock:
            if self._sealed:
                raise RunSealed(f"run {self.run_id} is already sealed")
            count = self._range.size
            self._append_locked(self._system_record(c.RUN_END, f"Flight recorder run ended: {reason[:200]}.",
                                                    {"receipt_count": count, "reason": reason[:200]}))
            return self.checkpoint(force=True)

    def close(self, seal: bool = False, reason: str = "run finished", anchor_wait: float = 10.0) -> None:
        if self._closed:
            return
        if seal and not self._sealed:
            self.seal(reason)
        else:
            self.checkpoint()
        with self._lock:
            last = self._last_sth
            if self.timestamper is not None and last and last["sth"]["tree_size"] > self._anchored_size:
                self._start_anchor(last)
        if hasattr(self, "_timer_stop"):
            self._timer_stop.set()
        if self._timer is not None:
            self._timer.join(timeout=2)
        deadline = time.monotonic() + anchor_wait
        for t in self._anchor_threads:
            t.join(timeout=max(0.0, deadline - time.monotonic()))
        with self._lock:
            self._closed = True
            for fh in (self._fh, self._cfh):
                fh.flush()
                if self.fsync != "never":
                    os.fsync(fh.fileno())
                fh.close()
            self._flock.release()

    def __enter__(self) -> "RecorderCore":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close(seal=exc[0] is None)


def _self_trust(signers: list, producer: str) -> kel.TrustStore:
    t = kel.TrustStore()
    t.add_keys_doc(kel.public_keys_doc(signers, producer))
    return t


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)
