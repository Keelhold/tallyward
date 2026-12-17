# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Connector framework: a manifest-enforcing, call-logging session with retry,
backoff and rate-limit respect, plus pagination helpers.

Every API call a connector makes goes through `Session.call`. The session:

* refuses any call that is not declared in the connector's access manifest
  (`ManifestViolation`, raised before anything is sent);
* logs method, endpoint, timestamp, HTTP status, item count, attempt and
  duration for every attempt. It never logs request or response bodies, query
  values or headers;
* retries 429, 500, 502, 503 and 504 with exponential backoff and jitter,
  honours `Retry-After` and the GitHub/Okta rate-limit reset headers, and keeps
  a per-call minimum interval (for example CloudTrail LookupEvents at 2 TPS);
* in dry-run mode sends nothing: each call is logged as `dry-run` and returns
  an empty response, so the log is the plan.
"""
from __future__ import annotations

import datetime as dt
import json
import random
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

from .. import __version__
from ..openscan.aibom import parse_json

USER_AGENT = f"tallyward-connect/{__version__}"
RETRY_STATUSES = (429, 500, 502, 503, 504)
MAX_BODY_BYTES = 64 * 1024 * 1024


class ConnectorError(Exception):
    """A connector cannot continue (bad options, missing SDK, missing credentials)."""


class ManifestViolation(ConnectorError):
    """A call outside the signed access manifest was attempted. Nothing was sent."""


@dataclass
class Response:
    status: int
    body: Any = None
    headers: dict = field(default_factory=dict)
    error: str | None = None      # error code only (e.g. AccessDenied), never an error message body

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def header(self, name: str) -> str | None:
        low = name.lower()
        for k, v in self.headers.items():
            if k.lower() == low:
                return v
        return None


@dataclass
class CallEntry:
    seq: int
    call_id: str
    method: str
    endpoint: str          # concrete path or SDK operation; no query values
    at: str                # UTC, milliseconds
    status: int | str      # HTTP status, or "dry-run" / "error"
    count: int | None = None
    attempt: int = 1
    duration_ms: int = 0
    error: str | None = None
    query_keys: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = {"seq": self.seq, "call_id": self.call_id, "method": self.method, "endpoint": self.endpoint,
             "at": self.at, "status": self.status, "count": self.count, "attempt": self.attempt,
             "duration_ms": self.duration_ms}
        if self.error:
            d["error"] = self.error
        if self.query_keys:
            d["query_keys"] = self.query_keys
        return d


def now_ms() -> str:
    t = dt.datetime.now(dt.timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def dig(obj: Any, path: str | None) -> Any:
    """Follow a dotted path through dicts ('a.b.c'); None if any step is missing."""
    if path is None:
        return obj
    for part in path.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(part)
    return obj


def _count(body: Any, count_key: str | Callable | None) -> int | None:
    if count_key is None:
        return None
    v = count_key(body) if callable(count_key) else dig(body, count_key)
    return len(v) if isinstance(v, (list, dict)) else None


# ------------------------------------------------------------------ HTTP transport
class HttpTransport:
    """Plain HTTPS over the standard library. Tests replace it with a fake."""

    def __init__(self, timeout: float = 30.0):
        self.timeout = timeout

    def request(self, method: str, url: str, headers: dict, body: bytes | None) -> Response:
        if not url.lower().startswith(("https://", "http://169.254.169.254/")):
            raise ConnectorError(f"refusing non-HTTPS URL {url!r}")
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 (https enforced above)
                raw = r.read(MAX_BODY_BYTES + 1)
                body = _json_or_none(raw)
                unread = body is None and raw.strip() not in (b"", b"null")
                return Response(r.status, body, dict(r.headers.items()), "unreadable-body" if unread else None)
        except urllib.error.HTTPError as e:
            raw = e.read(64 * 1024) if e.fp else b""
            body = _json_or_none(raw)
            return Response(e.code, None, dict(e.headers.items()) if e.headers else {}, _error_code(body, e.code))
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            return Response(0, None, {}, f"network:{type(e).__name__}")


def _json_or_none(raw: bytes) -> Any:
    if not raw:
        return None
    if len(raw) > MAX_BODY_BYTES:
        raise ConnectorError("response larger than the 64 MiB limit")
    try:
        return parse_json(raw.decode("utf-8"), "response")
    except ValueError:      # not UTF-8, not JSON, or nested too deeply
        return None


def _error_code(body: Any, status: int) -> str:
    """A short error code from an error body (never the message text)."""
    if isinstance(body, dict):
        e = body.get("error")
        if isinstance(e, dict) and isinstance(e.get("code"), str):
            return e["code"][:80]
        if isinstance(e, dict) and isinstance(e.get("type"), str):
            return e["type"][:80]
        if isinstance(e, str):
            return e[:80]
        for k in ("errorCode", "code", "__type"):
            if isinstance(body.get(k), str):
                return body[k][:80]
    return f"http-{status}"


# ------------------------------------------------------------------ session
class Session:
    def __init__(self, manifest, *, http: HttpTransport | None = None, dry_run: bool = False,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
                 wall: Callable[[], float] = time.time, max_retries: int = 5, base_delay: float = 1.0,
                 max_delay: float = 60.0, jitter: Callable[[], float] = random.random,
                 enabled_modules: set[str] | None = None):
        self.manifest = manifest
        self.http = http or HttpTransport()
        self.dry_run = dry_run
        self.sleep, self.clock, self.wall, self.jitter = sleep, clock, wall, jitter
        self.max_retries, self.base_delay, self.max_delay = max_retries, base_delay, max_delay
        self.enabled_modules = set(enabled_modules or ()) | {"core"}
        self.log: list[CallEntry] = []
        self.gaps: list[dict] = []     # calls refused by the platform (403, not licensed, SDK too old)
        self._last: dict[str, float] = {}
        self._seq = 0

    # ---- manifest enforcement
    def _declared(self, call_id: str, method: str, endpoint: str):
        call = self.manifest.call(call_id)
        if call is None:
            raise ManifestViolation(f"call {call_id!r} is not in the {self.manifest.platform} access manifest")
        if call.module not in self.enabled_modules:
            raise ManifestViolation(f"call {call_id!r} belongs to module {call.module!r}, which is not enabled")
        if call.method != method.upper():
            raise ManifestViolation(f"call {call_id!r} is declared as {call.method}, not {method.upper()}")
        if not call.matches(endpoint):
            raise ManifestViolation(f"{endpoint!r} does not match the declared endpoint {call.endpoint!r} "
                                    f"for {call_id!r}")
        return call

    # ---- pacing
    def _pace(self, call) -> None:
        if call.min_interval_ms:
            last = self._last.get(call.id)
            if last is not None:
                wait = call.min_interval_ms / 1000.0 - (self.clock() - last)
                if wait > 0:
                    self.sleep(wait)
        self._last[call.id] = self.clock()

    def _retry_delay(self, resp: Response, attempt: int) -> float:
        ra = resp.header("Retry-After")
        if ra:
            try:
                return min(float(ra), self.max_delay)
            except ValueError:
                pass
        reset = resp.header("x-ratelimit-reset") or resp.header("x-rate-limit-reset")
        if reset and (resp.header("x-ratelimit-remaining") == "0" or resp.header("x-rate-limit-remaining") == "0"):
            try:
                return max(0.0, min(float(reset) - self.wall(), self.max_delay))
            except ValueError:
                pass
        return min(self.base_delay * (2 ** (attempt - 1)) * (1 + self.jitter()), self.max_delay)

    def _respect_quota(self, resp: Response) -> None:
        """Wait out an exhausted quota before the next call (GitHub and Okta send these headers)."""
        rem = resp.header("x-ratelimit-remaining") or resp.header("x-rate-limit-remaining")
        reset = resp.header("x-ratelimit-reset") or resp.header("x-rate-limit-reset")
        if rem == "0" and reset:
            try:
                self.sleep(max(0.0, min(float(reset) - self.wall(), self.max_delay)))
            except ValueError:
                pass

    # ---- the one way out
    def call(self, call_id: str, endpoint: str, send: Callable[[], Response], *, method: str = "GET",
             count_key: str | Callable | None = None, query_keys: list[str] | None = None) -> Response:
        call = self._declared(call_id, method, endpoint)
        if self.dry_run:
            self._append(call_id, method, endpoint, "dry-run", None, 1, 0, None, query_keys)
            return Response(200, None, {}, None)
        attempt = 0
        while True:
            attempt += 1
            self._pace(call)
            t0 = self.clock()
            resp = send()
            dur = int((self.clock() - t0) * 1000)
            self._append(call_id, method, endpoint, resp.status if resp.status else "error",
                         _count(resp.body, count_key) if resp.ok else None, attempt, dur, resp.error, query_keys)
            if resp.status in RETRY_STATUSES and attempt <= self.max_retries:
                self.sleep(self._retry_delay(resp, attempt))
                continue
            if resp.ok:
                self._respect_quota(resp)
            if not resp.ok or resp.error:       # a 200 whose body cannot be read is a gap too
                self.gaps.append({"call_id": call_id, "endpoint": endpoint, "status": resp.status,
                                  "error": resp.error or f"http-{resp.status}"})
            return resp

    def _append(self, call_id, method, endpoint, status, count, attempt, dur, error, query_keys) -> None:
        self._seq += 1
        self.log.append(CallEntry(self._seq, call_id, method.upper(), endpoint, now_ms(), status, count, attempt,
                                  dur, error, sorted(query_keys or [])))

    # ---- HTTP convenience
    def http_call(self, call_id: str, method: str, url: str, *, params: dict | None = None,
                  headers: dict | None = None, json_body: Any = None, form: dict | None = None,
                  count_key: str | Callable | None = None) -> Response:
        full = url
        if params:
            full += ("&" if "?" in url else "?") + urllib.parse.urlencode(
                {k: v for k, v in params.items() if v is not None}, doseq=True)
        parsed = urllib.parse.urlsplit(full)
        endpoint = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        qkeys = sorted({k for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)})
        hdrs = {"User-Agent": f"{USER_AGENT} manifest/{self.manifest.digest()[:12]}", "Accept": "application/json"}
        hdrs.update(headers or {})
        body = None
        if json_body is not None:
            body = json.dumps(json_body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        elif form is not None:
            body = urllib.parse.urlencode(form).encode("ascii")
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        return self.call(call_id, endpoint, lambda: self.http.request(method.upper(), full, hdrs, body),
                         method=method, count_key=count_key, query_keys=qkeys)

    # ---- outputs
    def call_log(self) -> dict:
        return {"format": "tallyward-call-log", "format_version": "0.1", "platform": self.manifest.platform,
                "manifest_sha256": self.manifest.digest(), "dry_run": self.dry_run,
                "calls": [e.to_dict() for e in self.log], "gaps": list(self.gaps)}


# ------------------------------------------------------------------ pagination
_LINK_NEXT = re.compile(r'<([^>]+)>\s*;\s*rel="?next"?')


def link_next(resp: Response) -> str | None:
    """rel="next" from an RFC 8288 Link header (GitHub, Okta)."""
    m = _LINK_NEXT.search(resp.header("Link") or "")
    return m.group(1) if m else None


def paginate_link(session: Session, call_id: str, url: str, *, params: dict | None = None,
                  headers: dict | None = None, items_key: str | None = None, max_pages: int = 200,
                  allowed_hosts: tuple[str, ...] = ()) -> Iterator[Any]:
    """Follow Link rel=next. Yields items (from `items_key`, or the body when it is a list)."""
    host = urllib.parse.urlsplit(url).netloc
    for _ in range(max_pages):
        resp = session.http_call(call_id, "GET", url, params=params, headers=headers, count_key=items_key or
                                 (lambda b: b if isinstance(b, list) else None))
        if not resp.ok or resp.body is None:
            return
        items = dig(resp.body, items_key) if items_key else resp.body
        yield from items if isinstance(items, list) else []
        nxt = link_next(resp)
        if not nxt or urllib.parse.urlsplit(nxt).netloc not in (host, *allowed_hosts):
            return
        url, params = nxt, None


def paginate_odata(session: Session, call_id: str, url: str, *, params: dict | None = None,
                   headers: dict | None = None, max_pages: int = 500) -> Iterator[dict]:
    """Follow Microsoft Graph @odata.nextLink (same host only)."""
    host = urllib.parse.urlsplit(url).netloc
    for _ in range(max_pages):
        resp = session.http_call(call_id, "GET", url, params=params, headers=headers, count_key="value")
        if not resp.ok or not isinstance(resp.body, dict):
            return
        yield from resp.body.get("value") or []
        nxt = resp.body.get("@odata.nextLink")
        if not nxt or urllib.parse.urlsplit(nxt).netloc != host:
            return
        url, params = nxt, None


def paginate_cursor(session: Session, call_id: str, url: str, *, params: dict | None = None,
                    headers: dict | None = None, items_key: str = "data", next_key: str = "last_id",
                    cursor_param: str = "after", more_key: str = "has_more", max_pages: int = 200) -> Iterator[dict]:
    """has_more + last_id style cursors (Anthropic, OpenAI)."""
    params = dict(params or {})
    for _ in range(max_pages):
        resp = session.http_call(call_id, "GET", url, params=params, headers=headers, count_key=items_key)
        if not resp.ok or not isinstance(resp.body, dict):
            return
        yield from resp.body.get(items_key) or []
        cur = resp.body.get(next_key)
        if not resp.body.get(more_key) or not cur:
            return
        params[cursor_param] = cur


def paginate_token(fetch: Callable[[str | None], Response], items_key: str, *, token_key: str = "nextToken",
                   max_pages: int = 200) -> Iterator[Any]:
    """AWS-style nextToken pagination over a fetch(token) -> Response function."""
    token = None
    for _ in range(max_pages):
        resp = fetch(token)
        if not resp.ok or not isinstance(resp.body, dict):
            return
        yield from dig(resp.body, items_key) or []
        token = resp.body.get(token_key)
        if not token:
            return
