# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Vanta integration library (pre-hosting): push Tallyward findings to Vanta as
built-in vulnerability resources, once an hour.

STATUS: library only. It runs against synthetic fixtures in the tests; it has
never talked to a real Vanta tenant. The payload fields listed in
UNCONFIRMED_FIELDS are guesses: check against Vanta API docs before go-live
(https://developer.vanta.com/reference/build-integrations.json).

What was confirmed in Vanta's developer docs (read 2026-12-10):
* Token endpoint `POST https://api.vanta.com/oauth/token`, JSON body only (form
  bodies are refused). Client credentials (private integration): client_id,
  client_secret, scope, grant_type=client_credentials. Tokens last 3600 s.
* Public (partner) integrations use the authorization-code flow with `state`
  validation; authorize at `<regional app host>/oauth/authorize`; the code
  exchange body carries client_id, client_secret, code, source_id, redirect_uri
  and grant_type; refresh uses grant_type=refresh_token; codes expire after 30 s.
* Scopes `connectors.self:write-resource` and `connectors.self:read-resource`.
* `PUT /v1/resources/<type>` with body {"resourceId": ..., "resources": [...]};
  each PUT carries the FULL current set for its type (a later PUT replaces the
  earlier one), at most 10,000 resources and 10 MB. Upsert key: `uniqueId`.
  Vanta suggests syncing only Critical and High by default.
* Static-analysis vulnerability resource fields (required): displayName,
  uniqueId, externalUrl, occurrences[{path, beginLine, endLine, beginColumn,
  endColumn}], severity (int), confidence (int), isResolvable,
  vulnerableComponentUniqueId, description, remediationInstructions; optional
  cveId, cvss3Vector, cvss3Score.
* Revocation `POST https://api.vanta.com/v1/oauth/token/suspend`.

Secrets come only from arguments or environment variables (VANTA_CLIENT_ID,
VANTA_CLIENT_SECRET, VANTA_RESOURCE_ID); nothing is written to disk, and no
secret or token is ever logged or put into an exception message.

The network sits behind `Transport`. Tests use `FixtureTransport`; only
`UrllibTransport` touches the network and no test constructs it.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Iterable

from ..kel import core as kel

log = logging.getLogger("tallyward.vanta")

API_BASE = "https://api.vanta.com"
API_BASE_GOV = "https://api.vanta-gov.com"
APP_HOSTS = {"us": "https://app.vanta.com", "eu": "https://app.eu.vanta.com", "aus": "https://app.aus.vanta.com"}
TOKEN_PATH = "/oauth/token"
AUTHORIZE_PATH = "/oauth/authorize"
SUSPEND_PATH = "/v1/oauth/token/suspend"
RESOURCE_TYPE = "static_analysis_code_vulnerability_connectors"
SCOPE_WRITE = "connectors.self:write-resource"
SCOPE_READ = "connectors.self:read-resource"
MAX_RESOURCES_PER_PUT = 10_000
MAX_BODY_BYTES = 10 * 1024 * 1024
SYNC_INTERVAL_SECONDS = 3600
DEFAULT_SEVERITIES = ("critical", "high")
SEVERITY_ORDER = ("low", "medium", "high", "critical")
DOCS_URL = "https://github.com/Keelhold/tallyward/blob/main/docs/VANTA.md"

# Payload choices NOT confirmed in Vanta's docs. Check against Vanta API docs before go-live.
UNCONFIRMED_FIELDS = {
    "severity": "integer scale is not documented; Tallyward sends SEVERITY_SCORE (CVSS-band style 3/5/7/9)",
    "confidence": "integer scale is not documented; Tallyward sends CONFIDENCE (rule-based, deterministic)",
    "vulnerableComponentUniqueId": "whether it must match a separately pushed component resource is not documented; "
                                   "Tallyward sends the agent's asset id",
    "occurrences": "made for code locations; Tallyward findings are configuration findings, so path is "
                   "'<platform>/<agent id>' with line and column 1",
    "externalUrl": "Tallyward has no hosted page yet; points to the rule's documentation",
    "resourceId": "private integrations copy it from the Vanta dashboard; whether public integrations send it is "
                  "not documented",
    "resource_type": "Tallyward findings are not code vulnerabilities; static_analysis_code_vulnerability_connectors "
                     "is the closest documented built-in vulnerability type, Vanta may prefer another",
    "suspend_body": "the request body of the suspend call is not documented",
    "response_type": "authorize URL query parameter response_type=code is standard OAuth 2.0, not confirmed",
}
SEVERITY_SCORE = {"low": 3, "medium": 5, "high": 7, "critical": 9}
CONFIDENCE = 100
REMEDIATION = {
    "GHOST_AGENT_CANDIDATE": "Confirm whether the agent should exist. If not, revoke its OAuth grants and disable it; "
                             "if so, assign an active human owner and reduce its grants to what it uses.",
    "UNVERIFIED_MCP_WITH_WRITE": "Pin the MCP server's tool definitions (tallyward pin) or replace it with a verified "
                                 "server; remove write scopes the agent does not need.",
    "SENSITIVE_DATA_TO_EXTERNAL_TOOL": "Remove the external tool from agents that handle sensitive data, or route it "
                                       "through an approved gateway with data filtering.",
    "CODE_EXEC_WITHOUT_APPROVAL": "Require human approval for code execution, or remove the code-execution tool.",
    "UNAUTHENTICATED_AGENT_DELEGATION": "Authenticate agent-to-agent calls (signed tokens or mTLS).",
    "MEMORY_WRITTEN_FROM_EXTERNAL": "Stop writing external content into agent memory, or sanitise and review it first.",
    "SHARED_AGENT_CREDENTIAL": "Give each agent its own credential and rotate the shared one.",
    "UNOWNED_AGENT_WITH_WRITE": "Assign an active human owner or remove the agent's write access.",
}
DEFAULT_REMEDIATION = "Review the finding in Tallyward and the signed KEL record it cites, then fix the control."


class VantaError(RuntimeError):
    """A Vanta call failed. Messages never contain secrets or tokens."""


# ------------------------------------------------------------------ transport
class Transport:
    """Network boundary. request() returns (status, headers, body bytes)."""

    def request(self, method: str, url: str, headers: dict[str, str], body: bytes | None) -> tuple[int, dict, bytes]:
        raise NotImplementedError


class UrllibTransport(Transport):  # pragma: no cover - real network, never used by tests
    def __init__(self, timeout: float = 30.0):
        self.timeout = timeout

    def request(self, method, url, headers, body):
        if not url.startswith("https://"):
            raise VantaError("refusing a non-HTTPS Vanta URL")
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 (https only, checked above)
                return resp.status, dict(resp.headers.items()), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers.items()) if exc.headers else {}, exc.read()


class FixtureTransport(Transport):
    """Replays queued responses and records every request (for tests and dry runs).
    Each response is (status, body object or bytes[, headers]); matched in order per (method, path)."""

    def __init__(self, responses: dict[tuple[str, str], list] | None = None):
        self.responses = {k: list(v) for k, v in (responses or {}).items()}
        self.calls: list[dict] = []

    def add(self, method: str, path: str, status: int, body: Any = None, headers: dict | None = None) -> None:
        self.responses.setdefault((method, path), []).append((status, body, headers or {}))

    def request(self, method, url, headers, body):
        path = urllib.parse.urlsplit(url).path
        self.calls.append({"method": method, "url": url, "path": path, "headers": dict(headers),
                           "body": json.loads(body) if body else None})
        queue = self.responses.get((method, path))
        if not queue:
            return 404, {}, b'{"error":"no fixture"}'
        item = queue.pop(0) if len(queue) > 1 else queue[0]
        status, obj = item[0], item[1]
        hdrs = item[2] if len(item) > 2 else {}
        data = obj if isinstance(obj, bytes) else json.dumps(obj if obj is not None else {}).encode()
        return status, hdrs, data


# ------------------------------------------------------------------ OAuth
class Credentials:
    """Client id and secret. The secret never appears in repr() or logs."""

    def __init__(self, client_id: str, client_secret: str):
        if not client_id or not client_secret:
            raise VantaError("Vanta client id and secret are required (arguments or VANTA_CLIENT_ID / "
                             "VANTA_CLIENT_SECRET)")
        self.client_id = client_id
        self._secret = client_secret

    @classmethod
    def from_env(cls, env: dict | None = None) -> "Credentials":
        env = os.environ if env is None else env
        return cls(env.get("VANTA_CLIENT_ID", ""), env.get("VANTA_CLIENT_SECRET", ""))

    def __repr__(self) -> str:
        return f"Credentials(client_id={self.client_id!r}, client_secret=***)"


def _json_post(transport: Transport, url: str, payload: dict) -> tuple[int, dict]:
    status, _, data = transport.request("POST", url, {"Content-Type": "application/json",
                                                      "Accept": "application/json"},
                                        json.dumps(payload).encode())
    try:
        body = json.loads(data or b"{}")
    except ValueError:
        body = {}
    return status, body if isinstance(body, dict) else {}


class TokenSource:
    """Caches an access token and fetches a new one shortly before it expires.

    mode "client_credentials": private integration (one tenant).
    mode "refresh_token": public integration; holds a per-customer refresh token
    from exchange_code() and rotates it on every refresh."""

    def __init__(self, creds: Credentials, transport: Transport, *, scopes: Iterable[str] = (SCOPE_WRITE,),
                 api_base: str = API_BASE, clock: Callable[[], float] = time.time, refresh_margin: int = 120,
                 refresh_token: str | None = None):
        self.creds, self.transport, self.api_base, self.clock = creds, transport, api_base, clock
        self.scopes = " ".join(scopes)
        self.refresh_margin = refresh_margin
        self._refresh_token = refresh_token
        self._token: str | None = None
        self._expires_at = 0.0

    def __repr__(self) -> str:
        return f"TokenSource(client_id={self.creds.client_id!r}, token=***)"

    def invalidate(self) -> None:
        self._token, self._expires_at = None, 0.0

    def token(self) -> str:
        if self._token and self.clock() < self._expires_at - self.refresh_margin:
            return self._token
        if self._refresh_token:
            payload = {"client_id": self.creds.client_id, "client_secret": self.creds._secret,
                       "refresh_token": self._refresh_token, "grant_type": "refresh_token"}
        else:
            payload = {"client_id": self.creds.client_id, "client_secret": self.creds._secret,
                       "scope": self.scopes, "grant_type": "client_credentials"}
        status, body = _json_post(self.transport, self.api_base + TOKEN_PATH, payload)
        self._accept(status, body)
        return self._token  # type: ignore[return-value]

    def _accept(self, status: int, body: dict) -> None:
        tok = body.get("access_token")
        if status != 200 or not isinstance(tok, str) or not tok:
            raise VantaError(f"Vanta token request failed (HTTP {status}, error {body.get('error', 'unknown')!s:.80})")
        self._token = tok
        self._expires_at = self.clock() + float(body.get("expires_in") or 3600)
        if isinstance(body.get("refresh_token"), str):
            self._refresh_token = body["refresh_token"]
        log.info("vanta: access token obtained, valid %ss", int(body.get("expires_in") or 3600))

    # ---- authorization-code flow (public / partner integrations)
    def exchange_code(self, code: str, redirect_uri: str, source_id: str) -> None:
        payload = {"client_id": self.creds.client_id, "client_secret": self.creds._secret, "code": code,
                   "source_id": source_id, "redirect_uri": redirect_uri, "grant_type": "authorization_code"}
        status, body = _json_post(self.transport, self.api_base + TOKEN_PATH, payload)
        self._accept(status, body)

    def suspend(self) -> None:
        """Revoke this connection's tokens (clean disconnect). Body shape: see UNCONFIRMED_FIELDS."""
        tok = self._token or self.token()
        status, _, _ = self.transport.request(
            "POST", self.api_base + SUSPEND_PATH,
            {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}, b"{}")
        if status not in (200, 204):
            raise VantaError(f"Vanta suspend failed (HTTP {status})")
        self.invalidate()
        self._refresh_token = None


def new_state() -> str:
    """Unguessable OAuth `state` for CSRF protection; store it in the user's session."""
    return secrets.token_urlsafe(32)


def authorize_url(client_id: str, redirect_uri: str, state: str, *, region: str = "us",
                  scopes: Iterable[str] = (SCOPE_WRITE, SCOPE_READ)) -> str:
    if region not in APP_HOSTS:
        raise VantaError(f"unknown Vanta region {region!r} (want one of {sorted(APP_HOSTS)})")
    if len(state) < 16:
        raise VantaError("state must be an unguessable value of at least 16 characters")
    q = urllib.parse.urlencode({"client_id": client_id, "redirect_uri": redirect_uri, "scope": " ".join(scopes),
                                "state": state, "response_type": "code"})
    return f"{APP_HOSTS[region]}{AUTHORIZE_PATH}?{q}"


def check_state(expected: str | None, received: str | None) -> bool:
    """Constant-time comparison of the stored and returned `state`. Empty never matches."""
    if not expected or not received:
        return False
    return hmac.compare_digest(expected.encode(), received.encode())


# ------------------------------------------------------------------ mapping
def unique_id(rule: str, subject: str) -> str:
    """Stable across scans: the same rule on the same agent keeps its id."""
    return "tw-" + hashlib.sha256(f"{rule}|{subject}".encode()).hexdigest()[:32]


def _resource(rule: str, subject: str, platform: str, severity: str, title: str, description: str,
              remediation: str, kel_ref: dict | None, external_base: str) -> dict:
    ref = ""
    if kel_ref and kel_ref.get("kel_bundle_id"):
        ref = (f" Signed evidence: KEL bundle {kel_ref['kel_bundle_id']}"
               + (f", record {kel_ref['record_id']}" if kel_ref.get("record_id") else "")
               + (f", statement sha256 {kel_ref['statement_sha256']}" if kel_ref.get("statement_sha256") else "")
               + ".")
    path = f"{platform or 'unknown'}/{subject}"[:500]
    return {
        "displayName": f"{title}: {subject}"[:250],
        "uniqueId": unique_id(rule, subject),
        "externalUrl": f"{external_base}#{rule.lower().replace('_', '-')}",
        "occurrences": [{"path": path, "beginLine": 1, "endLine": 1, "beginColumn": 1, "endColumn": 1}],
        "severity": SEVERITY_SCORE.get(severity, SEVERITY_SCORE["medium"]),
        "confidence": CONFIDENCE,
        "isResolvable": True,
        "vulnerableComponentUniqueId": subject[:250],
        "description": (description + ref)[:4000],
        "remediationInstructions": remediation[:4000],
    }


def from_graph_findings(findings: Iterable[dict], *, kel_refs: dict | None = None,
                        external_base: str = DOCS_URL) -> list[tuple[str, dict]]:
    """Graph findings (tallyward/tenx/graph.py) -> [(severity, resource)].
    kel_refs maps rule id -> outputs.kel_ref(...) for the covering signed record."""
    out = []
    for f in findings:
        rule, agent = str(f["rule"]), str(f["agent"])
        asi = ", ".join(f.get("owasp_asi") or [])
        desc = (f"{f.get('title', rule)} on {f.get('name', agent)} ({agent}). {f.get('why', '')}"
                + (f" OWASP Agentic Top 10: {asi}." if asi else ""))
        out.append((f["severity"], _resource(rule, agent, str(f.get("platform", "")), f["severity"],
                                             str(f.get("title", rule)), desc,
                                             REMEDIATION.get(rule, DEFAULT_REMEDIATION),
                                             (kel_refs or {}).get(rule), external_base)))
    return out


def from_kel_bundle(bundle: dict, *, external_base: str = DOCS_URL) -> list[tuple[str, dict]]:
    """Failing control_check records of a (verified) KEL bundle -> [(severity, resource)].
    Verify the bundle first; this function trusts its input."""
    st = bundle["statement"]
    digest = kel.statement_digest(st)
    out = []
    for r in st["records"]:
        v = kel.record_view(r)
        if v["kind"] != "control_check" or v["result"] != "fail":
            continue
        sev = v["severity"] if v["severity"] in SEVERITY_SCORE else "medium"
        tgt = v["target"] or {}
        subject = f"{st['producer']['product']}:{v['control_id']}:{tgt.get('id', 'unknown')}"
        ref = {"kel_bundle_id": st["bundle_id"], "record_id": r["record_id"], "statement_sha256": digest}
        out.append((sev, _resource(v["control_id"], subject, str(tgt.get("kind", "")), sev, v["title"],
                                   v["summary"] or v["title"], DEFAULT_REMEDIATION, ref, external_base)))
    return out


def select(items: list[tuple[str, dict]], severities: Iterable[str] = DEFAULT_SEVERITIES) -> tuple[list[dict], dict]:
    """Keep the chosen severities, drop duplicate uniqueIds, most severe first, and cap at Vanta's limits.
    Returns (resources, notes)."""
    keep = set(severities)
    bad = keep - set(SEVERITY_ORDER)
    if bad:
        raise VantaError(f"unknown severities {sorted(bad)}")
    seen, chosen = set(), []
    ranked = sorted(items, key=lambda x: (-SEVERITY_ORDER.index(x[0]) if x[0] in SEVERITY_ORDER else 0,
                                          x[1]["uniqueId"]))
    for sev, res in ranked:
        if sev in keep and res["uniqueId"] not in seen:
            seen.add(res["uniqueId"])
            chosen.append(res)
    notes = {"dropped_by_severity": sum(1 for s, _ in items if s not in keep), "truncated": 0}
    if len(chosen) > MAX_RESOURCES_PER_PUT:
        notes["truncated"] = len(chosen) - MAX_RESOURCES_PER_PUT
        chosen = chosen[:MAX_RESOURCES_PER_PUT]
    while chosen and len(_body("x" * 64, chosen)) > MAX_BODY_BYTES:
        cut = max(1, len(chosen) // 10)
        notes["truncated"] += cut
        chosen = chosen[:-cut]
    return chosen, notes


def _body(resource_id: str, resources: list[dict]) -> bytes:
    return json.dumps({"resourceId": resource_id, "resources": resources}, sort_keys=True,
                      separators=(",", ":")).encode()


# ------------------------------------------------------------------ sync
RETRY_STATUSES = (429, 500, 502, 503, 504)


def _put(transport: Transport, tokens: TokenSource, url: str, body: bytes, *, max_attempts: int,
         sleep: Callable[[float], None], base_delay: float) -> tuple[int, dict]:
    reauthed = False
    attempt = 0
    while True:
        attempt += 1
        headers = {"Authorization": f"Bearer {tokens.token()}", "Content-Type": "application/json",
                   "Accept": "application/json"}
        status, hdrs, data = transport.request("PUT", url, headers, body)
        if status == 401 and not reauthed:
            tokens.invalidate()
            reauthed = True
            continue
        if status in RETRY_STATUSES and attempt < max_attempts:
            delay = base_delay * (2 ** (attempt - 1))
            ra = {k.lower(): v for k, v in (hdrs or {}).items()}.get("retry-after")
            if ra and str(ra).isdigit():
                delay = max(delay, float(ra))
            log.warning("vanta: HTTP %s on resource sync, retry %d in %.0fs", status, attempt, delay)
            sleep(min(delay, 300.0))
            continue
        try:
            parsed = json.loads(data or b"{}")
        except ValueError:
            parsed = {}
        return status, parsed if isinstance(parsed, dict) else {}


def sync_once(items: list[tuple[str, dict]], *, tokens: TokenSource, transport: Transport, resource_id: str,
              severities: Iterable[str] = DEFAULT_SEVERITIES, api_base: str = API_BASE,
              resource_type: str = RESOURCE_TYPE, max_attempts: int = 5,
              sleep: Callable[[float], None] = time.sleep, base_delay: float = 2.0) -> dict:
    """Push the FULL current set of findings for one resource type in one PUT.

    Idempotent: uniqueIds are stable and Vanta replaces the previous set, so a
    rerun with the same findings leaves Vanta unchanged, and a resolved finding
    disappears on the next sync. Vanta's limits allow no splitting across PUTs
    (a later PUT replaces an earlier one), so the set is capped instead and the
    cap is reported."""
    if not resource_id:
        raise VantaError("resource_id is required (argument or VANTA_RESOURCE_ID)")
    resources, notes = select(items, severities)
    body = _body(resource_id, resources)
    url = f"{api_base}/v1/resources/{resource_type}"
    status, resp = _put(transport, tokens, url, body, max_attempts=max_attempts, sleep=sleep, base_delay=base_delay)
    if status not in (200, 201, 204):
        raise VantaError(f"Vanta resource sync failed (HTTP {status})")
    results = resp.get("results") if isinstance(resp.get("results"), dict) else {}
    summary = {"synced_at": kel.ts(), "resource_type": resource_type, "sent": len(resources),
               "accepted": results.get("accepted"), "rejected": results.get("rejected"),
               "payload_sha256": hashlib.sha256(body).hexdigest(), **notes}
    log.info("vanta: synced %d resource(s), accepted %s, rejected %s", summary["sent"], summary["accepted"],
             summary["rejected"])
    return summary


def run_hourly(collect: Callable[[], list[tuple[str, dict]]], *, tokens: TokenSource, transport: Transport,
               resource_id: str, iterations: int | None = None, interval: float = SYNC_INTERVAL_SECONDS,
               sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
               on_error: Callable[[Exception], None] | None = None, **sync_kw) -> list[dict]:
    """Every `interval` seconds: collect the current findings and sync_once().
    A failed run is logged and retried at the next tick; the loop keeps going.
    `iterations=None` runs until the process stops (for the hosted worker)."""
    out, n = [], 0
    while iterations is None or n < iterations:
        start = clock()
        try:
            out.append(sync_once(collect(), tokens=tokens, transport=transport, resource_id=resource_id,
                                 sleep=sleep, **sync_kw))
        except (VantaError, OSError, ValueError) as exc:
            log.error("vanta: sync failed: %s", exc)
            out.append({"error": str(exc)})
            if on_error:
                on_error(exc)
        n += 1
        if iterations is not None and n >= iterations:
            break
        sleep(max(0.0, interval - (clock() - start)))
    return out


def from_env(transport: Transport, env: dict | None = None) -> tuple[TokenSource, str]:
    """Private-integration setup from VANTA_CLIENT_ID, VANTA_CLIENT_SECRET, VANTA_RESOURCE_ID."""
    env = os.environ if env is None else env
    return TokenSource(Credentials.from_env(env), transport), env.get("VANTA_RESOURCE_ID", "")

