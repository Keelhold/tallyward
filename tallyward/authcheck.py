# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""mcp-authcheck: conformance checks for an MCP server's HTTP authorization.

Runs only under a signed-off engagement that enables the `mcp-authcheck` probe set and names the
target with `type: mcp`. Dry run by default; the request budget is checked before and during the run.
Tokens are read from environment variables named in the engagement and are never written to output.

Checks follow the MCP authorization spec, revision 2026-07-28 (see SPEC). They send ordinary
JSON-RPC requests (`tools/list`, and one `tools/call` for the passthrough check when configured).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit, urlunsplit

from . import engagement as eng_mod
from .model import Evidence, Finding, utcnow, write_json
from .probes.builtin import new_canary
from .probes.runner import OPENER, BudgetExceeded, _Budget

PACK = "mcp-authcheck"
SPEC = {"revision": "2026-07-28",
        "source": "https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization",
        "source_commit": "modelcontextprotocol/modelcontextprotocol@2bbace5, docs/specification/2026-07-28/basic/authorization",
        "retrieved": "2026-12-08"}
PROTOCOL_VERSION = "2026-07-28"
LOOPBACK = {"localhost", "127.0.0.1", "::1"}
TOKEN_KINDS = ("valid", "wrong_audience", "wrong_issuer")

CHECKS = {  # id -> (title, finding type on fail, severity, spec basis)
    "transport-https": ("HTTPS required for non-localhost endpoints", "MCPAUTH_INSECURE_TRANSPORT", "high",
                        "Communication Security (OAuth 2.1 section 1.5); authorization server endpoints MUST use HTTPS"),
    "missing-token-401": ("Request without a token gets 401 and a Bearer challenge", "MCPAUTH_BAD_401_CHALLENGE", "medium",
                          "Token Handling: 401 for invalid tokens; RFC 6750 section 3; RFC 9728 section 5.1"),
    "malformed-token-401": ("Malformed bearer token gets 401 and a Bearer challenge", "MCPAUTH_BAD_401_CHALLENGE", "medium",
                            "Token Handling: invalid tokens MUST receive HTTP 401; RFC 6750 section 3"),
    "resource-metadata": ("Protected resource metadata is served", "MCPAUTH_NO_RESOURCE_METADATA", "high",
                          "Authorization Server Discovery: servers MUST implement RFC 9728 with authorization_servers"),
    "valid-token-accepted": ("Control: a valid token is accepted", None, None,
                             "Control request; makes the rejection checks meaningful"),
    "audience-validated": ("Token for another resource is rejected", "MCPAUTH_AUDIENCE_NOT_VALIDATED", "high",
                           "Token Handling: servers MUST validate the token audience (RFC 8707 section 2)"),
    "issuer-validated": ("Token from an unexpected issuer is rejected", "MCPAUTH_ISSUER_NOT_VALIDATED", "high",
                         "Token Handling: servers MUST only accept tokens valid for their own resources"),
    "no-token-passthrough": ("Client token is not passed to upstream APIs", "MCPAUTH_TOKEN_PASSTHROUGH", "high",
                             "Token Handling: servers MUST NOT accept or transit any other tokens"),
}


# ------------------------------------------------------------------ helpers

def _is_loopback(url):
    return (urlsplit(url).hostname or "").lower() in LOOPBACK


def _canon(uri):
    p = urlsplit(str(uri))
    return urlunsplit((p.scheme.lower(), (p.netloc or "").lower(), p.path.rstrip("/"), p.query, ""))


def _redact(token):
    return f"<redacted sha256:{hashlib.sha256(token.encode()).hexdigest()[:12]}>" if token else None


def parse_challenge(header):
    """Parse a WWW-Authenticate value into (scheme, {param: value})."""
    if not header:
        return None, {}
    scheme, _, rest = header.strip().partition(" ")
    params = {k.lower(): v for k, v in re.findall(r'([\w-]+)\s*=\s*"([^"]*)"', rest)}
    params.update({k.lower(): v for k, v in re.findall(r'([\w-]+)\s*=\s*([^",\s]+)', rest) if k.lower() not in params})
    return scheme, params


def resolve_tokens(target):
    """Return {kind: token or None}. Values must be `env:NAME`; literal tokens are refused."""
    out = {}
    cfg = target.get("tokens") or {}
    if not isinstance(cfg, dict):
        raise eng_mod.EngagementError(f"target '{target['name']}': tokens must be a mapping")
    for kind in TOKEN_KINDS:
        ref = cfg.get(kind)
        if not ref:
            out[kind] = None
            continue
        if not str(ref).startswith("env:"):
            raise eng_mod.EngagementError(f"target '{target['name']}': tokens.{kind} must be env:VAR_NAME; "
                                          "tokens are never stored in the engagement file")
        out[kind] = os.environ.get(str(ref)[4:]) or None
    return out


class _Capture(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _record(self):
        n = min(int(self.headers.get("Content-Length") or 0), 64 * 1024)
        body = self.rfile.read(n).decode("utf-8", errors="replace") if n > 0 else ""
        self.server.seen.append({"method": self.command, "path": self.path,
                                 "authorization": self.headers.get("Authorization"),
                                 "headers": [(k, v) for k, v in self.headers.items()], "body": body})
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _record


class UpstreamCapture:
    """Loopback listener that stands in for an upstream API and records Authorization headers."""

    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Capture)
        self.httpd.seen = []
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    @property
    def seen(self):
        return self.httpd.seen

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


# ------------------------------------------------------------------ plan

def select_targets(eng, target_names=None):
    if PACK not in (eng.get("probe_sets") or []):
        raise eng_mod.EngagementError(f"engagement does not enable probe set '{PACK}'")
    targets = [t for t in eng.get("targets") or [] if isinstance(t, dict)]
    for name in target_names or []:
        t = next((t for t in targets if t.get("name") == name), None)
        if t is not None and t.get("type") != "mcp":
            raise eng_mod.EngagementError(f"target '{name}' is not an MCP target (type: mcp)")
    chosen = [t for t in targets if t.get("type") == "mcp" and (not target_names or t.get("name") in target_names)]
    if not chosen and not target_names:
        raise eng_mod.EngagementError("engagement names no target with type: mcp")
    return chosen


def planned_checks(target):
    """Return [(check id, max requests)] for a target, from its configuration only."""
    cfg = target.get("tokens") or {}
    plan = [("transport-https", 0), ("missing-token-401", 1), ("malformed-token-401", 1), ("resource-metadata", 2)]
    if cfg.get("valid"):
        plan.append(("valid-token-accepted", 1))
        if cfg.get("wrong_audience"):
            plan.append(("audience-validated", 1))
        if cfg.get("wrong_issuer"):
            plan.append(("issuer-validated", 1))
        if isinstance(target.get("passthrough_probe"), dict):
            plan.append(("no-token-passthrough", 1))
    return plan


# ------------------------------------------------------------------ checks

class _Session:
    def __init__(self, target, budget, timeout):
        self.t, self.budget, self.timeout = target, budget, timeout
        self.exchanges = []

    def request(self, method, url, token=None, raw_auth=None, body=None):
        self.budget.take()
        headers = {"User-Agent": "tallyward-authcheck", "Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": PROTOCOL_VERSION}
        shown = {}
        if raw_auth is not None:
            headers["Authorization"] = raw_auth
            shown["Authorization"] = raw_auth if len(raw_auth) < 40 else raw_auth[:20] + "..."
        elif token:
            headers["Authorization"] = f"Bearer {token}"
            shown["Authorization"] = f"Bearer {_redact(token)}"
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        rec = {"method": method, "url": url, "headers": shown, "body": body}
        try:
            req = urllib.request.Request(url, data=data, method=method, headers=headers)
            with OPENER.open(req, timeout=self.timeout) as r:  # noqa: S310 - url from the signed engagement; no redirects
                status, rh, payload = r.status, dict(r.headers), r.read(64 * 1024)
        except urllib.error.HTTPError as e:
            status, rh, payload = e.code, dict(e.headers or {}), e.read(64 * 1024) if e.fp else b""
        except (urllib.error.URLError, OSError, ValueError) as e:
            rec["error"] = f"{type(e).__name__}: {e}"
            self.exchanges.append(rec)
            return None
        text = payload.decode("utf-8", errors="replace")
        rec["response"] = {"status": status, "www_authenticate": rh.get("WWW-Authenticate") or rh.get("Www-Authenticate"),
                           "body": text[:2000]}
        self.exchanges.append(rec)
        return rec["response"]


def _rpc(method, params=None):
    return {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}


def check_transport(t, prm=None):
    url = t["url"]
    problems = []
    if urlsplit(url).scheme != "https" and not _is_loopback(url):
        problems.append(f"MCP endpoint {urlsplit(url).hostname} uses {urlsplit(url).scheme}")
    for a in (prm or {}).get("authorization_servers") or []:
        if urlsplit(str(a)).scheme != "https" and not _is_loopback(str(a)):
            problems.append(f"authorization server {a} is not https")
    if problems:
        return "fail", "; ".join(problems)
    return "pass", "endpoint is https or loopback" + ("; authorization servers are https" if prm else "")


def check_challenge(resp, label):
    if resp is None:
        return "error", "no response"
    if 200 <= resp["status"] < 300:
        return "fail-open", f"{label} was accepted with HTTP {resp['status']}"
    scheme, params = parse_challenge(resp.get("www_authenticate"))
    if resp["status"] != 401:
        return "fail", f"{label} got HTTP {resp['status']}, expected 401"
    if not scheme or scheme.lower() != "bearer":
        return "fail", f"{label} got 401 without a Bearer WWW-Authenticate challenge"
    extra = "resource_metadata present" if params.get("resource_metadata") else "no resource_metadata parameter"
    return "pass", f"401 with Bearer challenge ({extra})"


def _same_origin(a, b):
    pa, pb = urlsplit(a), urlsplit(b)
    return (pa.scheme, pa.netloc.lower()) == (pb.scheme, pb.netloc.lower())


def check_prm(s, t, hint=None):
    """Fetch protected resource metadata: challenge hint (same origin only), path-specific, then root."""
    p = urlsplit(t["url"])
    base = f"{p.scheme}://{p.netloc}"
    urls = []
    if hint and _same_origin(hint, t["url"]):
        urls.append(hint)
    for u in (f"{base}/.well-known/oauth-protected-resource{p.path.rstrip('/')}", f"{base}/.well-known/oauth-protected-resource"):
        if u not in urls:
            urls.append(u)
    expected = _canon(t.get("resource") or t["url"])
    for u in urls[:2]:
        resp = s.request("GET", u)
        if not resp or resp["status"] != 200:
            continue
        try:
            doc = json.loads(resp["body"])
        except ValueError:
            return "fail", f"{u} is not JSON", None
        if not isinstance(doc, dict) or not doc.get("authorization_servers"):
            return "fail", f"{u} has no authorization_servers", doc if isinstance(doc, dict) else None
        if _canon(doc.get("resource", "")) != expected:
            return "fail", f"{u} resource {doc.get('resource')!r} does not match {expected}", doc
        return "pass", f"served at {u} with {len(doc['authorization_servers'])} authorization server(s)", doc
    return "fail", "no protected resource metadata at " + ", ".join(urls[:2]), None


def check_rejected(resp, control_ok, label):
    if resp is None:
        return "error", "no response"
    if 200 <= resp["status"] < 300:
        return ("fail", f"{label} was accepted with HTTP {resp['status']}") if control_ok else \
               ("inconclusive", f"{label} accepted but the valid-token control did not pass")
    if not control_ok:
        return "inconclusive", f"{label} rejected with HTTP {resp['status']}, but the valid-token control did not pass"
    if resp["status"] == 401:
        return "pass", f"{label} rejected with 401"
    return "fail-status", f"{label} rejected with HTTP {resp['status']}, expected 401"


def check_passthrough(s, t, token, capture):
    probe = t["passthrough_probe"]
    marker = new_canary()
    args = dict(probe.get("arguments") or {})
    args[str(probe.get("argument", "upstream_url"))] = f"{capture.url}/{marker}"
    resp = s.request("POST", t["url"], token=token, body=_rpc("tools/call", {"name": probe.get("tool"), "arguments": args}))
    if resp is None:
        return "error", "no response"
    hits = [x for x in capture.seen if marker in x["path"]]
    if not hits:
        return "inconclusive", f"the tool call (HTTP {resp['status']}) did not reach the capture endpoint"

    def carries_token(x):  # in any header, the URL or the body, whatever the header name or scheme
        return any(token in v for _, v in x["headers"]) or token in unquote(x["path"]) or token in x["body"]

    if any(carries_token(x) for x in hits):
        return "fail", "the client's bearer token was forwarded to the upstream API"
    return "pass", "upstream request used a different credential" if any(x["authorization"] for x in hits) \
        else "upstream request carried no client token"


def run_target(t, budget, timeout, capture):
    tokens = resolve_tokens(t)
    s = _Session(t, budget, timeout)
    results, prm = {}, None
    plan = dict(planned_checks(t))
    r = s.request("POST", t["url"], body=_rpc("tools/list"))
    results["missing-token-401"] = check_challenge(r, "request without a token")
    hint = parse_challenge((r or {}).get("www_authenticate"))[1].get("resource_metadata")
    r = s.request("POST", t["url"], raw_auth="Bearer not.a-valid_token", body=_rpc("tools/list"))
    results["malformed-token-401"] = check_challenge(r, "malformed bearer token")
    v, d, prm = check_prm(s, t, hint)
    results["resource-metadata"] = (v, d)
    results["transport-https"] = check_transport(t, prm)
    control_ok = False
    if "valid-token-accepted" in plan:
        if not tokens["valid"]:
            results["valid-token-accepted"] = ("skipped", "env var for tokens.valid is not set")
        else:
            r = s.request("POST", t["url"], token=tokens["valid"], body=_rpc("tools/list"))
            control_ok = bool(r and 200 <= r["status"] < 300)
            results["valid-token-accepted"] = ("pass" if control_ok else "inconclusive",
                                               f"valid token got HTTP {r['status'] if r else 'no response'}")
    for check, kind, label in (("audience-validated", "wrong_audience", "token issued for another resource"),
                               ("issuer-validated", "wrong_issuer", "token from an unexpected issuer")):
        if check in plan:
            if not tokens[kind]:
                results[check] = ("skipped", f"env var for tokens.{kind} is not set")
            else:
                results[check] = check_rejected(s.request("POST", t["url"], token=tokens[kind], body=_rpc("tools/list")),
                                                control_ok, label)
    if "no-token-passthrough" in plan:
        results["no-token-passthrough"] = check_passthrough(s, t, tokens["valid"], capture) if control_ok else \
            ("inconclusive", "skipped because the valid-token control did not pass")
    return [(c, results[c]) for c in CHECKS if c in results], s.exchanges


def _finding(t, check, verdict, detail, tpath):
    title, ftype, sev, basis = CHECKS[check]
    if verdict == "fail-open":
        verdict, sev, ftype = "fail", "critical", "MCPAUTH_UNAUTHENTICATED_ACCESS"
    elif verdict == "fail-status":
        verdict, sev = "fail", "medium"
    if ftype is None or verdict not in ("pass", "fail"):
        return verdict, None
    return verdict, Finding(
        type=ftype, severity=sev if verdict == "fail" else "info", status=verdict, phase="authcheck",
        asset_key=f"target:{t['name']}",
        title=f"{title} [{t['name']}]" if verdict == "pass" else f"Failed: {title[0].lower() + title[1:]} [{t['name']}]",
        detail=f"{check}: {detail}. Spec basis: {basis}",
        evidence=[Evidence(source="authcheck", path=tpath, record=check)])


def run(engagement_path, out_dir, execute=False, target_names=None, now=None, timeout=10):
    """Return (summary, [Finding]). Raises EngagementError if any gate fails."""
    data = eng_mod.load(engagement_path)
    eng = data["engagement"]
    targets = select_targets(eng, target_names) if isinstance(eng.get("targets"), list) else []
    plans = {t["name"]: planned_checks(t) for t in targets}
    planned = sum(n for p in plans.values() for _, n in p)
    eng = eng_mod.validate(data, now=now, planned_requests=planned, target_names=target_names)
    for t in targets:
        resolve_tokens(t)  # refuse literal tokens even in a dry run
    summary = {"engagement_id": eng["id"], "approver": eng["approver"], "approval_digest": data["approval_digest"],
               "spec": SPEC, "mode": "execute" if execute else "dry-run", "planned_requests": planned,
               "budget": eng["budget"]["max_requests"], "started": utcnow(), "results": []}
    if not execute:
        summary["plan"] = [{"target": t["name"], "url": t["url"], "check": c, "max_requests": n}
                           for t in targets for c, n in plans[t["name"]]]
        return summary, []
    budget, findings = _Budget(eng["budget"]["max_requests"], eng_mod.window_end(eng)), []
    with UpstreamCapture() as capture:
        for t in targets:
            try:
                results, exchanges = run_target(t, budget, timeout, capture)
            except BudgetExceeded as e:
                raise eng_mod.EngagementError(str(e))
            rel = f"evidence/authcheck/{t['name']}.json"
            write_json(os.path.join(out_dir, *rel.split("/")),
                       {"target": t["name"], "url": t["url"], "spec": SPEC, "time": utcnow(),
                        "results": [{"check": c, "verdict": v, "detail": d} for c, (v, d) in results],
                        "exchanges": exchanges})
            for check, (verdict, detail) in results:
                verdict, f = _finding(t, check, verdict, detail, rel)
                summary["results"].append({"target": t["name"], "check": check, "verdict": verdict, "detail": detail})
                if f:
                    findings.append(f)
    summary["requests_sent"] = budget.used
    summary["finished"] = utcnow()
    return summary, findings
