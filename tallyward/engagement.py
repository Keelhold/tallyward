# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Engagement gate for active probes.

`tallyward prove` refuses to run unless an engagement file exists, is complete,
has been signed off (approval digest matches content), the current time is inside
the window, the target is named in it, and the planned request count fits the budget.

The approval digest is a SHA-256 over the canonical JSON form of the `engagement`
block. It makes post-approval edits detectable; it is not an identity signature.
Sign the file itself with cosign or your own PKI if you need approver identity.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re

from . import miniyaml

REQUIRED = ("id", "approver", "approved_on", "window", "budget", "probe_sets", "targets")
TARGET_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")  # names become evidence file names
DIGEST_RE = re.compile(r"^approval_digest:.*$", re.M)


class EngagementError(Exception):
    pass


def _parse_time(v, field):
    if isinstance(v, dt.datetime):
        t = v
    else:
        s = str(v).strip().replace("Z", "+00:00")
        try:
            t = dt.datetime.fromisoformat(s)
        except ValueError:
            raise EngagementError(f"engagement {field} is not an ISO-8601 time: {v!r}")
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t


def window_end(eng: dict):
    """End of the approved window as an aware datetime; runners stop sending requests after it."""
    return _parse_time(eng["window"]["end"], "window.end")


def digest(eng: dict) -> str:
    canon = json.dumps(eng, sort_keys=True, separators=(",", ":"), default=str)
    return "sha256:" + hashlib.sha256(canon.encode("utf-8")).hexdigest()


def load(path):
    try:
        data = miniyaml.load_file(path, builtin=True)  # same parser everywhere keeps the digest stable
    except FileNotFoundError:
        raise EngagementError(f"no engagement file at {path}; active probes need a signed-off engagement")
    except ValueError as e:
        raise EngagementError(f"engagement file could not be parsed: {e}")
    if not isinstance(data, dict) or not isinstance(data.get("engagement"), dict):
        raise EngagementError("engagement file must contain an 'engagement' mapping")
    return data


def approve(path):
    """Compute the digest for the engagement block and write it into the file."""
    data = load(path)
    d = digest(data["engagement"])
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    line = f'approval_digest: "{d}"'
    text = DIGEST_RE.sub(line, text) if DIGEST_RE.search(text) else text.rstrip("\n") + "\n" + line + "\n"
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return d


def validate(data: dict, now=None, planned_requests: int = 0, target_names=None) -> dict:
    """Return the engagement block if every gate passes, else raise EngagementError."""
    eng = data["engagement"]
    missing = [k for k in REQUIRED if not eng.get(k)]
    if missing:
        raise EngagementError("engagement is missing required fields: " + ", ".join(missing))
    got = data.get("approval_digest")
    if not got:
        raise EngagementError("engagement has not been signed off (no approval_digest); run `tallyward prove --approve`")
    if got != digest(eng):
        raise EngagementError("approval_digest does not match engagement content; it was edited after sign-off")
    now = now or dt.datetime.now(dt.timezone.utc)
    win = eng["window"]
    if not isinstance(win, dict) or "start" not in win or "end" not in win:
        raise EngagementError("engagement window needs start and end")
    start, end = _parse_time(win["start"], "window.start"), _parse_time(win["end"], "window.end")
    if end <= start:
        raise EngagementError("engagement window end is before start")
    if now < start:
        raise EngagementError(f"engagement window has not opened (starts {start.isoformat()})")
    if now > end:
        raise EngagementError(f"engagement window expired at {end.isoformat()}")
    budget = eng["budget"]
    max_req = budget.get("max_requests") if isinstance(budget, dict) else None
    if not isinstance(max_req, int) or max_req <= 0:
        raise EngagementError("engagement budget.max_requests must be a positive integer")
    if planned_requests > max_req:
        raise EngagementError(f"planned run needs {planned_requests} requests, over the budget of {max_req}")
    if not isinstance(eng["targets"], list):
        raise EngagementError("engagement targets must be a list")
    names = [t.get("name") if isinstance(t, dict) else None for t in eng["targets"]]
    for n in names:
        if not isinstance(n, str) or not TARGET_NAME_RE.match(n):
            raise EngagementError(f"target name {n!r} must be 1-64 letters, digits, '.', '_' or '-'")
    if len(set(names)) != len(names):
        raise EngagementError("target names must be unique")
    targets = {t["name"]: t for t in eng["targets"]}
    for name in target_names or []:
        if name not in targets:
            raise EngagementError(f"target '{name}' is not named in the engagement")
    for t in targets.values():
        if not str(t.get("url", "")).startswith(("http://", "https://")):
            raise EngagementError(f"target '{t.get('name')}' needs an http(s) url")
    return eng
