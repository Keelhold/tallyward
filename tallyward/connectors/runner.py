# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Connector interface and the run pipeline.

    discover(session)          -> scope (accounts, regions, tenant, org ...)
    collect(session, scope)    -> raw metadata (never message or prompt content)
    normalise(raw, scope)      -> one `tallyward-export` 0.1 document

`connect()` runs the three steps, checks the export parses with the same
open-scan parser `tallyward scan` uses, and writes to --out:

    <platform>-export.json     the export (feed it to `tallyward scan`)
    access-manifest.json       what this connector may touch
    call-log.json              every call made: method, endpoint, time, status, count
    bundles/*.kel.json         with --keys: the signed access record (manifest + log + export hashes)

`preflight()` runs the connector's read-only checks plus the shared ones and
writes preflight.json (signed with --keys).
"""
from __future__ import annotations

import datetime as dt
import json
import os
from typing import Any

from ..openscan import checks, exports
from ..openscan.aibom import parse_json
from ..openscan.scan import store_evidence
from . import manifest as tam
from . import preflight as pf
from .base import ConnectorError, HttpTransport, Session


class Connector:
    platform = ""
    export_platform = ""
    title = ""

    def __init__(self, options: dict | None = None):
        self.options = dict(options or {})
        self.modules = set(self.options.get("modules") or ())

    # --- declared by each connector
    def manifest(self) -> tam.AccessManifest:  # pragma: no cover - abstract
        raise NotImplementedError

    def authenticate(self, session: Session) -> None:
        """Obtain short-lived credentials from the ambient environment. In dry run only log the planned call."""

    def discover(self, session: Session) -> dict:  # pragma: no cover - abstract
        raise NotImplementedError

    def collect(self, session: Session, scope: dict) -> dict:  # pragma: no cover - abstract
        raise NotImplementedError

    def normalise(self, raw: dict, scope: dict) -> dict:  # pragma: no cover - abstract
        raise NotImplementedError

    def preflight_checks(self, session: Session) -> tuple[list[pf.Item], str | None]:
        """Connector-specific items and the data region (or None)."""
        return [], None

    # --- shared
    def session(self, *, http: HttpTransport | None = None, dry_run: bool = False, **kw) -> Session:
        return Session(self.manifest(), http=http, dry_run=dry_run, enabled_modules=self.modules, **kw)

    def envelope(self, tenant: str, exported_at: str | None = None) -> dict:
        return {"format": exports.EXPORT_FORMAT, "format_version": exports.EXPORT_VERSION,
                "platform": self.export_platform, "tenant": tenant or "unknown",
                "org_domains": list(self.options.get("domains") or []),
                "exported_at": exported_at or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "recipe": {"name": f"live-connector-{self.platform}",
                           "field_names": tam.LIVE_STATUS}}


def _write_json(path: str, obj: Any) -> bytes:
    data = (json.dumps(obj, indent=2, sort_keys=False) + "\n").encode("utf-8")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    return data


def _sign(records: list[dict], key_dir: str, org: str, out: str, scope: str) -> str:
    path, _ = checks.sign_evidence(records, key_dir, org, out, scope=scope)
    return path


def connect(conn: Connector, out: str, *, session: Session | None = None, key_dir: str | None = None,
            dry_run: bool = False) -> dict:
    session = session or conn.session(dry_run=dry_run)
    m = session.manifest
    os.makedirs(out, exist_ok=True)
    mbytes = _write_json(os.path.join(out, "access-manifest.json"), m.to_dict())
    summary = {"platform": conn.platform, "dry_run": session.dry_run, "manifest_sha256": m.digest(),
               "export": None, "bundle": None, "assets": 0, "gaps": []}
    try:
        conn.authenticate(session)
        scope = conn.discover(session)
        raw = conn.collect(session, scope)
    finally:  # the call log is written even when a step fails
        log = session.call_log()
        lbytes = _write_json(os.path.join(out, "call-log.json"), log)
    summary["gaps"] = log["gaps"]
    summary["calls"] = len(log["calls"])
    export_name, export_bytes, org = None, None, scope.get("tenant") or "unknown"
    if session.dry_run:
        summary["plan"] = [f"{c['method']} {c['endpoint']}" for c in log["calls"]]
    else:
        doc = conn.normalise(raw, scope)
        assets = exports.normalize(doc)   # the same parser `tallyward scan` runs: fail here, not downstream
        export_name = f"{conn.platform}-export.json"
        export_bytes = _write_json(os.path.join(out, export_name), doc)
        summary["export"] = os.path.join(out, export_name)
        summary["assets"] = len(assets)
        org = doc.get("tenant") or org
    for data in (mbytes, lbytes) + ((export_bytes,) if export_bytes else ()):
        store_evidence(out, data)
    if key_dir:
        files = [("access-manifest.json", mbytes), ("call-log.json", lbytes)]
        if export_name:
            files.append((export_name, export_bytes))
        rec, _ = tam.access_record(m, log, org=org, evidence_files=files)
        summary["bundle"] = _sign([rec], key_dir, org, out, f"connector:{conn.platform}")
    problems = tam.check_call_log(m.to_dict(), log)
    if problems:  # cannot happen through Session, but the check is the customer's own proof
        raise ConnectorError("call log does not match the manifest: " + "; ".join(problems[:3]))
    return summary


def preflight(conn: Connector, out: str, *, session: Session | None = None, key_dir: str | None = None,
              dry_run: bool = False, policy: dict | None = None) -> dict:
    session = session or conn.session(dry_run=dry_run)
    m = session.manifest
    items: list[pf.Item] = []
    region = None
    if session.dry_run:
        items.append(pf.Item("identity", "identity", "INFO", "dry run: no credentials used, no calls sent"))
    else:
        try:
            conn.authenticate(session)
            ci, region = conn.preflight_checks(session)
            items += ci
        except ConnectorError as e:
            items.append(pf.Item("identity", "identity", "BLOCK", f"cannot authenticate: {e}"))
    items.append(pf.unverified_item(m))
    items += pf.TERMS.get(conn.platform, [])
    items += pf.policy_items(conn.platform, m, region, policy, conn.modules)
    report = pf.build(conn.platform, items, m, dry_run=session.dry_run)
    report["region"] = region
    log = session.call_log()
    report["calls"] = len(log["calls"])
    os.makedirs(out, exist_ok=True)
    rbytes = _write_json(os.path.join(out, "preflight.json"), report)
    lbytes = _write_json(os.path.join(out, "preflight-call-log.json"), log)
    mbytes = _write_json(os.path.join(out, "access-manifest.json"), m.to_dict())
    for b in (rbytes, lbytes, mbytes):
        store_evidence(out, b)
    if key_dir:
        org = conn.options.get("org") or "unknown"
        rec, _ = pf.record(report, org=org, report_bytes=rbytes)
        arec, _ = tam.access_record(m, log, org=org, evidence_files=[("access-manifest.json", mbytes),
                                                                     ("preflight-call-log.json", lbytes)])
        report["bundle"] = _sign([rec, arec], key_dir, org, out, f"preflight:{conn.platform}")
    return report


def grant_items(granted: set[str], manifest: tam.AccessManifest, modules: set[str], *, write_markers=(),
                ignore: set[str] = frozenset()) -> list[pf.Item]:
    """Compare granted permissions with the manifest: missing = WARN, excess = WARN, write/forbidden = BLOCK."""
    wanted = set(manifest.permission_names(modules))
    items = []
    missing = sorted(wanted - granted)
    extra = sorted(granted - wanted - set(ignore))
    forbidden = sorted(g for g in granted if g in manifest.forbidden_permissions
                       or any(mk in g for mk in write_markers))
    items.append(pf.Item("permissions-missing", "permissions", "WARN" if missing else "PASS",
                         f"not granted (those calls will be recorded as gaps): {', '.join(missing)}" if missing
                         else "every manifest permission is granted"))
    if forbidden:
        items.append(pf.Item("permissions-write", "permissions", "BLOCK",
                             f"write or token-minting permission(s) granted: {', '.join(forbidden)}; remove them"))
    extra = [e for e in extra if e not in forbidden]
    items.append(pf.Item("permissions-excess", "permissions", "WARN" if extra else "PASS",
                         f"granted beyond the manifest (excess privilege): {', '.join(extra)}" if extra
                         else "no permission beyond the manifest"))
    return items


def load_policy(path: str | None) -> dict | None:
    if not path:
        return None
    from .. import miniyaml
    if path.endswith(".json"):
        with open(path, encoding="utf-8") as fh:
            doc = parse_json(fh.read(), path)
    else:
        doc = miniyaml.load_file(path)
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: policy profile must be a mapping")
    return doc


def check_log_files(out: str) -> list[str]:
    """Offline: does out/call-log.json stay within out/access-manifest.json?"""
    with open(os.path.join(out, "access-manifest.json"), encoding="utf-8") as fh:
        m = parse_json(fh.read(), fh.name)
    with open(os.path.join(out, "call-log.json"), encoding="utf-8") as fh:
        log = parse_json(fh.read(), fh.name)
    return tam.check_call_log(m, log)


__all__ = ["Connector", "connect", "preflight", "grant_items", "load_policy", "check_log_files"]
