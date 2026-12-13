# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Tallyward Access Manifest (TAM): what a connector may touch, declared up front.

Each connector version declares the exact permissions it needs (each with a
purpose and a documentation source), every API call it can make, the fields it
keeps, what it never collects, its egress hosts and the permissions it must
never hold. At run time the session refuses any undeclared call, logs every
call it does make, and `access_record` turns manifest + call log into a KEL
control record whose evidence is the manifest and the log themselves. A
customer can then prove exactly what Tallyward accessed and reconcile the log
against their own CloudTrail, Entra sign-in log, GitHub audit log or Okta
System Log.

`verified: false` marks any name we could not confirm on the vendor's current
documentation page. None of the connectors has run against a live tenant yet.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from .. import __version__
from ..kel import core as kel

MANIFEST_FORMAT = "tallyward-access-manifest"
MANIFEST_VERSION = "0.1"
LIVE_STATUS = "not yet tested against a live tenant"


@dataclass
class Permission:
    name: str
    purpose: str
    verified: bool
    source: str = ""
    module: str = "core"        # "core" or an opt-in module name

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ApiCall:
    id: str
    method: str
    endpoint: str               # URL template with {placeholders}, or "sdk:<service>:<Operation>"
    permission: str
    purpose: str
    verified: bool
    source: str = ""
    module: str = "core"
    min_interval_ms: int = 0

    def __post_init__(self):
        self.method = self.method.upper()
        parts = re.split(r"(\{[^}]+\})", self.endpoint)
        self._rx = re.compile("^" + "".join("[^/?#]+" if p.startswith("{") else re.escape(p) for p in parts) + "$")

    def matches(self, endpoint: str) -> bool:
        return bool(self._rx.match(endpoint))

    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if not k.startswith("_")}


@dataclass
class AccessManifest:
    platform: str
    title: str
    export_platform: str
    auth_methods: list[str]
    permissions: list[Permission]
    calls: list[ApiCall]
    fields_kept: list[str]
    never_collected: list[str]
    egress: list[str]
    forbidden_permissions: list[str] = field(default_factory=list)
    modules: dict[str, str] = field(default_factory=dict)   # opt-in module -> what it adds
    retention: str = "Tallyward keeps nothing: the export, call log and manifest are written only to --out."
    notes: list[str] = field(default_factory=list)
    connector_version: str = __version__

    def __post_init__(self):
        ids = [c.id for c in self.calls]
        if len(ids) != len(set(ids)):
            raise ValueError(f"{self.platform}: duplicate call ids in the manifest")
        perms = {p.name for p in self.permissions}
        for c in self.calls:
            if c.permission not in perms and c.permission != "none":
                raise ValueError(f"{self.platform}: call {c.id} needs undeclared permission {c.permission}")
            if c.module != "core" and c.module not in self.modules:
                raise ValueError(f"{self.platform}: call {c.id} uses undeclared module {c.module}")
        clash = perms & set(self.forbidden_permissions)
        if clash:
            raise ValueError(f"{self.platform}: permissions both requested and forbidden: {sorted(clash)}")
        self._by_id = {c.id: c for c in self.calls}

    def call(self, call_id: str) -> ApiCall | None:
        return self._by_id.get(call_id)

    def permission_names(self, modules: set[str] | None = None) -> list[str]:
        mods = (modules or set()) | {"core"}
        return [p.name for p in self.permissions if p.module in mods]

    def unverified(self) -> list[str]:
        return [f"permission {p.name}" for p in self.permissions if not p.verified] + \
               [f"call {c.id}" for c in self.calls if not c.verified]

    def to_dict(self) -> dict:
        return {"format": MANIFEST_FORMAT, "format_version": MANIFEST_VERSION, "platform": self.platform,
                "title": self.title, "connector_version": self.connector_version,
                "export_platform": self.export_platform, "live_tenant_status": LIVE_STATUS,
                "auth_methods": list(self.auth_methods), "permissions": [p.to_dict() for p in self.permissions],
                "forbidden_permissions": list(self.forbidden_permissions), "modules": dict(self.modules),
                "calls": [c.to_dict() for c in self.calls], "fields_kept": list(self.fields_kept),
                "never_collected": list(self.never_collected), "egress": list(self.egress),
                "retention": self.retention, "notes": list(self.notes)}

    def to_bytes(self) -> bytes:
        return kel.canonical_json(self.to_dict())

    def digest(self) -> str:
        return kel.sha256_hex(self.to_bytes())


# ------------------------------------------------------------------ checking a call log
def check_call_log(manifest: dict, log: dict) -> list[str]:
    """Problems with a call log against a manifest (both as dicts). Empty list = every call was declared.

    Works on the JSON files alone, so a customer or auditor can re-run it offline."""
    problems = []
    if log.get("manifest_sha256") != kel.sha256_hex(kel.canonical_json(manifest)):
        problems.append("call log names a different manifest than the one given")
    calls = {c["id"]: ApiCall(**{k: c[k] for k in ("id", "method", "endpoint", "permission", "purpose",
                                                    "verified", "source", "module", "min_interval_ms") if k in c})
             for c in manifest.get("calls", [])}
    for e in log.get("calls", []):
        c = calls.get(e.get("call_id"))
        where = f"call #{e.get('seq')} ({e.get('call_id')})"
        if c is None:
            problems.append(f"{where} is not in the manifest")
        elif c.method != str(e.get("method", "")).upper():
            problems.append(f"{where} used {e.get('method')} but the manifest declares {c.method}")
        elif not c.matches(str(e.get("endpoint", ""))):
            problems.append(f"{where} endpoint {e.get('endpoint')!r} does not match {c.endpoint!r}")
    return problems


def summarise_log(log: dict) -> dict:
    by_call: dict[str, int] = {}
    statuses: dict[str, int] = {}
    items = 0
    for e in log.get("calls", []):
        cid, st = str(e.get("call_id")), str(e.get("status"))
        by_call[cid] = by_call.get(cid, 0) + 1
        statuses[st] = statuses.get(st, 0) + 1
        items += e.get("count") or 0
    return {"calls": len(log.get("calls", [])), "by_call": dict(sorted(by_call.items())),
            "statuses": dict(sorted(statuses.items())), "items_returned": items}


def access_record(manifest: AccessManifest, log: dict, *, org: str,
                  evidence_files: list[tuple[str, bytes]] | None = None,
                  ran_at: str | None = None) -> tuple[dict, list[tuple[str, bytes]]]:
    """The KEL record proving what was accessed, and the evidence files it hashes.

    `evidence_files` are the exact bytes written to disk (manifest, call log, export); by default the
    canonical JSON of the manifest and the log."""
    evidence = list(evidence_files or [("access-manifest.json", manifest.to_bytes()),
                                       ("call-log.json", kel.canonical_json(log))])
    problems = check_call_log(manifest.to_dict(), log)
    s = summarise_log(log)
    data = {"kind": "access_manifest", "platform": manifest.platform, "manifest_sha256": manifest.digest(),
            "connector_version": manifest.connector_version, "dry_run": bool(log.get("dry_run")),
            "live_tenant_status": LIVE_STATUS, "calls": s["calls"], "by_call": s["by_call"],
            "statuses": s["statuses"], "items_returned": s["items_returned"],
            "gaps": [f"{g['call_id']}:{g['status']}" for g in log.get("gaps", [])][:50],
            "outside_manifest": problems[:50], "unverified_names": len(manifest.unverified())}
    ran_at = ran_at or kel.ts()
    stamp = ran_at.replace(":", "").replace("-", "")
    rec = kel.make_record(
        "TW-CONN-ACCESS", f"{manifest.title}: access manifest and call log", "fail" if problems else "pass",
        frameworks={"tallyward": ["connector-access-transparency"]},
        actor={"type": "tool", "id": f"tallyward-connect/{__version__}", "name": "tallyward connect"},
        target={"kind": "organization", "id": org or "unknown"},
        evidence=[kel.evidence_ref(n, b) for n, b in evidence],
        summary=(f"{s['calls']} call(s) logged against manifest {manifest.digest()[:12]}; "
                 + ("all declared" if not problems else f"{len(problems)} outside the manifest")),
        data=data, ran_at=ran_at, severity="none" if not problems else "high",
        record_id=f"TW-CONN-ACCESS-{manifest.platform}-{stamp}", rule_version=f"tam-{MANIFEST_VERSION}",
        correlation_id=f"tallyward-connect-{manifest.platform}-{stamp}")
    return rec, evidence
