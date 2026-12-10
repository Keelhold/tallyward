# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Normalized asset and finding model, stored as JSON."""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from typing import Optional

ASSET_KINDS = (
    "model_api_use",
    "sdk_dependency",
    "model_file",
    "mcp_server",
    "agent_config",
    "cloud_ai_resource",
)
SEVERITIES = ("info", "low", "medium", "high", "critical")
SCHEMA_VERSION = "tallyward.inventory/v1"


def utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def rel(path: str, root: str) -> str:
    try:
        return os.path.relpath(path, root).replace(os.sep, "/")
    except ValueError:  # different drive on Windows
        return path.replace(os.sep, "/")


@dataclass
class Evidence:
    """Where an asset or finding was observed. Never holds secret values."""
    source: str                      # collector name, e.g. code.python_import
    path: str                        # file path relative to scan root
    line: Optional[int] = None
    record: Optional[str] = None     # log record locator, e.g. eventID
    excerpt: Optional[str] = None    # short, redacted snippet


@dataclass
class Asset:
    kind: str
    name: str
    provider: Optional[str] = None
    version: Optional[str] = None
    owner: Optional[str] = None
    first_seen: Optional[str] = None
    details: dict = field(default_factory=dict)
    evidence: list = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.name}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["key"] = self.key
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Asset":
        ev = [Evidence(**e) for e in d.get("evidence", [])]
        return cls(kind=d["kind"], name=d["name"], provider=d.get("provider"),
                   version=d.get("version"), owner=d.get("owner"),
                   first_seen=d.get("first_seen"), details=d.get("details", {}), evidence=ev)


@dataclass
class Finding:
    type: str                        # key into mappings/controls.yaml
    title: str
    severity: str
    asset_key: Optional[str] = None
    status: str = "fail"             # fail | pass (probes record passes too)
    detail: str = ""
    evidence: list = field(default_factory=list)
    phase: str = "discover"          # discover | diff | prove

    @property
    def id(self) -> str:
        h = hashlib.sha256(f"{self.type}|{self.asset_key}|{self.detail}".encode()).hexdigest()
        return f"TW-{h[:12]}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["id"] = self.id
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        d = dict(d)
        d.pop("id", None)
        d["evidence"] = [Evidence(**e) for e in d.get("evidence", [])]
        return cls(**d)


class Inventory:
    """Asset collection keyed by kind:name; merges evidence for repeat sightings."""

    def __init__(self):
        self.assets: dict = {}
        self.findings: list = []
        self.scanned_roots: list = []
        self.generated_at = utcnow()

    def add(self, asset: Asset) -> Asset:
        if asset.kind not in ASSET_KINDS:
            raise ValueError(f"unknown asset kind {asset.kind}")
        cur = self.assets.get(asset.key)
        if cur is None:
            asset.first_seen = asset.first_seen or self.generated_at
            self.assets[asset.key] = asset
            return asset
        for ev in asset.evidence:
            if ev not in cur.evidence:
                cur.evidence.append(ev)
        cur.version = cur.version or asset.version
        cur.provider = cur.provider or asset.provider
        for k, v in asset.details.items():
            if isinstance(v, list) and isinstance(cur.details.get(k), list):
                cur.details[k] = sorted(set(cur.details[k]) | set(v), key=str)
            else:
                cur.details.setdefault(k, v)
        return cur

    def add_finding(self, f: Finding):
        if f.id not in {x.id for x in self.findings}:
            self.findings.append(f)

    def carry_first_seen(self, previous: "Inventory"):
        for key, a in self.assets.items():
            old = previous.assets.get(key)
            if old and old.first_seen:
                a.first_seen = min(a.first_seen, old.first_seen)

    def to_dict(self) -> dict:
        return {
            "schema": SCHEMA_VERSION,
            "generated_at": self.generated_at,
            "scanned_roots": self.scanned_roots,
            "assets": [self.assets[k].to_dict() for k in sorted(self.assets)],
            "findings": [f.to_dict() for f in self.findings],
        }

    def save(self, path: str):
        write_json(path, self.to_dict())

    @classmethod
    def load(cls, path: str) -> "Inventory":
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        inv = cls()
        inv.generated_at = d.get("generated_at", inv.generated_at)
        inv.scanned_roots = d.get("scanned_roots", [])
        for a in d.get("assets", []):
            asset = Asset.from_dict(a)
            inv.assets[asset.key] = asset
        inv.findings = [Finding.from_dict(f) for f in d.get("findings", [])]
        return inv


def write_json(path: str, data) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, indent=2, sort_keys=False)
        fh.write("\n")


def read_json(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)
