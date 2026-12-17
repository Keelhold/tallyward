# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 S.V., trading as Invictra
"""Live AI-BOM: one list of every model, agent, tool, MCP server and AI vendor,
with owner, scopes, data classes, credentials and last activity.

"Live" in this prototype means: every scan is merged into the previous AI-BOM,
keeping first_seen, updating last_seen, and recording what was added, removed
or changed. A hosted version would run the same merge on every connector poll.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any

FORMAT = "tallyward-aibom"
FORMAT_VERSION = "0.1"
KINDS = ("agent", "model", "tool", "mcp_server", "vendor")
SENSITIVE = {"pii", "phi", "pci", "secrets", "financial", "credentials", "customer"}
STALE_DAYS = 90

# A scope grants write if its name says so. Deliberately broad: a false "write"
# costs a review, a missed one hides risk.
_WRITE = re.compile(r"(readwrite|write|\.manage|manage\b|:admin|admin|fullaccess|full_access|put|create|delete|"
                    r"update|send|editor|^repo$|\*)", re.I)


def scope_is_write(scope: str) -> bool:
    return bool(_WRITE.search(scope or ""))


MAX_DEPTH = 64      # far past any real export; keeps every later step (asdict, json.dumps) clear of Python's own limit


class TooDeep(ValueError):
    """Nested past the limit. A caller that ignores files it cannot read must not ignore this one silently."""


def check_depth(doc: Any, where: str, limit: int = MAX_DEPTH) -> Any:
    """Return `doc`, or raise ValueError when its lists and objects nest more than `limit` deep."""
    level = [doc]
    for _ in range(limit + 1):
        level = [v for o in level if isinstance(o, (dict, list)) for v in (o.values() if isinstance(o, dict) else o)]
        if not level:
            return doc
    raise TooDeep(f"{where}: JSON nested too deeply")


def parse_json(text: str, where: str, limit: int = MAX_DEPTH) -> Any:
    """json.loads that answers deep nesting with ValueError, never RecursionError, and names the source."""
    try:
        doc = json.loads(text)
    except RecursionError:
        raise TooDeep(f"{where}: JSON nested too deeply") from None
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise
    except ValueError as exc:       # a number with more digits than Python converts
        raise ValueError(f"{where}: {exc}") from None
    return check_depth(doc, where, limit)


@dataclass
class Asset:
    id: str
    kind: str
    name: str
    platform: str
    owner: str | None = None
    owner_status: str = "unknown"          # active | departed | unknown
    scopes: list[str] = field(default_factory=list)
    data_classes: list[str] = field(default_factory=list)
    uses: list[str] = field(default_factory=list)          # tools, models, MCP servers
    delegates_to: list[str] = field(default_factory=list)  # other agents it calls
    delegation_auth: bool | None = None
    external: bool = False                 # runs outside the organisation
    verified: bool | None = None           # publisher verified or version pinned
    capabilities: list[str] = field(default_factory=list)  # code_exec, memory_write, ...
    credentials: list[dict] = field(default_factory=list)  # {id, type, last_used, created}
    human_approval: bool | None = None
    last_activity: str | None = None
    vendor: str | None = None
    source: str = ""
    first_seen: str | None = None
    last_seen: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Asset":
        known = set(cls.__dataclass_fields__)  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in d.items() if k in known})

    @property
    def has_write(self) -> bool:
        return any(scope_is_write(s) for s in self.scopes)

    @property
    def has_owner(self) -> bool:
        return bool(self.owner) and self.owner_status != "departed"

    def stale_oauth(self, as_of: dt.date) -> list[str]:
        """OAuth grants unused for STALE_DAYS or more (or never used and older than that)."""
        out = []
        for c in self.credentials:
            if c.get("type") != "oauth":
                continue
            when = c.get("last_used") or c.get("created")
            if not when:
                out.append(c.get("id", "?"))
                continue
            try:
                d = dt.date.fromisoformat(str(when)[:10])
            except ValueError:
                out.append(c.get("id", "?"))
                continue
            if (as_of - d).days >= STALE_DAYS:
                out.append(c.get("id", "?"))
        return out


class AIBOM:
    def __init__(self, org: str = "", as_of: str | None = None):
        self.org = org
        self.as_of = as_of or dt.date.today().isoformat()
        self.assets: dict[str, Asset] = {}
        self.sources: list[dict] = []
        self.changes: dict[str, list] = {"added": [], "removed": [], "changed": []}

    def add(self, a: Asset) -> None:
        if a.kind not in KINDS:
            raise ValueError(f"asset {a.id}: unknown kind {a.kind!r}")
        a.first_seen = a.first_seen or self.as_of
        a.last_seen = self.as_of
        self.assets[a.id] = a

    def by_kind(self) -> dict[str, int]:
        out = {k: 0 for k in KINDS}
        for a in self.assets.values():
            out[a.kind] += 1
        return out

    def by_platform(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for a in self.assets.values():
            out[a.platform] = out.get(a.platform, 0) + 1
        return dict(sorted(out.items()))

    def agents(self) -> list[Asset]:
        return [a for a in self.assets.values() if a.kind == "agent"]

    def merge_previous(self, prev: "AIBOM") -> None:
        """Carry first_seen and record what changed since the previous AI-BOM."""
        watched = ("owner", "owner_status", "scopes", "uses", "delegates_to", "external", "verified",
                   "capabilities", "data_classes")
        for aid, a in self.assets.items():
            old = prev.assets.get(aid)
            if old is None:
                self.changes["added"].append(aid)
                continue
            a.first_seen = old.first_seen or a.first_seen
            diff = [f for f in watched if getattr(old, f) != getattr(a, f)]
            if diff:
                self.changes["changed"].append({"id": aid, "fields": diff})
        self.changes["removed"] = sorted(set(prev.assets) - set(self.assets))

    def to_dict(self) -> dict:
        return {"format": FORMAT, "format_version": FORMAT_VERSION, "org": self.org, "as_of": self.as_of,
                "summary": {"assets": len(self.assets), "by_kind": self.by_kind(), "by_platform": self.by_platform()},
                "sources": self.sources, "changes": self.changes,
                "assets": [self.assets[k].to_dict() for k in sorted(self.assets)]}

    def save(self, path: str) -> bytes:
        data = (json.dumps(self.to_dict(), indent=2, sort_keys=False) + "\n").encode("utf-8")
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return data

    @classmethod
    def from_dict(cls, d: Any) -> "AIBOM":
        if not isinstance(d, dict) or d.get("format") != FORMAT:
            raise ValueError("not a tallyward-aibom document")
        b = cls(d.get("org", ""), d.get("as_of"))
        b.sources = d.get("sources", [])
        for x in d.get("assets", []):
            a = Asset.from_dict(x)
            b.assets[a.id] = a
        return b

    @classmethod
    def load(cls, path: str) -> "AIBOM":
        with open(path, encoding="utf-8") as fh:
            return cls.from_dict(parse_json(fh.read(), path, 2 * MAX_DEPTH))     # an inventory wraps what an export held
