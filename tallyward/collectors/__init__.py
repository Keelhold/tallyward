# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Read-only discovery collectors. None of them execute anything they find."""
from __future__ import annotations

import os

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
             ".pytest_cache", "dist", "build", "site-packages", ".idea"}
MAX_TEXT_BYTES = 2 * 1024 * 1024


def walk(root: str):
    """Yield file paths under root, skipping vendored and VCS directories. Does not follow symlinks."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            if not os.path.islink(path):
                yield path


def read_text(path: str):
    """Return file text, or None if too large, binary or unreadable."""
    try:
        if os.path.getsize(path) > MAX_TEXT_BYTES:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def run_all(root: str, inventory, include_user_mcp: bool = False):
    from . import cloudtrail, code, mcp

    root = os.path.abspath(root)
    inventory.scanned_roots.append(root)
    code.collect(root, inventory)
    mcp.collect(root, inventory, include_user_configs=include_user_mcp)
    cloudtrail.collect(root, inventory)
    return inventory
