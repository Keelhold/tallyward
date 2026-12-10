# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Write a CycloneDX 1.6 SBOM for Tallyward's own release artifacts.

    python scripts/sbom.py dist/ > dist/tallyward.cdx.json

Tallyward has no runtime dependencies. The SBOM lists the built files (with
SHA-256) and the optional `kel` extra (cryptography and what it pulls in), read
from the hash-pinned .github/requirements-kel.txt that CI tests with. Standard
library only, so the release job needs no SBOM tool of its own.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import sys
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LICENSE = "PolyForm-Small-Business-1.0.0 AND Apache-2.0 AND CC-BY-4.0"


def _version() -> str:
    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as fh:
        return re.search(r'(?m)^version = "([^"]+)"', fh.read()).group(1)


def _pinned(path: str) -> list[dict]:
    out, cur = [], None
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            m = re.match(r"^([A-Za-z0-9_.-]+)==([^\s;\\]+)", line)
            if m:
                cur = {"type": "library", "name": m.group(1), "version": m.group(2), "scope": "optional",
                       "purl": f"pkg:pypi/{m.group(1).lower()}@{m.group(2)}", "hashes": []}
                out.append(cur)
            h = re.search(r"--hash=sha256:([0-9a-f]{64})", line)
            if h and cur is not None:
                cur["hashes"].append({"alg": "SHA-256", "content": h.group(1)})
    for c in out:
        c["properties"] = [{"name": "tallyward:extra", "value": "kel"}]
    return out


def build(dist: str, now: dt.datetime | None = None) -> dict:
    version = _version()
    files = []
    for n in sorted(os.listdir(dist)):
        if n.endswith((".whl", ".tar.gz")):
            with open(os.path.join(dist, n), "rb") as fh:
                digest = hashlib.sha256(fh.read()).hexdigest()
            files.append({"type": "file", "name": n, "version": version,
                          "hashes": [{"alg": "SHA-256", "content": digest}]})
    if not files:
        raise SystemExit(f"no wheel or sdist in {dist}")
    t = (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": t,
                     "tools": {"components": [{"type": "application", "name": "tallyward scripts/sbom.py"}]},
                     "component": {"type": "application", "bom-ref": "pkg:pypi/tallyward@" + version,
                                   "name": "tallyward", "version": version,
                                   "purl": f"pkg:pypi/tallyward@{version}",
                                   "licenses": [{"expression": LICENSE}],
                                   "externalReferences": [{"type": "vcs",
                                                           "url": "https://github.com/Keelhold/tallyward"}]}},
        "components": files + _pinned(os.path.join(ROOT, ".github", "requirements-kel.txt")),
    }


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    print(json.dumps(build(argv[0]), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
