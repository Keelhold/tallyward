# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
import datetime as dt
import os
import tempfile

from tallyward import engagement


def write(root, relpath, text, mode="w"):
    path = os.path.join(root, *relpath.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as fh:
        fh.write(text)
    return path


def tmpdir(testcase):
    d = tempfile.TemporaryDirectory()
    testcase.addCleanup(d.cleanup)
    return d.name


def iso(t):
    return t.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def engagement_file(root, targets, max_requests=20, start=None, end=None, sign=True, probe_sets="canary-basic",
                    extra=""):
    now = dt.datetime.now(dt.timezone.utc)
    start = start or now - dt.timedelta(minutes=5)
    end = end or now + dt.timedelta(hours=1)
    lines = ["engagement:", "  id: test-001", '  approver: "Test approver"', '  approved_on: "2026-12-01"',
             "  window:", f'    start: "{iso(start)}"', f'    end: "{iso(end)}"',
             "  budget:", f"    max_requests: {max_requests}", f"  probe_sets: [{probe_sets}]", "  targets:"]
    for name, url in targets.items():
        lines += [f"    - name: {name}", f'      url: "{url}"']
    path = write(root, "engagement.yaml", "\n".join(lines) + "\n" + extra)
    if sign:
        engagement.approve(path)
    return path
