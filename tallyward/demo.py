"""Offline end-to-end demo: discover -> diff -> gate check -> prove (weak and hardened) -> report."""
from __future__ import annotations

import datetime as dt
import os
import shutil
import time

from .cli import main as cli
from .mock_target import MockTarget

MARKER = ".tallyward-demo"


def workspace_dir():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_workspace")


def _prepare_out(out):
    if os.path.isdir(out) and os.listdir(out):
        if not os.path.exists(os.path.join(out, MARKER)):
            raise SystemExit(f"refusing to reuse non-empty directory {out} that was not created by the demo")
        shutil.rmtree(out)
    os.makedirs(out)
    open(os.path.join(out, MARKER), "w").close()


def render_engagement(src, dst, weak_url, hardened_url, now=None):
    now = now or dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    fmt = lambda t: t.isoformat().replace("+00:00", "Z")  # noqa: E731
    with open(src, encoding="utf-8") as fh:
        text = fh.read()
    for k, v in {"${WEAK_URL}": weak_url, "${HARDENED_URL}": hardened_url, "${APPROVED_ON}": now.date().isoformat(),
                 "${WINDOW_START}": fmt(now - dt.timedelta(minutes=5)),
                 "${WINDOW_END}": fmt(now + dt.timedelta(hours=1))}.items():
        text = text.replace(k, v)
    with open(dst, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _step(title):
    print(f"\n=== {title}")


def run(out="tallyward-demo-out"):
    t0 = time.monotonic()
    ws = workspace_dir()
    _prepare_out(out)
    _step("1. discover (read-only) over the demo workspace")
    rc = cli(["discover", ws, "--out", out])
    _step("2. diff against the declared inventory")
    rc |= cli(["diff", os.path.join(ws, "declared-inventory.yaml"), "--out", out])
    _step("3. prove without a signed-off engagement (expected: refused)")
    eng = os.path.join(out, "engagement.yaml")
    shutil.copyfile(os.path.join(ws, "engagement.yaml"), eng)
    refused = cli(["prove", "--engagement", eng, "--out", out, "--execute"])
    print(f"exit code {refused}")
    with MockTarget("weak") as weak, MockTarget("hardened") as hard:
        render_engagement(os.path.join(ws, "engagement.yaml"), eng, weak.url, hard.url)
        _step("4. sign off the engagement, dry run, then execute against local mock targets")
        rc |= cli(["prove", "--engagement", eng, "--approve"])
        rc |= cli(["prove", "--engagement", eng, "--out", out])
        rc |= cli(["prove", "--engagement", eng, "--out", out, "--execute"])
    _step("5. compile the evidence bundle")
    rc |= cli(["report", "--out", out])
    print(f"\ndemo finished in {time.monotonic() - t0:.1f}s; open {os.path.join(out, 'report.md')}")
    return 1 if rc or refused != 3 else 0
