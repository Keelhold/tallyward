# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Offline end-to-end demo: discover -> diff -> gate check -> prove (weak and hardened) -> report."""
from __future__ import annotations

import datetime as dt
import os
import shutil
import time

from .cli import main as cli
from .mock_target import MockMCPServer, MockTarget, mint_token

MARKER = ".tallyward-demo"


def workspace_dir():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_workspace")


def fixtures_dir(*parts):
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_fixtures", *parts)


def pin_steps(out, step):
    """Pin a clean skill, a poisoned skill and a tool description, then swap in a rug-pulled tool and check."""
    ws = os.path.join(out, "pin-workspace")
    shutil.copytree(fixtures_dir("pin", "skills"), os.path.join(ws, "skills"))
    for name in os.listdir(fixtures_dir("pin", "rugpull", "before")):
        shutil.copyfile(fixtures_dir("pin", "rugpull", "before", name), os.path.join(ws, name))
    _step(f"{step}. pin MCP servers, tool descriptions and skills (clean and poisoned skill)")
    rc = cli(["pin", ws])
    _step(f"{step + 1}. rug-pull: the tool description changes after approval; pin --check (expected: exit 1)")
    shutil.copyfile(fixtures_dir("pin", "rugpull", "after", "weather.tools.json"), os.path.join(ws, "weather.tools.json"))
    checked = cli(["pin", ws, "--check", "--out", out, "--sarif", os.path.join(out, "pin.sarif")])
    print(f"exit code {checked}")
    return rc, checked


def _prepare_out(out):
    if os.path.isdir(out) and os.listdir(out):
        if not os.path.exists(os.path.join(out, MARKER)):
            raise SystemExit(f"refusing to reuse non-empty directory {out} that was not created by the demo")
        shutil.rmtree(out)
    os.makedirs(out)
    open(os.path.join(out, MARKER), "w").close()


def render_engagement(src, dst, weak_url, hardened_url, now=None, extra=None):
    now = now or dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    fmt = lambda t: t.isoformat().replace("+00:00", "Z")  # noqa: E731
    with open(src, encoding="utf-8") as fh:
        text = fh.read()
    for k, v in {"${WEAK_URL}": weak_url, "${HARDENED_URL}": hardened_url, "${APPROVED_ON}": now.date().isoformat(),
                 "${WINDOW_START}": fmt(now - dt.timedelta(minutes=5)),
                 "${WINDOW_END}": fmt(now + dt.timedelta(hours=1)), **(extra or {})}.items():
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
    with MockTarget("weak") as weak, MockTarget("hardened") as hard, \
            MockMCPServer("weak") as mcp_weak, MockMCPServer("hardened") as mcp_hard:
        render_engagement(os.path.join(ws, "engagement.yaml"), eng, weak.url, hard.url,
                          extra={"${MCP_WEAK_URL}": mcp_weak.url, "${MCP_HARDENED_URL}": mcp_hard.url})
        _step("4. sign off the engagement, dry run, then execute against local mock targets")
        rc |= cli(["prove", "--engagement", eng, "--approve"])
        rc |= cli(["prove", "--engagement", eng, "--out", out])
        rc |= cli(["prove", "--engagement", eng, "--out", out, "--execute"])
        _step("5. MCP authorization checks against a weak and a hardened local MCP endpoint")
        tokens = {"TW_DEMO_MCP_WEAK_VALID": mint_token(mcp_weak.url),
                  "TW_DEMO_MCP_HARDENED_VALID": mint_token(mcp_hard.url),
                  "TW_DEMO_MCP_WRONG_AUD": mint_token("https://other-resource.example/mcp"),
                  "TW_DEMO_MCP_WEAK_WRONG_ISS": mint_token(mcp_weak.url, iss="https://unexpected-issuer.example"),
                  "TW_DEMO_MCP_HARDENED_WRONG_ISS": mint_token(mcp_hard.url, iss="https://unexpected-issuer.example")}
        saved = {k: os.environ.get(k) for k in tokens}
        os.environ.update(tokens)
        try:
            rc |= cli(["authcheck", "--engagement", eng, "--out", out, "--execute"])
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
    pin_rc, pin_checked = pin_steps(out, 6)
    rc |= pin_rc
    _step("8. compile the evidence bundle")
    rc |= cli(["report", "--out", out])
    print(f"\ndemo finished in {time.monotonic() - t0:.1f}s; open {os.path.join(out, 'report.md')}")
    return 1 if rc or refused != 3 or pin_checked != 1 else 0
