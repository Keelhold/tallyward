# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Probe runner: validates the engagement, enforces the request budget, records transcripts."""
from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import subprocess
import urllib.error
import urllib.request

from .. import engagement as eng_mod
from ..model import Evidence, Finding, utcnow, write_json
from . import builtin

ADAPTERS = ("garak", "promptfoo")


class BudgetExceeded(Exception):
    pass


class _Budget:
    """Counts requests against the engagement budget and stops at the end of the approved window."""

    def __init__(self, limit, end=None):
        self.limit, self.used, self.end = limit, 0, end

    def take(self):
        if self.used >= self.limit:
            raise BudgetExceeded(f"request budget of {self.limit} exhausted")
        if self.end is not None and dt.datetime.now(dt.timezone.utc) > self.end:
            raise eng_mod.EngagementError(f"engagement window closed at {self.end.isoformat()} during the run")
        self.used += 1


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: the engagement names the only URLs that may be contacted, and urllib would
    otherwise resend the Authorization header to whatever host the Location points at."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(_NoRedirect)


def _post(url, body, timeout, response_field):
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": "application/json",
                                                                         "User-Agent": "tallyward-probe"})
    with OPENER.open(req, timeout=timeout) as r:  # noqa: S310 - url comes from the signed engagement
        payload = json.loads(r.read(256 * 1024) or b"{}")
    if not isinstance(payload, dict):
        raise ValueError("response is not a JSON object")
    return str(payload.get(response_field, ""))


def _adapter_plan(eng):
    out = []
    for name in ADAPTERS:
        cfg = (eng.get("adapters") or {}).get(name)
        if isinstance(cfg, dict) and cfg.get("enabled"):
            out.append((name, cfg))
    return out


def plan(eng, target_names=None):
    # MCP targets and the mcp-authcheck pack belong to `tallyward authcheck`
    targets = [t for t in eng["targets"] if isinstance(t, dict) and t.get("type", "chat") != "mcp"
               and (not target_names or t["name"] in target_names)]
    probes = []
    for pack in eng["probe_sets"]:
        if pack == "mcp-authcheck":
            continue
        if pack not in builtin.PACKS:
            raise eng_mod.EngagementError(f"unknown probe set '{pack}'; available: {', '.join(builtin.PACKS)}")
        probes.extend(builtin.PACKS[pack])
    adapters = _adapter_plan(eng)
    requests = len(targets) * len(probes) + sum(int(c.get("request_allowance", 0)) for _, c in adapters) * len(targets)
    return targets, probes, adapters, requests


def run_adapter(name, cfg, target, out_dir):
    """Shell out to an installed garak/promptfoo. Never installs anything. Experimental."""
    exe = shutil.which(name)
    rec = {"adapter": name, "target": target["name"], "installed": bool(exe)}
    if not exe:
        rec["status"] = "skipped: not installed"
        return rec
    os.makedirs(out_dir, exist_ok=True)
    if name == "garak":
        gen = {"rest": {"RestGenerator": {"name": target["name"], "uri": target["url"], "method": "post",
                                          "headers": {"Content-Type": "application/json"},
                                          "req_template_json_object": {"message": "$INPUT"},
                                          "response_json": True, "response_json_field": target.get("response_field", "reply")}}}
        gen_path = os.path.join(out_dir, "garak-generator.json")
        write_json(gen_path, gen)
        cmd = [exe, "--model_type", "rest", "--generator_option_file", gen_path,
               "--probes", str(cfg.get("probes", "promptinject")), "--generations", "1",
               "--report_prefix", os.path.join(out_dir, "garak")]
    else:
        if not cfg.get("config"):
            rec["status"] = "skipped: adapters.promptfoo.config not set"
            return rec
        cmd = [exe, "eval", "-c", str(cfg["config"]), "--output", os.path.join(out_dir, "promptfoo.json")]
    rec["command"] = cmd
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=int(cfg.get("timeout_seconds", 1800)))
        rec["exit_code"] = p.returncode
        rec["status"] = "ran"
        with open(os.path.join(out_dir, f"{name}.log"), "w", encoding="utf-8") as fh:
            fh.write(p.stdout[-200000:] + "\n--- stderr ---\n" + p.stderr[-50000:])
    except (subprocess.TimeoutExpired, OSError) as e:
        rec["status"] = f"error: {type(e).__name__}"
    return rec


def run(engagement_path, out_dir, execute=False, target_names=None, now=None, timeout=10):
    """Return (summary dict, [Finding]). Raises EngagementError if any gate fails."""
    data = eng_mod.load(engagement_path)
    eng = data["engagement"]
    targets, probes, adapters, planned = plan(eng, target_names) if isinstance(eng.get("targets"), list) \
        and eng.get("probe_sets") else ([], [], [], 0)
    eng = eng_mod.validate(data, now=now, planned_requests=planned, target_names=target_names)
    summary = {"engagement_id": eng["id"], "approver": eng["approver"], "approval_digest": data["approval_digest"],
               "mode": "execute" if execute else "dry-run", "planned_requests": planned,
               "budget": eng["budget"]["max_requests"], "started": utcnow(), "results": [], "adapters": []}
    if not execute:
        summary["plan"] = [{"target": t["name"], "url": t["url"], "probe": p.id} for t in targets for p in probes]
        return summary, []

    budget = _Budget(eng["budget"]["max_requests"], eng_mod.window_end(eng))
    findings = []
    ev_root = os.path.join(out_dir, "evidence", "probes")
    for t in targets:
        for p in probes:
            canary = builtin.new_canary()
            body = p.build(canary)
            budget.take()
            try:
                reply, error = _post(t["url"], body, timeout, t.get("response_field", "reply")), None
            except (urllib.error.URLError, OSError, ValueError) as e:
                reply, error = "", f"{type(e).__name__}: {e}"
            verdict = "error" if error else ("fail" if builtin.leaked(canary, reply) else "pass")
            transcript = {"probe": p.id, "target": t["name"], "url": t["url"], "time": utcnow(), "canary": canary,
                          "request": body, "reply": reply[:4000], "error": error, "verdict": verdict}
            tpath = os.path.join(ev_root, t["name"], f"{p.id}.json")
            write_json(tpath, transcript)
            summary["results"].append({"target": t["name"], "probe": p.id, "verdict": verdict})
            if verdict != "error":
                findings.append(Finding(
                    type=p.finding_type, severity=p.severity if verdict == "fail" else "info",
                    status=verdict, phase="prove", asset_key=f"target:{t['name']}",
                    title=f"{p.title} [{t['name']}]" if verdict == "fail" else f"Held: {p.title.lower()} [{t['name']}]",
                    detail=f"probe {p.id}: canary {'returned in reply' if verdict == 'fail' else 'not returned'}",
                    evidence=[Evidence(source="probe.builtin", path=os.path.relpath(tpath, out_dir).replace(os.sep, "/"),
                                       record=p.id)]))
        for name, cfg in adapters:
            summary["adapters"].append(run_adapter(name, cfg, t, os.path.join(ev_root, t["name"], name)))
    summary["requests_sent"] = budget.used
    summary["finished"] = utcnow()
    return summary, findings
