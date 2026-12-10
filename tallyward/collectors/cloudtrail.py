# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Offline AWS evidence: exported CloudTrail records and Bedrock logging status files.

Inputs are files only. No AWS credentials or API calls are used.

Recognized files (*.json, *.json.gz, *.jsonl anywhere under the scan root):
  - CloudTrail exports: {"Records": [...]}, a JSON list of events, or JSON lines
    (as written by `aws cloudtrail lookup-events`: {"Events": [{"CloudTrailEvent": "..."}]})
  - `aws bedrock get-model-invocation-logging-configuration` output
    (a file whose name contains "invocation-logging")
  - `aws cloudtrail get-event-selectors` output (contains "TrailARN" and
    "EventSelectors" or "AdvancedEventSelectors")
"""
from __future__ import annotations

import gzip
import json
import os
import zlib
from collections import Counter, defaultdict

from ..model import Asset, Evidence, Finding, rel
from . import walk

BEDROCK_SOURCES = {"bedrock.amazonaws.com", "bedrock-runtime.amazonaws.com", "bedrock-agent-runtime.amazonaws.com"}
INVOKE_EVENTS = {"InvokeModel", "InvokeModelWithResponseStream", "Converse", "ConverseStream",
                 "StartAsyncInvoke", "InvokeAgent", "InvokeInlineAgent", "RetrieveAndGenerate",
                 "ApplyGuardrail", "InvokeFlow"}
BEDROCK_DATA_RESOURCE_TYPES = {"AWS::Bedrock::Model", "AWS::Bedrock::AsyncInvoke", "AWS::Bedrock::AgentAlias",
                               "AWS::Bedrock::FlowAlias", "AWS::Bedrock::Guardrail", "AWS::Bedrock::KnowledgeBase",
                               "AWS::Bedrock::InlineAgent", "AWS::Bedrock::PromptVersion", "AWS::Bedrock::Session"}
MAX_BYTES = 200 * 1024 * 1024  # applies to the file on disk and to the decompressed text


def _load(path):
    opener = gzip.open if path.endswith(".gz") else open
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with opener(path, "rb") as fh:
            raw = fh.read(MAX_BYTES + 1)  # bounded: a small .gz can expand without limit
        if len(raw) > MAX_BYTES:
            return None
        text = raw.decode("utf-8")
    except (OSError, EOFError, zlib.error, UnicodeDecodeError):
        return None
    try:
        return json.loads(text)
    except ValueError:
        rows = []
        for line in text.splitlines():
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    return None
        return rows or None


def _records(data):
    if isinstance(data, dict):
        if isinstance(data.get("Records"), list):
            return data["Records"]
        if isinstance(data.get("Events"), list):
            out = []
            for e in data["Events"]:
                raw = e.get("CloudTrailEvent") if isinstance(e, dict) else None
                if isinstance(raw, str):
                    try:
                        rec = json.loads(raw)
                    except ValueError:
                        continue
                    if isinstance(rec, dict):
                        out.append(rec)
            return out
        return [data] if "eventSource" in data else []
    if isinstance(data, list):
        return [r for r in data if isinstance(r, dict) and "eventSource" in r]
    return []


def _dict(v):
    return v if isinstance(v, dict) else {}


def _principal(rec):
    ui = _dict(rec.get("userIdentity"))
    issuer = _dict(_dict(ui.get("sessionContext")).get("sessionIssuer")).get("arn")
    return str(issuer or ui.get("arn") or ui.get("principalId") or ui.get("type") or "unknown")


def _model_id(rec):
    rp = _dict(rec.get("requestParameters"))
    for k in ("modelId", "modelIdentifier", "agentId", "guardrailIdentifier", "knowledgeBaseId", "flowIdentifier"):
        if rp.get(k):
            return str(rp[k])
    for r in rec.get("resources") if isinstance(rec.get("resources"), list) else []:
        if isinstance(r, dict) and r.get("ARN"):
            return r["ARN"]
    return "unknown"


def summarize_records(inv, records, relpath):
    calls = defaultdict(lambda: {"events": Counter(), "principals": set(), "regions": set(), "first": None, "last": None, "evidence": []})
    for idx, rec in enumerate(records):
        if not isinstance(rec, dict) or rec.get("eventSource") not in BEDROCK_SOURCES or rec.get("eventName") not in INVOKE_EVENTS:
            continue
        model = _model_id(rec)
        region = str(rec.get("awsRegion", "unknown"))
        c = calls[(model, region)]
        c["events"][rec["eventName"]] += 1
        c["principals"].add(_principal(rec))
        c["regions"].add(region)
        t = rec.get("eventTime")
        if isinstance(t, str) and t:
            c["first"] = min(filter(None, [c["first"], t]))
            c["last"] = max(filter(None, [c["last"], t]))
        if len(c["evidence"]) < 5:
            c["evidence"].append(Evidence(source="aws.cloudtrail", path=relpath,
                                          record=f"eventID={rec.get('eventID', idx)}",
                                          excerpt=f"{rec.get('eventName')} {model} {region}"))
    for (model, region), c in calls.items():
        inv.add(Asset(kind="cloud_ai_resource", name=f"aws-bedrock:{region}:{model}", provider="aws-bedrock",
                      details={"model_id": model, "region": region,
                               "event_counts": dict(sorted(c["events"].items())),
                               "principals": sorted(c["principals"]),
                               "first_event": c["first"], "last_event": c["last"]},
                      evidence=c["evidence"]))
    return len(calls)


def check_invocation_logging(inv, data, relpath):
    cfg = data.get("loggingConfig") if isinstance(data, dict) else None
    ev = [Evidence(source="aws.bedrock_logging_config", path=relpath)]
    if not cfg:
        inv.add_finding(Finding(
            type="BEDROCK_INVOCATION_LOGGING_DISABLED", severity="medium", evidence=ev, asset_key=None,
            title="Bedrock model invocation logging is not enabled",
            detail="get-model-invocation-logging-configuration returned no loggingConfig; prompts and "
                   "responses are not being recorded"))
        return
    dests = [d for d in ("cloudWatchConfig", "s3Config") if cfg.get(d)]
    if not dests or cfg.get("textDataDeliveryEnabled") is False:
        inv.add_finding(Finding(
            type="BEDROCK_INVOCATION_LOGGING_DISABLED", severity="low", evidence=ev,
            title="Bedrock model invocation logging is only partly enabled",
            detail=f"destinations={dests or 'none'}, textDataDeliveryEnabled={cfg.get('textDataDeliveryEnabled')}"))


def _selector_types(data):
    types = set()
    def items(v):
        return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []
    for sel in items(data.get("EventSelectors")):
        for dr in items(sel.get("DataResources")):
            types.add(dr.get("Type"))
    for sel in items(data.get("AdvancedEventSelectors")):
        for fs in items(sel.get("FieldSelectors")):
            if fs.get("Field") == "resources.type" and isinstance(fs.get("Equals"), list):
                types.update(x for x in fs["Equals"] if isinstance(x, str))
    return types


def check_event_selectors(inv, data, relpath):
    found = _selector_types(data) & BEDROCK_DATA_RESOURCE_TYPES
    if not found:
        inv.add_finding(Finding(
            type="BEDROCK_DATA_EVENTS_NOT_LOGGED", severity="medium",
            evidence=[Evidence(source="aws.cloudtrail_event_selectors", path=relpath,
                               record=f"TrailARN={data.get('TrailARN', 'unknown')}")],
            title="CloudTrail trail does not log Bedrock data events",
            detail="no event selector covers AWS::Bedrock::* resource types; streaming, async, agent and "
                   "guardrail calls that CloudTrail treats as data events will not be recorded"))


def collect(root, inv):
    for path in walk(root):
        low = path.lower()
        if not low.endswith((".json", ".json.gz", ".jsonl")):
            continue
        base = os.path.basename(low)
        if base in ("package.json", "package-lock.json", "tsconfig.json") or base.endswith("mcp.json"):
            continue
        relpath = rel(path, root)
        if "invocation-logging" in base:
            data = _load(path)
            if data is not None:
                check_invocation_logging(inv, data, relpath)
            continue
        data = _load(path)
        if data is None:
            continue
        if isinstance(data, dict) and "TrailARN" in data and ("EventSelectors" in data or "AdvancedEventSelectors" in data):
            check_event_selectors(inv, data, relpath)
            continue
        recs = _records(data)
        if recs:
            summarize_records(inv, recs, relpath)
