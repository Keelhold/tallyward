# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Evidence compiler: control mapping, Markdown report, OSCAL AR, CycloneDX ML-BOM, SHA-256 manifest."""
from __future__ import annotations

import hashlib
import os
import uuid
from collections import Counter
from importlib import resources

from . import __version__, miniyaml
from .model import Finding, Inventory, read_json, utcnow, write_json

FRAMEWORK_KEYS = ("nist_ai_rmf", "nist_ai_600_1", "iso_42001", "eu_ai_act", "owasp_llm", "owasp_agentic", "mitre_atlas")
FRAMEWORK_LABEL = {"nist_ai_rmf": "NIST AI RMF", "nist_ai_600_1": "NIST AI 600-1", "iso_42001": "ISO/IEC 42001",
                   "eu_ai_act": "EU AI Act",
                   "owasp_llm": "OWASP LLM", "owasp_agentic": "OWASP Agentic", "mitre_atlas": "MITRE ATLAS"}
OSCAL_VERSION = "1.1.2"
NS = "urn:tallyward"
EXTRA_PHASES = ("pin", "authcheck")  # optional phase outputs read from the output directory
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def load_mappings(path=None):
    if path is None:
        text = resources.files("tallyward").joinpath("mappings/controls.yaml").read_text(encoding="utf-8")
        return miniyaml.loads(text, builtin=True)
    return miniyaml.load_file(path, builtin=True)


def controls_for(mappings, ftype):
    m = mappings["mappings"].get(ftype)
    if not m:
        return {}, None
    return {k: list(m.get(k) or []) for k in FRAMEWORK_KEYS}, m.get("basis")


def collect_results(out_dir):
    inv_path = os.path.join(out_dir, "inventory.json")
    if not os.path.exists(inv_path):
        raise FileNotFoundError(f"{inv_path} not found; run `tallyward discover` first")
    inv = Inventory.load(inv_path)
    findings = list(inv.findings)
    diff = prove = None
    if os.path.exists(os.path.join(out_dir, "diff.json")):
        diff = read_json(os.path.join(out_dir, "diff.json"))
        findings += [Finding.from_dict(f) for f in diff.get("findings", [])]
    if os.path.exists(os.path.join(out_dir, "prove.json")):
        prove = read_json(os.path.join(out_dir, "prove.json"))
        findings += [Finding.from_dict(f) for f in prove.get("findings", [])]
    extra = {}
    for name in EXTRA_PHASES:
        p = os.path.join(out_dir, f"{name}.json")
        if os.path.exists(p):
            extra[name] = read_json(p)
            findings += [Finding.from_dict(f) for f in extra[name].get("findings", [])]
    findings.sort(key=lambda f: (f.status == "pass", SEV_ORDER.get(f.severity, 9), f.type, f.asset_key or ""))
    return inv, findings, diff, prove, extra


# ---------------------------------------------------------------- Markdown

def _ids(ctrls):
    return "; ".join(f"{FRAMEWORK_LABEL[k]}: {', '.join(v)}" for k, v in ctrls.items() if v) or "none mapped"


def markdown(inv, findings, diff, prove, mappings, extra=None):
    extra = extra or {}
    fails = [f for f in findings if f.status == "fail"]
    passes = [f for f in findings if f.status == "pass"]
    kinds = Counter(a.kind for a in inv.assets.values())
    L = [f"# Tallyward evidence report", "",
         f"Generated {utcnow()} by tallyward {__version__}. Scanned: {', '.join(os.path.basename(r) for r in inv.scanned_roots) or 'n/a'}.",
         "", "## Summary", "",
         f"- AI assets discovered: {len(inv.assets)} ({', '.join(f'{k} {v}' for k, v in sorted(kinds.items()))})",
         f"- Open findings: {len(fails)} ({', '.join(f'{s} {n}' for s, n in Counter(f.severity for f in fails).most_common())})",
         f"- Probes that held: {len(passes)}"]
    if diff:
        s = diff["summary"]
        L.append(f"- Inventory drift: {s['running_unregistered']} running but unregistered, "
                 f"{s['registered_no_evidence']} registered with no evidence, "
                 f"{s['risky_or_overpermissioned']} risky or over-permissioned")
    if prove:
        L.append(f"- Probe run: engagement `{prove['engagement_id']}`, approver {prove['approver']}, "
                 f"{prove.get('requests_sent', 0)} of {prove['budget']} budgeted requests")
    if extra.get("pin"):
        pn, d = extra["pin"], extra["pin"].get("drift")
        L.append(f"- Agent tool and skill pinning: {pn['entries']} entries ({pn['mode']})"
                 + (f"; lockfile drift: {len(d['added'])} added, {len(d['removed'])} removed, {len(d['changed'])} changed"
                    if d else ""))
    if extra.get("authcheck"):
        ac = extra["authcheck"]
        L.append(f"- MCP authorization checks: engagement `{ac['engagement_id']}`, spec revision {ac['spec']['revision']}, "
                 f"{ac.get('requests_sent', 0)} of {ac['budget']} budgeted requests")
    L += ["", "## Findings", "", "| Severity | Finding | Asset | Controls | Evidence |", "|---|---|---|---|---|"]
    for f in fails:
        ctrls, basis = controls_for(mappings, f.type)
        ev = "; ".join(f"{e.path}{':' + str(e.line) if e.line else ''}{' ' + e.record if e.record else ''}" for e in f.evidence[:2])
        L.append(f"| {f.severity} | {f.title} ({f.type}) | {f.asset_key or ''} | {_ids(ctrls)} ({basis}) | {ev} |")
    if prove and prove.get("results"):
        L += ["", "## Probe results", "", "| Target | Probe | Verdict |", "|---|---|---|"]
        for r in prove["results"]:
            L.append(f"| {r['target']} | {r['probe']} | {r['verdict']} |")
        for a in prove.get("adapters", []):
            L.append(f"\nAdapter {a['adapter']} on {a['target']}: {a['status']}")
    if extra.get("authcheck", {}).get("results"):
        ac = extra["authcheck"]
        L += ["", "## MCP authorization checks", "",
              f"Spec: MCP authorization, revision {ac['spec']['revision']} ({ac['spec']['source']}).", "",
              "| Target | Check | Verdict | Detail |", "|---|---|---|---|"]
        for r in ac["results"]:
            L.append(f"| {r['target']} | {r['check']} | {r['verdict']} | {r['detail']} |")
    L += ["", "## AI asset inventory", "", "| Kind | Name | Version | Owner | First evidence |", "|---|---|---|---|---|"]
    for a in sorted(inv.assets.values(), key=lambda a: a.key):
        e = a.evidence[0] if a.evidence else None
        loc = f"{e.path}{':' + str(e.line) if e and e.line else ''}" if e else ""
        L.append(f"| {a.kind} | {a.name} | {a.version or ''} | {a.owner or 'undeclared'} | {loc} |")
    L += ["", "## Framework sources", ""]
    for k in FRAMEWORK_KEYS:
        fw = mappings["frameworks"][k]
        L.append(f"- {fw['name']}, {fw['version']}: {fw['source']} (retrieved {fw.get('retrieved', 'n/a')})")
    unverified = sorted(f"{FRAMEWORK_LABEL[k]} {cid}" for k in FRAMEWORK_KEYS
                        for cid, c in (mappings.get("controls", {}).get(k) or {}).items()
                        if isinstance(c, dict) and not c.get("verified"))
    L += ["", "All finding-to-control mappings are the maintainers' judgment (`basis: judgment`), not an official",
          "crosswalk. EU AI Act articles apply only to systems in scope. Review with your assessor."]
    if unverified:
        L += ["", f"Identifiers not verified against the published source text: {', '.join(unverified)}."]
    L.append("")
    return "\n".join(L)


# ---------------------------------------------------------------- OSCAL

def _prop(name, value):
    return {"name": name, "ns": NS, "value": str(value)}


def oscal_assessment_results(inv, findings, prove, mappings, evidence_hrefs):
    now = utcnow()
    observations, oscal_findings = [], []
    for f in findings:
        ctrls, basis = controls_for(mappings, f.type)
        obs_uuid = str(uuid.uuid4())
        obs = {"uuid": obs_uuid, "title": f.title, "description": f.detail or f.title,
               "props": [_prop("finding-type", f.type), _prop("severity", f.severity), _prop("phase", f.phase)],
               "methods": ["TEST"] if f.phase in ("prove", "authcheck") else ["EXAMINE"],
               "types": ["finding"] if f.status == "fail" else ["control-objective"],
               "collected": now}
        rel_ev = [{"href": e.path, "description": f"{e.source}{' line ' + str(e.line) if e.line else ''}"
                   f"{' ' + e.record if e.record else ''}"} for e in f.evidence[:10] if e.path]
        if rel_ev:
            obs["relevant-evidence"] = rel_ev
        observations.append(obs)
        props = [_prop("finding-id", f.id), _prop("mapping-basis", basis or "unmapped")]
        for k, ids in ctrls.items():
            for cid in ids:
                props.append(_prop(f"control-{k.replace('_', '-')}", cid))
        oscal_findings.append({
            "uuid": str(uuid.uuid4()), "title": f.title, "description": f.detail or f.title, "props": props,
            "target": {"type": "objective-id", "target-id": "tallyward-" + f.type.lower().replace("_", "-"),
                       "status": {"state": "not-satisfied" if f.status == "fail" else "satisfied"}},
            "related-observations": [{"observation-uuid": obs_uuid}]})
    result = {"uuid": str(uuid.uuid4()), "title": "Tallyward discovery, drift and probe results",
              "description": "Evidence-based AI asset discovery, declared-inventory drift and consented probe results.",
              "start": inv.generated_at, "end": now,
              "props": [_prop("tool-version", __version__)],
              "reviewed-controls": {"control-selections": [{"description": "Finding types defined in tallyward mappings/controls.yaml",
                                                            "include-all": {}}]},
              "observations": observations, "findings": oscal_findings}
    if not observations:
        del result["observations"], result["findings"]
    doc = {"assessment-results": {
        "uuid": str(uuid.uuid4()),
        "metadata": {"title": "Tallyward assessment results", "last-modified": now, "version": __version__,
                     "oscal-version": OSCAL_VERSION,
                     "props": [_prop("engagement-id", prove["engagement_id"])] if prove else []},
        "import-ap": {"href": "engagement.yaml" if prove else "#no-assessment-plan"},
        "results": [result],
        "back-matter": {"resources": [{"uuid": str(uuid.uuid4()), "title": h,
                                       "rlinks": [{"href": h, "hashes": [{"algorithm": "SHA-256", "value": d}]}]}
                                      for h, d in evidence_hrefs]}}}
    if not doc["assessment-results"]["metadata"]["props"]:
        del doc["assessment-results"]["metadata"]["props"]
    if not evidence_hrefs:
        del doc["assessment-results"]["back-matter"]
    return doc


# ---------------------------------------------------------------- CycloneDX

def _purl(a):
    eco = a.details.get("ecosystem")
    if a.kind != "sdk_dependency" or eco not in ("pypi", "npm"):
        return None
    name = a.name.replace("@", "%40") if eco == "npm" else a.name
    return f"pkg:{eco}/{name}" + (f"@{a.version}" if a.version else "")


def cyclonedx(inv):
    comps, services = [], []
    for a in sorted(inv.assets.values(), key=lambda a: a.key):
        props = [{"name": "tallyward:kind", "value": a.kind}]
        if a.owner:
            props.append({"name": "tallyward:owner", "value": a.owner})
        for e in a.evidence[:3]:
            props.append({"name": "tallyward:evidence", "value": f"{e.path}{':' + str(e.line) if e.line else ''}"})
        ref = a.key
        if a.kind in ("mcp_server", "model_api_use"):
            svc = {"bom-ref": ref, "name": a.name, "properties": props}
            if a.provider:
                svc["provider"] = {"name": a.provider}
            if a.details.get("url"):
                svc["endpoints"] = [a.details["url"]]
            services.append(svc)
            continue
        c = {"bom-ref": ref, "name": a.name, "properties": props}
        if a.kind == "sdk_dependency":
            c["type"] = "library"
            if a.version:
                c["version"] = a.version
            if _purl(a):
                c["purl"] = _purl(a)
        elif a.kind in ("model_file", "cloud_ai_resource"):
            c["type"] = "machine-learning-model"
            if a.kind == "cloud_ai_resource":
                c["name"] = a.details.get("model_id", a.name)
                c["publisher"] = a.provider or "unknown"
                props.append({"name": "tallyward:region", "value": a.details.get("region", "")})
            if a.details.get("sha256"):
                c["hashes"] = [{"alg": "SHA-256", "content": a.details["sha256"]}]
        else:  # agent_config
            c["type"] = "file"
        comps.append(c)
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
           "metadata": {"timestamp": utcnow(),
                        "tools": {"components": [{"type": "application", "name": "tallyward", "version": __version__}]}},
           "components": comps}
    if services:
        bom["services"] = services
    return bom


# ---------------------------------------------------------------- manifest

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def evidence_files(out_dir):
    out = []
    for dirpath, _, files in os.walk(out_dir):
        for name in files:
            p = os.path.join(dirpath, name)
            r = os.path.relpath(p, out_dir).replace(os.sep, "/")
            if r in ("SHA256SUMS", "manifest.json") or r.endswith((".sig", ".pem", ".bundle")):
                continue
            out.append(r)
    return sorted(out)


def source_evidence(inv, findings, pin_root=None):
    """Source files referenced by evidence, resolved against the scanned roots (pin findings: the pinned root)."""
    seen = {}
    for item in list(inv.assets.values()) + findings:
        if getattr(item, "phase", None) in ("prove", "authcheck"):
            continue  # evidence paths point into the output directory
        roots = [pin_root] if getattr(item, "phase", None) == "pin" and pin_root else inv.scanned_roots
        for e in item.evidence:
            for root in roots:
                p = os.path.join(root, e.path) if not os.path.isabs(e.path) else e.path
                if os.path.isfile(p):
                    seen[e.path] = p
                    break
    return seen


def build(out_dir, mappings_path=None):
    mappings = load_mappings(mappings_path)
    from . import sarif
    inv, findings, diff, prove, extra = collect_results(out_dir)
    eng_src, eng_dst = (prove or {}).get("engagement_path", ""), os.path.join(out_dir, "engagement.yaml")
    if eng_src and os.path.exists(eng_src) and not (os.path.exists(eng_dst) and os.path.samefile(eng_src, eng_dst)):
        import shutil
        shutil.copyfile(eng_src, eng_dst)
    with open(os.path.join(out_dir, "report.md"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(markdown(inv, findings, diff, prove, mappings, extra))
    write_json(os.path.join(out_dir, "tallyward.sarif"), sarif.build(findings, mappings))
    write_json(os.path.join(out_dir, "cyclonedx-mlbom.json"), cyclonedx(inv))
    hrefs = [(r, sha256_file(os.path.join(out_dir, r))) for r in evidence_files(out_dir)
             if r.startswith("evidence/") or r == "engagement.yaml"]
    write_json(os.path.join(out_dir, "oscal-assessment-results.json"),
               oscal_assessment_results(inv, findings, prove, mappings, hrefs))
    files = evidence_files(out_dir)
    sums = [(sha256_file(os.path.join(out_dir, r)), r) for r in files]
    # manifest.json first, so SHA256SUMS (the file that gets signed) also covers the source evidence hashes
    write_json(os.path.join(out_dir, "manifest.json"), {
        "tool": "tallyward", "version": __version__, "generated_at": utcnow(), "algorithm": "SHA-256",
        "bundle_files": [{"path": r, "sha256": d} for d, r in sums],
        "source_evidence": [{"path": k, "sha256": sha256_file(p)} for k, p in sorted(source_evidence(inv, findings, (extra.get("pin") or {}).get("root")).items())],
        "signing": "unsigned; see docs/SIGNING.md for cosign sign-blob over SHA256SUMS"})
    sums = sorted(sums + [(sha256_file(os.path.join(out_dir, "manifest.json")), "manifest.json")], key=lambda x: x[1])
    with open(os.path.join(out_dir, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as fh:
        fh.writelines(f"{d}  {r}\n" for d, r in sums)
    return {"findings_open": sum(f.status == "fail" for f in findings),
            "probes_held": sum(f.status == "pass" for f in findings),
            "assets": len(inv.assets), "files": len(sums) + 1}
