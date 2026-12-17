# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""One-click auditor package: a zip an auditor can check offline.

Contents: INDEX.md and index.html, every verified KEL bundle, the evidence
files they hash, the trusted public keys, a copy of the stand-alone verifier,
VERIFY.md, a gap report, an ISO/IEC 42001 Statement of Applicability skeleton
and an EU AI Act Annex IV technical-documentation skeleton, SHA256SUMS and a
hybrid signature over SHA256SUMS.

The skeletons are starting points for a human, not legal documents. ISO ids
are unverified (see mappings/controls.yaml). Annex IV headings are paraphrased
and must be checked against the official text of Regulation (EU) 2024/1689.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import os
import shutil
import tempfile
import zipfile

from ..kel import core as kel
from .hub import Hub, fw_title, render_html

# Art. 113, third paragraph, point (c) of Regulation (EU) 2024/1689 as replaced by Regulation (EU) 2026/1744
# (Digital Omnibus on AI, OJ L 24.7.2026; checked 2026-12-10 at http://publications.europa.eu/resource/celex/32026R1744):
# Chapter III Sections 1-3 apply from 2 December 2027 (Art. 6(2), Annex III) and 2 August 2028 (Art. 6(1), Annex I).
EU_AI_ACT_DATE = dt.date(2027, 12, 2)
EU_AI_ACT_DATE_ANNEX_I = dt.date(2028, 8, 2)
MAX_ZIP_ENTRIES = 20000
MAX_ZIP_BYTES = 512 * 1024 * 1024
ISO_TITLES = {"A.3.2": "AI roles and responsibilities", "A.4.2": "Resource documentation",
              "A.4.4": "Tooling resources", "A.6.2.4": "AI system verification and validation",
              "A.6.2.5": "AI system deployment", "A.6.2.6": "AI system operation and monitoring",
              "A.6.2.8": "AI system recording of event logs", "A.9.2": "Processes for responsible use of AI systems",
              "A.10.3": "Suppliers"}
ANNEX_IV = [
    ("1", "General description of the AI system", ["aibom"]),
    ("2", "Detailed description of the elements of the AI system and of its development process", ["aibom"]),
    ("3", "Monitoring, functioning and control of the AI system", ["controls", "timelines"]),
    ("4", "Appropriateness of the performance metrics", []),
    ("5", "Risk management system (Article 9)", ["toxic", "controls"]),
    ("6", "Relevant changes made through the lifecycle", ["aibom"]),
    ("7", "Harmonised standards or other specifications applied", []),
    ("8", "Copy of the EU declaration of conformity", []),
    ("9", "Post-market monitoring system, including the plan (Article 72)", ["timelines", "detections"]),
]


def _gap_report(v: dict, today: dt.date) -> str:
    days = (EU_AI_ACT_DATE - today).days
    lines = ["# Gap report", "",
             f"Generated {v['generated_at']}. EU AI Act obligations for stand-alone (Annex III) high-risk systems "
             f"apply from {EU_AI_ACT_DATE.isoformat()} ({days} days from {today.isoformat()}) and for high-risk "
             f"systems that are products or safety components under Annex I from {EU_AI_ACT_DATE_ANNEX_I.isoformat()}, "
             "per Art. 113(c) as amended by Regulation (EU) 2026/1744 (Digital Omnibus on AI). "
             "Whether a system is in scope (for example Annex III high-risk) is not decided here.", "",
             "| Producer | Control | Result | Summary | Mapped to |", "|---|---|---|---|---|"]
    fails = [c for c in v["controls"] if c["result"] in ("fail", "warn", "error")]
    for c in sorted(fails, key=lambda c: (c["producer"], c["control_id"])):
        fw = "; ".join(", ".join(ids) for _, ids in sorted(c["frameworks"].items()) if ids)
        lines.append(f"| {c['producer']} | {c['control_id']} {c['title']} | {c['result']} | "
                     f"{c['summary'].replace('|', '/')} | {fw} |")
    if not fails:
        lines.append("| - | no failing controls in the ingested evidence | - | - | - |")
    lines += ["", "Mappings are the producers' judgment (basis: judgment), not an official crosswalk."]
    return "\n".join(lines) + "\n"


def _soa(v: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["iso_42001_annex_a", "title", "applicable (decide)", "justification (write)", "evidence_status",
                "evidence_controls", "id_verified"])
    cov = v["coverage"].get("iso_42001", {})
    for cid in sorted(set(ISO_TITLES) | set(cov), key=lambda s: [int(x) if x.isdigit() else x
                                                                for x in s.replace("A.", "").split(".")]):
        c = cov.get(cid)
        status = "no evidence" if not c else ("fail" if c["fail"] else "pass" if c["pass"] else "other")
        ctrls = sorted({r["control_id"] for r in v["controls"] if cid in r["frameworks"].get("iso_42001", [])})
        w.writerow([cid, ISO_TITLES.get(cid, "(title not recorded)"), "", "", status, " ".join(ctrls), "no"])
    return buf.getvalue()


def _annex_iv(v: dict) -> str:
    out = ["# EU AI Act Annex IV technical documentation: skeleton", "",
           "Headings paraphrase Annex IV of Regulation (EU) 2024/1689; check them against the official text. "
           "Each section lists the signed evidence in this package that may help; a human writes the content.", ""]
    for num, title, kinds in ANNEX_IV:
        out += [f"## {num}. {title}", ""]
        rows = [r for k in kinds for r in v["sections"].get(k, [])]
        if rows:
            for r in rows[:15]:
                out.append(f"- evidence: `{r['producer']}` {r['control_id']} ({r['result']}) in bundle "
                           f"`{r['bundle_id']}`: {r['summary']}")
        else:
            out.append("- no signed evidence in this package; to be written by the provider")
        out.append("")
    return "\n".join(out)


def _verify_md(v: dict) -> str:
    producers = ", ".join(sorted({b["producer"] for b in v["bundles"]}))
    return f"""# How to verify this package offline

You need Python 3.10+ and `pip install "cryptography>=44"`. No Tallyward account and no network.

1. Check the file list: `sha256sum -c SHA256SUMS` (or `python verifier/kel_verify.py` below checks bundles).
2. Check the keys. `trust/trust.json` lists the public keys of each producer ({producers}).
   Do NOT trust it just because it is in the zip: compare each key id (kid) with the one the producer
   published to you out of band (contract annex, website, email signed by them).
3. Verify every bundle, its signatures (Ed25519 AND ML-DSA-65) and every evidence file hash:

       python verifier/kel_verify.py --trust trust/trust.json --evidence evidence --at {v['generated_at']} bundles/*/*.kel.json

   `--at` checks validity as of the package date; drop it to check as of today.
4. Check the package signature: `SHA256SUMS.kel-sig.json` is a hybrid signature by `tallyward` over SHA256SUMS,
   or run `tallyward package-verify <zip> --trust <your copy of the keys>`.

A changed byte in any bundle, evidence file or key makes step 1 or 3 fail.
"""


def build(hub: Hub, out_zip: str, *, org: str | None = None, key_dir: str | None = None,
          now: dt.datetime | None = None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    v = hub.view(org, now=now)
    if not v["bundles"]:
        raise ValueError("the hub has no verified bundles to package")
    stage = tempfile.mkdtemp(prefix="tw-pkg-")
    try:
        files: dict[str, bytes] = {}
        needed = set()
        for b in v["bundles"]:
            with open(os.path.join(hub.root, b["file"]), "rb") as fh:
                raw = fh.read()
            files[f"bundles/{b['producer']}/{b['bundle_id']}.kel.json"] = raw
            for r in kel.strict_loads(raw)["statement"]["records"]:
                needed.update(e["sha256"] for e in r["evidence"])
        missing = []
        for h in sorted(needed):
            p = os.path.join(hub.root, "evidence", h)
            if os.path.isfile(p):
                with open(p, "rb") as fh:
                    files[f"evidence/{h}"] = fh.read()
            else:
                missing.append(h)
        files["trust/trust.json"] = kel.dumps(hub.trust().to_doc())
        with open(kel.__file__, "rb") as fh:
            files["verifier/kel_verify.py"] = fh.read()
        files["VERIFY.md"] = _verify_md(v).encode()
        files["reports/gap-report.md"] = _gap_report(v, now.date()).encode()
        files["reports/iso42001-soa.csv"] = _soa(v).encode()
        files["reports/eu-ai-act-annex-iv-skeleton.md"] = _annex_iv(v).encode()
        files["reports/hub-view.json"] = (json.dumps(v, indent=2) + "\n").encode()
        days = (EU_AI_ACT_DATE - now.date()).days
        idx = ["# Auditor package", "", f"Organisation: {org or 'all'}", f"Generated: {v['generated_at']}",
               f"EU AI Act high-risk date: {EU_AI_ACT_DATE.isoformat()} ({days} days left)", "",
               f"Producers: {', '.join(v['summary']['producers'])}", f"Records: {v['summary']['records']} "
               f"(pass {v['summary']['pass']}, fail {v['summary']['fail']})",
               f"Evidence files: {len(needed) - len(missing)} included, {len(missing)} not supplied by producers", "",
               "| Producer | Bundle | Issued | Records | Statement SHA-256 |", "|---|---|---|---|---|"]
        for b in v["bundles"]:
            idx.append(f"| {b['producer']} {b['version']} | {b['bundle_id']} | {b['issued_at']} | {b['records']} | "
                       f"{b['statement_sha256']} |")
        ch = v["chain"]
        idx += ["", f"Evidence chain: {'intact' if ch['ok'] else 'BROKEN'} across {len(ch['streams'])} stream(s)"]
        idx += [f"- {p}" for p in ch["problems"][:20]]
        idx += ["", "Frameworks referenced: " + ", ".join(fw_title(k) for k, c in v["coverage"].items() if c),
                "", "Start with VERIFY.md. Reports are in reports/."]
        files["INDEX.md"] = ("\n".join(idx) + "\n").encode()
        files["index.html"] = render_html(v, title=f"Auditor package: {org or 'all organisations'}").encode()
        sums = "".join(f"{hashlib.sha256(files[n]).hexdigest()}  {n}\n" for n in sorted(files))
        files["SHA256SUMS"] = sums.encode()
        if key_dir:
            files["SHA256SUMS.kel-sig.json"] = kel.dumps(
                kel.sign_blob(sums.encode(), kel.load_signers(key_dir), "tallyward", "SHA256SUMS"))
        os.makedirs(os.path.dirname(os.path.abspath(out_zip)), exist_ok=True)
        with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as z:
            for n in sorted(files):
                z.writestr(zipfile.ZipInfo(n, date_time=(2026, 1, 1, 0, 0, 0)), files[n],
                           compress_type=zipfile.ZIP_DEFLATED)
        return {"zip": out_zip, "files": len(files), "bundles": len(v["bundles"]), "evidence_missing": missing,
                "days_to_eu_ai_act": days, "signed": bool(key_dir)}
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def _safe_extract(zip_path: str, dest: str) -> None:
    with zipfile.ZipFile(zip_path) as z:
        infos = z.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            raise ValueError("package has too many files")
        if sum(i.file_size for i in infos) > MAX_ZIP_BYTES:
            raise ValueError("package is too large when extracted")
        root = os.path.realpath(dest)
        for i in infos:
            name = i.filename
            if name.startswith(("/", "\\")) or ".." in name.replace("\\", "/").split("/") or ":" in name:
                raise ValueError(f"unsafe path in package: {name!r}")
            target = os.path.realpath(os.path.join(dest, name))
            if not target.startswith(root + os.sep):
                raise ValueError(f"unsafe path in package: {name!r}")
        z.extractall(dest)


def verify_package(zip_path: str, *, trust_path: str | None = None, at: dt.datetime | None = None) -> dict:
    """Offline check of a package. Pass `trust_path` (keys you got out of band)
    to avoid trusting the keys shipped inside the zip."""
    d = tempfile.mkdtemp(prefix="tw-verify-")
    problems: list[str] = []
    notes: list[str] = []
    try:
        _safe_extract(zip_path, d)
        sums_path = os.path.join(d, "SHA256SUMS")
        if not os.path.isfile(sums_path):
            return {"ok": False, "problems": ["SHA256SUMS missing"], "bundles": []}
        with open(sums_path, "rb") as fh:
            sums = fh.read()
        listed = set()
        for line in sums.decode("utf-8", "replace").splitlines():
            h, _, name = line.partition("  ")
            listed.add(name)
            p = os.path.join(d, *name.split("/"))
            if not os.path.isfile(p):
                problems.append(f"listed file missing: {name}")
                continue
            with open(p, "rb") as fh:
                if hashlib.sha256(fh.read()).hexdigest() != h:
                    problems.append(f"file changed: {name}")
        for base, _, names in os.walk(d):
            for n in names:
                rel = os.path.relpath(os.path.join(base, n), d).replace(os.sep, "/")
                if rel not in listed and rel not in ("SHA256SUMS", "SHA256SUMS.kel-sig.json"):
                    problems.append(f"file not in SHA256SUMS: {rel}")
        trust = kel.TrustStore.load(trust_path or os.path.join(d, "trust", "trust.json"))
        if not trust_path:
            notes.append("keys taken from inside the package; compare key ids with the producers' published ones")
        sig_path = os.path.join(d, "SHA256SUMS.kel-sig.json")
        if os.path.isfile(sig_path):
            with open(sig_path, "rb") as fh:
                problems += [f"package signature: {p}" for p in
                             kel.verify_blob(sums, kel.strict_loads(fh.read()), trust, "tallyward",
                                             at=kel.ts(at) if at else None)]
        else:
            notes.append("package is not signed (no SHA256SUMS.kel-sig.json)")
        results = []
        good_statements = []
        bdir = os.path.join(d, "bundles")
        seen = set()
        for prod in sorted(os.listdir(bdir)) if os.path.isdir(bdir) else []:
            for n in sorted(os.listdir(os.path.join(bdir, prod))):
                raw = kel.read_bundle(os.path.join(bdir, prod, n))
                r = kel.verify_bundle(raw, trust, now=at, evidence_dir=os.path.join(d, "evidence"))
                if r.ok and r.statement["producer"]["product"] != prod:
                    r.problems.append(f"bundle filed under {prod!r} but produced by "
                                      f"{r.statement['producer']['product']!r}")
                if r.ok and r.statement["bundle_id"] in seen:
                    r.problems.append("duplicate bundle id")
                if r.statement:
                    seen.add(r.statement["bundle_id"])
                if r.ok:
                    good_statements.append(r.statement)
                results.append({"file": f"bundles/{prod}/{n}", **r.to_dict()})
                problems += [f"bundles/{prod}/{n}: {p}" for p in r.problems]
        if not results:
            problems.append("package holds no bundles")
        chain = kel.verify_chain(sorted(good_statements, key=lambda st: st["issued_at"]))
        problems += [f"chain: {p}" for p in chain["problems"]]
        notes += [f"chain: {n}" for n in chain["notes"]]
        return {"ok": not problems, "problems": problems, "notes": notes, "bundles": results,
                "chain": {"ok": chain["ok"], "streams": chain["streams"]}}
    finally:
        shutil.rmtree(d, ignore_errors=True)
