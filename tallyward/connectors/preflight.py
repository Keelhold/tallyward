# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Pre-flight check: run before the first inventory pull, read-only.

Each item is PASS, WARN, BLOCK or INFO. The overall verdict is the worst item.
Areas: identity (can we authenticate as the read-only principal), permissions
(granted vs manifest: excess is WARN, any write or token-minting permission is
BLOCK), logging (is the activity logging we rely on switched on), licence
(features that need a paid SKU), region (data region vs the customer's policy
profile), terms (a static platform-terms advisory) and policy (the customer's
own profile: forbidden platforms, permissions, regions).

The report is written as JSON and, with --keys, signed as a KEL record so it
can travel with the evidence pack.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

from .. import __version__
from ..kel import core as kel

ORDER = {"PASS": 0, "INFO": 0, "WARN": 1, "BLOCK": 2}


@dataclass
class Item:
    id: str
    area: str            # identity | permissions | logging | licence | region | terms | policy
    verdict: str         # PASS | WARN | BLOCK | INFO
    detail: str

    def __post_init__(self):
        if self.verdict not in ORDER:
            raise ValueError(f"bad verdict {self.verdict}")

    def to_dict(self) -> dict:
        return asdict(self)


# Static platform-terms advisories, from the connector research notes of 2026-12-10. Not legal advice.
TERMS = {
    "aws": [Item("terms-aws", "terms", "INFO",
                 "No competitive-product clause found for customer-credential read access. Use a per-customer "
                 "external ID on the cross-account role (AWS: reuse is an anti-pattern).")],
    "microsoft": [
        Item("terms-ms-security", "terms", "WARN",
             "Microsoft APIs Terms of Use 3(b)(10) bar using API data to identify or publicly disclose security "
             "vulnerabilities. Keep findings as governance evidence for this customer only; never publish them."),
        Item("terms-ms-copilot", "terms", "INFO",
             "Microsoft 365 Copilot APIs terms bar non-human-directed apps; this connector reads Purview/Entra "
             "metadata and never pulls Copilot interaction content."),
        Item("terms-ms-marketing", "terms", "INFO",
             "No advertising or marketing use of API data (3(b)(12)); delete data when the integration is removed.")],
    "github": [Item("terms-github", "terms", "INFO",
                    "No competitive-use ban found. Do not share tokens to evade rate limits; Copilot session "
                    "content is customer IP and is not collected.")],
    "anthropic": [Item("terms-anthropic", "terms", "INFO",
                       "Customer creates and owns the key; Tallyward acts as processor. Request only "
                       "read:compliance_activities and read:compliance_org_data, never read:compliance_user_data.")],
    "openai": [Item("terms-openai", "terms", "WARN",
                    "Services Agreement 3.3(g) bars transferring API keys to third parties. Run the collector "
                    "customer-hosted so the admin key never leaves the customer, or document the processor role "
                    "in the DPA. Admin keys have no read-only scope.")],
    "okta": [Item("terms-okta", "terms", "WARN",
                  "The AI Agent Registrations API is Beta; Early Access/Beta terms may contain no-competing-product "
                  "language. It is an opt-in module and needs SUPER_ADMIN today.")],
    "salesforce": [Item("terms-salesforce", "terms", "BLOCK",
                        "Salesforce API terms (2026-07-20): commercial use needs the ISV Partner Program; no product "
                        "that substantially replicates a Salesforce service; no benchmarking. Not built; customer-"
                        "hosted collector plus ISV enrolment first.")],
    "slack": [Item("terms-slack", "terms", "BLOCK",
                   "Slack API terms (2025-10-10): no persistent copies or indexes of other orgs' data, no LLM use, "
                   "replicate-or-compete ban. Audit metadata only, customer-hosted; not built.")],
    "workday": [Item("terms-workday", "terms", "BLOCK",
                     "Workday site terms bar unapproved apps; API Terms text is not public. Not built; needs the "
                     "Agent Partner Network or a customer-hosted RaaS pull.")],
    "google": [Item("terms-google", "terms", "INFO",
                    "Avoid restricted Workspace scopes (would need CASA). Admin SDK Reports metadata scopes only.")],
}


def policy_items(platform: str, manifest, region: str | None, profile: dict | None,
                 modules: set[str]) -> list[Item]:
    """Check the customer's policy profile (forbidden_platforms, forbidden_permissions, allowed_regions)."""
    if not profile:
        return [Item("policy-profile", "policy", "INFO", "no customer policy profile given (--policy)")]
    out = []
    if platform in (profile.get("forbidden_platforms") or []):
        out.append(Item("policy-platform", "policy", "BLOCK", f"{platform} is on the customer's do-not-connect list"))
    bad = sorted(set(manifest.permission_names(modules)) & set(profile.get("forbidden_permissions") or []))
    if bad:
        out.append(Item("policy-permissions", "policy", "BLOCK",
                        f"manifest asks for permission(s) the customer forbids: {', '.join(bad)}"))
    allowed = profile.get("allowed_regions") or []
    outside = [r for r in (region or "").split(",") if r and r not in allowed]
    if allowed and outside:
        out.append(Item("policy-region", "region", "BLOCK",
                        f"data region(s) {', '.join(outside)} not in the customer's allowed regions {allowed}"))
    elif allowed and not region:
        out.append(Item("policy-region", "region", "WARN", "data region could not be determined; "
                                                            f"customer allows only {allowed}"))
    if not out:
        out.append(Item("policy-profile", "policy", "PASS", "manifest and region fit the customer policy profile"))
    return out


def unverified_item(manifest) -> Item:
    n = manifest.unverified()
    if not n:
        return Item("manifest-verified", "permissions", "PASS", "every permission and call name is verified "
                                                                 "against vendor docs")
    return Item("manifest-verified", "permissions", "WARN",
                f"{len(n)} manifest name(s) not verified against current vendor docs: {', '.join(n[:8])}"
                + (" ..." if len(n) > 8 else ""))


def build(platform: str, items: list[Item], manifest, *, dry_run: bool = False) -> dict:
    worst = max((ORDER[i.verdict] for i in items), default=0)
    verdict = {0: "PASS", 1: "WARN", 2: "BLOCK"}[worst]
    return {"format": "tallyward-preflight", "format_version": "0.1", "platform": platform,
            "tallyward_version": __version__, "manifest_sha256": manifest.digest(), "dry_run": dry_run,
            "verdict": verdict, "items": [i.to_dict() for i in items],
            "counts": {v: sum(1 for i in items if i.verdict == v) for v in ("PASS", "WARN", "BLOCK", "INFO")},
            "independence": "Tallyward is the evidence-collection tool, not the attestor. It made no changes "
                            "to the platform and holds no platform-vendor partnership for this connector.",
            "live_tenant_status": "not yet tested against a live tenant"}


def record(report: dict, *, org: str, report_bytes: bytes | None = None,
           ran_at: str | None = None) -> tuple[dict, list[tuple[str, bytes]]]:
    rbytes = report_bytes if report_bytes is not None else kel.canonical_json(report)
    ran_at = ran_at or kel.ts()
    stamp = ran_at.replace(":", "").replace("-", "")
    result = {"PASS": "pass", "WARN": "warn", "BLOCK": "fail"}[report["verdict"]]
    rec = kel.make_record(
        "TW-CONN-PREFLIGHT", f"Connector pre-flight: {report['platform']}", result,
        frameworks={"tallyward": ["connector-preflight"]},
        actor={"type": "tool", "id": f"tallyward-connect/{__version__}", "name": "tallyward connect preflight"},
        target={"kind": "organization", "id": org or "unknown"},
        evidence=[kel.evidence_ref("preflight.json", rbytes)],
        summary=f"pre-flight {report['verdict']}: " + ", ".join(f"{k} {v}" for k, v in report["counts"].items() if v),
        data={"kind": "preflight", "platform": report["platform"], "verdict": report["verdict"],
              "counts": report["counts"], "manifest_sha256": report["manifest_sha256"],
              "blocking": [i["id"] for i in report["items"] if i["verdict"] == "BLOCK"][:40],
              "warnings": [i["id"] for i in report["items"] if i["verdict"] == "WARN"][:40]},
        ran_at=ran_at, severity={"pass": "none", "warn": "medium", "fail": "high"}[result],
        record_id=f"TW-CONN-PREFLIGHT-{report['platform']}-{stamp}", rule_version="preflight-0.1",
        correlation_id=f"tallyward-preflight-{report['platform']}-{stamp}")
    return rec, [("preflight.json", rbytes)]
