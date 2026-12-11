# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Live read-only connectors (v0.1). See docs/CONNECTORS.md.

Every connector emits the same `tallyward-export` 0.1 document the offline
recipes write, so `tallyward scan`, the graph, ghost-agent checks, the
readiness report and KEL bundles work unchanged. None of them has been tested
against a live tenant yet.
"""
from __future__ import annotations

import importlib

# platform -> (module, class). Imported lazily so one connector's optional SDK never blocks another.
CONNECTORS = {
    "aws": ("aws", "AwsConnector"),
    "microsoft": ("microsoft", "MicrosoftConnector"),
    "github": ("github", "GithubConnector"),
    "okta": ("okta", "OktaConnector"),
    "google": ("google", "GoogleConnector"),
}

# Designed but not built: see docs/CONNECTORS.md ("Planned").
PLANNED = {
    "servicenow": "Designed, not built (needs a servicenow platform in the export schema): AI Control Tower AI Assets Inventory API + sn_aia_* tables (Table API, table_read auth scope).",
    "salesforce": "Blocked on terms: ISV Partner Program first; customer-hosted collector for Metadata API.",
    "slack": "Audit Logs API metadata only, customer-hosted (no persistent copies of other orgs' data).",
    "workday": "RaaS via a customer Integration System User; terms opaque.",
    "anthropic": "Designed, not built: Compliance API activity feed + org data (read:compliance_activities, "
                 "read:compliance_org_data only), Admin API keys/workspaces metadata.",
    "openai": "Designed, not built: Admin API audit logs, projects, service accounts, API key metadata; "
              "customer-hosted only (no read-only admin key).",
}


def get(platform: str, options: dict | None = None, **kw):
    if platform not in CONNECTORS:
        raise KeyError(f"unknown connector {platform!r}; built: {', '.join(sorted(CONNECTORS))}"
                       + (f"; {platform} is planned, not built" if platform in PLANNED else ""))
    mod, cls = CONNECTORS[platform]
    return getattr(importlib.import_module(f"{__name__}.{mod}"), cls)(options, **kw)
