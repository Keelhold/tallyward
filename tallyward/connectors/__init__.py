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
}

# Designed but not built: see docs/CONNECTORS.md ("Planned").
PLANNED = {
    "google": "Gemini Enterprise / Agent Platform / Agent Registry via Workload Identity Federation, Cloud Asset "
              "Inventory IAM bindings, Cloud Audit Logs; Workspace Reports API (admin.reports.audit.readonly).",
    "servicenow": "AI Control Tower AI Assets Inventory API + sn_aia_* tables (Table API, table_read auth scope).",
    "salesforce": "Blocked on terms: ISV Partner Program first; customer-hosted collector for Metadata API.",
    "slack": "Audit Logs API metadata only, customer-hosted (no persistent copies of other orgs' data).",
    "workday": "RaaS via a customer Integration System User; terms opaque.",
}


def get(platform: str, options: dict | None = None, **kw):
    if platform not in CONNECTORS:
        raise KeyError(f"unknown connector {platform!r}; built: {', '.join(sorted(CONNECTORS))}"
                       + (f"; {platform} is planned, not built" if platform in PLANNED else ""))
    mod, cls = CONNECTORS[platform]
    return getattr(importlib.import_module(f"{__name__}.{mod}"), cls)(options, **kw)
