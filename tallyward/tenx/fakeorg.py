# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""A FAKE organisation for the demo and tests: "Acme Fabrication (demo)".

Every name, domain, id and date here is invented. The six exports below have
the shape that `connectors.normalize` reads; together they hold 40 AI assets.
Three agents are built to be ghost-agent candidates (no active owner + OAuth
grant or sign-in unused for 90+ days + broad grant); all three also reach an
external tool. Three more have no owner and a broad grant but recent use, so
the demo also shows what is NOT flagged.
"""
from __future__ import annotations

import json
import os

ORG = "Acme Fabrication (demo)"
AS_OF = "2026-12-10"
EXPORTED_AT = "2026-12-10T08:00:00Z"
DOMAINS = ["acme.example"]
EXPECTED_ASSETS = 40
EXPECTED_GHOSTS = ("entra:agent:finance-recon", "okta:agent:contract-review-bot",
                   "github:agent:acme/release-tools/release-notes")


def _hdr(platform: str) -> dict:
    return {"format": "tallyward-export", "format_version": "0.1", "platform": platform, "tenant": "acme-demo",
            "org_domains": DOMAINS, "exported_at": EXPORTED_AT, "fake": True}


def exports() -> dict[str, dict]:
    entra = _hdr("entra") | {
        "tools": [
            {"id": "graph-mail", "displayName": "Graph mail sender", "endpoint": "https://graph.acme.example/mail",
             "verifiedPublisher": True},
            {"id": "fx-rates-api", "displayName": "FX rates API", "endpoint": "https://api.fxrates.example.net/v2",
             "verifiedPublisher": False, "vendor": "FX Rates Example"},
        ],
        "agents": [
            {"id": "hr-onboarding", "displayName": "HR onboarding agent",
             "owners": [{"userPrincipalName": "alice@acme.example", "accountEnabled": True}],
             "oauth2PermissionGrants": [{"id": "g-hr", "scope": "User.Read.All Mail.Send",
                                         "createdDateTime": "2026-03-01T00:00:00Z", "consentType": "AllPrincipals"}],
             "signInActivity": {"lastSignInDateTime": "2026-12-09T10:00:00Z"}, "tools": ["graph-mail"],
             "dataClassifications": ["pii"], "requiresApproval": True},
            {"id": "finance-recon", "displayName": "Finance reconciliation agent",
             "owners": [{"userPrincipalName": "dave@acme.example", "accountEnabled": False,
                         "employeeLeaveDateTime": "2026-05-15T00:00:00Z"}],
             "oauth2PermissionGrants": [{"id": "g-fin", "scope": "Files.ReadWrite.All User.Read",
                                         "createdDateTime": "2025-11-02T00:00:00Z"}],
             "signInActivity": {"lastSignInDateTime": "2026-06-01T09:12:00Z"}, "tools": ["fx-rates-api"],
             "dataClassifications": ["financial"]},
            {"id": "sales-summary", "displayName": "Sales summary agent",
             "owners": [{"userPrincipalName": "mia@acme.example", "accountEnabled": False,
                         "employeeLeaveDateTime": "2026-09-30T00:00:00Z"},
                        {"userPrincipalName": "bob@acme.example", "accountEnabled": True}],
             "oauth2PermissionGrants": [{"id": "g-sales", "scope": "Sites.Read.All",
                                         "createdDateTime": "2026-05-01T00:00:00Z", "consentType": "Principal",
                                         "principalId": "user-mia"}],
             "signInActivity": {"lastSignInDateTime": "2026-12-08T16:00:00Z"}},
            {"id": "it-helpdesk", "displayName": "IT helpdesk agent", "owners": [],
             "oauth2PermissionGrants": [{"id": "g-it", "scope": "Directory.ReadWrite.All",
                                         "createdDateTime": "2026-02-01T00:00:00Z"}],
             "signInActivity": {"lastSignInDateTime": "2026-12-08T07:00:00Z"}, "tools": ["graph-mail"]},
        ],
    }
    okta = _hdr("okta") | {
        "tools": [
            {"id": "esign-saas", "label": "E-sign SaaS", "url": "https://api.esign.example.com", "verified": False},
            {"id": "travel-api", "label": "Travel booking API", "url": "https://api.travel.example.org",
             "verified": True},
        ],
        "apps": [
            {"id": "contract-review-bot", "label": "Contract review bot", "status": "ACTIVE", "profile": {},
             "grants": [{"id": "okg-1", "scopeId": "drive.write", "created": "2025-09-01T00:00:00Z",
                         "lastUsed": "2026-04-02T11:00:00Z"}], "tools": ["esign-saas"], "dataClasses": ["customer"]},
            {"id": "travel-booking", "label": "Travel booking agent", "status": "ACTIVE",
             "profile": {"owner": {"login": "carol@acme.example", "status": "ACTIVE"}},
             "grants": [{"id": "okg-2", "scopeId": "bookings.write", "created": "2026-06-01T00:00:00Z",
                         "lastUsed": "2026-12-09T08:00:00Z"}], "tools": ["travel-api"], "dataClasses": ["pii"]},
            {"id": "survey-analyzer", "label": "Survey analyzer", "status": "ACTIVE",
             "profile": {"owner": {"login": "pat@acme.example", "status": "DEPROVISIONED",
                                   "statusChanged": "2026-10-01T09:00:00Z"}},
             "grants": [{"id": "okg-3", "scopeId": "forms.write", "created": "2026-01-10T00:00:00Z",
                         "source": "END_USER", "userId": "00u-pat",
                         "lastUsed": "2026-12-01T12:00:00Z"}], "tools": ["travel-api"]},
        ],
    }
    github = _hdr("github") | {
        "repos": [
            {"full_name": "acme/support-bot",
             "mcp_servers": [{"name": "mcp-jira", "url": "https://jira.acme.example/mcp", "pinned": True},
                             {"name": "mcp-web-fetch", "url": "https://fetch.mcp.example.dev/sse", "pinned": False},
                             {"name": "mcp-filesystem", "pinned": True}],
             "agents": [{"name": "support-bot", "file": "agents/support.yaml", "owner": "team-support",
                         "token": {"id": "ghapp-1", "type": "github_app", "permissions": {"issues": "write",
                                                                                         "contents": "read"},
                                   "last_used": "2026-12-09T00:00:00Z"},
                         "mcp_servers": ["mcp-jira", "mcp-web-fetch", "mcp-filesystem"]}]},
            {"full_name": "acme/release-tools",
             "mcp_servers": [{"name": "mcp-pastebin", "url": "https://paste.example.io/mcp", "pinned": False}],
             "models": [{"id": "codegen-small", "name": "codegen-small (self-hosted ONNX)"}],
             "agents": [{"name": "release-notes", "file": ".github/agents/release-notes.md",
                         "owner": "erik@acme.example", "owner_active": False,
                         "token": {"id": "oauth-rn", "type": "oauth", "permissions": {"contents": "write"},
                                   "created": "2025-10-01T00:00:00Z", "last_used": "2026-08-01T00:00:00Z"},
                         "mcp_servers": ["mcp-pastebin"], "models": ["codegen-small"]}]},
            {"full_name": "acme/data-tools",
             "mcp_servers": [{"name": "mcp-postgres", "pinned": True, "capabilities": ["db_write"]}]},
        ],
    }
    bedrock = _hdr("bedrock") | {
        "models": [
            {"modelId": "amazon.nova-pro-v1:0", "modelName": "Nova Pro", "providerName": "Amazon"},
            {"modelId": "meta.llama3-70b-instruct-v1:0", "modelName": "Llama 3 70B Instruct", "providerName": "Meta"},
            {"modelId": "amazon.titan-embed-text-v2:0", "modelName": "Titan Text Embeddings V2",
             "providerName": "Amazon"},
        ],
        "agents": [
            {"agentId": "CLAIMS01", "agentName": "claims-triage", "foundationModel": "amazon.nova-pro-v1:0",
             "agentResourceRoleArn": "arn:aws:iam::111122223333:role/claims-agent",
             "rolePolicyActions": ["s3:GetObject", "s3:PutObject", "dynamodb:PutItem"],
             "tags": {"owner": "erin@acme.example"}, "dataClasses": ["phi"], "userConfirmation": False,
             "roleLastUsed": "2026-12-09T00:00:00Z",
             "actionGroups": [{"actionGroupName": "claims-db-writer", "executor": "lambda:claims-db-writer",
                               "capabilities": ["db_write"], "verified": True},
                              {"actionGroupName": "code-runner", "executor": "lambda:code-runner",
                               "capabilities": ["code_exec"], "verified": True}]},
            {"agentId": "KBSRCH01", "agentName": "kb-search", "foundationModel": "meta.llama3-70b-instruct-v1:0",
             "agentResourceRoleArn": "arn:aws:iam::111122223333:role/kb-agent",
             "rolePolicyActions": ["s3:GetObject", "bedrock:Retrieve"], "tags": {"owner": "frank@acme.example"},
             "roleLastUsed": "2026-12-09T00:00:00Z"},
        ],
    }
    azure = _hdr("azure_ai") | {
        "deployments": [{"name": "gpt-4o", "model": {"name": "gpt-4o", "publisher": "OpenAI"}},
                        {"name": "text-embedding-3-large",
                         "model": {"name": "text-embedding-3-large", "publisher": "OpenAI"}}],
        "agents": [
            {"id": "policy-qa", "name": "Policy Q&A agent", "model": "gpt-4o",
             "metadata": {"owner": "grace@acme.example", "requires_approval": True},
             "tools": [{"name": "bing-grounding", "endpoint": "https://api.bing.example.com", "verified": True}],
             "connections": [{"name": "sp-read", "authType": "OAuth2", "scopes": ["Sites.Read.All"],
                              "lastUsed": "2026-12-09T00:00:00Z"}]},
            {"id": "procurement", "name": "Procurement agent", "model": "gpt-4o", "metadata": {},
             "connections": [{"name": "erp-oauth", "authType": "OAuth2", "scopes": ["Purchasing.ReadWrite"],
                              "created": "2025-12-01T00:00:00Z", "lastUsed": "2026-11-20T00:00:00Z"}],
             "connectedAgents": [{"platform": "entra", "id": "finance-recon", "auth": False}]},
        ],
    }
    vertex = _hdr("vertex") | {
        "endpoints": [{"name": "ep-gemini", "deployedModels": [{"model": "gemini-1.5-pro",
                                                                "displayName": "Gemini 1.5 Pro",
                                                                "publisher": "Google"}]},
                      {"name": "ep-churn", "deployedModels": [{"model": "churn-model-v3",
                                                               "displayName": "Churn model v3"}]}],
        "tools": [{"id": "vertex-search", "displayName": "Vertex AI Search (internal docs)",
                   "endpoint": "https://search.acme.example", "verified": True}],
        "serviceAccounts": [{"email": "agents@acme-demo.iam.example",
                             "keys": [{"id": "k1", "created": "2026-01-01T00:00:00Z",
                                       "lastUsed": "2026-12-09T00:00:00Z"}]}],
        "reasoningEngines": [
            {"name": "marketing-copy", "displayName": "Marketing copy agent", "labels": {"owner": "henry"},
             "serviceAccount": "agents@acme-demo.iam.example", "iamRoles": ["roles/bigquery.dataViewer"],
             "tools": ["vertex-search"], "models": ["gemini-1.5-pro"], "updateTime": "2026-12-08T00:00:00Z"},
            {"name": "data-pipeline", "displayName": "Data pipeline agent", "labels": {"owner": "ivan"},
             "serviceAccount": "agents@acme-demo.iam.example", "iamRoles": ["roles/bigquery.dataEditor"],
             "tools": ["vertex-search"], "models": ["churn-model-v3"], "dataClasses": ["customer"],
             "memoryBank": {"name": "agent-memory", "writtenFrom": ["https://forms.example.net/webhook"]},
             "updateTime": "2026-12-09T00:00:00Z"},
        ],
    }
    return {"entra": entra, "okta": okta, "github": github, "bedrock": bedrock, "azure_ai": azure, "vertex": vertex}


def write_exports(out_dir: str) -> list[str]:
    os.makedirs(out_dir, exist_ok=True)
    paths = []
    for name, doc in exports().items():
        p = os.path.join(out_dir, f"{name}.export.json")
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(doc, fh, indent=2)
            fh.write("\n")
        paths.append(p)
    return paths
