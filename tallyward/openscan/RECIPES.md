<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

# Export recipes: from your own CLI output to `tallyward-export` files

`tallyward-scan` reads `tallyward-export` files (schema: [`export-0.1.schema.json`](export-0.1.schema.json)).
These recipes make those files from read-only calls that **you** run with your own CLI and credentials.
Tallyward never calls the network for them, never holds your credentials and never runs these commands.
`recipes.py` only reads the JSON files the commands write.

> **Field names are unverified until tested on a real tenant.** The input and output shapes follow the
> public API documentation as read on 2026-12-10. Nobody has run them against a live GitHub org, Entra
> tenant or AWS account yet. Every export the recipes write says so in `recipe.field_names`. Check the
> AI-BOM (`aibom.json`) against what you know before you rely on it, and report any field that differs.

Print the commands for a platform at any time:

```sh
python -m tallyward.openscan.recipes commands github
```

## GitHub (gh CLI)

Needs: an org owner or a token with read:org (installations) and contents:read on the repositories. Run once per org, plus once per repository that has an MCP config:

```sh
gh api --paginate orgs/{ORG}/installations > installations.json
gh api repos/{OWNER}/{REPO}/contents/.mcp.json -H 'Accept: application/vnd.github.raw+json' > mcp/{OWNER}__{REPO}.mcp.json
```

Then:

```sh
python -m tallyward.openscan.recipes github --org ORG --installations installations.json --mcp-dir mcp/ \
    --domain example.org --out exports/github.json
```

GitHub App installations become agents (their permissions become scopes). The org-installation API returns
no owner and no last-use time, so owner and activity checks will fail until you add them. MCP servers whose
`npx`/`uvx` argument names an exact version count as pinned.

## Microsoft Entra (az CLI)

Needs: Application.Read.All and AuditLog.Read.All (sign-in activity) as delegated or app permissions. Graph pages results: when a response has `@odata.nextLink`, call that URL too and
append the output to the same file (the recipe reads several JSON documents in one file).

```sh
az rest --method get --url 'https://graph.microsoft.com/v1.0/servicePrincipals?$select=id,appId,displayName,tags' > service-principals.json
az rest --method get --url 'https://graph.microsoft.com/v1.0/servicePrincipals/{SP_ID}/owners?$select=id,userPrincipalName,accountEnabled' > owners/{SP_ID}.json
az rest --method get --url 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants' > grants.json
az rest --method get --url 'https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities' > signins.json
```

Then:

```sh
python -m tallyward.openscan.recipes entra --tenant TENANT --service-principals service-principals.json \
    --owners-dir owners/ --grants grants.json --signins signins.json --match '^Agent' \
    --domain example.org --out exports/entra.json
```

`--match` keeps only service principals whose display name matches, so ordinary apps are not counted as
agents. The sign-in activity report is a beta Graph endpoint.

## AWS Bedrock Agents (aws CLI)

Needs: bedrock:ListAgents, bedrock:GetAgent, bedrock:ListAgentActionGroups, bedrock:ListTagsForResource, bedrock:ListFoundationModels, iam:GetRole. Run the per-agent commands for each `agentId` from `list-agents.json`. Name
each file after the agent id, and name each role file after the role name in `agentResourceRoleArn`:

```sh
aws bedrock-agent list-agents > list-agents.json
aws bedrock-agent get-agent --agent-id {AGENT_ID} > agents/{AGENT_ID}.json
aws bedrock-agent list-agent-action-groups --agent-id {AGENT_ID} --agent-version DRAFT > action-groups/{AGENT_ID}.json
aws bedrock-agent list-tags-for-resource --resource-arn <agentArn from get-agent> > tags/{AGENT_ID}.json
aws iam get-role --role-name {ROLE} > roles/{ROLE}.json
aws bedrock list-foundation-models > models.json
```

Then:

```sh
python -m tallyward.openscan.recipes bedrock --account 111122223333 --agents-dir agents/ \
    --action-groups-dir action-groups/ --tags-dir tags/ --roles-dir roles/ --models models.json \
    --out exports/bedrock.json
```

The owner comes from an `owner` tag on the agent. Last activity comes from the agent role's `RoleLastUsed`.

## Scan

```sh
tallyward-scan exports/ --out scan/ --fail-on high
```

Okta, Azure AI Foundry and Vertex AI have parsers in `exports.py` but no recipe yet.
