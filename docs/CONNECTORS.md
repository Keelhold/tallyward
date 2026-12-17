<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->
<!-- Copyright (c) 2026 S.V., trading as Invictra -->

# Live read-only connectors (v0.1)

> **Not yet tested against a live tenant.** Every connector here was built from vendor documentation read on
> 2026-12-10 and tested only with synthetic, documentation-shaped responses and a fake HTTP/SDK layer. Names we
> could not confirm on the vendor's current docs are marked `verified: false` in the connector's access manifest
> (`tallyward connect manifest <platform>`). Run `tallyward connect preflight` first and report any field that differs.

The connectors read agent inventory, identities, owners, permissions and activity metadata from the platform's
own APIs and write the same `tallyward-export` 0.1 file the offline recipes write, so `tallyward scan`, the graph,
ghost-agent checks, the readiness report and KEL bundles work unchanged. They never write to the platform.
No AI or LLM is involved: collection, normalization and checks are plain API reads and fixed rules, so the
connectors run unattended with no model access.

## Commands

```sh
tallyward connect list                                   # built and planned connectors
tallyward connect manifest aws                           # the access manifest (JSON)
tallyward connect preflight aws --out out/ [--keys keys/] [--policy profile.yaml]
tallyward connect aws --out out/ [--keys keys/] [--dry-run]
tallyward connect check-log out/                         # offline: every logged call is in the manifest
tallyward connect template aws|microsoft|microsoft-sh    # setup template
tallyward scan out/aws-export.json --out scan/           # unchanged downstream
```

`--out` receives `<platform>-export.json`, `access-manifest.json`, `call-log.json`, `evidence/` (by SHA-256)
and, with `--keys`, a signed KEL bundle in `bundles/`. `--dry-run` sends nothing: the call log is the plan.

## Signed access manifest

Each connector declares, per version: the auth method, every permission (with purpose, documentation link and
`verified` flag), every API call (method, endpoint template, permission), the fields kept, what is never
collected, egress hosts, permissions it must never hold, and opt-in modules. At run time the session refuses
any call that is not in the manifest before anything is sent, and logs every attempt: call id, method,
endpoint path, UTC time, HTTP status, item count, attempt and duration. It never logs request or response
bodies, query values or headers (only the names of query parameters).

With `--keys` the manifest, call log and export are hashed into a `TW-CONN-ACCESS` KEL record (result `fail`
if any logged call falls outside the manifest) and signed with the hybrid Ed25519 + ML-DSA-65 keys. A customer
verifies it offline with `tallyward kel verify` and can reconcile the call log against CloudTrail, Entra
sign-in logs, the GitHub audit log, the Okta System Log or Cloud Audit Logs: every request carries the user
agent `tallyward-connect/<version> manifest/<sha256 prefix>` (AWS: user agent suffix `tallyward-connect` and
role session name `tallyward-connect`).

## Pre-flight

`tallyward connect preflight <platform>` runs read-only checks and writes `preflight.json` with PASS, WARN, BLOCK
or INFO per item (overall verdict = worst item; exit code 1 on BLOCK). With `--keys` it is signed as a
`TW-CONN-PREFLIGHT` record together with the pre-flight's own access record.

* **identity**: can the ambient credential authenticate as the read-only principal;
* **permissions**: granted versus manifest. Missing is WARN (those calls become evidence gaps), excess is WARN,
  any write or token-minting permission is BLOCK. AWS uses `iam:SimulatePrincipalPolicy` on the role itself,
  Microsoft reads the `roles` claim of its own token, GitHub the installation token's permissions, Okta the
  granted scopes, Google `testIamPermissions`;
* **logging**: Bedrock model invocation logging and AgentCore / Agent Registry CloudTrail data events (off by
  default), Entra sign-in logs (P1/P2), GitHub audit log (Enterprise Cloud), Okta System Log access, Google
  Data Access logs (off by default);
* **licence**: features that need a paid SKU (Agent 365, Okta for AI Agents, Enterprise Cloud);
* **region** and the customer **policy profile** (`--policy`: `forbidden_platforms`, `forbidden_permissions`,
  `allowed_regions`);
* **terms**: a static advisory per platform (below); not legal advice;
* **manifest**: how many names are still `verified: false`.

Denied calls and unreadable responses never stop a run: they are recorded as `evidence_gaps` in the export and in the call log.
Retries cover 429 and 5xx with exponential backoff; `Retry-After` and the GitHub/Okta rate-limit reset headers
are honoured, and CloudTrail `LookupEvents` is paced at 2 calls per second.

## AWS Bedrock Agents, AgentCore and Agent Registry (`aws`)

Export platform: `bedrock`. Auth: AWS SDK default credential chain (web identity / IRSA, ECS task role, instance profile, SSO); then sts:AssumeRole into the customer's read-only role with a per-customer external ID.

Deploy the read-only role with the generated CloudFormation template (per account, or as a StackSet from
the management or delegated-admin account):

```sh
tallyward connect template aws > tallyward-readonly.cfn.json
aws cloudformation deploy --template-file tallyward-readonly.cfn.json --stack-name tallyward-readonly \
    --capabilities CAPABILITY_NAMED_IAM --parameter-overrides \
    CollectorPrincipalArn=arn:aws:iam::COLLECTOR_ACCOUNT:role/COLLECTOR ExternalId=$(openssl rand -hex 16)
pip install boto3
tallyward connect preflight aws --role-arn arn:aws:iam::ACCOUNT:role/tallyward-readonly --external-id ID --out out/
tallyward connect aws --role-arn ... --external-id ... --region us-east-1 --out out/ --keys keys/
```

The role's Allow list is exactly the manifest (a test keeps them equal) and an explicit Deny covers the
token-minting and invoke actions (`GetWorkloadAccessToken*`, `GetResourceOauth2Token`, `GetResourceApiKey`,
`CompleteResourceTokenAuth`, `InvokeAgentRuntime`, `InvokeGateway`, `bedrock:Invoke*`, `iam:PassRole`). Do **not**
attach `BedrockAgentCoreFullAccess`: it is not read-only. Credentials come from the AWS SDK default chain only.

| Permission | Module | Purpose | Verified |
|---|---|---|---|
| `sts:AssumeRole` | core | assume the customer's read-only role (trust policy requires the external ID) | yes |
| `bedrock:ListAgents` | core | list Bedrock agents | yes |
| `bedrock:GetAgent` | core | agent service role ARN and foundation model | yes |
| `bedrock:ListAgentActionGroups` | core | agent tools (action groups) | yes |
| `bedrock:ListTagsForResource` | core | owner tag on agents | yes |
| `bedrock:ListFoundationModels` | core | model names and providers | yes |
| `bedrock:GetModelInvocationLoggingConfiguration` | core | pre-flight: is invocation logging on (the logs themselves are never read) | yes |
| `bedrock-agentcore:ListAgentRuntimes` | core | list AgentCore runtimes | yes |
| `bedrock-agentcore:GetAgentRuntime` | core | runtime execution role and workload identity | yes |
| `bedrock-agentcore:ListGateways` | core | list AgentCore gateways (MCP tool surface) | yes |
| `bedrock-agentcore:GetGateway` | core | gateway role, authorizer type, attached policy engine | yes |
| `bedrock-agentcore:ListGatewayTargets` | core | gateway targets (tools) | yes |
| `bedrock-agentcore:ListWorkloadIdentities` | core | agent workload identities | yes |
| `bedrock-agentcore:ListPolicyEngines` | core | Cedar policy engines | yes |
| `bedrock-agentcore:ListPolicies` | core | Cedar policies per engine | yes |
| `bedrock-agentcore:GetPolicy` | core | Cedar policy definition, kept only as a SHA-256 | yes |
| `bedrock-agentcore:ListTagsForResource` | core | owner tag on runtimes and gateways | yes |
| `agent-registry:ListRegistries` | core | AWS Agent Registry registries | yes |
| `agent-registry:ListRegistryRecords` | core | registry records (agents, MCP servers, skills) | yes |
| `iam:GetRole` | core | RoleLastUsed and tags of agent roles | yes |
| `iam:ListAttachedRolePolicies` | core | managed policies on agent roles | **no** |
| `iam:ListRolePolicies` | core | inline policies on agent roles | **no** |
| `iam:GetRolePolicy` | core | inline policy actions | **no** |
| `iam:GetPolicy` | core | default version of a managed policy | **no** |
| `iam:GetPolicyVersion` | core | managed policy actions | yes |
| `iam:SimulatePrincipalPolicy` | core | pre-flight: confirm this role is read-only and has nothing extra | yes |
| `cloudtrail:LookupEvents` | core | agent service management events (90-day event history), names only | yes |
| `cloudtrail:DescribeTrails` | core | pre-flight: find trails | **no** |
| `cloudtrail:GetEventSelectors` | core | pre-flight: are AgentCore data events logged | yes |

| Call | Method | Endpoint | Verified |
|---|---|---|---|
| `sts-identity` | SDK | `sdk:sts:GetCallerIdentity` | yes |
| `sts-assume-role` | SDK | `sdk:sts:AssumeRole` | yes |
| `bedrock-list-agents` | SDK | `sdk:bedrock-agent:ListAgents@{region}` | yes |
| `bedrock-get-agent` | SDK | `sdk:bedrock-agent:GetAgent@{region}` | yes |
| `bedrock-list-action-groups` | SDK | `sdk:bedrock-agent:ListAgentActionGroups@{region}` | yes |
| `bedrock-agent-tags` | SDK | `sdk:bedrock-agent:ListTagsForResource@{region}` | yes |
| `bedrock-list-models` | SDK | `sdk:bedrock:ListFoundationModels@{region}` | yes |
| `bedrock-logging-config` | SDK | `sdk:bedrock:GetModelInvocationLoggingConfiguration@{region}` | yes |
| `agentcore-list-runtimes` | SDK | `sdk:bedrock-agentcore-control:ListAgentRuntimes@{region}` | yes |
| `agentcore-get-runtime` | SDK | `sdk:bedrock-agentcore-control:GetAgentRuntime@{region}` | yes |
| `agentcore-list-gateways` | SDK | `sdk:bedrock-agentcore-control:ListGateways@{region}` | yes |
| `agentcore-get-gateway` | SDK | `sdk:bedrock-agentcore-control:GetGateway@{region}` | yes |
| `agentcore-list-targets` | SDK | `sdk:bedrock-agentcore-control:ListGatewayTargets@{region}` | yes |
| `agentcore-list-identities` | SDK | `sdk:bedrock-agentcore-control:ListWorkloadIdentities@{region}` | yes |
| `agentcore-list-policy-engines` | SDK | `sdk:bedrock-agentcore-control:ListPolicyEngines@{region}` | yes |
| `agentcore-list-policies` | SDK | `sdk:bedrock-agentcore-control:ListPolicies@{region}` | yes |
| `agentcore-get-policy` | SDK | `sdk:bedrock-agentcore-control:GetPolicy@{region}` | yes |
| `agentcore-tags` | SDK | `sdk:bedrock-agentcore-control:ListTagsForResource@{region}` | yes |
| `registry-list` | SDK | `sdk:agent-registry-control:ListRegistries@{region}` | yes |
| `registry-list-records` | SDK | `sdk:agent-registry-control:ListRegistryRecords@{region}` | yes |
| `iam-get-role` | SDK | `sdk:iam:GetRole` | yes |
| `iam-list-attached` | SDK | `sdk:iam:ListAttachedRolePolicies` | **no** |
| `iam-list-inline` | SDK | `sdk:iam:ListRolePolicies` | **no** |
| `iam-get-inline` | SDK | `sdk:iam:GetRolePolicy` | **no** |
| `iam-get-policy` | SDK | `sdk:iam:GetPolicy` | **no** |
| `iam-get-policy-version` | SDK | `sdk:iam:GetPolicyVersion` | yes |
| `iam-simulate` | SDK | `sdk:iam:SimulatePrincipalPolicy` | yes |
| `cloudtrail-lookup` | SDK | `sdk:cloudtrail:LookupEvents@{region}` | yes |
| `cloudtrail-trails` | SDK | `sdk:cloudtrail:DescribeTrails@{region}` | **no** |
| `cloudtrail-selectors` | SDK | `sdk:cloudtrail:GetEventSelectors@{region}` | yes |

Collected: agent/runtime/gateway/registry ids, names, ARNs, status, timestamps; execution role ARNs, RoleLastUsed, role tags, the Allow actions of role policies; action group and gateway target names; foundation model ids; Cedar policy ids and names plus the SHA-256 of each definition; CloudTrail event name, time, source, username, resource names (counts per event).

**Never collected:** prompts, completions, conversation or session content; model invocation logs (only whether logging is on); CloudTrail CloudTrailEvent bodies (request parameters, responses); Cedar policy text; secrets, API keys, OAuth tokens, credential provider values; S3 objects, knowledge-base documents, CloudWatch log events.

Must never hold: `bedrock-agentcore:GetWorkloadAccessToken`, `bedrock-agentcore:GetWorkloadAccessTokenForJWT`, `bedrock-agentcore:GetWorkloadAccessTokenForUserId`, `bedrock-agentcore:GetResourceOauth2Token`, `bedrock-agentcore:GetResourceApiKey`, `bedrock-agentcore:CompleteResourceTokenAuth`, `bedrock-agentcore:InvokeAgentRuntime`, `bedrock-agentcore:InvokeGateway`, `bedrock:InvokeAgent`, `bedrock:InvokeModel`, `bedrock:InvokeModelWithResponseStream`, `agent-registry:InvokeRegistryMcp`, `iam:PassRole`.

Notes: No BedrockAgentCore read-only managed policy exists; BedrockAgentCoreFullAccess is NOT read-only. Use the exact inline policy in templates/aws-readonly-role.cfn.json. SecurityAudit does not include agent-registry:GetRegistryRecord; this connector does not call it. CloudTrail Lake is closed to new customers (2026-05-31) and is not used. Calls are tagged with the user agent 'tallyward-connect' and role session name 'tallyward-connect' so they can be found in CloudTrail.

## Microsoft Entra Agent ID, service principals and audit logs (`microsoft`)

Export platform: `entra`. Auth: single-tenant app created by templates/entra-setup.ps1 (customer owns it); workload identity federation (federated token file) or certificate assertion; managed identity on Azure hosts; client secrets are refused.

Create the single-tenant read-only app yourself (Global Administrator; no client secret is created):

```powershell
tallyward connect template microsoft > entra-setup.ps1
./entra-setup.ps1 -FederatedIssuer https://token.actions.githubusercontent.com -FederatedSubject repo:ORG/REPO:environment:tallyward
# or: -CertificatePath collector.cer ; add -Defender / -Agent365 for the opt-in modules
```

`tallyward connect template microsoft-sh` prints the Azure CLI version. Then run the collector with
`AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and either `AZURE_FEDERATED_TOKEN_FILE` (workload identity) or
`AZURE_CLIENT_CERTIFICATE_PATH`, or `TALLYWARD_AZURE_MANAGED_IDENTITY=1` on an Azure host.
`AZURE_CLIENT_SECRET` is refused. Use `--match REGEX` to also treat matching classic service principals as agents.

| Permission | Module | Purpose | Verified |
|---|---|---|---|
| `AgentIdentity.Read.All` | core | list Entra agent identities | yes |
| `AgentIdentityBlueprint.Read.All` | core | list agent identity blueprints | yes |
| `Application.Read.All` | core | service principals, owners (ids), app role assignments | yes |
| `User.Read.All` | core | owner userPrincipalName and accountEnabled (owner-departed check); without it Graph returns owners as bare ids | yes |
| `AuditLog.Read.All` | core | sign-in activity, service principal sign-ins, directory audits (metadata) | yes |
| `ThreatHunting.Read.All` | defender | Defender advanced hunting, AgentsInfo table only (opt-in; the permission itself reads every hunting table) | yes |
| `CopilotPackages.Read.All` | agent365 | Agent 365 package registry (needs an Agent 365 license) | yes |

| Call | Method | Endpoint | Verified |
|---|---|---|---|
| `token` | POST | `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` | yes |
| `token-managed-identity` | GET | `http://169.254.169.254/metadata/identity/oauth2/token` | yes |
| `agent-identities` | GET | `https://graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentity` | yes |
| `blueprints` | GET | `https://graph.microsoft.com/v1.0/applications/microsoft.graph.agentIdentityBlueprint` | yes |
| `service-principals` | GET | `https://graph.microsoft.com/v1.0/servicePrincipals` | yes |
| `sp-owners` | GET | `https://graph.microsoft.com/v1.0/servicePrincipals/{id}/owners` | yes |
| `sp-app-roles` | GET | `https://graph.microsoft.com/v1.0/servicePrincipals/{id}/appRoleAssignments` | yes |
| `sp-delegated-grants` | GET | `https://graph.microsoft.com/v1.0/servicePrincipals/{id}/oauth2PermissionGrants` | **no** |
| `resource-sp` | GET | `https://graph.microsoft.com/v1.0/servicePrincipals/{id}` | yes |
| `signin-activity` | GET | `https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities` | yes |
| `sign-ins` | GET | `https://graph.microsoft.com/beta/auditLogs/signIns` | yes |
| `directory-audits` | GET | `https://graph.microsoft.com/v1.0/auditLogs/directoryAudits` | yes |
| `hunting` | POST | `https://graph.microsoft.com/v1.0/security/runHuntingQuery` | yes |
| `agent365-packages` | GET | `https://graph.microsoft.com/v1.0/copilot/admin/catalog/packages` | yes |

Collected: agent identity / blueprint / service principal ids, names, appId, enabled flag, tags; owner ids, userPrincipalName, accountEnabled; application permission names and delegated grant scopes with dates; last sign-in time; sign-in counts per principal and agent type; error codes; directory audit activity names, categories, results and target ids (counts); Defender AgentsInfo metadata columns (no Instructions, no RawAgentInfo); Agent 365 package ids, names, type, publisher, blocked flag, deployment scope.

**Never collected:** mail, files, chats, Teams or SharePoint content; Copilot interaction content; agent instructions / system prompts (Defender Instructions column); IP addresses, locations and device details of sign-ins; client secrets or certificates of other apps (keyCredentials are not selected).

Must never hold: `Directory.ReadWrite.All`, `Application.ReadWrite.All`, `AgentIdentity.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `AppRoleAssignment.ReadWrite.All`, `Mail.Read`, `Files.Read.All`, `Chat.Read.All`, `Sites.Read.All`.

Notes: Graph v1.0 first; beta is used only for sign-in data and is labeled as such. Directory.Read.All is deliberately not requested; GET /oauth2PermissionGrants (tenant-wide) needs it, so per-client grants are read instead. Agent sign-in filtering by agent type is beta-only and its documented example value is not in the enum; sign-ins are filtered by signInEventTypes and the agent block is kept as returned. No AI or LLM is used to collect, normalize or judge anything: plain API reads and fixed rules.

## GitHub org apps, tokens, Actions, Copilot and audit log (`github`)

Export platform: `github`. Auth: read-only GitHub App installation token (1 hour) from TALLYWARD_GITHUB_APP_ID + TALLYWARD_GITHUB_APP_KEY_FILE; ambient GITHUB_TOKEN (e.g. the Actions job token).

Create a GitHub App owned by your org with the read permissions below and no webhooks, install it on the
org, then run with `TALLYWARD_GITHUB_APP_ID`, `TALLYWARD_GITHUB_APP_KEY_FILE` and
`--installation-id`. Inside GitHub Actions the ambient `GITHUB_TOKEN` also works. `--mcp-repo OWNER/REPO`
(repeatable) reads that repository's `.mcp.json`.

```sh
tallyward connect github --github-org ORG --installation-id 123 --out out/
```

| Permission | Module | Purpose | Verified |
|---|---|---|---|
| `Administration: read (organization)` | core | installations, Actions permissions, audit log, Copilot settings | yes |
| `Personal access tokens: read (organization)` | core | fine-grained PATs with org access (GitHub Apps only) | yes |
| `GitHub Copilot Business: read (organization)` | core | Copilot settings and seat activity (with Administration) | yes |
| `Contents: read (repository)` | core | the .mcp.json files of repositories you name with --mcp-repo | yes |
| `Metadata: read (repository)` | core | mandatory for every GitHub App | yes |

| Call | Method | Endpoint | Verified |
|---|---|---|---|
| `app-token` | POST | `https://api.github.com/app/installations/{id}/access_tokens` | yes |
| `installations` | GET | `https://api.github.com/orgs/{org}/installations` | yes |
| `pats` | GET | `https://api.github.com/orgs/{org}/personal-access-tokens` | yes |
| `actions-permissions` | GET | `https://api.github.com/orgs/{org}/actions/permissions` | yes |
| `actions-workflow` | GET | `https://api.github.com/orgs/{org}/actions/permissions/workflow` | yes |
| `copilot-billing` | GET | `https://api.github.com/orgs/{org}/copilot/billing` | yes |
| `copilot-seats` | GET | `https://api.github.com/orgs/{org}/copilot/billing/seats` | yes |
| `audit-log` | GET | `https://api.github.com/orgs/{org}/audit-log` | yes |
| `mcp-config` | GET | `https://api.github.com/repos/{owner}/{repo}/contents/.mcp.json` | yes |

Collected: app slugs, installation ids, permissions, repository selection, dates; fine-grained PAT ids, names, owner login, permissions, expiry, last-used time; Actions allowed-actions and default workflow permissions; Copilot settings; seat counts and last-activity dates (no editor content); audit event action, time, actor, actor_is_agent (counts per action); MCP server names, URLs or commands, pinned flag.

**Never collected:** source code and file contents other than .mcp.json of repositories you name; Copilot prompts, suggestions, session records; token values; audit-log request bodies and IP addresses.

Must never hold: `Administration: write`, `Contents: write`, `Members: write`, `Workflows: write`.

Notes: Audit log needs GitHub Enterprise Cloud; elsewhere it is recorded as an evidence gap. No AI or LLM is used to collect, normalize or judge anything.

## Okta apps, grants, System Log and AI agents (`okta`)

Export platform: `okta`. Auth: API Services app, client credentials with private_key_jwt, Read-Only Administrator role.

Create an API Services app (client credentials, public key / private_key_jwt, DPoP off for v0.1), grant
the `okta.*.read` scopes below and assign the **Read-Only Administrator** role. Run with `OKTA_CLIENT_ID`,
`TALLYWARD_OKTA_KEY_FILE` and `--okta-domain your-org.okta.com`. SSWS API tokens are refused.
`--module ai-agents` needs the Okta for AI Agents subscription and SUPER_ADMIN today (Beta API).

| Permission | Module | Purpose | Verified |
|---|---|---|---|
| `okta.apps.read` | core | list apps (agents and service apps) | yes |
| `okta.appGrants.read` | core | OAuth scope consent grants per app | yes |
| `okta.logs.read` | core | System Log events for tokens, agent gateway and AI agents | yes |
| `okta.aiAgents.read` | ai-agents | AI Agent Registrations API (Beta; needs SUPER_ADMIN today) | yes |

| Call | Method | Endpoint | Verified |
|---|---|---|---|
| `token` | POST | `https://{domain}/oauth2/v1/token` | yes |
| `apps` | GET | `https://{domain}/api/v1/apps` | yes |
| `app-grants` | GET | `https://{domain}/api/v1/apps/{id}/grants` | yes |
| `logs` | GET | `https://{domain}/api/v1/logs` | yes |
| `ai-agents` | GET | `https://{domain}/workload-principals/api/v1/ai-agents` | **no** |

Collected: app id, label, status, sign-on mode, OAuth client id, created/updated, profile.owner; grant id, scope id, issuer, created; System Log event type, time, actor id/type, target ids; AI agent id, name, status, owner reference.

**Never collected:** user profiles beyond owner references; client secrets or keys of other apps; System Log request bodies, IP addresses, geolocation, user agents.

Must never hold: `okta.apps.manage`, `okta.users.manage`, `okta.appGrants.manage`, `okta.aiAgents.manage`, `okta.roles.manage`.

Notes: SSWS API tokens inherit the creating admin's full rights and are refused. No AI or LLM is used to collect, normalize or judge anything.

## Google Agent Platform, Gemini Enterprise and Workspace audit (`google`)

Export platform: `vertex`. Auth: Application Default Credentials via google-auth: Workload Identity Federation, attached service account, or gcloud ADC; no key files.

Grant `roles/aiplatform.viewer`, `roles/discoveryengine.viewer` and `roles/iam.securityReviewer` (or a
custom role with the permissions below) to a Workload Identity Federation principal or to the service account
attached to a Cloud Run job. `pip install google-auth`, then:

```sh
tallyward connect google --account PROJECT_ID --region us-central1 --out out/
```

`--module workspace` adds Workspace Reports activity (domain-wide delegation of
`admin.reports.audit.readonly` to a reports-only admin named in `TALLYWARD_GOOGLE_WORKSPACE_SUBJECT`).

| Permission | Module | Purpose | Verified |
|---|---|---|---|
| `aiplatform.reasoningEngines.list` | core | agent engines (roles/aiplatform.viewer) | yes |
| `discoveryengine.engines.list` | core | Gemini Enterprise apps (roles/discoveryengine.viewer) | **no** |
| `discoveryengine.agents.list` | core | Gemini Enterprise agents (v1alpha; Viewer may see only own agents) | **no** |
| `resourcemanager.projects.getIamPolicy` | core | IAM bindings of agent principals; audit-log config (roles/iam.securityReviewer) | yes |
| `iam.serviceAccountKeys.list` | core | user-managed key metadata of agent service accounts | yes |
| `admin.reports.audit.readonly` | workspace | Workspace activity for Gemini, Workspace Studio and OAuth tokens | yes |

| Call | Method | Endpoint | Verified |
|---|---|---|---|
| `token` | SDK | `sdk:google-auth:refresh` | yes |
| `reasoning-engines` | GET | `https://{location}-aiplatform.googleapis.com/v1/projects/{project}/locations/{location}/reasoningEngines` | yes |
| `de-engines` | GET | `https://discoveryengine.googleapis.com/v1/projects/{project}/locations/{location}/collections/default_collection/engines` | **no** |
| `de-agents` | GET | `https://discoveryengine.googleapis.com/v1alpha/projects/{project}/locations/{location}/collections/default_collection/engines/{engine}/assistants/default_assistant/agents` | **no** |
| `iam-policy` | POST | `https://cloudresourcemanager.googleapis.com/v3/projects/{project}:getIamPolicy` | yes |
| `test-permissions` | POST | `https://cloudresourcemanager.googleapis.com/v3/projects/{project}:testIamPermissions` | yes |
| `sa-keys` | GET | `https://iam.googleapis.com/v1/projects/{project}/serviceAccounts/{email}/keys` | yes |
| `workspace-activity` | GET | `https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/{app}` | yes |

Collected: engine/agent names, display names, labels, service account, create/update times; IAM roles bound to agent service accounts and agent principals; service-account key ids, type and validity dates; which services have Data Access logs on; Workspace event names and times, agent attribution flags (counts).

**Never collected:** prompts, responses, conversation or memory content; agent instructions; service-account private keys; Drive, Gmail, Chat or Meet data (no restricted scopes).

Must never hold: `resourcemanager.projects.setIamPolicy`, `iam.serviceAccountKeys.create`, `iam.serviceAccounts.getAccessToken`, `aiplatform.reasoningEngines.query`.

Notes: Google Agent Registry (agentregistry.viewer) is not read in v0.1: its REST paths were not verified. No AI or LLM is used to collect, normalize or judge anything.

## Platform terms advisory (static, from the 2026-12-10 research; not legal advice)

| Platform | Level | Advisory |
|---|---|---|
| aws | INFO | No competitive-product clause found for customer-credential read access. Use a per-customer external ID on the cross-account role (AWS: reuse is an anti-pattern). |
| microsoft | WARN | Microsoft APIs Terms of Use 3(b)(10) bar using API data to identify or publicly disclose security vulnerabilities. Keep findings as governance evidence for this customer only; never publish them. |
| microsoft | INFO | Microsoft 365 Copilot APIs terms bar non-human-directed apps; this connector reads Purview/Entra metadata and never pulls Copilot interaction content. |
| microsoft | INFO | No advertising or marketing use of API data (3(b)(12)); delete data when the integration is removed. |
| github | INFO | No competitive-use ban found. Do not share tokens to evade rate limits; Copilot session content is customer IP and is not collected. |
| anthropic | INFO | Customer creates and owns the key; Tallyward acts as processor. Request only read:compliance_activities and read:compliance_org_data, never read:compliance_user_data. |
| openai | WARN | Services Agreement 3.3(g) bars transferring API keys to third parties. Run the collector customer-hosted so the admin key never leaves the customer, or document the processor role in the DPA. Admin keys have no read-only scope. |
| okta | WARN | The AI Agent Registrations API is Beta; Early Access/Beta terms may contain no-competing-product language. It is an opt-in module and needs SUPER_ADMIN today. |
| salesforce | BLOCK | Salesforce API terms (2026-07-20): commercial use needs the ISV Partner Program; no product that substantially replicates a Salesforce service; no benchmarking. Not built; customer-hosted collector plus ISV enrollment first. |
| slack | BLOCK | Slack API terms (2025-10-10): no persistent copies or indexes of other orgs' data, no LLM use, replicate-or-compete ban. Audit metadata only, customer-hosted; not built. |
| workday | BLOCK | Workday site terms bar unapproved apps; API Terms text is not public. Not built; needs the Agent Partner Network or a customer-hosted RaaS pull. |
| google | INFO | Avoid restricted Workspace scopes (would need CASA). Admin SDK Reports metadata scopes only. |

## Planned (designed, not built)

* **servicenow**: Designed, not built (needs a servicenow platform in the export schema): AI Control Tower AI Assets Inventory API + sn_aia_* tables (Table API, table_read auth scope).
* **salesforce**: Blocked on terms: ISV Partner Program first; customer-hosted collector for Metadata API.
* **slack**: Audit Logs API metadata only, customer-hosted (no persistent copies of other orgs' data).
* **workday**: RaaS via a customer Integration System User; terms opaque.
* **anthropic**: Designed, not built: Compliance API activity feed + org data (read:compliance_activities, read:compliance_org_data only), Admin API keys/workspaces metadata.
* **openai**: Designed, not built: Admin API audit logs, projects, service accounts, API key metadata; customer-hosted only (no read-only admin key).

ServiceNow, Anthropic and OpenAI need new platform values in `export-0.1.schema.json` and matching
parsers in the open scan before a connector can emit them; that change is left for a reviewed follow-up so
the export format stays stable.
