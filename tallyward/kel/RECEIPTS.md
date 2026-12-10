<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

# Importing policy decision logs as KEL action receipts

Status: **draft**, 2026-12-10. Reference implementation: `receipts.py` (this folder, Apache-2.0). Tests:
`tests/test_kel_receipts.py` with **synthetic** fixtures in `tests/fixtures/receipts/`.

The importer reads decision logs offline and writes KEL 0.2 `action_receipt` records (SPEC.md section 3.2).
It never copies raw inputs, arguments or prompts into a record: the input (OPA `input`, Cedar `context`) is
hashed into `args_sha256` (SHA-256 of KEL canonical JSON). Inputs that contain floating-point numbers cannot be
hashed canonically; the record then carries no hash and says why in `data.note`.

A decision log records what the policy decided, not what the tool then did, so `outcome` is `blocked` for a
deny and `unknown` otherwise, unless the entry has an explicit `outcome` field.

## Open Policy Agent decision logs (`opa`)

Shape as described in the OPA "Decision Logs" documentation. One JSON object per line or a JSON array.

| KEL field | From |
|---|---|
| `actor` | `input.agent.id` / `input.agent` (type `agent`), else `input.subject`, `input.principal`, `input.user` |
| `on_behalf_of` | for an agent actor: `input.on_behalf_of` or `input.user` (type `human`), else `null` |
| `resource` | `input.resource`, `input.tool.name` / `input.tool` (kind `mcp_tool`), `input.request.path` |
| `action` | `input.action`, `input.method`, `input.operation`, else the decision `path` |
| `decision` | `result` (boolean) or `result.allow` / `result.allowed` / `result.decision`; an entry with `error` is `error` |
| `ran_at` | `timestamp` (RFC 3339, nanoseconds truncated to milliseconds) |
| `correlation_id` | `trace_id`, else `decision_id`, else `req_id` |
| `rule_version` | `opa:<bundle>@<revision>` from `bundles`, else `unversioned` (or `--rule-version`) |
| `policy_ref` | `path` |
| `enforcement_point` | `labels.id`, named `OPA <labels.version>` |
| `data` | `decision_id`, `path`, and the paths OPA reports as `erased` or `masked` |

## Cedar (`cedar`)

A Cedar authorization request with its response:
`{"timestamp", "request": {principal, action, resource, context}, "response": {decision, diagnostics: {reason, errors}}}`.
Entity uids may be `Type::"id"` strings, `{type, id}` or `{"__entity": {type, id}}`.

| KEL field | From |
|---|---|
| `actor` | `principal`: type `agent` when the entity type contains Agent, Bot or Workload; `human` for User, Person, Human or Employee; else `service` |
| `on_behalf_of` | `context.on_behalf_of` / `onBehalfOf` / `user` / `delegated_user`, else `null` |
| `resource`, `action` | `resource` (kind = entity type), the action id |
| `decision` | `Allow` / `Deny`; a deny with errors and no determining policy is `error` |
| `policy_ref`, `data.determining_policies` | `diagnostics.reason` |
| `correlation_id` | `request.requestId` / `traceId`, `context.trace_id` / `requestId`, else a hash of the entry |
| `rule_version` | `context.policy_version`, else `unversioned` |

## Amazon Verified Permissions (`avp`)

`IsAuthorized` request and response pairs: `principal: {entityType, entityId}`, `action: {actionType,
actionId}`, `resource`, `context`, and `decision` (`ALLOW` / `DENY`), `determiningPolicies[].policyId`,
`errors[].errorDescription`. Mapped as for Cedar; `rule_version` is `avp:<policyStoreId>` unless the context
names a policy version.

## Agent gateway decisions (`agentcore`): provisional

For gateways that evaluate Cedar policies on agent tool calls (for example Amazon Bedrock AgentCore Gateway
with Policy). **The field names are this importer's assumption and are not verified against AWS
documentation**: a Cedar-style request with `gatewayId` and a response with `decision` and
`diagnostics.reason`. Records carry `data.provisional_format`. Check real log output before relying on it.

## Not yet covered

Field-by-field profiles against the IETF agent-receipt drafts, and OpenTelemetry GenAI span import, are
future work; KEL `action_receipt` fields follow the WIMSE AIMS draft's audit list (SPEC.md section 3.2).

```sh
python -m tallyward.kel.receipts decisions.jsonl --format opa --keys keys --producer acme-gw --org Acme --out receipts.kel.json
```
