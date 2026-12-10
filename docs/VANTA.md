<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

# Vanta integration (library, not live)

Status: **library only, never run against a real Vanta tenant.** It is tested against synthetic fixtures with no
network. The hourly sync job is written, but nothing runs it until Tallyward has a hosted service.

Code: [`tallyward/tenx/vanta.py`](../tallyward/tenx/vanta.py). Tests:
[`tests/test_tenx_vanta.py`](../tests/test_tenx_vanta.py), with fixtures in
[`tests/fixtures/vanta/`](../tests/fixtures/vanta/).

## What it does

- **OAuth 2.0.** Supports the client-credentials grant (a Vanta *private* integration, one tenant) and the
  authorization-code grant (a *public* partner integration). The authorization-code flow generates `state`,
  checks it in constant time, exchanges the code, and refreshes and rotates per-customer tokens. Tokens are
  cached and refreshed shortly before their one-hour expiry. It can also suspend (revoke) a connection.
- **Mapping.** Tallyward graph findings (ghost agents, unverified MCP with write access, and the rest), and
  failing `control_check` records of a verified KEL bundle, become Vanta static-analysis vulnerability
  resources. Each resource has a stable `uniqueId` (a hash of rule and agent) and a reference to the signed KEL
  bundle, record and statement hash it comes from.
- **Sync.** `sync_once` sends the **full current set** in one `PUT /v1/resources/<type>`. Vanta replaces the
  previous set, so a rerun changes nothing and a fixed finding drops out at the next sync. By default only
  critical and high findings are sent, as Vanta recommends. The set is capped at Vanta's limits (10,000
  resources, 10 MB) and the summary reports anything left out. It retries 429 and 5xx responses with
  exponential backoff and honours `Retry-After`. On a 401 it gets a new token once. `run_hourly` repeats this
  every hour and keeps going after a failed run.
- **Secrets.** Read only from arguments or the environment variables `VANTA_CLIENT_ID`, `VANTA_CLIENT_SECRET`
  and `VANTA_RESOURCE_ID`. They are never written to disk, logged or put into error messages.
- **Network.** All traffic goes through a `Transport` interface. Tests use `FixtureTransport`. Only
  `UrllibTransport` reaches the network, and it refuses non-HTTPS URLs.

## Confirmed in Vanta's developer docs (read 2026-12-10)

- Token endpoint `https://api.vanta.com/oauth/token` takes JSON bodies only. Tokens last 3600 s. Scopes are
  `connectors.self:write-resource` and `connectors.self:read-resource`
  ([private integration quickstart](https://developer.vanta.com/docs/quickstart/build-private-integration.md),
  [build an integration](https://developer.vanta.com/docs/quickstart/build-integration.md)).
- Partner integrations use the authorization-code flow and must check `state`, refresh tokens, sync hourly and
  support the suspend call ([become a partner](https://developer.vanta.com/docs/guides/become-partner)).
- Public integrations push only built-in types such as `UserAccount`, `Computer` and `Vulnerability`; custom
  resources are for private integrations only ([integrations](https://developer.vanta.com/docs/concepts/integrations)).
- `PUT /v1/resources/<type>` must send the full set in one request, with at most 10,000 resources and 10 MB. The
  three vulnerability types are `package_`, `api_endpoint_` and `static_analysis_code_vulnerability_connectors`.
  The required fields of the static-analysis type are taken from the
  [OpenAPI spec](https://developer.vanta.com/reference/build-integrations.json).

## Not confirmed: check against Vanta API docs before go-live

The list is kept in code as `UNCONFIRMED_FIELDS`:

- `severity` and `confidence` are integers, but Vanta does not document their scales. Tallyward sends 3/5/7/9
  for low, medium, high and critical, and a confidence of 100.
- `vulnerableComponentUniqueId`: the docs do not say whether it must match a component resource pushed
  separately. Tallyward sends the agent's asset id.
- `occurrences`: the field is designed for code locations. Tallyward's findings are configuration findings, so
  the path is `<platform>/<agent id>` with line 1.
- `externalUrl` points to the rule's documentation, because there is no hosted page yet.
- The resource type itself: Tallyward findings are not code vulnerabilities. Vanta may want another type
  during partner review.
- `resourceId`: private integrations copy it from the Vanta dashboard. The docs do not say whether public
  integrations send it.
- The body of the suspend call, and `response_type=code` on the authorize URL (standard OAuth 2.0, but not
  stated by Vanta).

## What the owner must do before it goes live

1. Apply to the Vanta Integration Partner Program (email address on the become-a-partner page). Vanta's partner
   team answers the open questions above during review.
2. In the Vanta Developer Console, create a **Build Integrations → Public** application. Private applications do
   not carry over to a public listing. Register the redirect URI of the hosted service.
3. Keep the client id and secret in the hosted service's secret store, never in this repository. For a private
   test tenant, also copy the resource id from the dashboard into `VANTA_RESOURCE_ID`.
4. Run one sync against a test tenant and check the resources in the Vanta UI before any customer connects.
