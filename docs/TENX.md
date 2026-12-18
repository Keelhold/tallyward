# Tallyward 10x prototype

Status: **prototype, on `main`**. Everything runs offline on exported files and fakes. No live API calls, no
credentials, no payments.

## Run it

```sh
pip install "cryptography>=44"            # only needed for signing/verifying (KEL)
python -m tallyward demo-10x               # fake org, ~2 s; exit 0 only if all 11 checks hold
python -m tallyward demo-10x --with-products ../   # use real Keydue / agent-ledger / ai-vendor-kit checkouts
```

The demo: fake org with 40 AI assets on six platforms; `scan` in well under a second; the graph finds the 3
planted ghost-agent candidates (and does not flag 3 near-misses); Tallyward's hub works with zero connected
products; Keydue, agent-ledger and ai-vendor-kit each run their own `kel-export --demo` as separate processes
that never import Tallyward (if a product is not installed, a bundle labeled SIMULATED stands in, as in public
CI); the hub ingests all four; a combined auditor package verifies offline; a tampered bundle, a replayed
bundle and a tampered package are all refused; the usage meter counts 40 monitored assets.

## Commands

| Command | What it does |
|---|---|
| `tallyward scan <exports...> [--keys K] [--fail-on SEV] [--meter F --tenant T]` | Free offline scan of `tallyward-export` files: AI-BOM, toxic-combinations graph, control checks, optional signed KEL bundle chained to the previous one |
| `tallyward connectors [-v]` | Connector build order, read-only scopes, what each must never be granted |
| `tallyward kel keygen [--passphrase-env VAR] [--valid-days N]` / `verify [--chain] [--min-version V]` | Ed25519 + ML-DSA-65 keys (optionally passphrase-encrypted, with an expiry); offline bundle and chain verification |
| `tallyward hub trust-add / ingest / view` | Trust a producer's keys; ingest KEL bundles from any producer; combined view (HTML/JSON) with the connected-products panel |
| `tallyward package` / `package-verify` | One-click auditor zip (EU AI Act high-risk dates: 2 Dec 2027 Annex III, 2 Aug 2028 Annex I, per Regulation (EU) 2026/1744) and its offline check |
| `tallyward trust-page` | Static public AI trust page (aggregate counts only) |
| `tallyward export --format cyclonedx/ocsf/vanta/sentinel/jira/slack/teams` | Output payloads carrying KEL record references |
| `tallyward answers <scan-dir> --trust K [--questions Q.csv] [--declared D.json]` | Questionnaire answer cards: proved from signed scan evidence, declared, or unknown; CSV, Markdown, HTML ([ANSWERS.md](ANSWERS.md)) |
| `tallyward agent-evidence <cloudtrail...> --scan S --keys K [--out O] [--window SEC]` | Each AWS Bedrock or AgentCore agent action in exported CloudTrail, joined to its owner and the person behind it, signed one record per action; actions with nobody behind them are findings ([AGENT_EVIDENCE.md](AGENT_EVIDENCE.md)) |
| `tallyward meter --usage F --month YYYY-MM` | Monitored AI asset-months per tenant for partner billing in arrears |

## What is real and what is fake

| Piece | Real | Fake or stub |
|---|---|---|
| KEL 0.2 format, signing, verifier, replay guard, trust store, key expiry and revocation, chain verification, conformance vectors | Real (`tallyward/kel/core.py`, `tallyward/kel/vectors/`), adversarially tested | `action_receipt` records have no producer yet; nothing ingests real policy decisions |
| Export recipes (GitHub, Entra, Bedrock) turning your own CLI output into exports | Real code, no network | Input field names follow public docs and are unverified until tested on a real tenant |
| Export parsers for Entra/Agent 365, Okta, GitHub, AWS Bedrock, Azure AI Foundry, Vertex | Real code over documented export shapes | Export field names are modelled on public API docs and **not checked against live tenants** |
| Live API adapters (all 12 connectors) | | Stubs: `fetch_live()` raises and lists the calls and read-only scopes it would use |
| Purview/Defender for Cloud Apps, Google Workspace, OpenAI and Anthropic compliance logs, Salesforce, Wiz | | Specs only (scopes, calls); no parser yet |
| The organization in the demo | | Fake ("Acme Fabrication (demo)"), every name and date invented |
| AI-BOM merge (first seen, added/removed/changed) | Real | "Live" = per scan; no hosted polling |
| Toxic-combinations graph and ghost-agent rule | Real fixed rules, no AI | ASI tags are the maintainers' judgment |
| Control checks + framework mappings | Real | Mappings are judgment; ISO 42001 ids unverified |
| Hub, combined view, connected-products panel | Real (files on disk) | No hosted UI, no multi-tenant auth |
| Auditor package (index, bundles, evidence, verifier, SoA and Annex IV skeletons, signed SHA256SUMS) | Real | Skeletons are starting points, not legal documents |
| Trust page | Real static HTML | No hosting |
| CycloneDX 1.6 ML-BOM export | Real | Not validated against the CycloneDX schema in CI yet |
| OCSF, Vanta, Sentinel, Jira, Slack, Teams | Payload builders | Delivery is a stub; OCSF `ai_agent` attribute names, Vanta built-in types and the Sentinel stream must be checked against vendor schemas |
| Usage meter | Real counting (hashed asset ids) | No payments, by design |
| Keydue / agent-ledger / ai-vendor-kit bundles | Real exporters in each product's repo | In Tallyward's public CI they are SIMULATED (private repos) and labeled so |

## Ghost-agent rule

`GHOST_AGENT_CANDIDATE` = no active human owner + an OAuth grant or sign-in unused for 90+ days + a broad
grant (any write scope, or tenant-wide/admin read such as `*.Read.All`). An external tool on the same agent is
recorded as an aggravating factor. Tagged ASI03 and ASI10. It is a *candidate*: a human confirms.

## Next phase (not built here)

- Live read-only adapters, in order: Microsoft Graph (stable v1.0 first; Entra Agent ID / Agent 365 beta APIs
  behind an opt-in flag), Purview audit + Defender for Cloud Apps, Okta core + ISPM AI-flagged grants, Google
  Workspace `tokens.list` + Cloud Logging, GitHub Enterprise audit (`actor:Copilot`), AWS AgentCore registry +
  CloudTrail (both `bedrock-agentcore` and `agent-registry` event sources), OpenAI Compliance Logs, Anthropic
  Compliance API, Salesforce Event Monitoring, Wiz.
- Export parsers for Workspace, Purview and the compliance-log sources; verify every field name on a real tenant.
- Delivery for Vanta (OAuth, hourly sync, built-in types + documents), OCSF (validate against the schema), Sentinel
  (DCR), Jira/Slack/Teams webhooks; Drata after Vanta.
- Hosted, continuously polling AI-BOM; partner console (multi-tenant, white label); key storage in KMS/HSM.
- OWASP agent control standard ids in `frameworks.owasp_aics` once read (see `tallyward/kel/OWASP-COMPAT.md`).
- Licensing: KEL spec CC-BY-4.0; KEL schema, verifier and the open scan Apache-2.0; the rest PolyForm Small Business (see `LICENSING.md`).
