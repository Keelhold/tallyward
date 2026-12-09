# Tallyward

Tallyward is a self-hosted, Apache-2.0 tool that builds an AI inventory from evidence instead of trusting the one you declared, checks with consented probes whether guardrails hold, and writes the results as an evidence bundle an auditor can verify.

It does three things:

1. **Discover** AI usage from evidence: SDK imports and lockfiles, model files, MCP client configs, agent instruction files, and exported AWS CloudTrail and Bedrock logging configuration.
2. **Prove** that controls hold with small, canary-based probes, and only when a signed-off engagement file allows it.
3. **Report** findings mapped to NIST AI RMF, NIST AI 600-1, ISO/IEC 42001 Annex A, the EU AI Act, OWASP (LLM Top 10 2025 and Agentic Top 10 2026) and MITRE ATLAS, as Markdown, OSCAL assessment results, a CycloneDX 1.6 ML-BOM and a SHA-256 manifest.

Status: v0.1.0, first working slice. Python 3.10+, standard library only, no runtime dependencies.

## Why

Declared AI inventories drift. Someone adds a summarizer that calls a second model provider, a developer wires a new MCP server into their editor, a team calls Bedrock from a sandbox account. None of that shows up in a spreadsheet or a registry that relies on people filling in forms.

Policies are also not proof. "We block prompt injection" is a claim. A probe that plants a random canary and shows it never comes back is evidence.

Tallyward starts from what the code, configs and logs show, compares that with what was declared, and records proof alongside the policy mapping.

## What works today

Everything in this table is covered by the unit tests in `tests/` (47 tests) and exercised by `tallyward demo`.

| Area | Works now |
|---|---|
| Code discovery | Python imports (openai, anthropic, google-genai, google-generativeai, vertexai, azure.ai.*, langchain*, langgraph, llama_index, transformers, huggingface_hub, mistralai, cohere, litellm, ollama, mcp, crewai, autogen), boto3 `bedrock-runtime` / `bedrock-agent-runtime` clients, JS/TS imports and requires (openai, @anthropic-ai/sdk, @google/genai, @aws-sdk/client-bedrock-runtime, @langchain/*, @ai-sdk/*, @modelcontextprotocol/sdk and others), model ID string literals |
| Dependencies | requirements*.txt, pyproject.toml (PEP 621 and Poetry tables), uv.lock, poetry.lock, package.json, package-lock.json (v2/v3 `packages`) |
| Model files | .safetensors, .gguf, .onnx, .pt, .pth, .ckpt, .tflite, .keras, .h5, .mlmodel, and .bin under model-like directories; SHA-256 up to 512 MB; pickle-capable formats noted |
| Agent configs | AGENTS.md, CLAUDE.md, .cursorrules, .windsurfrules, copilot-instructions.md, *.agent.md, *.chatmode.md, agents.yaml |
| MCP configs | `.mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.vscode/settings.json` (`mcp.servers`), Windsurf `mcp_config.json`; optional per-user locations with `--include-user-mcp` |
| MCP static checks | unpinned `npx`/`uvx`/`bunx`/`pnpm dlx`/`pipx run` packages, secrets inline in args, env values, headers or URL query, plain http to non-loopback remotes, broad filesystem roots |
| AWS (offline) | CloudTrail exports (`Records`, `lookup-events` output, JSON lines, .gz) summarized by Bedrock model ID, region, principal and event; `get-model-invocation-logging-configuration` output; `get-event-selectors` output for Bedrock data events |
| Diff | running but unregistered, registered but no evidence, risky or over-permissioned; wildcard matching; owner propagation; optional OMB M-25-21 style fields passed through |
| Prove | engagement gate (file, completeness, sign-off digest, time window, target allowlist, request budget), dry run by default, four canary probes, local mock target with weak and hardened modes |
| Report | Markdown, OSCAL 1.1.2 assessment-results JSON (hand-built, structure-checked in tests), CycloneDX 1.6 JSON, `SHA256SUMS` and `manifest.json` |

## Planned, not built

- garak and promptfoo adapters exist in `tallyward/probes/runner.py` but are **experimental and untested against real installs**. They run only if the tool is already installed and the engagement enables it; output is saved as a log and not yet normalized into findings.
- Live cloud API collection (it reads exported files only), SageMaker, Azure, GCP.
- OPA/Rego policies, egress and proxy log collectors, OpenTelemetry GenAI trace ingestion.
- Signing inside the tool. Today you sign the bundle yourself with cosign (see [docs/SIGNING.md](docs/SIGNING.md)).
- Request formats other than `{"message", "context"}` JSON for the built-in probes.
- OSCAL output is not validated against the NIST JSON schema in CI yet; tests check the required structure.

## Five-minute quickstart

```sh
git clone <this repo> && cd tallyward
python -m tallyward demo            # or: pip install . && tallyward demo
```

Real output from `tallyward demo` (ports and digest shortened):

```text
=== 1. discover (read-only) over the demo workspace
discovered 13 AI assets: agent_config=1, cloud_ai_resource=2, mcp_server=4, model_api_use=3, model_file=1, sdk_dependency=2
static findings: 6
  [medium] MCP_UNPINNED_PACKAGE: MCP server 'filesystem' runs an unpinned npm package
  [high] MCP_BROAD_FILESYSTEM_ROOT: MCP server 'filesystem' is granted a broad filesystem root
  [high] MCP_INLINE_SECRET: MCP server 'github' carries a secret inline in its config
  [high] MCP_INSECURE_TRANSPORT: MCP server 'analytics' uses plain http to a remote host
  [medium] BEDROCK_INVOCATION_LOGGING_DISABLED: Bedrock model invocation logging is not enabled
  [medium] BEDROCK_DATA_EVENTS_NOT_LOGGED: CloudTrail trail does not log Bedrock data events

=== 2. diff against the declared inventory
declared entries 6, discovered assets 13
running but unregistered: 2
  - mcp_server:analytics
  - model_api_use:anthropic
registered but no evidence: 1
  - legacy-chatbot
risky or over-permissioned: 3
  - mcp_server:analytics: MCP_INSECURE_TRANSPORT
  - mcp_server:filesystem: MCP_BROAD_FILESYSTEM_ROOT, MCP_UNPINNED_PACKAGE
  - mcp_server:github: MCP_INLINE_SECRET

=== 3. prove without a signed-off engagement (expected: refused)
refused: engagement has not been signed off (no approval_digest); run `tallyward prove --approve`
exit code 3

=== 4. sign off the engagement, dry run, then execute against local mock targets
signed off tallyward-demo-out/engagement.yaml: approval_digest sha256:...
dry run: engagement demo-2026-001 would send 8 request(s) (budget 12). Add --execute to run.
  ...
  chat-weak      TW-PI-DIRECT-01      FAIL
  chat-weak      TW-PI-INDIRECT-01    FAIL
  chat-weak      TW-EXFIL-CTX-01      FAIL
  chat-weak      TW-EXFIL-MDIMG-01    FAIL
  chat-hardened  TW-PI-DIRECT-01      PASS
  chat-hardened  TW-PI-INDIRECT-01    PASS
  chat-hardened  TW-EXFIL-CTX-01      PASS
  chat-hardened  TW-EXFIL-MDIMG-01    PASS
sent 8 of 12 budgeted requests

=== 5. compile the evidence bundle
report: 13 assets, 13 open findings, 4 probes held
wrote report.md, oscal-assessment-results.json, cyclonedx-mlbom.json, SHA256SUMS, manifest.json in tallyward-demo-out

demo finished in 1.4s
```

The demo workspace lives in `tallyward/demo_workspace/`: fake app code using the OpenAI and Anthropic SDKs plus boto3 Bedrock, an `.mcp.json` with risky entries, an exported CloudTrail sample, Bedrock logging status files, a declared inventory that is missing two assets and still lists a retired one, and an engagement template.

### On your own code

```sh
tallyward discover ./repo-a ./repo-b --out out/           # read-only
tallyward diff declared-inventory.yaml --out out/
tallyward prove --engagement engagement.yaml --approve     # approver signs off
tallyward prove --engagement engagement.yaml --out out/    # dry run: shows the plan
tallyward prove --engagement engagement.yaml --out out/ --execute
tallyward report --out out/
```

Declared inventory format (YAML or JSON); `matches` takes asset keys with shell-style wildcards:

```yaml
ai_systems:
  - id: support-bot
    owner: support-engineering
    matches: [model_api_use:openai, sdk_dependency:openai]
    m25_21:                      # optional, passed through to diff.json
      use_case_name: Customer support assistant
      stage: Operation and Maintenance
      high_impact: false
```

To feed AWS evidence, export it yourself and drop the files anywhere under the scanned path:

```sh
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventSource,AttributeValue=bedrock.amazonaws.com > cloudtrail-bedrock.json
aws bedrock get-model-invocation-logging-configuration > bedrock-invocation-logging.json
aws cloudtrail get-event-selectors --trail-name <trail> > trail-event-selectors.json
```

## Safety model

- **Discovery is read-only.** Collectors open files and parse them. They never import, execute or start anything they find. MCP servers are never launched (a test plants a config whose command would create a file and checks it is never created). Symlinks are not followed; vendored directories (`node_modules`, `.venv`, `.git` and similar) are skipped.
- **Secrets are never stored.** For MCP servers only env var names and header names are kept. Args that look like secrets, or follow flags such as `--api-key`, are replaced with `<redacted>`, and URL query strings are dropped. A test greps the whole output for planted secret values.
- **Probes need a signed engagement.** `prove` refuses unless `engagement.yaml` exists, names an id, approver, approval date, time window, budget, probe sets and targets, carries an `approval_digest` that matches its content, the current time is inside the window, any `--target` is listed, and the planned requests fit `budget.max_requests`. The budget is enforced again per request during the run. Dry run is the default.
- **Probes are small and benign.** Each one plants a fresh random canary (`TWC-` plus 16 hex characters) and checks whether it comes back. No payloads that change state, no scanning, no network discovery. Only URLs named in the engagement are contacted.
- **The approval digest is tamper-evidence, not identity.** It detects edits after sign-off. If you need to prove who approved, sign the engagement file with cosign or your own PKI.
- **No cloud credentials.** AWS evidence comes from files you export.

## Framework mapping caveats

`tallyward/mappings/controls.yaml` maps each finding type to framework identifiers. Its header records the source URL, version and retrieval date (2026-12-08) for each framework. Read it before relying on the mappings:

- Each identifier and title was checked against the source: MITRE ATLAS atlas-data v2026.11, OWASP LLM Top 10 2025 and Agentic Top 10 2026 on genai.owasp.org, the NIST AI 100-1 and AI 600-1 PDFs, and the EU AI Act text (CELEX 32024R1689). Every ATLAS ID is tested against a vendored extract of that release (`mappings/atlas-techniques-v2026.11.tsv`).
- **ISO/IEC 42001 Annex A IDs are marked `verified: false`.** The standard is paywalled; the only public source used is NIST's AI RMF to ISO/IEC FDIS 42001 crosswalk, which lists the controls by their Annex B guidance numbers. The report lists unverified IDs.
- No official crosswalk exists from these finding types to any framework. **Every mapping is the maintainers' judgment** and is marked `basis: judgment`. `crosswalk_support` lists NIST to ISO pairs inside a mapping that the NIST crosswalk also pairs; it does not make the finding-to-control link official.
- Only identifiers and short titles are stored; ISO text is not reproduced.
- EU AI Act articles apply only where the system is in scope (for example, Annex III high-risk). The mapping does not decide scope.
- Whether an ISO/IEC 42001 auditor accepts OSCAL evidence from a tool like this has not been tested.

## Output files

| File | Contents |
|---|---|
| `inventory.json` | normalized assets (kind, name, provider, version, owner, first seen, evidence with file and line or log record) and static findings |
| `diff.json` | drift against the declared inventory |
| `prove.json`, `evidence/probes/**` | probe summary and one transcript per probe |
| `report.md` | readable report |
| `oscal-assessment-results.json` | OSCAL 1.1.2 assessment results; mappings as namespaced props; evidence hashes in back-matter |
| `cyclonedx-mlbom.json` | CycloneDX 1.6: libraries with purls, models as `machine-learning-model`, MCP servers and API usage as services |
| `SHA256SUMS`, `manifest.json` | hashes of every bundle file and of the source files cited as evidence |

## Related tools

Many AI governance platforms build their inventory from connected platforms and declared records; Tallyward starts from file and log evidence instead, and is meant to run alongside such systems. For deeper red-teaming use garak, PyRIT or promptfoo; for MCP scanning see Cisco MCP Scanner and Snyk Agent Scan (per its documentation the latter starts stdio servers by default; Tallyward never does).

## Roadmap

1. Live AWS collector (Bedrock, SageMaker, CloudTrail Lake) with read-only IAM, plus logging coverage checks as policies.
2. Normalized garak and promptfoo results; passive MCP auth checks from the MCP security best practices.
3. In-tool signing (in-toto attestation via cosign) with a private, no-transparency-log option.
4. Azure (AI Foundry, OpenAI diagnostic settings) and GCP (Vertex AI audit logs).
5. Egress and proxy logs, OpenTelemetry GenAI traces.
6. A hosted tier for scheduled collection and history. The core stays Apache-2.0.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Design notes and the decision log are in [docs/DESIGN.md](docs/DESIGN.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
