# Which part is under which licence

Tallyward is mostly source-available under the PolyForm Small Business License 1.0.0. The Keelhold Evidence
Link (KEL) standard and the free offline scan are open. Every file that is not plain data carries an
`SPDX-License-Identifier` line that names its licence; a folder with its own `LICENSE` file is under that licence.

| Part | Files | Licence | Licence text |
|---|---|---|---|
| KEL specification and its documents | `tallyward/kel/*.md` (SPEC, OWASP-COMPAT, VENDORING, LICENSING) | CC-BY-4.0 | [`tallyward/kel/LICENSE-SPEC`](tallyward/kel/LICENSE-SPEC) |
| KEL schemas | `tallyward/kel/kel-0.1.schema.json`, `tallyward/kel/kel-0.2.schema.json` | Apache-2.0 | [`tallyward/kel/LICENSE`](tallyward/kel/LICENSE) |
| KEL conformance vectors | `tallyward/kel/vectors/` (data files, `manifest.json`, `generate.py`; its README is CC-BY-4.0) | Apache-2.0 | [`tallyward/kel/LICENSE`](tallyward/kel/LICENSE) |
| KEL reference library and offline verifier | `tallyward/kel/core.py`, `tallyward/kel/__init__.py` (`python -m tallyward.kel.core`) | Apache-2.0 | [`tallyward/kel/LICENSE`](tallyward/kel/LICENSE) |
| KEL profiles | `tallyward/kel/profile.py` (`python -m tallyward.kel.profile`), `tallyward/kel/profiles/*.json` (spec `PROFILE-ISO24970.md` is CC-BY-4.0) | Apache-2.0 | [`tallyward/kel/LICENSE`](tallyward/kel/LICENSE) |
| KEL transparency log and receipt importer | `tallyward/kel/tlog.py`, `tallyward/kel/receipts.py` (specs `TLOG.md`, `RECEIPTS.md` are CC-BY-4.0 like the other KEL documents) | Apache-2.0 | [`tallyward/kel/LICENSE`](tallyward/kel/LICENSE) |
| KEL tests | `tests/test_kel.py`, `tests/test_kel_v02.py`, `tests/test_kel_vectors.py`, `tests/test_kel_tlog.py`, `tests/test_kel_receipts.py`, `tests/test_kel_profile.py`, `tests/test_kel_mldsa_mode.py`, `tests/test_fuzz_kel.py`, `tests/jsonschema_mini.py`, synthetic fixtures in `tests/fixtures/receipts/` | Apache-2.0 | [`tallyward/kel/LICENSE`](tallyward/kel/LICENSE) |
| Open offline scan | `tallyward/openscan/` (AI-BOM, export parsers for six platforms, the `export-0.1.schema.json` export format, read-only export recipes (`recipes.py`, `RECIPES.md`), base control checks, KEL signing, the `tallyward-scan` command, the repository scan and AI Agent Governance Index `repo.py`), `tests/test_openscan.py`, `tests/test_export_recipes.py`, `tests/test_repo_scan.py`, `examples/index-demo/` | Apache-2.0 | [`tallyward/openscan/LICENSE`](tallyward/openscan/LICENSE) |
| MCP server | `tallyward/openmcp/` (the `tallyward-mcp` command), `server.json`, `docs/MCP.md`, `tests/test_openmcp.py` | Apache-2.0 | [`tallyward/openmcp/LICENSE`](tallyward/openmcp/LICENSE) |
| Flight recorder | `tallyward/recorder/` (recording core, signer process, local store, offline bundle export and its verifier including checkpoints and tail-truncation detection, RFC 3161 hook, MCP proxy, Claude Code / Agent SDK hooks, LangChain and OpenTelemetry adapters, generic decorator, command wrapper and event ingest; the `tallyward-recorder` and `tallyward-record` commands), `docs/FLIGHT_RECORDER.md`, `examples/flight-recorder/`, `tests/test_recorder.py`, `tests/test_recorder_integrations.py`, `tests/recorder_fakes.py` | Apache-2.0 | [`tallyward/recorder/LICENSE`](tallyward/recorder/LICENSE) |
| GitHub Action | `action.yml`, `.github/workflows/action-selftest.yml`, `examples/github-action/`, `docs/ACTION.md`, `tests/test_action.py`, and the open scan's SARIF writer `tallyward/openscan/sarif.py` | Apache-2.0 | [`tallyward/openscan/LICENSE`](tallyward/openscan/LICENSE) |
| Package version file | `tallyward/__init__.py` (version string only, so the open parts import cleanly) | Apache-2.0 | [`tallyward/openscan/LICENSE`](tallyward/openscan/LICENSE) |
| Flight recorder operations | `tallyward/flightops/` (incident replay `tallyward replay`, the chain-of-custody package `tallyward custody-export` / `custody-verify`), `tests/test_recorder_replay.py`. They only read what the open recorder writes. A hosted retention, verification and replay service is a separate paid offering and is not in this repository | PolyForm-Small-Business-1.0.0 | [`LICENSE`](LICENSE) |
| Live read-only connectors | `tallyward/connectors/` (framework, signed access manifest, pre-flight, AWS, Microsoft, GitHub, Anthropic, OpenAI and Okta connectors, setup templates in `tallyward/connectors/templates/`), `docs/CONNECTORS.md`, `tests/test_connectors_*.py`, `tests/connector_fakes.py`, synthetic fixtures in `tests/fixtures/connectors/` | PolyForm-Small-Business-1.0.0 | [`LICENSE`](LICENSE) |
| Everything else | the `tallyward` CLI, discovery collectors, pin, probes, authcheck, reports, the toxic-combinations graph and its checks, findings lifecycle, mapping packs, Vanta integration, connector registry and live adapters, hub, auditor package, trust page, outputs, usage meter, demos, mappings, docs and other tests | PolyForm-Small-Business-1.0.0 | [`LICENSE`](LICENSE) |

## What the open scan includes

`tallyward-scan` (or `python -m tallyward.openscan`) reads `tallyward-export` files offline and writes
`aibom.json`, `controls.json` with the base checks (inventory, active human owners, OAuth grants unused for 90+
days, recorded activity), `evidence/`, and with `--keys` a hybrid-signed KEL bundle chained to the previous one.
`--fail-on <severity>` sets a non-zero exit code for CI. The open scan imports only
`tallyward/openscan/`, `tallyward/kel/` and `tallyward/__init__.py`, the MCP server (`tallyward/openmcp/`) and the flight recorder (`tallyward/recorder/`) import only those and themselves; a test checks this.

`tallyward scan` (the full command) runs the open scan and then adds the toxic-combinations graph, the
graph-based checks (ghost agents, unverified MCP with write, code execution without approval, unauthenticated
agent delegation, memory written from external sources, shared credentials, sensitive data reachable by external
tools) and the optional usage meter. Those additions are
under PolyForm Small Business, as are `tallyward readiness-report` (`tallyward/tenx/readiness.py`, sample in
`examples/readiness-report/`), `tallyward answers` (`tallyward/tenx/answers.py` and its question bank)
and the Proof deck `tallyward deck` (`tallyward/tenx/deck.py`, sample in `examples/proof-deck/`).

## Our promise

The KEL specification, schema, test vectors and verifier will never be moved to a narrower licence.

## PolyForm Small Business in short

The [PolyForm Small Business License 1.0.0](LICENSE) is the binding text. Larger organisations need a commercial
licence; see [COMMERCIAL.md](COMMERCIAL.md) or email keelhold.partners@gmail.com. Pricing for hosted plans is
separate from the licence.

## Contributions

See [CLA.md](CLA.md). Contributions to the Apache-2.0 and CC-BY-4.0 parts are accepted under those same
licences; the CLA applies to contributions to the PolyForm parts.
