<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->

# Changelog

All notable changes to Tallyward. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow semantic versioning; before 1.0 a minor version may change formats, and each such change is
listed here. KEL format changes are also recorded in [tallyward/kel/SPEC.md](tallyward/kel/SPEC.md) section 7.
Fields and formats are removed only after at least 6 months' notice here; security fixes may be faster.

## [Unreleased]

### Security
- **`tallyward review`: three approval holes closed.** (1) `enroll` refuses a public key already enrolled under
  another hint (as reviewer or machine) and a reviewer id already enrolled with another key, so one person cannot
  count as two signers. (2) A delegation policy now needs two people: the owner signs it and a second enrolled
  reviewer co-signs it (`tallyward review cosign <policy-id>`); an owner-only policy is not in force. **Behavior
  change:** existing policies must be co-signed before `seal` uses them again. (3) A report's `evidence.verified`
  flag is no longer trusted: the KEL bundle is verified again every time against producer keys stored in
  `trust.json` (`tallyward review kel-trust <kel-public-keys.json>`), and must be the bundle the report names.
  **Behavior change:** until `kel-trust` is set, nothing is sealed under a policy.
- **KEL library 0.2.2** (`tallyward/kel/core.py`, format unchanged): `verify_blob` now honors key expiry. A
  detached signature made by a key that is past its published `expires` (or before its `created`) is refused.
  A blob signature has no time of its own, so validity is judged as of the new keyword `at`: the transparency
  log passes the tree head's `timestamp`, the recorder the manifest's `exported_at`, custody each event's `at`;
  the auditor package's `SHA256SUMS` signature is judged as of `--at` when given, otherwise now. **Behavior
  change:** an auditor package whose signing key has since expired verifies only with `--at` set to a time
  inside the key's life; recorder bundles, custody events and tree heads are judged by their own signed time.
  A holder of an expired key can back-date that time, exactly as with a bundle's `issued_at`: revoke a stolen key.
- `verify_blob` returns a problem instead of raising on a `name` or `producer` holding a lone surrogate
  (`UnicodeEncodeError`) and on a `format_version`, `producer` or field name too large to print (`ValueError`).
  `parse_ts` and `parse_ts_ms` raise `KELError`, not a bare `ValueError`, on a well-shaped time that names no real
  day (month 13, 31 February), so a tree head or keys file carrying one is a clean problem. **Behavior change:**
  both now refuse digits that are not ASCII (Arabic-Indic or full-width), which Python's `\d` used to let through;
  a keys file whose `expires` was written with such digits loaded before and is refused now.
- `strict_loads` raises `KELError`, not `RecursionError`, on JSON nested too deeply. `kel-verify` given such a `--trust`
  file prints one clear line and exits with code 2; it used to print a Python traceback.
- `tallyward/openscan/exports.py`: an export whose `platform` is not text, or whose `org_domains` is not a
  list of text, is refused with a clear `ValueError` (it could raise `TypeError` or `AttributeError`).
- The scanner refuses a file nested more than 64 deep with a clear error; it used to raise `RecursionError`, sometimes
  only in a later step. **Behavior change:** a folder scan skips only files that are not exports. A file nested too
  deeply, or an export with an unsupported version, an unknown platform or a number too long to read, now stops the scan
  and is named; it used to be left out without a message. A saved inventory nested too deeply stops a re-scan, so its
  first-seen dates are kept. `--repo-dir` and `--github`
  list an MCP config that is not readable JSON under `mcp_configs_unreadable` and print a warning; a workflow nested too
  deeply counts as unparsed. The live connectors record a response they cannot read as an evidence gap.
  `tests/test_scanner_hardening.py` swaps every field of every example export for thirteen wrong-typed values and holds
  the inventory step to `ValueError`.

### Changed
- Wording: two documents no longer state a coverage percentage without its date (they point at the CI setting
  instead), "guarantees" is gone from the signing notes, and a probe's sample text carries no made-up figure.
- `KEL_LIB_VERSION` changes whenever the bytes of `core.py` change; `tests/test_kel_blob_hardening.py` enforces it. The
  copies of `core.py` in tag v0.3.0 and on main were both labeled 0.2.1 while differing on the copyright line.

### Added
- `tallyward review` ([docs/REVIEW.md](docs/REVIEW.md)): every readiness report carries a person's signed review
  and opinion. One reviewer signature covers the report's Merkle root (every KEL record plus the report body) and
  its conclusion; one signature approves a whole batch (Merkle tree with an inclusion path per report). Review
  queue with risk flags and what changed since the last approved version (text and one HTML page). Delegation
  policy signed once by the owner (clients, routine classes, risk up to medium, expiry) under which the system
  key seals routine reports whose scan evidence verified; revocation is one signed record. Weekly random sample
  of policy-sealed reports seeded by a proof-log head hash, with a signed sample review. Opinions typed or transcribed from a
  voice note (its SHA-256 is signed); the tool suggests an outline but never writes the opinion. Reviewer roles
  (owner, partner) with their own keys and signed conflict-of-interest declarations. Formats follow the AEB
  human sign-off and sample review profiles.
- Readiness reports (HTML and Markdown) gain a "Review and sign-off" section: who signed, the opinion, or
  "awaiting human review".
- Proof deck (`tallyward deck <scan-dir> [--html] [--md] [--audience general|bank|insurer|health] [--claims]
  [--trust] [--at] [--title]`, `tallyward/tenx/deck.py`, [docs/DECK.md](docs/DECK.md)): a slide deck for a
  customer security review from a signed scan. Every figure is sealed to `aibom.json`, `graph.json` or the KEL
  bundle (relative path, SHA-256, bundle SHA-256) and listed in a seal index; `--claims` statements are shown as
  "claim, not proved" and never sealed. The build stops, writing nothing, if the bundle does not verify (signatures,
  expiry, evidence files), if `aibom.json` or `graph.json` no longer hash to what the bundle covers, or if
  `controls.json` disagrees with the signed records. Single-file HTML with inline CSS, no scripts, CSP
  `default-src 'none'`, print CSS with one slide per page, and a Markdown twin. Sample in `examples/proof-deck/`.
  The deck file itself is not signed: each seal also names where in the source file the value is, so a reviewer
  can recount it and run the verifier; it is proof only once they do. Hardening before release:
  - The bundle must be `bundles/kel-<32 hex>.kel.json` inside the scan folder and named after its own bundle id
    (also when `evidence-chain.json` names it); paths in the printed verify command are shell-quoted.
  - The printed command uses `--trust <keys-you-got-from-the-company-separately>`; the last slide lists the producer
    and signer key ids; a deck checked against keys inside the scan folder (including the default) says "checked
    only against keys shipped in the scan folder, not independent proof" on the cover, the last slide and the CLI.
  - "Assets affected" uses the signed `failing_count` (the scan signs at most 50 ids); `controls.json` must agree
    with it. Every signed record must reference both `aibom.json` and `graph.json`.
  - Each source file is read once (hashed bytes are the parsed bytes); missing values show as "absent" with no
    seal; ghost-agent rows are sealed to `graph.json`; severity buckets gain "other or no severity" when needed.
  - `--title` is ringed as "title chosen by the presenter" and may hold no digits and no certification words.
  - Markdown twin escapes inline syntax and fences code longer than any backtick run; control characters are
    refused; malformed input is a clean error (exit 2); both outputs are written via temporary files and replaced
    only once both are written. Bank preset headings: "Control check results", "Statements by management".
- **Answer cards** `tallyward answers <scan-dir>` (`tallyward/tenx/answers.py`, PolyForm; [docs/ANSWERS.md](docs/ANSWERS.md)): answers the AI-governance part of a security questionnaire, one card per question, from a bank of 26 questions (`tallyward/tenx/answer_bank.json`) mapped to Tallyward controls and to requirement ids already in the mapping packs. Statuses: proved (only from a scan file covered by a bundle signed by Tallyward's own producer that verifies against `--trust`, with source and bundle SHA-256, producer, signer key ids, `issued_at` and `expires_at`), declared (`--declared`, who, when and which key, not proved) and unknown (needs an owner). Of the bundles in `bundles/` that verify, the one with the newest signed `issued_at` is used; its file name must be `<bundle_id>.kel.json`. A tampered source file, `controls.json` or bundle, or another producer's bundle, turns proof off and the command exits 1 when `--trust` was given. Answer wording is no broader than each control and says "at the scan date"; process questions never say "no gap found". `--questions` maps a buyer's CSV (comma or semicolon, column names in any case, optional `bank_id` column to confirm a mapping; 5 MB and 2000 rows at most) by whole-word keyword rules with a stop list, keeps its ids, order and columns, and marks keyword-matched proved answers "proved for matched question, confirm mapping" next to the bank question answered; bank-id declarations apply only to exact or confirmed mappings. CSV (formula injection defused, UTF-8), escaped Markdown and script-free single-file HTML; output paths that are symbolic links are refused, and new output files are created readable by their owner only; a `--trust` file inside the scan folder is flagged. Indicative, not an audit opinion.
- `tallyward readiness-check <scan-dir> <report>`: rebuilds a readiness report from its scan folder and fails if any part of the report differs. Reports from another Tallyward version are refused, not judged.
- `tallyward seal-check <scan-dir> <report> <countersignature> --key <office-key.json>`: checks a countersignature from a signing office: that it was signed by the key you hold, for the organisation the inventory names, and for this exact inventory and report. Fetch the office's public key yourself from its published address; the address written inside the countersignature is not used. Exits 0 when every line holds, 1 when any does not (a countersignature from a test payment does not hold unless `--allow-test` is given), 2 for a file it cannot read.
- `tallyward missing <scan-dir>`: names inputs the scan was not given; `--md` writes a per-platform sign-off sheet.

### Changed

- Printed text uses American spelling. The TW-DATA-01 control title changed with it, so the id of the full
  11-control catalogue (`rule_version`) changes from `tallyward-controls@sha256:ea67ce37dfde4c20` to
  `tallyward-controls@sha256:de24092e84b3bef6`. The checks themselves are the same, and scans signed earlier still
  verify. Check a readiness report made by 0.3.0 with 0.3.0: this build words some of its text differently.
- The flight recorder time-stamps checkpoints with a public RFC 3161 authority by default (DigiCert, then
  Sectigo): at most once a minute, at the seal and on close, in the background. `--no-anchor` (Python:
  `timestamper=None`) records offline; `--tsa-url` picks other authorities. `serve --tsa-url` now takes the
  option more than once.
- `verify` checks each time-stamp token fully (imprint, CMS signature, a time-stamping certificate whose critical EKU
  names timeStamping only, a chain of CA certificates to `tallyward/recorder/tsa-roots.pem` or `--tsa-ca`) and reports `anchored at <time> by <TSA>` or `not anchored:
  history could have been rewritten by the key holder`. Reports gain `anchor` and `anchor_status`.
- On a phone, the tables of the proof deck and the readiness report scroll in their own box, and long names wrap; the page
  itself no longer scrolls sideways.
- The README covers the recorder only; the AI governance features and the Governance Index moved to
  [docs/GOVERNANCE.md](docs/GOVERNANCE.md).
- The shell checkpoint reads a command's delete rules without its quotes, escapes and line continuations, so `r"m" -r -f /`
  is denied. It also catches `find` with `-delete`, `-exec rm` and its variants, the long `rm --recursive --force` form, and
  recursive deletes written in Python, Node and Ruby. Other rules still treat a quoted word as text.

## [0.3.0] - 2026-12-13

Flight recorder, browser gateway, live read-only connectors, KEL ISO/IEC 24970 profile, ML-DSA-65 mode, shell checkpoint.

### Shell checkpoint

- `shell-check`, `shell-trust` and `claude-hook --shell-checkpoint`: allow, ask or deny each agent shell command (bash, zsh, PowerShell); destructive, download-and-run, secret-shipping and history-rewriting commands; hidden Unicode tags, zero-width, bidi and look-alike letters; owner rules and exact-command trust.

### Flight recorder, connectors and KEL profile

### Added
- Browser gateway (`tallyward-recorder browser-gateway`): a local proxy that signs a receipt for every request from any browser or agent and enforces host and path policy; HTTPS tunnelled, private addresses refused, fails closed.

### Added (KEL standards work)
- **KEL profile for ISO/IEC 24970 (AI system logging), for every actor** (`tallyward/kel/PROFILE-ISO24970.md`,
  `profiles/iso-iec-24970.profile.json`, checker `python -m tallyward.kel.profile`): 18 rules on top of KEL 0.2,
  an actor-class vocabulary for AI agents, bots, scripts, CI jobs, workloads, service accounts, API keys and
  people, and logging triggers. Maps the ISO/IEC 24970 draft table of contents (clause text not read: every ISO
  row is marked not verified), EU AI Act Art. 12/19/26(6), AIUC-1 E015 and the seven IETF AIMS section 11 audit
  items. Conformance vectors `vectors/profile-iso24970/` (4 valid, 19 invalid, one rule each). KEL format
  unchanged.
- **ML-DSA-65 parameters stated** (SPEC.md section 4.1): pure ML-DSA per FIPS 204 (not HashML-DSA), empty
  context string, over the exact signing-message bytes; Ed25519 is pure RFC 8032. The reference code already did
  this (no context argument to `cryptography`). New vectors `vectors/mldsa-mode/` (`mldsa-01`..`mldsa-04`) fail a
  verifier that uses a non-empty context or signs a digest of the message. Format unchanged.

### Security
- **KEL library 0.2.1** (`tallyward/kel/core.py`): `verify_blob` checks the detached signature's shape and
  `format_version` before any cryptography and refuses unknown major versions, missing or unknown fields,
  non-list `signatures`, malformed entries, non-canonical base64url, wrong-length signatures and a missing
  Ed25519 or ML-DSA-65 half with a clear problem (0.2.0 could raise `TypeError` on some malformed input).
  New conformance vectors `blob-01`..`blob-12`. KEL format unchanged (still 0.2).

### Added
- **Live read-only connectors v0.1** (`tallyward/connectors/`, `tallyward connect`, PolyForm Small Business):
  connector framework (discover, collect, normalise to `tallyward-export` 0.1; retry, backoff, rate-limit
  respect, dry run), a signed access manifest and per-call log (`TW-CONN-ACCESS` KEL record), a pre-flight
  check (`TW-CONN-PREFLIGHT`), and connectors for AWS, Microsoft, GitHub, Okta and Google, plus a generated
  read-only CloudFormation role and Entra setup scripts. Tested only on synthetic fixtures; not yet tested
  against a live tenant. See [docs/CONNECTORS.md](docs/CONNECTORS.md).
- **AI Agent Governance Index, first edition** (`index/`): 200 popular public AI-agent, MCP and LLM-app
  repositories (selection criteria in `index/repos.txt` and `docs/INDEX_METHOD.md`), 197 scanned 2026-12-10 (3 skipped as archives over 300 MiB):
  `INDEX.md`, `index.json`, per-repository details and local shields.io endpoint badges. Automated heuristic
  checks, not an audit; owners can request a correction via an issue.
- **EU AI Act pack**: Art. 14(1)-(5) human-oversight entries (evidence-only or not-covered); amendment record
  for Regulation (EU) 2026/1744 (Art. 12, 14, 19, 26 unchanged; high-risk obligations apply from 2 December
  2027 for Annex III and 2 August 2028 for Annex I). `docs/MAPPING_PACKS.md` lists the regulatory dates
  referenced, each checked at the primary source (EU Digital Omnibus, Colorado SB 26-189, Federal Reserve
  SR 26-2, OCC Bulletin 2026-13).
- **Flight recorder v0.1** (`tallyward/recorder/`, Apache-2.0; [docs/FLIGHT_RECORDER.md](docs/FLIGHT_RECORDER.md)):
  signed, tamper-evident KEL 0.2 `action_receipt` records for any non-human actor (AI agents, bots, service
  accounts, API keys, scripts, CI jobs) with the seven WIMSE AIMS section 11 audit items, salted digests
  instead of raw content, per-entry Ed25519 signatures, hybrid-signed (Ed25519 + ML-DSA-65) RFC 6962
  checkpoints, a crash-safe append-only store, a separate signer process, an optional RFC 3161 hook and an
  offline bundle that `tallyward kel verify` checks (checkpoints, tail truncation, sealed runs). Front-ends:
  MCP stdio proxy with allow/deny policy, Claude Code and Agent SDK hooks, LangChain callback, OpenTelemetry
  span processor, decorator, `tallyward-record -- <command>` and JSON event ingest. Commands
  `tallyward-recorder`, `tallyward-record`, `tallyward recorder`.
- **Incident replay and chain-of-custody package** (`tallyward/flightops/`, PolyForm Small Business):
  `tallyward replay` (verified timeline per actor, Markdown and single-file HTML) and
  `tallyward custody-export` / `custody-verify` (selected receipts with Merkle inclusion and consistency
  proofs, checkpoints, time-stamps and a signed custody log).
- **Repository scan and AI Agent Governance Index** (`tallyward/openscan/repo.py`, Apache-2.0):
  `tallyward-scan --github owner/repo` downloads a public repository's tarball without credentials and reads
  matching files from the archive without extracting it (symlinks, large and secret-looking files skipped);
  `--repo-dir` scans a local checkout offline; `--github-list` builds `index.json`, `INDEX.md` and per-repo
  shields.io endpoint badges, waiting between repositories and stopping on HTTP 403/429. Counts agent config
  files, MCP servers (and unpinned ones), workflows without top-level `permissions:` or with write-all, AI agent
  workflows with write permissions and agent/MCP configs no CODEOWNERS rule covers. Heuristics, not an audit.
  Demo over five public agent-framework repositories in `examples/index-demo/` (nothing published).
- **Readiness report** `tallyward readiness-report <scan-dir>` (`tallyward/tenx/readiness.py`, PolyForm): one
  self-contained HTML file (inline CSS, no scripts, no network, strict CSP) plus Markdown and JSON: executive
  summary, agent/model inventory with ghost-agent candidates, gap table against the mapping packs (indicative,
  not a conformity assessment; unverified ids marked), risk register, ranked fix plan and the embedded KEL
  bundle with its SHA-256 and offline verify command. `--trust` verifies the bundle while generating. Sample
  in `examples/readiness-report/` from the synthetic fake-org fixtures.
- **GitHub Action** (`action.yml`, Apache-2.0): composite action that runs `tallyward-scan` with `fail-on`,
  writes SARIF 2.1.0 (new `tallyward-scan --sarif`, `tallyward/openscan/sarif.py`) and can upload it to code
  scanning. Third-party actions pinned by SHA; inputs reach scripts through environment variables only.
  Self-test workflow and example workflow. Docs: `docs/ACTION.md`.
- **Local MCP server** `tallyward-mcp` / `tallyward mcp` (`tallyward/openmcp/`, Apache-2.0): stdio, read-only
  tools `scan_exports`, `kel_verify`, `tlog_verify_inclusion`, `explain_control`, confined to `--root`
  folders. `server.json` metadata for the MCP Registry (not published). Docs: `docs/MCP.md`.
- **KEL transparency log v0** (`tallyward/kel/tlog.py`, spec `TLOG.md`): RFC 6962 Merkle log of statement
  digests, hybrid-signed tree heads, inclusion and consistency proofs, offline verification, CLI.
- **Decision-log importer** (`tallyward/kel/receipts.py`, spec `RECEIPTS.md`): OPA decision logs, Cedar
  request/response pairs, Amazon Verified Permissions `IsAuthorized` pairs and a provisional agent-gateway
  shape become KEL 0.2 `action_receipt` records. Fixtures are synthetic.
- **Findings lifecycle** (`tallyward/tenx/findings.py`): stable ids, statuses, owners, hash-chained history,
  suppressions (reason, expiry, second-person approver) signed into KEL, per-rule thresholds, CI gate.
- **Mapping packs** for AIUC-1, EU AI Act logging articles and AICPA TQA 9561 topics (`tallyward/mappings/pack-*.yaml`,
  `tallyward/tenx/packs.py`), with coverage levels and unverified ids marked.
- **Vanta integration library** (`tallyward/tenx/vanta.py`): OAuth 2.0 (client credentials, authorization code
  with state check, refresh, suspend) and an hourly sync of findings as vulnerability resources; network behind
  a transport interface; tested on fixtures only.
- Structural validation of OSCAL, SARIF, CycloneDX and OCSF outputs (`tests/test_output_schemas.py`) and
  randomized parser tests with fixed seeds (`tests/test_fuzz_kel.py`).
- Listing assets: draft A2A Agent Card (`docs/agent-card.json`), `docs/SSDF.md`, `docs/AI_DEVELOPMENT.md`.

### Changed
- **Repository scan** (analysis version 3): workflows read with PyYAML `safe_load` when installed, else a
  built-in line reader, and each result records the parser; top-level and job-level `permissions:` counted
  separately; a workflow is a finding only when a job runs on the repository's default token (workflows
  scoped per job and reusable `workflow_call` workflows are not); the AI agent write check looks at the agent's
  own job; CODEOWNERS matching is gitignore-style with the last matching rule winning and ownerless rules
  removing ownership; agent instruction files are matched case-sensitively and copies in example/template
  folders are counted apart; a skill counts once (its `SKILL.md`); MCP launcher options are skipped, local
  launch targets have no version to pin, and unpinned servers that launch the repository's own package are
  counted apart; `id-token: write` alone is not a repository write; batch runs are resumable.
- Keydue, agent-ledger and ai-vendor-kit now vendor KEL library 0.2.0 and export KEL 0.2 bundles.

## [0.2.0] - 2026-12-11

### Added
- **KEL 0.2** (`tallyward/kel/`): `action_receipt` record kind with the audit fields listed in the IETF WIMSE
  AI-agent draft's section 11. The fields are actor/agent, `on_behalf_of`, resource or tool, action, decision,
  outcome, `correlation_id`, `parent_id`, `policy_ref`, `enforcement_point` and `args_sha256`; raw arguments
  are never stored. Every record now has `rule_version` and may have `correlation_id`. Record times may carry
  milliseconds. Framework mappings are an open map of namespaces (`aiuc-1`, `soc2-tsc`, `iso-27001`, ...).
  0.2 bundles sign under the new domain string `keelhold-evidence-link/v0.2`. New schema `kel-0.2.schema.json`.
- Version negotiation. 0.1 bundles still verify. `accept_versions` and `min_version` options. The replay
  guard refuses a lower KEL version on a stream that already sent a higher one.
- Chain verification: `verify_chain` and `kel verify --chain` detect deleted, forked, restarted, back-dated
  and reordered bundles. The hub view, auditor package (`INDEX.md`) and `package-verify` report chain status.
  `tallyward-scan` refuses to start a new chain silently when `evidence-chain.json` is missing
  (`--restart-chain` to do it on purpose).
- Key handling: passphrase-encrypted private keys (`kel keygen --passphrase-env`, `KEL_KEY_PASSPHRASE`). Key
  metadata `created`/`expires` (`--valid-days`). A `revoked` list in key and trust files; revoked keys are
  refused for every bundle. Storage warnings for unencrypted keys and on Windows. A documented signer protocol
  for KMS/HSM signers.
- KEL conformance vectors (`tallyward/kel/vectors/`): 25 single-bundle vectors, 4 replay sequences and 5 chain
  cases with expected verdicts, plus their generator and runner (`tests/test_kel_vectors.py`).
- `tallyward-scan --fail-on <none|low|medium|high|critical>` and `tallyward scan --fail-on`: exit 1 when a
  control fails at or above that severity. Each control now has a severity.
- `tallyward-export` JSON Schema (`tallyward/openscan/export-0.1.schema.json`). Read-only export recipes for
  GitHub (`gh`), Entra (`az rest`) and Bedrock (`aws`) that turn your own CLI output into export files
  (`tallyward/openscan/RECIPES.md`). Field names are unverified until tested on a real tenant.
- Controls `TW-CRED-01` (no credential shared between agents) and `TW-DATA-01` (agents with sensitive data
  cannot call external tools).
- `docs/THREAT_MODEL.md`, a vulnerability disclosure policy in `SECURITY.md`, `.well-known/security.txt`.
- Release workflow: sdist and wheel, tests, CycloneDX SBOM of Tallyward itself, GitHub build-provenance
  attestation and a GitHub release on version tags. PyPI publishing is present but switched off until trusted
  publishing is set up. CodeQL workflow and Dependabot version updates.
- `tests/test_docs_claims.py` keeps README and docs consistent with the code: no hard-coded test counts,
  matching versions, and links that resolve.

### Changed
- KEL library 0.2.0; new bundles are KEL 0.2. Copies of `core.py` vendored in other products are still 0.1.1
  and need to be re-copied (see `tallyward/kel/VENDORING.md`).
- Signed records now carry the control's own severity instead of `high` for every failure.
- `kel-public-keys` and `kel-trust` documents are written as format version 2. Version 1 is still read.
- Package metadata uses an SPDX licence expression (`PolyForm-Small-Business-1.0.0 AND Apache-2.0 AND
  CC-BY-4.0`) instead of the deprecated licence table and classifier; the build needs setuptools 77 or newer.

### Fixed
- Outputs (Jira, Slack, Teams, Sentinel, OCSF) cited the wrong signed record for two findings.
  `SHARED_AGENT_CREDENTIAL` pointed at the owner control and `SENSITIVE_DATA_TO_EXTERNAL_TOOL` at the
  ghost-agent control. Each rule now cites a control whose record lists that agent.
- `TW-LOG-01` claimed EU AI Act Art. 12 and ISO/IEC 42001 A.6.2.8 although it only checks that activity was
  seen. It is now titled "Agent activity is recorded in the export (not a logging-capability check)" and is
  not mapped to Art. 12.
- Docs said the 10x prototype was on an unmerged branch, gave a stale test count and said Tallyward signs
  nothing. They now describe what is on `main`.
- The KEL verifier no longer raises on a record whose `record_id` is not a string.

## [0.1.0] - 2026-12-09

### Added
- First working slice: evidence-based discovery, `diff`, consented `prove` probes, `pin` and hidden-instruction
  scan, MCP `authcheck`, reports (Markdown, OSCAL, SARIF, CycloneDX, SHA-256 manifest). Offline 10x
  prototype: KEL 0.1, `scan`, hub, auditor package, trust page, output payloads, usage meter.
