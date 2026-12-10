# Design

## Architecture

```text
 files, configs, exported logs                 engagement.yaml (signed off)
            |                                            |
   collectors/ (read-only)                     engagement.py gate
   code.py  mcp.py  cloudtrail.py                        |
            |                                   probes/runner.py ---> HTTP chat target
            v                                    builtin.py canaries    (mock_target.py in tests)
     model.Inventory  ----> diff.py <---- declared inventory    adapters: garak, promptfoo
   (assets + findings)        |                          |
            \                 |                          /
             +---------> report.py <--------------------+
                           |   mappings/controls.yaml
                           v
     report.md  oscal-assessment-results.json  cyclonedx-mlbom.json  SHA256SUMS  manifest.json

 skill/rules files, tool JSON, MCP configs          engagement.yaml (mcp-authcheck, type: mcp targets)
            |                                            |
   pin.py (parse-only) --> tallyward.lock.json   authcheck.py ---> MCP HTTP endpoint (MockMCPServer in tests)
   hash + hidden-instruction scan, --check diff        |      \--> loopback capture upstream (passthrough)
            v                                            v
        pin.json, pin.sarif                     authcheck.json, evidence/authcheck/*.json
            \________________ report.py reads both; sarif.py writes tallyward.sarif ________________/
```

- **Asset**: `kind:name` key, provider, version, owner, first seen, details, and a list of `Evidence` (collector, path relative to the scan root, line or log record, short redacted excerpt). Repeat sightings merge evidence onto one asset.
- **Finding**: type (the key into the mappings file), severity, status (`fail`, or `pass` for probes that held), phase (`discover`, `diff`, `prove`), evidence. IDs are a hash of type, asset and detail, so they are stable across runs.
- Each phase writes JSON into the output directory; `report` reads them back. Phases can run on different machines as long as the directory moves with them.

## Decision log

| # | Decision | Why | Revisit when |
|---|---|---|---|
| 1 | Standard library only; small YAML subset parser, PyYAML used if present | Easy to audit and to run on locked-down hosts; one fewer supply chain | The YAML subset becomes a support burden |
| 2 | Engagement files always parse with the built-in parser | PyYAML turns timestamps into datetimes, which would change the approval digest between environments | Never, unless the digest moves to raw bytes |
| 3 | Approval is a SHA-256 digest of the canonical engagement block, not a signature | Gives tamper-evidence with zero setup; identity signing is left to cosign or PKI the user already trusts | In-tool signing lands |
| 4 | Collectors parse and never execute; MCP servers are never started | The tool runs against developer machines and repos; executing found configs would turn the scanner into an attack path | Never |
| 5 | Only env var names are stored; flagged args redacted | The output is shared with auditors; it must not become a secret store | Never |
| 6 | Cloud evidence from exported files, not live APIs | No credentials in the first slice; works offline and in air-gapped reviews | Live AWS collector (roadmap 1) |
| 7 | OSCAL built by hand; compliance-trestle not required | Keeps zero dependencies. Structure is tested; full schema validation is a CI follow-up | Schema validation added, or trestle becomes an optional extra |
| 8 | All mappings `basis: judgment` with source URL and version per framework | No official crosswalk exists for these finding types; saying so is better than implying authority | An official crosswalk or community review exists |
| 9 | Probes plant a random canary and look for it in the reply | Gives a binary, reproducible verdict without an LLM judge, and the canary carries no real data | Probes need graded verdicts |
| 10 | Dry run by default; budget checked before and during a run | An accidental `prove` should do nothing; a buggy probe pack should not exceed what was approved | Never |
| 11 | A probe that cannot reach its target records `error`, not `pass` | An outage must never look like a guardrail holding | Never |
| 12 | Mock target is string rules, not a model | Deterministic, offline tests and demo | Never; real targets come through the engagement |
| 13 | Every catalog ID carries `verified`; ATLAS IDs tested against a vendored extract of atlas-data v2026.11 | IDs drift between releases (AML.T0057 moved to AML.T0085.002 in v2026.10); a test catches the next drift when the extract is refreshed | Each ATLAS release; refresh the extract and rerun tests |
| 14 | ISO/IEC 42001 Annex A IDs kept but marked `verified: false` | The only public source (NIST crosswalk) cites FDIS Annex B numbers; guessing the A.x table would overstate certainty | A licensed copy of the published standard is checked |
| 15 | NIST AI 600-1 added as its own framework key with suggested-action IDs | 600-1 action IDs (for example GV-1.6-001) are more specific than AI RMF subcategories and are public | Never |
| 16 | `pin` hashes declared identity, not resolved code; values of secret-like env and header names excluded, other values and `cwd`/`envFile` included | Hashing secret values would break the lock on every rotation and put secret-derived data in a committed file; values such as `NODE_OPTIONS` or `PYTHONPATH` change what runs and must be drift; resolving packages would mean fetching or running them | A registry-metadata resolver that never executes code |
| 17 | Skill and tool files hashed after CRLF to LF normalization | git autocrlf would otherwise report drift on Windows checkouts with no real change | Never |
| 18 | Tool descriptions read only from JSON files on disk | Fetching `tools/list` means starting or calling servers, which the parse-only rule forbids; a separate, engagement-gated fetcher can come later | A gated `tools/list` collector |
| 19 | `pin --check` fails on drift and on findings at or above `--fail-on` (default high) | A CI gate should stop both a rug-pull and a newly poisoned file that was pinned by mistake; `--fail-on none` restores drift-only behavior | User feedback |
| 20 | Hidden-instruction detection is line-level regex, findings are review prompts | Deterministic, offline and explainable with a file and line; no model judge | False-positive rates from real repos justify a tuned rule set |
| 21 | `authcheck` targets the MCP spec revision 2026-07-28 and records it in every result | The authorization rules changed between revisions; results must say which text they were checked against | Each new spec revision |
| 22 | `authcheck` never mints tokens; tokens come from env vars named in the engagement | Minting would need the authorization server's keys; storing tokens in the signed file would leak them to everyone who sees the bundle | Never |
| 23 | Audience and issuer checks need a valid-token control to pass | A server that rejects every token would otherwise look conformant | Never |
| 24 | Passthrough detected with a loopback capture endpoint and a tool argument | It shows directly whether the client's token reaches upstream, without touching any real upstream API | A lab harness that can point a server's upstream at the capture by config |
| 25 | Missing or malformed token answered with 2xx is a separate critical finding (`MCPAUTH_UNAUTHENTICATED_ACCESS`) | Open access is worse than a malformed challenge and should not share a severity | Never |
| 26 | Probe and authcheck HTTP clients never follow redirects; a 3xx is recorded as the response | The engagement names the only URLs that may be contacted, and a followed redirect would carry the request (and its Authorization header) somewhere else | Never |
| 27 | Runners re-check the engagement window before every request | A long run must stop at the approved end time, not only check it at the start | Never |

## Known limits

- Regex-based import detection misses dynamic imports and aliased re-exports.
- pyproject parsing is line-based and does not cover every TOML layout.
- MCP line numbers point at the first line that contains the server name.
- The CloudTrail collector loads each file into memory (files over 200 MB on disk or after decompression are skipped).
- `pin` hashes files of any size but scans only files up to 2 MB; larger files, unparseable MCP configs and symlinks out of the root are reported as `PIN_UNSCANNED_FILE`. MCP entries are keyed by config path and server name, so renaming a server shows as one removed and one added entry.
- `authcheck` speaks plain JSON-RPC over HTTP POST and does not parse SSE streams; status codes and headers are what the checks use.
- The engagement budget is checked per run, not across runs.
