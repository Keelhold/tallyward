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

## Known limits

- Regex-based import detection misses dynamic imports and aliased re-exports.
- pyproject parsing is line-based and does not cover every TOML layout.
- MCP line numbers point at the first line that contains the server name.
- The CloudTrail collector loads each file into memory (files over 200 MB are skipped).
