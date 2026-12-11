<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 Keelhold -->

# KEL profile for ISO/IEC 24970 (AI system logging), for every actor

Status: **draft profile 0.1**, 2026-12-10. Profile id `iso-iec-24970/0.1`. Base format: KEL 0.2 ([SPEC.md](SPEC.md)).
Machine-readable profile: [`profiles/iso-iec-24970.profile.json`](profiles/iso-iec-24970.profile.json).
Checker: `python -m tallyward.kel.profile --trust T bundle.kel.json`. Conformance vectors:
[`vectors/profile-iso24970/`](vectors/profile-iso24970/) (run by `tests/test_kel_profile.py`).

A profile adds rules; it does not change the format. Every profile-conformant bundle is a valid KEL 0.2
bundle, signed with Ed25519 and ML-DSA-65 and chained with `previous`, so a log entry can be checked offline by
a third party years later.

## Read this first: what was and was not verified

- **ISO/IEC 24970 is paywalled. Its clause text was not read.** The clause numbers and titles below come from the
  public table of contents of the draft, ISO/IEC DIS 24970:2025 as published by DIN for comment
  (E DIN EN ISO/IEC 24970:2025-12, German and English version prEN ISO/IEC 24970:2025). The titles here are
  English translations of the German table of contents. The final standard may renumber or retitle clauses
  (ISO lists it as "under publication"; BSI lists BS EN ISO/IEC 24970 as current from 18 Nov 2025, identical
  to the DIS). Every ISO/IEC 24970 row is therefore marked **verified against published text: no**.
- What is known from the public abstract: the standard "describes common capabilities, requirements and a
  supporting information model for logging of events in AI systems" and "is designed to be used with a risk
  management system" (ISO catalogue page). Its table of contents shows required (8.1) and recommended (8.2)
  information, logging triggers (clause 7), traceability (6.2), access by third parties, AI users and AI
  providers (clause 9) and an informative information model (Annex A, Table A.1 "event models").
- EU AI Act Art. 12, 19 and 26(6) and the IETF AIMS draft section 11 list were read in published text on
  2026-12-10 (sources below); those rows say **yes**. The AIUC-1 E015 id and title come from the AIUC-1 site
  as recorded in `tallyward/mappings/pack-aiuc-1.yaml`; its requirement text was not re-read for this profile,
  so that row says **no**.
- All mappings are the profile authors' judgment. Conforming to this profile is **not** conformity to
  ISO/IEC 24970, the EU AI Act or AIUC-1; it shows that the log records carry the fields those documents ask
  about, in a tamper-evident form.

## 1. Profile rules

A bundle conforms when it verifies as KEL 0.2 and every **required** rule holds. Recommended rules give
warnings. Problems start with the rule id.

| Rule | Level | Rule |
|---|---|---|
| P01 | required | `kel_version` is `0.2` |
| P02 | required | every record's `frameworks` has the marker `"kel-profile": ["iso-iec-24970/0.1"]` |
| P03 | required | `producer.instance` names the logging component instance |
| P04 | required | `expires_at` is at least 183 days after `issued_at` (the bundle stays verifiable for the six-month minimum retention) |
| P05 | required | every record has `correlation_id` (also `control_check`, where KEL makes it optional) |
| P06 | required | `rule_version` is not `unversioned` |
| P07 | required | `actor`, `on_behalf_of` and `enforcement_point` ids are `<class>:<id>` with a known actor class allowed for the KEL `type` (section 2) |
| P08 | required | `api-key:` ids name a fingerprint or key id: `api-key:sha256:<16-64 hex>` or `api-key:kid:<id>` |
| P09 | required | no id, title, summary or data string looks like a secret (API key, cloud access key, token, PEM block) |
| P10 | required | actors of type `agent` or class `ai-agent` / `ai-system` name their `platform` |
| P11 | required | `data.log_event.trigger` is present and is a known trigger (section 3) |
| P12 | required | an `action_receipt` with decision `deny`, `escalate` or `error` names `policy_ref` |
| P13 | required | trigger `remediation` or `revocation` gives `data.log_event.cause` |
| P14 | required | `data` stores no raw content: no key `prompt`, `prompts`, `completion(s)`, `messages`, `raw_input`, `raw_output`, `arguments`, `password`, `secret`, `api_key`, `private_key` at any depth (store `input_sha256` / `output_sha256`) |
| P15 | required | trigger `human_oversight` gives `data.log_event.human` as a `person:` id |
| P16 | required | trigger `session_end` gives `data.log_event.period` `{start, end}` with start <= end |
| P17 | recommended | an `action_receipt` gives `data.log_event.risk_state` |
| P18 | required | `data.log_event.risk_state`, when present, is `low`, `medium`, `high`, `critical` or `unknown` |

`data.log_event` is an object inside the record's existing `data` field: `trigger` (required), `risk_state`,
`cause`, `human`, `period`, `input_sha256`, `output_sha256`, `model` (the model or AI system version).

## 2. Every actor: actor classes

ISO/IEC 24970 is about AI systems. The same log record is needed for every actor that can act on a system, so
the profile names the kind of actor in the id prefix. KEL 0.2 types (`agent`, `tool`, `service`, `human`, and
`organization` for principals) do not change.

| Class | KEL types allowed | Meaning |
|---|---|---|
| `ai-agent:` | agent | AI agent acting with tools |
| `ai-system:` | agent, service, tool | AI model or AI system that produced an output |
| `bot:` | agent, service, tool | non-AI automation: RPA, chat or workflow bots |
| `script:` | tool | script or scheduled job |
| `ci-job:` | tool, service | CI/CD pipeline job |
| `workload:` | service | workload identity (SPIFFE id, pod, function) |
| `service-account:` | service | cloud or directory service account |
| `api-key:` | service | API key or token, by fingerprint or key id, never the secret (P08, P09) |
| `person:` | human | natural person (a pseudonymous id is recommended) |
| `org:` | organization | organisation (`on_behalf_of` only) |
| `tool:` | tool | scanner, checker or other tool |

## 3. Logging triggers (`data.log_event.trigger`)

Names follow clause 7 of the draft table of contents, plus KEL extensions.

| Trigger | Group | Source |
|---|---|---|
| `software_error`, `outlier_input`, `potential_attack`, `user_request`, `user_request_result`, `user_information_transmission` | operation | ISO/IEC 24970 7.2.1-7.2.6 (titles only) |
| `adversarial_attack`, `unwanted_bias`, `out_of_domain_input`, `model_drift`, `ml_development` | automated monitoring | ISO/IEC 24970 7.3.1-7.3.5 (titles only) |
| `human_oversight` | human oversight | ISO/IEC 24970 7.4 (title only); EU AI Act Art. 12(3)(d) |
| `logging_anomaly` | KEL extension | ISO/IEC 24970 6.4 (title only) |
| `authorization_decision`, `remediation`, `revocation` | KEL extension | IETF AIMS section 11 items 4 and 7 |
| `control_check` | KEL extension | KEL `control_check` records |
| `session_start`, `session_end` | KEL extension | EU AI Act Art. 12(3)(a) |

## 4. Mapping

### 4.1 ISO/IEC 24970 (draft table of contents)

| Clause | Title (translated) | KEL fields | Rules | Verified against published text |
|---|---|---|---|---|
| 5.1 | AI system logs | bundle, `records` | P01, P02 | verified against published text: no |
| 5.2 | Logging components | `producer.product`, `.version`, `.instance` | P03 | verified against published text: no |
| 5.3 | Logging in context | `subject.org`, `subject.scope`, `target`, `resource` | | verified against published text: no |
| 5.4 | Log entries | `record_id`, `kind`, `ran_at`, `actor`, `data.log_event` | P11 | verified against published text: no |
| 5.5 | AI system logging | actor class `ai-system` / `ai-agent`, `actor.platform`, `data.log_event.model` | P07, P10 | verified against published text: no |
| 5.6 | General requirements | whole profile | | verified against published text: no |
| 5.7.1 | Security and privacy | hybrid signatures, `previous`, `args_sha256`, `input_sha256` | P08, P09, P14 | verified against published text: no |
| 5.7.2 | Recording of events | `records`, `ran_at`, trigger | P11 | verified against published text: no |
| 5.8 | Technical documentation | `rule_version`, `evidence` | P06 | verified against published text: no |
| 6.1 | Logging system design: general | `producer`, `kel-public-keys.json`, [TLOG.md](TLOG.md) | | verified against published text: no |
| 6.2 | Traceability | `correlation_id`, `parent_id`, `previous`, `bundle_id` | P05 | verified against published text: no |
| 6.3 | Additional functions | transparency log inclusion and consistency proofs | | verified against published text: no |
| 6.4 | Monitoring of logging component anomalies | trigger `logging_anomaly`; `verify_chain` (missing link, fork, restart) | P11 | verified against published text: no |
| 7.1 | Logging triggers: general | `data.log_event.trigger` | P11 | verified against published text: no |
| 7.2.1-7.2.6 | Triggers from operation (software error, outlier input, potential attack, user request, result of a user request, transmission of user information) | triggers in section 3; `on_behalf_of`, `action`, `outcome`, `args_sha256`, `input_sha256`, `output_sha256` | P07, P11, P14 | verified against published text: no |
| 7.3.1-7.3.5 | Triggers from automated monitoring (adversarial attack, unwanted bias, out-of-domain input, model drift, ML development for auditability) | triggers in section 3; `data.log_event.model`; `evidence` (dataset and model hashes) | P11 | verified against published text: no |
| 7.4 | Triggers from human oversight | trigger `human_oversight`, `data.log_event.human`, decision `escalate` | P11, P15 | verified against published text: no |
| 8.1 | Required information | `ran_at`, `actor`, `producer`, `rule_version`, `correlation_id`, trigger | P03, P05, P06, P07, P11 | verified against published text: no |
| 8.2 | Recommended information | `parent_id`, `policy_ref`, `risk_state`, `model` | P12, P17 | verified against published text: no |
| 9.1 | Storage of and access to logs: general | `expires_at`, transparency log, evidence files named by SHA-256 | P04 | verified against published text: no |
| 9.2 | Requirements for third-party access | offline verification with public keys, `kel-trust` | | verified against published text: no |
| 9.3 | Access for AI users | `subject.org`, `subject.scope` | | verified against published text: no |
| 9.4 | Access for AI providers | `producer`, `subject` | | verified against published text: no |
| Annex A, Table A.1 | Information model: event models | `action_receipt`, `control_check`, `data.log_event` | P11 | verified against published text: no |

The JSON profile lists 7.2.x and 7.3.x one row each (33 ISO rows in total).

### 4.2 EU AI Act, Regulation (EU) 2024/1689

Read 2026-12-10 via artificialintelligenceact.eu, which reproduces the Official Journal text. Applies only to
high-risk AI systems; this profile does not decide scope.

| Article | Content (paraphrase) | KEL fields | Rules | Verified against published text |
|---|---|---|---|---|
| Art. 12(1) | high-risk AI systems technically allow automatic recording of events over their lifetime | `records`, `previous`, `verify_chain` | P11 | verified against published text: yes |
| Art. 12(2)(a)-(c) | events relevant to risk situations, post-market monitoring, operation monitoring | trigger, `severity`, `risk_state` | P11, P17 | verified against published text: yes |
| Art. 12(3)(a) | period of each use (start and end) for Annex III 1(a) systems | `session_start` / `session_end`, `period` | P16 | verified against published text: yes |
| Art. 12(3)(b)-(c) | reference database checked; input data that led to a match | `resource` (kind `dataset`), `input_sha256` | P14 | verified against published text: yes |
| Art. 12(3)(d) | natural persons involved in verifying results | trigger `human_oversight`, `human` | P15 | verified against published text: yes |
| Art. 19(1) | providers keep logs under their control at least six months | `expires_at`; evidence retention outside the bundle | P04 | verified against published text: yes |
| Art. 26(6) | deployers keep logs under their control at least six months | `expires_at`, `subject` | P04 | verified against published text: yes |

P04 only keeps the *signature* verifiable for 183 days. Keeping the logs is the operator's job; KEL makes a
kept log checkable.

### 4.3 AIUC-1

| Id | Title | KEL fields | Rules | Verified against published text |
|---|---|---|---|---|
| E015 | Log AI system activity | `action_receipt`, `control_check`, `data.log_event` | P02, P05, P11 | verified against published text: no |

### 4.4 IETF draft-ietf-wimse-aims-01, section 11 (minimum audit event content)

The draft says audit events "MUST record" at least these seven items and that audit records "MUST be
tamper-evident" (KEL signatures and chain). It is an Internet-Draft and may change.

| # | AIMS item | KEL fields | Rules | Verified against published text |
|---|---|---|---|---|
| 1 | authenticated agent identifier | `actor.id`, `actor.type`, `actor.platform` | P07, P10 | verified against published text: yes |
| 2 | delegated subject (user or system), when present | `on_behalf_of` | P07 | verified against published text: yes |
| 3 | resource or tool being accessed | `resource` | | verified against published text: yes |
| 4 | action requested and authorization decision | `action`, `decision`, `policy_ref`, `enforcement_point` | P12 | verified against published text: yes |
| 5 | timestamp and transaction or request correlation identifier | `ran_at`, `correlation_id`, `parent_id` | P05 | verified against published text: yes |
| 6 | posture assessment or risk state influencing the decision | `data.log_event.risk_state` | P17, P18 | verified against published text: yes |
| 7 | remediation or revocation events and their cause | trigger `remediation` / `revocation`, `cause` | P13 | verified against published text: yes |

**Count:** 33 ISO/IEC 24970 rows and 1 AIUC-1 row not verified; 7 EU AI Act rows and 7 AIMS rows verified.

## 5. Conformance vectors

`vectors/profile-iso24970/manifest.json` lists 4 valid bundles (an AI agent receipt; every actor class in one
bundle; a non-AI script's failure as a `control_check`; a receipt without `risk_state` that conforms with a
P17 warning) and 19 invalid bundles, at least one per required rule. Each invalid bundle is a valid KEL 0.2
bundle that breaks exactly one profile rule. Verify as of `verify_at` with `trust.json` from that folder; an
implementation conforms when it reaches the same `ok` verdict and reports the same rule id.
`python -m tallyward.kel.vectors.generate_profile` regenerates them.

## Sources

- ISO catalogue, ISO/IEC 24970: https://www.iso.org/standard/88723.html
- DIN draft table of contents, E DIN EN ISO/IEC 24970:2025-12: https://www.din.de/de/mitwirken/normenausschuesse/nia/entwuerfe/wdc-beuth:din21:396382821/toc-3654695/download
- BSI, BS EN ISO/IEC 24970: https://knowledge.bsigroup.com/products/bs-en-iso-iec-24970-artificial-intelligence-ai-system-logging
- CEN prEN ISO/IEC 24970: https://standards.iteh.ai/catalog/standards/cen/38472bd6-ab5c-4908-ac64-6990f45027e6/pren-iso-iec-24970
- EU AI Act (OJ): https://eur-lex.europa.eu/eli/reg/2024/1689/oj; Art. 12, 19, 26: https://artificialintelligenceact.eu/article/12/, /19/, /26/
- AIUC-1: https://standard.aiuc-1.com/
- IETF draft-ietf-wimse-aims-01: https://datatracker.ietf.org/doc/draft-ietf-wimse-aims/
