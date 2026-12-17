<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 S.V., trading as Invictra -->

# Keelhold Evidence Link (KEL) v0.2

Status: **draft 0.2**, 2026-12-10. Reference implementation: `core.py` (this folder), library version 0.2.2.
Schemas: `kel-0.2.schema.json` (current) and `kel-0.1.schema.json` (still accepted). Conformance vectors:
`vectors/` (see its README).

KEL answers two questions in a form anyone can check offline: **"a control ran; here is the signed proof"**
(`control_check` records) and, new in 0.2, **"an agent did this, for this principal, and the policy said
that"** (`action_receipt` records).
It is the shared format between separate products (Tallyward, Keydue, agent-ledger, ai-vendor-kit and any
third party). No product needs another to produce or read it. A reader such as the Tallyward hub shows
whatever bundles it is given.

## 1. Bundle

A bundle is one UTF-8 JSON object, at most 4 MiB:

```json
{
  "kel": "keelhold-evidence-link",
  "kel_version": "0.2",
  "statement": { ... signed content ... },
  "signatures": [ {"alg": "Ed25519", "kid": "ed25519:<32 hex>", "sig": "<base64url>"},
                  {"alg": "ML-DSA-65", "kid": "mldsa65:<32 hex>", "sig": "<base64url>"} ]
}
```

Unknown fields are errors at every level. Duplicate JSON keys, floats, NaN and Infinity are errors.

## 2. Statement (what is signed)

| Field | Rule |
|---|---|
| `kel_version` | `"0.2"` (or `"0.1"`); must equal the outer `kel_version` |
| `bundle_id` | `kel-` + 32 lowercase hex, random, never reused |
| `issued_at`, `expires_at` | UTC `YYYY-MM-DDTHH:MM:SSZ`; expires after issue; at most 400 days apart |
| `producer` | `{product, version, instance?}`; `product` is `[a-z0-9][a-z0-9-]{0,39}` and is what keys are trusted for |
| `subject` | `{org, scope?}`: whose evidence this is |
| `previous` | `null` or the SHA-256 (hex) of the previous statement from the same producer stream: a hash chain |
| `records` | 1 to 2000 records |

## 3. Records

### 3.1 `control_check` (one control run)

| Field | Meaning |
|---|---|
| `record_id` | unique within the bundle |
| `kind` | `"control_check"` (0.2; absent in 0.1, where every record is a control check) |
| `control_id` | the producer's control id (e.g. `TW-TOXIC-01`, `KD-PQC-01`, an agent-ledger rule id) |
| `title`, `summary` | short human text |
| `result` | `pass`, `fail`, `warn`, `info`, `not_applicable`, `error` |
| `severity` | optional: `none`, `low`, `medium`, `high`, `critical` |
| `ran_at` | when the control ran (UTC). 0.2 allows milliseconds: `YYYY-MM-DDTHH:MM:SS.mmmZ` |
| `actor` | **who** ran it: `{type, id, name?, platform?}`; `type` is `tool`, `human`, `service` or (0.2) `agent`. `platform` is 0.2 only |
| `target` | **what** it checked: `{kind, id, name?}` |
| `rule_version` | 0.2, required: the exact rule set or control catalogue that produced the result (e.g. `tallyward-controls@sha256:<16 hex>`), at most 80 characters. `unversioned` if the producer cannot say |
| `correlation_id` | 0.2, optional: ties records of one run, trace or workflow together (OpenTelemetry trace ids fit) |
| `frameworks` | see 3.3 |
| `evidence` | up to 32 `{name, sha256, size, media_type}`: hashes of the evidence files. Files travel separately, named by their SHA-256 |
| `data` | optional object, at most 64 KiB canonical JSON, producer detail. `data.kind` is a display hint: `aibom_summary`, `toxic_combination`, `control_check`, `crypto_summary`, `crypto_finding`, `ledger_integrity`, `agent_timeline`, `agent_detection`, `vendor_answer` |

### 3.2 `action_receipt` (one agent action and its decision, 0.2)

The fields follow the minimum audit content that the IETF WIMSE AI-agent identity draft
(draft-ietf-wimse-aims, section 11) lists. It is a draft, and the mapping is this format's own reading of it.

| Field | Meaning | AIMS section 11 item |
|---|---|---|
| `record_id`, `kind: "action_receipt"` | as above | |
| `actor` | the agent (or tool, service, human) that acted: `{type, id, name?, platform?}` | agent identifier |
| `on_behalf_of` | `{type: human / service / agent / organization, id, name?}`, or `null` for an autonomous run | delegated user or system |
| `resource` | the tool or resource acted on: `{kind, id, name?}` (e.g. `mcp_tool`, `api`, `dataset`) | resource or tool |
| `action` | what was attempted (e.g. `tools/call`, `s3:PutObject`) | action |
| `decision` | `allow`, `deny`, `escalate`, `error`: what the policy point decided | decision |
| `outcome` | `success`, `failure`, `blocked`, `pending`, `unknown`: what happened | outcome |
| `ran_at` | when it happened (UTC, milliseconds allowed) | timestamp |
| `correlation_id` | required: trace or run id that ties attempt, decision and outcome together | correlation / execution chain |
| `parent_id` | optional: the record or span that caused this one | execution chain |
| `rule_version` | the policy set version that decided | |
| `policy_ref` | optional: the policy or rule that decided | |
| `enforcement_point` | optional: who enforced the decision (gateway, proxy, SDK): `{type, id, name?, platform?}` | |
| `args_sha256` | optional: SHA-256 of the canonical JSON arguments. **Raw arguments and prompts are never stored** | |
| `frameworks`, `evidence`, `summary` | as above | |
| `title`, `control_id`, `severity`, `data` | optional | |

Tamper evidence (hybrid signature and the `previous` chain, sections 4 and 6) covers receipts the same way as
control checks.

### 3.3 Framework mappings

0.1: `frameworks` is exactly `{eu_ai_act, iso_42001, nist_ai_rmf, owasp_asi, owasp_aics}`, each a list of ids.

0.2: `frameworks` is an open map from a **namespace** to a list of ids. A namespace matches
`[a-z0-9][a-z0-9_.-]{0,39}`; a record has at most 16 namespaces and 40 ids per namespace; empty lists may be
left out. `owasp_asi` ids must be `ASI01`..`ASI10`; other ids match `[A-Za-z0-9][A-Za-z0-9 ._()/:-]{0,39}`.
A new framework needs only a new namespace, not a new KEL version. Namespaces in use: `eu_ai_act`,
`iso_42001`, `nist_ai_rmf`, `owasp_asi`, `owasp_aics` (reserved for OWASP's agent control standard; see
OWASP-COMPAT.md), `aiuc-1`, `soc2-tsc`, `iso-27001`, `nist-csf-2`. A reader that does not know a namespace
shows it as is.

Framework ids are **the producer's judgment**, not an official crosswalk. ISO/IEC 42001 Annex A numbers used by
Keelhold products are inferred from public crosswalks and are not verified against the paywalled standard.

## 4. Signing

1. `payload = canonical_json(statement)`: keys sorted, no whitespace, UTF-8, integers only (|n| <= 2^53),
   ASCII keys. For this subset the bytes equal RFC 8785 (JCS).
2. For each algorithm, sign
   `"keelhold-evidence-link/v<kel_version>\nstatement\n<alg>\n<kid>\n<sha512_hex(payload)>"` (ASCII), where
   `<kel_version>` is the statement's version (`v0.2` for new bundles; `v0.1` bundles keep the 0.1 string).
   The message binds the format version, purpose, algorithm and key id, so a signature cannot be moved to
   another algorithm, key, purpose or format version.
3. `kid = <prefix>:<first 32 hex of sha256(alg || 0x00 || raw public key)>` with prefix `ed25519` or `mldsa65`.

**Hybrid rule:** a bundle is valid only with a valid Ed25519 signature AND a valid ML-DSA-65 (FIPS 204)
signature, both from keys trusted *for the producer named in the statement*. If either algorithm is later
broken, the other still protects the record. (Keydue and agent-ledger already use this pair.)

### 4.1 ML-DSA-65 parameters (normative)

ML-DSA-65 signatures are made with **pure ML-DSA** as specified in FIPS 204 (`ML-DSA.Sign` / `ML-DSA.Verify`,
section 5.2-5.3), **not** HashML-DSA (the pre-hash variant), with an **empty context string** (`ctx` = the
empty byte string, so the internal message is `0x00 || 0x00 || M`). `M` is exactly the ASCII bytes of the
signing message in step 2 above, with no trailing newline, no extra hashing and no encoding step. Signing may
be hedged (randomised) or deterministic; verifiers cannot tell the difference. Ed25519 is pure Ed25519
(RFC 8032), not Ed25519ph or Ed25519ctx. The reference library calls the `cryptography` package's
`MLDSA65PrivateKey.sign(message)` and `MLDSA65PublicKey.verify(sig, message)` with no context argument, which
is the empty context. A signature made with any non-empty context, with HashML-DSA, or over a digest of the
message does not verify. Conformance vectors `vectors/mldsa-mode/` (`mldsa-01`..`mldsa-04`) test this.

Detached signatures over other files (e.g. an auditor package's `SHA256SUMS`) use the same scheme with purpose
`blob` over `canonical_json({name, producer, sha256})` (format `kel-blob-signature`). Key validity for a blob
signature is checked as of a time the verifier is given (section 7, library 0.2.2).

## 5. Keys and trust

A producer publishes `kel-public-keys.json`:
`{"format": "kel-public-keys", "format_version": 2, "producer": "<product>", "keys": [{alg, kid, public_key,
created?, expires?}], "revoked"?: [{kid, revoked_at?, reason?}]}`. Format version 1 (no `created`, `expires` or
`revoked`) is still read.

A reader keeps a trust store (`kel-trust`, format version 2: `{"producers": {"<product>": [keys]},
"revoked"?: [...]}`) mapping each producer to its keys. A key is bound to ONE producer:
adding the same key for a second producer is refused, and a bundle signed with keydue's key that claims to be
from tallyward fails ("wrong producer key"). Readers must obtain keys out of band (contract annex, website,
signed email) and compare `kid`s; keys shipped inside a package are a convenience, not a root of trust.

Key validity: a signature does not count when the bundle's `issued_at` is before the key's `created` or at or
after its `expires`. A **revoked** key id is refused for every bundle, whatever its date, because a holder of a
stolen key can back-date `issued_at`. After a key is revoked, the producer re-signs the evidence it still needs
with a new key.

Private keys: the reference library writes PKCS#8 PEM files and can encrypt them with a passphrase
(`keygen(..., passphrase=...)`; loaded with `KEL_KEY_PASSPHRASE`). Any object with `alg`, `kid` and
`sign(message) -> bytes` can sign, so a KMS or HSM can hold the keys instead. See `docs/THREAT_MODEL.md` in the
Tallyward repository.

## 6. Verification (offline)

A verifier MUST, in order: reject input over 4 MiB; parse strictly; check `kel` and a `kel_version` it supports
and the caller accepts (a caller may set a minimum version; unknown versions are refused: no silent
downgrade); validate the statement schema for that version; check the outer and signed versions match;
check both signatures, under that version's domain string, against trusted, unrevoked keys for the named
producer that were valid at `issued_at`; reject `issued_at`
more than 5 minutes in the future and bundles at or past `expires_at` (a verifier may check "as of" a past
time, e.g. an auditor package date); if evidence files are supplied, check each size and SHA-256.

A reader that **ingests** bundles (a hub) MUST also keep replay state: reject a `bundle_id` seen before
(replay), a seen `bundle_id` with different content, and a bundle older than the newest accepted one for the
same producer, org and scope (rollback), and a bundle with an older `kel_version` than one already accepted on
that stream (version downgrade).

**Chains.** Each bundle's `previous` is the SHA-256 of the previous statement in the same stream (producer,
org, scope). `verify_chain` checks a set of verified statements: every statement must link to another in the
set except one start; it reports a missing link (deleted or withheld bundle), a second start with
`previous: null` (restarted chain), two statements with the same predecessor (fork), a statement issued
before its predecessor, and, when the order matters, input out of chain order. The command
`python core.py --trust T --chain b1 b2 b3` runs it. The Tallyward hub and auditor package report chain
status, and `tallyward-scan` refuses to start a new chain silently when its chain file is missing.

## 7. Versioning

`kel_version` changes when the signed structure changes. Verifiers list supported versions explicitly. Each
version has its own domain string, so a v0.1 signature never verifies as another version.

Changes in 0.2 (from 0.1): `kind` on every record and the new `action_receipt` kind; required
`rule_version`; optional `correlation_id`; millisecond `ran_at`; `agent` actor type and `actor.platform`;
open namespaced `frameworks`; domain string `keelhold-evidence-link/v0.2`. Key documents gained `created`,
`expires` and `revoked` (format version 2). 0.1 bundles still verify. Producers that vendor an older copy of
`core.py` (0.1.x) keep emitting 0.1 bundles until they update their copy; a 0.1.x verifier refuses 0.2
bundles, as designed.

Changes in library 0.2.1 (format unchanged, still KEL 0.2): the detached blob-signature verifier checks the
document shape before any cryptography. It refuses an unknown or non-integer `format_version` (only 1 is
known), missing or unknown fields, a `signatures` value that is not a list of 1..8 `{alg, kid, sig}` string
entries, non-canonical base64url, a signature of the wrong length for its algorithm, and a document without
both hybrid halves, each with a clear problem instead of an exception. Conformance vectors `blob-01`..`blob-12`
cover these cases.

Changes in library 0.2.2 (format unchanged, still KEL 0.2): the blob-signature verifier honours key validity.
A blob signature carries no time of its own, so its keys must be valid (`created` <= t < `expires`) at the
time the caller checks "as of": the time the signed content states when it has one (a tree head's
`timestamp`, a recorder manifest's `exported_at`, a custody event's `at`), otherwise the verification time.
A `name` that is not Unicode text (a lone surrogate) and a `format_version` too large to print are refused
with a problem instead of an exception. Timestamps are ASCII digits only: digits from other scripts, which
earlier library versions let through, are refused. Conformance vector `blob-13` covers an expired key and `blob-14` a
lone-surrogate `name`. As with a bundle's `issued_at`, the stated time is signed by the key it is judged
against, so a holder of an expired key can back-date it: a stolen key must be revoked, and revocation is
checked whatever the time.

Deprecation: a field or version is removed only after at least 6 months' notice in this file and the
repository CHANGELOG. Security fixes may be faster, and the notice says so.

## 8. Relation to other formats

KEL is the signed *evidence envelope*. It does not replace inventories or findings formats: a record's
evidence can be a CycloneDX ML-BOM or CBOM, OSCAL assessment results, SARIF, or an OCSF event, referenced by
hash. Tallyward's outputs (CycloneDX, OCSF, Vanta, Sentinel, Jira/Slack/Teams) carry the bundle id,
statement SHA-256 and record id so every ticket or event traces back to a verifiable record.

## 9. Companion documents (drafts)

- [TLOG.md](TLOG.md): transparency log v0, an append-only Merkle log of statement digests with signed tree
  heads and offline inclusion and consistency proofs (RFC 6962 hashing).
- [RECEIPTS.md](RECEIPTS.md): importing policy decision logs (OPA, Cedar, Amazon Verified Permissions, and a
  provisional agent-gateway shape) as `action_receipt` records.

- [PROFILE-ISO24970.md](PROFILE-ISO24970.md): a profile (extra rules, machine-readable in
  `profiles/iso-iec-24970.profile.json`) that maps ISO/IEC 24970 AI system logging, EU AI Act Art. 12/19/26(6),
  AIUC-1 E015 and IETF AIMS section 11 to KEL fields, for every kind of actor.

None of them changes the bundle format or the KEL version.
