<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

# Keelhold Evidence Link (KEL) v0.1

Status: **draft 0.1**, 2026-12-10. Reference implementation: `core.py` (this folder). Schema: `kel-0.1.schema.json`.

KEL answers one question in a form anyone can check offline: **"a control ran; here is the signed proof."**
It is the shared format between separate products (Tallyward, Keydue, agent-ledger, ai-vendor-kit and any
third party). No product needs another to produce or read it. A reader such as the Tallyward hub shows
whatever bundles it is given.

## 1. Bundle

A bundle is one UTF-8 JSON object, at most 4 MiB:

```json
{
  "kel": "keelhold-evidence-link",
  "kel_version": "0.1",
  "statement": { ... signed content ... },
  "signatures": [ {"alg": "Ed25519", "kid": "ed25519:<32 hex>", "sig": "<base64url>"},
                  {"alg": "ML-DSA-65", "kid": "mldsa65:<32 hex>", "sig": "<base64url>"} ]
}
```

Unknown fields are errors at every level. Duplicate JSON keys, floats, NaN and Infinity are errors.

## 2. Statement (what is signed)

| Field | Rule |
|---|---|
| `kel_version` | `"0.1"`; must equal the outer `kel_version` |
| `bundle_id` | `kel-` + 32 lowercase hex, random, never reused |
| `issued_at`, `expires_at` | UTC `YYYY-MM-DDTHH:MM:SSZ`; expires after issue; at most 400 days apart |
| `producer` | `{product, version, instance?}`; `product` is `[a-z0-9][a-z0-9-]{0,39}` and is what keys are trusted for |
| `subject` | `{org, scope?}`: whose evidence this is |
| `previous` | `null` or the SHA-256 (hex) of the previous statement from the same producer stream: a hash chain |
| `records` | 1 to 2000 records |

## 3. Record (one control run)

| Field | Meaning |
|---|---|
| `record_id` | unique within the bundle |
| `control_id` | the producer's control id (e.g. `TW-TOXIC-01`, `KD-PQC-01`, an agent-ledger rule id) |
| `title`, `summary` | short human text |
| `result` | `pass`, `fail`, `warn`, `info`, `not_applicable`, `error` |
| `severity` | optional: `none`, `low`, `medium`, `high`, `critical` |
| `ran_at` | when the control ran (UTC) |
| `actor` | **who** ran it: `{type: tool / human / service, id, name?}` |
| `target` | **what** it checked: `{kind, id, name?}` |
| `frameworks` | `{eu_ai_act, iso_42001, nist_ai_rmf, owasp_asi, owasp_aics}`: lists of ids. `owasp_asi` must be `ASI01`..`ASI10`. `owasp_aics` is reserved for ids from OWASP's agent control standard (see OWASP-COMPAT.md); empty until checked |
| `evidence` | up to 32 `{name, sha256, size, media_type}`: hashes of the evidence files. Files travel separately, named by their SHA-256 |
| `data` | optional object, at most 64 KiB canonical JSON, producer detail. `data.kind` is a display hint: `aibom_summary`, `toxic_combination`, `control_check`, `crypto_summary`, `crypto_finding`, `ledger_integrity`, `agent_timeline`, `agent_detection`, `vendor_answer` |

Framework ids are **the producer's judgment**, not an official crosswalk. ISO/IEC 42001 Annex A numbers used by
Keelhold products are inferred from public crosswalks and are not verified against the paywalled standard.

## 4. Signing

1. `payload = canonical_json(statement)`: keys sorted, no whitespace, UTF-8, integers only (|n| <= 2^53),
   ASCII keys. For this subset the bytes equal RFC 8785 (JCS).
2. For each algorithm, sign
   `"keelhold-evidence-link/v0.1\nstatement\n<alg>\n<kid>\n<sha512_hex(payload)>"` (ASCII).
   The message binds the format version, purpose, algorithm and key id, so a signature cannot be moved to
   another algorithm, key, purpose or format version.
3. `kid = <prefix>:<first 32 hex of sha256(alg || 0x00 || raw public key)>` with prefix `ed25519` or `mldsa65`.

**Hybrid rule:** a bundle is valid only with a valid Ed25519 signature AND a valid ML-DSA-65 (FIPS 204)
signature, both from keys trusted *for the producer named in the statement*. If either algorithm is later
broken, the other still protects the record. (Keydue and agent-ledger already use this pair.)

Detached signatures over other files (e.g. an auditor package's `SHA256SUMS`) use the same scheme with purpose
`blob` over `canonical_json({name, producer, sha256})` (format `kel-blob-signature`).

## 5. Keys and trust

A producer publishes `kel-public-keys.json`:
`{"format": "kel-public-keys", "format_version": 1, "producer": "<product>", "keys": [{alg, kid, public_key}]}`.

A reader keeps a trust store (`kel-trust`) mapping each producer to its keys. A key is bound to ONE producer:
adding the same key for a second producer is refused, and a bundle signed with keydue's key that claims to be
from tallyward fails ("wrong producer key"). Readers must obtain keys out of band (contract annex, website,
signed email) and compare `kid`s; keys shipped inside a package are a convenience, not a root of trust.

## 6. Verification (offline)

A verifier MUST, in order: reject input over 4 MiB; parse strictly; check `kel` and a supported `kel_version`
(refuse unknown or older versions: no silent downgrade); validate the statement schema; check the outer and
signed versions match; check both signatures against trusted keys for the named producer; reject `issued_at`
more than 5 minutes in the future and bundles at or past `expires_at` (a verifier may check "as of" a past
time, e.g. an auditor package date); if evidence files are supplied, check each size and SHA-256.

A reader that **ingests** bundles (a hub) MUST also keep replay state: reject a `bundle_id` seen before
(replay), a seen `bundle_id` with different content, and a bundle older than the newest accepted one for the
same producer, org and scope (rollback).

## 7. Versioning

`kel_version` changes when the signed structure changes. Verifiers list supported versions explicitly. A
future version gets a new domain string, so a v0.1 signature never verifies as another version.

## 8. Relation to other formats

KEL is the signed *evidence envelope*. It does not replace inventories or findings formats: a record's
evidence can be a CycloneDX ML-BOM or CBOM, OSCAL assessment results, SARIF, or an OCSF event, referenced by
hash. Tallyward's outputs (CycloneDX, OCSF, Vanta, Sentinel, Jira/Slack/Teams) carry the bundle id,
statement SHA-256 and record id so every ticket or event traces back to a verifiable record.
