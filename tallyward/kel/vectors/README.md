<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 S.V., trading as Invictra -->

# KEL conformance vectors

Static files that any KEL verifier can be tested against. They cover KEL 0.1 and 0.2. Each vector has an
expected verdict in `manifest.json`. You need nothing but these files: no keys, no network and no Tallyward code.

Licences: this README is CC-BY-4.0. The data files (`*.kel.json`, `trust.json`, `manifest.json`) and
`generate.py` are Apache-2.0, the same as the reference verifier (see `../LICENSING.md`).

## How to run them

1. Load `trust.json` (format `kel-trust` version 2). It holds the public keys of four test producers.
   It also holds one revocation entry for each key of `vector-revoked`.
2. Verify as of the time in `manifest.verify_at` (`2026-12-10T00:00:00Z`). Do not use the current clock.
3. **`vectors`**: verify each file on its own. `construct` vectors are not stored as files. Build them
   from the description; for example, `attack-15-oversize-bundle` is 4 MiB + 1 space bytes. A verdict
   matches when `ok` is equal. For a failure, one problem your verifier reports must say the same thing as
   `expect.problem`. The texts are the reference verifier's wording, so another implementation can map its
   own error codes to them. Some entries have an `also` list. Each `also` entry repeats the check with a
   verifier option: `accept_versions` (versions the verifier supports) or `min_version`.
4. **`sequences`**: use one replay guard per sequence. Verify the files in order and accept each bundle
   that verifies.
5. **`chains`**: verify every file (all are valid on their own). Then check the `previous` links in the
   order given. The verifier must detect a deleted link, a fork, a restart and input in the wrong order.
6. **`blobs`** (added with KEL library 0.2.1): each `*.sig.json` file is a detached `kel-blob-signature`.
   Verify it over the UTF-8 bytes of `data` for `producer`. Malformed documents must be refused with a
   problem, never accepted and never crash the verifier. Since library 0.2.2, check key validity as of
   `verify_at`.

`python -m unittest tests.test_kel_vectors` runs all of this against the reference verifier.

## What is covered

| Group | Vectors |
|---|---|
| Valid | KEL 0.1 bundle; 0.2 `control_check` with `rule_version` and `correlation_id`; 0.2 `action_receipt` records (allow, and an autonomous deny with `on_behalf_of: null`); open framework namespaces (`aiuc-1`, `soc2-tsc`, `iso-27001`) |
| Version negotiation | 0.2 refused by a 0.1-only verifier; 0.1 refused when `min_version` is 0.2; outer/inner version mismatch; unknown version; a 0.2 statement signed under the 0.1 domain string |
| Signatures and keys | tampered record; forged Ed25519 signature; missing ML-DSA-65 signature; swapped algorithm labels; another producer's key; untrusted key; expired key; revoked key |
| Parsing and schema | unknown bundle field; unknown record field; float; duplicate key; record data over 64 KiB; bundle over 4 MiB; expired bundle; bundle issued in the future; receipt without `correlation_id`; receipt that stores raw arguments |
| Replay | same bundle twice; rollback to an older bundle; KEL version downgrade on one stream; bundle id reused for new content |
| Chains | intact chain; deleted link; reordered input; fork; restarted chain |
| Blob signatures (0.2.1, 0.2.2) | valid; unknown `format_version` major; non-integer and missing `format_version`; missing ML-DSA-65 half; missing Ed25519 half; truncated signature; padded (non-canonical) base64; `signatures` not a list; entry without `sig`; unknown field; changed file; (0.2.2) expired key; `name` with a lone surrogate |

## Profile and ML-DSA mode vectors

- `profile-iso24970/`: vectors for the ISO/IEC 24970 profile (see `../PROFILE-ISO24970.md`), with their own
  `trust.json` and `manifest.json`. `python -m unittest tests.test_kel_profile` runs them.
- `mldsa-mode/`: ML-DSA-65 must be pure FIPS 204 ML-DSA with an empty context over the exact message bytes
  (SPEC.md 4.1). `mldsa-02`..`mldsa-04` were signed with a context or over a SHA-512 digest and must fail.
  `python -m unittest tests.test_kel_mldsa_mode` runs them.

## Regenerating

`python -m tallyward.kel.vectors.generate` writes a fresh set. ML-DSA signatures are randomised and the keys
are new on each run, so the bytes change but the verdicts stay the same. Private keys exist only in a
temporary folder during generation and are then deleted.
