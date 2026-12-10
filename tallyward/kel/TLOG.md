<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

# KEL transparency log v0

Status: **draft v0**, 2026-12-10. Reference implementation: `tlog.py` (this folder, Apache-2.0).
Tests: `tests/test_kel_tlog.py` (RFC 6962 known-answer roots, every proof for small trees, tampering).

## Why

A producer holds its own signing keys, so on its own a KEL bundle cannot show that it was not back-dated, and
the `previous` chain cannot show that a producer did not quietly re-sign a different history. An append-only
log of statement digests with signed tree heads makes both visible: an auditor who kept an earlier tree head
asks for a consistency proof, and every bundle shown later comes with an inclusion proof.

## Entries and hashing

- An entry is `{format: "kel-tlog-leaf", type: "statement" | "file", sha256, added_at, bundle_id?}`. For a KEL
  bundle, `sha256` is the statement digest (SHA-256 of the canonical JSON of the signed statement, the bytes
  the signatures cover) and `bundle_id` is copied from it.
- The leaf is the canonical JSON of the entry (KEL canonical JSON, section 4 of SPEC.md).
- Hashing is RFC 6962 section 2.1: leaf hash `SHA-256(0x00 || leaf)`, interior node
  `SHA-256(0x01 || left || right)`, and the empty tree hashes to `SHA-256("")`.
- Proofs: inclusion (audit path) and consistency proofs as in RFC 6962 sections 2.1.1 and 2.1.2, verified with
  the algorithms of RFC 9162 sections 2.1.3.2 and 2.1.4.2.

## Signed tree head (STH)

```json
{"sth": {"format": "kel-tlog-sth", "tlog_version": "0", "log_id": "acme-log", "tree_size": 3,
         "root_hash": "<64 hex>", "timestamp": "2026-12-10T12:00:00Z"},
 "signature": {"format": "kel-blob-signature", "name": "kel-tlog-sth/acme-log/3", "...": "..."}}
```

The signature is a KEL hybrid blob signature (Ed25519 AND ML-DSA-65) over the canonical JSON of `sth`, with
`name` binding the log id and size, so a head cannot be relabelled as another size or another log. Verifiers
accept only keys trusted for the named producer (the same trust file as for bundles). Timestamps never go
backwards within one log.

## Proof documents

- Inclusion: `{format: "kel-tlog-inclusion", tlog_version: "0", leaf_index, entry, audit_path: [hex], sth}`.
  Valid when the head verifies, the entry hashes to a leaf whose audit path leads to the head's root at its
  size, and (when checking a bundle) the entry's `sha256` equals the bundle's statement digest.
- Consistency: `{format: "kel-tlog-consistency", tlog_version: "0", old_sth, new_sth, path: [hex]}`. Valid when
  both heads verify, they name the same log, the newer one is not smaller or older, and the path proves the old
  tree is a prefix of the new one. A verifier that kept a head passes it as `known_sth`; the proof must start
  from exactly that head.

## Storage (reference implementation)

A folder with `entries.jsonl` (one canonical-JSON entry per line, only ever appended), `sth.json` (latest
head) and `sth/<size>.json` (every head issued). Opening the log recomputes the root and refuses a log whose
entries do not match the latest signed head (rewritten history) or that has fewer entries than it (truncated).

## Limits of v0

- Single writer, local. Whoever runs the log can still refuse to log a bundle or show different heads to
  different people (split view). Publish heads where auditors can compare them (a trust page, a release note,
  an email to the auditor); a witness network is future work.
- The log proves when a digest was **logged**, not when the control ran.
- Proof paths are capped at 64 hashes; logs at 10,000,000 entries.

```sh
python -m tallyward.kel.tlog append --log kel-log --keys keys --producer acme bundles/*.kel.json
python -m tallyward.kel.tlog prove --log kel-log bundles/kel-....kel.json --out inclusion.json
python -m tallyward.kel.tlog verify --trust trust.json --producer acme --proof inclusion.json bundles/kel-....kel.json
python -m tallyward.kel.tlog consistency --log kel-log --from 3 --out consistency.json
python -m tallyward.kel.tlog verify-consistency --trust trust.json --producer acme --known-sth kept-sth.json consistency.json
```
