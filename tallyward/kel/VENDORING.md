<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 S.V., trading as Invictra -->

# Vendoring KEL into a product

Products copy `core.py` **unchanged** into their own package (as `<package>/kel.py`) so that none of them
depends on Tallyward or on each other at install time. Each product only needs `cryptography>=44`.

| Product | Copy | Exporter | Command |
|---|---|---|---|
| Keydue | `keydue/kel.py` | `keydue/kel_export.py` | `keydue kel-export --results results.json --keys <dir>` |
| agent-ledger | `agent_ledger/kel.py` | `agent_ledger/kel_export.py` | `agent-ledger kel-export <run dir> --keys <dir>` |
| ai-vendor-kit | `ai_vendor_kit/kel.py` | `ai_vendor_kit/kel_export.py` | `ai-vendor-kit kel-export <pack dir> --keys <dir>` (needs `ai-vendor-kit[kel]`) |

Rules:

1. Never edit a vendored copy. Change `core.py` here, bump `KEL_LIB_VERSION`, then copy it again.
2. Check a copy is current: its SHA-256 must equal this file's (`sha256sum core.py <copy>`); each product's
   tests check `KEL_LIB_VERSION`.
3. The exporter is product code: it maps that product's own output to KEL records and lives in the product.

## Version note (KEL library 0.2.2, 2026-12-17)

0.2.2 is a security fix with no format change: `verify_blob` honors a key's `created` and `expires` times
(new keyword `at`, default now), and refuses a `name` holding a lone surrogate or a `format_version` too
large to print with a problem instead of raising. The version now changes whenever the bytes of `core.py`
change, and `tests/test_kel_blob_hardening.py` fails the build if they change without it: two different files were both
labeled 0.2.1 (the copy in tag v0.3.0 and the copy on main differ on the copyright line). Two more changes
a copy inherits: `verify_blob` refuses a `producer` argument that is not text, and `parse_ts` / `parse_ts_ms`
refuse digits that are not ASCII and raise `KELError` (still a `ValueError`) for a date that does not exist.
`strict_loads` raises `KELError` on JSON nested too deeply, so a hostile `--trust` file is a clear error with exit
code 2 instead of a traceback.

State of the copies on 2026-12-17: Keydue, agent-ledger and ai-vendor-kit still vendor **0.2.0** (checked in
their working trees that day), and antidote (`antidote/kel.py`) carries **0.2.1**. They should copy 0.2.2 and pin
it in their tests.

## Version note (KEL library 0.2.1, 2026-12-10)

0.2.1 is a security fix with no format change: `verify_blob` now refuses malformed detached signatures
(unknown `format_version`, wrong shape, non-canonical or wrong-length signatures, a missing hybrid half) with a
clear problem instead of raising. Vendored copies should update; bundles and signatures are unchanged.

## Version note (KEL library 0.2.0, 2026-12-10)

`core.py` is now KEL library **0.2.0** (KEL format 0.2: action receipts, namespaced frameworks, `rule_version`,
`correlation_id`, key validity and revocation, chain verification). All three vendored copies listed above were
re-copied on 2026-12-10 (SHA-256 `0017722b9c1670e926538589de6250d166dd25318cd638636c4705239a14ea22`); their
exporters pass `rule_version` (`<product>/<version>`) and emit KEL 0.2 bundles, and their tests pin
`KEL_LIB_VERSION` 0.2.0. Notes for the next upgrade:

- exporters that call `make_record` must pass `rule_version` (otherwise records say `unversioned`), and
  readers of `record["frameworks"][key]` must use `record_view()` or `.get(key, [])`, because empty
  framework lists are left out in 0.2;
- `tlog.py` and `receipts.py` are separate modules and are not vendored; products that need them import
  Tallyward's open package or copy them the same way.

Sync checklist per product: copy `core.py`, bump the pinned version in tests, pass `rule_version`, run the
product's tests, then run `tests/test_kel_vectors.py` from this repository against the copy.
