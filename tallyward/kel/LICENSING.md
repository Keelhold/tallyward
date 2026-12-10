<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

# KEL licensing

| Part | Licence | Text |
|---|---|---|
| Spec and documents in this folder (`*.md`) | CC-BY-4.0 | [`LICENSE-SPEC`](LICENSE-SPEC) |
| Schema (`kel-0.1.schema.json`), reference library and offline verifier (`core.py`, `__init__.py`), tests (`tests/test_kel.py`) | Apache-2.0 | [`LICENSE`](LICENSE) |

The vendored copies in Keydue (`keydue/kel.py`), agent-ledger (`agent_ledger/kel.py`) and ai-vendor-kit
(`ai_vendor_kit/kel.py`) are unchanged copies of `core.py` and stay under Apache-2.0, whatever the licence of the
product that contains them.

**Promise:** the KEL specification, schema, test vectors and verifier will never be moved to a narrower licence.

Contributions to these files are accepted under the same licences (Apache-2.0 for code and schema, CC-BY-4.0
for documents). See the repository's [LICENSING.md](../../LICENSING.md) for the rest of Tallyward.
