<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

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
