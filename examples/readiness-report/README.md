<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->

# Sample readiness report

`readiness-report.html` (single file, inline CSS, no scripts or network) and `readiness-report.md` were generated
from the synthetic fake-org fixtures (`tallyward/tenx/fakeorg.py`, "acme-demo"). Every name in them is
synthetic. Mappings in the report are indicative, not a conformity assessment.

How it was made (private keys lived in a temporary folder and were deleted; only the public keys are here):

```
python -c "from tallyward.tenx import fakeorg; fakeorg.write_exports('examples/readiness-report/exports')"
tallyward kel keygen --keys <tmp>/keys --producer tallyward
tallyward scan examples/readiness-report/exports --out examples/readiness-report/scan --keys <tmp>/keys
cp <tmp>/keys/kel-public-keys.json examples/readiness-report/scan/
tallyward readiness-report examples/readiness-report/scan --html examples/readiness-report/readiness-report.html \
  --md examples/readiness-report/readiness-report.md --trust examples/readiness-report/scan/kel-public-keys.json
```

Verify the embedded evidence offline, from `scan/`:

```
python -m tallyward.kel.core bundles/<bundle>.kel.json --trust kel-public-keys.json --evidence evidence/
```

The sample bundle is valid for 90 days from 2026-12-10; after that the verifier reports it as expired, as
designed. Add `--at 2026-12-10T20:00:00Z` to verify it as of its issue day.
