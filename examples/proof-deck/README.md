<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->

# Sample Proof deck

`proof-deck.html` (single file, inline CSS, no scripts or network) and `proof-deck.md` were generated from the
synthetic readiness sample scan in [`../readiness-report/scan/`](../readiness-report/scan/) (fake-org fixtures,
"acme-demo"). Every name in them is synthetic, and so are the two statements in `claims.json`, which the deck shows
as "claim, not proved". The deck is indicative, not an audit opinion. The deck files themselves are not signed:
a seal names the scan file and its SHA-256, and is proof only once you recount the figure and run the verifier.

How it was made, from the repository root:

```
tallyward deck examples/readiness-report/scan --html examples/proof-deck/proof-deck.html \
  --md examples/proof-deck/proof-deck.md --trust examples/readiness-report/scan/kel-public-keys.json \
  --at 2026-12-10T20:00:00Z --claims examples/proof-deck/claims.json
```

`--at` checks the bundle as of its issue day: the sample bundle is valid for 90 days from 2026-12-10, after which
the verifier reports it as expired, as designed. The sample is built with the keys shipped in the sample scan folder,
so its cover and last slide say it was checked only against keys shipped in the scan folder, not independent proof.

`tests/test_deck.py` rebuilds the sample with this command's arguments and checks that both files are byte for byte
the same, and recounts every sealed value from the scan file it names. If you change the deck code, rerun the
command above to regenerate the files.
