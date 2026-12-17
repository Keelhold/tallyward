<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->

# Proof deck

`tallyward deck` turns a signed `tallyward scan` folder into a slide deck for a customer's security review, where
every figure on a slide carries a seal that points at the signed evidence. It is sold with the
[readiness report](../examples/readiness-report/) and reads the same scan folder.

The deck file itself is not signed. A seal names the scan file a figure was read from, the path of the value inside
that file and the file's SHA-256, so a reviewer can recount the figure and run the verifier on the signed KEL bundle
that covers the file. It is proof only once they do.

```sh
tallyward deck <scan-dir> [--html PATH] [--md PATH] [--audience general|bank|insurer|health] \
  [--claims claims.json] [--trust kel-public-keys.json] [--at YYYY-MM-DDTHH:MM:SSZ] [--title ...]
```

Without `--html` or `--md` it writes `<scan-dir>/proof-deck.html`. `--trust` defaults to
`<scan-dir>/kel-public-keys.json`; see [Trust keys](#trust-keys) for what that does and does not show.

## What is on the slides

Cover; what AI the company runs (inventory counts, platforms); who answers for each agent (agents without an active
owner, ghost-agent candidates); what the scan found (toxic-combination findings by severity, with an "other or no
severity" bucket when a finding has none of the four, so the buckets add up to the total); how the controls came
out; where the risk concentrates (highest-severity findings with blast radius); the top fixes; what the company
declares itself (claims); what a reviewer can check in ten minutes; sources and the seal index; and a last slide
with the bundle SHA-256, the statement digest, the producer and signer key ids the bundle was checked against, and
the offline verify command.

## Seals and rings

- A **seal** (filled mark, short SHA-256 beside it) means the value was read from one of three files: `aibom.json`
  or `graph.json`, whose SHA-256 must equal the evidence reference signed into every record of the KEL bundle (the
  deck checks each record), or the bundle itself (control results are read from its signed records). Each seal
  records the source file (relative path), where in that file the value is (`where`, for example
  `assets[kind="agent"] (count)` or `statement.records[control_id="TW-OWN-01"].data.failing_count`), the file's
  SHA-256 and the bundle SHA-256. The sources slide lists every seal with its `where`; so does the Markdown twin,
  with the full hashes.
- Each source file is read once: the bytes that are hashed are the bytes that are parsed and shown.
- Ghost-agent candidate rows are sealed to `graph.json`, which decides what is a candidate; only the owner status
  comes from `aibom.json`. "Assets affected" for a fix is the signed `failing_count` (the scan signs at most 50
  failing asset ids per control, and the true count beside them).
- A value missing from its source file (for example no `org` in `aibom.json`, or a finding without a blast
  radius) shows as **absent** and carries no seal. The deck never fills in a default.
- `controls.json` is not covered by the bundle, so it is never sealed. The deck only checks that it says the same as
  the signed records, including the failing count beyond the first 50 ids.
- A **ring** (hollow mark, "claim, not proved") is a statement from `--claims`, a JSON list of
  `{"text", "by", "date"}` that the company declares on its own word. Claims never get a seal and never change a
  figure.
- `--title` is shown with a ring as "title chosen by the presenter". Because it is not sealed, a title with digits
  or with certification words (certified, compliant, SOC, ISO, audited, guaranteed) is refused. Without `--title` the
  heading is "Proof deck:" and the sealed organisation name.
- Headings and the fix guidance are wording, not facts. Rule thresholds in that wording ("ninety days or more",
  "ten minutes") describe Tallyward's rules and the check, not company figures, and are spelled out in words.

## Trust keys

The build verifies the bundle against `--trust`. When that file is inside the scan folder (including the default
`<scan-dir>/kel-public-keys.json`), the cover, the last slide and the CLI output say "checked only against keys
shipped in the scan folder, not independent proof": anyone who can rewrite the scan folder can re-sign it and swap
that key file. The printed verify command therefore uses `--trust <keys-you-got-from-the-company-separately>` as a
placeholder, and the last slide lists the producer and signer key ids the bundle was checked against, so a
reviewer can compare them with keys obtained from the company through another channel.

## When the deck refuses to build

The build stops with an error and writes nothing when:

- the scan is unsigned (no KEL bundle), or no trust keys are given or found;
- the bundle is not `bundles/kel-<32 hex digits>.kel.json` inside the scan folder (its real path must stay in
  `bundles/`), is not named after its own bundle id, `evidence-chain.json` names a bundle id of another form or
  records another statement digest, or several bundles exist with no `evidence-chain.json` to say which is latest;
- the bundle does not verify against the trust keys: either signature, expiry (use `--at` to check as of an earlier
  time), or an evidence file in `evidence/` missing or changed;
- any signed record does not reference both `aibom.json` and `graph.json`, or they no longer hash to the signed
  values;
- `controls.json` disagrees with the signed control records, or a signed failing count cannot be known;
- any input is malformed (wrong types, duplicate JSON keys, control characters in values), or `--title` or a claim
  breaks the rules above.

Both outputs are rendered in memory and written to temporary files first; they replace the targets only once both
are written, so a failure leaves no half-written deck.

The readiness report, by contrast, still writes a report marked FAILED when `--trust` verification fails. The deck
never shows a sealed figure it could not check, so it has no unproven mode.

## Audiences

`--audience` changes headings and lead sentences only. The set of sealed values is the same for every audience; a
test checks this.

## Output

One self-contained HTML file: inline CSS, no scripts, no external resources, Content-Security-Policy
`default-src 'none'; style-src 'unsafe-inline'`, every value HTML-escaped. Slides are full-viewport sections with
CSS scroll snapping and previous/next anchor links. Print CSS puts one slide on each page, so a browser's "Print to
PDF" makes the PDF; very long slides (such as a large seal index) can run over a page. A Markdown twin carries the
same slides and the full seal index; every value in it is Markdown-escaped and code is fenced with a backtick run
longer than any in the content. Paths in the verify command are shell-quoted.

## What it is not

The deck is indicative. It is not an audit opinion and no auditor has accepted it. The deck file is not signed. A
seal shows where a figure was read from and that the file's SHA-256 is covered by the signed bundle; it is proof
only once a reviewer recounts it and runs the verifier, and it does not show that the exports were complete or that
the platform configuration is right.

Tests: `tests/test_deck.py` (including one that recounts every sealed value from its source file by its `where`
path, and one that compares the sample with a fresh build byte for byte). Sample built from the synthetic readiness
sample scan: [examples/proof-deck/](../examples/proof-deck/).
