<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

# GitHub Action: Tallyward scan

[`action.yml`](../action.yml) runs the open, offline `tallyward-scan` (Apache-2.0) in a workflow. It reads
`tallyward-export` files committed to (or produced earlier in) the job, checks the base controls (inventory,
active human owners, OAuth grants unused for 90+ days, recorded activity), writes SARIF 2.1.0 for GitHub
code scanning and fails the job when a control fails at or above `fail-on`.

It needs no account and calls no Tallyward service. The only network use is installing the action itself
and, if you turn it on, uploading SARIF to your own repository's code scanning.

## Use

Copy [`examples/github-action/tallyward-scan.yml`](../examples/github-action/tallyward-scan.yml) to
`.github/workflows/` and pin `Keelhold/tallyward@<full commit SHA>`. Produce the exports with the read-only
recipes in [`tallyward/openscan/RECIPES.md`](../tallyward/openscan/RECIPES.md).

| Input | Default | Meaning |
|---|---|---|
| `paths` | (required) | export files or folders, separated by spaces or new lines |
| `fail-on` | `high` | `none`, `low`, `medium`, `high` or `critical` |
| `out` | `tallyward-scan-out` | output folder (`aibom.json`, `controls.json`, `evidence/`, `tallyward.sarif`) |
| `sarif` | `true` | write `<out>/tallyward.sarif` |
| `upload-sarif` | `false` | upload to code scanning; the job needs `permissions: security-events: write` |
| `org` | from the exports | organisation name to record |
| `python-version` | `3.12` | Python for the scan |

Outputs: `exit-code` (0 nothing at or above the threshold, 1 something failed, 2 error), `failed-controls`
(space-separated ids) and `sarif-file`. The job summary shows a table of the controls.

## How it is built

- Composite action; every third-party action is pinned to a full commit SHA (`actions/setup-python`,
  `github/codeql-action/upload-sarif`). Dependabot updates the pins.
- Inputs reach the shell only through environment variables, never through `${{ }}` text in scripts
  (no expression injection). A test checks this.
- The package is installed from the action's own checkout with `--no-deps`; the open scan has no
  dependencies. Signing (`--keys`) is not offered in the action, so no private key is needed in CI.
- SARIF results: one per failing asset per control, with a physical location at the export file that held
  the asset, a logical location naming the asset, and a stable `partialFingerprints` value so code scanning
  tracks the same finding across runs.

## Self-test

[`.github/workflows/action-selftest.yml`](../.github/workflows/action-selftest.yml) runs `uses: ./` on the
synthetic example exports: a gate that must pass (`fail-on: none`) and one that must fail (`fail-on: high`,
because the example has an agent without an owner). `tests/test_action.py` runs the same scan in-process.

## Marketplace

Listing the action on GitHub Marketplace is an owner step (publish a release from the repository page and
accept the Marketplace agreement). Nothing here publishes it.
