# Assurance

How Tallyward's correctness and safety claims are backed, and where an outside reviewer should look.

## Tests

- 111 unit tests (`python -m unittest discover -s tests -t tests`), run in CI on Python 3.10 and 3.12 on every push and pull request. Both are required checks on `main`.
- 25 of them are adversarial (`tests/test_adversarial.py`): each one is a crafted input aimed at one of the promises in the README's safety model or in [SECURITY.md](../SECURITY.md). They cover, among others:
  - a target that answers with a redirect to another host, for both `prove` and `authcheck` (nothing may reach a host the engagement does not name, and no token may follow);
  - a server that forwards the client's token upstream in a different header, scheme, query string or HTTP method;
  - MCP launch settings that change what runs (`NODE_OPTIONS`, `cwd`, `envFile`) while the package version stays the same;
  - skill files that are symlinks, symlinked skill directories, oversized skill files and MCP configs only a lenient client would parse;
  - Unicode variation-selector smuggling in skill text;
  - a gzip file that expands far beyond the size limit, truncated gzip, and valid JSON with unexpected shapes in every collector;
  - engagement target names that would write outside the output directory, duplicate target names, and a run that outlives its approved window;
  - the checksum file covering the manifest, so one signature covers the whole bundle.
- `tallyward demo` runs end to end in CI against local weak and hardened targets, so every phase is exercised on each change.

## Coverage

CI runs the suite under `coverage` (line and branch) and fails below 85 %. Line coverage was 91 % when this page was written. The report is attached to each CI run as the `coverage` artifact and shown in the run summary.

## Supply chain

- No runtime dependencies: the package uses the Python standard library only. PyYAML is optional and loaded with `safe_load` only; engagement files always use the built-in parser.
- CI-only tooling (`coverage`) is installed with `--require-hashes` from `.github/requirements-ci.txt`.
- Every GitHub Action is pinned by full commit SHA. Workflows default to read-only tokens and checkouts do not persist credentials.
- OpenSSF Scorecard runs weekly and on each push to `main` (`.github/workflows/scorecard.yml`); results go to the repository's code scanning page.

## Checksums and signing

Tallyward does not sign anything itself. The evidence bundle carries `SHA256SUMS` over every file in the output directory, including `manifest.json` with the hashes of cited source files. Signing that one file with cosign or your own PKI ([SIGNING.md](SIGNING.md)) covers the whole bundle; `sha256sum -c SHA256SUMS` checks it. The engagement approval digest makes edits after sign-off detectable; approver identity comes from signing the engagement file itself.

## What an outside audit should still check

- The YAML subset parser and the JSON collectors under fuzzing, beyond the crafted cases in the suite.
- False-negative rates of the hidden-instruction heuristics on real skill and tool corpora.
- `authcheck` against real authorization servers and TLS endpoints, not only the local lab server.
- The finding-to-control mappings, which are maintainer judgment and say so.
- Release integrity once releases are cut (tag signing, build provenance).
