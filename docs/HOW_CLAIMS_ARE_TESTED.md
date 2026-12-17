# How our claims are tested

How Tallyward's correctness and safety claims are backed, and where an outside reviewer should look.

## Tests

- The unit test suite (`python -m unittest discover -s tests -t tests`) runs in CI on Python 3.10 and 3.12 on every push and pull request. Both are required checks on `main`. This page gives no test count on purpose: counts go stale, and `tests/test_docs_claims.py` fails if a document states one.
- `tests/test_adversarial.py` holds crafted inputs, each aimed at one of the promises in the README's safety model or in [SECURITY.md](../SECURITY.md). They cover, among others:
  - a target that answers with a redirect to another host, for both `prove` and `authcheck` (nothing may reach a host the engagement does not name, and no token may follow);
  - a server that forwards the client's token upstream in a different header, scheme, query string or HTTP method;
  - MCP launch settings that change what runs (`NODE_OPTIONS`, `cwd`, `envFile`) while the package version stays the same;
  - skill files that are symlinks, symlinked skill directories, oversized skill files and MCP configs only a lenient client would parse;
  - Unicode variation-selector smuggling in skill text;
  - a gzip file that expands far beyond the size limit, truncated gzip, and valid JSON with unexpected shapes in every collector;
  - engagement target names that would write outside the output directory, duplicate target names, and a run that outlives its approved window;
  - the checksum file covering the manifest, so one signature covers the whole bundle.
- `tallyward demo` runs end to end in CI against local weak and hardened targets, so every phase is exercised on each change.
- KEL (`tests/test_kel.py`, `tests/test_kel_v02.py`): forged, tampered and algorithm-swapped signatures, a missing ML-DSA-65 signature, a key trusted for another producer, version downgrade (outer, per stream and across signing domains), replay, rollback, oversize input, key expiry and revocation, encrypted keys, and chain verification (deleted, forked, restarted and reordered bundles).
- KEL conformance vectors (`tallyward/kel/vectors/`, run by `tests/test_kel_vectors.py`): static bundles with expected verdicts that any other KEL implementation can run.
- Transparency log (`tests/test_kel_tlog.py`): RFC 6962 known-answer roots, every inclusion and consistency proof for trees up to 33 leaves, and tampering (rewritten or back-dated entry, truncated log, forked history, relabelled or foreign-key tree heads).
- Randomized parser tests (`tests/test_fuzz_kel.py`, stdlib `random` with fixed seeds): KEL JSON parsing, statement validation, bundle verification, transparency-log verifiers, the receipt importer and the export normalizer never raise outside their documented errors, and any change to a signed bundle is refused. They found and fixed two crashes during development (an epoch timestamp out of range in the importer, and a malformed blob signature reaching the KEL 0.2.0 blob verifier).
- Output formats (`tests/test_output_schemas.py`): OSCAL assessment results, SARIF, CycloneDX and OCSF events checked against hand-written structural subsets of their schemas.

## Coverage

CI runs the suite under `coverage` (line and branch) and fails below the floor set in `.github/workflows/ci.yml` (`--fail-under=85`). This page states no current figure, because it would go stale: the report is attached to each CI run as the `coverage` artifact and shown in the run summary.

## Supply chain

- No runtime dependencies: the package uses the Python standard library only. PyYAML is optional and loaded with `safe_load` only; engagement files always use the built-in parser.
- CI-only tooling (`coverage`) is installed with `--require-hashes` from `.github/requirements-ci.txt`.
- Every GitHub Action is pinned by full commit SHA. Workflows default to read-only tokens and checkouts do not persist credentials.
- OpenSSF Scorecard runs weekly and on each push to `main` (`.github/workflows/scorecard.yml`); results go to the repository's code scanning page.

## Checksums and signing

Two paths, which protect different things:

- **v0.1 report bundle** (`discover`, `prove`, `report`): Tallyward does not sign it. The bundle carries `SHA256SUMS` over every file in the output directory, including `manifest.json` with the hashes of cited source files. Signing that one file with cosign or your own PKI ([SIGNING.md](SIGNING.md)) covers the whole bundle; `sha256sum -c SHA256SUMS` checks it. The engagement approval digest makes edits after sign-off detectable; approver identity comes from signing the engagement file itself.
- **KEL evidence** (`scan`, `tallyward-scan`, `hub`, `package`): Tallyward signs it. Each bundle has an Ed25519 and an ML-DSA-65 signature, links to the previous bundle by hash, and verifies offline with the Apache-2.0 verifier. Auditor packages also carry a KEL signature over `SHA256SUMS`. Key handling and its limits are in [THREAT_MODEL.md](THREAT_MODEL.md).

## What an outside audit should still check

- The YAML subset parser and the JSON collectors under fuzzing, beyond the crafted cases in the suite.
- False-negative rates of the hidden-instruction heuristics on real skill and tool corpora.
- `authcheck` against real authorization servers and TLS endpoints, not only the local lab server.
- The finding-to-control mappings, which are maintainer judgment and say so.
- Release integrity once releases are cut. `.github/workflows/release.yml` builds the sdist and wheel, runs the tests, writes a CycloneDX SBOM of Tallyward itself and creates GitHub build-provenance attestations; no release has been cut yet, and PyPI publishing is switched off until trusted publishing is set up.
- CodeQL (`.github/workflows/codeql.yml`) and Dependabot version updates (`.github/dependabot.yml`) are configured in the repository; whether the scans run and their results appear depends on repository settings.
