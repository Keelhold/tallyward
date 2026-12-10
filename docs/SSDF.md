<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

# Secure development: NIST SSDF (SP 800-218) self-assessment

Status: **self-assessment by the maintainer, 2026-12-10**. Not audited, not an attestation to any
government form. Practice ids are from NIST SP 800-218 version 1.1 (February 2022). The AI-specific notes use
NIST SP 800-218A (July 2024), the community profile for generative AI and dual-use foundation models; its
added and changed task ids are **not cited here** because they were not re-checked against the published
text for this page. "Partial" and "gap" are stated plainly.

Tallyward does not train, fine-tune or host AI models. Most SP 800-218A additions, which target model
producers (training data provenance, model weight protection, model evaluation), do not apply. What applies is
AI-assisted *development* of the code: see [AI_DEVELOPMENT.md](AI_DEVELOPMENT.md).

## Prepare the organization (PO)

| Practice | Status | Evidence |
|---|---|---|
| PO.1 Define security requirements for software development | Partial | safety model in the README and [SECURITY.md](../SECURITY.md); [THREAT_MODEL.md](THREAT_MODEL.md) lists the promises tests must hold; no separate written requirements document |
| PO.2 Implement roles and responsibilities | Partial | single maintainer; [CONTRIBUTING.md](../CONTRIBUTING.md) and [CLA.md](../CLA.md); no separation of duties yet |
| PO.3 Implement supporting toolchains | Met | CI ([`ci.yml`](../.github/workflows/ci.yml)), CodeQL, OpenSSF Scorecard, Dependabot, coverage gate, release workflow with SBOM and provenance |
| PO.4 Define and use criteria for software security checks | Met | required CI checks on `main`; coverage floor; `--fail-on` gates; tests that keep public claims honest (`tests/test_docs_claims.py`) |
| PO.5 Implement and maintain secure environments for development | Partial | GitHub-hosted runners, read-only workflow tokens, no persisted checkout credentials; developer workstation hardening is not documented |

## Protect the software (PS)

| Practice | Status | Evidence |
|---|---|---|
| PS.1 Protect all forms of code from unauthorized access and tampering | Partial | GitHub access control; branch rules on `main`; commit signing is not enforced |
| PS.2 Provide a mechanism for verifying software release integrity | Met (prepared) | [`release.yml`](../.github/workflows/release.yml): SHA256SUMS, CycloneDX SBOM, GitHub build-provenance attestations; KEL hybrid signatures for evidence. No release has been cut yet |
| PS.3 Archive and protect each software release | Partial | GitHub releases and attestations once tags exist; no separate archive |

## Produce well-secured software (PW)

| Practice | Status | Evidence |
|---|---|---|
| PW.1 Design software to meet security requirements and mitigate risks | Met | [THREAT_MODEL.md](THREAT_MODEL.md) (STRIDE per component); [DESIGN.md](DESIGN.md) |
| PW.2 Review the software design to verify compliance with requirements | Partial | threat model reviewed by the maintainer with each KEL format change; no independent design review |
| PW.4 Reuse existing, well-secured software when feasible | Met | standard library only at runtime; `cryptography` (optional) for Ed25519 and ML-DSA-65; no home-made cryptographic primitives |
| PW.5 Create source code by adhering to secure coding practices | Partial | strict parsers with size and depth limits, no shell execution in collectors, inputs to CI scripts via environment variables only; coding standard not written down |
| PW.6 Configure the compilation, interpreter and build processes to improve executable security | Met | hash-pinned build tooling (`--require-hashes`), `--no-isolation` builds from pinned inputs, actions pinned by commit SHA |
| PW.7 Review and/or analyze human-readable code to identify vulnerabilities | Partial | CodeQL (`security-extended`) on every pull request; review of AI-written changes, see [AI_DEVELOPMENT.md](AI_DEVELOPMENT.md); no second human reviewer |
| PW.8 Testing executable code to identify vulnerabilities | Met | adversarial tests, randomized parser tests (`tests/test_fuzz_kel.py`), KEL conformance vectors, structural validation of output formats (`tests/test_output_schemas.py`); fuzzing with a coverage-guided fuzzer is not set up |
| PW.9 Configure software to have secure settings by default | Met | probes dry-run by default and need a signed-off engagement; the MCP server is read-only and confined to `--root`; signing keys can be passphrase-encrypted |

## Respond to vulnerabilities (RV)

| Practice | Status | Evidence |
|---|---|---|
| RV.1 Identify and confirm vulnerabilities on an ongoing basis | Met | private reporting in [SECURITY.md](../SECURITY.md) and `.well-known/security.txt`; Dependabot; CodeQL weekly schedule |
| RV.2 Assess, prioritize and remediate vulnerabilities | Partial | process described in SECURITY.md; no published advisories yet |
| RV.3 Analyze vulnerabilities to identify their root causes | Partial | findings become regression tests (`tests/test_adversarial.py`); no formal root-cause records |

## AI-assisted development (SP 800-218A themes)

| Theme | How it is handled |
|---|---|
| Code produced with AI assistance is treated as untrusted until checked | every change runs the full test suite, CodeQL and the claims tests before it reaches `main` ([AI_DEVELOPMENT.md](AI_DEVELOPMENT.md)) |
| No secrets or customer data given to AI tools | test fixtures are synthetic and say so; no credentials are stored in the repository |
| Provenance of AI-written changes | commits made with an AI assistant carry a `Co-Authored-By` trailer naming it |
| Model and dataset protection (model producers) | not applicable: Tallyward trains and hosts no model |
