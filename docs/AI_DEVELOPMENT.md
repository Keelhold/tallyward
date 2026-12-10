<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

# AI-assisted development: disclosure and controls

**Most of Tallyward's code, tests and documentation were written with an AI coding assistant** (Anthropic's
Claude, used through Claude Code), directed by the maintainer. This page says how, and what keeps the result
honest. It is a disclosure, not a certification.

## How the work is done

- The maintainer sets the goals and the rules (licensing, what may be claimed, what needs an owner decision)
  and approves what is merged to `main`.
- The assistant writes code, tests and documents on a branch, runs the tests locally, opens a pull request and
  waits for CI before anything reaches `main`.
- Commits made with the assistant carry a `Co-Authored-By` trailer that names it, so the history shows which
  changes were AI-assisted.
- Line-by-line human review of every AI-written change is **not** guaranteed. The controls below are what we
  rely on instead, and they are the reason this page exists.

## Controls

| Risk with AI-written code | Control |
|---|---|
| Code that looks right but is wrong | unit, adversarial and randomized tests; KEL conformance vectors with known answers; RFC 6962 known-answer roots for the transparency log; CI on Python 3.10 and 3.12 plus an 85 % line and branch coverage floor |
| Security bugs | CodeQL (`security-extended`) on every pull request and weekly; OpenSSF Scorecard; strict parsers with size and depth limits; a threat model per component ([THREAT_MODEL.md](THREAT_MODEL.md)) |
| Invented facts in documents (standards ids, vendor APIs, counts) | ids not checked against the published text are marked "unverified"; vendor payload fields that were not confirmed are listed as such ([VANTA.md](VANTA.md), [MAPPING_PACKS.md](MAPPING_PACKS.md)); `tests/test_docs_claims.py` fails on stated test counts, stale statements, versions that differ from the code and broken links |
| Over-claiming compliance | mappings say `basis: judgment`; coverage levels are full, partial, evidence-only or not covered, and checks that do not verify a requirement are not mapped to it (for example, recorded activity is not mapped to EU AI Act Art. 12) |
| Supply-chain additions the assistant suggests | no runtime dependencies; CI tooling is hash-pinned; actions are pinned by commit SHA; Dependabot proposes updates as reviewable pull requests |
| Secrets or personal data sent to the assistant | fixtures are synthetic and labelled; no credentials in the repository; integrations read secrets from the environment only |
| Licence contamination | SPDX header on every source file, checked by `tests/test_licensing.py`; open parts may import only open parts |

## Limits

- One maintainer. There is no second human reviewer and no separation of duties yet.
- Tests show the presence of bugs, not their absence; an outside review is still listed as open in
  [ASSURANCE.md](ASSURANCE.md).
- The assistant can be wrong about external facts it could not check online; such facts are marked where they
  appear.

See also [SSDF.md](SSDF.md) for the NIST SP 800-218 self-assessment.
