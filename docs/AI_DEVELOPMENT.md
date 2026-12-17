<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->
<!-- Copyright (c) 2026 S.V., trading as Invictra -->

# AI-assisted development: disclosure and controls

**Most of Tallyward's code, tests and documentation were written with an AI coding assistant** (Anthropic's
Claude, used through Claude Code), directed by the maintainer. This page says how, and what keeps the result
honest. It is a disclosure, not a certification.

## How the work is done

- The maintainer sets the goals and the rules (licensing, what may be claimed, what needs an owner decision)
  and approves what is merged to `main`.
- The assistant writes code, tests and documents on a branch, runs the tests locally, opens a pull request and
  waits for CI before anything reaches `main`.
- This page discloses the assistant's part for the project as a whole, not commit by commit: treat any change as
  AI-assisted unless it says otherwise.
- Every AI-written change meets the same gates as any other change: it reaches `main` only after the tests,
  security scans and checks below pass.

## Controls

| Risk with AI-written code | Control |
|---|---|
| Code that looks right but is wrong | unit, adversarial and randomized tests; KEL conformance vectors with known answers; RFC 6962 known-answer roots for the transparency log; CI on Python 3.10 and 3.12 plus a line and branch coverage floor that fails the build (`--fail-under=85` in `.github/workflows/ci.yml`) |
| Security bugs | CodeQL (`security-extended`) on every pull request and weekly; OpenSSF Scorecard; strict parsers with size and depth limits; a threat model per component ([THREAT_MODEL.md](THREAT_MODEL.md)) |
| Invented facts in documents (standards ids, vendor APIs, counts) | ids not checked against the published text are marked "unverified"; vendor payload fields that were not confirmed are listed as such ([VANTA.md](VANTA.md), [MAPPING_PACKS.md](MAPPING_PACKS.md)); `tests/test_docs_claims.py` fails on stated test counts, stale statements, versions that differ from the code and broken links |
| Over-claiming compliance | mappings say `basis: judgment`; coverage levels are full, partial, evidence-only or not covered, and checks that do not verify a requirement are not mapped to it (for example, recorded activity is not mapped to EU AI Act Art. 12) |
| Supply-chain additions the assistant suggests | no runtime dependencies; CI tooling is hash-pinned; actions are pinned by commit SHA; Dependabot proposes updates as reviewable pull requests |
| Secrets or personal data sent to the assistant | fixtures are synthetic and labelled; no credentials in the repository; integrations read secrets from the environment only |
| Licence contamination | SPDX header on every source file, checked by `tests/test_licensing.py`; open parts may import only open parts |

## Limits

- Tests show the presence of bugs, not their absence; an outside review is still listed as open in
  [HOW_CLAIMS_ARE_TESTED.md](HOW_CLAIMS_ARE_TESTED.md).
- The assistant can be wrong about external facts it could not check online; such facts are marked where they
  appear.

See also [SSDF.md](SSDF.md) for the NIST SP 800-218 self-assessment.
