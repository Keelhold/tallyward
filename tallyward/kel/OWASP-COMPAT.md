<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

# KEL and OWASP: compatibility note

Status: **unchecked alignment.** Written 2026-12-10 without reading the published OWASP agent control standard
text. Everything below must be checked against the published OWASP document before any claim of alignment is
made in public, in a sales conversation or in a standards contribution.

## What OWASP publishes, and how KEL relates

| OWASP work | What it defines | How KEL uses it |
|---|---|---|
| OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10, published 2025-12-09) | Risk categories | `frameworks.owasp_asi` holds these ids. Tallyward checks the ids and titles against the list in `mappings/controls.yaml` |
| OWASP GenAI agent control standard (announced September 2026) | Controls for agents | `frameworks.owasp_aics` is **reserved** for its control ids. It stays empty in every Keelhold producer until the ids are read from the published standard |

## Intended position

KEL is meant to **plug into** OWASP's control standard, not compete with it: the standard says *what* control
should exist; a KEL record is the signed, offline-checkable proof that a specific control *ran* at a specific
time with a specific result. The intended contribution is an "evidence annex": a way to point a KEL record at
an OWASP control id.

## Draft mapping procedure (to do once the standard is read)

1. Read the published standard; record its version, date and URL in `mappings/controls.yaml`.
2. For each Keelhold control id (e.g. `TW-OWN-01`, `TW-TOXIC-01`, `AL-LEDGER-01`), list the OWASP control ids
   it gives evidence for, with `basis: judgment` and a one-line rationale.
3. Only then populate `frameworks.owasp_aics` in producers, and add a test that every id exists in the
   vendored list.
4. If the standard defines its own evidence or attestation format, map KEL fields to it field by field and
   prefer adopting its names in KEL v0.2 over keeping ours.

## Open questions

- Does the standard define control ids that are stable enough to sign?
- Does it already specify an evidence format (in which case KEL should become a profile of it)?
- What licence does it use, and is KEL's spec licence compatible with an OWASP contribution
  (see LICENSING.md)?
