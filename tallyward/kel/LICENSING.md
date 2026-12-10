# KEL licensing note

**Today:** the KEL spec (`SPEC.md`), schema and reference verifier (`core.py`) are part of this repository and
are under this repository's existing licence (PolyForm Small Business 1.0.0, see `LICENSE`), with the CLA in
`CLA.md`. Nothing here changes that. The vendored copies in Keydue, agent-ledger and ai-vendor-kit stay under
each of those repositories' existing licences.

**Why this may need to change:** large vendors, auditors and standards bodies are unlikely to adopt a format
whose spec and verifier are under a small-business licence. Adoption may need an open licence for the spec
(e.g. CC-BY-4.0) and for the verifier (e.g. Apache-2.0), while the Tallyward platform stays PolyForm Small
Business + CLA.

**Decision needed from the owner, per repository:** any open licence for the KEL spec, the schema, the verifier
or the free CLI requires the owner's explicit yes for that specific repository. Until then, do not relicense,
do not copy KEL into a repository under a different licence, and do not submit it to OWASP or any other body.
Ownership stays with the owner in every option.
