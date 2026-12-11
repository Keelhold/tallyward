<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

# KEL stability, longevity and stewardship policy

Status: **draft 0.1**, 2026-12-11. Applies to every KEL version from 0.1 on.

KEL records are evidence. Evidence is read years after it is written, by people who did not write it, with
tools that did not exist when it was written. This policy says what KEL promises over that time, what it does
not promise, and how the promises are kept. The lessons behind it come from formats that lasted (Unicode's
stability policy, the SI redefinition of 2019, TCP/IP, PDF/A, RFC 4998 evidence records) and from ones that
broke their users (Python 2 to 3, STIX 1 to 2, crypto built in with no way to swap it).

## 1. Promises (normative)

1. **Meanings are frozen.** Once a field, record kind, namespace, algorithm id or signing purpose is
   published in a KEL version or in `REGISTRY.md`, its meaning never changes and its name is never reused for
   something else. A mistake is fixed by adding a new name and deprecating the old one.
2. **Add only.** New KEL versions may add optional fields, record kinds and algorithms. They do not remove or
   rename anything a published version defines.
3. **Old evidence stays checkable.** A conforming verifier for any later version MUST still verify every
   earlier version's bundles under that earlier version's rules (domain string, schema, algorithms), and
   report which version it used. `kel-0.1` bundles are verifiable today; this never ends.
4. **Everything cryptographic is labelled.** Every signature names its algorithm and key id; every digest
   names or implies its algorithm through a registered field name (for example `sha256`, `args_sha256`). No
   field depends on a fixed hash or signature size: sizes come from the algorithm table in `REGISTRY.md`.
5. **No silent downgrade.** A verifier never accepts a bundle with fewer or weaker signatures than its caller
   requires, and never treats "signature missing" the same as "signature present and valid". Missing,
   stripped and broken are three different results and MUST be reported as such.
6. **Self-contained checking.** A bundle plus this specification plus the producer's public keys (obtained
   separately) is enough to verify it, offline, with no network call and no Keelhold service.
7. **Signed, not locked.** KEL never encrypts the evidence layer. Confidential content is kept out of
   records (only hashes go in), so a record can be read and checked without a key that might be lost.
8. **Same answer everywhere.** Two conforming verifiers MUST give the same pass/fail result for the same
   inputs. The conformance vectors in `vectors/` define that result; a verifier that disagrees with a vector
   is not conforming.
9. **The licence only widens.** The KEL specification stays CC-BY-4.0 and the reference library, schemas,
   verifier and vectors stay Apache-2.0. They are never moved to a narrower licence (see `LICENSING.md`).

## 2. Cryptographic agility and the long-term plan

| Period | Required on every bundle | Notes |
|---|---|---|
| Now (KEL 0.2) | Ed25519 **and** ML-DSA-65 (FIPS 204) | hybrid: a forgery needs both broken |
| Planned (KEL 0.3) | as above, plus SLH-DSA (FIPS 205) allowed for long-lived root and renewal keys | hash-based, the conservative fallback; large signatures, so used for roots and renewals, not every record |
| 2030 onward | classical-only signatures are not enough on their own | follows NIST IR 8547 (classical signatures deprecated after 2030, disallowed after 2035) |
| Any time | add a registered algorithm by registry entry | no new KEL version needed to add an algorithm |

Algorithms are retired by marking them `deprecated` (still verified, warning shown) and later `historic`
(verified only inside a renewal chain that covered it while it was strong). They are never deleted from the
registry, so old evidence can always be explained.

## 3. Evidence renewal (keeping proof valid for decades)

Signatures and hashes weaken over time. A signature made with a broken algorithm proves nothing on its own,
because anyone can forge one later ("forge later"). KEL therefore follows the model of RFC 4998 (Evidence
Record Syntax): **renew the proof before the old cryptography weakens.**

- A **renewal statement** is an ordinary KEL bundle whose records list the digests (under a current, strong
  hash) of earlier bundles or of a transparency-log tree head that covers them, signed with current keys and
  logged in the transparency log.
- **Signature renewal** (the signing algorithm or key is weakening): re-sign a renewal statement over the old
  bundles' digests. The original data is not needed.
- **Hash renewal** (the hash is weakening): re-hash the original bundles under the new hash. The original data
  IS needed, so archives MUST keep the original bundles, not only digests.
- A renewal chain proves an old bundle existed, unchanged, at the time of the earliest renewal that covered it
  while all algorithms in the chain were still strong. Proof lasts only while the newest renewal is still
  strong: **renewal is an ongoing duty of whoever keeps the archive, not a one-time act.**
- Record kind `evidence_renewal` is reserved in `REGISTRY.md` for this; its exact fields are specified in
  KEL 0.3. Long-term archives SHOULD also follow ETSI TS 119 511 where EU preservation rules apply.

## 4. Versions and deprecation

- Version numbers are `MAJOR.MINOR`. Until 1.0, a minor version may add required fields **for new bundles
  only**; it never makes an older bundle fail.
- KEL 1.0 freezes the core: from then on, a new major version is only allowed for a change that cannot be
  made by adding, and both majors stay verifiable forever.
- Every change is announced with at least 12 months between "deprecated" and any default that refuses to
  produce the old form. Verification of the old form never stops.

## 5. Stewardship

- **Today:** Keelhold edits the specification in the open (public repository, public issues, changes recorded
  in `CHANGELOG.md`). Anyone may implement KEL without asking or paying.
- **Move to a neutral body** when either of these is true: a second, unrelated organisation ships a KEL
  producer or verifier in a product, or a regulator, audit body or insurer names KEL in published guidance.
  Candidates: a Linux Foundation project (for example under OpenSSF or the Agentic AI Foundation), OASIS, or
  an IETF document. The move transfers the specification, registry and vectors; the licence does not change.
- **What Keelhold keeps:** its trademarks, its own products, and the right to be one maintainer among others.
  The "KEL Verified" certification mark is owned by a separate body, never by a company that also sells
  certified products (see the KEL Verified programme draft).
- **Escrow:** every published version of this specification, the registry and the vectors is deposited in at
  least two independent public archives (for example Software Heritage and the Internet Archive), so KEL can
  be read even if every current steward is gone.
- **Independent implementations:** a version is called stable only when at least two verifiers written
  independently of each other (different code bases, ideally different languages) pass all vectors.

## 6. What KEL does not promise

- No algorithm is promised to stay secure for 100 years. Longevity comes from renewal (section 3), not from
  any one algorithm.
- Evidence outlives its producer only if someone keeps the original bundles and keeps renewing them. Storage
  media and archive operations are the archive's job, not the format's.
- A valid KEL chain proves who signed what, in what order, and that nothing was changed or removed since. It
  does not prove that what the producer recorded was true when recorded. Auditors still test that.
- A steward may not exist in 100 years. Escrow (section 5) is there so the format can still be read.
