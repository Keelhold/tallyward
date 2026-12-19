<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->

# Human review of readiness reports (`tallyward review`)

A readiness report is signed by a person, with a short opinion in their own words, or sealed under a policy the
owner signed until a person reviews it, so a reader knows who stands behind it. The evidence itself is never edited by hand: the scan's KEL bundle is signed by
the system key when it is produced, and a review only adds signatures on top.

The formats follow the human sign-off and sample review profiles of the Agent Evidence Bundle spec
([agent-evidence-bundle SPEC sections 17 and 18](https://github.com/Keelhold/agent-evidence-bundle/blob/main/SPEC.md)),
applied to a readiness report instead of an `.aeb` file.

## What one signature covers

The **report root** is an RFC 9162 Merkle root over one leaf per KEL evidence record (canonical JSON) and one
leaf for the report body (canonical JSON of the report without its `signoffs`). A reviewer signs an approval
over that root and the report's conclusion, so one signature covers every record and the report text. Change
anything later (a record, a number, a fix) and `tallyward review verify` fails with `E_SIGNOFF`.

**Batches.** `tallyward review sign` approves every waiting report you pick with one signature: the signature
covers a Merkle tree over the reports' items (id, root, conclusion, opinion), and each report keeps its own item
and inclusion path, so each one still verifies on its own.

## The review folder

```
tallyward-review/
  trust.json        reviewers (owner, partner) with their public keys, the system key, policy revocations and
                    conflict-of-interest declarations; share it with everyone who verifies
  queue/            reports waiting for review
  approved/         reports with their sign-offs
  opinions/         each report's opinion, in the reviewer's words, until it is signed
  audio/            voice notes, named by SHA-256
  policies/         signed delegation policies
  samples/          weekly sample draws and signed sample reviews
```

A report moves from `queue/` to `approved/` only after the approved copy is written; trust and report files
are replaced atomically. Nothing is deleted.

## Workflow

```
tallyward review enroll  --key dana.pem --hint dana --role owner --name "Dana Reyes" --id reviewer:dana
tallyward review enroll  --key system.pem --hint system --role machine
tallyward review declare --key dana.pem --hint dana [--client acme=former-employer ...]
tallyward review kel-trust kel-public-keys.json         # producer keys the scan evidence must verify against
tallyward review add     <scan-dir> --kel-trust kel-public-keys.json [--custom-scope "board pack"]
tallyward review queue   [--html queue.html]          # one page: risk flags, what changed since last approved
tallyward review outline <id>                          # headings and facts; never opinion text
tallyward review opinion <id> --by dana --text "..."   # or --text-file transcript.txt --voice note.m4a
tallyward review sign    --key dana.pem --hint dana [ids]  # one signature for the whole batch
tallyward review verify  <id> [--html r.html --md r.md]
```

## Rules

- **A machine key cannot sign a human approval** (`E_SIGNOFF_MACHINE`). A key not in `trust.json`, or a
  reviewer's key used for someone else's approval, fails (`E_SIGNOFF_KEY`).
- **The opinion is always a person's.** A human sign-off must carry an opinion written by the reviewer who signs
  it (`E_OPINION`). The tool may suggest an outline (what we looked at, what worries us, what to fix first) with
  facts from the report, but it never writes opinion text. A voice note's SHA-256 goes into the signed item and
  the text is labelled "transcribed from voice, reviewed by <name>". Transcription itself is not built in: the
  reviewer brings the transcript (from any tool) and reviews it before saving.
- **Conflicts of interest.** Each reviewer signs a declaration of the clients they have a relationship with
  (an empty list is a declaration too). Nobody may sign before declaring, and nobody may sign for a client they
  declared (`E_COI`). A declaration must exist at or before the sign-off, and a client named in any of the
  reviewer's declarations, earlier or later, blocks them: the sign-off time is the signer's claim, so it cannot
  be used to slip in before a declaration.
- **One key, one person.** A public key is enrolled under one hint only, and a reviewer id with one key only
  (`E_TRUST`), so one person never counts as two signers, and a reviewer's key is never also the system key.
- **Delegation policy, signed by two people.** The owner signs a policy (`tallyward review policy`): which clients,
  finding classes (routine readiness, not custom scope), risk up to medium at most, and an expiry (default 90 days),
  naming the system key that may seal under it. A second enrolled reviewer, not the owner, co-signs it
  (`tallyward review cosign <policy-id>`); until then the policy is not in force. `tallyward review seal` seals queued reports it covers; the rest
  stay in the queue with the reason (high or critical risk, new client, custom scope, or scan evidence that does
  not verify against the KEL keys set with `tallyward review kel-trust`). The evidence is verified again every
  time, as of the bundle's issue time; the report's own `evidence.verified` flag is never trusted. The verifier shows
  "sealed under policy P (signed by <owner>, expires ...)". Policy-sealed reports still wait for a person's opinion
  and appear in the queue as "opinion pending". Expired, revoked (`tallyward review revoke`, one signed record
  appended to `trust.json`) and out-of-scope use fail (`E_POLICY_EXPIRED`, `E_POLICY_REVOKED`,
  `E_POLICY_SCOPE`). Revocation is absolute: once a policy is revoked, every seal under it fails, including
  ones dated earlier, because a seal's time is chosen by the key that made it. Re-seal or review those reports.
  The verifier also recomputes the risk, classes, client and conclusion from the report and rejects a sign-off
  whose signed values differ.
- **Random sampling from a proof log.** `tallyward review sample --period 2026-W51 --log prooflog.jsonl
  --date 2026-12-21` draws the week's sample of policy-sealed reports. The proof log is JSONL, one block per line,
  each with a `date` and a `hash`. The seed is the head hash of the first block dated after the week closes (any
  other date fails with `E_SAMPLE_SEED`), and the sample is the reports with the lowest SHA-256(head, newline,
  report id), so the draw cannot be picked after the fact by whoever reviews it. See Limits for what this does not
  stop. After reading them, the reviewer signs the sample review with
  `--result <id>=ok|issue:note` for each; `tallyward review verify --sample samples/2026-W51.json --log ...`
  checks the signature, the draw and the seed (`--log` is required), and rebuilds the population from the review folder to catch a
  sealed report left out of it.

## Signers: local key now, passkey or hardware key later

A signer is anything with two members: `hint` (the key's name in `trust.json`) and `sign(message) -> bytes`,
where `message` is the DSSE pre-authentication encoding of the statement. `LocalEd25519Signer` (a PEM file) is
the only one built. A passkey (WebAuthn) or hardware key does not sign the message directly: it signs
`authenticatorData || SHA-256(clientDataJSON)`, with the challenge inside `clientDataJSON`. To add one:

1. use the SHA-256 of the DSSE encoding as the WebAuthn challenge;
2. store `authenticatorData`, `clientDataJSON` and the signature in the sign-off's `signatures` entry;
3. in `trust.json`, give the reviewer key a type (`webauthn-es256`) and its credential id and relying-party id;
4. in the verifier, rebuild the signed bytes, check the challenge equals the digest, the RP id hash and the
   user-presence and user-verification flags, then the ES256 signature.

None of that exists yet; sign-off files would gain those fields in a new format version.

## Limits

- The sign-off `time` is the signer's claim. Revocation and conflicts no longer depend on it, but expiry does: a
  system key that is not revoked could backdate a seal into its policy's window. Revoke a policy whenever its key
  is retired or exposed.
- Without the review folder, a sample review proves only that the sample was drawn from the population it lists.
- The sample is only as fair as the proof log. Whoever writes the log could try several heads before publishing
  one, and whoever holds the system key could seal extra reports, dated inside the week, after seeing the head, to
  push a report out of the sample. Use a log that is published or anchored outside the operator's control, and
  read the sample with that in mind until the week's sealed ids are committed to the log before the seed block.
- A policy seal relies on the report's record that its evidence verified when queued; it does not verify the KEL
  bundle again. Run `tallyward kel verify` on the scan with keys obtained independently to check it yourself.
- Revocations and declarations reach a verifier only through the `trust.json` it is given.
- The review folder must be writable only by the operator. A report placed in `queue/` is taken at its word,
  including its risk, client and whether its evidence verified, and a report deleted from `approved/` before a
  draw is missing from the population the verifier rebuilds.
