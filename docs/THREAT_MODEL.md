<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->

# Threat model

Scope: Tallyward as it exists on `main`. That means the offline CLI (`discover`, `prove`, `pin`, `authcheck`,
`report`, `scan`, `tallyward-scan`), the export recipes, the KEL library and verifier, the hub, the auditor
package and the release pipeline. A hosted service does not exist yet, so multi-tenant threats are listed
only as future work. Method: STRIDE per component. Reviewed 2026-12-10; review again with every KEL format
change and before any hosted release.

Each threat has a **status**: *control* (built and tested, with the test named), *partial*, or *open* (not
handled; listed under "Open items").

## Assets

| Asset | Why it matters |
|---|---|
| KEL private signing keys (Ed25519 + ML-DSA-65) | Whoever holds them can create evidence that every verifier accepts. A stolen key would destroy trust in the product |
| Evidence bundles, evidence files, auditor packages | What auditors rely on; they describe the customer's AI estate and its weak points |
| Trust stores (`kel-trust`, `kel-public-keys`) | They decide which keys count for which producer |
| Customer exports and scan output | They show agents, owners, scopes and credentials metadata, and are sensitive |
| Engagement files and tokens supplied for `prove`/`authcheck` | They authorize probes against live systems |
| Release artifacts | Users install them; a tampered wheel runs on their machines |

## Trust boundaries

1. Files the tool reads (repositories, MCP configs, exports, CLI output, bundles, packages) are **untrusted
   input**.
2. The signing machine, which holds the private keys, is separate from the reader or auditor machine, which
   holds only public keys obtained out of band.
3. Network: only `prove` and `authcheck` send requests, and only to targets named in a signed-off engagement.
4. CI/CD: GitHub Actions builds and attests releases. The repository rules protect `main` and release tags.

## STRIDE by component

### KEL signer and keys (`tallyward/kel/core.py`: `keygen`, `load_signers`, `Signer`)

| Threat | STRIDE | Status and control |
|---|---|---|
| Private key file copied from disk | I, then S | *partial*. `keygen --passphrase-env` writes PKCS#8 encrypted keys, loaded with `KEL_KEY_PASSPHRASE` (`test_kel_v02.KeyHandlingTest.test_encrypted_keys_round_trip`). `key_file_warnings` flags unencrypted keys, POSIX group/other permissions, and Windows, where the 0600 mode means nothing. Unencrypted keys are still the default |
| Stolen key used to sign new or back-dated evidence | S, R | *control after detection*. A `revoked` list in key and trust files; a revoked key id is refused for **every** bundle, whatever its `issued_at` (`test_revoked_key_refused`, vector `attack-19`). Detection of theft itself is open |
| Key used long after it should have been rotated | S | *control*. `created`/`expires` key metadata. Bundles issued outside a key's validity are refused (`test_key_metadata_expired_and_not_yet_created`, vector `attack-18`). Rotation is manual |
| Key held by one person, no hardware protection | E | *open*. The `Signer` protocol (`alg`, `kid`, `sign`) lets a KMS or HSM signer replace file keys, but none is built |
| Signature moved to another algorithm, key, purpose or format version | T | *control*. The domain-separated signing message binds version, purpose, alg and kid (`test_algorithm_swap_fails`, `test_signature_cannot_move_between_versions`, vector `attack-09`) |
| One algorithm broken (classical or post-quantum) | T | *control*. Hybrid rule: both Ed25519 and ML-DSA-65 must verify (`test_missing_pq_signature_fails`, vector `attack-03`) |

### KEL verifier (`verify_bundle`, `verify_blob`, `verify_chain`, `python -m tallyward.kel.core`)

| Threat | STRIDE | Status and control |
|---|---|---|
| Forged or edited bundle accepted | T, S | *control*. Strict parsing (no duplicate keys, floats or NaN), unknown fields refused at every level, both signatures checked against keys trusted for the named producer (`tests/test_kel.py`, vectors `attack-01`..`attack-13`) |
| A producer's key signs as another producer | S | *control*. Each key is bound to one producer in the trust store (`test_wrong_producer_key_fails`, vector `attack-05`) |
| Downgrade to an older, weaker format | T | *control*. Each version has its own domain string. Outer and signed versions must match. `min_version` and `accept_versions` options; the replay guard refuses a lower version per stream (`test_replay_guard_refuses_version_downgrade_on_a_stream`, vector `sequence-03`) |
| Replay of an old bundle, or rollback to older evidence | T, R | *control* when the reader keeps state. `ReplayGuard` refuses a seen id, a reused id with new content, and anything older than the newest bundle on the stream (vectors `sequence-01`, `-02`, `-04`). A stateless single-file verify cannot detect replay; the hub and `--chain` can |
| Evidence deleted, withheld, forked or reordered | T, R | *control*. `verify_chain` reports missing links, restarts, forks, back-dating and reordering (`ChainTest`, vectors `chain-01`..`05`). The hub view, auditor package and `package-verify` show chain status (`test_deleted_bundle_breaks_the_chain`). Deleting the newest bundles (truncating the tail) is **not** detectable without an external anchor; see open items |
| Crafted input crashes the verifier or exhausts memory | D | *control*. 4 MiB input cap before parsing, 2000 records, 64 KiB data, nesting depth 32, and the verifier returns verdicts instead of raising (`test_oversize_bundle_rejected_before_parse`, `test_malformed_json`). No fuzzing yet |
| Wrong trust root (keys taken from inside a package) | S | *partial*. `VERIFY.md` and `package-verify` say that keys inside the zip are a convenience, and `package-verify --trust` uses keys you got out of band. Production key fingerprints are not published yet |
| Back-dated `issued_at` by a key holder | R | *open*. Only the key validity window and revocation limit it. Needs an external timestamp or transparency log |

### Hub and auditor package (`tallyward/tenx/hub.py`, `auditor.py`)

| Threat | STRIDE | Status and control |
|---|---|---|
| Stored bundle edited on disk after ingest | T | *control*. Stored bundles are re-verified on every view and dropped if changed (`test_tampered_store_is_dropped_from_view`) |
| Stored bundle deleted | T, R | *control*. The chain status turns BROKEN in the view, `INDEX.md` and `package-verify` (`test_deleted_bundle_breaks_the_chain`) |
| Zip slip, zip bomb or unlisted file in a package | T, D | *control*. Safe extraction (no absolute paths, `..` or drive letters; entry and size limits), every file must be in the signed `SHA256SUMS` (`test_package_tampering_detected`) |
| Hub state (`state.json`) deleted to allow replay | T | *open*. The replay state is a local file with no integrity protection |
| Reader trusts a misleading display (framework claims) | I | *partial*. Mappings are labelled as the producer's judgment, and ISO ids as unverified. `TW-LOG-01` no longer claims Art. 12 (`test_activity_check_is_not_an_art_12_claim`) |

### Collectors, parsers and export recipes (`collectors/`, `pin.py`, `openscan/exports.py`, `openscan/recipes.py`)

| Threat | STRIDE | Status and control |
|---|---|---|
| Scanned content executes (MCP server launched, code imported) | E | *control*. Read-only by design; tests plant configs whose commands would create a file (`tests/test_adversarial.py`) |
| Secrets copied into output | I | *control*. Env and header values are never stored; secret-like args are redacted (adversarial tests grep the output for planted secrets) |
| Recipes or scanner make network calls with customer credentials | I, E | *control*. Recipes only read files the customer's own CLI wrote; a test checks the module has no network or subprocess imports (`test_recipes_never_touch_the_network`) |
| Wrong field names give a false clean result | I | *open*. Export field names are unverified until tested on a real tenant. Each export records this, and owner and activity checks fail closed when a field is missing |
| Malformed or huge export exhausts memory | D | *partial*. 32 MiB export cap, and malformed fields become errors; no fuzzing yet |

### Probes (`prove`, `authcheck`)

| Threat | STRIDE | Status and control |
|---|---|---|
| Probing a system without authorization | E | *control*. Signed-off engagement gate (approver, digest, window, targets, budget), dry run by default, redirects to other hosts refused (`tests/test_engagement.py`, `tests/test_adversarial.py`) |
| Tokens leaked into evidence | I | *control*. Tokens come from env vars and appear only as a short hash prefix |

### Release pipeline (`.github/workflows/`)

| Threat | STRIDE | Status and control |
|---|---|---|
| Tampered build artifact | T | *control once releases are cut*. `release.yml` attests build provenance (GitHub artifact attestations, Sigstore) for the wheel, sdist and SBOM. Verify with `gh attestation verify <file> -R Keelhold/tallyward` |
| Compromised action or dependency in CI | T, E | *control*. Actions pinned by commit SHA, requirements hash-pinned (`--require-hashes`), read-only default tokens, no persisted checkout credentials. Dependabot proposes updates; CodeQL scans Python and workflow code |
| Leaked publishing token | S | *control*. No PyPI token exists. Publishing uses trusted publishing (OIDC) and is switched off until the owner configures it |

## Open items (top risks without a full control)

1. No KMS/HSM signer. Keys are files, and unencrypted is the default. Next step: a KMS `Signer` and encrypted
   keys by default.
2. KEL bundles outside the flight recorder have no default outside anchor, so truncation of the newest
   bundles and a back-dated `issued_at` cannot be detected. The flight recorder time-stamps its checkpoints
   with a public RFC 3161 authority by default ([FLIGHT_RECORDER.md](FLIGHT_RECORDER.md#outside-anchor)),
   which stops a key holder from rewriting a recorded run later without it showing. It does not stop split
   views: two histories time-stamped side by side. Next step: send checkpoints to the relying party or a
   public log.
3. Production signing-key fingerprints are not published, so readers have no out-of-band root yet.
4. The hub's replay state has no integrity protection.
5. Export field names are unverified against real tenants.
6. No fuzzing or property tests on `strict_loads`, `validate_statement`, the export normalizers or `miniyaml`.
7. Hosted service threats (tenant isolation, OAuth token storage, audit log) are not modelled because no
   hosted service exists.

## Key compromise runbook

1. Generate new keys: `tallyward kel keygen --keys NEW --passphrase-env KEL_PASS --valid-days 365`.
2. Add the old key ids to `revoked` in the producer's `kel-public-keys.json` (with `revoked_at` and `reason`),
   add the new keys, and publish the file through the same out-of-band channel as before.
3. Ask every reader to update their trust store (`tallyward hub trust-add`). From then on, every bundle
   signed with the old keys is refused, whatever its date.
4. Re-sign the evidence that is still needed with the new keys. Start a new chain on purpose with
   `--restart-chain`; verifiers will report the restart, and the restart is expected.
5. Record the incident in `CHANGELOG.md` and, if users are affected, in a security advisory.
