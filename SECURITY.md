# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately by email to **security@invictra.dev**. You can also use GitHub's private reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for security problems.

Include the version or commit, steps to reproduce, and the impact you expect. You should get an acknowledgement within 7 days. Fixes for confirmed issues are released as soon as practical, and reporters are credited unless they ask not to be.

A machine-readable contact file is in [`.well-known/security.txt`](.well-known/security.txt) (RFC 9116).

## Vulnerability disclosure policy

- **Timeline.** Acknowledgement within 7 days; a first assessment (confirmed or not, and severity) within 14 days; a fix or mitigation for confirmed issues targeted within 90 days. We agree a disclosure date with you, normally when the fix ships or 90 days after the report, whichever comes first. If an issue is being exploited, we may publish earlier, and we will tell you first.
- **Advisories.** Confirmed issues get a GitHub security advisory with a CVE where one applies. The fix is listed in [CHANGELOG.md](CHANGELOG.md).
- **Safe harbour.** We will not pursue or support legal action against research done in good faith under this policy. Good faith means you test only your own installation or systems you are authorized to test, avoid privacy violations and service disruption, do not keep or share data you did not need, and give us a reasonable time to fix the issue before you disclose it. If in doubt, ask first at security@invictra.dev.
- **No bounty.** This is a small project with no paid bug bounty. We credit you in the advisory and changelog.

## Supported versions

Only the latest release on `main` receives fixes while the project is pre-1.0. KEL bundles of every format version that the current verifier lists as supported (0.1 and 0.2) remain in scope.

## Signing keys

Keelhold has not yet published production KEL signing-key fingerprints. Until it does, treat any bundle that claims to be from `tallyward` as unverified unless you got the public keys directly from the person who ran the scan. If a KEL signing key is compromised, the producer adds its key ids to the `revoked` list in its `kel-public-keys.json`; verifiers then refuse every bundle signed with those keys, whatever the bundle's date (see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)).

## What counts as a vulnerability here

Tallyward makes specific safety promises (see "Safety model" in the README). Any way to break one of them is in scope, for example:

- a collector executing, importing or launching anything it reads, or following a symlink out of the scan root;
- a secret value from a scanned config ending up in any output file;
- `prove` sending a request without a valid, signed-off, in-window, in-budget engagement, or to a URL the engagement does not name;
- a crafted input file that causes code execution, path traversal on write, or unbounded resource use;
- a KEL bundle, key file, trust file or auditor package that the verifier accepts although it was forged, changed, replayed, rolled back, downgraded to an older version, signed with a revoked or expired key, or taken out of its hash chain, or any input that makes the verifier crash instead of returning a verdict (the conformance vectors in `tallyward/kel/vectors/` show the expected verdicts);
- the export recipes or the scanner making a network call or running a command.

Mapping disagreements (for example, a control you think is mapped wrongly) are not vulnerabilities; please open a normal issue.

## Using Tallyward safely

- Run `prove` only against systems you own or are authorized in writing to test. The engagement file records that authorization; it does not create it.
- Treat the output directory as sensitive: it describes your AI estate and where its weak points are.
