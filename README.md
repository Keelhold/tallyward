# Tallyward

<!-- mcp-name: io.github.Keelhold/tallyward -->

Tallyward records what an AI agent, bot or script did as signed receipts that anyone can check offline with your
public key.

Each action becomes a receipt signed with Ed25519 and chained to the one before it. Every 256 receipts, every 5
seconds and at the end of a run, the recorder signs a Merkle checkpoint over all receipts so far with Ed25519 and
ML-DSA-65. By default it also sends the hash of the latest checkpoint to a public RFC 3161 time-stamp authority
(DigiCert, then Sectigo if DigiCert fails). The authority's signed time shows the run existed in that form by then;
if the key holder rewrites it later, the rewrite can only carry a later time.

## Quickstart

```sh
pip install "tallyward[kel]"
tallyward-recorder keygen --keys keys --producer me
tallyward-record --store runs/demo --keys keys --producer me --actor my-agent --actor-type ai_agent --seal -- python my_agent.py
tallyward-recorder export --store runs/demo --keys keys --producer me --out proof
tallyward-recorder verify --trust keys/kel-public-keys.json proof
```

The last command prints (run id shortened):

```text
OK   proof: run fr-f73b... from me: 4 entries, 4 under 2 hybrid-signed checkpoint(s), sealed=True, KEL bundles 1, time-stamps 2
     anchored at 2026-12-13T16:19:10Z by DigiCert SHA256 RSA4096 Timestamp Responder 2026 1 (RFC 3161): entries 0-3 existed in this form by then; a history rewritten later, even by the key holder, cannot carry this time
```

Time-stamping by default is not in 0.3.0 on PyPI yet; to try it now, install from this repository with
`pip install "tallyward[kel] @ git+https://github.com/Keelhold/tallyward"`. Add `--no-anchor` to record without
network access; `verify` then says `not anchored: history could have been rewritten by the key holder`.

Wrapping a command records when it started and its result, not each tool call inside it. Per-call receipts come
from the Claude Code hook, the MCP stdio proxy, the browser gateway or the Python API. Those, the signer process
and the bundle format are in [docs/FLIGHT_RECORDER.md](docs/FLIGHT_RECORDER.md). The KEL bundles in an export are
valid for 365 days; to check an older export, verify with `--at <time>`.

## What it proves and what it does not

It proves, to anyone with your public key:

- no receipt was edited, removed, reordered or inserted after it was signed, and the end of a sealed run was not
  cut off;
- with an anchor: the receipts up to the anchored checkpoint existed in this form at the time the time-stamp
  authority signed. A history rewritten later, even by the key holder, carries a later time or none.

It does not prove:

- that the record is complete or true. The recorder sees only what passes through it, and whoever holds the key
  can record a false history as it happens;
- which history is real if the key holder ran two at once and had both time-stamped. A time-stamp authority does
  not publish what it signs. Sending checkpoints to the people who rely on them covers this; it is not built in;
- anything after the last anchor, or about runs recorded with `--no-anchor`;
- that an in-process hook saw everything: a compromised process can skip it. Each receipt says how it was
  captured (`intercepted`, `observed` or `reported`).

Run the signer as a separate OS account (`tallyward-recorder serve`) so the agent never holds the key. Threat
model: [docs/FLIGHT_RECORDER.md](docs/FLIGHT_RECORDER.md#threat-model), the outside anchor in detail:
[docs/FLIGHT_RECORDER.md](docs/FLIGHT_RECORDER.md#outside-anchor), and the wider
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

Status: v0.3.0 (see [CHANGELOG.md](CHANGELOG.md)), pre-1.0. Python 3.10+; the recorder needs `cryptography>=44`
(the `kel` extra).

## License

The recorder (`tallyward/recorder/`), its verifier and the KEL receipt format (`tallyward/kel/`) are Apache-2.0;
the KEL specification text is CC-BY-4.0. Most of the rest of the repository is source-available under the
PolyForm Small Business License 1.0.0 (free for companies under 100 people and USD 1M revenue), and contributions
to those parts are under a [CLA](CLA.md). Tallyward as a whole is not open source. [LICENSING.md](LICENSING.md)
lists the license of each file. The KEL specification, schema, test vectors and verifier will never be moved to a
narrower license.

## More

- [docs/GOVERNANCE.md](docs/GOVERNANCE.md): the rest of Tallyward. AI inventory from evidence, pinning, consented
  probes, MCP authorization checks, reports, the prototype features and the AI Agent Governance Index.
- [tallyward/kel/SPEC.md](tallyward/kel/SPEC.md): the receipt format.
- [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and
  design notes in [docs/DESIGN.md](docs/DESIGN.md).

Copyright S.V., trading as Invictra.
