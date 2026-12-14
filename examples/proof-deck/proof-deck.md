# Proof deck: acme-demo ●`3a062ae7`

Prepared for a customer security review. Every figure carries a seal that names the file in the signed scan it was read from and that file's SHA-256, so you can recount it and verify the bundle yourself; anything without a seal is wording, or a claim marked as such.

Organisation: acme-demo ●`3a062ae7`. Data as of 2026-12-10 ●`3a062ae7`. Bundle kel-da03dab83fcaf437019eec3b5dc2f060 ●`ee374d76`, issued 2026-12-10T19:04:04Z ●`ee374d76`.

> **Checked only against keys shipped in the scan folder, not independent proof. Get the company's public keys separately and run the verifier with them.**

● sealed (short SHA-256 of the source file beside the mark; the seal index names the path of the value in that file). This file is not signed: a seal is proof only once you recount the value and run the verifier. ○ claim, not proved. _absent_: no value in the source, nothing sealed.

> This deck is indicative. It is not an audit opinion and no auditor has accepted it. The deck file itself is not signed. A seal names the scan file a figure was read from and that file's SHA-256, so a reviewer can recount the figure in that file and run the verifier on the signed KEL bundle that covers it; it is proof only once they do. A seal does not show that the exports were complete or that the platform configuration is right. Statements marked "claim, not proved" are the company's own word.

<sub>bundle sha256 `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` - slide 1 of 11</sub>

---

## What AI we run

Counted from the AI bill of materials the scan wrote \(aibom.json\).

- AI assets: 40 ●`3a062ae7`
- Agents: 15 ●`3a062ae7`
- Models: 8 ●`3a062ae7`
- Platforms: 6 ●`3a062ae7` (azure\_ai ●`3a062ae7`, bedrock ●`3a062ae7`, entra ●`3a062ae7`, github ●`3a062ae7`, okta ●`3a062ae7`, vertex ●`3a062ae7`)
- Other: mcp\_server 5 ●`3a062ae7`
- Other: tool 8 ●`3a062ae7`
- Other: vendor 4 ●`3a062ae7`

<sub>bundle sha256 `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` - slide 2 of 11</sub>

---

## Who answers for each agent

Agents without an active human owner, and ghost-agent candidates from the agent graph \(graph.json\): no active owner, a grant or sign-in unused for ninety days or more, and a broad grant.

- Agents without an active owner: 6 ●`3a062ae7` of 15 ●`3a062ae7`
- Ghost-agent candidates: 3 ●`2e1b9998`

| Ghost-agent candidate | Agent id | Platform | Owner status |
|---|---|---|---|
| Finance reconciliation agent ●`2e1b9998` | entra:agent:finance-recon ●`2e1b9998` | entra ●`2e1b9998` | departed ●`3a062ae7` |
| release-notes ●`2e1b9998` | github:agent:acme/release-tools/release-notes ●`2e1b9998` | github ●`2e1b9998` | departed ●`3a062ae7` |
| Contract review bot ●`2e1b9998` | okta:agent:contract-review-bot ●`2e1b9998` | okta ●`2e1b9998` | unknown ●`3a062ae7` |

<sub>bundle sha256 `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` - slide 3 of 11</sub>

---

## What the scan found

Toxic-combination findings from the agent graph \(graph.json\), by severity.

- Findings in total: 16 ●`2e1b9998`
- critical: 3 ●`2e1b9998`
- high: 7 ●`2e1b9998`
- medium: 6 ●`2e1b9998`
- low: 0 ●`2e1b9998`

<sub>bundle sha256 `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` - slide 4 of 11</sub>

---

## How the controls came out

Results as signed in the evidence bundle. The deck checked controls.json against these signed records before building.

9 ●`ee374d76` of 11 ●`ee374d76` controls fail.

| Control | Result | Severity | Summary |
|---|---|---|---|
| TW-TOXIC-01 ●`ee374d76` | fail ●`ee374d76` | critical ●`ee374d76` | 3 agent\(s\) fail: GHOST\_AGENT\_CANDIDATE ●`ee374d76` |
| TW-DATA-01 ●`ee374d76` | fail ●`ee374d76` | high ●`ee374d76` | 3 agent\(s\) fail: SENSITIVE\_DATA\_TO\_EXTERNAL\_TOOL ●`ee374d76` |
| TW-EXEC-01 ●`ee374d76` | fail ●`ee374d76` | high ●`ee374d76` | 1 agent\(s\) fail: CODE\_EXEC\_WITHOUT\_APPROVAL ●`ee374d76` |
| TW-MEM-01 ●`ee374d76` | fail ●`ee374d76` | high ●`ee374d76` | 1 agent\(s\) fail: MEMORY\_WRITTEN\_FROM\_EXTERNAL ●`ee374d76` |
| TW-OWN-01 ●`ee374d76` | fail ●`ee374d76` | high ●`ee374d76` | 9 of 15 agents have an active owner ●`ee374d76` |
| TW-SUPPLY-01 ●`ee374d76` | fail ●`ee374d76` | high ●`ee374d76` | 2 agent\(s\) fail: UNVERIFIED\_MCP\_WITH\_WRITE ●`ee374d76` |
| TW-A2A-01 ●`ee374d76` | fail ●`ee374d76` | medium ●`ee374d76` | 1 agent\(s\) fail: UNAUTHENTICATED\_AGENT\_DELEGATION ●`ee374d76` |
| TW-CRED-01 ●`ee374d76` | fail ●`ee374d76` | medium ●`ee374d76` | 2 agent\(s\) fail: SHARED\_AGENT\_CREDENTIAL ●`ee374d76` |
| TW-PRIV-01 ●`ee374d76` | fail ●`ee374d76` | medium ●`ee374d76` | 3 agent\(s\) hold OAuth grants unused for 90+ days ●`ee374d76` |
| TW-INV-01 ●`ee374d76` | pass ●`ee374d76` | none ●`ee374d76` | 40 AI assets across 6 platform\(s\) ●`ee374d76` |
| TW-LOG-01 ●`ee374d76` | pass ●`ee374d76` | none ●`ee374d76` | 15 of 15 agents have recorded activity ●`ee374d76` |

<sub>bundle sha256 `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` - slide 5 of 11</sub>

---

## Where the risk concentrates

The highest-severity findings. Blast radius is the scan's additive score for what an agent can touch and how little anyone watches it.

| Finding | Severity | Agent | Blast radius |
|---|---|---|---|
| Ghost agent candidate ●`2e1b9998` | critical ●`2e1b9998` | Finance reconciliation agent ●`2e1b9998` | 13 ●`2e1b9998` |
| Ghost agent candidate ●`2e1b9998` | critical ●`2e1b9998` | release-notes ●`2e1b9998` | 13 ●`2e1b9998` |
| Ghost agent candidate ●`2e1b9998` | critical ●`2e1b9998` | Contract review bot ●`2e1b9998` | 13 ●`2e1b9998` |
| Sensitive data reachable by an external tool ●`2e1b9998` | high ●`2e1b9998` | Finance reconciliation agent ●`2e1b9998` | 13 ●`2e1b9998` |
| Unverified MCP server on an agent that can write ●`2e1b9998` | high ●`2e1b9998` | release-notes ●`2e1b9998` | 13 ●`2e1b9998` |

Out of 16 ●`2e1b9998` findings in the graph.

<sub>bundle sha256 `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` - slide 6 of 11</sub>

---

## Top fixes

Failing controls ranked by severity, then blast radius, then the number of assets affected. The fix text is Tallyward guidance, not a finding.

1. **TW-TOXIC-01 ●`ee374d76`** No ghost-agent candidates \(no owner + stale OAuth/sign-in + broad grant\) ●`ee374d76` (critical ●`ee374d76`, 3 ●`ee374d76` asset(s) affected). Guidance: For each ghost-agent candidate confirm it should exist, then revoke its grants or assign an owner and narrow its scopes.
1. **TW-OWN-01 ●`ee374d76`** Every agent has an active human owner ●`ee374d76` (high ●`ee374d76`, 6 ●`ee374d76` asset(s) affected). Guidance: Assign an active human owner to each listed agent in its platform; disable agents nobody claims.
1. **TW-DATA-01 ●`ee374d76`** Agents that handle sensitive data cannot call tools outside the organisation ●`ee374d76` (high ●`ee374d76`, 3 ●`ee374d76` asset(s) affected). Guidance: Block tools outside the organisation for agents that handle sensitive data, or route them through an approved gateway.
1. **TW-SUPPLY-01 ●`ee374d76`** MCP servers used by agents that can write are pinned or verified ●`ee374d76` (high ●`ee374d76`, 2 ●`ee374d76` asset(s) affected). Guidance: Pin or verify the MCP servers used by agents that can write \(\`tallyward pin\`\), or remove them.
1. **TW-EXEC-01 ●`ee374d76`** Agents that can run code require human approval ●`ee374d76` (high ●`ee374d76`, 1 ●`ee374d76` asset(s) affected). Guidance: Require human approval before these agents run code.

<sub>bundle sha256 `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` - slide 7 of 11</sub>

---

## What we declare ourselves

Statements the company makes on its own word. They carry no seal and change no figure in this deck.

- ○ "Every production AI agent is reviewed each quarter by the AI governance group." (declared by Acme Fabrication \(demo\) security team, 2026-12-10) - **claim, not proved**
- ○ "Agents that handle financial data run only in our EU tenant." (declared by Acme Fabrication \(demo\) CISO, 2026-12-10) - **claim, not proved**

<sub>bundle sha256 `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` - slide 8 of 11</sub>

---

## What you can check in ten minutes

No account and no network: the free Apache-2.0 verifier, the scan folder and the company's public keys, obtained separately.

1. Get kel-public-keys.json from the company through another channel than this deck and the scan folder; its key ids must be the signer key ids on the last slide.
2. Hash the bundle file bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json ●`ee374d76`: it must be ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a ●`ee374d76`.
3. Run the free verifier from the scan folder, with the path of those keys in place of the placeholder:

   ```
   python -m tallyward.kel.core bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json --trust <keys-you-got-from-the-company-separately> --evidence evidence/ --require-evidence --at 2026-12-10T20:00:00Z
   ```

4. Hash aibom.json and graph.json: 3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3 ●`ee374d76` and 2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422 ●`ee374d76`.
5. Pick a figure, find its seal below and recount it at the path named in the named file.

<sub>bundle sha256 `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` - slide 9 of 11</sub>

---

## Sources and seal index

Every seal in this deck, the file it was read from, and the full SHA-256 of each source.

| Source file | Full SHA-256 | Covered by |
|---|---|---|
| `aibom.json` | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` | SHA-256 equals the evidence reference signed into every record \(each record checked\) |
| `graph.json` | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` | SHA-256 equals the evidence reference signed into every record \(each record checked\) |
| `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` | the signed KEL bundle itself \(signatures verified\) |

| Seal | Fact | Value | Source | Where | Source SHA-256 |
|---|---|---|---|---|---|
| F01 | Organisation | acme-demo | `aibom.json` | org | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F02 | Data as of | 2026-12-10 | `aibom.json` | as\_of | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F03 | Bundle id | kel-da03dab83fcaf437019eec3b5dc2f060 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.bundle\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F04 | Bundle issued | 2026-12-10T19:04:04Z | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.issued\_at | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F05 | AI assets in the inventory | 40 | `aibom.json` | assets\[\] \(count\) | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F06 | Agents | 15 | `aibom.json` | assets\[kind="agent"\] \(count\) | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F07 | Models | 8 | `aibom.json` | assets\[kind="model"\] \(count\) | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F08 | Platforms | 6 | `aibom.json` | distinct assets\[\].platform \(count\) | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F09 | Other assets: mcp\_server | mcp\_server | `aibom.json` | assets\[kind="mcp\_server"\].kind | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F10 | Other assets: mcp\_server \(count\) | 5 | `aibom.json` | assets\[kind="mcp\_server"\] \(count\) | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F11 | Other assets: tool | tool | `aibom.json` | assets\[kind="tool"\].kind | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F12 | Other assets: tool \(count\) | 8 | `aibom.json` | assets\[kind="tool"\] \(count\) | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F13 | Other assets: vendor | vendor | `aibom.json` | assets\[kind="vendor"\].kind | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F14 | Other assets: vendor \(count\) | 4 | `aibom.json` | assets\[kind="vendor"\] \(count\) | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F15 | Platform | azure\_ai | `aibom.json` | assets\[platform="azure\_ai"\].platform | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F16 | Platform | bedrock | `aibom.json` | assets\[platform="bedrock"\].platform | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F17 | Platform | entra | `aibom.json` | assets\[platform="entra"\].platform | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F18 | Platform | github | `aibom.json` | assets\[platform="github"\].platform | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F19 | Platform | okta | `aibom.json` | assets\[platform="okta"\].platform | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F20 | Platform | vertex | `aibom.json` | assets\[platform="vertex"\].platform | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F21 | Agents without an active owner | 6 | `aibom.json` | assets\[kind="agent",owner\_status\!="active"\] \(count\) | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F22 | Ghost-agent candidates | 3 | `graph.json` | distinct ghost\_agent\_candidates\[\] \(count\) | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F23 | Ghost-agent candidate | Finance reconciliation agent | `graph.json` | nodes\[id="entra:agent:finance-recon"\].name | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F24 | Ghost-agent candidate id | entra:agent:finance-recon | `graph.json` | ghost\_agent\_candidates\[="entra:agent:finance-recon"\] | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F25 | Ghost-agent candidate platform | entra | `graph.json` | nodes\[id="entra:agent:finance-recon"\].platform | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F26 | Ghost-agent candidate owner status | departed | `aibom.json` | assets\[id="entra:agent:finance-recon"\].owner\_status | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F27 | Ghost-agent candidate | release-notes | `graph.json` | nodes\[id="github:agent:acme/release-tools/release-notes"\].name | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F28 | Ghost-agent candidate id | github:agent:acme/release-tools/release-notes | `graph.json` | ghost\_agent\_candidates\[="github:agent:acme/release-tools/release-notes"\] | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F29 | Ghost-agent candidate platform | github | `graph.json` | nodes\[id="github:agent:acme/release-tools/release-notes"\].platform | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F30 | Ghost-agent candidate owner status | departed | `aibom.json` | assets\[id="github:agent:acme/release-tools/release-notes"\].owner\_status | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F31 | Ghost-agent candidate | Contract review bot | `graph.json` | nodes\[id="okta:agent:contract-review-bot"\].name | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F32 | Ghost-agent candidate id | okta:agent:contract-review-bot | `graph.json` | ghost\_agent\_candidates\[="okta:agent:contract-review-bot"\] | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F33 | Ghost-agent candidate platform | okta | `graph.json` | nodes\[id="okta:agent:contract-review-bot"\].platform | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F34 | Ghost-agent candidate owner status | unknown | `aibom.json` | assets\[id="okta:agent:contract-review-bot"\].owner\_status | `3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3` |
| F35 | Toxic-combination findings | 16 | `graph.json` | findings\[\] \(count\) | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F36 | Findings: critical | 3 | `graph.json` | findings\[severity="critical"\] \(count\) | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F37 | Findings: high | 7 | `graph.json` | findings\[severity="high"\] \(count\) | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F38 | Findings: medium | 6 | `graph.json` | findings\[severity="medium"\] \(count\) | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F39 | Findings: low | 0 | `graph.json` | findings\[severity="low"\] \(count\) | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F40 | Controls failing | 9 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id\!=null,result="fail"\] \(count\) | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F41 | Controls checked | 11 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id\!=null\] \(count\) | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F42 | Control | TW-TOXIC-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-TOXIC-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F43 | Control result | fail | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-TOXIC-01"\].result | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F44 | Control severity | critical | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-TOXIC-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F45 | Control summary | 3 agent\(s\) fail: GHOST\_AGENT\_CANDIDATE | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-TOXIC-01"\].summary | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F46 | Control | TW-DATA-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-DATA-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F47 | Control result | fail | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-DATA-01"\].result | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F48 | Control severity | high | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-DATA-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F49 | Control summary | 3 agent\(s\) fail: SENSITIVE\_DATA\_TO\_EXTERNAL\_TOOL | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-DATA-01"\].summary | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F50 | Control | TW-EXEC-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-EXEC-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F51 | Control result | fail | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-EXEC-01"\].result | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F52 | Control severity | high | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-EXEC-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F53 | Control summary | 1 agent\(s\) fail: CODE\_EXEC\_WITHOUT\_APPROVAL | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-EXEC-01"\].summary | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F54 | Control | TW-MEM-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-MEM-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F55 | Control result | fail | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-MEM-01"\].result | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F56 | Control severity | high | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-MEM-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F57 | Control summary | 1 agent\(s\) fail: MEMORY\_WRITTEN\_FROM\_EXTERNAL | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-MEM-01"\].summary | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F58 | Control | TW-OWN-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-OWN-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F59 | Control result | fail | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-OWN-01"\].result | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F60 | Control severity | high | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-OWN-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F61 | Control summary | 9 of 15 agents have an active owner | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-OWN-01"\].summary | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F62 | Control | TW-SUPPLY-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-SUPPLY-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F63 | Control result | fail | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-SUPPLY-01"\].result | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F64 | Control severity | high | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-SUPPLY-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F65 | Control summary | 2 agent\(s\) fail: UNVERIFIED\_MCP\_WITH\_WRITE | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-SUPPLY-01"\].summary | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F66 | Control | TW-A2A-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-A2A-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F67 | Control result | fail | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-A2A-01"\].result | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F68 | Control severity | medium | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-A2A-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F69 | Control summary | 1 agent\(s\) fail: UNAUTHENTICATED\_AGENT\_DELEGATION | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-A2A-01"\].summary | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F70 | Control | TW-CRED-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-CRED-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F71 | Control result | fail | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-CRED-01"\].result | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F72 | Control severity | medium | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-CRED-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F73 | Control summary | 2 agent\(s\) fail: SHARED\_AGENT\_CREDENTIAL | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-CRED-01"\].summary | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F74 | Control | TW-PRIV-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-PRIV-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F75 | Control result | fail | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-PRIV-01"\].result | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F76 | Control severity | medium | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-PRIV-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F77 | Control summary | 3 agent\(s\) hold OAuth grants unused for 90+ days | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-PRIV-01"\].summary | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F78 | Control | TW-INV-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-INV-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F79 | Control result | pass | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-INV-01"\].result | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F80 | Control severity | none | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-INV-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F81 | Control summary | 40 AI assets across 6 platform\(s\) | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-INV-01"\].summary | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F82 | Control | TW-LOG-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-LOG-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F83 | Control result | pass | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-LOG-01"\].result | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F84 | Control severity | none | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-LOG-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F85 | Control summary | 15 of 15 agents have recorded activity | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-LOG-01"\].summary | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F86 | Finding agent | Finance reconciliation agent | `graph.json` | findings\[agent="entra:agent:finance-recon",rule="GHOST\_AGENT\_CANDIDATE"\].name | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F87 | Finding | Ghost agent candidate | `graph.json` | findings\[agent="entra:agent:finance-recon",rule="GHOST\_AGENT\_CANDIDATE"\].title | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F88 | Finding severity | critical | `graph.json` | findings\[agent="entra:agent:finance-recon",rule="GHOST\_AGENT\_CANDIDATE"\].severity | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F89 | Blast radius | 13 | `graph.json` | findings\[agent="entra:agent:finance-recon",rule="GHOST\_AGENT\_CANDIDATE"\].blast\_radius | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F90 | Finding agent | release-notes | `graph.json` | findings\[agent="github:agent:acme/release-tools/release-notes",rule="GHOST\_AGENT\_CANDIDATE"\].name | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F91 | Finding | Ghost agent candidate | `graph.json` | findings\[agent="github:agent:acme/release-tools/release-notes",rule="GHOST\_AGENT\_CANDIDATE"\].title | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F92 | Finding severity | critical | `graph.json` | findings\[agent="github:agent:acme/release-tools/release-notes",rule="GHOST\_AGENT\_CANDIDATE"\].severity | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F93 | Blast radius | 13 | `graph.json` | findings\[agent="github:agent:acme/release-tools/release-notes",rule="GHOST\_AGENT\_CANDIDATE"\].blast\_radius | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F94 | Finding agent | Contract review bot | `graph.json` | findings\[agent="okta:agent:contract-review-bot",rule="GHOST\_AGENT\_CANDIDATE"\].name | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F95 | Finding | Ghost agent candidate | `graph.json` | findings\[agent="okta:agent:contract-review-bot",rule="GHOST\_AGENT\_CANDIDATE"\].title | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F96 | Finding severity | critical | `graph.json` | findings\[agent="okta:agent:contract-review-bot",rule="GHOST\_AGENT\_CANDIDATE"\].severity | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F97 | Blast radius | 13 | `graph.json` | findings\[agent="okta:agent:contract-review-bot",rule="GHOST\_AGENT\_CANDIDATE"\].blast\_radius | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F98 | Finding agent | Finance reconciliation agent | `graph.json` | findings\[agent="entra:agent:finance-recon",rule="SENSITIVE\_DATA\_TO\_EXTERNAL\_TOOL"\].name | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F99 | Finding | Sensitive data reachable by an external tool | `graph.json` | findings\[agent="entra:agent:finance-recon",rule="SENSITIVE\_DATA\_TO\_EXTERNAL\_TOOL"\].title | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F100 | Finding severity | high | `graph.json` | findings\[agent="entra:agent:finance-recon",rule="SENSITIVE\_DATA\_TO\_EXTERNAL\_TOOL"\].severity | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F101 | Blast radius | 13 | `graph.json` | findings\[agent="entra:agent:finance-recon",rule="SENSITIVE\_DATA\_TO\_EXTERNAL\_TOOL"\].blast\_radius | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F102 | Finding agent | release-notes | `graph.json` | findings\[agent="github:agent:acme/release-tools/release-notes",rule="UNVERIFIED\_MCP\_WITH\_WRITE"\].name | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F103 | Finding | Unverified MCP server on an agent that can write | `graph.json` | findings\[agent="github:agent:acme/release-tools/release-notes",rule="UNVERIFIED\_MCP\_WITH\_WRITE"\].title | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F104 | Finding severity | high | `graph.json` | findings\[agent="github:agent:acme/release-tools/release-notes",rule="UNVERIFIED\_MCP\_WITH\_WRITE"\].severity | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F105 | Blast radius | 13 | `graph.json` | findings\[agent="github:agent:acme/release-tools/release-notes",rule="UNVERIFIED\_MCP\_WITH\_WRITE"\].blast\_radius | `2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422` |
| F106 | Fix: control | TW-TOXIC-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-TOXIC-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F107 | Fix: control title | No ghost-agent candidates \(no owner + stale OAuth/sign-in + broad grant\) | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-TOXIC-01"\].title | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F108 | Fix: severity | critical | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-TOXIC-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F109 | Fix: assets affected | 3 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-TOXIC-01"\].data.failing\_count | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F110 | Fix: control | TW-OWN-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-OWN-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F111 | Fix: control title | Every agent has an active human owner | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-OWN-01"\].title | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F112 | Fix: severity | high | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-OWN-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F113 | Fix: assets affected | 6 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-OWN-01"\].data.failing\_count | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F114 | Fix: control | TW-DATA-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-DATA-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F115 | Fix: control title | Agents that handle sensitive data cannot call tools outside the organisation | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-DATA-01"\].title | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F116 | Fix: severity | high | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-DATA-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F117 | Fix: assets affected | 3 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-DATA-01"\].data.failing\_count | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F118 | Fix: control | TW-SUPPLY-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-SUPPLY-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F119 | Fix: control title | MCP servers used by agents that can write are pinned or verified | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-SUPPLY-01"\].title | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F120 | Fix: severity | high | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-SUPPLY-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F121 | Fix: assets affected | 2 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-SUPPLY-01"\].data.failing\_count | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F122 | Fix: control | TW-EXEC-01 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-EXEC-01"\].control\_id | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F123 | Fix: control title | Agents that can run code require human approval | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-EXEC-01"\].title | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F124 | Fix: severity | high | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-EXEC-01"\].severity | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F125 | Fix: assets affected | 1 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[control\_id="TW-EXEC-01"\].data.failing\_count | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F126 | Bundle file | bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | \(file path\) | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F127 | Bundle file SHA-256 | ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | \(file SHA-256\) | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F128 | aibom.json SHA-256 \(signed evidence reference\) | 3a062ae76d71b07b7963c132df6d6edd3ee3ad20ea5db3eea23458fd3ff693a3 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[\].evidence\[name="aibom.json"\].sha256 | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F129 | graph.json SHA-256 \(signed evidence reference\) | 2e1b999864c87e363ce3c861e371d8856c213c8c4dd0511bb38def2c3a46a422 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[\].evidence\[name="graph.json"\].sha256 | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F130 | Statement digest | a48a14a1b226fb1074775e6b84253e6ce4ca8d834727dc9a5a8c97e557f95646 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | \(statement digest\) | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F131 | Bundle expires | 2027-03-10T19:04:04Z | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.expires\_at | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F132 | Signed records | 11 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.records\[\] \(count\) | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F133 | Producer the keys were checked for | tallyward | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | statement.producer.product | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F134 | Signature algorithm | Ed25519 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | signatures\[kid="ed25519:aec127ef806e9df24a6fe30fcdcdb5b2"\].alg | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F135 | Signer key id | ed25519:aec127ef806e9df24a6fe30fcdcdb5b2 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | signatures\[kid="ed25519:aec127ef806e9df24a6fe30fcdcdb5b2"\].kid | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F136 | Signature algorithm | ML-DSA-65 | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | signatures\[kid="mldsa65:ea63d4d80f5e529f5c1101a3f27fa56c"\].alg | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |
| F137 | Signer key id | mldsa65:ea63d4d80f5e529f5c1101a3f27fa56c | `bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json` | signatures\[kid="mldsa65:ea63d4d80f5e529f5c1101a3f27fa56c"\].kid | `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` |

<sub>bundle sha256 `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` - slide 10 of 11</sub>

---

## Verify it yourself, offline

Run this from the scan folder with keys you got from the company separately. A failure means the figures in this deck are not backed by the signed evidence.

- Bundle file SHA-256: ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a ●`ee374d76` (full: `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a`)
- Statement digest: `a48a14a1b226fb1074775e6b84253e6ce4ca8d834727dc9a5a8c97e557f95646`
- Signed records: 11 ●`ee374d76`
- Expires: 2027-03-10T19:04:04Z ●`ee374d76`
- Producer checked: tallyward ●`ee374d76`
- Signer key: Ed25519 ●`ee374d76` ed25519:aec127ef806e9df24a6fe30fcdcdb5b2 ●`ee374d76`
- Signer key: ML-DSA-65 ●`ee374d76` mldsa65:ea63d4d80f5e529f5c1101a3f27fa56c ●`ee374d76`

Compare these key ids with the keys you obtained from the company independently.

```
python -m tallyward.kel.core bundles/kel-da03dab83fcaf437019eec3b5dc2f060.kel.json --trust <keys-you-got-from-the-company-separately> --evidence evidence/ --require-evidence --at 2026-12-10T20:00:00Z
```

Checked when this deck was built against `kel-public-keys.json` as of 2026-12-10T20:00:00Z.

> **Checked only against keys shipped in the scan folder, not independent proof. Get the company's public keys separately and run the verifier with them.**

> This deck is indicative. It is not an audit opinion and no auditor has accepted it. The deck file itself is not signed. A seal names the scan file a figure was read from and that file's SHA-256, so a reviewer can recount the figure in that file and run the verifier on the signed KEL bundle that covers it; it is proof only once they do. A seal does not show that the exports were complete or that the platform configuration is right. Statements marked "claim, not proved" are the company's own word.

<sub>bundle sha256 `ee374d76d2dc34f90baf93c4c529100a4dbed60ed93c8a76ffc3d7e5edce5c7a` - slide 11 of 11</sub>

---

Generated by Tallyward (github.com/Keelhold/tallyward).
