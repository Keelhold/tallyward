<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

# Findings lifecycle

`tallyward/tenx/findings.py` (PolyForm) keeps findings across scans in a state file.

- **Identity.** A finding is one rule on one subject (an agent, or an asset a control lists as failing).
  Its id is `F-` plus 16 hex characters of `sha256("<rule>|<subject>")`, so it is the same in every scan.
  A control is not reported again for an agent that a graph rule mapped to that control already reports.
- **Status.** `open`, `acknowledged`, `suppressed`, `resolved`. A finding not seen by the latest scan is
  resolved; seen again, it reopens. Acknowledged findings still fail a CI gate; suppressed and resolved ones
  do not.
- **Ownership.** `assign` records an owner; every change records who made it.
- **Suppressions** need a reason (10 characters or more), an expiry no later than the rule's
  `max_suppression_days` (default 90), and an approver who is not the requester. When the expiry passes, the
  next scan reopens the finding. Each suppression is also a KEL record with `actor.type: human` (the approver),
  `correlation_id` = the finding id and `rule_version` = the policy hash; `--keys` signs it into the scan's
  evidence chain.
- **History.** Every event is appended with a hash over the previous entry; `verify` reports an edited,
  inserted or deleted entry, or a status that does not match the last event. This detects casual edits of the
  state file; it is not a signature (sign suppressions into KEL for that).
- **Per-rule thresholds.** A policy file (YAML or JSON) sets `min_severity`, `min_blast_radius`, a
  `severity` override and `max_suppression_days` per rule or control id, with defaults. Observations below a
  threshold are counted but not opened.

```yaml
default: {min_severity: low, max_suppression_days: 90}
rules:
  TW-PRIV-01: {min_severity: medium, max_suppression_days: 30}
  GHOST_AGENT_CANDIDATE: {min_blast_radius: 2}
```

```sh
tallyward scan exports/ --out scan-out
python -m tallyward.tenx.findings update --state findings.json --scan-out scan-out --policy policy.yaml --fail-on high
python -m tallyward.tenx.findings list --state findings.json --status open
python -m tallyward.tenx.findings suppress --state findings.json F-... --reason "accepted for the pilot" \
    --expires 2027-01-31 --requested-by alice@example.org --approver carol@example.org --keys keys --scan-out scan-out
python -m tallyward.tenx.findings verify --state findings.json
```
