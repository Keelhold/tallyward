# AWS agent evidence

`tallyward agent-evidence` reads exported CloudTrail files. It never calls AWS. For each action taken by an AWS
Bedrock or AgentCore agent, it answers three questions: which agent acted, who owns that agent, and which person,
if any, started it. Each answer becomes one signed KEL 0.2 `action_receipt`. An action with nobody behind it is
reported as a finding.

```
tallyward agent-evidence trail/*.json.gz --scan scan-out --keys keys --out agent-evidence
tallyward kel verify agent-evidence/agent-evidence-001.kel.json --trust keys/kel-public-keys.json
```

`--scan` is a scan folder holding `aibom.json`. Agents are matched to CloudTrail by the IAM role they run as. Code:
[`tallyward/tenx/agent_evidence.py`](../tallyward/tenx/agent_evidence.py). Spec:
[`specs/001-aws-agent-evidence/spec.md`](../specs/001-aws-agent-evidence/spec.md).

## How the person is found, strongest first

| Link | Strength | Source |
|---|---|---|
| `userIdentity.onBehalfOf.userId` on the action itself | verified | IAM Identity Center |
| An `InvokeAgent`/`InvokeAgentRuntime` call by an `AWSReservedSSO_` session in the window before the action | inferred | time window |
| The same, by an IAM user | inferred | time window |
| `runtimeUserId` on an `InvokeAgentRuntime` call | asserted | AWS does not verify this value |

The default window is 300 seconds. If more than one person invoked the agent in that window, the action is
reported as `ambiguous` and is not given to either person. Other findings are `no-trigger`, `service-trigger`
and `shared-role` (one role used by more than one agent, so no owner can be named). An event is joined to an
owner only when the role's account, the session issuer's account and the agent's account all match.

## Access the operator needs to export the files

Tallyward itself needs no AWS permission. To copy the trail out of S3, the operator needs only:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": "s3:GetObject",
     "Resource": "arn:aws:s3:::TRAIL-BUCKET/AWSLogs/ACCOUNT-ID/CloudTrail/*"},
    {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::TRAIL-BUCKET",
     "Condition": {"StringLike": {"s3:prefix": "AWSLogs/ACCOUNT-ID/CloudTrail/*"}}},
    {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "arn:aws:kms:REGION:ACCOUNT-ID:key/TRAIL-KEY-ID",
     "Condition": {"StringEquals": {"kms:ViaService": "s3.REGION.amazonaws.com"}}}
  ]
}
```

Drop the `kms:Decrypt` statement if the trail does not use SSE-KMS. Do not grant `s3:*`, `cloudtrail:*`,
`bedrock:*` or any write action. Agent invocations are CloudTrail data events, so the trail must have data
events turned on for Bedrock (AWS, "Monitor Amazon Bedrock API calls using CloudTrail",
https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html, read 2026-12-18). The run
prints how many invocations it saw, so a trail without data events shows up as zero.

## Limits

- The test fixtures are synthetic. The AgentCore `InvokeAgentRuntime` event shape is not documented on the pages
  read on 2026-12-18. Records built from it carry `provisional` in their data.
- A link found through the time window is an inference, and the record says so.
- Up to 64 MB and 200,000 events per file. Records are split into chained bundles of 2,000.
