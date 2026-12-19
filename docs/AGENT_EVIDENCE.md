# AWS agent evidence

`tallyward agent-evidence` reads exported CloudTrail files. It never calls AWS. For each action taken by an AWS
Bedrock or AgentCore agent, it answers three questions: which agent acted, who owns that agent, and which person,
if any, started it. Each action becomes one signed KEL 0.2 `action_receipt`, including actions with nobody behind
them, which are also listed as findings.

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
| An `InvokeAgent`/`InvokeAgentRuntime` call by a session of a role under `/aws-reserved/sso.amazonaws.com/`, in the window before the action | inferred | time window |
| The same, by an IAM user | inferred | time window |
| `runtimeUserId` on an `InvokeAgentRuntime` call | asserted | AWS does not verify this value |

The default window is 300 seconds. If more than one caller (a person or a service) invoked the agent in that
window, the action is reported as `ambiguous` and is given to nobody. Other findings:

- `no-trigger`: nobody invoked the agent in the window;
- `service-trigger`: a service or another agent invoked it;
- `shared-role`: one role is used by more than one agent, so the action is signed with the role as its actor and
  no owner;
- `unreadable-time`: the event's time cannot be read, so it is not signed.

An event is joined to an owner only when the role's account, the session issuer's account and the event's
account all match. Only invocations in that same account count as triggers. A person's id from IAM carries the
account or identity store they belong to; a `runtimeUserId` carries neither, which is one reason it is only
asserted. An agent that invokes another agent is recorded as an action of the first
agent and a trigger of the second.

## Which files to give it

The trail's delivery files from S3. `aws cloudtrail lookup-events` output is read too, but it holds management
events only, never `InvokeAgent` or data events, so every action from it would be `no-trigger`. Agent
invocations are data events. Turn them on for Bedrock agent aliases and, for AgentCore, for the
`bedrock-agentcore` runtime resource type, which needs its own selector (AWS, "Monitor Amazon Bedrock API calls
using CloudTrail", https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html, read
2026-12-18). The run prints how many invocations it saw, so a trail without data events shows up as zero.

## Access the operator needs to export the files

Tallyward itself needs no AWS permission. To copy the trail out of S3, the operator needs only:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": "s3:GetObject",
     "Resource": "arn:aws:s3:::TRAIL-BUCKET/LOG-PATH/CloudTrail/*"},
    {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::TRAIL-BUCKET",
     "Condition": {"StringLike": {"s3:prefix": "LOG-PATH/CloudTrail/*"}}},
    {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "arn:aws:kms:REGION:KEY-ACCOUNT-ID:key/TRAIL-KEY-ID",
     "Condition": {"StringEquals": {"kms:ViaService": "s3.REGION.amazonaws.com"}}}
  ]
}
```

- `LOG-PATH` is `AWSLogs/ACCOUNT-ID` for an account trail and `AWSLogs/o-ORG-ID/ACCOUNT-ID` for an
  organization trail. If the trail has an S3 key prefix, put it first: `PREFIX/AWSLogs/...`.
- `KEY-ACCOUNT-ID` is the account that holds the KMS key. In a log-archive setup that is often not the trail's
  account. The key's own policy must also allow this principal, or delegate to IAM; the IAM policy alone is not
  enough.
- Outside the commercial partition, use `arn:aws-us-gov` or `arn:aws-cn` and that partition's S3 endpoint in
  `kms:ViaService`.
- Drop the `kms:Decrypt` statement if the trail does not use SSE-KMS.
- Optional: `s3:GetObject` on `LOG-PATH/CloudTrail-Digest/*` lets the operator prove the copy is complete with
  `aws cloudtrail validate-logs` before the run.

Do not grant `s3:*`, `cloudtrail:*`, `bedrock:*` or any write action.

## Limits

- The test fixtures are synthetic. The AgentCore `InvokeAgentRuntime` event shape is not documented on the pages
  read on 2026-12-18. Records built from it carry `provisional` in their data.
- A link found through the time window is an inference, and the record says so.
- Up to 64 MB of decompressed CloudTrail and 200,000 events per run, across all files. Split bigger runs by day
  or account. Records are split into chained bundles of 2,000.
- An event with duplicate JSON keys or `NaN` is refused, so no two readers can see different events.
