<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->

# Feature Specification: AWS agent evidence

**Feature Branch**: `feat/aws-agent-evidence`

**Created**: 2026-12-18

**Status**: Draft

**Input**: "On Bedrock and AgentCore, customers have to build the link between a human user and what their agent
did themselves. Read CloudTrail, read-only, for Bedrock and AgentCore agent calls; join each call to the agent's
owner, the human or session that triggered it, and what it reached; make each joined action one signed record
that verifies offline with the open verifier; show any agent action with no human behind it as a finding."

Source for the problem: AWS, "Inbound JWT authorizer / OAuth for AgentCore Runtime"
(https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-oauth.html, read 2026-12-18). The page says
to "Log the relationship between the authenticated IAM principal (from SigV4 context) and the user-id value being
passed" and to "Use AWS CloudTrail to monitor `InvokeAgentRuntime` calls that include the `runtimeUserId`
parameter". It also says the user-id header path "does not verify the userId against an authenticated end-user
identity".

## User Scenarios & Testing

### User Story 1 - Every agent action, tied to an owner and a person (Priority: P1)

A cloud security lead exports CloudTrail log files for the accounts where their Bedrock agents and AgentCore
runtimes run, and runs `tallyward agent-evidence` against those files and the existing Tallyward scan. They get
one signed bundle with one record per agent action: which agent acted, who owns it, which human or session
triggered it (and how sure that link is), and what the call reached.

**Why this priority**: this is the record AWS leaves to the customer, and the one a regulated buyer asks for.

**Independent Test**: run on the recorded fixtures; verify the bundle with `tallyward verify`; every action record
names its agent and owner.

**Acceptance Scenarios**:

1. **Given** an agent's execution role calls S3 within the window after a person invoked that agent, **When**
   agent-evidence runs, **Then** the action record's `on_behalf_of` is that person and `data.link` says
   `time-window`.
2. **Given** an action whose CloudTrail `userIdentity.onBehalfOf` names an IAM Identity Center user, **Then** that
   user is `on_behalf_of` and `data.link` is `identity-center`.
3. **Given** any single byte of a record in the bundle is changed, **Then** `tallyward verify` refuses the bundle.

### User Story 2 - Agent actions with nobody behind them (Priority: P1)

The same run lists, as findings, every agent action it could not tie to a human: no invocation in the window, or
invocations from more than one person (ambiguous, so no guess is made).

**Independent Test**: a fixture action with no invocation before it appears as a finding with reason
`no-trigger`; one with two different callers in the window appears with reason `ambiguous`.

### User Story 3 - No cross-account mix-ups (Priority: P1)

Two accounts use a role with the same name. An action from account B is never joined to the owner of the agent in
account A. Joins use the full role ARN (which carries the account), and an event whose identity account does not
match its role ARN is not joined at all.

### Edge Cases

- CloudTrail files as delivered by a trail (`{"Records": [...]}`, `.json` or `.json.gz`), as JSON Lines, and as
  `lookup-events` output (`{"Events": [{"CloudTrailEvent": "..."}]}`), which holds management events only.
- An event with no readable `eventTime` made by an agent's role: an `unreadable-time` finding, not signed.
- An event whose `eventID` is missing or clashes once made safe: signed under its hash instead.
- An agent that invokes another agent: an action of the first, a trigger of the second.
- Records with `errorCode` (for example `AccessDenied`): kept, with decision `deny` and outcome `failure`.
- `runtimeUserId` on `InvokeAgentRuntime`: used, but marked `asserted` because AWS does not verify it.
- Files over 64 MB in total, malformed JSON, or more than 200,000 records: refused with a clear message.
- An agent in the scan with no owner: its actions are still recorded; the owner field says `none`.

## Requirements

### Functional Requirements

- **FR-001**: Read CloudTrail files offline. The command makes no network call and needs no AWS credentials.
- **FR-002**: Identify an agent action by `userIdentity.sessionContext.sessionIssuer.arn` equal to the full role ARN
  of an agent in the scan (`credentials[].id` of `iam_role` type), with the issuer's `accountId` equal to the ARN's
  account.
- **FR-003**: Identify invocations by `eventName` `InvokeAgent`, `InvokeInlineAgent` or `InvokeAgentRuntime`, matched
  to an agent through the resource ARN (agent alias or runtime), whose account must equal the agent role's account.
- **FR-004**: Human from, in order: `onBehalfOf.userId` (verified), an `IAMUser`, a session of a role under
  `/aws-reserved/sso.amazonaws.com/` (federated person, id carries its account), `runtimeUserId` (asserted). Service roles and AWS services are not humans.
- **FR-005**: Link an action to the invocations of the same agent in the 300 s before it (configurable). Only
  invocations in the agent role's own account count. One caller who is a person is a link; zero is a `no-trigger`
  finding; more than one caller is an `ambiguous` finding. A role shared by several agents is signed with the
  role as actor and a `shared-role` finding.
- **FR-006**: Each action is a KEL 0.2 `action_receipt` record. Request parameters are never copied, only hashed
  (`args_sha256`). The bundle is signed with the scan's KEL keys (Ed25519 and ML-DSA-65).
- **FR-007**: Write `agent-evidence-NNN.kel.json` (signed bundles of up to 2,000 records, chained) and `agent-evidence.json` (counts, findings, and each
  bundle's SHA-256) to the output folder.

### Key Entities

- **Agent action**: one CloudTrail record made by an agent's role; one receipt.
- **Trigger**: one invocation of an agent by a person or a service.
- **Finding**: an agent action with no person linked, with the reason.

## Access needed (security review item)

Tallyward needs no AWS permission for this feature: it reads files. To export the files, the operator needs only:

- `s3:GetObject` on `arn:aws:s3:::<trail-bucket>/<log-path>/CloudTrail/*`, where `<log-path>` is
  `[prefix/]AWSLogs/<account-id>` or, for an organization trail, `[prefix/]AWSLogs/<org-id>/<account-id>`;
- `s3:ListBucket` on the bucket, with an `s3:prefix` condition for the same prefix;
- `kms:Decrypt` on the trail's key (which may sit in a log-archive account), with a `kms:ViaService` condition
  for S3, only if the trail uses SSE-KMS. The key policy must also allow the principal.

The full policy and its variants are in docs/AGENT_EVIDENCE.md.

Invocations are CloudTrail data events: `InvokeAgent` uses resource type `AWS::Bedrock::AgentAlias` (AWS, "Monitor
Amazon Bedrock API calls using CloudTrail",
https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html, read 2026-12-18). A trail must
have data events turned on for them, or the run will report every action as `no-trigger`. The run says how many
invocations it found, so a trail without data events is visible.

## Success Criteria

- **SC-001**: On the fixtures, every agent action yields a record, and the bundle verifies with `tallyward verify`.
- **SC-002**: A changed record, a changed signature, or a removed record each fail verification.
- **SC-003**: Every unlinked action appears as a finding; none is silently dropped.
- **SC-004**: No cross-account fixture event is joined to the wrong owner.

## Assumptions

- The fixtures are synthetic, built from the CloudTrail record fields AWS documents. They are not recordings from a
  live account; the AgentCore field `runtimeUserId` and the runtime ARN format are provisional until checked
  against a real trail, and records that use them carry `data.provisional`.
- The time-window link is an inference, not proof, and every such record says so.
