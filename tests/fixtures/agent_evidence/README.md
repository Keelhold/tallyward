<!-- SPDX-License-Identifier: PolyForm-Small-Business-1.0.0 -->

# Agent evidence fixtures (synthetic)

`cloudtrail-synthetic.json` is written by hand in the CloudTrail record format AWS documents (userIdentity with
sessionContext.sessionIssuer and onBehalfOf, resources, errorCode). It is not a recording from a live account.
`InvokeAgent` uses resource type `AWS::Bedrock::AgentAlias` as AWS documents; the AgentCore runtime ARN, its resource
type and `runtimeUserId` in requestParameters are assumptions until checked against a real trail.

Accounts 111122223333 (the agents) and 444455556666 (another account with a role of the same name) are the AWS
documentation example ids.
