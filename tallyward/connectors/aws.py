# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 S.V., trading as Invictra
"""AWS live read-only connector: Bedrock Agents, AgentCore (runtimes, gateways,
workload identities, Cedar policy engines), AWS Agent Registry, the IAM roles
those agents run as, and CloudTrail event history for agent services.

Credentials: the AWS SDK default chain only (environment, web identity /
IRSA, ECS task role, EC2 instance profile, SSO cache), optionally followed by
`sts:AssumeRole` into the customer's read-only role with an external ID
(`templates/aws-readonly-role.cfn.json`). Tallyward never asks for or stores
access keys. Needs `pip install boto3` (not a hard dependency).

Metadata only: no prompts, no model invocation logs, no CloudTrail
`CloudTrailEvent` bodies (request parameters), no Cedar policy text (only its
SHA-256). Names follow the AWS API references read on 2026-12-10; NOT YET
TESTED AGAINST A LIVE ACCOUNT.
"""
from __future__ import annotations

import datetime as dt
import json
import urllib.parse
from typing import Any

from ..kel import core as kel
from ..openscan.aibom import parse_json
from . import preflight as pf
from .base import ConnectorError, Response, Session, dig, paginate_token
from .manifest import AccessManifest, ApiCall, Permission
from .runner import Connector, grant_items

SAR = "https://docs.aws.amazon.com/service-authorization/latest/reference/"
BR = "https://docs.aws.amazon.com/bedrock/latest/APIReference/"
AC = "https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/"
AR = "https://docs.aws.amazon.com/agent-registry-control/latest/APIReference/"
IAMREF = "https://docs.aws.amazon.com/IAM/latest/APIReference/"
CT = "https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/"

# Actions that mint tokens, run agents or models, or pass roles. Explicitly denied in the CloudFormation role.
DENY = ["bedrock-agentcore:GetWorkloadAccessToken", "bedrock-agentcore:GetWorkloadAccessTokenForJWT",
        "bedrock-agentcore:GetWorkloadAccessTokenForUserId", "bedrock-agentcore:GetResourceOauth2Token",
        "bedrock-agentcore:GetResourceApiKey", "bedrock-agentcore:CompleteResourceTokenAuth",
        "bedrock-agentcore:InvokeAgentRuntime", "bedrock-agentcore:InvokeGateway", "bedrock:InvokeAgent",
        "bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream", "agent-registry:InvokeRegistryMcp",
        "iam:PassRole"]
# Write probes for the pre-flight simulation: if any is allowed the role is not read-only.
WRITE_PROBES = ["bedrock:CreateAgent", "bedrock:DeleteAgent", "bedrock-agentcore:CreateGateway",
                "bedrock-agentcore:DeleteAgentRuntime", "agent-registry:CreateRegistryRecord", "iam:CreateRole",
                "iam:AttachRolePolicy", "s3:PutObject", "logs:GetLogEvents"]
WRITE_MARKERS = (":Create", ":Delete", ":Put", ":Update", ":Attach", ":Invoke", ":PassRole", "logs:GetLogEvents")
THROTTLE_CODES = {"Throttling", "ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded",
                  "SlowDown"}
AGENT_EVENT_SOURCES = ["bedrock-agentcore.amazonaws.com", "agent-registry.amazonaws.com"]
DATA_EVENT_TYPES = ["AWS::BedrockAgentCore::Gateway", "AWS::BedrockAgentCore::Runtime",
                    "AWS::AgentRegistry::Registry"]


def _p(name, purpose, src, verified=True):
    return Permission(name, purpose, verified, src)


def _c(cid, service, op, perm, purpose, src, verified=True, regional=True, min_interval_ms=0):
    ep = f"sdk:{service}:{op}" + ("@{region}" if regional else "")
    return ApiCall(cid, "SDK", ep, perm, purpose, verified, src, min_interval_ms=min_interval_ms)


def build_manifest() -> AccessManifest:
    perms = [
        _p("sts:AssumeRole", "assume the customer's read-only role (trust policy requires the external ID)",
           "https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html"),
        _p("bedrock:ListAgents", "list Bedrock agents", SAR + "list_amazonbedrock.html"),
        _p("bedrock:GetAgent", "agent service role ARN and foundation model", SAR + "list_amazonbedrock.html"),
        _p("bedrock:ListAgentActionGroups", "agent tools (action groups)", SAR + "list_amazonbedrock.html"),
        _p("bedrock:ListTagsForResource", "owner tag on agents", SAR + "list_amazonbedrock.html"),
        _p("bedrock:ListFoundationModels", "model names and providers", SAR + "list_amazonbedrock.html"),
        _p("bedrock:GetModelInvocationLoggingConfiguration", "pre-flight: is invocation logging on (the logs "
           "themselves are never read)", BR + "API_GetModelInvocationLoggingConfiguration.html"),
        _p("bedrock-agentcore:ListAgentRuntimes", "list AgentCore runtimes", SAR + "list_amazonbedrockagentcore.html"),
        _p("bedrock-agentcore:GetAgentRuntime", "runtime execution role and workload identity",
           SAR + "list_amazonbedrockagentcore.html"),
        _p("bedrock-agentcore:ListGateways", "list AgentCore gateways (MCP tool surface)",
           SAR + "list_amazonbedrockagentcore.html"),
        _p("bedrock-agentcore:GetGateway", "gateway role, authorizer type, attached policy engine",
           SAR + "list_amazonbedrockagentcore.html"),
        _p("bedrock-agentcore:ListGatewayTargets", "gateway targets (tools)", SAR + "list_amazonbedrockagentcore.html"),
        _p("bedrock-agentcore:ListWorkloadIdentities", "agent workload identities",
           SAR + "list_amazonbedrockagentcore.html"),
        _p("bedrock-agentcore:ListPolicyEngines", "Cedar policy engines", SAR + "list_amazonbedrockagentcore.html"),
        _p("bedrock-agentcore:ListPolicies", "Cedar policies per engine", SAR + "list_amazonbedrockagentcore.html"),
        _p("bedrock-agentcore:GetPolicy", "Cedar policy definition, kept only as a SHA-256",
           SAR + "list_amazonbedrockagentcore.html"),
        _p("bedrock-agentcore:ListTagsForResource", "owner tag on runtimes and gateways",
           SAR + "list_amazonbedrockagentcore.html"),
        _p("agent-registry:ListRegistries", "AWS Agent Registry registries", SAR + "list_agent-registry.html"),
        _p("agent-registry:ListRegistryRecords", "registry records (agents, MCP servers, skills)",
           SAR + "list_agent-registry.html"),
        _p("iam:GetRole", "RoleLastUsed and tags of agent roles", IAMREF + "API_GetRole.html"),
        _p("iam:ListAttachedRolePolicies", "managed policies on agent roles", IAMREF +
           "API_ListAttachedRolePolicies.html", verified=False),
        _p("iam:ListRolePolicies", "inline policies on agent roles", IAMREF + "API_ListRolePolicies.html",
           verified=False),
        _p("iam:GetRolePolicy", "inline policy actions", IAMREF + "API_GetRolePolicy.html", verified=False),
        _p("iam:GetPolicy", "default version of a managed policy", IAMREF + "API_GetPolicy.html", verified=False),
        _p("iam:GetPolicyVersion", "managed policy actions", IAMREF + "API_GetPolicyVersion.html"),
        _p("iam:SimulatePrincipalPolicy", "pre-flight: confirm this role is read-only and has nothing extra",
           IAMREF + "API_SimulatePrincipalPolicy.html"),
        _p("cloudtrail:LookupEvents", "agent service management events (90-day event history), names only",
           CT + "API_LookupEvents.html"),
        _p("cloudtrail:DescribeTrails", "pre-flight: find trails", CT + "API_DescribeTrails.html", verified=False),
        _p("cloudtrail:GetEventSelectors", "pre-flight: are AgentCore data events logged",
           CT + "API_GetEventSelectors.html"),
    ]
    calls = [
        _c("sts-identity", "sts", "GetCallerIdentity", "none", "which account and principal we are", "https://docs.aws."
           "amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html", regional=False),
        _c("sts-assume-role", "sts", "AssumeRole", "sts:AssumeRole", "assume the read-only role with external ID",
           "https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html", regional=False),
        _c("bedrock-list-agents", "bedrock-agent", "ListAgents", "bedrock:ListAgents", "list agents",
           BR + "API_agent_ListAgents.html"),
        _c("bedrock-get-agent", "bedrock-agent", "GetAgent", "bedrock:GetAgent", "agent role and model",
           BR + "API_agent_GetAgent.html"),
        _c("bedrock-list-action-groups", "bedrock-agent", "ListAgentActionGroups", "bedrock:ListAgentActionGroups",
           "agent tools", BR + "API_agent_ListAgentActionGroups.html"),
        _c("bedrock-agent-tags", "bedrock-agent", "ListTagsForResource", "bedrock:ListTagsForResource", "owner tag",
           BR + "API_agent_ListTagsForResource.html"),
        _c("bedrock-list-models", "bedrock", "ListFoundationModels", "bedrock:ListFoundationModels", "model names",
           BR + "API_ListFoundationModels.html"),
        _c("bedrock-logging-config", "bedrock", "GetModelInvocationLoggingConfiguration",
           "bedrock:GetModelInvocationLoggingConfiguration", "pre-flight logging check",
           BR + "API_GetModelInvocationLoggingConfiguration.html"),
        _c("agentcore-list-runtimes", "bedrock-agentcore-control", "ListAgentRuntimes",
           "bedrock-agentcore:ListAgentRuntimes", "list runtimes", AC + "API_ListAgentRuntimes.html"),
        _c("agentcore-get-runtime", "bedrock-agentcore-control", "GetAgentRuntime",
           "bedrock-agentcore:GetAgentRuntime", "runtime role", AC + "API_GetAgentRuntime.html"),
        _c("agentcore-list-gateways", "bedrock-agentcore-control", "ListGateways", "bedrock-agentcore:ListGateways",
           "list gateways", AC + "API_ListGateways.html"),
        _c("agentcore-get-gateway", "bedrock-agentcore-control", "GetGateway", "bedrock-agentcore:GetGateway",
           "gateway role and authorizer", AC + "API_GetGateway.html"),
        _c("agentcore-list-targets", "bedrock-agentcore-control", "ListGatewayTargets",
           "bedrock-agentcore:ListGatewayTargets", "gateway tools", AC + "API_ListGatewayTargets.html"),
        _c("agentcore-list-identities", "bedrock-agentcore-control", "ListWorkloadIdentities",
           "bedrock-agentcore:ListWorkloadIdentities", "workload identities", AC + "API_ListWorkloadIdentities.html"),
        _c("agentcore-list-policy-engines", "bedrock-agentcore-control", "ListPolicyEngines",
           "bedrock-agentcore:ListPolicyEngines", "Cedar engines", AC + "API_ListPolicyEngines.html"),
        _c("agentcore-list-policies", "bedrock-agentcore-control", "ListPolicies", "bedrock-agentcore:ListPolicies",
           "Cedar policies", AC + "API_ListPolicies.html"),
        _c("agentcore-get-policy", "bedrock-agentcore-control", "GetPolicy", "bedrock-agentcore:GetPolicy",
           "Cedar definition (hash only)", AC + "API_GetPolicy.html"),
        _c("agentcore-tags", "bedrock-agentcore-control", "ListTagsForResource",
           "bedrock-agentcore:ListTagsForResource", "owner tag", AC + "API_ListTagsForResource.html"),
        _c("registry-list", "agent-registry-control", "ListRegistries", "agent-registry:ListRegistries",
           "registries", AR + "API_ListRegistries.html"),
        _c("registry-list-records", "agent-registry-control", "ListRegistryRecords",
           "agent-registry:ListRegistryRecords", "registry records", AR + "API_ListRegistryRecords.html"),
        _c("iam-get-role", "iam", "GetRole", "iam:GetRole", "role last used and tags", IAMREF + "API_GetRole.html",
           regional=False),
        _c("iam-list-attached", "iam", "ListAttachedRolePolicies", "iam:ListAttachedRolePolicies", "managed policies",
           IAMREF + "API_ListAttachedRolePolicies.html", verified=False, regional=False),
        _c("iam-list-inline", "iam", "ListRolePolicies", "iam:ListRolePolicies", "inline policies",
           IAMREF + "API_ListRolePolicies.html", verified=False, regional=False),
        _c("iam-get-inline", "iam", "GetRolePolicy", "iam:GetRolePolicy", "inline policy actions",
           IAMREF + "API_GetRolePolicy.html", verified=False, regional=False),
        _c("iam-get-policy", "iam", "GetPolicy", "iam:GetPolicy", "default policy version",
           IAMREF + "API_GetPolicy.html", verified=False, regional=False),
        _c("iam-get-policy-version", "iam", "GetPolicyVersion", "iam:GetPolicyVersion", "managed policy actions",
           IAMREF + "API_GetPolicyVersion.html", regional=False),
        _c("iam-simulate", "iam", "SimulatePrincipalPolicy", "iam:SimulatePrincipalPolicy", "pre-flight read-only "
           "proof", IAMREF + "API_SimulatePrincipalPolicy.html", regional=False),
        _c("cloudtrail-lookup", "cloudtrail", "LookupEvents", "cloudtrail:LookupEvents", "agent events (names only)",
           CT + "API_LookupEvents.html", min_interval_ms=500),
        _c("cloudtrail-trails", "cloudtrail", "DescribeTrails", "cloudtrail:DescribeTrails", "pre-flight",
           CT + "API_DescribeTrails.html", verified=False),
        _c("cloudtrail-selectors", "cloudtrail", "GetEventSelectors", "cloudtrail:GetEventSelectors", "pre-flight",
           CT + "API_GetEventSelectors.html"),
    ]
    return AccessManifest(
        platform="aws", title="AWS Bedrock Agents, AgentCore and Agent Registry", export_platform="bedrock",
        auth_methods=["AWS SDK default credential chain (web identity / IRSA, ECS task role, instance profile, SSO)",
                      "then sts:AssumeRole into the customer's read-only role with a per-customer external ID"],
        permissions=perms, calls=calls, forbidden_permissions=DENY,
        fields_kept=["agent/runtime/gateway/registry ids, names, ARNs, status, timestamps",
                     "execution role ARNs, RoleLastUsed, role tags, the Allow actions of role policies",
                     "action group and gateway target names", "foundation model ids",
                     "Cedar policy ids and names plus the SHA-256 of each definition",
                     "CloudTrail event name, time, source, username, resource names (counts per event)"],
        never_collected=["prompts, completions, conversation or session content",
                         "model invocation logs (only whether logging is on)",
                         "CloudTrail CloudTrailEvent bodies (request parameters, responses)",
                         "Cedar policy text", "secrets, API keys, OAuth tokens, credential provider values",
                         "S3 objects, knowledge-base documents, CloudWatch log events"],
        egress=["sts.amazonaws.com (and regional STS)", "bedrock-agent.{region}.amazonaws.com",
                "bedrock.{region}.amazonaws.com", "bedrock-agentcore-control.{region}.amazonaws.com",
                "agent-registry-control.{region}.amazonaws.com (confirm host in the SDK endpoint rules)",
                "iam.amazonaws.com", "cloudtrail.{region}.amazonaws.com"],
        notes=["No BedrockAgentCore read-only managed policy exists; BedrockAgentCoreFullAccess is NOT read-only. "
               "Use the exact inline policy in templates/aws-readonly-role.cfn.json.",
               "SecurityAudit does not include agent-registry:GetRegistryRecord; this connector does not call it.",
               "CloudTrail Lake is closed to new customers (2026-05-31) and is not used.",
               "Calls are tagged with the user agent 'tallyward-connect' and role session name "
               "'tallyward-connect' so they can be found in CloudTrail."])


# ------------------------------------------------------------------ SDK adapter
def _jsonable(o: Any) -> Any:
    if isinstance(o, dict):
        return {k: _jsonable(v) for k, v in o.items() if k != "ResponseMetadata"}
    if isinstance(o, (list, tuple)):
        return [_jsonable(v) for v in o]
    if isinstance(o, (dt.datetime, dt.date)):
        if isinstance(o, dt.datetime) and o.tzinfo:
            o = o.astimezone(dt.timezone.utc).replace(tzinfo=None)
        return o.isoformat(timespec="seconds") + "Z" if isinstance(o, dt.datetime) else o.isoformat()
    if isinstance(o, float):
        return str(o)
    if isinstance(o, (bytes, bytearray)):
        return None
    return o


class Boto3Sdk:
    """Thin adapter over boto3 so tests can swap in recorded responses."""

    def __init__(self, boto_session=None):
        try:
            import boto3  # noqa: F401
            import botocore  # noqa: F401
        except ImportError as e:
            raise ConnectorError("the AWS connector needs boto3: pip install boto3") from e
        import boto3
        self._session = boto_session or boto3.Session()
        self._clients: dict = {}

    def invoke(self, service: str, operation: str, params: dict, region: str | None) -> Response:
        from botocore.config import Config
        from botocore.exceptions import (BotoCoreError, ClientError, EndpointConnectionError, NoCredentialsError,
                                         UnknownServiceError)
        from botocore import xform_name
        key = (service, region)
        try:
            if key not in self._clients:
                cfg = Config(retries={"total_max_attempts": 1}, user_agent_extra="tallyward-connect")
                self._clients[key] = self._session.client(service, region_name=region, config=cfg)
            fn = getattr(self._clients[key], xform_name(operation), None)
            if fn is None:
                return Response(501, None, {}, "sdk-unsupported")
            return Response(200, _jsonable(fn(**params)), {})
        except UnknownServiceError:
            return Response(501, None, {}, "sdk-unsupported")
        except NoCredentialsError as e:
            raise ConnectorError("no AWS credentials in the default chain") from e
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "ClientError")
            status = e.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 400)
            return Response(429 if code in THROTTLE_CODES else status, None, {}, code[:80])
        except EndpointConnectionError:
            return Response(0, None, {}, "network:EndpointConnectionError")
        except BotoCoreError as e:
            return Response(0, None, {}, f"sdk:{type(e).__name__}")

    def assume(self, role_arn: str, external_id: str | None, creds: dict) -> "Boto3Sdk":
        import boto3
        return Boto3Sdk(boto3.Session(aws_access_key_id=creds["AccessKeyId"],
                                      aws_secret_access_key=creds["SecretAccessKey"],
                                      aws_session_token=creds["SessionToken"]))


# ------------------------------------------------------------------ helpers
def role_name(arn: str) -> str:
    return arn.rsplit("/", 1)[-1] if arn else ""


def policy_actions(doc: Any) -> list[str]:
    """Allow actions from an IAM policy document (dict, JSON string or URL-encoded JSON string)."""
    if isinstance(doc, str):
        text = urllib.parse.unquote(doc) if "%" in doc else doc
        try:
            doc = parse_json(text, "policy")
        except ValueError:
            return []
    if not isinstance(doc, dict):
        return []
    sts = doc.get("Statement") or []
    out = []
    for st in sts if isinstance(sts, list) else [sts]:
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        acts = st.get("Action") or []
        out += [acts] if isinstance(acts, str) else [a for a in acts if isinstance(a, str)]
    return sorted(set(out))


def caller_role_arn(arn: str) -> tuple[str | None, str | None]:
    """arn:aws:sts::ACCT:assumed-role/NAME/SESSION -> (account, NAME); IAM role/user ARNs pass through."""
    parts = arn.split(":")
    if len(parts) >= 6 and parts[2] == "sts" and parts[5].startswith("assumed-role/"):
        return parts[4], parts[5].split("/")[1]
    return (parts[4] if len(parts) > 4 else None), None


# ------------------------------------------------------------------ connector
class AwsConnector(Connector):
    platform = "aws"
    export_platform = "bedrock"
    title = "AWS"

    def __init__(self, options: dict | None = None, sdk=None):
        super().__init__(options)
        self.sdk = sdk
        self.regions = list(self.options.get("regions") or ["us-east-1"])
        self.lookback_days = int(self.options.get("lookback_days") or 7)
        self.max_event_pages = int(self.options.get("max_event_pages") or 5)

    def manifest(self) -> AccessManifest:
        return build_manifest()

    # --- SDK call through the session
    def _api(self, s: Session, cid: str, service: str, op: str, params: dict | None = None,
             region: str | None = None, count_key: str | None = None) -> Response:
        ep = f"sdk:{service}:{op}" + (f"@{region}" if region else "")
        return s.call(cid, ep, lambda: self._sdk().invoke(service, op, dict(params or {}), region),
                      method="SDK", count_key=count_key)

    def _sdk(self):
        if self.sdk is None:
            self.sdk = Boto3Sdk()
        return self.sdk

    def _pages(self, s, cid, service, op, items_key, region, params=None, token_key="nextToken",
               token_param="nextToken"):
        def fetch(tok):
            p = dict(params or {})
            if tok:
                p[token_param] = tok
            return self._api(s, cid, service, op, p, region, count_key=items_key)
        return list(paginate_token(fetch, items_key, token_key=token_key))

    def authenticate(self, s: Session) -> None:
        role = self.options.get("role_arn")
        if not role:
            return
        ext = self.options.get("external_id")
        params = {"RoleArn": role, "RoleSessionName": "tallyward-connect", "DurationSeconds": 3600}
        if ext:
            params["ExternalId"] = ext
        r = self._api(s, "sts-assume-role", "sts", "AssumeRole", params)
        if s.dry_run:
            return
        if not r.ok:
            raise ConnectorError(f"cannot assume {role}: {r.error or r.status}")
        self.sdk = self._sdk().assume(role, ext, (r.body or {}).get("Credentials") or {})

    def discover(self, s: Session) -> dict:
        r = self._api(s, "sts-identity", "sts", "GetCallerIdentity")
        account = (r.body or {}).get("Account") if r.ok else None
        return {"tenant": self.options.get("account") or account or "unknown", "account": account,
                "caller": (r.body or {}).get("Arn") if r.ok else None, "regions": self.regions}

    def collect(self, s: Session, scope: dict) -> dict:
        raw = {"agents": [], "runtimes": [], "gateways": [], "identities": [], "policy_engines": [],
               "registries": [], "roles": {}, "models": {}, "events": []}
        for region in scope["regions"]:
            self._collect_bedrock(s, region, raw)
            self._collect_agentcore(s, region, raw)
            self._collect_registry(s, region, raw)
            self._collect_events(s, region, raw)
        for arn in sorted({a.get("agentResourceRoleArn") for a in raw["agents"]} |
                          {r.get("roleArn") for r in raw["runtimes"]} | {g.get("roleArn") for g in raw["gateways"]}):
            if arn:
                raw["roles"][arn] = self._role(s, arn)
        raw["gaps"] = list(s.gaps)
        return raw

    def _collect_bedrock(self, s, region, raw):
        for summ in self._pages(s, "bedrock-list-agents", "bedrock-agent", "ListAgents", "agentSummaries", region):
            aid = summ.get("agentId")
            if not aid:
                continue
            g = self._api(s, "bedrock-get-agent", "bedrock-agent", "GetAgent", {"agentId": aid}, region)
            ag = dig(g.body, "agent") if g.ok else None
            ag = ag if isinstance(ag, dict) else {"agentId": aid, "agentName": summ.get("agentName")}
            groups = self._pages(s, "bedrock-list-action-groups", "bedrock-agent", "ListAgentActionGroups",
                                 "actionGroupSummaries", region, {"agentId": aid, "agentVersion": "DRAFT"})
            tags = {}
            if ag.get("agentArn"):
                t = self._api(s, "bedrock-agent-tags", "bedrock-agent", "ListTagsForResource",
                              {"resourceArn": ag["agentArn"]}, region)
                tags = (t.body or {}).get("tags") or {} if t.ok else {}
            raw["agents"].append({"region": region, "agentId": aid, "agentName": ag.get("agentName") or aid,
                                  "agentArn": ag.get("agentArn"), "foundationModel": ag.get("foundationModel"),
                                  "agentResourceRoleArn": ag.get("agentResourceRoleArn"),
                                  "agentStatus": ag.get("agentStatus"),
                                  "updatedAt": ag.get("updatedAt") or summ.get("updatedAt"), "tags": tags,
                                  "actionGroups": [{"actionGroupName": x.get("actionGroupName"),
                                                    "state": x.get("actionGroupState")}
                                                   for x in groups if x.get("actionGroupName")]})
        if any(a.get("foundationModel") for a in raw["agents"] if a["region"] == region):
            m = self._api(s, "bedrock-list-models", "bedrock", "ListFoundationModels", {}, region,
                          count_key="modelSummaries")
            for x in (m.body or {}).get("modelSummaries") or [] if m.ok else []:
                raw["models"][x.get("modelId")] = {"modelName": x.get("modelName"),
                                                   "providerName": x.get("providerName")}

    def _tags(self, s, region, arn):
        if not arn:
            return {}
        t = self._api(s, "agentcore-tags", "bedrock-agentcore-control", "ListTagsForResource", {"resourceArn": arn},
                      region)
        return (t.body or {}).get("tags") or {} if t.ok else {}

    def _collect_agentcore(self, s, region, raw):
        svc = "bedrock-agentcore-control"
        for rt in self._pages(s, "agentcore-list-runtimes", svc, "ListAgentRuntimes", "agentRuntimes", region):
            rid = rt.get("agentRuntimeId")
            if not rid:
                continue
            g = self._api(s, "agentcore-get-runtime", svc, "GetAgentRuntime", {"agentRuntimeId": rid}, region)
            d = g.body if g.ok and isinstance(g.body, dict) else {}
            arn = d.get("agentRuntimeArn") or rt.get("agentRuntimeArn")
            raw["runtimes"].append({"region": region, "agentRuntimeId": rid, "agentRuntimeArn": arn,
                                    "agentRuntimeName": d.get("agentRuntimeName") or rt.get("agentRuntimeName") or rid,
                                    "status": d.get("status") or rt.get("status"), "roleArn": d.get("roleArn"),
                                    "workloadIdentityArn": dig(d, "workloadIdentityDetails.workloadIdentityArn"),
                                    "lastUpdatedAt": d.get("lastUpdatedAt") or rt.get("lastUpdatedAt"),
                                    "tags": self._tags(s, region, arn)})
        for gw in self._pages(s, "agentcore-list-gateways", svc, "ListGateways", "items", region):
            gid = gw.get("gatewayId")
            if not gid:
                continue
            g = self._api(s, "agentcore-get-gateway", svc, "GetGateway", {"gatewayIdentifier": gid}, region)
            d = g.body if g.ok and isinstance(g.body, dict) else {}
            targets = self._pages(s, "agentcore-list-targets", svc, "ListGatewayTargets", "items", region,
                                  {"gatewayIdentifier": gid})
            raw["gateways"].append({"region": region, "gatewayId": gid, "name": d.get("name") or gw.get("name"),
                                    "gatewayArn": d.get("gatewayArn"), "status": d.get("status") or gw.get("status"),
                                    "roleArn": d.get("roleArn"),
                                    "authorizerType": d.get("authorizerType") or gw.get("authorizerType"),
                                    "policyEngine": dig(d, "policyEngineConfiguration.arn"),
                                    "targets": [{"targetId": t.get("targetId"), "name": t.get("name"),
                                                 "status": t.get("status")} for t in targets],
                                    "tags": self._tags(s, region, d.get("gatewayArn"))})
        for wi in self._pages(s, "agentcore-list-identities", svc, "ListWorkloadIdentities", "workloadIdentities",
                              region):
            raw["identities"].append({"region": region, "name": wi.get("name"),
                                      "workloadIdentityArn": wi.get("workloadIdentityArn")})
        for pe in self._pages(s, "agentcore-list-policy-engines", svc, "ListPolicyEngines", "policyEngines", region):
            peid = pe.get("policyEngineId")
            if not peid:
                continue
            pols = []
            for p in self._pages(s, "agentcore-list-policies", svc, "ListPolicies", "policies", region,
                                 {"policyEngineId": peid}):
                pid = p.get("policyId")
                g = self._api(s, "agentcore-get-policy", svc, "GetPolicy", {"policyEngineId": peid, "policyId": pid},
                              region)
                definition = dig(g.body, "definition") if g.ok else None
                pols.append({"policyId": pid, "name": p.get("name"), "status": p.get("status"),
                             "definition_sha256": kel.sha256_hex(kel.canonical_json(_strip_floats(definition)))
                             if definition is not None else None})
            raw["policy_engines"].append({"region": region, "policyEngineId": peid, "name": pe.get("name"),
                                          "status": pe.get("status"), "policies": pols})

    def _collect_registry(self, s, region, raw):
        svc = "agent-registry-control"
        for reg in self._pages(s, "registry-list", svc, "ListRegistries", "registries", region):
            rid = reg.get("registryId")
            if not rid:
                continue
            recs = self._pages(s, "registry-list-records", svc, "ListRegistryRecords", "registryRecords", region,
                               {"registryId": rid})
            raw["registries"].append({"region": region, "registryId": rid, "name": reg.get("name"),
                                      "records": [{"recordId": r.get("recordId"), "name": r.get("name"),
                                                   "recordType": r.get("recordType"), "status": r.get("status"),
                                                   "updatedAt": r.get("updatedAt")} for r in recs]})

    def _collect_events(self, s, region, raw):
        end = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        start = end - dt.timedelta(days=self.lookback_days)
        for src in AGENT_EVENT_SOURCES:
            params = {"LookupAttributes": [{"AttributeKey": "EventSource", "AttributeValue": src}],
                      "StartTime": start, "EndTime": end, "MaxResults": 50}
            pages = 0

            def fetch(tok, params=params):
                p = dict(params)
                if tok:
                    p["NextToken"] = tok
                return self._api(s, "cloudtrail-lookup", "cloudtrail", "LookupEvents", p, region, count_key="Events")
            for ev in paginate_token(fetch, "Events", token_key="NextToken", max_pages=self.max_event_pages):
                pages += 1
                raw["events"].append({"region": region, "source": ev.get("EventSource") or src,
                                      "name": ev.get("EventName"), "time": ev.get("EventTime"),
                                      "username": ev.get("Username"),
                                      "resources": [r.get("ResourceName") for r in ev.get("Resources") or []
                                                    if r.get("ResourceName")]})

    def _role(self, s, arn) -> dict:
        name = role_name(arn)
        r = self._api(s, "iam-get-role", "iam", "GetRole", {"RoleName": name})
        role = dig(r.body, "Role") if r.ok else None
        role = role if isinstance(role, dict) else {}
        actions: set[str] = set()
        att = self._pages(s, "iam-list-attached", "iam", "ListAttachedRolePolicies", "AttachedPolicies", None,
                          {"RoleName": name}, token_key="Marker", token_param="Marker")
        for p in att:
            pa = p.get("PolicyArn")
            gp = self._api(s, "iam-get-policy", "iam", "GetPolicy", {"PolicyArn": pa})
            ver = dig(gp.body, "Policy.DefaultVersionId") if gp.ok else None
            if ver:
                pv = self._api(s, "iam-get-policy-version", "iam", "GetPolicyVersion",
                               {"PolicyArn": pa, "VersionId": ver})
                actions |= set(policy_actions(dig(pv.body, "PolicyVersion.Document"))) if pv.ok else set()
        for pn in self._pages(s, "iam-list-inline", "iam", "ListRolePolicies", "PolicyNames", None,
                              {"RoleName": name}, token_key="Marker", token_param="Marker"):
            ip = self._api(s, "iam-get-inline", "iam", "GetRolePolicy", {"RoleName": name, "PolicyName": pn})
            actions |= set(policy_actions((ip.body or {}).get("PolicyDocument"))) if ip.ok else set()
        tags = {t.get("Key"): t.get("Value") for t in role.get("Tags") or [] if isinstance(t, dict)}
        return {"lastUsed": dig(role, "RoleLastUsed.LastUsedDate"), "tags": tags, "actions": sorted(actions),
                "attached": [p.get("PolicyArn") for p in att]}

    # --- export
    def normalise(self, raw: dict, scope: dict) -> dict:
        doc = self.envelope(scope.get("tenant"))
        roles = raw.get("roles") or {}
        last_by_res: dict[str, str] = {}
        for e in raw.get("events") or []:
            for res in e.get("resources") or []:
                if e.get("time") and e["time"] > last_by_res.get(res, ""):
                    last_by_res[res] = e["time"]

        def owner_tags(tags, role):
            t = dict(role.get("tags") or {})
            t.update(tags or {})
            return {k: v for k, v in t.items() if k in ("owner", "owner_status", "team", "Owner")}

        agents, used = [], set()
        for a in raw.get("agents") or []:
            role = roles.get(a.get("agentResourceRoleArn") or "", {})
            tags = owner_tags(a.get("tags"), role)
            if "Owner" in tags and "owner" not in tags:
                tags["owner"] = tags.pop("Owner")
            agents.append({"agentId": a["agentId"], "agentName": a["agentName"], "kind": "bedrock-agent",
                           "region": a["region"], "foundationModel": a.get("foundationModel"),
                           "agentResourceRoleArn": a.get("agentResourceRoleArn") or "",
                           "updatedAt": a.get("updatedAt"), "roleLastUsed": role.get("lastUsed"), "tags": tags,
                           "actionGroups": a.get("actionGroups") or [], "rolePolicyActions": role.get("actions", [])})
            if a.get("foundationModel"):
                used.add(a["foundationModel"])
        for r in raw.get("runtimes") or []:
            role = roles.get(r.get("roleArn") or "", {})
            tags = owner_tags(r.get("tags"), role)
            if "Owner" in tags and "owner" not in tags:
                tags["owner"] = tags.pop("Owner")
            agents.append({"agentId": f"agentcore-runtime/{r['agentRuntimeId']}", "agentName": r["agentRuntimeName"],
                           "kind": "agentcore-runtime", "region": r["region"],
                           "agentResourceRoleArn": r.get("roleArn") or "",
                           "updatedAt": last_by_res.get(r["agentRuntimeName"]) or r.get("lastUpdatedAt"),
                           "roleLastUsed": role.get("lastUsed"), "tags": tags, "actionGroups": [],
                           "rolePolicyActions": role.get("actions", []),
                           "workloadIdentityArn": r.get("workloadIdentityArn"), "status": r.get("status")})
        for reg in raw.get("registries") or []:
            for rec in reg.get("records") or []:
                if rec.get("recordType") == "AGENT" and rec.get("recordId"):
                    agents.append({"agentId": f"registry/{reg['registryId']}/{rec['recordId']}",
                                   "agentName": rec.get("name") or rec["recordId"], "kind": "registry-record",
                                   "region": reg["region"], "updatedAt": rec.get("updatedAt"), "tags": {},
                                   "actionGroups": [], "registryStatus": rec.get("status")})
        models = raw.get("models") or {}
        doc["agents"] = agents
        doc["models"] = [{"modelId": m, "modelName": (models.get(m) or {}).get("modelName") or m,
                          "providerName": (models.get(m) or {}).get("providerName")} for m in sorted(used)]
        by_event: dict[str, int] = {}
        for e in raw.get("events") or []:
            k = f"{e.get('source')}:{e.get('name')}"
            by_event[k] = by_event.get(k, 0) + 1
        doc["agentcore"] = {"gateways": raw.get("gateways") or [], "workloadIdentities": raw.get("identities") or [],
                            "policyEngines": raw.get("policy_engines") or [],
                            "registries": raw.get("registries") or []}
        doc["activity"] = {"source": "cloudtrail:LookupEvents (management events, names only)",
                           "lookback_days": self.lookback_days, "events": len(raw.get("events") or []),
                           "by_event": dict(sorted(by_event.items())),
                           "last_by_resource": dict(sorted(last_by_res.items()))}
        doc["evidence_gaps"] = raw.get("gaps") or []
        return doc

    # --- pre-flight
    def preflight_checks(self, s: Session) -> tuple[list[pf.Item], str | None]:
        items = []
        r = self._api(s, "sts-identity", "sts", "GetCallerIdentity")
        if not r.ok:
            return [pf.Item("identity", "identity", "BLOCK", f"GetCallerIdentity failed: {r.error or r.status}")], None
        arn = (r.body or {}).get("Arn", "")
        items.append(pf.Item("identity", "identity", "PASS", f"authenticated as {arn}"))
        _, rname = caller_role_arn(arn)
        if rname:
            g = self._api(s, "iam-get-role", "iam", "GetRole", {"RoleName": rname})
            role_arn = dig(g.body, "Role.Arn") if g.ok else None
            if role_arn:
                items += self._simulate(s, role_arn)
            else:
                items.append(pf.Item("permissions-simulate", "permissions", "WARN",
                                     f"cannot read own role {rname} to simulate its permissions"))
        else:
            items.append(pf.Item("permissions-simulate", "permissions", "WARN",
                                 "not running as an assumed role; permission simulation skipped (use --role-arn)"))
        for region in self.regions:
            items += self._logging(s, region)
        items.append(pf.Item("licence-cloudtrail-lake", "licence", "INFO",
                             "CloudTrail Lake is closed to new customers; event history (90 days) is used instead."))
        items.append(pf.Item("region", "region", "INFO", f"regions read: {', '.join(self.regions)}"))
        return items, ",".join(self.regions)

    def _simulate(self, s, role_arn) -> list[pf.Item]:
        m = self.manifest()
        wanted = [p for p in m.permission_names(self.modules) if p != "sts:AssumeRole"]
        allowed = set()
        names = wanted + DENY + WRITE_PROBES
        for i in range(0, len(names), 50):
            r = self._api(s, "iam-simulate", "iam", "SimulatePrincipalPolicy",
                          {"PolicySourceArn": role_arn, "ActionNames": names[i:i + 50]}, count_key="EvaluationResults")
            if not r.ok:
                return [pf.Item("permissions-simulate", "permissions", "WARN",
                                f"SimulatePrincipalPolicy failed ({r.error or r.status}); permissions not checked")]
            allowed |= {e.get("EvalActionName") for e in (r.body or {}).get("EvaluationResults") or []
                        if e.get("EvalDecision") == "allowed"}
        items = grant_items(allowed, m, self.modules, write_markers=WRITE_MARKERS, ignore={"sts:AssumeRole"})
        for it in items:
            if it.id == "permissions-missing":
                it.detail = it.detail.replace("sts:AssumeRole, ", "").replace(", sts:AssumeRole", "")
                if it.detail.endswith("gaps): sts:AssumeRole"):
                    it.verdict, it.detail = "PASS", "every manifest permission is granted"
        items.append(pf.Item("permissions-scp", "permissions", "INFO",
                             "simulation covers identity policies; SCPs, RCPs and permission boundaries can narrow "
                             "access further (denied calls are recorded as evidence gaps)"))
        return items

    def _logging(self, s, region) -> list[pf.Item]:
        out = []
        lc = self._api(s, "bedrock-logging-config", "bedrock", "GetModelInvocationLoggingConfiguration", {}, region)
        if lc.ok:
            on = bool((lc.body or {}).get("loggingConfig"))
            out.append(pf.Item(f"logging-bedrock-invocation-{region}", "logging", "PASS" if on else "WARN",
                               "Bedrock model invocation logging is on (Tallyward never reads it)" if on else
                               "Bedrock model invocation logging is off (opt-in); there is no record of model "
                               "calls for auditors"))
        else:
            out.append(pf.Item(f"logging-bedrock-invocation-{region}", "logging", "WARN",
                               f"cannot read invocation logging config ({lc.error or lc.status})"))
        tr = self._api(s, "cloudtrail-trails", "cloudtrail", "DescribeTrails", {}, region, count_key="trailList")
        trails = (tr.body or {}).get("trailList") or [] if tr.ok else []
        if not tr.ok:
            out.append(pf.Item(f"logging-trails-{region}", "logging", "WARN",
                               f"cannot list trails ({tr.error or tr.status})"))
            return out
        if not trails:
            out.append(pf.Item(f"logging-trails-{region}", "logging", "WARN",
                               "no CloudTrail trail: only the 90-day management event history exists"))
            return out
        logged: set[str] = set()
        for t in trails:
            sel = self._api(s, "cloudtrail-selectors", "cloudtrail", "GetEventSelectors",
                            {"TrailName": t.get("TrailARN") or t.get("Name")}, region)
            for adv in (sel.body or {}).get("AdvancedEventSelectors") or [] if sel.ok else []:
                for fs in adv.get("FieldSelectors") or []:
                    if fs.get("Field") == "resources.type":
                        logged |= set(fs.get("Equals") or []) & set(DATA_EVENT_TYPES)
        missing = [t for t in DATA_EVENT_TYPES if t not in logged]
        out.append(pf.Item(f"logging-agentcore-data-events-{region}", "logging", "WARN" if missing else "PASS",
                           ("AgentCore/Registry data events are off by default and not logged for: "
                            + ", ".join(missing) + " (evidence gap: no per-invocation record)") if missing else
                           "AgentCore gateway, runtime and registry data events are logged"))
        return out


def _strip_floats(o):
    if isinstance(o, float):
        return str(o)
    if isinstance(o, dict):
        return {k: _strip_floats(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_strip_floats(v) for v in o]
    return o


# ------------------------------------------------------------------ CloudFormation
def cloudformation_template(manifest: AccessManifest | None = None) -> dict:
    """Read-only cross-account role, generated from the manifest so the two never drift."""
    m = manifest or build_manifest()
    allow = sorted(p for p in m.permission_names() if p != "sts:AssumeRole")
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "Tallyward read-only connector role (generated from the AWS access manifest; "
                       "do not edit by hand). Deploy per account, or with a StackSet from the management or "
                       "delegated-admin account.",
        "Parameters": {
            "CollectorPrincipalArn": {"Type": "String", "Description": "ARN of the principal that runs the "
                                      "collector (your own collector role for customer-hosted mode)."},
            "ExternalId": {"Type": "String", "MinLength": 2, "MaxLength": 1224,
                           "AllowedPattern": "[\\w+=,.@:/-]*", "Description": "Unique random value per customer."},
            "RoleName": {"Type": "String", "Default": "tallyward-readonly"}},
        "Resources": {"TallywardReadOnlyRole": {
            "Type": "AWS::IAM::Role",
            "Properties": {
                "RoleName": {"Ref": "RoleName"}, "MaxSessionDuration": 3600,
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"AWS": {"Ref": "CollectorPrincipalArn"}},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"sts:ExternalId": {"Ref": "ExternalId"}}}}]},
                "Policies": [{"PolicyName": "tallyward-readonly", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [
                        {"Sid": "ManifestReadOnly", "Effect": "Allow", "Action": allow, "Resource": "*"},
                        {"Sid": "DenyTokenMintingInvokeAndPassRole", "Effect": "Deny", "Action": list(m.forbidden_permissions),
                         "Resource": "*"}]}}],
                "Tags": [{"Key": "purpose", "Value": "tallyward-readonly-connector"},
                         {"Key": "manifest-sha256", "Value": m.digest()}]}}},
        "Outputs": {"RoleArn": {"Value": {"Fn::GetAtt": ["TallywardReadOnlyRole", "Arn"]}}}}
