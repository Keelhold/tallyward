# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""AWS live connector against SYNTHETIC SDK responses (tests/fixtures/connectors/aws-synthetic.json).

Not tested against a live AWS account. No test calls AWS or reads local credentials."""
import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout
from unittest import mock

from tallyward import cli
from tallyward.connectors import aws, runner
from tallyward.connectors.base import ConnectorError, Response
from tallyward.connectors.manifest import check_call_log
from tallyward.kel import core as kel
from tallyward.openscan import exports, scan

try:
    from connector_fakes import FakeSdk, load_fixture
    from helpers import tmpdir
    from jsonschema_mini import validate
except ImportError:  # run as tests.test_connectors_aws
    from tests.connector_fakes import FakeSdk, load_fixture
    from tests.helpers import tmpdir
    from tests.jsonschema_mini import validate

SCHEMA = os.path.join(os.path.dirname(exports.__file__), "export-0.1.schema.json")


def _sim(extra=()):
    """SimulatePrincipalPolicy fake: every manifest action allowed, plus `extra`."""
    def make(names):
        return {"EvaluationResults": [{"EvalActionName": n, "EvalDecision": "allowed" if (
            n in extra or (n not in aws.DENY and n not in aws.WRITE_PROBES)) else "implicitDeny"} for n in names]}
    return make


class SimSdk(FakeSdk):
    def __init__(self, responses, extra=(), **kw):
        super().__init__(responses, **kw)
        self._make = _sim(extra)

    def invoke(self, service, operation, params, region):
        if (service, operation) == ("iam", "SimulatePrincipalPolicy"):
            self.calls.append(("iam:SimulatePrincipalPolicy", params, region))
            return Response(200, self._make(params["ActionNames"]))
        return super().invoke(service, operation, params, region)


def _session(conn, **kw):
    return conn.session(sleep=lambda s: None, **kw)


class AwsManifestTest(unittest.TestCase):
    def test_manifest_is_consistent_and_read_only(self):
        m = aws.build_manifest()
        self.assertEqual(m.export_platform, "bedrock")
        perms = m.permission_names()
        for p in perms:
            self.assertNotIn(p, aws.DENY)
            if p != "sts:AssumeRole":
                self.assertFalse(any(w in p for w in aws.WRITE_MARKERS), p)
        for c in m.calls:
            self.assertTrue(c.source.startswith("https://docs.aws.amazon.com/"), c.id)
        self.assertIn("call iam-list-attached", m.unverified())
        self.assertNotIn("call bedrock-list-agents", m.unverified())

    def test_cloudformation_template_matches_manifest(self):
        path = os.path.join(os.path.dirname(aws.__file__), "templates", "aws-readonly-role.cfn.json")
        with open(path, encoding="utf-8") as fh:
            shipped = json.load(fh)
        self.assertEqual(shipped, aws.cloudformation_template(), "regenerate the template from the manifest")
        role = shipped["Resources"]["TallywardReadOnlyRole"]["Properties"]
        cond = role["AssumeRolePolicyDocument"]["Statement"][0]["Condition"]["StringEquals"]
        self.assertIn("sts:ExternalId", cond)
        allow, deny = role["Policies"][0]["PolicyDocument"]["Statement"]
        self.assertEqual(set(allow["Action"]), set(aws.build_manifest().permission_names()) - {"sts:AssumeRole"})
        self.assertEqual(deny["Effect"], "Deny")
        for a in ("bedrock-agentcore:GetWorkloadAccessToken", "bedrock-agentcore:GetResourceOauth2Token",
                  "bedrock-agentcore:InvokeAgentRuntime", "iam:PassRole"):
            self.assertIn(a, deny["Action"])
        self.assertFalse(set(allow["Action"]) & set(deny["Action"]))

    def test_helpers(self):
        self.assertEqual(aws.caller_role_arn("arn:aws:sts::1:assumed-role/r/s"), ("1", "r"))
        self.assertEqual(aws.caller_role_arn("arn:aws:iam::1:user/u"), ("1", None))
        self.assertEqual(aws.policy_actions('{"Statement": {"Effect": "Allow", "Action": "a:B"}}'), ["a:B"])
        self.assertEqual(aws.policy_actions("not json"), [])
        self.assertEqual(aws.policy_actions(None), [])
        self.assertEqual(aws.role_name("arn:aws:iam::1:role/path/x"), "x")
        import datetime as dt
        out = aws._jsonable({"t": dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc), "d": dt.date(2026, 1, 2),
                             "f": 1.5, "b": b"x", "ResponseMetadata": {}, "l": [1]})
        self.assertEqual(out, {"t": "2026-01-01T00:00:00Z", "d": "2026-01-02", "f": "1.5", "b": None, "l": [1]})

    def test_boto3_missing_is_a_clear_error(self):
        with mock.patch.dict(sys.modules, {"boto3": None}):
            with self.assertRaises(ConnectorError):
                aws.Boto3Sdk()


class AwsCollectTest(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir(self)
        self.out = os.path.join(self.d, "out")
        self.fx = load_fixture("aws-synthetic.json")

    def _run(self, sdk=None, options=None, **kw):
        conn = aws.AwsConnector(dict({"domains": ["example.org"]}, **(options or {})), sdk=sdk or FakeSdk(self.fx))
        return conn, runner.connect(conn, self.out, session=_session(conn), **kw)

    def test_export_matches_schema_and_feeds_the_scan_unchanged(self):
        conn, s = self._run()
        with open(s["export"], encoding="utf-8") as fh:
            doc = json.load(fh)
        with open(SCHEMA, encoding="utf-8") as fh:
            validate(doc, json.load(fh))
        self.assertEqual(doc["platform"], "bedrock")
        self.assertEqual(doc["tenant"], "111122223333")
        ids = {a["agentId"]: a for a in doc["agents"]}
        self.assertEqual(set(ids), {"AGENT1", "AGENT2", "agentcore-runtime/rt-1", "registry/reg-1/rec-1"})  # page 2
        a1 = ids["AGENT1"]
        self.assertEqual(a1["tags"]["owner"], "ana@example.org")
        self.assertNotIn("cost-center", a1["tags"])
        self.assertEqual(a1["roleLastUsed"], "2026-12-05T08:00:00Z")
        self.assertEqual(a1["rolePolicyActions"], ["dynamodb:Query", "s3:GetObject", "s3:PutObject"])
        self.assertEqual(a1["actionGroups"], [{"actionGroupName": "pay-invoice", "state": "ENABLED"}])
        rt = ids["agentcore-runtime/rt-1"]
        self.assertEqual(rt["tags"]["owner"], "ben@example.org")
        self.assertEqual(rt["updatedAt"], "2026-12-08T09:00:00Z")  # from CloudTrail last event
        self.assertEqual(doc["models"], [{"modelId": "anthropic.claude-sonnet-4-5", "modelName": "Claude Sonnet 4.5",
                                          "providerName": "Anthropic"}])
        pol = doc["agentcore"]["policyEngines"][0]["policies"][0]
        self.assertRegex(pol["definition_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(doc["agentcore"]["gateways"][0]["authorizerType"], "NONE")
        # the synthetic fixture returns the same event for both event sources; the event's own source wins
        self.assertEqual(doc["activity"]["by_event"], {"bedrock-agentcore.amazonaws.com:UpdateGateway": 2})
        # downstream: the open scan reads the live export like any other
        summary = scan.run([s["export"]], os.path.join(self.d, "scan"))
        self.assertEqual(summary["by_platform"]["bedrock"], s["assets"])
        self.assertGreater(s["assets"], 4)

    def test_no_content_leaks_and_log_is_within_manifest(self):
        conn, s = self._run()
        for name in os.listdir(self.out):
            p = os.path.join(self.out, name)
            if os.path.isfile(p):
                with open(p, encoding="utf-8") as fh:
                    text = fh.read()
                for bad in ("MUST NOT APPEAR", "SECRET SYSTEM PROMPT", "permit(principal", "synthetic"):
                    self.assertNotIn(bad, text, name)
        self.assertEqual(runner.check_log_files(self.out), [])
        with open(os.path.join(self.out, "call-log.json"), encoding="utf-8") as fh:
            log = json.load(fh)
        entry = log["calls"][0]
        self.assertEqual(set(entry), {"seq", "call_id", "method", "endpoint", "at", "status", "count", "attempt",
                                      "duration_ms"})
        self.assertTrue(all(e["status"] == 200 for e in log["calls"]))
        lookups = [e for e in log["calls"] if e["call_id"] == "cloudtrail-lookup"]
        self.assertEqual(len(lookups), 2)
        self.assertEqual(lookups[0]["count"], 1)

    def test_assume_role_uses_external_id(self):
        sdk = FakeSdk(self.fx)
        self._run(sdk, {"role_arn": "arn:aws:iam::111122223333:role/tallyward-readonly", "external_id": "ext-123"})
        key, params, _ = sdk.calls[0]
        self.assertEqual(key, "sts:AssumeRole")
        self.assertEqual(params["ExternalId"], "ext-123")
        self.assertEqual(params["RoleSessionName"], "tallyward-connect")
        self.assertEqual(sdk.assumed[2], ["AccessKeyId", "Expiration", "SecretAccessKey", "SessionToken"])

    def test_assume_role_failure_stops(self):
        sdk = FakeSdk(self.fx, overrides={"sts:AssumeRole": [Response(403, None, {}, "AccessDenied")]})
        with self.assertRaises(ConnectorError):
            self._run(sdk, {"role_arn": "arn:aws:iam::1:role/x"})
        self.assertTrue(os.path.exists(os.path.join(self.out, "call-log.json")))

    def test_denied_and_unsupported_calls_become_gaps(self):
        sdk = FakeSdk(self.fx, overrides={
            "bedrock-agentcore-control:ListGateways": [Response(403, None, {}, "AccessDeniedException")],
            "agent-registry-control:ListRegistries": [Response(501, None, {}, "sdk-unsupported")]})
        _, s = self._run(sdk)
        gaps = {g["call_id"]: g["error"] for g in s["gaps"]}
        self.assertEqual(gaps["agentcore-list-gateways"], "AccessDeniedException")
        self.assertEqual(gaps["registry-list"], "sdk-unsupported")
        with open(s["export"], encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual(doc["agentcore"]["gateways"], [])
        self.assertEqual(len(doc["evidence_gaps"]), 2)

    def test_throttling_is_retried(self):
        sdk = FakeSdk(self.fx, overrides={"bedrock-agent:ListAgents": [Response(429, None, {}, "ThrottlingException")]})
        slept = []
        conn = aws.AwsConnector({}, sdk=sdk)
        runner.connect(conn, self.out, session=conn.session(sleep=slept.append, jitter=lambda: 0.0))
        with open(os.path.join(self.out, "call-log.json"), encoding="utf-8") as fh:
            log = json.load(fh)
        la = [e for e in log["calls"] if e["call_id"] == "bedrock-list-agents"]
        self.assertEqual([e["status"] for e in la][:2], [429, 200])
        self.assertEqual(la[1]["attempt"], 2)
        self.assertIn(1.0, slept)

    def test_dry_run_sends_nothing(self):
        sdk = FakeSdk(self.fx)
        conn = aws.AwsConnector({"role_arn": "arn:aws:iam::1:role/x", "external_id": "e", "regions": ["eu-west-1"]},
                                sdk=sdk)
        s = runner.connect(conn, self.out, session=conn.session(dry_run=True))
        self.assertEqual(sdk.calls, [])
        self.assertIsNone(s["export"])
        self.assertIn("SDK sdk:sts:AssumeRole", s["plan"])
        self.assertIn("SDK sdk:bedrock-agent:ListAgents@eu-west-1", s["plan"])

    @unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
    def test_signed_access_record_verifies_offline(self):
        keys = os.path.join(self.d, "keys")
        kel.keygen(keys, "tallyward")
        _, s = self._run(key_dir=keys)
        trust = kel.TrustStore.load(os.path.join(keys, "kel-public-keys.json"))
        res = kel.verify_bundle(kel.read_bundle(s["bundle"]), trust, evidence_dir=os.path.join(self.out, "evidence"),
                                require_evidence=True)
        self.assertTrue(res.ok, res.problems)
        rec = res.statement["records"][0]
        self.assertEqual(rec["control_id"], "TW-CONN-ACCESS")
        self.assertEqual(rec["result"], "pass")
        self.assertEqual(rec["data"]["outside_manifest"], [])
        self.assertEqual({e["name"] for e in rec["evidence"]},
                         {"access-manifest.json", "call-log.json", "aws-export.json"})
        self.assertEqual(res.statement["subject"]["scope"], "connector:aws")


class AwsPreflightTest(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir(self)
        self.fx = load_fixture("aws-synthetic.json")

    def _pf(self, sdk, options=None, policy=None, key_dir=None):
        conn = aws.AwsConnector(options or {}, sdk=sdk)
        return runner.preflight(conn, self.d, session=_session(conn), policy=policy, key_dir=key_dir)

    def test_read_only_role_warns_on_logging_gaps(self):
        rep = self._pf(SimSdk(self.fx))
        items = {i["id"]: i for i in rep["items"]}
        self.assertEqual(items["identity"]["verdict"], "PASS")
        self.assertEqual(items["permissions-missing"]["verdict"], "PASS")
        self.assertEqual(items["permissions-excess"]["verdict"], "PASS")
        self.assertNotIn("permissions-write", items)
        self.assertEqual(items["logging-bedrock-invocation-us-east-1"]["verdict"], "WARN")
        dataev = items["logging-agentcore-data-events-us-east-1"]
        self.assertEqual(dataev["verdict"], "WARN")
        self.assertIn("AWS::BedrockAgentCore::Runtime", dataev["detail"])
        self.assertNotIn("AWS::BedrockAgentCore::Gateway,", dataev["detail"])
        self.assertEqual(items["manifest-verified"]["verdict"], "WARN")
        self.assertEqual(rep["verdict"], "WARN")
        self.assertEqual(rep["region"], "us-east-1")
        with open(os.path.join(self.d, "preflight-call-log.json"), encoding="utf-8") as fh:
            log = json.load(fh)
        with open(os.path.join(self.d, "access-manifest.json"), encoding="utf-8") as fh:
            self.assertEqual(check_call_log(json.load(fh), log), [])

    def test_token_minting_permission_blocks(self):
        rep = self._pf(SimSdk(self.fx, extra=("bedrock-agentcore:GetWorkloadAccessToken", "s3:PutObject")))
        items = {i["id"]: i for i in rep["items"]}
        self.assertEqual(items["permissions-write"]["verdict"], "BLOCK")
        self.assertIn("GetWorkloadAccessToken", items["permissions-write"]["detail"])
        self.assertEqual(rep["verdict"], "BLOCK")

    def test_logging_on_and_no_trail_variants(self):
        fx = dict(self.fx)
        fx["bedrock:GetModelInvocationLoggingConfiguration"] = {"loggingConfig": {"textDataDeliveryEnabled": True}}
        fx["cloudtrail:GetEventSelectors"] = {"AdvancedEventSelectors": [{"FieldSelectors": [
            {"Field": "resources.type", "Equals": aws.DATA_EVENT_TYPES}]}]}
        items = {i["id"]: i for i in self._pf(SimSdk(fx))["items"]}
        self.assertEqual(items["logging-bedrock-invocation-us-east-1"]["verdict"], "PASS")
        self.assertEqual(items["logging-agentcore-data-events-us-east-1"]["verdict"], "PASS")
        fx["cloudtrail:DescribeTrails"] = {"trailList": []}
        items = {i["id"]: i for i in self._pf(SimSdk(fx))["items"]}
        self.assertIn("no CloudTrail trail", items["logging-trails-us-east-1"]["detail"])
        fx["cloudtrail:DescribeTrails"] = Response(403, None, {}, "AccessDenied")
        fx["bedrock:GetModelInvocationLoggingConfiguration"] = Response(403, None, {}, "AccessDenied")
        items = {i["id"]: i for i in self._pf(SimSdk(fx))["items"]}
        self.assertIn("cannot list trails", items["logging-trails-us-east-1"]["detail"])
        self.assertEqual(items["logging-bedrock-invocation-us-east-1"]["verdict"], "WARN")

    def test_identity_and_simulation_failures(self):
        fx = dict(self.fx)
        fx["sts:GetCallerIdentity"] = Response(403, None, {}, "ExpiredToken")
        rep = self._pf(FakeSdk(fx))
        self.assertEqual(rep["verdict"], "BLOCK")
        fx = dict(self.fx)
        fx["sts:GetCallerIdentity"] = {"Arn": "arn:aws:iam::111122223333:user/someone", "Account": "111122223333"}
        items = {i["id"]: i for i in self._pf(FakeSdk(fx))["items"]}
        self.assertIn("not running as an assumed role", items["permissions-simulate"]["detail"])
        fx = dict(self.fx)
        fx["iam:SimulatePrincipalPolicy"] = Response(403, None, {}, "AccessDenied")
        items = {i["id"]: i for i in self._pf(FakeSdk(fx))["items"]}
        self.assertIn("SimulatePrincipalPolicy failed", items["permissions-simulate"]["detail"])
        fx["iam:GetRole"] = Response(403, None, {}, "AccessDenied")
        items = {i["id"]: i for i in self._pf(FakeSdk(fx))["items"]}
        self.assertIn("cannot read own role", items["permissions-simulate"]["detail"])

    def test_policy_profile_region_and_platform(self):
        rep = self._pf(SimSdk(self.fx), {"regions": ["us-east-1", "eu-west-1"]},
                       policy={"allowed_regions": ["eu-west-1"], "forbidden_permissions": ["iam:GetRole"]})
        items = {i["id"]: i for i in rep["items"]}
        self.assertEqual(items["policy-region"]["verdict"], "BLOCK")
        self.assertIn("us-east-1", items["policy-region"]["detail"])
        self.assertEqual(items["policy-permissions"]["verdict"], "BLOCK")
        rep = self._pf(SimSdk(self.fx), policy={"forbidden_platforms": ["aws"]})
        self.assertEqual({i["id"]: i for i in rep["items"]}["policy-platform"]["verdict"], "BLOCK")
        rep = self._pf(SimSdk(self.fx), policy={"allowed_regions": ["us-east-1"]})
        self.assertEqual({i["id"]: i for i in rep["items"]}["policy-profile"]["verdict"], "PASS")

    @unittest.skipUnless(kel.crypto_available(), "cryptography>=44 not installed")
    def test_signed_preflight(self):
        keys = os.path.join(self.d, "keys")
        kel.keygen(keys, "tallyward")
        rep = self._pf(SimSdk(self.fx), {"org": "example-org"}, key_dir=keys)
        trust = kel.TrustStore.load(os.path.join(keys, "kel-public-keys.json"))
        res = kel.verify_bundle(kel.read_bundle(rep["bundle"]), trust, evidence_dir=os.path.join(self.d, "evidence"),
                                require_evidence=True)
        self.assertTrue(res.ok, res.problems)
        recs = {r["control_id"]: r for r in res.statement["records"]}
        self.assertEqual(recs["TW-CONN-PREFLIGHT"]["result"], "warn")
        self.assertEqual(recs["TW-CONN-ACCESS"]["result"], "pass")


class AwsCliTest(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir(self)

    def _main(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(list(args))
        return code, buf.getvalue()

    def test_list_manifest_template_dry_run_and_check_log(self):
        code, out = self._main("connect", "list")
        self.assertEqual(code, 0)
        self.assertIn("aws", out)
        self.assertIn("planned", out)
        code, out = self._main("connect", "manifest", "aws")
        self.assertEqual(json.loads(out)["platform"], "aws")
        code, out = self._main("connect", "template", "aws")
        self.assertIn("AWSTemplateFormatVersion", out)
        out_dir = os.path.join(self.d, "o")
        code, out = self._main("connect", "aws", "--dry-run", "--out", out_dir, "--region", "us-west-2")
        self.assertEqual(code, 0)
        self.assertIn("ListAgents@us-west-2", out)
        code, out = self._main("connect", "check-log", out_dir)
        self.assertEqual(code, 0)
        code, out = self._main("connect", "preflight", "aws", "--dry-run", "--out", out_dir)
        self.assertEqual(code, 0)
        self.assertIn("pre-flight aws", out)

    def test_errors(self):
        from contextlib import redirect_stderr
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(self._main("connect", "nosuch")[0], 2)
            self.assertEqual(self._main("connect", "salesforce")[0], 2)
            self.assertEqual(self._main("connect", "manifest")[0], 2)
            self.assertEqual(self._main("connect", "template", "x")[0], 2)
            self.assertEqual(self._main("connect", "check-log")[0], 2)
        self.assertIn("planned, not built", err.getvalue())

    def test_live_run_via_cli_with_fake_sdk(self):
        fx = load_fixture("aws-synthetic.json")
        out_dir = os.path.join(self.d, "live")
        with mock.patch.object(aws.AwsConnector, "_sdk", lambda self: FakeSdk(fx)):
            code, out = self._main("connect", "aws", "--out", out_dir)
        self.assertEqual(code, 0, out)
        self.assertIn("asset(s)", out)
        with open(os.path.join(out_dir, "call-log.json"), encoding="utf-8") as fh:
            log = json.load(fh)
        log["calls"].append({"seq": 999, "call_id": "iam-create-role", "method": "SDK", "endpoint": "sdk:iam:CreateRole",
                             "at": "x", "status": 200})
        with open(os.path.join(out_dir, "call-log.json"), "w", encoding="utf-8") as fh:
            json.dump(log, fh)
        code, out = self._main("connect", "check-log", out_dir)
        self.assertEqual(code, 1)
        self.assertIn("not in the manifest", out)


if __name__ == "__main__":
    unittest.main()
