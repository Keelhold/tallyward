# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
import gzip
import json
import os
import unittest

from tallyward.collectors import cloudtrail
from tallyward.model import Inventory

from helpers import tmpdir, write


def rec(name, model, region="us-east-1", arn="arn:aws:iam::111122223333:user/a", source="bedrock.amazonaws.com", i=0):
    return {"eventSource": source, "eventName": name, "awsRegion": region, "eventTime": f"2026-12-01T00:00:0{i}Z",
            "eventID": f"id-{i}", "userIdentity": {"type": "IAMUser", "arn": arn}, "requestParameters": {"modelId": model}}


def scan(root):
    inv = Inventory()
    cloudtrail.collect(root, inv)
    return inv


class CloudTrailTest(unittest.TestCase):
    def setUp(self):
        self.root = tmpdir(self)

    def test_records_summary(self):
        records = [rec("InvokeModel", "anthropic.claude-v2", i=1), rec("Converse", "anthropic.claude-v2", i=2, arn="arn:b"),
                   rec("InvokeModel", "amazon.titan", region="eu-west-1", i=3),
                   rec("PutObject", "", source="s3.amazonaws.com", i=4),
                   rec("ListFoundationModels", "", i=5)]
        write(self.root, "logs/trail.json", json.dumps({"Records": records}))
        inv = scan(self.root)
        self.assertEqual(sorted(inv.assets), ["cloud_ai_resource:aws-bedrock:eu-west-1:amazon.titan",
                                              "cloud_ai_resource:aws-bedrock:us-east-1:anthropic.claude-v2"])
        a = inv.assets["cloud_ai_resource:aws-bedrock:us-east-1:anthropic.claude-v2"]
        self.assertEqual(a.details["event_counts"], {"Converse": 1, "InvokeModel": 1})
        self.assertEqual(a.details["principals"], ["arn:aws:iam::111122223333:user/a", "arn:b"])
        self.assertEqual(a.details["first_event"], "2026-12-01T00:00:01Z")
        self.assertEqual(a.evidence[0].record, "eventID=id-1")

    def test_gzip_and_lookup_events_formats(self):
        path = os.path.join(self.root, "a.json.gz")
        with gzip.open(path, "wt", encoding="utf-8") as fh:
            json.dump({"Records": [rec("InvokeModel", "m1")]}, fh)
        write(self.root, "lookup.json", json.dumps({"Events": [{"CloudTrailEvent": json.dumps(rec("ConverseStream", "m2"))}]}))
        write(self.root, "lines.jsonl", json.dumps(rec("InvokeModel", "m3")) + "\n")
        names = sorted(a.details["model_id"] for a in scan(self.root).assets.values())
        self.assertEqual(names, ["m1", "m2", "m3"])

    def test_invocation_logging_status(self):
        write(self.root, "bedrock-invocation-logging.json", "{}")
        inv = scan(self.root)
        self.assertEqual([f.type for f in inv.findings], ["BEDROCK_INVOCATION_LOGGING_DISABLED"])
        self.assertEqual(inv.findings[0].severity, "medium")

    def test_invocation_logging_enabled_is_clean(self):
        write(self.root, "x-invocation-logging.json", json.dumps({"loggingConfig": {"cloudWatchConfig": {"logGroupName": "g"},
                                                                                    "textDataDeliveryEnabled": True}}))
        self.assertEqual(scan(self.root).findings, [])

    def test_event_selectors(self):
        write(self.root, "sel.json", json.dumps({"TrailARN": "arn:t", "EventSelectors": [{"DataResources": [{"Type": "AWS::S3::Object"}]}]}))
        write(self.root, "sub/sel2.json", json.dumps({"TrailARN": "arn:t2", "AdvancedEventSelectors": [
            {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]},
                                {"Field": "resources.type", "Equals": ["AWS::Bedrock::Model"]}]}]}))
        inv = scan(self.root)
        self.assertEqual([f.type for f in inv.findings], ["BEDROCK_DATA_EVENTS_NOT_LOGGED"])
        self.assertIn("arn:t", inv.findings[0].evidence[0].record)


if __name__ == "__main__":
    unittest.main()
