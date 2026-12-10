# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Structural validation of the standard-format outputs: CycloneDX 1.6 (report
and 10x exporter), OSCAL 1.1.x assessment results, OCSF Detection Finding
events and SARIF 2.1.0 (report and open scan).

The schemas below are SUBSETS written by hand from the published
specifications (required fields, enums, id patterns, and closed objects where
the official schema closes them). They are not the official schemas and do
not prove full conformance; they catch the structural mistakes that make an
importer reject a file. OCSF `ai_agent` and the `metadata.version` value are
not checked against the OCSF schema (see tenx/outputs.py)."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from jsonschema_mini import validate
from tallyward import cli
from tallyward.openscan.aibom import AIBOM
from tallyward.openscan import exports
from tallyward.tenx import fakeorg, graph, outputs

UUID = r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[45][0-9A-Fa-f]{3}-[89ABab][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}$"
DATETIME = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$"
PROP = {"type": "object", "required": ["name", "value"], "additionalProperties": False,
        "properties": {"name": {"type": "string", "minLength": 1}, "value": {"type": "string"}}}

CYCLONEDX_16 = {
    "type": "object", "required": ["bomFormat", "specVersion"], "additionalProperties": False,
    "properties": {
        "$schema": {"type": "string"},
        "bomFormat": {"const": "CycloneDX"}, "specVersion": {"const": "1.6"},
        "serialNumber": {"type": "string", "pattern": r"^urn:uuid:" + UUID[1:]},
        "version": {"type": "integer", "minimum": 1},
        "metadata": {"type": "object", "additionalProperties": False, "properties": {
            "timestamp": {"type": "string", "pattern": DATETIME},
            "tools": {"type": "object", "properties": {"components": {"type": "array", "items": {"$ref": "#/$defs/component"}}}},
            "properties": {"type": "array", "items": PROP}}},
        "components": {"type": "array", "items": {"$ref": "#/$defs/component"}},
        "services": {"type": "array", "items": {"$ref": "#/$defs/service"}},
        "dependencies": {"type": "array"}},
    "$defs": {
        "org": {"type": "object", "properties": {"name": {"type": "string"}}},
        "component": {"type": "object", "required": ["type", "name"], "additionalProperties": False, "properties": {
            "type": {"enum": ["application", "framework", "library", "container", "platform", "operating-system",
                              "device", "device-driver", "firmware", "file", "machine-learning-model", "data",
                              "cryptographic-asset"]},
            "bom-ref": {"type": "string", "minLength": 1}, "name": {"type": "string"},
            "version": {"type": "string"}, "purl": {"type": "string", "pattern": r"^pkg:[a-z]+/"},
            "publisher": {"type": "string"}, "supplier": {"$ref": "#/$defs/org"},
            "hashes": {"type": "array", "items": {"type": "object", "required": ["alg", "content"], "properties": {
                "alg": {"enum": ["MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384",
                                 "SHA3-512", "BLAKE2b-256", "BLAKE2b-384", "BLAKE2b-512", "BLAKE3"]},
                "content": {"type": "string", "pattern": r"^([a-fA-F0-9]{32,128})$"}}}},
            "properties": {"type": "array", "items": PROP}}},
        "service": {"type": "object", "required": ["name"], "additionalProperties": False, "properties": {
            "bom-ref": {"type": "string", "minLength": 1}, "name": {"type": "string"},
            "provider": {"$ref": "#/$defs/org"}, "endpoints": {"type": "array", "items": {"type": "string"}},
            "trustZone": {"type": "string"}, "properties": {"type": "array", "items": PROP}}}},
}

OSCAL_PROP = {"type": "object", "required": ["name", "value"], "properties": {
    "name": {"type": "string", "pattern": r"^[A-Za-z_][A-Za-z0-9_.-]*$"}, "value": {"type": "string", "minLength": 1},
    "ns": {"type": "string", "pattern": r"^[a-z][a-z0-9+.-]*:"}}}
OSCAL_AR_11 = {
    "type": "object", "required": ["assessment-results"], "additionalProperties": False,
    "properties": {"assessment-results": {
        "type": "object", "required": ["uuid", "metadata", "import-ap", "results"], "additionalProperties": False,
        "properties": {
            "uuid": {"type": "string", "pattern": UUID},
            "metadata": {"type": "object", "required": ["title", "last-modified", "version", "oscal-version"],
                         "properties": {"title": {"type": "string"}, "version": {"type": "string"},
                                        "last-modified": {"type": "string", "pattern": DATETIME},
                                        "oscal-version": {"type": "string", "pattern": r"^1\.1\.\d+$"},
                                        "props": {"type": "array", "minItems": 1, "items": OSCAL_PROP}}},
            "import-ap": {"type": "object", "required": ["href"]},
            "results": {"type": "array", "minItems": 1, "items": {"$ref": "#/$defs/result"}},
            "back-matter": {"type": "object", "properties": {"resources": {"type": "array", "minItems": 1, "items": {
                "type": "object", "required": ["uuid"], "properties": {
                    "uuid": {"type": "string", "pattern": UUID},
                    "rlinks": {"type": "array", "items": {"type": "object", "required": ["href"], "properties": {
                        "hashes": {"type": "array", "items": {"type": "object", "required": ["algorithm", "value"],
                                                              "properties": {"algorithm": {"enum": [
                                                                  "SHA-224", "SHA-256", "SHA-384", "SHA-512",
                                                                  "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"]}}}}}}}}}}}}}}},
    "$defs": {
        "result": {"type": "object", "required": ["uuid", "title", "description", "start", "reviewed-controls"],
                   "properties": {
                       "uuid": {"type": "string", "pattern": UUID},
                       "start": {"type": "string", "pattern": DATETIME}, "end": {"type": "string", "pattern": DATETIME},
                       "props": {"type": "array", "minItems": 1, "items": OSCAL_PROP},
                       "reviewed-controls": {"type": "object", "required": ["control-selections"], "properties": {
                           "control-selections": {"type": "array", "minItems": 1}}},
                       "observations": {"type": "array", "minItems": 1, "items": {"$ref": "#/$defs/observation"}},
                       "findings": {"type": "array", "minItems": 1, "items": {"$ref": "#/$defs/finding"}}}},
        "observation": {"type": "object", "required": ["uuid", "description", "methods", "collected"], "properties": {
            "uuid": {"type": "string", "pattern": UUID},
            "methods": {"type": "array", "minItems": 1, "items": {"enum": ["EXAMINE", "INTERVIEW", "TEST", "UNKNOWN"]}},
            "collected": {"type": "string", "pattern": DATETIME},
            "props": {"type": "array", "minItems": 1, "items": OSCAL_PROP},
            "relevant-evidence": {"type": "array", "minItems": 1, "items": {"type": "object", "required": ["description"]}}}},
        "finding": {"type": "object", "required": ["uuid", "title", "description", "target"], "properties": {
            "uuid": {"type": "string", "pattern": UUID},
            "props": {"type": "array", "minItems": 1, "items": OSCAL_PROP},
            "target": {"type": "object", "required": ["type", "target-id", "status"], "properties": {
                "type": {"enum": ["statement-id", "objective-id"]},
                "target-id": {"type": "string", "pattern": r"^[A-Za-z_][A-Za-z0-9_.-]*$"},
                "status": {"type": "object", "required": ["state"], "properties": {
                    "state": {"enum": ["satisfied", "not-satisfied"]}}}}},
            "related-observations": {"type": "array", "minItems": 1, "items": {
                "type": "object", "required": ["observation-uuid"],
                "properties": {"observation-uuid": {"type": "string", "pattern": UUID}}}}}}},
}

OCSF_DETECTION_FINDING = {
    "type": "object",
    "required": ["activity_id", "category_uid", "class_uid", "type_uid", "severity_id", "time", "metadata",
                 "finding_info"],
    "properties": {
        "class_uid": {"const": 2004}, "category_uid": {"const": 2},
        "activity_id": {"enum": [0, 1, 2, 3, 99]}, "type_uid": {"type": "integer"},
        "severity_id": {"enum": [0, 1, 2, 3, 4, 5, 6, 99]}, "severity": {"type": "string"},
        "time": {"type": "integer", "minimum": 1000000000000},
        "metadata": {"type": "object", "required": ["product", "version"], "properties": {
            "product": {"type": "object", "required": ["name", "vendor_name"]}, "version": {"type": "string"}}},
        "finding_info": {"type": "object", "required": ["uid", "title"], "properties": {
            "uid": {"type": "string", "minLength": 1}, "title": {"type": "string"},
            "types": {"type": "array", "items": {"type": "string"}}}},
        "unmapped": {"type": "object"}},
}

SARIF_210 = {
    "type": "object", "required": ["version", "runs"],
    "properties": {
        "$schema": {"type": "string", "pattern": r"sarif-schema-2\.1\.0\.json$"}, "version": {"const": "2.1.0"},
        "runs": {"type": "array", "minItems": 1, "items": {"type": "object", "required": ["tool"], "properties": {
            "tool": {"type": "object", "required": ["driver"], "properties": {"driver": {
                "type": "object", "required": ["name"], "properties": {
                    "name": {"type": "string", "minLength": 1},
                    "rules": {"type": "array", "items": {"type": "object", "required": ["id"], "properties": {
                        "id": {"type": "string", "minLength": 1},
                        "defaultConfiguration": {"type": "object", "properties": {
                            "level": {"enum": ["none", "note", "warning", "error"]}}}}}}}}}},
            "results": {"type": "array", "items": {"type": "object", "required": ["message"], "properties": {
                "ruleId": {"type": "string"}, "ruleIndex": {"type": "integer", "minimum": 0},
                "level": {"enum": ["none", "note", "warning", "error"]},
                "message": {"type": "object", "required": ["text"]},
                "locations": {"type": "array", "items": {"type": "object", "properties": {
                    "physicalLocation": {"type": "object", "required": ["artifactLocation"], "properties": {
                        "artifactLocation": {"type": "object", "required": ["uri"]},
                        "region": {"type": "object", "properties": {"startLine": {"type": "integer",
                                                                                  "minimum": 1}}}}},
                    "logicalLocations": {"type": "array", "items": {"type": "object"}}}}},
                "partialFingerprints": {"type": "object"}}}}}}}},
}


def _ok(testcase, doc, schema, what):
    problems = validate(doc, schema, schema)
    testcase.assertEqual(problems, [], f"{what}: {problems[:5]}")


def _unique_refs(doc):
    refs = [x["bom-ref"] for k in ("components", "services") for x in doc.get(k, []) if "bom-ref" in x]
    return len(refs) == len(set(refs))


class ReportOutputsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.d, True)
        ws = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tallyward", "demo_workspace")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["discover", ws, "--out", cls.d])
            cli.main(["report", "--out", cls.d])

    def load(self, name):
        with open(os.path.join(self.d, name), encoding="utf-8") as fh:
            return json.load(fh)

    def test_cyclonedx(self):
        doc = self.load("cyclonedx-mlbom.json")
        _ok(self, doc, CYCLONEDX_16, "report CycloneDX")
        self.assertTrue(doc["components"])
        self.assertTrue(_unique_refs(doc))

    def test_oscal(self):
        doc = self.load("oscal-assessment-results.json")
        _ok(self, doc, OSCAL_AR_11, "OSCAL assessment results")
        res = doc["assessment-results"]["results"][0]
        obs = {o["uuid"] for o in res.get("observations", [])}
        for f in res.get("findings", []):
            for r in f.get("related-observations", []):
                self.assertIn(r["observation-uuid"], obs)

    def test_sarif(self):
        doc = self.load("tallyward.sarif")
        _ok(self, doc, SARIF_210, "report SARIF")
        run = doc["runs"][0]
        for r in run["results"]:
            self.assertEqual(run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"], r["ruleId"])

    def test_the_validators_catch_mistakes(self):
        bad = self.load("cyclonedx-mlbom.json")
        bad["components"][0]["type"] = "agent"
        bad["components"][0]["owner"] = "x"
        self.assertGreaterEqual(len(validate(bad, CYCLONEDX_16, CYCLONEDX_16)), 2)
        bad = self.load("oscal-assessment-results.json")
        bad["assessment-results"]["uuid"] = "not-a-uuid"
        del bad["assessment-results"]["metadata"]["oscal-version"]
        self.assertGreaterEqual(len(validate(bad, OSCAL_AR_11, OSCAL_AR_11)), 2)
        self.assertTrue(validate({"version": "2.1.0", "runs": []}, SARIF_210, SARIF_210))


class TenxOutputsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        bom = AIBOM(fakeorg.ORG, fakeorg.AS_OF)
        for doc in fakeorg.exports().values():
            for a in exports.normalize(doc):
                bom.add(a)
        cls.bom = bom
        cls.graph = graph.analyze(bom)

    def test_cyclonedx_exporter(self):
        doc = outputs.cyclonedx(self.bom)
        _ok(self, doc, CYCLONEDX_16, "10x CycloneDX")
        self.assertTrue(_unique_refs(doc))
        self.assertTrue(doc["services"])

    def test_ocsf_detection_findings(self):
        events = outputs.ocsf(self.graph)
        self.assertTrue(events)
        for e in events:
            _ok(self, e, OCSF_DETECTION_FINDING, "OCSF event")
            self.assertEqual(e["type_uid"], e["class_uid"] * 100 + e["activity_id"])


if __name__ == "__main__":
    unittest.main()
