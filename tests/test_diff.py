# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
import unittest

from tallyward import diff
from tallyward.model import Asset, Evidence, Finding, Inventory

from helpers import tmpdir, write

DECLARED = """
ai_systems:
  - id: bot
    owner: team-a
    matches: [model_api_use:openai]
    m25_21:
      use_case_name: Support bot
      high_impact: false
  - id: tools
    owner: team-b
    matches:
      - mcp_server:fs
  - id: gone
    matches: [model_api_use:cohere]
"""


def inventory():
    inv = Inventory()
    for kind, name in [("model_api_use", "openai"), ("model_api_use", "anthropic"), ("mcp_server", "fs"), ("mcp_server", "rogue")]:
        inv.add(Asset(kind=kind, name=name, evidence=[Evidence(source="t", path="f", line=1)]))
    inv.add_finding(Finding(type="MCP_BROAD_FILESYSTEM_ROOT", title="t", severity="high", asset_key="mcp_server:fs"))
    inv.add_finding(Finding(type="MCP_INSECURE_TRANSPORT", title="t", severity="high", asset_key="mcp_server:rogue"))
    return inv


class DiffTest(unittest.TestCase):
    def test_three_way_diff(self):
        root = tmpdir(self)
        declared = diff.load_declared(write(root, "declared.yaml", DECLARED))
        inv = inventory()
        result, findings = diff.compute(inv, declared)
        self.assertEqual(result["running_unregistered"], ["mcp_server:rogue", "model_api_use:anthropic"])
        self.assertEqual([e["id"] for e in result["registered_no_evidence"]], ["gone"])
        risky = {r["asset"]: r for r in result["risky_or_overpermissioned"]}
        self.assertEqual(risky["mcp_server:fs"]["registered_as"], ["tools"])
        self.assertEqual(risky["mcp_server:rogue"]["registered_as"], [])
        self.assertEqual(inv.assets["model_api_use:openai"].owner, "team-a")
        self.assertEqual(result["m25_21"]["bot"]["use_case_name"], "Support bot")
        self.assertEqual(sorted(f.type for f in findings),
                         ["REGISTERED_NO_EVIDENCE", "UNREGISTERED_AI_ASSET", "UNREGISTERED_AI_ASSET"])

    def test_wildcards_and_json(self):
        root = tmpdir(self)
        declared = diff.load_declared(write(root, "d.json", '[{"id": "all", "matches": ["*"]}]'))
        result, findings = diff.compute(inventory(), declared)
        self.assertEqual(result["running_unregistered"], [])
        self.assertEqual(findings, [])

    def test_bad_declared_file(self):
        root = tmpdir(self)
        with self.assertRaises(ValueError):
            diff.load_declared(write(root, "d.yaml", "ai_systems:\n  - id: x\n"))


if __name__ == "__main__":
    unittest.main()
