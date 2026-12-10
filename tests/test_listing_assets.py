# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Listing assets stay consistent with the code: the A2A Agent Card draft, the
SSDF self-assessment and the AI-assisted development disclosure."""
import json
import os
import re
import unittest

from tallyward import __version__
from tallyward.openmcp import server

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as fh:
        return fh.read()


class ListingAssetsTest(unittest.TestCase):
    def test_agent_card(self):
        card = json.loads(_read("docs", "agent-card.json"))
        for k in ("protocolVersion", "name", "description", "url", "version", "capabilities", "defaultInputModes",
                  "defaultOutputModes", "skills", "provider"):
            self.assertIn(k, card)
        self.assertEqual(card["version"], __version__)
        self.assertIn("DRAFT", card["description"])
        self.assertTrue(card["url"].startswith("https://") and ".invalid/" in card["url"])  # no live endpoint yet
        self.assertEqual({s["id"] for s in card["skills"]}, set(server.Server().tools))
        for s in card["skills"]:
            self.assertTrue(s["name"] and s["description"] and s["tags"])
            self.assertIn("read-only", s["tags"])

    def test_ssdf_covers_every_practice(self):
        text = _read("docs", "SSDF.md")
        practices = ["PO.1", "PO.2", "PO.3", "PO.4", "PO.5", "PS.1", "PS.2", "PS.3", "PW.1", "PW.2", "PW.4", "PW.5",
                     "PW.6", "PW.7", "PW.8", "PW.9", "RV.1", "RV.2", "RV.3"]
        for p in practices:
            self.assertRegex(text, rf"\| {re.escape(p)} ", p)
        self.assertIn("800-218A", text)
        self.assertIn("not audited", text.lower())

    def test_ai_development_disclosure(self):
        text = _read("docs", "AI_DEVELOPMENT.md")
        self.assertIn("Co-Authored-By", text)
        self.assertIn("not** guaranteed", text)
        self.assertIn("One maintainer", text)


if __name__ == "__main__":
    unittest.main()
