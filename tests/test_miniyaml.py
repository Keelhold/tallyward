# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
import unittest

from tallyward import miniyaml

DOC = """
# comment
top:
  name: "quoted: value"   # trailing comment
  plain: hello world
  n: 12
  f: 1.5
  yes: true
  none: null
  flow: [a, "b c", 3]
  empty: {}
items:
  - id: one
    matches:
      - x:y
      - z:*
  - id: two
    matches: [p:q]
scalars:
  - alpha
  - 'it''s'
"""


class MiniYamlTest(unittest.TestCase):
    def test_subset(self):
        d = miniyaml.loads(DOC, builtin=True)
        self.assertEqual(d["top"]["name"], "quoted: value")
        self.assertEqual(d["top"]["plain"], "hello world")
        self.assertEqual(d["top"]["n"], 12)
        self.assertEqual(d["top"]["f"], 1.5)
        self.assertIs(d["top"]["yes"], True)
        self.assertIsNone(d["top"]["none"])
        self.assertEqual(d["top"]["flow"], ["a", "b c", 3])
        self.assertEqual(d["top"]["empty"], {})
        self.assertEqual(d["items"][0], {"id": "one", "matches": ["x:y", "z:*"]})
        self.assertEqual(d["items"][1]["matches"], ["p:q"])
        self.assertEqual(d["scalars"], ["alpha", "it's"])

    def test_unsupported_constructs_raise(self):
        for bad in ("a: &anchor 1", "a: |\n  text", "a:\n\tb: 1"):
            with self.assertRaises(ValueError):
                miniyaml.loads(bad, builtin=True)


if __name__ == "__main__":
    unittest.main()
