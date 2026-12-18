# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
"""Public files never send a reader to our GitHub or to a raw source file; every artifact has a page on
invictra.dev (D-0058). Mirrors the go-live gate's link rule so CI catches a slip before the gate does."""
import os
import re
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PUBLIC = (".html", ".js", ".json", ".xml", ".txt")  # the file types the gate reads as public
BANNED = ("github.com/keelhold", "githubusercontent.com/keelhold", "keelhold.github.io")
# a raw file as an absolute URL on any host, or as a relative href/src; a #fragment or ?query does not hide it
RAW = re.compile(r"""(?:https?://|(?:href|src)\s*=\s*["']?)[^\s"'<>()]+\.(?:md|jsonl|toml|py)(?=[#?\s"'<>)]|$)""", re.I)
# a placeholder host is fine in fixtures, never on a page a reader opens
SHIPPED = ("site/", "docs/", "examples/", ".well-known/", "server.json")
ALLOWED = {"docs/agent-card.json"}  # its A2A url stays .invalid until an endpoint is served (test_listing_assets)


class PublicLinksTest(unittest.TestCase):
    def test_no_links_to_our_github_or_raw_files(self):
        try:
            r = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True)
        except OSError:
            self.skipTest("git not installed")
        if r.returncode:
            self.skipTest("not a git checkout")
        files = [p for p in r.stdout.splitlines() if p.lower().endswith(PUBLIC)]
        self.assertGreater(len(files), 10)
        for p in files:
            with open(os.path.join(ROOT, p), encoding="utf-8", errors="ignore") as fh:
                low = fh.read().lower()
            for b in BANNED:
                self.assertFalse(b in low, f"{p} links to {b}")
            if p.startswith(SHIPPED) and p not in ALLOWED:
                self.assertFalse(".invalid/" in low, f"{p} links to a placeholder host")
            self.assertEqual(RAW.findall(low), [], f"{p} links to a raw file")


if __name__ == "__main__":
    unittest.main()
