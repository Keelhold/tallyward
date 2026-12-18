# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
"""Every public link points at the project home. Until the home address is chosen, those links carry a
placeholder, and this test stays red so a tree with dead links cannot go live. Set the address with:
  git grep -l home.tallyward.invalid | xargs sed -i "s/home.tallyward.invalid/<home host>/g"
"""
import os
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOKEN = "home.tallyward" + ".invalid"  # split so the sed above leaves this file's check intact


class HomeAddressTest(unittest.TestCase):
    def test_home_address_is_set(self):
        r = subprocess.run(["git", "grep", "-l", "-F", TOKEN], cwd=ROOT, capture_output=True, text=True)
        if r.returncode == 128:
            self.skipTest("not a git checkout")
        left = [p for p in r.stdout.split() if p != "tests/test_home.py"]
        self.assertEqual(left, [], "home address still a placeholder; run the sed in this file's docstring")


if __name__ == "__main__":
    unittest.main()
