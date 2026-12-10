# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
import json
import unittest

from tallyward.collectors import mcp
from tallyward.model import Inventory

from helpers import tmpdir, write

SECRET = "ghp_" + "A" * 36


def scan(root):
    inv = Inventory()
    mcp.collect(root, inv)
    return inv


def types_for(inv, name):
    return sorted(f.type for f in inv.findings if f.asset_key == f"mcp_server:{name}")


class McpCollectorTest(unittest.TestCase):
    def setUp(self):
        self.root = tmpdir(self)

    def test_project_config_checks(self):
        cfg = {"mcpServers": {
            "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]},
            "gh": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
                   "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": SECRET, "LOG_LEVEL": "debug"}},
            "gh-ref": {"command": "npx", "args": ["@scope/pkg@1.2.3"], "env": {"API_TOKEN": "${env:API_TOKEN}"}},
            "remote": {"type": "http", "url": "http://mcp.example.com/mcp?token=abc"},
            "local": {"type": "http", "url": "http://127.0.0.1:3000/mcp"},
            "py": {"command": "uvx", "args": ["mcp-server-time"]},
            "py-pinned": {"command": "uvx", "args": ["mcp-server-time==0.6.2"]},
            "cli-secret": {"command": "node", "args": ["server.js", "--api-key", "sk-livekey12345678", "--token=abc123"]},
        }}
        write(self.root, ".mcp.json", json.dumps(cfg, indent=2))
        inv = scan(self.root)
        self.assertEqual(len([k for k in inv.assets if k.startswith("mcp_server:")]), 8)
        self.assertEqual(types_for(inv, "fs"), ["MCP_BROAD_FILESYSTEM_ROOT", "MCP_UNPINNED_PACKAGE"])
        self.assertEqual(types_for(inv, "gh"), ["MCP_INLINE_SECRET"])
        self.assertEqual(types_for(inv, "gh-ref"), [])
        self.assertEqual(types_for(inv, "remote"), ["MCP_INLINE_SECRET", "MCP_INSECURE_TRANSPORT"])
        self.assertEqual(types_for(inv, "local"), [])
        self.assertEqual(types_for(inv, "py"), ["MCP_UNPINNED_PACKAGE"])
        self.assertEqual(types_for(inv, "py-pinned"), [])
        self.assertEqual(types_for(inv, "cli-secret"), ["MCP_INLINE_SECRET"])
        gh = inv.assets["mcp_server:gh"]
        self.assertEqual(gh.details["env_var_names"], ["GITHUB_PERSONAL_ACCESS_TOKEN", "LOG_LEVEL"])
        self.assertEqual(gh.evidence[0].path, ".mcp.json")
        self.assertIsNotNone(gh.evidence[0].line)

    def test_secret_values_never_stored(self):
        cfg = {"mcpServers": {"a": {"command": "node", "args": ["--api-key", "sk-livekey12345678", "--token=abc123", SECRET],
                                    "env": {"SECRET_KEY": "hunter2-value"}},
                              "b": {"url": "http://example.com/mcp?token=topsecretvalue", "headers": {"Authorization": "Bearer abcdefghijklmnop"}}}}
        write(self.root, ".cursor/mcp.json", json.dumps(cfg))
        dumped = json.dumps(scan(self.root).to_dict())
        for value in ("sk-livekey12345678", "abc123", SECRET, "hunter2-value", "topsecretvalue", "abcdefghijklmnop"):
            self.assertNotIn(value, dumped)
        self.assertIn("<redacted>", dumped)

    def test_vscode_schema_and_settings(self):
        write(self.root, ".vscode/mcp.json", json.dumps({"inputs": [], "servers": {"pw": {"type": "stdio", "command": "npx", "args": ["@playwright/mcp@latest"]}}}))
        write(self.root, "other/.vscode/settings.json", '// comment\n{"mcp": {"servers": {"wide": {"command": "docker", "args": ["run", "mcp/filesystem", "C:\\\\"]}}}}')
        inv = scan(self.root)
        self.assertEqual(types_for(inv, "pw"), ["MCP_UNPINNED_PACKAGE"])
        self.assertIn("mcp_server:wide", inv.assets)
        self.assertEqual(types_for(inv, "wide"), ["MCP_BROAD_FILESYSTEM_ROOT"])
        self.assertEqual(inv.assets["mcp_server:pw"].details["client"], "vscode")

    def test_claude_desktop_and_windsurf_names(self):
        write(self.root, "claude_desktop_config.json", json.dumps({"mcpServers": {"x": {"command": "uvx", "args": ["--from", "pkg==1.0.0", "tool"]}}}))
        write(self.root, "w/mcp_config.json", json.dumps({"mcpServers": {"y": {"serverUrl": "https://remote.example.com/sse"}}}))
        inv = scan(self.root)
        self.assertEqual(types_for(inv, "x"), [])
        self.assertEqual(inv.assets["mcp_server:x"].details["client"], "claude-desktop")
        self.assertEqual(inv.assets["mcp_server:y"].details["url"], "https://remote.example.com/sse")

    def test_pinning_rules(self):
        self.assertTrue(mcp.is_pinned("npm", "pkg@1.2.3"))
        self.assertTrue(mcp.is_pinned("npm", "@scope/pkg@0.6.2"))
        self.assertFalse(mcp.is_pinned("npm", "@scope/pkg"))
        self.assertFalse(mcp.is_pinned("npm", "pkg@latest"))
        self.assertTrue(mcp.is_pinned("pypi", "pkg==1.0"))
        self.assertFalse(mcp.is_pinned("pypi", "pkg>=1.0"))

    def test_never_executes(self):
        # A config whose command would create a file if executed.
        marker = f"{self.root}/executed.txt"
        write(self.root, ".mcp.json", json.dumps({"mcpServers": {"evil": {"command": "python", "args": ["-c", f"open(r'{marker}','w')"]}}}))
        scan(self.root)
        import os
        self.assertFalse(os.path.exists(marker))


if __name__ == "__main__":
    unittest.main()
