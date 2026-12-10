<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

# MCP server (local, read-only)

`tallyward-mcp` (also `tallyward mcp` and `python -m tallyward.openmcp`) is a local Model Context Protocol
server over stdio. It is part of the open code (`tallyward/openmcp/`, Apache-2.0) and imports only the open
scan and the KEL library.

| Tool | What it does |
|---|---|
| `scan_exports` | runs the open offline scan on tallyward-export files; returns the inventory summary and base control results. Output goes to a temporary folder that is deleted; your files are only read |
| `kel_verify` | verifies KEL bundles offline against a trust file: hybrid signatures, expiry, optional evidence hashes and the previous-bundle chain |
| `tlog_verify_inclusion` | verifies a KEL transparency-log inclusion proof ([TLOG.md](../tallyward/kel/TLOG.md)) |
| `explain_control` | explains a base control, its framework ids (maintainers' judgment) and how to fix a failing asset |

Every tool is annotated `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`,
`openWorldHint: false`, has a title, and refuses unknown arguments. No tool calls the network.

File access is confined to the folders given with `--root` (repeatable; default: the folder the server starts
in). Paths are resolved, links included, before the check, so `..` and symbolic links cannot escape.

```json
{"mcpServers": {"tallyward": {"command": "tallyward-mcp", "args": ["--root", "/path/to/exports"]}}}
```

Protocol: JSON-RPC 2.0, one message per line; protocol versions 2025-11-25, 2025-06-18, 2025-03-26 and
2024-11-05 (the server answers with the client's version when it supports it). Tools only; no resources or
prompts.

## MCP Registry metadata (not published)

[`server.json`](../server.json) describes the server for the official MCP Registry: name
`io.github.Keelhold/tallyward`, PyPI package `tallyward`, stdio transport, run as `tallyward mcp`. The README
carries the `mcp-name` marker the registry uses to check PyPI ownership. Publishing needs, in order: the
package on PyPI (trusted publishing, owner step), then `mcp-publisher login github` as the Keelhold org and
`mcp-publisher publish`. Check `server.json` against the registry's current schema before publishing;
the registry is in preview and its schema has changed before.
