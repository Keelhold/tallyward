# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
"""Front-ends for the flight recorder. Each imports its framework lazily; none is needed by the core.

- generic.py:   decorator, command wrapper, JSON event ingest and HTTP receiver (no AI needed)
- mcp_proxy.py: MCP stdio proxy with an optional allow/deny policy (intercepted)
- claude.py:    Claude Code command hook and Claude Agent SDK hooks (intercepted)
- langchain.py: LangChain / LangGraph callback handler (intercepted)
- otel.py:      OpenTelemetry SpanProcessor for GenAI execute_tool spans (observed)
"""
