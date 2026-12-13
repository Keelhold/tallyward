# AI Agent Governance Index

Generated 2026-12-10 by tallyward-scan 0.2.0: 197 of 200 listed public repositories scanned (static, read-only, unauthenticated download of the default branch; YAML parser: pyyaml 6.0.2 safe_load).

First edition. The list is the 200 most-starred public repositories (on 2026-12-10) whose main purpose is building or running AI agents, MCP servers or SDKs, or LLM applications and their infrastructure; selection steps are in [repos.txt](repos.txt). Counts describe repository configuration files only (agent instruction files, MCP configs, GitHub Actions token permissions, CODEOWNERS), not the software the projects ship. A count can reflect a platform default or a deliberate trade-off rather than an oversight.

> **Automated heuristic checks, not an audit.** Each number counts files that match a documented pattern at the recorded commit; it is a prompt to look, not proof of a vulnerability, and says nothing about a project's overall security. Owners can request a correction via an issue in this repo: https://github.com/Keelhold/tallyward/issues

Method, definitions and known limits: https://github.com/Keelhold/tallyward/blob/main/docs/INDEX_METHOD.md

## Aggregate

| Measure | Total | Repos with any |
|---|---|---|
| AI agent instruction/config files | 1870 | 151 of 197 |
| agent config files inside example/template folders (not findings) | 71 | 18 of 197 |
| MCP servers defined | 96 | 43 of 197 |
| MCP servers launched without a pinned version | 9 | 6 of 197 |
| unpinned MCP servers that launch the repository's own package (not findings) | 6 | 5 of 197 |
| MCP servers inside example/template folders (not findings) | 27 | 8 of 197 |
| GitHub Actions workflows | 3931 | 192 of 197 |
| workflow files that could not be parsed or define no jobs | 1 | 1 of 197 |
| workflows with a top-level permissions block | 2970 | 183 of 197 |
| workflows scoped per job only (every job sets permissions) | 362 | 112 of 197 |
| reusable workflows (workflow_call only) inheriting the caller's token | 111 | 24 of 197 |
| workflows with a job on the repository's default token permissions | 487 | 96 of 197 |
| workflow jobs | 10005 | 192 of 197 |
| jobs with a job-level permissions block | 3264 | 174 of 197 |
| workflows granting write-all | 4 | 3 of 197 |
| workflows triggered by pull_request_target | 204 | 89 of 197 |
| workflows running an AI agent action | 49 | 21 of 197 |
| AI agent workflows whose agent job can write (or uses the default token) | 22 | 12 of 197 |
| agent/MCP config files no CODEOWNERS rule assigns an owner | 1185 | 123 of 197 |
| repositories with a CODEOWNERS file | 71 | 71 of 197 |

## Top recommended fixes

Ordered by how many scanned repositories they apply to.

1. Add CODEOWNERS rules for agent instruction files (AGENTS.md, CLAUDE.md, .claude/, .cursor/rules/, .github/copilot-instructions.md) and MCP configs, so changes to what an agent is told and can reach get a named reviewer. (applies to 123 of 197 repositories; 1185 items)
2. Add a top-level `permissions: contents: read` (or `permissions: {}`) to each workflow and grant write scopes only on the jobs that need them. (applies to 96 of 197 repositories; 487 items)
3. Run AI agent steps in a job with read-only token permissions and move write actions (comments, labels, pushes) to a separate job that checks the agent's output first. (applies to 12 of 197 repositories; 22 items)
4. Pin third-party MCP servers launched with npx/uvx/docker to an exact version or image digest. (applies to 6 of 197 repositories; 9 items)
5. Replace `permissions: write-all` with the specific scopes the workflow needs. (applies to 3 of 197 repositories; 4 items)

## Per repository

Findings = MCP servers launched without a pinned version + workflows with a job on the repository's default token permissions + workflows granting write-all + AI agent workflows whose agent job can write (or uses the default token) + agent/MCP config files no CODEOWNERS rule assigns an owner.

| Repository | Commit | Agent configs | MCP servers (unpinned) | Workflows: total / top-level perms / default-token | AI agent workflows with write | Agent/MCP configs without owner | Findings |
|---|---|---|---|---|---|---|---|
| [1jehuang/jcode](https://github.com/1jehuang/jcode) | 90fbb4625560 | 2 | 0 (0) | 25 / 22 / 3 | 0 | 3 | 6 |
| [1Panel-dev/MaxKB](https://github.com/1Panel-dev/MaxKB) | fa70c30e8ae4 | 4 | 0 (0) | 9 / 1 / 8 | 0 | 4 | 12 |
| [78/xiaozhi-esp32](https://github.com/78/xiaozhi-esp32) | c2b74ab904fb | 1 | 0 (0) | 3 / 3 / 0 | 0 | 1 | 1 |
| [a2aproject/A2A](https://github.com/a2aproject/A2A) | bf2568816656 | 1 | 0 (0) | 13 / 3 / 1 | 0 | 0 | 1 |
| [activepieces/activepieces](https://github.com/activepieces/activepieces) | 0cd3939d06ac | 19 | 1 (0) | 42 / 20 / 18 | 0 | 3 | 21 |
| [agentscope-ai/agentscope](https://github.com/agentscope-ai/agentscope) | 64e1ac65338a | 2 | 0 (0) | 14 / 6 / 7 | 0 | 2 | 9 |
| [agno-agi/agno](https://github.com/agno-agi/agno) | ef10c2c42fbf | 2 | 0 (0) | 8 / 3 / 4 | 1 | 0 | 5 |
| [ahujasid/mcp-for-blender](https://github.com/ahujasid/mcp-for-blender) | 7bb410676253 | 0 | 2 (0) | 0 / 0 / 0 | 0 | 2 | 2 |
| [Aider-AI/aider](https://github.com/Aider-AI/aider) | 5dc9490bb35f | 0 | 0 (0) | 10 / 1 / 8 | 0 | 0 | 8 |
| [alibaba/open-code-review](https://github.com/alibaba/open-code-review) | 6bb0753a002f | 4 | 0 (0) | 15 / 14 / 0 | 0 | 4 | 4 |
| [alibaba/page-agent](https://github.com/alibaba/page-agent) | d8dd334487cb | 3 | 0 (0) | 4 / 3 / 0 | 0 | 3 | 3 |
| [anomalyco/opencode](https://github.com/anomalyco/opencode) | 3d9e6d9b8b79 | 21 | 0 (0) | 24 / 19 / 1 | 0 | 21 | 22 |
| [anthropics/claude-code](https://github.com/anthropics/claude-code) | c726d7b6091b | 4 | 0 (0) | 14 / 8 / 0 | 2 | 4 | 6 |
| [apify/apify-mcp-server](https://github.com/apify/apify-mcp-server) | b5d403f301e5 | 6 | 3 (0) | 16 / 4 / 6 | 0 | 7 | 13 |
| [arc53/DocsGPT](https://github.com/arc53/DocsGPT) | af1d2c7bbff8 | 2 | 0 (0) | 31 / 31 / 0 | 0 | 2 | 2 |
| [assafelovic/gpt-researcher](https://github.com/assafelovic/gpt-researcher) | 38bfe6814ef4 | 1 | 1 (0) | 5 / 3 / 2 | 0 | 2 | 4 |
| [AstrBotDevs/AstrBot](https://github.com/AstrBotDevs/AstrBot) | a00a06e7b3a0 | 2 | 0 (0) | 13 / 5 / 5 | 0 | 2 | 7 |
| [AsyncFuncAI/deepwiki-open](https://github.com/AsyncFuncAI/deepwiki-open) | 327da9735eac | 0 | 0 (0) | 2 / 1 / 0 | 0 | 0 | 0 |
| [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) | f2723d43a27d | 0 | 0 (0) | 3 / 2 / 1 | 0 | 0 | 1 |
| [BerriAI/litellm](https://github.com/BerriAI/litellm) | b17ea069cbde | 142 | 0 (0) | 42 / 40 / 0 | 0 | 142 | 142 |
| [binary-husky/gpt_academic](https://github.com/binary-husky/gpt_academic) | d6bde0fa5437 | 0 | 0 (0) | 7 / 0 / 1 | 0 | 0 | 1 |
| [BloopAI/vibe-kanban](https://github.com/BloopAI/vibe-kanban) | 09576b3e6589 | 4 | 0 (0) | 9 / 4 / 1 | 0 | 4 | 5 |
| [browser-use/browser-harness](https://github.com/browser-use/browser-harness) | 7e378be413d4 | 1 | 0 (0) | 3 / 2 / 0 | 0 | 1 | 1 |
| [browser-use/browser-use](https://github.com/browser-use/browser-use) | 8e6a1c11b8f8 | 2 | 0 (0) | 8 / 7 / 0 | 1 | 2 | 3 |
| [browserbase/stagehand](https://github.com/browserbase/stagehand) | 7bf468f5df31 | 3 | 2 (0) | 6 / 6 / 0 | 0 | 6 | 6 |
| [bytedance/deer-flow](https://github.com/bytedance/deer-flow) | dfce44edbd7f | 62 | 0 (0) | 23 / 16 / 3 | 0 | 62 | 65 |
| [camel-ai/camel](https://github.com/camel-ai/camel) | 39675915b77b | 0 | 0 (0) | 13 / 11 / 0 | 0 | 0 | 0 |
| [can1357/oh-my-pi](https://github.com/can1357/oh-my-pi) | 6db4edd21a3d | 3 | 0 (0) | 4 / 4 / 0 | 0 | 3 | 3 |
| [Canner/WrenAI](https://github.com/Canner/WrenAI) | ecd593ed64da | 11 | 0 (0) | 23 / 21 / 0 | 0 | 11 | 11 |
| [career-ops-hq/career-ops](https://github.com/career-ops-hq/career-ops) | 645419a8197f | 12 | 0 (0) | 31 / 28 / 0 | 0 | 1 | 1 |
| [charmbracelet/crush](https://github.com/charmbracelet/crush) | e833ada3a10a | 4 | 0 (0) | 10 / 10 / 0 | 0 | 4 | 4 |
| [chatboxai/chatbox](https://github.com/chatboxai/chatbox) | f88d14be8a72 | 2 | 0 (0) | 0 / 0 / 0 | 0 | 2 | 2 |
| [ChatGPTNextWeb/NextChat](https://github.com/ChatGPTNextWeb/NextChat) | 1d3dc3315129 | 0 | 0 (0) | 7 / 3 / 3 | 0 | 0 | 3 |
| [CherryHQ/cherry-studio](https://github.com/CherryHQ/cherry-studio) | d82e6d4bc53b | 8 | 0 (0) | 25 / 21 / 0 | 1 | 8 | 9 |
| [chroma-core/chroma](https://github.com/chroma-core/chroma) | de23e66316ca | 3 | 0 (0) | 23 / 4 / 11 | 0 | 3 | 16 |
| [ChromeDevTools/chrome-devtools-mcp](https://github.com/ChromeDevTools/chrome-devtools-mcp) | fa590dc68973 | 2 | 1 (0) | 6 / 6 / 0 | 0 | 3 | 3 |
| [Cinnamon/kotaemon](https://github.com/Cinnamon/kotaemon) | 9ad3e4e49aa3 | 0 | 0 (0) | 5 / 1 / 3 | 0 | 0 | 4 |
| [cline/cline](https://github.com/cline/cline) | 271201e0432e | 21 | 0 (0) | 17 / 12 / 0 | 0 | 20 | 20 |
| [code-yeongyu/oh-my-openagent](https://github.com/code-yeongyu/oh-my-openagent) | 8d45a843aa48 | 150 | 5 (0) | 43 / 37 / 3 | 0 | 153 | 156 |
| [codewhale-hq/Codewhale](https://github.com/codewhale-hq/Codewhale) | 1b75a9a486b1 | 6 | 0 (0) | 34 / 34 / 0 | 0 | 0 | 0 |
| [colbymchenry/codegraph](https://github.com/colbymchenry/codegraph) | 2cd3e703ee6e | 6 | 0 (0) | 2 / 2 / 0 | 0 | 6 | 6 |
| [coleam00/Archon](https://github.com/coleam00/Archon) | f5ef21f100df | 45 | 0 (0) | 6 / 1 / 4 | 0 | 45 | 49 |
| [ComposioHQ/composio](https://github.com/ComposioHQ/composio) | 574ba0456396 | 13 | 0 (0) | 49 / 48 / 0 | 3 | 4 | 7 |
| [confident-ai/deepeval](https://github.com/confident-ai/deepeval) | 895258baaa72 | 1 | 0 (0) | 20 / 5 / 14 | 0 | 1 | 15 |
| [continuedev/continue](https://github.com/continuedev/continue) | 5522c6f44ca0 | 2 | 1 (1) | 31 / 16 / 9 | 0 | 0 | 10 |
| [CopilotKit/CopilotKit](https://github.com/CopilotKit/CopilotKit) | b273ad76ead8 | 20 | 2 (1) | 81 / 80 / 0 | 0 | 0 | 1 |
| [coze-dev/coze-studio](https://github.com/coze-dev/coze-studio) | fefb05ff27be | 2 | 1 (0) | 8 / 6 / 0 | 0 | 0 | 0 |
| [crewAIInc/crewAI](https://github.com/crewAIInc/crewAI) | 218d9c46f84c | 1 | 0 (0) | 20 / 16 / 0 | 0 | 1 | 1 |
| [czlonkowski/n8n-mcp](https://github.com/czlonkowski/n8n-mcp) | 12fa823e7c50 | 10 | 0 (0) | 10 / 10 / 0 | 0 | 0 | 0 |
| [DayuanJiang/next-ai-draw-io](https://github.com/DayuanJiang/next-ai-draw-io) | 0fcab5ced87a | 0 | 1 (0) | 7 / 5 / 0 | 0 | 1 | 1 |
| [deepseek-ai/deepseek-harness](https://github.com/deepseek-ai/deepseek-harness) | da0d9842537f | 30 | 0 (0) | 38 / 38 / 0 | 0 | 30 | 30 |
| [deepset-ai/haystack](https://github.com/deepset-ai/haystack) | e18b641ba6f9 | 17 | 0 (0) | 36 / 36 / 0 | 0 | 0 | 0 |
| [DeusData/codebase-memory-mcp](https://github.com/DeusData/codebase-memory-mcp) | 600b755f3e64 | 0 | 1 (0) | 26 / 26 / 0 | 0 | 0 | 0 |
| [different-ai/openwork](https://github.com/different-ai/openwork) | 45229a2a9b85 | 6 | 0 (0) | 61 / 59 / 0 | 0 | 7 | 7 |
| [dyad-sh/dyad](https://github.com/dyad-sh/dyad) | 35500f6c53e1 | 27 | 0 (0) | 22 / 15 / 2 | 2 | 27 | 31 |
| [earendil-works/pi](https://github.com/earendil-works/pi) | 4b6371abaac1 | 1 | 0 (0) | 16 / 9 / 2 | 0 | 1 | 3 |
| [elizaOS/eliza](https://github.com/elizaOS/eliza) | b58f99d4f389 | 2 | 0 (0) | 10 / 8 / 0 | 0 | 2 | 2 |
| [emcie-co/parlant](https://github.com/emcie-co/parlant) | 81f79b7bb4df | 1 | 0 (0) | 7 / 3 / 3 | 0 | 1 | 4 |
| [eosphoros-ai/DB-GPT](https://github.com/eosphoros-ai/DB-GPT) | 8aaa3329d9e0 | 2 | 0 (0) | 10 / 6 / 3 | 0 | 2 | 5 |
| [farion1231/cc-switch](https://github.com/farion1231/cc-switch) | e34b91cfcf0a | 0 | 0 (0) | 7 / 5 / 1 | 0 | 0 | 1 |
| [feder-cr/Jobs_Applier_AI_Agent](https://github.com/feder-cr/Jobs_Applier_AI_Agent) | 7dddf39a54e9 | 0 | 0 (0) | 3 / 3 / 0 | 0 | 0 | 0 |
| [firecrawl/firecrawl](https://github.com/firecrawl/firecrawl) | 2703706f6b8f | 2 | 0 (0) | 38 / 31 / 7 | 1 | 2 | 10 |
| [Fosowl/agenticSeek](https://github.com/Fosowl/agenticSeek) | 4e3fb7565aad | 0 | 0 (0) | 0 / 0 / 0 | 0 | 0 | 0 |
| [FoundationAgents/MetaGPT](https://github.com/FoundationAgents/MetaGPT) | 11cdf466d042 | 0 | 0 (0) | 5 / 0 / 4 | 0 | 0 | 4 |
| [gastownhall/beads](https://github.com/gastownhall/beads) | fe6d3ca86ee1 | 8 | 0 (0) | 23 / 18 / 5 | 0 | 8 | 13 |
| [getpaseo/paseo](https://github.com/getpaseo/paseo) | 4f65e6b3c57c | 3 | 0 (0) | 13 / 5 / 4 | 0 | 3 | 7 |
| [getzep/graphiti](https://github.com/getzep/graphiti) | 73499b82056d | 3 | 0 (0) | 15 / 10 / 0 | 0 | 3 | 3 |
| [ggml-org/llama.cpp](https://github.com/ggml-org/llama.cpp) | 62e9a6c5690a | 6 | 0 (0) | 66 / 64 / 0 | 0 | 2 | 2 |
| [github/github-mcp-server](https://github.com/github/github-mcp-server) | 4a307cb0dcac | 2 | 2 (0) | 13 / 9 / 0 | 0 | 0 | 0 |
| [google-gemini/gemini-cli](https://github.com/google-gemini/gemini-cli) | 81ea1a3773fe | 35 | 0 (0) | 47 / 19 / 9 | 5 | 0 | 15 |
| [google/adk-python](https://github.com/google/adk-python) | c30a93cd67ca | 2 | 0 (0) | 14 / 11 / 0 | 0 | 2 | 2 |
| [google/langextract](https://github.com/google/langextract) | 0c2cd083f42a | 0 | 0 (0) | 12 / 12 / 0 | 0 | 0 | 0 |
| [Graphify-Labs/graphify](https://github.com/Graphify-Labs/graphify) | 10e7522ede1b | 2 | 0 (0) | 5 / 3 / 1 | 0 | 0 | 1 |
| [guidance-ai/guidance](https://github.com/guidance-ai/guidance) | 21b1d90dfbeb | 0 | 0 (0) | 12 / 6 / 4 | 0 | 0 | 4 |
| [harry0703/MoneyPrinterTurbo](https://github.com/harry0703/MoneyPrinterTurbo) | b70e72ce8a2e | 0 | 0 (0) | 3 / 2 / 1 | 0 | 0 | 1 |
| [headroomlabs-ai/headroom](https://github.com/headroomlabs-ai/headroom) | af9f752c802a | 2 | 0 (0) | 25 / 23 / 0 | 0 | 0 | 0 |
| [herdrdev/herdr](https://github.com/herdrdev/herdr) | fc0f99a5c54e | 9 | 0 (0) | 11 / 9 / 0 | 0 | 9 | 9 |
| [hindsightai/hindsight](https://github.com/hindsightai/hindsight) | 534f2c46fb79 | 9 | 2 (0) | 9 / 5 / 3 | 0 | 11 | 14 |
| [HKUDS/CLI-Anything](https://github.com/HKUDS/CLI-Anything) | 34f519533bc1 | 0 | 0 (0) | 7 / 5 / 1 | 0 | 0 | 1 |
| [HKUDS/DeepTutor](https://github.com/HKUDS/DeepTutor) | 9fb92e0e84b9 | 2 | 0 (0) | 15 / 12 / 3 | 0 | 0 | 3 |
| [HKUDS/LightRAG](https://github.com/HKUDS/LightRAG) | f33d049d5f03 | 4 | 0 (0) | 13 / 13 / 0 | 0 | 4 | 4 |
| [HKUDS/nanobot](https://github.com/HKUDS/nanobot) | d595697ff98e | 1 | 0 (0) | 7 / 7 / 0 | 0 | 1 | 1 |
| [HKUDS/RAG-Anything](https://github.com/HKUDS/RAG-Anything) | 97bd0a0ef49b | 0 | 0 (0) | 3 / 1 / 2 | 0 | 0 | 2 |
| [HKUDS/Vibe-Trading](https://github.com/HKUDS/Vibe-Trading) | d23ffd9d8975 | 0 | 0 (0) | 6 / 2 / 2 | 0 | 0 | 2 |
| [huggingface/smolagents](https://github.com/huggingface/smolagents) | d4b50abb3d5a | 1 | 0 (0) | 8 / 5 / 3 | 0 | 1 | 4 |
| [infiniflow/ragflow](https://github.com/infiniflow/ragflow) | a319f41ec0d3 | 3 | 1 (0) | 4 / 4 / 0 | 0 | 0 | 0 |
| [ItzCrazyKns/Vane](https://github.com/ItzCrazyKns/Vane) | 81b04e803e4b | 0 | 0 (0) | 1 / 0 / 1 | 0 | 0 | 1 |
| [janhq/jan](https://github.com/janhq/jan) | 49a84bdeaebd | 0 | 0 (0) | 43 / 4 / 17 | 0 | 0 | 17 |
| [jarrodwatts/claude-hud](https://github.com/jarrodwatts/claude-hud) | 4669accbf2e8 | 1 | 0 (0) | 3 / 3 / 0 | 0 | 1 | 1 |
| [karpathy/autoresearch](https://github.com/karpathy/autoresearch) | 228791fb499a | 0 | 0 (0) | 0 / 0 / 0 | 0 | 0 | 0 |
| [khoj-ai/khoj](https://github.com/khoj-ai/khoj) | ae229ca894c0 | 0 | 0 (0) | 11 / 1 / 8 | 0 | 0 | 8 |
| [Kilo-Org/kilocode](https://github.com/Kilo-Org/kilocode) | b6b344e9bd8c | 16 | 1 (1) | 36 / 34 / 0 | 0 | 17 | 18 |
| [kortix-ai/CompanyOS](https://github.com/kortix-ai/CompanyOS) | 098990992294 | 8 | 1 (0) | 41 / 34 / 1 | 0 | 0 | 1 |
| [labring/FastGPT](https://github.com/labring/FastGPT) | 43663a449a63 | 2 | 0 (0) | 23 / 13 / 0 | 0 | 2 | 2 |
| [langbot-app/LangBot](https://github.com/langbot-app/LangBot) | 659cd08b4464 | 3 | 5 (4) | 41 / 36 / 2 | 0 | 4 | 10 |
| [langchain-ai/deepagents](https://github.com/langchain-ai/deepagents) | 7e620b60e3a7 | 7 | 2 (0) | 59 / 59 / 0 | 0 | 4 | 4 |
| [langchain-ai/langchain](https://github.com/langchain-ai/langchain) | 467074628456 | 1 | 2 (0) | 27 / 27 / 0 | 0 | 2 | 2 |
| [langchain-ai/langchainjs](https://github.com/langchain-ai/langchainjs) | 3eb895fe57d5 | 1 | 0 (0) | 21 / 21 / 0 | 0 | 1 | 1 |
| [langchain-ai/langgraph](https://github.com/langchain-ai/langgraph) | 2415150f2b93 | 1 | 0 (0) | 17 / 14 / 0 | 0 | 1 | 1 |
| [langflow-ai/langflow](https://github.com/langflow-ai/langflow) | 153b63a948ef | 3 | 0 (0) | 54 / 20 / 19 | 0 | 3 | 22 |
| [langfuse/langfuse](https://github.com/langfuse/langfuse) | 7960405b5cce | 22 | 0 (0) | 39 / 39 / 0 | 0 | 22 | 22 |
| [langgenius/dify](https://github.com/langgenius/dify) | a281f3aef71b | 12 | 1 (0) | 46 / 34 / 5 | 1 | 0 | 6 |
| [letta-ai/letta](https://github.com/letta-ai/letta) | 8816d3a85168 | 1 | 0 (0) | 1 / 1 / 0 | 0 | 1 | 1 |
| [LibreChat-AI/LibreChat](https://github.com/LibreChat-AI/LibreChat) | 5e0348c70073 | 3 | 0 (0) | 48 / 47 / 0 | 0 | 3 | 3 |
| [lobehub/lobehub](https://github.com/lobehub/lobehub) | b1a214fefacf | 3 | 0 (0) | 32 / 32 / 0 | 0 | 3 | 3 |
| [mastra-ai/mastra](https://github.com/mastra-ai/mastra) | 181631cc843c | 47 | 1 (0) | 37 / 32 / 0 | 0 | 0 | 0 |
| [mem0ai/mem0](https://github.com/mem0ai/mem0) | 50d6f4435b39 | 11 | 5 (0) | 34 / 9 / 14 | 0 | 16 | 30 |
| [MemoriLabs/Memori](https://github.com/MemoriLabs/Memori) | 574b1ea3e876 | 0 | 0 (0) | 11 / 5 / 6 | 0 | 0 | 6 |
| [MemPalace/mempalace](https://github.com/MemPalace/mempalace) | 4b446e965a3b | 1 | 4 (0) | 6 / 3 / 3 | 0 | 0 | 3 |
| [microsoft/agent-lightning](https://github.com/microsoft/agent-lightning) | 6a48944cbf0c | 0 | 0 (0) | 5 / 5 / 0 | 0 | 0 | 0 |
| [microsoft/graphrag](https://github.com/microsoft/graphrag) | 51363e0f7f32 | 0 | 0 (0) | 11 / 8 / 2 | 0 | 0 | 2 |
| [microsoft/playwright-mcp](https://github.com/microsoft/playwright-mcp) | 2d95b41480aa | 1 | 0 (0) | 7 / 5 / 1 | 0 | 1 | 2 |
| [microsoft/semantic-kernel](https://github.com/microsoft/semantic-kernel) | 954afe44d358 | 0 | 0 (0) | 24 / 14 / 4 | 0 | 0 | 4 |
| [mindsdb/mindshub](https://github.com/mindsdb/mindshub) | 3f7d3c690295 | 1 | 0 (0) | 2 / 2 / 0 | 0 | 1 | 1 |
| [Mintplex-Labs/anything-llm](https://github.com/Mintplex-Labs/anything-llm) | 05e3446c4508 | 0 | 0 (0) | 9 / 1 / 4 | 0 | 0 | 4 |
| [mksglu/context-mode](https://github.com/mksglu/context-mode) | e7a45fc15ce4 | 2 | 2 (0) | 6 / 5 / 1 | 0 | 4 | 5 |
| [mlc-ai/web-llm](https://github.com/mlc-ai/web-llm) | df83db6cb05b | 0 | 0 (0) | 5 / 1 / 4 | 0 | 0 | 4 |
| [modelcontextprotocol/python-sdk](https://github.com/modelcontextprotocol/python-sdk) | 77001c96f950 | 4 | 0 (0) | 10 / 8 / 0 | 0 | 4 | 4 |
| [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers) | e849e7cd1967 | 14 | 1 (0) | 12 / 10 / 0 | 0 | 15 | 15 |
| [mudler/LocalAI](https://github.com/mudler/LocalAI) | b547d48221eb | 1 | 0 (0) | 58 / 27 / 19 | 0 | 1 | 20 |
| [multica-ai/multica](https://github.com/multica-ai/multica) | 056f6bde410d | 4 | 0 (0) | 9 / 7 / 2 | 0 | 4 | 6 |
| [n8n-io/n8n](https://github.com/n8n-io/n8n) | 80410074f1b9 | 46 | 0 (0) | 120 / 68 / 28 | 0 | 46 | 74 |
| [nanocoai/nanoclaw](https://github.com/nanocoai/nanoclaw) | 0a94186254c4 | 64 | 0 (0) | 8 / 6 / 0 | 0 | 64 | 64 |
| [nextai-translator/nextai-translator](https://github.com/nextai-translator/nextai-translator) | f98f4adfd0c2 | 1 | 0 (0) | 6 / 0 / 5 | 0 | 1 | 6 |
| [nexu-io/open-design](https://github.com/nexu-io/open-design) | 5898d2fe6b4f | 25 | 1 (0) | 55 / 53 / 0 | 0 | 22 | 22 |
| [NousResearch/hermes-agent](https://github.com/NousResearch/hermes-agent) | 74b6bbd28dec | 16 | 0 (0) | 56 / 55 / 0 | 0 | 16 | 16 |
| [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) | 59827668ac62 | 0 | 0 (0) | 4 / 4 / 0 | 0 | 0 | 0 |
| [ollama/ollama](https://github.com/ollama/ollama) | 1f304ef994e5 | 2 | 0 (0) | 9 / 5 / 4 | 0 | 2 | 6 |
| [onlook-dev/onlook](https://github.com/onlook-dev/onlook) | d53c614537c0 | 2 | 0 (0) | 2 / 2 / 0 | 0 | 2 | 2 |
| [onyx-dot-app/onyx](https://github.com/onyx-dot-app/onyx) | 62b18b7e417c | 7 | 9 (1) | 71 / 66 / 0 | 0 | 0 | 1 |
| [oobabooga/textgen](https://github.com/oobabooga/textgen) | c93f88712395 | 0 | 0 (0) | 7 / 7 / 0 | 0 | 0 | 0 |
| [open-webui/open-webui](https://github.com/open-webui/open-webui) | f8e9e6cef585 | 0 | 0 (0) | 6 / 3 / 0 | 0 | 0 | 0 |
| [openai/codex](https://github.com/openai/codex) | 05e2ff0f8af3 | 5 | 1 (0) | 28 / 6 / 8 | 0 | 5 | 13 |
| [openai/evals](https://github.com/openai/evals) | 8eac7a7de521 | 0 | 0 (0) | 2 / 0 / 2 | 0 | 0 | 2 |
| [openai/openai-agents-python](https://github.com/openai/openai-agents-python) | 750c23c8442c | 1 | 0 (0) | 10 / 9 / 0 | 0 | 0 | 0 |
| [openai/openai-python](https://github.com/openai/openai-python) | 5c20f8bd4d07 | 1 | 0 (0) | 6 / 4 / 0 | 0 | 0 | 0 |
| [openai/symphony](https://github.com/openai/symphony) | be10a1b79df7 | 1 | 0 (0) | 4 / 3 / 1 | 0 | 1 | 2 |
| [OpenBMB/ChatDev](https://github.com/OpenBMB/ChatDev) | 464a681ba7bd | 0 | 0 (0) | 1 / 0 / 1 | 0 | 0 | 1 |
| [OpenHands/OpenHands](https://github.com/OpenHands/OpenHands) | 16cace31be4a | 2 | 0 (0) | 27 / 20 / 1 | 0 | 2 | 3 |
| [openinterpreter/openinterpreter](https://github.com/openinterpreter/openinterpreter) | 95fba1197093 | 5 | 1 (0) | 32 / 10 / 8 | 0 | 5 | 13 |
| [OpenMontageInc/OpenMontage](https://github.com/OpenMontageInc/OpenMontage) | d56b9ab8d55a | 64 | 0 (0) | 1 / 1 / 0 | 0 | 0 | 0 |
| [opensandbox-group/OpenSandbox](https://github.com/opensandbox-group/OpenSandbox) | 8a43aa391c3e | 8 | 0 (0) | 25 / 25 / 0 | 0 | 0 | 0 |
| [oraios/serena](https://github.com/oraios/serena) | 09b14b9bdb68 | 3 | 0 (0) | 9 / 5 / 0 | 0 | 3 | 3 |
| [OtterMind/Chat2DB](https://github.com/OtterMind/Chat2DB) | 96428d5a6598 | 1 | 0 (0) | 9 / 9 / 0 | 0 | 0 | 0 |
| [Panniantong/Agent-Reach](https://github.com/Panniantong/Agent-Reach) | 8d9ecc1f5521 | 0 | 0 (0) | 2 / 1 / 1 | 0 | 0 | 1 |
| [paperclipai/paperclip](https://github.com/paperclipai/paperclip) | ed8a7d27b79f | 21 | 3 (0) | 42 / 35 / 1 | 0 | 24 | 25 |
| [pingdotgg/t3code](https://github.com/pingdotgg/t3code) | 3c9596253ee1 | 7 | 0 (0) | 30 / 30 / 0 | 0 | 7 | 7 |
| [PrefectHQ/fastmcp](https://github.com/PrefectHQ/fastmcp) | ef6cadee0df5 | 2 | 0 (0) | 39 / 34 / 1 | 1 | 2 | 4 |
| [PrimeIntellect-ai/prime-agent](https://github.com/PrimeIntellect-ai/prime-agent) | 04c031cc2f41 | 1 | 0 (0) | 13 / 13 / 0 | 0 | 1 | 1 |
| [pydantic/pydantic-ai](https://github.com/pydantic/pydantic-ai) | 142d8ffb0d66 | 27 | 0 (0) | 46 / 46 / 0 | 1 | 25 | 26 |
| [QuantumNous/new-api](https://github.com/QuantumNous/new-api) | bdad0460966b | 3 | 0 (0) | 6 / 3 / 1 | 0 | 3 | 4 |
| [QwenLM/qwen-code](https://github.com/QwenLM/qwen-code) | 7bdee4b1cbe5 | 12 | 0 (0) | 73 / 56 / 1 | 0 | 3 | 4 |
| [rohitg00/agentmemory](https://github.com/rohitg00/agentmemory) | d23b2d1a771b | 1 | 2 (0) | 5 / 5 / 0 | 0 | 3 | 3 |
| [rowboatlabs/rowboat](https://github.com/rowboatlabs/rowboat) | 893c923b472a | 6 | 0 (0) | 4 / 2 / 1 | 0 | 6 | 7 |
| [rtk-ai/rtk](https://github.com/rtk-ai/rtk) | 771733e79b5c | 37 | 0 (0) | 7 / 6 / 0 | 0 | 37 | 37 |
| [run-llama/llama_index](https://github.com/run-llama/llama_index) | abf5e30743f8 | 0 | 0 (0) | 16 / 5 / 10 | 0 | 0 | 10 |
| [ruvnet/ruflo](https://github.com/ruvnet/ruflo) | cff6df269301 | 314 | 6 (0) | 39 / 12 / 26 | 0 | 0 | 26 |
| [sansan0/TrendRadar](https://github.com/sansan0/TrendRadar) | c4dd60638140 | 0 | 0 (0) | 5 / 2 / 1 | 0 | 0 | 1 |
| [ScrapeGraphAI/Scrapegraph-ai](https://github.com/ScrapeGraphAI/Scrapegraph-ai) | 194055e203af | 1 | 0 (0) | 4 / 1 / 2 | 0 | 1 | 3 |
| [screenpipe/screenpipe](https://github.com/screenpipe/screenpipe) | 6d74497a7e53 | 10 | 1 (0) | 35 / 35 / 0 | 0 | 11 | 11 |
| [sgl-project/sglang](https://github.com/sgl-project/sglang) | 249df173eac1 | 2 | 0 (0) | 138 / 62 / 54 | 0 | 0 | 54 |
| [Significant-Gravitas/AutoGPT](https://github.com/Significant-Gravitas/AutoGPT) | dd86b10f928c | 37 | 0 (0) | 57 / 48 / 0 | 0 | 0 | 0 |
| [SillyTavern/SillyTavern](https://github.com/SillyTavern/SillyTavern) | 82b64a45c34f | 1 | 0 (0) | 10 / 9 / 1 | 0 | 1 | 2 |
| [simstudioai/sim](https://github.com/simstudioai/sim) | e5d924cfa697 | 31 | 0 (0) | 19 / 19 / 0 | 0 | 32 | 32 |
| [songquanpeng/one-api](https://github.com/songquanpeng/one-api) | 8df4a2670b98 | 0 | 0 (0) | 5 / 3 / 1 | 0 | 0 | 1 |
| [stablyai/orca](https://github.com/stablyai/orca) | a4606106595c | 6 | 1 (0) | 58 / 55 / 1 | 0 | 7 | 8 |
| [stanfordnlp/dspy](https://github.com/stanfordnlp/dspy) | e6507f55f082 | 0 | 0 (0) | 6 / 6 / 0 | 0 | 0 | 0 |
| [SWE-agent/SWE-agent](https://github.com/SWE-agent/SWE-agent) | 3ea751c087f3 | 2 | 0 (0) | 4 / 1 / 3 | 0 | 2 | 5 |
| [TauricResearch/TradingAgents](https://github.com/TauricResearch/TradingAgents) | 647ae8b7dde9 | 0 | 0 (0) | 4 / 4 / 0 | 0 | 0 | 0 |
| [Tencent/WeKnora](https://github.com/Tencent/WeKnora) | 22f68558b4f8 | 1 | 0 (0) | 13 / 12 / 1 | 0 | 1 | 2 |
| [The-Vibe-Company/quivr](https://github.com/The-Vibe-Company/quivr) | 10673fa5f01e | 5 | 0 (0) | 9 / 9 / 0 | 0 | 5 | 5 |
| [thedotmack/claude-mem](https://github.com/thedotmack/claude-mem) | 8b63e01c034e | 6 | 7 (0) | 12 / 7 / 2 | 0 | 11 | 13 |
| [thesysdev/openui](https://github.com/thesysdev/openui) | 1d5753490971 | 3 | 0 (0) | 18 / 16 / 2 | 0 | 3 | 5 |
| [tinyhumansai/openhuman](https://github.com/tinyhumansai/openhuman) | 7c7867de5f63 | 16 | 1 (0) | 25 / 23 / 0 | 0 | 0 | 0 |
| [tirth8205/code-review-graph](https://github.com/tirth8205/code-review-graph) | bbdda4b9e4b4 | 4 | 1 (0) | 7 / 7 / 0 | 0 | 5 | 5 |
| [topoteretes/cognee](https://github.com/topoteretes/cognee) | 21d8e0fc6171 | 3 | 0 (0) | 70 / 69 / 0 | 3 | 0 | 3 |
| [trycua/cua](https://github.com/trycua/cua) | 2cbfd8935b14 | 16 | 1 (0) | 174 / 174 / 0 | 0 | 3 | 3 |
| [Twigpine/openclaude](https://github.com/Twigpine/openclaude) | bd27cfbb6043 | 1 | 0 (0) | 5 / 4 / 0 | 0 | 1 | 1 |
| [unclecode/crawl4ai](https://github.com/unclecode/crawl4ai) | 4e4bab5d44a7 | 2 | 0 (0) | 5 / 0 / 4 | 0 | 2 | 6 |
| [upstash/context7](https://github.com/upstash/context7) | 02e1bc114027 | 0 | 7 (0) | 6 / 3 / 0 | 0 | 7 | 7 |
| [usestrix/strix](https://github.com/usestrix/strix) | 3ff18754375a | 1 | 0 (0) | 4 / 4 / 0 | 0 | 1 | 1 |
| [VectifyAI/PageIndex](https://github.com/VectifyAI/PageIndex) | eedd4335f4e2 | 0 | 0 (0) | 4 / 3 / 0 | 0 | 0 | 0 |
| [vercel-labs/agent-browser](https://github.com/vercel-labs/agent-browser) | 41afa9d2075f | 1 | 0 (0) | 2 / 1 / 1 | 0 | 1 | 2 |
| [vercel/ai](https://github.com/vercel/ai) | 73405df977e2 | 5 | 0 (0) | 12 / 12 / 0 | 0 | 5 | 5 |
| [vercel/chatbot](https://github.com/vercel/chatbot) | a8989b522fa3 | 1 | 0 (0) | 2 / 0 / 2 | 0 | 1 | 3 |
| [vllm-project/vllm](https://github.com/vllm-project/vllm) | db95b5286215 | 24 | 0 (0) | 23 / 22 / 0 | 0 | 10 | 10 |
| [volcengine/OpenViking](https://github.com/volcengine/OpenViking) | f4ee389f8cd3 | 3 | 1 (0) | 42 / 28 / 8 | 0 | 4 | 12 |
| [vxcontrol/pentagi](https://github.com/vxcontrol/pentagi) | bfe9bf15a574 | 1 | 0 (0) | 4 / 4 / 0 | 0 | 1 | 1 |
| [warpdotdev/warp](https://github.com/warpdotdev/warp) | dfce782077dc | 2 | 1 (1) | 19 / 8 / 5 | 0 | 3 | 9 |
| [winfunc/opcode](https://github.com/winfunc/opcode) | c24004d3bbc9 | 0 | 0 (0) | 7 / 2 / 3 | 0 | 0 | 3 |
| [xai-org/grok-build](https://github.com/xai-org/grok-build) | 2bdd1d6a6369 | 0 | 0 (0) | 0 / 0 / 0 | 0 | 0 | 0 |
| [Yeachan-Heo/oh-my-claudecode](https://github.com/Yeachan-Heo/oh-my-claudecode) | a1ae209c2868 | 13 | 1 (0) | 8 / 7 / 0 | 0 | 14 | 14 |
| [Zackriya-Solutions/meetily](https://github.com/Zackriya-Solutions/meetily) | 2166bc6fe3ba | 2 | 0 (0) | 8 / 0 / 1 | 0 | 2 | 3 |
| [zeroclaw-labs/zeroclaw](https://github.com/zeroclaw-labs/zeroclaw) | 8071131118ff | 15 | 0 (0) | 32 / 30 / 2 | 0 | 0 | 2 |
| [zhayujie/CowAgent](https://github.com/zhayujie/CowAgent) | bbcd9dd88dce | 0 | 0 (0) | 10 / 5 / 3 | 0 | 0 | 3 |
| [ZhuLinsen/daily_stock_analysis](https://github.com/ZhuLinsen/daily_stock_analysis) | 3bf82d42e494 | 8 | 0 (0) | 8 / 6 / 1 | 0 | 0 | 1 |
| [zylon-ai/private-gpt](https://github.com/zylon-ai/private-gpt) | 80be96c32428 | 2 | 0 (0) | 14 / 10 / 0 | 0 | 2 | 2 |

## Not scanned

- aaif-goose/goose: aaif-goose/goose: archive larger than 300 MiB, skipped
- iOfficeAI/AionUi: iOfficeAI/AionUi: archive larger than 300 MiB, skipped
- comet-ml/opik: comet-ml/opik: archive larger than 300 MiB, skipped

Reproduce: `pip install tallyward[yaml]` then `tallyward-scan --github-list repos.txt --out <dir>`. Per-repository details (file paths behind each count) are in `repos/`.
