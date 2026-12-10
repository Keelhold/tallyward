# AI Agent Governance Index

Generated 2026-12-10 by tallyward-scan 0.2.0: 5 of 5 listed public repositories scanned (static, read-only, unauthenticated download of the default branch; YAML parser: pyyaml 6.0.2 safe_load).

> **Automated heuristic checks, not an audit.** Each number counts files that match a documented pattern at the recorded commit; it is a prompt to look, not proof of a vulnerability, and says nothing about a project's overall security. Owners can request a correction via an issue in this repo: https://github.com/Keelhold/tallyward/issues

Method, definitions and known limits: https://github.com/Keelhold/tallyward/blob/main/docs/INDEX_METHOD.md

## Aggregate

| Measure | Total | Repos with any |
|---|---|---|
| AI agent instruction/config files | 31 | 5 of 5 |
| agent config files inside example/template folders (not findings) | 4 | 1 of 5 |
| MCP servers defined | 0 | 0 of 5 |
| MCP servers launched without a pinned version | 0 | 0 of 5 |
| unpinned MCP servers that launch the repository's own package (not findings) | 0 | 0 of 5 |
| MCP servers inside example/template folders (not findings) | 0 | 0 of 5 |
| GitHub Actions workflows | 105 | 5 of 5 |
| workflow files that could not be parsed or define no jobs | 0 | 0 of 5 |
| workflows with a top-level permissions block | 90 | 5 of 5 |
| workflows scoped per job only (every job sets permissions) | 8 | 3 of 5 |
| reusable workflows (workflow_call only) inheriting the caller's token | 3 | 1 of 5 |
| workflows with a job on the repository's default token permissions | 4 | 1 of 5 |
| workflow jobs | 353 | 5 of 5 |
| jobs with a job-level permissions block | 216 | 5 of 5 |
| workflows granting write-all | 0 | 0 of 5 |
| workflows triggered by pull_request_target | 5 | 2 of 5 |
| workflows running an AI agent action | 2 | 1 of 5 |
| AI agent workflows whose agent job can write (or uses the default token) | 1 | 1 of 5 |
| agent/MCP config files no CODEOWNERS rule assigns an owner | 28 | 4 of 5 |
| repositories with a CODEOWNERS file | 2 | 2 of 5 |

## Top recommended fixes

Ordered by how many scanned repositories they apply to.

1. Add CODEOWNERS rules for agent instruction files (AGENTS.md, CLAUDE.md, .claude/, .cursor/rules/, .github/copilot-instructions.md) and MCP configs, so changes to what an agent is told and can reach get a named reviewer. (applies to 4 of 5 repositories; 28 items)
2. Add a top-level `permissions: contents: read` (or `permissions: {}`) to each workflow and grant write scopes only on the jobs that need them. (applies to 1 of 5 repositories; 4 items)
3. Run AI agent steps in a job with read-only token permissions and move write actions (comments, labels, pushes) to a separate job that checks the agent's output first. (applies to 1 of 5 repositories; 1 items)

## Per repository

Findings = MCP servers launched without a pinned version + workflows with a job on the repository's default token permissions + workflows granting write-all + AI agent workflows whose agent job can write (or uses the default token) + agent/MCP config files no CODEOWNERS rule assigns an owner.

| Repository | Commit | Agent configs | MCP servers (unpinned) | Workflows: total / top-level perms / default-token | AI agent workflows with write | Agent/MCP configs without owner | Findings |
|---|---|---|---|---|---|---|---|
| [crewAIInc/crewAI](https://github.com/crewAIInc/crewAI) | 870274cc8a62 | 1 | 0 (0) | 20 / 16 / 0 | 0 | 1 | 1 |
| [langchain-ai/langgraph](https://github.com/langchain-ai/langgraph) | 2415150f2b93 | 1 | 0 (0) | 17 / 14 / 0 | 0 | 1 | 1 |
| [microsoft/autogen](https://github.com/microsoft/autogen) | 8390985108cb | 1 | 0 (0) | 12 / 5 / 4 | 0 | 1 | 5 |
| [openai/openai-agents-python](https://github.com/openai/openai-agents-python) | 750c23c8442c | 1 | 0 (0) | 10 / 9 / 0 | 0 | 0 | 0 |
| [pydantic/pydantic-ai](https://github.com/pydantic/pydantic-ai) | 98b1d744592b | 27 | 0 (0) | 46 / 46 / 0 | 1 | 25 | 26 |

Reproduce: `pip install tallyward[yaml]` then `tallyward-scan --github-list repos.txt --out <dir>`. Per-repository details (file paths behind each count) are in `repos/`.
