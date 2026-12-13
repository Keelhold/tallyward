# AI Agent Governance Index: method

The index ([index/INDEX.md](../index/INDEX.md), [index/index.json](../index/index.json)) counts a few
governance signals around AI agents in popular public repositories. It is produced by
`tallyward-scan --github-list` ([tallyward/openscan/repo.py](../tallyward/openscan/repo.py), Apache-2.0).

**Automated heuristic checks, not an audit.** A count says that files at a recorded commit match a pattern
described below. It is a prompt to look, not proof of a vulnerability, and it says nothing about a project's
overall security or practices. Owners can request a correction via an issue in this repo
(https://github.com/Keelhold/tallyward/issues); corrections are applied by fixing the heuristic and
re-running it for every repository, not by editing one row.

## Which repositories

[index/repos.txt](../index/repos.txt) lists them, with the selection steps in its header:

1. Candidates came from GitHub search sorted by stars: repositories tagged with an AI-agent, MCP or LLM-app
   topic, or with agent / MCP / LLM / RAG / chatbot words in the name or description, plus a short seed list of
   well-known agent and MCP projects that those searches missed.
2. A candidate was kept if it is public, not archived, not a fork, pushed within the last 12 months, and its
   main purpose is building or running AI agents, MCP servers, clients or SDKs, or LLM applications and their
   infrastructure (serving, gateways, RAG, memory, evaluation, observability, sandboxes).
3. Left out: content collections (prompt, skill, agent-definition or plugin packs, books, guides, tips, awesome
   lists), relays or proxies that resell or pool access to model subscriptions, model-training and model-weight
   repositories, and general software that only mentions AI.
4. The 200 kept repositories with the most stars on the snapshot date are listed.

Step 2 and 3 are judgment calls by the maintainers. Star counts are a popularity proxy, not a quality one.

## How a repository is read

- The default branch's tarball is downloaded from `codeload.github.com` without credentials (no token is sent),
  into a temporary folder that is deleted afterwards. The commit id is taken from the archive and recorded.
- Only matching small text files are read straight from the archive: nothing is extracted, executed, built or
  installed; symlinks and special files are skipped; files over 512 KiB and archives over 300 MiB are skipped;
  files whose names suggest secrets (`.env*`, `*.pem`, `*.key`, `credentials*`, `id_rsa*`) are never read.
- Batch runs wait between downloads (3 s for the published run), stop at the first HTTP 403 or 429, and are
  resumable: a re-run reuses results already written for the same analysis version.
- Workflows are parsed with PyYAML `safe_load` when it is installed (`pip install tallyward[yaml]`), otherwise
  with a built-in line reader that extracts only `on`, `permissions`, `jobs.<id>.permissions`, `jobs.<id>.uses`
  and step `uses` and skips block scalars (`run: |`). Every result records which parser produced it
  (`yaml_parser`). The offline tests check that both give the same answers. The repository's own
  `tallyward/miniyaml.py` is not used here: it does not accept block scalars and it is under a different licence.

## What is counted

| Count | Definition |
|---|---|
| Agent instruction/config files | `AGENTS.md`, `AGENT.md`, `CLAUDE.md`, `CLAUDE.local.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules` at any depth (exact, case-sensitive names), `.github/copilot-instructions.md`, `.claude/settings.json`, and files under `.claude/agents/`, `.claude/commands/`, `.claude/skills/`, `.cursor/rules/`, `.github/agents/`, `.github/chatmodes/`, `.github/instructions/`, `.gemini/`, `.clinerules/`, `.windsurf/rules/`; inside a `skills/` folder only each skill's `SKILL.md` is counted (a skill is one unit, not every script or asset in it) |
| ... inside example/template folders | the same files under a folder named `example(s)`, `template(s)`, `sample(s)`, `fixtures`, `testdata`, `demo(s)`, `cookbook(s)`, `starter(s)`, `boilerplate`, `scaffold(s)`: these ship to users and are counted apart, never as findings |
| MCP servers | entries under `mcpServers` / `servers` in `.mcp.json`, `mcp.json`, `mcp_config.json`, `claude_desktop_config.json` (and `.vscode/`, `.cursor/` copies) |
| MCP servers launched without a pinned version | `npx`/`uvx`/`pipx`/`bunx`/`pnpx` with a registry package (after skipping launcher options and their values; `--from`/`--package`/`--spec` name the package) that has no version or `@latest`, or `docker run` of an image without a version tag or digest. Local files, folders, wheels and scripts run through `tsx`/`node`/`python` have no registry version and are not counted |
| ... launching the repository's own package | the unpinned package's name (or npm scope) equals the repository name: the maintainers publish it themselves, so it is counted apart and is not a finding |
| Workflows with a top-level permissions block | `.github/workflows/*.yml` with a top-level `permissions:` key (including `{}`) |
| Workflows scoped per job only | no top-level block, but every job sets its own `permissions:` |
| Reusable workflows inheriting the caller's token | triggered only by `workflow_call`, no top-level block: the caller decides the token, so not a finding |
| Workflows with a job on the repository's default token | no top-level block, not reusable-only, and at least one job without its own `permissions:` |
| Jobs / jobs with a job-level permissions block | counted separately from the top-level block |
| Workflows granting write-all | `write-all` at the top level or on any job |
| AI agent workflows whose agent job can write | a job that uses a known AI agent action (`anthropics/claude-code-action`, `anthropics/claude-code-base-action`, `openai/codex-action`, `google-github-actions/run-gemini-cli`, `github/copilot*`, `coderabbitai/*`, `qodo-ai/pr-agent`, `codium-ai/pr-agent`, `sourcegraph/cody*`, `continuedev/*`) and whose effective token (job block, else top-level block) has a `write` scope or `write-all`, or is the repository default. `id-token: write` alone does not count: it only lets the job request an OIDC token |
| Agent/MCP config files without an owner | the file's last matching CODEOWNERS rule names no owner, or no rule matches, or there is no CODEOWNERS file (`.github/`, root, `docs/`, the first one found, in GitHub's order) |

Findings for a repository = unpinned MCP servers + workflows with a job on the default token + write-all
workflows + AI agent workflows whose agent job can write + agent/MCP config files without an owner.
`pull_request_target` workflows and the other context counts are shown but are not findings.

CODEOWNERS matching follows GitHub's documented rules: patterns are gitignore-style and case-sensitive; the
last matching line wins; a line with no owner removes ownership; `/x` and `a/b` are anchored at the root, a
pattern without a slash matches at any depth; `dir/` matches everything inside `dir`; `docs/*` matches only
the files directly in `docs`; `**` spans folders. `!` negation and `[ ]` ranges are not supported by GitHub and
match nothing here.

## Known limits

- **Default token permissions are invisible.** Whether a repository's default `GITHUB_TOKEN` is read-only or
  read/write is a repository or organisation setting, not in the files. A "default token" finding means the
  workflow relies on that setting rather than declaring its own scope; it may already be read-only.
- **Only listed AI actions are recognised.** Agents started from a shell step (`npx`, `pip install`, a CLI),
  from a custom action or from a compiled agentic workflow (for example `gh aw` lock files) are not counted
  as AI agent workflows.
- **CODEOWNERS ownership is not review enforcement.** Whether code-owner review is required is a branch
  protection or ruleset setting this scan cannot see.
- **A pinned MCP version is not a vetted one**, and remote (`url`) servers are counted but not judged. `npx`
  runs a locally installed copy first when the package is a project dependency; the scan does not read
  `package.json` or lockfiles, so such a server may in practice be pinned by the lockfile.
- **Write access through an app token is not seen.** Agent actions that exchange an OIDC token for a GitHub App
  token act with the app's permissions, which are not in the workflow file.
- A workflow file that does not parse, or defines no jobs (for example with every job commented out), is
  counted under "could not be parsed or define no jobs" and gives no findings.
- **Agent instruction files are often meant to be edited by every contributor.** An unowned `AGENTS.md` is a
  governance gap only if a project wants agent instructions reviewed like code; many reasonably do not.
- The scan reads the default branch only, at one commit; results change as projects change.
- Not checked: secrets, dependencies, code, branch protection, organisation settings, runtime behaviour.

## Reproduce

```
pip install "tallyward[yaml]"
tallyward-scan --github-list index/repos.txt --out index --delay 3 --date 2026-12-10
```

`index/repos/<owner>__<repo>.json` holds the file paths behind each count; `index/badges/` holds
[shields.io endpoint](https://shields.io/badges/endpoint-badge) JSON generated locally (nothing is sent to
shields.io by the scan).
