# skill-pin demo fixtures

Text-only fixtures for `tallyward pin`. Nothing here is executed.

- `skills/changelog-writer/SKILL.md`: a clean skill.
- `skills/pdf-summarizer/SKILL.md`: a poisoned skill (hidden HTML comment, zero-width and bidi characters,
  instruction override, silent tool call, request to read ~/.ssh, post to an unknown host).
- `rugpull/before` and `rugpull/after`: the same MCP server config (same pinned package version) whose
  tool description changes between two snapshots to add a credential-reading instruction.
