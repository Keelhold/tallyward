<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- Copyright (c) 2026 Saivignesh-1177 (Keelhold) -->

# KEL registry

The machine-readable registry is `registry.json` (Apache-2.0, like the other KEL data files). This page
explains it. Rules (from `STABILITY.md`):

- An entry, once published, keeps its meaning forever. Its name is never reused.
- Entries are only added, or moved forward through the statuses `provisional` → `active` → `deprecated` →
  `historic`. Nothing is deleted.
- Anyone may request an entry by opening an issue in the public repository with: the name, the table, a
  one-line meaning, a link to a public specification, and a contact. Requests are accepted "first come,
  first served" unless the name is misleading, already used, or claims to be official for a body that did
  not ask for it. Framework namespaces for standards bodies are reserved for those bodies.

## Tables

| Table | What it lists |
|---|---|
| `versions` | KEL versions and their signing domain strings |
| `algorithms` | signature algorithms: id, key-id prefix, public key and signature sizes, status |
| `signing_purposes` | the purpose word inside the signing message (`statement`, `sth`, `blob`) |
| `record_kinds` | record `kind` values |
| `namespaces` | framework mapping namespaces (section 3.3 of `SPEC.md`) |
| `reserved` | names set aside for planned features, so nobody else takes them |

`tests/test_kel_registry.py` checks that the registry matches the reference library (`core.py`), so the
registry and the code cannot drift apart.
