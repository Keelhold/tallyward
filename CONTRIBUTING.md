# Contributing

Thanks for helping. Small, focused pull requests are easiest to review.

## Setup

```sh
python -m unittest discover -s tests -t tests   # Python 3.10+; no dependencies needed
python -m tallyward demo
```

## Ground rules

- **Standard library first.** New runtime dependencies need a strong reason. Optional ones (like PyYAML) must have a stdlib fallback.
- **Collectors never execute what they read.** No `import`, `subprocess`, `eval` or server start on scanned content. Parse files only.
- **Never store secret values.** Record names, locations and redacted forms. Add a test that greps the output for the planted value.
- **Probes stay behind the engagement gate.** Anything that sends traffic goes through `probes/runner.py` and counts against the budget.
- **Every finding type needs a mapping** in `tallyward/mappings/controls.yaml`; `tests/test_mappings.py` enforces this. Cite the framework source, use identifiers and short titles only, and mark judgment calls `basis: judgment`.
- **Tests with every change.** Collectors need a fixture-based test that checks file and line evidence.
- **No claims beyond what tests show** in the README or docs.

## Adding a collector

1. Add a module under `tallyward/collectors/` with a `collect(root, inventory)` function.
2. Emit `Asset` objects with one of the kinds in `model.ASSET_KINDS` and `Evidence` that points at a file and line or a log record.
3. Register it in `collectors/__init__.py:run_all`.
4. Add tests under `tests/`.

## Adding a probe

Subclass `Probe` in `tallyward/probes/builtin.py`, plant the canary from `build()`, add it to a pack, map its finding type, and make sure the mock target in `mock_target.py` fails it in weak mode and passes it in hardened mode.

## Commits and conduct

Write commit messages that say what changed and why. By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md). Contributions to the PolyForm Small Business parts are accepted only under the [Contributor License Agreement](CLA.md): write "I agree to the Contributor License Agreement" in your pull request. Contributions to the Apache-2.0 and CC-BY-4.0 parts listed in [LICENSING.md](LICENSING.md) are accepted under those same licences.
