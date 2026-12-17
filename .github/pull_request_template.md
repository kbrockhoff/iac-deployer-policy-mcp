<!--
Title: Conventional Commit, e.g. `feat(keto): flatten negated relations`.
Use `!` after the type/scope for breaking changes. Release notes are generated from it.
-->

## Summary
<!-- What changes and why, in one to three sentences. Link issues with "Closes #123" and beads with "Refs: authztools-xxx". -->

## Changes
<!-- One bullet per user-visible change: CLI commands and flags, lint rules, invariants, translator output, finding codes, audit report, docs. -->
-

## Breaking changes
<!-- "None", or what breaks and how users migrate. Changes to CLI commands, flags, exit codes, generated target files, finding or rule codes, or the audit report schema (docs/design/audit-report.schema.json) are breaking. -->
None

## Validation
- [ ] `uv run ruff check .` and `uv run ruff format --check .` pass
- [ ] `uv run pyright` passes
- [ ] `uv run pytest` passes with the pinned toolchain installed (`tools/install-toolchain`); no `toolchain` tests skipped
- [ ] New proofs, lint rules or translator checks have a seeded defect that the test suite shows is caught
- [ ] New tool invocations go through `authztools.toolchain` and have a golden case in `tests/golden_cases.py`
- [ ] Pin changes: `tools/install-toolchain` and `toolchain/pins.py` agree, and `tests/regenerate_golden.py` was run with the `result`/`argv` diffs reviewed
- [ ] ADRs, `intent.md` and `docs/` match any change in behaviour or decision

<!-- Explain any unchecked box or skipped step, e.g. live Keto or cloud checks not run without credentials. -->

## Review notes
<!-- Where to look first, risky areas, trade-offs, follow-ups. "None" if straightforward. -->
None
