<!--
Title: Conventional Commit, e.g. `feat(policy): scope tagging actions`.
Use `!` after the type/scope for breaking changes. release-please builds the version and
changelog from it (below 1.0: feat and breaking changes bump the minor version, fix the
patch).
-->

## Summary
<!-- What changes and why, in one to three sentences. Link issues with "Closes #123" and beads with "Refs: deppolicy-xxx". -->

## Changes
<!-- One bullet per user-visible change: MCP tools and their arguments/output, CLI commands and flags, database schema or ingest output, the Claude Code plugin and skill, docs. -->
-

## Breaking changes
<!-- "None", or what breaks and how users migrate. Changes to MCP tool arguments or result fields, generated policy output, CLI commands and flags, exit codes, the database schema (new migration), or the analyzer JSON schema_version are breaking. -->
None

## Validation
- [ ] `uv run ruff check` and `uv run ruff format --check` pass
- [ ] `uv run pytest` passes
- [ ] Go analyzer changes: `cd analyzer && gofmt -l . && go vet ./... && go test ./...` pass
- [ ] Plugin or skill changes: `claude plugin validate . --strict` and `claude plugin validate plugins/deppolicy --strict` pass
- [ ] Tool output changes: eval mocks regenerated (`plugins/deppolicy/evals/_tools/regenerate.py`); eval suite run if the skill changed
- [ ] Policy output changes: integration benchmark run (`deppolicy-ingest benchmark fixtures/terraform/* --apply`)
- [ ] `README.md`, `CLAUDE.md`/`AGENTS.md` and `intent.md` match any change in behaviour or decision

<!-- Explain any unchecked box or skipped step, e.g. the AWS benchmark or plugin evals not run without credentials. -->

## Review notes
<!-- Where to look first, risky areas, trade-offs, follow-ups. "None" if straightforward. -->
None
