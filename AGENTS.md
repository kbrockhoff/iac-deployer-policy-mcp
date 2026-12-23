# Agent Instructions

This project uses **bd** (beads) for issue tracking. Run `bd prime` for full workflow context.

> **Architecture in one line:** Issues live in a local Dolt database
> (`.beads/dolt/`); cross-machine sync uses `bd dolt push/pull` (a
> git-compatible protocol), stored under `refs/dolt/data` on your git
> remote — separate from `refs/heads/*` where your code lives.
> `.beads/issues.jsonl` is a passive export, not the wire protocol.
>
> See [sync-concepts](https://github.com/gastownhall/beads/blob/main/docs/core-concepts/sync-concepts.md)
> for the one-screen overview and anti-patterns (don't treat JSONL as the
> source of truth; don't `bd import` during normal operation; don't
> reach for third-party Dolt hosting before trying the default).

## Quick Reference

```bash
bd ready              # Find available work
bd show <id>          # View issue details
bd update <id> --claim  # Claim work atomically
bd close <id>         # Complete work
bd dolt push          # Push beads data to remote
```

## Build & Test

Python 3.12+ project managed with [uv](https://docs.astral.sh/uv/). Source is in
`src/iac_deployer_policy/`, tests in `tests/`.

```bash
uv sync                      # Install dependencies (incl. dev group)
uv run ruff check            # Lint
uv run ruff format --check   # Format check (drop --check to fix)
uv run pytest                # Tests
uv run deppolicy-mcp --help     # MCP server (stdio)
uv run deppolicy-ingest init-db # Create/migrate the SQLite schema
uv run deppolicy-ingest fetch-db  # Download the latest published database instead of ingesting
uv run deppolicy-ingest run aws # Ingest the current AWS provider release (runs the Go analyzer)
uv run deppolicy-ingest run aws --sdk-calls calls.json  # ...using existing analyzer output
uv run deppolicy-ingest run aws --diff-out changes.md  # ...and write the permission diff
uv run deppolicy-ingest diff 6.74.0 [6.75.0] [--format json]  # diff two ingested releases
uv run deppolicy-ingest run aws --catalog-only  # AWS action catalog only
uv run deppolicy-ingest run awscc  # Ingest the current AWS Cloud Control provider release (same DB)
uv run deppolicy-ingest fetch-analyzer  # prebuilt tfsdkcalls for PyPI installs (still needs Go to run)
```

Empirical capture runs a fixture from `fixtures/terraform/` against the active AWS
session (creates and destroys real resources; refuses without `--apply`) and compares
the SDK calls in the provider's debug log with the database. It supports hashicorp/aws
only, and refuses fixtures without `aws_*` resources before creating anything:

```bash
uv run deppolicy-ingest capture fixtures/terraform/iam_role --apply [--write]
uv run deppolicy-ingest capture-log tf-debug.log --operation create [--write]
```

The integration benchmark proves generated policies: for each fixture it plans with the
active session, generates the policy from that plan, creates a temporary IAM role under
`/deppolicy-bench/` with only that policy, and runs plan/apply/refresh/destroy as the
role, failing on any access denial (billable resources; refuses without `--apply`).
The `awscc_*` fixtures cover hashicorp/awscc (CloudFormation handlers run with the role's
credentials; their denials arrive as FAILED `GetResourceRequestStatus` progress events),
and `awscc_mixed` covers both providers in one policy:

```bash
AWS_PROFILE=<profile> AWS_REGION=us-east-1 \
  uv run --extra benchmark deppolicy-ingest benchmark fixtures/terraform/* --apply
```

The Go analyzer (`analyzer/`, its own module) extracts SDK calls per resource from a
terraform-provider-aws or terraform-provider-awscc checkout (for awscc also the
CloudFormation handlers each operation invokes):

```bash
cd analyzer && go vet ./... && go test ./...      # fixture-based tests
go run ./cmd/tfsdkcalls -dir <provider-checkout> -version 6.75.0 -git-ref v6.75.0 -out calls.json
go run ./cmd/tfsdkcalls -dir <awscc-checkout> -provider registry.terraform.io/hashicorp/awscc -out awscc.json
TFSDKCALLS_PROVIDER_DIR=<provider-checkout> go test -run TestRealProvider ./internal/analyze
```

`.github/workflows/ingest-aws.yml` runs `deppolicy-ingest run aws --if-new` and
`run awscc --if-new` daily (no AWS credentials needed): it restores the database from the
latest `aws-db-*` GitHub release and, when a new hashicorp/aws or hashicorp/awscc release
was ingested, publishes `aws-db-v<aws version>` (timestamp-suffixed if it exists) with
the gzipped database, `manifest.json` (every provider's latest release, from
`python -m iac_deployer_policy.fetch manifest DB`) and the permission diffs as release
notes. A failed awscc ingest only warns. `fetch.py` updates the local database when any
provider in the manifest is newer or missing locally (releases without a manifest:
the tag's aws version only), and never replaces a newer local hashicorp/aws.

Releases: `.github/workflows/release.yml` runs release-please (token
`RELEASE_PLEASE_TOKEN`) from conventional commits on main. Merging its release PR tags
`vX.Y.Z` (versions kept in sync in `pyproject.toml`, `__init__.py` and `uv.lock`),
attaches the sdist/wheel and `tfsdkcalls` binaries to the GitHub release, and publishes
to PyPI with trusted publishing (environment `pypi`).

The SQLite database path comes from `--db`, else `$DEPPOLICY_DB`, else
`./deppolicy.sqlite`. Downloads are cached in `--cache-dir` (default
`~/.cache/deppolicy`). Schema changes are new numbered files in
`src/iac_deployer_policy/db/migrations/` (tracked via `PRAGMA user_version`).

## Architecture Overview

- `db/` — SQLite schema (numbered migrations) and `PermissionStore`. Permissions are
  stored per CRUD operation with a provider-version range; plan/apply/destroy are
  composed at query time.
- `ingest/` — `deppolicy-ingest`. A provider adapter (`ingest/base.py`
  `ProviderAdapter`) returns a full `Snapshot` of the provider's current release;
  `ingest/runner.py` reconciles it with the DB (new rows start at the release,
  missing rows end at it, scoped to the snapshot's managed provenance sources so manual
  and empirical entries survive) and records each run in `ingest_runs`. For AWS the
  snapshot includes SDK calls from the Go analyzer (checked out and run automatically,
  cached under the cache dir); IAM actions are derived from SDK calls at query time via
  the catalog's operation map, merged with stored (manual/empirical/rule) permissions.
  Cross-service permissions (KMS on encrypted resources, iam:PassRole, Lambda VPC
  checks, service-linked roles) come from the curated `ingest/aws/rules.yaml`, expanded
  per resource at ingest (provenance `rule`) with `resource_from` / `policy_conditions`
  scoping hints. KMS rules record a `kms:ViaService` template (`kms_via_service` map),
  applied by `generate_policy` only when the key ARN is unknown and the permission comes
  solely from rules. Check rules against a real schema with
  `DEPPOLICY_SCHEMA_JSON=<terraform providers schema -json output> uv run pytest tests/test_rules.py`. New providers:
  add an adapter and register it in `ingest/registry.py`.
  `ingest/awscc/` (hashicorp/awscc) shares the AWS catalog. Its SDK calls are the Cloud
  Control API calls of the generic implementation. Its stored permissions (provenance
  `cfn_schema`, managed sources `source_analysis` + `cfn_schema`) are the CloudFormation
  handler permissions the analyzer reports per operation (`handlers.py`). Matching is
  case-insensitive. Wildcards are expanded against the catalog; `service:*` and
  uncatalogued actions are skipped with one warning per action, except those curated in
  `ingest/awscc/handler_overrides.yaml` (renames to the authorizing IAM actions, medium
  confidence, detail "listed as ..."; or silently ignored, e.g. retired services). Check
  rename targets with `DEPPOLICY_DB_CHECK=<db> uv run pytest tests/test_awscc.py`.
  Handlers an operation invokes that the bundled resource schema lacks (the analyzer's
  `missing_handlers`) come from the same file's `handlers` section (stale bundled
  schemas, checked against the CloudFormation registry), or are stored as skipped
  `<handler> handler` (reason `MISSING_HANDLER`), which policies warn about separately.
  The skipped ones are stored per resource type and operation (`skipped_permissions`,
  latest release only, like attributes): `generate_policy` / `check_policy_coverage`
  warn about them for the phases generated, and `get_resource_permissions` lists them. Tagging actions in
  create/update are conditional on the tag argument, and `iam:PassRole` is conditional
  on and scoped to role arguments. The store never derives Cloud Control's secondary
  `iam:PassRole` (only needed with the provider's `role_arn`). No `rules.yaml` rules
  apply to awscc.
- `analyzer/` — Go module `tfsdkcalls`: type-checks the provider (`go/packages`), finds
  resource registrations and CRUD entry points, walks the call graph (including
  exports.go function aliases and tag interceptors) and emits SDK calls with triggering
  arguments as JSON (`schema_version` 1) for the Python ingest. Precision rules
  (verified against captures): guards via boolean locals and `getTagsIn(ctx)` arguments
  make calls conditional; calls in range loops or error-check branches are medium
  confidence; interceptor `ListTags` is dropped when the read path calls `setTagsOut`.
  `cloudcontrol.go` handles awscc: `registry.Add{Resource,DataSource,ListResource}Factory`
  registrations in `init()`. It reads `WithCloudFormationTypeName` and the top-level
  attribute name map, and maps the Cloud Control operations reached to handlers
  (`handlers`), which it reads from `internal/service/cloudformation/schemas/<Type>.json`
  (`cloudformation`). Walks are cached by entry functions (all awscc types share the
  generic code). Fixture: `testdata/awsccprovider`.
- `tools.py` / `policy.py` — MCP tool logic, independent of FastMCP. `policy.py`
  (`generate_policy`) takes resource types, `terraform show -json` plans (argument
  presence from the plan's configuration, target ARNs from planned values) or HCL, and
  emits deterministic, size-split IAM documents with ARN scoping, conditions and a
  `review` list for approximate scoping. `provider` is `auto` by default (every ingested
  provider; `_route` assigns each resource type by its longest `<provider>_` prefix), one
  name or a comma-separated list. `version` is a release, or per provider
  (`aws=6.75.0,awscc=1.112.0`). Results report `provider` (comma-joined, the providers
  actually used), `version` (only when one is used) and `providers`. `coverage.py` (`check_policy_coverage`) reuses
  the same requirements (`policy._build`) to evaluate an existing policy: missing,
  partial, denied, conditional, over-scoped grants and excess actions (wildcards
  expanded against the catalog). `terraform_access.py` adds what Terraform itself
  needs (`terraform_access` option): the S3 state backend (from the root module's
  `backend "s3"` block, overlaid by `.terraform/terraform.tfstate`) and `sts:AssumeRole`
  for provider/backend `assume_role`, as separate policy sections (`deployer-backend`,
  `deployer-assume-role`) with an `attach_to` principal hint. It handles
  `provider "aws"` and `provider "awscc"` (`AccessConfig(provider=...)`). For awscc,
  `role_arn` (the CloudFormation service role) adds `iam:PassRole` with
  `iam:PassedToService` to the resources section. `policy._build` then routes
  `cfn_schema`-only permissions to the `service-role` section (`attach_to:
  service_role`), or to both sections when only some configurations set `role_arn`.
- `server.py` — `deppolicy-mcp`, a FastMCP stdio server over a read-only store.
  `--fetch-if-missing` downloads the published database on first start;
  `--refresh-days N` re-checks for a newer release at startup (non-fatal when offline).
- `plugins/deppolicy/` — Claude Code plugin (listed in `.claude-plugin/marketplace.json`):
  `.mcp.json` runs the server via `uvx` with its database in `${CLAUDE_PLUGIN_DATA}`, and
  `skills/generate-deployer-policy/` is the agent skill (MCP-only: it never writes IAM
  actions itself). `tests/test_plugin.py` keeps skill tool names, launch args and the
  plugin version (synced by release-please) consistent. Validate with
  `claude plugin validate . --strict` and `claude plugin validate plugins/deppolicy --strict`.
  `plugins/deppolicy/evals/` is a `claude plugin eval` suite with MCP mocks generated by
  `evals/_tools/regenerate.py` from real tool output (see the plugin README).

## Non-Interactive Shell Commands

**ALWAYS use non-interactive flags** with file operations to avoid hanging on confirmation prompts.

Shell commands like `cp`, `mv`, and `rm` may be aliased to include `-i` (interactive) mode on some systems, causing the agent to hang indefinitely waiting for y/n input.

**Use these forms instead:**
```bash
# Force overwrite without prompting
cp -f source dest           # NOT: cp source dest
mv -f source dest           # NOT: mv source dest
rm -f file                  # NOT: rm file

# For recursive operations
rm -rf directory            # NOT: rm -r directory
cp -rf source dest          # NOT: cp -r source dest
```

**Other commands that may prompt:**
- `scp` - use `-o BatchMode=yes` for non-interactive
- `ssh` - use `-o BatchMode=yes` to fail instead of prompting
- `apt-get` - use `-y` flag
- `brew` - use `HOMEBREW_NO_AUTO_UPDATE=1` env var

<!-- BEGIN BEADS INTEGRATION v:1 profile:minimal hash:6ffdf896 -->
## Beads Issue Tracker

This project uses **bd (beads)** for issue tracking. Run `bd prime` to see full workflow context and commands.

### Quick Reference

```bash
bd ready              # Find available work
bd show <id>          # View issue details
bd update <id> --claim  # Claim work
bd close <id>         # Complete work
```

### Rules

- Use `bd` for ALL task tracking — do NOT use TodoWrite, TaskCreate, or markdown TODO lists
- Run `bd prime` for detailed command reference and session close protocol
- Use `bd remember` for durable project facts — not per-tool memory files, which fragment across accounts; keep per-operator preferences in your harness's own memory

**Architecture in one line:** issues live in a local Dolt DB; sync uses `refs/dolt/data` on your git remote; `.beads/issues.jsonl` is a passive export. See https://github.com/gastownhall/beads/blob/main/docs/core-concepts/sync-concepts.md for details and anti-patterns.

## Agent Context Profiles

The managed Beads block is task-tracking guidance, not permission to override repository, user, or orchestrator instructions.

- **Conservative (default)**: Use `bd` for task tracking. Do not run git commits, git pushes, or Dolt remote sync unless explicitly asked. At handoff, report changed files, validation, and suggested next commands.
- **Minimal**: Keep tool instruction files as pointers to `bd prime`; use the same conservative git policy unless active instructions say otherwise.
- **Team-maintainer**: Only when the repository explicitly opts in, agents may close beads, run quality gates, commit, and push as part of session close. A current "do not commit" or "do not push" instruction still wins.

## Session Completion

This protocol applies when ending a Beads implementation workflow. It is subordinate to explicit user, repository, and orchestrator instructions.

1. **File issues for remaining work** - Create beads for anything that needs follow-up
2. **Run quality gates** (if code changed) - Tests, linters, builds
3. **Update issue status** - Close finished work, update in-progress items
4. **Handle git/sync by active profile**:
   ```bash
   # Conservative/minimal/default: report status and proposed commands; wait for approval.
   git status

   # Team-maintainer opt-in only, unless current instructions forbid it:
   git pull --rebase
   bd dolt push
   git push
   git status
   ```
5. **Hand off** - Summarize changes, validation, issue status, and any blocked sync/commit/push step

**Critical rules:**
- Explicit user or orchestrator instructions override this Beads block.
- Do not commit or push without clear authority from the active profile or the current user request.
- If a required sync or push is blocked, stop and report the exact command and error.
<!-- END BEADS INTEGRATION -->

<!-- BEGIN BEADS CODEX SETUP: generated by bd setup codex -->
## Beads Issue Tracker

Use Beads (`bd`) for durable task tracking in repositories that include it. Use the `beads` skill at `.agents/skills/beads/SKILL.md` (project install) or `~/.agents/skills/beads/SKILL.md` (global install) for Beads workflow guidance, then use the `bd` CLI for issue operations.

### Quick Reference

```bash
bd ready                # Find available work
bd show <id>            # View issue details
bd update <id> --claim  # Claim work
bd close <id>           # Complete work
bd prime                # Refresh Beads context
```

### Rules

- Use `bd` for all task tracking; do not create markdown TODO lists.
- Run `bd prime` when Beads context is missing or stale. Codex 0.129.0+ can load Beads context automatically through native hooks; use `/hooks` to inspect or toggle them.
- Keep durable project facts in Beads via `bd remember` rather than in per-tool memory files, which fragment across accounts; per-operator preferences belong in your harness's own memory.

**Architecture in one line:** issues live in a local Dolt DB; sync uses `refs/dolt/data` on your git remote; `.beads/issues.jsonl` is a passive export. See https://github.com/gastownhall/beads/blob/main/docs/core-concepts/sync-concepts.md for details and anti-patterns.
<!-- END BEADS CODEX SETUP -->
