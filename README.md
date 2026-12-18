# Infrastructure-as-Code Continuous Deployer Policy MCP Server

[![ci](https://github.com/kbrockhoff/iac-deployer-policy-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/kbrockhoff/iac-deployer-policy-mcp/actions/workflows/ci.yml)

MCP server backed by a database with fine-grained permissions needed per
Terraform resource for the plan, apply, destroy cycle. Includes database
population ingest utility per terraform provider to keep the database
up-to-date.

## Installation

Requires Python 3.12+. Install the CLI tools (`deppolicy-mcp`, `deppolicy-ingest`) with
[uv](https://docs.astral.sh/uv/):

```bash
uv tool install iac-deployer-policy-mcp
uv tool install 'iac-deployer-policy-mcp[benchmark]'   # with the integration benchmark extra (boto3)
uv tool upgrade iac-deployer-policy-mcp                # upgrade later
```

Or run without installing:

```bash
uvx --from iac-deployer-policy-mcp deppolicy-mcp --db /absolute/path/to/deppolicy.sqlite
```

From a local checkout, either install the tools in editable mode or set up a
development environment:

```bash
uv tool install --editable .   # tools on PATH, tracking local source changes
uv sync                        # project venv with dev dependencies; run via `uv run deppolicy-mcp`
```

`pip install iac-deployer-policy-mcp` works as well.

## Quick start

```bash
uv tool install iac-deployer-policy-mcp  # or: pip install iac-deployer-policy-mcp
deppolicy-ingest fetch-db                # download the latest published AWS database
deppolicy-mcp --db deppolicy.sqlite      # local MCP server over stdio
```

`fetch-db` downloads the newest `aws-db-v<provider version>` release (built daily from
the current `hashicorp/aws` provider), verifies its SHA-256 and replaces the local
database only when a newer provider release is available. The database path defaults to
`$DEPPOLICY_DB`, then `./deppolicy.sqlite`.

Then register the server with your coding agent (see below).

## MCP client configuration

`deppolicy-mcp` is a stdio server that needs no network access or credentials. Every
client launches the same command:

```bash
deppolicy-mcp --db /absolute/path/to/deppolicy.sqlite
```

- Always give the database as an absolute path. You can also set it through
  `DEPPOLICY_DB` in the server's `env` instead of `--db`.
- Desktop and IDE apps often do not inherit your shell's `PATH`: use the binary's
  absolute path (`which deppolicy-mcp`, usually `~/.local/bin/deppolicy-mcp` after
  `uv tool install`).
- To run without installing, use `uvx` as the command (absolute path in GUI apps) with
  args `["--from", "iac-deployer-policy-mcp", "deppolicy-mcp", "--db", "..."]`.

Most clients share the `mcpServers` JSON format:

```json
{
  "mcpServers": {
    "deppolicy": {
      "command": "/Users/you/.local/bin/deppolicy-mcp",
      "args": ["--db", "/absolute/path/to/deppolicy.sqlite"]
    }
  }
}
```

| Client | Where to configure |
|---|---|
| Claude Code | `claude mcp add deppolicy --scope user -- deppolicy-mcp --db /absolute/path/to/deppolicy.sqlite`, or `mcpServers` in `.mcp.json` at the repo root to share with a project |
| Claude Desktop | `mcpServers` in `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows); restart the app |
| Cursor | `mcpServers` in `~/.cursor/mcp.json` (global) or `.cursor/mcp.json` (project) |
| Windsurf | `mcpServers` in `~/.codeium/windsurf/mcp_config.json` (newer versions: Cascade → MCP → open the config file) |
| Gemini CLI | `mcpServers` in `~/.gemini/settings.json` (user) or `.gemini/settings.json` (project) |
| Cline / Roo Code | MCP Servers → Configure → `mcpServers` in `cline_mcp_settings.json` |
| VS Code (Copilot) | `.vscode/mcp.json`, top-level key `servers` (see below) |
| OpenAI Codex CLI | `codex mcp add` or `~/.codex/config.toml` (see below) |

VS Code uses `servers` instead of `mcpServers`:

```json
{
  "servers": {
    "deppolicy": {
      "type": "stdio",
      "command": "/Users/you/.local/bin/deppolicy-mcp",
      "args": ["--db", "/absolute/path/to/deppolicy.sqlite"]
    }
  }
}
```

Codex CLI uses TOML (the CLI and IDE extension share `~/.codex/config.toml`):

```bash
codex mcp add deppolicy -- deppolicy-mcp --db /absolute/path/to/deppolicy.sqlite
```

```toml
[mcp_servers.deppolicy]
command = "deppolicy-mcp"
args = ["--db", "/absolute/path/to/deppolicy.sqlite"]
```

To check the setup, ask the agent to call `list_providers`: it should list the AWS
provider release in your database. An empty result means the database is empty or the
path is wrong.

## Tools

| Tool | Purpose |
|---|---|
| `list_providers` | Providers and releases in the database |
| `get_resource_permissions` | IAM actions a resource type needs for plan, apply or destroy |
| `explain_permission` | Why an action is needed: arguments, SDK calls with source locations, provenance |
| `generate_policy` | Least-privilege deployer policy from resource types, a `terraform show -json` plan or HCL |
| `check_policy_coverage` | Missing, denied, over-scoped and excess permissions in an existing policy |
| `diff_provider_versions` | Permission changes between two provider releases |

Resource types use Terraform's naming: `aws_s3_bucket`, `data.aws_vpc` for data sources,
`ephemeral.aws_secretsmanager_secret_version` for ephemeral resources (needed in every
phase that opens them), `list.aws_instance` for list resources used by `terraform query`
(reads) and `action.aws_lambda_invoke` for actions (needed during apply only).
`terraform show -json` plans omit ephemeral resources and do not cover actions or list
resources, so pass the configuration as `hcl` too when generating a policy from a plan.

## Getting a local database

The database holds the permissions for every resource, data source, ephemeral resource,
list resource and action in the current `hashicorp/aws` provider release. From a source
checkout, prefix the commands below with `uv run`.

### Download the prebuilt database (quickest)

A daily workflow builds the database and publishes it as an `aws-db-v<provider version>`
GitHub release. No AWS credentials are needed:

```bash
deppolicy-ingest fetch-db --db ./deppolicy.sqlite
deppolicy-ingest fetch-db --version 6.75.0   # a specific provider release
deppolicy-ingest fetch-db --force            # replace even if that release is already present
```

### Build it yourself from source

Requires Terraform, git and Go on `PATH` (Go is not needed when `$DEPPOLICY_ANALYZER`
points at a `tfsdkcalls` binary from a GitHub release):

```bash
deppolicy-ingest init-db --db ./deppolicy.sqlite
deppolicy-ingest run aws --db ./deppolicy.sqlite
```

`run aws`:

1. Loads the AWS Service Authorization Reference (the IAM action catalog).
2. Gets the provider schema through Terraform (every resource, data source, ephemeral
   resource, list resource and action).
3. Checks out `terraform-provider-aws` at the matching tag and runs the Go analyzer
   (`tfsdkcalls`) to extract the SDK calls each resource makes.
4. Writes it all to the database, including the cross-service rules from
   `src/iac_deployer_policy/ingest/aws/rules.yaml`.

Downloads and the provider checkout are cached in `~/.cache/deppolicy` (`--cache-dir`),
so later runs are faster. `run aws` always ingests the provider's current release; use
`fetch-db --version` for an older one.

Useful options:

```bash
deppolicy-ingest run aws --if-new                 # skip if the current release is already ingested
deppolicy-ingest run aws --diff-out changes.md    # write the permission diff vs. the previous release
deppolicy-ingest run aws --sdk-calls calls.json   # use existing analyzer output instead of running it
```

To produce analyzer output separately:

```bash
cd analyzer
go run ./cmd/tfsdkcalls -dir <provider-checkout> -version 6.75.0 -git-ref v6.75.0 -out calls.json
```

See [CLAUDE.md](https://github.com/kbrockhoff/iac-deployer-policy-mcp/blob/main/CLAUDE.md)
for the development workflow.
