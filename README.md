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

Then register the server with your coding agent (see below). With Claude Code, the
plugin does all of this in one step.

## Claude Code plugin and agent skill

The `deppolicy` plugin bundles the MCP server with the `generate-deployer-policy` agent
skill, which walks the agent through producing a deployer policy for a Terraform root
module: plan or read the configuration, call `generate_policy`, write the policy files,
and verify them with `check_policy_coverage`.

```
/plugin install deppolicy --marketplace kbrockhoff/iac-deployer-policy-mcp
```

On Claude Code before 2.1.275, add the marketplace first:

```bash
claude plugin marketplace add kbrockhoff/iac-deployer-policy-mcp
claude plugin install deppolicy@iac-deployer-policy-mcp
```

The plugin needs [uv](https://docs.astral.sh/uv/) on the `PATH` Claude Code starts with.
It runs the server through `uvx`, and on first start downloads the published database
(about 9 MB) into the plugin's data directory, so no separate install or `fetch-db` is
needed. It checks for a newer database weekly; see
[plugins/deppolicy/README.md](plugins/deppolicy/README.md).

Example prompts:

- "Create a least-privilege deployer policy for the Terraform in `envs/prod`."
- "What IAM permissions does our GitHub Actions role need to run this Terraform?"
- "Check whether `iam/deployer.json` is enough for this module, and what it grants that
  we don't need."
- "We're upgrading hashicorp/aws to 6.80; how does the deployer policy change?"

The skill gets every permission from the MCP server, never from the model's own
knowledge. If the server isn't available, it stops and explains how to set it up. It
only runs `terraform plan` and `terraform show` (asking first, since a plan uses your AWS
credentials), never `apply` or `destroy`. It writes `deployer-policy/<name>.json` plus a
`README.md` listing items to review, resources not covered and how to regenerate.

**Other agents.** The skill is a standard `SKILL.md`
([plugins/deppolicy/skills/generate-deployer-policy](plugins/deppolicy/skills/generate-deployer-policy)).
For agents that support Agent Skills (or Claude Code without the plugin), copy that
directory into the agent's skills directory (for Claude Code, `~/.claude/skills/` or
`.claude/skills/` in a repository) and register the MCP server as `deppolicy` as
described below. The tool names in its `allowed-tools` only match the plugin, so the
agent will ask before each tool call instead of pre-approving them.

## MCP client configuration

`deppolicy-mcp` is a stdio server that needs no network access or credentials. Every
client launches the same command:

```bash
deppolicy-mcp --db /absolute/path/to/deppolicy.sqlite
```

- Always give the database as an absolute path. You can also set it through
  `DEPPOLICY_DB` in the server's `env` instead of `--db`.
- Add `--fetch-if-missing` to download the published database on first start when the
  `--db` file does not exist, and `--refresh-days N` to check for a newer published
  release at startup once every N days (offline, the existing database is used). The
  Claude Code plugin in `plugins/deppolicy` uses both, with a weekly check.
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
| `generate_policy` | Least-privilege deployer policy from resource types, a `terraform show -json` plan or HCL (inline or by path) |
| `check_policy_coverage` | Missing, denied, over-scoped and excess permissions in an existing policy |
| `diff_provider_versions` | Permission changes between two provider releases |

Resource types use Terraform's naming: `aws_s3_bucket`, `data.aws_vpc` for data sources,
`ephemeral.aws_secretsmanager_secret_version` for ephemeral resources (needed in every
phase that opens them), `list.aws_instance` for list resources used by `terraform query`
(reads) and `action.aws_lambda_invoke` for actions (needed during apply only).
`terraform show -json` plans omit ephemeral resources and do not cover actions or list
resources, so pass the configuration as `hcl` too when generating a policy from a plan.
With a plan, the configuration only adds those blocks; the plan's own resources keep their
evaluated values.

Both tools also cover what Terraform itself needs (`terraform_access`, on by default).
That means the S3 state backend (bucket, state key and workspace states, `.tflock` or
DynamoDB lock table, KMS key), read from the configuration's `backend "s3"` block and
from `.terraform/terraform.tfstate` after `terraform init`. It also means `sts:AssumeRole`
for `assume_role` in `provider "aws"` / `provider "awscc"` and backend blocks. These go
to different principals, so `generate_policy` emits them as separate policies
(`deployer-backend`, `deployer-assume-role`), each with `attach_to` resolved in
`principals`. With no `assume_role`, all of them go on the identity that runs Terraform.

With `role_arn` in `provider "awscc"`, the Cloud Control API runs the CloudFormation
resource handlers as that service role. The deployer then gets `iam:PassRole` on it
(`iam:PassedToService` cloudformation.amazonaws.com) next to the Cloud Control actions.
The handler permissions go to a separate `deployer-service-role` policy
(`attach_to: service_role`). The service role must trust `cloudformation.amazonaws.com`.
If only some `awscc` provider configurations set `role_arn`, the handler permissions go
in both policies.

`generate_policy` and `check_policy_coverage` can read their inputs from disk instead of
taking them inline, which keeps large plans out of the agent's context: `plan_path` is a
file holding `terraform show -json` output, and `hcl_dir` is a module directory whose
`*.tf` and `*.tfquery.hcl` files are read, following local module sources (`./`, `../`).
Remote modules are not read (a warning names them), so use a plan to cover them. Use
absolute paths: relative paths resolve against the server's working directory.

## Getting a local database

The database holds the permissions for every resource, data source, ephemeral resource,
list resource and action in the current `hashicorp/aws` provider release, and for every
resource, data source and list resource in the current `hashicorp/awscc` (AWS Cloud
Control) release. By default (`provider: "auto"`), `generate_policy` and
`check_policy_coverage` cover both providers in one policy: each resource type goes to
the provider its prefix names (`aws_`, `awscc_`). You can also limit them with
`provider: "aws"`, `"awscc"` or `"aws,awscc"`. Pin releases with
`version: "aws=6.75.0,awscc=1.112.0"`. The other tools take a single `provider`
(default `aws`). From a source checkout, prefix the commands below with `uv run`.

### Download the prebuilt database (quickest)

A daily workflow builds the database and publishes it as an `aws-db-v<provider version>`
GitHub release. A release republished only because `hashicorp/awscc` changed keeps the
aws version and gains a timestamp suffix. Its `manifest.json` lists every provider's
release, and `fetch-db` downloads whenever any published provider is newer than, or
missing from, the local database. No AWS credentials are needed:

```bash
deppolicy-ingest fetch-db --db ./deppolicy.sqlite
deppolicy-ingest fetch-db --version 6.75.0   # a specific provider release
deppolicy-ingest fetch-db --force            # replace even if that release is already present
```

### Build it yourself from source

Requires Terraform, git and Go on `PATH`. The analyzer type-checks the provider source
with the `go` command, so Go is needed even with the prebuilt analyzer binary. The Go
analyzer (`tfsdkcalls`) is found in this order: `$DEPPOLICY_ANALYZER` (a binary path);
`go run` from a source checkout; otherwise the prebuilt binary for your installed
version, downloaded from its GitHub release (linux/darwin, amd64/arm64), checked against
the release checksums and cached under `~/.cache/deppolicy/bin`, which saves building
it. `deppolicy-ingest fetch-analyzer` downloads it ahead of time.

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

`run awscc` ingests the AWS Cloud Control provider into the same database, with the same
catalog and options. Its resources are generated wrappers over the Cloud Control API, so
the analyzer reports the Cloud Control calls each operation makes
(`cloudformation:CreateResource`, `GetResource`, ...) and the CloudFormation resource
handlers those calls invoke. The ingest then stores those handlers' permissions from the
resource schemas bundled in the `terraform-provider-awscc` checkout (provenance
`cfn_schema`). Wildcards such as `ec2:Describe*` are expanded against the catalog.
Handler permissions that aren't IAM actions (API names such as `s3:HeadBucket`, wrong
prefixes such as `efs:`) are mapped to the actions that authorize them by a curated list.
`service:*` grants and other actions missing from the catalog are skipped. Policies
for such resource types carry a warning that names them, and `get_resource_permissions`
lists them as `skipped_permissions`. Tagging actions depend on the tag argument, and `iam:PassRole` depends on the
resource's role arguments and is scoped to them.

```bash
deppolicy-ingest run awscc --db ./deppolicy.sqlite
```

To produce analyzer output separately:

```bash
cd analyzer
go run ./cmd/tfsdkcalls -dir <provider-checkout> -version 6.75.0 -git-ref v6.75.0 -out calls.json
go run ./cmd/tfsdkcalls -dir <awscc-checkout> -provider registry.terraform.io/hashicorp/awscc \
  -version 1.70.0 -git-ref v1.70.0 -out awscc.json
```

See [CLAUDE.md](https://github.com/kbrockhoff/iac-deployer-policy-mcp/blob/main/CLAUDE.md)
for the development workflow.
