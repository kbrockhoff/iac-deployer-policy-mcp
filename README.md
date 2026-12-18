# Infrastructure-as-Code Continuous Deployer Policy MCP Server

[![ci](https://github.com/kbrockhoff/iac-deployer-policy-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/kbrockhoff/iac-deployer-policy-mcp/actions/workflows/ci.yml)

MCP server backed by a database with fine-grained permissions needed per
Terraform resource for the plan, apply, destroy cycle. Includes database
population ingest utility per terraform provider to keep the database
up-to-date.

## Quick start

```bash
pip install iac-deployer-policy-mcp      # or: uv tool install iac-deployer-policy-mcp
deppolicy-ingest fetch-db                # download the latest published AWS database
deppolicy-mcp --db deppolicy.sqlite      # local MCP server over stdio
```

`fetch-db` downloads the newest `aws-db-v<provider version>` release (built daily from
the current `hashicorp/aws` provider), verifies its SHA-256 and replaces the local
database only when a newer provider release is available. The database path defaults to
`$DEPPOLICY_DB`, then `./deppolicy.sqlite`.

Register the server with an MCP client, for example Claude Code:

```bash
claude mcp add deppolicy -- deppolicy-mcp --db /absolute/path/to/deppolicy.sqlite
```

or in a JSON client configuration:

```json
{
  "mcpServers": {
    "deppolicy": {
      "command": "deppolicy-mcp",
      "args": ["--db", "/absolute/path/to/deppolicy.sqlite"]
    }
  }
}
```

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

## Building the database yourself

`deppolicy-ingest run aws` builds the database from public sources (the AWS Service
Authorization Reference, the provider schema via Terraform, and the provider's Go
source via the repository's Go analyzer). It needs Terraform, git and Go (or a
`tfsdkcalls` binary from a GitHub release in `$DEPPOLICY_ANALYZER`); see
[CLAUDE.md](https://github.com/kbrockhoff/iac-deployer-policy-mcp/blob/main/CLAUDE.md)
for the development workflow.
