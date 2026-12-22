# deppolicy Claude Code plugin

Bundles the `generate-deployer-policy` skill with the `deppolicy` MCP server
([iac-deployer-policy-mcp](https://github.com/kbrockhoff/iac-deployer-policy-mcp)), so
Claude Code can generate, check and update least-privilege IAM policies for the role
that runs Terraform.

## Install

```
/plugin install deppolicy --marketplace kbrockhoff/iac-deployer-policy-mcp
```

On Claude Code before 2.1.275, add the marketplace first:

```bash
claude plugin marketplace add kbrockhoff/iac-deployer-policy-mcp
claude plugin install deppolicy@iac-deployer-policy-mcp
```

## Requirements

- [uv](https://docs.astral.sh/uv/) on the `PATH` Claude Code starts with: the server
  runs through `uvx --from 'iac-deployer-policy-mcp>=0.2.0' deppolicy-mcp`.
- Network access to GitHub on first start: the server downloads the published
  permissions database (about 9 MB) into the plugin's data directory
  (`~/.claude/plugins/data/<plugin id>/deppolicy.sqlite`), which persists across plugin
  updates, and checks for a newer one weekly. No AWS credentials are needed by the
  server.

## Contents

| Path | Purpose |
|---|---|
| `.claude-plugin/plugin.json` | Plugin manifest |
| `.mcp.json` | Starts the `deppolicy` MCP server (tools `mcp__plugin_deppolicy_deppolicy__*`) |
| `skills/generate-deployer-policy/` | The skill: workflow, setup help and output layout |

## Updating the database

The server starts with `--refresh-days 7`: when the database hasn't been checked for a
week, it looks for a newer published release at startup (10-second network timeout) and
downloads it if there is one. When offline it says so on stderr and uses the existing
database, retrying at the next start. To refresh right away:

```bash
uvx --from iac-deployer-policy-mcp deppolicy-ingest fetch-db \
  --db ~/.claude/plugins/data/<plugin id>/deppolicy.sqlite
```

## Validate

```bash
claude plugin validate plugins/deppolicy --strict   # also run by CI
```

## Evals

`evals/` holds a `claude plugin eval` suite for the skill: generating and verifying
policies for a module (`generate-from-module`), for a module mixing hashicorp/aws and
hashicorp/awscc with a CloudFormation service role (`generate-mixed-module`), checking an
existing policy
(`check-existing-policy`), stopping with setup steps when the server is missing
(`server-missing`), and not triggering for a Lambda execution role or CloudFormation
(`no-trigger-*`). The MCP tools are mocked with real tool results for `evals/_module` and `evals/_module_mixed`,
so no database or published package is needed. Runs make model calls on your account
(about $0.90 for one run of each case; the default 3 runs with a no-plugin baseline
cost about $5):

```bash
cd plugins/deppolicy
claude plugin eval . --scaffold --allow-tools Write --no-publish
claude plugin eval . --runs 1 --ablation none --scaffold --allow-tools Write --no-publish  # quick
```

After changing `evals/_module*` or the tools' output, regenerate the mocks and scaffolds
against a real database holding hashicorp/aws 6.75.0 and hashicorp/awscc 1.112.0
(`tests/test_plugin.py` fails when they are stale):

```bash
DEPPOLICY_DB=/path/to/deppolicy.sqlite uv run python plugins/deppolicy/evals/_tools/regenerate.py
```
