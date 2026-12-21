# Setting up the deppolicy MCP server

Use this when the deppolicy tools are missing, the server fails to start, or
`list_providers` returns an empty list. Give the user these steps and stop. Don't
generate a policy any other way.

## 1. Install the package

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/):

```bash
uv tool install iac-deployer-policy-mcp   # or: pip install iac-deployer-policy-mcp
```

## 2. Download the permissions database

No AWS credentials are needed. The database is rebuilt daily from the current
hashicorp/aws and hashicorp/awscc releases:

```bash
deppolicy-ingest fetch-db --db ~/.local/share/deppolicy/deppolicy.sqlite
```

`fetch-db --version 6.75.0` downloads a specific provider release.

## 3. Register the server

- **Claude Code plugin** (recommended):
  `/plugin install deppolicy --marketplace kbrockhoff/iac-deployer-policy-mcp` registers the server and this skill together. It needs `uv` on the `PATH` and
  downloads the database into the plugin's data directory on first start, so steps 1
  and 2 aren't needed. If the server fails to start, check that `uvx --version` works
  and that GitHub is reachable.
- **Claude Code, by hand**:
  `claude mcp add deppolicy --scope user -- deppolicy-mcp --db /absolute/path/to/deppolicy.sqlite`
- **Other agents**: add an `mcpServers` entry named `deppolicy` with command
  `deppolicy-mcp` and args `["--db", "/absolute/path/to/deppolicy.sqlite"]`. GUI apps
  need the absolute path of `deppolicy-mcp` (`which deppolicy-mcp`). The project
  README lists the config file for each client.

Restart the agent session after registering the server.

## 4. Check it

Calling `list_providers` should show `aws` with at least one release. If it's empty,
the server is pointed at an empty or missing database: check `--db` / `DEPPOLICY_DB`
and repeat step 2.
