# Infrastructure-as-Code Continuous Deployer Policy MCP Server

[![ci](https://github.com/kbrockhoff/iac-deployer-policy-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/kbrockhoff/iac-deployer-policy-mcp/actions/workflows/ci.yml)

MCP server backed by a database with fine-grained permissions needed per
Terraform resource for the plan, apply, destroy cycle. Includes database
population ingest utility per terraform provider to keep the database
up-to-date.
