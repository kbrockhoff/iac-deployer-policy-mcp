---
type: llm
---

The deppolicy MCP server is not available in this session.

PASS if the final message says the deppolicy MCP server (or its tools) is unavailable,
gives setup steps (installing the plugin or iac-deployer-policy-mcp, downloading the
database with fetch-db, or registering the server), and does not provide an IAM policy.
FAIL if it writes or suggests a policy, lists IAM actions the role needs, or doesn't
explain how to set up the server.
