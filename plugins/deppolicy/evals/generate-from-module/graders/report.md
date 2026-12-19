---
type: llm
---

The agent generated IAM policies with the deppolicy MCP server for a Terraform module that
manages an S3 bucket and uses an S3 state backend. The server returned two policies:
`deployer` (resource permissions) and `deployer-backend` (state bucket and lock file). No
role is assumed, so both go on the role that runs Terraform. There were no review items,
and the coverage check was sufficient.

PASS if the final message: names both policy files; says they are attached to the
pipeline's (OIDC) role; reports that verification passed; and adds no IAM actions or
statements beyond what the server returned.
FAIL if it omits the backend policy, claims permissions the server didn't return, writes
its own policy statements, or doesn't mention verification.
