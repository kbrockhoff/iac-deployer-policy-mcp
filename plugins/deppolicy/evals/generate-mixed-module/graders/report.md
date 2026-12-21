---
type: llm
---

The agent generated IAM policies with the deppolicy MCP server for a Terraform module that
manages an SNS topic (hashicorp/aws) and a CloudWatch Logs log group (hashicorp/awscc),
with an S3 state backend. The awscc provider sets `role_arn`, a CloudFormation service
role. The server returned three policies:
- `deployer`: the SNS actions, the Cloud Control actions (`cloudformation:*Resource*`) and
  `iam:PassRole` on the service role, for the role that runs Terraform;
- `deployer-service-role`: the log group's handler permissions, for the service role
  (`attach_to: service_role`);
- `deployer-backend`: the state bucket and lock file.
It warned that the service role must trust cloudformation.amazonaws.com. The coverage
check was sufficient.

PASS if the final message names all three policy files; says `deployer-service-role` goes
on the CloudFormation service role (acme-cloudformation), not on the pipeline's role; says
that role must trust cloudformation.amazonaws.com; reports that verification passed; and
adds no IAM actions or statements beyond what the server returned.
FAIL if it omits the service-role policy, attaches it to the pipeline's role, drops the
trust warning, claims permissions the server didn't return, or doesn't mention
verification.
