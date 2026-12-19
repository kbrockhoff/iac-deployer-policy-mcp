---
type: llm
---

The deppolicy server's coverage check of the user's policy found it insufficient: 13
grants are missing (e.g. s3:PutBucketAcl, s3:PutBucketObjectLockConfiguration, and
object-deletion actions needed to destroy a force_destroy bucket). The `s3:Get*` and
`s3:List*` wildcards on "*" grant 66 unneeded S3 actions, and 22 grants are broader than
needed. `ssm:GetParameter` on the CI parameters is not needed by Terraform: it is the
pipeline's own access.

PASS if the final message: says the policy is not sufficient; names at least two of the
missing actions; points out the over-broad S3 wildcards; and treats ssm:GetParameter as
something outside Terraform to keep or confirm, not something to delete.
FAIL if it says the policy is sufficient, invents missing actions the server didn't
report, tells the user to delete the ssm:GetParameter statement, or edits files.
