# Terraform fixtures

Small configurations used to exercise the AWS provider against a real account:

- `deppolicy-ingest capture <fixture> --apply` (deppolicy-acr.15) records the SDK calls
  each resource actually makes and compares them with the source analysis.
- The integration benchmark (deppolicy-acr.16) applies them under generated policies.

Each fixture has a `main.tf` and optionally `update.tfvars`, applied as an in-place
update step. Fixtures must:

- use only the `aws` provider with credentials and region from the environment
  (`AWS_PROFILE`, `AWS_REGION`), never hard-coded;
- prefix every name with `var.name_prefix` (default `deppolicy-fixture-`) so runs are
  easy to find and clean up;
- create only free or near-free resources and be fully destroyable.
