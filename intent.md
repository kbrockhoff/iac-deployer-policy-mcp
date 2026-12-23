# Intent: IaC Continuous Deployer Policy MCP Server

## Summary

Build an MCP server, backed by a database, that answers one question precisely:
**"What permissions does a Terraform deployer need to plan, apply, and destroy
these resources?"** The database holds fine-grained permissions per Terraform
resource type, per lifecycle phase, per provider version. A companion ingest
utility, one per Terraform provider, populates the database and keeps it
current as providers release new versions.

The **Terraform AWS provider (`hashicorp/aws`) is the first provider ingested**,
and the MVP is scoped to it. The **AWS Cloud Control provider (`hashicorp/awscc`)**
is the second: it targets the same AWS accounts and IAM action catalog, so it shares
the catalog and differs only in how its permissions are discovered (see
[AWS Cloud Control provider](#aws-cloud-control-provider-hashicorpawscc)).

## Problem

CI/CD deployer roles for Terraform are almost always over-privileged
(`AdministratorAccess`, `PowerUserAccess`, or broad `service:*` wildcards)
because working out the exact permissions is tedious and error-prone:

- A single Terraform resource can call many AWS APIs. `aws_s3_bucket` alone reads
  a dozen bucket sub-configurations during refresh.
- The permissions differ by phase. `plan` needs read/describe/list calls.
  `apply` adds create/update/tag calls. `destroy` adds delete calls.
- Permissions shift between provider versions as resources gain attributes or
  change their implementation.
- The AWS documentation (Service Authorization Reference) lists IAM actions per
  service, but it does not map Terraform resources to actions.

The usual workarounds are trial-and-error `AccessDenied` loops, recording tools
like `iamlive`, or giving up and granting admin. None of them suit an AI agent
or a pipeline that needs a correct answer on demand.

## Goals

1. **Authoritative lookup.** Given a Terraform resource or data source type and
   a lifecycle phase, return the set of IAM actions required. Distinguish
   mandatory actions from conditional ones (for example, actions needed only
   when an optional argument is set).
2. **Policy generation.** Given a set of resources, a `terraform plan` JSON, or
   a Terraform configuration, produce a least-privilege IAM policy document for
   the deployer role. Produce separate policies for plan and for apply/destroy
   when asked, so read-only plan roles are easy to set up.
3. **Version awareness.** Key permissions by provider version so that answers
   match the provider version actually pinned in the configuration.
4. **Repeatable ingest.** Provide a per-provider ingest utility that rebuilds or
   incrementally updates the database from upstream sources. It must be
   runnable on a schedule, for example on each new provider release.
5. **Agent-friendly interface.** Expose all of this through MCP tools so that
   coding agents, such as one authoring Terraform plus its deployer IAM role,
   can query it directly.

## Non-Goals (MVP)

- Providers for other clouds. The design must allow adding them later, but only
  the AWS providers (`hashicorp/aws` and `hashicorp/awscc`) are ingested now.
- Executing Terraform, or assuming or creating IAM roles. The server advises;
  it does not deploy.
- Runtime permissions for the workloads being deployed (for example, a Lambda
  function's execution role). Scope is the deployer's permissions only.
- Permissions for the Terraform state backend (S3/DynamoDB locking). These may
  be added later as a fixed add-on.
- A UI. The interface is MCP, plus a CLI for ingest.

## Users and Use Cases

| User | Use case |
|---|---|
| AI coding agent | While writing Terraform, request the IAM policy the pipeline role needs and emit it alongside the module. |
| Platform/DevOps engineer | Generate least-privilege deployer roles per pipeline or per workspace, and review diffs when a module changes. |
| Security reviewer | Check an existing deployer policy against what the configuration actually requires, and flag excess grants. |
| CI pipeline | Run a pre-flight check: do the role's permissions cover the resources in this plan? |

## Scope

### 1. Permissions Database

The data model is roughly:

- **Provider**: name, source address, versions ingested.
- **Resource type**: for example, `aws_s3_bucket`, `aws_iam_role`. Covers both
  managed resources and data sources.
- **Phase**: `plan` (refresh/read), `create`, `update`, `delete`. `apply` is
  the union of create and update, plus read. `destroy` is delete plus read.
- **Permission**: IAM action (for example `s3:GetBucketPolicy`), with:
  - required or conditional, and if conditional, the triggering argument or
    attribute
  - target resource ARN pattern and supported condition keys, taken from the
    Service Authorization Reference, so that generated policies can be scoped
    below `"Resource": "*"` where AWS allows it
  - the provider version range in which the mapping holds
  - provenance: which source produced it, and its confidence level
- **AWS action catalog**: services, actions, resource types, and condition keys,
  used to validate every mapped action.

The storage engine is **SQLite**: a single database file shipped alongside the
server and rebuilt by the ingest. The schema must support version-ranged
queries.

### 2. Ingest Utility (AWS first)

A provider-specific ingest pipeline, run as a CLI, that combines several
sources:

- **Provider schema.** `terraform providers schema -json` for a pinned provider
  version supplies the canonical list of resources, data sources, and
  arguments.
- **Provider source analysis.** A Go analyzer statically analyses the
  `terraform-provider-aws` source and records the AWS SDK calls each resource's
  CRUD functions make, following calls through helper functions. These SDK
  calls are stored as the primary data. IAM actions are derived from them
  using the operation-to-action mapping in the Service Authorization Reference.
- **AWS Service Authorization Reference.** Supplies the authoritative action
  catalog, resource ARN formats, and condition keys, and validates and enriches
  the mappings.
- **Empirical capture (optional, for validation).** Using the developer's
  existing active AWS session, record actual API calls
  (for example with `iamlive` or CloudTrail) while running plan, apply, and
  destroy against test fixtures, to confirm or correct the statically derived
  mappings.

Requirements for the ingest:

- Idempotent. Re-running it for the same version produces no changes.
- Incremental by provider version. Ingesting a new release records what was
  added, removed, or changed.
- Produces a diff report of permission changes between versions.
- Built on a provider-agnostic interface, so that adding `azurerm`, `google`,
  and others means implementing one adapter.

### AWS Cloud Control provider (`hashicorp/awscc`)

`terraform-provider-awscc` is generated from the CloudFormation resource registry.
Every resource and data source is a thin wrapper, registered in an `init()` function
(`registry.AddResourceFactory("awscc_s3_bucket", ...)`), around one generic
implementation that calls the **AWS Cloud Control API** with the resource's
CloudFormation type name (`AWS::S3::Bucket`). Cloud Control then runs the
CloudFormation type's **resource handlers** (create, read, update, delete, list), and
unless the provider passes a role (`role_arn`) it runs them with the caller's
credentials. A deployer therefore needs two layers of permissions:

1. The Cloud Control actions the provider calls: `cloudformation:CreateResource`,
   `GetResource`, `UpdateResource`, `DeleteResource`, `ListResources` and
   `GetResourceRequestStatus`.
2. The service actions listed in each invoked handler's `permissions`, from the
   CloudFormation resource schema. The provider repository bundles these schemas
   (`internal/service/cloudformation/schemas/AWS_S3_Bucket.json`), pinned to the
   release.

The same pipeline covers both layers:

- **Provider schema** (`terraform providers schema -json`): the resource types and
  arguments, as for `hashicorp/aws`.
- **Provider source analysis.** The Go analyzer recognises awscc's registry
  registrations (resources, singular and plural data sources, list resources), reads
  each factory's CloudFormation type name and Terraform-to-CloudFormation attribute
  name map, and walks the generic implementation's call graph for Cloud Control SDK
  calls. These are stored as SDK calls, and the catalog's operation map derives the
  `cloudformation:*` actions from them. For each operation it also reports which
  handlers those calls invoke (`CreateResource` → create, `GetResource` → read,
  `UpdateResource` → update, `DeleteResource` → delete, `ListResources` → list), plus
  the handler permissions and tagging metadata read from the bundled schema. For
  example, create calls `CreateResource` and then `GetResource`, so it needs the create
  and read handlers' permissions, and a plural data source needs the list handler's.
- **Handler permissions** are stored as permission rows with provenance `cfn_schema`
  (detail: the schema path and handler) and validated against the AWS action catalog.
  Matching is case-insensitive. Wildcards such as `ec2:Describe*` are expanded to
  matching catalog actions, with medium confidence. Permissions missing from the
  catalog are first looked up in a curated override list
  (`ingest/awscc/handler_overrides.yaml`): misnamed ones (S3 API operation names, wrong
  service prefixes, typos) are renamed to the IAM actions that authorize them, with
  medium confidence, and ones that cannot be granted (retired services, internal
  prefixes) are dropped. `service:*` grants are never expanded or curated. They and the
  remaining uncatalogued actions are skipped and reported once per action in the ingest
  warnings. They are also stored per resource type and operation (latest release only),
  so policies and coverage checks for those types warn that the handlers list
  permissions the policy leaves out.
- **Missing handlers**: an operation can invoke a handler that the resource schema
  bundled with the provider does not define (e.g. a plural data source's `list` for a
  type without one). When the bundled schema is out of date and the CloudFormation
  registry defines the handler, the curated `handlers` section of the override list
  supplies its permissions (medium confidence). Otherwise the handler is stored as
  skipped, and policies warn that the call fails unless the schema is out of date and
  that its permissions are unknown.
- **Precision rules** (the schemas list handler permissions without conditions):
  - Tagging actions (catalog access level `Tagging`) that the schema lists under
    `tagging.permissions` are conditional on the tag argument (from
    `tagging.tagProperty`) in the create and update handlers.
  - `iam:PassRole` is conditional on the resource's role arguments (`role`,
    `*_role_arn` and similar, possibly nested) and scoped to their values.
  - An action that one invoked handler needs unconditionally is unconditional for the
    operation.
  - Types without an update handler are immutable (the provider replaces them), so
    their updates invoke no update handler.
  - The `iam:PassRole` that the catalog lists for Cloud Control operations applies only
    when a `RoleArn` is passed, so it is not derived from the SDK calls.
- Terraform access (backend, `assume_role`) is modelled for `provider "awscc"` as for
  `provider "aws"`. `role_arn` names the CloudFormation service role that the Cloud
  Control API runs the handlers as. The deployer then needs `iam:PassRole` on it, and the
  handler permissions belong to that role (a separate policy, `attach_to: service_role`).
- Cross-service rules (`rules.yaml`) are not applied to awscc: the handler permissions
  already include the cross-service actions (KMS, PassRole, EC2 describes) that
  CloudFormation's handlers need.

### 3. MCP Server

The candidate tool set is:

| Tool | Purpose |
|---|---|
| `list_providers` | Providers and versions available in the database. |
| `get_resource_permissions` | Actions for a resource type, phase, and provider version. |
| `generate_policy` | IAM policy JSON for a list of resource types, a plan JSON, or HCL. Options: phase(s), scoping (account, region, name prefix), and whether to include conditional actions. |
| `check_policy_coverage` | Compare an existing IAM policy to the resources' requirements. Report missing and excess permissions. |
| `diff_provider_versions` | Permission changes for a resource, or for all resources, between two provider versions. |
| `explain_permission` | Why an action is needed: which resource, phase, and argument, plus its provenance. |

## Success Criteria (MVP)

- Every resource and data source in the latest `hashicorp/aws` major version is
  present in the database, each with at least plan-phase (read) permissions.
- Every resource, data source and list resource of the latest `hashicorp/awscc`
  release is present in the database. Each has the Cloud Control actions its
  operations call, plus the permissions of the CloudFormation handlers those calls
  invoke, unless the bundled schema has no such handler (reported as unanalysed).
- For a benchmark set of common resources (S3, IAM, VPC/EC2, Lambda, RDS, ECS,
  CloudWatch, KMS, SNS/SQS, DynamoDB), a generated policy is enough for a clean
  `plan`, `apply`, and `destroy` against a real AWS account, with no
  `AccessDenied` errors. This is verified by an automated integration test.
- Every action the database emits exists in the AWS action catalog.
- Generated policies avoid `service:*` wildcards unless the user explicitly asks
  for them.
- The ingest for a new provider release runs unattended and produces a
  reviewable diff.

## Constraints and Principles

- **Least privilege is the default.** Over-granting is a defect. Under-granting
  is a defect that tests catch.
- **Provenance is always recorded.** Every mapping can be traced back to the
  source that produced it.
- **Answers are deterministic.** The same inputs and database version produce
  the same policy.
- **Data is decoupled from code.** The database can be rebuilt and versioned
  separately from the server release.

## Decisions

| # | Topic | Decision |
|---|---|---|
| 1 | Storage engine | SQLite, as one database file. |
| 2 | Language and framework | Python, with FastMCP for the MCP server. The ingest utility is also Python. The provider source analyzer is a Go program that emits JSON for the Python ingest. |
| 3 | Deployment model | Local MCP server over stdio. No hosted or remote deployment. |
| 4 | AWS account for validation | Use the existing active AWS session (the current credentials and profile). The tooling does not create or manage credentials. |
| 6 | Provider versions | Ingest only the current release of each provider (`terraform-provider-aws`, `terraform-provider-awscc`), from the provider's main branch. Older versions are not loaded. Each new release is ingested as it ships, so version diffs build up from now on. |
| 7 | What source analysis stores | The SDK calls each resource makes per operation, with call sites. IAM actions are derived from those calls through the catalog, so a catalog update re-derives actions without re-analysing the source. |
| 8 | Cross-service permissions | Curated YAML rules in the repo (generic attribute patterns, e.g. KMS key arguments) are expanded at ingest into conditional permission rows, with a `resource_from` field naming the argument that holds the target ARN. `generate_policy` always includes `iam:CreateServiceLinkedRole` for services that use one, scoped with `iam:AWSServiceName`. When a target ARN is unknown, it falls back to an account/region ARN pattern plus conditions (`iam:PassedToService`, `kms:ViaService`) and flags it for review; `iam:PassRole` is never granted on `*`. |
| 9 | `hashicorp/awscc` | Ingested by its own adapter into the same database, sharing the AWS catalog. The Go analyzer, extended rather than duplicated, reports the Cloud Control SDK calls and the CloudFormation handlers each operation invokes. Handler permissions come from the resource schemas bundled in the provider repository at the release tag (provenance `cfn_schema`), not from the live CloudFormation registry, so ingests stay reproducible. Policies and coverage checks cover every ingested provider by default (`provider: "auto"`): each resource type goes to the provider its prefix names, so a module mixing `aws_` and `awscc_` resources gets one policy. The result reports the providers used (`provider`, `providers`), so aws-only output is unchanged. With the provider's `role_arn` (a CloudFormation service role), handlers run as that role. The deployer then gets the Cloud Control actions plus `iam:PassRole` on the role (`iam:PassedToService` cloudformation.amazonaws.com), and the handler permissions go to a separate `service_role` policy. They go in both policies when only some provider configurations set `role_arn`. |

## Open Questions

None at present.
