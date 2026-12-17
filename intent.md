# Intent: IaC Continuous Deployer Policy MCP Server

## Summary

Build an MCP server, backed by a database, that answers one question precisely:
**"What permissions does a Terraform deployer need to plan, apply, and destroy
these resources?"** The database holds fine-grained permissions per Terraform
resource type, per lifecycle phase, per provider version. A companion ingest
utility, one per Terraform provider, populates the database and keeps it
current as providers release new versions.

The **Terraform AWS provider (`hashicorp/aws`) is the first provider ingested**,
and the MVP is scoped to it.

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

- Providers other than AWS. The design must allow adding them later, but only
  AWS is ingested now.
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
| 6 | Provider versions | Ingest only the current `terraform-provider-aws` release, from the provider's main branch. Older versions are not loaded. Each new release is ingested as it ships, so version diffs build up from now on. |
| 7 | What source analysis stores | The SDK calls each resource makes per operation, with call sites. IAM actions are derived from those calls through the catalog, so a catalog update re-derives actions without re-analysing the source. |
| 8 | Cross-service permissions | Curated YAML rules in the repo (generic attribute patterns, e.g. KMS key arguments) are expanded at ingest into conditional permission rows, with a `resource_from` field naming the argument that holds the target ARN. `generate_policy` always includes `iam:CreateServiceLinkedRole` for services that use one, scoped with `iam:AWSServiceName`. When a target ARN is unknown, it falls back to an account/region ARN pattern plus conditions (`iam:PassedToService`, `kms:ViaService`) and flags it for review; `iam:PassRole` is never granted on `*`. |

## Open Questions

None at present.
