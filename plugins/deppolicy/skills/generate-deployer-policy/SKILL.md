---
name: generate-deployer-policy
description: >-
  Generate, check or update the least-privilege AWS IAM policy for the role that runs
  Terraform (a CI/CD deployer role such as GitHub Actions OIDC, GitLab CI, Atlantis,
  Spacelift or Terraform Cloud, or any role used for terraform plan/apply/destroy).
  Use when the user asks what IAM permissions their Terraform needs, wants a deployer or
  pipeline policy for a Terraform root module, wants to check whether an existing
  deployer policy is enough or too broad, or is upgrading the hashicorp/aws or
  hashicorp/awscc (AWS Cloud Control) provider and wants to know how the deployer's
  permissions change. Covers modules using hashicorp/aws, hashicorp/awscc or both.
  Requires the deppolicy
  MCP server. Not for application runtime roles (Lambda execution, ECS task, instance
  profiles), CloudFormation/CDK/Pulumi, or hand-written IAM policies.
allowed-tools: >-
  mcp__plugin_deppolicy_deppolicy__list_providers
  mcp__plugin_deppolicy_deppolicy__generate_policy
  mcp__plugin_deppolicy_deppolicy__check_policy_coverage
  mcp__plugin_deppolicy_deppolicy__explain_permission
  mcp__plugin_deppolicy_deppolicy__get_resource_permissions
  mcp__plugin_deppolicy_deppolicy__diff_provider_versions
---

# Generate a Terraform deployer IAM policy

The `deppolicy` MCP server (package iac-deployer-policy-mcp) holds the IAM actions every
hashicorp/aws and hashicorp/awscc resource needs per lifecycle phase. For hashicorp/aws
it comes from static analysis of the provider source and from captured API calls. For
hashicorp/awscc it comes from the Cloud Control API calls the provider makes plus the
CloudFormation resource handlers' permissions. This skill turns a Terraform root module
into policy files using that server.

Tools are named by their suffix below (`list_providers`, `generate_policy`, ...). The
full name depends on how the server was installed, for example
`mcp__plugin_deppolicy_deppolicy__generate_policy` from the plugin or
`mcp__deppolicy__generate_policy` when configured by hand.

## Hard rules

1. **Every IAM action comes from the server.** Policies are written exactly as
   `generate_policy` returns them. Never add, remove, rename or re-scope actions or
   resources from your own knowledge, and never merge actions into a policy by hand. To
   change the result, change the tool arguments (`phases`, `name_prefix`, `account`,
   `include_conditional`, ...) and call the tool again.
2. **No server, no policy.** If the tools are missing or fail to start, stop and follow
   [references/setup.md](references/setup.md). Don't fall back to the `deppolicy-*`
   CLIs, the SQLite database or a policy written from memory.
3. **Never change infrastructure.** Run only `terraform init` (only if the user agrees),
   `terraform plan -out` and `terraform show -json`. Never run `apply`, `destroy`,
   `import`, `state` subcommands or `-auto-approve`, and never create IAM roles or
   policies in the account.
4. **Don't overwrite policy files without asking.** If policy files already exist,
   switch to check/update mode (step 8).
5. **Say what isn't covered.** The server covers the resources, the S3 state backend,
   `sts:AssumeRole` for `assume_role` blocks and an awscc provider's `role_arn`, but only
   what the configuration shows (step 8, "Not covered"). Every summary names anything
   left out.

## Workflow

### 1. Check the server and provider

Call `list_providers`.

- Tool not available or errors: stop (rule 2).
- Empty list: the database is missing or empty. Tell the user to run
  `deppolicy-ingest fetch-db` (see [references/setup.md](references/setup.md)) and stop.
- The module uses `hashicorp/awscc` (an `awscc` entry in `required_providers`, or
  `awscc_*` resources) but `awscc` is not in the list: the database predates awscc
  support. Tell the user to run `deppolicy-ingest fetch-db --force` (or
  `deppolicy-ingest run awscc`) and stop, or continue for the aws resources only if they
  agree and say the awscc ones are left out.
- The module uses other providers (`azurerm`, `google`, `random`, ...): only providers
  in the list are covered. Say which resources are left out.

### 2. Find the root module and the provider version

- Root module: the directory the user names, otherwise the current directory if it has
  `*.tf` files with a `terraform`/`provider` block. If several candidates exist (e.g.
  `envs/prod`, `envs/dev`), ask which one, or generate one policy set per module.
- Versions: read `version` of `registry.terraform.io/hashicorp/aws` and of
  `registry.terraform.io/hashicorp/awscc` in `.terraform.lock.hcl`, for each provider the
  module uses. For each one:
  - Listed in that provider's `versions` from `list_providers`: use it.
  - Not listed: use the newest listed release that is lower than the locked one, and
    tell the user the policy is for that release.
  - No lock file: omit `version` (latest ingested) and say so.

  Pass them as one `version` argument in the per-provider form, e.g.
  `"aws=6.75.0,awscc=1.112.0"` (or `"aws=6.75.0"` when only aws is used). Leave
  `provider` unset: `generate_policy` and `check_policy_coverage` default to `auto`, which
  covers every provider in the database and assigns each resource type by its prefix
  (`aws_`, `awscc_`). A module mixing both gets **one** call and one policy set. Never
  call once per provider and merge the results.

### 3. Choose the input

Use the most precise input available, and always pass inputs **by absolute path**
(`plan_path`, `hcl_dir`) so large plans never pass through your context. Use the
inline `plan_json`/`hcl` only when the server cannot read the user's files.

| Situation | Arguments |
|---|---|
| User has a plan JSON file | `plan_path` + `hcl_dir` |
| Module can be planned (initialised, AWS credentials work) and the user agrees | make a plan (below), then `plan_path` + `hcl_dir` |
| No plan possible | `hcl_dir` alone |
| User lists resource types, or there is no code yet | `resource_types` (e.g. `["aws_s3_bucket", "data.aws_vpc", "awscc_logs_log_group"]`) |

Always pass `hcl_dir` along with a plan: plan JSON omits ephemeral resources, actions
and list resources. With a plan, the server only adds those blocks from the HCL, so the
plan's resolved values still win.

**Making a plan.** It uses the user's AWS credentials for read-only API calls, so ask
first. Put the files in a temporary directory outside the repository. Keep it until
verification (step 7) and any regeneration are done, since `check_policy_coverage`
reads the same `plan_path`. Then delete it, also when you stop early or something fails
(plan files can contain secrets):

```bash
tmp=$(mktemp -d)
terraform -chdir=<root module> plan -input=false -lock=false -out="$tmp/deppolicy.tfplan"
terraform -chdir=<root module> show -json "$tmp/deppolicy.tfplan" > "$tmp/plan.json"
# ... generate_policy and check_policy_coverage with plan_path="$tmp/plan.json" ...
rm -rf "$tmp"   # after step 7, and on every early exit
```

If `init` or credentials are missing, offer the `hcl_dir` input instead of fixing the
user's setup. Pass `-var-file` only with the files the user tells you to use.

### 4. Choose the scoping arguments

- `account` / `region`: from the plan (ARNs in planned values, the provider's `region`)
  or ask. If unknown, leave them unset (the ARNs keep `*`) and say so in the summary.
- `name_prefix`: offer it when the resource names share a convention (e.g. every name
  starts with `myapp-`), and pass it only after the user agrees.
- `phases`: default plan, apply and destroy in one policy. For CI with a read-only plan
  role on pull requests and a separate apply role, pass `separate_phases: true` (ask if
  it's unclear). Drop `destroy` only if the user says the role never destroys.
- `include_conditional`: leave `auto`. It includes only the actions triggered by
  arguments actually set in the plan/HCL, and all of them for bare `resource_types`.
- `action_wildcards`: `false` unless the user explicitly asks for shorter policies at
  the cost of least privilege.

### 5. Generate

Call `generate_policy` with the inputs and scoping. The result contains:

- `policies[]`: `name`, `phases`, `attach_to`, `size` (characters, IAM limit 6144) and
  `document`. Large policies are already split (`deployer-1`, `deployer-2`, ...).
  - `deployer*`: the resources' permissions, `attach_to: provider`. For awscc resources
    these are the Cloud Control actions (`cloudformation:CreateResource`, ...) and,
    unless the awscc provider sets `role_arn`, the CloudFormation handler permissions;
  - `deployer-service-role*`: only when `provider "awscc"` sets `role_arn` (a
    CloudFormation service role that Cloud Control runs the resource handlers as): the
    awscc resources' handler permissions, `attach_to: service_role`. `deployer` then
    also grants `iam:PassRole` on that role (`iam:PassedToService`
    cloudformation.amazonaws.com). The service role must trust
    `cloudformation.amazonaws.com` (a warning says so);
  - `deployer-backend*`: the S3 state backend (bucket, state key, `.tflock` or DynamoDB
    lock table, KMS key), `attach_to: backend`. It needs `hcl_dir`/`hcl`, since plan
    JSON has no backend block;
  - `deployer-assume-role*`: `sts:AssumeRole` (plus `sts:TagSession` /
    `sts:SetSourceIdentity`) for `assume_role` in `provider "aws"` / `provider "awscc"`
    and the backend, `attach_to: caller`.
- `principals`: which role each `attach_to` means. `caller` is the identity that runs
  Terraform (e.g. the CI's OIDC role). Otherwise it's the role ARN from an
  `assume_role` block. `service_role` is the awscc `role_arn`. With no `assume_role`
  anywhere, every policy except `deployer-service-role` goes on the caller.
- `provider` / `providers`: the providers whose resources were covered and the release
  of each. Name them in the README.
- `review[]`: grants scoped approximately, each with `reason`, `actions` and
  `resource_types`.
- `unknown_resource_types`: types not in the database. No permissions were generated
  for them.
- `warnings`: skipped providers, unread remote modules, size/quota problems, and awscc
  types whose CloudFormation handlers list permissions the policy leaves out
  (whole-service grants such as `s3:*`, actions missing from the catalog).
- `resource_types[]`: what was analysed, with addresses.

If it raises an error (unknown provider/version, no resources found, unreadable path),
report it and fix the arguments. Don't work around it by writing actions yourself.

### 6. Write the files

Default directory: `deployer-policy/` inside the root module (use another one if the
user names it). Follow [references/output.md](references/output.md):

- one `<policy name>.json` per entry in `policies`, holding `document` exactly as
  returned, pretty-printed with 2-space indentation;
- a `README.md` summarising inputs, files (with the principal each one is attached to),
  review items, unknown types and warnings.

Write Terraform (`aws_iam_policy` resources) instead of or in addition to JSON only when
the user asks. The template is in [references/output.md](references/output.md).

### 7. Verify

Read the policy files back from disk and call `check_policy_coverage` with
`policy_document` set to the list of their documents and **the same** inputs and
scoping as step 5 (`plan_path`, `hcl_dir`, `resource_types`, `phases`, `account`,
`region`, `name_prefix`, `version`). Checking the written files, not the tool result,
catches a truncated or mangled write. With `separate_phases`, check each phase's files
on their own, with `phases` set to that one phase.

The generator's own output checks clean, so expect all of:

- `summary.sufficient == true` (nothing `missing`, `partial` or `denied`);
- `summary.conditional == 0`, `summary.over_scoped == 0`, `summary.excess_actions == 0`.

One exception: with `action_wildcards: true`, the wildcards grant actions the
configuration doesn't need, so `excess_actions` is expected to be non-zero. Report it
as the excess the user asked for, separate from the verification result, which must
still be sufficient with no conditional or over-scoped findings.

Anything else means the files don't match what was generated, or the call didn't use
the same arguments. Report it as a failed run with the summary. Don't patch the files
and don't claim success. Regenerate (step 5) and verify again instead.

Then tell the user anything the policy doesn't cover (step 8, "Not covered").

### 8. Check or update an existing policy

Use this when the user has a deployer policy already: files in the repo, pasted JSON, or
the documents attached to their deployer role. Pass **every** document the role uses as
one list, since grants can be split across policies. An AWS managed policy attached by
ARN can only be checked if the user supplies its document. Use the inputs and scoping
from steps 3–4.

**Reading the result:**

- `missing` / `partial` / `denied`: the deployer will fail. For each, name the action,
  the resource type and phase (`resource_types`, `phases`) and, for `partial`, the
  `missing_resources`.
- `conditional`: allowed only under a Condition (`conditional_resources`). The user has
  to confirm the condition holds when their pipeline runs.
- `over_scoped`: covered, but on broader resources than needed
  (`granted_on_broader_resources`). Suggest the narrower ARNs from a regenerated policy.
- `excess`: actions the policy allows that this configuration doesn't need. Summarise
  with `excess.by_service` and `excess.patterns` (which wildcard statements expand to how
  many unneeded actions) rather than listing `excess.actions`. That list stops at 200
  (`excess.truncated`).

**Not covered by the server.** With `terraform_access` (the default), the server also
requires the S3 state backend and `sts:AssumeRole` for every `assume_role` it can see.
Some things it can't see or doesn't model:

- a backend other than `s3` (a warning names it), and backend values that appear only
  in `-backend-config` files when `terraform init` hasn't run (the bucket gets a `review`
  entry; running `terraform init` records the values in `.terraform/terraform.tfstate`,
  which `hcl_dir` reads);
- roles assumed outside the configuration: the CI assuming the deployer role, or
  `AWS_PROFILE` role chains. `sts:AssumeRoleWithWebIdentity` needs no permission;
- later roles in an `assume_role` chain (a warning says so);
- the trust policy of an awscc service role (`role_arn`); the user must let
  `cloudformation.amazonaws.com` assume it;
- `role_arn` or `assume_role` in a module's own provider block (a warning says so);
- anything the pipeline does besides running Terraform.

Statements for these show up as `excess`. Point them out as expected and never
recommend removing them. Don't write such permissions yourself: tell the user they
have to be granted separately.

`check_policy_coverage` checks one set of documents against everything the
configuration needs; it can't check one principal on its own. If the backend,
assume-role or service-role statements live on a different principal than the resource
policy (see `attach_to`), pass all of those principals' documents together. Checking one
principal alone reports the others' grants as missing. Say so rather than reporting
them as gaps.

**Updating.** Never edit actions inside the user's policy. Instead:

1. Sort the existing statements into **generated statements**, which the generated
   policies replace (resources, service role, S3 backend, assume-role), and **other statements**
   (step 8 "Not covered", anything for non-Terraform use), which are kept. If a
   statement mixes both, show it to the user and ask.
2. Regenerate with `generate_policy` (step 5) into the generated files.
3. Put the other statements, copied **verbatim** from the user's policy, into a separate
   document (e.g. `deployer-policy/terraform-runtime.json`) that the skill never
   regenerates. Note it in the README.
4. Show the diff between old and new grants, and write only after the user agrees.
5. Verify (step 7) using only the generated files, then run `check_policy_coverage` on
   the generated plus kept documents together. That run must also be `sufficient`, and
   every action in `excess.patterns` should belong to a kept statement. Excess is counted
   per action, so kept actions the resources also need (e.g. `s3:ListBucket`) don't
   appear.

### 9. Provider upgrades

When the user is upgrading hashicorp/aws or hashicorp/awscc (or the lock file's version
is newer than the policy's README says), call `diff_provider_versions` with `from_version`,
`to_version` and `resource_types` set to the types the module uses (from
`resource_types[]` of a previous result), with `markdown: true`. It takes one provider:
pass `provider: "awscc"` with the `awscc_*` types, and call it once per upgraded
provider. Show the added, removed and changed actions, then regenerate (step 5) for the
new versions.

## Reporting to the user

Keep it short and in this order:

1. Files written, with phases, size against 6144 and the number of policies against the
   10-per-role default quota.
2. Each `review` item in plain words: what is broad and how to narrow it. Typical
   fixes: pass `account`/`region`; pass `name_prefix`; plan instead of HCL so
   references resolve to real ARNs; for KMS, a known key ARN. When the key is unknown,
   rule-derived KMS grants carry a `kms:ViaService` condition instead.
3. `unknown_resource_types`: no permissions were generated for these. The user has to
   cover them separately; check the provider version or report the gap.
4. `warnings`, especially remote modules not read (suggest a plan), quota/size
   problems (suggest `separate_phases` or splitting roles) and awscc handler
   permissions left out of the policy. Name those permissions: the policy may be
   insufficient for that resource, and the user has to decide what to grant. Never add
   them yourself (rule 1).
5. Where each policy goes: `deployer*` on the `provider` principal,
   `deployer-service-role*` on the awscc CloudFormation service role (and that it must
   trust `cloudformation.amazonaws.com`), `deployer-backend*` on the `backend`
   principal, `deployer-assume-role*` on the caller (from `principals`). Then anything
   not covered (step 8).
6. The verification result from step 7.

To answer "why does it need X?", call `explain_permission` with the action and the
resource type and relay the arguments and SDK calls it names. For one resource type's
full list, use `get_resource_permissions`. Both take one provider: pass
`provider: "awscc"` for `awscc_*` types. For awscc, a `cfn_schema` source means the
action is listed in that resource's CloudFormation handler permissions.
