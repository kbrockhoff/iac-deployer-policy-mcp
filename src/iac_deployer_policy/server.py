"""Local stdio MCP server."""

import argparse
import sys
from pathlib import Path
from typing import Annotated, Any

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from iac_deployer_policy import __version__, coverage, policy, tools
from iac_deployer_policy.config import DB_ENV_VAR, default_db_path
from iac_deployer_policy.db import PermissionStore, SchemaVersionError, connect

SERVER_NAME = "iac-deployer-policy"


def create_server(store: PermissionStore) -> FastMCP:
    """Build the MCP server over an open permissions store."""
    mcp = FastMCP(
        name=SERVER_NAME,
        instructions=(
            "Returns the IAM permissions a Terraform deployer needs to plan, apply "
            "and destroy specific resources, and generates least-privilege policies."
        ),
    )
    read_only = ToolAnnotations(read_only_hint=True, idempotent_hint=True, open_world_hint=False)

    @mcp.tool(annotations=read_only)
    def list_providers() -> list[dict]:
        """List the Terraform providers in the permissions database.

        Returns each provider's short name, registry source address, the cloud
        whose IAM actions it uses, every ingested release (oldest first) and the
        latest one, which is used when a tool's version argument is omitted.
        """
        return [
            {
                "name": p.name,
                "source": p.source,
                "cloud": p.cloud,
                "versions": [str(v) for v in p.versions],
                "latest_version": str(p.versions[-1]) if p.versions else None,
            }
            for p in store.list_providers()
        ]

    ResourceArg = Annotated[
        str,
        Field(
            description="Terraform resource type, e.g. 'aws_s3_bucket'. Prefix with 'data.' "
            "for a data source (e.g. 'data.aws_iam_policy_document'), 'ephemeral.' for an "
            "ephemeral resource (e.g. 'ephemeral.aws_secretsmanager_secret_version'), 'list.' "
            "for a list resource used by terraform query (e.g. 'list.aws_instance') or "
            "'action.' for an action (e.g. 'action.aws_lambda_invoke')."
        ),
    ]
    ProviderArg = Annotated[
        str,
        Field(
            description="Provider short name from list_providers: 'aws' (hashicorp/aws) or "
            "'awscc' (hashicorp/awscc, AWS Cloud Control)."
        ),
    ]
    PolicyProviderArg = Annotated[
        str,
        Field(
            description="Providers whose resources to cover: 'auto' (every provider in "
            "list_providers; each resource type goes to the provider its prefix names, "
            "aws_ or awscc_), one name, or a comma-separated list such as 'aws,awscc'. "
            "Modules using both hashicorp/aws and hashicorp/awscc get one policy."
        ),
    ]
    PolicyVersionArg = Annotated[
        str | None,
        Field(
            description="Provider release, e.g. '6.75.0' when one provider is covered, or "
            "per provider: 'aws=6.75.0,awscc=1.112.0'. Defaults to each provider's latest "
            "ingested release."
        ),
    ]
    VersionArg = Annotated[
        str | None,
        Field(description="Provider release, e.g. '6.75.0'. Defaults to the latest ingested."),
    ]
    PlanPathArg = Annotated[
        str | None,
        Field(
            description="Path to a file holding `terraform show -json <planfile>` output, "
            "read by the server instead of passing plan_json inline (preferred for large "
            "plans). Absolute, or relative to the server's working directory."
        ),
    ]
    TerraformAccessArg = Annotated[
        bool,
        Field(
            description="Also cover what Terraform itself needs, found in the "
            "configuration: the S3 state backend (bucket, state key, .tflock or DynamoDB "
            'lock table, KMS key), sts:AssumeRole for assume_role in provider "aws" / '
            '"awscc" and backend blocks, and for provider "awscc" role_arn (the '
            "CloudFormation service role) iam:PassRole on it, moving the resource handler "
            "permissions to that role. The backend is read from hcl/hcl_dir and from "
            "hcl_dir's .terraform/terraform.tfstate after terraform init."
        ),
    ]
    HclDirArg = Annotated[
        str | None,
        Field(
            description="Terraform module directory whose *.tf and *.tfquery.hcl files are "
            "read, following local module sources (./, ../); remote modules are not read. "
            "With a plan, only its ephemeral, list and action blocks are added (a plan "
            "does not contain them). Absolute, or relative to the server's working directory."
        ),
    ]

    @mcp.tool(annotations=read_only)
    def get_resource_permissions(
        resource_type: ResourceArg,
        phase: Annotated[
            tools.PhaseName,
            Field(
                description="plan (refresh: read), apply (read+create+update) or destroy "
                "(read+delete); or a single operation."
            ),
        ] = "apply",
        provider: ProviderArg = "aws",
        version: VersionArg = None,
        include_conditional: Annotated[
            bool,
            Field(description="Include actions needed only when certain arguments are set."),
        ] = True,
    ) -> dict[str, Any]:
        """IAM actions a Terraform deployer needs for one resource type in a lifecycle phase.

        Returns required_actions (always needed), conditional_actions (action -> the
        arguments that trigger it) and per-action details: operations, ARN patterns for
        scoping Resource, supported condition keys, confidence, the AWS SDK calls in the
        provider that need the action, and scoping hints: resource_from (arguments whose
        values are the target ARN, e.g. kms_key_id or role) and policy_conditions (values
        to require, e.g. iam:PassedToService or iam:AWSServiceName). For awscc types,
        skipped_permissions (when present) lists CloudFormation handler permissions that
        are not in actions: whole-service grants (s3:*) and actions missing from the
        catalog. The deployer may need them anyway.
        """
        try:
            return tools.get_resource_permissions(
                store,
                resource_type,
                phase,
                provider=provider,
                version=version,
                include_conditional=include_conditional,
            )
        except tools.ToolInputError as exc:
            raise ToolError(str(exc)) from None

    @mcp.tool(annotations=read_only)
    def explain_permission(
        action: Annotated[str, Field(description="IAM action, e.g. 's3:PutBucketPolicy'.")],
        resource_type: ResourceArg,
        phase: Annotated[
            tools.PhaseName | None,
            Field(description="Limit to one phase or operation; default: all operations."),
        ] = None,
        provider: ProviderArg = "aws",
        version: VersionArg = None,
    ) -> dict[str, Any]:
        """Explain why a resource type needs an IAM action.

        For each operation that needs it: whether it is always required or only when
        certain arguments are set (with their schema flags), the provider's AWS SDK calls
        that require it with source locations, how each call maps to the action
        (catalog operation map or same-name fallback), provenance and confidence.
        Returns needed=false when the action is not needed.
        """
        try:
            return tools.explain_permission(
                store, action, resource_type, phase, provider=provider, version=version
            )
        except tools.ToolInputError as exc:
            raise ToolError(str(exc)) from None

    @mcp.tool(annotations=read_only)
    def diff_provider_versions(
        from_version: Annotated[
            str | None,
            Field(description="Older release; default: the release ingested before to_version."),
        ] = None,
        to_version: Annotated[
            str | None, Field(description="Newer release; default: the latest ingested.")
        ] = None,
        resource_types: Annotated[
            list[str] | None,
            Field(description="Limit to these resource types ('data.' for data sources)."),
        ] = None,
        markdown: Annotated[
            bool, Field(description="Also return a Markdown report for review.")
        ] = False,
        provider: ProviderArg = "aws",
    ) -> dict[str, Any]:
        """How a deployer's required permissions change between two provider releases.

        Per resource type: actions added and removed (with the operation and the arguments
        that trigger conditional ones), actions whose condition changed (e.g. from 'when
        tags set' to 'always'), and resource types added or removed. Use before upgrading
        the provider to see which deployer policies need updating. The AWS action catalog
        is held constant, so only provider changes are reported.
        """
        try:
            return tools.diff_provider_versions(
                store,
                from_version,
                to_version,
                provider=provider,
                resource_types=resource_types,
                markdown=markdown,
            )
        except tools.ToolInputError as exc:
            raise ToolError(str(exc)) from None

    @mcp.tool(annotations=read_only)
    def generate_policy(
        resource_types: Annotated[
            list[str] | None,
            Field(
                description="Resource types to cover, e.g. ['aws_s3_bucket', 'data.aws_vpc', "
                "'ephemeral.aws_kms_secrets']."
            ),
        ] = None,
        plan_json: Annotated[
            dict[str, Any] | str | None,
            Field(
                description="Output of `terraform show -json <planfile>`. Its resources and "
                "argument values select conditional actions and exact target ARNs."
            ),
        ] = None,
        plan_path: PlanPathArg = None,
        hcl: Annotated[
            str | None,
            Field(
                description="Terraform configuration (.tf contents) to cover. With a plan, "
                "only its ephemeral, list and action blocks are added."
            ),
        ] = None,
        hcl_dir: HclDirArg = None,
        phases: Annotated[
            list[tools.PhaseName] | None,
            Field(description="Lifecycle phases to grant; default plan, apply and destroy."),
        ] = None,
        separate_phases: Annotated[
            bool,
            Field(description="One policy per phase (e.g. a read-only plan role)."),
        ] = False,
        include_conditional: Annotated[
            policy.Conditional,
            Field(
                description="auto: from a plan/HCL include only actions whose triggering "
                "arguments are set (all of them for bare resource types); all; none."
            ),
        ] = "auto",
        account: Annotated[str | None, Field(description="12-digit account ID for ARNs.")] = None,
        region: Annotated[str | None, Field(description="Region for ARNs, e.g. us-east-1.")] = None,
        partition: Annotated[str, Field(description="ARN partition.")] = "aws",
        name_prefix: Annotated[
            str | None,
            Field(description="Restrict resource names (bucket, role, function...) to a prefix."),
        ] = None,
        action_wildcards: Annotated[
            bool,
            Field(description="Collapse actions to service:* (less least-privilege)."),
        ] = False,
        terraform_access: TerraformAccessArg = True,
        provider: PolicyProviderArg = "auto",
        version: PolicyVersionArg = None,
    ) -> dict[str, Any]:
        """Generate least-privilege IAM policy documents for a Terraform deployer role.

        Covers the given resource types, plan or configuration for the chosen phases.
        Resources are scoped with ARN patterns (account/region/name prefix when given),
        exact ARNs from the plan where known, and conditions such as iam:PassedToService
        and iam:AWSServiceName. Output is deterministic. Documents over the 6144-character
        managed policy limit are split. Entries in `review` were scoped approximately
        (e.g. a role or KMS key not known until apply) and should be checked.

        Policies are named deployer (resource permissions), deployer-service-role (awscc
        with a provider role_arn: the CloudFormation handler permissions),
        deployer-backend (S3 state backend) and deployer-assume-role (sts:AssumeRole).
        Each has `attach_to`: provider, service_role, backend or caller, resolved in
        `principals` to role ARNs or 'caller' (the identity running Terraform). Without
        assumed roles, attach provider, backend and caller policies to the caller.
        """
        try:
            return policy.generate_policy(
                store,
                resource_types=resource_types or (),
                plan_json=plan_json,
                plan_path=plan_path,
                hcl=hcl,
                hcl_dir=hcl_dir,
                provider=provider,
                version=version,
                phases=phases or ("plan", "apply", "destroy"),
                separate_phases=separate_phases,
                include_conditional=include_conditional,
                partition=partition,
                account=account,
                region=region,
                name_prefix=name_prefix,
                action_wildcards=action_wildcards,
                terraform_access=terraform_access,
            )
        except policy.PolicyInputError as exc:
            raise ToolError(str(exc)) from None

    @mcp.tool(annotations=read_only)
    def check_policy_coverage(
        policy_document: Annotated[
            dict[str, Any] | list[dict[str, Any]] | str,
            Field(
                description="The IAM policy to check: a policy document, a JSON string, or "
                "a list of documents (e.g. every policy attached to the deployer role)."
            ),
        ],
        resource_types: Annotated[
            list[str] | None,
            Field(description="Resource types the deployer manages, e.g. ['aws_s3_bucket']."),
        ] = None,
        plan_json: Annotated[
            dict[str, Any] | str | None,
            Field(description="Output of `terraform show -json <planfile>`."),
        ] = None,
        plan_path: PlanPathArg = None,
        hcl: Annotated[str | None, Field(description="Terraform configuration (.tf).")] = None,
        hcl_dir: HclDirArg = None,
        phases: Annotated[
            list[tools.PhaseName] | None,
            Field(description="Phases the role must support; default plan, apply, destroy."),
        ] = None,
        include_conditional: Annotated[
            policy.Conditional,
            Field(description="Which conditional actions count as required (see generate_policy)."),
        ] = "auto",
        account: Annotated[str | None, Field(description="12-digit account ID for ARNs.")] = None,
        region: Annotated[str | None, Field(description="Region for ARNs.")] = None,
        partition: Annotated[str, Field(description="ARN partition.")] = "aws",
        name_prefix: Annotated[
            str | None, Field(description="Resource name prefix the role is meant for.")
        ] = None,
        terraform_access: TerraformAccessArg = True,
        provider: PolicyProviderArg = "auto",
        version: PolicyVersionArg = None,
    ) -> dict[str, Any]:
        """Check whether an existing IAM policy lets a Terraform deployer manage the given
        resources, and what it grants beyond that.

        Reports required grants that are missing, partially covered (some resources),
        denied by an explicit Deny, or allowed only under a Condition; grants allowed on
        broader resources than needed (over_scoped); and excess actions the policy allows
        (wildcards expanded against the AWS action catalog) that nothing requires.
        summary.sufficient is true when nothing required is missing, partial or denied.
        """
        try:
            return coverage.check_policy_coverage(
                store,
                policy_document,
                resource_types=resource_types or (),
                plan_json=plan_json,
                plan_path=plan_path,
                hcl=hcl,
                hcl_dir=hcl_dir,
                provider=provider,
                version=version,
                phases=phases or ("plan", "apply", "destroy"),
                include_conditional=include_conditional,
                partition=partition,
                account=account,
                region=region,
                name_prefix=name_prefix,
                terraform_access=terraform_access,
            )
        except policy.PolicyInputError as exc:
            raise ToolError(str(exc)) from None

    return mcp


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deppolicy-mcp",
        description="Run the IaC deployer policy MCP server over stdio.",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help=f"Path to the SQLite permissions database (default: ${DB_ENV_VAR} or "
        "./deppolicy.sqlite).",
    )
    parser.add_argument(
        "--fetch-if-missing",
        action="store_true",
        help="Download the latest published database first when the database file does "
        "not exist (as 'deppolicy-ingest fetch-db' does).",
    )
    parser.add_argument(
        "--refresh-days",
        type=float,
        default=None,
        metavar="N",
        help="When the database was last checked more than N days ago, download a newer "
        "published release if there is one. Failures (e.g. offline) are reported on "
        "stderr and the existing database is used.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


REFRESH_TIMEOUT_S = 10
"""Network timeout for the startup refresh check, which must not stall the server."""


def _checked_stamp(db_path: Path) -> Path:
    return db_path.with_name(db_path.name + ".checked")


def _refresh(db_path: Path, days: float) -> None:
    """Replace the database with a newer published release when the last check is older
    than `days`. Never fails: the server starts on the existing database regardless."""
    import time

    from iac_deployer_policy.fetch import fetch_db

    stamp = _checked_stamp(db_path)
    last = (stamp if stamp.exists() else db_path).stat().st_mtime
    if time.time() - last < days * 86400:
        return
    try:
        result = fetch_db(db_path, timeout=REFRESH_TIMEOUT_S)
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"deppolicy-mcp: database refresh skipped: {exc}", file=sys.stderr)
        return
    print(f"deppolicy-mcp: {result.message}", file=sys.stderr)
    try:
        stamp.touch()
    except OSError as exc:
        print(f"deppolicy-mcp: cannot record the refresh check: {exc}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    db_path = args.db or default_db_path()
    if args.fetch_if_missing and not db_path.exists():
        from iac_deployer_policy.fetch import fetch_db

        print(f"deppolicy-mcp: {db_path} not found; downloading it", file=sys.stderr)
        try:
            print(f"deppolicy-mcp: {fetch_db(db_path).message}", file=sys.stderr)
        except (RuntimeError, ValueError, OSError) as exc:
            print(f"deppolicy-mcp: cannot download the database: {exc}", file=sys.stderr)
            return 1
        try:
            _checked_stamp(db_path).touch()
        except OSError as exc:
            print(f"deppolicy-mcp: cannot record the refresh check: {exc}", file=sys.stderr)
    elif args.refresh_days is not None and db_path.exists():
        _refresh(db_path, args.refresh_days)
    try:
        conn = connect(db_path, read_only=True)
    except SchemaVersionError as exc:
        print(f"deppolicy-mcp: {exc}", file=sys.stderr)
        return 1
    store = PermissionStore(conn)
    try:
        create_server(store).run(transport="stdio")
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
