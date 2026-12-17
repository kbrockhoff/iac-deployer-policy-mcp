"""Ingest adapter for the Terraform AWS provider (hashicorp/aws)."""

from iac_deployer_policy.ingest.base import Snapshot


class AwsAdapter:
    """Builds a snapshot of the current terraform-provider-aws release.

    The snapshot combines the AWS Service Authorization Reference (catalog),
    the provider schema (resource types) and provider source analysis (permissions).
    """

    name = "aws"
    source = "registry.terraform.io/hashicorp/aws"
    cloud = "aws"

    def snapshot(self) -> Snapshot:
        raise NotImplementedError(
            "AWS ingest is not implemented yet "
            "(catalog: deppolicy-acr.4, schema: deppolicy-acr.5, mapping: deppolicy-acr.6)"
        )
