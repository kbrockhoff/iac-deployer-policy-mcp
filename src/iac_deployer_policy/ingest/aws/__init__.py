"""Ingest adapter for the Terraform AWS provider (hashicorp/aws)."""

from pathlib import Path

from iac_deployer_policy.ingest.aws.service_reference import load_catalog
from iac_deployer_policy.ingest.base import CatalogService, Snapshot


class AwsAdapter:
    """Builds a snapshot of the current terraform-provider-aws release.

    The snapshot combines the AWS Service Authorization Reference (catalog),
    the provider schema (resource types) and provider source analysis (permissions).
    """

    name = "aws"
    source = "registry.terraform.io/hashicorp/aws"
    cloud = "aws"

    def __init__(self, cache_dir: Path | None = None) -> None:
        self.cache_dir = cache_dir
        self._catalog: tuple[CatalogService, ...] | None = None

    def catalog(self) -> tuple[CatalogService, ...]:
        if self._catalog is None:
            reference_dir = self.cache_dir / "aws-service-reference" if self.cache_dir else None
            self._catalog = load_catalog(reference_dir)
        return self._catalog

    def snapshot(self) -> Snapshot:
        raise NotImplementedError(
            "AWS release ingest is not implemented yet "
            "(schema: deppolicy-acr.5, mapping: deppolicy-acr.6); use --catalog-only"
        )
