"""Ingest adapter for the Terraform AWS provider (hashicorp/aws)."""

from pathlib import Path

from iac_deployer_policy.ingest.aws.sdk_packages import GO_PACKAGE_CLIENT_OVERRIDES
from iac_deployer_policy.ingest.aws.service_reference import load_catalog
from iac_deployer_policy.ingest.base import Catalog, SdkPackage, Snapshot
from iac_deployer_policy.ingest.terraform_schema import fetch_schema, latest_release, parse_schema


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
        self._catalog: Catalog | None = None

    def catalog(self) -> Catalog:
        if self._catalog is None:
            reference_dir = self.cache_dir / "aws-service-reference" if self.cache_dir else None
            self._catalog = Catalog(
                services=load_catalog(reference_dir),
                sdk_packages=tuple(
                    SdkPackage(package, client)
                    for package, client in sorted(GO_PACKAGE_CLIENT_OVERRIDES.items())
                ),
            )
        return self._catalog

    def snapshot(self) -> Snapshot:
        """The latest hashicorp/aws release: catalog and resource types.

        SDK calls and permissions from source analysis are added by deppolicy-acr.6.
        """
        release = latest_release(self.source)
        schema = fetch_schema(self.source, release.version, self.cache_dir)
        return Snapshot(
            release=release,
            catalog=self.catalog(),
            resource_types=parse_schema(schema, self.source),
        )
