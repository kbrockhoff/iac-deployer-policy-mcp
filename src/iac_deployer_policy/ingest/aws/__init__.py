"""Ingest adapter for the Terraform AWS provider (hashicorp/aws)."""

from pathlib import Path

from iac_deployer_policy.db import Version
from iac_deployer_policy.ingest.aws.rules import expand_rules, load_rules
from iac_deployer_policy.ingest.aws.sdk_packages import GO_PACKAGE_CLIENT_OVERRIDES
from iac_deployer_policy.ingest.aws.service_reference import load_catalog
from iac_deployer_policy.ingest.aws.source_analysis import analyzer_output, parse_sdk_calls
from iac_deployer_policy.ingest.base import Catalog, SdkPackage, Snapshot, iter_actions
from iac_deployer_policy.ingest.terraform_schema import fetch_schema, latest_release, parse_schema


class AwsAdapter:
    """Builds a snapshot of the current terraform-provider-aws release.

    The snapshot combines the AWS Service Authorization Reference (catalog),
    the provider schema (resource types) and provider source analysis (permissions).
    """

    name = "aws"
    source = "registry.terraform.io/hashicorp/aws"
    cloud = "aws"

    def __init__(self, cache_dir: Path | None = None, sdk_calls_file: Path | None = None) -> None:
        self.cache_dir = cache_dir
        self.sdk_calls_file = sdk_calls_file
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

    def latest_version(self) -> Version:
        return latest_release(self.source).version

    def snapshot(self) -> Snapshot:
        """The latest hashicorp/aws release: catalog, resource types, the SDK calls each
        resource makes (from the Go analyzer) and the cross-service rules (rules.yaml)."""
        release = latest_release(self.source)
        schema = fetch_schema(self.source, release.version, self.cache_dir)
        resource_types = parse_schema(schema, self.source)
        document = analyzer_output(self.source, release, self.cache_dir, self.sdk_calls_file)
        sdk_calls, call_warnings = parse_sdk_calls(document, self.source, release, resource_types)
        catalog = self.catalog()
        permissions, rule_warnings = expand_rules(
            load_rules(), resource_types, set(iter_actions(catalog.services))
        )
        return Snapshot(
            release=release,
            catalog=catalog,
            resource_types=resource_types,
            permissions=permissions,
            sdk_calls=sdk_calls,
            warnings=call_warnings + rule_warnings,
        )
