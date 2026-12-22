"""Ingest adapter for the Terraform AWS Cloud Control provider (hashicorp/awscc)."""

from pathlib import Path

from iac_deployer_policy.db import Version
from iac_deployer_policy.ingest.aws import AwsAdapter
from iac_deployer_policy.ingest.aws.source_analysis import (
    AWSCC_PROVIDER_REPO,
    analyzer_output,
    parse_sdk_calls,
)
from iac_deployer_policy.ingest.awscc.handlers import SOURCE as CFN_SCHEMA
from iac_deployer_policy.ingest.awscc.handlers import parse_handler_permissions
from iac_deployer_policy.ingest.base import Catalog, Snapshot
from iac_deployer_policy.ingest.terraform_schema import fetch_schema, latest_release, parse_schema


class AwsccAdapter:
    """Builds a snapshot of the current terraform-provider-awscc release.

    Every awscc resource type is a generated wrapper over the Cloud Control API. The Go
    analyzer reports the Cloud Control SDK calls each one makes (stored as SDK calls,
    deriving cloudformation:CreateResource and friends through the catalog) and the
    CloudFormation resource handlers those calls invoke, whose permissions (from the
    resource schemas bundled with the provider) are stored with provenance 'cfn_schema'.
    The catalog is the AWS Service Authorization Reference, shared with hashicorp/aws.
    """

    name = "awscc"
    source = "registry.terraform.io/hashicorp/awscc"
    cloud = "aws"

    def __init__(self, cache_dir: Path | None = None, sdk_calls_file: Path | None = None) -> None:
        self.cache_dir = cache_dir
        self.sdk_calls_file = sdk_calls_file
        self._aws = AwsAdapter(cache_dir=cache_dir)

    def catalog(self) -> Catalog:
        return self._aws.catalog()

    def latest_version(self) -> Version:
        return latest_release(self.source).version

    def snapshot(self) -> Snapshot:
        """The latest hashicorp/awscc release: catalog, resource types, Cloud Control SDK
        calls and CloudFormation handler permissions (both from the Go analyzer)."""
        release = latest_release(self.source)
        schema = fetch_schema(self.source, release.version, self.cache_dir)
        resource_types = parse_schema(schema, self.source)
        document = analyzer_output(
            self.source,
            release,
            self.cache_dir,
            self.sdk_calls_file,
            provider=self.name,
            repo=AWSCC_PROVIDER_REPO,
        )
        sdk_calls, call_warnings = parse_sdk_calls(document, self.source, release, resource_types)
        catalog = self.catalog()
        permissions, handler_warnings, skipped = parse_handler_permissions(
            document, resource_types, catalog.services
        )
        return Snapshot(
            release=release,
            catalog=catalog,
            resource_types=resource_types,
            permissions=permissions,
            sdk_calls=sdk_calls,
            managed_sources=frozenset({"source_analysis", CFN_SCHEMA}),
            warnings=call_warnings + handler_warnings,
            skipped_permissions=skipped,
        )
