"""The contract a provider ingest adapter implements.

An adapter describes one provider release as a complete snapshot: the cloud action
catalog, the resource types in the release, and every permission mapping. The runner
reconciles that snapshot with the database, so adapters never touch the database and
never need to know what was ingested before.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Protocol

from iac_deployer_policy.db import Operation, Version


@dataclass(frozen=True)
class Release:
    version: Version
    git_ref: str | None = None
    """Commit or tag the snapshot was taken from."""


@dataclass(frozen=True)
class CatalogResourceType:
    name: str
    arn_pattern: str
    extra_arn_patterns: tuple[str, ...] = ()
    """Further ARN formats for the same resource type (rare)."""


@dataclass(frozen=True)
class CatalogConditionKey:
    name: str
    value_type: str | None = None


@dataclass(frozen=True)
class CatalogAction:
    name: str
    """Action name without the service prefix, e.g. 'GetBucketPolicy'."""
    access_level: str | None = None
    description: str | None = None
    resource_types: tuple[tuple[str, bool], ...] = ()
    """(catalog resource type name, required) pairs."""
    condition_keys: tuple[str, ...] = ()


@dataclass(frozen=True)
class CatalogSdkMethod:
    package: str
    """SDK package, e.g. 'Boto3'."""
    client: str
    """Client/service name within the SDK, e.g. 's3control'."""
    method: str
    """Method name, e.g. 'create_bucket'."""


@dataclass(frozen=True)
class CatalogOperation:
    name: str
    """API operation, e.g. 'HeadBucket'."""
    actions: tuple[str, ...] = ()
    """Fully qualified actions the operation is authorized by (may span services)."""
    sdk_methods: tuple[CatalogSdkMethod, ...] = ()


@dataclass(frozen=True)
class CatalogService:
    prefix: str
    name: str
    actions: tuple[CatalogAction, ...] = ()
    resource_types: tuple[CatalogResourceType, ...] = ()
    condition_keys: tuple[CatalogConditionKey, ...] = ()
    operations: tuple[CatalogOperation, ...] = ()
    reference_version: str | None = None


@dataclass(frozen=True)
class SdkPackage:
    """Maps an SDK package name to the catalog's SDK client name when they differ."""

    package: str
    sdk_client: str


@dataclass(frozen=True)
class Catalog:
    services: tuple[CatalogService, ...] = ()
    sdk_packages: tuple[SdkPackage, ...] = ()


@dataclass(frozen=True)
class AttributeSpec:
    path: str
    """Flattened path; nested blocks joined with '.', e.g. 'versioning.enabled'."""
    is_block: bool = False
    required: bool = False
    optional: bool = False
    computed: bool = False
    deprecated: bool = False


@dataclass(frozen=True)
class ResourceTypeSpec:
    name: str
    kind: str = "resource"
    """'resource', 'data_source', 'ephemeral', 'list' or 'action'."""
    attributes: tuple[AttributeSpec, ...] = ()


@dataclass(frozen=True)
class SkippedPermissionSpec:
    """A permission the provider's metadata lists for a resource type and operation that
    ingest could not map to catalog actions (kept so policies can warn about it)."""

    resource_type: str
    operation: Operation
    permission: str
    """As written, e.g. 's3:*'."""
    reason: str
    kind: str = "resource"


@dataclass(frozen=True)
class PermissionSpec:
    resource_type: str
    operation: Operation
    action: str
    """Fully qualified, e.g. 's3:GetBucketPolicy'."""
    source: str
    confidence: str
    kind: str = "resource"
    condition: str = ""
    arn_pattern: str | None = None
    detail: str = ""
    resource_from: str | None = None
    """Comma-joined argument paths holding the target ARN."""
    policy_conditions: tuple[tuple[str, tuple[str, ...]], ...] = ()

    @property
    def key(self) -> tuple[str, str, Operation, str, str]:
        """Identity of the mapping, independent of provenance."""
        return (self.kind, self.resource_type, self.operation, self.action, self.condition)


@dataclass(frozen=True)
class SdkCallSpec:
    """An SDK call a resource type makes for an operation, found at one site."""

    resource_type: str
    operation: Operation
    package: str
    """SDK service package, e.g. 's3'."""
    api_operation: str
    """API operation, e.g. 'HeadBucket'."""
    source: str
    confidence: str
    kind: str = "resource"
    condition: str = ""
    detail: str = ""
    """Call site, e.g. 'internal/service/s3/bucket.go:1790 via resourceBucketRead'."""

    @property
    def key(self) -> tuple[str, str, Operation, str, str, str]:
        """Identity of the call, independent of where it was found."""
        return (
            self.kind,
            self.resource_type,
            self.operation,
            self.package,
            self.api_operation,
            self.condition,
        )


@dataclass(frozen=True)
class Snapshot:
    release: Release
    catalog: Catalog = Catalog()
    resource_types: tuple[ResourceTypeSpec, ...] = ()
    permissions: tuple[PermissionSpec, ...] = field(default=())
    sdk_calls: tuple[SdkCallSpec, ...] = ()
    managed_sources: frozenset[str] = frozenset({"source_analysis", "rule"})
    """Provenance sources this snapshot is authoritative for. Permissions and SDK calls
    evidenced only by other sources (manual, empirical) are never ended by an ingest."""
    warnings: tuple[str, ...] = ()
    skipped_permissions: tuple[SkippedPermissionSpec, ...] = ()
    """Replaces the stored skipped permissions of every resource type in the snapshot."""


class ProviderAdapter(Protocol):
    """Implement this (and register it) to support a new Terraform provider."""

    name: str
    """Short provider name, e.g. 'aws'."""
    source: str
    """Registry source address, e.g. 'registry.terraform.io/hashicorp/aws'."""
    cloud: str
    """Action catalog namespace the provider's permissions use, e.g. 'aws'."""

    def catalog(self) -> Catalog:
        """The cloud action catalog the provider's permissions refer to."""
        ...

    def latest_version(self) -> Version:
        """The provider's current release, cheaply (without building a snapshot)."""
        ...

    def snapshot(self) -> Snapshot:
        """Describe the provider's current release (including its catalog)."""
        ...


def iter_actions(services: Iterable[CatalogService]) -> Iterable[str]:
    for service in services:
        for action in service.actions:
            yield f"{service.prefix}:{action.name}"
