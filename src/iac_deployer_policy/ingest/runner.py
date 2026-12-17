"""Reconcile a provider snapshot with the permissions database."""

import json
from dataclasses import asdict, dataclass, field

from iac_deployer_policy.db import PermissionStore, Version
from iac_deployer_policy.ingest.base import (
    Catalog,
    ProviderAdapter,
    Snapshot,
    iter_actions,
)


class IngestError(RuntimeError):
    """The snapshot cannot be ingested."""


@dataclass
class IngestResult:
    provider: str
    version: Version
    catalog_actions: int = 0
    resource_types_added: list[str] = field(default_factory=list)
    resource_types_removed: list[str] = field(default_factory=list)
    permissions_added: list[str] = field(default_factory=list)
    permissions_removed: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return any(
            (
                self.resource_types_added,
                self.resource_types_removed,
                self.permissions_added,
                self.permissions_removed,
            )
        )

    def summary(self) -> dict[str, object]:
        data = asdict(self)
        data["version"] = str(self.version)
        return {k: len(v) if isinstance(v, list) else v for k, v in data.items()}


@dataclass
class CatalogResult:
    cloud: str
    services: int = 0
    actions: int = 0
    operations: int = 0
    unresolved: list[str] = field(default_factory=list)
    """References to actions or resource types missing from the catalog (skipped)."""

    def summary(self) -> dict[str, object]:
        data = asdict(self)
        data["unresolved"] = len(self.unresolved)
        return data


def _apply_catalog(store: PermissionStore, cloud: str, catalog: Catalog) -> CatalogResult:
    """Upsert the (unversioned) catalog. Operations go last: they can cite any service."""
    result = CatalogResult(cloud=cloud)
    services = catalog.services
    store.replace_sdk_packages(cloud, {p.package: p.sdk_client for p in catalog.sdk_packages})
    for service in services:
        store.upsert_catalog_service(
            cloud, service.prefix, service.name, reference_version=service.reference_version
        )
        for rt in service.resource_types:
            store.upsert_catalog_resource_type(
                cloud, service.prefix, rt.name, rt.arn_pattern, rt.extra_arn_patterns
            )
        value_types = {ck.name: ck.value_type for ck in service.condition_keys}
        for action in service.actions:
            qualified = f"{service.prefix}:{action.name}"
            store.upsert_catalog_action(
                cloud,
                qualified,
                access_level=action.access_level,
                description=action.description,
            )
            for rt_name, required in action.resource_types:
                if store.has_catalog_resource_type(cloud, service.prefix, rt_name):
                    store.link_action_resource_type(cloud, qualified, rt_name, required=required)
                else:
                    result.unresolved.append(f"{qualified} -> resource type {rt_name}")
            for key in action.condition_keys:
                store.link_action_condition_key(
                    cloud, qualified, key, value_type=value_types.get(key)
                )
            result.actions += 1
        result.services += 1
    for service in services:
        for operation in service.operations:
            op_id = store.upsert_catalog_operation(cloud, service.prefix, operation.name)
            for action in operation.actions:
                if store.has_catalog_action(cloud, action):
                    store.link_operation_action(op_id, cloud, action)
                else:
                    result.unresolved.append(
                        f"operation {service.prefix}:{operation.name} -> action {action}"
                    )
            for sdk in operation.sdk_methods:
                store.link_operation_sdk_method(op_id, sdk.package, sdk.client, sdk.method)
            result.operations += 1
    result.unresolved.sort()
    return result


def ingest_catalog(store: PermissionStore, adapter: ProviderAdapter) -> CatalogResult:
    """Ingest only the adapter's action catalog (no provider release), recording the run."""
    run_id = store.start_run(adapter.name)
    try:
        catalog = adapter.catalog()
        with store.transaction():
            result = _apply_catalog(store, adapter.cloud, catalog)
    except Exception as exc:
        store.finish_run(run_id, status="failed", error=f"{exc}")
        raise
    store.finish_run(run_id, status="succeeded", summary=json.dumps(result.summary()))
    return result


def _label(key: tuple) -> str:
    kind, resource_type, operation, action, condition = key
    prefix = "data." if kind == "data_source" else ""
    suffix = f" [if {condition}]" if condition else ""
    return f"{prefix}{resource_type} {operation} {action}{suffix}"


def _type_label(kind: str, name: str) -> str:
    return f"data.{name}" if kind == "data_source" else name


def _check(snapshot: Snapshot) -> None:
    """Reject snapshots that are internally inconsistent before touching the DB."""
    actions = set(iter_actions(snapshot.catalog.services))
    types = {(rt.kind, rt.name) for rt in snapshot.resource_types}
    problems = []
    for spec in snapshot.permissions:
        if (spec.kind, spec.resource_type) not in types:
            problems.append(f"{_label(spec.key)}: resource type not in snapshot")
        if spec.action not in actions:
            problems.append(f"{_label(spec.key)}: action not in catalog")
    if problems:
        shown = "\n  ".join(problems[:20])
        more = f"\n  ... and {len(problems) - 20} more" if len(problems) > 20 else ""
        raise IngestError(f"snapshot has {len(problems)} problem(s):\n  {shown}{more}")


def ingest(store: PermissionStore, adapter: ProviderAdapter) -> IngestResult:
    """Ingest the adapter's current release, recording the run.

    Re-ingesting the release already in the database changes nothing unless the
    adapter's output changed. Releases older than the latest ingested are refused.
    """
    run_id = store.start_run(adapter.name)
    version = None
    try:
        snapshot = adapter.snapshot()
        version = snapshot.release.version
        _check(snapshot)
        with store.transaction():
            result = _apply(store, adapter, snapshot)
    except Exception as exc:
        store.finish_run(run_id, status="failed", version=version, error=f"{exc}")
        raise
    store.finish_run(
        run_id, status="succeeded", version=version, summary=json.dumps(result.summary())
    )
    return result


def _apply(store: PermissionStore, adapter: ProviderAdapter, snapshot: Snapshot) -> IngestResult:
    release = snapshot.release
    name, cloud = adapter.name, adapter.cloud
    store.upsert_provider(name, adapter.source, cloud)

    latest = store.latest_version(name)
    if latest is not None and release.version < latest:
        raise IngestError(
            f"{name} {release.version} is older than the latest ingested release {latest}; "
            "only the current release can be ingested"
        )
    store.add_version(name, release.version, release.git_ref)
    result = IngestResult(provider=name, version=release.version)

    catalog = _apply_catalog(store, cloud, snapshot.catalog)
    result.catalog_actions = catalog.actions

    # Resource types: open new ones, end (or drop, if new in this release) missing ones.
    existing_types = store.open_resource_types(name)
    wanted_types = {(rt.kind, rt.name) for rt in snapshot.resource_types}
    for kind, rt_name in sorted(wanted_types - existing_types.keys()):
        store.upsert_resource_type(name, rt_name, since=release.version, kind=kind)
        result.resource_types_added.append(_type_label(kind, rt_name))
    for kind, rt_name in sorted(existing_types.keys() - wanted_types):
        rt_id, since = existing_types[(kind, rt_name)]
        if since == release.version:
            store.delete_resource_type(rt_id)
        else:
            store.end_resource_type(name, rt_name, until=release.version, kind=kind)
        result.resource_types_removed.append(_type_label(kind, rt_name))

    # Attributes describe the latest release only, so they are replaced in place.
    current_types = store.open_resource_types(name)
    for rt in snapshot.resource_types:
        rt_id, _ = current_types[(rt.kind, rt.name)]
        store.replace_attributes(
            rt_id,
            (
                (a.path, a.is_block, a.required, a.optional, a.computed, a.deprecated)
                for a in rt.attributes
            ),
        )

    # Permissions: same reconciliation, keyed independently of provenance.
    existing = store.open_permissions(name)
    wanted_keys: set[tuple] = set()
    for spec in sorted(snapshot.permissions, key=lambda p: (p.key, p.source, p.detail)):
        current = existing.get(spec.key)
        if current is None and spec.key not in wanted_keys:
            result.permissions_added.append(_label(spec.key))
        wanted_keys.add(spec.key)
        store.add_permission(
            name,
            spec.resource_type,
            spec.operation,
            spec.action,
            since=current[1] if current else release.version,
            source=spec.source,
            confidence=spec.confidence,
            detail=spec.detail,
            condition=spec.condition,
            arn_pattern=spec.arn_pattern,
            kind=spec.kind,
        )
    for key in sorted(existing.keys() - wanted_keys):
        permission_id, since = existing[key]
        if since == release.version:
            store.delete_permission(permission_id)
        else:
            store.end_permission(permission_id, provider=name, until=release.version)
        result.permissions_removed.append(_label(key))
    for labels in (
        result.resource_types_added,
        result.resource_types_removed,
        result.permissions_added,
        result.permissions_removed,
    ):
        labels.sort()
    return result
