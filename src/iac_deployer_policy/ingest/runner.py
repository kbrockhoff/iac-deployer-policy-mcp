"""Reconcile a provider snapshot with the permissions database."""

import json
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field

from iac_deployer_policy.db import PermissionStore, Version, type_label
from iac_deployer_policy.diff import diff_versions
from iac_deployer_policy.ingest.base import (
    Catalog,
    PermissionSpec,
    ProviderAdapter,
    SdkCallSpec,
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
    sdk_calls_added: list[str] = field(default_factory=list)
    sdk_calls_removed: list[str] = field(default_factory=list)
    unmapped_calls: list[str] = field(default_factory=list)
    permission_diff: dict | None = None
    """Permission changes versus the release ingested before this run (None for the
    first release; empty when re-ingesting the same release)."""
    """'package.Operation' SDK calls in this release that resolve to no IAM action."""
    warnings: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return any(
            (
                self.resource_types_added,
                self.resource_types_removed,
                self.permissions_added,
                self.permissions_removed,
                self.sdk_calls_added,
                self.sdk_calls_removed,
            )
        )

    def summary(self) -> dict[str, object]:
        data = asdict(self)
        data["version"] = str(self.version)
        diff = data.pop("permission_diff")
        out = {k: len(v) if isinstance(v, list) else v for k, v in data.items()}
        if diff is not None:
            out["permission_diff"] = diff["summary"]
        return out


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
            linked_types = set()
            for rt_name, required in action.resource_types:
                if store.has_catalog_resource_type(cloud, service.prefix, rt_name):
                    store.link_action_resource_type(cloud, qualified, rt_name, required=required)
                    linked_types.add(rt_name)
                else:
                    result.unresolved.append(f"{qualified} -> resource type {rt_name}")
            for key in action.condition_keys:
                store.link_action_condition_key(
                    cloud, qualified, key, value_type=value_types.get(key)
                )
            # Links the catalog no longer lists would keep obsolete ARN scopes alive.
            store.prune_action_links(cloud, qualified, linked_types, set(action.condition_keys))
            result.actions += 1
        result.services += 1
    for service in services:
        for operation in service.operations:
            op_id = store.upsert_catalog_operation(cloud, service.prefix, operation.name)
            linked_actions = set()
            for action in operation.actions:
                if store.has_catalog_action(cloud, action):
                    store.link_operation_action(op_id, cloud, action)
                    linked_actions.add(action)
                else:
                    result.unresolved.append(
                        f"operation {service.prefix}:{operation.name} -> action {action}"
                    )
            for sdk in operation.sdk_methods:
                store.link_operation_sdk_method(op_id, sdk.package, sdk.client, sdk.method)
            store.prune_operation_links(
                op_id,
                linked_actions,
                {(m.package, m.client, m.method) for m in operation.sdk_methods},
            )
            result.operations += 1
    result.unresolved.sort()
    store.clear_caches()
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
    suffix = f" [if {condition}]" if condition else ""
    return f"{type_label(kind, resource_type)} {operation} {action}{suffix}"


def _call_label(key: tuple) -> str:
    kind, resource_type, operation, package, api_operation, condition = key
    return _label((kind, resource_type, operation, f"{package}.{api_operation}", condition))


def _type_label(kind: str, name: str) -> str:
    return type_label(kind, name)


def _check(snapshot: Snapshot) -> None:
    """Reject snapshots that are internally inconsistent before touching the DB."""
    actions = set(iter_actions(snapshot.catalog.services))
    types = {(rt.kind, rt.name) for rt in snapshot.resource_types}
    managed = snapshot.managed_sources
    problems = []
    for spec in snapshot.permissions:
        if (spec.kind, spec.resource_type) not in types:
            problems.append(f"{_label(spec.key)}: resource type not in snapshot")
        if spec.action not in actions:
            problems.append(f"{_label(spec.key)}: action not in catalog")
        if spec.source not in managed:
            problems.append(f"{_label(spec.key)}: source {spec.source!r} is not managed")
    for call in snapshot.sdk_calls:
        if (call.kind, call.resource_type) not in types:
            problems.append(f"{_call_label(call.key)}: resource type not in snapshot")
        if call.source not in managed:
            problems.append(f"{_call_label(call.key)}: source {call.source!r} is not managed")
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
        previous = store.latest_version(adapter.name)
        with store.transaction():
            result = _apply(store, adapter, snapshot)
            if previous is not None:
                result.permission_diff = diff_versions(
                    store, previous, version, provider=adapter.name
                )
    except Exception as exc:
        store.finish_run(run_id, status="failed", version=version, error=f"{exc}")
        raise
    store.finish_run(
        run_id,
        status="succeeded",
        version=version,
        summary=json.dumps(result.summary()),
        report=json.dumps(result.permission_diff) if result.permission_diff else None,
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

    # Skipped permissions, like attributes, describe the latest release only.
    skipped: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
    for sp in snapshot.skipped_permissions:
        skipped.setdefault((sp.kind, sp.resource_type), []).append(
            (str(sp.operation), sp.permission, sp.reason)
        )
    for rt in snapshot.resource_types:
        rt_id, _ = current_types[(rt.kind, rt.name)]
        store.replace_skipped_permissions(rt_id, skipped.get((rt.kind, rt.name), ()))

    # Permissions and SDK calls: reconcile the evidence from managed sources only.
    def add_permission(spec: PermissionSpec, since: Version) -> None:
        store.add_permission(
            name,
            spec.resource_type,
            spec.operation,
            spec.action,
            since=since,
            source=spec.source,
            confidence=spec.confidence,
            detail=spec.detail,
            condition=spec.condition,
            arn_pattern=spec.arn_pattern,
            kind=spec.kind,
            resource_from=spec.resource_from,
            policy_conditions=dict(spec.policy_conditions) or None,
        )

    def add_sdk_call(spec: SdkCallSpec, since: Version) -> None:
        store.add_sdk_call(
            name,
            spec.resource_type,
            spec.operation,
            spec.package,
            spec.api_operation,
            since=since,
            source=spec.source,
            confidence=spec.confidence,
            detail=spec.detail,
            condition=spec.condition,
            kind=spec.kind,
        )

    result.permissions_added, result.permissions_removed = _reconcile(
        store,
        "permission",
        snapshot,
        snapshot.permissions,
        provider=name,
        open_rows=store.open_permissions(name),
        add=add_permission,
        end=lambda row_id: store.end_permission(row_id, provider=name, until=release.version),
        delete=store.delete_permission,
        label=_label,
        always_upsert=True,  # few rows; picks up changed scoping hints
    )
    result.sdk_calls_added, result.sdk_calls_removed = _reconcile(
        store,
        "sdk_call",
        snapshot,
        snapshot.sdk_calls,
        provider=name,
        open_rows=store.open_sdk_calls(name),
        add=add_sdk_call,
        end=lambda row_id: store.end_sdk_call(row_id, provider=name, until=release.version),
        delete=store.delete_sdk_call,
        label=_call_label,
    )
    result.unmapped_calls = [
        f"{package}.{api_operation}"
        for package, api_operation in store.unmapped_sdk_calls(name, release.version)
    ]
    result.warnings = list(snapshot.warnings)
    for labels in (
        result.resource_types_added,
        result.resource_types_removed,
        result.permissions_added,
        result.permissions_removed,
        result.sdk_calls_added,
        result.sdk_calls_removed,
    ):
        labels.sort()
    return result


def _reconcile(
    store: PermissionStore,
    table: str,
    snapshot: Snapshot,
    specs: Iterable[PermissionSpec | SdkCallSpec],
    *,
    provider: str,
    open_rows: dict[tuple, tuple[int, Version]],
    add: Callable,
    end: Callable[[int], None],
    delete: Callable[[int], None],
    label: Callable[[tuple], str],
    always_upsert: bool = False,
) -> tuple[list[str], list[str]]:
    """Make the managed-source evidence of open rows match `specs`.

    New keys start at the release. For existing keys, managed evidence (source, detail)
    no longer reported is removed and new evidence is added. Rows whose only evidence was
    managed and is no longer reported end at the release with their evidence kept (or are
    deleted if they started there). Evidence from unmanaged sources (manual, empirical) is
    never touched.
    """
    release = snapshot.release.version
    managed = snapshot.managed_sources
    evidence = store.evidence(table, provider)
    wanted: dict[tuple, dict[tuple[str, str], PermissionSpec | SdkCallSpec]] = {}
    for spec in sorted(specs, key=lambda x: (x.key, x.source, x.detail)):
        wanted.setdefault(spec.key, {})[(spec.source, spec.detail)] = spec

    added, removed = [], []
    for key, items in wanted.items():
        current = open_rows.get(key)
        if current is None:
            for spec in items.values():
                add(spec, release)
            added.append(label(key))
            continue
        row_id, since = current
        have = evidence.get(row_id, {})
        for source, detail in have:
            if source in managed and (source, detail) not in items:
                store.remove_evidence(table, row_id, source, detail)
        for ev, spec in items.items():
            if have.get(ev) != spec.confidence or always_upsert:
                add(spec, since)

    for key in sorted(open_rows.keys() - wanted.keys()):
        row_id, since = open_rows[key]
        have = evidence.get(row_id, {})
        mine = [ev for ev in have if ev[0] in managed]
        if not mine:
            continue
        if len(mine) == len(have):
            # Only managed evidence: the mapping is gone from this release. End the row
            # but keep its evidence, so historical lookups can still explain it.
            if since == release:
                delete(row_id)
            else:
                end(row_id)
            removed.append(label(key))
        else:
            # Unmanaged evidence (manual, empirical) keeps the row open; drop only the
            # managed evidence that no longer supports it.
            for source, detail in mine:
                store.remove_evidence(table, row_id, source, detail)
    return added, removed
