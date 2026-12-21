"""Data access for the permissions database."""

import json
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import replace

from iac_deployer_policy.db.models import (
    LIFECYCLE_OPERATIONS,
    Operation,
    Permission,
    Phase,
    Provider,
    Resolution,
    SdkCall,
    SdkCallResolution,
    Version,
    best_confidence,
    worst_confidence,
)

_SEP = "\x1f"  # unit separator for group_concat


# Rows that carry evidence (provenance) rows: table -> (row table, evidence table, FK).
_EVIDENCE = {
    "permission": ("permissions", "permission_provenance", "permission_id"),
    "sdk_call": ("sdk_calls", "sdk_call_sites", "sdk_call_id"),
}


class NotFoundError(LookupError):
    """A provider, version, resource type or catalog entry does not exist."""


# Secondary actions an operation authorizes only when the caller passes a role, which the
# provider never does per resource: the Cloud Control API checks iam:PassRole only for a
# RoleArn (the awscc provider's role_arn setting, outside resource configuration).
_ROLE_ONLY_SECONDARY_ACTIONS = frozenset({("cloudcontrol", "iam:PassRole")})


def _split(value: str | None) -> tuple[str, ...]:
    return tuple(sorted(set(value.split(_SEP)))) if value else ()


def _union(a: tuple[str, ...], b: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(sorted(set(a) | set(b)))


def _parse_conditions(value: str | None) -> tuple[tuple[str, tuple[str, ...]], ...]:
    if not value:
        return ()
    return tuple((k, tuple(v)) for k, v in sorted(json.loads(value).items()))


def _merge_conditions(
    a: tuple[tuple[str, tuple[str, ...]], ...], b: tuple[tuple[str, tuple[str, ...]], ...]
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    merged: dict[str, set[str]] = {}
    for key, values in (*a, *b):
        merged.setdefault(key, set()).update(values)
    return tuple((k, tuple(sorted(v))) for k, v in sorted(merged.items()))


def _split_action(action: str) -> tuple[str, str]:
    prefix, sep, name = action.partition(":")
    if not sep or not prefix or not name:
        raise ValueError(f"action must be 'service:Action', got {action!r}")
    return prefix, name


# A row is "in range" for version (?, ?, ?) when since <= v < until (until NULL = open).
_IN_RANGE = """
    (sv.major, sv.minor, sv.patch) <= (:major, :minor, :patch)
    AND (uv.id IS NULL OR (:major, :minor, :patch) < (uv.major, uv.minor, uv.patch))
"""


class PermissionStore:
    """Reads and writes the permissions database over one SQLite connection.

    Write methods do not commit; wrap a batch of writes in ``with store.transaction():``.
    """

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self._resolutions: dict[tuple[str, str, str], SdkCallResolution] = {}
        self._action_details: dict[tuple[str, str], tuple] = {}

    def clear_caches(self) -> None:
        """Forget cached catalog lookups (call after changing the catalog)."""
        self._resolutions.clear()
        self._action_details.clear()

    def transaction(self) -> sqlite3.Connection:
        """Context manager that commits on success and rolls back on error."""
        return self.conn

    def close(self) -> None:
        self.conn.close()

    # -- id lookups ---------------------------------------------------------

    def _one(self, sql: str, params: Iterable | dict, what: str) -> int:
        row = self.conn.execute(sql, params).fetchone()
        if row is None:
            raise NotFoundError(what)
        return row[0]

    def _provider_id(self, provider: str) -> int:
        return self._one(
            "SELECT id FROM providers WHERE name = ?", (provider,), f"provider {provider!r}"
        )

    def _version_id(self, provider: str, version: Version) -> int:
        return self._one(
            """SELECT v.id FROM provider_versions v JOIN providers p ON p.id = v.provider_id
               WHERE p.name = ? AND v.version = ?""",
            (provider, str(version)),
            f"{provider} version {version}",
        )

    def _action_id(self, cloud: str, action: str) -> int:
        prefix, name = _split_action(action)
        return self._one(
            """SELECT a.id FROM catalog_actions a JOIN catalog_services s ON s.id = a.service_id
               WHERE s.cloud = ? AND s.prefix = ? AND a.name = ?""",
            (cloud, prefix, name),
            f"{cloud} catalog action {action!r}",
        )

    def _service_id(self, cloud: str, prefix: str) -> int:
        return self._one(
            "SELECT id FROM catalog_services WHERE cloud = ? AND prefix = ?",
            (cloud, prefix),
            f"{cloud} catalog service {prefix!r}",
        )

    def _cloud(self, provider: str) -> str:
        row = self.conn.execute("SELECT cloud FROM providers WHERE name = ?", (provider,))
        found = row.fetchone()
        if found is None:
            raise NotFoundError(f"provider {provider!r}")
        return found[0]

    # -- providers and versions ---------------------------------------------

    def upsert_provider(self, name: str, source: str, cloud: str) -> int:
        self.conn.execute(
            """INSERT INTO providers (name, source, cloud) VALUES (?, ?, ?)
               ON CONFLICT (name) DO UPDATE SET source = excluded.source, cloud = excluded.cloud""",
            (name, source, cloud),
        )
        return self._provider_id(name)

    def add_version(self, provider: str, version: Version, git_ref: str | None = None) -> int:
        self.conn.execute(
            """INSERT INTO provider_versions (provider_id, version, major, minor, patch, git_ref)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT (provider_id, version) DO UPDATE SET git_ref = excluded.git_ref""",
            (
                self._provider_id(provider),
                str(version),
                version.major,
                version.minor,
                version.patch,
                git_ref,
            ),
        )
        return self._version_id(provider, version)

    def list_providers(self) -> list[Provider]:
        providers = []
        for row in self.conn.execute("SELECT id, name, source, cloud FROM providers ORDER BY name"):
            versions = tuple(
                Version(r["major"], r["minor"], r["patch"])
                for r in self.conn.execute(
                    """SELECT major, minor, patch FROM provider_versions WHERE provider_id = ?
                       ORDER BY major, minor, patch""",
                    (row["id"],),
                )
            )
            providers.append(Provider(row["name"], row["source"], row["cloud"], versions))
        return providers

    def latest_version(self, provider: str) -> Version | None:
        row = self.conn.execute(
            """SELECT v.major, v.minor, v.patch FROM provider_versions v
               JOIN providers p ON p.id = v.provider_id WHERE p.name = ?
               ORDER BY v.major DESC, v.minor DESC, v.patch DESC LIMIT 1""",
            (provider,),
        ).fetchone()
        return Version(*row) if row else None

    # -- resource types -----------------------------------------------------

    def upsert_resource_type(
        self, provider: str, name: str, *, since: Version, kind: str = "resource"
    ) -> int:
        """Record a resource type as present from `since`.

        A no-op if it is already present. If it was removed earlier, a new presence range
        (a new row) starts at `since`; the old range and its permissions are kept.
        """
        provider_id = self._provider_id(provider)
        open_row = self.conn.execute(
            """SELECT id FROM resource_types WHERE provider_id = ? AND kind = ? AND name = ?
               AND until_version_id IS NULL""",
            (provider_id, kind, name),
        ).fetchone()
        if open_row:
            return open_row[0]
        cur = self.conn.execute(
            """INSERT INTO resource_types (provider_id, name, kind, since_version_id)
               VALUES (?, ?, ?, ?)""",
            (provider_id, name, kind, self._version_id(provider, since)),
        )
        return cur.lastrowid

    def end_resource_type(
        self, provider: str, name: str, *, until: Version, kind: str = "resource"
    ) -> None:
        """Mark a resource type as absent from `until` onwards."""
        self.conn.execute(
            """UPDATE resource_types SET until_version_id = ?
               WHERE provider_id = ? AND kind = ? AND name = ? AND until_version_id IS NULL""",
            (self._version_id(provider, until), self._provider_id(provider), kind, name),
        )

    def attributes(self, resource_type_id: int) -> list[tuple]:
        """(path, is_block, required, optional, computed, deprecated) rows, sorted."""
        return [
            tuple(r)
            for r in self.conn.execute(
                """SELECT path, is_block, required, optional, computed, deprecated
                   FROM resource_attributes WHERE resource_type_id = ? ORDER BY path""",
                (resource_type_id,),
            )
        ]

    def replace_attributes(self, resource_type_id: int, rows: Iterable[tuple]) -> bool:
        """Make a resource type's attributes exactly `rows` (same tuple shape as
        `attributes`). Returns True if anything changed."""
        wanted = sorted(tuple(int(v) if isinstance(v, bool) else v for v in r) for r in rows)
        if wanted == self.attributes(resource_type_id):
            return False
        self.conn.execute(
            "DELETE FROM resource_attributes WHERE resource_type_id = ?", (resource_type_id,)
        )
        self.conn.executemany(
            """INSERT INTO resource_attributes
                 (resource_type_id, path, is_block, required, optional, computed, deprecated)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            [(resource_type_id, *r) for r in wanted],
        )
        return True

    def skipped_permissions_of(self, resource_type_id: int) -> list[tuple[str, str, str]]:
        """(operation, permission, reason) rows stored for a resource type row, sorted."""
        return [
            tuple(r)
            for r in self.conn.execute(
                """SELECT operation, permission, reason FROM skipped_permissions
                   WHERE resource_type_id = ? ORDER BY operation, permission""",
                (resource_type_id,),
            )
        ]

    def replace_skipped_permissions(
        self, resource_type_id: int, rows: Iterable[tuple[str, str, str]]
    ) -> bool:
        """Make a resource type's skipped permissions exactly `rows` ((operation,
        permission, reason)). Returns True if anything changed."""
        wanted = sorted({(str(op), perm, reason) for op, perm, reason in rows})
        if wanted == self.skipped_permissions_of(resource_type_id):
            return False
        self.conn.execute(
            "DELETE FROM skipped_permissions WHERE resource_type_id = ?", (resource_type_id,)
        )
        self.conn.executemany(
            """INSERT INTO skipped_permissions (resource_type_id, operation, permission, reason)
               VALUES (?, ?, ?, ?)""",
            [(resource_type_id, *r) for r in wanted],
        )
        return True

    def skipped_permissions(
        self,
        provider: str,
        resource_type: str,
        phase: Phase | Operation | str | Iterable[Operation],
        *,
        version: Version | None = None,
        kind: str = "resource",
    ) -> list[tuple[Operation, str, str]]:
        """(operation, permission as written, reason) for permissions the provider's
        metadata lists for `resource_type` in a phase or operations but that ingest could
        not turn into catalog actions (e.g. awscc handler grants of a whole service)."""
        operations = _operations(phase)
        params = self._resource_type_at(provider, resource_type, kind, version)
        return [
            (Operation(op), perm, reason)
            for op, perm, reason in self.skipped_permissions_of(int(params["rt_id"]))
            if Operation(op) in operations
        ]

    def has_attribute(
        self, provider: str, resource_type: str, path: str, *, kind: str = "resource"
    ) -> bool:
        row = self.conn.execute(
            """SELECT 1 FROM resource_attributes a
               JOIN resource_types r ON r.id = a.resource_type_id
               JOIN providers p ON p.id = r.provider_id
               WHERE p.name = ? AND r.kind = ? AND r.name = ? AND a.path = ?
                 AND r.until_version_id IS NULL""",
            (provider, kind, resource_type, path),
        ).fetchone()
        return row is not None

    # -- action catalog -----------------------------------------------------

    def upsert_catalog_service(
        self, cloud: str, prefix: str, name: str, *, reference_version: str | None = None
    ) -> int:
        self.conn.execute(
            """INSERT INTO catalog_services (cloud, prefix, name, reference_version)
               VALUES (?, ?, ?, ?)
               ON CONFLICT (cloud, prefix) DO UPDATE SET
                 name = excluded.name, reference_version = excluded.reference_version""",
            (cloud, prefix, name, reference_version),
        )
        return self._service_id(cloud, prefix)

    def upsert_catalog_action(
        self,
        cloud: str,
        action: str,
        *,
        access_level: str | None = None,
        description: str | None = None,
    ) -> int:
        prefix, name = _split_action(action)
        self.conn.execute(
            """INSERT INTO catalog_actions (service_id, name, access_level, description)
               VALUES (?, ?, ?, ?)
               ON CONFLICT (service_id, name) DO UPDATE SET
                 access_level = excluded.access_level, description = excluded.description""",
            (self._service_id(cloud, prefix), name, access_level, description),
        )
        return self._action_id(cloud, action)

    def upsert_catalog_resource_type(
        self,
        cloud: str,
        prefix: str,
        name: str,
        arn_pattern: str,
        extra_arn_patterns: Iterable[str] = (),
    ) -> int:
        service_id = self._service_id(cloud, prefix)
        self.conn.execute(
            """INSERT INTO catalog_resource_types (service_id, name, arn_pattern)
               VALUES (?, ?, ?)
               ON CONFLICT (service_id, name) DO UPDATE SET arn_pattern = excluded.arn_pattern""",
            (service_id, name, arn_pattern),
        )
        rt_id = self._one(
            "SELECT id FROM catalog_resource_types WHERE service_id = ? AND name = ?",
            (service_id, name),
            f"{cloud} catalog resource type {prefix}:{name}",
        )
        wanted = [arn_pattern, *extra_arn_patterns]
        self.conn.execute(
            f"""DELETE FROM catalog_arn_formats WHERE resource_type_id = ?
                AND arn_pattern NOT IN ({", ".join("?" * len(wanted))})""",
            (rt_id, *wanted),
        )
        self.conn.executemany(
            """INSERT OR IGNORE INTO catalog_arn_formats (resource_type_id, arn_pattern)
               VALUES (?, ?)""",
            [(rt_id, arn) for arn in wanted],
        )
        return rt_id

    def has_catalog_resource_type(self, cloud: str, prefix: str, name: str) -> bool:
        row = self.conn.execute(
            """SELECT 1 FROM catalog_resource_types rt
               JOIN catalog_services s ON s.id = rt.service_id
               WHERE s.cloud = ? AND s.prefix = ? AND rt.name = ?""",
            (cloud, prefix, name),
        ).fetchone()
        return row is not None

    def link_action_resource_type(
        self, cloud: str, action: str, resource_type: str, *, required: bool = False
    ) -> None:
        prefix, _ = _split_action(action)
        rt_id = self._one(
            "SELECT id FROM catalog_resource_types WHERE service_id = ? AND name = ?",
            (self._service_id(cloud, prefix), resource_type),
            f"{cloud} catalog resource type {prefix}:{resource_type}",
        )
        self.conn.execute(
            """INSERT INTO catalog_action_resource_types (action_id, resource_type_id, required)
               VALUES (?, ?, ?)
               ON CONFLICT DO UPDATE SET required = excluded.required""",
            (self._action_id(cloud, action), rt_id, int(required)),
        )

    def link_action_condition_key(
        self, cloud: str, action: str, condition_key: str, *, value_type: str | None = None
    ) -> None:
        prefix, _ = _split_action(action)
        service_id = self._service_id(cloud, prefix)
        self.conn.execute(
            """INSERT INTO catalog_condition_keys (service_id, name, value_type) VALUES (?, ?, ?)
               ON CONFLICT (service_id, name) DO UPDATE SET
                 value_type = coalesce(excluded.value_type, value_type)""",
            (service_id, condition_key, value_type),
        )
        key_id = self._one(
            "SELECT id FROM catalog_condition_keys WHERE service_id = ? AND name = ?",
            (service_id, condition_key),
            f"condition key {condition_key!r}",
        )
        self.conn.execute(
            """INSERT OR IGNORE INTO catalog_action_condition_keys (action_id, condition_key_id)
               VALUES (?, ?)""",
            (self._action_id(cloud, action), key_id),
        )

    def has_catalog_action(self, cloud: str, action: str) -> bool:
        try:
            self._action_id(cloud, action)
        except (NotFoundError, ValueError):
            return False
        return True

    def catalog_actions(self, cloud: str) -> list[str]:
        """Every catalog action of `cloud` as 'prefix:Name', sorted."""
        return [
            r[0]
            for r in self.conn.execute(
                """SELECT s.prefix || ':' || a.name FROM catalog_actions a
                   JOIN catalog_services s ON s.id = a.service_id
                   WHERE s.cloud = ? ORDER BY 1""",
                (cloud,),
            )
        ]

    def upsert_catalog_operation(self, cloud: str, prefix: str, name: str) -> int:
        service_id = self._service_id(cloud, prefix)
        self.conn.execute(
            """INSERT INTO catalog_operations (service_id, name) VALUES (?, ?)
               ON CONFLICT (service_id, name) DO NOTHING""",
            (service_id, name),
        )
        return self._one(
            "SELECT id FROM catalog_operations WHERE service_id = ? AND name = ?",
            (service_id, name),
            f"{cloud} catalog operation {prefix}:{name}",
        )

    def prune_action_links(
        self, cloud: str, action: str, resource_types: set[str], condition_keys: set[str]
    ) -> None:
        """Drop an action's resource type and condition key links not in the given sets
        (the catalog no longer lists them)."""
        action_id = self._action_id(cloud, action)
        for rt_id, name in self.conn.execute(
            """SELECT car.resource_type_id, rt.name FROM catalog_action_resource_types car
               JOIN catalog_resource_types rt ON rt.id = car.resource_type_id
               WHERE car.action_id = ?""",
            (action_id,),
        ).fetchall():
            if name not in resource_types:
                self.conn.execute(
                    """DELETE FROM catalog_action_resource_types
                       WHERE action_id = ? AND resource_type_id = ?""",
                    (action_id, rt_id),
                )
        for key_id, name in self.conn.execute(
            """SELECT cak.condition_key_id, ck.name FROM catalog_action_condition_keys cak
               JOIN catalog_condition_keys ck ON ck.id = cak.condition_key_id
               WHERE cak.action_id = ?""",
            (action_id,),
        ).fetchall():
            if name not in condition_keys:
                self.conn.execute(
                    """DELETE FROM catalog_action_condition_keys
                       WHERE action_id = ? AND condition_key_id = ?""",
                    (action_id, key_id),
                )

    def prune_operation_links(
        self, operation_id: int, actions: set[str], sdk_methods: set[tuple[str, str, str]]
    ) -> None:
        """Drop an operation's authorized actions and SDK methods not in the given sets."""
        for action_id, qualified in self.conn.execute(
            """SELECT oa.action_id, s.prefix || ':' || a.name FROM catalog_operation_actions oa
               JOIN catalog_actions a ON a.id = oa.action_id
               JOIN catalog_services s ON s.id = a.service_id
               WHERE oa.operation_id = ?""",
            (operation_id,),
        ).fetchall():
            if qualified not in actions:
                self.conn.execute(
                    """DELETE FROM catalog_operation_actions
                       WHERE operation_id = ? AND action_id = ?""",
                    (operation_id, action_id),
                )
        for row in self.conn.execute(
            """SELECT package, client, method FROM catalog_operation_sdk_methods
               WHERE operation_id = ?""",
            (operation_id,),
        ).fetchall():
            if tuple(row) not in sdk_methods:
                self.conn.execute(
                    """DELETE FROM catalog_operation_sdk_methods
                       WHERE operation_id = ? AND package = ? AND client = ? AND method = ?""",
                    (operation_id, *row),
                )

    def link_operation_action(self, operation_id: int, cloud: str, action: str) -> None:
        self.conn.execute(
            """INSERT OR IGNORE INTO catalog_operation_actions (operation_id, action_id)
               VALUES (?, ?)""",
            (operation_id, self._action_id(cloud, action)),
        )

    def link_operation_sdk_method(
        self, operation_id: int, package: str, client: str, method: str
    ) -> None:
        self.conn.execute(
            """INSERT OR IGNORE INTO catalog_operation_sdk_methods
                 (operation_id, package, client, method) VALUES (?, ?, ?, ?)""",
            (operation_id, package, client, method),
        )

    def operation_actions(self, cloud: str, prefix: str, operation: str) -> list[str]:
        """Sorted actions that authorize API `operation` of service `prefix`."""
        rows = self.conn.execute(
            """SELECT DISTINCT asvc.prefix || ':' || a.name
               FROM catalog_operations o
               JOIN catalog_services s ON s.id = o.service_id
               JOIN catalog_operation_actions oa ON oa.operation_id = o.id
               JOIN catalog_actions a ON a.id = oa.action_id
               JOIN catalog_services asvc ON asvc.id = a.service_id
               WHERE s.cloud = ? AND s.prefix = ? AND o.name = ?
               ORDER BY 1""",
            (cloud, prefix, operation),
        )
        return [r[0] for r in rows]

    # -- permissions --------------------------------------------------------

    def add_permission(
        self,
        provider: str,
        resource_type: str,
        operation: Operation,
        action: str,
        *,
        since: Version,
        source: str,
        confidence: str,
        detail: str = "",
        condition: str = "",
        arn_pattern: str | None = None,
        kind: str = "resource",
        resource_from: str | None = None,
        policy_conditions: Mapping[str, Iterable[str]] | None = None,
    ) -> int:
        """Record that `resource_type` needs `action` for `operation` from `since` on.

        Re-adding the same mapping only adds provenance. The action must already be
        in the catalog, so every stored permission is a real IAM action.
        """
        rt_id = self._resource_type_id(provider, resource_type, kind)
        action_id = self._action_id(self._cloud(provider), action)
        since_id = self._version_id(provider, since)
        conditions_json = (
            json.dumps({k: sorted(v) for k, v in sorted(policy_conditions.items())})
            if policy_conditions
            else None
        )
        self.conn.execute(
            """INSERT INTO permissions
                 (resource_type_id, operation, action_id, condition, arn_pattern,
                  since_version_id, resource_from, policy_conditions)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT (resource_type_id, operation, action_id, condition, since_version_id)
               DO UPDATE SET
                 arn_pattern = coalesce(excluded.arn_pattern, arn_pattern),
                 resource_from = coalesce(excluded.resource_from, resource_from),
                 policy_conditions = coalesce(excluded.policy_conditions, policy_conditions)""",
            (
                rt_id,
                str(operation),
                action_id,
                condition,
                arn_pattern,
                since_id,
                resource_from,
                conditions_json,
            ),
        )
        permission_id = self._one(
            """SELECT id FROM permissions WHERE resource_type_id = ? AND operation = ?
               AND action_id = ? AND condition = ? AND since_version_id = ?""",
            (rt_id, str(operation), action_id, condition, since_id),
            "permission",
        )
        self.conn.execute(
            """INSERT INTO permission_provenance (permission_id, source, confidence, detail)
               VALUES (?, ?, ?, ?)
               ON CONFLICT (permission_id, source, detail)
               DO UPDATE SET confidence = excluded.confidence""",
            (permission_id, source, confidence, detail),
        )
        return permission_id

    def end_permission(self, permission_id: int, *, provider: str, until: Version) -> None:
        """Mark a permission as no longer needed from `until` onwards."""
        self.conn.execute(
            "UPDATE permissions SET until_version_id = ? WHERE id = ?",
            (self._version_id(provider, until), permission_id),
        )

    def delete_permission(self, permission_id: int) -> None:
        self.conn.execute("DELETE FROM permissions WHERE id = ?", (permission_id,))

    def delete_resource_type(self, resource_type_id: int) -> None:
        """Delete a resource type and (by cascade) its permissions."""
        self.conn.execute("DELETE FROM resource_types WHERE id = ?", (resource_type_id,))

    def open_resource_types(self, provider: str) -> dict[tuple[str, str], tuple[int, Version]]:
        """Current resource types: (kind, name) -> (id, since version)."""
        rows = self.conn.execute(
            """SELECT r.id, r.kind, r.name, sv.major, sv.minor, sv.patch
               FROM resource_types r
               JOIN providers p ON p.id = r.provider_id
               JOIN provider_versions sv ON sv.id = r.since_version_id
               WHERE p.name = ? AND r.until_version_id IS NULL""",
            (provider,),
        )
        return {
            (r["kind"], r["name"]): (r["id"], Version(r["major"], r["minor"], r["patch"]))
            for r in rows
        }

    def open_permissions(
        self, provider: str
    ) -> dict[tuple[str, str, Operation, str, str], tuple[int, Version]]:
        """Current permissions: (kind, resource type, operation, action, condition) ->
        (id, since version)."""
        rows = self.conn.execute(
            """SELECT pm.id, r.kind, r.name, pm.operation, s.prefix || ':' || a.name AS action,
                      pm.condition, sv.major, sv.minor, sv.patch
               FROM permissions pm
               JOIN resource_types r ON r.id = pm.resource_type_id
               JOIN providers p ON p.id = r.provider_id
               JOIN catalog_actions a ON a.id = pm.action_id
               JOIN catalog_services s ON s.id = a.service_id
               JOIN provider_versions sv ON sv.id = pm.since_version_id
               WHERE p.name = ? AND pm.until_version_id IS NULL""",
            (provider,),
        )
        return {
            (r["kind"], r["name"], Operation(r["operation"]), r["action"], r["condition"]): (
                r["id"],
                Version(r["major"], r["minor"], r["patch"]),
            )
            for r in rows
        }

    # -- ingest runs ----------------------------------------------------------

    def start_run(self, provider: str) -> int:
        """Record a running ingest and commit immediately."""
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO ingest_runs (provider, status) VALUES (?, 'running')", (provider,)
            )
        return cur.lastrowid

    def finish_run(
        self,
        run_id: int,
        *,
        status: str,
        version: Version | None = None,
        summary: str | None = None,
        error: str | None = None,
        report: str | None = None,
    ) -> None:
        """Record the outcome of an ingest and commit immediately."""
        with self.conn:
            self.conn.execute(
                """UPDATE ingest_runs SET status = ?, version = coalesce(?, version),
                     summary = ?, error = ?, report = ?,
                     finished_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                   WHERE id = ?""",
                (status, str(version) if version else None, summary, error, report, run_id),
            )

    def _resource_type_at(
        self, provider: str, resource_type: str, kind: str, version: Version | None
    ) -> dict[str, object]:
        """Query params for a resource type present at `version` (default: latest),
        including its id as 'rt_id' and the version as 'major'/'minor'/'patch'."""
        if version is None:
            version = self.latest_version(provider)
            if version is None:
                raise NotFoundError(f"no ingested versions for provider {provider!r}")
        params: dict[str, object] = {
            "provider": provider,
            "name": resource_type,
            "kind": kind,
            "major": version.major,
            "minor": version.minor,
            "patch": version.patch,
        }
        found = self.conn.execute(
            f"""SELECT r.id FROM resource_types r
                JOIN providers p ON p.id = r.provider_id
                JOIN provider_versions sv ON sv.id = r.since_version_id
                LEFT JOIN provider_versions uv ON uv.id = r.until_version_id
                WHERE p.name = :provider AND r.name = :name AND r.kind = :kind AND {_IN_RANGE}""",
            params,
        ).fetchone()
        if found is None:
            raise NotFoundError(f"{provider} {kind} {resource_type!r} not present in {version}")
        params["rt_id"] = found[0]
        return params

    def _resource_type_id(self, provider: str, resource_type: str, kind: str) -> int:
        """The current presence range's row, else the most recent one."""
        return self._one(
            """SELECT r.id FROM resource_types r
               JOIN providers p ON p.id = r.provider_id
               JOIN provider_versions sv ON sv.id = r.since_version_id
               WHERE p.name = ? AND r.kind = ? AND r.name = ?
               ORDER BY r.until_version_id IS NULL DESC, sv.major DESC, sv.minor DESC,
                        sv.patch DESC
               LIMIT 1""",
            (provider, kind, resource_type),
            f"{provider} {kind} {resource_type!r}",
        )

    # -- SDK packages and call resolution ----------------------------------------

    def replace_sdk_packages(self, cloud: str, mapping: dict[str, str]) -> None:
        """Make the package -> SDK client overrides for `cloud` exactly `mapping`."""
        current = {
            r[0]: r[1]
            for r in self.conn.execute(
                "SELECT package, sdk_client FROM sdk_packages WHERE cloud = ?", (cloud,)
            )
        }
        for package in current.keys() - mapping.keys():
            self.conn.execute(
                "DELETE FROM sdk_packages WHERE cloud = ? AND package = ?", (cloud, package)
            )
        for package, client in mapping.items():
            if current.get(package) != client:
                self.conn.execute(
                    """INSERT INTO sdk_packages (cloud, package, sdk_client) VALUES (?, ?, ?)
                       ON CONFLICT (cloud, package)
                       DO UPDATE SET sdk_client = excluded.sdk_client""",
                    (cloud, package, client),
                )

    def sdk_client_for(self, cloud: str, package: str) -> str | None:
        """Catalog SDK client for an SDK package: explicit override, else the client whose
        name minus hyphens equals the package (e.g. 'ecrpublic' -> 'ecr-public')."""
        row = self.conn.execute(
            "SELECT sdk_client FROM sdk_packages WHERE cloud = ? AND package = ?",
            (cloud, package),
        ).fetchone()
        if row:
            return row[0]
        row = self.conn.execute(
            """SELECT DISTINCT m.client FROM catalog_operation_sdk_methods m
               JOIN catalog_operations o ON o.id = m.operation_id
               JOIN catalog_services s ON s.id = o.service_id
               WHERE s.cloud = ? AND replace(m.client, '-', '') = ?
               ORDER BY m.client LIMIT 1""",
            (cloud, package),
        ).fetchone()
        return row[0] if row else None

    def resolve_sdk_call(self, cloud: str, package: str, api_operation: str) -> SdkCallResolution:
        """IAM actions an SDK call needs, via the catalog's operation mapping when present,
        else an identically named action in the client's main service. Cached."""
        key = (cloud, package, api_operation)
        if key not in self._resolutions:
            self._resolutions[key] = self._resolve_sdk_call(cloud, package, api_operation)
        return self._resolutions[key]

    def _resolve_sdk_call(self, cloud: str, package: str, api_operation: str) -> SdkCallResolution:
        client = self.sdk_client_for(cloud, package)
        if client:
            actions = [
                r[0]
                for r in self.conn.execute(
                    """SELECT DISTINCT asvc.prefix || ':' || a.name
                       FROM catalog_operation_sdk_methods m
                       JOIN catalog_operations o ON o.id = m.operation_id
                       JOIN catalog_services s ON s.id = o.service_id
                       JOIN catalog_operation_actions oa ON oa.operation_id = o.id
                       JOIN catalog_actions a ON a.id = oa.action_id
                       JOIN catalog_services asvc ON asvc.id = a.service_id
                       WHERE s.cloud = ? AND m.client = ? AND o.name = ?
                       ORDER BY 1""",
                    (cloud, client, api_operation),
                )
            ]
            if actions:
                return SdkCallResolution(tuple(actions), Resolution.OPERATION_MAP)
        prefix = self._main_prefix(cloud, client) if client else None
        candidate = f"{prefix or package}:{api_operation}"
        if self.has_catalog_action(cloud, candidate):
            return SdkCallResolution((candidate,), Resolution.SAME_NAME)
        return SdkCallResolution((), Resolution.UNMAPPED)

    def _main_prefix(self, cloud: str, client: str) -> str | None:
        """The service prefix most of a client's operations belong to (e.g.
        'stepfunctions' -> 'states')."""
        row = self.conn.execute(
            """SELECT s.prefix FROM catalog_operation_sdk_methods m
               JOIN catalog_operations o ON o.id = m.operation_id
               JOIN catalog_services s ON s.id = o.service_id
               WHERE s.cloud = ? AND m.client = ?
               GROUP BY s.prefix ORDER BY count(*) DESC, s.prefix LIMIT 1""",
            (cloud, client),
        ).fetchone()
        return row[0] if row else None

    # -- SDK calls ----------------------------------------------------------------

    def add_sdk_call(
        self,
        provider: str,
        resource_type: str,
        operation: Operation,
        package: str,
        api_operation: str,
        *,
        since: Version,
        source: str,
        confidence: str,
        detail: str = "",
        condition: str = "",
        kind: str = "resource",
    ) -> int:
        """Record that `resource_type` makes SDK call package.api_operation for `operation`
        from `since` on. Re-adding the same call only adds a site."""
        rt_id = self._resource_type_id(provider, resource_type, kind)
        since_id = self._version_id(provider, since)
        key = (rt_id, str(operation), package, api_operation, condition, since_id)
        self.conn.execute(
            """INSERT INTO sdk_calls
                 (resource_type_id, operation, package, api_operation, condition,
                  since_version_id)
               VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING""",
            key,
        )
        call_id = self._one(
            """SELECT id FROM sdk_calls WHERE resource_type_id = ? AND operation = ?
               AND package = ? AND api_operation = ? AND condition = ?
               AND since_version_id = ?""",
            key,
            "sdk call",
        )
        self.conn.execute(
            """INSERT INTO sdk_call_sites (sdk_call_id, source, confidence, detail)
               VALUES (?, ?, ?, ?)
               ON CONFLICT (sdk_call_id, source, detail)
               DO UPDATE SET confidence = excluded.confidence""",
            (call_id, source, confidence, detail),
        )
        return call_id

    def end_sdk_call(self, call_id: int, *, provider: str, until: Version) -> None:
        self.conn.execute(
            "UPDATE sdk_calls SET until_version_id = ? WHERE id = ?",
            (self._version_id(provider, until), call_id),
        )

    def delete_sdk_call(self, call_id: int) -> None:
        self.conn.execute("DELETE FROM sdk_calls WHERE id = ?", (call_id,))

    def open_sdk_calls(
        self, provider: str
    ) -> dict[tuple[str, str, Operation, str, str, str], tuple[int, Version]]:
        """Current SDK calls: (kind, resource type, operation, package, api operation,
        condition) -> (id, since version)."""
        rows = self.conn.execute(
            """SELECT c.id, r.kind, r.name, c.operation, c.package, c.api_operation,
                      c.condition, sv.major, sv.minor, sv.patch
               FROM sdk_calls c
               JOIN resource_types r ON r.id = c.resource_type_id
               JOIN providers p ON p.id = r.provider_id
               JOIN provider_versions sv ON sv.id = c.since_version_id
               WHERE p.name = ? AND c.until_version_id IS NULL""",
            (provider,),
        )
        return {
            (
                r["kind"],
                r["name"],
                Operation(r["operation"]),
                r["package"],
                r["api_operation"],
                r["condition"],
            ): (r["id"], Version(r["major"], r["minor"], r["patch"]))
            for r in rows
        }

    def get_sdk_calls(
        self,
        provider: str,
        resource_type: str,
        phase: Phase | Operation | str | Iterable[Operation],
        *,
        version: Version | None = None,
        kind: str = "resource",
    ) -> list[SdkCall]:
        """SDK calls `resource_type` makes for a phase or operations at `version`."""
        operations = _operations(phase)
        params = self._resource_type_at(provider, resource_type, kind, version)
        placeholders = ", ".join(f":op{i}" for i in range(len(operations)))
        params.update({f"op{i}": str(op) for i, op in enumerate(operations)})
        rows = self.conn.execute(
            f"""SELECT c.package, c.api_operation, c.operation, c.condition,
                  (SELECT group_concat(cs.detail, char(31)) FROM sdk_call_sites cs
                    WHERE cs.sdk_call_id = c.id AND cs.detail != '') AS sites,
                  (SELECT group_concat(cs.source, char(31)) FROM sdk_call_sites cs
                    WHERE cs.sdk_call_id = c.id) AS sources,
                  (SELECT group_concat(cs.confidence, char(31)) FROM sdk_call_sites cs
                    WHERE cs.sdk_call_id = c.id) AS confidences
                FROM sdk_calls c
                JOIN provider_versions sv ON sv.id = c.since_version_id
                LEFT JOIN provider_versions uv ON uv.id = c.until_version_id
                WHERE c.resource_type_id = :rt_id AND c.operation IN ({placeholders})
                  AND {_IN_RANGE}
                ORDER BY c.package, c.api_operation, c.operation, c.condition""",
            params,
        )
        return [
            SdkCall(
                package=r["package"],
                api_operation=r["api_operation"],
                operation=Operation(r["operation"]),
                condition=r["condition"],
                sites=_split(r["sites"]),
                sources=_split(r["sources"]),
                confidence=best_confidence(*_split(r["confidences"]) or ("low",)),
            )
            for r in rows
        ]

    def unmapped_sdk_calls(
        self, provider: str, version: Version | None = None
    ) -> list[tuple[str, str]]:
        """Distinct (package, api operation) calls present at `version` (default: latest)
        that resolve to no catalog action."""
        version = version or self.latest_version(provider)
        if version is None:
            return []
        rows = self.conn.execute(
            f"""SELECT DISTINCT c.package, c.api_operation
                FROM sdk_calls c
                JOIN resource_types r ON r.id = c.resource_type_id
                JOIN providers p ON p.id = r.provider_id
                JOIN provider_versions sv ON sv.id = c.since_version_id
                LEFT JOIN provider_versions uv ON uv.id = c.until_version_id
                WHERE p.name = :provider AND {_IN_RANGE}
                ORDER BY 1, 2""",
            {
                "provider": provider,
                "major": version.major,
                "minor": version.minor,
                "patch": version.patch,
            },
        ).fetchall()
        cloud = self._cloud(provider)
        return [
            (package, api_operation)
            for package, api_operation in rows
            if self.resolve_sdk_call(cloud, package, api_operation).method is Resolution.UNMAPPED
        ]

    def get_permissions(
        self,
        provider: str,
        resource_type: str,
        phase: Phase | Operation | str | Iterable[Operation],
        *,
        version: Version | None = None,
        kind: str = "resource",
        include_conditional: bool = True,
    ) -> list[Permission]:
        """Permissions `resource_type` needs for a phase or operations at `version`.

        Combines stored permissions (manual, empirical, rules) with permissions derived
        from the resource's SDK calls through the catalog. A conditional permission is
        dropped when the same action is also needed unconditionally for that operation.
        `version` defaults to the latest ingested release. Sorted by action, operation,
        condition.
        """
        merged: dict[tuple[str, Operation, str], Permission] = {}

        def merge(p: Permission) -> None:
            key = (p.action, p.operation, p.condition)
            old = merged.get(key)
            if old is None:
                merged[key] = p
                return
            merged[key] = Permission(
                action=p.action,
                operation=p.operation,
                condition=p.condition,
                arn_patterns=old.arn_patterns,  # stored overrides are merged first
                condition_keys=old.condition_keys,
                sources=tuple(sorted(set(old.sources) | set(p.sources))),
                sdk_calls=tuple(sorted(set(old.sdk_calls) | set(p.sdk_calls))),
                confidence=best_confidence(old.confidence, p.confidence),
                resource_from=_union(old.resource_from, p.resource_from),
                policy_conditions=_merge_conditions(old.policy_conditions, p.policy_conditions),
            )

        for p in self._stored_permissions(provider, resource_type, phase, version, kind):
            merge(p)
        for p in self._derived_permissions(provider, resource_type, phase, version, kind):
            merge(p)

        # An action needed unconditionally supersedes conditional copies of itself for the
        # same operation, keeping their scoping hints (e.g. a rule's resource_from on
        # iam:PassRole that RunInstances also requires).
        for (action, op, cond), p in list(merged.items()):
            base = merged.get((action, op, ""))
            if cond and base is not None:
                merged[(action, op, "")] = replace(
                    base,
                    resource_from=_union(base.resource_from, p.resource_from),
                    policy_conditions=_merge_conditions(
                        base.policy_conditions, p.policy_conditions
                    ),
                    sources=tuple(sorted(set(base.sources) | set(p.sources))),
                )
        unconditional = {(a, op) for (a, op, cond) in merged if cond == ""}
        result = [
            p
            for (action, op, cond), p in merged.items()
            if cond == "" or (include_conditional and (action, op) not in unconditional)
        ]
        return sorted(result, key=lambda p: (p.action, p.operation, p.condition))

    def _stored_permissions(
        self,
        provider: str,
        resource_type: str,
        phase: Phase | Operation | str | Iterable[Operation],
        version: Version | None,
        kind: str,
    ) -> list[Permission]:
        operations = _operations(phase)
        params = self._resource_type_at(provider, resource_type, kind, version)
        placeholders = ", ".join(f":op{i}" for i in range(len(operations)))
        params.update({f"op{i}": str(op) for i, op in enumerate(operations)})
        rows = self.conn.execute(
            f"""SELECT
                  s.prefix || ':' || a.name AS action,
                  pm.operation, pm.condition, pm.arn_pattern,
                  pm.resource_from, pm.policy_conditions,
                  (SELECT group_concat(pp.source, char(31))
                     FROM permission_provenance pp WHERE pp.permission_id = pm.id) AS sources,
                  (SELECT group_concat(pp.confidence, char(31))
                     FROM permission_provenance pp WHERE pp.permission_id = pm.id) AS confidences
                FROM permissions pm
                JOIN catalog_actions a ON a.id = pm.action_id
                JOIN catalog_services s ON s.id = a.service_id
                JOIN provider_versions sv ON sv.id = pm.since_version_id
                LEFT JOIN provider_versions uv ON uv.id = pm.until_version_id
                WHERE pm.resource_type_id = :rt_id
                  AND pm.operation IN ({placeholders})
                  AND {_IN_RANGE}""",
            params,
        ).fetchall()
        cloud = self._cloud(provider)
        result = []
        for row in rows:
            arns, keys, _ = self.action_details(cloud, row["action"])
            result.append(
                Permission(
                    action=row["action"],
                    operation=Operation(row["operation"]),
                    condition=row["condition"],
                    arn_patterns=(row["arn_pattern"],) if row["arn_pattern"] else arns,
                    condition_keys=keys,
                    sources=_split(row["sources"]),
                    confidence=best_confidence(*_split(row["confidences"]) or ("low",)),
                    resource_from=tuple(row["resource_from"].split(","))
                    if row["resource_from"]
                    else (),
                    policy_conditions=_parse_conditions(row["policy_conditions"]),
                )
            )
        return result

    def _derived_permissions(
        self,
        provider: str,
        resource_type: str,
        phase: Phase | Operation | str | Iterable[Operation],
        version: Version | None,
        kind: str,
    ) -> list[Permission]:
        cloud = self._cloud(provider)
        result = []
        for call in self.get_sdk_calls(provider, resource_type, phase, version=version, kind=kind):
            resolution = self.resolve_sdk_call(cloud, call.package, call.api_operation)
            confidence = call.confidence
            if resolution.method is Resolution.SAME_NAME:
                confidence = worst_confidence(confidence, "low")
            for action in resolution.actions:
                if (call.package, action) in _ROLE_ONLY_SECONDARY_ACTIONS:
                    continue
                arns, keys, access_level = self.action_details(cloud, action)
                condition = call.condition
                # Secondary tagging actions an operation may authorize (CreateRole ->
                # iam:TagRole) are only needed when tags are set.
                if (
                    not condition
                    and access_level == "Tagging"
                    and action.partition(":")[2] != call.api_operation
                ):
                    condition = "tags"
                result.append(
                    Permission(
                        action=action,
                        operation=call.operation,
                        condition=condition,
                        arn_patterns=arns,
                        condition_keys=keys,
                        sources=call.sources,
                        sdk_calls=(f"{call.package}.{call.api_operation}",),
                        confidence=confidence,
                    )
                )
        return result

    def action_details(
        self, cloud: str, action: str
    ) -> tuple[tuple[str, ...], tuple[str, ...], str | None]:
        """(ARN patterns, condition keys, access level) of a catalog action. Cached."""
        key = (cloud, action)
        if key not in self._action_details:
            prefix, name = _split_action(action)
            row = self.conn.execute(
                """SELECT a.access_level,
                     (SELECT group_concat(af.arn_pattern, char(31))
                        FROM catalog_action_resource_types car
                        JOIN catalog_arn_formats af
                          ON af.resource_type_id = car.resource_type_id
                       WHERE car.action_id = a.id) AS arns,
                     (SELECT group_concat(ck.name, char(31))
                        FROM catalog_action_condition_keys cak
                        JOIN catalog_condition_keys ck ON ck.id = cak.condition_key_id
                       WHERE cak.action_id = a.id) AS condition_keys
                   FROM catalog_actions a JOIN catalog_services s ON s.id = a.service_id
                   WHERE s.cloud = ? AND s.prefix = ? AND a.name = ?""",
                (cloud, prefix, name),
            ).fetchone()
            self._action_details[key] = (
                (_split(row["arns"]), _split(row["condition_keys"]), row["access_level"])
                if row
                else ((), (), None)
            )
        return self._action_details[key]

    # -- provenance (reconciliation support) ------------------------------------

    def evidence(self, table: str, provider: str) -> dict[int, dict[tuple[str, str], str]]:
        """For open rows of `table` ('permission' or 'sdk_call'):
        row id -> {(source, detail): confidence}."""
        rows_table, prov_table, fk = _EVIDENCE[table]
        out: dict[int, dict[tuple[str, str], str]] = {}
        for r in self.conn.execute(
            f"""SELECT e.{fk}, e.source, e.detail, e.confidence
                FROM {prov_table} e
                JOIN {rows_table} t ON t.id = e.{fk}
                JOIN resource_types r ON r.id = t.resource_type_id
                JOIN providers p ON p.id = r.provider_id
                WHERE p.name = ? AND t.until_version_id IS NULL""",
            (provider,),
        ):
            out.setdefault(r[0], {})[(r[1], r[2])] = r[3]
        return out

    def remove_evidence(self, table: str, row_id: int, source: str, detail: str) -> None:
        _, prov_table, fk = _EVIDENCE[table]
        self.conn.execute(
            f"DELETE FROM {prov_table} WHERE {fk} = ? AND source = ? AND detail = ?",
            (row_id, source, detail),
        )

    def required_actions(
        self,
        provider: str,
        resource_type: str,
        phase: Phase | Operation | str | Iterable[Operation],
        *,
        version: Version | None = None,
        kind: str = "resource",
    ) -> list[str]:
        """Sorted, de-duplicated actions that are always required for the phase."""
        perms = self.get_permissions(
            provider, resource_type, phase, version=version, kind=kind, include_conditional=False
        )
        return sorted({p.action for p in perms})


def _operations(phase: Phase | Operation | str | Iterable[Operation]) -> list[Operation]:
    if isinstance(phase, str) and not isinstance(phase, Phase | Operation):
        phase = Phase(phase) if phase in Phase.__members__.values() else Operation(phase)
    if isinstance(phase, Phase):
        ops = LIFECYCLE_OPERATIONS[phase]
    elif isinstance(phase, Operation):
        ops = {phase}
    else:
        ops = {Operation(op) for op in phase}
    if not ops:
        raise ValueError("at least one operation is required")
    return sorted(ops)
