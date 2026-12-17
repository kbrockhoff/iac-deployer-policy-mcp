"""Data access for the permissions database."""

import sqlite3
from collections.abc import Iterable

from iac_deployer_policy.db.models import (
    LIFECYCLE_OPERATIONS,
    Operation,
    Permission,
    Phase,
    Provider,
    Version,
)

_SEP = "\x1f"  # unit separator for group_concat


class NotFoundError(LookupError):
    """A provider, version, resource type or catalog entry does not exist."""


def _split(value: str | None) -> tuple[str, ...]:
    return tuple(sorted(set(value.split(_SEP)))) if value else ()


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
        """Record a resource type as present from `since`; reopens it if it was removed."""
        provider_id = self._provider_id(provider)
        self.conn.execute(
            """INSERT INTO resource_types (provider_id, name, kind, since_version_id)
               VALUES (?, ?, ?, ?)
               ON CONFLICT (provider_id, kind, name) DO UPDATE SET until_version_id = NULL""",
            (provider_id, name, kind, self._version_id(provider, since)),
        )
        return self._one(
            "SELECT id FROM resource_types WHERE provider_id = ? AND kind = ? AND name = ?",
            (provider_id, kind, name),
            f"{provider} {kind} {name!r}",
        )

    def end_resource_type(
        self, provider: str, name: str, *, until: Version, kind: str = "resource"
    ) -> None:
        """Mark a resource type as absent from `until` onwards."""
        self.conn.execute(
            """UPDATE resource_types SET until_version_id = ?
               WHERE provider_id = ? AND kind = ? AND name = ?""",
            (self._version_id(provider, until), self._provider_id(provider), kind, name),
        )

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
    ) -> int:
        """Record that `resource_type` needs `action` for `operation` from `since` on.

        Re-adding the same mapping only adds provenance. The action must already be
        in the catalog, so every stored permission is a real IAM action.
        """
        rt_id = self._one(
            """SELECT r.id FROM resource_types r JOIN providers p ON p.id = r.provider_id
               WHERE p.name = ? AND r.kind = ? AND r.name = ?""",
            (provider, kind, resource_type),
            f"{provider} {kind} {resource_type!r}",
        )
        action_id = self._action_id(self._cloud(provider), action)
        since_id = self._version_id(provider, since)
        self.conn.execute(
            """INSERT INTO permissions
                 (resource_type_id, operation, action_id, condition, arn_pattern,
                  since_version_id)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT (resource_type_id, operation, action_id, condition, since_version_id)
               DO UPDATE SET arn_pattern = coalesce(excluded.arn_pattern, arn_pattern)""",
            (rt_id, str(operation), action_id, condition, arn_pattern, since_id),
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
    ) -> None:
        """Record the outcome of an ingest and commit immediately."""
        with self.conn:
            self.conn.execute(
                """UPDATE ingest_runs SET status = ?, version = coalesce(?, version),
                     summary = ?, error = ?,
                     finished_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                   WHERE id = ?""",
                (status, str(version) if version else None, summary, error, run_id),
            )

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

        `version` defaults to the latest ingested release of the provider. Results are
        sorted by action, then operation, then condition.
        """
        operations = _operations(phase)
        if version is None:
            version = self.latest_version(provider)
            if version is None:
                raise NotFoundError(f"no ingested versions for provider {provider!r}")
        params = {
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

        placeholders = ", ".join(f":op{i}" for i in range(len(operations)))
        params.update({f"op{i}": str(op) for i, op in enumerate(operations)})
        conditional = "" if include_conditional else "AND pm.condition = ''"
        rows = self.conn.execute(
            f"""SELECT
                  s.prefix || ':' || a.name AS action,
                  pm.operation, pm.condition, pm.arn_pattern,
                  (SELECT group_concat(af.arn_pattern, char(31))
                     FROM catalog_action_resource_types car
                     JOIN catalog_arn_formats af ON af.resource_type_id = car.resource_type_id
                    WHERE car.action_id = a.id) AS catalog_arns,
                  (SELECT group_concat(ck.name, char(31))
                     FROM catalog_action_condition_keys cak
                     JOIN catalog_condition_keys ck ON ck.id = cak.condition_key_id
                    WHERE cak.action_id = a.id) AS condition_keys,
                  (SELECT group_concat(pp.source, char(31))
                     FROM permission_provenance pp WHERE pp.permission_id = pm.id) AS sources
                FROM permissions pm
                JOIN catalog_actions a ON a.id = pm.action_id
                JOIN catalog_services s ON s.id = a.service_id
                JOIN provider_versions sv ON sv.id = pm.since_version_id
                LEFT JOIN provider_versions uv ON uv.id = pm.until_version_id
                WHERE pm.resource_type_id = :rt_id
                  AND pm.operation IN ({placeholders})
                  {conditional}
                  AND {_IN_RANGE}
                ORDER BY action, pm.operation, pm.condition""",
            params,
        )
        return [
            Permission(
                action=row["action"],
                operation=Operation(row["operation"]),
                condition=row["condition"],
                arn_patterns=(row["arn_pattern"],)
                if row["arn_pattern"]
                else _split(row["catalog_arns"]),
                condition_keys=_split(row["condition_keys"]),
                sources=_split(row["sources"]),
            )
            for row in rows
        ]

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
