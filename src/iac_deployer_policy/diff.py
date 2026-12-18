"""Permission changes between two ingested provider releases (deppolicy-acr.7).

Permissions are derived from version-ranged SDK calls and stored permissions, so a diff
compares each resource type's permissions at the two versions. Both sides are derived
with the current action catalog, so the diff reflects provider changes only.
"""

from collections.abc import Iterable
from typing import Any

from iac_deployer_policy.db import Operation, Permission, PermissionStore, Version


def _changed_types(
    store: PermissionStore, provider: str, old: Version, new: Version
) -> set[tuple[str, str]]:
    """(kind, name) of resource types with rows starting or ending in (old, new]."""
    in_range = """((v.major, v.minor, v.patch) > (:omaj, :omin, :opat)
                   AND (v.major, v.minor, v.patch) <= (:nmaj, :nmin, :npat))"""
    params = {
        "provider": provider,
        "omaj": old.major,
        "omin": old.minor,
        "opat": old.patch,
        "nmaj": new.major,
        "nmin": new.minor,
        "npat": new.patch,
    }
    sql = f"""
        SELECT r.kind, r.name FROM resource_types r
          JOIN providers p ON p.id = r.provider_id
          JOIN provider_versions v
            ON v.id IN (r.since_version_id, r.until_version_id)
         WHERE p.name = :provider AND {in_range}
        UNION
        SELECT r.kind, r.name FROM {{table}} t
          JOIN resource_types r ON r.id = t.resource_type_id
          JOIN providers p ON p.id = r.provider_id
          JOIN provider_versions v
            ON v.id IN (t.since_version_id, t.until_version_id)
         WHERE p.name = :provider AND {in_range}
    """
    out: set[tuple[str, str]] = set()
    for table in ("sdk_calls", "permissions"):
        out |= {(r[0], r[1]) for r in store.conn.execute(sql.format(table=table), params)}
    return out


def _permissions(
    store: PermissionStore, provider: str, kind: str, name: str, version: Version
) -> dict[tuple[str, Operation], set[str]] | None:
    """(action, operation) -> conditions at `version`; None if the type is absent."""
    try:
        perms: list[Permission] = store.get_permissions(
            provider, name, list(Operation), version=version, kind=kind
        )
    except LookupError:
        return None
    out: dict[tuple[str, Operation], set[str]] = {}
    for p in perms:
        out.setdefault((p.action, p.operation), set()).add(p.condition)
    return out


def _entry(action: str, op: Operation, conditions: set[str]) -> dict[str, Any]:
    entry: dict[str, Any] = {"action": action, "operation": str(op)}
    if "" not in conditions:
        entry["when_set"] = sorted({a for c in conditions for a in c.split(",")})
    return entry


def diff_versions(
    store: PermissionStore,
    old: Version,
    new: Version,
    *,
    provider: str = "aws",
    resource_types: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Permission changes per resource type from `old` to `new`.

    `resource_types` limits the diff (use 'data.' for data sources); by default every
    type whose SDK calls, permissions or presence changed between the versions."""
    if resource_types is not None:
        candidates = {
            ("data_source", t.removeprefix("data.")) if t.startswith("data.") else ("resource", t)
            for t in resource_types
        }
    elif old == new:
        candidates = set()
    else:
        low, high = (old, new) if old < new else (new, old)
        candidates = _changed_types(store, provider, low, high)

    added_types, removed_types, changes = [], [], []
    for kind, name in sorted(candidates):
        label = f"data.{name}" if kind == "data_source" else name
        before = _permissions(store, provider, kind, name, old)
        after = _permissions(store, provider, kind, name, new)
        if before is None and after is None:
            continue
        if before is None:
            added_types.append(label)
            before = {}
        if after is None:
            removed_types.append(label)
            after = {}
        added = [_entry(a, op, after[(a, op)]) for (a, op) in sorted(after.keys() - before.keys())]
        removed = [
            _entry(a, op, before[(a, op)]) for (a, op) in sorted(before.keys() - after.keys())
        ]
        changed = [
            {
                "action": a,
                "operation": str(op),
                "before": _entry(a, op, before[(a, op)]).get("when_set", "always"),
                "after": _entry(a, op, after[(a, op)]).get("when_set", "always"),
            }
            for (a, op) in sorted(before.keys() & after.keys())
            if ("" in before[(a, op)]) != ("" in after[(a, op)])
            or ("" not in before[(a, op)] and before[(a, op)] != after[(a, op)])
        ]
        if added or removed or changed:
            changes.append(
                {"resource_type": label, "added": added, "removed": removed, "changed": changed}
            )

    return {
        "provider": provider,
        "from_version": str(old),
        "to_version": str(new),
        "resource_types_added": added_types,
        "resource_types_removed": removed_types,
        "changes": changes,
        "summary": {
            "resource_types_added": len(added_types),
            "resource_types_removed": len(removed_types),
            "resource_types_changed": len(changes),
            "permissions_added": sum(len(c["added"]) for c in changes),
            "permissions_removed": sum(len(c["removed"]) for c in changes),
            "permissions_changed": sum(len(c["changed"]) for c in changes),
        },
    }


def is_empty(diff: dict[str, Any]) -> bool:
    return not (diff["resource_types_added"] or diff["resource_types_removed"] or diff["changes"])


def to_markdown(diff: dict[str, Any]) -> str:
    """A reviewable report, e.g. for a pull request or release notes."""
    s = diff["summary"]
    lines = [
        f"# {diff['provider']} {diff['from_version']} → {diff['to_version']}: "
        "deployer permission changes",
        "",
    ]
    if is_empty(diff):
        return "\n".join([*lines, "No permission changes.", ""])
    lines += [
        f"- Resource types added: {s['resource_types_added']}, removed: "
        f"{s['resource_types_removed']}, with changed permissions: "
        f"{s['resource_types_changed']}",
        f"- Permissions added: {s['permissions_added']}, removed: "
        f"{s['permissions_removed']}, condition changed: {s['permissions_changed']}",
        "",
    ]

    def fmt(e: dict[str, Any]) -> str:
        when = f" — when `{'`, `'.join(e['when_set'])}` set" if e.get("when_set") else ""
        return f"`{e['action']}` ({e['operation']}){when}"

    for title, key in (
        ("Resource types added", "resource_types_added"),
        ("Resource types removed", "resource_types_removed"),
    ):
        if diff[key]:
            lines += [f"## {title}", "", *(f"- `{t}`" for t in diff[key]), ""]
    if diff["changes"]:
        lines += ["## Permission changes", ""]
        for c in diff["changes"]:
            lines.append(f"### `{c['resource_type']}`")
            lines.append("")
            lines += [f"- added {fmt(e)}" for e in c["added"]]
            lines += [f"- removed {fmt(e)}" for e in c["removed"]]
            for e in c["changed"]:
                before = "always" if e["before"] == "always" else f"when {', '.join(e['before'])}"
                after = "always" if e["after"] == "always" else f"when {', '.join(e['after'])}"
                lines.append(f"- changed `{e['action']}` ({e['operation']}): {before} -> {after}")
            lines.append("")
    return "\n".join(lines)
