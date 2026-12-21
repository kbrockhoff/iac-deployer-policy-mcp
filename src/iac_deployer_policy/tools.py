"""MCP tool logic over a PermissionStore, independent of the MCP framework."""

import difflib
from typing import Any, Literal

from iac_deployer_policy.db import (
    LIFECYCLE_OPERATIONS,
    Operation,
    Permission,
    PermissionStore,
    Phase,
    Version,
)
from iac_deployer_policy.db.models import CONFIDENCE_RANK, KINDS, parse_type_label
from iac_deployer_policy.db.store import NotFoundError

PhaseName = Literal["plan", "apply", "destroy", "read", "create", "update", "delete"]
Kind = Literal["resource", "data_source", "ephemeral", "list", "action"]


class ToolInputError(ValueError):
    """The tool arguments do not identify anything in the database."""


def _phase(phase: str) -> Phase | Operation:
    for enum in (Phase, Operation):
        try:
            return enum(phase)
        except ValueError:
            continue
    raise ToolInputError(
        f"unknown phase {phase!r}: use plan, apply or destroy (or read, create, update, delete)"
    )


def _resource(resource_type: str, kind: str) -> tuple[str, str]:
    """Accept 'data.aws_x' as the data source aws_x."""
    parsed_kind, name = parse_type_label(resource_type)
    if parsed_kind != "resource":
        return name, parsed_kind
    if kind not in KINDS:
        raise ToolInputError(f"unknown kind {kind!r}: use one of {', '.join(KINDS)}")
    return resource_type, kind


def _version(store: PermissionStore, provider: str, version: str | None) -> Version:
    if not any(p.name == provider for p in store.list_providers()):
        known = ", ".join(p.name for p in store.list_providers()) or "none ingested"
        raise ToolInputError(f"unknown provider {provider!r} (available: {known})")
    if version:
        try:
            return Version.parse(version)
        except ValueError as exc:
            raise ToolInputError(str(exc)) from None
    latest = store.latest_version(provider)
    if latest is None:
        raise ToolInputError(f"provider {provider!r} has no ingested releases")
    return latest


def _not_found(store: PermissionStore, provider: str, name: str, kind: str, version: Version):
    names = [n for (k, n) in store.open_resource_types(provider) if k == kind]
    close = difflib.get_close_matches(name, names, n=5, cutoff=0.6)
    hint = f"; did you mean {', '.join(close)}?" if close else ""
    label = {
        "data_source": "data source",
        "ephemeral": "ephemeral resource",
        "list": "list resource",
        "action": "action",
    }.get(kind, "resource type")
    return ToolInputError(f"unknown {label} {name!r} in {provider} {version}{hint}")


def _permissions(
    store: PermissionStore,
    provider: str,
    resource_type: str,
    kind: str,
    phase: Phase | Operation,
    version: Version,
) -> list[Permission]:
    try:
        return store.get_permissions(provider, resource_type, phase, version=version, kind=kind)
    except NotFoundError:
        raise _not_found(store, provider, resource_type, kind, version) from None


def get_resource_permissions(
    store: PermissionStore,
    resource_type: str,
    phase: str = "apply",
    *,
    provider: str = "aws",
    version: str | None = None,
    kind: str = "resource",
    include_conditional: bool = True,
) -> dict[str, Any]:
    """Actions a deployer needs for one resource type and lifecycle phase."""
    name, kind = _resource(resource_type, kind)
    resolved = _version(store, provider, version)
    which = _phase(phase)
    perms = _permissions(store, provider, name, kind, which, resolved)

    by_action: dict[str, list[Permission]] = {}
    for p in perms:
        by_action.setdefault(p.action, []).append(p)
    actions = []
    for action, group in sorted(by_action.items()):
        required = any(p.required for p in group)
        if not required and not include_conditional:
            continue
        entry: dict[str, Any] = {
            "action": action,
            "required": required,
            "operations": sorted({str(p.operation) for p in group}),
            "arn_patterns": list(group[0].arn_patterns),
            "condition_keys": list(group[0].condition_keys),
            "confidence": max((p.confidence for p in group), key=CONFIDENCE_RANK.__getitem__),
            "sdk_calls": sorted({c for p in group for c in p.sdk_calls}),
        }
        if not required:
            entry["when_set"] = sorted({a for p in group for a in p.condition.split(",")})
        entry.update(_scope(group))
        actions.append(entry)

    result = {
        "provider": provider,
        "version": str(resolved),
        "resource_type": name,
        "kind": kind,
        "phase": str(which),
        "required_actions": [a["action"] for a in actions if a["required"]],
        "conditional_actions": {a["action"]: a["when_set"] for a in actions if not a["required"]},
        "actions": actions,
    }
    skipped = store.skipped_permissions(provider, name, which, version=resolved, kind=kind)
    if skipped:
        # Listed by the provider's metadata (awscc: CloudFormation handlers) but not
        # grantable as catalog actions: not in actions, so the list may be incomplete.
        result["skipped_permissions"] = [
            {"permission": perm, "operation": str(op), "reason": reason}
            for op, perm, reason in skipped
        ]
    return result


def explain_permission(
    store: PermissionStore,
    action: str,
    resource_type: str,
    phase: str | None = None,
    *,
    provider: str = "aws",
    version: str | None = None,
    kind: str = "resource",
) -> dict[str, Any]:
    """Why a resource type needs an action: operations, triggering arguments, the SDK
    calls (with source locations) that require it, and provenance."""
    name, kind = _resource(resource_type, kind)
    resolved = _version(store, provider, version)
    which: Phase | Operation | list[Operation] = _phase(phase) if phase else list(Operation)
    perms = [
        p
        for p in _permissions(store, provider, name, kind, which, resolved)
        if p.action.lower() == action.lower()
    ]
    result: dict[str, Any] = {
        "provider": provider,
        "version": str(resolved),
        "resource_type": name,
        "kind": kind,
        "action": perms[0].action if perms else action,
        "phase": phase or "any",
        "needed": bool(perms),
    }
    if not perms:
        result["note"] = (
            f"{name} does not need {action} for {phase or 'any phase'} according to the "
            "database (only actions in the AWS action catalog are recorded)"
        )
        return result

    calls_by_op = {
        op: {
            f"{c.package}.{c.api_operation}": c
            for c in store.get_sdk_calls(provider, name, op, version=resolved, kind=kind)
        }
        for op in {p.operation for p in perms}
    }
    cloud = next(p.cloud for p in store.list_providers() if p.name == provider)
    reasons = []
    for p in sorted(perms, key=lambda p: (p.operation, p.condition)):
        reason: dict[str, Any] = {
            "operation": str(p.operation),
            "phases": [str(ph) for ph in Phase if p.operation in LIFECYCLE_OPERATIONS[ph]],
            "required": p.required,
            "confidence": p.confidence,
            "sources": list(p.sources),
        }
        if not p.required:
            reason["when_set"] = [
                _argument(store, provider, name, kind, arg) for arg in p.condition.split(",")
            ]
        calls = []
        for label in p.sdk_calls:
            call = calls_by_op[p.operation].get(label)
            if call is None:
                continue
            resolution = store.resolve_sdk_call(cloud, call.package, call.api_operation)
            calls.append(
                {
                    "sdk_call": label,
                    "condition": call.condition or None,
                    "resolved_by": str(resolution.method),
                    "sites": list(call.sites),
                }
            )
        if calls:
            reason["sdk_calls"] = calls
        reason.update(_scope([p]))
        reasons.append(reason)
    result["reasons"] = reasons
    result["arn_patterns"] = list(perms[0].arn_patterns)
    result["condition_keys"] = list(perms[0].condition_keys)
    return result


def _scope(perms: list[Permission]) -> dict[str, Any]:
    """Scoping hints: arguments holding the target ARN and condition values to require."""
    out: dict[str, Any] = {}
    resource_from = sorted({path for p in perms for path in p.resource_from})
    if resource_from:
        out["resource_from"] = resource_from
    conditions: dict[str, set[str]] = {}
    for p in perms:
        for key, values in p.policy_conditions:
            conditions.setdefault(key, set()).update(values)
    if conditions:
        out["policy_conditions"] = {k: sorted(v) for k, v in sorted(conditions.items())}
    return out


def _argument(store: PermissionStore, provider: str, name: str, kind: str, path: str) -> dict:
    row = store.conn.execute(
        """SELECT a.is_block, a.required, a.optional, a.computed, a.deprecated
           FROM resource_attributes a
           JOIN resource_types r ON r.id = a.resource_type_id
           JOIN providers p ON p.id = r.provider_id
           WHERE p.name = ? AND r.kind = ? AND r.name = ? AND a.path = ?
             AND r.until_version_id IS NULL""",
        (provider, kind, name, path),
    ).fetchone()
    if row is None:
        return {"argument": path}
    names = ("required", "optional", "computed", "deprecated")
    flags = ["block" if row[0] else "attribute"]
    flags += [flag for flag, on in zip(names, row[1:], strict=True) if on]
    return {"argument": path, "schema": flags}


def diff_provider_versions(
    store: PermissionStore,
    from_version: str | None = None,
    to_version: str | None = None,
    *,
    provider: str = "aws",
    resource_types: list[str] | None = None,
    markdown: bool = False,
) -> dict[str, Any]:
    """Permission changes between two ingested releases (default: the latest release
    versus the one ingested before it)."""
    from iac_deployer_policy.diff import diff_versions, to_markdown

    providers = {p.name: p for p in store.list_providers()}
    if provider not in providers:
        known = ", ".join(sorted(providers)) or "none ingested"
        raise ToolInputError(f"unknown provider {provider!r} (available: {known})")
    versions = list(providers[provider].versions)

    def resolve(text: str) -> Version:
        try:
            version = Version.parse(text)
        except ValueError as exc:
            raise ToolInputError(str(exc)) from None
        if version not in versions:
            listed = ", ".join(str(v) for v in versions)
            raise ToolInputError(f"{provider} {version} has not been ingested (have: {listed})")
        return version

    new = resolve(to_version) if to_version else versions[-1]
    if from_version:
        old = resolve(from_version)
    else:
        earlier = [v for v in versions if v < new]
        if not earlier:
            raise ToolInputError(
                f"no {provider} release was ingested before {new}; pass from_version "
                f"(ingested: {', '.join(str(v) for v in versions)})"
            )
        old = earlier[-1]
    result = diff_versions(store, old, new, provider=provider, resource_types=resource_types)
    if markdown:
        result["markdown"] = to_markdown(result)
    return result
