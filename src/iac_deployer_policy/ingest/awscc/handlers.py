"""IAM permissions of awscc resource types from their CloudFormation resource handlers.

terraform-provider-awscc manages every resource through the Cloud Control API, which runs
the CloudFormation resource type's handlers with the caller's credentials (unless the
provider is configured with a role_arn). The Go analyzer reports, per resource type, the
CloudFormation type, its resource schema's handler permissions, and which handlers each
Terraform operation invokes (through the Cloud Control calls it makes: CreateResource ->
create, GetResource -> read, UpdateResource -> update, DeleteResource -> delete,
ListResources -> list). This module turns that into permission specs (provenance
'cfn_schema'), validated against the action catalog.
"""

import fnmatch
import re
from collections.abc import Iterable, Mapping
from functools import cache
from importlib import resources
from typing import Any

import yaml

from iac_deployer_policy.db import MISSING_HANDLER, Operation
from iac_deployer_policy.ingest.base import (
    CatalogService,
    PermissionSpec,
    ResourceTypeSpec,
    SkippedPermissionSpec,
)

SOURCE = "cfn_schema"
PASS_ROLE = "iam:PassRole"
# Handlers whose tagging actions are only needed when the resource's tags are set.
_TAGGING_HANDLERS = frozenset({"create", "update"})
# Arguments naming a role to pass: role, role_arn, execution_role_arn, service_role, ...
_ROLE_ARGUMENT = re.compile(r"(^|_)role(_arns?)?$")
IGNORED = "ignored"
"""Problem of a permission the curated overrides ignore: dropped without a warning."""


class Overrides:
    """Curated corrections for handler permissions that are not catalog IAM actions
    (handler_overrides.yaml): renames to the authorizing actions, and permissions to
    drop. Matching is case-insensitive; ignore entries may be patterns (evidently:*).
    Also handlers the provider's bundled resource schemas lack but the CloudFormation
    registry defines, by type and handler."""

    def __init__(self, data: Mapping[str, Any] | None = None) -> None:
        data = data or {}
        self.renames = {
            k.lower(): [str(a) for a in v] for k, v in (data.get("renames") or {}).items()
        }
        self.ignore = {
            pattern.lower(): reason
            for reason, patterns in (data.get("ignore") or {}).items()
            for pattern in patterns
        }
        self.handlers = {
            type_name.lower(): {h: [str(a) for a in perms] for h, perms in handlers.items()}
            for type_name, handlers in (data.get("handlers") or {}).items()
        }

    def ignored(self, action: str) -> str | None:
        lowered = action.lower()
        return next((r for p, r in self.ignore.items() if fnmatch.fnmatchcase(lowered, p)), None)


@cache
def curated_overrides() -> Overrides:
    text = resources.files(__package__).joinpath("handler_overrides.yaml").read_text()
    return Overrides(yaml.safe_load(text))


class _Catalog:
    """Case-insensitive view of the catalog's actions (IAM action names are
    case-insensitive; resource schemas do not always match the catalog's casing)."""

    def __init__(self, services: Iterable[CatalogService], overrides: Overrides) -> None:
        self.overrides = overrides
        self.actions: dict[str, tuple[str, str | None]] = {}
        self.by_service: dict[str, list[str]] = {}
        for service in services:
            for action in service.actions:
                qualified = f"{service.prefix}:{action.name}"
                self.actions[qualified.lower()] = (qualified, action.access_level)
                self.by_service.setdefault(service.prefix.lower(), []).append(qualified)

    def resolve(self, action: str) -> tuple[list[str], str | None, bool]:
        """(catalog actions, problem, renamed) for a handler permission as written; a
        permission with a problem is skipped. Curated overrides apply only to
        permissions the catalog does not know."""
        prefix, _, name = action.partition(":")
        if not prefix or not name:
            return [], "not a service-prefixed action", False
        if "*" not in action and "?" not in action:
            found = self.actions.get(action.lower())
            if found:
                return [found[0]], None, False
            renamed = self.overrides.renames.get(action.lower())
            if renamed:
                targets = [self.actions.get(a.lower()) for a in renamed]
                if all(targets):
                    return [t[0] for t in targets if t], None, True
                return [], "curated rename target not in the action catalog", False
            if self.overrides.ignored(action):
                return [], IGNORED, False
            return [], "not in the action catalog", False
        if name == "*":
            # Expanding service:* grants the whole service: never least privilege.
            return [], "grants the whole service (not expanded)", False
        pattern = action.lower()
        matches = sorted(
            a
            for a in self.by_service.get(prefix.lower(), [])
            if fnmatch.fnmatchcase(a.lower(), pattern)
        )
        if matches:
            return matches, None, False
        if self.overrides.ignored(action):
            return [], IGNORED, False
        return [], "matches no catalog action", False

    def access_level(self, action: str) -> str | None:
        found = self.actions.get(action.lower())
        return found[1] if found else None


def _role_arguments(spec: ResourceTypeSpec) -> list[str]:
    """Argument paths (possibly nested, e.g. replication_configuration.role) holding the
    IAM role(s) a resource passes to its service."""
    return sorted(
        a.path
        for a in spec.attributes
        if not a.is_block
        and (a.required or a.optional)
        and _ROLE_ARGUMENT.search(a.path.rsplit(".", 1)[-1])
    )


def parse_handler_permissions(
    document: dict[str, Any],
    resource_types: Iterable[ResourceTypeSpec],
    services: Iterable[CatalogService],
    overrides: Overrides | None = None,
) -> tuple[tuple[PermissionSpec, ...], tuple[str, ...], tuple[SkippedPermissionSpec, ...]]:
    """Permission specs (one per action, operation and handler), warnings, and the
    skipped permissions per resource type and operation (for policy warnings).

    - Each Terraform operation needs the permissions of the handlers its Cloud Control
      calls invoke (create also re-reads, so it needs the read handler's too).
    - Wildcards (ec2:Describe*) are expanded against the catalog with medium confidence;
      service:* and actions missing from the catalog are skipped with a warning.
    - Permissions missing from the catalog are first looked up in the curated
      `overrides` (default handler_overrides.yaml): renamed ones become the authorizing
      actions (medium confidence), ignored ones are dropped silently.
    - Tagging actions (catalog access level Tagging) that the schema lists under
      tagging.permissions are conditional on the tag argument in create and update.
    - iam:PassRole is conditional on the resource's role arguments (role, *_role_arn, ...,
      possibly nested) when it has any, and scoped to their values.
    - A handler an operation invokes that the bundled schema does not define (the
      analyzer's missing_handlers) takes its permissions from the curated overrides'
      handlers (medium confidence) while the bundled schema lacks it; otherwise it is
      reported as skipped ('<handler> handler', MISSING_HANDLER).
    An action needed unconditionally by one handler is unconditional for the operation.
    """
    overrides = curated_overrides() if overrides is None else overrides
    catalog = _Catalog(services, overrides)
    specs_by_type = {(rt.kind, rt.name): rt for rt in resource_types}
    # (permission as written, problem) -> CloudFormation types whose handlers list it
    problems: dict[tuple[str, str], set[str]] = {}
    specs: list[PermissionSpec] = []
    skipped: set[SkippedPermissionSpec] = set()

    for rt in document.get("resource_types") or []:
        kind, name = rt["kind"], rt["name"]
        cf = rt.get("cloudformation") or {}
        spec = specs_by_type.get((kind, name))
        if spec is None:
            continue  # unknown types are reported by parse_sdk_calls
        defined = dict(cf.get("handlers") or {})
        invoked = {op: list(hs) for op, hs in (rt.get("handlers") or {}).items()}
        curated = overrides.handlers.get((cf.get("type_name") or "").lower(), {})
        supplied: set[str] = set()
        for op, missing in sorted((rt.get("missing_handlers") or {}).items()):
            for handler in missing:
                if handler not in defined and handler in curated:
                    defined[handler] = curated[handler]
                    supplied.add(handler)
                if handler in defined:
                    invoked.setdefault(op, []).append(handler)
                else:
                    skipped.add(
                        SkippedPermissionSpec(
                            name, Operation(op), f"{handler} handler", MISSING_HANDLER, kind
                        )
                    )
        if not defined:
            continue  # no schema or no handlers: unanalysed
        attributes = {a.path for a in spec.attributes}
        tag_attribute = cf.get("tag_attribute") or ""
        if tag_attribute not in attributes:
            tag_attribute = ""
        tagging = {a.lower() for a in cf.get("tagging_permissions") or []}
        roles = _role_arguments(spec)
        # Conditions name top-level arguments; resource_from may descend into blocks.
        role_condition = ",".join(sorted({r.split(".", 1)[0] for r in roles}))
        schema = cf.get("schema") or cf.get("type_name", "")

        for op, handlers in sorted(invoked.items()):
            operation = Operation(op)
            # action -> {condition, ...} and action -> {handler: confidence}
            conditions: dict[str, set[str]] = {}
            origins: dict[str, dict[str, str]] = {}
            for handler in handlers:
                for written in defined.get(handler) or []:
                    actions, problem, renamed = catalog.resolve(written)
                    if problem == IGNORED:
                        continue
                    if problem:
                        problems.setdefault((written, problem), set()).add(
                            cf.get("type_name") or name
                        )
                        skipped.add(SkippedPermissionSpec(name, operation, written, problem, kind))
                        continue
                    confidence = (
                        "medium" if "*" in written or renamed or handler in supplied else "high"
                    )
                    for action in actions:
                        condition = ""
                        if (
                            tag_attribute
                            and handler in _TAGGING_HANDLERS
                            and written.lower() in tagging
                            and catalog.access_level(action) == "Tagging"
                        ):
                            condition = tag_attribute
                        elif action == PASS_ROLE and roles:
                            condition = role_condition
                        conditions.setdefault(action, set()).add(condition)
                        by_handler = origins.setdefault(action, {})
                        if by_handler.get(handler, ("",))[0] != "high":
                            by_handler[handler] = (confidence, written if renamed else "")
            for action, conds in conditions.items():
                condition = "" if "" in conds else ",".join(sorted(conds))
                for handler, (confidence, original) in sorted(origins[action].items()):
                    detail = f"{schema}#handlers.{handler}"
                    if handler in supplied:
                        detail += " (curated: not in the bundled schema)"
                    if original:
                        detail += f" (listed as {original})"
                    specs.append(
                        PermissionSpec(
                            resource_type=name,
                            kind=kind,
                            operation=operation,
                            action=action,
                            condition=condition,
                            source=SOURCE,
                            confidence=confidence,
                            detail=detail,
                            resource_from=",".join(roles)
                            if action == PASS_ROLE and roles
                            else None,
                        )
                    )
    warnings = []
    for (written, problem), types in sorted(problems.items()):
        shown = sorted(types)
        more = f" and {len(shown) - 3} more" if len(shown) > 3 else ""
        warnings.append(f"handler permission {written}: {problem} ({', '.join(shown[:3])}{more})")
    order = sorted(skipped, key=lambda s: (s.kind, s.resource_type, s.operation, s.permission))
    return tuple(specs), tuple(warnings), tuple(order)
