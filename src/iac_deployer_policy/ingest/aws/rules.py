"""Expand the curated cross-service permission rules (rules.yaml) into permission specs."""

import fnmatch
import re
from collections.abc import Iterable
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from iac_deployer_policy.db import Operation
from iac_deployer_policy.ingest.base import PermissionSpec, ResourceTypeSpec

RULES_VERSION = 1
SOURCE = "rule"
CONFIDENCE = "medium"
SLR_ACTION = "iam:CreateServiceLinkedRole"
VIA_SERVICE = "kms:ViaService"


class RulesError(ValueError):
    """The rules file is malformed."""


@dataclass(frozen=True)
class Rule:
    id: str
    operations: tuple[Operation, ...]
    actions: tuple[str, ...]
    scope_to_argument: bool = False
    passed_to_service: bool | str = False
    via_service: bool = False
    """Add kms:ViaService for the resource type's service (kms_via_service map)."""
    # attribute rules
    leaf_pattern: re.Pattern | None = None
    exclude_resources: tuple[str, ...] = ()
    # resource rules
    resources: tuple[str, ...] = ()
    arguments: tuple[str, ...] = ()


@dataclass(frozen=True)
class Rules:
    attribute_rules: tuple[Rule, ...]
    resource_rules: tuple[Rule, ...]
    passed_to_service: tuple[tuple[str, str], ...]
    service_linked_roles: tuple[tuple[str, tuple[str, ...]], ...]
    aws_owned_resources: tuple[tuple[tuple[str, ...], str], ...] = ()
    kms_via_service: tuple[tuple[str, str], ...] = ()
    """(resource type glob, service) for kms:ViaService conditions."""
    """(actions, ARN pattern) for AWS-owned resources, granted by generate_policy."""

    def aws_owned_arns(self, action: str) -> list[str]:
        return [arn for actions, arn in self.aws_owned_resources if action in actions]


def _list(value: Any, field: str, rule_id: str) -> tuple:
    if value is None:
        return ()
    if not isinstance(value, list) or not value:
        raise RulesError(f"rule {rule_id}: {field} must be a non-empty list")
    return tuple(value)


def _rule(raw: dict[str, Any], kind: str) -> Rule:
    rule_id = raw.get("id")
    if not rule_id:
        raise RulesError(f"{kind} entry without id: {raw!r}")
    try:
        operations = tuple(
            Operation(op) for op in _list(raw.get("operations"), "operations", rule_id)
        )
    except ValueError as exc:
        raise RulesError(f"rule {rule_id}: {exc}") from None
    actions = _list(raw.get("actions"), "actions", rule_id)
    if not operations or not actions:
        raise RulesError(f"rule {rule_id}: operations and actions are required")
    common = {
        "id": rule_id,
        "operations": operations,
        "actions": actions,
        "scope_to_argument": bool(raw.get("scope_to_argument", False)),
        "passed_to_service": raw.get("passed_to_service", False),
        "via_service": bool(raw.get("via_service", False)),
    }
    if kind == "attribute_rules":
        pattern = raw.get("leaf_pattern")
        if not pattern:
            raise RulesError(f"rule {rule_id}: leaf_pattern is required")
        return Rule(
            **common,
            leaf_pattern=re.compile(pattern),
            exclude_resources=tuple(raw.get("exclude_resources") or ()),
        )
    return Rule(
        **common,
        resources=_list(raw.get("resources"), "resources", rule_id),
        arguments=_list(raw.get("arguments"), "arguments", rule_id),
    )


def load_rules(path: Path | None = None) -> Rules:
    """Parse and validate the rules file (default: the packaged rules.yaml)."""
    if path is None:
        text = resources.files(__package__).joinpath("rules.yaml").read_text("utf-8")
    else:
        text = path.read_text("utf-8")
    data = yaml.safe_load(text) or {}
    if data.get("version") != RULES_VERSION:
        raise RulesError(f"rules version {data.get('version')!r}, expected {RULES_VERSION}")
    attribute_rules = tuple(_rule(r, "attribute_rules") for r in data.get("attribute_rules") or [])
    resource_rules = tuple(_rule(r, "resource_rules") for r in data.get("resource_rules") or [])
    ids = [r.id for r in (*attribute_rules, *resource_rules)]
    if len(ids) != len(set(ids)):
        raise RulesError(f"duplicate rule ids: {sorted(i for i in ids if ids.count(i) > 1)}")
    slrs = []
    for entry in data.get("service_linked_roles") or []:
        name = entry.get("service_name")
        if not name:
            raise RulesError(f"service_linked_roles entry without service_name: {entry!r}")
        slrs.append((name, _list(entry.get("resources"), "resources", name)))
    owned = []
    for entry in data.get("aws_owned_resources") or []:
        entry_id = entry.get("id", "aws_owned_resources")
        arn = entry.get("arn")
        if not arn:
            raise RulesError(f"{entry_id}: arn is required")
        owned.append((_list(entry.get("actions"), "actions", entry_id), arn))
    return Rules(
        attribute_rules=attribute_rules,
        resource_rules=resource_rules,
        passed_to_service=tuple((data.get("passed_to_service") or {}).items()),
        service_linked_roles=tuple(slrs),
        aws_owned_resources=tuple(owned),
        kms_via_service=tuple((data.get("kms_via_service") or {}).items()),
    )


def _expand_actions(patterns: Iterable[str], catalog_actions: set[str]) -> list[str]:
    out: set[str] = set()
    for pattern in patterns:
        if "*" in pattern:
            out.update(fnmatch.filter(catalog_actions, pattern))
        elif pattern in catalog_actions:
            out.add(pattern)
    return sorted(out)


def _matches(name: str, globs: Iterable[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, g) for g in globs)


def expand_rules(
    rules: Rules,
    resource_types: Iterable[ResourceTypeSpec],
    catalog_actions: set[str],
) -> tuple[tuple[PermissionSpec, ...], tuple[str, ...]]:
    """Permission specs for every resource the rules match, plus warnings for rules,
    actions or arguments that match nothing."""
    types = [rt for rt in resource_types if rt.kind == "resource"]
    by_name = {rt.name: rt for rt in types}
    warnings: list[str] = []
    # (resource, operation, action, condition) -> (resource_from paths, conditions, rule ids)
    grouped: dict[tuple, tuple[set[str], dict[str, set[str]], set[str]]] = {}

    def record(
        rt: str,
        op: Operation,
        action: str,
        condition: str,
        path: str | None,
        conditions: dict[str, set[str]],
        rule_id: str,
    ) -> None:
        paths, conds, ids = grouped.setdefault((rt, op, action, condition), (set(), {}, set()))
        if path:
            paths.add(path)
        for k, v in conditions.items():
            conds.setdefault(k, set()).update(v)
        ids.add(rule_id)

    def add(rt: str, rule: Rule, actions: list[str], path: str | None, condition: str) -> None:
        conditions: dict[str, set[str]] = {}
        principal = _principal(rules, rule, rt)
        if principal:
            conditions["iam:PassedToService"] = {principal}
        service = _via_service(rules, rule, rt)
        if service:
            conditions[VIA_SERVICE] = {f"{service}.${{Region}}.amazonaws.com"}
        scoped = path if rule.scope_to_argument else None
        for op in rule.operations:
            for action in actions:
                record(rt, op, action, condition, scoped, conditions, rule.id)

    for rule in rules.attribute_rules:
        actions = _expand_actions(rule.actions, catalog_actions)
        if not actions:
            warnings.append(f"rule {rule.id}: no actions in the catalog match {rule.actions}")
            continue
        matched = 0
        for rt in types:
            if _matches(rt.name, rule.exclude_resources):
                continue
            for attr in rt.attributes:
                leaf = attr.path.rsplit(".", 1)[-1]
                if attr.is_block or not (attr.optional or attr.required):
                    continue
                if rule.leaf_pattern.search(leaf):
                    add(rt.name, rule, actions, attr.path, attr.path.split(".", 1)[0])
                    matched += 1
        if not matched:
            warnings.append(f"rule {rule.id}: matched no resource arguments")

    for rule in rules.resource_rules:
        actions = _expand_actions(rule.actions, catalog_actions)
        if not actions:
            warnings.append(f"rule {rule.id}: no actions in the catalog match {rule.actions}")
            continue
        for name in rule.resources:
            rt = by_name.get(name)
            if rt is None:
                warnings.append(f"rule {rule.id}: resource {name} not in the provider schema")
                continue
            paths = {a.path for a in rt.attributes}
            for argument in rule.arguments:
                if argument not in paths:
                    warnings.append(f"rule {rule.id}: {name} has no argument {argument}")
                    continue
                add(name, rule, actions, argument, argument.split(".", 1)[0])

    if SLR_ACTION in catalog_actions:
        for service_name, names in rules.service_linked_roles:
            for name in names:
                if name not in by_name:
                    warnings.append(
                        f"service-linked role {service_name}: resource {name} not in schema"
                    )
                    continue
                record(
                    name,
                    Operation.CREATE,
                    SLR_ACTION,
                    "",
                    None,
                    {"iam:AWSServiceName": {service_name}},
                    "service-linked-role",
                )
    elif rules.service_linked_roles:
        warnings.append(f"{SLR_ACTION} is not in the catalog; service-linked roles skipped")

    specs = [
        PermissionSpec(
            resource_type=rt,
            operation=op,
            action=action,
            condition=condition,
            source=SOURCE,
            confidence=CONFIDENCE,
            detail="rules.yaml:" + ",".join(sorted(ids)),
            resource_from=",".join(sorted(paths)) or None,
            policy_conditions=tuple((k, tuple(sorted(v))) for k, v in sorted(conds.items())),
        )
        for (rt, op, action, condition), (paths, conds, ids) in sorted(grouped.items())
    ]

    return tuple(specs), tuple(warnings)


def _via_service(rules: Rules, rule: Rule, resource_type: str) -> str | None:
    if not rule.via_service:
        return None
    for glob, service in rules.kms_via_service:
        if fnmatch.fnmatchcase(resource_type, glob):
            return service
    return None


def _principal(rules: Rules, rule: Rule, resource_type: str) -> str | None:
    if isinstance(rule.passed_to_service, str):
        return rule.passed_to_service
    if rule.passed_to_service:
        for glob, principal in rules.passed_to_service:
            if fnmatch.fnmatchcase(resource_type, glob):
                return principal
    return None
