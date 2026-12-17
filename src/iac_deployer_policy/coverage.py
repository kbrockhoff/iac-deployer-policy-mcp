"""Check an existing IAM policy against what a Terraform deployer needs (deppolicy-acr.13).

Requirements come from the same engine as generate_policy. The policy is evaluated the
way IAM evaluates identity policies for these purposes: an explicit Deny wins, then any
Allow; Action/NotAction patterns are case-insensitive wildcards and Resource/NotResource
patterns case-sensitive wildcards. Statement Conditions are not evaluated: an Allow with
a Condition counts as conditional coverage, a Deny with a Condition as a possible denial.

A policy resource pattern covers a required ARN pattern only if it matches everything the
required pattern can match (the required pattern's '*' is treated as literal text), so
'arn:aws:s3:::*' covers 'arn:aws:s3:::app-*' but not the reverse.
"""

import json
import re
from collections import Counter
from dataclasses import dataclass
from functools import cache
from typing import Any

from iac_deployer_policy.db import PermissionStore
from iac_deployer_policy.policy import Grant, PolicyInputError, _build

EXCESS_LIST_LIMIT = 200


@cache
def _pattern(text: str, case_sensitive: bool) -> re.Pattern:
    regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in text)
    return re.compile(f"^{regex}$", 0 if case_sensitive else re.IGNORECASE)


def _action_matches(pattern: str, action: str) -> bool:
    return bool(_pattern(pattern, False).match(action))


def _resource_covers(pattern: str, required: str) -> bool:
    """Does policy resource `pattern` match every ARN that `required` can match?"""
    return bool(_pattern(pattern, True).match(required))


def _resources_overlap(a: str, b: str) -> bool:
    """Could some ARN match both patterns? (approximation: either covers the other)"""
    return _resource_covers(a, b) or _resource_covers(b, a)


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    return [value] if isinstance(value, str) else list(value)


@dataclass(frozen=True)
class Statement:
    sid: str
    effect: str
    actions: tuple[str, ...]
    not_actions: tuple[str, ...]
    resources: tuple[str, ...]
    not_resources: tuple[str, ...]
    conditional: bool
    condition: str = ""
    """Canonical JSON of the statement's Condition block ('' when none)."""

    def matches_action(self, action: str) -> bool:
        if self.not_actions:
            return not any(_action_matches(p, action) for p in self.not_actions)
        return any(_action_matches(p, action) for p in self.actions)

    def covers_resource(self, required: str) -> bool:
        if self.not_resources:
            return not any(_resources_overlap(p, required) for p in self.not_resources)
        return any(_resource_covers(p, required) for p in self.resources)

    def touches_resource(self, required: str) -> bool:
        if self.not_resources:
            return not any(_resource_covers(p, required) for p in self.not_resources)
        return any(_resources_overlap(p, required) for p in self.resources)


def parse_policies(policy: Any) -> list[Statement]:
    """Statements from a policy document, a JSON string, or a list of either."""
    if isinstance(policy, str):
        try:
            policy = json.loads(policy)
        except ValueError as exc:
            raise PolicyInputError(f"policy is not JSON: {exc}") from None
    documents = policy if isinstance(policy, list) else [policy]
    statements: list[Statement] = []
    for d, doc in enumerate(documents, start=1):
        if isinstance(doc, str):
            doc = json.loads(doc)
        if not isinstance(doc, dict) or "Statement" not in doc:
            raise PolicyInputError(f"policy document {d} has no Statement")
        raw = doc["Statement"]
        for i, st in enumerate([raw] if isinstance(raw, dict) else raw, start=1):
            effect = st.get("Effect")
            if effect not in ("Allow", "Deny"):
                raise PolicyInputError(f"document {d} statement {i}: Effect must be Allow or Deny")
            if ("Action" in st) == ("NotAction" in st):
                raise PolicyInputError(
                    f"document {d} statement {i}: needs exactly one of Action or NotAction"
                )
            if ("Resource" in st) == ("NotResource" in st):
                raise PolicyInputError(
                    f"document {d} statement {i}: needs exactly one of Resource or NotResource"
                )
            statements.append(
                Statement(
                    sid=st.get("Sid") or f"document{d}.statement{i}",
                    effect=effect,
                    actions=tuple(_as_list(st.get("Action"))),
                    not_actions=tuple(_as_list(st.get("NotAction"))),
                    resources=tuple(_as_list(st.get("Resource"))),
                    not_resources=tuple(_as_list(st.get("NotResource"))),
                    conditional=bool(st.get("Condition")),
                    condition=json.dumps(st["Condition"], sort_keys=True)
                    if st.get("Condition")
                    else "",
                )
            )
    if not statements:
        raise PolicyInputError("policy has no statements")
    return statements


def _evaluate(grant: Grant, statements: list[Statement]) -> dict[str, Any]:
    """Coverage status of one required grant."""
    allows = [s for s in statements if s.effect == "Allow" and s.matches_action(grant.action)]
    denies = [s for s in statements if s.effect == "Deny" and s.matches_action(grant.action)]
    covered, conditional, uncovered, denied, broader = [], [], [], [], set()
    needed = json.dumps(grant.conditions, sort_keys=True) if grant.conditions else ""

    def effective(s: Statement) -> bool:
        """An Allow applies unconditionally for this grant when it has no Condition, or
        exactly the condition the grant itself requires (e.g. iam:PassedToService)."""
        return not s.conditional or (bool(needed) and s.condition == needed)

    for resource in sorted(grant.resources):
        blocking = [s.sid for s in denies if s.touches_resource(resource)]
        if blocking:
            denied.append({"resource": resource, "denied_by": sorted(blocking)})
            continue
        unconditional = [s for s in allows if effective(s) and s.covers_resource(resource)]
        if unconditional:
            covered.append(resource)
            for s in unconditional:
                granted = s.resources if not s.not_resources else ("NotResource",)
                if not any(_resource_covers(resource, g) for g in granted):
                    broader.add(f"{s.sid}: {', '.join(granted)}")
        elif any(s.covers_resource(resource) for s in allows):
            conditional.append(resource)
        else:
            uncovered.append(resource)

    if denied:
        status = "denied"
    elif uncovered:
        status = "partial" if covered or conditional else "missing"
    elif conditional:
        status = "conditional"
    else:
        status = "covered"
    result: dict[str, Any] = {
        "action": grant.action,
        "status": status,
        "required": grant.required,
        "resource_types": sorted(grant.resource_types),
        "phases": sorted(grant.phases),
    }
    if grant.conditions:
        result["needed_conditions"] = grant.conditions
    if uncovered:
        result["missing_resources"] = uncovered
    if conditional:
        result["conditional_resources"] = conditional
    if denied:
        result["denied"] = denied
    if broader and status == "covered":
        result["granted_on_broader_resources"] = sorted(broader)
    return result


def _excess(statements: list[Statement], required: set[str], catalog: list[str]) -> dict[str, Any]:
    """Actions the policy allows (wildcards expanded against the catalog) that no
    requirement needs."""
    allowed: set[str] = set()
    patterns = []
    for s in statements:
        if s.effect != "Allow":
            continue
        expanded = {a for a in catalog if s.matches_action(a)}
        allowed |= expanded
        for pattern in s.not_actions or s.actions:
            matched = {a for a in catalog if _action_matches(pattern, a)}
            unused = matched - required
            if s.not_actions:
                patterns.append(
                    {
                        "statement": s.sid,
                        "not_action": pattern,
                        "note": "NotAction allows every other action",
                    }
                )
            elif unused:
                patterns.append(
                    {
                        "statement": s.sid,
                        "pattern": pattern,
                        "expands_to": len(matched),
                        "required": len(matched & required),
                        "excess": len(unused),
                    }
                )
    excess = sorted(allowed - required)
    by_service = Counter(a.split(":", 1)[0] for a in excess)
    return {
        "total": len(excess),
        "by_service": dict(sorted(by_service.items())),
        "actions": excess[:EXCESS_LIST_LIMIT],
        "truncated": len(excess) > EXCESS_LIST_LIMIT,
        "patterns": sorted(patterns, key=lambda p: (p["statement"], json.dumps(p, sort_keys=True))),
    }


def check_policy_coverage(store: PermissionStore, policy: Any, **options: Any) -> dict[str, Any]:
    """Compare `policy` (document, JSON string or list of documents) with the permissions
    needed for the given resources. Options are generate_policy's inputs and scoping:
    resource_types, plan_json, hcl, provider, version, phases, include_conditional,
    partition, account, region, name_prefix."""
    statements = parse_policies(policy)
    options = {**options, "separate_phases": False}
    _, plans, meta = _build(store, **options)
    [plan] = plans.values()

    results = [_evaluate(g, statements) for _, g in sorted(plan.grants.items())]
    by_status: dict[str, list[dict[str, Any]]] = {}
    for r in results:
        by_status.setdefault(r["status"], []).append(r)

    cloud = next(p.cloud for p in store.list_providers() if p.name == meta["provider"])
    required_actions = {g.action for g in plan.grants.values()}
    excess = _excess(statements, required_actions, store.catalog_actions(cloud))
    over_scoped = [r for r in results if "granted_on_broader_resources" in r]

    return {
        "provider": meta["provider"],
        "version": meta["version"],
        "include_conditional": meta["include_conditional"],
        "summary": {
            "required_grants": len(results),
            "covered": len(by_status.get("covered", [])),
            "conditional": len(by_status.get("conditional", [])),
            "partial": len(by_status.get("partial", [])),
            "missing": len(by_status.get("missing", [])),
            "denied": len(by_status.get("denied", [])),
            "over_scoped": len(over_scoped),
            "excess_actions": excess["total"],
            "sufficient": not any(by_status.get(k) for k in ("missing", "partial", "denied")),
        },
        "missing": by_status.get("missing", []),
        "partial": by_status.get("partial", []),
        "denied": by_status.get("denied", []),
        "conditional": by_status.get("conditional", []),
        "over_scoped": over_scoped,
        "excess": excess,
        "review": meta["review"],
        "resource_types": meta["resource_types"],
        "unknown_resource_types": meta["unknown_resource_types"],
        "warnings": sorted(meta["warnings"]),
    }
