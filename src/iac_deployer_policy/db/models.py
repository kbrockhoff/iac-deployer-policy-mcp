"""Value types used by the permissions database."""

import re
from dataclasses import dataclass
from enum import StrEnum
from functools import total_ordering


class Operation(StrEnum):
    """Atomic Terraform CRUD operation a permission is stored against."""

    READ = "read"
    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"


class Phase(StrEnum):
    """Terraform lifecycle phase a deployer runs."""

    PLAN = "plan"
    APPLY = "apply"
    DESTROY = "destroy"


LIFECYCLE_OPERATIONS: dict[Phase, frozenset[Operation]] = {
    Phase.PLAN: frozenset({Operation.READ}),
    Phase.APPLY: frozenset({Operation.READ, Operation.CREATE, Operation.UPDATE}),
    Phase.DESTROY: frozenset({Operation.READ, Operation.DELETE}),
}
"""Operations whose permissions a phase needs. Every phase refreshes state first."""


_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


@total_ordering
@dataclass(frozen=True)
class Version:
    """A provider release version, 'X.Y.Z' (a leading 'v' is accepted)."""

    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, text: str) -> "Version":
        match = _VERSION_RE.match(text.strip())
        if not match:
            raise ValueError(f"not a release version (expected X.Y.Z): {text!r}")
        return cls(*(int(part) for part in match.groups()))

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"

    def __lt__(self, other: "Version") -> bool:
        return (self.major, self.minor, self.patch) < (other.major, other.minor, other.patch)


@dataclass(frozen=True)
class Provider:
    name: str
    source: str
    cloud: str
    versions: tuple[Version, ...]
    """Ingested versions, oldest first."""


@dataclass(frozen=True)
class Permission:
    """One IAM action a resource type needs for one operation."""

    action: str
    """Fully qualified action, e.g. 's3:GetBucketPolicy'."""
    operation: Operation
    condition: str
    """Empty when always required; otherwise the argument path that triggers it."""
    arn_patterns: tuple[str, ...]
    """ARN patterns the action can be scoped to (override, else from the catalog)."""
    condition_keys: tuple[str, ...]
    sources: tuple[str, ...]
    sdk_calls: tuple[str, ...] = ()
    """SDK calls ('package.Operation') this action is derived from, if any."""
    confidence: str = "high"
    """'high', 'medium' or 'low': the best evidence behind the permission."""
    resource_from: tuple[str, ...] = ()
    """Argument paths whose values are the target ARN (for scoping Resource)."""
    policy_conditions: tuple[tuple[str, tuple[str, ...]], ...] = ()
    """IAM condition key -> values a policy should require, e.g.
    (('iam:AWSServiceName', ('ecs.amazonaws.com',)),)."""

    @property
    def required(self) -> bool:
        return self.condition == ""


class Resolution(StrEnum):
    """How an SDK call was turned into IAM actions."""

    OPERATION_MAP = "operation_map"
    """Catalog operation -> authorized actions (authoritative)."""
    SAME_NAME = "same_name"
    """No catalog operation; an action with the operation's name exists (low confidence)."""
    UNMAPPED = "unmapped"


@dataclass(frozen=True)
class SdkCallResolution:
    actions: tuple[str, ...]
    method: Resolution


@dataclass(frozen=True)
class SdkCall:
    """One SDK call a resource type makes for one operation."""

    package: str
    api_operation: str
    operation: Operation
    condition: str
    sites: tuple[str, ...]
    sources: tuple[str, ...]
    confidence: str = "high"
    """Best confidence among the call's sites."""

    @property
    def required(self) -> bool:
        return self.condition == ""


CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}


def best_confidence(*values: str) -> str:
    return max(values, key=lambda v: CONFIDENCE_RANK[v])


def worst_confidence(*values: str) -> str:
    return min(values, key=lambda v: CONFIDENCE_RANK[v])


KINDS = ("resource", "data_source", "ephemeral", "list", "action")
"""Kinds of Terraform resource types."""

_KIND_PREFIXES = {
    "data_source": "data.",
    "ephemeral": "ephemeral.",
    "list": "list.",  # list resources (terraform query)
    "action": "action.",  # actions invoked during apply
}


def type_label(kind: str, name: str) -> str:
    """Terraform-style label: 'aws_s3_bucket', 'data.aws_vpc', 'ephemeral.aws_kms_secrets'."""
    return _KIND_PREFIXES.get(kind, "") + name


def parse_type_label(label: str) -> tuple[str, str]:
    """(kind, name) from a label made by type_label."""
    for kind, prefix in _KIND_PREFIXES.items():
        if label.startswith(prefix):
            return kind, label.removeprefix(prefix)
    return "resource", label


MISSING_HANDLER = "the resource schema defines no such handler"
"""Skipped-permission reason for a CloudFormation handler an awscc operation invokes that
the provider's bundled resource schema lacks (stored as permission '<handler> handler'):
Cloud Control cannot run it, so the call fails unless the bundled schema is out of date,
and the permissions it needs are unknown."""
