"""Permissions Terraform itself needs, beyond those of the resources it manages
(deppolicy-68s).

The AWS provider's resource permissions come from the database. Running Terraform also
needs access to the state backend and the right to assume the roles the configuration
names:

- ``backend "s3"``: list the bucket, read the state object (every phase) and write it
  (apply, destroy), including workspace states under ``workspace_key_prefix``. Locking
  goes through the ``.tflock`` object (``use_lockfile``) and/or a DynamoDB table
  (``dynamodb_table``). Plan locks too, so locking is needed in every phase.
  ``kms_key_id`` adds the KMS key. These are the permissions listed in Terraform's S3
  backend documentation.
- ``assume_role`` in ``provider "aws"`` (or ``provider "awscc"``) blocks and in the
  backend: ``sts:AssumeRole`` on the role, plus ``sts:TagSession`` /
  ``sts:SetSourceIdentity`` when session tags or a source identity are set.
  ``assume_role_with_web_identity`` needs no IAM permission (the role's trust policy
  authorises it), so it adds nothing.
- ``role_arn`` in ``provider "awscc"`` blocks (deppolicy-0o1): the CloudFormation service
  role the Cloud Control API runs the resource handlers as. The provider passes it on
  every Cloud Control call, so the provider's principal needs ``iam:PassRole`` on it
  (``iam:PassedToService`` cloudformation.amazonaws.com), and the handler permissions
  (provenance ``cfn_schema``) belong to the service role instead (section
  ``service-role``, attach_to ``service_role``).

These go to different principals. Resource permissions belong to the role the provider
runs as, backend permissions to the backend's role, and ``sts:AssumeRole`` to the
identity that runs Terraform. So they are kept in separate sections, each emitted as its
own policy with an ``attach_to`` hint.

Backend values come from the root module's HCL, overridden by
``.terraform/terraform.tfstate``, which records the effective configuration (including
``-backend-config`` values) after ``terraform init``. Provider configuration comes from
the plan when there is one, otherwise from the HCL.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from iac_deployer_policy.policy import UNKNOWN, Scope, _expression, _hcl_value, _is_set

RESOURCES = "resources"
SERVICE_ROLE = "service-role"
BACKEND = "backend"
ASSUME_ROLE = "assume-role"
SECTIONS = (RESOURCES, SERVICE_ROLE, BACKEND, ASSUME_ROLE)
"""Policy sections, in output order."""

ATTACH_TO = {
    RESOURCES: "provider",
    SERVICE_ROLE: "service_role",
    BACKEND: "backend",
    ASSUME_ROLE: "caller",
}
"""Which principal each section's policy is for (see `principals`)."""

PROVIDERS = frozenset({"aws", "awscc"})
"""Providers whose configuration (assume_role, backend) this module models."""
CLOUDFORMATION_SERVICE = "cloudformation.amazonaws.com"
PROVIDER_KEY = "__provider"
"""Key under which a collected provider configuration records its provider's name."""
HANDLER_SOURCE = "cfn_schema"

ALL = frozenset({"plan", "apply", "destroy"})
WRITE = frozenset({"apply", "destroy"})
DEFAULT_WORKSPACE_KEY_PREFIX = "env:"
CALLER = "caller"
UNKNOWN_ROLE = "unknown role"


@dataclass
class Requirement:
    section: str
    action: str
    resources: list[str]
    phases: frozenset[str]
    label: str
    note: str | None = None
    conditions: dict[str, Any] = field(default_factory=dict)


@dataclass
class AccessConfig:
    """What the inputs say about the backend and the provider's configurations."""

    provider: str = "aws"
    """The providers whose `provider` blocks are read, comma-separated ('aws',
    'aws,awscc')."""
    in_use: list[str] = field(default_factory=list)
    """Providers the policy covers resources of (default: all of `provider`). One without
    a configuration block runs as the caller."""
    backend_type: str | None = None
    backend: dict[str, Any] = field(default_factory=dict)
    providers: list[dict[str, Any]] = field(default_factory=list)
    """Provider configurations; each records its provider's name under PROVIDER_KEY."""
    module_providers: list[str] = field(default_factory=list)
    """Module-level provider configurations (from a plan) that assume roles."""
    plan_providers: bool = False
    """True when provider configurations came from a plan (HCL ones are then ignored)."""

    def add_hcl(self, parsed: dict[str, Any]) -> None:
        """Collect backend and provider blocks from one parsed root-module HCL file."""
        for block in parsed.get("terraform") or []:
            for entry in block.get("backend") or []:
                for raw_type, body in entry.items():
                    self.backend_type = _hcl_value(raw_type)
                    self.backend = _clean(_hcl_value(body))
        if self.plan_providers:
            return
        for entry in parsed.get("provider") or []:
            for raw_name, body in entry.items():
                name = _hcl_value(raw_name)
                if name in self.names:
                    self.providers.append({**_clean(_hcl_value(body)), PROVIDER_KEY: name})

    def add_init_state(self, directory: Path) -> None:
        """Overlay the backend configuration `terraform init` recorded, if any."""
        state = directory / ".terraform" / "terraform.tfstate"
        try:
            backend = json.loads(state.read_text(encoding="utf-8")).get("backend") or {}
        except (OSError, UnicodeDecodeError, ValueError):
            return
        if not backend.get("type"):
            return
        if backend["type"] != self.backend_type:
            self.backend = {}
        self.backend_type = backend["type"]
        for key, value in (backend.get("config") or {}).items():
            if value is not None:
                self.backend[key] = value

    @property
    def names(self) -> list[str]:
        return [n.strip() for n in self.provider.split(",") if n.strip()]

    def add_plan(self, plan: dict[str, Any], sources: dict[str, str] | str) -> None:
        """Collect the root module's provider configurations from a plan. `sources` maps
        provider names to their sources ('hashicorp/aws'); a lone source is for
        `provider`."""
        if isinstance(sources, str):
            sources = {self.provider: sources}
        configs = (plan.get("configuration") or {}).get("provider_config") or {}
        self.plan_providers = True
        self.providers = []
        for key, c in sorted(configs.items()):
            name = next(
                (
                    n
                    for n, source in sources.items()
                    if c.get("full_name", "").endswith(source) or c.get("name") == n
                ),
                None,
            )
            if name is None:
                continue
            expressions = _expression(c.get("expressions") or {})
            if ":" in key:  # module-level configurations are keyed "module.x:aws"
                if _blocks(expressions.get("assume_role")) or (
                    name == "awscc" and _is_set(expressions.get("role_arn"))
                ):
                    self.module_providers.append(key)
                continue
            self.providers.append({**expressions, "alias": c.get("alias"), PROVIDER_KEY: name})


def _clean(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items() if k != "__is_block__"}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return value


def _blocks(value: Any) -> list[dict[str, Any]]:
    """A nested block as a list of objects (HCL and plans give lists, init state an
    object)."""
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, dict)]
    return []


def _known(value: Any) -> str | None:
    return value if isinstance(value, str) and value and value is not UNKNOWN else None


def _assume(
    roles: list[dict[str, Any]],
    label: str,
    scope: Scope,
    web_identity: list[dict[str, Any]] | None = None,
) -> tuple[list[Requirement], str | None, list[str]]:
    """sts permissions for the first role of an assume_role chain (what the caller
    needs), the effective principal and warnings.

    The principal is the role that ends up running the operations: the last role of the
    chain, else the assume_role_with_web_identity role (which needs no identity-policy
    grant), else None (the caller). An unresolved role ARN is 'unknown role'."""
    chain = [r for r in roles if _is_set(r.get("role_arn"))]
    web = [r for r in web_identity or [] if _is_set(r.get("role_arn"))]
    warnings: list[str] = []
    if not chain:
        if web:
            return [], _known(web[0].get("role_arn")) or UNKNOWN_ROLE, []
        return [], None, []
    role = chain[0]
    arn = _known(role.get("role_arn"))
    resources = [arn] if arn else [f"arn:{scope.partition}:iam::{scope.account or '*'}:role/*"]
    note = None if arn else f"{label}: role_arn is not known; scoped to a pattern"
    reqs = [Requirement(ASSUME_ROLE, "sts:AssumeRole", resources, ALL, label, note)]
    if _is_set(role.get("tags")) or _is_set(role.get("transitive_tag_keys")):
        reqs.append(Requirement(ASSUME_ROLE, "sts:TagSession", resources, ALL, label, note))
    if _is_set(role.get("source_identity")):
        reqs.append(Requirement(ASSUME_ROLE, "sts:SetSourceIdentity", resources, ALL, label, note))
    if len(chain) > 1:
        warnings.append(
            f"{label}: role chaining; only the first role's sts:AssumeRole is granted to "
            "the caller, each later role must be assumable by the one before it"
        )
    if web:
        warnings.append(
            f"{label}: assume_role after assume_role_with_web_identity; the first "
            "sts:AssumeRole is needed by the web-identity role, not the caller"
        )
    return reqs, _known(chain[-1].get("role_arn")) or UNKNOWN_ROLE, warnings


def _s3_backend(cfg: dict[str, Any], scope: Scope) -> list[Requirement]:
    label = "terraform.backend.s3"
    p = scope.partition
    bucket = _known(cfg.get("bucket"))
    key = _known(cfg.get("key"))
    bucket_arn = f"arn:{p}:s3:::{bucket or '*'}"
    bucket_note = (
        None
        if bucket
        else f"{label}: bucket is not known (partial backend configuration?); run "
        "terraform init so .terraform/terraform.tfstate records it"
    )
    if key:
        raw_prefix = cfg.get("workspace_key_prefix")
        if raw_prefix is None:
            workspaces = f"{bucket_arn}/{DEFAULT_WORKSPACE_KEY_PREFIX}/*/{key}"
        elif _known(raw_prefix):
            workspaces = f"{bucket_arn}/{raw_prefix}/*/{key}"
        else:  # empty ("<workspace>/<key>") or unknown: any prefix and workspace
            workspaces = f"{bucket_arn}/*/{key}"
        states = [f"{bucket_arn}/{key}", workspaces]
        key_note = bucket_note
    else:
        states = [f"{bucket_arn}/*"]
        key_note = bucket_note or f"{label}: key is not known; scoped to the whole bucket"

    reqs = [
        Requirement(BACKEND, "s3:ListBucket", [bucket_arn], ALL, label, bucket_note),
        Requirement(BACKEND, "s3:GetObject", states, ALL, label, key_note),
        Requirement(BACKEND, "s3:PutObject", states, WRITE, label, key_note),
    ]
    if cfg.get("use_lockfile") is True or cfg.get("use_lockfile") is UNKNOWN:
        locks = [f"{s}.tflock" for s in states] if key else states
        for action in ("s3:GetObject", "s3:PutObject", "s3:DeleteObject"):
            reqs.append(Requirement(BACKEND, action, locks, ALL, label, key_note))
    if _is_set(cfg.get("dynamodb_table")):
        table = _known(cfg.get("dynamodb_table"))
        region = _known(cfg.get("region")) or scope.region or "*"
        # The lock table may live in another account than the deployment: any account.
        table_arn = f"arn:{p}:dynamodb:{region}:*:table/{table or '*'}"
        note = None if table else f"{label}: dynamodb_table is not known; scoped to a pattern"
        for action in (
            "dynamodb:DescribeTable",
            "dynamodb:GetItem",
            "dynamodb:PutItem",
            "dynamodb:DeleteItem",
        ):
            reqs.append(Requirement(BACKEND, action, [table_arn], ALL, label, note))
    if _is_set(cfg.get("kms_key_id")):
        key_id = _known(cfg.get("kms_key_id"))
        if key_id and key_id.startswith("arn:") and ":key/" in key_id:
            kms, note = [key_id], None
        else:
            region = _known(cfg.get("region")) or scope.region or "*"
            kms = [f"arn:{p}:kms:{region}:*:key/*"]
            note = f"{label}: kms_key_id is not a key ARN; scoped to a pattern"
        for action in ("kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"):
            reqs.append(Requirement(BACKEND, action, kms, ALL, label, note))
    return reqs


def service_roles(cfg: AccessConfig) -> tuple[list[str], bool]:
    """CloudFormation service roles of the awscc provider configurations (role_arn; an
    unresolved one is 'unknown role'), and whether every configuration sets one.

    Resources cannot be told apart by provider configuration, so handler permissions go
    to the service role only when every configuration passes one."""
    if "awscc" not in (cfg.in_use or cfg.names):
        return [], False
    awscc = [p for p in cfg.providers if p.get(PROVIDER_KEY) == "awscc"]
    roles = [_known(p.get("role_arn")) or UNKNOWN_ROLE for p in awscc if _is_set(p.get("role_arn"))]
    every = bool(awscc) and len(roles) == len(awscc)
    return sorted(set(roles)), every


def _pass_service_role(provider: dict[str, Any], label: str, scope: Scope) -> list[Requirement]:
    """iam:PassRole on an awscc provider's CloudFormation service role (role_arn)."""
    if not _is_set(provider.get("role_arn")):
        return []
    arn = _known(provider.get("role_arn"))
    resources = [arn] if arn else [f"arn:{scope.partition}:iam::{scope.account or '*'}:role/*"]
    note = None if arn else f"{label}: role_arn is not known; scoped to a pattern"
    conditions = {"StringEquals": {"iam:PassedToService": [CLOUDFORMATION_SERVICE]}}
    return [Requirement(RESOURCES, "iam:PassRole", resources, ALL, label, note, conditions)]


def requirements(
    cfg: AccessConfig, scope: Scope
) -> tuple[list[Requirement], dict[str, list[str]], list[str]]:
    """Requirements, principals (section attach_to -> role ARNs, or 'caller') and
    warnings."""
    reqs: list[Requirement] = []
    warnings: list[str] = []
    provider_roles: list[str] = []
    in_use = cfg.in_use or cfg.names
    configured = [p for p in cfg.providers if p.get(PROVIDER_KEY, cfg.names[0]) in in_use]
    for provider in configured:
        alias = _known(provider.get("alias"))
        kind = provider.get(PROVIDER_KEY, cfg.names[0])
        name = f"provider.{kind}{'.' + alias if alias else ''}"
        label = f"{name}.assume_role"
        if kind == "awscc":
            reqs += _pass_service_role(provider, f"{name}.role_arn", scope)
        found, principal, warns = _assume(
            _blocks(provider.get("assume_role")),
            label,
            scope,
            _blocks(provider.get("assume_role_with_web_identity")),
        )
        reqs += found
        warnings += warns
        provider_roles.append(principal or CALLER)
    if any(n not in {p.get(PROVIDER_KEY, cfg.names[0]) for p in configured} for n in in_use):
        provider_roles.append(CALLER)  # a provider without a configuration block
    for key in cfg.module_providers:
        warnings.append(
            f"provider {key}: assume_role or role_arn in a module's provider configuration "
            "is not covered; grant its sts:AssumeRole / iam:PassRole separately"
        )
    if len(in_use) > 1 and len(set(provider_roles)) > 1:
        warnings.append(
            f"providers {', '.join(in_use)} run as different principals; the deployer "
            "policy covers all of their resources and goes on each (generate one policy per "
            "provider to separate them)"
        )
    cfn_roles, every = service_roles(cfg)
    if cfn_roles and not every:
        warnings.append(
            "provider.awscc: only some configurations set role_arn; the handler "
            "permissions are granted both to the provider's principal and to the service "
            "role"
        )
    if cfn_roles:
        warnings.append(
            "provider.awscc.role_arn: the service role must trust "
            f"{CLOUDFORMATION_SERVICE} (sts:AssumeRole) to run the resource handlers"
        )

    backend_roles = [CALLER]
    if cfg.backend_type == "s3":
        reqs += _s3_backend(cfg.backend, scope)
        roles = _blocks(cfg.backend.get("assume_role"))
        if not roles and _is_set(cfg.backend.get("role_arn")):  # deprecated form
            roles = [{"role_arn": cfg.backend["role_arn"]}]
        found, principal, warns = _assume(
            roles,
            "terraform.backend.s3.assume_role",
            scope,
            _blocks(cfg.backend.get("assume_role_with_web_identity")),
        )
        reqs += found
        warnings += warns
        if principal:
            backend_roles = [principal]
    elif cfg.backend_type and cfg.backend_type not in ("local", "remote", "cloud"):
        warnings.append(
            f"backend {cfg.backend_type!r}: its permissions are not modelled; grant state "
            "access separately"
        )

    principals = {
        "provider": sorted(set(provider_roles)),
        "backend": backend_roles,
        "caller": [CALLER],
    }
    if cfn_roles:
        principals["service_role"] = cfn_roles
    return reqs, principals, warnings
