"""Least-privilege IAM policy generation for a Terraform deployer (deppolicy-acr.12).

Inputs are resource types, a Terraform plan (`terraform show -json`, inline or a file
path) or HCL source (inline, or a module directory read with its local modules).
Plans and HCL also say which arguments are set (so only the conditional actions they
trigger are included) and, for plans, the known values of arguments that name target
resources (e.g. kms_key_id), which become exact Resource ARNs.

Output is deterministic: the same inputs and database give byte-identical policies.
"""

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal

import hcl2

from iac_deployer_policy import arnmatch
from iac_deployer_policy.db import (
    LIFECYCLE_OPERATIONS,
    MISSING_HANDLER,
    Operation,
    Permission,
    Phase,
    Version,
    parse_type_label,
    type_label,
)
from iac_deployer_policy.db.store import NotFoundError, PermissionStore

MANAGED_POLICY_MAX_CHARS = 6144
"""IAM limit for a managed policy document, counted without whitespace."""
ROLE_MANAGED_POLICY_QUOTA = 10
"""Default number of managed policies attachable to one IAM role."""

Conditional = Literal["auto", "all", "none"]
SLR_ACTION = "iam:CreateServiceLinkedRole"
PASS_ROLE = "iam:PassRole"

_VAR = re.compile(r"\$\{([A-Za-z0-9]+)\}")


class PolicyInputError(ValueError):
    """The inputs cannot be turned into a policy."""


class _Unknown:
    """A value not known until apply (a reference or computed value)."""

    def __repr__(self) -> str:
        return "<unknown>"


UNKNOWN = _Unknown()


@dataclass
class ResourceUsage:
    """Everything the inputs say about one resource type."""

    kind: str
    name: str
    addresses: set[str] = field(default_factory=set)
    configs: list[dict[str, Any]] = field(default_factory=list)
    """Arguments written in each instance's configuration (references are UNKNOWN)."""
    values: list[dict[str, Any]] = field(default_factory=list)
    """Each instance's planned values (UNKNOWN until apply), aligned with configs."""
    befores: list[dict[str, Any]] = field(default_factory=list)
    """Prior state of instances the plan updates, replaces or deletes: arguments removed
    from the configuration still need their cleanup permissions."""
    plan_deletes: bool = False
    """Some instance is deleted (or replaced) by the plan, which happens during apply."""
    known_config: bool = False


# -- inputs ---------------------------------------------------------------------------------


def _usage(usages: dict, kind: str, name: str) -> ResourceUsage:
    return usages.setdefault((kind, name), ResourceUsage(kind, name))


def _from_types(usages: dict, resource_types: Iterable[str]) -> None:
    for rt in resource_types:
        _usage(usages, *parse_type_label(rt))


def _unknown_paths(value: Any, unknown: Any) -> Any:
    """Overlay a plan's after_unknown markers onto its after values."""
    if unknown is True:
        return UNKNOWN
    if isinstance(value, dict) and isinstance(unknown, dict):
        out = dict(value)
        for k, u in unknown.items():
            out[k] = _unknown_paths(value.get(k), u)
        return out
    if isinstance(value, list) and isinstance(unknown, list):
        return [
            _unknown_paths(v, unknown[i] if i < len(unknown) else False)
            for i, v in enumerate(value)
        ]
    return value


def _expression(expr: Any) -> Any:
    """A plan configuration expression as a value: constants as-is, references UNKNOWN,
    nested blocks (lists of expression maps) recursively."""
    if isinstance(expr, list):
        return [_expression(e) for e in expr]
    if isinstance(expr, dict):
        if "constant_value" in expr:
            return expr["constant_value"]
        if "references" in expr:
            return UNKNOWN
        return {k: _expression(v) for k, v in expr.items()}
    return expr


def _config_resources(plan: dict[str, Any]) -> list[dict[str, Any]]:
    """Every resource and data block in the plan's configuration, across modules, with
    module-qualified addresses (without instance keys)."""
    out: list[dict[str, Any]] = []

    def walk(module: dict[str, Any], prefix: str) -> None:
        for res in module.get("resources") or []:
            out.append({**res, "address": prefix + res["address"]})
        for name, call in (module.get("module_calls") or {}).items():
            walk(call.get("module") or {}, f"{prefix}module.{name}.")

    walk((plan.get("configuration") or {}).get("root_module") or {}, "")
    return out


def _config_expressions(plan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Address (without instance keys) -> configured arguments, across modules."""
    return {
        res["address"]: _expression(res.get("expressions") or {}) for res in _config_resources(plan)
    }


def _prior_state_values(plan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Address (without instance keys) -> values of resources read before planning
    (data sources read at plan time), across modules."""
    out: dict[str, dict[str, Any]] = {}

    def walk(module: dict[str, Any]) -> None:
        for res in module.get("resources") or []:
            out.setdefault(_INSTANCE_KEY.sub("", res["address"]), res.get("values") or {})
        for child in module.get("child_modules") or []:
            walk(child)

    walk(((plan.get("prior_state") or {}).get("values") or {}).get("root_module") or {})
    return out


_INSTANCE_KEY = re.compile(r"\[[^\]]*\]")


def _from_plan(usages: dict, plan: dict[str, Any], sources: dict[str, str]) -> list[str]:
    """Add the plan's resources of the given providers (name -> 'namespace/type' source,
    e.g. {'aws': 'hashicorp/aws'}); returns warnings for the others."""
    warnings = []
    suffixes = tuple(sources.values())
    prefixes = tuple(f"{name}_" for name in sources)
    changes = plan.get("resource_changes")
    if not isinstance(changes, list):
        raise PolicyInputError("plan_json has no resource_changes (use `terraform show -json`)")
    configured = _config_expressions(plan)
    seen: set[str] = set()
    for rc in changes:
        if not str(rc.get("provider_name", "")).endswith(suffixes):
            warnings.append(f"{rc.get('address')}: provider {rc.get('provider_name')} skipped")
            continue
        kind = "data_source" if rc.get("mode") == "data" else "resource"
        change = rc.get("change") or {}
        values = change.get("after")
        if values is None:
            values = change.get("before") or {}
        values = _unknown_paths(values, change.get("after_unknown") or {})
        if not isinstance(values, dict):
            values = {}
        address = rc.get("address", rc["type"])
        config = configured.get(_INSTANCE_KEY.sub("", address))
        if config is None:
            # No configuration section: fall back to planned values, where computed
            # attributes are UNKNOWN and so count as set (conservative).
            config = values
        usage = _usage(usages, kind, rc["type"])
        usage.addresses.add(address)
        usage.configs.append(config)
        usage.values.append(values)
        usage.known_config = True
        seen.add(_INSTANCE_KEY.sub("", address))
        actions = set(change.get("actions") or [])
        before = change.get("before")
        if actions & {"update", "delete"} and isinstance(before, dict):
            usage.befores.append(before)
        if "delete" in actions:
            usage.plan_deletes = True

    # Data sources read while planning are absent from resource_changes (only those
    # deferred to apply appear there); take them from the configuration instead.
    prior = _prior_state_values(plan)
    for res in _config_resources(plan):
        if res.get("mode") != "data" or res["address"] in seen:
            continue
        if not str(res.get("type", "")).startswith(prefixes):
            continue
        usage = _usage(usages, "data_source", res["type"])
        usage.addresses.add(res["address"])
        usage.configs.append(configured.get(res["address"], {}))
        usage.values.append(prior.get(res["address"], {}))
        usage.known_config = True
    return warnings


def _hcl_value(value: Any) -> Any:
    if isinstance(value, str):
        if "${" in value:
            return UNKNOWN
        if len(value) >= 2 and value[0] == value[-1] == '"':
            return value[1:-1]
        return value
    if isinstance(value, dict):
        return {k: _hcl_value(v) for k, v in value.items() if k != "__is_block__"}
    if isinstance(value, list):
        return [_hcl_value(v) for v in value]
    return value


PLANLESS_KINDS = frozenset({"ephemeral", "list", "action"})
"""Block kinds a `terraform show -json` plan does not contain; with a plan, HCL adds only
these (the plan's own resources are more precise than their unevaluated HCL)."""


def _from_hcl(
    usages: dict,
    text: str,
    source: str | None = None,
    kinds: frozenset[str] | None = None,
    address_prefix: str = "",
) -> dict[str, Any]:
    """Add the blocks of one HCL document (only `kinds` when given); returns the parsed
    document."""
    try:
        parsed = hcl2.loads(text)
    except Exception as exc:  # the parser raises several unrelated exception types
        where = f" {source}" if source else ""
        raise PolicyInputError(f"cannot parse HCL{where}: {exc}") from None
    blocks = (
        ("resource", "resource"),
        ("data", "data_source"),
        ("ephemeral", "ephemeral"),
        ("list", "list"),  # .tfquery.hcl
        ("action", "action"),
    )
    for block, kind in blocks:
        if kinds is not None and kind not in kinds:
            continue
        for entry in parsed.get(block) or []:
            for raw_type, instances in entry.items():
                rtype = _hcl_value(raw_type)
                usage = _usage(usages, kind, rtype)
                for raw_name, body in instances.items():
                    usage.addresses.add(
                        f"{address_prefix}{type_label(kind, rtype)}.{_hcl_value(raw_name)}"
                    )
                    config = _hcl_value(body)
                    usage.configs.append(config)
                    usage.values.append(config)
                    usage.known_config = True
    return parsed


HCL_FILE_PATTERNS = ("*.tf", "*.tfquery.hcl")
"""Files read from a module directory (configuration and terraform query files)."""


def _read_plan(path: str) -> dict[str, Any]:
    """Load a `terraform show -json` document from a file."""
    file = Path(path).expanduser()
    if not file.is_file():
        raise PolicyInputError(f"plan_path {path!r} is not a file")
    try:
        return json.loads(file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise PolicyInputError(f"plan_path {path!r} is not a JSON plan: {exc}") from None


def _from_hcl_dir(
    usages: dict, path: str, kinds: frozenset[str] | None = None, access: Any = None
) -> list[str]:
    """Add every block of a Terraform module directory and of the local modules it calls
    (sources starting with ./ or ../), recursively. Returns warnings for module calls
    whose source is not local (registry, git...), which are not read. The root module's
    backend and provider blocks, and its `terraform init` state, go to `access`."""
    root = Path(path).expanduser()
    if not root.is_dir():
        raise PolicyInputError(f"hcl_dir {path!r} is not a directory")
    warnings: list[str] = []
    # (directory, module address prefix, directories of the calls leading here). A
    # directory called twice is read twice, once per module address; a call back into
    # one of its own ancestors is a cycle and is skipped.
    pending: list[tuple[Path, str, frozenset[Path]]] = [(root.resolve(), "", frozenset())]
    while pending:
        directory, prefix, ancestors = pending.pop(0)
        if directory in ancestors:
            continue
        files = sorted({f for pattern in HCL_FILE_PATTERNS for f in directory.glob(pattern)})
        if not files:
            warnings.append(f"{prefix or 'hcl_dir'}: no Terraform files in {directory}")
        for file in files:
            try:
                text = file.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise PolicyInputError(f"cannot read {file}: {exc}") from None
            parsed = _from_hcl(usages, text, str(file), kinds, prefix)
            if access is not None and not prefix:
                access.add_hcl(parsed)
            for entry in parsed.get("module") or []:
                for raw_name, body in entry.items():
                    name = f"{prefix}module.{_hcl_value(raw_name)}"
                    source = _hcl_value((body or {}).get("source"))
                    shown = source if isinstance(source, str) else "?"
                    if isinstance(source, str) and source.startswith(("./", "../")):
                        pending.append(
                            ((directory / source).resolve(), f"{name}.", ancestors | {directory})
                        )
                    elif kinds is None:
                        warnings.append(
                            f"{name}: source {shown} is not a local directory and was not "
                            "read; pass plan_path to cover it"
                        )
                    else:  # the plan covers its resources, but not these block kinds
                        warnings.append(
                            f"{name}: source {shown} is not a local directory; its "
                            "ephemeral, list and action blocks (not in plans) were not "
                            "read; pass them as resource_types"
                        )
    if access is not None:
        access.add_init_state(root)
    return warnings


# -- argument inspection --------------------------------------------------------------------


def _is_set(value: Any) -> bool:
    return value is UNKNOWN or value not in (None, "", [], {}, False)


def _argument_set(config: dict[str, Any], argument: str) -> bool:
    if _is_set(config.get(argument)):
        return True
    return argument == "tags" and _is_set(config.get("tags_all"))


def _values_at(value: Any, path: list[str]) -> list[Any]:
    """Values at a dotted path, descending through nested blocks (lists of objects)."""
    if not path:
        # A list at the leaf (e.g. a set of ARNs) contributes each element.
        return list(value) if isinstance(value, list) else [value]
    if isinstance(value, list):
        return [v for item in value for v in _values_at(item, path)]
    if isinstance(value, dict):
        return _values_at(value.get(path[0]), path[1:])
    if value is UNKNOWN:
        return [UNKNOWN]
    return []


# -- policy assembly ------------------------------------------------------------------------


@dataclass(frozen=True)
class Scope:
    partition: str = "aws"
    account: str | None = None
    region: str | None = None
    name_prefix: str | None = None

    def arn(self, pattern: str) -> str:
        def sub(match: re.Match) -> str:
            var = match.group(1)
            if var == "Partition":
                return self.partition
            if var == "Region":
                return self.region or "*"
            if var == "Account":
                return self.account or "*"
            if self.name_prefix and (var.endswith("Name") or var.endswith("NameWithPath")):
                return f"{self.name_prefix}*"
            return "*"

        return _VAR.sub(sub, pattern)


@dataclass
class Grant:
    """One required action with the resources and conditions it is needed on, and why."""

    action: str
    conditions: dict[str, Any]
    resources: set[str] = field(default_factory=set)
    resource_types: set[str] = field(default_factory=set)
    phases: set[str] = field(default_factory=set)
    required: bool = False
    """True if any resource type needs it unconditionally (not just when an argument
    is set)."""


@dataclass
class _Plan:
    """Accumulates grants for one policy, keyed by (action, conditions json)."""

    grants: dict[tuple[str, str], Grant] = field(default_factory=dict)

    def add(
        self,
        action: str,
        resources: Iterable[str],
        conditions: dict,
        *,
        resource_type: str = "",
        phases: Iterable[str] = (),
        required: bool = False,
    ) -> None:
        key = (action, json.dumps(conditions, sort_keys=True))
        grant = self.grants.setdefault(key, Grant(action, conditions))
        grant.resources.update(resources)
        if resource_type:
            grant.resource_types.add(resource_type)
        grant.phases.update(phases)
        grant.required = grant.required or required


VIA_SERVICE = "kms:ViaService"


def _conditions(p: Permission, scope: "Scope", *, via_service: bool) -> dict[str, Any]:
    """IAM Condition block for a permission's policy_conditions.

    Templates like 'ec2.${Region}.amazonaws.com' get the scope's region (or '*').
    kms:ViaService is only kept when `via_service` is set: when the key ARN is unknown and
    the permission comes solely from rules (a service using the key on the deployer's
    behalf); a direct KMS call by the provider would be denied by it.
    """
    blocks: dict[str, dict[str, list[str]]] = {}
    for key, values in p.policy_conditions:
        if key == VIA_SERVICE and not via_service:
            continue
        resolved = sorted({scope.arn(v) for v in values})
        operator = "StringLike" if any("*" in v for v in resolved) else "StringEquals"
        blocks.setdefault(operator, {})[key] = resolved
    return dict(sorted(blocks.items()))


def _statements(plan: _Plan, action_wildcards: bool) -> list[dict[str, Any]]:
    grouped: dict[tuple[tuple[str, ...], str], set[str]] = {}
    for (action, conditions), grant in plan.grants.items():
        resources = ("*",) if "*" in grant.resources else tuple(sorted(grant.resources))
        grouped.setdefault((resources, conditions), set()).add(action)
    statements = []
    for (resources, conditions), actions in grouped.items():
        if action_wildcards:
            actions = {f"{a.split(':', 1)[0]}:*" for a in actions}
        statement: dict[str, Any] = {
            "Effect": "Allow",
            "Action": sorted(actions),
            "Resource": list(resources) if len(resources) > 1 else resources[0],
        }
        cond = json.loads(conditions)
        if cond:
            statement["Condition"] = cond
        statements.append(statement)
    statements.sort(key=lambda s: json.dumps(s, sort_keys=True))
    return statements


def _size(document: dict[str, Any]) -> int:
    return len(re.sub(r"\s", "", json.dumps(document, sort_keys=True)))


def _fit(statement: dict[str, Any]) -> list[dict[str, Any]]:
    """Split a statement that alone exceeds the size limit: by actions, then resources."""
    if _size({"Version": "2012-10-17", "Statement": [statement]}) <= MANAGED_POLICY_MAX_CHARS:
        return [statement]
    for key in ("Action", "Resource"):
        values = statement[key]
        if not isinstance(values, list) or len(values) < 2:
            continue
        middle = len(values) // 2
        pieces = []
        for half in (values[:middle], values[middle:]):
            # Action stays a list; a single Resource is written as a string.
            value = half[0] if key == "Resource" and len(half) == 1 else half
            pieces += _fit({**statement, key: value})
        return pieces
    return [statement]  # cannot be split further; reported by the caller


_SID_PLACEHOLDER = "Deployer000"


def _documents(statements: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Pack statements into as few documents as fit the managed policy size limit
    (first-fit decreasing; deterministic). Sids are counted while packing."""
    pieces = [{**piece, "Sid": _SID_PLACEHOLDER} for st in statements for piece in _fit(st)]
    pieces.sort(key=lambda st: (-_size(st), json.dumps(st, sort_keys=True)))
    bins: list[list[dict[str, Any]]] = []
    for statement in pieces:
        for bin_ in bins:
            if _size({"Version": "2012-10-17", "Statement": [*bin_, statement]}) <= (
                MANAGED_POLICY_MAX_CHARS
            ):
                bin_.append(statement)
                break
        else:
            bins.append([statement])
    documents = []
    for bin_ in bins:
        bin_.sort(key=lambda st: json.dumps(st, sort_keys=True))
        for i, statement in enumerate(bin_, start=1):
            statement["Sid"] = f"Deployer{i:03d}"
        documents.append({"Version": "2012-10-17", "Statement": bin_})
    return documents


AUTO_PROVIDER = "auto"


def _skipped_warning(
    store: PermissionStore,
    provider: str,
    name: str,
    kind: str,
    version: Version,
    label: str,
    usage: Any,
    groups: list[list[Phase]],
) -> list[str]:
    """A warning naming the permissions the provider's metadata lists for this resource
    type in the generated phases but that are not in the policy (awscc handler grants of
    a whole service, uncatalogued actions)."""
    operations = {op for group in groups for ph in group for op in _phase_ops(ph, usage)}
    if not operations:
        return []
    skipped = store.skipped_permissions(
        provider, name, sorted(operations), version=version, kind=kind
    )
    if not skipped:
        return []
    by_reason: dict[str, set[str]] = {}
    missing: set[str] = set()
    for _, permission, reason in skipped:
        if reason == MISSING_HANDLER:
            missing.add(permission.removesuffix(" handler"))
        else:
            by_reason.setdefault(reason, set()).add(permission)
    warnings = []
    if missing:
        handlers = ", ".join(sorted(missing))
        warnings.append(
            f"{label}: its Cloud Control calls invoke the CloudFormation {handlers} "
            f"handler{'s' if len(missing) > 1 else ''}, which the provider's resource schema "
            "does not define: the call fails unless that schema is out of date, and the "
            "permissions it needs are unknown"
        )
    if by_reason:
        listed = "; ".join(f"{', '.join(sorted(p))} ({r})" for r, p in sorted(by_reason.items()))
        warnings.append(
            f"{label}: its CloudFormation handlers also list {listed}; not included, so the "
            "policy may be insufficient. Grant what the handlers need separately"
        )
    return warnings


def _select_providers(providers: dict[str, Any], provider: str) -> list[str]:
    """Providers a policy draws on: one name, a comma-separated list, or 'auto' (every
    ingested provider)."""
    if provider.strip() == AUTO_PROVIDER:
        names = [name for name, p in providers.items() if p.versions]
        if not names:
            raise PolicyInputError("no provider has been ingested")
        return sorted(names)
    names = sorted({n.strip() for n in provider.split(",") if n.strip()})
    if not names:
        raise PolicyInputError("provider is empty")
    for name in names:
        if name not in providers or not providers[name].versions:
            raise PolicyInputError(f"unknown or empty provider {name!r}")
    return names


def _resolve_versions(
    providers: dict[str, Any], selected: list[str], version: str | None, used: list[str]
) -> dict[str, Version]:
    """Release per selected provider: the latest, overridden by `version`: '6.75.0' for
    the one provider whose resources are covered (`used`), or per provider,
    'aws=6.75.0,awscc=1.112.0'."""
    resolved = {name: providers[name].versions[-1] for name in selected}
    if not version:
        return resolved
    try:
        if "=" not in version:
            if len(used) != 1:
                raise PolicyInputError(
                    f"version {version!r} is ambiguous for providers {', '.join(used)}; "
                    "pass e.g. 'aws=6.75.0,awscc=1.112.0'"
                )
            resolved[used[0]] = Version.parse(version)
            return resolved
        for item in version.split(","):
            name, _, value = item.partition("=")
            name = name.strip()
            if name not in resolved:
                raise PolicyInputError(f"version for {name!r}, which is not a selected provider")
            resolved[name] = Version.parse(value.strip())
    except ValueError as exc:
        raise PolicyInputError(str(exc)) from None
    return resolved


def _route(resource_type: str, selected: list[str]) -> str | None:
    """The selected provider a resource type belongs to, by its '<provider>_' prefix (the
    longest match, so 'awscc_' resources are not taken for 'aws_')."""
    matches = [name for name in selected if resource_type.startswith(f"{name}_")]
    return max(matches, key=len) if matches else None


def _build(
    store: PermissionStore,
    *,
    resource_types: Iterable[str] = (),
    plan_json: dict[str, Any] | str | None = None,
    plan_path: str | None = None,
    hcl: str | None = None,
    hcl_dir: str | None = None,
    provider: str = AUTO_PROVIDER,
    version: str | None = None,
    phases: Iterable[str] = ("plan", "apply", "destroy"),
    separate_phases: bool = False,
    include_conditional: Conditional = "auto",
    partition: str = "aws",
    account: str | None = None,
    region: str | None = None,
    name_prefix: str | None = None,
    terraform_access: bool = True,
    **_ignored: Any,
) -> tuple[list[list[Phase]], dict[tuple, _Plan], dict[str, Any]]:
    """Parse inputs and collect the grants for each phase group.

    Returns (groups, plans by (section, phase group), metadata for the result). Sections
    are `terraform_access.SECTIONS`: the resources, and (with `terraform_access`) the
    state backend and assumed roles found in the configuration."""
    from iac_deployer_policy import terraform_access as tfa

    providers = {p.name: p for p in store.list_providers()}
    selected = _select_providers(providers, provider)
    if version and "=" in version:  # validate per-provider versions before parsing inputs
        _resolve_versions(providers, selected, version, selected)
    try:
        phase_list = sorted({Phase(p) for p in phases}, key=list(Phase).index)
    except ValueError as exc:
        raise PolicyInputError(f"{exc}; phases are plan, apply, destroy") from None
    if not phase_list:
        raise PolicyInputError("at least one phase is required")
    if include_conditional not in ("auto", "all", "none"):
        raise PolicyInputError("include_conditional must be auto, all or none")
    if account is not None and not re.fullmatch(r"\d{12}", account):
        raise PolicyInputError("account must be a 12-digit AWS account ID")

    if plan_json is not None and plan_path:
        raise PolicyInputError("give plan_json or plan_path, not both")
    if hcl and hcl_dir:
        raise PolicyInputError("give hcl or hcl_dir, not both")
    if plan_path:
        plan_json = _read_plan(plan_path)

    usages: dict[tuple[str, str], ResourceUsage] = {}
    warnings: list[str] = []
    access = tfa.AccessConfig(provider=",".join(selected))
    _from_types(usages, resource_types)
    if plan_json is not None:
        if isinstance(plan_json, str):
            try:
                plan_json = json.loads(plan_json)
            except ValueError as exc:
                raise PolicyInputError(f"plan_json is not JSON: {exc}") from None
        sources = {name: providers[name].source.split("/", 1)[1] for name in selected}
        warnings += _from_plan(usages, plan_json, sources)
        access.add_plan(plan_json, sources)
        if not hcl and not hcl_dir:
            warnings.append(
                "terraform show -json omits ephemeral resources (and does not cover actions or "
                "list resources); pass hcl or hcl_dir, or resource_types like "
                "'ephemeral.aws_secretsmanager_secret_version' or 'action.aws_lambda_invoke', "
                "to include them"
            )
    hcl_kinds = PLANLESS_KINDS if plan_json is not None else None
    if hcl:
        access.add_hcl(_from_hcl(usages, hcl, kinds=hcl_kinds))
    if hcl_dir:
        warnings += _from_hcl_dir(usages, hcl_dir, hcl_kinds, access)
    if not usages:
        raise PolicyInputError("give resource_types, plan_json, plan_path, hcl or hcl_dir")

    scope = Scope(partition, account, region, name_prefix)
    owners = {name: _aws_owned(name) for name in selected}
    routed = {key: _route(key[1], selected) for key in usages}
    used = sorted({name for name in routed.values() if name}) or list(selected)
    versions = _resolve_versions(providers, selected, version, used)
    groups = [[ph] for ph in phase_list] if separate_phases else [phase_list]
    review: dict[str, tuple[set[str], set[str]]] = {}
    unknown_types: list[str] = []
    analysed: list[dict[str, Any]] = []
    plans = {(tfa.RESOURCES, tuple(g)): _Plan() for g in groups}
    access.in_use = [name for name in used if name in tfa.PROVIDERS]
    modelled = terraform_access and bool(access.in_use)
    # awscc with a CloudFormation service role (provider role_arn): the Cloud Control API
    # runs the handlers as that role, so their permissions move to it.
    service_roles, every_config = tfa.service_roles(access) if modelled else ([], False)
    handler_sections = (
        ([tfa.SERVICE_ROLE] if every_config else [tfa.RESOURCES, tfa.SERVICE_ROLE])
        if service_roles
        else [tfa.RESOURCES]
    )

    for (kind, name), usage in sorted(usages.items()):
        label = type_label(kind, name)
        owner = routed[(kind, name)]
        if owner is None:
            unknown_types.append(label)
            continue
        try:
            perms = store.get_permissions(
                owner, name, list(Operation), version=versions[owner], kind=kind
            )
        except NotFoundError:
            unknown_types.append(label)
            continue
        owned = owners[owner]
        warnings += _skipped_warning(
            store, owner, name, kind, versions[owner], label, usage, groups
        )
        included = 0
        for p in _narrow_tagging(perms):
            if not _include(p, usage, include_conditional):
                continue
            resources, note = _resources(p, usage, scope)
            via_service = note is not None and set(p.sources) <= {"rule"}
            if resources != ["*"]:
                resources = sorted({*resources, *(scope.arn(a) for a in owned(p.action))})
            if note:
                actions, types = review.setdefault(note, (set(), set()))
                actions.add(p.action)
                types.add(label)
            sections = (
                handler_sections if set(p.sources) <= {tfa.HANDLER_SOURCE} else [tfa.RESOURCES]
            )
            for group in groups:
                phases = [ph for ph in group if p.operation in _phase_ops(ph, usage)]
                if phases:
                    for section in sections:
                        plans.setdefault((section, tuple(group)), _Plan()).add(
                            p.action,
                            resources,
                            _conditions(p, scope, via_service=via_service),
                            resource_type=label,
                            phases=[str(ph) for ph in phases],
                            required=p.required,
                        )
                    included += 1
        analysed.append(
            {
                "resource_type": label,
                "addresses": sorted(usage.addresses),
                "configuration_known": usage.known_config,
                "grants": included,
            }
        )

    if unknown_types and len(unknown_types) == len(usages):
        releases = ", ".join(f"{name} {versions[name]}" for name in selected)
        raise PolicyInputError(
            f"none of the resource types are in {releases}: {sorted(unknown_types)}"
        )

    principals = {"provider": [tfa.CALLER], "backend": [tfa.CALLER], "caller": [tfa.CALLER]}
    if modelled:
        reqs, principals, access_warnings = tfa.requirements(access, scope)
        warnings += access_warnings
        for req in reqs:
            if req.note:
                actions, types = review.setdefault(req.note, (set(), set()))
                actions.add(req.action)
                types.add(req.label)
            for group in groups:
                phases = [str(ph) for ph in group if str(ph) in req.phases]
                if phases:
                    plans.setdefault((req.section, tuple(group)), _Plan()).add(
                        req.action,
                        req.resources,
                        req.conditions,
                        resource_type=req.label,
                        phases=phases,
                        required=True,
                    )

    meta = {
        "provider": ",".join(used),
        "version": str(versions[used[0]]) if len(used) == 1 else None,
        "providers": {name: str(versions[name]) for name in used},
        "include_conditional": include_conditional,
        "principals": principals,
        "review": [
            {"reason": reason, "actions": sorted(actions), "resource_types": sorted(types)}
            for reason, (actions, types) in sorted(review.items())
        ],
        "resource_types": analysed,
        "unknown_resource_types": sorted(unknown_types),
        "warnings": warnings,
    }
    return groups, plans, meta


def generate_policy(store: PermissionStore, **options: Any) -> dict[str, Any]:
    """Build least-privilege deployer policies (see the module docstring).

    Options: resource_types, plan_json, plan_path, hcl, hcl_dir, provider, version,
    phases, separate_phases, include_conditional, partition, account, region,
    name_prefix, action_wildcards, terraform_access.

    Each policy says which principal it is for (`attach_to`, resolved in `principals`):
    `provider` (resource permissions: the role the provider runs as), `service_role`
    (awscc with a provider role_arn: the CloudFormation handler permissions, for the
    service role Cloud Control runs them as), `backend` (state backend: the backend's
    role) or `caller` (sts:AssumeRole: the identity running Terraform). Without assumed
    roles provider, backend and caller are all the caller.
    """
    from iac_deployer_policy import terraform_access as tfa

    groups, plans, meta = _build(store, **options)
    separate_phases = options.get("separate_phases", False)
    action_wildcards = options.get("action_wildcards", False)
    warnings: list[str] = meta.pop("warnings")
    policies = []
    for section, group in sorted(
        plans, key=lambda k: (tfa.SECTIONS.index(k[0]), groups.index(list(k[1])))
    ):
        plan = plans[(section, group)]
        if section != tfa.RESOURCES and not plan.grants:
            continue
        statements = _statements(plan, action_wildcards)
        docs = _documents(statements)
        base = "deployer" if section == tfa.RESOURCES else f"deployer-{section}"
        if separate_phases:
            base += "-" + "-".join(str(ph) for ph in group)
        for i, doc in enumerate(docs, start=1):
            if _size(doc) > MANAGED_POLICY_MAX_CHARS:  # only a lone unsplittable statement
                warnings.append(
                    f"{base}: a statement exceeds the {MANAGED_POLICY_MAX_CHARS}-character "
                    "managed policy limit and cannot be split"
                )
            policies.append(
                {
                    "name": base if len(docs) == 1 else f"{base}-{i}",
                    "phases": [str(ph) for ph in group],
                    "attach_to": tfa.ATTACH_TO[section],
                    "size": _size(doc),
                    "document": doc,
                }
            )

    # Policies for the same principal (one role when nothing is assumed) and phase group.
    roles: dict[tuple[str, ...], list[str]] = {}
    for name, targets in meta["principals"].items():
        for target in targets:
            roles.setdefault((target,), []).append(name)
    per_role = max(
        sum(
            1
            for p in policies
            if p["attach_to"] in attached and p["phases"] == [str(ph) for ph in group]
        )
        for attached in roles.values()
        for group in groups
    )
    if per_role > ROLE_MANAGED_POLICY_QUOTA:
        warnings.append(
            f"{per_role} policy documents exceed the default quota of "
            f"{ROLE_MANAGED_POLICY_QUOTA} managed policies per role; request a quota "
            "increase, use separate_phases, or split the configuration across roles"
        )

    return {
        "provider": meta["provider"],
        "version": meta["version"],
        "providers": meta["providers"],
        "include_conditional": meta["include_conditional"],
        "policies": policies,
        "principals": meta["principals"],
        "review": meta["review"],
        "resource_types": meta["resource_types"],
        "unknown_resource_types": meta["unknown_resource_types"],
        "warnings": sorted(warnings),
    }


_TAGGING = re.compile(r"Tag", re.IGNORECASE)


def _narrow_tagging(perms: list[Permission]) -> list[Permission]:
    """Scope generic tagging actions to the resources this resource type touches.

    Actions like ec2:CreateTags or rds:AddTagsToResource list every taggable resource
    type of their service (106 ARN patterns for EC2), which bloats and splits policies.
    A resource type can only tag what it otherwise works on, so keep the patterns its
    non-tagging actions also target (aws_ebs_volume: volume; aws_instance: instance,
    volume, network-interface... from RunInstances). If nothing overlaps, keep them all.
    """
    home = {
        a
        for p in perms
        if not _TAGGING.search(p.action.partition(":")[2])
        for a in p.arn_patterns
        if a != "*"
    }
    out = []
    for p in perms:
        if _TAGGING.search(p.action.partition(":")[2]) and len(p.arn_patterns) > 1:
            narrowed = tuple(a for a in p.arn_patterns if a in home)
            if narrowed:
                p = replace(p, arn_patterns=narrowed)
        out.append(p)
    return out


def _aws_owned(provider: str):
    """Extra ARN patterns for AWS-owned resources an action may target (rules.yaml)."""
    if provider != "aws":
        return lambda action: []
    from iac_deployer_policy.ingest.aws.rules import load_rules

    return load_rules().aws_owned_arns


def _phase_ops(phase: Phase, usage: ResourceUsage) -> frozenset[Operation]:
    """Operations a phase performs for a resource type: a plan's deletions and
    replacements run during apply, so they need delete permissions there too."""
    ops = LIFECYCLE_OPERATIONS[phase]
    if phase is Phase.APPLY and usage.plan_deletes:
        return ops | {Operation.DELETE}
    return ops


def _include(p: Permission, usage: ResourceUsage, mode: Conditional) -> bool:
    if p.required or mode == "all":
        return True
    if mode == "none":
        return False
    if not usage.known_config:  # auto without configuration: we cannot rule it out
        return True
    arguments = p.condition.split(",")
    if any(_argument_set(cfg, arg) for cfg in usage.configs for arg in arguments):
        return True
    # Arguments being removed by an update still need their cleanup calls.
    if any(_argument_set(before, arg) for before in usage.befores for arg in arguments):
        return True
    # Provider default_tags appear only in the planned tags_all (a known, non-empty map).
    return "tags" in arguments and any(
        isinstance(v.get(key), dict) and v[key]
        for v in usage.values
        for key in ("tags_all", "tags")
    )


def _is_target_arn(value: Any, p: Permission, scope: Scope) -> bool:
    """A known ARN the action can be scoped to: it must match one of the action's ARN
    patterns (an instance profile ARN is not a role ARN for iam:PassRole)."""
    if not (isinstance(value, str) and value.startswith("arn:")):
        return False
    if not p.arn_patterns:
        return True
    wildcard = Scope(partition="*")
    return any(arnmatch.covers(wildcard.arn(pattern), value) for pattern in p.arn_patterns)


def _resources(p: Permission, usage: ResourceUsage, scope: Scope) -> tuple[list[str], str | None]:
    """Resource ARNs for a permission, and a review note when scoping is approximate."""
    if p.action == SLR_ACTION:
        return [f"arn:{scope.partition}:iam::{scope.account or '*'}:role/aws-service-role/*"], None

    patterns = [scope.arn(a) for a in p.arn_patterns]
    if p.resource_from:
        known: set[str] = set()
        unknown = not usage.known_config
        for config, values in zip(usage.configs, usage.values, strict=True):
            for path in p.resource_from:
                keys = path.split(".")
                if not any(_is_set(v) for v in _values_at(config, keys)):
                    continue  # not configured on this instance: no target to scope
                # Every target (repeated nested blocks give several), preferring planned
                # values, which resolve references known at plan time.
                targets = _values_at(values, keys) or _values_at(config, keys)
                for value in targets:
                    if _is_target_arn(value, p, scope):
                        known.add(value)
                    elif _is_set(value):
                        unknown = True  # a reference, a name, or another kind of ARN
        if known and not unknown:
            return sorted(known), None
        if not known and not unknown:
            return patterns or ["*"], None  # target argument not configured anywhere
        fallback = patterns or ["*"]
        if p.action == PASS_ROLE and fallback == ["*"]:
            fallback = [f"arn:{scope.partition}:iam::{scope.account or '*'}:role/*"]
        return sorted(known | set(fallback)), (
            f"target from {', '.join(p.resource_from)} is not a known ARN; scoped to a pattern"
        )
    if not patterns:
        return ["*"], None  # the action does not support resource-level permissions
    return patterns, None
