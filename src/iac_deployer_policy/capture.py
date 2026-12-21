"""Empirical SDK call capture (deppolicy-acr.15).

Runs a Terraform fixture through apply (create), an optional update apply, a refresh
plan and destroy under the caller's active AWS session with TF_LOG=DEBUG. The AWS
provider logs every SDK request with the API operation and the resource type that made
it; those observed calls are compared with the statically derived SDK calls, and can be
recorded as `empirical` evidence (which ingest never removes).

The debug log is used instead of an iamlive proxy: it attributes each call to a resource
type and lifecycle step and records SDK operations (not just IAM actions), matching the
database's SDK call model one to one.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from iac_deployer_policy.db import Operation, PermissionStore, Version, type_label

SOURCE = "empirical"
_ENTRY_START = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
_FIELD = re.compile(r'([A-Za-z_][\w.]*)=("(?:[^"\\]|\\.)*"|\S*)')
_PROVIDER_VERSION = re.compile(r"terraform-provider-aws_v(\d+\.\d+\.\d+)")

# Plugin RPCs that only read; ApplyResourceChange is attributed per step.
_READ_RPCS = {
    "ReadResource",
    "ReadDataSource",
    "PlanResourceChange",
    "ImportResourceState",
    "OpenEphemeralResource",
    "RenewEphemeralResource",
    "CloseEphemeralResource",
    "ListResource",
}


class CaptureError(RuntimeError):
    """A capture step failed."""


@dataclass(frozen=True)
class LoggedCall:
    """One SDK request found in a Terraform debug log."""

    rpc: str
    kind: str  # "resource", "data_source" or "ephemeral"
    resource_type: str
    package: str
    api_operation: str
    status: int | None = None


@dataclass(frozen=True)
class ObservedCall:
    kind: str
    resource_type: str
    operation: Operation
    package: str
    api_operation: str
    status: int | None = None


def _entries(text: str) -> Iterator[str]:
    """Log entries, joining continuation lines (multi-line values) to their entry."""
    current: list[str] = []
    for line in text.splitlines():
        if _ENTRY_START.match(line) and current:
            yield "\n".join(current)
            current = []
        current.append(line)
    if current:
        yield "\n".join(current)


def _fields(entry: str) -> dict[str, str]:
    out = {}
    for key, value in _FIELD.findall(entry):
        if value.startswith('"') and value.endswith('"') and len(value) >= 2:
            value = value[1:-1]
        out.setdefault(key, value)
    return out


def service_package(service_id: str) -> str:
    """SDK service ID ('Elastic Load Balancing v2') -> Go SDK v2 package name."""
    return re.sub(r"[\s\-]", "", service_id).lower()


def parse_log(text: str) -> tuple[list[LoggedCall], str | None]:
    """SDK requests attributed to a resource type, and the provider version in the log.

    Requests are taken from 'HTTP Request Sent' entries; the status comes from the
    matching 'HTTP Response Received' entry (same invocation id) when present.
    """
    version = None
    requests: dict[str, dict[str, str]] = {}
    order: list[str] = []
    statuses: dict[str, int] = {}
    for n, entry in enumerate(_entries(text)):
        if version is None and (m := _PROVIDER_VERSION.search(entry)):
            version = m.group(1)
        if "HTTP Request Sent" not in entry and "HTTP Response Received" not in entry:
            continue
        fields = _fields(entry)
        key = fields.get("http.request.header.amz_sdk_invocation_id") or f"entry-{n}"
        if "HTTP Request Sent" in entry:
            if key not in requests:
                order.append(key)
            requests[key] = fields
        elif fields.get("http.status_code", "").isdigit():
            statuses[key] = int(fields["http.status_code"])
            requests.setdefault(key, fields)
            if key not in order:
                order.append(key)

    calls = []
    for key in order:
        fields = requests[key]
        method = fields.get("rpc.method", "")
        service, _, operation = method.rpartition("/")
        if fields.get("tf_resource_type"):
            kind, rtype = "resource", fields["tf_resource_type"]
        elif fields.get("tf_data_source_type"):
            kind, rtype = "data_source", fields["tf_data_source_type"]
        elif fields.get("tf_ephemeral_resource_type"):
            kind, rtype = "ephemeral", fields["tf_ephemeral_resource_type"]
        elif fields.get("tf_list_resource_type"):
            kind, rtype = "list", fields["tf_list_resource_type"]
        elif fields.get("tf_action_type"):
            kind, rtype = "action", fields["tf_action_type"]
        else:
            continue  # provider configuration (e.g. sts GetCallerIdentity)
        if not service or not operation:
            continue
        calls.append(
            LoggedCall(
                rpc=fields.get("tf_rpc", ""),
                kind=kind,
                resource_type=rtype,
                package=service_package(service),
                api_operation=operation,
                status=statuses.get(key),
            )
        )
    return calls, version


_ACTION_OPS = {"create": Operation.CREATE, "update": Operation.UPDATE, "delete": Operation.DELETE}


def plan_operations(plan: dict[str, Any]) -> dict[tuple[str, str], set[Operation]]:
    """(kind, resource type) -> operations its changes in a `terraform show -json` plan
    perform (a replacement is both delete and create)."""
    out: dict[tuple[str, str], set[Operation]] = {}
    for rc in plan.get("resource_changes") or []:
        kind = "data_source" if rc.get("mode") == "data" else "resource"
        ops = {
            _ACTION_OPS[a] for a in (rc.get("change") or {}).get("actions", []) if a in _ACTION_OPS
        }
        if ops:
            out.setdefault((kind, rc["type"]), set()).update(ops)
    return out


def attribute(
    calls: Iterable[LoggedCall],
    step_operations: dict[tuple[str, str], set[Operation]],
    default: Operation | None = None,
) -> list[ObservedCall]:
    """Assign each logged call to CRUD operations: read RPCs are reads; an apply's calls
    belong to the operations that step planned for the resource type (or `default`)."""
    observed = []
    for c in calls:
        if c.rpc in _READ_RPCS:
            ops = {Operation.READ}
        elif c.rpc == "InvokeAction":
            ops = {Operation.UPDATE}
        elif c.rpc == "ApplyResourceChange":
            ops = step_operations.get((c.kind, c.resource_type)) or (
                {default} if default else set()
            )
        else:
            ops = set()
        for op in sorted(ops):
            observed.append(
                ObservedCall(c.kind, c.resource_type, op, c.package, c.api_operation, c.status)
            )
    return observed


# -- comparison and recording --------------------------------------------------------------


@dataclass
class TypeReport:
    kind: str
    resource_type: str
    confirmed: set[tuple[str, str, str]] = field(default_factory=set)
    """(operation, package, api) observed and already known from source analysis."""
    missing_from_analysis: set[tuple[str, str, str]] = field(default_factory=set)
    """Observed but not in the database: corrections."""
    not_observed: set[tuple[str, str, str, str]] = field(default_factory=set)
    """(operation, package, api, condition) in the database but not seen in this run."""
    unknown_type: bool = False


def compare(
    store: PermissionStore,
    observed: Iterable[ObservedCall],
    *,
    provider: str = "aws",
    version: Version | None = None,
    operations: Iterable[Operation] = tuple(Operation),
) -> list[TypeReport]:
    """Compare observed calls with the database's SDK calls for the exercised operations."""
    by_type: dict[tuple[str, str], set[tuple[str, str, str]]] = {}
    for o in observed:
        by_type.setdefault((o.kind, o.resource_type), set()).add(
            (str(o.operation), o.package, o.api_operation)
        )
    exercised = list(operations)
    reports = []
    for (kind, rtype), seen in sorted(by_type.items()):
        report = TypeReport(kind, rtype)
        try:
            known_calls = store.get_sdk_calls(
                provider, rtype, exercised, version=version, kind=kind
            )
        except LookupError:
            report.unknown_type = True
            report.missing_from_analysis = seen
            reports.append(report)
            continue
        known = {(str(c.operation), c.package, c.api_operation): c for c in known_calls}
        report.confirmed = seen & known.keys()
        report.missing_from_analysis = seen - known.keys()
        report.not_observed = {
            (op, pkg, api, known[(op, pkg, api)].condition)
            for (op, pkg, api) in known.keys() - seen
            if Operation(op) in {o.operation for o in observed if o.resource_type == rtype}
        }
        reports.append(report)
    return reports


def _observed_key(o: ObservedCall) -> tuple:
    return (o.kind, o.resource_type, o.operation, o.package, o.api_operation)


def record(
    store: PermissionStore,
    observed: Iterable[ObservedCall],
    *,
    run_label: str,
    provider: str = "aws",
    version: Version,
) -> tuple[int, list[str]]:
    """Write observed calls as empirical SDK call evidence. Returns (calls written,
    resource types skipped because the database does not have them)."""
    written, skipped = 0, set()
    # The same call seen with different HTTP statuses is one piece of evidence.
    unique = {_observed_key(o): o for o in observed}
    with store.transaction():
        for _, o in sorted(unique.items()):
            try:
                store.add_sdk_call(
                    provider,
                    o.resource_type,
                    o.operation,
                    o.package,
                    o.api_operation,
                    since=version,
                    source=SOURCE,
                    confidence="high",
                    detail=run_label,
                    kind=o.kind,
                )
            except LookupError:
                skipped.add(type_label(o.kind, o.resource_type))
                continue
            written += 1
    return written, sorted(skipped)


def report_dict(reports: list[TypeReport]) -> dict[str, Any]:
    def calls(items):
        return [".".join(x[1:3]) + f" ({x[0]})" for x in sorted(items)]

    return {
        "resource_types": [
            {
                "resource_type": type_label(r.kind, r.resource_type),
                "unknown_type": r.unknown_type,
                "confirmed": calls(r.confirmed),
                "missing_from_analysis": calls(r.missing_from_analysis),
                "not_observed": [
                    f"{pkg}.{api} ({op})" + (f" [if {cond}]" if cond else "")
                    for op, pkg, api, cond in sorted(r.not_observed)
                ],
            }
            for r in reports
        ],
        "summary": {
            "confirmed": sum(len(r.confirmed) for r in reports),
            "missing_from_analysis": sum(len(r.missing_from_analysis) for r in reports),
            "not_observed": sum(len(r.not_observed) for r in reports),
        },
    }


# -- running a fixture -----------------------------------------------------------------------


@dataclass
class Step:
    name: str
    args: list[str]
    default_operation: Operation | None
    plan_first: bool = True


def fixture_steps(fixture: Path) -> list[Step]:
    """create (apply), update (apply update.tfvars, if present), refresh (plan), destroy."""
    steps = [Step("create", ["apply"], Operation.CREATE)]
    if (fixture / "update.tfvars").exists():
        steps.append(Step("update", ["apply", "-var-file=update.tfvars"], Operation.UPDATE))
    steps.append(Step("refresh", ["plan"], None, plan_first=False))
    steps.append(Step("destroy", ["apply", "-destroy"], Operation.DELETE))
    return steps


class Runner:
    """Runs terraform in a working copy of a fixture with debug logging."""

    def __init__(
        self,
        fixture: Path,
        workdir: Path,
        terraform: str = "terraform",
        env: dict[str, str] | None = None,
    ) -> None:
        self.fixture = fixture
        self.workdir = workdir
        self.terraform = terraform
        self.env = env  # full environment to use instead of os.environ

    def run(self, args: list[str], log: Path | None = None) -> str:
        base = self.env if self.env is not None else os.environ
        env = {**base, "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1"}
        if log:
            env.update({"TF_LOG": "DEBUG", "TF_LOG_PATH": str(log)})
        done = subprocess.run(
            [self.terraform, *args],
            cwd=self.workdir,
            env=env,
            capture_output=True,
            text=True,
            timeout=3600,
        )
        if done.returncode != 0:
            raise CaptureError(f"terraform {' '.join(args)} failed:\n{done.stderr.strip()}")
        return done.stdout


def run_fixture(runner: Runner) -> tuple[list[ObservedCall], str | None, list[str]]:
    """Run every step; always attempt destroy. Returns (observed calls, provider version,
    step names completed)."""
    shutil.copytree(runner.fixture, runner.workdir, dirs_exist_ok=True)
    runner.run(["init", "-input=false", "-no-color"])
    observed: list[ObservedCall] = []
    version = None
    done: list[str] = []
    steps = fixture_steps(runner.fixture)
    destroyed = False
    try:
        for step in steps:
            log = runner.workdir / f"{step.name}.log"
            extra = step.args[1:]
            if step.plan_first:
                planfile = f"{step.name}.tfplan"
                runner.run(["plan", "-input=false", "-no-color", f"-out={planfile}", *extra])
                plan = json.loads(runner.run(["show", "-json", planfile]))
                runner.run(["apply", "-input=false", "-no-color", planfile], log=log)
                ops = plan_operations(plan)
            else:
                runner.run(["plan", "-input=false", "-no-color", *extra], log=log)
                ops = {}
            calls, logged_version = parse_log(log.read_text("utf-8", errors="replace"))
            version = version or logged_version
            observed += attribute(calls, ops, step.default_operation)
            done.append(step.name)
            destroyed = destroyed or step.name == "destroy"
    finally:
        if not destroyed:
            # Best effort cleanup after a failed step; the original error propagates.
            try:
                runner.run(["apply", "-destroy", "-auto-approve", "-input=false", "-no-color"])
            except CaptureError as cleanup:
                raise CaptureError(
                    f"cleanup destroy failed; resources may remain in {runner.workdir}: {cleanup}"
                ) from None
    return observed, version, done


def capture(
    store: PermissionStore,
    fixture: Path,
    *,
    write: bool = False,
    keep_dir: Path | None = None,
    terraform: str = "terraform",
    provider: str = "aws",
) -> dict[str, Any]:
    """Run a fixture against the active AWS session, compare, and optionally record."""
    if not (fixture / "main.tf").exists():
        raise CaptureError(f"{fixture} has no main.tf")
    # Capture reads the hashicorp/aws provider's SDK log; refuse before creating anything
    # for fixtures it cannot attribute (e.g. hashicorp/awscc only: use benchmark).
    configuration = "".join(p.read_text() for p in sorted(fixture.glob("*.tf")))
    if not re.search(rf'^\s*(resource|data)\s+"{provider}_', configuration, re.MULTILINE):
        raise CaptureError(
            f"{fixture} has no {provider}_* resources; capture supports only hashicorp/"
            f"{provider} (benchmark covers hashicorp/awscc)"
        )
    tmp = None if keep_dir else Path(tempfile.mkdtemp(prefix="deppolicy-capture-"))
    workdir = keep_dir or tmp / fixture.name
    keep = keep_dir is not None
    try:
        observed, logged_version, steps = run_fixture(Runner(fixture, workdir, terraform))
    except CaptureError as exc:
        # If cleanup failed, keep the Terraform state so it can be destroyed by hand.
        keep = keep or "cleanup destroy failed" in str(exc)
        raise
    finally:
        if tmp is not None and not keep:
            shutil.rmtree(tmp, ignore_errors=True)
    version = Version.parse(logged_version) if logged_version else store.latest_version(provider)
    if version is None:
        raise CaptureError(f"no {provider} release in the database")
    exercised = sorted({o.operation for o in observed})
    reports = compare(store, observed, provider=provider, version=version, operations=exercised)
    result = report_dict(reports)
    result.update({"fixture": fixture.name, "provider_version": str(version), "steps": steps})
    if write:
        label = f"capture:{fixture.name}"
        result["recorded"], result["skipped_types"] = record(
            store, observed, run_label=label, provider=provider, version=version
        )
    return result


__all__ = [
    "CaptureError",
    "LoggedCall",
    "ObservedCall",
    "attribute",
    "capture",
    "compare",
    "parse_log",
    "plan_operations",
    "record",
    "service_package",
]
