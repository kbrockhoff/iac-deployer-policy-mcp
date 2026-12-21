"""Integration benchmark (deppolicy-acr.16): prove generated policies are sufficient.

Fixtures may use hashicorp/aws, hashicorp/awscc or both (generate_policy covers every
ingested provider). awscc fixtures without a provider role_arn run the CloudFormation
handlers with the role's own credentials, so its policy must cover them too.

For each Terraform fixture: plan with the caller's session, generate the deployer
policy from that plan, create a temporary IAM role with only that policy, assume it,
and run plan, apply, refresh and destroy as the role. Access denials are collected from
the AWS provider's debug log and Terraform's error output. Cleanup always runs: if the
role cannot destroy the fixture, the caller's session does, then the role and its
policies are deleted.

Creates real (billable) resources; the CLI refuses without --apply.
"""

import json
import os
import re
import secrets
import shutil
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol

from iac_deployer_policy.capture import CaptureError, Runner, _entries, _fields, service_package
from iac_deployer_policy.db import PermissionStore, type_label
from iac_deployer_policy.policy import generate_policy

ROLE_PATH = "/deppolicy-bench/"
_DENIAL_CODES = re.compile(
    r"AccessDenied(?:Exception)?|UnauthorizedOperation|AuthorizationError(?:Exception)?|"
    r"UnauthorizedException|not authorized to perform|is not authorized",
    re.IGNORECASE,
)
_ACTION_IN_MESSAGE = re.compile(r"not authorized to perform:?\s*([a-z0-9-]+:[A-Za-z0-9*]+)")
# Cloud Control (hashicorp/awscc) runs CloudFormation handlers asynchronously: a handler's
# access denial arrives in a successful GetResourceRequestStatus response as a FAILED
# ProgressEvent with an AccessDenied (or InvalidCredentials) handler error code.
_HANDLER_DENIAL = re.compile(r'\\?"ErrorCode\\?"\s*:\s*\\?"(AccessDenied|InvalidCredentials)\\?"')
# Credentials and profile settings removed from the environment when running as the role.
_AWS_ENV = (
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_SECURITY_TOKEN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
)


class BenchmarkError(RuntimeError):
    """The benchmark could not run."""


@dataclass(frozen=True)
class Denial:
    step: str
    source: str  # "log" or "terraform"
    resource_type: str = ""
    sdk_call: str = ""
    action: str = ""
    status: int | None = None
    message: str = ""


def parse_log_denials(text: str, step: str) -> list[Denial]:
    """Access denials in a TF_LOG=DEBUG log: error responses whose body carries an
    authorization error code (or a body-less 403, e.g. S3 HEAD requests)."""
    denials = []
    for entry in _entries(text):
        if "HTTP Response Received" not in entry:
            continue
        fields = _fields(entry)
        status = fields.get("http.status_code", "")
        body = fields.get("http.response.body", "")
        if status == "200":
            denied = bool(_HANDLER_DENIAL.search(body))
        else:
            denied = status in ("400", "401", "403") and bool(
                _DENIAL_CODES.search(body) or (status == "403" and body in ("", '""'))
            )
        if not denied:
            continue
        service, _, operation = fields.get("rpc.method", "").rpartition("/")
        if fields.get("tf_resource_type"):
            resource = fields["tf_resource_type"]
        elif fields.get("tf_data_source_type"):
            resource = type_label("data_source", fields["tf_data_source_type"])
        elif fields.get("tf_ephemeral_resource_type"):
            resource = type_label("ephemeral", fields["tf_ephemeral_resource_type"])
        else:
            resource = ""
        action = _ACTION_IN_MESSAGE.search(body)
        denials.append(
            Denial(
                step=step,
                source="log",
                resource_type=resource,
                sdk_call=f"{service_package(service)}.{operation}" if operation else "",
                action=action.group(1) if action else "",
                status=int(status),
                message=body[:300],
            )
        )
    return denials


def parse_output_denials(output: str, step: str) -> list[Denial]:
    """Access denials reported in Terraform's error output."""
    denials = []
    for line in output.splitlines():
        if _DENIAL_CODES.search(line):
            action = _ACTION_IN_MESSAGE.search(line)
            denials.append(
                Denial(
                    step=step,
                    source="terraform",
                    action=action.group(1) if action else "",
                    message=line.strip()[:300],
                )
            )
    return denials


def trust_policy(caller_arn: str) -> dict[str, Any]:
    """Allow only the calling principal to assume the benchmark role."""
    parts = caller_arn.split(":")
    partition, account = parts[1], parts[4]
    resource = parts[5]
    if resource.startswith("assumed-role/"):
        role = resource.split("/")[1]
        principals = [
            f"arn:{partition}:iam::{account}:role/{role}",
            f"arn:{partition}:iam::{account}:role/*/{role}",
        ]
    else:
        principals = [caller_arn]
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
                "Action": "sts:AssumeRole",
                "Condition": {"ArnLike": {"aws:PrincipalArn": principals}},
            }
        ],
    }


class Account(Protocol):
    """The IAM/STS operations the benchmark needs (boto3 in production, fakes in tests)."""

    def caller_arn(self) -> str: ...
    def create_policy(self, name: str, document: dict[str, Any]) -> str: ...
    def create_role(self, name: str, trust: dict[str, Any], policy_arns: list[str]) -> str: ...
    def assume_role(self, role_arn: str, session_name: str) -> dict[str, str]: ...
    def delete_role(self, name: str, policy_arns: list[str]) -> None: ...
    def delete_policy(self, arn: str) -> None: ...


class Boto3Account:
    """Account backed by the caller's default boto3 session (AWS_PROFILE etc.)."""

    def __init__(self) -> None:
        try:
            import boto3
        except ImportError as exc:
            raise BenchmarkError("boto3 is required: install with the 'benchmark' extra") from exc
        self._session = boto3.Session()
        self._iam = self._session.client("iam")
        self._sts = self._session.client("sts")

    def caller_arn(self) -> str:
        return self._sts.get_caller_identity()["Arn"]

    def create_policy(self, name: str, document: dict[str, Any]) -> str:
        response = self._iam.create_policy(
            PolicyName=name, Path=ROLE_PATH, PolicyDocument=json.dumps(document)
        )
        return response["Policy"]["Arn"]

    def create_role(self, name: str, trust: dict[str, Any], policy_arns: list[str]) -> str:
        role = self._iam.create_role(
            RoleName=name,
            Path=ROLE_PATH,
            AssumeRolePolicyDocument=json.dumps(trust),
            MaxSessionDuration=3600,
            Description="Temporary deppolicy benchmark role",
        )["Role"]
        attached: list[str] = []
        try:
            for arn in policy_arns:
                self._iam.attach_role_policy(RoleName=name, PolicyArn=arn)
                attached.append(arn)
        except Exception:
            # Roll back so a partial setup cannot leak the role (or block deleting the
            # policies with DeleteConflict).
            for arn in attached:
                self._iam.detach_role_policy(RoleName=name, PolicyArn=arn)
            self._iam.delete_role(RoleName=name)
            raise
        return role["Arn"]

    def assume_role(self, role_arn: str, session_name: str) -> dict[str, str]:
        creds = self._sts.assume_role(
            RoleArn=role_arn, RoleSessionName=session_name, DurationSeconds=3600
        )["Credentials"]
        return {
            "AWS_ACCESS_KEY_ID": creds["AccessKeyId"],
            "AWS_SECRET_ACCESS_KEY": creds["SecretAccessKey"],
            "AWS_SESSION_TOKEN": creds["SessionToken"],
        }

    def delete_role(self, name: str, policy_arns: list[str]) -> None:
        for arn in policy_arns:
            self._iam.detach_role_policy(RoleName=name, PolicyArn=arn)
        self._iam.delete_role(RoleName=name)

    def delete_policy(self, arn: str) -> None:
        self._iam.delete_policy(PolicyArn=arn)


@dataclass
class BenchmarkResult:
    fixture: str
    passed: bool = False
    steps: list[str] = field(default_factory=list)
    denials: list[Denial] = field(default_factory=list)
    error: str = ""
    policy_documents: int = 0
    policy_sizes: list[int] = field(default_factory=list)
    review: list[dict[str, Any]] = field(default_factory=list)
    cleanup: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _role_env(region: str, credentials: dict[str, str]) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _AWS_ENV}
    env.update(credentials)
    env.update({"AWS_REGION": region, "AWS_DEFAULT_REGION": region})
    return env


def _assume_with_retry(
    account: Account, role_arn: str, session: str, attempts: int, delay: float
) -> dict[str, str]:
    """New roles take a few seconds to become assumable (IAM propagation)."""
    for attempt in range(1, attempts + 1):
        try:
            return account.assume_role(role_arn, session)
        except Exception:
            if attempt == attempts:
                raise
            time.sleep(delay)
    raise AssertionError("unreachable")


def run_benchmark(
    store: PermissionStore,
    fixture: Path,
    account: Account,
    *,
    region: str,
    workdir: Path | None = None,
    terraform: str = "terraform",
    propagation_attempts: int = 10,
    propagation_delay: float = 6.0,
) -> BenchmarkResult:
    if not (fixture / "main.tf").exists():
        raise BenchmarkError(f"{fixture} has no main.tf")
    result = BenchmarkResult(fixture=fixture.name)
    tmp = None if workdir else Path(tempfile.mkdtemp(prefix="deppolicy-bench-"))
    resources_remain = False
    try:
        work = workdir or tmp / fixture.name
        shutil.copytree(fixture, work, dirs_exist_ok=True)
        admin = Runner(fixture, work, terraform)
        caller = account.caller_arn()
        account_id = caller.split(":")[4]

        # 1. Plan as the caller and generate the policy from that plan.
        admin.run(["init", "-input=false", "-no-color"])
        admin.run(["plan", "-input=false", "-no-color", "-out=generate.tfplan"])
        plan = json.loads(admin.run(["show", "-json", "generate.tfplan"]))
        generated = generate_policy(store, plan_json=plan, account=account_id, region=region)
        documents = [p["document"] for p in generated["policies"]]
        result.policy_documents = len(documents)
        result.policy_sizes = [p["size"] for p in generated["policies"]]
        result.review = generated["review"]

        suffix = secrets.token_hex(3)
        name = f"deppolicy-bench-{fixture.name.replace('_', '-')}-{suffix}"[:64]
        policy_arns: list[str] = []
        role_created = destroyed = False
        try:
            # 2. Temporary role with only the generated policy.
            for i, document in enumerate(documents, start=1):
                policy_arns.append(account.create_policy(f"{name}-{i}", document))
            role_arn = account.create_role(name, trust_policy(caller), policy_arns)
            role_created = True
            creds = _assume_with_retry(
                account, role_arn, "deppolicy-bench", propagation_attempts, propagation_delay
            )
            role = Runner(fixture, work, terraform, env=_role_env(region, creds))

            # 3. Full lifecycle as the role.
            steps = [
                ("plan", ["plan", "-input=false", "-no-color", "-out=role.tfplan"]),
                ("apply", ["apply", "-input=false", "-no-color", "role.tfplan"]),
                ("refresh", ["plan", "-input=false", "-no-color"]),
                ("destroy", ["apply", "-destroy", "-auto-approve", "-input=false", "-no-color"]),
            ]
            for step, args in steps:
                log = work / f"{step}.log"
                try:
                    role.run(args, log=log)
                except CaptureError as exc:
                    result.error = f"{step}: {exc}"[:2000]
                    result.denials += parse_output_denials(str(exc), step)
                    raise
                finally:
                    if log.exists():
                        result.denials += parse_log_denials(
                            log.read_text("utf-8", errors="replace"), step
                        )
                result.steps.append(step)
                destroyed = step == "destroy"
        except CaptureError:
            pass  # recorded in result.error
        finally:
            # 4. Cleanup: resources first (as the caller if the role failed), then IAM.
            if not destroyed:
                try:
                    admin.run(["apply", "-destroy", "-auto-approve", "-input=false", "-no-color"])
                    result.cleanup.append("resources destroyed with the caller's session")
                except CaptureError as exc:
                    resources_remain = True
                    result.cleanup.append(
                        f"RESOURCES MAY REMAIN; Terraform state kept in {work}: {exc}"[:1000]
                    )
            try:
                if role_created:
                    account.delete_role(name, policy_arns)
                for arn in policy_arns:
                    account.delete_policy(arn)
                result.cleanup.append(f"deleted role {name} and {len(policy_arns)} policies")
            except Exception as exc:
                result.cleanup.append(f"IAM CLEANUP FAILED for {name}: {exc}"[:1000])
    finally:
        # Keep the Terraform state when resources may remain, so cleanup can be retried.
        if tmp is not None and not resources_remain:
            shutil.rmtree(tmp, ignore_errors=True)

    result.passed = (
        result.steps == ["plan", "apply", "refresh", "destroy"]
        and not result.denials
        and not result.error
    )
    return result
