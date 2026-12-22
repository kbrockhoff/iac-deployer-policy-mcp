"""Integration benchmark harness (deppolicy-acr.16), offline: fake IAM/STS and terraform."""

import json
from pathlib import Path
from typing import ClassVar

import pytest

from iac_deployer_policy import benchmark as bench
from iac_deployer_policy.capture import CaptureError
from iac_deployer_policy.ingest import cli

PROVIDER = "provider.terraform-provider-aws_v6.0.0_x5"
CALLER = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin_abc/user@example.com"


@pytest.fixture
def store(policy_store):
    return policy_store


def response(status, body, *, method="IAM/CreateRole", rtype="aws_iam_role"):
    return (
        f"2026-12-17T16:27:33.701-0600 [DEBUG] {PROVIDER}: HTTP Response Received: "
        f"http.status_code={status} http.response.body={json.dumps(body)}\n"
        f"  rpc.method={method} tf_rpc=ApplyResourceChange\n  tf_resource_type={rtype}"
    )


# -- parsing denials ---------------------------------------------------------------------------


def test_log_denials():
    log = "\n".join(
        [
            response(
                403,
                "<Error><Code>AccessDenied</Code><Message>User: x is not authorized "
                "to perform: iam:CreateRole on resource: y</Message></Error>",
            ),
            response(
                400,
                '{"__type":"UnauthorizedOperation"}',
                method="EC2/RunInstances",
                rtype="aws_instance",
            ),
            response(403, "", method="S3/HeadBucket", rtype="aws_s3_bucket"),
            response(404, "<Code>NoSuchEntity</Code>"),
            response(400, '{"__type":"ValidationException"}'),
        ]
    )
    denials = bench.parse_log_denials(log, "apply")
    assert [(d.resource_type, d.sdk_call, d.action, d.status) for d in denials] == [
        ("aws_iam_role", "iam.CreateRole", "iam:CreateRole", 403),
        ("aws_instance", "ec2.RunInstances", "", 400),
        ("aws_s3_bucket", "s3.HeadBucket", "", 403),
    ]


def test_cloud_control_handler_denials():
    """awscc: the handler's denial is a FAILED ProgressEvent in a 200 response."""

    def status(event):
        body = {"ProgressEvent": {"OperationStatus": "FAILED", "Operation": "CREATE", **event}}
        return response(
            200,
            json.dumps(body),
            method="CloudControl/GetResourceRequestStatus",
            rtype="awscc_logs_log_group",
        )

    log = "\n".join(
        [
            status(
                {
                    "ErrorCode": "AccessDenied",
                    "StatusMessage": "User: arn:aws:sts::1:assumed-role/r/s is not authorized "
                    "to perform: logs:CreateLogGroup on resource: x",
                }
            ),
            status({"ErrorCode": "AlreadyExists", "StatusMessage": "exists"}),
            response(
                200,
                '{"ProgressEvent":{"OperationStatus":"SUCCESS"}}',
                method="CloudControl/GetResourceRequestStatus",
            ),
        ]
    )
    [denial] = bench.parse_log_denials(log, "apply")
    assert (denial.resource_type, denial.sdk_call, denial.action, denial.status) == (
        "awscc_logs_log_group",
        "cloudcontrol.GetResourceRequestStatus",
        "logs:CreateLogGroup",
        200,
    )
    output = (
        "Error: AWS SDK Go Service Operation Incomplete\n  Waiting for Cloud Control API "
        "service CreateResource operation completion returned: waiter state transitioned to "
        "FAILED. StatusMessage: User: arn:aws:sts::1:assumed-role/r/s is not authorized to "
        "perform: logs:CreateLogGroup on resource: x. ErrorCode: AccessDenied\n"
    )
    [from_output] = bench.parse_output_denials(output, "apply")
    assert from_output.action == "logs:CreateLogGroup"


def test_output_denials():
    output = (
        "Error: creating IAM Role (x): operation error IAM: CreateRole, https response error "
        "StatusCode: 403, api error AccessDenied: User: arn:aws:sts::1:assumed-role/r/s is not "
        "authorized to perform: iam:CreateRole on resource: arn:aws:iam::1:role/x\n"
        "  with aws_iam_role.this,\n"
    )
    [denial] = bench.parse_output_denials(output, "apply")
    assert (denial.action, denial.source) == ("iam:CreateRole", "terraform")


@pytest.mark.parametrize(
    ("caller", "principals"),
    [
        (
            CALLER,
            [
                "arn:aws:iam::123456789012:role/AWSReservedSSO_Admin_abc",
                "arn:aws:iam::123456789012:role/*/AWSReservedSSO_Admin_abc",
            ],
        ),
        ("arn:aws:iam::123456789012:user/alice", ["arn:aws:iam::123456789012:user/alice"]),
    ],
)
def test_trust_policy(caller, principals):
    [statement] = bench.trust_policy(caller)["Statement"]
    assert statement["Principal"] == {"AWS": "arn:aws:iam::123456789012:root"}
    assert statement["Condition"] == {"ArnLike": {"aws:PrincipalArn": principals}}


# -- running the benchmark ----------------------------------------------------------------------


class FakeAccount:
    def __init__(self, fail_assume=0, fail_delete=False):
        self.calls = []
        self.policies = {}
        self.fail_assume = fail_assume
        self.fail_delete = fail_delete

    def caller_arn(self):
        return CALLER

    def create_policy(self, name, document):
        arn = f"arn:aws:iam::123456789012:policy/deppolicy-bench/{name}"
        self.policies[arn] = document
        self.calls.append(("create_policy", name))
        return arn

    def create_role(self, name, trust, policy_arns):
        self.calls.append(("create_role", name, tuple(policy_arns)))
        self.trust = trust
        return f"arn:aws:iam::123456789012:role/deppolicy-bench/{name}"

    def assume_role(self, role_arn, session_name):
        self.calls.append(("assume_role", role_arn))
        if self.fail_assume:
            self.fail_assume -= 1
            raise RuntimeError("not yet assumable")
        return {
            "AWS_ACCESS_KEY_ID": "ASIAFAKE",
            "AWS_SECRET_ACCESS_KEY": "s",
            "AWS_SESSION_TOKEN": "t",
        }

    def delete_role(self, name, policy_arns):
        self.calls.append(("delete_role", name))
        if self.fail_delete:
            raise RuntimeError("cannot delete")

    def delete_policy(self, arn):
        self.calls.append(("delete_policy", arn))


PLAN = {
    "resource_changes": [
        {
            "address": "aws_iam_role.this",
            "mode": "managed",
            "type": "aws_iam_role",
            "provider_name": "registry.terraform.io/hashicorp/aws",
            "change": {"actions": ["create"], "after": {}, "after_unknown": {}},
        }
    ],
    "configuration": {
        "root_module": {"resources": [{"address": "aws_iam_role.this", "expressions": {}}]}
    },
}


class FakeRunner:
    """Records terraform invocations; can fail or log a denial at a given step."""

    instances: ClassVar[list["FakeRunner"]] = []

    def __init__(self, fixture, workdir, terraform="terraform", env=None):
        self.workdir = Path(workdir)
        self.env = env
        self.commands = []
        FakeRunner.instances.append(self)

    def run(self, args, log=None):
        self.commands.append(args)
        if args[0] == "show":
            return json.dumps(PLAN)
        step = log.stem if log else None
        if log is not None:
            body = DENY.get(step)
            log.write_text(response(403, body) if body else "")
        if step and step in FAIL:
            raise CaptureError(FAIL[step])
        return ""


DENY: dict[str, str] = {}
FAIL: dict[str, str] = {}


@pytest.fixture
def fake(monkeypatch, tmp_path):
    FakeRunner.instances = []
    DENY.clear()
    FAIL.clear()
    monkeypatch.setattr(bench, "Runner", FakeRunner)
    monkeypatch.setenv("AWS_PROFILE", "dev-blue")
    fixture = tmp_path / "iam_role"
    fixture.mkdir()
    (fixture / "main.tf").write_text("# fixture\n")
    return fixture


def run(store, fixture, account):
    return bench.run_benchmark(
        store,
        fixture,
        account,
        region="us-east-1",
        workdir=fixture.parent / "work",
        propagation_delay=0,
    )


def test_pass(store, fake):
    account = FakeAccount(fail_assume=2)  # IAM propagation
    result = run(store, fake, account)
    assert result.passed, result
    assert result.steps == ["plan", "apply", "refresh", "destroy"]
    _admin, role = FakeRunner.instances
    assert role.env["AWS_ACCESS_KEY_ID"] == "ASIAFAKE"
    assert "AWS_PROFILE" not in role.env  # only the role's credentials
    assert role.env["AWS_REGION"] == "us-east-1"
    assert [c[0] for c in role.commands] == ["plan", "apply", "plan", "apply"]
    [document] = account.policies.values()
    assert "iam:CreateRole" in json.dumps(document)
    kinds = [c[0] for c in account.calls]
    assert kinds.count("assume_role") == 3
    assert kinds[-2:] == ["delete_role", "delete_policy"]
    assert result.cleanup == [f"deleted role {account.calls[1][1]} and 1 policies"]


def test_denial_fails_the_run(store, fake):
    DENY["apply"] = "<Code>AccessDenied</Code> not authorized to perform: iam:TagRole"
    result = run(store, fake, FakeAccount())
    assert not result.passed
    [denial] = result.denials
    assert (denial.step, denial.action) == ("apply", "iam:TagRole")


def test_failed_apply_is_destroyed_by_caller(store, fake):
    FAIL["apply"] = "Error: AccessDenied: not authorized to perform: iam:CreateRole"
    account = FakeAccount()
    result = run(store, fake, account)
    assert not result.passed
    assert result.steps == ["plan"]
    assert result.error.startswith("apply:")
    assert any(d.action == "iam:CreateRole" for d in result.denials)
    admin = FakeRunner.instances[0]
    assert admin.commands[-1][:3] == ["apply", "-destroy", "-auto-approve"]
    assert result.cleanup[0] == "resources destroyed with the caller's session"
    assert ("delete_role", account.calls[1][1]) in account.calls


def test_iam_cleanup_failure_reported(store, fake):
    result = run(store, fake, FakeAccount(fail_delete=True))
    assert any("IAM CLEANUP FAILED" in c for c in result.cleanup)


def test_missing_main_tf(store, tmp_path):
    with pytest.raises(bench.BenchmarkError):
        bench.run_benchmark(store, tmp_path, FakeAccount(), region="us-east-1")


def test_cli_refuses_without_apply(capsys, db_path, tmp_path):
    assert cli.main(["benchmark", str(tmp_path), "--db", str(db_path)]) == 2
    assert "--apply" in capsys.readouterr().err


def test_benchmark_fixtures_present():
    root = Path(__file__).parents[1] / "fixtures" / "terraform"
    expected = {
        "s3_bucket",
        "iam_role",
        "vpc_ec2",
        "lambda_function",
        "rds",
        "ecs",
        "cloudwatch",
        "kms",
        "sns_sqs",
        "dynamodb",
        "awscc_s3_bucket",
        "awscc_iam_role",
        "awscc_logs_log_group",
        "awscc_mixed",
    }
    assert expected <= {d.name for d in root.iterdir() if d.is_dir()}
