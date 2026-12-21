"""Empirical SDK call capture (deppolicy-acr.15). No AWS access: synthetic debug logs
in the AWS provider's real format and a fake terraform runner."""

import json
from pathlib import Path

import pytest
from test_source_analysis import BASE, V1, Adapter

from iac_deployer_policy import capture as cap
from iac_deployer_policy.db import Operation, PermissionStore, Phase, connect
from iac_deployer_policy.ingest import cli
from iac_deployer_policy.ingest.runner import ingest

PROVIDER = "provider.terraform-provider-aws_v6.0.0_x5"


def request(rpc, op, *, rtype=None, dtype=None, invocation="inv-1", service_quoted=False):
    method = f'"{op}"' if service_quoted else op
    lines = [
        f"2026-12-17T16:27:33.601-0600 [DEBUG] {PROVIDER}: HTTP Request Sent: "
        f"@caller=tf_logger.go:52 aws.region=us-east-1 "
        f"http.request.header.amz_sdk_invocation_id={invocation} "
        'http.request.body="{\\n  \\"Name\\": \\"x\\"\\n}" tf_aws.sdk=aws-sdk-go-v2',
        # Fields continue on following lines, as in real logs.
        f"  tf_rpc={rpc} rpc.system.name=aws-api",
        f"  rpc.method={method}",
    ]
    if rtype:
        lines.append(f"  tf_resource_type={rtype}")
    if dtype:
        lines.append(f"  tf_data_source_type={dtype}")
    return "\n".join(lines)


def response(invocation, status):
    return (
        f"2026-12-17T16:27:33.701-0600 [DEBUG] {PROVIDER}: HTTP Response Received: "
        f"http.request.header.amz_sdk_invocation_id={invocation} http.status_code={status}"
    )


LOG = "\n".join(
    [
        "2026-12-17T16:27:30.000-0600 [INFO]  Terraform version: 1.16.5",
        request("ConfigureProvider", "STS/GetCallerIdentity", invocation="cfg"),
        request("ReadDataSource", "S3/HeadBucket", dtype="aws_s3_bucket", invocation="a"),
        response("a", 200),
        request("ApplyResourceChange", "IAM/CreateRole", rtype="aws_iam_role", invocation="b"),
        response("b", 200),
        request("ApplyResourceChange", "IAM/TagRole", rtype="aws_iam_role", invocation="c"),
        response("c", 403),
        request("ReadResource", "IAM/GetRole", rtype="aws_iam_role", invocation="d"),
        request(
            "ApplyResourceChange",
            "Elastic Load Balancing v2/CreateLoadBalancer",
            rtype="aws_lb",
            invocation="e",
            service_quoted=True,
        ),
    ]
)


# -- parsing -----------------------------------------------------------------------------------


def test_parse_log():
    calls, version = cap.parse_log(LOG)
    assert version == "6.0.0"
    assert [
        (c.rpc, c.kind, c.resource_type, c.package, c.api_operation, c.status) for c in calls
    ] == [
        ("ReadDataSource", "data_source", "aws_s3_bucket", "s3", "HeadBucket", 200),
        ("ApplyResourceChange", "resource", "aws_iam_role", "iam", "CreateRole", 200),
        ("ApplyResourceChange", "resource", "aws_iam_role", "iam", "TagRole", 403),
        ("ReadResource", "resource", "aws_iam_role", "iam", "GetRole", None),
        (
            "ApplyResourceChange",
            "resource",
            "aws_lb",
            "elasticloadbalancingv2",
            "CreateLoadBalancer",
            None,
        ),
    ]


@pytest.mark.parametrize(
    ("service_id", "package"),
    [
        ("S3", "s3"),
        ("Elastic Load Balancing v2", "elasticloadbalancingv2"),
        ("CloudWatch Logs", "cloudwatchlogs"),
        ("ACM PCA", "acmpca"),
        ("SFN", "sfn"),
    ],
)
def test_service_package(service_id, package):
    assert cap.service_package(service_id) == package


def test_plan_operations():
    plan = {
        "resource_changes": [
            {"type": "aws_iam_role", "mode": "managed", "change": {"actions": ["create"]}},
            {
                "type": "aws_s3_bucket",
                "mode": "managed",
                "change": {"actions": ["delete", "create"]},
            },
            {"type": "aws_vpc", "mode": "data", "change": {"actions": ["read"]}},
            {"type": "aws_lb", "mode": "managed", "change": {"actions": ["no-op"]}},
        ]
    }
    assert cap.plan_operations(plan) == {
        ("resource", "aws_iam_role"): {Operation.CREATE},
        ("resource", "aws_s3_bucket"): {Operation.CREATE, Operation.DELETE},
    }


def test_attribute():
    calls, _ = cap.parse_log(LOG)
    observed = cap.attribute(
        calls, {("resource", "aws_iam_role"): {Operation.UPDATE}}, Operation.CREATE
    )
    by = {(o.resource_type, o.api_operation): o.operation for o in observed}
    assert by[("aws_s3_bucket", "HeadBucket")] is Operation.READ
    assert by[("aws_iam_role", "GetRole")] is Operation.READ
    assert by[("aws_iam_role", "CreateRole")] is Operation.UPDATE  # step's planned op
    assert by[("aws_lb", "CreateLoadBalancer")] is Operation.CREATE  # default


# -- comparison and recording --------------------------------------------------------------------


@pytest.fixture
def ingested(empty_store):
    ingest(empty_store, Adapter(BASE))
    return empty_store


def observed(*items):
    return [cap.ObservedCall(k, rt, op, pkg, api) for k, rt, op, pkg, api in items]


def test_compare(ingested):
    seen = observed(
        ("resource", "aws_iam_role", Operation.READ, "iam", "GetRole"),
        ("resource", "aws_iam_role", Operation.CREATE, "iam", "CreateRole"),
        ("resource", "aws_iam_role", Operation.CREATE, "iam", "PutRolePolicy"),
        ("resource", "aws_unknown", Operation.READ, "x", "Y"),
    )
    reports = cap.compare(ingested, seen, operations=[Operation.READ, Operation.CREATE])
    result = cap.report_dict(reports)
    role = next(r for r in result["resource_types"] if r["resource_type"] == "aws_iam_role")
    assert role["confirmed"] == ["iam.CreateRole (create)", "iam.GetRole (read)"]
    assert role["missing_from_analysis"] == ["iam.PutRolePolicy (create)"]
    unknown = next(r for r in result["resource_types"] if r["resource_type"] == "aws_unknown")
    assert unknown["unknown_type"] is True
    assert result["summary"] == {"confirmed": 2, "missing_from_analysis": 2, "not_observed": 0}


def test_compare_reports_not_observed(ingested):
    seen = observed(
        ("resource", "aws_iam_role", Operation.READ, "iam", "GetRole"),
        ("resource", "aws_iam_role", Operation.UPDATE, "iam", "UpdateRole"),
    )
    [report] = cap.compare(ingested, seen, operations=[Operation.READ, Operation.UPDATE])
    assert report.not_observed == {("update", "iam", "TagRole", "tags")}


def test_record_corrections_survive_ingest(ingested):
    seen = observed(
        ("resource", "aws_iam_role", Operation.CREATE, "iam", "PutRolePolicy"),
        ("resource", "aws_iam_role", Operation.READ, "iam", "GetRole"),
    )
    assert cap.record(ingested, seen, run_label="capture:iam_role", version=V1) == (2, [])
    calls = {c.api_operation: c for c in ingested.get_sdk_calls("aws", "aws_iam_role", Phase.APPLY)}
    assert calls["PutRolePolicy"].sources == ("empirical",)
    assert calls["GetRole"].sources == ("empirical", "source_analysis")
    result = ingest(ingested, Adapter(BASE))  # re-ingest keeps empirical evidence
    assert result.sdk_calls_removed == []
    again = {c.api_operation for c in ingested.get_sdk_calls("aws", "aws_iam_role", Phase.APPLY)}
    assert "PutRolePolicy" in again


# -- running fixtures with a fake terraform ------------------------------------------------------


class FakeRunner(cap.Runner):
    """Plays a fixture: writes debug logs for apply/plan steps and returns plan JSON."""

    def __init__(self, fixture, workdir, fail_on=None):
        super().__init__(fixture, workdir)
        self.commands = []
        self.fail_on = fail_on

    def run(self, args, log=None):
        self.commands.append(args)
        if self.fail_on and self.fail_on in args:
            raise cap.CaptureError(f"boom on {self.fail_on}")
        if args[0] == "show":
            name = Path(args[-1]).stem
            actions = {"create": ["create"], "update": ["update"], "destroy": ["delete"]}[name]
            return json.dumps(
                {
                    "resource_changes": [
                        {"type": "aws_iam_role", "mode": "managed", "change": {"actions": actions}}
                    ]
                }
            )
        if log is not None:
            step = log.stem
            api = {
                "create": "IAM/CreateRole",
                "update": "IAM/UpdateRole",
                "destroy": "IAM/DeleteRole",
                "refresh": "IAM/GetRole",
            }[step]
            rpc = "ReadResource" if step == "refresh" else "ApplyResourceChange"
            log.write_text(request(rpc, api, rtype="aws_iam_role", invocation=step))
        return ""


@pytest.fixture
def fixture_dir(tmp_path):
    d = tmp_path / "iam_role"
    d.mkdir()
    (d / "main.tf").write_text('# fixture\nresource "aws_iam_role" "this" {}\n')
    (d / "update.tfvars").write_text('description = "x"\n')
    return d


def test_run_fixture(fixture_dir, tmp_path):
    runner = FakeRunner(fixture_dir, tmp_path / "work")
    observed_calls, version, steps = cap.run_fixture(runner)
    assert steps == ["create", "update", "refresh", "destroy"]
    assert version == "6.0.0"
    assert {(o.operation, o.api_operation) for o in observed_calls} == {
        (Operation.CREATE, "CreateRole"),
        (Operation.UPDATE, "UpdateRole"),
        (Operation.READ, "GetRole"),
        (Operation.DELETE, "DeleteRole"),
    }
    assert [
        "plan",
        "-input=false",
        "-no-color",
        "-out=update.tfplan",
        "-var-file=update.tfvars",
    ] in runner.commands
    assert [
        "plan",
        "-input=false",
        "-no-color",
        "-out=destroy.tfplan",
        "-destroy",
    ] in runner.commands


def test_failure_still_destroys(fixture_dir, tmp_path):
    runner = FakeRunner(fixture_dir, tmp_path / "work", fail_on="-var-file=update.tfvars")
    with pytest.raises(cap.CaptureError, match="boom"):
        cap.run_fixture(runner)
    assert runner.commands[-1][:3] == ["apply", "-destroy", "-auto-approve"]


def test_capture_end_to_end(ingested, fixture_dir, tmp_path, monkeypatch):
    monkeypatch.setattr(
        cap, "Runner", lambda fixture, workdir, terraform: FakeRunner(fixture, workdir)
    )
    result = cap.capture(ingested, fixture_dir, write=True)
    assert result["fixture"] == "iam_role"
    assert result["provider_version"] == "6.0.0"
    role = result["resource_types"][0]
    assert "iam.CreateRole (create)" in role["confirmed"]
    assert "iam.DeleteRole (delete)" in role["missing_from_analysis"]
    assert result["recorded"] == 4


# -- CLI -------------------------------------------------------------------------------------------


def test_cli_capture_refuses_without_apply(fixture_dir, capsys, db_path):
    assert cli.main(["capture", str(fixture_dir), "--db", str(db_path)]) == 2
    err = capsys.readouterr().err
    assert "create, update, refresh, destroy" in err and "--apply" in err


def test_cli_capture_log(tmp_path, capsys, db_path):
    store = PermissionStore(connect(db_path))
    ingest(store, Adapter(BASE))
    store.close()
    log = tmp_path / "tf.log"
    log.write_text(LOG)
    args = ["capture-log", str(log), "--operation", "create", "--db", str(db_path)]
    assert cli.main(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["confirmed"] >= 2  # CreateRole, GetRole, HeadBucket
    assert cli.main([*args, "--write", "--label", "manual-run"]) == 0
    written = json.loads(capsys.readouterr().out)
    assert (written["recorded"], written["skipped_types"]) == (4, ["aws_lb"])


def test_capture_refuses_fixtures_without_the_provider(tmp_path, ingested):
    fixture = tmp_path / "awscc_only"
    fixture.mkdir()
    (fixture / "main.tf").write_text('resource "awscc_logs_log_group" "g" {}\n')
    with pytest.raises(cap.CaptureError, match=r"has no aws_\* resources"):
        cap.capture(ingested, fixture, terraform="/nonexistent/terraform")


def test_fixtures_follow_conventions():
    root = Path(__file__).parents[1] / "fixtures" / "terraform"
    fixtures = [d for d in root.iterdir() if d.is_dir()]
    assert fixtures
    for d in fixtures:
        main = (d / "main.tf").read_text()
        assert "name_prefix" in main, d
        assert "access_key" not in main and "secret_key" not in main, d


def test_record_counts_each_call_once(ingested):
    seen = [
        cap.ObservedCall("resource", "aws_iam_role", Operation.READ, "iam", "GetRole", 200),
        cap.ObservedCall("resource", "aws_iam_role", Operation.READ, "iam", "GetRole", 404),
    ]
    assert cap.record(ingested, seen, run_label="x", version=V1) == (1, [])
