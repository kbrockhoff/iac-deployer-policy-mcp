"""List resources and actions (deppolicy-acr.26)."""

import sqlite3
from dataclasses import replace

import pytest
from test_source_analysis import BASE, Adapter, call

from iac_deployer_policy import capture, policy, tools
from iac_deployer_policy.db import Operation, Phase, connect, parse_type_label, type_label
from iac_deployer_policy.db.connection import _apply, _configure, _migrations, migrate
from iac_deployer_policy.ingest import terraform_schema
from iac_deployer_policy.ingest.base import ResourceTypeSpec
from iac_deployer_policy.ingest.runner import ingest

SNAPSHOT = replace(
    BASE,
    resource_types=(
        *BASE.resource_types,
        ResourceTypeSpec("aws_iam_role", "list"),  # same name as the resource
        ResourceTypeSpec("aws_iam_role_tag", "action"),
    ),
    sdk_calls=(
        *BASE.sdk_calls,
        call("aws_iam_role", Operation.READ, "iam", "GetRole", kind="list"),
        call("aws_iam_role_tag", Operation.UPDATE, "iam", "TagRole", kind="action"),
    ),
)


@pytest.fixture
def store(empty_store):
    ingest(empty_store, Adapter(SNAPSHOT))
    return empty_store


@pytest.mark.parametrize(
    ("kind", "label"), [("list", "list.aws_instance"), ("action", "action.aws_lambda_invoke")]
)
def test_labels(kind, label):
    assert type_label(kind, label.split(".", 1)[1]) == label
    assert parse_type_label(label) == (kind, label.split(".", 1)[1])


def test_list_resource_is_distinct_from_resource(store):
    listed = tools.get_resource_permissions(store, "list.aws_iam_role", "plan")
    resource = tools.get_resource_permissions(store, "aws_iam_role", "apply")
    assert (listed["kind"], listed["required_actions"]) == ("list", ["iam:GetRole"])
    assert "iam:CreateRole" in resource["required_actions"]


@pytest.mark.parametrize(
    ("phase", "expected"),
    [(Phase.PLAN, set()), (Phase.APPLY, {"iam:TagRole"}), (Phase.DESTROY, set())],
)
def test_action_only_in_apply(store, phase, expected):
    perms = store.get_permissions("aws", "aws_iam_role_tag", phase, kind="action")
    assert {p.action for p in perms} == expected


def test_generate_policy_from_hcl(store):
    hcl = (
        'list "aws_iam_role" "all" {\n  provider = aws\n}\n'
        'action "aws_iam_role_tag" "tag" {\n  config {\n    name = "x"\n  }\n}\n'
    )
    result = policy.generate_policy(store, hcl=hcl, separate_phases=True)
    types = sorted(t["resource_type"] for t in result["resource_types"])
    assert types == ["action.aws_iam_role_tag", "list.aws_iam_role"]
    by_phase = {
        p["name"]: {a for s in p["document"]["Statement"] for a in s["Action"]}
        for p in result["policies"]
    }
    assert by_phase["deployer-plan"] == {"iam:GetRole"}
    assert by_phase["deployer-apply"] == {"iam:GetRole", "iam:TagRole"}


def test_unknown_labels(store):
    with pytest.raises(tools.ToolInputError, match="unknown action 'aws_nope'"):
        tools.get_resource_permissions(store, "action.aws_nope", "apply")
    with pytest.raises(tools.ToolInputError, match="unknown list resource"):
        tools.get_resource_permissions(store, "list.aws_nope", "plan")


def test_schema_parsing():
    document = {
        "provider_schemas": {
            terraform_schema.REGISTRY_HOST + "/hashicorp/aws": {
                "list_resource_schemas": {
                    "aws_instance": {"block": {"attributes": {"region": {"optional": True}}}}
                },
                "action_schemas": {
                    "aws_lambda_invoke": {
                        "block": {"attributes": {"function_name": {"required": True}}}
                    }
                },
            }
        }
    }
    specs = terraform_schema.parse_schema(
        document, terraform_schema.REGISTRY_HOST + "/hashicorp/aws"
    )
    assert [(s.kind, s.name, [a.path for a in s.attributes]) for s in specs] == [
        ("list", "aws_instance", ["region"]),
        ("action", "aws_lambda_invoke", ["function_name"]),
    ]


def test_capture_attribution():
    log = "\n".join(
        [
            "2026-12-18T10:00:00.000-0600 [DEBUG] provider.terraform-provider-aws_v6.0.0_x5: "
            "HTTP Request Sent: http.request.header.amz_sdk_invocation_id=a\n"
            "  tf_rpc=ListResource rpc.method=EC2/DescribeInstances\n"
            "  tf_list_resource_type=aws_instance",
            "2026-12-18T10:00:01.000-0600 [DEBUG] provider.terraform-provider-aws_v6.0.0_x5: "
            "HTTP Request Sent: http.request.header.amz_sdk_invocation_id=b\n"
            "  tf_rpc=InvokeAction rpc.method=Lambda/Invoke tf_action_type=aws_lambda_invoke",
        ]
    )
    calls, _ = capture.parse_log(log)
    observed = capture.attribute(calls, {})
    assert [(o.kind, o.resource_type, o.operation, o.api_operation) for o in observed] == [
        ("list", "aws_instance", Operation.READ, "DescribeInstances"),
        ("action", "aws_lambda_invoke", Operation.UPDATE, "Invoke"),
    ]


def test_migration(tmp_path):
    path = tmp_path / "v9.sqlite"
    conn = _configure(sqlite3.connect(path))
    for version, sql in _migrations()[:9]:
        _apply(conn, version, sql)
    conn.execute("INSERT INTO providers (name, source, cloud) VALUES ('aws', 's', 'aws')")
    conn.execute(
        "INSERT INTO provider_versions (provider_id, version, major, minor, patch) "
        "VALUES (1, '6.0.0', 6, 0, 0)"
    )
    conn.execute(
        "INSERT INTO resource_types (provider_id, name, kind, since_version_id) "
        "VALUES (1, 'x', 'ephemeral', 1)"
    )
    conn.commit()
    migrate(conn)
    for kind in ("list", "action"):
        conn.execute(
            "INSERT INTO resource_types (provider_id, name, kind, since_version_id) "
            f"VALUES (1, 'x', '{kind}', 1)"
        )
    assert conn.execute("SELECT count(*) FROM resource_types").fetchone()[0] == 3
    conn.close()
    connect(path).close()
