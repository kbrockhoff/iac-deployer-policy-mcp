import asyncio
import json

import pytest
from fastmcp import Client

from iac_deployer_policy import server
from iac_deployer_policy.db import PermissionStore, connect


def call(store, tool, **arguments):
    async def run():
        async with Client(server.create_server(store)) as client:
            return await client.call_tool(tool, arguments)

    return asyncio.run(run())


@pytest.fixture
def read_only_store(store, db_path):
    """The populated fixture DB, reopened read-only as the server opens it."""
    store.conn.commit()
    ro = PermissionStore(connect(db_path, read_only=True))
    yield ro
    ro.close()


def test_list_providers(read_only_store):
    result = call(read_only_store, "list_providers")
    assert result.structured_content["result"] == [
        {
            "name": "aws",
            "source": "registry.terraform.io/hashicorp/aws",
            "cloud": "aws",
            "versions": ["5.0.0", "5.1.0", "6.0.0"],
            "latest_version": "6.0.0",
        }
    ]


def test_list_providers_empty(db_path):
    store = PermissionStore(connect(db_path, read_only=True))
    assert call(store, "list_providers").structured_content["result"] == []
    store.close()


def test_list_providers_is_read_only_tool(read_only_store):
    async def run():
        async with Client(server.create_server(read_only_store)) as client:
            return await client.list_tools()

    [tool] = [t for t in asyncio.run(run()) if t.name == "list_providers"]
    assert tool.annotations.read_only_hint is True


# -- get_resource_permissions / explain_permission (deppolicy-acr.11) ----------------------


@pytest.fixture
def tool_store(tmp_path):
    """Read-only store over a DB ingested from the source-analysis test snapshot (aws
    6.0.0), plus one manual permission."""
    from test_source_analysis import BASE, V1, Adapter

    from iac_deployer_policy.db import Operation, init_db
    from iac_deployer_policy.ingest.runner import ingest

    path = tmp_path / "tools.sqlite"
    init_db(path)
    rw = PermissionStore(connect(path))
    ingest(rw, Adapter(BASE))
    with rw.transaction():
        rw.add_permission(
            "aws",
            "aws_s3_bucket",
            Operation.READ,
            "s3:GetBucketPolicy",
            since=V1,
            source="manual",
            confidence="medium",
            detail="curated",
        )
    rw.close()
    ro = PermissionStore(connect(path, read_only=True))
    yield ro
    ro.close()


def perms(store, resource_type, phase="apply", **kw):
    return call(store, "get_resource_permissions", resource_type=resource_type, phase=phase, **kw)


@pytest.mark.parametrize(
    ("phase", "required", "conditional"),
    [
        ("plan", ["iam:GetRole"], {}),
        ("apply", ["iam:CreateRole", "iam:GetRole"], {"iam:TagRole": ["tags"]}),
        ("destroy", ["iam:GetRole"], {}),
        ("update", [], {"iam:TagRole": ["tags"]}),
    ],
)
def test_phases(tool_store, phase, required, conditional):
    result = perms(tool_store, "aws_iam_role", phase).structured_content
    assert result["version"] == "6.0.0"
    assert result["phase"] == phase
    assert result["required_actions"] == required
    assert result["conditional_actions"] == conditional


def test_destroy_includes_manual_permission(tool_store):
    result = perms(tool_store, "aws_s3_bucket", "destroy").structured_content
    # Destroy refreshes first (read); the unmapped delete call contributes nothing.
    assert result["required_actions"] == ["s3:GetBucketPolicy", "s3:ListBucket"]
    [policy] = [a for a in result["actions"] if a["action"] == "s3:GetBucketPolicy"]
    assert policy["confidence"] == "medium"
    assert policy["sdk_calls"] == []


def test_action_details(tool_store):
    result = perms(tool_store, "aws_s3_bucket", "plan").structured_content
    [listing] = [a for a in result["actions"] if a["action"] == "s3:ListBucket"]
    assert "arn:${Partition}:s3:::${BucketName}" in listing["arn_patterns"]
    assert listing == {
        "action": "s3:ListBucket",
        "required": True,
        "operations": ["read"],
        "arn_patterns": listing["arn_patterns"],
        "condition_keys": listing["condition_keys"],
        "confidence": "high",
        "sdk_calls": ["s3.HeadBucket"],
    }


def test_exclude_conditional(tool_store):
    result = perms(tool_store, "aws_iam_role", include_conditional=False).structured_content
    assert result["conditional_actions"] == {}
    assert [a["action"] for a in result["actions"]] == ["iam:CreateRole", "iam:GetRole"]


def test_data_source_prefix(tool_store):
    result = perms(tool_store, "data.aws_s3_bucket", "plan").structured_content
    assert (result["kind"], result["resource_type"]) == ("data_source", "aws_s3_bucket")
    assert result["required_actions"] == ["s3:ListBucket"]


def test_explicit_version(tool_store):
    result = perms(tool_store, "aws_iam_role", "plan", version="6.0.0").structured_content
    assert result["required_actions"] == ["iam:GetRole"]


def test_explain_permission(tool_store):
    result = call(
        tool_store, "explain_permission", action="iam:TagRole", resource_type="aws_iam_role"
    ).structured_content
    assert result["needed"] is True
    create, update = result["reasons"]
    assert (create["operation"], create["phases"], create["required"]) == (
        "create",
        ["apply"],
        False,
    )
    assert create["when_set"] == [{"argument": "tags"}]
    assert create["sdk_calls"] == [
        {
            "sdk_call": "iam.CreateRole",
            "condition": None,
            "resolved_by": "operation_map",
            "sites": ["site"],
        }
    ]
    assert update["sdk_calls"][0]["sdk_call"] == "iam.TagRole"
    assert update["sdk_calls"][0]["condition"] == "tags"


def test_explain_limited_to_phase(tool_store):
    result = call(
        tool_store,
        "explain_permission",
        action="iam:GetRole",
        resource_type="aws_iam_role",
        phase="plan",
    ).structured_content
    assert [r["operation"] for r in result["reasons"]] == ["read"]
    assert result["reasons"][0]["phases"] == ["plan", "apply", "destroy"]


def test_explain_case_insensitive_and_manual(tool_store):
    result = call(
        tool_store, "explain_permission", action="S3:getbucketpolicy", resource_type="aws_s3_bucket"
    ).structured_content
    assert result["action"] == "s3:GetBucketPolicy"
    [reason] = result["reasons"]
    assert reason["sources"] == ["manual"]
    assert "sdk_calls" not in reason


def test_explain_not_needed(tool_store):
    result = call(
        tool_store, "explain_permission", action="s3:PutObject", resource_type="aws_s3_bucket"
    ).structured_content
    assert result["needed"] is False
    assert "does not need" in result["note"]


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        ({"resource_type": "aws_s3_buckt"}, "did you mean aws_s3_bucket"),
        ({"resource_type": "data.aws_iam_role"}, "unknown data source 'aws_iam_role'"),
        ({"resource_type": "aws_iam_role", "version": "6.0"}, "expected X.Y.Z"),
        ({"resource_type": "aws_iam_role", "version": "5.0.0"}, "unknown resource type"),
        ({"resource_type": "aws_iam_role", "provider": "google"}, "unknown provider 'google'"),
    ],
)
def test_errors(tool_store, arguments, message):
    from fastmcp.exceptions import ToolError

    with pytest.raises(ToolError, match=message):
        call(tool_store, "get_resource_permissions", **arguments)


def test_invalid_phase_rejected_by_schema(tool_store):
    from fastmcp.exceptions import ToolError

    with pytest.raises(ToolError):
        perms(tool_store, "aws_iam_role", "deploy")


def test_tools_listed_with_schemas(tool_store):
    async def run():
        async with Client(server.create_server(tool_store)) as client:
            return {t.name: t for t in await client.list_tools()}

    listed = asyncio.run(run())
    assert {"list_providers", "get_resource_permissions", "explain_permission"} <= set(listed)
    phase = listed["get_resource_permissions"].input_schema["properties"]["phase"]
    assert "destroy" in json.dumps(phase)


# -- plan_path / hcl_dir (deppolicy-cio.1) ----------------------------------------------------


def test_generate_and_check_from_paths(tool_store, tmp_path):
    from test_policy import plan

    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps(plan({"address": "aws_iam_role.r"})))
    (tmp_path / "main.tf").write_text('resource "aws_iam_role" "r" {\n  name = "app"\n}\n')

    generated = call(tool_store, "generate_policy", plan_path=str(plan_file)).structured_content
    inline = call(
        tool_store, "generate_policy", plan_json=json.loads(plan_file.read_text())
    ).structured_content
    assert generated == inline
    from_dir = call(tool_store, "generate_policy", hcl_dir=str(tmp_path)).structured_content
    assert [t["resource_type"] for t in from_dir["resource_types"]] == ["aws_iam_role"]

    documents = [p["document"] for p in generated["policies"]]
    checked = call(
        tool_store,
        "check_policy_coverage",
        policy_document=documents,
        plan_path=str(plan_file),
        hcl_dir=str(tmp_path),
    ).structured_content
    assert checked["summary"]["sufficient"] is True


def test_path_errors_are_tool_errors(tool_store, tmp_path):
    from fastmcp.exceptions import ToolError

    with pytest.raises(ToolError, match="is not a file"):
        call(tool_store, "generate_policy", plan_path=str(tmp_path / "missing.json"))
    with pytest.raises(ToolError, match="is not a directory"):
        call(
            tool_store,
            "check_policy_coverage",
            policy_document={"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
            hcl_dir=str(tmp_path / "missing"),
        )
