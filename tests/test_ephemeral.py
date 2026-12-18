"""Ephemeral resources (deppolicy-acr.18)."""

import sqlite3
from dataclasses import replace

import pytest
from test_source_analysis import BASE, V1, V2, Adapter, call

from iac_deployer_policy import capture, policy, tools
from iac_deployer_policy.db import Operation, Phase, connect, parse_type_label, type_label
from iac_deployer_policy.db.connection import _apply, _configure, _migrations, migrate
from iac_deployer_policy.diff import diff_versions
from iac_deployer_policy.ingest.base import Release, ResourceTypeSpec
from iac_deployer_policy.ingest.runner import ingest

SECRET = "aws_iam_role_secret"  # an ephemeral resource whose Open calls iam GetRole

SNAPSHOT = replace(
    BASE,
    resource_types=(*BASE.resource_types, ResourceTypeSpec(SECRET, "ephemeral")),
    sdk_calls=(*BASE.sdk_calls, call(SECRET, Operation.READ, "iam", "GetRole", kind="ephemeral")),
)


@pytest.fixture
def store(empty_store):
    ingest(empty_store, Adapter(SNAPSHOT))
    return empty_store


@pytest.mark.parametrize(
    ("kind", "name", "label"),
    [
        ("resource", "aws_s3_bucket", "aws_s3_bucket"),
        ("data_source", "aws_vpc", "data.aws_vpc"),
        ("ephemeral", "aws_kms_secrets", "ephemeral.aws_kms_secrets"),
    ],
)
def test_type_labels(kind, name, label):
    assert type_label(kind, name) == label
    assert parse_type_label(label) == (kind, name)


@pytest.mark.parametrize("phase", list(Phase))
def test_needed_in_every_phase(store, phase):
    perms = store.get_permissions("aws", SECRET, phase, kind="ephemeral")
    assert {p.action for p in perms} == {"iam:GetRole"}


def test_tools(store):
    result = tools.get_resource_permissions(store, f"ephemeral.{SECRET}", "plan")
    assert (result["kind"], result["required_actions"]) == ("ephemeral", ["iam:GetRole"])
    explained = tools.explain_permission(store, "iam:GetRole", f"ephemeral.{SECRET}")
    assert explained["reasons"][0]["phases"] == ["plan", "apply", "destroy"]
    with pytest.raises(tools.ToolInputError, match="unknown ephemeral resource"):
        tools.get_resource_permissions(store, "ephemeral.aws_nope", "plan")


def test_generate_policy_from_hcl_and_types(store):
    hcl = f'ephemeral "{SECRET}" "s" {{\n  name = "x"\n}}\n'
    from_hcl = policy.generate_policy(store, hcl=hcl)
    assert [t["resource_type"] for t in from_hcl["resource_types"]] == [f"ephemeral.{SECRET}"]
    assert from_hcl["resource_types"][0]["addresses"] == [f"ephemeral.{SECRET}.s"]
    from_types = policy.generate_policy(store, resource_types=[f"ephemeral.{SECRET}"])
    actions = {
        a for p in from_types["policies"] for s in p["document"]["Statement"] for a in s["Action"]
    }
    assert actions == {"iam:GetRole"}


def test_plan_warns_that_ephemeral_resources_are_omitted(store):
    from test_policy import plan

    result = policy.generate_policy(store, plan_json=plan({"address": "aws_iam_role.r"}))
    assert any("omits ephemeral resources" in w for w in result["warnings"])
    combined = policy.generate_policy(
        store,
        plan_json=plan({"address": "aws_iam_role.r"}),
        hcl=f'ephemeral "{SECRET}" "s" {{}}\n',
    )
    assert not any("omits ephemeral" in w for w in combined["warnings"])
    assert f"ephemeral.{SECRET}" in [t["resource_type"] for t in combined["resource_types"]]


def test_diff_labels(store):
    later = replace(
        SNAPSHOT,
        release=Release(V2, "v6.1.0"),
        resource_types=tuple(t for t in SNAPSHOT.resource_types if t.name != SECRET),
        sdk_calls=tuple(c for c in SNAPSHOT.sdk_calls if c.resource_type != SECRET),
    )
    ingest(store, Adapter(later))
    diff = diff_versions(store, V1, V2)
    assert diff["resource_types_removed"] == [f"ephemeral.{SECRET}"]
    only = diff_versions(store, V1, V2, resource_types=[f"ephemeral.{SECRET}"])
    assert only["changes"][0]["removed"] == [{"action": "iam:GetRole", "operation": "read"}]


def test_capture_log_ephemeral_rpc():
    log = (
        "2026-12-18T10:00:00.000-0600 [DEBUG] provider.terraform-provider-aws_v6.0.0_x5: "
        "HTTP Request Sent: http.request.header.amz_sdk_invocation_id=e1\n"
        "  tf_rpc=OpenEphemeralResource rpc.method=SecretsManager/GetSecretValue\n"
        "  tf_ephemeral_resource_type=aws_secretsmanager_secret_version"
    )
    calls, _ = capture.parse_log(log)
    [observed] = capture.attribute(calls, {})
    assert (observed.kind, observed.resource_type, observed.operation) == (
        "ephemeral",
        "aws_secretsmanager_secret_version",
        Operation.READ,
    )
    assert (observed.package, observed.api_operation) == ("secretsmanager", "GetSecretValue")


def test_migration_keeps_rows_and_allows_ephemeral(tmp_path):
    path = tmp_path / "v8.sqlite"
    conn = _configure(sqlite3.connect(path))
    for version, sql in _migrations()[:8]:
        _apply(conn, version, sql)
    conn.execute("INSERT INTO providers (name, source, cloud) VALUES ('aws', 's', 'aws')")
    conn.execute(
        "INSERT INTO provider_versions (provider_id, version, major, minor, patch) "
        "VALUES (1, '6.0.0', 6, 0, 0)"
    )
    conn.execute(
        "INSERT INTO resource_types (provider_id, name, kind, since_version_id) "
        "VALUES (1, 'aws_s3_bucket', 'resource', 1)"
    )
    conn.commit()
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO resource_types (provider_id, name, kind, since_version_id) "
            "VALUES (1, 'x', 'ephemeral', 1)"
        )
    conn.rollback()
    migrate(conn)
    conn.execute(
        "INSERT INTO resource_types (provider_id, name, kind, since_version_id) "
        "VALUES (1, 'x', 'ephemeral', 1)"
    )
    assert conn.execute("SELECT count(*) FROM resource_types").fetchone()[0] == 2
    conn.close()
    connect(path).close()
