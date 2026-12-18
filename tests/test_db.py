import sqlite3

import pytest
from conftest import V5_0, V5_1, V6_0

from iac_deployer_policy.db import (
    LIFECYCLE_OPERATIONS,
    Operation,
    Phase,
    SchemaVersionError,
    Version,
    connect,
    init_db,
)
from iac_deployer_policy.db.connection import latest_schema_version
from iac_deployer_policy.db.store import NotFoundError

# -- schema and connections ---------------------------------------------------


def test_init_db_is_idempotent(tmp_path):
    path = tmp_path / "nested" / "db.sqlite"
    assert init_db(path) == latest_schema_version()
    assert init_db(path) == latest_schema_version()


def test_connect_missing_db(tmp_path):
    with pytest.raises(SchemaVersionError, match="fetch-db"):
        connect(tmp_path / "missing.sqlite")


def test_connect_rejects_outdated_schema(tmp_path):
    path = tmp_path / "old.sqlite"
    sqlite3.connect(path).close()  # user_version 0
    with pytest.raises(SchemaVersionError, match="schema version 0"):
        connect(path)


def test_read_only_connection_rejects_writes(db_path):
    conn = connect(db_path, read_only=True)
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        conn.execute("INSERT INTO providers (name, source, cloud) VALUES ('x', 'y', 'z')")
    conn.close()


def test_foreign_keys_enforced(empty_store):
    with pytest.raises(sqlite3.IntegrityError):
        empty_store.conn.execute(
            "INSERT INTO provider_versions (provider_id, version, major, minor, patch) "
            "VALUES (999, '1.0.0', 1, 0, 0)"
        )


# -- versions -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"), [("5.80.0", Version(5, 80, 0)), ("v6.0.1", Version(6, 0, 1))]
)
def test_version_parse(text, expected):
    assert Version.parse(text) == expected
    assert str(expected) == text.lstrip("v")


@pytest.mark.parametrize("text", ["5.80", "6.0.0-beta1", "latest"])
def test_version_parse_rejects(text):
    with pytest.raises(ValueError):
        Version.parse(text)


def test_version_ordering():
    assert Version(5, 9, 0) < Version(5, 10, 0) < Version(6, 0, 0)


def test_list_providers(store):
    [aws] = store.list_providers()
    assert aws.name == "aws"
    assert aws.versions == (V5_0, V5_1, V6_0)
    assert store.latest_version("aws") == V6_0


# -- lifecycle phases ---------------------------------------------------------------


def _actions(store, phase, version=V5_1):
    return {p.action for p in store.get_permissions("aws", "aws_s3_bucket", phase, version=version)}


def test_phase_operation_mapping():
    assert LIFECYCLE_OPERATIONS[Phase.PLAN] == {Operation.READ}
    assert LIFECYCLE_OPERATIONS[Phase.APPLY] == {
        Operation.READ,
        Operation.CREATE,
        Operation.UPDATE,
    }
    assert LIFECYCLE_OPERATIONS[Phase.DESTROY] == {Operation.READ, Operation.DELETE}


def test_plan_is_read(store):
    assert _actions(store, Phase.PLAN) == _actions(store, Operation.READ)


def test_apply_is_create_update_read(store):
    expected = (
        _actions(store, Operation.READ)
        | _actions(store, Operation.CREATE)
        | _actions(store, Operation.UPDATE)
    )
    assert _actions(store, Phase.APPLY) == expected
    assert "s3:DeleteBucket" not in expected


def test_destroy_is_delete_read(store):
    expected = _actions(store, Operation.READ) | _actions(store, Operation.DELETE)
    assert _actions(store, Phase.DESTROY) == expected
    assert "s3:CreateBucket" not in expected


def test_phase_accepts_strings(store):
    assert _actions(store, "apply") == _actions(store, Phase.APPLY)
    assert _actions(store, "delete") == _actions(store, Operation.DELETE)


def test_required_actions_exclude_conditional(store):
    assert store.required_actions("aws", "aws_s3_bucket", Phase.APPLY, version=V5_1) == [
        "s3:CreateBucket",
        "s3:GetBucketAcl",
        "s3:GetBucketOwnershipControls",
        "s3:GetBucketPolicy",
        "s3:ListBucket",
    ]


def test_conditional_permissions_carry_trigger(store):
    perms = store.get_permissions("aws", "aws_s3_bucket", Operation.UPDATE)
    assert {(p.action, p.condition, p.required) for p in perms} == {
        ("s3:DeleteBucketPolicy", "policy", False),
        ("s3:PutBucketPolicy", "policy", False),
        ("s3:PutBucketTagging", "tags", False),
    }


# -- version-ranged lookups -------------------------------------------------------


def test_permission_added_in_later_release(store):
    assert "s3:GetBucketOwnershipControls" not in _actions(store, Phase.PLAN, V5_0)
    assert "s3:GetBucketOwnershipControls" in _actions(store, Phase.PLAN, V5_1)


def test_permission_removed_in_later_release(store):
    assert "s3:GetBucketAcl" in _actions(store, Phase.PLAN, V5_1)
    assert "s3:GetBucketAcl" not in _actions(store, Phase.PLAN, V6_0)


def test_version_between_releases_uses_range(store):
    assert _actions(store, Phase.PLAN, Version(5, 5, 3)) == _actions(store, Phase.PLAN, V5_1)


def test_default_version_is_latest(store):
    assert _actions(store, Phase.PLAN, None) == _actions(store, Phase.PLAN, V6_0)


def test_resource_type_removed(store):
    assert store.get_permissions("aws", "aws_legacy_thing", Phase.PLAN, version=V5_1) == []
    with pytest.raises(NotFoundError):
        store.get_permissions("aws", "aws_legacy_thing", Phase.PLAN, version=V6_0)


def test_version_before_first_release(store):
    with pytest.raises(NotFoundError):
        store.get_permissions("aws", "aws_s3_bucket", Phase.PLAN, version=Version(4, 0, 0))


def test_data_source_is_separate(store):
    perms = store.get_permissions("aws", "aws_s3_bucket", Phase.PLAN, kind="data_source")
    assert [(p.action, p.sources) for p in perms] == [("s3:ListBucket", ("manual",))]


def test_unknown_resource_type(store):
    with pytest.raises(NotFoundError):
        store.get_permissions("aws", "aws_nope", Phase.PLAN)


# -- catalog integration and provenance ---------------------------------------------


def test_permission_requires_catalog_action(store):
    with pytest.raises(NotFoundError, match="s3:MadeUpAction"):
        store.add_permission(
            "aws",
            "aws_s3_bucket",
            Operation.READ,
            "s3:MadeUpAction",
            since=V5_0,
            source="manual",
            confidence="low",
        )


def test_arn_patterns_and_condition_keys_from_catalog(store):
    [create] = [
        p
        for p in store.get_permissions("aws", "aws_s3_bucket", Operation.CREATE)
        if p.action == "s3:CreateBucket"
    ]
    assert create.arn_patterns == ("arn:${Partition}:s3:::${BucketName}",)
    assert create.condition_keys == ("s3:x-amz-acl",)


def test_arn_pattern_override(store):
    store.add_permission(
        "aws",
        "aws_s3_bucket",
        Operation.DELETE,
        "s3:DeleteBucket",
        since=V5_0,
        source="manual",
        confidence="high",
        arn_pattern="arn:aws:s3:::tf-*",
    )
    [delete] = store.get_permissions("aws", "aws_s3_bucket", Operation.DELETE)
    assert delete.arn_patterns == ("arn:aws:s3:::tf-*",)


def test_readding_mapping_merges_provenance(store):
    def add(source):
        return store.add_permission(
            "aws",
            "aws_s3_bucket",
            Operation.DELETE,
            "s3:DeleteBucket",
            since=V5_0,
            source=source,
            confidence="high",
            detail="internal/service/s3/bucket.go",
        )

    first = add("source_analysis")
    assert add("source_analysis") == first
    add("empirical")
    [delete] = store.get_permissions("aws", "aws_s3_bucket", Operation.DELETE)
    assert delete.sources == ("empirical", "source_analysis")
    count = store.conn.execute(
        "SELECT count(*) FROM permission_provenance WHERE permission_id = ?", (first,)
    ).fetchone()[0]
    assert count == 2
