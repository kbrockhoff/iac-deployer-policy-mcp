import pytest

from iac_deployer_policy.db import Operation, PermissionStore, Version, connect, init_db

V5_0, V5_1, V6_0 = Version(5, 0, 0), Version(5, 1, 0), Version(6, 0, 0)

S3_ACTIONS = {
    "s3:ListBucket": "List",
    "s3:GetBucketPolicy": "Read",
    "s3:GetBucketAcl": "Read",
    "s3:GetBucketOwnershipControls": "Read",
    "s3:CreateBucket": "Write",
    "s3:PutBucketPolicy": "Permissions management",
    "s3:DeleteBucketPolicy": "Permissions management",
    "s3:PutBucketTagging": "Tagging",
    "s3:DeleteBucket": "Write",
}


@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "deppolicy.sqlite"
    init_db(path)
    return path


@pytest.fixture
def empty_store(db_path):
    store = PermissionStore(connect(db_path))
    yield store
    store.close()


@pytest.fixture
def store(empty_store):
    """aws provider with releases 5.0.0, 5.1.0 and 6.0.0 and an aws_s3_bucket mapping.

    - s3:GetBucketAcl is read-needed in 5.x only (ended in 6.0.0).
    - s3:GetBucketOwnershipControls is read-needed from 5.1.0.
    - aws_legacy_thing exists in 5.x only.
    """
    s = empty_store
    with s.transaction():
        s.upsert_provider("aws", "registry.terraform.io/hashicorp/aws", "aws")
        for v in (V5_0, V5_1, V6_0):
            s.add_version("aws", v)

        s.upsert_catalog_service("aws", "s3", "Amazon S3")
        for action, level in S3_ACTIONS.items():
            s.upsert_catalog_action("aws", action, access_level=level)
        s.upsert_catalog_resource_type("aws", "s3", "bucket", "arn:${Partition}:s3:::${BucketName}")
        for action in S3_ACTIONS:
            s.link_action_resource_type("aws", action, "bucket", required=True)
        s.link_action_condition_key("aws", "s3:CreateBucket", "s3:x-amz-acl", value_type="String")

        s.upsert_resource_type("aws", "aws_s3_bucket", since=V5_0)
        s.upsert_resource_type("aws", "aws_s3_bucket", since=V5_0, kind="data_source")
        s.upsert_resource_type("aws", "aws_legacy_thing", since=V5_0)
        s.end_resource_type("aws", "aws_legacy_thing", until=V6_0)

        def add(op, action, since=V5_0, condition=""):
            return s.add_permission(
                "aws",
                "aws_s3_bucket",
                op,
                action,
                since=since,
                condition=condition,
                source="source_analysis",
                confidence="high",
                detail="internal/service/s3/bucket.go",
            )

        add(Operation.READ, "s3:ListBucket")
        add(Operation.READ, "s3:GetBucketPolicy")
        acl = add(Operation.READ, "s3:GetBucketAcl")
        s.end_permission(acl, provider="aws", until=V6_0)
        add(Operation.READ, "s3:GetBucketOwnershipControls", since=V5_1)
        add(Operation.CREATE, "s3:CreateBucket")
        add(Operation.CREATE, "s3:PutBucketPolicy", condition="policy")
        add(Operation.CREATE, "s3:PutBucketTagging", condition="tags")
        add(Operation.UPDATE, "s3:PutBucketPolicy", condition="policy")
        add(Operation.UPDATE, "s3:DeleteBucketPolicy", condition="policy")
        add(Operation.UPDATE, "s3:PutBucketTagging", condition="tags")
        add(Operation.DELETE, "s3:DeleteBucket")

        s.add_permission(
            "aws",
            "aws_s3_bucket",
            Operation.READ,
            "s3:ListBucket",
            since=V5_0,
            kind="data_source",
            source="manual",
            confidence="medium",
        )
    return s


@pytest.fixture
def policy_store(db_path):
    """Read-only store: the source-analysis BASE snapshot (fixture catalog, aws 6.0.0)
    with rules.yaml permissions and a service-linked role permission for aws_instance.
    Shared by the generate_policy and check_policy_coverage tests."""
    from dataclasses import replace

    from test_rules import attr
    from test_source_analysis import BASE, Adapter

    from iac_deployer_policy.ingest.aws import rules as r
    from iac_deployer_policy.ingest.runner import ingest

    rw = PermissionStore(connect(db_path))
    types = tuple(
        replace(t, attributes=(attr("iam_instance_profile"), attr("tags")))
        if t.name == "aws_instance"
        else replace(t, attributes=(attr("bucket"), attr("tags"), attr("policy")))
        if t.name == "aws_s3_bucket" and t.kind == "resource"
        else t
        for t in BASE.resource_types
    )
    actions = {f"{s.prefix}:{a.name}" for s in BASE.catalog.services for a in s.actions}
    permissions, _ = r.expand_rules(r.load_rules(), types, actions)
    ingest(rw, Adapter(replace(BASE, resource_types=types, permissions=permissions)))
    with rw.transaction():
        rw.upsert_catalog_action("aws", r.SLR_ACTION, access_level="Write")
        rw.add_permission(
            "aws",
            "aws_instance",
            Operation.CREATE,
            r.SLR_ACTION,
            since=BASE.release.version,
            source="manual",
            confidence="high",
            policy_conditions={"iam:AWSServiceName": ["spot.amazonaws.com"]},
        )
    rw.close()
    ro = PermissionStore(connect(db_path, read_only=True))
    yield ro
    ro.close()
