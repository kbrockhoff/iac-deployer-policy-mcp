import json
import sqlite3
from pathlib import Path

import pytest

from iac_deployer_policy.db import Operation, PermissionStore, Phase, Resolution, Version, connect
from iac_deployer_policy.db.connection import _configure, _migrations, migrate
from iac_deployer_policy.db.store import NotFoundError
from iac_deployer_policy.ingest.aws import service_reference as sr
from iac_deployer_policy.ingest.aws.sdk_packages import GO_PACKAGE_CLIENT_OVERRIDES
from iac_deployer_policy.ingest.base import Catalog, SdkPackage
from iac_deployer_policy.ingest.runner import ingest_catalog

FIXTURES = Path(__file__).parent / "fixtures" / "aws_service_reference"
V1, V2 = Version(6, 0, 0), Version(6, 1, 0)

# Synthetic services covering naming cases absent from the s3/iam/ec2 fixtures.
EXTRA = [
    {
        "Name": "states",
        "Actions": [{"Name": "CreateStateMachine"}, {"Name": "DescribeStateMachine"}],
        "Operations": [
            {
                "Name": "CreateStateMachine",
                "AuthorizedActions": [{"Service": "states", "Name": "CreateStateMachine"}],
                "SDK": [{"Package": "Boto3", "Name": "stepfunctions", "Method": "create"}],
            }
        ],
    },
    {
        "Name": "ecr-public",
        "Actions": [{"Name": "CreateRepository"}],
        "Operations": [
            {
                "Name": "CreateRepository",
                "AuthorizedActions": [{"Service": "ecr-public", "Name": "CreateRepository"}],
                "SDK": [{"Package": "Boto3", "Name": "ecr-public", "Method": "create_repository"}],
            }
        ],
    },
]


class CatalogAdapter:
    name = "aws"
    source = "registry.terraform.io/hashicorp/aws"
    cloud = "aws"

    def catalog(self):
        index = json.loads((FIXTURES / "index.json").read_text())
        services = sr.parse_documents(
            (e, json.loads((FIXTURES / f"{e['service']}.json").read_text())) for e in index
        ) + tuple(sr.parse_service(doc) for doc in EXTRA)
        return Catalog(services=services, sdk_packages=(SdkPackage("sfn", "stepfunctions"),))

    def snapshot(self):
        raise NotImplementedError


@pytest.fixture
def store(empty_store):
    s = empty_store
    ingest_catalog(s, CatalogAdapter())
    with s.transaction():
        s.upsert_provider("aws", "registry.terraform.io/hashicorp/aws", "aws")
        s.add_version("aws", V1)
        s.add_version("aws", V2)
        s.upsert_resource_type("aws", "aws_s3_bucket", since=V1)
        s.upsert_resource_type("aws", "aws_instance", since=V1)
    return s


def call(store, rt, op, package, api, since=V1, **kw):
    kw.setdefault("source", "source_analysis")
    kw.setdefault("confidence", "high")
    return store.add_sdk_call("aws", rt, op, package, api, since=since, **kw)


# -- migration ------------------------------------------------------------------------


def test_migration_applies_to_existing_db(tmp_path):
    path = tmp_path / "old.sqlite"
    conn = _configure(sqlite3.connect(path))
    for version, sql in _migrations()[:3]:
        conn.executescript(f"BEGIN;\n{sql}\nPRAGMA user_version = {version};\nCOMMIT;")
    conn.execute("INSERT INTO providers (name, source, cloud) VALUES ('aws', 'x', 'aws')")
    conn.commit()
    assert migrate(conn) == len(_migrations())
    assert conn.execute("SELECT count(*) FROM sdk_calls").fetchone()[0] == 0
    assert conn.execute("SELECT name FROM providers").fetchone()[0] == "aws"
    conn.close()
    connect(path).close()


# -- SDK package mapping ------------------------------------------------------------


def test_client_for_identical_name(store):
    assert store.sdk_client_for("aws", "s3") == "s3"
    assert store.sdk_client_for("aws", "s3control") == "s3control"


def test_client_for_hyphenated_name(store):
    assert store.sdk_client_for("aws", "ecrpublic") == "ecr-public"


def test_client_for_override(store):
    assert store.sdk_client_for("aws", "sfn") == "stepfunctions"


def test_client_for_unknown(store):
    assert store.sdk_client_for("aws", "nosuchservice") is None


def test_sdk_packages_replaced_on_catalog_ingest(store):
    class Other(CatalogAdapter):
        def catalog(self):
            return Catalog(
                services=super().catalog().services,
                sdk_packages=(SdkPackage("gos3", "s3"),),
            )

    ingest_catalog(store, Other())
    assert store.sdk_client_for("aws", "sfn") is None
    assert store.sdk_client_for("aws", "gos3") == "s3"


def test_override_list_has_no_trivial_entries():
    """Overrides are only for names that hyphen-stripping cannot resolve."""
    for package, client in GO_PACKAGE_CLIENT_OVERRIDES.items():
        assert client.replace("-", "") != package


# -- resolution ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("package", "api", "actions", "method"),
    [
        ("s3", "HeadBucket", ("s3:ListBucket",), Resolution.OPERATION_MAP),
        ("ec2", "RunInstances", None, Resolution.OPERATION_MAP),
        # Same API name on another client, mapped by the catalog to s3 actions.
        ("s3control", "CreateBucket", None, Resolution.OPERATION_MAP),
        (
            "ecrpublic",
            "CreateRepository",
            ("ecr-public:CreateRepository",),
            Resolution.OPERATION_MAP,
        ),
        # No catalog operation: same-named action in the client's main service.
        ("iam", "TagRole", ("iam:TagRole",), Resolution.SAME_NAME),
        ("sfn", "DescribeStateMachine", ("states:DescribeStateMachine",), Resolution.SAME_NAME),
        ("s3", "MadeUpOperation", (), Resolution.UNMAPPED),
        ("nosuchservice", "Anything", (), Resolution.UNMAPPED),
    ],
)
def test_resolve(store, package, api, actions, method):
    result = store.resolve_sdk_call("aws", package, api)
    assert result.method is method
    if actions is not None:
        assert result.actions == actions


def test_resolve_cross_service(store):
    actions = store.resolve_sdk_call("aws", "ec2", "RunInstances").actions
    assert {"ec2:RunInstances", "ec2:CreateTags", "iam:PassRole"} <= set(actions)


def test_resolve_operation_on_other_client(store):
    actions = store.resolve_sdk_call("aws", "s3control", "CreateBucket").actions
    assert "s3:CreateBucket" in actions


# -- recording and version-ranged lookups ------------------------------------------


def test_sdk_calls_by_phase(store):
    with store.transaction():
        call(store, "aws_s3_bucket", Operation.READ, "s3", "HeadBucket")
        call(store, "aws_s3_bucket", Operation.CREATE, "s3", "CreateBucket")
        call(store, "aws_s3_bucket", Operation.UPDATE, "s3", "PutBucketTagging", condition="tags")
        call(store, "aws_s3_bucket", Operation.DELETE, "s3", "DeleteBucket")

    def names(phase):
        return {c.api_operation for c in store.get_sdk_calls("aws", "aws_s3_bucket", phase)}

    assert names(Phase.PLAN) == {"HeadBucket"}
    assert names(Phase.APPLY) == {"HeadBucket", "CreateBucket", "PutBucketTagging"}
    assert names(Phase.DESTROY) == {"HeadBucket", "DeleteBucket"}
    [tagging] = [c for c in store.get_sdk_calls("aws", "aws_s3_bucket", Phase.APPLY) if c.condition]
    assert (tagging.condition, tagging.required) == ("tags", False)


def test_sdk_call_sites_merge(store):
    with store.transaction():
        first = call(store, "aws_s3_bucket", Operation.READ, "s3", "HeadBucket", detail="a.go:1")
        again = call(store, "aws_s3_bucket", Operation.READ, "s3", "HeadBucket", detail="b.go:2")
        call(
            store,
            "aws_s3_bucket",
            Operation.READ,
            "s3",
            "HeadBucket",
            source="empirical",
            detail="run-1",
        )
    assert first == again
    [head] = store.get_sdk_calls("aws", "aws_s3_bucket", Operation.READ)
    assert head.sites == ("a.go:1", "b.go:2", "run-1")
    assert head.sources == ("empirical", "source_analysis")


def test_sdk_call_version_range(store):
    with store.transaction():
        old = call(store, "aws_s3_bucket", Operation.READ, "s3", "GetBucketAcl")
        store.end_sdk_call(old, provider="aws", until=V2)
        call(store, "aws_s3_bucket", Operation.READ, "s3", "HeadBucket", since=V2)

    def names(version):
        return {
            c.api_operation
            for c in store.get_sdk_calls("aws", "aws_s3_bucket", Phase.PLAN, version=version)
        }

    assert names(V1) == {"GetBucketAcl"}
    assert names(V2) == {"HeadBucket"}
    assert names(None) == {"HeadBucket"}
    assert set(store.open_sdk_calls("aws")) == {
        ("resource", "aws_s3_bucket", Operation.READ, "s3", "HeadBucket", "")
    }


def test_delete_sdk_call(store):
    with store.transaction():
        call_id = call(store, "aws_s3_bucket", Operation.READ, "s3", "HeadBucket")
        store.delete_sdk_call(call_id)
    assert store.get_sdk_calls("aws", "aws_s3_bucket", Phase.PLAN) == []
    count = store.conn.execute("SELECT count(*) FROM sdk_call_sites").fetchone()[0]
    assert count == 0


def test_sdk_call_requires_resource_type(store):
    with pytest.raises(NotFoundError):
        call(store, "aws_nope", Operation.READ, "s3", "HeadBucket")


def test_unmapped_sdk_calls(store):
    with store.transaction():
        call(store, "aws_s3_bucket", Operation.READ, "s3", "HeadBucket")
        call(store, "aws_s3_bucket", Operation.READ, "s3", "MadeUpOperation")
        call(store, "aws_instance", Operation.READ, "s3", "MadeUpOperation")
        call(store, "aws_instance", Operation.READ, "nosuchservice", "Describe")
    assert store.unmapped_sdk_calls("aws") == [
        ("nosuchservice", "Describe"),
        ("s3", "MadeUpOperation"),
    ]


def test_unmapped_sdk_calls_empty_provider(empty_store):
    assert empty_store.unmapped_sdk_calls("aws") == []


def test_read_only_store_resolves(store, db_path):
    with store.transaction():
        call(store, "aws_s3_bucket", Operation.READ, "s3", "HeadBucket")
    ro = PermissionStore(connect(db_path, read_only=True))
    assert ro.resolve_sdk_call("aws", "s3", "HeadBucket").actions == ("s3:ListBucket",)
    ro.close()
