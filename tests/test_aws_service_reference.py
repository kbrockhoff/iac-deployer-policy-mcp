"""AWS action catalog ingest, using trimmed copies of the real s3/iam/ec2 documents."""

import json
from pathlib import Path

import pytest

from iac_deployer_policy.db import Operation
from iac_deployer_policy.ingest.aws import AwsAdapter
from iac_deployer_policy.ingest.aws import service_reference as sr
from iac_deployer_policy.ingest.base import Catalog
from iac_deployer_policy.ingest.runner import ingest_catalog

FIXTURES = Path(__file__).parent / "fixtures" / "aws_service_reference"


def _load(name):
    return json.loads((FIXTURES / name).read_text())


@pytest.fixture
def fake_http(monkeypatch):
    """Serve the fixture index and documents; record every URL fetched."""
    fetched = []
    index = _load("index.json")

    def get_json(url):
        fetched.append(url)
        if url == sr.INDEX_URL:
            return index
        return _load(url.rsplit("/", 1)[1])

    monkeypatch.setattr(sr, "_get_json", get_json)
    return fetched, index


class CatalogAdapter:
    name = "aws"
    source = "registry.terraform.io/hashicorp/aws"
    cloud = "aws"

    def __init__(self, services, sdk_packages=()):
        self.services = services
        self.sdk_packages = sdk_packages

    def catalog(self):
        return Catalog(services=self.services, sdk_packages=self.sdk_packages)

    def snapshot(self):
        raise NotImplementedError


@pytest.fixture
def catalog():
    return sr.parse_documents((e, _load(f"{e['service']}.json")) for e in _load("index.json"))


# -- parsing ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("properties", "level"),
    [
        ({"IsPermissionManagement": True, "IsWrite": True}, "Permissions management"),
        ({"IsTaggingOnly": True, "IsWrite": True}, "Tagging"),
        ({"IsWrite": True}, "Write"),
        ({"IsList": True}, "List"),
        ({}, "Read"),
    ],
)
def test_access_level(properties, level):
    assert sr.access_level(properties) == level


def test_parse_service(catalog):
    s3 = next(s for s in catalog if s.prefix == "s3")
    assert s3.reference_version
    actions = {a.name: a for a in s3.actions}
    assert actions["GetBucketPolicy"].access_level == "Read"
    assert actions["PutBucketTagging"].access_level == "Tagging"
    assert ("bucket", False) in actions["CreateBucket"].resource_types
    assert "s3:x-amz-acl" in actions["CreateBucket"].condition_keys
    head = next(o for o in s3.operations if o.name == "HeadBucket")
    assert head.actions == ("s3:ListBucket",)
    assert any(m.client == "s3" and m.method == "head_bucket" for m in head.sdk_methods)


def test_parse_keeps_every_arn_format():
    document = {
        "Name": "svc",
        "Resources": [{"Name": "thing", "ARNFormats": ["arn:a", "arn:b"]}],
    }
    [rt] = sr.parse_service(document).resource_types
    assert (rt.arn_pattern, rt.extra_arn_patterns) == ("arn:a", ("arn:b",))


# -- fetching and caching -------------------------------------------------------------


def test_fetch_uses_cache(fake_http, tmp_path):
    fetched, _ = fake_http
    first = sr.fetch_documents(tmp_path)
    assert [e["service"] for e, _ in first] == ["ec2", "iam", "s3"]
    assert len(fetched) == 4
    fetched.clear()
    assert sr.fetch_documents(tmp_path) == first
    assert fetched == [sr.INDEX_URL]


def test_fetch_refreshes_modified_service(fake_http, tmp_path):
    fetched, index = fake_http
    sr.fetch_documents(tmp_path)
    next(e for e in index if e["service"] == "s3")["modified"] += 1
    fetched.clear()
    sr.fetch_documents(tmp_path)
    assert fetched == [sr.INDEX_URL, "https://example.test/v1/s3/s3.json"]
    assert len(list(tmp_path.glob("s3@*.json"))) == 1


def test_cache_does_not_mix_hyphenated_prefixes(monkeypatch, tmp_path):
    """Refreshing 'autoscaling' must not delete 'autoscaling-plans' (a real collision)."""
    index = [
        {"service": "autoscaling", "url": "u/autoscaling", "modified": 1},
        {"service": "autoscaling-plans", "url": "u/autoscaling-plans", "modified": 1},
    ]
    monkeypatch.setattr(
        sr, "_get_json", lambda url: index if url == sr.INDEX_URL else {"Name": url[2:]}
    )
    sr.fetch_documents(tmp_path)
    index[0]["modified"] = 2
    sr.fetch_documents(tmp_path)
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "autoscaling-plans@1.json",
        "autoscaling@2.json",
    ]


def test_bad_index_rejected(monkeypatch):
    monkeypatch.setattr(sr, "_get_json", lambda url: {"not": "a list"})
    with pytest.raises(sr.ServiceReferenceError):
        sr.fetch_documents()


def test_adapter_caches_under_subdirectory(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(
        "iac_deployer_policy.ingest.aws.load_catalog", lambda d: seen.append(d) or ()
    )
    adapter = AwsAdapter(cache_dir=tmp_path)
    adapter.catalog()
    adapter.catalog()
    assert seen == [tmp_path / "aws-service-reference"]


# -- ingest and spot checks (acceptance) --------------------------------------------


def test_catalog_ingest_spot_checks(empty_store, catalog):
    result = ingest_catalog(empty_store, CatalogAdapter(catalog))
    assert result.services == 3
    assert result.unresolved == []
    conn = empty_store.conn

    def action(qualified):
        prefix, name = qualified.split(":")
        return conn.execute(
            """SELECT a.access_level FROM catalog_actions a
               JOIN catalog_services s ON s.id = a.service_id
               WHERE s.prefix = ? AND a.name = ?""",
            (prefix, name),
        ).fetchone()

    def arns(prefix, rt):
        return {
            r[0]
            for r in conn.execute(
                """SELECT af.arn_pattern FROM catalog_arn_formats af
                   JOIN catalog_resource_types rt ON rt.id = af.resource_type_id
                   JOIN catalog_services s ON s.id = rt.service_id
                   WHERE s.prefix = ? AND rt.name = ?""",
                (prefix, rt),
            )
        }

    assert action("s3:GetBucketPolicy")["access_level"] == "Read"
    assert action("iam:PassRole")["access_level"] == "Write"
    assert action("ec2:DescribeVpcs")["access_level"] == "List"
    assert arns("s3", "bucket") == {"arn:${Partition}:s3:::${BucketName}"}
    assert arns("iam", "role") == {"arn:${Partition}:iam::${Account}:role/${RoleNameWithPath}"}
    assert arns("ec2", "instance") == {
        "arn:${Partition}:ec2:${Region}:${Account}:instance/${InstanceId}"
    }
    assert empty_store.operation_actions("aws", "s3", "HeadBucket") == ["s3:ListBucket"]
    # Operations can require actions in other services.
    assert "iam:PassRole" in empty_store.operation_actions("aws", "ec2", "RunInstances")


def test_catalog_actions_usable_for_permissions(empty_store, catalog):
    """Catalog ARN formats flow through to permission lookups."""
    from iac_deployer_policy.db import Version

    ingest_catalog(empty_store, CatalogAdapter(catalog))
    s = empty_store
    with s.transaction():
        s.upsert_provider("aws", "registry.terraform.io/hashicorp/aws", "aws")
        s.add_version("aws", Version(6, 0, 0))
        s.upsert_resource_type("aws", "aws_iam_role", since=Version(6, 0, 0))
        s.add_permission(
            "aws",
            "aws_iam_role",
            Operation.CREATE,
            "iam:CreateRole",
            since=Version(6, 0, 0),
            source="manual",
            confidence="high",
        )
    [perm] = s.get_permissions("aws", "aws_iam_role", Operation.CREATE)
    assert perm.arn_patterns == ("arn:${Partition}:iam::${Account}:role/${RoleNameWithPath}",)


def test_catalog_reingest_is_idempotent(empty_store, catalog):
    ingest_catalog(empty_store, CatalogAdapter(catalog))
    before = [line for line in empty_store.conn.iterdump() if "ingest_runs" not in line]
    ingest_catalog(empty_store, CatalogAdapter(catalog))
    after = [line for line in empty_store.conn.iterdump() if "ingest_runs" not in line]
    assert after == before
    statuses = [r[0] for r in empty_store.conn.execute("SELECT status FROM ingest_runs")]
    assert statuses == ["succeeded", "succeeded"]


def test_unresolved_references_skipped(empty_store):
    """Real data has actions citing undefined resource types (e.g. ivs)."""
    document = {
        "Name": "ivs",
        "Actions": [
            {"Name": "TagResource", "Resources": [{"Name": "Missing"}, {"Name": "Channel"}]}
        ],
        "Resources": [{"Name": "Channel", "ARNFormats": ["arn:${Partition}:ivs:::channel/*"]}],
        "Operations": [
            {"Name": "TagResource", "AuthorizedActions": [{"Service": "ivs", "Name": "Nope"}]}
        ],
    }
    result = ingest_catalog(empty_store, CatalogAdapter((sr.parse_service(document),)))
    assert result.unresolved == [
        "ivs:TagResource -> resource type Missing",
        "operation ivs:TagResource -> action ivs:Nope",
    ]
