import json
import subprocess
from pathlib import Path

import pytest

from iac_deployer_policy.db import Phase, Version
from iac_deployer_policy.ingest import terraform_schema as ts
from iac_deployer_policy.ingest.aws import AwsAdapter
from iac_deployer_policy.ingest.base import Catalog, Release
from iac_deployer_policy.ingest.runner import ingest

FIXTURE = Path(__file__).parent / "fixtures" / "aws_provider_schema.json"
SOURCE = "registry.terraform.io/hashicorp/aws"


@pytest.fixture
def document():
    return json.loads(FIXTURE.read_text())


# -- parsing ----------------------------------------------------------------------------


def test_parse_schema_types(document):
    specs = ts.parse_schema(document, SOURCE)
    assert [(s.kind, s.name) for s in specs] == [
        ("resource", "aws_iam_role"),
        ("resource", "aws_s3_bucket"),
        ("data_source", "aws_s3_bucket"),
        ("ephemeral", "aws_bedrockruntime_apply_guardrail"),
    ]


def test_parse_schema_attributes(document):
    bucket = next(s for s in ts.parse_schema(document, SOURCE) if s.name == "aws_s3_bucket")
    attrs = {a.path: a for a in bucket.attributes}
    assert attrs["bucket"].optional and attrs["bucket"].computed
    assert attrs["arn"].computed and not attrs["arn"].optional
    assert attrs["acl"].deprecated
    assert attrs["cors_rule"].is_block and attrs["cors_rule"].optional
    assert attrs["cors_rule.allowed_methods"].required
    assert [a.path for a in bucket.attributes] == sorted(attrs)


def test_parse_nested_attributes():
    """Plugin-framework nested attributes are flattened like blocks."""
    document = {
        "provider_schemas": {
            SOURCE: {
                "resource_schemas": {
                    "aws_thing": {
                        "block": {
                            "attributes": {
                                "settings": {
                                    "optional": True,
                                    "nested_type": {
                                        "nesting_mode": "single",
                                        "attributes": {"mode": {"required": True}},
                                    },
                                }
                            },
                            "block_types": {
                                "timeouts": {"nesting_mode": "single", "min_items": 0, "block": {}},
                                "rule": {
                                    "nesting_mode": "list",
                                    "min_items": 1,
                                    "block": {"attributes": {"id": {"computed": True}}},
                                },
                            },
                        }
                    }
                }
            }
        }
    }
    [thing] = ts.parse_schema(document, SOURCE)
    assert {a.path: (a.is_block, a.required, a.optional) for a in thing.attributes} == {
        "settings": (False, False, True),
        "settings.mode": (False, True, False),
        "timeouts": (True, False, True),
        "rule": (True, True, False),
        "rule.id": (False, False, False),
    }


def test_parse_schema_missing_provider(document):
    with pytest.raises(ts.ProviderSchemaError):
        ts.parse_schema(document, "registry.terraform.io/hashicorp/google")


@pytest.mark.parametrize("source", ["hashicorp/aws", "registry.opentofu.org/hashicorp/aws"])
def test_unsupported_source(source):
    with pytest.raises(ts.ProviderSchemaError):
        ts._short_source(source)


# -- registry -----------------------------------------------------------------------------


class FakeResponse:
    def __init__(self, data):
        self.data = json.dumps(data).encode()

    def read(self, *args):
        return self.data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_latest_release(monkeypatch):
    urls = []

    def urlopen(request, timeout):
        urls.append(request.full_url)
        return FakeResponse({"version": "6.75.0", "tag": "v6.75.0"})

    monkeypatch.setattr(ts.urllib.request, "urlopen", urlopen)
    assert ts.latest_release(SOURCE) == Release(Version(6, 75, 0), "v6.75.0")
    assert urls == ["https://registry.terraform.io/v1/providers/hashicorp/aws"]


def test_latest_release_error(monkeypatch):
    def urlopen(request, timeout):
        raise OSError("offline")

    monkeypatch.setattr(ts.urllib.request, "urlopen", urlopen)
    with pytest.raises(ts.ProviderSchemaError, match="offline"):
        ts.latest_release(SOURCE)


# -- running terraform ----------------------------------------------------------------------


@pytest.fixture
def fake_terraform(monkeypatch, document):
    """Pretend terraform is installed; record invocations and the generated config."""
    calls = []

    def run(args, cwd, env, **kwargs):
        calls.append({"args": args[1:], "main_tf": (Path(cwd) / "main.tf").read_text(), "env": env})
        stdout = json.dumps(document) if args[1:3] == ["providers", "schema"] else ""
        return subprocess.CompletedProcess(args, 0, stdout=stdout, stderr="")

    monkeypatch.setenv(ts.TERRAFORM_ENV_VAR, "/opt/terraform")
    monkeypatch.setattr(ts.subprocess, "run", run)
    return calls


def test_fetch_schema_runs_terraform_pinned(fake_terraform, tmp_path, document):
    assert ts.fetch_schema(SOURCE, Version(6, 75, 0), tmp_path) == document
    assert [c["args"][:2] for c in fake_terraform] == [
        ["init", "-input=false"],
        ["providers", "schema"],
    ]
    assert (
        'aws = { source = "hashicorp/aws", version = "= 6.75.0" }' in fake_terraform[0]["main_tf"]
    )
    assert fake_terraform[0]["env"]["TF_PLUGIN_CACHE_DIR"] == str(tmp_path / "terraform-plugins")


def test_fetch_schema_cached(fake_terraform, tmp_path, document):
    ts.fetch_schema(SOURCE, Version(6, 75, 0), tmp_path)
    fake_terraform.clear()
    assert ts.fetch_schema(SOURCE, Version(6, 75, 0), tmp_path) == document
    assert fake_terraform == []
    assert (tmp_path / "terraform-schema" / "hashicorp-aws@6.75.0.json").exists()


def test_fetch_schema_terraform_failure(monkeypatch, tmp_path):
    def run(args, **kwargs):
        raise subprocess.CalledProcessError(1, args, stderr="Error: Failed to query providers")

    monkeypatch.setenv(ts.TERRAFORM_ENV_VAR, "/opt/terraform")
    monkeypatch.setattr(ts.subprocess, "run", run)
    with pytest.raises(ts.ProviderSchemaError, match="Failed to query providers"):
        ts.fetch_schema(SOURCE, Version(6, 75, 0), tmp_path)


def test_terraform_missing(monkeypatch):
    monkeypatch.delenv(ts.TERRAFORM_ENV_VAR, raising=False)
    monkeypatch.setattr(ts.shutil, "which", lambda name: None)
    with pytest.raises(ts.ProviderSchemaError, match="terraform not found"):
        ts.terraform_binary()


# -- AWS adapter end to end (acceptance) ------------------------------------------------------


@pytest.fixture
def aws_adapter(monkeypatch, document, tmp_path):
    adapter = AwsAdapter(cache_dir=tmp_path)
    monkeypatch.setattr(adapter, "catalog", lambda: Catalog())
    monkeypatch.setattr(
        "iac_deployer_policy.ingest.aws.latest_release",
        lambda source: Release(Version(6, 75, 0), "v6.75.0"),
    )
    monkeypatch.setattr(
        "iac_deployer_policy.ingest.aws.fetch_schema", lambda source, version, cache: document
    )
    monkeypatch.setattr(
        "iac_deployer_policy.ingest.aws.analyzer_output",
        lambda *args: {"schema_version": 1, "resource_types": []},
    )
    return adapter


def test_aws_ingest_loads_every_type(empty_store, aws_adapter, document):
    result = ingest(empty_store, aws_adapter)
    provider = document["provider_schemas"][SOURCE]
    expected = sorted(
        [
            *provider["resource_schemas"],
            *(f"data.{n}" for n in provider["data_source_schemas"]),
            *(f"ephemeral.{n}" for n in provider["ephemeral_resource_schemas"]),
        ]
    )
    assert result.resource_types_added == expected
    [aws] = empty_store.list_providers()
    assert aws.versions == (Version(6, 75, 0),)
    assert empty_store.has_attribute("aws", "aws_s3_bucket", "versioning.enabled")
    assert empty_store.has_attribute("aws", "aws_s3_bucket", "bucket", kind="data_source")
    assert not empty_store.has_attribute("aws", "aws_s3_bucket", "no_such_argument")
    assert empty_store.get_permissions("aws", "aws_s3_bucket", Phase.PLAN) == []


def test_aws_ingest_idempotent(empty_store, aws_adapter):
    ingest(empty_store, aws_adapter)
    before = [line for line in empty_store.conn.iterdump() if "ingest_runs" not in line]
    assert not ingest(empty_store, aws_adapter).changed
    after = [line for line in empty_store.conn.iterdump() if "ingest_runs" not in line]
    assert after == before


def test_attribute_changes_replace_rows(empty_store, aws_adapter, document, monkeypatch):
    ingest(empty_store, aws_adapter)
    bucket = document["provider_schemas"][SOURCE]["resource_schemas"]["aws_s3_bucket"]
    bucket["block"]["attributes"]["brand_new"] = {"optional": True}
    del bucket["block"]["attributes"]["acl"]
    ingest(empty_store, aws_adapter)
    assert empty_store.has_attribute("aws", "aws_s3_bucket", "brand_new")
    assert not empty_store.has_attribute("aws", "aws_s3_bucket", "acl")
