"""Regression tests for the Copilot review of PR #1 (deppolicy-acr.27): ingest, fetch-db,
paths and cleanup. Coverage, policy and analyzer fixes are tested next to their code."""

import json
import re
import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest
from test_source_analysis import BASE, V1, V2, Adapter

from iac_deployer_policy import benchmark as bench
from iac_deployer_policy import capture as cap
from iac_deployer_policy import fetch
from iac_deployer_policy.capture import CaptureError
from iac_deployer_policy.db import PermissionStore, Phase, Version, connect, init_db
from iac_deployer_policy.db.connection import SchemaVersionError, _migrations
from iac_deployer_policy.ingest import terraform_schema
from iac_deployer_policy.ingest.aws import source_analysis as sa
from iac_deployer_policy.ingest.base import (
    Catalog,
    CatalogAction,
    CatalogOperation,
    CatalogResourceType,
    CatalogSdkMethod,
    CatalogService,
    Release,
)
from iac_deployer_policy.ingest.runner import ingest, ingest_catalog

# -- #15, #16: catalog refresh drops links the catalog no longer lists ------------------------


class CatalogOnly:
    name = "aws"
    source = "registry.terraform.io/hashicorp/aws"
    cloud = "aws"

    def __init__(self, catalog):
        self._catalog = catalog

    def catalog(self):
        return self._catalog


def widget_catalog(*, linked: bool) -> Catalog:
    return Catalog(
        services=(
            CatalogService(
                prefix="widget",
                name="Widget",
                resource_types=(CatalogResourceType("thing", "arn:${Partition}:widget:::thing/*"),),
                actions=(
                    CatalogAction(
                        "Get",
                        resource_types=(("thing", False),) if linked else (),
                        condition_keys=("widget:Tag",) if linked else (),
                    ),
                    CatalogAction("Audit"),
                ),
                operations=(
                    CatalogOperation(
                        "GetThing",
                        actions=("widget:Get", "widget:Audit") if linked else ("widget:Get",),
                        sdk_methods=(CatalogSdkMethod("Boto3", "widget", "get_thing"),)
                        if linked
                        else (),
                    ),
                ),
            ),
        )
    )


def test_catalog_refresh_prunes_stale_links(empty_store):
    ingest_catalog(empty_store, CatalogOnly(widget_catalog(linked=True)))
    assert empty_store.action_details("aws", "widget:Get")[0] == (
        "arn:${Partition}:widget:::thing/*",
    )
    assert empty_store.operation_actions("aws", "widget", "GetThing") == [
        "widget:Audit",
        "widget:Get",
    ]
    ingest_catalog(empty_store, CatalogOnly(widget_catalog(linked=False)))
    arns, keys, _ = empty_store.action_details("aws", "widget:Get")
    assert (arns, keys) == ((), ())
    assert empty_store.operation_actions("aws", "widget", "GetThing") == ["widget:Get"]
    methods = empty_store.conn.execute("SELECT count(*) FROM catalog_operation_sdk_methods")
    assert methods.fetchone()[0] == 0
    before = list(empty_store.conn.iterdump())
    ingest_catalog(empty_store, CatalogOnly(widget_catalog(linked=False)))
    assert [x for x in empty_store.conn.iterdump() if "ingest_runs" not in x] == [
        x for x in before if "ingest_runs" not in x
    ]


# -- #17: ended rows keep their evidence -------------------------------------------------------


def test_historical_rows_keep_evidence(empty_store):
    ingest(empty_store, Adapter(BASE))
    later = replace(
        BASE,
        release=Release(V2, "v6.1.0"),
        sdk_calls=tuple(c for c in BASE.sdk_calls if c.api_operation != "GetRole"),
    )
    ingest(empty_store, Adapter(later))
    [get_role] = [
        c
        for c in empty_store.get_sdk_calls("aws", "aws_iam_role", Phase.PLAN, version=V1)
        if c.api_operation == "GetRole"
    ]
    assert get_role.sources == ("source_analysis",)
    assert get_role.sites == ("site",)
    assert get_role.confidence == "high"
    assert empty_store.get_sdk_calls("aws", "aws_iam_role", Phase.PLAN, version=V2) == []


# -- #14, #18: relative cache paths ------------------------------------------------------------


def test_analyzer_gets_absolute_paths(monkeypatch, tmp_path):
    seen = []

    def run(args, cwd=None):
        seen.append(args)
        out = Path(args[args.index("-out") + 1])
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("{}")

    monkeypatch.setattr(sa, "_run", run)
    monkeypatch.setattr(
        sa, "analyzer_command", lambda cache_dir=None: (["tfsdkcalls"], tmp_path / "analyzer")
    )
    monkeypatch.chdir(tmp_path)
    sa.run_analyzer("src", Release(V1), Path("cache/src/provider"), Path("cache/out.json"))
    [args] = seen
    assert Path(args[args.index("-dir") + 1]).is_absolute()
    assert Path(args[args.index("-out") + 1]).is_absolute()


def test_terraform_plugin_cache_is_absolute(monkeypatch, tmp_path):
    envs = []

    def run(args, cwd, env, **kwargs):
        envs.append(env)
        import subprocess

        out = json.dumps({"provider_schemas": {}}) if args[1:3] == ["providers", "schema"] else ""
        return subprocess.CompletedProcess(args, 0, stdout=out, stderr="")

    monkeypatch.setenv(terraform_schema.TERRAFORM_ENV_VAR, "/opt/terraform")
    monkeypatch.setattr(terraform_schema.subprocess, "run", run)
    monkeypatch.chdir(tmp_path)
    terraform_schema.fetch_schema(
        "registry.terraform.io/hashicorp/aws", Version(6, 0, 0), Path(".cache")
    )
    assert Path(envs[0]["TF_PLUGIN_CACHE_DIR"]).is_absolute()


# -- #3, #4: fetch-db keeps newer local data and migrates before "up to date" ------------------


@pytest.fixture
def published(monkeypatch, tmp_path):
    """A published 6.0.0 database served by a fake GitHub API."""
    from test_fetch import FakeGitHub, build_db

    fake = FakeGitHub()
    monkeypatch.setattr(fetch.urllib.request, "urlopen", fake.urlopen)
    monkeypatch.setenv(fetch.REPO_ENV_VAR, "owner/repo")
    fake.release("aws-db-v6.0.0", build_db(tmp_path, BASE, name="pub.sqlite"))
    return fake


def test_fetch_keeps_newer_local_database(published, tmp_path):
    target = tmp_path / "db.sqlite"
    init_db(target)
    store = PermissionStore(connect(target))
    ingest(store, Adapter(BASE))
    ingest(store, Adapter(replace(BASE, release=Release(V2, "v6.1.0"))))
    store.close()
    result = fetch.fetch_db(target)
    assert not result.updated and "newer than the published 6.0.0" in result.message
    assert fetch.fetch_db(target, version="6.0.0").updated  # explicit version replaces it


def test_up_to_date_database_is_migrated(published, tmp_path):
    target = tmp_path / "db.sqlite"
    fetch.fetch_db(target)
    conn = sqlite3.connect(target)
    conn.execute("ALTER TABLE ingest_runs DROP COLUMN report")  # undo migration 8 ...
    conn.execute(f"PRAGMA user_version = {len(_migrations()) - 3}")  # ... and pretend older
    conn.commit()
    conn.close()
    with pytest.raises(SchemaVersionError):
        connect(target)
    result = fetch.fetch_db(target)
    assert not result.updated
    connect(target).close()  # migrated, so the server can open it


def test_up_to_date_newer_schema_refused(published, tmp_path):
    target = tmp_path / "db.sqlite"
    fetch.fetch_db(target)
    conn = sqlite3.connect(target)
    conn.execute(f"PRAGMA user_version = {len(_migrations()) + 1}")
    conn.commit()
    conn.close()
    with pytest.raises(fetch.FetchError, match="upgrade the package"):
        fetch.fetch_db(target)


# -- #11: partial role setup is rolled back ----------------------------------------------------


class FakeIAM:
    def __init__(self, fail_on_attach: int):
        self.calls = []
        self.fail_on_attach = fail_on_attach

    def create_role(self, **kw):
        self.calls.append(("create_role", kw["RoleName"]))
        return {"Role": {"Arn": "arn:aws:iam::1:role/x"}}

    def attach_role_policy(self, RoleName, PolicyArn):
        self.calls.append(("attach", PolicyArn))
        if len([c for c in self.calls if c[0] == "attach"]) == self.fail_on_attach:
            raise RuntimeError("LimitExceeded")

    def detach_role_policy(self, RoleName, PolicyArn):
        self.calls.append(("detach", PolicyArn))

    def delete_role(self, RoleName):
        self.calls.append(("delete_role", RoleName))


def test_create_role_rolls_back_on_attach_failure():
    account = object.__new__(bench.Boto3Account)
    account._iam = FakeIAM(fail_on_attach=2)
    with pytest.raises(RuntimeError, match="LimitExceeded"):
        account.create_role("r", {}, ["p1", "p2"])
    assert account._iam.calls[-2:] == [("detach", "p1"), ("delete_role", "r")]


# -- #12, #13: Terraform state survives a failed cleanup ---------------------------------------


def test_benchmark_keeps_state_when_cleanup_fails(policy_store, monkeypatch, tmp_path):
    from test_benchmark import PLAN, FakeAccount

    class Failing:
        def __init__(self, fixture, workdir, terraform="terraform", env=None):
            self.workdir = Path(workdir)
            self.workdir.mkdir(parents=True, exist_ok=True)
            self.env = env

        def run(self, args, log=None):
            if args[0] == "show":
                return json.dumps(PLAN)
            if log is not None and log.stem == "apply":
                raise CaptureError("apply failed")
            if "-auto-approve" in args and self.env is None:
                raise CaptureError("destroy failed")
            (self.workdir / "terraform.tfstate").write_text("{}")
            return ""

    monkeypatch.setattr(bench, "Runner", Failing)
    fixture = tmp_path / "f"
    fixture.mkdir()
    (fixture / "main.tf").write_text("#")
    result = bench.run_benchmark(
        policy_store, fixture, FakeAccount(), region="us-east-1", propagation_delay=0
    )
    [kept] = [c for c in result.cleanup if "RESOURCES MAY REMAIN" in c]
    path = Path(re.search(r"state kept in (\S+):", kept).group(1))
    assert (path / "terraform.tfstate").exists()


def test_capture_keeps_state_when_cleanup_fails(ingested_store, monkeypatch, tmp_path):
    from test_capture import FakeRunner

    class Failing(FakeRunner):
        def run(self, args, log=None):
            if "-var-file=update.tfvars" in args or "-auto-approve" in args:
                raise CaptureError("boom")
            return super().run(args, log)

    monkeypatch.setattr(cap, "Runner", lambda fixture, workdir, _tf: Failing(fixture, workdir))
    fixture = tmp_path / "iam_role"
    fixture.mkdir()
    (fixture / "main.tf").write_text('resource "aws_iam_role" "this" {}\n')
    (fixture / "update.tfvars").write_text("")
    with pytest.raises(CaptureError, match="cleanup destroy failed") as excinfo:
        cap.capture(ingested_store, fixture)
    path = Path(re.search(r"resources may remain in (\S+):", str(excinfo.value)).group(1))
    assert path.exists()


@pytest.fixture
def ingested_store(empty_store):
    ingest(empty_store, Adapter(BASE))
    return empty_store
