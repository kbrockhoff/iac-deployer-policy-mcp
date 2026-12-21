"""SDK calls from the Go analyzer: parsing, obtaining output, ingest and derived
permissions."""

import json
from dataclasses import replace
from pathlib import Path

import pytest
from test_sdk_calls import CatalogAdapter

from iac_deployer_policy.db import Operation, Phase, Version
from iac_deployer_policy.ingest import cli
from iac_deployer_policy.ingest.aws import source_analysis as sa
from iac_deployer_policy.ingest.base import Release, ResourceTypeSpec, SdkCallSpec, Snapshot
from iac_deployer_policy.ingest.runner import ingest, ingest_catalog

SOURCE = "registry.terraform.io/hashicorp/aws"
V1, V2 = Version(6, 0, 0), Version(6, 1, 0)
TYPES = (
    ResourceTypeSpec("aws_s3_bucket"),
    ResourceTypeSpec("aws_iam_role"),
    ResourceTypeSpec("aws_instance"),
    ResourceTypeSpec("aws_s3_bucket", "data_source"),
)


def analyzer_doc(version="6.0.0", **extra):
    return {
        "schema_version": 1,
        "provider": SOURCE,
        "version": version,
        "resource_types": [
            {
                "kind": "resource",
                "name": "aws_s3_bucket",
                "operations": {
                    "read": [
                        {
                            "package": "s3",
                            "operation": "HeadBucket",
                            "condition": "",
                            "confidence": "high",
                            "sites": ["bucket.go:10 via read", "bucket.go:20 via find"],
                        }
                    ],
                    "create": [
                        {
                            "package": "s3",
                            "operation": "CreateBucket",
                            "condition": "",
                            "confidence": "high",
                            "sites": ["bucket.go:30 via create"],
                        }
                    ],
                },
                "unanalysed": ["update: something odd"],
            },
            {"kind": "resource", "name": "aws_not_in_schema", "operations": {}},
        ],
        **extra,
    }


# -- parsing ---------------------------------------------------------------------------


def test_parse_one_spec_per_site():
    specs, warnings = sa.parse_sdk_calls(analyzer_doc(), SOURCE, Release(V1), TYPES)
    assert [(s.operation, s.api_operation, s.detail) for s in specs] == [
        (Operation.READ, "HeadBucket", "bucket.go:10 via read"),
        (Operation.READ, "HeadBucket", "bucket.go:20 via find"),
        (Operation.CREATE, "CreateBucket", "bucket.go:30 via create"),
    ]
    assert {s.source for s in specs} == {"source_analysis"}
    assert warnings == (
        "resource aws_s3_bucket: unanalysed update: something odd",
        "resource aws_not_in_schema: in provider source but not in schema; skipped",
    )


@pytest.mark.parametrize(
    ("doc", "message"),
    [
        ({**analyzer_doc(), "schema_version": 2}, "schema_version"),
        (analyzer_doc(version="5.0.0"), "version 5.0.0"),
        ({**analyzer_doc(), "provider": "registry.terraform.io/hashicorp/google"}, "google"),
    ],
)
def test_parse_rejects_mismatched_output(doc, message):
    with pytest.raises(sa.SourceAnalysisError, match=message):
        sa.parse_sdk_calls(doc, SOURCE, Release(V1), TYPES)


# -- obtaining analyzer output -----------------------------------------------------------


def test_supplied_file_wins(tmp_path):
    path = tmp_path / "calls.json"
    path.write_text(json.dumps(analyzer_doc()))
    assert sa.analyzer_output(SOURCE, Release(V1), tmp_path / "cache", path) == analyzer_doc()


@pytest.fixture
def fake_tools(monkeypatch):
    """Fake git and analyzer: record commands, create the files they would."""
    commands = []

    def run(args, cwd=None):
        commands.append(args)
        if args[0] == "git":
            target = args[-1]
            Path(target).mkdir(parents=True)
            (Path(target) / "go.mod").write_text("module x\n")
        else:
            out = args[args.index("-out") + 1]
            Path(out).write_text(json.dumps(analyzer_doc()))

    monkeypatch.setattr(sa, "_run", run)
    monkeypatch.setenv(sa.ANALYZER_ENV_VAR, "/opt/tfsdkcalls")
    return commands


def test_checkout_and_run_then_cache(fake_tools, tmp_path):
    release = Release(V1, "v6.0.0")
    assert sa.analyzer_output(SOURCE, release, tmp_path) == analyzer_doc()
    git, analyzer = fake_tools
    assert git[:6] == ["git", "clone", "--quiet", "--depth", "1", "--branch"]
    assert git[6] == "v6.0.0"
    assert analyzer[0] == "/opt/tfsdkcalls"
    assert analyzer[analyzer.index("-dir") + 1] == str(
        tmp_path / "src" / "terraform-provider-aws@6.0.0"
    )
    fake_tools.clear()
    assert sa.analyzer_output(SOURCE, release, tmp_path) == analyzer_doc()
    assert fake_tools == []  # cached


def test_existing_checkout_reused(fake_tools, tmp_path):
    checkout = tmp_path / "src" / "terraform-provider-aws@6.0.0"
    checkout.mkdir(parents=True)
    (checkout / "go.mod").write_text("module x\n")
    sa.analyzer_output(SOURCE, Release(V1), tmp_path)
    assert [c[0] for c in fake_tools] == ["/opt/tfsdkcalls"]


@pytest.mark.skipif(
    not (sa._ANALYZER_DIR / "go.mod").exists(), reason="analyzer/ is not in the sdist"
)
def test_analyzer_command_from_source_tree(monkeypatch):
    monkeypatch.delenv(sa.ANALYZER_ENV_VAR, raising=False)
    monkeypatch.setattr(sa.shutil, "which", lambda name: "/usr/bin/go")
    command, cwd = sa.analyzer_command()
    assert command == ["go", "run", "./cmd/tfsdkcalls"]
    assert (cwd / "go.mod").exists()


def test_analyzer_needs_go_even_prebuilt(monkeypatch):
    monkeypatch.setenv(sa.ANALYZER_ENV_VAR, "/opt/tfsdkcalls")
    monkeypatch.setattr(sa.shutil, "which", lambda name: None)
    with pytest.raises(sa.SourceAnalysisError, match="needs Go on PATH"):
        sa.analyzer_command()


def test_analyzer_unavailable(monkeypatch, tmp_path):
    from iac_deployer_policy.ingest.aws import analyzer_download

    def no_release(cache_dir):
        raise analyzer_download.AnalyzerDownloadError("no release v9.9.9")

    monkeypatch.delenv(sa.ANALYZER_ENV_VAR, raising=False)
    monkeypatch.setattr(sa.shutil, "which", lambda name: "/usr/bin/go")
    monkeypatch.setattr(sa, "_ANALYZER_DIR", tmp_path / "nowhere")
    monkeypatch.setattr(analyzer_download, "ensure_analyzer", no_release)
    with pytest.raises(sa.SourceAnalysisError, match=r"no release v9\.9\.9.*--sdk-calls"):
        sa.analyzer_command(tmp_path)


# -- ingest and reconciliation -----------------------------------------------------------


def call(rt, op, package, api, detail="site", **kw):
    kw.setdefault("source", "source_analysis")
    kw.setdefault("confidence", "high")
    return SdkCallSpec(rt, op, package, api, detail=detail, **kw)


BASE = Snapshot(
    release=Release(V1, "v6.0.0"),
    catalog=CatalogAdapter().catalog(),
    resource_types=TYPES,
    sdk_calls=(
        call("aws_s3_bucket", Operation.READ, "s3", "HeadBucket", "bucket.go:10"),
        call("aws_s3_bucket", Operation.CREATE, "s3", "CreateBucket", "bucket.go:30"),
        call("aws_s3_bucket", Operation.DELETE, "s3", "MadeUpOperation"),
        call("aws_iam_role", Operation.READ, "iam", "GetRole"),
        call("aws_iam_role", Operation.CREATE, "iam", "CreateRole"),
        call("aws_iam_role", Operation.UPDATE, "iam", "TagRole", condition="tags"),
        call("aws_instance", Operation.CREATE, "ec2", "RunInstances"),
        call("aws_s3_bucket", Operation.READ, "s3", "HeadBucket", kind="data_source"),
    ),
)


class Adapter:
    name = "aws"
    source = SOURCE
    cloud = "aws"

    def __init__(self, snapshot):
        self._snapshot = snapshot

    def catalog(self):
        return self._snapshot.catalog

    def snapshot(self):
        return self._snapshot


def dump(store):
    return [line for line in store.conn.iterdump() if "ingest_runs" not in line]


def actions(store, rt, phase, **kw):
    return {p.action for p in store.get_permissions("aws", rt, phase, **kw)}


def test_ingest_records_sdk_calls(empty_store):
    result = ingest(empty_store, Adapter(BASE))
    assert "aws_s3_bucket read s3.HeadBucket" in result.sdk_calls_added
    assert "data.aws_s3_bucket read s3.HeadBucket" in result.sdk_calls_added
    assert result.unmapped_calls == ["s3.MadeUpOperation"]
    [head] = empty_store.get_sdk_calls("aws", "aws_s3_bucket", Phase.PLAN)
    assert (head.api_operation, head.sites) == ("HeadBucket", ("bucket.go:10",))


def test_reingest_same_release_changes_nothing(empty_store):
    ingest(empty_store, Adapter(BASE))
    before = dump(empty_store)
    assert not ingest(empty_store, Adapter(BASE)).changed
    assert dump(empty_store) == before


def test_new_release_versions_sdk_calls(empty_store):
    ingest(empty_store, Adapter(BASE))
    next_release = replace(
        BASE,
        release=Release(V2, "v6.1.0"),
        sdk_calls=(
            *(c for c in BASE.sdk_calls if c.api_operation != "GetRole"),
            call("aws_iam_role", Operation.READ, "iam", "PassRole"),
        ),
    )
    result = ingest(empty_store, Adapter(next_release))
    assert result.sdk_calls_added == ["aws_iam_role read iam.PassRole"]
    assert result.sdk_calls_removed == ["aws_iam_role read iam.GetRole"]
    assert actions(empty_store, "aws_iam_role", Phase.PLAN, version=V1) == {"iam:GetRole"}
    assert actions(empty_store, "aws_iam_role", Phase.PLAN, version=V2) == {"iam:PassRole"}


def test_moved_call_site_is_refreshed(empty_store):
    ingest(empty_store, Adapter(BASE))
    moved = replace(
        BASE,
        sdk_calls=tuple(
            replace(c, detail="bucket.go:99") if c.api_operation == "HeadBucket" else c
            for c in BASE.sdk_calls
        ),
    )
    result = ingest(empty_store, Adapter(moved))
    assert not result.changed
    [head] = empty_store.get_sdk_calls("aws", "aws_s3_bucket", Phase.PLAN)
    assert head.sites == ("bucket.go:99",)


def test_manual_permission_survives_ingest(empty_store):
    ingest(empty_store, Adapter(BASE))
    with empty_store.transaction():
        empty_store.add_permission(
            "aws",
            "aws_s3_bucket",
            Operation.CREATE,
            "s3:PutBucketTagging",
            since=V1,
            source="manual",
            confidence="high",
            condition="tags",
        )
    result = ingest(empty_store, Adapter(BASE))
    assert result.permissions_removed == []
    assert "s3:PutBucketTagging" in actions(empty_store, "aws_s3_bucket", Phase.APPLY)


def test_empirical_evidence_keeps_call_open(empty_store):
    ingest(empty_store, Adapter(BASE))
    with empty_store.transaction():
        empty_store.add_sdk_call(
            "aws",
            "aws_iam_role",
            Operation.READ,
            "iam",
            "GetRole",
            since=V1,
            source="empirical",
            confidence="high",
            detail="capture-1",
        )
    without = replace(
        BASE, sdk_calls=tuple(c for c in BASE.sdk_calls if c.api_operation != "GetRole")
    )
    result = ingest(empty_store, Adapter(without))
    assert result.sdk_calls_removed == []  # empirical evidence remains
    [get_role] = empty_store.get_sdk_calls("aws", "aws_iam_role", Phase.PLAN)
    assert get_role.sites == ("capture-1",)
    assert get_role.sources == ("empirical",)


def test_snapshot_may_not_carry_unmanaged_sources(empty_store):
    bad = replace(
        BASE,
        sdk_calls=(
            *BASE.sdk_calls,
            call("aws_iam_role", Operation.READ, "iam", "GetRole", source="manual"),
        ),
    )
    with pytest.raises(RuntimeError, match="not managed"):
        ingest(empty_store, Adapter(bad))


# -- derived permissions (acceptance) --------------------------------------------------------


@pytest.fixture
def ingested(empty_store):
    ingest(empty_store, Adapter(BASE))
    return empty_store


def test_permissions_derived_from_calls(ingested):
    perms = ingested.get_permissions("aws", "aws_s3_bucket", Phase.PLAN)
    assert [(p.action, p.sdk_calls, p.sources) for p in perms] == [
        ("s3:ListBucket", ("s3.HeadBucket",), ("source_analysis",))
    ]
    assert perms[0].arn_patterns  # from the catalog


def test_derived_actions_are_catalog_actions(ingested):
    for rt in ("aws_s3_bucket", "aws_iam_role", "aws_instance"):
        for p in ingested.get_permissions("aws", rt, Phase.APPLY):
            assert ingested.has_catalog_action("aws", p.action), p.action
    # The unmapped call contributes nothing.
    assert actions(ingested, "aws_s3_bucket", Operation.DELETE) == set()


def test_secondary_tagging_action_is_conditional(ingested):
    create = ingested.get_permissions("aws", "aws_iam_role", Operation.CREATE)
    assert {(p.action, p.condition) for p in create} == {
        ("iam:CreateRole", ""),
        ("iam:TagRole", "tags"),
    }
    assert ingested.required_actions("aws", "aws_iam_role", Operation.CREATE) == ["iam:CreateRole"]


def test_cross_service_action_from_operation_map(ingested):
    run = ingested.get_permissions("aws", "aws_instance", Operation.CREATE)
    passrole = [p for p in run if p.action == "iam:PassRole"]
    assert [(p.condition, p.sdk_calls) for p in passrole] == [("", ("ec2.RunInstances",))]


def test_same_name_fallback_is_low_confidence(empty_store):
    snapshot = replace(BASE, sdk_calls=(call("aws_iam_role", Operation.UPDATE, "iam", "TagRole"),))
    ingest(empty_store, Adapter(snapshot))
    [tag] = empty_store.get_permissions("aws", "aws_iam_role", Operation.UPDATE)
    assert (tag.action, tag.confidence) == ("iam:TagRole", "low")


def test_stored_and_derived_merge(ingested):
    with ingested.transaction():
        ingested.add_permission(
            "aws",
            "aws_s3_bucket",
            Operation.READ,
            "s3:ListBucket",
            since=V1,
            source="empirical",
            confidence="medium",
            arn_pattern="arn:aws:s3:::tf-*",
        )
    [p] = ingested.get_permissions("aws", "aws_s3_bucket", Phase.PLAN)
    assert p.sources == ("empirical", "source_analysis")
    assert p.sdk_calls == ("s3.HeadBucket",)
    assert p.arn_patterns == ("arn:aws:s3:::tf-*",)
    assert p.confidence == "high"


def test_conditional_dropped_when_also_unconditional(ingested):
    with ingested.transaction():
        ingested.add_permission(
            "aws",
            "aws_iam_role",
            Operation.CREATE,
            "iam:CreateRole",
            since=V1,
            source="manual",
            confidence="high",
            condition="name",
        )
    create = ingested.get_permissions("aws", "aws_iam_role", Operation.CREATE)
    assert [(p.action, p.condition) for p in create if p.action == "iam:CreateRole"] == [
        ("iam:CreateRole", "")
    ]


def test_catalog_update_rederives_without_reingest(ingested):
    """Removing the operation map entry makes HeadBucket fall back to a same-named action
    (none exists), so it becomes unmapped -- no provider re-ingest needed."""
    ingested.conn.execute(
        """DELETE FROM catalog_operation_actions WHERE operation_id IN (
             SELECT o.id FROM catalog_operations o WHERE o.name = 'HeadBucket')"""
    )
    ingest_catalog(ingested, CatalogAdapter())  # restores it and clears caches
    assert actions(ingested, "aws_s3_bucket", Phase.PLAN) == {"s3:ListBucket"}
    ingested.conn.execute(
        """DELETE FROM catalog_operation_actions WHERE operation_id IN (
             SELECT o.id FROM catalog_operations o WHERE o.name = 'HeadBucket')"""
    )
    ingested.clear_caches()
    assert actions(ingested, "aws_s3_bucket", Phase.PLAN) == set()
    assert ("s3", "HeadBucket") in ingested.unmapped_sdk_calls("aws")


# -- CLI ---------------------------------------------------------------------------------


def test_cli_passes_sdk_calls_file(monkeypatch, tmp_path, capsys):
    seen = {}

    def factory(**options):
        seen.update(options)
        return Adapter(BASE)

    monkeypatch.setitem(cli.ADAPTERS, "aws", factory)
    calls_file = tmp_path / "calls.json"
    db = tmp_path / "db.sqlite"
    assert cli.main(["run", "aws", "--db", str(db), "--sdk-calls", str(calls_file)]) == 0
    assert seen["sdk_calls_file"] == calls_file
    out = capsys.readouterr().out
    assert "SDK calls added:        8" in out
    assert "unmapped: s3.MadeUpOperation" in out


def test_awscc_checkout_and_cache_are_per_provider(fake_tools, tmp_path):
    release = Release(V1, "v6.0.0")
    doc = sa.analyzer_output(
        SOURCE, release, tmp_path, provider="awscc", repo=sa.AWSCC_PROVIDER_REPO
    )
    assert doc == analyzer_doc()
    git, analyzer = fake_tools
    assert git[7] == sa.AWSCC_PROVIDER_REPO
    assert analyzer[analyzer.index("-dir") + 1] == str(
        tmp_path / "src" / "terraform-provider-awscc@6.0.0"
    )
    assert (tmp_path / "sdk-calls" / "awscc@6.0.0.json").exists()
    assert not (tmp_path / "sdk-calls" / "aws@6.0.0.json").exists()
