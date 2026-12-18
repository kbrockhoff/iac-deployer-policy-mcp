"""Permission diff between releases (deppolicy-acr.7)."""

import json
from dataclasses import replace

import pytest
from test_source_analysis import BASE, V1, V2, Adapter, call

from iac_deployer_policy import diff as d
from iac_deployer_policy.db import Operation, PermissionStore, connect
from iac_deployer_policy.ingest import cli
from iac_deployer_policy.ingest.base import Release, ResourceTypeSpec
from iac_deployer_policy.ingest.runner import ingest

ROLE_CALLS_REPLACED = ("GetRole", "TagRole")

NEXT = replace(
    BASE,
    release=Release(V2, "v6.1.0"),
    resource_types=(
        *(t for t in BASE.resource_types if t.name != "aws_instance"),
        ResourceTypeSpec("aws_new_thing"),
    ),
    sdk_calls=(
        *(
            c
            for c in BASE.sdk_calls
            if c.resource_type != "aws_instance"
            and not (
                c.resource_type == "aws_iam_role" and c.api_operation in ("GetRole", "TagRole")
            )
        ),
        call("aws_iam_role", Operation.READ, "iam", "PassRole"),  # added
        call("aws_iam_role", Operation.UPDATE, "iam", "TagRole"),  # now always needed
        call("aws_new_thing", Operation.READ, "iam", "GetRole"),
    ),
)


@pytest.fixture
def store(empty_store):
    first = ingest(empty_store, Adapter(BASE))
    assert first.permission_diff is None  # nothing to compare the first release with
    return empty_store


def test_new_release_diff(store):
    result = ingest(store, Adapter(NEXT))
    diff = result.permission_diff
    assert (diff["from_version"], diff["to_version"]) == ("6.0.0", "6.1.0")
    assert diff["resource_types_added"] == ["aws_new_thing"]
    assert diff["resource_types_removed"] == ["aws_instance"]
    by_type = {c["resource_type"]: c for c in diff["changes"]}
    assert set(by_type) == {"aws_iam_role", "aws_instance", "aws_new_thing"}  # not s3
    role = by_type["aws_iam_role"]
    assert role["added"] == [{"action": "iam:PassRole", "operation": "read"}]
    assert role["removed"] == [{"action": "iam:GetRole", "operation": "read"}]
    assert role["changed"] == [
        {"action": "iam:TagRole", "operation": "update", "before": ["tags"], "after": "always"}
    ]
    instance = by_type["aws_instance"]
    assert instance["added"] == [] and instance["removed"]
    assert diff["summary"]["permissions_changed"] == 1


def test_same_release_diff_is_empty(store):
    result = ingest(store, Adapter(BASE))
    assert d.is_empty(result.permission_diff)
    assert d.to_markdown(result.permission_diff).endswith("No permission changes.\n")


def test_run_record_stores_report(store):
    ingest(store, Adapter(NEXT))
    row = store.conn.execute(
        "SELECT summary, report FROM ingest_runs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    assert json.loads(row["summary"])["permission_diff"]["resource_types_added"] == 1
    assert json.loads(row["report"])["to_version"] == "6.1.0"


def test_diff_any_two_releases_and_filter(store):
    ingest(store, Adapter(NEXT))
    full = d.diff_versions(store, V1, V2)
    only_role = d.diff_versions(store, V1, V2, resource_types=["aws_iam_role"])
    assert [c["resource_type"] for c in only_role["changes"]] == ["aws_iam_role"]
    assert only_role["changes"][0] == next(
        c for c in full["changes"] if c["resource_type"] == "aws_iam_role"
    )
    backwards = d.diff_versions(store, V2, V1, resource_types=["aws_iam_role"])
    assert backwards["changes"][0]["added"] == [{"action": "iam:GetRole", "operation": "read"}]
    assert d.is_empty(d.diff_versions(store, V2, V2))


def test_conditional_entries(store):
    ingest(store, Adapter(NEXT))
    # Back in time: TagRole on update was conditional on tags in 6.0.0.
    diff = d.diff_versions(store, V2, V1, resource_types=["aws_iam_role"])
    [changed] = diff["changes"][0]["changed"]
    assert (changed["before"], changed["after"]) == ("always", ["tags"])


def test_markdown(store):
    result = ingest(store, Adapter(NEXT))
    md = d.to_markdown(result.permission_diff)
    assert md.startswith("# aws 6.0.0 → 6.1.0: deployer permission changes")
    assert "## Resource types added\n\n- `aws_new_thing`" in md
    assert "### `aws_iam_role`" in md
    assert "- added `iam:PassRole` (read)" in md
    assert "- changed `iam:TagRole` (update): when tags -> always" in md


# -- CLI ----------------------------------------------------------------------------------------


@pytest.fixture
def two_releases(db_path):
    store = PermissionStore(connect(db_path))
    ingest(store, Adapter(BASE))
    ingest(store, Adapter(NEXT))
    store.close()
    return db_path


def test_cli_diff(two_releases, capsys):
    assert cli.main(["diff", "6.0.0", "--db", str(two_releases)]) == 0
    assert "### `aws_iam_role`" in capsys.readouterr().out
    args = [
        "diff",
        "6.0.0",
        "6.1.0",
        "--format",
        "json",
        "--resource-type",
        "aws_iam_role",
        "--db",
        str(two_releases),
    ]
    assert cli.main(args) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["resource_types_changed"] == 1


@pytest.mark.parametrize("version", ["5.0.0", "6.0"])
def test_cli_diff_bad_version(two_releases, capsys, version):
    assert cli.main(["diff", version, "--db", str(two_releases)]) == 1
    assert "deppolicy-ingest:" in capsys.readouterr().err


def test_cli_run_diff_out(tmp_path, monkeypatch, capsys):
    snapshots = iter([BASE, NEXT])
    monkeypatch.setitem(cli.ADAPTERS, "aws", lambda **_: Adapter(next(snapshots)))
    db = tmp_path / "db.sqlite"
    assert cli.main(["run", "aws", "--db", str(db)]) == 0
    out = tmp_path / "diff.md"
    assert cli.main(["run", "aws", "--db", str(db), "--diff-out", str(out)]) == 0
    assert "vs 6.0.0: 3 types with permission changes" in capsys.readouterr().out
    assert out.read_text().startswith("# aws 6.0.0 → 6.1.0")


# -- MCP tool (deppolicy-acr.14) -----------------------------------------------------------------


@pytest.fixture
def ro_two_releases(two_releases):
    store = PermissionStore(connect(two_releases, read_only=True))
    yield store
    store.close()


def test_tool_defaults_to_latest_vs_previous(ro_two_releases):
    from test_server import call

    result = call(ro_two_releases, "diff_provider_versions").structured_content
    assert (result["from_version"], result["to_version"]) == ("6.0.0", "6.1.0")
    role = next(c for c in result["changes"] if c["resource_type"] == "aws_iam_role")
    assert role["added"] == [{"action": "iam:PassRole", "operation": "read"}]
    assert role["removed"] == [{"action": "iam:GetRole", "operation": "read"}]
    assert result["resource_types_added"] == ["aws_new_thing"]
    assert "markdown" not in result


def test_tool_explicit_versions_filter_and_markdown(ro_two_releases):
    from test_server import call

    result = call(
        ro_two_releases,
        "diff_provider_versions",
        from_version="6.1.0",
        to_version="6.0.0",
        resource_types=["aws_iam_role"],
        markdown=True,
    ).structured_content
    [role] = result["changes"]
    assert role["added"] == [{"action": "iam:GetRole", "operation": "read"}]
    assert result["markdown"].startswith("# aws 6.1.0 → 6.0.0")


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        ({"from_version": "5.0.0"}, "has not been ingested"),
        ({"to_version": "6.1"}, "expected X.Y.Z"),
        ({"to_version": "6.0.0"}, "no aws release was ingested before 6.0.0"),
        ({"provider": "google"}, "unknown provider"),
    ],
)
def test_tool_errors(ro_two_releases, arguments, message):
    from fastmcp.exceptions import ToolError
    from test_server import call

    with pytest.raises(ToolError, match=message):
        call(ro_two_releases, "diff_provider_versions", **arguments)
