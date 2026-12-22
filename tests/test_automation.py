"""Unattended ingest of new provider releases (deppolicy-acr.8)."""

import json
import shlex
from pathlib import Path

import pytest
import yaml
from test_diff import NEXT
from test_source_analysis import BASE, Adapter

from iac_deployer_policy.ingest import cli

WORKFLOW = Path(__file__).parents[1] / ".github" / "workflows" / "ingest-aws.yml"


class ReleasingAdapter(Adapter):
    """Adapter whose 'current release' is whatever snapshot it was given."""

    def latest_version(self):
        return self._snapshot.release.version


@pytest.fixture
def releases(monkeypatch):
    current = {"snapshot": BASE}
    calls = {"snapshots": 0}

    class Tracking(ReleasingAdapter):
        def snapshot(self):
            calls["snapshots"] += 1
            return super().snapshot()

    monkeypatch.setitem(cli.ADAPTERS, "aws", lambda **_: Tracking(current["snapshot"]))
    return current, calls


def test_first_run_ingests(tmp_path, releases):
    status_file = tmp_path / "status.json"
    db = tmp_path / "db.sqlite"
    assert (
        cli.main(["run", "aws", "--db", str(db), "--if-new", "--status-out", str(status_file)]) == 0
    )
    status = json.loads(status_file.read_text())
    assert status == {
        "provider": "aws",
        "ingested": True,
        "version": "6.0.0",
        "previous_version": None,
        "changed": True,
        "permission_changes": None,
    }


def test_same_release_is_skipped(tmp_path, releases, capsys):
    _, calls = releases
    db = tmp_path / "db.sqlite"
    cli.main(["run", "aws", "--db", str(db)])
    calls["snapshots"] = 0
    status_file = tmp_path / "status.json"
    assert (
        cli.main(["run", "aws", "--db", str(db), "--if-new", "--status-out", str(status_file)]) == 0
    )
    assert "already ingested; nothing to do" in capsys.readouterr().out
    assert calls["snapshots"] == 0  # no expensive snapshot (analyzer, schema) built
    status = json.loads(status_file.read_text())
    assert (status["ingested"], status["version"], status["changed"]) == (False, "6.0.0", False)


def test_new_release_is_ingested_with_diff(tmp_path, releases):
    current, _ = releases
    db = tmp_path / "db.sqlite"
    cli.main(["run", "aws", "--db", str(db)])
    current["snapshot"] = NEXT  # the registry now reports 6.1.0
    status_file, diff_file = tmp_path / "status.json", tmp_path / "diff.md"
    assert (
        cli.main(
            [
                "run",
                "aws",
                "--db",
                str(db),
                "--if-new",
                "--status-out",
                str(status_file),
                "--diff-out",
                str(diff_file),
            ]
        )
        == 0
    )
    status = json.loads(status_file.read_text())
    assert (status["ingested"], status["version"], status["previous_version"]) == (
        True,
        "6.1.0",
        "6.0.0",
    )
    assert status["permission_changes"]["resource_types_added"] == 1
    assert diff_file.read_text().startswith("# aws 6.0.0 → 6.1.0")


def test_without_if_new_reingests(tmp_path, releases):
    _, calls = releases
    db = tmp_path / "db.sqlite"
    cli.main(["run", "aws", "--db", str(db)])
    cli.main(["run", "aws", "--db", str(db)])
    assert calls["snapshots"] == 2


def test_aws_adapter_latest_version(monkeypatch):
    from iac_deployer_policy.db import Version
    from iac_deployer_policy.ingest.aws import AwsAdapter
    from iac_deployer_policy.ingest.base import Release

    monkeypatch.setattr(
        "iac_deployer_policy.ingest.aws.latest_release",
        lambda source: Release(Version(6, 76, 0), "v6.76.0"),
    )
    assert AwsAdapter().latest_version() == Version(6, 76, 0)


# -- workflow --------------------------------------------------------------------------------------


repo_only = pytest.mark.skipif(not WORKFLOW.exists(), reason="workflows are not in the sdist")


@repo_only
def test_workflow_uses_valid_cli_flags():
    """Keep the workflow's deppolicy-ingest invocation in sync with the CLI."""
    workflow = yaml.safe_load(WORKFLOW.read_text())
    steps = workflow["jobs"]["ingest"]["steps"]
    script = next(s["run"] for s in steps if "deppolicy-ingest run" in s.get("run", ""))
    joined = script.replace("\\\n", " ")  # line continuations
    line = next(x for x in joined.splitlines() if "deppolicy-ingest run" in x)
    command = line.split("deppolicy-ingest", 1)[1]
    argv = [a for a in shlex.split(command) if not a.startswith("$")]
    args = cli.build_parser().parse_args(argv)
    assert args.status_out and args.diff_out
    assert "--if-new" in script


@repo_only
def test_workflow_needs_no_aws_credentials():
    text = WORKFLOW.read_text()
    assert "aws-actions/configure-aws-credentials" not in text
    assert "AWS_ACCESS_KEY_ID" not in text
    workflow = yaml.safe_load(text)
    assert workflow["permissions"] == {"contents": "write"}


@repo_only
def test_workflow_ingests_awscc_with_valid_flags():
    workflow = yaml.safe_load(WORKFLOW.read_text())
    steps = workflow["jobs"]["ingest"]["steps"]
    script = next(s["run"] for s in steps if "deppolicy-ingest run" in s.get("run", ""))
    joined = script.replace("\\\n", " ")
    line = next(x for x in joined.splitlines() if "deppolicy-ingest run awscc" in x)
    command = line.split("deppolicy-ingest", 1)[1].split(";", 1)[0]
    argv = [a for a in shlex.split(command) if not a.startswith("$")]
    args = cli.build_parser().parse_args(argv)
    assert args.provider == "awscc"
    assert args.status_out and args.diff_out


@repo_only
def test_workflow_publishes_the_manifest():
    """fetch-db relies on manifest.json to see awscc-only updates (deppolicy-uga)."""
    text = WORKFLOW.read_text()
    assert "python -m iac_deployer_policy.fetch manifest work/deppolicy.sqlite" in text
    assert "work/manifest.json" in text.split("assets=(", 1)[1].split(")", 1)[0]
