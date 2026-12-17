import json
from dataclasses import replace

import pytest

from iac_deployer_policy.db import Operation, PermissionStore, Phase, Version, connect
from iac_deployer_policy.ingest import cli
from iac_deployer_policy.ingest.base import (
    Catalog,
    CatalogAction,
    CatalogConditionKey,
    CatalogResourceType,
    CatalogService,
    PermissionSpec,
    Release,
    ResourceTypeSpec,
    Snapshot,
)
from iac_deployer_policy.ingest.runner import IngestError, ingest

V1, V2 = Version(1, 0, 0), Version(1, 1, 0)

CATALOG = Catalog(
    services=(
        CatalogService(
            prefix="s3",
            name="Amazon S3",
            resource_types=(CatalogResourceType("bucket", "arn:${Partition}:s3:::${BucketName}"),),
            condition_keys=(CatalogConditionKey("s3:x-amz-acl", "String"),),
            actions=tuple(
                CatalogAction(
                    name,
                    access_level="Write",
                    resource_types=(("bucket", True),),
                    condition_keys=keys,
                )
                for name, keys in [
                    ("ListBucket", ()),
                    ("GetBucketAcl", ()),
                    ("GetBucketTagging", ()),
                    ("CreateBucket", ("s3:x-amz-acl",)),
                    ("PutBucketTagging", ()),
                    ("DeleteBucket", ()),
                ]
            ),
        ),
    ),
)


def perm(op, action, rt="aws_s3_bucket", **kw):
    kw.setdefault("source", "source_analysis")
    kw.setdefault("confidence", "high")
    return PermissionSpec(rt, op, action, **kw)


BASE = Snapshot(
    release=Release(V1, "v1.0.0"),
    catalog=CATALOG,
    resource_types=(
        ResourceTypeSpec("aws_s3_bucket"),
        ResourceTypeSpec("aws_s3_bucket", "data_source"),
        ResourceTypeSpec("aws_s3_legacy"),
    ),
    permissions=(
        perm(Operation.READ, "s3:ListBucket"),
        perm(Operation.READ, "s3:GetBucketAcl"),
        perm(Operation.CREATE, "s3:CreateBucket"),
        perm(Operation.CREATE, "s3:PutBucketTagging", condition="tags"),
        perm(Operation.DELETE, "s3:DeleteBucket"),
        perm(Operation.READ, "s3:ListBucket", kind="data_source"),
        perm(Operation.READ, "s3:ListBucket", rt="aws_s3_legacy"),
    ),
)


class FakeAdapter:
    name = "aws"
    source = "registry.terraform.io/hashicorp/aws"
    cloud = "aws"

    def __init__(self, snapshot: Snapshot):
        self._snapshot = snapshot

    def snapshot(self) -> Snapshot:
        return self._snapshot


def dump(store: PermissionStore) -> list[str]:
    """Every statement needed to rebuild the DB, except ingest run records."""
    return [line for line in store.conn.iterdump() if "ingest_runs" not in line]


def runs(store):
    return store.conn.execute("SELECT * FROM ingest_runs ORDER BY id").fetchall()


def actions(store, phase, version=None, rt="aws_s3_bucket"):
    return {p.action for p in store.get_permissions("aws", rt, phase, version=version)}


# -- idempotency (acceptance criterion) ------------------------------------------


def test_reingesting_same_release_changes_nothing(empty_store):
    first = ingest(empty_store, FakeAdapter(BASE))
    assert first.changed
    before = dump(empty_store)

    second = ingest(empty_store, FakeAdapter(BASE))
    assert not second.changed
    assert dump(empty_store) == before
    assert [r["status"] for r in runs(empty_store)] == ["succeeded", "succeeded"]


def test_snapshot_order_does_not_matter(empty_store):
    ingest(empty_store, FakeAdapter(BASE))
    before = dump(empty_store)
    shuffled = replace(
        BASE,
        permissions=tuple(reversed(BASE.permissions)),
        resource_types=tuple(reversed(BASE.resource_types)),
    )
    assert not ingest(empty_store, FakeAdapter(shuffled)).changed
    assert dump(empty_store) == before


# -- first ingest -----------------------------------------------------------------


def test_first_ingest_populates_everything(empty_store):
    result = ingest(empty_store, FakeAdapter(BASE))
    assert result.catalog_actions == 6
    assert result.resource_types_added == ["aws_s3_bucket", "aws_s3_legacy", "data.aws_s3_bucket"]
    assert len(result.permissions_added) == 7
    assert "aws_s3_bucket create s3:PutBucketTagging [if tags]" in result.permissions_added

    [provider] = empty_store.list_providers()
    assert provider.versions == (V1,)
    assert actions(empty_store, Phase.APPLY) == {
        "s3:ListBucket",
        "s3:GetBucketAcl",
        "s3:CreateBucket",
        "s3:PutBucketTagging",
    }
    [create] = [
        p
        for p in empty_store.get_permissions("aws", "aws_s3_bucket", Operation.CREATE)
        if p.action == "s3:CreateBucket"
    ]
    assert create.arn_patterns == ("arn:${Partition}:s3:::${BucketName}",)
    assert create.condition_keys == ("s3:x-amz-acl",)


def test_run_record_has_summary(empty_store):
    ingest(empty_store, FakeAdapter(BASE))
    [run] = runs(empty_store)
    assert run["version"] == "1.0.0"
    assert run["finished_at"] is not None
    assert json.loads(run["summary"])["permissions_added"] == 7


# -- new release ------------------------------------------------------------------


NEXT = replace(
    BASE,
    release=Release(V2, "v1.1.0"),
    resource_types=(
        ResourceTypeSpec("aws_s3_bucket"),
        ResourceTypeSpec("aws_s3_bucket", "data_source"),
    ),
    permissions=(
        perm(Operation.READ, "s3:ListBucket"),
        perm(Operation.READ, "s3:GetBucketTagging"),  # added
        perm(Operation.CREATE, "s3:CreateBucket"),
        perm(Operation.CREATE, "s3:PutBucketTagging", condition="tags"),
        perm(Operation.DELETE, "s3:DeleteBucket"),
        perm(Operation.READ, "s3:ListBucket", kind="data_source"),
        # s3:GetBucketAcl and aws_s3_legacy removed
    ),
)


def test_new_release_versions_changes(empty_store):
    ingest(empty_store, FakeAdapter(BASE))
    result = ingest(empty_store, FakeAdapter(NEXT))

    assert result.resource_types_removed == ["aws_s3_legacy"]
    assert result.permissions_added == ["aws_s3_bucket read s3:GetBucketTagging"]
    assert result.permissions_removed == [
        "aws_s3_bucket read s3:GetBucketAcl",
        "aws_s3_legacy read s3:ListBucket",
    ]
    # Old release still answers with its own permissions; the new one with the new set.
    assert actions(empty_store, Phase.PLAN, V1) == {"s3:ListBucket", "s3:GetBucketAcl"}
    assert actions(empty_store, Phase.PLAN, V2) == {"s3:ListBucket", "s3:GetBucketTagging"}
    assert actions(empty_store, Phase.PLAN, V1, rt="aws_s3_legacy") == {"s3:ListBucket"}
    with pytest.raises(LookupError):
        actions(empty_store, Phase.PLAN, V2, rt="aws_s3_legacy")


def test_unchanged_mapping_keeps_original_since(empty_store):
    ingest(empty_store, FakeAdapter(BASE))
    ingest(empty_store, FakeAdapter(NEXT))
    count = empty_store.conn.execute(
        """SELECT count(*) FROM permissions pm
           JOIN catalog_actions a ON a.id = pm.action_id WHERE a.name = 'DeleteBucket'"""
    ).fetchone()[0]
    assert count == 1


def test_reingesting_same_release_with_changed_output_replaces_it(empty_store):
    """A fixed adapter re-run on the same release corrects it without empty ranges."""
    ingest(empty_store, FakeAdapter(BASE))
    ingest(empty_store, FakeAdapter(NEXT))
    corrected = replace(
        NEXT,
        permissions=tuple(p for p in NEXT.permissions if p.action != "s3:GetBucketTagging"),
    )
    result = ingest(empty_store, FakeAdapter(corrected))
    assert result.permissions_removed == ["aws_s3_bucket read s3:GetBucketTagging"]
    assert actions(empty_store, Phase.PLAN, V2) == {"s3:ListBucket"}
    leftover = empty_store.conn.execute(
        """SELECT count(*) FROM permissions pm
           JOIN catalog_actions a ON a.id = pm.action_id WHERE a.name = 'GetBucketTagging'"""
    ).fetchone()[0]
    assert leftover == 0


def test_older_release_refused(empty_store):
    ingest(empty_store, FakeAdapter(NEXT))
    before = dump(empty_store)
    with pytest.raises(IngestError, match="older than the latest"):
        ingest(empty_store, FakeAdapter(BASE))
    assert dump(empty_store) == before
    assert runs(empty_store)[-1]["status"] == "failed"


# -- provenance -------------------------------------------------------------------


def test_extra_provenance_does_not_count_as_change(empty_store):
    ingest(empty_store, FakeAdapter(BASE))
    with_empirical = replace(
        BASE,
        managed_sources=frozenset({"source_analysis", "empirical"}),
        permissions=(
            *BASE.permissions,
            perm(Operation.READ, "s3:ListBucket", source="empirical", detail="run-1"),
        ),
    )
    result = ingest(empty_store, FakeAdapter(with_empirical))
    assert not result.changed
    [listing] = [
        p
        for p in empty_store.get_permissions("aws", "aws_s3_bucket", Operation.READ)
        if p.action == "s3:ListBucket"
    ]
    assert listing.sources == ("empirical", "source_analysis")


# -- failures ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bad", "message"),
    [
        (perm(Operation.READ, "s3:NoSuchAction"), "action not in catalog"),
        (perm(Operation.READ, "s3:ListBucket", rt="aws_unknown"), "resource type not in snapshot"),
    ],
)
def test_inconsistent_snapshot_rejected(empty_store, bad, message):
    ingest(empty_store, FakeAdapter(BASE))
    before = dump(empty_store)
    broken = replace(BASE, permissions=(*BASE.permissions, bad))
    with pytest.raises(IngestError, match=message):
        ingest(empty_store, FakeAdapter(broken))
    assert dump(empty_store) == before


def test_adapter_failure_recorded(empty_store):
    class Broken(FakeAdapter):
        def snapshot(self):
            raise RuntimeError("upstream unavailable")

    with pytest.raises(RuntimeError):
        ingest(empty_store, Broken(BASE))
    [run] = runs(empty_store)
    assert (run["status"], run["error"]) == ("failed", "upstream unavailable")


def test_failure_mid_apply_rolls_back(empty_store, monkeypatch):
    ingest(empty_store, FakeAdapter(BASE))
    before = dump(empty_store)

    def boom(*args, **kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(empty_store, "end_permission", boom)
    with pytest.raises(RuntimeError, match="disk full"):
        ingest(empty_store, FakeAdapter(NEXT))
    assert dump(empty_store) == before
    assert runs(empty_store)[-1]["status"] == "failed"


# -- CLI --------------------------------------------------------------------------


def test_cli_run_uses_registered_adapter(tmp_path, monkeypatch, capsys):
    monkeypatch.setitem(cli.ADAPTERS, "aws", lambda **_: FakeAdapter(BASE))
    db = tmp_path / "cli.sqlite"
    assert cli.main(["run", "aws", "--db", str(db)]) == 0
    assert "changes ingested" in capsys.readouterr().out
    assert cli.main(["run", "aws", "--db", str(db)]) == 0
    assert "no changes" in capsys.readouterr().out
    store = PermissionStore(connect(db))
    assert len(runs(store)) == 2
    store.close()


# -- resource type removed and re-added (deppolicy-acr.17) ----------------------------


def test_readded_resource_type_has_gap(empty_store):
    v3 = Version(1, 2, 0)
    ingest(empty_store, FakeAdapter(BASE))  # 1.0.0: aws_s3_legacy present
    ingest(empty_store, FakeAdapter(NEXT))  # 1.1.0: removed
    readded = replace(
        BASE,
        release=Release(v3, "v1.2.0"),
        permissions=(
            *(p for p in BASE.permissions if p.resource_type != "aws_s3_legacy"),
            perm(Operation.READ, "s3:GetBucketTagging", rt="aws_s3_legacy"),
        ),
    )
    result = ingest(empty_store, FakeAdapter(readded))  # 1.2.0: back, different mapping
    assert "aws_s3_legacy" in result.resource_types_added

    assert actions(empty_store, Phase.PLAN, V1, rt="aws_s3_legacy") == {"s3:ListBucket"}
    with pytest.raises(LookupError):
        actions(empty_store, Phase.PLAN, V2, rt="aws_s3_legacy")
    with pytest.raises(LookupError):
        actions(empty_store, Phase.PLAN, Version(1, 1, 5), rt="aws_s3_legacy")
    assert actions(empty_store, Phase.PLAN, v3, rt="aws_s3_legacy") == {"s3:GetBucketTagging"}

    rows = empty_store.conn.execute(
        "SELECT count(*) FROM resource_types WHERE name = 'aws_s3_legacy'"
    ).fetchone()[0]
    assert rows == 2
    before = dump(empty_store)
    assert not ingest(empty_store, FakeAdapter(readded)).changed
    assert dump(empty_store) == before


def test_range_migration_keeps_children(tmp_path):
    """Rebuilding resource_types must not cascade-delete permissions or attributes."""
    import sqlite3

    from iac_deployer_policy.db.connection import _configure, _migrations, migrate

    path = tmp_path / "v5.sqlite"
    conn = _configure(sqlite3.connect(path))
    for version, sql in _migrations()[:5]:
        conn.executescript(f"BEGIN;\n{sql}\nPRAGMA user_version = {version};\nCOMMIT;")
    store = PermissionStore(conn)
    ingest(store, FakeAdapter(BASE))
    store.conn.execute(
        """INSERT INTO resource_attributes VALUES
           ((SELECT id FROM resource_types WHERE name = 'aws_s3_legacy'), 'x', 0, 0, 1, 0, 0)"""
    )
    store.conn.commit()

    def counts():
        return [
            conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
            for t in (
                "resource_types",
                "permissions",
                "permission_provenance",
                "resource_attributes",
            )
        ]

    before = counts()
    assert migrate(conn) == len(_migrations())
    assert counts() == before
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert actions(store, Phase.PLAN, V1) == {"s3:ListBucket", "s3:GetBucketAcl"}
    conn.close()
