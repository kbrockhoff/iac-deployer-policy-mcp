"""fetch-db (deppolicy-acr.24), offline: a fake GitHub release API serving real databases."""

import gzip
import hashlib
import json
import sqlite3
import urllib.error

import pytest
from test_diff import NEXT
from test_source_analysis import BASE, Adapter

from iac_deployer_policy import fetch
from iac_deployer_policy.db import PermissionStore, Version, connect, init_db
from iac_deployer_policy.db.connection import latest_schema_version
from iac_deployer_policy.ingest import cli
from iac_deployer_policy.ingest.runner import ingest

REPO = "owner/repo"
API = f"https://api.github.com/repos/{REPO}/releases?per_page=100"


def build_db(tmp_path, *snapshots, name="src.sqlite", awscc=None):
    """A gzipped database of the given aws snapshots (plus an awscc release, if given)."""
    path = tmp_path / name
    init_db(path)
    store = PermissionStore(connect(path))
    for snapshot in snapshots:
        ingest(store, Adapter(snapshot))
    if awscc:
        with store.transaction():
            store.upsert_provider("awscc", "registry.terraform.io/hashicorp/awscc", "aws")
            store.add_version("awscc", Version.parse(awscc))
    store.close()
    return gzip.compress(path.read_bytes())


class FakeGitHub:
    """Routes urlopen calls to release JSON and asset bytes; records requests."""

    def __init__(self):
        self.releases = []
        self.assets = {}
        self.requests = []
        self.reject_token = False

    def release(
        self,
        tag,
        blob,
        *,
        checksum=True,
        bad_checksum=False,
        draft=False,
        prerelease=False,
        manifest=None,
    ):
        assets = [{"name": "deppolicy.sqlite.gz", "browser_download_url": f"https://dl/{tag}/db"}]
        self.assets[f"https://dl/{tag}/db"] = blob
        if manifest is not None:
            url = f"https://dl/{tag}/manifest"
            assets.append({"name": "manifest.json", "browser_download_url": url})
            body = manifest if isinstance(manifest, bytes) else json.dumps(manifest).encode()
            self.assets[url] = body
        if checksum:
            digest = "0" * 64 if bad_checksum else hashlib.sha256(blob).hexdigest()
            url = f"https://dl/{tag}/sha"
            assets.append({"name": "deppolicy.sqlite.gz.sha256", "browser_download_url": url})
            self.assets[url] = f"{digest}  deppolicy.sqlite.gz\n".encode()
        self.releases.insert(
            0, {"tag_name": tag, "draft": draft, "prerelease": prerelease, "assets": assets}
        )

    def urlopen(self, request, timeout):
        self.requests.append(request)
        url = request.full_url
        if self.reject_token and request.get_header("Authorization"):
            raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, None)
        body = json.dumps(self.releases).encode() if url == API else self.assets.get(url)
        if body is None:
            raise OSError(f"404 {url}")

        class Response:
            def read(self):
                return body

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        return Response()


@pytest.fixture
def github(monkeypatch):
    fake = FakeGitHub()
    monkeypatch.setattr(fetch.urllib.request, "urlopen", fake.urlopen)
    monkeypatch.setenv(fetch.REPO_ENV_VAR, REPO)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    return fake


@pytest.fixture
def blobs(tmp_path):
    return {
        "6.0.0": build_db(tmp_path, BASE, name="a.sqlite"),
        "6.1.0": build_db(tmp_path, BASE, NEXT, name="b.sqlite"),
    }


def provider_version(path):
    store = PermissionStore(connect(path, read_only=True))
    try:
        return str(store.latest_version("aws"))
    finally:
        store.close()


def test_fetches_newest_release(github, blobs, tmp_path):
    github.release("aws-db-v6.0.0", blobs["6.0.0"])
    github.release("v0.1.0", b"package release, ignored")
    github.release("aws-db-v6.1.0", blobs["6.1.0"])
    github.release("aws-db-v6.2.0", blobs["6.1.0"], draft=True)
    target = tmp_path / "out" / "deppolicy.sqlite"
    result = fetch.fetch_db(target)
    assert (result.release, result.provider_version, result.updated) == (
        "aws-db-v6.1.0",
        "6.1.0",
        True,
    )
    assert provider_version(target) == "6.1.0"
    assert not list(target.parent.glob(".deppolicy-fetch-*"))  # temp dir cleaned up


def test_specific_version_and_republished_tag(github, blobs, tmp_path):
    github.release("aws-db-v6.0.0-202612181200", blobs["6.0.0"])
    github.release("aws-db-v6.1.0", blobs["6.1.0"])
    result = fetch.fetch_db(tmp_path / "db.sqlite", version="6.0.0")
    assert (result.release, result.provider_version) == ("aws-db-v6.0.0-202612181200", "6.0.0")


def test_up_to_date_and_force(github, blobs, tmp_path):
    github.release("aws-db-v6.1.0", blobs["6.1.0"])
    target = tmp_path / "db.sqlite"
    fetch.fetch_db(target)
    again = fetch.fetch_db(target)
    assert not again.updated and "already has aws 6.1.0" in again.message
    assert fetch.fetch_db(target, force=True).updated


def test_update_replaces_older(github, blobs, tmp_path):
    target = tmp_path / "db.sqlite"
    github.release("aws-db-v6.0.0", blobs["6.0.0"])
    fetch.fetch_db(target)
    github.release("aws-db-v6.1.0", blobs["6.1.0"])
    result = fetch.fetch_db(target)
    assert result.updated and "(was aws 6.0.0)" in result.message
    assert provider_version(target) == "6.1.0"


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"checksum": False}, "refusing an unverified download"),
        ({"bad_checksum": True}, "checksum mismatch"),
    ],
)
def test_verification_failures_keep_existing_db(github, blobs, tmp_path, kwargs, message):
    target = tmp_path / "db.sqlite"
    github.release("aws-db-v6.0.0", blobs["6.0.0"])
    fetch.fetch_db(target)
    before = target.read_bytes()
    github.release("aws-db-v6.1.0", blobs["6.1.0"], **kwargs)
    with pytest.raises(fetch.FetchError, match=message):
        fetch.fetch_db(target)
    assert target.read_bytes() == before


def test_no_verify_accepts_missing_checksum(github, blobs, tmp_path):
    github.release("aws-db-v6.1.0", blobs["6.1.0"], checksum=False)
    assert fetch.fetch_db(tmp_path / "db.sqlite", verify=False).updated


def test_no_release(github, tmp_path):
    github.release("v0.1.0", b"x")
    with pytest.raises(fetch.FetchError, match="no published aws database release"):
        fetch.fetch_db(tmp_path / "db.sqlite")


def test_newer_schema_refused(github, tmp_path):
    path = tmp_path / "future.sqlite"
    init_db(path)
    conn = sqlite3.connect(path)
    conn.execute(f"PRAGMA user_version = {latest_schema_version() + 1}")
    conn.commit()
    conn.close()
    github.release("aws-db-v9.0.0", gzip.compress(path.read_bytes()))
    with pytest.raises(fetch.FetchError, match="upgrade the package"):
        fetch.fetch_db(tmp_path / "db.sqlite")


def test_older_schema_is_migrated(github, blobs, tmp_path):
    from iac_deployer_policy.db.connection import _migrations

    path = tmp_path / "old.sqlite"
    path.write_bytes(gzip.decompress(blobs["6.1.0"]))
    conn = sqlite3.connect(path)
    conn.execute("ALTER TABLE ingest_runs DROP COLUMN report")  # undo migration 8
    conn.execute(f"PRAGMA user_version = {len(_migrations()) - 1}")
    conn.commit()
    conn.close()
    github.release("aws-db-v6.1.0", gzip.compress(path.read_bytes()))
    target = tmp_path / "db.sqlite"
    fetch.fetch_db(target)
    connect(target).close()  # current schema


def test_corrupt_download(github, tmp_path):
    github.release("aws-db-v6.1.0", b"not gzip")
    with pytest.raises(fetch.FetchError, match="cannot decompress"):
        fetch.fetch_db(tmp_path / "db.sqlite")


def test_token_only_sent_to_api(github, blobs, tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "secret-token")
    github.release("aws-db-v6.1.0", blobs["6.1.0"])
    fetch.fetch_db(tmp_path / "db.sqlite")
    for request in github.requests:
        has_auth = request.get_header("Authorization") is not None
        assert has_auth == request.full_url.startswith("https://api.github.com/")


def test_invalid_token_falls_back_to_anonymous(github, blobs, tmp_path, monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "expired-token")
    github.reject_token = True
    github.release("aws-db-v6.1.0", blobs["6.1.0"])
    result = fetch.fetch_db(tmp_path / "db.sqlite")
    assert result.updated
    api_auth = [r.get_header("Authorization") for r in github.requests if r.full_url == API]
    assert api_auth == ["Bearer expired-token", None]


def test_cli_fetch_then_serve(github, blobs, tmp_path, capsys):
    github.release("aws-db-v6.1.0", blobs["6.1.0"])
    db = tmp_path / "db.sqlite"
    assert cli.main(["fetch-db", "--db", str(db)]) == 0
    assert "aws 6.1.0 from owner/repo release aws-db-v6.1.0" in capsys.readouterr().out
    from test_server import call

    store = PermissionStore(connect(db, read_only=True))
    providers = call(store, "list_providers").structured_content["result"]
    store.close()
    assert providers[0]["latest_version"] == "6.1.0"
    assert cli.main(["fetch-db", "--db", str(db), "--version", "6.0"]) == 1
    assert "deppolicy-ingest:" in capsys.readouterr().err


def test_incomplete_read_is_a_fetch_error(monkeypatch):
    import http.client

    class Truncated:
        def read(self):
            raise http.client.IncompleteRead(b"short", 5)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(fetch.urllib.request, "urlopen", lambda request, timeout: Truncated())
    with pytest.raises(fetch.FetchError, match="IncompleteRead"):
        fetch._open("https://example.invalid/x", {})


# -- manifest: provider releases beyond the tag's (deppolicy-uga) -----------------------------


def manifest(aws, awscc=None):
    providers = {"aws": aws, **({"awscc": awscc} if awscc else {})}
    return {
        "manifest_version": 1,
        "schema_version": latest_schema_version(),
        "providers": providers,
    }


def installed(path):
    return fetch._installed_versions(path)


def test_awscc_only_update_is_fetched(github, tmp_path):
    target = tmp_path / "db.sqlite"
    old = build_db(tmp_path, BASE, name="old.sqlite", awscc="1.111.0")
    github.release("aws-db-v6.0.0", old, manifest=manifest("6.0.0", "1.111.0"))
    fetch.fetch_db(target)
    # Republished for a new awscc release: same aws version, timestamped tag.
    new = build_db(tmp_path, BASE, name="new.sqlite", awscc="1.112.0")
    github.release("aws-db-v6.0.0-202612220617", new, manifest=manifest("6.0.0", "1.112.0"))
    result = fetch.fetch_db(target)
    assert result.updated
    assert result.provider_versions == {"aws": "6.0.0", "awscc": "1.112.0"}
    assert "(was aws 6.0.0, awscc 1.111.0)" in result.message
    assert installed(target) == {"aws": "6.0.0", "awscc": "1.112.0"}
    again = fetch.fetch_db(target)
    assert not again.updated
    assert "already has aws 6.0.0, awscc 1.112.0" in again.message


def test_provider_missing_locally_is_fetched(github, blobs, tmp_path):
    target = tmp_path / "db.sqlite"
    github.release("aws-db-v6.0.0", blobs["6.0.0"])  # older release: no manifest, no awscc
    fetch.fetch_db(target)
    with_awscc = build_db(tmp_path, BASE, name="cc.sqlite", awscc="1.112.0")
    github.release("aws-db-v6.0.0-202612220617", with_awscc, manifest=manifest("6.0.0", "1.112.0"))
    assert fetch.fetch_db(target).updated
    assert installed(target) == {"aws": "6.0.0", "awscc": "1.112.0"}


def test_newer_local_awscc_is_not_downgraded(github, tmp_path):
    target = tmp_path / "db.sqlite"
    target.write_bytes(gzip.decompress(build_db(tmp_path, BASE, name="l.sqlite", awscc="1.113.0")))
    published = build_db(tmp_path, BASE, name="p.sqlite", awscc="1.112.0")
    github.release("aws-db-v6.0.0", published, manifest=manifest("6.0.0", "1.112.0"))
    result = fetch.fetch_db(target)
    assert not result.updated
    assert installed(target)["awscc"] == "1.113.0"


def test_release_without_manifest_compares_the_tag(github, blobs, tmp_path):
    target = tmp_path / "db.sqlite"
    target.write_bytes(gzip.decompress(build_db(tmp_path, BASE, name="l.sqlite", awscc="1.0.0")))
    github.release("aws-db-v6.0.0", blobs["6.0.0"])
    result = fetch.fetch_db(target)
    assert not result.updated
    assert result.provider_versions == {"aws": "6.0.0", "awscc": "1.0.0"}


@pytest.mark.parametrize("body", [b"not json", b'{"providers": ["aws"]}', b'{"x": 1}'])
def test_invalid_manifest(github, blobs, tmp_path, body):
    github.release("aws-db-v6.0.0", blobs["6.0.0"], manifest=body)
    with pytest.raises(fetch.FetchError, match=r"invalid manifest\.json"):
        fetch.fetch_db(tmp_path / "db.sqlite")


def test_database_manifest_and_module_cli(tmp_path, capsys):
    path = tmp_path / "db.sqlite"
    path.write_bytes(
        gzip.decompress(build_db(tmp_path, BASE, NEXT, name="m.sqlite", awscc="1.2.3"))
    )
    expected = manifest("6.1.0", "1.2.3")
    assert fetch.database_manifest(path) == expected
    assert fetch.main(["manifest", str(path)]) == 0
    assert json.loads(capsys.readouterr().out) == expected
    assert fetch.main([]) == 2
