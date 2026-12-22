"""Download the published permissions database (deppolicy-acr.24).

The ingest-aws workflow publishes `aws-db-v<provider version>` GitHub releases with
`deppolicy.sqlite.gz`, its SHA-256 and `manifest.json` (the latest release of every
provider in the database: hashicorp/aws and hashicorp/awscc). fetch_db downloads the
newest (or a chosen) release when it has a provider release the local database lacks,
verifies it, checks the schema against this package, and atomically replaces the local
database, so a PyPI install can serve permissions without running ingest.

The tag names only the hashicorp/aws version: a release republished because another
provider changed carries a timestamp suffix (aws-db-v6.75.0-202612181200), and only its
manifest tells what changed. Releases without a manifest (older ones) are compared by
the tag's version alone.
"""

import gzip
import hashlib
import http.client
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from iac_deployer_policy.db import PermissionStore, Version
from iac_deployer_policy.db.connection import _configure, latest_schema_version, migrate

DEFAULT_REPO = "kbrockhoff/iac-deployer-policy-mcp"
REPO_ENV_VAR = "DEPPOLICY_RELEASE_REPO"
API = "https://api.github.com"
ASSET = "deppolicy.sqlite.gz"
CHECKSUM_ASSET = "deppolicy.sqlite.gz.sha256"
MANIFEST_ASSET = "manifest.json"
MANIFEST_VERSION = 1
USER_AGENT = "iac-deployer-policy-mcp"
_TIMEOUT_S = 60


class FetchError(RuntimeError):
    """The database could not be fetched or is not usable."""


@dataclass(frozen=True)
class FetchResult:
    path: Path
    release: str
    provider_version: str
    updated: bool
    message: str
    provider_versions: dict[str, str] = field(default_factory=dict)
    """Latest release of each provider in the database at `path` after the fetch."""


def _get(url: str, *, api: bool, timeout: float = _TIMEOUT_S) -> bytes:
    headers = {"User-Agent": USER_AGENT}
    token = None
    if api:
        headers["Accept"] = "application/vnd.github+json"
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if token:  # only ever sent to api.github.com, not to asset download hosts
            headers["Authorization"] = f"Bearer {token}"
    try:
        return _open(url, headers, timeout)
    except urllib.error.HTTPError as exc:
        if not (token and exc.code == 401):
            raise FetchError(f"cannot download {url}: {exc}") from exc
    # An expired or invalid token is rejected even for public repositories: retry anonymously.
    del headers["Authorization"]
    try:
        return _open(url, headers, timeout)
    except OSError as exc:
        raise FetchError(
            f"cannot download {url}: {exc} (GITHUB_TOKEN/GH_TOKEN was rejected as invalid)"
        ) from exc


def _open(url: str, headers: dict[str, str], timeout: float = _TIMEOUT_S) -> bytes:
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read()
    except urllib.error.HTTPError:
        raise
    except (OSError, http.client.HTTPException) as exc:  # e.g. IncompleteRead
        raise FetchError(f"cannot download {url}: {exc!r}") from exc


def find_release(
    repo: str, provider: str = "aws", version: str | None = None, *, timeout: float = _TIMEOUT_S
) -> dict[str, Any]:
    """The newest published `<provider>-db-v*` release (or the one for `version`)."""
    prefix = f"{provider}-db-v"
    wanted = f"{prefix}{Version.parse(version)}" if version else None
    releases = json.loads(
        _get(f"{API}/repos/{repo}/releases?per_page=100", api=True, timeout=timeout)
    )
    for release in releases:  # newest first
        tag = release.get("tag_name", "")
        if release.get("draft") or release.get("prerelease") or not tag.startswith(prefix):
            continue
        # Re-published releases carry a timestamp suffix: aws-db-v6.75.0-202612181200.
        if wanted and not (tag == wanted or tag.startswith(f"{wanted}-")):
            continue
        return release
    what = f"{provider} {version}" if version else provider
    raise FetchError(f"no published {what} database release found in {repo}")


def _asset_url(release: dict[str, Any], name: str) -> str | None:
    for asset in release.get("assets") or []:
        if asset.get("name") == name:
            return asset.get("browser_download_url")
    return None


def _provider_versions(conn: sqlite3.Connection) -> dict[str, str]:
    store = PermissionStore(conn)
    versions = {}
    for (name,) in conn.execute("SELECT name FROM providers ORDER BY name"):
        latest = store.latest_version(name)
        if latest is not None:
            versions[name] = str(latest)
    return versions


def _installed_versions(path: Path) -> dict[str, str]:
    """Latest release of each provider in the installed database ({} if unreadable)."""
    if not path.exists():
        return {}
    try:
        conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        try:
            return _provider_versions(conn)
        finally:
            conn.close()
    except sqlite3.Error:
        return {}


def database_manifest(path: Path) -> dict[str, Any]:
    """The manifest published next to a database: its schema version and the latest
    release of each provider in it."""
    conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        schema = conn.execute("PRAGMA user_version").fetchone()[0]
        providers = _provider_versions(conn)
    finally:
        conn.close()
    return {"manifest_version": MANIFEST_VERSION, "schema_version": schema, "providers": providers}


def _published_versions(
    release: dict[str, Any], provider: str, tag_version: str, timeout: float
) -> dict[str, str]:
    """Provider releases in a published database: its manifest, else the tag's version."""
    url = _asset_url(release, MANIFEST_ASSET)
    if not url:
        return {provider: tag_version}
    try:
        manifest = json.loads(_get(url, api=False, timeout=timeout))
        versions = {str(k): str(Version.parse(v)) for k, v in manifest["providers"].items()}
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise FetchError(
            f"release {release['tag_name']} has an invalid {MANIFEST_ASSET}: {exc}"
        ) from None
    versions.setdefault(provider, tag_version)
    return versions


def _describe(versions: dict[str, str]) -> str:
    return ", ".join(f"{name} {v}" for name, v in sorted(versions.items())) or "no providers"


def _ensure_current_schema(path: Path) -> None:
    """Migrate an installed database to this package's schema (e.g. after an upgrade), or
    refuse one that is newer than the package."""
    conn = _configure(sqlite3.connect(path))
    try:
        found = conn.execute("PRAGMA user_version").fetchone()[0]
        supported = latest_schema_version()
        if found > supported:
            raise FetchError(
                f"{path} uses schema version {found}, but this iac-deployer-policy-mcp "
                f"supports up to {supported}; upgrade the package"
            )
        migrate(conn)
    finally:
        conn.close()


def _prepare(path: Path, provider: str) -> str:
    """Bring a downloaded database to this package's schema; return its provider
    version. Refuses databases newer than the package."""
    conn = _configure(sqlite3.connect(path))
    try:
        found = conn.execute("PRAGMA user_version").fetchone()[0]
        supported = latest_schema_version()
        if found > supported:
            raise FetchError(
                f"the published database uses schema version {found}, but this "
                f"iac-deployer-policy-mcp supports up to {supported}; upgrade the package"
            )
        migrate(conn)
        latest = PermissionStore(conn).latest_version(provider)
    except sqlite3.DatabaseError as exc:
        raise FetchError(f"downloaded file is not a usable database: {exc}") from exc
    finally:
        conn.close()
    if latest is None:
        raise FetchError(f"downloaded database has no {provider} release")
    return str(latest)


def fetch_db(
    target: Path,
    *,
    provider: str = "aws",
    version: str | None = None,
    repo: str | None = None,
    force: bool = False,
    verify: bool = True,
    timeout: float = _TIMEOUT_S,
) -> FetchResult:
    """Download the published database into `target` when it is newer than the installed
    one (or missing). `timeout` bounds each network wait (connect, each read), in
    seconds."""
    repo = repo or os.environ.get(REPO_ENV_VAR) or DEFAULT_REPO
    release = find_release(repo, provider, version, timeout=timeout)
    tag = release["tag_name"]
    published = tag.removeprefix(f"{provider}-db-v").split("-", 1)[0]
    published_versions = _published_versions(release, provider, published, timeout)
    published = published_versions[provider]

    all_installed = _installed_versions(target)
    installed = all_installed.get(provider)
    if installed and not force:
        if version is None and Version.parse(installed) > Version.parse(published):
            return FetchResult(
                target,
                tag,
                installed,
                False,
                f"{target} has {provider} {installed}, newer than the published {published} "
                f"({tag}); keeping it (use --force or --version to replace it)",
                all_installed,
            )
        # Other providers only ever trigger an update: a newer local one is not downgraded
        # for its own sake.
        behind = [
            name
            for name, v in published_versions.items()
            if name != provider
            and (name not in all_installed or Version.parse(all_installed[name]) < Version.parse(v))
        ]
        if installed == published and not behind:
            _ensure_current_schema(target)
            return FetchResult(
                target,
                tag,
                installed,
                False,
                f"{target} already has {_describe(all_installed)} ({tag}); "
                "use --force to replace it",
                all_installed,
            )

    url = _asset_url(release, ASSET)
    if not url:
        raise FetchError(f"release {tag} has no {ASSET} asset")
    expected = None
    if verify:
        checksum_url = _asset_url(release, CHECKSUM_ASSET)
        if not checksum_url:
            raise FetchError(
                f"release {tag} has no {CHECKSUM_ASSET}; refusing an unverified download "
                "(use --no-verify to accept it)"
            )
        expected = _get(checksum_url, api=False, timeout=timeout).decode().split()[0].lower()

    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".deppolicy-fetch-") as tmp:
        compressed = Path(tmp) / ASSET
        compressed.write_bytes(_get(url, api=False, timeout=timeout))
        if expected is not None:
            actual = hashlib.sha256(compressed.read_bytes()).hexdigest()
            if actual != expected:
                raise FetchError(f"checksum mismatch for {tag}/{ASSET}: {actual} != {expected}")
        database = Path(tmp) / "deppolicy.sqlite"
        try:
            with gzip.open(compressed, "rb") as src, database.open("wb") as dst:
                shutil.copyfileobj(src, dst)
        except (OSError, EOFError) as exc:
            raise FetchError(f"cannot decompress {ASSET}: {exc}") from exc
        provider_version = _prepare(database, provider)
        os.replace(database, target)  # same directory: atomic

    now = _installed_versions(target)
    return FetchResult(
        target,
        tag,
        provider_version,
        True,
        f"{target}: {_describe(now)} from {repo} release {tag}"
        + (f" (was {_describe(all_installed)})" if all_installed else ""),
        now,
    )


def main(argv: list[str] | None = None) -> int:
    """`python -m iac_deployer_policy.fetch manifest DB`: print the database's manifest
    (used by the ingest workflow to publish manifest.json)."""
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2 or args[0] != "manifest":
        print("usage: python -m iac_deployer_policy.fetch manifest DB", file=sys.stderr)
        return 2
    print(json.dumps(database_manifest(Path(args[1])), indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
