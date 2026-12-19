"""Download the published permissions database (deppolicy-acr.24).

The ingest-aws workflow publishes `aws-db-v<provider version>` GitHub releases with
`deppolicy.sqlite.gz` and its SHA-256. fetch_db downloads the newest (or a chosen)
release, verifies it, checks the schema against this package, and atomically replaces
the local database, so a PyPI install can serve permissions without running ingest.
"""

import gzip
import hashlib
import http.client
import json
import os
import shutil
import sqlite3
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iac_deployer_policy.db import PermissionStore, Version
from iac_deployer_policy.db.connection import _configure, latest_schema_version, migrate

DEFAULT_REPO = "kbrockhoff/iac-deployer-policy-mcp"
REPO_ENV_VAR = "DEPPOLICY_RELEASE_REPO"
API = "https://api.github.com"
ASSET = "deppolicy.sqlite.gz"
CHECKSUM_ASSET = "deppolicy.sqlite.gz.sha256"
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


def _installed_provider_version(path: Path, provider: str) -> str | None:
    if not path.exists():
        return None
    try:
        conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        try:
            latest = PermissionStore(conn).latest_version(provider)
        finally:
            conn.close()
    except sqlite3.Error:
        return None
    return str(latest) if latest else None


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

    installed = _installed_provider_version(target, provider)
    if installed and not force:
        if installed == published:
            _ensure_current_schema(target)
            return FetchResult(
                target,
                tag,
                installed,
                False,
                f"{target} already has {provider} {installed} ({tag}); use --force to replace it",
            )
        if version is None and Version.parse(installed) > Version.parse(published):
            return FetchResult(
                target,
                tag,
                installed,
                False,
                f"{target} has {provider} {installed}, newer than the published {published} "
                f"({tag}); keeping it (use --force or --version to replace it)",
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

    return FetchResult(
        target,
        tag,
        provider_version,
        True,
        f"{target}: {provider} {provider_version} from {repo} release {tag}"
        + (f" (was {installed})" if installed else ""),
    )
