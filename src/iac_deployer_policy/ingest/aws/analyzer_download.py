"""Download the tfsdkcalls analyzer binary for PyPI installs (deppolicy-acr.25).

A PyPI install has no analyzer/ source tree. The release workflow attaches
`tfsdkcalls_<ver>_<os>_<arch>.tar.gz` (linux/darwin x amd64/arm64) and
`tfsdkcalls_<ver>_checksums.txt` to each vX.Y.Z GitHub release, so the analyzer matching
the installed package is downloaded, verified against the checksums and cached as
`<cache_dir>/bin/tfsdkcalls-<version>`.
"""

import hashlib
import io
import json
import os
import platform
import stat
import sys
import tarfile
import tempfile
from pathlib import Path

from iac_deployer_policy import __version__
from iac_deployer_policy.fetch import API, DEFAULT_REPO, REPO_ENV_VAR, FetchError, _get

BINARY = "tfsdkcalls"
_ARCH = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}
_OS = {"linux": "linux", "darwin": "darwin"}


class AnalyzerDownloadError(RuntimeError):
    """No verified analyzer binary could be obtained."""


def platform_tag() -> str:
    """`<os>_<arch>` of this machine as used in the release asset names."""
    os_name = _OS.get(sys.platform)
    arch = _ARCH.get(platform.machine().lower())
    if not os_name or not arch:
        raise AnalyzerDownloadError(
            f"no prebuilt {BINARY} for {sys.platform}/{platform.machine()} (released for "
            "linux and darwin on amd64 and arm64)"
        )
    return f"{os_name}_{arch}"


def cached_path(cache_dir: Path, version: str | None = None) -> Path:
    """Per version and platform, so hosts and containers can share a cache directory."""
    return cache_dir / "bin" / f"{BINARY}-{version or __version__}-{platform_tag()}"


def ensure_analyzer(cache_dir: Path, version: str | None = None, repo: str | None = None) -> Path:
    """The cached analyzer for `version` (default: the installed package's), downloading
    and verifying it if needed."""
    version = version or __version__
    target = cached_path(cache_dir, version)
    if target.is_file() and os.access(target, os.X_OK):
        return target
    tag = platform_tag()
    repo = repo or os.environ.get(REPO_ENV_VAR) or DEFAULT_REPO
    archive_name = f"{BINARY}_{version}_{tag}.tar.gz"
    checksums_name = f"{BINARY}_{version}_checksums.txt"
    try:
        release = json.loads(_get(f"{API}/repos/{repo}/releases/tags/v{version}", api=True))
    except (FetchError, ValueError) as exc:
        raise AnalyzerDownloadError(
            f"no {repo} release v{version} to download {BINARY} from ({exc}); development "
            "versions have no release"
        ) from None
    assets = {a.get("name"): a.get("browser_download_url") for a in release.get("assets", [])}
    if archive_name not in assets or checksums_name not in assets:
        raise AnalyzerDownloadError(
            f"release v{version} has no {archive_name} and {checksums_name}"
        )
    try:
        checksums = _get(assets[checksums_name], api=False).decode()
        archive = _get(assets[archive_name], api=False)
    except FetchError as exc:
        raise AnalyzerDownloadError(str(exc)) from None

    expected = _expected_digest(checksums, archive_name)
    actual = hashlib.sha256(archive).hexdigest()
    if actual != expected:
        raise AnalyzerDownloadError(f"checksum mismatch for {archive_name}: {actual} != {expected}")
    binary = _extract(archive, f"{archive_name.removesuffix('.tar.gz')}/{BINARY}")

    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=f".{BINARY}-")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(binary)
        os.chmod(tmp, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
        os.replace(tmp, target)  # same directory: atomic
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return target


def _expected_digest(checksums: str, name: str) -> str:
    """The digest for `name` in `sha256sum` output (`<hex>  ./<name>`)."""
    for line in checksums.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].removeprefix("*").removeprefix("./") == name:
            return parts[0].lower()
    raise AnalyzerDownloadError(f"no checksum for {name}")


def _extract(archive: bytes, member: str) -> bytes:
    """The bytes of exactly one regular file in the archive, never written by tarfile."""
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            info = tar.getmember(member)
            if not info.isfile():
                raise AnalyzerDownloadError(f"{member} in the archive is not a regular file")
            data = tar.extractfile(info)
            assert data is not None
            return data.read()
    except (tarfile.TarError, KeyError, OSError) as exc:
        raise AnalyzerDownloadError(f"cannot read {member} from the archive: {exc}") from None
