"""SDK calls per resource from the Go analyzer (analyzer/cmd/tfsdkcalls).

The analyzer runs against a checkout of the provider (terraform-provider-aws, or
terraform-provider-awscc) at the release tag. Its JSON output is cached per provider
and release, so re-ingesting a release does not re-run it.
"""

import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from iac_deployer_policy.config import default_cache_dir
from iac_deployer_policy.db import Operation
from iac_deployer_policy.ingest.base import Release, ResourceTypeSpec, SdkCallSpec

ANALYZER_ENV_VAR = "DEPPOLICY_ANALYZER"
PROVIDER_REPO = "https://github.com/hashicorp/terraform-provider-aws.git"
AWSCC_PROVIDER_REPO = "https://github.com/hashicorp/terraform-provider-awscc.git"
SCHEMA_VERSION = 1
SOURCE = "source_analysis"
_ANALYZER_DIR = Path(__file__).resolve().parents[4] / "analyzer"


class SourceAnalysisError(RuntimeError):
    """The analyzer could not be run or its output is unusable."""


def _run(args: list[str], cwd: Path | None = None) -> None:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        subprocess.run(
            args, cwd=cwd, env=env, capture_output=True, text=True, check=True, timeout=3600
        )
    except subprocess.CalledProcessError as exc:
        raise SourceAnalysisError(f"{' '.join(args)} failed:\n{exc.stderr.strip()}") from exc
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SourceAnalysisError(f"{' '.join(args)} failed: {exc}") from exc


def checkout(release: Release, workdir: Path, repo: str = PROVIDER_REPO) -> Path:
    """Shallow clone of the provider repository at the release tag (reused if present)."""
    name = repo.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
    target = workdir / f"{name}@{release.version}"
    if (target / "go.mod").exists():
        return target
    tmp = workdir / f".{name}@{release.version}.partial"
    shutil.rmtree(tmp, ignore_errors=True)
    workdir.mkdir(parents=True, exist_ok=True)
    tag = release.git_ref or f"v{release.version}"
    _run(["git", "clone", "--quiet", "--depth", "1", "--branch", tag, repo, str(tmp)])
    tmp.replace(target)
    return target


def analyzer_command(cache_dir: Path | None = None) -> tuple[list[str], Path | None]:
    """(command prefix, working directory) for running the analyzer: $DEPPOLICY_ANALYZER,
    else `go run` from this repository's analyzer/ module (source checkouts), else the
    prebuilt binary for the installed version from its GitHub release, cached under
    <cache_dir>/bin (PyPI installs)."""
    from iac_deployer_policy.ingest.aws.analyzer_download import (
        AnalyzerDownloadError,
        ensure_analyzer,
    )

    if not shutil.which("go"):
        # Even the prebuilt binary type-checks the provider with go/packages, which runs
        # the go command (and downloads the provider's modules).
        raise SourceAnalysisError(
            "the SDK call analyzer needs Go on PATH (https://go.dev/dl/), also with the "
            "prebuilt binary; or pass --sdk-calls FILE"
        )
    binary = os.environ.get(ANALYZER_ENV_VAR)
    if binary:
        return [binary], None
    if (_ANALYZER_DIR / "go.mod").exists():
        return ["go", "run", "./cmd/tfsdkcalls"], _ANALYZER_DIR
    try:
        return [str(ensure_analyzer(cache_dir or default_cache_dir()))], None
    except AnalyzerDownloadError as exc:
        raise SourceAnalysisError(
            f"cannot run the SDK call analyzer: {exc}. Set ${ANALYZER_ENV_VAR} to a tfsdkcalls "
            "binary, run from a source checkout, or pass --sdk-calls FILE"
        ) from None


def run_analyzer(
    source: str, release: Release, provider_dir: Path, out: Path, cache_dir: Path | None = None
) -> None:
    command, cwd = analyzer_command(cache_dir)
    # The analyzer may run in another working directory (analyzer/): use absolute paths.
    provider_dir, out = provider_dir.resolve(), out.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    _run(
        [
            *command,
            "-dir",
            str(provider_dir),
            "-provider",
            source,
            "-version",
            str(release.version),
            "-git-ref",
            release.git_ref or "",
            "-out",
            str(tmp),
        ],
        cwd=cwd,
    )
    tmp.replace(out)


def analyzer_output(
    source: str,
    release: Release,
    cache_dir: Path | None = None,
    sdk_calls_file: Path | None = None,
    *,
    provider: str = "aws",
    repo: str = PROVIDER_REPO,
) -> dict[str, Any]:
    """The analyzer JSON for `release` of `provider` (checked out from `repo`): the given
    file, else the cached run, else a fresh checkout and analyzer run (cached as
    <cache_dir>/sdk-calls/<provider>@<version>.json)."""
    if sdk_calls_file:
        return _read(sdk_calls_file)
    if cache_dir:
        cache_dir = cache_dir.resolve()
        cached = cache_dir / "sdk-calls" / f"{provider}@{release.version}.json"
        if not cached.exists():
            provider_dir = checkout(release, cache_dir / "src", repo)
            run_analyzer(source, release, provider_dir, cached, cache_dir)
        return _read(cached)
    with tempfile.TemporaryDirectory(prefix="deppolicy-analyzer-") as tmp:
        work = Path(tmp)
        out = work / "calls.json"
        run_analyzer(source, release, checkout(release, work, repo), out)
        return _read(out)


def _read(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text("utf-8"))
    except (OSError, ValueError) as exc:
        raise SourceAnalysisError(f"cannot read analyzer output {path}: {exc}") from exc


def parse_sdk_calls(
    document: dict[str, Any],
    source: str,
    release: Release,
    resource_types: Iterable[ResourceTypeSpec],
) -> tuple[tuple[SdkCallSpec, ...], tuple[str, ...]]:
    """SDK call specs (one per call site) and warnings from analyzer output.

    Calls for resource types absent from the provider schema are skipped with a warning.
    """
    if document.get("schema_version") != SCHEMA_VERSION:
        raise SourceAnalysisError(
            f"analyzer output schema_version {document.get('schema_version')!r}, "
            f"expected {SCHEMA_VERSION}"
        )
    if document.get("provider") not in (None, "", source):
        raise SourceAnalysisError(f"analyzer output is for {document['provider']!r}")
    if document.get("version") not in (None, "", str(release.version)):
        raise SourceAnalysisError(
            f"analyzer output is for version {document['version']}, ingesting {release.version}"
        )

    known = {(rt.kind, rt.name) for rt in resource_types}
    specs: list[SdkCallSpec] = []
    warnings = [f"analyzer: {w}" for w in document.get("warnings") or []]
    for rt in document.get("resource_types") or []:
        kind, name = rt["kind"], rt["name"]
        if (kind, name) not in known:
            warnings.append(f"{kind} {name}: in provider source but not in schema; skipped")
            continue
        for note in rt.get("unanalysed") or []:
            warnings.append(f"{kind} {name}: unanalysed {note}")
        for op, calls in (rt.get("operations") or {}).items():
            operation = Operation(op)
            for call in calls:
                for site in call.get("sites") or [""]:
                    specs.append(
                        SdkCallSpec(
                            resource_type=name,
                            kind=kind,
                            operation=operation,
                            package=call["package"],
                            api_operation=call["operation"],
                            condition=call.get("condition") or "",
                            source=SOURCE,
                            confidence=call.get("confidence") or "high",
                            detail=site,
                        )
                    )
    return tuple(specs), tuple(warnings)
