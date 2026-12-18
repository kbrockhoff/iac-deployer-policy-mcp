"""Current provider release (Terraform registry) and its schema
(`terraform providers schema -json`). Provider-agnostic.
"""

import json
import os
import shutil
import subprocess
import tempfile
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from iac_deployer_policy.db import Version
from iac_deployer_policy.ingest.base import AttributeSpec, Release, ResourceTypeSpec

REGISTRY_HOST = "registry.terraform.io"
TERRAFORM_ENV_VAR = "DEPPOLICY_TERRAFORM"
USER_AGENT = "iac-deployer-policy-mcp"
_TIMEOUT_S = 30


class ProviderSchemaError(RuntimeError):
    """The provider release or schema could not be obtained."""


def _short_source(source: str) -> str:
    """'registry.terraform.io/hashicorp/aws' -> 'hashicorp/aws'."""
    host, _, rest = source.partition("/")
    if host != REGISTRY_HOST or rest.count("/") != 1:
        raise ProviderSchemaError(f"unsupported provider source {source!r}")
    return rest


def latest_release(source: str) -> Release:
    """The latest published release of a registry provider."""
    url = f"https://{REGISTRY_HOST}/v1/providers/{_short_source(source)}"
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT_S) as response:
            data = json.load(response)
        return Release(Version.parse(data["version"]), data.get("tag") or f"v{data['version']}")
    except (OSError, ValueError, KeyError) as exc:
        raise ProviderSchemaError(f"could not get latest release from {url}: {exc}") from exc


def terraform_binary() -> str:
    binary = os.environ.get(TERRAFORM_ENV_VAR) or shutil.which("terraform")
    if not binary:
        raise ProviderSchemaError(
            f"terraform not found on PATH (set ${TERRAFORM_ENV_VAR} to its location)"
        )
    return binary


def _run(args: list[str], cwd: Path, env: dict[str, str]) -> str:
    try:
        done = subprocess.run(
            args, cwd=cwd, env=env, capture_output=True, text=True, check=True, timeout=1800
        )
    except subprocess.CalledProcessError as exc:
        raise ProviderSchemaError(f"{' '.join(args)} failed:\n{exc.stderr.strip()}") from exc
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProviderSchemaError(f"{' '.join(args)} failed: {exc}") from exc
    return done.stdout


def fetch_schema(source: str, version: Version, cache_dir: Path | None = None) -> dict[str, Any]:
    """`terraform providers schema -json` for exactly `version` of `source`.

    The JSON is cached as <cache_dir>/terraform-schema/<namespace>-<name>@<version>.json and
    provider binaries in <cache_dir>/terraform-plugins.
    """
    short = _short_source(source)
    cached = None
    if cache_dir:
        cached = cache_dir / "terraform-schema" / f"{short.replace('/', '-')}@{version}.json"
        if cached.exists():
            return json.loads(cached.read_text("utf-8"))

    terraform = terraform_binary()
    env = {**os.environ, "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1"}
    if cache_dir:
        # Terraform runs in a temporary directory, so the cache path must be absolute.
        plugins = (cache_dir / "terraform-plugins").resolve()
        plugins.mkdir(parents=True, exist_ok=True)
        env["TF_PLUGIN_CACHE_DIR"] = str(plugins)
    local = short.split("/")[1]
    with tempfile.TemporaryDirectory(prefix="deppolicy-schema-") as work:
        workdir = Path(work)
        (workdir / "main.tf").write_text(
            "terraform {\n  required_providers {\n"
            f'    {local} = {{ source = "{short}", version = "= {version}" }}\n'
            "  }\n}\n",
            "utf-8",
        )
        _run([terraform, "init", "-input=false", "-backend=false", "-no-color"], workdir, env)
        output = _run([terraform, "providers", "schema", "-json"], workdir, env)
    try:
        document = json.loads(output)
    except ValueError as exc:
        raise ProviderSchemaError(f"terraform printed invalid schema JSON: {exc}") from exc
    if cached:
        cached.parent.mkdir(parents=True, exist_ok=True)
        tmp = cached.with_suffix(".tmp")
        tmp.write_text(output, "utf-8")
        tmp.replace(cached)
    return document


def _flatten(block: dict[str, Any], prefix: str = "") -> Iterator[AttributeSpec]:
    for name, attr in block.get("attributes", {}).items():
        yield AttributeSpec(
            path=prefix + name,
            required=bool(attr.get("required")),
            optional=bool(attr.get("optional")),
            computed=bool(attr.get("computed")),
            deprecated=bool(attr.get("deprecated")),
        )
        nested = attr.get("nested_type")  # plugin-framework nested attributes
        if nested:
            yield from _flatten(nested, f"{prefix}{name}.")
    for name, block_type in block.get("block_types", {}).items():
        inner = block_type.get("block", {})
        yield AttributeSpec(
            path=prefix + name,
            is_block=True,
            required=block_type.get("min_items", 0) > 0,
            optional=block_type.get("min_items", 0) == 0,
            deprecated=bool(inner.get("deprecated")),
        )
        yield from _flatten(inner, f"{prefix}{name}.")


def parse_schema(document: dict[str, Any], source: str) -> tuple[ResourceTypeSpec, ...]:
    """Resource and data source types (with flattened attributes) for `source`."""
    try:
        provider = document["provider_schemas"][source]
    except KeyError:
        raise ProviderSchemaError(f"schema has no provider {source!r}") from None
    specs = []
    kinds = (
        ("resource_schemas", "resource"),
        ("data_source_schemas", "data_source"),
        ("ephemeral_resource_schemas", "ephemeral"),
        ("list_resource_schemas", "list"),
        ("action_schemas", "action"),
    )
    for key, kind in kinds:
        for name, schema in sorted(provider.get(key, {}).items()):
            attributes = tuple(sorted(_flatten(schema.get("block", {})), key=lambda a: a.path))
            specs.append(ResourceTypeSpec(name, kind, attributes))
    return tuple(specs)
