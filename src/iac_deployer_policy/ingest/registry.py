"""Registered provider adapters. Adding a provider means adding one entry here."""

from collections.abc import Callable
from pathlib import Path

from iac_deployer_policy.ingest.aws import AwsAdapter
from iac_deployer_policy.ingest.base import ProviderAdapter

AdapterFactory = Callable[..., ProviderAdapter]
"""Called with keyword options: cache_dir (Path | None)."""

ADAPTERS: dict[str, AdapterFactory] = {
    "aws": AwsAdapter,
}


def get_adapter(name: str, *, cache_dir: Path | None = None) -> ProviderAdapter:
    try:
        factory = ADAPTERS[name]
    except KeyError:
        raise KeyError(f"no ingest adapter for provider {name!r}") from None
    return factory(cache_dir=cache_dir)
