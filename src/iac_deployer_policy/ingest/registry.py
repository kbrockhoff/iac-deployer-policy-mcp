"""Registered provider adapters. Adding a provider means adding one entry here."""

from collections.abc import Callable

from iac_deployer_policy.ingest.aws import AwsAdapter
from iac_deployer_policy.ingest.base import ProviderAdapter

ADAPTERS: dict[str, Callable[[], ProviderAdapter]] = {
    "aws": AwsAdapter,
}


def get_adapter(name: str) -> ProviderAdapter:
    try:
        return ADAPTERS[name]()
    except KeyError:
        raise KeyError(f"no ingest adapter for provider {name!r}") from None
