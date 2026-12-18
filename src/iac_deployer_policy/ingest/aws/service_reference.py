"""AWS Service Authorization Reference (machine-readable JSON) fetcher and parser.

Index: https://servicereference.us-east-1.amazonaws.com/ lists every service with the
URL of its JSON document and a 'modified' timestamp. Documents are cached on disk keyed
by that timestamp, so only changed services are downloaded again.
"""

import json
import time
import urllib.request
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from iac_deployer_policy.ingest.base import (
    CatalogAction,
    CatalogConditionKey,
    CatalogOperation,
    CatalogResourceType,
    CatalogSdkMethod,
    CatalogService,
)

INDEX_URL = "https://servicereference.us-east-1.amazonaws.com/"
USER_AGENT = "iac-deployer-policy-mcp"
_TIMEOUT_S = 30
_RETRIES = 3
_WORKERS = 16


class ServiceReferenceError(RuntimeError):
    """The service reference could not be fetched or parsed."""


def _get_json(url: str) -> Any:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in range(1, _RETRIES + 1):
        try:
            with urllib.request.urlopen(request, timeout=_TIMEOUT_S) as response:
                return json.load(response)
        except (OSError, ValueError) as exc:
            if attempt == _RETRIES:
                raise ServiceReferenceError(f"failed to fetch {url}: {exc}") from exc
            time.sleep(attempt)
    raise AssertionError("unreachable")


def _cached_document(entry: dict[str, Any], cache_dir: Path | None) -> dict[str, Any]:
    # '@' cannot appear in a service prefix, so one service's files never match another's.
    name = f"{entry['service']}@{entry.get('modified', 0)}.json"
    path = cache_dir / name if cache_dir else None
    if path and path.exists():
        return json.loads(path.read_text("utf-8"))
    document = _get_json(entry["url"])
    if path:
        for stale in path.parent.glob(f"{entry['service']}@*.json"):
            stale.unlink()
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(document), "utf-8")
        tmp.replace(path)
    return document


def fetch_documents(
    cache_dir: Path | None = None, index_url: str = INDEX_URL
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Return (index entry, service document) pairs for every service, sorted by prefix."""
    index = _get_json(index_url)
    if not isinstance(index, list) or not index:
        raise ServiceReferenceError(f"unexpected service reference index at {index_url}")
    if cache_dir:
        cache_dir.mkdir(parents=True, exist_ok=True)
    entries = sorted(index, key=lambda e: e["service"])
    with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
        documents = list(pool.map(lambda e: _cached_document(e, cache_dir), entries))
    return list(zip(entries, documents, strict=True))


def access_level(properties: dict[str, bool]) -> str:
    """Map service reference annotations to the IAM console's access levels."""
    if properties.get("IsPermissionManagement"):
        return "Permissions management"
    if properties.get("IsTaggingOnly"):
        return "Tagging"
    if properties.get("IsWrite"):
        return "Write"
    if properties.get("IsList"):
        return "List"
    return "Read"


def parse_service(document: dict[str, Any], display_name: str | None = None) -> CatalogService:
    prefix = document["Name"]
    actions = tuple(
        CatalogAction(
            name=action["Name"],
            access_level=access_level(action.get("Annotations", {}).get("Properties", {})),
            # The JSON does not flag required resource types, so all are optional.
            resource_types=tuple((rt["Name"], False) for rt in action.get("Resources", [])),
            condition_keys=tuple(action.get("ActionConditionKeys", [])),
        )
        for action in document.get("Actions", [])
    )
    resource_types = tuple(
        CatalogResourceType(rt["Name"], rt["ARNFormats"][0], tuple(rt["ARNFormats"][1:]))
        for rt in document.get("Resources", [])
        if rt.get("ARNFormats")
    )
    condition_keys = tuple(
        CatalogConditionKey(ck["Name"], (ck.get("Types") or [None])[0])
        for ck in document.get("ConditionKeys", [])
    )
    operations = tuple(
        CatalogOperation(
            name=op["Name"],
            actions=tuple(
                sorted({f"{a['Service']}:{a['Name']}" for a in op.get("AuthorizedActions", [])})
            ),
            sdk_methods=tuple(
                sorted(
                    {
                        CatalogSdkMethod(sdk["Package"], sdk["Name"], sdk["Method"])
                        for sdk in op.get("SDK", [])
                    },
                    key=lambda m: (m.package, m.client, m.method),
                )
            ),
        )
        for op in document.get("Operations", [])
    )
    return CatalogService(
        prefix=prefix,
        name=display_name or document.get("ServiceName") or prefix,
        actions=actions,
        resource_types=resource_types,
        condition_keys=condition_keys,
        operations=operations,
        reference_version=document.get("Version"),
    )


def parse_documents(
    pairs: Iterable[tuple[dict[str, Any], dict[str, Any]]],
) -> tuple[CatalogService, ...]:
    return tuple(parse_service(doc, entry.get("serviceName")) for entry, doc in pairs)


def load_catalog(
    cache_dir: Path | None = None, index_url: str = INDEX_URL
) -> tuple[CatalogService, ...]:
    """Fetch (or read from cache) and parse the whole AWS action catalog."""
    return parse_documents(fetch_documents(cache_dir, index_url))
