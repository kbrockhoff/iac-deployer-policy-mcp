"""Command-line entry point for creating and populating the permissions database."""

import argparse
import sys
from pathlib import Path

from iac_deployer_policy import __version__
from iac_deployer_policy.config import DB_ENV_VAR, default_cache_dir, default_db_path
from iac_deployer_policy.db import PermissionStore, connect, init_db
from iac_deployer_policy.ingest.registry import ADAPTERS, get_adapter
from iac_deployer_policy.ingest.runner import (
    CatalogResult,
    IngestResult,
    ingest,
    ingest_catalog,
)


def _add_db_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help=f"Path to the SQLite permissions database (default: ${DB_ENV_VAR} or "
        "./deppolicy.sqlite).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deppolicy-ingest",
        description="Create the permissions database and ingest Terraform provider permissions.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    init = commands.add_parser(
        "init-db", help="Create the database, or migrate it to the latest schema."
    )
    _add_db_arg(init)

    run = commands.add_parser(
        "run",
        help="Ingest the current release of a provider (creates or migrates the DB first).",
    )
    run.add_argument("provider", choices=sorted(ADAPTERS), help="Terraform provider to ingest.")
    _add_db_arg(run)
    run.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help="Download cache for ingest sources (default: $XDG_CACHE_HOME/deppolicy or "
        "~/.cache/deppolicy).",
    )
    run.add_argument(
        "--sdk-calls",
        type=Path,
        default=None,
        metavar="FILE",
        help="Analyzer output (tfsdkcalls JSON) to use instead of running the analyzer.",
    )
    run.add_argument(
        "--catalog-only",
        action="store_true",
        help="Only ingest the cloud action catalog, not a provider release.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    db_path = args.db or default_db_path()
    if args.command == "init-db":
        version = init_db(db_path)
        print(f"{db_path}: schema version {version}")
        return 0
    init_db(db_path)
    store = PermissionStore(connect(db_path))
    adapter = get_adapter(
        args.provider,
        cache_dir=args.cache_dir or default_cache_dir(),
        sdk_calls_file=args.sdk_calls,
    )
    try:
        if args.catalog_only:
            output = format_catalog_result(ingest_catalog(store, adapter))
        else:
            output = format_result(ingest(store, adapter))
    except RuntimeError as exc:  # IngestError, NotImplementedError, fetch errors
        print(f"deppolicy-ingest: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    print(output)
    return 0


def format_catalog_result(result: CatalogResult) -> str:
    return "\n".join(
        [
            f"{result.cloud} action catalog ingested",
            f"  services:              {result.services}",
            f"  actions:               {result.actions}",
            f"  operations:            {result.operations}",
            f"  unresolved references: {len(result.unresolved)}",
        ]
    )


def format_result(result: IngestResult) -> str:
    lines = [
        f"{result.provider} {result.version}: "
        + ("changes ingested" if result.changed else "no changes"),
        f"  catalog actions:        {result.catalog_actions}",
        f"  resource types added:   {len(result.resource_types_added)}",
        f"  resource types removed: {len(result.resource_types_removed)}",
        f"  permissions added:      {len(result.permissions_added)}",
        f"  permissions removed:    {len(result.permissions_removed)}",
        f"  SDK calls added:        {len(result.sdk_calls_added)}",
        f"  SDK calls removed:      {len(result.sdk_calls_removed)}",
        f"  unmapped SDK calls:     {len(result.unmapped_calls)}",
        f"  warnings:               {len(result.warnings)}",
    ]
    lines += [f"  unmapped: {c}" for c in result.unmapped_calls]
    lines += [f"  warning: {w}" for w in result.warnings]
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
