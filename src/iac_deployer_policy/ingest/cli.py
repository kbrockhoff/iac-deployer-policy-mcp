"""Command-line entry point for creating and populating the permissions database."""

import argparse
import sys
from pathlib import Path

from iac_deployer_policy import __version__
from iac_deployer_policy.config import DB_ENV_VAR, default_db_path
from iac_deployer_policy.db import PermissionStore, connect, init_db
from iac_deployer_policy.ingest.registry import ADAPTERS, get_adapter
from iac_deployer_policy.ingest.runner import IngestError, IngestResult, ingest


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
    try:
        result = ingest(store, get_adapter(args.provider))
    except (IngestError, NotImplementedError) as exc:
        print(f"deppolicy-ingest: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    print(format_result(result))
    return 0


def format_result(result: IngestResult) -> str:
    lines = [
        f"{result.provider} {result.version}: "
        + ("changes ingested" if result.changed else "no changes"),
        f"  catalog actions:        {result.catalog_actions}",
        f"  resource types added:   {len(result.resource_types_added)}",
        f"  resource types removed: {len(result.resource_types_removed)}",
        f"  permissions added:      {len(result.permissions_added)}",
        f"  permissions removed:    {len(result.permissions_removed)}",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
