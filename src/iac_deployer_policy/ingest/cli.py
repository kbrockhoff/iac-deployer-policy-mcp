"""Command-line entry point for ingesting provider permissions."""

import argparse
import sys
from pathlib import Path

from iac_deployer_policy import __version__
from iac_deployer_policy.config import DB_ENV_VAR, default_db_path

SUPPORTED_PROVIDERS = ("aws",)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deppolicy-ingest",
        description="Populate or update the permissions database for a Terraform provider.",
    )
    parser.add_argument(
        "provider",
        choices=SUPPORTED_PROVIDERS,
        help="Terraform provider to ingest (only the current release is ingested).",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help=f"Path to the SQLite permissions database (default: ${DB_ENV_VAR} or "
        "./deppolicy.sqlite).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    db_path = args.db or default_db_path()
    print(
        f"Ingest for provider '{args.provider}' into {db_path} is not implemented yet.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
