"""Local stdio MCP server."""

import argparse
from pathlib import Path

from fastmcp import FastMCP

from iac_deployer_policy import __version__
from iac_deployer_policy.config import DB_ENV_VAR, default_db_path

SERVER_NAME = "iac-deployer-policy"


def create_server(db_path: Path) -> FastMCP:
    """Build the MCP server for the permissions database at db_path."""
    mcp = FastMCP(
        name=SERVER_NAME,
        instructions=(
            "Returns the IAM permissions a Terraform deployer needs to plan, apply "
            "and destroy specific resources, and generates least-privilege policies."
        ),
    )
    mcp.db_path = db_path  # type: ignore[attr-defined]  # used by tools added later
    return mcp


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deppolicy-mcp",
        description="Run the IaC deployer policy MCP server over stdio.",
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


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    create_server(args.db or default_db_path()).run(transport="stdio")


if __name__ == "__main__":
    main()
