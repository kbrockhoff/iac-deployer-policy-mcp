"""Local stdio MCP server."""

import argparse
import sys
from pathlib import Path

from fastmcp import FastMCP
from mcp.types import ToolAnnotations

from iac_deployer_policy import __version__
from iac_deployer_policy.config import DB_ENV_VAR, default_db_path
from iac_deployer_policy.db import PermissionStore, SchemaVersionError, connect

SERVER_NAME = "iac-deployer-policy"


def create_server(store: PermissionStore) -> FastMCP:
    """Build the MCP server over an open permissions store."""
    mcp = FastMCP(
        name=SERVER_NAME,
        instructions=(
            "Returns the IAM permissions a Terraform deployer needs to plan, apply "
            "and destroy specific resources, and generates least-privilege policies."
        ),
    )
    read_only = ToolAnnotations(read_only_hint=True, idempotent_hint=True, open_world_hint=False)

    @mcp.tool(annotations=read_only)
    def list_providers() -> list[dict]:
        """List the Terraform providers in the permissions database.

        Returns each provider's short name, registry source address, the cloud
        whose IAM actions it uses, every ingested release (oldest first) and the
        latest one, which is used when a tool's version argument is omitted.
        """
        return [
            {
                "name": p.name,
                "source": p.source,
                "cloud": p.cloud,
                "versions": [str(v) for v in p.versions],
                "latest_version": str(p.versions[-1]) if p.versions else None,
            }
            for p in store.list_providers()
        ]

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


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        conn = connect(args.db or default_db_path(), read_only=True)
    except SchemaVersionError as exc:
        print(f"deppolicy-mcp: {exc}", file=sys.stderr)
        return 1
    store = PermissionStore(conn)
    try:
        create_server(store).run(transport="stdio")
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
