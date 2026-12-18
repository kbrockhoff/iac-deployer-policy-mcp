"""Opening the database and applying schema migrations."""

import sqlite3
from importlib import resources
from pathlib import Path

MIGRATIONS_PACKAGE = "iac_deployer_policy.db.migrations"


class SchemaVersionError(RuntimeError):
    """The database schema is missing or does not match this release."""


def _migrations() -> list[tuple[int, str]]:
    """Return (version, sql) pairs from NNNN_name.sql files, in order."""
    found = []
    for entry in resources.files(MIGRATIONS_PACKAGE).iterdir():
        if entry.name.endswith(".sql"):
            found.append((int(entry.name.split("_", 1)[0]), entry.read_text("utf-8")))
    found.sort()
    expected = list(range(1, len(found) + 1))
    if [version for version, _ in found] != expected:
        raise RuntimeError(f"migrations must be numbered 1..N without gaps, got {found!r}")
    return found


def latest_schema_version() -> int:
    return len(_migrations())


def _configure(conn: sqlite3.Connection) -> sqlite3.Connection:
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def schema_version(conn: sqlite3.Connection) -> int:
    return conn.execute("PRAGMA user_version").fetchone()[0]


def migrate(conn: sqlite3.Connection) -> int:
    """Apply pending migrations; return the resulting schema version.

    Foreign keys are disabled while migrations run (SQLite's procedure for table
    rebuilds) and checked before each migration commits.
    """
    current = schema_version(conn)
    for version, sql in _migrations():
        if version > current:
            _apply(conn, version, sql)
            current = version
    return current


def _apply(conn: sqlite3.Connection, version: int, sql: str) -> None:
    """Run one migration with foreign keys off, verify them, then commit."""
    conn.commit()
    conn.execute("PRAGMA foreign_keys = OFF")  # no-op inside a transaction, so set it first
    try:
        # executescript commits any open transaction, so wrap the migration explicitly.
        conn.executescript(f"BEGIN;\n{sql}\nPRAGMA user_version = {version};")
        violations = conn.execute("PRAGMA foreign_key_check").fetchall()
        if violations:
            conn.rollback()
            raise RuntimeError(
                f"migration {version} leaves foreign key violations: {violations[:5]}"
            )
        conn.commit()
    finally:
        conn.execute("PRAGMA foreign_keys = ON")


def init_db(path: Path) -> int:
    """Create the database at path if needed and bring it to the latest schema."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = _configure(sqlite3.connect(path))
    try:
        return migrate(conn)
    finally:
        conn.close()


def connect(path: Path, *, read_only: bool = False) -> sqlite3.Connection:
    """Open an existing database whose schema is current.

    Read-only connections may be shared across threads (FastMCP runs sync tools in a
    thread pool); SQLite's default serialized mode makes that safe.
    """
    if not path.exists():
        raise SchemaVersionError(
            f"database not found: {path} (download the published one with "
            "'deppolicy-ingest fetch-db', or build it with 'deppolicy-ingest run aws')"
        )
    if read_only:
        conn = sqlite3.connect(
            f"{path.resolve().as_uri()}?mode=ro", uri=True, check_same_thread=False
        )
    else:
        conn = sqlite3.connect(path)
    _configure(conn)
    found, expected = schema_version(conn), latest_schema_version()
    if found != expected:
        conn.close()
        raise SchemaVersionError(
            f"database {path} is at schema version {found}, expected {expected} "
            "(run 'deppolicy-ingest init-db' to migrate)"
        )
    return conn
