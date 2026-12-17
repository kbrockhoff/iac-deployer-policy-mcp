"""Shared configuration for the server and the ingest CLI."""

import os
from pathlib import Path

DB_ENV_VAR = "DEPPOLICY_DB"
DEFAULT_DB_FILENAME = "deppolicy.sqlite"


def default_db_path() -> Path:
    """Return the SQLite database path from DEPPOLICY_DB, or ./deppolicy.sqlite."""
    return Path(os.environ.get(DB_ENV_VAR, DEFAULT_DB_FILENAME))
