"""Shared configuration for the server and the ingest CLI."""

import os
from pathlib import Path

DB_ENV_VAR = "DEPPOLICY_DB"
DEFAULT_DB_FILENAME = "deppolicy.sqlite"


def default_db_path() -> Path:
    """Return the SQLite database path from DEPPOLICY_DB, or ./deppolicy.sqlite."""
    return Path(os.environ.get(DB_ENV_VAR, DEFAULT_DB_FILENAME))


def default_cache_dir() -> Path:
    """Download cache for ingest sources: $XDG_CACHE_HOME/deppolicy or ~/.cache/deppolicy."""
    base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "deppolicy"
