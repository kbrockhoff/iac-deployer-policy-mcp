import asyncio

import pytest
from fastmcp import Client

from iac_deployer_policy import config, server
from iac_deployer_policy.db import PermissionStore, connect
from iac_deployer_policy.db.connection import latest_schema_version, schema_version
from iac_deployer_policy.ingest import cli


@pytest.mark.parametrize(
    ("parser", "argv"),
    [
        (server.build_parser(), ["--help"]),
        (cli.build_parser(), ["init-db", "--help"]),
        (cli.build_parser(), ["run", "--help"]),
    ],
)
def test_help_exits_cleanly(parser, argv, capsys):
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(argv)
    assert exc.value.code == 0
    assert "--db" in capsys.readouterr().out


def test_default_db_path_uses_env(monkeypatch, tmp_path):
    db = tmp_path / "custom.sqlite"
    monkeypatch.setenv(config.DB_ENV_VAR, str(db))
    assert config.default_db_path() == db


def test_default_db_path_fallback(monkeypatch):
    monkeypatch.delenv(config.DB_ENV_VAR, raising=False)
    assert config.default_db_path().name == config.DEFAULT_DB_FILENAME


def test_ingest_rejects_unknown_provider():
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["run", "azurerm"])


def test_init_db_command_creates_schema(tmp_path, capsys):
    path = tmp_path / "fresh.sqlite"
    assert cli.main(["init-db", "--db", str(path)]) == 0
    conn = connect(path)
    assert schema_version(conn) == latest_schema_version()
    conn.close()
    assert "schema version" in capsys.readouterr().out


def test_server_exits_when_db_missing(tmp_path, capsys):
    assert server.main(["--db", str(tmp_path / "missing.sqlite")]) == 1
    assert "fetch-db" in capsys.readouterr().err


async def _list_tools(mcp):
    async with Client(mcp) as client:
        return await client.list_tools()


def test_server_handshake(db_path):
    store = PermissionStore(connect(db_path, read_only=True))
    tools = asyncio.run(_list_tools(server.create_server(store)))
    assert "list_providers" in {t.name for t in tools}
    store.close()
