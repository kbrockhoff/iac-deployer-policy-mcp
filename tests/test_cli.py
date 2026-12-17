import pytest

from iac_deployer_policy import config, server
from iac_deployer_policy.ingest import cli


@pytest.mark.parametrize("parser", [server.build_parser(), cli.build_parser()])
def test_help_exits_cleanly(parser, capsys):
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["--help"])
    assert exc.value.code == 0
    assert "--db" in capsys.readouterr().out


def test_default_db_path_uses_env(monkeypatch, tmp_path):
    db = tmp_path / "custom.sqlite"
    monkeypatch.setenv(config.DB_ENV_VAR, str(db))
    assert config.default_db_path() == db


def test_default_db_path_fallback(monkeypatch):
    monkeypatch.delenv(config.DB_ENV_VAR, raising=False)
    assert config.default_db_path().name == config.DEFAULT_DB_FILENAME


def test_create_server(tmp_path):
    mcp = server.create_server(tmp_path / "db.sqlite")
    assert mcp.name == server.SERVER_NAME


def test_ingest_rejects_unknown_provider():
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["azurerm"])


async def _list_tools(mcp):
    from fastmcp import Client

    async with Client(mcp) as client:
        return await client.list_tools()


def test_server_handshake(tmp_path):
    import asyncio

    tools = asyncio.run(_list_tools(server.create_server(tmp_path / "db.sqlite")))
    assert tools == []
