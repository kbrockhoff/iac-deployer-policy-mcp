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


def test_server_fetches_missing_db(tmp_path, db_path, capsys, monkeypatch):
    """--fetch-if-missing downloads the database before serving; nothing goes to stdout,
    which carries the MCP protocol."""
    import shutil

    from iac_deployer_policy import fetch

    target = tmp_path / "sub" / "deppolicy.sqlite"
    fetched = []

    def fake_fetch(path):
        fetched.append(path)
        path.parent.mkdir(parents=True)
        shutil.copy(db_path, path)
        return fetch.FetchResult(path, "aws-db-v6.0.0", "6.0.0", True, "downloaded")

    served = []
    monkeypatch.setattr(fetch, "fetch_db", fake_fetch)
    monkeypatch.setattr(
        server.FastMCP, "run", lambda self, transport: served.append(transport), raising=True
    )
    assert server.main(["--db", str(target), "--fetch-if-missing"]) == 0
    assert (fetched, served) == ([target], ["stdio"])
    out, err = capsys.readouterr()
    assert out == ""
    assert "not found; downloading" in err and "downloaded" in err

    fetched.clear()
    assert server.main(["--db", str(target), "--fetch-if-missing"]) == 0
    assert fetched == []  # present: not downloaded again


def test_server_starts_when_stamp_cannot_be_written(tmp_path, db_path, capsys, monkeypatch):
    import shutil

    from iac_deployer_policy import fetch

    target = tmp_path / "new" / "deppolicy.sqlite"

    def fake_fetch(path):
        path.parent.mkdir(parents=True)
        shutil.copy(db_path, path)
        return fetch.FetchResult(path, "aws-db-v6.0.0", "6.0.0", True, "downloaded")

    monkeypatch.setattr(fetch, "fetch_db", fake_fetch)
    # touch() fails: the stamp's directory does not exist.
    monkeypatch.setattr(server, "_checked_stamp", lambda db: tmp_path / "missing" / "x.checked")
    served = _serve_without_running(monkeypatch)
    assert server.main(["--db", str(target), "--fetch-if-missing"]) == 0
    assert served == ["stdio"]
    assert "cannot record the refresh check" in capsys.readouterr().err


def test_server_fetch_failure(tmp_path, capsys, monkeypatch):
    from iac_deployer_policy import fetch

    def failing(path):
        raise fetch.FetchError("no network")

    monkeypatch.setattr(fetch, "fetch_db", failing)
    assert server.main(["--db", str(tmp_path / "x.sqlite"), "--fetch-if-missing"]) == 1
    assert "cannot download the database: no network" in capsys.readouterr().err


def _serve_without_running(monkeypatch):
    served = []
    monkeypatch.setattr(server.FastMCP, "run", lambda self, transport: served.append(transport))
    return served


def test_server_refreshes_stale_db(tmp_path, db_path, capsys, monkeypatch):
    import os
    import shutil

    from iac_deployer_policy import fetch

    (tmp_path / "data").mkdir()
    target = tmp_path / "data" / "deppolicy.sqlite"
    shutil.copy(db_path, target)
    week_ago = target.stat().st_mtime - 8 * 86400
    os.utime(target, (week_ago, week_ago))
    calls = []

    def fake_fetch(path, *, timeout):
        calls.append((path, timeout))
        return fetch.FetchResult(path, "aws-db-v6.1.0", "6.1.0", True, "updated to 6.1.0")

    monkeypatch.setattr(fetch, "fetch_db", fake_fetch)
    served = _serve_without_running(monkeypatch)
    args = ["--db", str(target), "--refresh-days", "7"]
    assert server.main(args) == 0
    assert calls == [(target, server.REFRESH_TIMEOUT_S)] and served == ["stdio"]
    assert "updated to 6.1.0" in capsys.readouterr().err
    assert (tmp_path / "data" / "deppolicy.sqlite.checked").exists()

    calls.clear()
    assert server.main(args) == 0
    assert calls == []  # checked just now


def test_server_refresh_failure_keeps_existing_db(tmp_path, db_path, capsys, monkeypatch):
    import os
    import shutil

    from iac_deployer_policy import fetch

    (tmp_path / "data").mkdir()
    target = tmp_path / "data" / "deppolicy.sqlite"
    shutil.copy(db_path, target)
    os.utime(target, (0, 0))

    def offline(path, *, timeout):
        raise fetch.FetchError("cannot download: offline")

    monkeypatch.setattr(fetch, "fetch_db", offline)
    served = _serve_without_running(monkeypatch)
    assert server.main(["--db", str(target), "--refresh-days", "7"]) == 0
    assert served == ["stdio"]
    out, err = capsys.readouterr()
    assert out == ""
    assert "refresh skipped: cannot download: offline" in err
    assert not (tmp_path / "data" / "deppolicy.sqlite.checked").exists()  # retried next start


async def _list_tools(mcp):
    async with Client(mcp) as client:
        return await client.list_tools()


def test_server_handshake(db_path):
    store = PermissionStore(connect(db_path, read_only=True))
    tools = asyncio.run(_list_tools(server.create_server(store)))
    assert "list_providers" in {t.name for t in tools}
    store.close()
