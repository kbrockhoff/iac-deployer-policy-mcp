import asyncio

import pytest
from fastmcp import Client

from iac_deployer_policy import server
from iac_deployer_policy.db import PermissionStore, connect


def call(store, tool, **arguments):
    async def run():
        async with Client(server.create_server(store)) as client:
            return await client.call_tool(tool, arguments)

    return asyncio.run(run())


@pytest.fixture
def read_only_store(store, db_path):
    """The populated fixture DB, reopened read-only as the server opens it."""
    store.conn.commit()
    ro = PermissionStore(connect(db_path, read_only=True))
    yield ro
    ro.close()


def test_list_providers(read_only_store):
    result = call(read_only_store, "list_providers")
    assert result.structured_content["result"] == [
        {
            "name": "aws",
            "source": "registry.terraform.io/hashicorp/aws",
            "cloud": "aws",
            "versions": ["5.0.0", "5.1.0", "6.0.0"],
            "latest_version": "6.0.0",
        }
    ]


def test_list_providers_empty(db_path):
    store = PermissionStore(connect(db_path, read_only=True))
    assert call(store, "list_providers").structured_content["result"] == []
    store.close()


def test_list_providers_is_read_only_tool(read_only_store):
    async def run():
        async with Client(server.create_server(read_only_store)) as client:
            return await client.list_tools()

    [tool] = [t for t in asyncio.run(run()) if t.name == "list_providers"]
    assert tool.annotations.read_only_hint is True
