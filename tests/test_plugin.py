"""The Claude Code plugin stays consistent with the server and package (deppolicy-g6u)."""

import asyncio
import json
import re
import tomllib
from pathlib import Path

import pytest
import yaml
from fastmcp import Client

from iac_deployer_policy import server
from iac_deployer_policy.db.models import Version

ROOT = Path(__file__).parents[1]
PLUGIN = ROOT / "plugins" / "deppolicy"
SKILL = PLUGIN / "skills" / "generate-deployer-policy" / "SKILL.md"

pytestmark = pytest.mark.skipif(not PLUGIN.exists(), reason="plugin is not in the sdist")


def manifest():
    return json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text())


def mcp_config():
    return json.loads((PLUGIN / ".mcp.json").read_text())


def package_version():
    return tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]


def skill_frontmatter():
    return yaml.safe_load(SKILL.read_text().split("---")[1])


def server_tools():
    async def run():
        async with Client(server.create_server(None)) as client:
            return {t.name for t in await client.list_tools()}

    return asyncio.run(run())


def test_plugin_version_matches_package():
    assert manifest()["version"] == package_version()


def test_mcp_server_launch():
    [entry] = mcp_config()["mcpServers"].values()
    args = entry["args"]
    assert entry["command"] == "uvx"
    assert args[args.index("--db") + 1] == "${CLAUDE_PLUGIN_DATA}/deppolicy.sqlite"
    assert "--fetch-if-missing" in args
    assert server.build_parser().parse_args(args[args.index("deppolicy-mcp") + 1 :])
    # The first release with plan_path and --fetch-if-missing, which the skill relies on.
    [minimum] = re.findall(r"^iac-deployer-policy-mcp>=(\S+)$", args[args.index("--from") + 1])
    assert Version.parse(minimum) >= Version.parse("0.2.0")


def test_skill_allowed_tools_are_the_plugin_server_tools():
    """Plugin MCP tools are named mcp__plugin_<plugin>_<server>__<tool>."""
    [server_name] = mcp_config()["mcpServers"]
    prefix = f"mcp__plugin_{manifest()['name']}_{server_name}__"
    allowed = skill_frontmatter()["allowed-tools"].split()
    assert all(t.startswith(prefix) for t in allowed)
    assert {t.removeprefix(prefix) for t in allowed} == server_tools()


def test_skill_frontmatter():
    front = skill_frontmatter()
    assert front["name"] == SKILL.parent.name
    assert len(front["description"]) <= 1024
    for link in re.findall(r"\]\((references/[^)]+)\)", SKILL.read_text()):
        assert (SKILL.parent / link).is_file(), link


def test_marketplace_lists_the_plugin():
    market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
    [entry] = market["plugins"]
    assert entry["name"] == manifest()["name"]
    assert (ROOT / entry["source"]).resolve() == PLUGIN.resolve()
    assert "version" not in entry  # plugin.json carries it (synced by release-please)


# -- eval suite (deppolicy-3dp) ---------------------------------------------------------------

EVALS = PLUGIN / "evals"


def test_eval_scaffolds_match_the_module():
    """scaffold.sh files are generated from evals/_module (evals/_module_mixed for
    generate-mixed-module) by _tools/regenerate.py."""
    scaffolds = sorted(EVALS.glob("*/scaffold.sh"))
    assert scaffolds
    for script in scaffolds:
        source = "_module_mixed" if script.parent.name == "generate-mixed-module" else "_module"
        module = (EVALS / source / "main.tf").read_text().rstrip("\n")
        assert module in script.read_text(), f"{script} is stale: run regenerate.py"


def test_mixed_eval_mocks_cover_both_providers():
    """The mixed case's mocks come from one generate_policy call over aws and awscc."""
    mocks = EVALS / "generate-mixed-module" / "mocks" / "deppolicy"
    generated = json.loads((mocks / "generate_policy.md").read_text().split("---", 2)[2])
    assert set(generated["providers"]) == {"aws", "awscc"}
    assert {p["attach_to"] for p in generated["policies"]} >= {"provider", "service_role"}
    providers = json.loads((mocks / "list_providers.md").read_text().split("---", 2)[2])
    assert {p["name"] for p in providers} >= {"aws", "awscc"}


def test_eval_mocks_match_the_tools(policy_store):
    """Mocked tool results have the shape the current tools return, so a change to the
    output format forces regenerating the mocks (regenerate.py, against a real DB)."""
    from iac_deployer_policy import coverage, policy

    hcl = (EVALS / "_module" / "main.tf").read_text()
    generated = policy.generate_policy(policy_store, resource_types=["aws_iam_role"], hcl=hcl)
    documents = [p["document"] for p in generated["policies"]]
    current = {
        "generate_policy": generated,
        "check_policy_coverage": coverage.check_policy_coverage(
            policy_store, documents, resource_types=["aws_iam_role"]
        ),
    }
    mocks = sorted(EVALS.glob("*/mocks/deppolicy/*.md"))
    assert mocks
    for mock in mocks:
        tool = mock.stem
        assert tool in server_tools(), mock
        body = json.loads(mock.read_text().split("---", 2)[2])
        if tool in current:
            assert set(body) == set(current[tool]), f"{mock} is stale: run regenerate.py"
            assert set(
                body["policies"][0] if tool == "generate_policy" else body["summary"]
            ) == set(
                current[tool]["policies"][0]
                if tool == "generate_policy"
                else current[tool]["summary"]
            ), mock


def test_eval_graders_name_real_tools():
    prefix = f"mcp__plugin_{manifest()['name']}_deppolicy__"
    for grader in EVALS.glob("*/graders/*.md"):
        for tool in re.findall(re.escape(prefix) + r"(\w+)", grader.read_text()):
            assert tool in server_tools(), grader
