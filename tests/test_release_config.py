"""release-please configuration stays consistent with the package (deppolicy-acr.23)."""

import json
import tomllib
from pathlib import Path

import pytest

import iac_deployer_policy

ROOT = Path(__file__).parents[1]
CONFIG = ROOT / "release-please-config.json"

pytestmark = pytest.mark.skipif(not CONFIG.exists(), reason="release config is not in the sdist")


def pyproject():
    return tomllib.loads((ROOT / "pyproject.toml").read_text())


def test_versions_agree():
    version = pyproject()["project"]["version"]
    assert iac_deployer_policy.__version__ == version
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    [entry] = [p for p in lock["package"] if p["name"] == pyproject()["project"]["name"]]
    assert entry["version"] == version


def test_release_please_config_matches_package():
    config = json.loads(CONFIG.read_text())
    package = config["packages"]["."]
    assert package["package-name"] == pyproject()["project"]["name"]
    assert config["release-type"] == "python"
    assert config["include-component-in-tag"] is False  # tags vX.Y.Z, distinct from aws-db-v*
    for extra in package["extra-files"]:
        assert (ROOT / extra["path"]).exists(), extra["path"]
        if extra["type"] == "toml":
            assert pyproject()["project"]["name"] in extra["jsonpath"]
    manifest = json.loads((ROOT / ".release-please-manifest.json").read_text())
    assert set(manifest) == {"."}


def test_version_marker_present():
    init = (ROOT / "src" / "iac_deployer_policy" / "__init__.py").read_text()
    [line] = [x for x in init.splitlines() if x.startswith("__version__")]
    assert line.endswith("# x-release-please-version")
