"""Downloading the tfsdkcalls analyzer for PyPI installs (deppolicy-acr.25), offline."""

import hashlib
import io
import json
import os
import tarfile
import urllib.error

import pytest

from iac_deployer_policy import fetch
from iac_deployer_policy.ingest.aws import analyzer_download as ad
from iac_deployer_policy.ingest.aws import source_analysis as sa

VERSION = "1.2.3"
REPO = "owner/repo"
TAG = "darwin_arm64"
ARCHIVE = f"tfsdkcalls_{VERSION}_{TAG}.tar.gz"
CHECKSUMS = f"tfsdkcalls_{VERSION}_checksums.txt"
BINARY = b"#!/bin/sh\necho analyzer\n"


def archive(binary=BINARY, member=f"tfsdkcalls_{VERSION}_{TAG}/tfsdkcalls"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(member)
        info.size = len(binary)
        info.mode = 0o755
        tar.addfile(info, io.BytesIO(binary))
    return buf.getvalue()


class FakeRelease:
    def __init__(self, data, digest=None, release=True):
        self.files = {
            f"https://dl/{ARCHIVE}": data,
            f"https://dl/{CHECKSUMS}": (
                f"{digest or hashlib.sha256(data).hexdigest()}  ./{ARCHIVE}\n"
                f"{'0' * 64}  ./tfsdkcalls_{VERSION}_linux_amd64.tar.gz\n"
            ).encode(),
        }
        self.release = release
        self.requests = []

    def urlopen(self, request, timeout):
        url = request.full_url
        self.requests.append(url)
        if url == f"{fetch.API}/repos/{REPO}/releases/tags/v{VERSION}":
            if not self.release:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
            body = json.dumps(
                {
                    "assets": [
                        {"name": name.rsplit("/", 1)[1], "browser_download_url": name}
                        for name in self.files
                    ]
                }
            ).encode()
        else:
            body = self.files[url]

        class Response:
            def read(self):
                return body

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        return Response()


@pytest.fixture
def darwin_arm64(monkeypatch):
    monkeypatch.setattr(ad.sys, "platform", "darwin")
    monkeypatch.setattr(ad.platform, "machine", lambda: "arm64")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)


def serve(monkeypatch, fake):
    monkeypatch.setattr(fetch.urllib.request, "urlopen", fake.urlopen)
    return fake


def test_downloads_verifies_and_caches(tmp_path, monkeypatch, darwin_arm64):
    fake = serve(monkeypatch, FakeRelease(archive()))
    path = ad.ensure_analyzer(tmp_path, VERSION, REPO)
    assert path == tmp_path / "bin" / f"tfsdkcalls-{VERSION}-{TAG}"
    assert path.read_bytes() == BINARY
    assert os.access(path, os.X_OK)
    assert len(fake.requests) == 3

    fake.requests.clear()
    assert ad.ensure_analyzer(tmp_path, VERSION, REPO) == path
    assert fake.requests == []  # cached


def test_checksum_mismatch_is_rejected(tmp_path, monkeypatch, darwin_arm64):
    serve(monkeypatch, FakeRelease(archive(), digest="f" * 64))
    with pytest.raises(ad.AnalyzerDownloadError, match="checksum mismatch"):
        ad.ensure_analyzer(tmp_path, VERSION, REPO)
    assert not (tmp_path / "bin" / f"tfsdkcalls-{VERSION}-{TAG}").exists()


def test_archive_without_the_binary(tmp_path, monkeypatch, darwin_arm64):
    serve(monkeypatch, FakeRelease(archive(member="../../evil")))
    with pytest.raises(ad.AnalyzerDownloadError, match="cannot read"):
        ad.ensure_analyzer(tmp_path, VERSION, REPO)
    assert not (tmp_path.parent / "evil").exists()


def test_missing_release(tmp_path, monkeypatch, darwin_arm64):
    serve(monkeypatch, FakeRelease(archive(), release=False))
    with pytest.raises(ad.AnalyzerDownloadError, match=r"no owner/repo release v1\.2\.3"):
        ad.ensure_analyzer(tmp_path, VERSION, REPO)


@pytest.mark.parametrize(("os_name", "machine"), [("win32", "AMD64"), ("linux", "ppc64le")])
def test_unsupported_platform(tmp_path, monkeypatch, os_name, machine):
    monkeypatch.setattr(ad.sys, "platform", os_name)
    monkeypatch.setattr(ad.platform, "machine", lambda: machine)
    with pytest.raises(ad.AnalyzerDownloadError, match="no prebuilt tfsdkcalls"):
        ad.ensure_analyzer(tmp_path, VERSION, REPO)


@pytest.mark.parametrize(
    ("machine", "tag"), [("x86_64", "linux_amd64"), ("aarch64", "linux_arm64")]
)
def test_platform_tags(monkeypatch, machine, tag):
    monkeypatch.setattr(ad.sys, "platform", "linux")
    monkeypatch.setattr(ad.platform, "machine", lambda: machine)
    assert ad.platform_tag() == tag


def test_analyzer_command_falls_back_to_download(tmp_path, monkeypatch, darwin_arm64):
    serve(monkeypatch, FakeRelease(archive()))
    monkeypatch.delenv(sa.ANALYZER_ENV_VAR, raising=False)
    monkeypatch.setattr(sa, "_ANALYZER_DIR", tmp_path / "no-source-tree")
    monkeypatch.setattr(sa.shutil, "which", lambda name: "/usr/bin/go")
    monkeypatch.setattr(ad, "__version__", VERSION)
    monkeypatch.setattr(ad, "DEFAULT_REPO", REPO)
    monkeypatch.delenv(fetch.REPO_ENV_VAR, raising=False)
    command, cwd = sa.analyzer_command(tmp_path)
    assert command == [str(tmp_path / "bin" / f"tfsdkcalls-{VERSION}-{TAG}")] and cwd is None


def test_fetch_analyzer_command(tmp_path, monkeypatch, capsys, darwin_arm64):
    from iac_deployer_policy.ingest import cli

    serve(monkeypatch, FakeRelease(archive()))
    monkeypatch.setattr(ad, "__version__", VERSION)
    args = ["fetch-analyzer", "--cache-dir", str(tmp_path), "--repo", REPO]
    assert cli.main(args) == 0
    assert capsys.readouterr().out.strip() == str(tmp_path / "bin" / f"tfsdkcalls-{VERSION}-{TAG}")
    monkeypatch.setattr(ad.sys, "platform", "win32")
    monkeypatch.setattr(ad, "__version__", "0.0.1")
    assert cli.main(args) == 1
    assert "no prebuilt tfsdkcalls" in capsys.readouterr().err


def test_cache_is_per_platform(tmp_path, monkeypatch, darwin_arm64):
    serve(monkeypatch, FakeRelease(archive()))
    mac = ad.ensure_analyzer(tmp_path, VERSION, REPO)
    monkeypatch.setattr(ad.sys, "platform", "linux")
    monkeypatch.setattr(ad.platform, "machine", lambda: "x86_64")
    assert ad.cached_path(tmp_path, VERSION) != mac
    assert ad.cached_path(tmp_path, VERSION).name == f"tfsdkcalls-{VERSION}-linux_amd64"
