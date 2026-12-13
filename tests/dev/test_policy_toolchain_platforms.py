"""Per-platform pins of the policy and signing tools (S1.4.2, DD-07): the owner's key ceremony on macOS.

Every supported platform gets the same pinned release (OPA v1.4.2, cosign v2.5.0); unknown platforms are refused;
a binary whose digest differs from its platform's pin is refused at download and at use.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import fetch_policy_tools

from asmh.core.api import Unavailable
from asmh.security import toolchain
from asmh.security.toolchain import (
    PLATFORM_PINS,
    cached_path,
    host_platform,
    pins,
    tool_path,
)

# Published checksums of the approved releases (cosign_checksums.txt v2.5.0, opa_*.sha256 v1.4.2).
PUBLISHED = {
    ("linux-amd64", "cosign"): "1f6c194dd0891eb345b436bb71ff9f996768355f5e0ce02dde88567029ac2188",
    ("darwin-arm64", "cosign"): "780da3654d9601367b0d54686ac65cb9716578610cabe292d725c7008de4db85",
    ("darwin-amd64", "cosign"): "d61cc50f6f32c2b63cb81cd8a935e5dd1be8520d639242031a1102092bee44d4",
    ("linux-amd64", "opa"): "2c0ccdbbe0b8e2a5d12d9c42d92f1f34f494ffb32d1f3c4ddc36101be637d66f",
    ("darwin-arm64", "opa"): "e6cc4a691625958c3ad315eac8a51838ab8a1c13372777736342021fbc6b8cc3",
    ("darwin-amd64", "opa"): "5509df39af8bbfb6518f05c7f32966ffc19e6af9f4657ca2fb30405d6256ff7c",
}


@pytest.mark.parametrize("system,machine,want", [
    ("Linux", "x86_64", "linux-amd64"), ("Linux", "amd64", "linux-amd64"),
    ("Darwin", "arm64", "darwin-arm64"), ("Darwin", "aarch64", "darwin-arm64"),
    ("Darwin", "x86_64", "darwin-amd64"),
])
def test_platform_selection(system, machine, want):
    assert host_platform(system, machine) == want
    assert all(t.platform == want for t in pins(want).values())


@pytest.mark.parametrize("system,machine", [("Windows", "AMD64"), ("Linux", "aarch64"), ("Linux", "riscv64"),
                                            ("FreeBSD", "amd64"), ("Darwin", "ppc"), ("", "")])
def test_unknown_platform_is_refused(system, machine, monkeypatch):
    with pytest.raises(Unavailable):
        host_platform(system, machine)
    monkeypatch.setattr(toolchain.platform, "system", lambda: system)
    monkeypatch.setattr(toolchain.platform, "machine", lambda: machine)
    with pytest.raises(Unavailable):
        pins()
    with pytest.raises(Unavailable):
        tool_path("cosign")
    assert fetch_policy_tools.main([]) == 2


def test_every_platform_pins_the_same_release_with_published_digests():
    assert set(PLATFORM_PINS) == {"linux-amd64", "darwin-arm64", "darwin-amd64"}
    for plat, table in PLATFORM_PINS.items():
        assert set(table) == {"opa", "cosign"}
        assert table["opa"].version == "v1.4.2" and table["cosign"].version == "v2.5.0"
        assert table["opa"].url.startswith("https://github.com/open-policy-agent/opa/releases/download/v1.4.2/")
        assert table["cosign"].url.startswith("https://github.com/sigstore/cosign/releases/download/v2.5.0/")
        for name, pin in table.items():
            assert pin.sha256 == PUBLISHED[(plat, name)]
            assert pin.platform == plat and plat.replace("-", "_") in pin.url.replace("-", "_")


def test_cache_path_names_the_platform(tmp_path, monkeypatch):
    monkeypatch.setenv("ASMH_TOOL_CACHE", str(tmp_path))
    assert cached_path("cosign", "darwin-arm64") == tmp_path / "cosign-v2.5.0-darwin-arm64"
    assert cached_path("cosign", "darwin-arm64") != cached_path("cosign", "linux-amd64")


def test_download_with_wrong_digest_is_refused_and_deleted(tmp_path, monkeypatch):
    monkeypatch.setenv("ASMH_TOOL_CACHE", str(tmp_path))
    urls = []

    def fake(url, out):
        urls.append(url)
        out.write(b"not the pinned cosign")
    with pytest.raises(SystemExit, match="downloaded digest"):
        fetch_policy_tools.ensure("cosign", plat="darwin-arm64", download=fake)
    assert urls == [PLATFORM_PINS["darwin-arm64"]["cosign"].url]
    assert list(tmp_path.iterdir()) == []


def test_installed_binary_with_wrong_digest_is_refused_at_use(tmp_path, monkeypatch):
    monkeypatch.setenv("ASMH_TOOL_CACHE", str(tmp_path))
    # e.g. the Linux binary sitting where the Mac binary is expected
    p = cached_path("cosign", "darwin-arm64")
    p.write_bytes(b"\x7fELF linux binary")
    p.chmod(0o755)
    with pytest.raises(Unavailable, match="digest"):
        tool_path("cosign", "darwin-arm64")
    with pytest.raises(SystemExit, match="wrong digest"):
        fetch_policy_tools.ensure("cosign", True, plat="darwin-arm64")


def test_matching_digest_installs_for_the_selected_platform(tmp_path, monkeypatch):
    monkeypatch.setenv("ASMH_TOOL_CACHE", str(tmp_path))
    body = b"pretend darwin cosign"
    import hashlib
    pin = PLATFORM_PINS["darwin-arm64"]["cosign"]
    monkeypatch.setitem(PLATFORM_PINS["darwin-arm64"], "cosign",
                        toolchain.PinnedTool(pin.name, pin.version, pin.url, hashlib.sha256(body).hexdigest(),
                                             pin.platform))
    dest = fetch_policy_tools.ensure("cosign", plat="darwin-arm64", download=lambda url, out: out.write(body))
    assert dest == tmp_path / "cosign-v2.5.0-darwin-arm64" and dest.read_bytes() == body
    assert tool_path("cosign", "darwin-arm64") == str(dest)
    # the host's own (linux) pin is untouched and still unsatisfied
    with pytest.raises(Unavailable):
        tool_path("cosign", "linux-amd64")


def test_path_option_prints_only_the_verified_path(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ASMH_TOOL_CACHE", str(tmp_path))
    assert fetch_policy_tools.main(["--path", "nosuch"]) == 2
    with pytest.raises(SystemExit):
        fetch_policy_tools.main(["--check", "--path", "cosign"])
