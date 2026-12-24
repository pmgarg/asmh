"""Checkpoint 30: two runners of one user share ~/.cache/asmh-bench. verify-executor run 51535586301 failed with
ETXTBSY because fetch wrote over the firecracker binary while role-sandbox was running it. fetch must keep a binary
that already matches the pin and replace a stale one by rename, both while another process runs it."""
from __future__ import annotations

import hashlib
import io
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from tools import bench_env

SLEEP = shutil.which("sleep")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _release(d: Path, binary: bytes) -> None:
    member = f"release-{bench_env.FC_VERSION}-x86_64/firecracker-{bench_env.FC_VERSION}-x86_64"
    with tarfile.open(d / "firecracker.tgz", "w:gz") as t:
        info = tarfile.TarInfo(member)
        info.size = len(binary)
        info.mode = 0o755
        t.addfile(info, io.BytesIO(binary))


def _running(path: Path):
    path.chmod(0o755)
    return subprocess.Popen([str(path), "30"])


@pytest.fixture
def cache(tmp_path, monkeypatch):
    monkeypatch.setattr(bench_env, "PINS", {})  # no downloads; the release tarball is built locally
    return tmp_path


def test_a_matching_binary_that_is_running_is_kept(cache, monkeypatch):
    binary = Path(SLEEP).read_bytes()
    monkeypatch.setattr(bench_env, "FC_BINARY_SHA256", _sha(binary))
    _release(cache, binary)
    (cache / "firecracker").write_bytes(binary)
    proc = _running(cache / "firecracker")
    try:
        inode = (cache / "firecracker").stat().st_ino
        assert bench_env.fetch(cache) == 0
        assert (cache / "firecracker").stat().st_ino == inode
    finally:
        proc.kill()
        proc.wait()


def test_a_stale_binary_that_is_running_is_replaced_by_rename(cache, monkeypatch):
    binary = Path(SLEEP).read_bytes()
    stale = binary + b"\0stale"
    monkeypatch.setattr(bench_env, "FC_BINARY_SHA256", _sha(binary))
    _release(cache, binary)
    (cache / "firecracker").write_bytes(stale)
    proc = _running(cache / "firecracker")
    try:
        assert bench_env.fetch(cache) == 0
        assert _sha((cache / "firecracker").read_bytes()) == _sha(binary)
        assert (cache / "firecracker").stat().st_mode & 0o111
        assert not list(cache.glob(".firecracker-*"))
    finally:
        proc.kill()
        proc.wait()


def test_a_release_binary_off_the_pin_is_refused_and_leaves_no_file(cache, monkeypatch):
    monkeypatch.setattr(bench_env, "FC_BINARY_SHA256", "0" * 64)
    _release(cache, b"not the pinned binary")
    assert bench_env.fetch(cache) == 1
    assert not (cache / "firecracker").exists()
    assert not list(cache.glob(".firecracker-*"))
