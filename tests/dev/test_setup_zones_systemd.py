"""The three services of tools/setup_zones.py under their real systemd units, on a machine with a real systemd (faults of 2026-12-28 on the owner's computer).

The other tests start the services without systemd, so none saw that the controller's unit made a folder read-only that the service writes to at its start.
Trusts: systemd, the kernel's binfmt_misc, sudo. Probes: each service stays up under its unit; what the controller's user may write from inside it; a program in
Windows' format before and after the installation, also registered again; and every service, the runner and the user managers when the closing fails.
A machine without systemd as its first process or without root skips this; the CI's machines have both, and there a skip fails the shard."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.security.toolchain import cached_path
from tests.dev import zone_services as Z

ROOT = Path(__file__).resolve().parents[2]
SUDO = [] if os.geteuid() == 0 else ["sudo", "-n"]
SYSTEMD = os.path.isdir("/run/systemd/system") and subprocess.run([*SUDO, "true"], capture_output=True).returncode == 0
USERS = ("asmh-signer", "asmh-broker", "asmh-verification-controller")


@pytest.fixture(scope="module")
def seen(tmp_path_factory):
    if not SYSTEMD:
        pytest.skip("no systemd, or no root")
    d = tmp_path_factory.mktemp("systemd")
    repo = d / "repo"
    for name in subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], capture_output=True, check=True).stdout.decode().split("\0"):
        if name and (ROOT / name).is_file():
            (repo / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, repo / name, follow_symlinks=False)

    def git(*a):
        subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True, capture_output=True)
    git("init", "-q")
    git("add", "-Af")
    git("commit", "-qm", "as it is here")
    git("branch", "here")
    for name, entries in (("register.json", Z.owners()), ("qa-signers.json", [])):                 # synthetic persons, as on the governance branch
        (repo / "governance/reviewers").mkdir(parents=True, exist_ok=True)
        (repo / "governance/reviewers" / name).write_text(json.dumps({"entries": entries}))
    git("add", "-Af")
    git("commit", "-qm", "governance")
    git("update-ref", "refs/remotes/origin/governance/phase1-controls", "HEAD")
    git("reset", "-q", "--hard", "here")
    report = d / "seen.json"
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HTTPS_PROXY", "https_proxy", "SSL_CERT_FILE", "PIP_CERT")}
    env["ASMH_TEST_TOOLS"] = cached_path("opa").parent                                                    # the pinned programs, where they are here already
    got = subprocess.run([*SUDO, "env", *(f"{k}={v}" for k, v in env.items()), sys.executable, "-B", Path(__file__).with_name("zones_under_systemd.py"), repo, report],
                         capture_output=True, text=True, timeout=600)
    assert got.returncode == 0, (got.stdout[-3000:], got.stderr[-3000:])
    return json.loads(report.read_text())


def test_each_service_runs_under_its_real_unit(seen):
    assert (seen["install"], seen["start"]) == (0, 0)
    assert seen["services"] == {f"{u}.service": ["active", "0"] for u in USERS}, seen["log"]
    assert "Read-only file system" not in seen["log"]
    assert {"seal.key", "deletion-records.head"} <= set(seen["custody"])


def test_the_controllers_unit_opens_its_own_custody_folder_and_nothing_else(seen):
    got = dict(seen["attempts"])
    assert got.pop("write in its custody folder") == "done"
    assert len(got) == 7 and all(v.startswith("refused") for v in got.values()), got


def test_no_windows_program_starts_after_the_installation(seen):
    assert seen["windows program before"] == "STARTED 0"
    assert seen["windows program after"] == seen["windows program registered again"] == "REFUSED Exec format error"


def test_nothing_starts_when_the_closing_fails(seen):
    assert seen["way"] == []
    assert seen["left running without it"] == [] == seen["started without it"]
    assert any("did not close the way" in p for p in seen["way without it"])
    assert seen["start again"] == 0 and set(seen["services again"].values()) == {"active"}
