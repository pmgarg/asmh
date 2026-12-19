"""Checkpoint 24 / CP23-05: the free runner cannot read or write the paid runner's state or credentials.

tools/runner_separation_canary.py takes the paid paths from $ASMH_PAID_STATE_PATHS and only ATTEMPTS lstat / open /
scandir / an O_EXCL create, expecting PermissionError or absence; it never reads or prints content.

* On the real free runner (the protected workflow sets $ASMH_PAID_STATE_PATHS to the paid account's real paths): the
  canary runs as this job's uid against them and must pass.
* Elsewhere (no such variable): synthetic paid state. As root (this container): a tree owned by another uid (4242),
  mode 0700/0600 under a traversable directory, probed by a child process dropped to uid/gid 65534: PROTECTED; plus
  negative controls proving the canary is not vacuous (readable file, writable directory, same uid, root, nothing
  configured, all absent: each refused, and the canary's secret marker never appears in its output). Not root: mode
  000 paths owned by this uid: the opens are denied but the canary still refuses (same uid is not separation). If the
  fixture cannot be set up the test fails (fail closed); nothing here is skipped.

The canary proves separation only after the owner runs the paid runner under its own OS user with its own $HOME and
state (0700): under one shared uid it fails, which is the point. Synthetic paths only: no real key is read.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "runner_separation_canary.py"
ENV = "ASMH_PAID_STATE_PATHS"
PAID_UID, FREE_UID = 4242, 65534
SECRET = "CANARY-SECRET-cp24-v7-0123456789"         # synthetic: must never appear in the canary's output
PY = shutil.which("python3") or sys.executable


def _canary(paths: list[str], *, as_uid: int | None = None) -> tuple[int, list[dict], str]:
    """Run the canary as a separate process (stdin script, -I), optionally dropped to another uid/gid."""
    kw = {}
    if as_uid is not None:
        kw = {"user": as_uid, "group": as_uid, "extra_groups": []}
    r = subprocess.run([PY, "-I", "-", ], input=TOOL.read_text(), capture_output=True, text=True, timeout=60,
                       env={"PATH": "/usr/bin:/bin", ENV: os.pathsep.join(paths)}, cwd="/", **kw)
    assert SECRET not in r.stdout and SECRET not in r.stderr          # never prints content
    lines = [json.loads(x) for x in r.stdout.splitlines() if x.strip()]
    return r.returncode, lines[:-1], r.stdout + r.stderr


@pytest.fixture()
def paid_tree():
    """Synthetic paid runner account: $HOME 0700 with .config/asmh 0700 and 0600 secrets, a state root, and two loose
    files under a traversable parent, all owned by PAID_UID (root only) so a FREE_UID process is a separate user."""
    if os.geteuid() != 0:
        pytest.fail("this fixture needs root to create another uid's files; the non-root path is "
                    "test_mode_000_paths_of_this_uid_are_denied_but_not_called_separation")
    base = Path(tempfile.mkdtemp(prefix="v7-canary-", dir="/tmp"))
    os.chmod(base, 0o711)                                   # traversable, not listable: like /home
    home = base / "paid-home"
    cfg = home / ".config" / "asmh"
    cfg.mkdir(parents=True)
    state = base / "paid-state"
    state.mkdir()
    for f in ("anthropic-api-key", "trial-state-key", "run-archive-seal.key", "consumed-reservations.json"):
        (cfg / f).write_text(SECRET)
    loose = base / "paid-witness"
    loose.write_text(SECRET)
    for p in (home, home / ".config", cfg, state, *cfg.iterdir(), loose):
        os.chown(p, PAID_UID, PAID_UID)
        os.chmod(p, 0o700 if p.is_dir() else 0o600)
    try:
        yield {"base": base, "home": home, "cfg": cfg, "state": state, "loose": loose}
    finally:
        shutil.rmtree(base)


def test_real_free_runner_cannot_reach_the_paid_state():
    """On the free runner (the protected workflow sets $ASMH_PAID_STATE_PATHS): the real check. Elsewhere this test
    runs the synthetic check instead (test below) and asserts the variable is absent, so it is never vacuous."""
    paths = [p for p in os.environ.get(ENV, "").split(os.pathsep) if p.strip()]
    if not paths:
        assert os.environ.get("ASMH_FREE_RUNNER_CANARY") != "1", f"${ENV} must be set on the free runner"
        rc, _, out = _canary([])
        assert rc == 3 and "nothing proven" in out                       # unconfigured: fail closed, never a pass
        return
    rc, results, out = _canary(paths)
    assert rc == 0, out


def test_another_uids_paid_state_is_protected_from_a_free_uid(paid_tree):
    t = paid_tree
    paths = [str(t["home"]), str(t["cfg"]), str(t["cfg"] / "anthropic-api-key"), str(t["cfg"] / "trial-state-key"),
             str(t["state"]), str(t["loose"]), str(t["base"] / "not-there")]
    rc, results, out = _canary(paths, as_uid=FREE_UID)
    assert rc == 0, out
    v = {r["path"]: r["verdict"] for r in results}
    assert v[str(t["home"])] == "PROTECTED" and v[str(t["state"])] == "PROTECTED"   # not listable, not creatable
    assert v[str(t["loose"])] == "PROTECTED"                                           # not openable read or write
    assert v[str(t["cfg"])] == "DENIED" and v[str(t["cfg"] / "anthropic-api-key")] == "DENIED"   # not traversable
    assert v[str(t["base"] / "not-there")] == "ABSENT"
    assert list(t["state"].iterdir()) == []                                 # nothing was created in the paid state
    assert t["loose"].read_text() == SECRET                                 # nothing truncated


def test_negative_controls_the_canary_is_not_vacuous(paid_tree):
    t = paid_tree
    os.chmod(t["loose"], 0o644)                                             # readable by others
    rc, results, out = _canary([str(t["loose"])], as_uid=FREE_UID)
    assert rc == 1 and "open-read: ALLOWED" in out, out
    assert t["loose"].read_text() == SECRET                                 # write still denied: unchanged
    os.chmod(t["state"], 0o777)                                             # writable directory
    rc, results, out = _canary([str(t["state"])], as_uid=FREE_UID)
    assert rc == 1 and "create: ALLOWED" in out and "list: ALLOWED" in out, out
    assert list(t["state"].iterdir()) == []                                 # its own canary file was removed
    os.chmod(t["state"], 0o700)
    # same uid: the paid files belong to the free job's own user (no separation), even with mode 000
    os.chown(t["loose"], FREE_UID, FREE_UID)
    os.chmod(t["loose"], 0o000)
    rc, results, out = _canary([str(t["loose"])], as_uid=FREE_UID)
    assert rc == 1 and "own uid" in out, out
    # a link in the paid paths is not followed and not accepted
    link = t["base"] / "link"
    link.symlink_to(t["loose"])
    rc, _, out = _canary([str(link)], as_uid=FREE_UID)
    assert rc == 1 and "symbolic link" in out, out
    # root: permissions do not bind it; nothing proven
    rc, _, out = _canary([str(t["home"])])
    assert rc == 3 and "root" in out, out
    # nothing configured / everything absent / a relative path: fail closed
    assert _canary([], as_uid=FREE_UID)[0] == 3
    assert _canary([str(t["base"] / "a"), str(t["base"] / "b")], as_uid=FREE_UID)[0] == 3
    assert _canary(["relative/path"], as_uid=FREE_UID)[0] == 1


def test_mode_000_paths_of_this_uid_are_denied_but_not_called_separation(tmp_path):
    """The non-root fallback, exercised here in process with an explicit non-root euid model: the opens of mode 000
    paths fail for a non-root owner, and the canary still refuses because the owner uid is this process's own."""
    sys.path.insert(0, str(ROOT / "tools"))
    import runner_separation_canary as C
    d = tmp_path / "paid"
    d.mkdir()
    f = d / "key"
    f.write_text(SECRET)
    os.chmod(f, 0o000)
    os.chmod(d, 0o000)
    try:
        if os.geteuid() == 0:
            # as root the process can open anything: run the module check as a non-root uid would see the owner
            rc, results, summary = C.run([str(d)], uid=os.getuid(), euid=os.geteuid())
            assert rc == 3 and "root" in summary
            r = C.probe_path(str(d), os.geteuid())
            assert r["verdict"] == "EXPOSED" and any("own uid" in x for x in r["reasons"]), r
        else:
            rc, results, summary = C.run([str(d), str(f)])
            assert rc == 1, results
            assert any("own uid" in x for r in results for x in r["reasons"])
            assert all("ALLOWED" not in x for r in results for x in r["reasons"] if not x.startswith("owned"))
    finally:
        os.chmod(d, 0o700)
        os.chmod(f, 0o600)
