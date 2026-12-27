"""V-YDD-01 to 03: what a sandbox's own user wrote, or a program closed against its own user, is handed back, read and removed. Run as an
ordinary user these fail without the fix; root sees neither."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.adapters.pi import runtime as R
from asmh.core import checkpoints as C, handback as H, workdirs
from asmh.core.agent_repo import commit_product, copy_product
from asmh.evals.arm_runner import NamespaceIsolation
from asmh.verify.service import RUNNER_IMAGE, DockerExecutor, build_output


def _by_sandbox(root: Path, script: str, uid: str = "10001:10001") -> None:
    root.chmod(0o777)
    subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", uid, "-v", f"{root}:/out", RUNNER_IMAGE, "sh", "-c", script],
                   check=True, capture_output=True, timeout=120)


@pytest.mark.parametrize("uid", ["10001:10001", "10002:10002", "0:0"])
def test_a_working_copy_a_sandbox_user_wrote_into_is_removed(uid):
    d = workdirs.make("ydd")
    _by_sandbox(d, "umask 077; mkdir -p /out/res/deep; echo x > /out/res/deep/f; ln -s /etc/passwd /out/res/l; chmod 000 /out/res/deep", uid)
    workdirs.release(d)
    assert not d.exists() and d.name not in workdirs.leftovers(d.parent)


def test_what_is_handed_back_belongs_to_the_caller_and_the_caller_s_own_files_stay_as_they_are(tmp_path):
    root = tmp_path / "w"
    root.mkdir()
    (root / "mine").write_text("m")
    (root / "mine").chmod(0o444)
    outside = tmp_path / "outside"
    outside.write_text("o")
    outside.chmod(0o400)
    _by_sandbox(root, "umask 077; mkdir /out/d; echo y > /out/d/f; ln -s ../../outside /out/d/l")
    assert H.foreign(root) and H.hand_back(root) == "" and not H.foreign(root)
    assert {p.lstat().st_uid for p in root.rglob("*")} == {os.geteuid()}
    assert (root / "d" / "f").read_text() == "y\n"
    assert (root / "mine").stat().st_mode & 0o777 == 0o444 and outside.stat().st_mode & 0o777 == 0o400


def test_a_folder_that_cannot_be_handed_back_is_told_and_never_reported_gone(tmp_path, monkeypatch, caplog):
    (tmp_path / "link").symlink_to(tmp_path)
    assert "no folder" in H.hand_back(tmp_path / "link")
    root = tmp_path / "w"
    root.mkdir()
    monkeypatch.setattr(workdirs, "_remove", lambda p: False)
    monkeypatch.setattr(workdirs, "hand_back", lambda p: "no container engine")
    assert workdirs.remove_tree(root) is False
    assert "could not be removed" in caplog.text and "no container engine" in caplog.text
    monkeypatch.undo()
    _by_sandbox(root, "mkdir /out/d")
    assert "maintenance container failed" in H.hand_back(root, image="asmh-no-such-image:dev")


def test_a_build_s_closed_output_is_read_and_removed(tmp_path):
    out, ws = tmp_path / "out", tmp_path / "ws"
    ws.mkdir()
    r = DockerExecutor().build(ws, ["sh", "-c", "umask 077; mkdir /out/lib; echo z > /out/lib/z; chmod 000 /out/lib/z /out/lib"], 60, out=out)
    assert r.exit_code == 0, r.log_tail
    assert "lib/z" in build_output(out)
    assert workdirs.remove_tree(out)


def _repo(at: Path) -> Path:
    at.mkdir()
    for a in (["init", "-q"], ["config", "user.name", "t"], ["config", "user.email", "t@invalid"]):
        subprocess.run(["git", *a], cwd=at, check=True)
    (at / "kept").mkdir()
    (at / "kept" / "old.py").write_text("old = 1\n")
    subprocess.run("git add -A && git commit -qm start", shell=True, cwd=at, check=True)
    return at


def _close(ws: Path) -> None:
    (ws / "locked.txt").write_text("l")
    (ws / "n").mkdir()
    (ws / "n" / "work.py").write_text("w = 1\n")
    (ws / "kept" / "old.py").write_text("old = 2\n")
    for p in ("locked.txt", "n", "kept"):
        (ws / p).chmod(0)


def _listed(ws: Path, commit: str) -> dict[str, str]:
    names = subprocess.run(["git", "ls-tree", "-r", "--name-only", commit], cwd=ws, check=True, capture_output=True, text=True).stdout.split()
    return {n: subprocess.run(["git", "show", f"{commit}:{n}"], cwd=ws, check=True, capture_output=True, text=True).stdout for n in names}


WHOLE = {"kept/old.py": "old = 2\n", "locked.txt": "l", "n/work.py": "w = 1\n"}


def test_what_an_agent_closed_is_in_the_run_s_commit_and_its_changed_files(tmp_path):
    ws = _repo(tmp_path / "ws")
    before = R.snapshot(ws)
    _close(ws)
    after = R.snapshot(ws)
    assert {p for p in after if before.get(p) != after[p]} == set(WHOLE) and R.CLOSED not in after.values()
    for p in ("locked.txt", "n", "kept"):
        (ws / p).chmod(0)
    assert _listed(ws, R.commit_workspace(ws, "run")) == WHOLE


def test_a_checkpoint_holds_what_an_agent_closed_and_leaves_it_closed(tmp_path):
    ws = _repo(tmp_path / "ws")
    _close(ws)
    commit = C.snapshot(ws, "refs/asmh/x", None, "checkpoint")
    assert _listed(ws, commit) == WHOLE
    assert [(ws / p).stat().st_mode & 0o777 for p in ("locked.txt", "n", "kept")] == [0, 0, 0]


@pytest.mark.parametrize("left", ["nested", "lock"])
def test_a_workspace_git_cannot_take_is_refused_and_never_a_run_without_changes(tmp_path, left):
    ws = _repo(tmp_path / "ws")
    (ws / "new.py").write_text("n = 1\n")
    if left == "nested":
        subprocess.run(["git", "init", "-q", "inner"], cwd=ws, check=True)
    else:
        (ws / ".git" / "index.lock").touch()
    with pytest.raises(R.CommitRefused, match="inner|index.lock"):
        R.commit_workspace(ws, "run")


def test_a_product_with_a_closed_folder_is_stored_and_copied_whole(tmp_path):
    ws = _repo(tmp_path / "ws")
    _close(ws)
    store = tmp_path / "store"
    subprocess.run(["git", "init", "-q", "--bare", str(store)], check=True)
    assert _listed(store, commit_product(store, ws, "p", ("a", "a@invalid"))) == WHOLE
    for p in ("locked.txt", "n", "kept"):
        (ws / p).chmod(0)
    to = NamespaceIsolation(tmp_path / "iso").workspace("k", ws)
    assert (to / "n" / "work.py").read_text() == "w = 1\n"


def test_the_run_s_result_says_why_the_workspace_could_not_be_committed(tmp_path):
    ws = _repo(tmp_path / "ws")
    rt = R.Runtime({"run_id": "r", "task_id": "t", "project_id": "p", "lease_id": "l", "fencing_token": 1, "workspace": str(ws), "token": "x",
                    "control_sock": str(tmp_path / "s"), "workspace_mode": "rw"})
    rt.pi = SimpleNamespace(returncode=0)
    rt.shim.artifact = lambda path, _type: {"path": path}
    before = R.snapshot(ws)
    subprocess.run(["git", "init", "-q", "inner"], cwd=ws, check=True)
    status, failure, body = rt._outcome(False, before, 0.0, "done")
    assert (status, failure["class"], body["commit"]) == ("FAILED", "OUTPUT_INVALID", None) and "inner" in failure["detail"]
    (ws / "inner" / ".git").rename(tmp_path / "gone")
    _close(ws)
    status, failure, body = rt._outcome(False, before, 0.0, "done")
    assert (status, failure, body["changed_files"]) == ("COMPLETED", None, sorted(WHOLE)) and _listed(ws, body["commit"]) == WHOLE
