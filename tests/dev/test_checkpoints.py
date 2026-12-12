"""S1.3.1 checkpoints with shadow Git refs and last-good tagging (FR-CP-04, FR-VR-09; LLD C02.4).
AT: checkpoint restores match digests; T07 needs a current checkpoint; last-good is the verified run's checkpoint."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from asmh.core.api import Conflict, PreconditionFailed, ValidationError
from asmh.core.checkpoints import Checkpoints, dir_digest, last_good_ref, shadow_ref
from asmh.core.transitions import rebuild
from tests.dev.test_task_run_machines import World, store  # noqa: F401 (fixture)

CTX = "sha256:" + "c" * 64


def git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True, check=True).stdout


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "ws"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.email", "t@example.invalid")
    git(r, "config", "user.name", "t")
    (r / "app.py").write_text("print(1)\n")
    (r / ".gitignore").write_text("*.log\n")
    git(r, "add", "-A")
    git(r, "commit", "-qm", "base")
    return r


def world(store, repo):
    w = World(store)
    cps = Checkpoints(w.eng, workspace_of=lambda run: repo)
    w.eng.guards.update(cps.guards())
    return w, cps


def test_a_checkpoint_captures_the_whole_work_tree_on_a_shadow_ref_and_touches_nothing(store, repo):
    w, cps = world(store, repo)
    t = w.task("RUNNING", "RUNNING", lease_token=1)
    r = w.get("task", t).data["current_run_id"]
    (repo / "app.py").write_text("print(2)\n")                                   # modified, not staged
    (repo / "notes.txt").write_text("from a shell command\n")                    # untracked
    (repo / "debug.log").write_text("ignored\n")
    before = (git(repo, "rev-parse", "HEAD"), git(repo, "status", "--porcelain"), git(repo, "branch", "--list"))
    cp = cps.write(run_id=r, context_bundle_digest=CTX)
    assert before == (git(repo, "rev-parse", "HEAD"), git(repo, "status", "--porcelain"), git(repo, "branch", "--list"))
    assert git(repo, "rev-parse", shadow_ref(r, 1)).strip() == cp["workspace_commit"]
    files = set(git(repo, "ls-tree", "-r", "--name-only", cp["workspace_commit"]).split())
    assert files == {"app.py", "notes.txt", ".gitignore"}
    assert git(repo, "show", f"{cp['workspace_commit']}:app.py") == "print(2)\n"
    assert w.get("execution_run", r).data["checkpoint_seq"] == 1 and cp["seq"] == 1
    cp2 = cps.write(run_id=r, context_bundle_digest=CTX, adapter_resume_token="rt-2")
    assert cp2["seq"] == 2 and git(repo, "rev-parse", f"{cp2['workspace_commit']}^").strip() == cp["workspace_commit"]
    assert w.get("execution_run", r).data["adapter_resume_token"] == "rt-2"
    with store.read() as u:
        live = u.projections.digest()
    assert rebuild(store) == live


def test_restore_matches_the_recorded_digest_or_is_refused(store, repo, tmp_path):
    w, cps = world(store, repo)
    t = w.task("RUNNING", "RUNNING", lease_token=1)
    r = w.get("task", t).data["current_run_id"]
    (repo / "notes.txt").write_text("n\n")
    cp = cps.write(run_id=r, context_bundle_digest=CTX)
    (repo / "notes.txt").write_text("changed later\n")                             # the live tree moves on
    out = tmp_path / "restored"
    assert cps.restore(cp, out) == cp["workspace_snapshot_digest"] == dir_digest(out)
    assert (out / "notes.txt").read_text() == "n\n"
    with pytest.raises(Conflict, match="not empty"):
        cps.restore(cp, out)
    with pytest.raises(Conflict, match="do not match"):
        cps.restore({**cp, "workspace_snapshot_digest": "sha256:" + "0" * 64}, tmp_path / "other")


def test_suspension_needs_a_checkpoint_written_after_the_last_change(store, repo):
    w, cps = world(store, repo)
    t = w.task("RUNNING", "RUNNING", lease_token=1)
    r = w.get("task", t).data["current_run_id"]
    with pytest.raises(PreconditionFailed, match="T07"):
        w.fire("task", t, "T07", payload={"reason": "BUDGET_EXHAUSTED"})          # no checkpoint
    cps.write(run_id=r, context_bundle_digest=CTX)
    w.eng.record_data("task", t, {"note": "x"}, expected_version=w.get("task", t).version, project_id=w.get(
        "task", t).data["project_id"], actor={"id": "x", "kind": "service"}, note="later change")
    with pytest.raises(PreconditionFailed) as exc:
        w.fire("task", t, "T07")                                                  # checkpoint behind the task
    assert any("behind" in f for f in exc.value.extensions["failed"])
    cps.write(run_id=r, context_bundle_digest=CTX)
    w.fire("task", t, "T07")
    assert w.get("task", t).state == "SUSPENDED" and w.get("execution_run", r).state == "SUSPENDED"


def test_a_verifying_task_suspends_on_its_verification_checkpoint(store, repo):
    w, cps = world(store, repo)
    t = w.task("VERIFYING", "COMPLETED", lease_token=1)
    with pytest.raises(PreconditionFailed):
        w.fire("task", t, "T07")
    with pytest.raises(ValidationError):
        cps.write(task_id=t, context_bundle_digest=CTX, verification={"completed_levels": [1]})
    cp = cps.write(task_id=t, context_bundle_digest=CTX,
                   verification={"completed_levels": [1, 2], "evidence_ids": ["evd_01JF0000000000000000000000"]})
    assert cp["scope"] == "VERIFICATION" and cp["verification"]["completed_levels"] == [1, 2]
    w.fire("task", t, "T07")
    assert w.get("task", t).state == "SUSPENDED" and w.get("task", t).data["suspended_from"] == "VERIFYING"


def test_only_the_current_live_run_is_checkpointed_and_a_workspace_is_required(store, repo):
    w, cps = world(store, repo)
    t = w.task("VERIFYING", "COMPLETED", lease_token=1)
    with pytest.raises(Conflict):
        cps.write(run_id=w.get("task", t).data["current_run_id"], context_bundle_digest=CTX)   # finished run
    t2 = w.task("RUNNING", "RUNNING", lease_token=1)
    nows = Checkpoints(w.eng)
    with pytest.raises(Conflict, match="no workspace"):
        nows.write(run_id=w.get("task", t2).data["current_run_id"], context_bundle_digest=CTX)
    with pytest.raises(ValidationError):
        cps.write(run_id=w.get("task", t2).data["current_run_id"], context_bundle_digest="md5:x")


def test_last_good_is_the_verified_runs_latest_checkpoint_and_restores(store, repo, tmp_path):
    w, cps = world(store, repo)
    t = w.task("RUNNING", "RUNNING", lease_token=1)
    r = w.get("task", t).data["current_run_id"]
    (repo / "feature.py").write_text("ok = True\n")
    cps.write(run_id=r, context_bundle_digest=CTX)
    with pytest.raises(Conflict, match="only a verified task"):
        cps.tag_last_good(t)
    (repo / "feature.py").write_text("ok = 'final'\n")
    final = cps.write(run_id=r, context_bundle_digest=CTX)
    w.put("execution_run", r, "COMPLETED", {})
    w.put("task", t, "SUCCEEDED", {})
    lg = cps.tag_last_good(t)
    assert lg["seq"] == 2 and lg["workspace_commit"] == final["workspace_commit"]
    assert git(repo, "rev-parse", last_good_ref(t)).strip() == final["workspace_commit"]
    assert cps.tag_last_good(t) == lg and cps.last_good(t)["seq"] == 2                # idempotent re-dispatch
    out = tmp_path / "lg"
    cps.restore(lg, out)
    assert (out / "feature.py").read_text() == "ok = 'final'\n"


def test_restart_after_expiry_starts_from_the_written_checkpoint(store, repo):
    """With A01: the next run RESTARTs from the expired run's last checkpoint (checkpoint_seq)."""
    w, cps = world(store, repo)
    t = w.task("RUNNING", "RUNNING", lease_token=2)
    r = w.get("task", t).data["current_run_id"]
    cps.write(run_id=r, context_bundle_digest=CTX)
    cps.write(run_id=r, context_bundle_digest=CTX)
    w.fire("execution_run", r, "R14")
    w.fire("task", t, "T03")
    new = w.get("execution_run", w.get("task", t).data["current_run_id"])
    assert new.data["mode"] == "RESTART" and new.data["restart_of"] == r and new.data["checkpoint_seq"] == 2


def test_symlinks_and_executables_are_part_of_the_digest(store, repo, tmp_path):
    w, cps = world(store, repo)
    t = w.task("RUNNING", "RUNNING", lease_token=1)
    r = w.get("task", t).data["current_run_id"]
    (repo / "run.sh").write_text("#!/bin/sh\n")
    (repo / "run.sh").chmod(0o755)
    (repo / "link").symlink_to("app.py")
    cp = cps.write(run_id=r, context_bundle_digest=CTX)
    out = tmp_path / "x"
    assert cps.restore(cp, out) == cp["workspace_snapshot_digest"]
    assert (out / "link").is_symlink() and Path(out / "run.sh").stat().st_mode & 0o111
