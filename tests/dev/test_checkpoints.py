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


NOW = 1000.0                           # World's lease clock


def world(store, repo, clock=lambda: NOW):
    """World whose leased tasks carry a real lease (id, expiry NOW + 300, token copied to the run as its fencing
    token): a run checkpoint is a worker action under that lease (FR-CP-15)."""
    w = World(store)
    plain = w.task

    def task(state="PENDING", run_state=None, project=None, **data):
        if "lease_token" in data:
            data.setdefault("lease_id", "lse_" + "1" * 26)
            data.setdefault("lease_expires", NOW + 300)
        t = plain(state, run_state, **({"project": project} if project else {}), **data)
        if run_state is not None and "lease_token" in data:
            w.put("execution_run", w.get("task", t).data["current_run_id"], run_state,
                  {"fencing_token": data["lease_token"]})
        return t
    w.task = task
    cps = Checkpoints(w.eng, workspace_of=lambda run: repo, clock=clock)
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
        w.fire("task", t, "T07", payload={"reason": "BUDGET_EXHAUSTED"})                                                  # checkpoint behind the task
    assert any("behind" in f for f in exc.value.extensions["failed"])
    cps.write(run_id=r, context_bundle_digest=CTX)
    w.fire("task", t, "T07", payload={"reason": "BUDGET_EXHAUSTED"})
    assert w.get("task", t).state == "SUSPENDED" and w.get("execution_run", r).state == "SUSPENDED"


def test_a_verifying_task_suspends_on_its_verification_checkpoint(store, repo):
    w, cps = world(store, repo)
    t = w.task("VERIFYING", "COMPLETED", lease_token=1)
    with pytest.raises(PreconditionFailed):
        w.fire("task", t, "T07", payload={"reason": "BUDGET_EXHAUSTED"})
    with pytest.raises(ValidationError):
        cps.write(task_id=t, context_bundle_digest=CTX, verification={"completed_levels": [1]})
    cp = cps.write(task_id=t, context_bundle_digest=CTX,
                   verification={"completed_levels": [1, 2], "evidence_ids": ["evd_01JF0000000000000000000000"]})
    assert cp["scope"] == "VERIFICATION" and cp["verification"]["completed_levels"] == [1, 2]
    w.fire("task", t, "T07", payload={"reason": "BUDGET_EXHAUSTED"})
    assert w.get("task", t).state == "SUSPENDED" and w.get("task", t).data["suspended_from"] == "VERIFYING"


def test_only_the_current_live_run_is_checkpointed_and_a_workspace_is_required(store, repo):
    w, cps = world(store, repo)
    t = w.task("VERIFYING", "COMPLETED", lease_token=1)
    with pytest.raises(Conflict):
        cps.write(run_id=w.get("task", t).data["current_run_id"], context_bundle_digest=CTX)   # finished run
    t2 = w.task("RUNNING", "RUNNING", lease_token=1)
    nows = Checkpoints(w.eng, clock=lambda: NOW)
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


# ------------------------------------------------------------------------- FR-CP-15: lease expiry (AU7-H09n3)

@pytest.mark.parametrize("at, ok", [(NOW + 299, True), (NOW + 300, False), (NOW + 301, False)])
def test_a_run_checkpoint_is_refused_at_and_after_lease_expiry(store, repo, at, ok):
    """AU7-H09n3: the check is on the committed expiry itself, whether or not the reaper has run (no revocation yet)."""
    now = [NOW]
    w, cps = world(store, repo, clock=lambda: now[0])
    t = w.task("RUNNING", "RUNNING", lease_token=1)
    r = w.get("task", t).data["current_run_id"]
    now[0] = at
    if ok:
        assert cps.write(run_id=r, context_bundle_digest=CTX)["seq"] == 1
    else:
        with pytest.raises(Conflict, match="LEASE_EXPIRED"):
            cps.write(run_id=r, context_bundle_digest=CTX)
        with store.read() as u:
            assert not list(u.projections.list("record:checkpoint"))


@pytest.mark.parametrize("patch, reason", [({"lease_id": None, "lease_expires": None}, "LEASE_REVOKED"),
                                           ({"lease_token": 2}, "STALE_FENCING_TOKEN")])
def test_a_run_checkpoint_needs_the_current_lease_and_token(store, repo, patch, reason):
    """Proves AT-FR-RT-16 (middleware_hooks excursion): stale-token checkpoint block (mw.checkpoint records only under the current lease and fencing token)."""
    w, cps = world(store, repo)
    t = w.task("RUNNING", "RUNNING", lease_token=1)
    r = w.get("task", t).data["current_run_id"]
    w.put("task", t, "RUNNING", patch)
    with pytest.raises(Conflict, match=reason):  # AT-FR-RT-16: NEGATIVE stale-token-checkpoint-blocked
        cps.write(run_id=r, context_bundle_digest=CTX)
    with store.read() as u:
        assert not list(u.projections.list("record:checkpoint"))


def test_the_lease_is_rechecked_in_the_writing_transaction(store, repo):
    """Expiry between the read check and the write: the in-transaction re-check refuses (same step, FR-CP-15)."""
    now = [NOW]
    w, cps = world(store, repo, clock=lambda: now[0])
    t = w.task("RUNNING", "RUNNING", lease_token=1)
    r = w.get("task", t).data["current_run_id"]
    calls = []
    plain = cps._lease_problem

    def late(task, run):
        calls.append(1)
        if len(calls) == 2:
            now[0] = NOW + 300                      # the lease expires after the first check
        return plain(task, run)
    cps._lease_problem = late
    with pytest.raises(Conflict, match="LEASE_EXPIRED"):
        cps.write(run_id=r, context_bundle_digest=CTX)
    assert len(calls) == 2
    with store.read() as u:
        assert not list(u.projections.list("record:checkpoint"))


# ------------------------------------------------------------------------------------------------ FR-VR-09 (CP19-07)
def _regressed(w, cps, repo, recovery_class):
    """A task verified once (last-good = its run's checkpoint 2), then reopened and repaired; the repair run
    completed and its verification diagnosed `recovery_class`, so the task is READY for the next attempt."""
    t = w.task("RUNNING", "RUNNING", lease_token=1)
    good = w.get("task", t).data["current_run_id"]
    (repo / "feature.py").write_text("ok = True\n")
    cps.write(run_id=good, context_bundle_digest=CTX)
    (repo / "feature.py").write_text("ok = 'verified'\n")
    cps.write(run_id=good, context_bundle_digest=CTX)
    w.put("execution_run", good, "COMPLETED", {})
    w.put("task", t, "SUCCEEDED", {})
    cps.tag_last_good(t)
    bad = "run_" + "9" * 26
    w.put("execution_run", bad, "COMPLETED", {"task_id": t, "fencing_token": 2})
    w.put("task", t, "READY", {"current_run_id": bad,
                               "current_diagnosis": {"result": {"recovery_class": recovery_class,
                                                                "recovery_action": "REPAIR"}}})
    return t, good


def test_a_regression_repair_restarts_from_the_last_good_checkpoint(store, repo):  # noqa: F811
    """FR-VR-09 / AT-FR-VR-09 (LLD C03.5 REGRESSION: restore last-good, block dependants, repair): the next run of a
    task whose current diagnosis is REGRESSION RESTARTs from the task's last-good checkpoint, never from the
    regressed repair run (before this, a repair after a COMPLETED run was always a fresh START on the regressed tree)."""
    w, cps = world(store, repo)
    t, good = _regressed(w, cps, repo, "REGRESSION")
    w.fire("task", t, "T03")
    new = w.get("execution_run", w.get("task", t).data["current_run_id"])
    assert (new.data["mode"], new.data["restart_of"], new.data["checkpoint_seq"]) == ("RESTART", good, 2)  # AT-FR-VR-09: POSITIVE regression-restarts-from-last-good-checkpoint


def test_a_local_defect_repair_is_not_restored_to_last_good(store, repo):  # noqa: F811
    w, cps = world(store, repo)
    t, good = _regressed(w, cps, repo, "LOCAL_DEFECT")
    w.fire("task", t, "T03")
    new = w.get("execution_run", w.get("task", t).data["current_run_id"])
    assert new.data["mode"] == "START" and "restart_of" not in new.data


def test_a_regression_with_a_broken_last_good_record_is_refused(store, repo):  # noqa: F811
    from asmh.core.checkpoints import LAST_GOOD, checkpoint_id
    w, cps = world(store, repo)
    t, good = _regressed(w, cps, repo, "REGRESSION")
    rec = w.get(f"record:{LAST_GOOD}", checkpoint_id(t, 0))
    w.put(f"record:{LAST_GOOD}", checkpoint_id(t, 0), rec.state, {"seq": 0})
    with pytest.raises(Exception, match="last-good"):
        w.fire("task", t, "T03")
    assert w.get("task", t).state == "READY"
