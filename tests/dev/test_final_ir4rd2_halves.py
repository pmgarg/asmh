"""Final full review, one kind of finding: two writes with a stop or an error between them, and the repeat that passed over the second.
FR-01-4, 01-7, 01-8, 02-1, 05-3, 05-4, 05-5, 13-5. Each test makes that stop on the real parts."""
from __future__ import annotations

import subprocess
import threading
from types import SimpleNamespace

import pytest

from asmh.adapters.trial import PiTrial
from asmh.core.api import Conflict, InMemoryStateStore, Unavailable, thaw
from asmh.sched.integration.controller import BASELINE_RECORD, latest_verified_baseline
from asmh.verify.failure_route import REPORT_RECORD
from tests.dev import test_integration_controller as TIC
from tests.dev import test_integration_flow as IF
from tests.dev.test_cancellation import PRJ, Rig, state
from tests.dev.test_checkpoints import CTX, git, repo, world  # noqa: F401 (fixture)
from tests.dev.test_cp22d_env_currency import _change, _verified
from tests.dev.test_cp22d_env_currency import w as env_world  # noqa: F401 (fixture)
from tests.dev.test_cp22d_env_currency import evidence  # noqa: F401 (fixture)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_worker import worker
from tests.dev.test_planner_admission import World as Planner
from tests.dev.test_task_run_machines import store  # noqa: F401 (fixture)
from tests.dev.test_verification_failure_route import b, failing, records  # noqa: F401 (fixture)
from tests.dev.test_verify_service import needs_grader


class Stopped(BaseException):
    """The process ends here."""


# ---------------------------------------------------------------------------------------------- FR-01-4
@pytest.mark.parametrize("kind", ["nested", "encoding", "both"])
def test_one_path_git_cannot_take_does_not_cost_the_run_its_checkpoint(store, repo, kind):       # noqa: F811
    w, cps = world(store, repo)
    r = w.get("task", w.task("RUNNING", "RUNNING", lease_token=1)).data["current_run_id"]
    (repo / "app.py").write_text("print(2)\n")
    (repo / "deep").mkdir()
    (repo / "deep" / "new.txt").write_text("the agent's work\n")
    want = []
    if kind != "encoding":
        (repo / "fix" / "repo").mkdir(parents=True)
        (repo / "fix" / "beside.txt").write_text("kept\n")
        git(repo / "fix" / "repo", "init", "-q")
        (repo / "fix" / "repo" / "x.py").write_text("x = 1\n")
        want.append("fix/repo/")
    if kind != "nested":
        (repo / ".gitattributes").write_text("*.u16 working-tree-encoding=UTF-16\n")
        (repo / "t.u16").write_bytes("no mark".encode("utf-16-le"))
        want.append("t.u16")
    cp = cps.write(run_id=r, context_bundle_digest=CTX)
    files = set(git(repo, "ls-tree", "-r", "--name-only", cp["workspace_commit"]).split())
    assert {"app.py", "deep/new.txt"} <= files and "t.u16" not in files and not [f for f in files if f.startswith("fix/repo")]
    assert git(repo, "show", f"{cp['workspace_commit']}:app.py") == "print(2)\n"
    assert kind == "encoding" or "fix/beside.txt" in files
    assert sorted(cp["left_out"]) == want                               # said in the record, not lost without a word


def test_a_snapshot_that_cannot_store_a_file_is_still_refused(store, repo, monkeypatch):         # noqa: F811
    """No space, a broken object folder: no path of the tree is at fault, so nothing is left out."""
    from asmh.core import checkpoints as C
    w, cps = world(store, repo)
    r = w.get("task", w.task("RUNNING", "RUNNING", lease_token=1)).data["current_run_id"]
    (repo / "app.py").write_text("print(2)\n")
    real = C._git

    def git_(at, *a, **k):
        if "add" in a or "hash-object" in a:
            raise Conflict("git add failed: unable to write file: No space left on device")
        return real(at, *a, **k)
    monkeypatch.setattr(C, "_git", git_)
    with pytest.raises(Conflict, match="No space"):
        cps.write(run_id=r, context_bundle_digest=CTX)


# ---------------------------------------------------------------------------------------------- FR-01-7
def test_a_plan_that_replaces_a_task_commits_the_new_one_and_the_cancel_together(monkeypatch):
    w = Planner(InMemoryStateStore())
    (old,) = w.submit([w.item("a")])
    before = set(w.tasks())
    monkeypatch.setattr(w.eng, "record_data", lambda *a, **k: (_ for _ in ()).throw(Stopped()))
    try:
        w.submit([w.item("a2", objective="o1")], remove=[old])
    except Stopped:
        pass                                                            # before: the new task was committed, the old one kept on
    new = set(w.tasks()) - before
    assert len(new) == 1 and w.tasks()[old].data.get("cancel_requested") is True
    w.sched.tick()
    assert w.state(old) == "CANCELLED"


def test_a_task_that_starts_while_it_is_replaced_refuses_the_whole_plan(monkeypatch):
    w = Planner(InMemoryStateStore())
    (old,) = w.submit([w.item("a")])
    before, real = set(w.tasks()), w.eng.create_many

    def create_many(*a, **k):
        w.set("task", old, "RUNNING")                                   # leased and started between the check and the commit
        return real(*a, **k)
    monkeypatch.setattr(w.eng, "create_many", create_many)
    with pytest.raises(Conflict, match="cannot be replaced"):
        w.submit([w.item("a2")], remove=[old])
    assert set(w.tasks()) == before and not w.tasks()[old].data.get("cancel_requested")


# ---------------------------------------------------------------------------------------------- FR-01-8
def test_a_verification_that_cannot_be_stopped_does_not_keep_the_other_cancels_waiting(store):   # noqa: F811
    rig = Rig(store, responsive=False)
    held = [rig.live_task("COMPLETED", "VERIFYING")[0] for _ in range(4)]
    t, r, _ = rig.live_task()

    def stop(task_id, run_id):
        raise Unavailable("the verification does not stop")
    rig.c._stop_verification = stop
    with pytest.raises(Unavailable):                                    # still a failed job, never a quiet success
        rig.c.tick()
    assert state(rig, "execution_run", r) == "CANCELLING" and {state(rig, "task", x) for x in held} == {"VERIFYING"}


# ---------------------------------------------------------------------------------------------- FR-02-1
D = "sha256:" + "d" * 64


@needs_grader
@pytest.mark.parametrize("stop", [Stopped, OSError])
def test_a_merge_whose_baseline_was_not_written_gets_it_before_the_next_merge(tmp_path, monkeypatch, stop):
    w = TIC.World(tmp_path)
    w.ctl.baseline = SimpleNamespace(config_digest=lambda p: D, capability_register_digest=lambda p: D, configuration=None,
                                     build_artifacts=lambda t, c: {})
    ids = {}
    for name, files in (("a", TIC.A), ("b", {"calc/other.py": "OTHER = 2\n"})):
        t = TIC.task()
        c = w.repo.commit(name, files)
        ids[w.request(t, c, name)] = name
        w.facts.ok(t, c)
    wk, real = worker(w), w.engine.put_record
    first, second = sorted(ids)
    wk.work(TIC.PRJ)                                                    # both authorised on the same head
    w.d.drain()

    def put_record(rtype, *a, **k):
        if rtype == BASELINE_RECORD:
            raise stop("stopped before the baseline was written")
        return real(rtype, *a, **k)
    with monkeypatch.context() as m:
        m.setattr(w.engine, "put_record", put_record)
        with pytest.raises(stop):
            wk.work(TIC.PRJ)
    merged = [i for i, r in w.ctl.project_requests().items() if r.status == "MERGED"]
    assert len(merged) == 1 and latest_verified_baseline(w.engine, TIC.PRJ) is None
    acts = wk.work(TIC.PRJ)
    assert (acts[0]["merge_request"], acts[0]["action"]) == (merged[0], "MERGED"), acts
    assert latest_verified_baseline(w.engine, TIC.PRJ)["merge_request"] == merged[0]
    for _ in range(4):
        w.d.drain()
        wk.work(TIC.PRJ)
    last = latest_verified_baseline(w.engine, TIC.PRJ)
    assert last["sequence"] == 2 and last["commit"] == w.repo.host.head("main") and {first, second} == {
        i for i, r in w.ctl.project_requests().items() if r.status == "MERGED"}


# ---------------------------------------------------------------------------------------------- FR-05-3
@needs_grader
def test_an_error_in_the_second_look_does_not_leave_the_verification_running(b, monkeypatch):    # noqa: F811
    from asmh.verify import build_jobs
    b.design()

    def once(*a, **k):
        raise Unavailable("the store was busy")
    with monkeypatch.context() as m:
        m.setattr(build_jobs, "current_unrouted", once)
        try:
            b.vc.work(b.p.prj, build_job=b.jobs())
        except Unavailable:
            pass
    acts = b.vc.work(b.p.prj, build_job=b.jobs())
    assert acts and "is running" not in str(acts) and acts[0].get("run_outcome"), acts    # verified on the next turn


# ---------------------------------------------------------------------------------------------- FR-05-4
@needs_grader
def test_a_stop_while_the_defect_report_is_written_never_makes_the_repair_blind(b, tmp_path, monkeypatch):    # noqa: F811
    b.design()
    failing(b, tmp_path)
    real = b.p.eng.put_record

    def put_record(rtype, *a, **k):
        if rtype == REPORT_RECORD:
            raise Stopped()
        return real(rtype, *a, **k)
    with monkeypatch.context() as m:
        m.setattr(b.p.eng, "put_record", put_record)
        with pytest.raises(Stopped):
            b.vc.work(b.p.prj, build_job=b.jobs())
    for _ in range(3):
        b.vc.work(b.p.prj, build_job=b.jobs())
    d = thaw(b.p.proj("task", b.task).data)
    (rep,) = records(b, REPORT_RECORD)
    assert b.p.state("task", b.task) == "FAILED_RETRYABLE" and d["defect_reports"]["count"] == 1
    assert rep["id"] == d["defect_reports"]["reports"][0]["report_id"] and rep["failing_criteria"] == [b.crit]


# ---------------------------------------------------------------------------------------------- FR-05-5
def test_a_task_written_at_the_moment_of_the_repin_is_verified_again(env_world, monkeypatch):    # noqa: F811
    from asmh.verify.api import recover_environment
    w = env_world
    _verified(w.p, w.impl, w.pinned)
    _change("lockfile", w.ex, w.lock, w.conf)
    w.clock.t += 6
    real, left = w.p.eng.record_data, [2]

    def record_data(machine, eid, patch, **k):
        if "obligation_set" in patch and left[0]:
            left[0] -= 1
            t = w.p.proj("task", w.impl)                                # another writer, between the read and the write
            real("task", w.impl, {"noted": left[0]}, expected_version=t.version, project_id=w.p.prj, actor=k["actor"], note="other")
        return real(machine, eid, patch, **k)
    monkeypatch.setattr(w.p.eng, "record_data", record_data)
    out = recover_environment(w.env, IF.OWNER, "lockfile security update", human_roles=IF.DIRECTORY.human_roles)
    assert out["reverify"] == [w.impl] and out["errors"] == []
    assert w.p.proj("task", w.impl).data.get("obligation_set") is None and w.p.proj("task", w.impl).data["noted"] == 0


def test_the_owners_grant_stays_while_a_task_could_not_be_told(monkeypatch):
    """`EnvironmentChange._recover` with a task that is busy all the time: the grant is used up only when every task was told."""
    from asmh.verify import env_currency as E
    used = []
    ch = E.EnvironmentChange.__new__(E.EnvironmentChange)
    ch.currency = SimpleNamespace(project_id=PRJ)
    ch.human_roles, ch.waits = None, SimpleNamespace(dispose=lambda *a, **k: used.append(a))
    for errors, disposed in (([{"task": "t", "error": "Conflict: x", "busy": True}], 0), ([{"task": "t", "error": "y", "busy": False}], 1), ([], 2)):
        monkeypatch.setattr(E, "recover_environment", lambda *a, **k: {"errors": errors})
        ch._recover("key", ("GRANTED", "apr", {"id": "o", "kind": "human"}))
        assert len(used) == disposed


# ---------------------------------------------------------------------------------------------- FR-13-5
@pytest.mark.parametrize("source", [True, False])
def test_a_half_made_project_workspace_is_never_given_out(tmp_path, monkeypatch, repo, source):    # noqa: F811
    def trial():                                                        # a new process: only the folder is left
        t = PiTrial.__new__(PiTrial)
        t.root, t.cp, t._lock, t.experiments = tmp_path / "trial", None, threading.Lock(), None
        t._repo_of = (lambda p: repo) if source else None
        return t
    task = {"id": "tsk_1", "project_id": "prj_1", "role": "planner", "kind": "DESIGN", "current_run_id": "run_1"}
    real, ws = subprocess.run, tmp_path / "trial" / "projects" / "prj_1"

    def run(argv, *a, **k):
        if "clone" in argv:                                             # killed while it copies: a .git without the commit
            real(["git", "init", "-q", argv[-1]], check=True)
            raise Stopped()
        if "commit" in argv:
            raise Stopped()
        return real(argv, *a, **k)
    with monkeypatch.context() as m:
        m.setattr(subprocess, "run", run)
        with pytest.raises(Stopped):
            trial()._project_workspace(task)
    assert not ws.exists()
    for _ in range(2):
        assert trial()._project_workspace(task)["ref"] == "projects/prj_1"
    assert git(ws, "rev-parse", "HEAD").strip() and [p.name for p in ws.parent.iterdir()] == ["prj_1"]
    assert (ws / "app.py").exists() is source
