"""S1.17.8 / FR-CX-05 on the composed control plane: RequestBuilder's workspace port is
asmh.adapters.workspaces.IncrementWorkspaces over A's ControlPlane.increment_workspace, so a build run starts in a
worktree of the project's latest verified baseline (D's record:verified_baseline written once by the integration
controller, evidence re-verified in B's store), driven through the real runtime path (T03 -> R01 -> negotiate ->
R03 -> runtime.start -> T04). No baseline: the start is refused and nothing is launched or checked out."""
from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from asmh.adapters.api import IncrementWorkspaces, workspace_mode
from asmh.core.api import (
    InMemoryStateStore,
    PolicyDenied,
    PreconditionFailed,
    SqliteStateStore,
    new_id,
    thaw,
)
from asmh.sched.integration.controller import INTEGRATION_CONTROLLER
from tests.dev.test_evidence import (  # noqa: F401 (B's synthetic-key fixtures)
    producer,
    signer,
    verifier,
)
from tests.dev.test_integration_flow import (
    ART,
    CONTROLLER_OBSERVED,
    SVC,
    Clock,
    Evidence,
    _baseline_repo,
    _workspace,
    to_implementation,
)
from tests.dev.test_runflow import RunPlatform


def _git(cwd, *a):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True, env=env).stdout.strip()


class Seen:
    """The port as composed, plus what it returned to RequestBuilder (the K1 start's `workspace`)."""

    def __init__(self, port):
        self.port, self.returned = port, []

    def __call__(self, task):
        ws = self.port(task)
        self.returned.append((task["id"], dict(ws)))
        return ws


@pytest.fixture(params=["memory", "sqlite"])
def env(request, tmp_path, producer, verifier):  # noqa: F811
    clock = Clock()
    s = (InMemoryStateStore(clock=clock.dt) if request.param == "memory"
         else SqliteStateStore(tmp_path / "s.db", clock=clock.dt))
    ev = Evidence(producer, verifier, tmp_path)
    repo = tmp_path / "repo"
    commit = _baseline_repo(repo)
    root = tmp_path / "workspaces"
    seen = {}
    p = RunPlatform(s, clock, _workspace(tmp_path), evidence=ev, workspace_port=lambda plat: seen.setdefault(
        "port", Seen(IncrementWorkspaces(plat.cp.engine, plat.cp.increment_workspace, repo=repo, root=root))))
    p.repo, p.commit, p.root, p.seen = repo, commit, root, seen["port"]
    yield p
    p.close()
    ev.close()
    s.close()


def _leased(p):
    _, impl = to_implementation(p)
    p.tick()
    run = p.proj("task", impl).data["current_run_id"]
    return impl, run


def _baseline(p, impl, *, writer=INTEGRATION_CONTROLLER, seq=1):
    rid = thaw(p.proj("task", impl).data["requirement_refs"])[0]["id"]
    tree = _git(p.repo, "rev-parse", f"{p.commit}^{{tree}}")
    p.evidence.current[p.prj] = {"requirements": {rid: 1}, "commit": p.commit}
    eid = p.evidence.append(p.prj, rid, p.commit, "PASS", CONTROLLER_OBSERVED)
    data = {"project_id": p.prj, "commit": p.commit, "tree": tree, "verified_commit": p.commit,
            "target_branch": "main", "merge_request": "mr-1", "intent": "int_1",
            "config_digest": "sha256:" + "1" * 64, "evidence": [eid], "integration": None,
            "build_artifacts": {f"candidate:{p.commit}": ART},   # as record_baseline: the verified candidate archive
            "capability_register_digest": "sha256:" + "4" * 64, "sequence": seq}
    p.eng.put_record("verified_baseline", new_id("art"), data, project_id=p.prj, actor=writer,
                     idempotency_key=f"b{seq}")
    return eid


def _launch(p, run):
    p.launcher.launch(run)
    p.cp.dispatcher.drain()


def test_a_build_run_starts_in_a_worktree_of_the_verified_baseline(env):
    p = env
    impl, run = _leased(p)
    eid = _baseline(p, impl)
    _launch(p, run)
    assert p.state("execution_run", run) == "RUNNING" and p.state("task", impl) == "RUNNING"
    assert p.adapter.launches == 1
    assert p.seen.returned == [(impl, {"ref": f"inc/{impl}", "mode": "rw"})]   # the K1 start's workspace
    ws = p.root / "inc" / impl
    assert _git(ws, "rev-parse", "HEAD") == p.commit and _git(ws, "status", "--porcelain") == ""
    with p.store.read() as u:
        rec = thaw(u.projections.get("record:increment_workspace", impl).data)
    assert rec["ref"] == f"inc/{impl}" and rec["mode"] == "rw" and rec["workspace_commit"] == p.commit
    assert rec["evidence"] == [eid] and rec["project_id"] == p.prj
    assert p.seen.port.ref_for_run(run) == rec["ref"]                          # the sandbox backend's mount ref


def test_no_verified_baseline_refuses_the_start_and_checks_nothing_out(env):
    p = env
    impl, run = _leased(p)
    _launch(p, run)
    assert p.adapter.launches == 0 and p.state("execution_run", run) != "RUNNING"
    assert not (p.root / "inc" / impl).exists()
    with p.store.read() as u:
        assert u.projections.get("record:increment_workspace", impl) is None
        (row,) = [o for o in u.outbox.items() if o.effect == "runtime.start"]
    assert row.state != "DONE" and "no verified baseline" in (row.last_error or "")


def test_a_baseline_not_written_by_the_integration_controller_refuses_the_start(env):
    p = env
    impl, run = _leased(p)
    _baseline(p, impl, writer=SVC)
    _launch(p, run)
    assert p.adapter.launches == 0 and not (p.root / "inc" / impl).exists()


def _direct(p):
    return IncrementWorkspaces(p.cp.engine, p.cp.increment_workspace, repo=p.repo, root=p.root)


def _task(p, impl, **over):
    return {**thaw(p.proj("task", impl).data), "id": impl, **over}


def test_the_task_workspace_is_reused_only_while_it_descends_from_its_baseline(env):
    p = env
    impl, _ = _leased(p)
    _baseline(p, impl)
    port = _direct(p)
    first = port(_task(p, impl))
    ws = p.root / first["ref"]
    (ws / "app.py").write_text("def health():\n    return 204\n")             # the builder's own commit on top
    _git(ws, "-c", "user.name=b", "-c", "user.email=b@example.invalid", "commit", "-qam", "increment")
    assert port(_task(p, impl)) == first                                        # retry: same workspace, kept work
    assert _git(ws, "rev-list", "--count", "HEAD") == "3"
    _git(ws, "checkout", "-q", "--orphan", "other")                             # history no longer has the baseline
    _git(ws, "-c", "user.name=b", "-c", "user.email=b@example.invalid", "commit", "-qm", "rewritten")
    with pytest.raises(PreconditionFailed, match="no longer descends"):
        port(_task(p, impl))
    shutil.rmtree(ws)
    with pytest.raises(PreconditionFailed, match="is gone"):                    # never silently re-checked out
        port(_task(p, impl))


def test_crashes_around_the_checkout_are_recovered_and_a_foreign_directory_is_refused(env):
    p = env
    impl, _ = _leased(p)
    _baseline(p, impl)
    inc = p.root / "inc"
    inc.mkdir(parents=True)
    (inc / f".staging-{impl}-dead").mkdir()                                    # crash before the record
    (inc / f".staging-{impl}-dead" / "half").write_text("x")
    port = _direct(p)
    renames = []
    real = os.rename

    def crash_after_record(a, b):
        renames.append((a, b))
        raise OSError("crash between the record and the rename")
    os.rename = crash_after_record
    try:
        with pytest.raises(OSError):
            port(_task(p, impl))
    finally:
        os.rename = real
    assert not (inc / f".staging-{impl}-dead").exists() and not (inc / impl).exists()
    assert port.record(impl)["staging"] == renames[0][0].name
    assert port(_task(p, impl)) == {"ref": f"inc/{impl}", "mode": "rw"}       # the next start finishes it
    assert _git(inc / impl, "rev-parse", "HEAD") == p.commit
    foreign = inc / new_id("tsk")                                              # another task's ref, not recorded
    foreign.mkdir()
    (foreign / "keep.txt").write_text("not ours")
    with pytest.raises(PreconditionFailed, match="no increment workspace was recorded"):
        port(_task(p, impl, id=foreign.name))
    assert (foreign / "keep.txt").read_text() == "not ours"


def test_the_increment_workspace_is_self_contained(env):
    """Mounted alone into the sandbox: its own object store, no remote, no alternates, no link to the project
    repository's git directory (a linked worktree would need, and expose, that directory)."""
    p = env
    impl, _ = _leased(p)
    _baseline(p, impl)
    ws = p.root / _direct(p)(_task(p, impl))["ref"]
    assert (ws / ".git").is_dir() and _git(ws, "remote") == ""
    assert not (ws / ".git" / "objects" / "info" / "alternates").exists()
    assert str(p.repo) not in "".join(f.read_text(errors="ignore") for f in (ws / ".git").rglob("*")
                                      if f.is_file() and "objects" not in f.parts)
    assert _git(p.repo, "worktree", "list").count("\n") == 0                  # the repo has no linked worktree


def test_the_mount_mode_is_the_trust_zone_profiles(env):
    assert workspace_mode("builder") == "rw" and workspace_mode("planner") == "ro"
    for role in ("test_author", "semantic_judge", "nobody", None):
        with pytest.raises(PolicyDenied):
            workspace_mode(role)
    p = env
    impl, _ = _leased(p)
    _baseline(p, impl)
    with pytest.raises(PolicyDenied):
        _direct(p)(_task(p, impl, role="test_author"))
    assert not (p.root / "inc" / impl).exists()
    with pytest.raises(PolicyDenied):
        _direct(p)(_task(p, impl, id="../escape"))
