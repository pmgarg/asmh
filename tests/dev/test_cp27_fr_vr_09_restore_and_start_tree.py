"""Checkpoint 27 (independent review CP26-05; CR-0026 and its approved addendum, single-dependency start baseline):
AT-FR-VR-09 "Seeded regression triggers checkpoint restore and blocks dependants" on the COMPOSED plane (the plane of
tests/dev/test_cp26_at_fr_vr_09_regression.py: A's scheduler, task/run effects and C02.checkpoints over a real Git
work tree, B's signed evidence store, D's verification controller with the real Docker verifier).

(1) A CONFIRMED regression whose restore target cannot be recorded keeps its verified diagnosis. The controller's
    PASS_TO_PASS_FAILED observation stands (diagnosis REGRESSION, rule CONFIRMED_REGRESSION); the ordinary repair from
    the regressed work is refused; the task is held (K2 T10: escalation, dependants blocked) until a verified restore
    is possible: after the owner reopens it, the scheduler leases it only once C02 has recorded the start checkpoint,
    and the repair run RESTARTs from it. Cases: no checkpoint port, a failing port, a crash in the middle of recording
    the start checkpoint, the dependency's verified commit missing from Git, a tampered restore source.
(2) The start baseline is bound to the tree the task ACTUALLY started on: C02.checkpoints records the task's start
    tree (record:start_tree, a snapshot of its first run's work tree) in the scheduler's lease step, before the run
    starts; the start baseline is used only when that tree is the dependency's verified tree (the tree its signed
    passing tests ran on). An intervening sibling merge or any divergent start: no confirmed regression (the failure is
    an ordinary one and the unconfirmed baseline is recorded), never a restore of a tree the task did not start from.
    Trust-anchor probes of the start-tree record: ABSENT, EMPTY, OLDER COPY, ALTERED with its own metadata, ALTERNATE
    ROOT, and a record written by another path after the run started. Checkpoint 27 cold review: each of these leaves
    the start tree UNPROVEN, and a failure whose protected tests passed on the dependency's verified tree is then held
    (T10, escalated, dependants blocked), never repaired as an ordinary failure (was: LOCAL_DEFECT and T13).
"""
from __future__ import annotations

import pytest

from asmh.core.api import Conflict, thaw
from asmh.core.checkpoints import tree_digest
from asmh.sched.api import Scheduler
from tests.dev import test_integration_flow as IF
from tests.dev.test_cp26_at_fr_vr_09_regression import BAD_SERVER, FORK, Plane, git, labels_of
from tests.dev.test_checkpoints import _regressed, repo, world  # noqa: F401 (A's component fixtures)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_task_run_machines import store  # noqa: F401 (fixture)
from tests.dev.test_verify_service import needs_grader

CHECKPOINTS = {"id": "asmh-checkpoints", "kind": "service"}


@pytest.fixture
def pl(producer, verifier, tmp_path):  # noqa: F811
    x = Plane(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


@pytest.fixture
def fork(producer, verifier, tmp_path):  # noqa: F811
    x = Plane(producer, verifier, tmp_path, graph=FORK)
    yield x
    x.evidence.close()


def start_checkpoints(pl, task_id):
    with pl.p.store.read() as u:
        return [thaw(p.data) for p in u.projections.list("record:checkpoint")
                if p.data.get("task_id") == task_id and p.data.get("start_of")]


def escalations(pl, task_id):
    return [a for a in pl.p.listing("approval") if a.data.get("kind") == "ESCALATION"
            and a.data.get("subject", {}).get("id") == task_id]


def assert_held(pl, act):
    """The confirmed regression is kept, no ordinary repair is started, the task is held with its dependants blocked."""
    d = pl.data(pl.b)
    assert d["last_failure"]["observed"] == ["PASS_TO_PASS_FAILED"], d["last_failure"]
    assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION"
    assert d["current_diagnosis"]["result"]["mapping_rule"] == "CONFIRMED_REGRESSION"
    assert labels_of(d) == [("PASS_TO_PASS_BROKEN", "RULE")]
    base = d["last_failure"]["regression_baseline"]
    assert base["kind"] == "START" and base["task_id"] == pl.a and base.get("restore") is None and base["unrestorable"]
    assert act["route"]["action"] == "T10" and pl.state(pl.b) == "FAILED_TERMINAL", act
    assert not (d.get("defect_reports") or {}).get("reports")                       # no defect report: no ordinary repair
    assert escalations(pl, pl.b)                                             # held for the owner
    for _ in range(2):
        pl.sched.tick()
        assert pl.state(pl.c) == "BLOCKED" and pl.state(pl.b) == "FAILED_TERMINAL"
    return d, base


def reopen(pl):
    (esc,) = [a for a in escalations(pl, pl.b) if a.state == "REQUESTED"]
    pl.p.grant(esc.entity_id, IF.OWNER)
    pl.p.fire("task", pl.b, "T17", IF.OWNER)
    assert pl.state(pl.b) == "READY"


# ------------------------------------------------------------------ (1) unrestorable confirmed regression: held
@needs_grader
def test_no_start_checkpoint_port_holds_the_confirmed_regression_until_a_verified_restore(pl):
    pl.vc.start_checkpoint = None                          # a plane that composes no C02 start checkpoint port
    ra, good, rb, bad = pl.regressed()
    (act,) = pl.work()
    d, base = assert_held(pl, act)
    assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION" and pl.state(pl.c) == "BLOCKED"  # AT-FR-VR-09: POSITIVE unrestorable-regression-keeps-its-diagnosis
    assert pl.state(pl.b) == "FAILED_TERMINAL" and not base["restore"]  # AT-FR-VR-09: NEGATIVE unrestorable-regression-held-not-repaired
    assert "no start checkpoint port" in base["unrestorable"] and start_checkpoints(pl, pl.b) == []
    # the owner reopens it: the scheduler leases it only with a verified restore (C02 records the start checkpoint
    # in the lease step), and the repair RESTARTs from the dependency's verified tree
    reopen(pl)
    moved = pl.sched.tick()
    assert pl.b in moved["T03"] and pl.state(pl.c) == "BLOCKED"
    (rec,) = start_checkpoints(pl, pl.b)
    new = thaw(pl.p.proj("execution_run", pl.data(pl.b)["current_run_id"]).data)
    assert (new["mode"], new["restart_of"], new["checkpoint_seq"]) == ("RESTART", rb, rec["seq"])  # AT-FR-VR-09: POSITIVE held-regression-restarts-from-verified-start-checkpoint
    lga = pl.last_good(pl.a)
    got = pl.p.cp.checkpoints.restore(rec, pl.tmp / "restored")
    assert got == lga["workspace_snapshot_digest"] == tree_digest(pl.repo, good)


@needs_grader
def test_a_failing_start_checkpoint_port_holds_the_confirmed_regression(pl):
    def refuse(task_id, dependency_id):
        raise Conflict("checkpoint store unavailable")
    pl.vc.start_checkpoint = refuse
    pl.regressed()
    (act,) = pl.work()
    d, base = assert_held(pl, act)
    assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION" and pl.state(pl.c) == "BLOCKED"  # AT-FR-VR-09: POSITIVE unrestorable-regression-keeps-its-diagnosis
    assert pl.state(pl.b) == "FAILED_TERMINAL" and not base["restore"]  # AT-FR-VR-09: NEGATIVE unrestorable-regression-held-not-repaired
    assert "checkpoint store unavailable" in base["unrestorable"]


class Killed(BaseException):
    """The process ends here: no `except Exception` of the product may see it (a turn's ordinary errors are kept to their task)."""


@needs_grader
def test_a_crash_while_recording_the_start_checkpoint_never_downgrades_and_converges(pl, monkeypatch):
    """The shadow ref is written, then the process dies before the record commits: the task stays VERIFYING with no
    diagnosis and no defect report; the next controller turn records the start checkpoint once and repairs from it."""
    real = pl.p.eng.put_record
    crashed = []

    def put_record(record_type, record_id, data, **kw):
        if record_type == "checkpoint" and str(kw.get("idempotency_key", "")).endswith(":start") and not crashed:
            crashed.append(record_id)
            raise Killed("control plane killed while recording the start checkpoint")
        return real(record_type, record_id, data, **kw)
    monkeypatch.setattr(pl.p.eng, "put_record", put_record)
    ra, good, rb, bad = pl.regressed()
    with pytest.raises(Killed):
        pl.work()
    d = pl.data(pl.b)
    assert crashed and pl.state(pl.b) == "VERIFYING" and "last_failure" not in d and "current_diagnosis" not in d
    assert start_checkpoints(pl, pl.b) == []
    (act,) = pl.work()                                     # the next turn (settled_unfinished) routes it again
    d = pl.data(pl.b)
    assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION" and act["route"]["action"] == "T13", act  # AT-FR-VR-09: POSITIVE crash-mid-start-checkpoint-converges-to-regression
    (rec,) = start_checkpoints(pl, pl.b)
    assert d["last_failure"]["regression_baseline"]["restore"]["seq"] == rec["seq"]


@needs_grader
def test_a_missing_git_object_of_the_verified_tree_holds_the_regression_and_never_leases_it(pl):
    """Missing Git ref: the dependency's verified commit is gone from the work tree's repository (refs deleted,
    pruned). The regression is confirmed from the signed history, but nothing can be restored: held; even reopened by
    the owner the task is never leased onto the regressed work."""
    ra, good, rb, bad = pl.regressed()
    init = git(pl.repo, "rev-list", "--max-parents=0", "HEAD")
    for ref in git(pl.repo, "for-each-ref", "--format=%(refname)", "refs/asmh").split():
        git(pl.repo, "update-ref", "-d", ref)
    git(pl.repo, "reset", "-q", "--hard", init)
    git(pl.repo, "reflog", "expire", "--expire=now", "--all")
    git(pl.repo, "gc", "-q", "--prune=now")
    with pytest.raises(Exception):
        git(pl.repo, "cat-file", "-e", f"{good}^{{commit}}")
    (act,) = pl.work()
    d, base = assert_held(pl, act)
    assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION" and pl.state(pl.c) == "BLOCKED"  # AT-FR-VR-09: POSITIVE unrestorable-regression-keeps-its-diagnosis
    assert pl.state(pl.b) == "FAILED_TERMINAL" and not base["restore"]  # AT-FR-VR-09: NEGATIVE unrestorable-regression-held-not-repaired
    reopen(pl)
    for _ in range(2):
        pl.sched.tick()
        assert pl.state(pl.b) == "READY" and pl.data(pl.b)["current_run_id"] == rb  # AT-FR-VR-09: NEGATIVE no-lease-without-verified-restore
        assert pl.state(pl.c) == "BLOCKED"


@needs_grader
def test_a_tampered_restore_source_holds_the_regression(pl):
    """The dependency's last-good names a RUN checkpoint whose record was rewritten (another tree digest): C02 refuses
    to record a start checkpoint from it, and the confirmed regression is held instead of repaired from B's work."""
    ra, good, rb, bad = pl.regressed()
    lga = pl.last_good(pl.a)
    with pl.p.store.read() as u:
        src = u.projections.get("record:checkpoint", lga["checkpoint"])
    pl.p.eng.put_record("checkpoint", lga["checkpoint"], dict(
        {k: v for k, v in thaw(src.data).items() if k != "project_id"},
        workspace_snapshot_digest="sha256:" + "e" * 64), project_id=pl.p.prj, actor=CHECKPOINTS,
        idempotency_key="tamper-source", expected_version=src.version)
    (act,) = pl.work()
    d, base = assert_held(pl, act)
    assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION" and pl.state(pl.c) == "BLOCKED"  # AT-FR-VR-09: POSITIVE unrestorable-regression-keeps-its-diagnosis
    assert pl.state(pl.b) == "FAILED_TERMINAL" and not base["restore"]  # AT-FR-VR-09: NEGATIVE unrestorable-regression-held-not-repaired
    assert "not its recorded tree" in base["unrestorable"] and start_checkpoints(pl, pl.b) == []


# ------------------------------------------------------------------ (2) the start baseline is the ACTUAL start tree
def raw_lease(pl, tid):
    """A lease by a scheduler composed WITHOUT C02's start-tree step (no start tree is recorded)."""
    Scheduler(pl.p.eng, pl.p.prj, clock=pl.p.cp.clock.ts).tick()
    assert pl.state(tid) == "LEASED"


def start_tree(pl, tid):
    with pl.p.store.read() as u:
        p = u.projections.get("record:start_tree", tid)
    return None if p is None else (p, {k: v for k, v in thaw(p.data).items() if k != "project_id"})


def first_lease_seq(pl, tid):
    from asmh.verify.regression import first_lease_seq as fls
    return fls(pl.p.eng, pl.p.prj, tid)


def forged_start_tree(pl, tid, **over):
    lga = pl.last_good(pl.a)
    run_id = pl.data(tid)["current_run_id"]
    return dict({"task_id": tid, "run_id": run_id, "lease_seq": first_lease_seq(pl, tid),
                 "workspace_commit": lga["workspace_commit"],
                 "workspace_snapshot_digest": lga["workspace_snapshot_digest"], "workspace": str(pl.repo)}, **over)


def regress_after(pl, tid):
    rb, bad = pl.run(tid, BAD_SERVER, "regress")
    (req,) = pl.vc.pending(pl.p.prj)
    pl.vc.verify_task(tid, **pl.jobs()(req))
    return rb, bad


def assert_unconfirmed(pl, tid, reason):
    seen = pl.observe(tid)
    assert seen.tests == {} and seen.baseline == "START" and seen.reason.startswith(reason), seen
    (act,) = pl.work()
    d = pl.data(tid)
    assert d["last_failure"]["observed"] == ["TEST_FAILED"] and "regression_baseline" not in d["last_failure"]
    assert d["last_failure"]["regression_unconfirmed"].startswith(reason)
    assert d["current_diagnosis"]["result"]["recovery_class"] == "LOCAL_DEFECT"
    assert start_checkpoints(pl, tid) == []                # never a restore of a tree the task did not start from
    return d


def assert_start_unproven_held(pl, tid, reason):
    """Checkpoint 27 cold review (CP26-05): a start tree that is not PROVEN (absent: the lease step did not or could not
    record it; or not C02's record) leaves a failure that passed on the dependency's verified tree undecided: no
    confirmed regression (nothing restored to a tree the task may not have started from) AND no ordinary repair from
    the possibly regressed work: the task is held (T10, escalated) with its dependants blocked."""
    seen = pl.observe(tid)
    assert seen.tests == {} and seen.baseline == "START" and seen.reason.startswith(reason), seen
    (act,) = pl.work()
    d = pl.data(tid)
    assert act["route"]["action"] == "T10" and pl.state(tid) == "FAILED_TERMINAL", act    # was: T13 (ordinary repair)
    assert "START_TREE_UNPROVEN" in d["verification_refusal"]["reason"], d["verification_refusal"]
    assert not (d.get("defect_reports") or {}).get("reports")                  # no defect report: no ordinary repair
    assert escalations(pl, tid)                                                # held for the owner
    assert d["last_failure"]["observed"] == ["TEST_FAILED"] and "regression_baseline" not in d["last_failure"]
    assert d["last_failure"]["regression_unconfirmed"].startswith(reason)
    assert d["last_failure"]["start_tree_unproven"] and seen.unproven, (d["last_failure"], seen)
    assert start_checkpoints(pl, tid) == []                # never a restore of a tree the task did not start from
    for _ in range(2):
        pl.sched.tick()
        assert pl.state(pl.c) == "BLOCKED" and pl.state(tid) == "FAILED_TERMINAL"
    return d


@needs_grader
def test_the_start_tree_is_recorded_at_lease_and_binds_the_start_baseline(pl):
    pl.verified(pl.a)
    pl.lease(pl.b)
    p, st = start_tree(pl, pl.b)
    lga = pl.last_good(pl.a)
    assert st["workspace_snapshot_digest"] == lga["workspace_snapshot_digest"]  # AT-FR-VR-09: POSITIVE start-tree-recorded-at-lease-equals-verified-tree
    assert st["run_id"] == pl.data(pl.b)["current_run_id"] and st["lease_seq"] == first_lease_seq(pl, pl.b)
    regress_after(pl, pl.b)
    seen = pl.observe(pl.b)
    assert seen.reason == "VERIFIED" and seen.last_good["start_tree"] == st["workspace_snapshot_digest"], seen
    (act,) = pl.work()
    assert act["route"]["failure_class"] == "REGRESSION"


@needs_grader
def test_an_intervening_sibling_merge_is_no_start_baseline(fork):
    """B and C both extend A. C is verified (its tree adds a file) and integrated on the shared tree BEFORE the other
    branch is leased: that branch starts on A+C, not on A's verified tree, so A's history confirms no regression."""
    pl = fork
    pl.verified(pl.a)
    pl.sched.tick()
    first = pl.b if pl.state(pl.b) == "LEASED" else pl.c
    other = pl.c if first == pl.b else pl.b
    (pl.repo / "sibling.py").write_text("SIBLING = 1\n")
    pl.verified(first, note="sibling verified and merged")
    pl.lease(other)
    regress_after(pl, other)
    d = assert_unconfirmed(pl, other, "DIVERGENT START")
    assert d["current_diagnosis"]["result"]["recovery_class"] == "LOCAL_DEFECT" and "regression_baseline" not in d["last_failure"]  # AT-FR-VR-09: NEGATIVE intervening-sibling-merge-no-start-baseline
    p, st = start_tree(pl, other)                         # recorded at the lease: A's tree plus the sibling's file
    assert st["workspace_snapshot_digest"] != pl.last_good(pl.a)["workspace_snapshot_digest"]


@needs_grader
def test_a_divergent_start_is_no_start_baseline(pl):
    pl.verified(pl.a)
    (pl.repo / "unverified.py").write_text("X = 1\n")       # the work tree moved past A's verified tree before B's lease
    git(pl.repo, "add", "-A")
    git(pl.repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "unverified change")
    pl.lease(pl.b)
    regress_after(pl, pl.b)
    d = assert_unconfirmed(pl, pl.b, "DIVERGENT START")
    assert d["current_diagnosis"]["result"]["recovery_class"] == "LOCAL_DEFECT" and "regression_baseline" not in d["last_failure"]  # AT-FR-VR-09: NEGATIVE divergent-start-no-start-baseline


def _absent(pl):
    raw_lease(pl, pl.b)


def _empty(pl):
    raw_lease(pl, pl.b)
    pl.p.eng.put_record("start_tree", pl.b, forged_start_tree(pl, pl.b, workspace_commit=None,
                                                              workspace_snapshot_digest=None),
                        project_id=pl.p.prj, actor=CHECKPOINTS, idempotency_key="empty-start")


def _older_copy(pl):                                  # a divergent start, then a copy naming the verified tree
    (pl.repo / "unverified.py").write_text("X = 1\n")
    pl.lease(pl.b)
    p, st = start_tree(pl, pl.b)
    pl.p.eng.put_record("start_tree", pl.b, forged_start_tree(pl, pl.b), project_id=pl.p.prj, actor=CHECKPOINTS,
                        idempotency_key="rollback-start", expected_version=p.version)


def _altered(pl):                                     # self-consistent record by another writer
    raw_lease(pl, pl.b)
    pl.p.eng.put_record("start_tree", pl.b, forged_start_tree(pl, pl.b), project_id=pl.p.prj,
                        actor={"id": "asmh-control-plane", "kind": "service"}, idempotency_key="altered-start")


def _alternate_root(pl):                              # names another task's run (A's verified run)
    raw_lease(pl, pl.b)
    pl.p.eng.put_record("start_tree", pl.b, forged_start_tree(pl, pl.b, run_id=pl.last_good(pl.a)["run_id"]),
                        project_id=pl.p.prj, actor=CHECKPOINTS, idempotency_key="alt-start")


START_PROBES = {"control": (None, "VERIFIED"), "absent": (_absent, "UNBOUND START"), "empty": (_empty, "EMPTY"),
                "older-copy": (_older_copy, "OLDER COPY"), "altered": (_altered, "ALTERED"),
                "alternate-root": (_alternate_root, "ALTERNATE ROOT")}


@needs_grader
@pytest.mark.parametrize("probe", sorted(START_PROBES))
def test_the_start_baseline_trusts_only_c02s_start_tree_recorded_at_lease(pl, probe):
    pl.verified(pl.a)
    mutate, reason = START_PROBES[probe]
    if mutate is None:
        pl.lease(pl.b)
    else:
        mutate(pl)
    regress_after(pl, pl.b)
    if probe == "control":
        seen = pl.observe(pl.b)
        assert seen.reason == "VERIFIED" and seen.tests, seen  # AT-FR-VR-09: POSITIVE start-probe-control-verified
        (act,) = pl.work()
        assert act["route"]["failure_class"] == "REGRESSION"
    else:
        # checkpoint 27 cold review: was assert_unconfirmed (LOCAL_DEFECT, ordinary T13 repair from the regressed work)
        d = assert_start_unproven_held(pl, pl.b, reason)
        assert pl.state(pl.b) == "FAILED_TERMINAL" and "regression_baseline" not in d["last_failure"]  # AT-FR-VR-09: NEGATIVE untrusted-start-tree-no-start-baseline


@needs_grader
def test_a_start_tree_written_after_the_run_started_is_refused(pl):
    """ALTERNATE PATH: a start tree recorded once the builder's run is RUNNING (by C02 itself, or a record put by the
    checkpoints identity) is not the tree the task was leased on."""
    pl.verified(pl.a)
    raw_lease(pl, pl.b)
    pl.run(pl.b, BAD_SERVER, "regress")                    # T04 (RUNNING) ... T06: the builder has worked
    with pytest.raises(Conflict):
        pl.p.cp.checkpoints.record_start_tree(pl.b)      # C02 records a start tree only in the lease step
    assert start_tree(pl, pl.b) is None
    pl.p.eng.put_record("start_tree", pl.b, forged_start_tree(pl, pl.b), project_id=pl.p.prj, actor=CHECKPOINTS,
                        idempotency_key="late-start")
    (req,) = pl.vc.pending(pl.p.prj)
    pl.vc.verify_task(pl.b, **pl.jobs()(req))
    d = assert_start_unproven_held(pl, pl.b, "UNBOUND START")      # checkpoint 27 cold review: was LOCAL_DEFECT, T13
    assert pl.state(pl.b) == "FAILED_TERMINAL" and "regression_baseline" not in d["last_failure"]  # AT-FR-VR-09: NEGATIVE start-tree-recorded-after-run-start-refused


DIAMOND = (("impl-1", ()), ("impl-2", ("impl-1",)), ("impl-3", ("impl-1", "impl-2")))


@needs_grader
def test_a_task_with_several_dependencies_stays_without_a_start_baseline(producer, verifier, tmp_path):  # noqa: F811
    """The addendum's named residual, kept visible (integration-baseline CR draft, checkpoint 27): a task with several
    dependencies has no single verified start tree, so no start baseline, whatever its dependencies verified."""
    from asmh.verify.regression import start_history
    x = Plane(producer, verifier, tmp_path, graph=DIAMOND)
    try:
        ref, passed, why = start_history(x.p.eng, x.p.prj, x.c, x.pub.store)
        assert ref is None and passed == frozenset() and why.startswith("ABSENT: 2 dependencies"), why
    finally:
        x.evidence.close()


# ------------------------------------------------------------------ equivalent defect: the own last-good restart path
def test_a_regression_whose_last_good_names_another_task_is_never_repaired_from_the_regressed_work(store, repo):  # noqa: F811
    """Equivalent-defect audit (asmh.sched.task_effects _last_good_after_regression): a REGRESSION whose last-good
    record names another task has no verified restore target. Before checkpoint 27 the lease went on with the run's
    own last checkpoint (the regressed work); now the lease is refused (fail closed) and the task stays READY."""
    from asmh.core.checkpoints import LAST_GOOD, checkpoint_id
    w, cps = world(store, repo)
    t, good = _regressed(w, cps, repo, "REGRESSION")
    rec = w.get(f"record:{LAST_GOOD}", checkpoint_id(t, 0))
    w.put(f"record:{LAST_GOOD}", checkpoint_id(t, 0), rec.state, {**thaw(rec.data), "task_id": "tsk_" + "Z" * 26})
    with pytest.raises(Conflict, match="names another task"):  # AT-FR-VR-09: NEGATIVE foreign-last-good-no-repair-from-regressed-work
        w.fire("task", t, "T03")
    assert w.get("task", t).state == "READY"
