"""Checkpoint 23 fix: ``checkpoint.tag_last_good`` (T12, outbox, owner C02.checkpoints) of a verified task whose verified
run has NO work tree to tag (FR-VR-09, LLD C02.4 / C02.8).

Production evidence (real-model runs 41, 42, 43, impl/ws-a/run4[1-3]-report.json ``outbox_failures``): EVERY verified
task's tag_last_good failed with ``Conflict: task ... has no run checkpoint to tag`` and was retried 10 times, then
PARKED (9 of 9, 3 of 3, 13 of 13 tasks: DISCOVERY, ELICITATION, RESEARCH, DESIGN, PLANNING, VERIFICATION_JOB and the
IMPLEMENTATION task). Before checkpoint 23 B7 a parked row was silent; with B7 every parked row holds the project and
escalates to the owner, so every real run would stop waiting for a human after its first verified task.

Why a verified run can legitimately have no tree checkpoint on the production path:
* a store-profile run (research, test_author, trace_discovery, semantic_judge: CR-0014) works in a read-only input
  store, not a Git tree: C's run_checkpointer writes only a BUNDLE-ONLY checkpoint for it (C-SW-03), which
  tag_last_good excludes (nothing to tag);
* RUN checkpoints are written by the conductor's ``checkpoint_live_runs`` only while a run is observed RUNNING (and at
  a suspension); a run that completes between two rounds has none at all;
* a non-build task (C13.2) is settled by the verification controller with an EMPTY obligation set and
  ``candidate: None``: no commit was verified, so there is no verified tree to bind last-good to (Fcore-03).

Fix: for such a task (non-build kind, the controller's empty settlement of the CURRENT run, no tree checkpoint of that
run) tag_last_good records ``record:last_good`` {tagged: False, outcome: NO_WORK_TREE} durably and completes: a
deterministic, non-retryable outcome. A build task (IMPLEMENTATION, REPAIR) is never "nothing to tag": without a
resolvable verified candidate it still raises, is retried, PARKED and escalated (B7 unchanged). The plane can also
locate a build run's work tree through ``run_work_tree_of`` (PiTrial.bind composes it), so a build run that ended
between two conductor rounds still gets its verified candidate tagged.

TRUST ANCHORS (owner standing rule). The NO_WORK_TREE decision trusts, from committed state only:
* the task projection (state SUCCEEDED, ``kind``, ``current_run_id``, ``obligation_set``): written only through the
  TransitionEngine (T12 by the verification controller; the obligation set by the controller's record_data, checked
  for its run by T12's guards). Agents reach the engine only through proposals/K4, which cannot write these fields.
* ``record:checkpoint`` of that run: written only by C02.checkpoints (Checkpoints.write under the run's lease).
* the build-kind list is a module constant, never read from the record judged.
Probes here: ABSENT (no obligation set: refused, retried, never NO_WORK_TREE); EMPTY (``{}``: refused); OLDER COPY (the
obligation set of an EARLIER run, or an older run's tree checkpoint: never accepted, never tagged); ALTERED TOGETHER WITH
ITS OWN METADATA (a build task given an empty, candidate-less settlement of its own run: refused, still parks and
escalates); ALTERNATE PATH (an untagged record forged for a build task: the REGRESSION restart refuses it, fail closed;
the outbox path through the composed dispatcher; the run-tree locator path for build runs).
Residual (same class as every controller record): an in-process writer holding the engine is inside the trust boundary.
"""
from __future__ import annotations

import subprocess
from dataclasses import replace

import pytest

from asmh.core.api import Conflict, InMemoryStateStore, new_id, thaw
from asmh.core.checkpoints import Checkpoints, last_good_ref
from tests.dev import test_integration_flow as IF
from tests.dev.test_checkpoints import CTX, NOW, git, repo, world  # noqa: F401 (fixture)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (fixtures)
from tests.dev.test_integration_flow import RUNTIME, VERIFIER, Platform, evidence  # noqa: F401 (fixture)
from tests.dev.k5_fixtures import k5_task
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)
from tests.dev.test_pi_trial import trial  # noqa: F401 (fixture: PiTrial bound on a plane, real Pi image)
from tests.dev.test_task_run_machines import store  # noqa: F401 (fixture)
from tests.dev.k5_fixtures import k5_run

CONTROLLER_ID = "asmh-verification-controller"
SVC = {"id": "asmh-control-plane", "kind": "service"}


def _settled(run_id, **over):
    """The verification controller's empty settlement of a non-build task's run (asmh.verify.flow settle)."""
    return {"by": CONTROLLER_ID, "candidate": None, "expected": [], "observed": [], "gaps": [], "run_outcome": "PASS",
            "verified_at": "2026-12-18T10:00:00Z", "run_id": run_id, **over}


def _verified(w, cps, kind, *, bundle_only=False, tree=False, obligation_set="settled"):
    """A task of `kind` whose current run ran (lease 1), optionally checkpointed, then COMPLETED and SUCCEEDED."""
    t = w.task("RUNNING", "RUNNING", lease_token=1, kind=kind)
    r = w.get("task", t).data["current_run_id"]
    if bundle_only:
        cps.write(run_id=r, context_bundle_digest=CTX, bundle_only=True)
    if tree:
        cps.write(run_id=r, context_bundle_digest=CTX)
    w.put("execution_run", r, "COMPLETED", {})
    obs = _settled(r) if obligation_set == "settled" else obligation_set
    w.put("task", t, "SUCCEEDED", {"obligation_set": obs})
    return t, r


# ------------------------------------------------------------------------------------------- unit: Checkpoints
@pytest.mark.parametrize("kind, bundle_only", [("RESEARCH", True), ("VERIFICATION_JOB", True), ("DISCOVERY", False),
                                               ("PLANNING", False), ("DESIGN", False)])
def test_a_verified_task_without_a_work_tree_records_nothing_to_tag_once(store, repo, kind, bundle_only):  # noqa: F811
    """Pre-fix: Conflict 'has no checkpoint of its verified run ... to tag' (retried 10x, then parked + escalated)."""
    w, cps = world(store, repo)
    t, r = _verified(w, cps, kind, bundle_only=bundle_only)
    lg = cps.tag_last_good(t)
    assert lg["tagged"] is False and lg["outcome"] == "NO_WORK_TREE" and lg["run_id"] == r
    assert lg["workspace_commit"] is None and lg["checkpoint"] is None
    assert cps.last_good(t) == lg and cps.tag_last_good(t) == lg                    # durable, idempotent redelivery
    with store.read() as u:
        assert len([p for p in u.projections.list("record:last_good") if p.data.get("task_id") == t]) == 1
    assert subprocess.run(["git", "-C", str(repo), "rev-parse", "-q", "--verify", last_good_ref(t)],
                          capture_output=True).returncode != 0                       # nothing tagged in any tree
    with pytest.raises(Conflict, match="no work tree"):
        cps.restore(lg, repo.parent / "out")


def test_a_non_build_task_with_a_tree_checkpoint_still_tags_it(store, repo):  # noqa: F811
    """Control: the normal path is unchanged (a planner run on the project tree checkpointed while RUNNING)."""
    w, cps = world(store, repo)
    t, r = _verified(w, cps, "DESIGN", tree=True)
    lg = cps.tag_last_good(t)
    assert lg.get("tagged", True) is True and lg["run_id"] == r and lg["workspace_commit"]
    assert git(repo, "rev-parse", last_good_ref(t)).strip() == lg["workspace_commit"]


@pytest.mark.parametrize("probe, obligation_set", [
    ("ABSENT", "absent"),
    ("EMPTY", "empty"),
    ("OLDER COPY: the settlement of an earlier run", "older"),
    ("expected obligations, no candidate", "expected"),
    ("candidate field missing", "no-candidate-key"),
])
def test_trust_probes_nothing_to_tag_needs_the_controllers_empty_settlement_of_the_current_run(store, repo, probe,  # noqa: F811
                                                                                            obligation_set):
    w, cps = world(store, repo)
    sets = {"absent": None, "empty": {}, "older": _settled("run_" + "7" * 26),
            "expected": _settled(None, expected=[{"id": "OB-1", "kind": "CRITERION"}]),
            "no-candidate-key": {k: v for k, v in _settled(None).items() if k != "candidate"}}
    t, r = _verified(w, cps, "RESEARCH", bundle_only=True, obligation_set=sets[obligation_set])
    if obligation_set in ("expected", "no-candidate-key"):
        w.put("task", t, "SUCCEEDED", {"obligation_set": {**sets[obligation_set], "run_id": r}})
    with pytest.raises(Conflict):
        cps.tag_last_good(t)
    assert cps.last_good(t) is None, probe


@pytest.mark.parametrize("kind", ["IMPLEMENTATION", "REPAIR"])
def test_trust_probe_forged_settlement_a_build_task_is_never_nothing_to_tag(store, repo, kind):  # noqa: F811
    """ALTERED TOGETHER WITH ITS OWN METADATA: a build task carrying an empty, candidate-less settlement of its own run
    is refused (a genuine tagging failure: retried, parked, escalated), never recorded as NO_WORK_TREE."""
    w, cps = world(store, repo)
    t, r = _verified(w, cps, kind, bundle_only=False)
    with pytest.raises(Conflict):
        cps.tag_last_good(t)
    assert cps.last_good(t) is None


def test_trust_probe_older_run_tree_is_never_tagged_for_a_tree_less_verified_run(store, repo):  # noqa: F811
    """OLDER COPY / Fcore-03: an earlier run's tree checkpoint never stands in for the verified run."""
    w, cps = world(store, repo)
    t = w.task("RUNNING", "RUNNING", lease_token=1, kind="DESIGN")
    old = w.get("task", t).data["current_run_id"]
    cps.write(run_id=old, context_bundle_digest=CTX)
    w.put("execution_run", old, "FAILED", {})
    new = "run_" + "8" * 26
    w.put("execution_run", new, "COMPLETED", {"task_id": t, "fencing_token": 2})
    w.put("task", t, "SUCCEEDED", {"current_run_id": new, "obligation_set": _settled(new)})
    lg = cps.tag_last_good(t)
    assert lg["tagged"] is False and lg["run_id"] == new and lg["workspace_commit"] is None


def test_alternate_path_regression_restart_from_an_untagged_last_good(store, repo):  # noqa: F811
    """A REGRESSION repair of a tree-less task restarts from its own last checkpoint (no tree to restore); an untagged
    record on a BUILD task cannot come from tag_last_good, so the restart refuses it (fail closed)."""
    from asmh.core.transitions import ReadView
    from asmh.sched.task_effects import _last_good_after_regression
    w, cps = world(store, repo)
    t, r = _verified(w, cps, "RESEARCH", bundle_only=True)
    cps.tag_last_good(t)
    diag = {"current_diagnosis": {"result": {"recovery_class": "REGRESSION"}}}
    w.put("task", t, "READY", diag)
    with store.read() as u:
        assert _last_good_after_regression(ReadView(u), u.projections.get("task", t)) is None
    impl = k5_task(kind="IMPLEMENTATION")                     # forged: an untagged build task (a K5 one: FR-DT-01)
    w.put("task", t, "READY", {"kind": "IMPLEMENTATION", **{k: impl[k] for k in ("authorization_basis",
                                                                              "requirement_refs",
                                                                              "acceptance_criteria_refs")}})
    with store.read() as u, pytest.raises(Conflict, match="fail closed"):
        _last_good_after_regression(ReadView(u), u.projections.get("task", t))


# ------------------------------------------------------------------------------------------- composed plane (outbox)
@pytest.fixture
def p():
    clk = IF.Clock()
    plat = IF.Platform(InMemoryStateStore(max_outbox_attempts=3, clock=clk.dt), clock=clk)
    IF.to_implementation(plat)
    return plat


def _force(p, machine, eid, state, **data):
    cur = p.proj(machine, eid)
    with p.store.transaction() as u:
        u.projections.put(replace(cur, state=state, data={**thaw(cur.data), **data}))


def _tag_row(p, tid):
    """The T12 outbox row of checkpoint.tag_last_good for `tid` (as T12 records it)."""
    p.eng.put_record("fixture_note", new_id("art"), {"n": tid}, project_id=p.prj, actor=SVC, idempotency_key=tid,
                     then=lambda ctx: ctx.outbox("checkpoint.tag_last_good",
                                                 {"machine": "task", "entity_id": tid, "transition_id": "T12",
                                                  "arg": None}))


def _drain(p, rounds=6):
    for _ in range(rounds):
        p.cp.dispatcher.dispatch_once()
        p.clock.advance(seconds=600)


def _row(p):
    with p.store.read() as u:
        (row,) = [i for i in u.outbox.items() if i.effect == "checkpoint.tag_last_good"]
    return row


def _escalations(p):
    with p.store.read() as u:
        return [a for a in u.projections.list("approval") if a.data.get("project_id") == p.prj
                and a.data.get("kind") == "ESCALATION"]


def test_the_composed_dispatcher_completes_a_tree_less_tag_without_parking_or_holding(p):
    """Pre-fix: the row was retried to PARKED and B7 held the project with an owner ESCALATION (cp20 drill, real runs
    41-43)."""
    read_only = p.task_of("DISCOVERY")                # an expert wrote the research here (phase 2), so that task had no run
    run = read_only.data["current_run_id"]
    _force(p, "execution_run", run, "COMPLETED")
    _force(p, "task", read_only.entity_id, "SUCCEEDED", obligation_set=_settled(run))
    _tag_row(p, read_only.entity_id)
    _drain(p)
    row = _row(p)
    assert row.state == "DONE" and row.attempts == 0, (row.state, row.attempts, row.last_error)
    assert not _escalations(p) and not p.proj("project", p.prj).data.get("on_hold")
    assert p.cp.checkpoints.last_good(read_only.entity_id)["outcome"] == "NO_WORK_TREE"


def test_a_genuine_tagging_failure_still_parks_and_escalates(p):
    """B7 unchanged: a build task whose verified candidate resolves in no work tree parks and escalates once."""
    impl = p.task_of("IMPLEMENTATION")
    run = new_id("run")
    p.eng.create("execution_run", run, project_id=p.prj, actor=SVC, idempotency_key="r",
                 data=k5_run(impl.entity_id, **{"project_id": p.prj, "task_id": impl.entity_id}))
    _force(p, "execution_run", run, "COMPLETED")
    _force(p, "task", impl.entity_id, "SUCCEEDED", current_run_id=run,
           obligation_set=_settled(run, candidate=IF.C2, expected=[{"id": "OB-1"}]))
    _tag_row(p, impl.entity_id)
    _drain(p)
    row = _row(p)
    assert row.state == "PARKED" and row.attempts == 3 and "fail closed" in row.last_error
    assert len(_escalations(p)) == 1 and p.proj("project", p.prj).data.get("on_hold")
    assert p.cp.checkpoints.last_good(impl.entity_id) is None


# ------------------------------------------------------------------------------------------- build run, no live checkpoint
def _commit(ws, text):
    (ws / "app.py").write_text(text)
    subprocess.run(["git", "-C", str(ws), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(ws), "-c", "user.email=t@x.invalid", "-c", "user.name=t", "commit", "-qm", text],
                   check=True, capture_output=True)
    return subprocess.run(["git", "-C", str(ws), "rev-parse", "HEAD"], check=True, capture_output=True,
                          text=True).stdout.strip()


def test_a_build_run_that_ended_between_two_checkpoint_rounds_gets_its_candidate_tagged(evidence, tmp_path):  # noqa: F811
    """The plane locates the verified build run's work tree through ``run_work_tree_of`` (what PiTrial.bind composes:
    the trial's run_workspace_path) and the run's start context (record:run_context, RequestBuilder's started port).
    Pre-fix: Conflict 'no workspace of run ... holds the verified candidate' (the plane's checkpoint writer only knew
    ``workspace_of``, which no production composition sets)."""
    from asmh.adapters.runflow import record_run_context
    ws = IF._workspace(tmp_path)
    trees = {}
    p = Platform(InMemoryStateStore(), evidence=evidence, run_work_tree_of=lambda rid: trees.get(rid))
    _, impl = IF.to_implementation(p)
    p.tick()
    tok = IF.run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    trees[run] = ws
    record_run_context(p.eng)(run, {"task_id": impl, "mode": "START",
                                    "context_bundle": {"ref": "ctx/1", "digest": "sha256:" + "d" * 64}})
    cand = _commit(ws, "verified\n")                           # no RUN checkpoint was written while it ran
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    IF.verify(p, impl, "PASS", candidate=cand)
    evidence.current[p.prj]["commit"] = cand
    p.fire("task", impl, "T12", VERIFIER)
    lg = p.cp.checkpoints.tag_last_good(impl)
    assert lg["workspace_commit"] == cand and lg["run_id"] == run and lg["candidate"] == cand
    assert git(ws, "rev-parse", last_good_ref(impl)).strip() == cand
    trees.clear()                                              # the locator no longer knows the run: nothing else
    assert p.cp.checkpoints.tag_last_good(impl) == lg          # the recorded candidate checkpoint is reused


def test_the_pi_trial_gives_the_plane_its_run_work_tree_locator(trial):  # noqa: F811
    """PiTrial.bind composes the plane's ``run_work_tree_of`` from the trial's run_workspace_path (the host tree a run's
    adapter mounts; None for a store-profile run). Pre-fix: None (the plane could not locate a build run's tree)."""
    t, cp, _model = trial
    assert cp.run_work_tree_of is not None and cp.run_work_tree_of == t.run_workspace_path
    assert cp._run_tree_of_run({"task_id": "x"}) is None                 # no run id: nothing located

