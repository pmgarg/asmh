"""Checkpoint 22 full review, area core (asmh/core, asmh/sched): regression tests for Fcore-01..05 and Fcore-07
(Fcore-06 is tests/dev/test_structural_conformance.py::test_str08_every_use_of_granted_is_registered).

Each test asserts the CORRECT behaviour; each failed on the unfixed code (078be72) for the reason in its docstring."""
from __future__ import annotations

import os
import sqlite3
import subprocess
from contextlib import contextmanager

import pytest

from asmh.core.api import (Conflict, InMemoryStateStore, PolicyDenied, SqliteStateStore, Unavailable,
                           budget_account, recover)
from asmh.core.transitions import ReadView
from asmh.sched.leases import lease_of
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (fixtures)
from tests.dev.test_integration_flow import (C1, RUNTIME, SVC, VERIFIER, Platform, _workspace, build_item,
                                             evidence, run_task, to_implementation, to_planning, verify)  # noqa: F401

from tests.dev.test_production_runner import conducted  # noqa: F401 (fixture)
from tests.dev.test_trial_results import p  # noqa: F401 (fixture: the protocol)

KEY = b"k" * 32


def _truncate_tail(path, keep_until):
    """An attacker with write access to the store file: drop the append-only trigger and cut the log's tail."""
    c = sqlite3.connect(path)
    c.execute("DROP TRIGGER events_no_delete")
    c.execute("DELETE FROM events WHERE seq > ?", (keep_until,))
    c.commit()
    c.close()


# ------------------------------------------------------------------------------------------------ Fcore-01

def test_fcore01_projections_ahead_of_a_truncated_log_send_recovery_read_only(tmp_path):
    """Pre-fix: recover() counted the projections the truncated log no longer explains as stale and rebuilt them,
    reporting chain_ok/writable and deleting an admitted IMPLEMENTATION task (failed: `assert rep.read_only`)."""
    path = tmp_path / "s.db"
    s = SqliteStateStore(path)
    p = Platform(s)
    _, impl = to_implementation(p)
    with s.read() as u:
        head = u.events.last_seq()
    s.close()
    _truncate_tail(path, head - 3)
    s2 = SqliteStateStore(path)
    rep = recover(s2)
    assert rep.read_only and s2.read_only and not rep.rebuilt and rep.ahead
    with s2.read() as u:
        assert u.projections.get("task", impl) is not None          # committed state kept for the human restore
    with pytest.raises(Unavailable):
        Platform(s2, p.clock).cp.start()
    s2.close()


def test_fcore01_signed_log_anchor_detects_a_truncation_the_projections_hide(tmp_path):
    """Truncation that ALSO rolls the projections back (rebuild after the cut) is invisible to the divergence check;
    the control plane's signed log anchor, outside the store, catches it at start. Pre-fix: no LogAnchor existed and
    no production code ever signed a checkpoint (failed at the import)."""
    from asmh.core.api import LogAnchor, rebuild
    path = tmp_path / "state" / "s.db"
    path.parent.mkdir(mode=0o700)
    anchor = LogAnchor(tmp_path / "anchor" / "log-anchor.json", KEY, witness=tmp_path / "witness" / "w.json")
    s = SqliteStateStore(path)
    p = Platform(s, log_anchor=anchor)
    p.cp.start()                                               # recovery before commands (writes the anchor file)
    to_implementation(p)
    anchor.anchor(s)                                           # the nightly job anchors the verified heads
    assert anchor.checkpoints() and oct(os.stat(anchor.path).st_mode & 0o777) == "0o600"
    with s.read() as u:
        head = u.events.last_seq()
    s.close()
    _truncate_tail(path, head - 3)
    s2 = SqliteStateStore(path)
    rebuild(s2)                                                # projections now agree with the cut log
    assert recover(s2).read_only is False                      # without the anchor: undetectable
    s2.close()
    s3 = SqliteStateStore(path)
    with pytest.raises(Unavailable, match="read-only"):
        Platform(s3, p.clock, log_anchor=anchor).cp.start()
    assert s3.read_only
    s3.close()


def test_fcore01_maintenance_registers_chain_anchor_and_consistency_jobs(tmp_path):
    """Pre-fix: maintenance() registered neither the nightly chain verification/anchor nor the C02.3 consistency
    check (failed: `assert {...} <= set(jobs.jobs)`)."""
    from asmh.core.api import LogAnchor
    anchor = LogAnchor(tmp_path / "a" / "a.json", KEY, witness=tmp_path / "w" / "w.json")  # CP22-03: its witness
    p = Platform(InMemoryStateStore(), log_anchor=anchor)
    p.cp.start()                  # CP22-03: the anchor is initialized (first bootstrap) by the start before any event
    to_planning(p)
    jobs = p.cp.maintenance(p.prj)
    assert {"log_anchor", "projection_consistency"} <= set(jobs.jobs)
    out = jobs.run_due()
    assert out["log_anchor"] == "RAN" and out["projection_consistency"] == "RAN", out
    assert anchor.checkpoints()


# ------------------------------------------------------------------------------------------------ Fcore-02

def test_fcore02_plane_start_settles_a_crashed_calls_reservation_and_trial_spend_counts_it(tmp_path):
    """Pre-fix: no production start path ran the recovery manager; the reservation stayed RESERVED and trial_state
    reported model_usd 0 (failed: AttributeError 'start' on the composed ControlPlane)."""
    from asmh.evals.results import trial_state
    path = tmp_path / "s.db"
    s = SqliteStateStore(path)
    p = Platform(s)
    _, impl = to_implementation(p)
    p.tick()
    run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    p.cp.budget.reserve_or_suspend(run, {"tokens": 500, "cost_usd": 0.05}, purpose="model", idempotency_key="call-1")
    st = trial_state(p.cp, p.prj)
    assert st["open_reservations"] and st["model_usd"] == 0      # in flight: not booked, and named as open
    s.close()                                                    # crash during the provider call
    s2 = SqliteStateStore(path)
    q = Platform(s2, p.clock)
    q.prj = p.prj
    out = q.cp.start()
    assert out.budget_settled and not out.read_only and q.cp.recovery_problems() == [
        "no signed event-log anchor is composed (LLD C02.1: log truncation undetectable)",
        "the state store's placement outside every sandbox root was not audited (FR-CP-03)"]
    assert q.cp.start() is out                                   # once per plane object: never re-settles live calls
    with s2.read() as u:
        acc = budget_account(ReadView(u), "project", p.prj)
    assert acc["spent"]["cost_usd"] == 0.05 and acc["reserved"]["cost_usd"] == 0
    st = trial_state(q.cp, p.prj)
    assert st["model_usd"] == 0.05 and st["recovered_usd"] == 0.05 and st["open_reservations"] == []
    s2.close()


def test_fcore02_qualified_runner_refuses_a_plane_whose_recovery_has_not_run_or_left_problems(p, conducted):  # noqa: F811
    """Pre-fix: QualifiedTrialRunner.run went to the conductor on whatever plane it was given (failed: no
    PolicyDenied, the trial started and its project was created)."""
    from tests.dev.test_production_runner import World, _f
    w = World(p)
    trial = _f(w)["trial_id"]
    w.cp.recovery_problems = lambda: ["the control plane's C02.7 recovery has not run in this process"]
    with pytest.raises(PolicyDenied, match="C02.7"):
        w.runner.run(trial)
    assert w.created == [] and trial not in w.reg.entries          # no start line, no project, no spend
    del w.cp.start
    with pytest.raises(PolicyDenied, match="start-up recovery"):
        w.runner.run(trial)


def test_fcore02_runner_starts_the_plane_before_the_trial(p, conducted):  # noqa: F811
    """Pre-fix: the runner never asked the plane to recover (failed: `w.started == 1`)."""
    from tests.dev.test_production_runner import World, _f
    w = World(p)
    trial = _f(w)["trial_id"]
    w.runner.run(trial)
    assert w.started == 1 and w.reg.entries[trial].outcome == "DONE"


# ------------------------------------------------------------------------------------------------ Fcore-03

def _commit(ws, text):
    (ws / "app.py").write_text(text)
    subprocess.run(["git", "-C", str(ws), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(ws), "-c", "user.email=t@x.invalid", "-c", "user.name=t", "commit", "-qm", text],
                   check=True, capture_output=True)
    return subprocess.run(["git", "-C", str(ws), "rev-parse", "HEAD"], check=True, capture_output=True,
                          text=True).stdout.strip()


def _failed_then_verified(p, ws, evidence, candidate2):  # noqa: F811
    from asmh.verify.recovery import FailureFacts
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run1 = p.proj("task", impl).data["current_run_id"]
    (ws / "app.py").write_text("BROKEN attempt 1\n")
    p.cp.checkpoints.write(run_id=run1, context_bundle_digest="sha256:" + "a" * 64)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "FAIL")
    p.report_defect(impl)
    p.fire("task", impl, "T13", VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    p.controller_record(impl, last_failure={"attempt": 1, "candidate": C1, "observed": ["TEST_FAILED"]})
    p.book.record(FailureFacts(impl, 1, C1, ("TEST_FAILED",)))
    p.fire("task", impl, "T14", SVC)
    p.tick()
    tok = run_task(p, impl)
    run2 = p.proj("task", impl).data["current_run_id"]
    p.cp.checkpoints.write(run_id=run2, context_bundle_digest="sha256:" + "b" * 64)   # early, before the fix
    cand = candidate2(ws)                                         # the run's result, after its last checkpoint
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "PASS", candidate=cand)
    evidence.current[p.prj]["commit"] = cand
    p.fire("task", impl, "T12", VERIFIER)
    assert p.state("task", impl) == "SUCCEEDED"
    return impl, run1, run2, cand


def test_fcore03_last_good_is_the_verified_candidate_of_the_verified_run(evidence, tmp_path):  # noqa: F811
    """Pre-fix: last-good was the FAILED attempt's checkpoint (another run's, by fallback) or the verified run's
    stale periodic one; restoring it gave 'BROKEN attempt 1' (failed: `lg["workspace_commit"] == cand`)."""
    ws = _workspace(tmp_path)
    p = Platform(InMemoryStateStore(), evidence=evidence, workspace_of=lambda run: ws)
    impl, run1, run2, cand = _failed_then_verified(p, ws, evidence, lambda w: _commit(w, "FIXED attempt 2\n"))
    lg = p.cp.checkpoints.tag_last_good(impl)
    assert lg["workspace_commit"] == cand                         # the tree that was verified, nothing else
    assert lg["run_id"] == run2 and lg["candidate"] == cand
    with p.store.read() as u:
        cp = [dict(x.data) for x in u.projections.list("record:checkpoint")
              if x.data.get("run_id") == run2 and x.data.get("seq") == lg["seq"]][0]
    out = tmp_path / "restored"
    p.cp.checkpoints.restore(cp, out)
    assert (out / "app.py").read_text() == "FIXED attempt 2\n"
    assert p.cp.checkpoints.tag_last_good(impl) == lg                # idempotent re-dispatch


def test_fcore03_an_unresolvable_candidate_tags_nothing_rather_than_another_tree(evidence, tmp_path):  # noqa: F811
    """Pre-fix: tagged the failed run's checkpoint (failed: no Conflict raised)."""
    ws = _workspace(tmp_path)
    p = Platform(InMemoryStateStore(), evidence=evidence, workspace_of=lambda run: ws)
    impl, *_ = _failed_then_verified(p, ws, evidence, lambda w: "c2" * 20)
    with pytest.raises(Conflict, match="fail closed"):
        p.cp.checkpoints.tag_last_good(impl)
    assert p.cp.checkpoints.last_good(impl) is None


# ------------------------------------------------------------------------------------------------ Fcore-04

def test_fcore04_a_retried_task_graph_replays_its_original_answer():
    """Pre-fix: the identical retry was re-planned against its own commit and refused (failed: Rejected raised)."""
    from asmh.sched.admission import PlannerAdmission
    p = Platform(InMemoryStateStore())
    rid, planner = to_planning(p)
    tok = lease_of(planner.data).token
    body = {"objectives": ["o1"], "add_tasks": [build_item(rid)], "remove_task_ids": []}
    adm = PlannerAdmission(p.eng, p.leases)
    first = adm.submit(planner.entity_id, tok, body, idempotency_key="g1")
    n = len(p.tasks())
    assert adm.submit(planner.entity_id, tok, body, idempotency_key="g1") == first and len(p.tasks()) == n
    other = {**body, "objectives": ["o2"], "add_tasks": [dict(build_item(rid), objective="o2")]}
    with pytest.raises(Conflict, match="different request"):
        adm.submit(planner.entity_id, tok, other, idempotency_key="g1")


def test_fcore04_pipeline_retry_after_commit_is_accepted_with_the_same_tasks(monkeypatch):
    """Pre-fix: the retry of a committed proposal whose ack was lost was answered REJECTED (failed: status)."""
    import asmh.req.coverage as cov
    monkeypatch.setattr(cov, "REQUEST_COVERAGE", False)
    from tests.dev.test_proposals import World, graph, live_run, pipeline, proposal
    w = World(InMemoryStateStore())
    run = live_run(w)
    prop = proposal(run, "task_graph.update", graph(w, "a", "b"))
    before = set(w.tasks())
    first = pipeline(w).accept(run, prop)
    created = set(w.tasks()) - before
    retry = pipeline(w).accept(run, prop)
    assert first["status"] == "ACCEPTED" and len(created) == 2
    assert retry["status"] == "ACCEPTED" and retry["committed"]["id"] == first["committed"]["id"]
    assert set(w.tasks()) - before == created


# ------------------------------------------------------------------------------------------------ Fcore-05

def _slow_commits(monkeypatch, p, seconds):
    """Time passes while the committing transaction waits for the write lock (a slow planner read, the K6 call)."""
    real = p.store.transaction

    @contextmanager
    def late():
        p.clock.advance(seconds=seconds)
        with real() as u:
            yield u
    monkeypatch.setattr(p.store, "transaction", late)


def test_fcore05_a_task_graph_is_not_committed_after_the_planner_lease_expired(monkeypatch):
    """Pre-fix: the lease was checked in a read before planning; the graph committed half a second after expiry
    (failed: no Conflict, the task was PENDING)."""
    from asmh.sched.admission import PlannerAdmission
    p = Platform(InMemoryStateStore())
    rid, planner = to_planning(p)
    tok, exp = lease_of(planner.data).token, planner.data["lease_expires"]
    p.clock.at = p.clock.at.fromtimestamp(exp - 0.5, p.clock.at.tzinfo)
    n = len(p.tasks())
    _slow_commits(monkeypatch, p, 1)
    with pytest.raises(Conflict, match="expired"):
        PlannerAdmission(p.eng, p.leases).submit(planner.entity_id, tok, {
            "objectives": ["o1"], "add_tasks": [build_item(rid)], "remove_task_ids": []}, idempotency_key="late")
    assert len(p.tasks()) == n


def test_fcore05_a_heartbeat_never_renews_a_lease_that_expired_before_its_commit(monkeypatch):
    """Pre-fix: renew() checked in one read and wrote in another; an expired lease got 300 s more
    (failed: no Conflict)."""
    p = Platform(InMemoryStateStore())
    rid, planner = to_planning(p)
    tok, exp = lease_of(planner.data).token, planner.data["lease_expires"]
    p.clock.at = p.clock.at.fromtimestamp(exp - 0.001, p.clock.at.tzinfo)
    _slow_commits(monkeypatch, p, 5)
    with pytest.raises(Conflict, match="expired"):
        p.leases.renew(planner.entity_id, tok)
    monkeypatch.undo()
    assert p.proj("task", planner.entity_id).data["lease_expires"] == exp
    with pytest.raises(Conflict, match="expired"):
        p.leases.lease_live(planner.entity_id, tok)


def test_fcore05_a_live_heartbeat_still_renews():
    p = Platform(InMemoryStateStore())
    rid, planner = to_planning(p)
    tok = lease_of(planner.data).token
    p.clock.advance(seconds=10)
    view = p.leases.renew(planner.entity_id, tok)
    assert view.expires == pytest.approx(p.clock.ts() + p.leases.ttl)


# ------------------------------------------------------------------------------------------------ Fcore-07

def test_fcore07_a_plane_refuses_a_state_store_inside_a_sandbox_root(tmp_path):
    """Pre-fix: ControlPlane(sandbox_roots=...) never audited its own store and accepted writes to a world-writable
    log inside a sandbox root (failed: no PolicyDenied)."""
    from asmh.sched.composition import ControlPlane
    from tests.dev.test_integration_flow import DIRECTORY, Clock
    root = tmp_path / "sandboxes"
    (root / "run-1").mkdir(parents=True)
    path = root / "run-1" / "state.db"
    store = SqliteStateStore(path)
    os.chmod(path, 0o666)
    with pytest.raises(PolicyDenied, match="FR-CP-03"):
        ControlPlane(store, DIRECTORY, Clock(), sandbox_roots=(str(root),))
    store.close()


def test_fcore07_a_safely_placed_store_and_anchor_are_audited_and_reported(tmp_path):
    from asmh.core.api import LogAnchor
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    s = SqliteStateStore(state / "s.db")
    p = Platform(s, sandbox_roots=(str(tmp_path / "sandboxes"),),
                 log_anchor=LogAnchor(state / "anchor.json", KEY, witness=tmp_path / "witness" / "w.json"))
    assert p.cp.recovery_problems() == ["the control plane's C02.7 recovery has not run in this process "
                                        "(ControlPlane.start)"]
    p.cp.start()
    assert p.cp.recovery_problems() == []
    with pytest.raises(PolicyDenied, match="anchor"):
        Platform(s, sandbox_roots=(str(tmp_path / "sandboxes"),),
                 log_anchor=LogAnchor(tmp_path / "sandboxes" / "anchor.json", KEY,
                                      witness=tmp_path / "witness" / "w.json"))
    s.close()


# ------------------------------------------------------------------------------------------------ Fcore-04 (equivalents)

def test_fcore04_equivalent_a_retried_design_compilation_replays_its_record(monkeypatch):
    """Equivalent defect: the retry of a committed design compilation whose ack was lost was refused as a reused key
    at a stale version (failed pre-fix: status REJECTED)."""
    import asmh.req.coverage as cov
    monkeypatch.setattr(cov, "REQUEST_COVERAGE", False)
    from tests.dev.test_proposals import World, compilation, live_run, pipeline, proposal
    wd = World(InMemoryStateStore(), planner_kind="DESIGN")
    run = live_run(wd)
    prop = proposal(run, "design_compilation.submit", {"compilation": compilation(wd.prj, wd)})
    first = pipeline(wd).accept(run, prop)
    retry = pipeline(wd).accept(run, prop)
    assert first["status"] == "ACCEPTED" and retry["status"] == "ACCEPTED", retry
    assert retry["committed"] == first["committed"]


def test_fcore04_equivalent_a_retried_adr_draft_stores_one_adr(monkeypatch):
    """Equivalent defect: adr.draft minted a fresh ADR id per attempt, so a retried proposal stored a second ADR
    (failed pre-fix: two ADR records)."""
    import json
    import asmh.req.coverage as cov
    monkeypatch.setattr(cov, "REQUEST_COVERAGE", False)
    import asmh.sched.design_stage as DS
    from tests.dev.test_proposals import EX, World, live_run, pipeline, proposal
    wd = World(InMemoryStateStore(), planner_kind="DESIGN")
    run = live_run(wd)
    led = json.loads((EX / "artifacts/claim-ledger/valid-full.json").read_text())
    led["project_id"] = wd.prj
    led["claims"] = [dict(led["claims"][0], id="CLM-1", status="SUPPORTED")]
    stored = DS.put_artifact(wd.eng, DS.CLAIM_LEDGER, led, project_id=wd.prj, actor={"id": "erin", "kind": "human"},
                             idempotency_key="ledger")
    body = json.loads((EX / "proposals/adr-draft/valid-min.json").read_text())
    body["options"] = [dict(body["options"][0], name="sqlite", evidence_claims=["CLM-1"]),
                       dict(body["options"][1], name="postgres")]
    body.update(choice="sqlite", evidence_refs=[{"id": stored.entity_id, "version": stored.version}])
    prop = proposal(run, "adr.draft", body)
    first = pipeline(wd).accept(run, prop)
    retry = pipeline(wd).accept(run, prop)
    assert first["status"] == retry["status"] == "ACCEPTED" and retry["committed"]["id"] == first["committed"]["id"]
    with wd.store.read() as u:
        assert len(list(u.projections.list(f"record:{DS.ADR}"))) == 1
