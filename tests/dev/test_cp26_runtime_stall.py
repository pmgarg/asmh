"""CP25-05 (checkpoint 25 independent review, P1): the real-runtime trial intermittently ended STALLED.

CI run 50614928936 attempt 1 (candidate 42414e5), shard 0, tests/dev/test_trial_runtime.py::test_trial_on_the_real_
runtime_reaches_a_verified_increment_with_no_stand_ins: ('STALLED', 'IMPLEMENTATION', [..., <IMPLEMENTATION task>
'VERIFYING'}, {'worker': 'integration', 'report': 'WAITING task tsk_01MA9KSV... is RUNNING, not SUCCEEDED'}]) with
three BrokenPipeError tracebacks from asmh/adapters/pi/channel.py do_POST (`self.wfile.write`) in the captured stderr.

Root cause (reproduced below without a container): the run channel's state-changing requests (heartbeat, proposals,
result) take the plane's mutation lock (SerializedRunEndpoints), which the conductor holds for every actor's turn. A
request that waits for it longer than the shim's timeout is abandoned by the client (the server's late reply then
breaks the pipe: the three tracebacks are the three deliveries of one request) and is applied when the conductor
lets the lock go, i.e. right AFTER the round. The conductor measured the round's progress before that commit and read
"no live run" after it: the run's result (R12 + T06, task VERIFYING, verification enqueued in the outbox) landed in
between, so a trial whose next round would have dispatched the verification was classified STALLED. The integration
worker's report (RUNNING) is from inside the round, the blocker (VERIFYING) from after it.

The equivalent class, also reproduced here: a task whose run is invisible to `live_runs()` and to `pending_retries()`
while the scheduler still holds its lease (a channel that closed before the handoff leaves the run NEGOTIATING): the
conductor ended STALLED at once instead of waiting (bounded) for the lease to expire and the reaper to reclaim it
(R14 + T05/T08, the retry policy of LLD C03.3), and a lost run whose expired lease nothing reclaims ended STALLED (or
waited out the wall limit) instead of INFRASTRUCTURE_FAILURE.

Each channel-close point is driven by a stand-in runtime behind the conductor's launcher port (the runtime is the
only double; the plane, its lease manager, reaper job, scheduler and recovery are the production composition)."""
from __future__ import annotations

import math

import pytest

from asmh.core.api import InMemoryStateStore
from asmh.evals.conductor import Conductor
from asmh.sched.leases import EXPIRY_LIMIT, LEASE_TTL, lease_of
from asmh.sched.maintenance import MaintenanceJobs
from asmh.verify.api import FailureFacts
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import RUNTIME, SVC, VERIFIER, Clock, Platform, evidence, run_task, standin_start, to_implementation, verify  # noqa: F401

POLL = 30.0


def _plane(**kw):
    """The plane with ONE live agent task (the build task, LEASED, its run REQUESTED); the fixture's earlier stage
    tasks are cancelled (R16 + T19) so that nothing else keeps the project busy."""
    clock = Clock()
    p = Platform(InMemoryStateStore(clock=clock.dt), clock, **kw)
    _, impl = to_implementation(p)
    p.tick()
    with p.store.read() as u:
        others = [t.data["current_run_id"] for t in u.projections.list("task")
                  if t.entity_id != impl and t.data.get("current_run_id")]            # phase 2: a stage may open a task that never ran
    for rid in others:
        p.fire("execution_run", rid, "R16", SVC)
    assert p.state("task", impl) == "LEASED"
    return p, impl, clock


class LossyRuntime:
    """The conductor's launcher port over a stand-in runtime whose channel closes at a chosen point, one mode per
    attempt (the last mode repeats):

    * ``before_handoff``: R01 (negotiation started), then the channel closes: no start ack, the run stays NEGOTIATING;
    * ``between_heartbeats``: started (R01, R03, R04 + T04), one heartbeat (lease renewed), then silence;
    * ``before_result``: started, heartbeats, then the result delivery fails (nothing reaches the plane);
    * ``complete``: started, then the result (R12 + T06: the task moves to VERIFYING)."""

    def __init__(self, p, modes):
        self.p, self.modes, self.launched = p, list(modes), []

    def launch_all(self, project_id):
        with self.p.store.read() as u:
            runs = sorted(r.entity_id for r in u.projections.list("execution_run")
                          if r.state == "REQUESTED" and r.data.get("project_id") == project_id)
        for rid in runs:
            mode = self.modes[min(len(self.launched), len(self.modes) - 1)]
            self.launched.append((rid, mode))
            task = self.p.proj("execution_run", rid).data["task_id"]
            tok = lease_of(self.p.proj("task", task).data).token
            self.p.fire("execution_run", rid, "R01", RUNTIME)
            if mode == "before_handoff":
                continue
            standin_start(self.p, rid)        # owner decision 4: what the runtime path records of the start
            self.p.fire("execution_run", rid, "R03", RUNTIME)
            self.p.fire("task", task, "T04", RUNTIME, token=tok)
            if mode in ("between_heartbeats", "before_result"):
                self.p.leases.renew(task, tok)
                if mode == "before_result":
                    self.p.leases.renew(task, tok)
                continue
            self.p.fire("execution_run", rid, "R12", RUNTIME, token=tok)
        return runs


class Nobody:
    """The human port: nobody answers (an escalation stays open)."""
    def decide(self, approval):
        return None


def _conductor(p, clock, waits, **kw):
    def wait(s):
        waits.append(s)
        clock.advance(seconds=s)
    return Conductor(p.cp, p.prj, human=Nobody(), wait=wait, wall_limit_s=10 ** 6,
                     **{"max_rounds": 200, "poll_s": POLL, **kw})


def _runs_of(p, task):
    with p.store.read() as u:
        return sorted(((r.entity_id, r.state) for r in u.projections.list("execution_run")
                       if r.data.get("task_id") == task), key=lambda x: x[0])


BOUND = math.ceil(LEASE_TTL / POLL) + 2          # waits per lost attempt: one lease TTL of plane time, then a round


# ---------------------------------------------------------------------------- the CI failure, deterministically

def test_a_result_committed_right_after_the_round_is_progress_not_a_stall():
    """The CI run's sequence: the build run's result waits for the plane lock during the round and is committed the
    moment the round lets it go, before the conductor reads `live_runs()`. Before the fix: STALLED in that round,
    the task VERIFYING and the verification worker never given a turn on it. Now the commit is seen as progress and
    the next round runs: the verification worker (a stand-in for D's, which takes a VERIFYING build task) acts."""
    p, impl, clock = _plane()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    waits: list[float] = []
    taken: list[str] = []

    def verification(project_id):
        if p.state("task", impl) != "VERIFYING" or taken:
            return []
        p.controller_record(impl, verification_started=True)          # committed state: progress
        taken.append(impl)
        return [f"verifying {impl}"]
    c = _conductor(p, clock, waits, max_rounds=12, workers={"verification": verification})
    inner, seen = c.round, {}

    def round_then_channel(rec):
        moved = inner(rec)
        if not seen and not moved:             # a quiet round with the run live: the result arrives now
            p.fire("execution_run", run, "R12", RUNTIME, token=tok)
            seen.update(round=rec.rounds, task=p.state("task", impl))
        return moved
    c.round = round_then_channel
    rec = c.run()
    assert seen.get("task") == "VERIFYING", seen
    late_round = seen["round"]
    # CP25-05 negative: the outcome is never decided on a state that changed after the round measured progress
    assert rec.rounds > late_round and taken == [impl], (rec.outcome, rec.rounds, late_round, rec.blockers)
    assert {"round": late_round + 1, "actor": "verification", "action": f"verifying {impl}"} in rec.actions
    assert p.proj("task", impl).data.get("verification_started") is True


@pytest.mark.parametrize("moment", ["before", "after"])
def test_a_result_committed_beside_the_checkpoints_turn_is_progress_not_its_bookkeeping(moment):
    """CI run 52888144159 (31 December): the same end, STALLED with the task VERIFYING, by another door. The checkpoints of live runs are no
    progress, so what their turn commits is taken off the round's progress. It was counted from outside the turn: a result that waited for the
    plane lock and got it right before or right after that turn was taken off too, and nothing later saw it."""
    p, impl, clock = _plane()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    c = _conductor(p, clock, [], max_rounds=12)
    turn, seen, quiet = c._turn, {}, []

    def result():
        if quiet and not seen:
            p.fire("execution_run", run, "R12", RUNTIME, token=tok)
            seen["round"] = quiet[0]

    def beside(rec, actor, fn, **kw):
        quiet[:] = [rec.rounds] if actor == "checkpoints" and rec.rounds > 1 else []          # the first round makes the first checkpoint
        if moment == "before":
            result()
        turn(rec, actor, fn, **kw)
        if moment == "after":
            result()
    c._turn = beside
    rec = c.run()
    assert p.state("task", impl) == "VERIFYING" and seen["round"] > 1
    assert rec.rounds > seen["round"], (rec.outcome, rec.rounds, seen, rec.blockers)          # the round after it was given


def test_positive_control_a_result_that_arrives_while_the_conductor_waits_is_unaffected():
    """The normal path: the result lands while the conductor waits on its live run (outside any round)."""
    p, impl, clock = _plane()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    waits: list[float] = []
    c = _conductor(p, clock, waits, max_rounds=12)
    inner = c.wait

    def wait(s):
        inner(s)
        if p.state("execution_run", run) == "RUNNING":
            p.fire("execution_run", run, "R12", RUNTIME, token=tok)
    c.wait = wait
    rec = c.run()
    assert p.state("execution_run", run) == "COMPLETED" and p.state("task", impl) == "VERIFYING"
    assert len(waits) == 1 and rec.rounds >= 2, (waits, rec.rounds)   # CP25-05 positive: result during the wait


def test_the_conductors_own_limit_bookkeeping_is_not_a_late_commit():
    """A durable-limits trial commits its trial_limits record between rounds; that is not progress: a plane where
    nothing can move still ends with a reason, never at the round limit."""
    p, impl, clock = _plane()
    p.fire("execution_run", p.proj("task", impl).data["current_run_id"], "R16", SVC)     # nothing left to run
    rec = _conductor(p, clock, [], durable_limits=True, max_rounds=40).run()
    assert rec.outcome == "STALLED" and rec.rounds < 40, (rec.outcome, rec.rounds)


# ---------------------------------------------------------------------------- channel close at each point

def test_a_channel_closed_before_the_handoff_waits_for_the_lease_and_the_task_is_retried():
    """Before the fix the NEGOTIATING run was neither live nor a retry backoff: STALLED in round 1 with the lease
    still held. Now the conductor waits (bounded by the lease) until the reaper expires it (R14 + T05: expiry counted,
    lease revoked), the scheduler leases the task again with a higher fencing token and the retry delivers."""
    p, impl, clock = _plane()
    tok0 = lease_of(p.proj("task", impl).data).token
    rt = LossyRuntime(p, ["before_handoff", "complete"])
    waits: list[float] = []
    rec = _conductor(p, clock, waits, launcher=rt).run()
    runs = _runs_of(p, impl)
    t = p.proj("task", impl)
    # CP25-05 negative: a run lost before the handoff is reclaimed through its lease, never reported as a stall
    assert [m for _, m in rt.launched] == ["before_handoff", "complete"], (rec.outcome, rec.blockers, runs)
    assert sorted(s for _, s in runs) == ["COMPLETED", "EXPIRED"] and t.state == "VERIFYING", runs
    assert lease_of(t.data).expiries == 1 and lease_of(t.data).token == tok0 + 1
    assert 0 < len(waits) <= BOUND, waits                                    # bounded by one lease TTL


def test_a_held_lease_is_waited_for_in_steps_that_fit_the_round_budget_of_a_fast_poll():
    """The Pi trial composes poll_s 0.5 with 400 rounds: one poll per round would need 600 rounds to reach a 300 s
    lease expiry. A wait for a held lease alone steps toward the expiry (up to 10 polls per round), so the reaper
    reclaims it and the retry runs well within the budget."""
    p, impl, clock = _plane()
    rt = LossyRuntime(p, ["before_handoff", "complete"])
    waits: list[float] = []
    rec = _conductor(p, clock, waits, launcher=rt, poll_s=0.5, max_rounds=100).run()
    assert sorted(s for _, s in _runs_of(p, impl)) == ["COMPLETED", "EXPIRED"], (rec.outcome, rec.rounds)
    assert max(waits) <= 5.0 and len(waits) <= math.ceil(LEASE_TTL / 5.0) + 2, waits   # CP25-05 positive: bounded


@pytest.mark.parametrize("mode", ["between_heartbeats", "before_result"])
def test_a_channel_closed_after_the_start_is_reaped_at_lease_expiry_and_retried(mode):
    """The run is RUNNING (live) when its channel closes: the conductor waits on it, the reaper expires it (R14 +
    T08) one TTL after the last heartbeat, and the retry delivers. (Held before the fix too: regression control.)"""
    p, impl, clock = _plane()
    rt = LossyRuntime(p, [mode, "complete"])
    waits: list[float] = []
    rec = _conductor(p, clock, waits, launcher=rt).run()
    runs = _runs_of(p, impl)
    assert sorted(s for _, s in runs) == ["COMPLETED", "EXPIRED"], (rec.outcome, runs)
    assert p.state("task", impl) == "VERIFYING" and lease_of(p.proj("task", impl).data).expiries == 1
    assert 0 < len(waits) <= BOUND, waits                     # CP25-05 positive: retried within one lease TTL


@pytest.mark.parametrize("mode", ["before_handoff", "between_heartbeats"])
def test_a_permanently_lost_runtime_ends_infrastructure_failure_after_the_retry_limit(mode):
    """Every attempt loses its channel: after EXPIRY_LIMIT lease expiries the reaper fails the task terminally (T10,
    INFRA_LIMIT, class INFRASTRUCTURE) and the trial ends INFRASTRUCTURE_FAILURE, never STALLED. Each attempt costs
    at most one lease TTL of waiting."""
    p, impl, clock = _plane()
    rt = LossyRuntime(p, [mode])
    waits: list[float] = []
    rec = _conductor(p, clock, waits, launcher=rt).run()
    t = p.proj("task", impl)
    # CP25-05 negative: retries exhausted is an infrastructure failure, not a stall and not a product failure
    assert rec.outcome == "INFRASTRUCTURE_FAILURE", (rec.outcome, rec.rounds, _runs_of(p, impl), rec.blockers)
    assert t.state == "FAILED_TERMINAL" and t.data.get("last_failure_class") == "INFRASTRUCTURE"
    assert len(rt.launched) == EXPIRY_LIMIT + 1 and len(waits) <= (EXPIRY_LIMIT + 1) * BOUND, (rt.launched, waits)


@pytest.mark.parametrize("mode", ["before_handoff", "between_heartbeats"])
def test_a_lost_run_whose_expired_lease_nothing_reclaims_is_an_infrastructure_failure_not_an_endless_wait(mode):
    """No reaper composed (a plane whose maintenance jobs do not run): the lease expires and nothing reclaims the
    run. Before the fix: STALLED at once (NEGOTIATING) or a wait until the round/wall limit (RUNNING). Now: once a
    whole round has passed after the expiry, INFRASTRUCTURE_FAILURE naming the lost run, after at most one TTL."""
    p, impl, clock = _plane()
    rt = LossyRuntime(p, [mode])
    waits: list[float] = []
    rec = _conductor(p, clock, waits, launcher=rt, jobs=MaintenanceJobs(p.eng, p.prj, clock=clock.ts),
                     max_rounds=60).run()
    run = rt.launched[0][0]
    assert rec.outcome == "INFRASTRUCTURE_FAILURE", (rec.outcome, rec.rounds, rec.blockers)
    assert any(b.get("lost_run") == run for b in rec.blockers), rec.blockers
    assert len(waits) <= BOUND, waits                         # CP25-05 negative: bounded, never an endless wait


# ---------------------------------------------------------------------------- restart recovery

def test_restart_recovery_reclaims_a_run_lost_before_the_handoff_and_the_new_conductor_retries():
    """The conductor process dies with the run NEGOTIATING. (a) Restarted before the lease expired: recovery keeps
    the lease (awaiting_heartbeat) and the new conductor waits for it instead of stalling. (b) Restarted after it
    expired: recovery's reaper expires it (R14 + T05) and the new conductor's launch delivers."""
    p, impl, clock = _plane()
    LossyRuntime(p, ["before_handoff"]).launch_all(p.prj)
    out = p.cp.recovery().start()
    assert impl in out.awaiting_heartbeat and impl not in out.expired
    waits: list[float] = []
    rt = LossyRuntime(p, ["complete"])
    rec = _conductor(p, clock, waits, launcher=rt).run()
    # CP25-05 negative: after a restart a held lease is waited for, never classified STALLED
    assert sorted(s for _, s in _runs_of(p, impl)) == ["COMPLETED", "EXPIRED"], (rec.outcome, rec.blockers)
    assert p.state("task", impl) == "VERIFYING" and len(waits) <= BOUND

    p, impl, clock = _plane()
    LossyRuntime(p, ["before_handoff"]).launch_all(p.prj)
    clock.advance(seconds=LEASE_TTL + 1)                               # the process was down past the lease
    out = p.cp.recovery().start()
    assert out.expired == (impl,) and p.state("task", impl) == "READY"
    rec = _conductor(p, clock, [], launcher=LossyRuntime(p, ["complete"])).run()
    assert sorted(s for _, s in _runs_of(p, impl)) == ["COMPLETED", "EXPIRED"], (rec.outcome, rec.blockers)
    assert p.state("task", impl) == "VERIFYING"                       # CP25-05 positive: recovery then retry


# ---------------------------------------------------------------------------- V-P1A-04: a pause that ends inside a round

@pytest.mark.parametrize("ends", ["between two rounds", "after the scheduler's turn"])
def test_a_retry_pause_is_waited_for_wherever_in_a_round_it_ends(evidence, ends):  # noqa: F811
    """The scheduler's turn comes early in a round. A pause that ended after it, and before the conductor asked whether there is something to
    wait for, was neither used nor waited for: the trial ended STALLED one round before the retry."""
    p, impl, clock = _plane(evidence=evidence)
    tok = run_task(p, impl)
    p.fire("execution_run", p.proj("task", impl).data["current_run_id"], "R12", RUNTIME, token=tok)
    verify(p, impl, "FAIL")
    p.report_defect(impl)
    p.fire("task", impl, "T13", VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    cand = "sha256:" + "c" * 64
    p.controller_record(impl, last_failure={"attempt": 0, "candidate": cand, "observed": ["BUILD_ERROR"]})
    p.book.record(FailureFacts(impl, 0, cand, ("BUILD_ERROR",)))
    waits: list[float] = []
    c = _conductor(p, clock, waits, max_rounds=30, poll_s=40.0)
    asked, quiet = c.pending_retries, []

    def retries():
        left = p.proj("task", impl).data["retry_backoff"]["not_before"] - clock.ts() if p.state("task", impl) == "FAILED_RETRYABLE" else 0
        if left > 0 and ends != "between two rounds":
            clock.advance(seconds=left + 0.01)                   # the rest of the round took that long
        quiet.append(asked())
        return quiet[-1]
    c.pending_retries = retries
    rec = c.run()
    assert [impl] in quiet and p.proj("task", impl).data["attempt"] == 1, (rec.outcome, rec.rounds, quiet, rec.blockers)


@pytest.mark.parametrize("fails", [1, 3])
def test_an_effect_that_failed_and_is_tried_again_later_is_waited_for(fails):
    """The dispatcher tries a failed effect again after a pause of its own. Nothing else moves meanwhile, and no turn says so: the trial ended
    STALLED although the next attempt was seconds away."""
    p, impl, clock = _plane()
    p.fire("task", impl, "T06", RUNTIME, token=run_task(p, impl))
    done: list[str] = []
    handlers = p.cp.dispatcher._handlers
    owner = handlers.get("verification.enqueue", ("C13.controller", None))[0]

    def enqueue(item):
        done.append("failed" if len(done) < fails else "done")
        if done[-1] == "failed":
            raise OSError("the queue does not answer")
    handlers["verification.enqueue"] = (owner, enqueue)
    waits: list[float] = []
    rec = _conductor(p, clock, waits, max_rounds=30).run()
    assert done == ["failed"] * fails + ["done"] and rec.outcome == "STALLED" and len(waits) == fails, (rec.outcome, done, waits)


def test_an_effect_of_another_project_or_without_an_owner_is_no_reason_to_wait():
    p, impl, clock = _plane()
    p.fire("task", impl, "T06", RUNTIME, token=run_task(p, impl))
    p.cp.dispatcher._handlers.pop("verification.enqueue", None)
    c = _conductor(p, clock, [], max_rounds=30)
    assert c.pending_effects() == [] and c.run().outcome == "STALLED"
    p.cp.dispatcher._handlers["verification.enqueue"] = ("C13.controller", lambda item: 1 / 0)
    p.cp.dispatcher.dispatch_once()
    assert len(c.pending_effects()) == 1                                     # positive control
    c.project_id = "prj_other"
    assert c.pending_effects() == []


# ---------------------------------------------------------------------------- the channel side of the CI log

def test_the_ci_log_mechanism_a_request_held_by_the_plane_lock_is_applied_after_the_client_gave_up(tmp_path, capfd):
    """The run's control channel as composed (serve_json, the handler under the plane's PlaneLock as
    SerializedRunEndpoints takes it) while the conductor holds the lock for a turn: each delivery times out at the
    client, the shim sends it again (three deliveries), and all three are applied only when the turn ends, i.e. after
    the round; their late replies break the pipe. That is the three BrokenPipeError tracebacks of the CI log."""
    import time

    from asmh.adapters.pi.channel import serve_json, unix_post
    from asmh.sched.composition import PlaneLock
    lock, applied = PlaneLock(), []

    def handler(path, headers, body):
        with lock:                                     # SerializedRunEndpoints.handle: the result needs the lock
            applied.append(body["delivery"])
        return 202, {"status": "ACCEPTED"}
    sock = tmp_path / "control.sock"
    srv, _ = serve_json(sock, handler)
    try:
        with lock:                                     # the conductor's turn
            for n in range(3):                         # the shim's three deliveries of one result
                with pytest.raises(OSError):
                    unix_post(str(sock), "/v1/runs/run_x/result", {"delivery": n}, timeout=0.3)
            assert applied == []                       # nothing reached the plane during the round
        deadline = time.monotonic() + 10
        while len(applied) < 3 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert sorted(applied) == [0, 1, 2]            # applied after the turn released the lock
        time.sleep(0.3)
    finally:
        srv.shutdown()
        srv.server_close()
    err = capfd.readouterr().err
    assert err.count("BrokenPipeError") == 3, err[-2000:]
