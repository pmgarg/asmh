"""One place says what a research experiment is (asmh.sched.experiments; V-XAC-01, -02, -03; FR-RS-08, LLD C09.9, C09.14 G03): every row of its
table, then every reader of it on the composed plane, then whole driven trials."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

import pytest

import tests.dev.test_integration_flow as F
from asmh.core.api import InMemoryStateStore, ReadView, Unavailable, thaw
from asmh.evals.conductor import completion_facts
from asmh.research import api as R
from asmh.sched.experiments import AT_WORK, OVER, REPLAY_WAIT, WAITING, WANTED, Experiments
from tests.dev.phase2_research_world import EXPERIMENT_BUDGET, settings
from tests.dev.research_world import World
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import evidence  # noqa: F401
from tests.dev.test_phase2_research import _experiment_run, _p05, _plan_reviews, budget, experiment, failed, level2, plane, records, spike_plan, spike_report  # noqa: F401

NOW = datetime(2026, 12, 14, 12, tzinfo=timezone.utc)
SAME = {"rel_tol": 0.1, "metrics": [{"name": "p95_ms", "option": "postgres", "value": 32.5}]}


class V:
    def __init__(self, *rows):
        self.rows = rows

    def projection(self, kind, i):
        return next((r for r in self.rows if (r.entity, r.entity_id) == (kind, i)), None)

    def projections(self, kind):
        return [r for r in self.rows if r.entity == kind]


def row(entity, i, state="RECORDED", **data):
    return NS(entity=entity, entity_id=i, state=state, data={"project_id": "prj", **data})


def stands(view, *, unpaid=None, run_stands=True, by="FILES"):
    return Experiments(clock=lambda: NOW, unpaid=lambda *_: unpaid, run_stands=lambda *_: run_stands, replays=lambda: by)


RESEARCH = row("task", "R", "SUCCEEDED", kind="RESEARCH")
AGAIN = row("task", "R2", "READY", kind="RESEARCH", repeats="R", created_by={"kind": "service"})
NO_MONEY, HELD = ("no grant", False), ("runs hold it", True)


@pytest.mark.parametrize("state, opts, research, want", [
    ("LEASED", {}, (RESEARCH, AGAIN), (AT_WORK, True)), ("RUNNING", {}, (RESEARCH,), (AT_WORK, True)), ("VERIFYING", {}, (RESEARCH,), (AT_WORK, True)),
    *[(s, {"unpaid": u}, (RESEARCH, AGAIN), (OVER, False)) for s in ("PENDING", "BLOCKED", "READY", "FAILED_RETRYABLE", "SUSPENDED", "FAILED_TERMINAL")
      for u in (None, NO_MONEY)],
    ("READY", {}, (row("task", "R", "CANCELLED", kind="RESEARCH"),), (OVER, False)), ("READY", {}, (row("task", "R", "INVALIDATED", kind="RESEARCH"),), (OVER, False)),
    ("SUSPENDED", {}, (RESEARCH,), (WAITING, True)), ("FAILED_TERMINAL", {}, (RESEARCH,), (WAITING, False)),
    *[(s, {}, (RESEARCH,), (WANTED, True)) for s in ("PENDING", "BLOCKED", "READY", "FAILED_RETRYABLE")],
    ("READY", {"unpaid": HELD}, (RESEARCH,), (WAITING, True)), ("READY", {"unpaid": NO_MONEY}, (RESEARCH,), (WAITING, False)),
    *[(s, {}, (RESEARCH,), (OVER, False)) for s in ("SUCCEEDED", "CANCELLED", "INVALIDATED")]])
def test_every_state_of_an_experiment_task(state, opts, research, want):
    x = row("task", "X", state, kind="RESEARCH", research_of="R", experiment_subtasks=["ST-2"])
    v = V(*research, x)
    e = stands(v, **opts)
    s = e.of_task(v, x)
    assert (s.state, s.holds) == want and s.why
    assert (e.open(v, "prj", "R") is not None) == want[1]
    assert (e.over(v, x) is not None) == (want[0] == OVER and state not in ("SUCCEEDED", "CANCELLED", "INVALIDATED"))


@pytest.mark.parametrize("may, want", [(True, (OVER, False)), (None, (WAITING, True)), (False, (WANTED, True))])
def test_the_replayed_work_of_a_lost_run_ends_its_task_when_it_may_stand(may, want):
    x = row("task", "X", "READY", kind="RESEARCH", research_of="R", experiment_subtasks=["ST-2"], current_run_id="run")
    v = V(RESEARCH, x, row("execution_run", "run", "EXPIRED", task_id="X"),
          row("record:spike_report", "S", task_id="R", status="REPLAYED_CONSISTENT", report={"subtask_id": "ST-2"}))
    s = stands(v, run_stands=may).of_task(v, x)
    assert (s.state, s.holds) == want


@pytest.mark.parametrize("task, run, since, opts, research, want", [
    ("SUCCEEDED", "COMPLETED", None, {}, (RESEARCH,), (WANTED, True)), ("FAILED_TERMINAL", "COMPLETED", None, {}, (RESEARCH,), (WANTED, True)),
    ("SUCCEEDED", "COMPLETED", None, {}, (RESEARCH, AGAIN), (OVER, False)), ("READY", "EXPIRED", None, {}, (RESEARCH,), (OVER, False)),
    ("CANCELLED", "FAILED", None, {}, (RESEARCH,), (OVER, False)), ("VERIFYING", "COMPLETED", None, {}, (RESEARCH,), (WAITING, False)),
    ("SUCCEEDED", "COMPLETED", None, {"by": None}, (RESEARCH,), (WAITING, False)), ("READY", "EXPIRED", None, {"by": "REPORT"}, (RESEARCH,), (WANTED, True)),
    ("SUCCEEDED", "COMPLETED", timedelta(minutes=-59), {}, (RESEARCH,), (WAITING, True)), ("SUCCEEDED", "COMPLETED", -REPLAY_WAIT, {}, (RESEARCH,), (OVER, False)),
    ("SUCCEEDED", "COMPLETED", timedelta(days=30), {}, (RESEARCH,), (WAITING, True))])
def test_every_state_of_a_claimed_report(task, run, since, opts, research, want):
    p = row("record:spike_report", "S", task_id="R", status="CLAIMED", report={"subtask_id": "ST-2", "produced_by": {"principal": {"id": "research:run"}}})
    v = V(*research, row("task", "X", task, kind="RESEARCH", research_of="R"), row("execution_run", "run", run, task_id="X"), p,
          *([row("record:spike_replay", "S", waiting_since=(NOW + since).isoformat(), problem="no sandbox")] if since is not None else []))
    e = stands(v, **opts)
    s = e.of_report(v, p)
    assert (s.state, s.holds) == want
    assert s.until is None or s.until <= NOW + REPLAY_WAIT                      # a start ahead of now (the clock was corrected) holds nobody for a month
    assert (e.waits(v, "prj", NOW) == {"S": s.until}) == (s.until is not None)


def _undone(f):
    return completion_facts(f.cp, f.prj)["all_tasks_done"]


@pytest.mark.parametrize("why", ["no grant", "too large", "lost, then taken back", "lost, then no room", "failed for good"])
@pytest.mark.parametrize("answer", ["yes", "no"])
def test_what_a_person_decided_without_an_experiment_ends_it_for_everyone(plane, why, answer):  # noqa: F811
    """V-XAC-01, V-XAC-03. BEFORE: the task stayed READY: the finished project was never DONE, and a budget raised later paid for it."""
    cost = {"no grant": None, "too large": 50.0, "lost, then no room": 3.0}.get(why, 0.5)
    f = plane(settings(experiment_budget=None if cost is None else {"tokens": 0, "cost_usd": cost, "wall_seconds": 60}))
    res, _ = level2(f)
    f.step()
    f.step()
    (exp,) = experiment(f)
    tid = exp.entity_id
    while f.state(tid) == "LEASED":                                                # lost once, or until no attempt is left
        _experiment_run(f, tid)
        if "taken back" in why:
            f.research.s.__dict__["experiment_budget"] = None
        f.p.clock.advance(hours=1)
        f.p.leases.reap()
        f.step()
        if why.startswith("lost"):
            break
    for _ in range(4):
        f.p.clock.advance(minutes=10)
        f.step()
    assert f.state(tid) == ("FAILED_TERMINAL" if why == "failed for good" else "READY")
    if why != "failed for good":                                                 # no refused lease in every round: the conductor took it for movement
        assert "nobody pays for it" in failed(f, tid, "T03")
    paid = len(records(f, "experiment_budget"))
    (ask,) = _plan_reviews(f)
    (shown,) = f.research.review_content(f.prj, thaw(ask.data))[0].values()
    (left,) = shown["experiments_not_run"]
    assert left["experiments"] == ["ST-2"] and left["why"].startswith("it failed" if why == "failed for good" else "nobody pays for it: ")
    if answer == "yes":
        f.p.grant(ask.entity_id, F.REVIEWER)
        _p05(f, "x")
    else:
        f.cp.approvals.deny(ask.entity_id, dict(F.REVIEWER))
        f.step()
    f.step()
    t = f.p.proj("task", tid)
    assert t.state == "CANCELLED" and t.data["cancel_reason"].startswith("decided without it: ")
    assert "RESEARCH:" not in _undone(f).replace("RESEARCH:LEASED", "")           # (after a no: the research that asks again)
    f.research.s.__dict__["experiment_budget"] = dict(EXPERIMENT_BUDGET)          # money comes: nothing of the decided plan is paid
    for _ in range(3):
        f.p.clock.advance(minutes=10)
        f.step()
    assert len(records(f, "experiment_budget")) == paid and [x.state for x in experiment(f)] == ["CANCELLED"] and not _plan_reviews(f)


def _reported(f):
    """An experiment that ran, handed in its report and ended; its controller has not replayed it."""
    res, _ = level2(f)
    f.step()
    f.step()
    (exp,) = experiment(f)
    run, tok = _experiment_run(f, exp.entity_id)
    assert f.propose(exp.entity_id, run, tok, "spike_report.submit", {"report": f.by_run(run, spike_report(f))})["status"] == "ACCEPTED"
    assert f.finish(exp.entity_id, run, tok) == "SUCCEEDED"
    return res


@pytest.mark.parametrize("ahead", [False, True])
def test_the_wait_for_a_replay_starts_by_the_planes_clock_and_ends_whatever_the_clock_did(plane, ahead):  # noqa: F811
    """A replay that fails in any way stops nothing (BEFORE: an OSError ended the whole step). A start that lies ahead begins anew."""
    def broken(_pid, _rep):
        raise OSError("no such device")
    f = plane(settings(experiment_budget=EXPERIMENT_BUDGET, replayer=broken))
    f.p.clock.advance(days=30 if ahead else 2)
    res = _reported(f)
    f.step()
    (rec,) = records(f, "spike_replay")
    since = datetime.fromisoformat(rec.data["waiting_since"])
    assert since == f.cp.clock.dt() and "OSError: no such device" in rec.data["problem"]
    if ahead:
        f.p.clock.advance(days=-30)
    f.step()
    assert not _plan_reviews(f) and max(f.research.waits(f.prj, f.cp.clock.dt()).values()) == f.cp.clock.dt() + REPLAY_WAIT
    f.p.clock.advance(minutes=59)
    f.step()
    assert not _plan_reviews(f)
    f.p.clock.advance(minutes=1)
    f.step()
    (ask,) = _plan_reviews(f)
    (shown,) = f.research.review_content(f.prj, thaw(ask.data))[0].values()
    assert shown["experiments"][0]["status"] == "CLAIMED" and "OSError" in shown["experiments"][0]["not_replayed"]
    assert f.research.ctl.open_work(f.prj, res) is None and not f.research.waits(f.prj, f.cp.clock.dt())


def test_a_report_is_not_replayed_any_more_once_the_plan_is_decided(plane):  # noqa: F811
    """V-XAC-01. BEFORE: a sandbox that came back after the design had begun changed what the yes was about, and the plan was asked again beside it."""
    got = [None]
    f = plane(settings(experiment_budget=EXPERIMENT_BUDGET, replayer=lambda *_: got[0]))
    _reported(f)
    f.step()
    f.p.clock.advance(hours=1)
    f.step()
    (ask,) = _plan_reviews(f)
    f.p.grant(ask.entity_id, F.REVIEWER)
    got[0] = SAME
    f.step()
    _p05(f, "x")
    f.step()
    assert [p.data["status"] for p in records(f, "spike_report")] == ["CLAIMED"] and not _plan_reviews(f)


def test_money_that_working_runs_hold_is_waited_for_and_money_that_is_gone_is_not(plane):  # noqa: F811
    f = plane(settings(experiment_budget={"tokens": 0, "cost_usd": 4.0, "wall_seconds": 60}))
    res, _ = level2(f)
    f.step()
    f.p.clock.advance(minutes=1)
    (exp,) = experiment(f) or [None]
    pj = f.p.proj("project", f.prj)
    limits = thaw(pj.data)["budget"]
    acc = budget(f)
    with f.p.store.read() as u:
        ask = lambda **k: f.research._unpaid(Holding(ReadView(u), f.prj, limits, **k), f.prj, exp)  # noqa: E731
        assert ask(reserved=0.0, live=True) is None
        assert ask(reserved=2.0, live=True)[1] is True                      # it comes back when that run ends
        assert ask(reserved=2.0, live=False)[1] is False                    # nothing that works holds it
        assert ask(reserved=2.0, live=True, spent=2.0)[1] is False          # it is spent
    assert acc is None or acc["reserved"]["cost_usd"] <= 4.0


class Holding:
    """The plane's view with this much of the project's money reserved or spent, and with or without a run at work."""

    def __init__(self, view, prj, limits, *, reserved, live, spent=0.0):
        from asmh.core.budget import ACCOUNT, DIMENSIONS, project_account_id
        zero = dict.fromkeys(DIMENSIONS, 0)
        self.view, self.live, self.prj = view, live, prj
        self.kind, self.aid = f"record:{ACCOUNT}", project_account_id(prj)
        self.acc = NS(version=1, data={"kind": "project", "owner_id": prj, "project_id": prj, "limits": {**zero, **limits},
                                       "spent": {**zero, "cost_usd": spent}, "reserved": {**zero, "cost_usd": reserved}})

    def projection(self, kind, i):
        return self.acc if (kind, i) == (self.kind, self.aid) else self.view.projection(kind, i)

    def projections(self, kind):
        return [NS(state="RUNNING", data={"project_id": self.prj})] if kind == "execution_run" and self.live else \
            [] if kind == "execution_run" else self.view.projections(kind)


@pytest.mark.parametrize("fails", ["nobody pays", "3 times", "always"])
def test_a_right_product_is_done_whatever_became_of_its_experiment(fails, evidence, base_registry, tmp_path):  # noqa: F811
    """V-XAC-01, V-XAC-02 on a whole driven trial. BEFORE: ROUND_LIMIT after a merged and verified product; STALLED in RESEARCH after three tries."""
    planes, tries = [], []

    def research(p, t):
        planes[:] = [p]
        run = thaw(p.proj("task", t.entity_id).data)["current_run_id"]
        f = NS(prj=p.prj, bodies=lambda: _bodies(p.prj), by_run=lambda r, d: {**d, "produced_by": {"principal": {"id": f"research:{r}", "kind": "agent_role"}}})
        if t.data.get(R.RESEARCH_OF):
            p.eng.put_record("sandbox", run, {"run_id": run, "status": "ACTIVE", "profile": R.EXPERIMENT_PROFILE}, project_id=p.prj,
                             actor={"id": "asmh-sandbox-manager", "kind": "service"}, idempotency_key=f"sb-{run}")
            return [("spike_report.submit", "artifact", {"report": f.by_run(run, spike_report(f))})]
        return [("research_plan.update", "artifact", {"plan": f.by_run(run, {**spike_plan(f), "project_id": p.prj})})]

    def replayer(_pid, _rep):
        tries.append(1)
        if fails == "always" or len(tries) <= 3:
            raise Unavailable("the replay sandbox did not start")
        return SAME
    paid = {} if fails == "nobody pays" else {"experiment_budget": EXPERIMENT_BUDGET, "replayer": replayer}
    p, rec, _op, _agents = F.trial(
        InMemoryStateStore(), evidence=evidence, rounds=60 if fails != "always" else 200, work=tmp_path / "w", merges=True, policy_registry=base_registry,
        script={**F.TRIAL_SCRIPT, "RESEARCH": research}, plane_kw={"research_settings": settings(**paid)},
        conductor_opts={"human_wait_s": 7200, "wait": lambda s: planes[-1].clock.advance(seconds=max(s, 60)) if planes else None})
    assert rec.outcome == "DONE", (rec.outcome, rec.final_state, rec.blockers, rec.pending_human)
    status = [r.data["status"] for r in p.listing("record:spike_report")]
    (exp,) = [t for t in p.tasks("RESEARCH") if t.data.get(R.RESEARCH_OF)]
    if fails == "nobody pays":
        assert exp.state == "CANCELLED" and not status
        assert [(x["task"], x["experiments"]) for x in rec.as_dict()["experiments_left_out"]] == [(exp.entity_id, ["ST-2"])]
    else:
        assert exp.state == "SUCCEEDED" and status == ["CLAIMED" if fails == "always" else "REPLAYED_CONSISTENT"] and not rec.experiments_left_out


def _bodies(prj):
    w = object.__new__(World)
    w.prj = prj
    return w
