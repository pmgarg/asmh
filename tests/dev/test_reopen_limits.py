"""P0C-03: K4 reopen answered 202 and dropped the owner's `max_attempts` and `budget`; resume dropped `budget_increase`. Now a
reopening applies both in the transition's transaction or refuses (K2 T17, api/task-reopen.schema.json), and more money or time
is given only by the signed operation of CR-0082. Runs on the composed plane through the K4 API."""
import pytest

from asmh.core.api import thaw
from tests.dev.test_cp26_pol08_cr0027 import OWNER, World, escalations, runs_of, settle


@pytest.fixture
def w(tmp_path, base_registry):
    w = World(tmp_path, base_registry, adapter=True)
    w.p.cp.run_checkpoint = w.p.cp.requirements.checkpoint = None
    w.deny(3)
    settle(w.p)
    assert w.p.state("task", w.impl) == "FAILED_TERMINAL"
    (esc,) = escalations(w.p.store, w.impl)
    w.p.cp.approvals.grant(esc.entity_id, OWNER, esc.data["binds_digest"])
    return w


def data(w):
    return thaw(w.p.proj("task", w.impl).data)


def reopen(w, key="k-owner-reopen-1", **body):
    now = data(w)
    body = {"max_attempts": now["max_attempts"], "budget": now["budget"], "reason": "seen", **body}
    return w.k4(w.api(), f"/tasks/{w.impl}:reopen", body, key)


def test_the_task_goes_on_with_the_limits_the_owner_stated(w):
    before = data(w)
    asked = {"tokens": before["budget"]["tokens"] - 1, "cost_usd": before["budget"]["cost_usd"] / 2,
             "wall_seconds": before["budget"]["wall_seconds"]}
    r = reopen(w, max_attempts=9, budget=asked)
    assert r.status == 202, r.body
    after = data(w)
    assert (after["max_attempts"], after["attempt"], after["budget"]) == (9, 0, asked)
    assert r.body["max_attempts"] == 9 and r.body["budget"] == asked                       # the answer shows what is in force
    w.p.cp.dispatcher.drain()
    w.p.tick()
    assert len(runs_of(w.p.store, w.impl)) == 2                                            # the next run is leased under them


@pytest.mark.parametrize("dimension", ["tokens", "cost_usd", "wall_seconds"])
def test_more_than_the_present_budget_is_refused_and_names_the_signed_operation(w, dimension):
    before = data(w)
    r = reopen(w, max_attempts=9, budget={**before["budget"], dimension: before["budget"][dimension] * 2})
    assert r.status == 409 and "TASK_BUDGET / raise" in str(r.body)
    assert w.p.state("task", w.impl) == "FAILED_TERMINAL" and data(w) == before             # none of it, the attempts neither
    assert reopen(w, "k-owner-reopen-2").status == 202                                     # the grant is still there to be used


def test_a_budget_no_call_fits_is_refused(w):
    r = reopen(w, budget={"tokens": 0, "cost_usd": 0, "wall_seconds": 0})
    assert r.status == 409 and "could never run" in str(r.body) and w.p.state("task", w.impl) == "FAILED_TERMINAL"


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -1])
def test_an_amount_that_is_none_is_a_400(w, bad):
    r = reopen(w, budget={**data(w)["budget"], "cost_usd": bad})
    assert r.status == 400 and w.p.state("task", w.impl) == "FAILED_TERMINAL"


def test_a_registered_trial_keeps_its_limits(w, monkeypatch):
    from asmh.sched.budget_raise import BudgetRaise
    monkeypatch.setattr(BudgetRaise, "_registered", staticmethod(lambda view, project_id: project_id == w.p.prj))
    r = reopen(w, max_attempts=9)
    assert r.status == 403 and "preregistered" in str(r.body)
    assert reopen(w, "k-owner-reopen-2").status == 202                                     # with the limits it has


def test_the_reopening_by_the_grant_alone_keeps_both_limits(w):
    before = data(w)
    assert w.p.cp.lapsed_questions.reopen_granted(w.p.prj) == [w.impl]
    after = data(w)
    assert (after["budget"], after["max_attempts"], after["attempt"]) == (before["budget"], before["max_attempts"], 0)
    r = reopen(w, max_attempts=9)                                                          # too late: told, not taken
    assert r.status == 409 and data(w)["max_attempts"] == before["max_attempts"]


def test_a_resumption_never_drops_a_budget_increase(tmp_path, base_registry):
    w = World(tmp_path, base_registry, adapter=True)
    more = {"note": "go on", "budget_increase": {"tokens": 0, "cost_usd": 0.5, "wall_seconds": 0}}
    version = w.p.proj("task", w.impl).version
    r = w.k4(w.api(), f"/tasks/{w.impl}:resume", more, "k-owner-resume-1")
    assert r.status == 409 and "TASK_BUDGET / raise" in str(r.body) and w.p.proj("task", w.impl).version == version
