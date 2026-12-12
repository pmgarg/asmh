"""S1.5.4 model gateway reserving against A's per-run / per-project budget ledger (S1.3.4; FR-CP-07/08): every
forwarded call reserves its maximum first, settles with the provider's figures, releases when never forwarded; an
exhausted budget suspends the task and the call is not forwarded."""
from __future__ import annotations

import pytest

from asmh.core.api import ReadView, ValidationError, budget_account
from asmh.sched.budget import BudgetControl  # asmh.sched.api export lands with A's next push
from asmh.security.model_routes import RoutedGateway, RunRequirements
from tests.dev.test_model_routes import LEDGER, PUBLIC, RUN, Upstream, req
from tests.dev.test_task_run_machines import PRJ, World, store  # noqa: F401 (fixture)


def setup(store, budget):  # noqa: F811
    w = World(store)
    ctl = BudgetControl(w.eng)
    w.eng.guards.update(ctl.guards())
    w.put("project", PRJ, "BUILD", {"budget": {"tokens": 100000, "cost_usd": 5.0, "wall_seconds": 3600}})
    t = w.task("RUNNING", "RUNNING", lease_token=1, lease_id="x#1", lease_expires=2000.0, budget=budget)
    run = w.get("task", t).data["current_run_id"]
    up = Upstream()
    g = RoutedGateway(RUN, RunRequirements(frozenset({"SOURCE_CODE"})), (PUBLIC,), LEDGER, {"public": up},
                      run_budget=ctl, run_id=run)
    return w, ctl, g, up, t, run


def acc(w, kind, owner):
    with w.store.read() as u:
        return budget_account(ReadView(u), kind, owner)


def test_forwarded_call_reserves_then_settles_with_provider_figures(store):  # noqa: F811
    w, ctl, g, up, t, run = setup(store, {"tokens": 50000, "cost_usd": 1.0, "wall_seconds": 600})
    assert g.handle("/v1/messages", {}, req("claude-haiku-5-5"))[0] == 200
    a = acc(w, "run", run)
    assert a["spent"]["tokens"] == 15 and a["reserved"]["tokens"] == 0
    assert a["spent"]["cost_usd"] == pytest.approx((10 * 1.0 + 5 * 5.0) / 1e6)
    assert acc(w, "project", PRJ)["spent"]["tokens"] == 15 and len(up.calls) == 1


def test_gateway_refusal_releases_and_spends_nothing(store):  # noqa: F811
    w, ctl, g, up, t, run = setup(store, {"tokens": 50000, "cost_usd": 1.0, "wall_seconds": 600})
    assert g.handle("/v1/other", {}, req("claude-haiku-5-5"))[0] == 403
    a = acc(w, "run", run) if acc(w, "run", run) else {"spent": {"tokens": 0}, "reserved": {"tokens": 0}}
    assert a["spent"]["tokens"] == 0 and a["reserved"]["tokens"] == 0 and up.calls == []


def test_exhausted_run_budget_suspends_the_task_and_forwards_nothing(store):  # noqa: F811
    w, ctl, g, up, t, run = setup(store, {"tokens": 100, "cost_usd": 1.0, "wall_seconds": 600})
    status, _, body = g.handle("/v1/messages", {}, req("claude-haiku-5-5"))
    assert status == 429 and b"budget_exhausted" in body and up.calls == []
    assert w.get("task", t).state == "SUSPENDED"


def test_a_run_budget_needs_its_run_id():
    with pytest.raises(ValidationError):
        RoutedGateway(RUN, RunRequirements(frozenset({"SOURCE_CODE"})), (PUBLIC,), LEDGER, {}, run_budget=object())
