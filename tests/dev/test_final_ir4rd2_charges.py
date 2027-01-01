"""FR-04-1 (CR-0074 clauses 3 to 5, CR-0094 clause 5): a booked model charge without a usage record, or one the reservation's account did not
record, becomes the owner's question and is resolved by one signature; before, it stopped all paid work and nobody was asked."""
from __future__ import annotations

import dataclasses

import pytest

from asmh.api import usage as U
from asmh.core.api import PolicyDenied, ReadView
from tests.dev.test_cp27_cr0028_usage_settlement import body, forward, records, usage
from tests.dev.test_cp27_k5_settlement_reconciliation import MODEL, _paid_build, _plane_world
from tests.dev.test_ir2_run01_refused_calls import NEXT, PRJ, Owner


pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")


def _lost(w, p, run):
    forward(w, p.cp.budget, run, [(body(), usage())], feed=lambda i, new: [])


def _aggregate(w, p, run):
    forward(w, p.cp.budget, run, [(body(), usage())], feed=lambda i, new: [dataclasses.replace(
        r, settlement_problem="aggregate settlement not recorded (OSError)") for r in new])


def _gap(w, p, run):
    forward(w, p.cp.budget, run, [(body(), usage())], feed=lambda i, new: [dataclasses.replace(r, charged_usd=float("inf")) for r in new])


def _recovered(w, p, run):
    p.cp.budget.ledger.reserve(run, {"cost_usd": .1, "tokens": 100}, purpose="model", idempotency_key="x1")
    assert p.cp.budget.ledger.settle_orphans()


def _world(state, model=MODEL):
    p, w, run = _plane_world()
    w.eng.put_record("run_model", run, {"run_id": run, "provenance": {"model_source": "PROVIDER", "model_id": model}}, project_id=PRJ,
                     actor={"id": "asmh-runtime-adapter", "kind": "service"}, idempotency_key="m")
    state(w, p, run)
    return p, w, run


def _ledger(w):
    with w.store.read() as u:
        return {r.entity_id: (r.data["state"], dict(r.data["actual"])) for r in u.projections.list("record:budget_reservation")}


@pytest.mark.parametrize("state", [_lost, _aggregate, _gap, _recovered])
def test_a_charge_nobody_recorded_is_asked_of_the_owner_and_resolved(tmp_path, state):
    p, w, run = _world(state)
    build, before = _paid_build(p, tmp_path), _ledger(w)
    if state is not _recovered:                  # that one is certain at once: its process is gone, whatever state the run is in
        w.put("execution_run", run, "COMPLETED", {})
        with pytest.raises(PolicyDenied, match=r"\[ACCOUNTING\]"):
            build({"run_id": NEXT})
    p.cp.maintenance(PRJ).run_due()
    (need,) = p.cp.charge_needs(PRJ)
    assert need["run"] == run and p.cp.scheduler(PRJ).hold()
    with pytest.raises(PolicyDenied, match=r"\[ACCOUNTING\].*USAGE_RESOLUTION"):
        build({"run_id": NEXT})
    w.put("execution_run", run, "COMPLETED", {})
    o = Owner(p, w, tmp_path)
    o.ops.step(PRJ)
    assert ": applied (" in o.sign(usage_record=need["usage_record"], digest=need["digest"], reason="the connection was cut")[0]
    assert build({"run_id": NEXT}).paid() and not p.cp.charge_needs(PRJ) and not p.cp.scheduler(PRJ).hold()
    assert _ledger(w) == before                                       # the charge stays booked as it is
    assert U.record_unproven_charges(w.eng, p.cp.model_profiles, PRJ) == [] and len(records(w, run)) == 1
    with w.store.read() as u:                                         # and a report still names it
        assert not U.run_cost_report(ReadView(u), [run], profiles=p.cp.model_profiles)["ok"]


def test_a_live_runs_call_reports_itself(tmp_path):
    """Its adapter may still write the record: nothing is recorded in its place. Once the run has ended and the charge was recorded without
    proof, the late record does not become a second one."""
    p, w, run = _plane_world()
    w.eng.put_record("run_model", run, {"provenance": {"model_id": MODEL}}, project_id=PRJ, actor={"id": "asmh-runtime-adapter", "kind": "service"},
                     idempotency_key="m")
    late = []
    _, rec = forward(w, p.cp.budget, run, [(body(), usage())], feed=lambda i, new: late.extend(new))
    assert U.record_unproven_charges(w.eng, p.cp.model_profiles, PRJ) == []
    w.put("execution_run", run, "CANCELLED", {})
    assert len(U.record_unproven_charges(w.eng, p.cp.model_profiles, PRJ)) == 1
    assert rec(run, late) == [] and len(records(w, run)) == 1


def test_a_charge_of_an_unknown_model_stays_refused_and_is_named(tmp_path):
    p, w, run = _world(_recovered, model="another-model")
    build = _paid_build(p, tmp_path)
    ran = p.cp.maintenance(PRJ).run_due()
    assert "no pinned model profile" in ran["unproven_charges"] and records(w, run) == []
    w.put("execution_run", run, "COMPLETED", {})
    with pytest.raises(PolicyDenied, match=r"\[ACCOUNTING\]"):
        build({"run_id": NEXT})
