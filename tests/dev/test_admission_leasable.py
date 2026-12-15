"""Admission check 9 (real-model run 14): a planned task whose own fields already fail its lease (T03) is refused at
task_graph.update with findings the planner can fix in the same run. Run 14's PLANNING run had its three
IMPLEMENTATION tasks ACCEPTED, then the first stayed READY until the trial stalled: nothing told the planner why."""
from __future__ import annotations

import pytest

from asmh.sched.admission import PlannerAdmission, Rejected
from tests.dev.test_integration_flow import BUDGET, Platform, build_item, store, to_planning  # noqa: F401

SERVED = {"egress_control", "fs_confinement", "secret_isolation"}


def runtime_for(task):
    return "pi" if set(task.get("required_policies") or ()) <= SERVED else None


def _submit(p, planner, item, adm, key="g1"):
    return adm.submit(planner.entity_id, planner.data["lease_token"],
                      {"objectives": ["o1"], "add_tasks": [item], "remove_task_ids": []}, idempotency_key=key)


def test_a_task_requiring_a_policy_no_composed_runtime_serves_is_refused_with_the_served_list(store):  # noqa: F811
    p = Platform(store)
    rid, planner = to_planning(p)
    adm = PlannerAdmission(p.eng, p.leases, runtime_for=runtime_for)
    with pytest.raises(Rejected) as exc:
        _submit(p, planner, dict(build_item(rid), required_policies=["egress_control", "telemetry"]), adm)
    msg = " ".join(exc.value.extensions.get("reasons") or [str(exc.value)])
    assert "T03 runtime_negotiable" in msg and "'telemetry'" in msg
    assert "['egress_control', 'fs_confinement', 'secret_isolation']" in msg
    assert not [t for t in p.listing("task") if t.data.get("kind") == "IMPLEMENTATION"]      # nothing committed
    (impl,) = _submit(p, planner, build_item(rid), adm, key="g2")          # the corrected plan is admitted
    p.tick()
    assert p.state("task", impl) == "LEASED"


def test_a_task_whose_budget_cannot_take_a_first_call_is_refused(store):  # noqa: F811
    p = Platform(store)
    rid, planner = to_planning(p)
    adm = PlannerAdmission(p.eng, p.leases)
    with pytest.raises(Rejected) as exc:
        _submit(p, planner, build_item(rid, {"tokens": 0, "cost_usd": 0, "wall_seconds": 0}), adm)
    msg = " ".join(exc.value.extensions.get("reasons") or [str(exc.value)])
    assert "T03 budget_reserved" in msg and "impl-1" in msg


def test_without_a_composed_runtime_only_the_lease_itself_decides(store):  # noqa: F811
    p = Platform(store)
    rid, planner = to_planning(p)
    (impl,) = _submit(p, planner, dict(build_item(rid), required_policies=["telemetry"]),
                      PlannerAdmission(p.eng, p.leases))
    assert p.state("task", impl) in ("PENDING", "READY")


def _per_call(task):
    """The composed per-call reservation port: what one model call of a task reserves (gateway worst case)."""
    return {"cost_usd": 0.76, "tokens": 112106}


def test_a_task_budget_that_cannot_hold_two_worst_case_calls_is_refused_with_the_reservation(store):  # noqa: F811
    """Real-model run 49612264317: the planner gave a build task USD 0.80; each call reserves USD 0.76 (48K input +
    64,000 output tokens), so the task suspended before its second call. Admission now says so in run."""
    p = Platform(store)
    rid, planner = to_planning(p)
    adm = PlannerAdmission(p.eng, p.leases, call_reservation=_per_call)
    with pytest.raises(Rejected) as exc:
        _submit(p, planner, build_item(rid, {"tokens": 700000, "cost_usd": 0.8, "wall_seconds": 900}), adm)
    msg = " ".join(exc.value.extensions.get("reasons") or [str(exc.value)])
    assert "T03 budget_reserved" in msg and "'cost_usd': 0.76" in msg and "'cost_usd': 1.52" in msg
    (impl,) = _submit(p, planner, build_item(rid, {"tokens": 700000, "cost_usd": 2.0, "wall_seconds": 900}), adm,
                      key="g2")
    assert p.state("task", impl) in ("PENDING", "READY", "LEASED")
