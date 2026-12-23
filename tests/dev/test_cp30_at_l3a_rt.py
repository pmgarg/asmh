"""Checkpoint 30 evidence lane L3a (review E06): AT-FR-RT-02 on the COMPOSED control plane.

AT-FR-RT-02: "Negotiation tests with each missing capability reject the runtime and log the reason."

The older tests/dev/test_k1_conformance.py proves it on asmh.adapters.conformance.negotiate alone (component). Here
the comparison runs where the control plane makes it before each task: the production ControlPlane (the RunPlatform
of tests/dev/test_runflow.py: C's RuntimeCatalogue / RuntimeGuards in place of every runtime stand-in, the adapter
manager on the plane's outbox) leases a real IMPLEMENTATION task whose required policies name one capability, against
the one registered runtime whose probe ledger lacks exactly that capability."""
from __future__ import annotations

import pytest

from asmh.adapters.api import ProbeRecord
from asmh.core.api import InMemoryStateStore, new_id, thaw
from asmh.sched.api import PlannerAdmission
from asmh.sched.composition import ControlPlane
from tests.dev.test_integration_flow import Clock, build_item, to_planning
from tests.dev.test_runflow import CAPS, RunPlatform


def _probe(p, cap):
    d = p.adapter.declare()
    return ProbeRecord(new_id("evd"), cap, d["adapter"]["digest"], d["runtime"]["name"], d["runtime"]["version"],
                       True, "2026-12-12T08:00:00Z", "test")


def _build_task(p, policies):
    rid, planner = to_planning(p)
    (impl,) = PlannerAdmission(p.eng, p.leases).submit(
        planner.entity_id, planner.data["lease_token"],
        {"objectives": ["o1"], "add_tasks": [dict(build_item(rid), required_policies=list(policies))],
         "remove_task_ids": []}, idempotency_key="g1")
    return impl


def _logged_refusals(p, task_id):
    """The runtime rejections of the task in the project's hash-chained log (every version of the scheduler's
    record:runtime_rejection of the task)."""
    with p.store.read() as u:
        return [thaw(e.payload)["projection"]["data"] for e in u.events.since(0, project_id=p.prj)
                if e.subject_id == task_id and e.envelope["subject"]["type"] == "record:runtime_rejection"]


@pytest.mark.parametrize("cap", CAPS)
def test_at_fr_rt_02_each_missing_capability_rejects_the_runtime_for_the_task_and_logs_the_reason(cap):
    """For each K1 capability: the runtime's declaration and probes cover everything but `cap`; a task requiring `cap`
    is never leased on it (T03 refused on runtime_negotiable, no run created, the adapter never launched) and the
    refusal, naming the missing capability, is in the project's hash-chained log. With a passing probe of `cap`
    recorded, the same task is leased on that runtime (the comparison, not the task, decided)."""
    clock = Clock()
    p = RunPlatform(InMemoryStateStore(clock=clock.dt), clock, probes_for=[c for c in CAPS if c != cap])
    try:
        assert isinstance(p.cp, ControlPlane)              # the production composition root (its scheduler below)
        impl = _build_task(p, [cap])
        sched = p.cp.scheduler(p.prj)
        sched.tick()
        sched.tick()                                         # a second pass does not log the same refusal again
        t = p.proj("task", impl)
        assert t.state == "READY" and not t.data.get("current_run_id") and p.adapter.launches == 0  # AT-FR-RT-02: NEGATIVE missing-capability-rejects-the-runtime
        why = [r for r in _logged_refusals(p, impl) if cap in str(r) and "runtime_negotiable" in str(r)]
        assert len(why) == 1 and why[0]["required_policies"] == [cap], _logged_refusals(p, impl)  # AT-FR-RT-02: NEGATIVE missing-capability-reason-logged
        p.probes.record(_probe(p, cap))
        sched.tick()
        t = p.proj("task", impl)
        assert t.state == "LEASED" and thaw(p.proj("execution_run", t.data["current_run_id"]).data)["runtime"]["name"] == p.adapter.declare()["runtime"]["name"]  # AT-FR-RT-02: POSITIVE runtime-covering-every-required-capability-accepted
    finally:
        p.close()
