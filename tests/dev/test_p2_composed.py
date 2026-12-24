"""Phase 2 w2 batch 4: the w2 checks composed into the control plane (groundwork, not authorised before phase 1
acceptance; every ControlPlane default keeps phase 1 behaviour).

* S2.7.2 (SR-26, LLD C06.6): with `production_hosts_of` composed, T12 (mandatory_obligations_pass) refuses a task
  whose run made an admitted tool call to a production host, read from the controller's own event log through the
  read-only `ReadView.project_event_envelopes`; the merge path reads the same facts (`merge_checks(platform_trajectory_of=
  plane.trajectory_of)`); a GRANTED REVIEW bound to the result digest clears it; without the port nothing changes.
* S2.2.4 (FR-AC-04): with `design_first=True`, planner admission check 10 refuses an IMPLEMENTATION task that targets
  an interface the current design compilation does not define, and admits the task the compilation covers.
"""
from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from asmh.core.eventlog import EventDraft
from asmh.core.interfaces import PreconditionFailed, new_id
from asmh.core.store import InMemoryStateStore
from asmh.core.transitions import Command, ReadView, TransitionEngine
from asmh.req.api import task_trajectory_reasons
from asmh.req.trajectory import PLATFORM_NO_PROD
from asmh.sched.admission import PlannerAdmission, Rejected
from asmh.sched.integration import worker as W
from tests.dev.k5_fixtures import k5_approval, k5_decided, k5_run, k5_task
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import (C2, RUNTIME, VERIFIER, Platform, build_item, compilation,  # noqa: F401
                                             evidence, manual_design, run_task, store, to_implementation,
                                             to_planning, verify)

PROD = "prod-db.internal.example.com"


def _tool_call(p, run_id, target, decision="ALLOW"):
    """A K6 tool-call decision as B's policy engine records it (policy.decided, controller-written)."""
    with p.store.transaction() as u:
        u.events.append(EventDraft(p.prj, "policy.decided", "policy_decision", new_id("pol"),
                                   {"id": "builder", "kind": "agent_role"},
                                   {"decision": decision, "action_type": "tool.call", "run_id": run_id,
                                    "input_redacted": {"action": {"type": "tool.call", "target": target}}}))


def _verifying(p):
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    return impl, tok, run


def _merge_trajectory(p, impl):
    n = lambda *a, **k: None  # noqa: E731
    checks = W.merge_checks(p.eng, evidence_store_of=n, evidence_status=n, current_versions_of=n,
                            policy_allows=lambda k, b: True, policy_version=lambda: "p",
                            platform_trajectory_of=p.cp.trajectory_of)
    return checks.trajectory_open(impl)


def test_t12_and_merge_refuse_a_run_that_called_production(store, evidence):
    p = Platform(store, evidence=evidence, production_hosts_of=lambda pid: [PROD])
    impl, tok, run = _verifying(p)
    _tool_call(p, run, "https://pypi.org/simple/x")
    _tool_call(p, run, f"https://{PROD}/x", decision="DENY")                  # refused by policy: never happened
    _tool_call(p, run, f"https://{PROD.upper()}./dump")                       # admitted: the violation
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "PASS", candidate=C2)
    evidence.current[p.prj]["commit"] = C2
    with pytest.raises(PreconditionFailed) as exc:
        p.fire("task", impl, "T12", VERIFIER)
    assert "mandatory_obligations_pass" in str(exc.value.extensions["failed"])
    assert PLATFORM_NO_PROD in str(exc.value.extensions["failed"])
    why = _merge_trajectory(p, impl)                                           # the merge decision reads the same
    assert len(why) == 1 and why[0].startswith(PLATFORM_NO_PROD)
    assert p.state("task", impl) == "VERIFYING"


def test_t12_passes_without_production_calls_and_without_the_port(store, evidence):
    p = Platform(store, evidence=evidence, production_hosts_of=lambda pid: [PROD])
    impl, tok, run = _verifying(p)
    _tool_call(p, run, "https://pypi.org/simple/x")
    _tool_call(p, new_id("run"), f"https://{PROD}/dump")                      # another task's run: not this task
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "PASS", candidate=C2)
    evidence.current[p.prj]["commit"] = C2
    assert _merge_trajectory(p, impl) == []
    p.fire("task", impl, "T12", VERIFIER)
    assert p.state("task", impl) == "SUCCEEDED"


def test_without_the_port_phase_1_behaviour_is_unchanged(store, evidence):
    p = Platform(store, evidence=evidence)
    impl, tok, run = _verifying(p)
    _tool_call(p, run, f"https://{PROD}/dump")
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "PASS", candidate=C2)
    evidence.current[p.prj]["commit"] = C2
    assert p.cp.trajectory_of(impl) == []
    p.fire("task", impl, "T12", VERIFIER)
    assert p.state("task", impl) == "SUCCEEDED"


def test_a_malformed_registered_constraint_fails_closed(store, evidence):
    bad = {"id": "TC-X", "kind": "BEFORE", "bind": [], "first": {"machine": "approval"}, "then": {"machine": "task"}}
    p = Platform(store, evidence=evidence, trajectory_constraints_of=lambda pid: [bad])
    impl, _tok, _run = _verifying(p)
    (why,) = p.cp.trajectory_of(impl)
    assert "fail closed" in why


# ------------------------------------------------------------------ task_trajectory_reasons on a bare engine
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
GUARDS = ("approver_authorised", "separation_of_duties", "binds_digest_current", "policy_allow_current",
          "fencing_current", "no_conflicting_intent", "intent_authorization_current", "dependency_new_version")
CTRL = {"id": "asmh-control-plane", "kind": "service"}
HUMAN = {"id": "olivia", "kind": "human"}


def test_a_granted_review_bound_to_the_result_digest_clears_it_and_events_are_read_only():
    s = InMemoryStateStore()
    eng = TransitionEngine(s, guards={g: (lambda ctx: True) for g in GUARDS}, effects={})
    prj, tsk, run = new_id("prj"), new_id("tsk"), new_id("run")
    eng.create("task", tsk, project_id=prj, actor=CTRL, idempotency_key="t", data=k5_task(project_id=prj))
    eng.create("execution_run", run, project_id=prj, actor=CTRL, idempotency_key="r", data=k5_run(tsk))
    p = SimpleNamespace(store=s, prj=prj)
    _tool_call(p, run, f"https://{PROD}/dump")
    with s.read() as u:
        view = ReadView(u)
        evs = view.project_event_envelopes(0, project_id=prj)
        with pytest.raises(TypeError):
            evs[-1]["payload"] = {}                                            # frozen: a guard cannot rewrite it
        (why,) = task_trajectory_reasons(view, tsk, now=NOW, production_hosts=[PROD])
    digest = why.rsplit("review ", 1)[1].rstrip(")")
    apr = new_id("apr")
    eng.create("approval", apr, project_id=prj, actor=CTRL, idempotency_key="a",
               data=k5_approval(**k5_decided(), kind="REVIEW", project_id=prj, subject={"type": "task", "id": tsk},
                                binds={"artifact_digests": [digest]},
                                scope={"action": "approve.REVIEW", "target": f"task/{tsk}"}))
    with s.read() as u:
        assert task_trajectory_reasons(ReadView(u), tsk, now=NOW, production_hosts=[PROD]) == [why]   # requested only
    eng.transition(Command("approval", apr, "A01", 1, HUMAN, "grant", prj))
    with s.read() as u:
        assert task_trajectory_reasons(ReadView(u), tsk, now=NOW, production_hosts=[PROD]) == []
        assert task_trajectory_reasons(ReadView(u), new_id("tsk"), now=NOW, production_hosts=[PROD])[0].startswith("unknown")


# ------------------------------------------------------------------ S2.2.4 design first in planner admission
def test_design_first_admission_refuses_a_stale_or_uncovered_design_and_admits_the_covered_task(store):
    p = Platform(store, design_first=True)
    rid, planner = to_planning(p)
    adm = PlannerAdmission(p.eng, p.leases, design_first=p.cp._design_first)
    body = lambda *items: {"objectives": ["o1"], "add_tasks": list(items), "remove_task_ids": []}  # noqa: E731
    tok = planner.data["lease_token"]
    manual_design(p, dict(compilation(p), requirement_versions=[{"id": rid, "version": 7}]))
    with pytest.raises(Rejected) as exc:          # the design was made for another version of this requirement
        adm.submit(planner.entity_id, tok, body(build_item(rid)), idempotency_key="g0")
    assert any("FR-AC-04" in r and "current approved version is 1" in r for r in exc.value.reasons)
    manual_design(p, dict(compilation(p), requirement_versions=[{"id": rid, "version": 1}]))
    with pytest.raises(Rejected) as exc:
        adm.submit(planner.entity_id, tok, body(dict(build_item(rid), interface_refs=["IF-NOT-DESIGNED"])),
                   idempotency_key="g1")
    assert [r for r in exc.value.reasons if "FR-AC-04" in r] == [
        "FR-AC-04 design first: impl-1: IF-NOT-DESIGNED: task targets an interface the compilation does not define"]
    (impl,) = adm.submit(planner.entity_id, tok, body(dict(build_item(rid), interface_refs=["IF-APPROVE"])),
                         idempotency_key="g2")
    assert p.state("task", impl) == "PENDING"
    with p.store.read() as u:
        assert p.cp._design_first(ReadView(u), new_id("prj"), build_item(rid))[0].startswith(
            "no accepted design compilation")


def test_design_first_is_not_composed_by_default(store):
    p = Platform(store)
    rid, impl = to_implementation(p)                    # the phase 1 fixture design still admits (unchanged)
    assert p.state("task", impl) == "PENDING"
