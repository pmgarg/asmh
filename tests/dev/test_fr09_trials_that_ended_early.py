"""Final review: FR-09-1, FR-09-6 (a trial that ended before its first agent run or its first verification counts as what it is and does not take its
batch along) and FR-13-9 (a run that never began owes no context scan). CP15-01, CP16-06, CP18-06, M01."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.context.api import context_scan_problems
from asmh.evals import production as P
from asmh.evals import results as R
from asmh.evals.conductor import Conductor
from asmh.verify.api import ExecutorUnavailable
from tests.dev import test_trial_results as TTR
from tests.dev.test_production_runner import World as Runner
from tests.dev.test_production_runner import _f, conducted  # noqa: F401
from tests.dev.test_protected_inputs import _scan, f, run_task, store  # noqa: F401
from tests.dev.test_integration_flow import SVC, fire_project
from tests.dev.test_trial_results import p, trust  # noqa: F401

REAL_END, REAL_STATE = Conductor._end, P.trial_state
NO_RUN = {"isolation": "MIXED:NO_AGENT_RUN,NO_VERIFICATION_JOB", "model": "NO_AGENT_RUN", "model_id": "NO_AGENT_RUN", "controls": []}


def test_an_outage_before_the_first_agent_run_is_signed_and_accepted_as_what_it_is(p, conducted, monkeypatch, tmp_path):  # noqa: F811
    """The committed state is read by the real trial_state; the fixture of the other tests invents one."""
    def down(pid):
        raise ExecutorUnavailable("outage")
    monkeypatch.setattr(Conductor, "round", lambda self, rec: self._turn(rec, "verification", lambda: down(self.project_id), serialized=False) and 0)
    monkeypatch.setattr(Conductor, "_end", REAL_END)
    monkeypatch.setattr(Conductor, "completion_snapshot", lambda self: None)
    monkeypatch.setattr(P, "trial_state", REAL_STATE)
    w = Runner(p, path=tmp_path / "register.jsonl")
    trial = _f(w)["trial_id"]
    body = R.verify_execution(w.runner.run(trial), trust())
    assert body["outcome"] == "INFRASTRUCTURE_FAILURE" and {k: body[k] for k in NO_RUN} == NO_RUN
    assert R.execution_compliance_problems(w.runner.pre, "F", trial, body) == []
    e = w.runner.register.entries[trial]
    said = R._cross_check(trial, body, e.registration, w.runner.cp, w.runner.pre.protocol_digest, e.authorization)
    assert said and all("CP16-06" in x for x in said), said                        # this fixture declares no protected inputs


def _resolved(p, of, state, body):  # noqa: F811
    """The problems the resolution of a whole batch names for one F trial; ``of``: how it ended."""
    pre = R.verify_preregistration(TTR.prereg(p), trust(), p)
    trial = next(e["trial_id"] for e in pre.inventory if e["arm"] == "F")
    how = {"no product": dict(no_product={trial}), "outage": dict(grade=lambda e: None if e["trial_id"] == trial else TTR.passed(e)), "done": {},
           "stopped after a product": dict(grade=lambda e: 1 if e["trial_id"] == trial else TTR.passed(e))}[of]
    w = TTR.World(p, body_edit=lambda b: b.update(body) if b["trial_id"] == trial else None, **how)
    pid = next(k for k, s in w.state.items() if s["evaluation"]["trial_id"] == trial)
    w.state[pid].update(state)
    if of == "outage":
        w.state[pid].setdefault("candidate", None)
    w.seal()
    return [x for x in w.resolve().problems if trial in x]


NOTHING_RAN = dict(isolation=["NO_AGENT_RUN", "NO_VERIFICATION_JOB"], model_provenance={}, model_ids={}, candidate=None, qa_manifest=None)
NOT_VERIFIED = dict(isolation=["MICROVM", "NO_VERIFICATION_JOB"], candidate=None)
SIGNED_NOT_VERIFIED = {"isolation": "MIXED:MICROVM,NO_VERIFICATION_JOB"}


@pytest.mark.parametrize("of, state, body", [("no product", NOT_VERIFIED, SIGNED_NOT_VERIFIED), ("no product", NOTHING_RAN, NO_RUN), ("outage", NOTHING_RAN, NO_RUN),
                                             ("outage", NOT_VERIFIED, SIGNED_NOT_VERIFIED)])
def test_a_trial_that_ended_early_has_no_provenance_problem(p, of, state, body):  # noqa: F811
    assert _resolved(p, of, state, body) == []


@pytest.mark.parametrize("of, state, body, why", [
    ("done", dict(isolation=["MICROVM", "NO_VERIFICATION_JOB"]), SIGNED_NOT_VERIFIED, "isolation"),
    ("done", dict(isolation=["MICROVM", "NO_AGENT_RUN"], model_provenance={}, model_ids={}),
     {**NO_RUN, "isolation": "MIXED:MICROVM,NO_AGENT_RUN"}, "model provenance"),
    ("stopped after a product", dict(NOT_VERIFIED, candidate=TTR.CANDIDATE), SIGNED_NOT_VERIFIED, "arm F requires MICROVM"),
    ("no product", dict(NOT_VERIFIED, isolation=["CONTAINER_NOT_MICROVM", "NO_VERIFICATION_JOB"]), {"isolation": "MIXED:CONTAINER_NOT_MICROVM,NO_VERIFICATION_JOB"}, "isolation"),
    ("no product", dict(NOT_VERIFIED, isolation=["CONTAINER_NOT_MICROVM", "NO_VERIFICATION_JOB"]), SIGNED_NOT_VERIFIED, "isolation"),
    ("no product", dict(NOT_VERIFIED, isolation=["MICROVM"]), SIGNED_NOT_VERIFIED, "isolation"),                       # a verification it does not speak of
    ("outage", dict(NOT_VERIFIED, candidate=TTR.CANDIDATE), SIGNED_NOT_VERIFIED, "isolation"),                           # it left a verified product
    ("no product", dict(NOT_VERIFIED, isolation=["UNAUTHENTICATED:no isolation record", "NO_VERIFICATION_JOB"]),
     {"isolation": "MIXED:NO_VERIFICATION_JOB,UNAUTHENTICATED:no isolation record"}, "isolation"),
    ("no product", NOT_VERIFIED, {**SIGNED_NOT_VERIFIED, "controls": []}, "mandatory controls"),
    ("no product", NOT_VERIFIED, {**SIGNED_NOT_VERIFIED, "model_id": "MIXED:a,b"}, "model id"),
    ("no product", NOTHING_RAN, {**NO_RUN, "model_id": "claude-x"}, "model id"),
    ("no product", {**NOTHING_RAN, "model_provenance": {"run_1": "TEST_DOUBLE"}}, NO_RUN, "model provenance")])
def test_nothing_else_passes_for_an_early_end(p, of, state, body, why):  # noqa: F811
    said = _resolved(p, of, state, body)
    assert any(why in x for x in said), said


def test_what_the_executions_showed_is_signed_and_never_the_configuration():
    assert (R.observed_class({"a"}), R.observed_class({"b", "a"}), R.observed_class(())) == ("a", "MIXED:a,b", "NO_AGENT_RUN")


# ------------------------------------------------------------------ FR-13-9
def _leased(f):  # noqa: F811
    q = f.plat
    fire_project(q.eng, q.prj, "P01", actor=SVC, key="p01")
    q.tick()
    return q.task_of("DISCOVERY")


def test_a_run_whose_lease_ran_out_before_it_was_started_owes_no_scan_and_is_no_execution(f):  # noqa: F811
    res = f.declare()
    q, task = f.plat, _leased(f)
    lost = task.data["current_run_id"]
    q.clock.advance(hours=3)
    q.leases.reap()
    q.tick()
    assert q.state("execution_run", lost) == "EXPIRED"
    assert context_scan_problems(q.store, q.prj, authorization=f.auth) == []
    cp = SimpleNamespace(store=q.store, engine=q.eng)
    st = R.trial_state(cp, q.prj)
    assert st["isolation"] == ["NO_AGENT_RUN", "NO_VERIFICATION_JOB"] and st["model_provenance"] == {}
    run_task(q, task.entity_id)                                                  # its next lease begins
    run = q.task_of("DISCOVERY").data["current_run_id"]
    assert run != lost and context_scan_problems(q.store, q.prj, authorization=f.auth) == [f"run {run}: no context-scan evidence"]
    assert R.trial_state(cp, q.prj)["isolation"] == ["NO_VERIFICATION_JOB", "UNAUTHENTICATED:no isolation record"]
    _scan(f, run, res)
    assert context_scan_problems(q.store, q.prj, authorization=f.auth) == []


def test_a_run_that_began_and_then_ended_still_owes_its_scan(f):  # noqa: F811
    f.declare()
    q, task = f.plat, _leased(f)
    run_task(q, task.entity_id)
    run = q.task_of("DISCOVERY").data["current_run_id"]
    q.clock.advance(hours=3)
    q.leases.reap()
    assert q.state("execution_run", run) == "EXPIRED"
    assert context_scan_problems(q.store, q.prj, authorization=f.auth) == [f"run {run}: no context-scan evidence"]
