"""CP20-02 residual (cold review 2): no production component fired K2 P11 (verification.failed: system-level verification
failed with a repairable class -> IMPLEMENTATION with a PLANNING task); the composed multi-task test fired it by hand.

K2 names the trigger and its guard (system_verification_failed, a TRIGGER_FACT), the project machine is "owned by C02,
driven by C03", and asmh/sched/triggers.py leaves P11 with its source, the system verification. Now:

* D's SystemVerification records the failure classes it observed on the system record and offers ``system_failure``
  (the latest FAIL of the CURRENT system request, with the C13.10 rule-label diagnosis);
* A's ``ControlPlane.route_system_failure`` is the source: composed by the verification plane as the system
  verification's ``on_failure``, it fires P11 as the control plane for a repairable diagnosis (never for UNKNOWN,
  environment or policy classes, which K2 gives no transition);
* A's ``system_verification_failed`` re-reads the stated record (latest FAIL of the current request, same diagnosed
  class) and refuses one that P11 already used (its PLANNING task cites the record), so nothing is stated by hand and a
  failure sends the project back at most once.
"""
from __future__ import annotations

from dataclasses import replace

import pytest

from asmh.core.api import Command, InMemoryStateStore, PreconditionFailed, ReadView, new_id, thaw
from asmh.verify.api import system_failure
from asmh.verify.jobs import CONTROLLER
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_service import needs_grader
from tests.dev.test_verify_system import s  # noqa: F401 (the built, verified task of test_verify_system)

SVC = {"id": "asmh-control-plane", "kind": "service"}


def _place(p, state):
    """Fixture only: put the project in `state` (P10's own guards are tested elsewhere)."""
    pj = p.proj("project", p.prj)
    with p.store.transaction() as u:
        u.projections.put(replace(pj, state=state))


def _request(p):
    """The controller's system verification request, as P10's verification.enqueue(system) records it."""
    rid = new_id("art")
    p.clock.advance(seconds=1)
    p.eng.put_record("verification_request", rid, {"subject": {"machine": "project", "id": p.prj}, "transition_id": "P10",
                                                   "event_id": new_id("evt"), "scope": "system", "run_id": None,
                                                   "enqueued_at": p.clock.iso(), "by": CONTROLLER["id"]},
                     project_id=p.prj, actor=dict(CONTROLLER), idempotency_key=rid)
    return rid


def _system_record(p, request_id, outcome, classes):
    rid = new_id("art")
    p.clock.advance(seconds=1)
    p.eng.put_record("system_verification", rid, {
        "project_id": p.prj, "request_id": request_id, "by": CONTROLLER["id"], "candidate": "c" * 40,
        "outcome": outcome, "failures": [{"level": 2, "obligation_id": "TO-ADD", "criterion": "x", "failure_class": c}
                                         for c in classes],
        "verified_at": p.clock.iso()}, project_id=p.prj, actor=dict(CONTROLLER), idempotency_key=rid)
    return rid


def _planning_reasons(p):
    return [thaw(t.data.get("reason")) for t in p.tasks("PLANNING") if t.data.get("reason")]


@pytest.fixture
def p():
    plat = IF.Platform(InMemoryStateStore())
    IF.to_implementation(plat)
    _place(plat, "VERIFICATION")
    return plat


def test_a_repairable_system_failure_is_routed_to_p11_once_by_the_control_plane(p):
    req = _request(p)
    assert p.cp.route_system_failure(p.prj) is None                            # no record yet: nothing to route
    rec = _system_record(p, req, "FAIL", ["TEST_FAILED"])
    with p.store.read() as u:
        f = system_failure(ReadView(u), p.prj)
    assert f["record"] == rec and f["failure_class"] == "TEST_ASSERTION"
    assert f["diagnosis"]["recovery_class"] == "LOCAL_DEFECT" and f["diagnosis"]["recovery_action"] == "REPAIR"
    planning = len(p.tasks("PLANNING"))
    assert p.cp.route_system_failure(p.prj) == {"action": "P11", "record": rec, "failure_class": "TEST_ASSERTION"}
    assert p.state("project", p.prj) == "IMPLEMENTATION"
    assert len(p.tasks("PLANNING")) == planning + 1
    assert [{"type": "SYSTEM_VERIFICATION", "id": rec}] in _planning_reasons(p)  # the planner's reason
    assert p.cp.route_system_failure(p.prj) is None                            # not in VERIFICATION any more
    # back in VERIFICATION before P10's new request is recorded: the same failure never sends it back again
    _place(p, "VERIFICATION")
    assert p.cp.route_system_failure(p.prj) is None
    pj = p.proj("project", p.prj)
    with pytest.raises(PreconditionFailed):                                    # nor by hand, whatever the key
        p.eng.transition(Command("project", p.prj, "P11", pj.version, SVC, new_id("evt"), p.prj,
                                 guard_inputs={"system_outcome": "FAIL", "failure_class": "TEST_ASSERTION",
                                               "system_record": rec}))
    # the new request (P10 re-entered VERIFICATION): the old FAIL is not the current request's
    _request(p)
    with p.store.read() as u:
        assert system_failure(ReadView(u), p.prj) is None
    assert p.cp.route_system_failure(p.prj) is None and p.state("project", p.prj) == "VERIFICATION"


@pytest.mark.parametrize("classes", [["SANDBOX_ERROR"], ["TIMEOUT"], ["POLICY_DENIED"], [], ["SOMETHING_NEW"]])
def test_a_failure_that_is_not_repairable_fires_nothing(p, classes):
    rec = _system_record(p, _request(p), "FAIL", classes)
    act = p.cp.route_system_failure(p.prj)
    assert act["action"] == "SYSTEM_FAILURE_NOT_REPAIRABLE" and act["record"] == rec
    assert p.state("project", p.prj) == "VERIFICATION"


@pytest.mark.parametrize("outcome", ["PASS", "UNVERIFIABLE"])
def test_only_a_failed_system_verification_is_routed(p, outcome):
    _system_record(p, _request(p), outcome, ["TEST_FAILED"] if outcome != "PASS" else [])
    assert p.cp.route_system_failure(p.prj) is None and p.state("project", p.prj) == "VERIFICATION"


def test_stated_facts_must_match_the_controller_record(p):
    """A service stating P11 by hand is refused unless every fact is the controller's: the latest FAIL record of the
    current request and its diagnosed class. A human or an agent never states it."""
    rec = _system_record(p, _request(p), "FAIL", ["TEST_FAILED"])
    latest = _system_record(p, _request(p), "FAIL", ["TEST_FAILED"])         # the later request's record
    for actor, facts in ((SVC, {"system_record": rec}),                        # not the latest
                         (SVC, {"system_record": latest, "failure_class": "COMPILE_ERROR"}),
                         (SVC, {"system_record": latest, "system_outcome": "PASS"}),
                         ({"id": "olivia", "kind": "human"}, {"system_record": latest}),
                         ({"id": "builder-1", "kind": "agent_role"}, {"system_record": latest})):
        pj = p.proj("project", p.prj)
        gi = dict({"system_outcome": "FAIL", "failure_class": "TEST_ASSERTION"}, **facts)
        with pytest.raises(PreconditionFailed):
            p.eng.transition(Command("project", p.prj, "P11", pj.version, actor, new_id("evt"), p.prj, guard_inputs=gi))
        assert p.state("project", p.prj) == "VERIFICATION"
    assert p.cp.route_system_failure(p.prj)["action"] == "P11"


@needs_grader
def test_the_system_verification_worker_routes_its_own_failed_run_to_p11(s):  # noqa: F811
    """End to end on the real isolated verifier: the integrated candidate's protected test FAILs; the system worker
    (with the route the verification plane composes) records the failure classes and P11 fires from it in the same
    round, as the control plane; no one states the trigger."""
    _place(s.p, "VERIFICATION")
    req = _request(s.p)
    repo, sha = TVS.make_repo(s.repo.parent / "bad", "def add(a, b):\n    return a - b\n",
                              {"server.py": TVI.SERVER % {"probes": [], "skew": 0}})
    s.sys.on_failure = s.p.cp.route_system_failure
    acts = s.sys.work(s.p.prj, system_job=lambda r: dict(s.sjobs(r), candidate=sha, repo=repo))
    assert [a["action"] for a in acts] == ["VERIFIED", "P11"], acts
    assert acts[0]["outcome"] == "FAIL" and acts[1]["failure_class"] == "TEST_ASSERTION"
    rec = s.p.proj("record:system_verification", acts[0]["record"])
    assert rec.data["request_id"] == req and {f["failure_class"] for f in rec.data["failures"]} == {"TEST_FAILED"}
    assert s.p.state("project", s.p.prj) == "IMPLEMENTATION"
    assert [{"type": "SYSTEM_VERIFICATION", "id": acts[0]["record"]}] in _planning_reasons(s.p)
    assert s.sys.work(s.p.prj, system_job=lambda r: None) == []               # routed once; nothing pending
