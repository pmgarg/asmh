"""S1.16.1 (FR-SM-12): control-plane guard predicates of asmh/sched/predicates.py and capabilities_verified, each
evaluated on the ReadView of a real store transaction. Unwired ports fail closed."""
from __future__ import annotations

from dataclasses import dataclass, field, replace

import pytest

from asmh.core.api import InMemoryStateStore, new_id
from asmh.core.statemachines import k2
from asmh.core.transitions import Command, GuardContext, ReadView, TransitionEngine
from asmh.policy.api import Directory
from asmh.sched.convergence import RECORD, ProjectCapabilities
from asmh.sched.predicates import RETIREMENT_STEPS, ControlPredicates, research_depth
from tests.dev.k5_fixtures import k5_entity

K2 = k2()
DIR = Directory({"olivia": {"kind": "human", "roles": ["owner"]}, "otto": {"kind": "human", "roles": ["operator"]},
                 "rita": {"kind": "human", "roles": ["reviewer"]}, "bot": {"kind": "agent_role", "roles": ["owner"]}})
SVC = {"id": "asmh-control-plane", "kind": "service"}
BUDGET = {"tokens": 1000, "cost_usd": 0.1, "wall_seconds": 600}


@dataclass
class World:
    store: InMemoryStateStore = field(default_factory=InMemoryStateStore)
    prj: str = field(default_factory=lambda: new_id("prj"))

    def __post_init__(self):
        self.engine = TransitionEngine(self.store, guards={}, effects={})
        self.put("project", self.prj, {"project_id": self.prj, "owner": "olivia", "risk_class": "LOW",
                                       "budget": {"tokens": 100000, "cost_usd": 5.0, "wall_seconds": 36000}})

    def put(self, machine, eid, data, state=None):
        self.engine.create(machine, eid, project_id=self.prj, actor=SVC, idempotency_key="c", data=k5_entity(machine, data))
        if state is not None:
            self.patch(machine, eid, state=state)
        return eid

    def patch(self, machine, eid, state=None, **data):
        """Place an entity directly (fixture only: the predicates under test read, they never fire)."""
        with self.store.transaction() as u:
            p = u.projections.get(machine, eid)
            u.projections.put(replace(p, state=state or p.state, data={**dict(p.data), **data}))

    def record(self, rtype, rid, data):
        self.engine.put_record(rtype, rid, data, project_id=data.get("project_id", self.prj), actor=SVC,
                               idempotency_key=f"r-{rid}")

    def ctx(self, machine, eid, *, actor=SVC, session=False, arg=None, transition="T11", **inputs):
        cm = self.store.read()                                   # held open for the life of the context
        self._open = getattr(self, "_open", []) + [cm]
        view = ReadView(cm.__enter__())
        ent = view.projection(machine, eid)
        gi = dict(inputs, **({"session": True} if session else {}))
        cmd = Command(machine, eid, transition, ent.version, actor, "k", self.prj, guard_inputs=gi)
        tr = K2.transition(transition)
        return GuardContext(view, cmd, machine, ent, tr, arg)


def human(who):
    return {"id": who, "kind": "human"}


# ------------------------------------------------------------------------------------------------ owner_action
def test_owner_action_needs_an_authenticated_human_holding_owner():
    w = World()
    cp = ControlPredicates(directory=DIR)
    assert cp.owner_action(w.ctx("project", w.prj, actor=human("olivia"), session=True, transition="P17"))[0]
    for actor, session in ((human("olivia"), False), (human("rita"), True), ({"id": "bot", "kind": "agent_role"}, True),
                           (SVC, True), ({"id": "olivia", "kind": "service"}, True)):
        ok, why = cp.owner_action(w.ctx("project", w.prj, actor=actor, session=session, transition="P17"))
        assert not ok and why
    assert not ControlPredicates().owner_action(w.ctx("project", w.prj, actor=human("olivia"), session=True,
                                                      transition="P17"))[0]


# ------------------------------------------------------------------------------------------------ suspension
def _suspended(w, reason, budget=BUDGET):
    tid = new_id("tsk")
    data = {"project_id": w.prj, "kind": "IMPLEMENTATION", "budget": budget, "suspended_from": "RUNNING"}
    if reason:
        data["suspension_reason"] = reason
    return w.put("task", tid, data, state="SUSPENDED")


def test_budget_suspension_resolves_only_when_a_new_run_could_reserve_again():
    w = World()
    cp = ControlPredicates(directory=DIR)
    ok, why = cp.suspension_resolved(w.ctx("task", _suspended(w, "BUDGET_EXHAUSTED", budget={"tokens": 0,
                                                                                           "cost_usd": 0,
                                                                                           "wall_seconds": 0})))
    assert not ok and "budget not raised" in why
    assert cp.suspension_resolved(w.ctx("task", _suspended(w, "BUDGET_EXHAUSTED")))[0]


def test_a_budget_suspension_resolves_only_when_the_refused_reservation_would_fit_again():
    # real-model run 13: the gateway's refused reservation was a full call's maximum, but the resume guard asked only
    # for the first-call floor (cost 0), so T11 fired at once, the new run was refused again: 100 runs, 105 escalations
    w = World()
    t = _suspended(w, "BUDGET_EXHAUSTED")
    cp = ControlPredicates(directory=DIR)
    assert cp.suspension_resolved(w.ctx("task", t))[0]                # nothing recorded: the floor decides (as before)
    w.patch("task", t, suspension_need={"tokens": 5000, "cost_usd": 0.5, "wall_seconds": 0})
    ok, why = cp.suspension_resolved(w.ctx("task", t))
    assert not ok and "budget not raised" in why                      # the floor fits, the refused call does not
    w.patch("task", t, budget={**BUDGET, "tokens": 5000, "cost_usd": 0.5})    # the owner raised the task budget
    assert cp.suspension_resolved(w.ctx("task", t))[0]


def test_a_malformed_recorded_need_never_resolves_a_budget_suspension():
    w = World()
    t = _suspended(w, "BUDGET_EXHAUSTED")
    w.patch("task", t, suspension_need={"cost_usd": -1})
    with pytest.raises(Exception):
        ControlPredicates(directory=DIR).suspension_resolved(w.ctx("task", t))


def test_a_resumed_run_keeps_its_spend_so_only_a_raised_task_budget_resolves_it():
    from asmh.core.budget import ACCOUNT, run_account_id
    w = World()
    t = _suspended(w, "BUDGET_EXHAUSTED")
    run = new_id("run")
    w.patch("task", t, current_run_id=run)
    w.record(ACCOUNT, run_account_id(run), {"kind": "run", "owner_id": run, "project_id": w.prj, "limits": BUDGET,
                                            "spent": {"tokens": 1000, "cost_usd": 0.1, "wall_seconds": 10},
                                            "reserved": {"tokens": 0, "cost_usd": 0, "wall_seconds": 0}})
    cp = ControlPredicates(directory=DIR)
    ok, why = cp.suspension_resolved(w.ctx("task", t))
    assert not ok and "run tokens" in why                            # the suspended run's account is spent
    w.patch("task", t, budget={**BUDGET, "tokens": 5000, "cost_usd": 0.5})    # the owner raised the task budget
    assert cp.suspension_resolved(w.ctx("task", t))[0]


def test_consultation_suspension_needs_a_current_ask_approval():
    w = World()
    t = _suspended(w, "CONSULTATION")
    asked = []

    def approval_ok(ctx, kind):
        asked.append((ctx.entity.entity_id, kind))
        return granted[0], "no GRANTED ASK"
    granted = [False]
    cp = ControlPredicates(directory=DIR, approval_ok=approval_ok)
    assert cp.suspension_resolved(w.ctx("task", t, actor=human("olivia"), session=True)) == (False, "no GRANTED ASK")
    granted[0] = True
    assert cp.suspension_resolved(w.ctx("task", t))[0] and asked[-1] == (t, "ASK")
    assert not ControlPredicates(directory=DIR).suspension_resolved(w.ctx("task", t))[0]       # no port: closed


def test_other_suspensions_are_resolved_by_a_human_resume_with_owner_or_operator():
    w = World()
    t = _suspended(w, "LOOP_DETECTED")
    cp = ControlPredicates(directory=DIR)
    assert cp.suspension_resolved(w.ctx("task", t, actor=human("otto"), session=True))[0]
    assert cp.suspension_resolved(w.ctx("task", t, actor=human("olivia"), session=True))[0]
    for actor, session in ((human("rita"), True), (human("otto"), False), (SVC, True)):
        assert not cp.suspension_resolved(w.ctx("task", t, actor=actor, session=session))[0]
    ok, why = cp.suspension_resolved(w.ctx("task", _suspended(w, None), actor=human("olivia"), session=True))
    assert not ok and "no suspension reason" in why


def test_t07_records_the_suspension_reason():
    w = World()
    eng = TransitionEngine(w.store, guards={"checkpoint_current": lambda c: True}, effects={
        "lease.release": lambda c: None, "escalation.create": lambda c: None})
    tid = w.put("task", new_id("tsk"), {"project_id": w.prj, "kind": "IMPLEMENTATION", "budget": BUDGET},
                state="VERIFYING")
    with w.store.read() as u:
        v = u.projections.get("task", tid).version
    eng.transition(Command("task", tid, "T07", v, SVC, "s1", w.prj, payload={"reason": "BUDGET_EXHAUSTED"}))
    with w.store.read() as u:
        d = u.projections.get("task", tid).data
    assert d["suspension_reason"] == "BUDGET_EXHAUSTED" and d["suspended_from"] == "VERIFYING"


def test_t07_records_the_refused_reservation_and_a_later_suspension_replaces_it():
    w = World()
    eng = TransitionEngine(w.store, guards={"checkpoint_current": lambda c: True}, effects={
        "lease.release": lambda c: None, "escalation.create": lambda c: None})
    tid = w.put("task", new_id("tsk"), {"project_id": w.prj, "kind": "IMPLEMENTATION", "budget": BUDGET,
                                        "suspension_need": {"tokens": 7}}, state="VERIFYING")
    with w.store.read() as u:
        v = u.projections.get("task", tid).version
    need = {"tokens": 900, "cost_usd": 0.09, "wall_seconds": 0}
    eng.transition(Command("task", tid, "T07", v, SVC, "s1", w.prj, payload={"reason": "BUDGET_EXHAUSTED",
                                                                                "need": need}))
    with w.store.read() as u:
        assert u.projections.get("task", tid).data["suspension_need"] == need


# ------------------------------------------------------------------------------------------------ Q04
def test_new_version_approved_needs_an_approved_successor():
    w = World()
    old = w.put("requirement", new_id("req"), {"project_id": w.prj, "version": 1}, state="APPROVED")
    new = w.put("requirement", new_id("req"), {"project_id": w.prj, "version": 2, "supersedes": old},
                state="PROPOSED")
    cp = ControlPredicates()
    assert not cp.new_version_approved(w.ctx("requirement", old, transition="Q04"))[0]
    w.patch("requirement", new, state="APPROVED")
    assert cp.new_version_approved(w.ctx("requirement", old, transition="Q04"))[0]
    assert not cp.new_version_approved(w.ctx("requirement", new, transition="Q04"))[0]


# ------------------------------------------------------------------------------------------------ depth selector
def _report(brownfield=None, technical="FEASIBLE", research_needed=()):
    r = {"feasibility": {"technical": technical, "research_needed": list(research_needed)}}
    if brownfield:
        r["brownfield_baseline"] = brownfield
    return r


@pytest.mark.parametrize("report,approved,verified,level", [
    (None, True, True, 2),                                              # no report: new product
    (_report(), False, True, 2),                                        # report not DISCOVERY-approved
    (_report(), True, True, 2),                                         # greenfield = new product
    (_report({"repo_commit": "a" * 40}), True, False, 2),               # brownfield not verified by the index
    (_report({"repo_commit": "a" * 40}), True, None, 2),                # no index port: not verified
    (_report({"repo_commit": "a" * 40}, technical="RISKY"), True, True, 2),
    (_report({"repo_commit": "a" * 40}, research_needed=["q"]), True, True, 2),
    (_report({"repo_commit": "a" * 40}), True, True, 0),
])
def test_depth_selector_c09_1(report, approved, verified, level):
    w = World()
    if report is not None:
        w.patch("project", w.prj, discovery_report=report)
    with w.store.read() as u:
        lvl, _ = research_depth(ReadView(u), w.prj, discovery_approved=lambda: approved,
                                brownfield_verified=None if verified is None else (lambda bb: verified))
    assert lvl == level
    cp = ControlPredicates(approval_ok=lambda ctx, kind: approved and kind == "DISCOVERY",
                           brownfield_verified=None if verified is None else (lambda bb: verified))
    ctx = w.ctx("project", w.prj, transition="P04")
    assert cp.no_research_required(ctx)[0] is (level < 2)
    assert cp.research_required(ctx)[0] is (level >= 2)


def test_a_paper_based_approved_requirement_needs_level_3():
    w = World()
    w.put("requirement", new_id("req"), {"project_id": w.prj, "source_refs": [{"source_id": "paper-1", "kind": "EQUATION", "value": "3"}]},
          state="APPROVED")
    with w.store.read() as u:
        assert research_depth(ReadView(u), w.prj, discovery_approved=lambda: True,
                              brownfield_verified=lambda bb: True) == (3, "paper_based_requirement")


# ------------------------------------------------------------------------------------------------ trigger facts
def test_trigger_facts_come_only_from_a_service_identity():
    w = World()
    cp = ControlPredicates()
    assert cp.redesign_needed(w.ctx("project", w.prj, transition="P09", failure_class="ARCHITECTURAL_LIMIT"))[0]
    assert cp.redesign_needed(w.ctx("project", w.prj, transition="P09", unimplementable_interface=True))[0]
    assert not cp.redesign_needed(w.ctx("project", w.prj, transition="P09", failure_class="TIMEOUT"))[0]
    assert not cp.redesign_needed(w.ctx("project", w.prj, actor={"id": "builder-1", "kind": "agent_role"},
                                        transition="P09", failure_class="ARCHITECTURAL_LIMIT"))[0]
    stated = {"system_outcome": "FAIL", "failure_class": "TEST_ASSERTION", "system_record": "art_sys1"}
    # CP20-02 residual: the stated failure is re-read from committed state; without the reader P11 fails closed
    assert not cp.system_verification_failed(w.ctx("project", w.prj, transition="P11", **stated))[0]
    failure = {"record": "art_sys1", "failure_class": "TEST_ASSERTION", "diagnosis": {"recovery_class": "LOCAL_DEFECT"}}
    cp = ControlPredicates(system_failure=lambda view, pid: failure if pid == w.prj else None)
    assert cp.system_verification_failed(w.ctx("project", w.prj, transition="P11", **stated))[0]
    for facts in ({"system_outcome": "FAIL", "failure_class": "POLICY_DENIAL"},
                  {"system_outcome": "PASS", "failure_class": "TEST_ASSERTION"}):
        assert not cp.system_verification_failed(w.ctx("project", w.prj, transition="P11",
                                                        **dict(stated, **facts)))[0]
    assert not cp.system_verification_failed(w.ctx("project", w.prj, actor=human("olivia"), session=True,
                                                    transition="P11", **stated))[0]


def test_p11_states_only_the_latest_controller_diagnosed_failure_once():
    """CP20-02 residual: P11's trigger facts must name the project's latest failed system verification (D's
    system_failure: the current system request's FAIL), with the class the controller diagnosed, and that failure must
    not have sent the project back already (P11's PLANNING task cites it)."""
    w = World()
    failure = {"record": "art_sys1", "failure_class": "TEST_ASSERTION", "diagnosis": {"recovery_class": "LOCAL_DEFECT"}}
    cp = ControlPredicates(system_failure=lambda view, pid: failure)
    stated = {"system_outcome": "FAIL", "failure_class": "TEST_ASSERTION", "system_record": "art_sys1"}
    assert cp.system_verification_failed(w.ctx("project", w.prj, transition="P11", **stated)) == (True, "")
    for facts in ({"system_record": "art_older"}, {"system_record": None}, {"failure_class": "COMPILE_ERROR"}):
        ok, why = cp.system_verification_failed(w.ctx("project", w.prj, transition="P11", **dict(stated, **facts)))
        assert not ok and why, facts
    none = ControlPredicates(system_failure=lambda view, pid: None)        # no current FAIL (e.g. a newer request)
    assert not none.system_verification_failed(w.ctx("project", w.prj, transition="P11", **stated))[0]
    w.put("task", new_id("tsk"), {"project_id": w.prj, "kind": "PLANNING",
                                  "reason": [{"type": "SYSTEM_VERIFICATION", "id": "art_sys1"}]}, state="SUCCEEDED")
    ok, why = cp.system_verification_failed(w.ctx("project", w.prj, transition="P11", **stated))
    assert not ok and "already sent the project back" in why


# ------------------------------------------------------------------------------------------------ project facts
def test_change_request_must_be_recorded_and_accepted_by_an_owner():
    w = World()
    cp = ControlPredicates(directory=DIR)

    def with_cr(cr_id):
        w.patch("project", w.prj, change_request=cr_id)
        return w.ctx("project", w.prj, transition="P15")
    assert not cp.change_request_accepted(with_cr(new_id("art")))[0]
    cr = {}
    for name, pid, by in (("rita", w.prj, {"id": "rita", "kind": "human"}),
                          ("olivia", w.prj, {"id": "olivia", "kind": "human"}), ("other", new_id("prj"), "olivia")):
        cr[name] = new_id("art")
        w.record("change_request", cr[name], {"project_id": pid, "accepted_by": by})
    assert not cp.change_request_accepted(with_cr(cr["rita"]))[0]
    assert cp.change_request_accepted(with_cr(cr["olivia"]))[0]
    assert not cp.change_request_accepted(with_cr(cr["other"]))[0]
    assert not ControlPredicates().change_request_accepted(with_cr(cr["olivia"]))[0]


def test_ports_fail_closed_and_decide_when_wired():
    w = World()
    ctx = w.ctx("project", w.prj, transition="P12")
    bare = ControlPredicates()
    for name in ("system_evidence_current", "runtime_manifest_current", "retirement_complete"):
        ok, why = getattr(bare, name)(ctx)
        assert not ok and "fail closed" in why
    cp = ControlPredicates(system_evidence=lambda v, p: ["PASS", "PASS"], runtime_manifest=lambda v, p: True)
    assert cp.system_evidence_current(ctx)[0] and cp.runtime_manifest_current(ctx)[0]
    assert not ControlPredicates(system_evidence=lambda v, p: ["PASS", "FAIL"]).system_evidence_current(ctx)[0]
    assert not ControlPredicates(system_evidence=lambda v, p: []).system_evidence_current(ctx)[0]
    assert not ControlPredicates(runtime_manifest=lambda v, p: (False, "stale")).runtime_manifest_current(ctx) \
        == (True, "")


def test_retirement_needs_every_step_from_the_projects_operations_task():
    w = World()
    seen = []

    def ev(view, pid, ops):
        seen.append(set(ops))
        return done
    done = {"deletion_proof"}
    cp = ControlPredicates(retirement_evidence=ev)
    ok, why = cp.retirement_complete(w.ctx("project", w.prj, transition="P18"))
    assert not ok and "no retirement OPERATIONS task" in why
    ops = w.put("task", new_id("tsk"), {"project_id": w.prj, "kind": "OPERATIONS"})
    ok, why = cp.retirement_complete(w.ctx("project", w.prj, transition="P18"))
    assert not ok and "credentials_revoked" in why and seen[-1] == {ops}
    done = set(RETIREMENT_STEPS)
    assert cp.retirement_complete(w.ctx("project", w.prj, transition="P18"))[0]


# ------------------------------------------------------------------------------------------------ P10 capabilities
def test_capabilities_verified_is_rederived_from_current_evidence_in_the_transaction():
    w = World()
    req = w.put("requirement", new_id("req"), {"project_id": w.prj, "version": 1, "criteria": ["c.AC1"]},
                state="APPROVED")
    results = {"c.AC1": ("PASS", ["ev1"])}
    caps = ProjectCapabilities(w.engine, criterion_results=lambda view, pid, crit: {c: results[c] for c in crit})
    g = caps.guards()["capabilities_verified"]
    assert g(w.ctx("project", w.prj, transition="P10")) == (False, "no capability register")
    caps.define(w.prj, [{"id": "CAP-1", "name": "c", "requirement_refs": [{"id": req, "version": 1}]}],
                actor=SVC, idempotency_key="d")
    assert g(w.ctx("project", w.prj, transition="P10"))[0]           # stored NOT_STARTED, evidence says VERIFIED
    results["c.AC1"] = (None, [])                                     # evidence went stale since
    ok, why = g(w.ctx("project", w.prj, transition="P10"))
    assert not ok and "CAP-1" in why
    bare = ProjectCapabilities(w.engine).guards()["capabilities_verified"]
    assert not bare(w.ctx("project", w.prj, transition="P10"))[0]    # no evidence source: closed
    with w.store.read() as u:
        assert u.projections.get(f"record:{RECORD}", w.prj) is not None
