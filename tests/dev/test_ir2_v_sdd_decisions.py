"""Internal review, round 4: decisions that never reached the work (V-SDD-01, 02, 05).

V-SDD-05: a wait escalated to the owner holds its project. The owner's answer did not end that hold: only the K4 API could, a plane
without one stopped for good and its trial ended STALLED with nothing pending. The wait's own hold now ends with the GRANT.
What it trusts: the approval's K2 state (WaitBounds._own_ask), the wait records and the project's hold fields, all written by the
control plane. ABSENT hold: nothing. OLDER COPY / ALTERNATE hold (a person's, before or after): never touched, and listed.
V-SDD-01: a refused constraint reaches the committer that keeps it, through the real run endpoint.
V-SDD-02: the whole-flow trial runs the verification plane's own workers."""
from __future__ import annotations

import pytest

from asmh.core.api import thaw
from asmh.evals.conductor import Conductor
from asmh.sched.waits import WAIT_HOLD
from tests.dev import test_integration_flow as IF
from tests.dev.test_integration_flow import store  # noqa: F401

KEY = "stage:DESIGN"


@pytest.fixture
def p(store):  # noqa: F811
    plat = IF.Platform(store)
    IF.to_requirements(plat)
    return plat


def ask(p, key=KEY, **kw):
    out = p.cp.waits.escalate(p.prj, key, f"{key} needs the owner", **kw)
    return out["escalation"]


def decide(p, aid, grant):
    if grant:
        p.approvals.grant(aid, IF.OWNER, p.approvals.record(aid)["binds_digest"])
    else:
        p.approvals.deny(aid, IF.OWNER)


def project(p):
    return thaw(p.proj("project", p.prj).data)


def pending(p):
    c = Conductor(p.cp, p.prj, human=None, launcher=None, workers={})
    return [d["kind"] for d in c.pending_human()]


def sweep(p):
    return p.cp._sweep_waits(p.prj)


# ------------------------------------------------------------------------------------------------ V-SDD-05
@pytest.mark.parametrize("hold_reason", [None, "CONVERGENCE_STALLED", "MERGE_TREE_MISMATCH: main"])
def test_the_owners_grant_ends_the_hold_of_the_wait_it_answers_once(p, hold_reason):
    aid = ask(p, hold_reason=hold_reason)
    assert project(p)["on_hold"] and p.cp.waits.release_holds(p.prj) == []          # open: held
    decide(p, aid, True)
    assert sweep(p) == [KEY] and not project(p)["on_hold"]
    assert p.cp.waits.owner_granted(p.prj, KEY) and pending(p) == []
    assert sweep(p) == []


def test_a_denial_keeps_the_project_held_is_listed_and_the_owner_can_take_it_back(p):
    aid = ask(p)
    decide(p, aid, False)
    assert sweep(p) == [] and project(p)["on_hold"]
    assert pending(p) == ["OWNER_DENIED_ESCALATION"]                 # before: nothing pending, so the trial ended STALLED
    assert p.cp.reopen_wait(p.prj, KEY, actor=IF.OWNER)["action"] == "REOPENED"
    assert not project(p)["on_hold"] and pending(p) == [] and not p.cp.waits.held(p.prj, KEY)


def test_a_denial_that_is_itself_the_step_ends_the_hold(p):
    aid = ask(p, deny_ends=True)
    decide(p, aid, False)
    assert sweep(p) == [KEY] and p.cp.waits.owner_decision(p.prj, KEY)[0] == "DENIED"


@pytest.mark.parametrize("second", ["open", "denied", "granted", "lapsed"])
def test_a_hold_that_two_waits_need_ends_with_the_last_answer(p, second):
    first, other = ask(p), ask(p, "merge:x")
    decide(p, first, True)
    if second == "lapsed":
        p.clock.advance(days=8)
        p.cp.waits.reask_lapsed(p.prj)
    elif second != "open":
        decide(p, other, second == "granted")
    assert sweep(p) == ([KEY] if second == "granted" else [])
    assert project(p)["on_hold"] is (second != "granted")


@pytest.mark.parametrize("when", ["before", "after"])
def test_a_persons_own_hold_is_never_released_and_is_said_to_be_pending(p, when):
    def hold():
        p.cp.lifecycle.hold(p.prj, "BUDGET: my review", actor=IF.SVC, expected_version=p.proj("project", p.prj).version)
    if when == "before":
        hold()
    aid = ask(p)
    if when == "after":
        hold()
    decide(p, aid, True)
    assert sweep(p) == [] and project(p)["on_hold"] and project(p)["hold_detail"] == "BUDGET: my review"
    assert pending(p) == ["PROJECT_ON_HOLD"]


def test_a_question_asked_while_the_hold_is_being_released_keeps_it(p, monkeypatch):
    decide(p, ask(p), True)
    w, put, late = p.cp.waits, p.cp.waits.engine.put_record, []

    def race(kind, rid, data, **kw):
        if not late and "hold_released_at" in data:
            late.append(1)
            ask(p, "merge:late")
        return put(kind, rid, data, **kw)
    monkeypatch.setattr(w.engine, "put_record", race)
    assert w.release_holds(p.prj) == [] and late and project(p)["on_hold"]


def test_the_hold_names_its_wait(p):
    ask(p, hold_reason="CONVERGENCE_STALLED")
    assert (project(p)["hold_reason"], project(p)["hold_detail"]) == ("CONVERGENCE_STALLED", f"{WAIT_HOLD}: {KEY}")


# ------------------------------------------------------------------------------------------------ V-SDD-01
def test_a_constraint_refused_at_the_run_endpoint_is_kept_for_its_rewrite(store):  # noqa: F811
    from tests.dev.k1_support import POLICY_BUNDLE
    p = IF.Platform(store, deployed_phase=1)            # from phase 2 on this kind of constraint has its evaluator
    elic = IF.to_requirements(p).entity_id
    tok = IF.run_task(p, elic)
    run = p.proj("task", elic).data["current_run_id"]
    ids = p.cp.run_identity(IF.RUN_KEYS, "k1")
    bearer = ids.issue(run_id=run, task_id=elic, project_id=p.prj, fencing_token=tok, audience="control_plane_run_api").token
    b2 = p.cp.run_endpoints(policy=IF.AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                            pipeline=p.cp.proposal_pipeline(decide=IF.ProposalDecider()))

    def post(body):
        r = IF._b2_call(p, b2, "proposals", run, bearer, {
            "task_id": elic, "proposal_id": IF.new_id("prp"), "kind": "constraint.add", "target": {"entity": "artifact"}, "body": body})
        return r.body
    out = post({"statement": "The service accepts at most 100 requests per minute from one client.", "priority": "MANDATORY",
                "check_kind": "MANUAL", "evidence_type": "DIFF"})
    assert out["status"] == "REJECTED"
    (kept,) = p.listing("record:refused_constraint")
    said = " ".join(e["message"] for e in out["errors"])
    assert kept.entity_id in said and "rewrite it ONCE" in said and "CR-0023" in said      # before: refused, nothing kept
    assert not p.listing("record:constraint")
