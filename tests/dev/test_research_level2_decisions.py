"""S5.1.3 (FR-RS-03, AT-FR-RS-03; LLD C09.10 to C09.12, SR-04, SR-13) and S5.3.6 (FR-SM-14, AT-FR-SM-14): the decision a level 2 or 3 research leads to,
and the review by an expert as a choice; through the controller of a phase 5 plane on the real store. The reproduction of a paper is
asmh.research.paper's: here its port answers with a record, or with nothing."""
from __future__ import annotations

import copy

import pytest

from asmh.arch.api import CapabilityRegister
from asmh.core.api import NotFound, PolicyDenied, ValidationError
from asmh.research import api as R
from tests.dev.research_world import World
from tests.dev.test_research_level2_gate import answered, fresh
from tests.dev.test_research_level2_plan import failed

OWNER = {"id": "olga", "kind": "human"}
REPRODUCED = {"contract": "art_1", "frozen": True, "problems": []}


def done(level=2):
    """A research with all its evidence, ended."""
    w = World(phase=5, selected=level)
    if level == 3:
        std = w.std_plan
        w.std_plan = lambda: {**std(), "level": 3}
    w.happy_path()
    w.end()
    w.ctl.human_roles = lambda i: {"olga": ("owner",), "quinn": ("qa",)}.get(i, ())
    return w


def refs(w):
    c = w.ctl.control(w.prj, w.task)
    return [{"id": i, "version": w.ctl._get(rt, i).version} for rt, i in (("research_plan", c["plan_id"]), ("claim_ledger", c["ledger_id"]))]


def adr(w, **kw):
    return {"title": "Storage", "context": "one server", "choice": "postgres", "evidence_refs": refs(w), "unresolved_limitations": [], "options": [
        {"name": "postgres", "pros": ["no lost updates (CLM-1)"], "cons": [], "evidence_claims": ["CLM-1"]},
        {"name": "sqlite", "pros": [], "cons": ["one writer at a time, where CLM-1 needs many"], "evidence_claims": ["CLM-1"]}], **kw}


def review(w, kind="REVIEW"):
    rec = w.ctl.resolution_subject(w.prj, w.task)
    return w.approvals.grant(kind, rec.entity_id, R.plan_record_digest(rec.data))


# ------------------------------------------------------------------------------------------------ level 2
def test_at_fr_rs_03_a_level_2_decision_compares_options_with_evidence():
    """AT-FR-RS-03: the honest case, as a draft and as a decision."""
    w = done()
    assert w.ctl.adr_problems(w.prj, adr(w), draft=True) == [] and w.ctl.adr_problems(w.prj, adr(w)) == []


@pytest.mark.parametrize("edit, why", [
    (lambda a: a["options"][1].update(evidence_claims=[]), "option 'sqlite' cites no claim"),
    (lambda a: a["options"][1].update(evidence_claims=["CLM-1", "CLM-7"]), "CLM-7, which the claim ledger"),
    (lambda a: a["options"][0].update(pros=["it is fast"]), "a pro of option 'postgres' names no claim"),
    (lambda a: a["options"][0].update(cons=["harder to run (CLM-10)"]), "a con of option 'postgres' names no claim"),
    (lambda a: a["options"][1].update(cons=[]), "neither a pro nor a con"),
    (lambda a: a["evidence_refs"].pop(0), "must name the research plan"), (lambda a: a["evidence_refs"].pop(1), "must name the claim ledger"),
    (lambda a: a["evidence_refs"].insert(0, dict(a["evidence_refs"][1], version=1)), "in more than one version"),
    (lambda a: a["evidence_refs"][1].update(version=99), "must name the claim ledger"), (lambda a: a["evidence_refs"][0].update(version=0), "must name the research plan"),
], ids=["no claim", "unknown claim", "pro without", "another claim's number", "nothing said", "no plan", "no ledger", "two versions", "future version", "no version"])
def test_at_fr_rs_03_a_decision_without_its_evidence_is_refused_in_the_run_and_later(edit, why):
    """AT-FR-RS-03."""
    w = done()
    a = adr(w)
    edit(a)
    for draft in (True, False):
        assert any(why in e for e in w.ctl.adr_problems(w.prj, a, draft=draft)), w.ctl.adr_problems(w.prj, a, draft=draft)


def test_at_fr_rs_03_a_decision_says_what_stays_open_unless_the_research_was_sufficient():
    """AT-FR-RS-03, C09.11."""
    w = World(phase=5, selected=2)
    w.commit(w.std_plan())
    p = answered(w, w.std_plan())
    w.end()
    a = adr(w)
    assert w.ctl.outcome(w.prj, w.task) == "INCONCLUSIVE" and p
    assert w.ctl.adr_problems(w.prj, a, draft=True) == []                                  # the author cannot know how the research will end
    assert ["`unresolved_limitations` must say what stays open" in e for e in w.ctl.adr_problems(w.prj, a)] == [True]
    assert w.ctl.adr_problems(w.prj, {**a, "unresolved_limitations": ["p95 was not measured"]}) == []


def test_at_fr_rs_03_a_decision_waits_for_the_end_of_the_research_and_the_audit_of_its_report():
    """AT-FR-RS-03, FR-RS-10."""
    w = done()
    a = adr(w)
    w.put("task", w.task, "RUNNING", {})
    assert "still works" in w.ctl.adr_problems(w.prj, a)[0] and w.ctl.adr_waits(w.prj, a) == w.ctl.adr_problems(w.prj, a)
    assert w.ctl.adr_problems(w.prj, a, draft=True) == []
    w.end()
    w.report(recommendation="Use SQLite")
    w.check(statements=w.GOOD_STATEMENTS)
    a = adr(w, unresolved_limitations=["none known"])
    assert any("SR-13: the last research report has not passed its audit" in e for e in w.ctl.adr_problems(w.prj, a))


def test_at_fr_rs_03_a_claim_that_says_something_else_since_is_read_again():
    """AT-FR-RS-03: the decision binds what its author read; a check of the same words changes nothing."""
    w, p = fresh(selected=2)
    p = w.start(p, "ST-1")
    w.fetch()
    w.add_evidence(w.ledger([w.pg_claim(subtasks=["ST-1", "ST-2"])], [w.pg_source()]))
    a = adr(w, unresolved_limitations=["x"])
    w.check()
    w.end()
    assert w.ctl.adr_problems(w.prj, a) == [] and w.ctl.adr_problems(w.prj, a, draft=True) != []       # a new draft cites the checked version
    w.add_evidence(w.ledger([w.pg_claim(subtasks=["ST-1", "ST-2"], statement="Serializable isolation prevents write skew")], [w.pg_source()]))
    w.check()
    assert any("CLM-1 says something else since version" in e for e in w.ctl.adr_problems(w.prj, a))
    assert w.ctl.adr_problems(w.prj, adr(w, unresolved_limitations=["x"])) == []


def test_at_fr_rs_03_a_decision_on_other_research_or_before_phase_5_is_not_touched():
    """AT-FR-RS-03: only an ADR that cites level 2 or 3 research answers for it."""
    w = done()
    assert w.ctl.adr_problems(w.prj, adr(w, evidence_refs=[{"id": "art_other", "version": 1}])) == []
    v = World()
    v.commit(v.std_plan())
    assert v.ctl.adr_problems(v.prj, {"options": [], "evidence_refs": [{"id": v.ctl.control(v.prj, v.task)["plan_id"], "version": 1}]}) == []


# ------------------------------------------------------------------------------------------------ level 3
def test_at_fr_rs_03_a_level_3_decision_carries_its_reproduction_and_the_review_of_an_expert():
    """AT-FR-RS-03: honest case; the outcome is EXPERT_REVIEW_REQUIRED whatever the evidence says."""
    w = done(3)
    w.ctl.reproduction = lambda _view, _pid, _tid: REPRODUCED
    assert w.ctl.outcome(w.prj, w.task) == "EXPERT_REVIEW_REQUIRED"
    assert ["GRANTED REVIEW by an expert" in e for e in w.ctl.adr_problems(w.prj, adr(w))] == [True] and not w.ctl.resolution(w.prj, w.task)[0]
    assert w.ctl.adr_waits(w.prj, adr(w)) == w.ctl.adr_problems(w.prj, adr(w))               # the expert's to cure: nobody refuses the ADR for it
    review(w)
    assert w.ctl.adr_problems(w.prj, adr(w)) == [] and w.ctl.resolution(w.prj, w.task) == (True, "")


@pytest.mark.parametrize("got, why", [
    (None, "no reproduction of the paper is on record"), ({**REPRODUCED, "frozen": False}, "is not frozen"), ({**REPRODUCED, "contract": None}, "is not frozen"),
    ({}, "is not frozen"), ({**REPRODUCED, "frozen": "yes"}, "is not frozen"), ({**REPRODUCED, "problems": ["table 2: 0.91 is outside 0.95 +- 0.01"]}, "table 2: 0.91")])
def test_at_fr_rs_03_a_level_3_decision_without_a_reproduction_within_its_tolerances_is_refused(got, why):
    """AT-FR-RS-03: also with the expert's yes."""
    w = done(3)
    w.ctl.reproduction = lambda _view, _pid, _tid: got
    review(w)
    assert any(why in e for e in w.ctl.adr_problems(w.prj, adr(w)))
    assert bool(w.ctl.adr_waits(w.prj, adr(w))) == ("table 2" not in why)                    # a result out of tolerance is no wait: it is refused


def test_at_fr_rs_03_the_experts_yes_covers_only_what_was_shown():
    """AT-FR-RS-03: another kind of approval, or a plan that changed since, is no review."""
    w = done(3)
    w.ctl.reproduction = lambda _view, _pid, _tid: REPRODUCED
    review(w, "RISK_ACCEPTANCE")
    assert w.ctl.adr_problems(w.prj, adr(w)) != []
    review(w)
    assert w.ctl.adr_problems(w.prj, adr(w)) == []
    w.commit({**w.ctl.plan(w.task), "iteration": 9})
    assert w.ctl.adr_problems(w.prj, adr(w)) != []


def test_at_fr_rs_03_a_plane_without_the_paper_stage_refuses_level_3():
    """AT-FR-RS-03: nothing composed is no reproduction."""
    w = done(3)
    review(w)
    assert any("no reproduction" in e for e in w.ctl.adr_problems(w.prj, adr(w)))


# ------------------------------------------------------------------------------------------------ S5.3.6
def test_at_fr_sm_14_level_2_research_is_available_and_the_expert_route_an_option():
    """AT-FR-SM-14: from phase 5; before it the route is the fallback."""
    by = lambda phase: {c["capability"]: c for c in CapabilityRegister(deployed_phase=phase).status()}["research_level2"]  # noqa: E731
    assert (by(5)["available"], by(5)["fallback"], by(5)["option"]) == (True, None, "EXPERT_REVIEW_ROUTE")
    assert (by(4)["available"], by(4)["fallback"], by(4)["option"]) == (False, "EXPERT_REVIEW_ROUTE", None)


def test_at_fr_sm_14_a_person_may_still_choose_the_expert_and_only_a_review_then_resolves():
    """AT-FR-SM-14: also where the evidence is sufficient; the choice can be taken back."""
    w = done()
    assert w.ctl.resolution(w.prj, w.task) == (True, "") and not w.ctl.expert_route(w.prj, w.task)
    choose = lambda **kw: w.ctl.choose_expert_route(**{**dict(project_id=w.prj, task_id=w.task, principal=OWNER, why="it is our core", idempotency_key=w.key()), **kw})  # noqa: E731
    choose()
    assert w.ctl.expert_route(w.prj, w.task) and w.ctl.outcome(w.prj, w.task) == "EXPERT_REVIEW_REQUIRED"
    ok, why = w.ctl.resolution(w.prj, w.task)
    assert not ok and "needs a GRANTED REVIEW" in why
    review(w, "RISK_ACCEPTANCE")
    assert not w.ctl.resolution(w.prj, w.task)[0]
    assert w.ctl.stopping(w.prj, w.task)["reason"] == "olga chose the review by an expert"
    review(w)
    assert w.ctl.resolution(w.prj, w.task) == (True, "")
    choose(withdraw=True)
    assert w.ctl.outcome(w.prj, w.task) == "SUFFICIENT"


@pytest.mark.parametrize("kw, error", [
    ({"principal": {"id": "olga", "kind": "agent_role"}}, PolicyDenied), ({"principal": {"id": "quinn", "kind": "human"}}, PolicyDenied),
    ({"principal": {"id": "nobody", "kind": "human"}}, PolicyDenied), ({"principal": None}, PolicyDenied), ({"why": "  "}, ValidationError),
    ({"task_id": "tsk_x"}, NotFound), ({"project_id": "prj_x"}, NotFound)])
def test_at_fr_sm_14_the_route_is_chosen_by_a_person_who_may_with_a_reason(kw, error):
    """AT-FR-SM-14."""
    w = done()
    with pytest.raises(error):
        w.ctl.choose_expert_route(**{**dict(project_id=w.prj, task_id=w.task, principal=OWNER, why="x", idempotency_key="k"), **kw})
    assert w.ctl.outcome(w.prj, w.task) == "SUFFICIENT"


def test_at_fr_sm_14_there_is_nothing_to_choose_for_level_1_and_before_phase_5():
    """AT-FR-SM-14."""
    for w, error in ((World(phase=5, selected=1), ValidationError), (World(selected=2), PolicyDenied)):
        w.ctl.human_roles = lambda _i: ("owner",)
        with pytest.raises(error):
            w.ctl.choose_expert_route(project_id=w.prj, task_id=w.task, principal=OWNER, why="x", idempotency_key="k")
    assert World(selected=2).ctl.phase < 5


def test_at_fr_sm_14_a_research_without_enough_evidence_can_go_to_an_expert_instead_of_another_round():
    """AT-FR-SM-14: no further round is run."""
    w, p = fresh(selected=2)
    w.ctl.rounds_open, w.ctl.human_roles = True, lambda _i: ("owner",)
    failed(w, copy.deepcopy(p))
    w.end()
    assert w.ctl.next_round(w.prj, w.task)
    w.ctl.choose_expert_route(project_id=w.prj, task_id=w.task, principal=OWNER, why="x", idempotency_key="k")
    assert w.ctl.next_round(w.prj, w.task) is None and w.ctl.open_work(w.prj, w.task) is None
    review(w)
    assert w.ctl.resolution(w.prj, w.task) == (True, "")
