"""S5.2.1 (FR-RS-05, AT-FR-RS-05; LLD C09.2, C09.3, C09.6, C09.8; P19 App A.1): the research plan, evidence over several rounds and replanning,
through the controller of a phase 5 plane on the real store."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.research import api as R
from asmh.research.deep import plan as P
from tests.dev.research_world import PG_DOC, PG_OTHER, PG_TEXT, ScriptedJudge, World, k5_run, K5_RUN_STARTED, new_id
from tests.dev.test_research_level2_gate import answered, fresh, reflect


def replan(p, trigger, *ops, why="needed"):
    p["replans"].append({"iteration": len(p["replans"]) + 1, "trigger": trigger, "ops": [{"op": o, "subtask": s} for o, s in ops], "rationale": why})
    return p


def add(p, sid, trigger=None, **kw):
    p["subtasks"].append({**{"id": sid, "question": f"Question of {sid}?", "depth": 0, "type": "SEARCH", "depends_on": [], "addresses": ["U1"], "executed": False,
                             "status": "PENDING"}, **kw})
    reflect(p, sid, "ACCEPT", "ACCEPTED")
    return replan(p, trigger, ("ADD", sid)) if trigger else p


# ------------------------------------------------------------------------------------------------ the first version
@pytest.mark.parametrize("edit, why", [
    (lambda p: p.pop("scope"), "`scope` with its source_classes and an explicit time_window"),
    (lambda p: p["scope"].update(source_classes=[]), "`scope` with its source_classes"),
    (lambda p: p["scope"].update(time_window=" "), "`scope` with its source_classes"),
    (lambda p: p["scope"].update(time_window="recent years"), "relative"),
    (lambda p: p["subtasks"][1]["depends_on"].append("ST-4"), "at the same depth|cycle"),
    (lambda p: p["subtasks"][-1].update(type="READ"), "exactly one SYNTHESIS"),
    (lambda p: p["subtasks"].append(dict(p["subtasks"][1], id="ST-9", depth=3, depends_on=["ST-2"])), "SYNTHESIS and must be at the greatest depth"),
    (lambda p: p["subtasks"][-1]["depends_on"].append("ST-4"), "ST-3 depends on ST-4, a VERIFY_CLAIM"),
    (lambda p: p["subtasks"][0].update(addresses=["nothing known"]), "must name the unknowns"),
    (lambda p: replan(p, "SECTION_UNCOVERED", ("ADD", "ST-1")), "the first version has no `replans`"),
    (lambda p: p.update(level=1), "K5"),
], ids=["no scope", "no classes", "blank window", "relative window", "same depth", "no synthesis", "work after synthesis", "waits for a counter-search", "addresses nothing", "replan", "level"])
def test_at_fr_rs_05_a_plan_that_breaks_a_structural_rule_is_refused(edit, why):
    """AT-FR-RS-05."""
    w = World(phase=5)
    p = w.std_plan()
    edit(p)
    with pytest.raises(ValidationError, match=why):
        w.commit(p)
    assert w.ctl.plan(w.task) is None


# ------------------------------------------------------------------------------------------------ replanning
def failed(w, p):
    p = w.set(w.start(p, "ST-1"), None, **{"ST-1": "FAILED"})
    w.commit(p)
    return p


def test_at_fr_rs_05_after_a_failure_the_research_goes_on_with_another_subtask():
    """AT-FR-RS-05: a replan cites a trigger that holds, names every change, and the work continues to SUFFICIENT."""
    w, p = fresh()
    p = failed(w, p)
    add(p, "ST-5")
    next(s for s in p["subtasks"] if s["id"] == "ST-4")["depends_on"] = ["ST-5"]
    next(s for s in p["subtasks"] if s["id"] == "ST-4")["depth"] = 1
    replan(p, "TASK_FAILED_OR_OFF_TOPIC", ("ADD", "ST-5"), ("REWIRE", "ST-4"), ("PRUNE", "ST-2"), ("REWIRE", "ST-3"))
    p = w.set(p, None, **{"ST-2": "PRUNED"})
    next(s for s in p["subtasks"] if s["id"] == "ST-3")["depends_on"] = ["ST-5"]
    w.commit(p)
    p = w.start(p, "ST-5")
    w.fetch()
    w.add_evidence(w.ledger([w.pg_claim(subtasks=["ST-5"])], [w.pg_source()]))
    w.check()
    p = w.set(p, None, **{"ST-5": "SUCCEEDED"})
    w.commit(p)
    p = w.start(p, "ST-4")
    w.fetch(PG_OTHER)
    p = w.set(p, None, **{"ST-4": "SUCCEEDED"})
    w.commit(p)
    w.report()
    w.check(statements=w.GOOD_STATEMENTS)
    assert w.ctl.outcome(w.prj, w.task) == "SUFFICIENT"


def _changed(p, sid, **kw):
    next(s for s in p["subtasks"] if s["id"] == sid).update(kw)
    return p


@pytest.mark.parametrize("edit, why", [
    (lambda p: add(p, "ST-5"), "changed without a replan that says so: ADD ST-5"),
    (lambda p: _changed(p, "ST-2", question="Something easier?"), "changed without a replan that says so: MODIFY ST-2"),
    (lambda p: _changed(p, "ST-2", queries=["another"]), "changed without a replan that says so: MODIFY ST-2"),
    (lambda p: _changed(p, "ST-3", depends_on=["ST-4"]), "changed without a replan that says so: REWIRE ST-3"),
    (lambda p: _changed(p, "ST-2", status="PRUNED"), "changed without a replan that says so: PRUNE ST-2"),
    (lambda p: replan(p, "TASK_FAILED_OR_OFF_TOPIC", ("PRUNE", "ST-2")), "names PRUNE ST-2, but nothing of the kind changed"),
    (lambda p: replan(p, "TASK_FAILED_OR_OFF_TOPIC"), "records its operations and its rationale"),
    (lambda p: add(p, "ST-5", "CONFLICTING_EVIDENCE"), "trigger CONFLICTING_EVIDENCE does not hold; those that do: TASK_FAILED"),
    (lambda p: add(p, "ST-5", "REQUIREMENT_CHANGED"), "trigger REQUIREMENT_CHANGED does not hold"),
    (lambda p: add(p, "ST-5", "NEW_HIGH_VALUE_GAP"), "trigger NEW_HIGH_VALUE_GAP does not hold"),
    (lambda p: add(p, "ST-5", "INSUFFICIENT_DEPTH"), "trigger INSUFFICIENT_DEPTH does not hold"),
    (lambda p: add(p, "ST-5", "SECTION_UNCOVERED"), "no added or modified subtask addresses what is uncovered"),
    (lambda p: replan(_changed(p, "ST-1", question="Something easier?"), "TASK_FAILED_OR_OFF_TOPIC", ("MODIFY", "ST-1")), "it has run \\(FAILED\\)"),
    (lambda p: p["subtasks"].pop(0), "subtask ST-4 is gone"),
    (lambda p: p.update(question="An easier question?"), "`question` was committed with the first version"),
    (lambda p: p["scope"].update(source_classes=["INDUSTRY"]), "`scope` was committed with the first version"),
    (lambda p: p["limits"].update(t_max=500), "`limits` was committed with the first version"),
])
def test_at_fr_rs_05_a_change_without_a_trigger_that_holds_is_refused(edit, why):
    """AT-FR-RS-05: the plan is stable by default; an agent's word is no trigger."""
    w, p = fresh()
    p = failed(w, p)
    before = w.ctl.plan(w.task)
    q = copy.deepcopy(p)
    edit(q)
    with pytest.raises(ValidationError, match=why):
        w.commit(q)
    assert w.ctl.plan(w.task) == before


def test_at_fr_rs_05_each_of_the_six_triggers_lets_the_plan_change():
    """AT-FR-RS-05: one honest replan for each."""
    seen = set()

    def ok(w, p, trigger, **kw):
        w.commit(add(copy.deepcopy(p), "ST-5", trigger, **kw))
        seen.add(trigger)
    w, p = fresh()
    ok(w, failed(w, p), "TASK_FAILED_OR_OFF_TOPIC")
    w, p = fresh()
    ok(w, p, "SECTION_UNCOVERED", addresses=["R2"])
    for trigger, gap in (("INSUFFICIENT_DEPTH", "DEPTH_IMBALANCE"), ("NEW_HIGH_VALUE_GAP", "COVERAGE_GAP")):
        w, p = fresh()
        item = lambda n: {"id": n, "name": n, "guidance": "look at restarts", "kind": "EPHEMERAL", "mandatory": False, "gap_type": gap}  # noqa: E731,B023
        p["ephemeral_rubric"] = [item("E1"), item("E2")]
        ok(w, p, trigger)
    w, p = fresh()
    p = w.start(p, "ST-1")
    w.fetch()
    con = w.passage("SRC-1", "The Serializable isolation level provides the strictest transaction isolation.")
    w.add_evidence(w.ledger([w.pg_claim(contradicting=[con])], [w.pg_source()]))
    w.check(judge=ScriptedJudge(entail={("Serializable isolation prevents lost updates", "strictest"): "CONTRADICTS"}))
    p = w.set(p, None, **{"ST-1": "SUCCEEDED"})
    w.commit(p)
    ok(w, p, "CONFLICTING_EVIDENCE")
    w, p = fresh()
    rid = new_id("req")
    w.put("requirement", rid, "APPROVED", _requirement(1))
    w.put("task", w.task, "RUNNING", {"requirement_refs": [{"id": rid, "version": 1}]})
    with pytest.raises(ValidationError, match="REQUIREMENT_CHANGED does not hold"):
        w.commit(add(copy.deepcopy(p), "ST-5", "REQUIREMENT_CHANGED"))
    w.put("requirement", rid, "DRAFT", _requirement(2))
    with pytest.raises(ValidationError, match="REQUIREMENT_CHANGED does not hold"):       # nobody has approved the new version yet
        w.commit(add(copy.deepcopy(p), "ST-5", "REQUIREMENT_CHANGED"))
    w.put("requirement", rid, "APPROVED", _requirement(2))
    ok(w, p, "REQUIREMENT_CHANGED")
    assert seen == set(P.TRIGGERS)


def _requirement(version):
    from tests.dev.k5_fixtures import k5_requirement
    return {**k5_requirement(), "version": version, "approver": {"id": "owner", "kind": "human"}}


def test_at_fr_rs_05_claims_that_answer_something_else_are_a_trigger():
    """AT-FR-RS-05: off topic is what the independent check says, not the agent."""
    w, p = fresh()
    p = w.start(p, "ST-1")
    w.fetch()
    w.add_evidence(w.ledger([w.pg_claim()], [w.pg_source()]))
    p = w.set(p, None, **{"ST-1": "SUCCEEDED"})
    w.commit(p)
    with pytest.raises(ValidationError, match="does not hold"):
        w.commit(add(copy.deepcopy(p), "ST-5", "TASK_FAILED_OR_OFF_TOPIC"))                                # nobody has checked it yet
    w.check(judge=ScriptedJudge(relevance={("Serializable isolation prevents lost updates", "Does serializable isolation prevent lost updates?"):
                                           ("DOES_NOT_ANSWER", None)}))
    w.commit(add(copy.deepcopy(p), "ST-5", "TASK_FAILED_OR_OFF_TOPIC"))


def test_at_fr_rs_05_five_replans_without_a_new_supported_claim_are_the_last():
    """AT-FR-RS-05, C09.8."""
    w, p = fresh()
    p = failed(w, p)
    for n in range(P.MAX_DRY_REPLANS):
        p = add(p, f"ST-{5 + n}", "TASK_FAILED_OR_OFF_TOPIC")
        w.commit(p)
    with pytest.raises(ValidationError, match="5 replans in a row brought no new SUPPORTED claim"):
        w.commit(add(copy.deepcopy(p), "ST-10", "TASK_FAILED_OR_OFF_TOPIC"))
    p = w.start(p, "ST-5")                                                             # what is planned may still run, and its result opens the count again
    w.fetch()
    w.add_evidence(w.ledger([w.pg_claim(subtasks=["ST-5"])], [w.pg_source()]))
    w.check()
    w.commit(add(copy.deepcopy(p), "ST-10", "TASK_FAILED_OR_OFF_TOPIC"))


def test_at_fr_rs_05_the_cycles_of_the_plan_are_bounded():
    """AT-FR-RS-05, C09.3 (t_max): after the last cycle only the synthesis runs, and the outcome says why."""
    w = World(phase=5)
    p = w.std_plan()
    p["limits"]["t_max"] = 1
    w.commit(p)
    p = answered(w, p)
    with pytest.raises(ValidationError, match="has had its 1 cycles"):
        w.start(p, "ST-4")
    assert w.ctl.ready_experiments(w.prj, w.end().task) == []
    assert w.ctl.outcome(w.prj, w.task) == "BUDGET_EXHAUSTED"


# ------------------------------------------------------------------------------------------------ evidence over several runs (SI-01 #4)
def next_run(w):
    """Another run of the same research."""
    w.run = new_id("run")
    w.put("execution_run", w.run, "RUNNING", k5_run(w.task, **K5_RUN_STARTED))


def test_at_fr_rs_05_a_later_run_adds_to_the_ledger_and_loses_nothing():
    """AT-FR-RS-05: what the independent check settled stays without being handed in or read again; new claims are PROPOSED."""
    w, p = fresh()
    p = answered(w, p)
    first = w.claims()["CLM-1"]
    next_run(w)
    w.start(p, "ST-4")
    w.fetch(PG_OTHER)
    src = w.pg_source("SRC-2", identity={"authors_or_org": "PostgreSQL Global Development Group", "url": PG_OTHER})
    w.add_evidence(w.ledger([w.pg_claim("CLM-2", ["ST-4"], "TRUNCATE is not MVCC-safe", materiality="SUPPORTING",
                                        supporting=[w.passage("SRC-2", "Some commands are not MVCC-safe, for example TRUNCATE.")])], [src]))
    assert w.claims()["CLM-1"] == first and w.claims()["CLM-2"]["status"] == "PROPOSED"
    w.check()
    assert {k: c["status"] for k, c in w.claims().items()} == {"CLM-1": "SUPPORTED", "CLM-2": "SUPPORTED"}
    w.add_evidence(w.ledger([w.pg_claim(subtasks=["ST-1", "ST-2"])], []))                                  # the same claim again, its source by its id
    assert w.claims()["CLM-1"]["status"] == "SUPPORTED"


@pytest.mark.parametrize("change", ["statement", "materiality", "page"])
def test_at_fr_rs_05_a_checked_claim_that_changes_is_checked_again(change):
    """AT-FR-RS-05, C09.13: another statement, another weight or another page is another claim."""
    w, p = fresh()
    p = answered(w, p)
    next_run(w)
    w.start(p, "ST-4")
    kw = {"statement": {"statement": "Serializable isolation prevents write skew"}, "materiality": {"materiality": "SUPPORTING"}, "page": {}}[change]
    if change == "page":
        w.transport.pages[PG_DOC] = PG_TEXT + "A new line.\n"
        w.fetch()
    w.add_evidence(w.ledger([w.pg_claim(subtasks=["ST-1", "ST-2"], **kw)], [w.pg_source()]))
    c = w.claims()["CLM-1"]
    assert c["status"] == "PROPOSED" and not {"answers", "passage_verdicts", "checked_by"} & set(c)


def test_at_fr_rs_05_a_later_run_cannot_give_a_source_another_page_or_drop_a_contradiction():
    """AT-FR-RS-05, FR-RS-06."""
    w, p = fresh()
    p = answered(w, p)
    next_run(w)
    w.start(p, "ST-4")
    w.fetch(PG_OTHER)
    with pytest.raises(ValidationError, match="SRC-1 already names another page"):
        w.add_evidence(w.ledger([w.pg_claim()], [w.pg_source(identity={"authors_or_org": "x", "url": PG_OTHER})]))
    with pytest.raises(PolicyDenied, match="PROPOSED claims only"):
        w.add_evidence(w.ledger([w.pg_claim(status="SUPPORTED")], [w.pg_source()]))


def test_at_fr_rs_05_no_claim_is_supported_without_its_checker_and_a_matched_passage():
    """AT-FR-RS-05: over every ledger version the store has."""
    w = World(phase=5)
    w.happy_path()
    lid = w.ctl.control(w.prj, w.task)["ledger_id"]
    seen = 0
    for e in w.store.entity_history("record:claim_ledger", lid):
        led = e.data.get("ledger") or {}
        for c in led.get("claims") or ():
            if c["status"] == "SUPPORTED":
                seen += 1
                assert c["checked_by"]["identity"] and any(v["valid_quote"] and v["entailment"] == "SUPPORTS" for v in c["passage_verdicts"])
    assert seen
    assert R.plan_check(w.ctl.plan(w.task)) == []
