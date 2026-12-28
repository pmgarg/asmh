"""S5.2.2 (FR-RS-05, AT-FR-RS-05; LLD C09.7, C09.10, C09.14 G16) and the rounds of S5.2.1 (C09.3): the rubrics, the five outcomes with their
stopping reason, and when a research goes on; through the controller of a phase 5 plane on the real store."""
from __future__ import annotations

import copy
import re

import pytest

from asmh.core.api import PolicyDenied, ReadView, ValidationError
from asmh.research import semantics as S
from asmh.research.api import research_task_ids
from asmh.research.deep import rounds, rubrics
from tests.dev.k5_fixtures import K5_RUN_STARTED, k5_run, k5_task
from tests.dev.research_world import PG_DOC, PG_OTHER, ScriptedJudge, World, new_id
from tests.dev.test_research_level2_gate import answered, fresh
from tests.dev.test_research_level2_plan import add, failed


def item(i, gap, kind="EPHEMERAL", **kw):
    return {"id": i, "name": i, "guidance": "look at restarts too", "kind": kind, "mandatory": False, **({"gap_type": gap} if gap else {}), **kw}


# ------------------------------------------------------------------------------------------------ the form of the rubrics
@pytest.mark.parametrize("edit, why", [
    (lambda p: p.update(persistent_rubric=p["persistent_rubric"][:3]), "has 4 to 6 items, not 3"),
    (lambda p: p["persistent_rubric"][0].update(guidance="0.8"), "must say what to do, not give a score"),
    (lambda p: p["persistent_rubric"][0].update(guidance=" "), "must say what to do"),
    (lambda p: p["persistent_rubric"][0].update(kind="EPHEMERAL"), "is EPHEMERAL, not PERSISTENT"),
    (lambda p: p["persistent_rubric"][0].update(gap_type="NONE"), "gaps belong to the ephemeral rubric"),
    (lambda p: p["persistent_rubric"][1].update(id="R1"), "R1 is given twice"),
    (lambda p: p.update(ephemeral_rubric=[item("E1", "COVERAGE_GAP")]), "has 2 to 4 items, or one item with gap_type NONE"),
    (lambda p: p.update(ephemeral_rubric=[item("E1", "DEPTH_IMBALANCE"), item("E2", "COVERAGE_GAP")]), "stand in the order COVERAGE_GAP"),
    (lambda p: p.update(ephemeral_rubric=[item("E1", "COVERAGE_GAP"), item("E2", "NONE")]), "stands alone"),
    (lambda p: p.update(ephemeral_rubric=[item("E1", "COVERAGE_GAP"), item("E2", None)]), "names its gap_type"),
    (lambda p: p.update(ephemeral_rubric=[item("E1", "NONE", kind="PERSISTENT")]), "is PERSISTENT, not EPHEMERAL"),
])
def test_at_fr_rs_05_a_rubric_out_of_form_is_refused(edit, why):
    """AT-FR-RS-05, C09.7."""
    w = World(phase=5)
    p = w.std_plan()
    edit(p)
    with pytest.raises(ValidationError, match=why):
        w.commit(p)


def test_at_fr_rs_05_the_persistent_rubric_stays_and_the_ephemeral_one_is_written_anew():
    """AT-FR-RS-05: P19 Eq. 5 and 6."""
    w, p = fresh()
    q = copy.deepcopy(p)
    q["persistent_rubric"][0]["guidance"] = "something easier to meet"
    with pytest.raises(ValidationError, match="written once, with the first version, and stays"):
        w.commit(q)
    p = w.start(p, "ST-1")
    ended = w.set(p, None, **{"ST-1": "FAILED"})
    with pytest.raises(ValidationError, match="ST-1 ended: write the ephemeral rubric anew"):
        w.commit({**ended, "ephemeral_rubric": []})
    w.commit({**ended, "ephemeral_rubric": [item("E1", "COVERAGE_GAP"), item("E2", "COVERAGE_GAP"), item("E3", "CONFLICT_TO_RESOLVE")]})


def test_at_fr_rs_05_the_writer_sees_no_moving_gaps():
    """AT-FR-RS-05: P19 Eq. 8."""
    w = World(phase=5)
    v = rubrics.writer_view({**w.std_plan(), "replans": [1]})
    assert v["persistent_rubric"] and v["unknowns"] and not (v["ephemeral_rubric"] or v["reflections"] or v["replans"])


# ------------------------------------------------------------------------------------------------ every run ends with an outcome and a reason
def _sufficient(w):
    w.happy_path()


def _gap_left(w):
    p = w.happy_path()
    w.commit({**p, "ephemeral_rubric": [item("E1", "COVERAGE_GAP"), item("E2", "DEPTH_IMBALANCE")]})


def _nothing_found(w):
    w.commit(w.std_plan())
    p = failed(w, w.std_plan())
    w.commit(w.prune(p, "ST-2", "ST-3", "ST-4"))


def _contested(w):
    w.commit(w.std_plan())
    p = w.start(w.std_plan(), "ST-1")
    w.fetch()
    con = w.passage("SRC-1", "The Serializable isolation level provides the strictest transaction isolation.")
    w.add_evidence(w.ledger([w.pg_claim(contradicting=[con], resolution="two setups")], [w.pg_source()]))
    w.check(judge=ScriptedJudge(entail={("Serializable isolation prevents lost updates", "strictest"): "CONTRADICTS"}))
    p = w.set(p, None, **{"ST-1": "SUCCEEDED"})
    w.commit(p)
    w.commit(w.prune(p, "ST-2", "ST-3", "ST-4"))


def _money_gone(w):
    w.commit(w.std_plan())
    w.ctl.mark(project_id=w.prj, task_id=w.task, flag="budget_exhausted", idempotency_key="m")


def _cycles_gone(w):
    p = w.std_plan()
    p["limits"]["t_max"] = 1
    w.commit(p)
    failed(w, p)


def _page_gone(w):
    """The page a decisive claim cites was never readable, so nothing supports it."""
    w.commit(w.std_plan())
    w.start(w.std_plan(), "ST-1")
    del w.transport.pages[PG_DOC]
    with pytest.raises(Exception, match="could not be fetched"):
        w.fetch()
    w.add_evidence(w.ledger([w.pg_claim()], [w.pg_source()]))
    w.check()


@pytest.mark.parametrize("drive, level, outcome, reason", [
    (_sufficient, 2, "SUFFICIENT", "every unknown is answered"), (_gap_left, 2, "INCONCLUSIVE", "open gap E1 \\(COVERAGE_GAP\\)"),
    (_nothing_found, 2, "INCONCLUSIVE", "unanswered: U1"), (_contested, 2, "EXPERT_REVIEW_REQUIRED", "decisive claims stay contested: CLM-1"),
    (_money_gone, 2, "BUDGET_EXHAUSTED", "budget of the research is spent"), (_cycles_gone, 2, "BUDGET_EXHAUSTED", "it has had its 1 cycles"),
    (_page_gone, 2, "SOURCE_UNAVAILABLE", "cannot be read"), (_sufficient, 3, "EXPERT_REVIEW_REQUIRED", "level 3 research ends with the review by an expert")])
def test_at_fr_rs_05_every_research_ends_with_an_outcome_and_a_stopping_reason(drive, level, outcome, reason):
    """AT-FR-RS-05: derived and recorded by the controller; written once, and again only when it changes."""
    w = World(phase=5, selected=level)
    if level == 3:
        std = w.std_plan
        w.std_plan = lambda: {**std(), "level": 3}
    drive(w)
    assert w.ctl.record_stopping(w.prj) == []                                          # it has not ended
    w.end()
    assert w.ctl.outcome(w.prj, w.task) == outcome and outcome in S.OUTCOMES
    w.ctl.finish_claim_checks(w.prj)
    got = w.ctl.control(w.prj, w.task)["deep"]["stopped"]
    assert got["outcome"] == outcome and re.search(reason, got["reason"]), got
    assert w.ctl.finish_claim_checks(w.prj) == []


@pytest.mark.parametrize("word", S.OUTCOMES)
def test_at_fr_rs_05_the_agent_cannot_state_the_outcome(word):
    """AT-FR-RS-05 (SR-00)."""
    w = World(phase=5)
    with pytest.raises(PolicyDenied, match="derived by the controller"):
        w.commit({**w.std_plan(), "outcome": word})


# ------------------------------------------------------------------------------------------------ rounds
def open_round(w, state="SUCCEEDED"):
    """What the scheduler does with `next_round`: a task with exactly this data, and its run."""
    n = w.ctl.next_round(w.prj, w.task)
    assert n is not None and "goes on with round" in w.ctl.open_work(w.prj, w.task)
    tid = new_id("tsk")
    w.run = new_id("run")
    w.put("task", tid, "RUNNING", {**k5_task(kind="RESEARCH", role="research", current_run_id=w.run), **n})
    w.put("execution_run", w.run, "RUNNING", k5_run(tid, **K5_RUN_STARTED))
    assert w.ctl.root(tid) == w.task and f"round {tid} of research task {w.task} has not ended" in w.ctl.open_work(w.prj, w.task)
    return n, tid


def test_at_fr_rs_05_a_research_goes_on_round_by_round_until_it_is_sufficient():
    """AT-FR-RS-05, C09.3: each round starts when the evidence of the one before is checked, and does what is ready."""
    w, p = fresh(selected=2)
    w.ctl.rounds_open = True
    p = w.start(p, "ST-1")
    w.fetch()
    w.add_evidence(w.ledger([w.pg_claim(subtasks=["ST-1", "ST-2"])], [w.pg_source()]))
    p = w.set(p, None, **{"ST-1": "SUCCEEDED"})
    w.commit(p)
    assert w.ctl.next_round(w.prj, w.task) is None                                      # the run still works
    w.end()
    assert w.ctl.next_round(w.prj, w.task) is None and "independent check" in w.ctl.open_work(w.prj, w.task)
    w.check()
    n, tid = open_round(w)
    assert (n["research_purpose"], n["research_subtasks"], n["research_round"]) == ("SEARCH", ["ST-4"], 1)
    with w.store.read() as u:
        assert research_task_ids(ReadView(u), w.prj) == [w.task]                        # one research, not two
    p = w.start(p, "ST-4")
    w.fetch(PG_OTHER)
    p = w.set(p, None, **{"ST-4": "SUCCEEDED"})
    w.commit(p)
    p = w.start(p, "ST-2")
    assert w.replay(w.spike().entity_id) == "REPLAYED_CONSISTENT"
    p = w.set(p, None, **{"ST-2": "SUCCEEDED"})
    w.commit(p)
    w.put("task", tid, "SUCCEEDED", {})
    n, tid = open_round(w)
    assert (n["research_purpose"], n["research_subtasks"], n["research_round"]) == ("SYNTHESIS", ["ST-3"], 2)
    w.report()
    w.put("task", tid, "SUCCEEDED", {})
    w.check(statements=w.GOOD_STATEMENTS)
    assert w.ctl.next_round(w.prj, w.task) is None and w.ctl.open_work(w.prj, w.task) is None
    assert w.ctl.resolution(w.prj, w.task) == (True, "")


def test_at_fr_rs_05_a_round_that_changes_nothing_or_fails_is_the_last():
    """AT-FR-RS-05: no endless rounds, and nobody waits for one that does not come."""
    for end in ("SUCCEEDED", "FAILED_TERMINAL"):
        w, p = fresh(selected=2)
        w.ctl.rounds_open = True
        failed(w, p)
        w.end()
        n, tid = open_round(w)
        assert n["research_purpose"] == "REPLAN"
        if end != "SUCCEEDED":
            w.commit(add(w.ctl.plan(w.task), "ST-5", "TASK_FAILED_OR_OFF_TOPIC"))        # it did something and then failed
        w.put("task", tid, end, {})
        assert w.ctl.next_round(w.prj, w.task) is None and w.ctl.open_work(w.prj, w.task) is None
        assert w.ctl.outcome(w.prj, w.task) == "INCONCLUSIVE"


@pytest.mark.parametrize("why", ["expert", "budget", "cycles", "first run failed", "level 1", "phase 2"])
def test_at_fr_rs_05_no_round_where_nothing_may_go_on(why):
    """AT-FR-RS-05."""
    w = World(phase=2 if why == "phase 2" else 5, selected=2)
    w.ctl.rounds_open = True
    p = w.std_plan()
    if why == "cycles":
        p["limits"]["t_max"] = 1
    if why != "level 1":
        w.commit(p)
        if why != "phase 2":
            failed(w, p)
    if why == "budget":
        w.ctl.mark(project_id=w.prj, task_id=w.task, flag="budget_exhausted", idempotency_key="m")
    if why == "expert":
        c = w.ctl.control(w.prj, w.task)
        c["deep"]["expert"] = {"by": "olga", "why": "x"}
        w.ctl._put_control(w.prj, w.task, c, "x")
    w.end("FAILED_TERMINAL" if why == "first run failed" else "SUCCEEDED")
    assert w.ctl.next_round(w.prj, w.task) is None


def test_at_fr_rs_05_nobody_waits_for_rounds_that_nobody_opens():
    w, p = fresh(selected=2)
    failed(w, p)
    w.end()
    assert w.ctl.next_round(w.prj, w.task) is not None and w.ctl.open_work(w.prj, w.task) is None


# ------------------------------------------------------------------------------------------------ what a run is told
def test_at_fr_rs_05_a_run_is_told_its_rules_and_where_the_research_stands():
    """AT-FR-RS-05: every refusal has a way on: what is missing and which triggers hold are said before the run starts."""
    w = World(phase=5, selected=2)
    task = {"id": w.task, "kind": "RESEARCH"}
    assert [r for r, _ in w.ctl.brief(w.prj, task)] == ["research-rules"] and w.ctl.brief(w.prj, task)[0][1] == rounds.RULES
    p = w.std_plan()
    w.commit(p)
    p = answered(w, p)
    w.end()
    n = w.ctl.next_round(w.prj, w.task)
    text = dict(w.ctl.brief(w.prj, {"id": "tsk_x", "kind": "RESEARCH", **n}))["research-rules"]
    assert "Do the subtasks that are ready now: ST-4." in text
    assert "nobody has searched for what contradicts CLM-1" in text and "SECTION_UNCOVERED (R1, R2, R3, R4)" in text and "Cycles left: 4." in text
    for other in ({"id": w.task, "kind": "DESIGN"}, {"id": "x", "kind": "RESEARCH", "research_of": w.task}):
        assert w.ctl.brief(w.prj, other) == []
    assert World(selected=2).ctl.brief("p", {"id": "x", "kind": "RESEARCH"}) == []
