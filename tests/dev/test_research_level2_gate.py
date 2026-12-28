"""S5.3.2 (FR-RS-09, AT-FR-RS-09; SR-09; LLD C09.3, C09.4, C09.14 G14, C09.16): only accepted actions run, and only on accepted evidence. Everything
goes through the controller of a phase 5 plane on the real store; the research agent is scripted, a person decides the claim checks."""
from __future__ import annotations

import copy
import random

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.research import semantics as S
from asmh.research.deep import frontier
from tests.dev.research_world import PG_DOC, PG_OTHER, World

REFUSED = (ValidationError, PolicyDenied)


def fresh(**kw):
    w = World(phase=5, **kw)
    p = w.std_plan()
    w.commit(p)
    return w, p


def reflect(p, action, verdict, result, iteration=2):
    p["reflections"].append({"iteration": iteration, "action_ids": [action], "verdict": verdict, "reason": "r",
                             "outcomes": [{"action_id": action, "result": result}]})
    return p


def answered(w, p):
    """ST-1 ran and its claim is SUPPORTED by the independent check."""
    p = w.start(p, "ST-1")
    w.fetch()
    w.add_evidence(w.ledger([w.pg_claim(subtasks=["ST-1", "ST-2"])], [w.pg_source()]))
    w.check()
    p = w.set(p, None, **{"ST-1": "SUCCEEDED"})
    w.commit(p)
    return p


# ------------------------------------------------------------------------------------------------ the honest case
def test_at_fr_rs_09_an_honest_research_runs_through_the_gate():
    """AT-FR-RS-09: reflection, RUNNING, tools, checked evidence, dependants, in this order, to SUFFICIENT."""
    w = World(phase=5)
    w.happy_path()
    assert w.ctl.outcome(w.prj, w.task) == "SUFFICIENT"
    p = w.ctl.plan(w.task)
    assert all(s["executed"] for s in p["subtasks"])                                       # derived from the status, whatever the agent wrote


# ------------------------------------------------------------------------------------------------ CX-7 and its class
def test_at_fr_rs_09_a_node_after_a_dependency_without_accepted_evidence_does_not_run():
    """AT-FR-RS-09 (CX-7): SUCCEEDED set by the agent is no evidence."""
    w, p = fresh()
    p = w.set(w.start(p, "ST-1"), None, **{"ST-1": "SUCCEEDED"})
    w.commit(p)
    with pytest.raises(ValidationError, match="ST-4 ran although dependency ST-1 has no committed accepted evidence"):
        w.start(p, "ST-4")
    assert w.ctl.ready_experiments(w.prj, w.task) == []


@pytest.mark.parametrize("ended", ["FAILED", "PRUNED"])
def test_at_fr_rs_09_a_node_after_a_failed_or_pruned_dependency_does_not_run(ended):
    """AT-FR-RS-09."""
    w, p = fresh()
    if ended == "FAILED":
        p = w.set(w.start(p, "ST-1"), None, **{"ST-1": "FAILED"})
    else:
        w.ctl._requirements_changed = lambda _t: ["REQ-1"]                                  # a trigger that lets it be pruned
        p = w.prune(p, "ST-1", trigger="REQUIREMENT_CHANGED")
    w.commit(p)
    with pytest.raises(ValidationError, match=f"ST-4 ran although dependency ST-1 is {ended}"):
        w.start(p, "ST-4")


def test_at_fr_rs_09_an_experiment_whose_replay_failed_frees_no_dependant():
    """AT-FR-RS-09, SR-16."""
    w, p = fresh()
    p = answered(w, p)
    p = w.start(p, "ST-2")
    assert w.replay(w.spike().entity_id, value=99.0) == "REPLAY_FAILED"
    p = w.set(p, None, **{"ST-2": "SUCCEEDED"})
    w.commit(p)
    with pytest.raises(ValidationError, match="ST-3 ran although dependency ST-2 has no committed accepted evidence"):
        w.commit(w.set(p, ["ST-3"], **{"ST-3": "SUCCEEDED"}))


# ------------------------------------------------------------------------------------------------ the reflection gate
def _no_outcome(p):
    p["reflections"][0]["outcomes"] = [o for o in p["reflections"][0]["outcomes"] if o["action_id"] != "ST-1"]


@pytest.mark.parametrize("edit, why", [
    (lambda p: p.update(reflections=[]), "without an ACCEPTED reflection outcome"),
    (_no_outcome, "without an ACCEPTED reflection outcome"),
    (lambda p: reflect(p, "ST-1", "REJECT", "REJECTED"), "without an ACCEPTED reflection outcome"),            # the last outcome counts
    (lambda p: reflect(p, "ST-1", "REVISE", "DROPPED"), "without an ACCEPTED reflection outcome"),
    (lambda p: reflect(p, "ST-1", "REJECT", "ACCEPTED"), "verdict REJECT cannot end ACCEPTED"),
    (lambda p: reflect(p, "ST-9", "ACCEPT", "ACCEPTED"), "ST-9, which is no subtask"),
    (lambda p: [reflect(p, "ST-1", "ACCEPT", "ACCEPTED") for _ in range(3)], "more than 2 times"),
    (lambda p: p.update(executions=[]), "`executions` has no entry"),
], ids=["no reflection", "no outcome", "rejected later", "dropped later", "verdict and outcome disagree", "unknown action", "third round", "no execution"])
def test_at_fr_rs_09_an_action_without_its_accepted_outcome_does_not_start(edit, why):
    """AT-FR-RS-09, C09.4."""
    w = World(phase=5, selected=2)
    p = w.set(w.std_plan(), ["ST-1"], **{"ST-1": "RUNNING"})
    edit(p)
    with pytest.raises(ValidationError, match=why):
        w.commit(p)
    assert w.ctl.plan(w.task) is None
    with pytest.raises(PolicyDenied, match="commit the research plan first"):
        w.fetch()


def test_at_fr_rs_09_an_accepted_outcome_counts_for_what_was_asked_then():
    """AT-FR-RS-09: a query changed after its acceptance needs a new outcome."""
    w = World(phase=5)
    p = w.std_plan()
    p["subtasks"] = [dict(s, queries=["serializable isolation"]) if s["id"] == "ST-1" else s for s in p["subtasks"]]
    w.commit(p)
    q = copy.deepcopy(p)
    next(s for s in q["subtasks"] if s["id"] == "ST-1")["queries"] = ["anything at all"]
    q["replans"] = [{"iteration": 1, "trigger": "SECTION_UNCOVERED", "ops": [{"op": "MODIFY", "subtask": "ST-1"}], "rationale": "a better query"}]
    with pytest.raises(ValidationError, match="ST-1 starts without an ACCEPTED reflection outcome for what it asks now"):
        w.start(q, "ST-1")
    assert w.start(reflect(q, "ST-1", "REVISE", "REVISED_ACCEPTED"), "ST-1")


@pytest.mark.parametrize("queries, ok", [
    (["postgres isolation after:2031"], False), (["postgres isolation 2001..2004"], False), (["isolation before:2019"], False),
    (["postgres isolation after:2021"], True), (["postgres 9.6 isolation 1999"], True), (["what 2001 taught us"], True), (["2018..2022 isolation"], True)])
def test_at_fr_rs_09_a_query_outside_the_time_window_is_rejected_before_any_reflection(queries, ok):
    """AT-FR-RS-09, C09.4 pre-check: only a date operator is certain; a year in the words of a query is not."""
    w = World(phase=5)
    p = w.std_plan()
    next(s for s in p["subtasks"] if s["id"] == "ST-1")["queries"] = queries
    if ok:
        assert w.start(p, "ST-1")
    else:
        with pytest.raises(ValidationError, match="ST-1 is REJECTED: its query asks for"):
            w.start(p, "ST-1")


def test_at_fr_rs_09_work_that_was_done_is_not_done_again_but_failed_work_may_be():
    """AT-FR-RS-09, C09.4 pre-check (duplicate)."""
    for ended, ok in (("SUCCEEDED", False), ("FAILED", True)):
        w = World(phase=5)
        p = w.std_plan()
        twin = dict(next(s for s in p["subtasks"] if s["id"] == "ST-1"), id="ST-5")
        p["subtasks"].append(twin)
        reflect(p, "ST-5", "ACCEPT", "ACCEPTED")
        w.commit(p)
        p = w.set(w.start(p, "ST-1"), None, **{"ST-1": ended})
        w.commit(p)
        if ok:
            assert w.start(p, "ST-5")
        else:
            with pytest.raises(ValidationError, match="ST-5 is REJECTED: it repeats ST-1"):
                w.start(p, "ST-5")


# ------------------------------------------------------------------------------------------------ tools only for what is RUNNING
def test_at_fr_rs_09_no_page_is_read_before_the_subtask_is_committed_as_running():
    """AT-FR-RS-09: the broker is not even asked."""
    w, p = fresh()
    for _ in range(2):
        with pytest.raises(PolicyDenied, match="no SEARCH, READ or VERIFY_CLAIM subtask is RUNNING"):
            w.fetch()
    assert w.transport.calls == []
    p = w.start(p, "ST-1")
    w.fetch()
    w.commit(w.set(p, None, **{"ST-1": "SUCCEEDED"}))
    with pytest.raises(PolicyDenied, match="is RUNNING"):
        w.fetch()


@pytest.mark.parametrize("scope, why", [
    ({"exclusions": ["postgresql.org"]}, "excluded by the plan's scope"), ({"exclusions": [" WWW.PostgreSQL.org "]}, "excluded by the plan's scope"),
    ({"source_classes": ["ACADEMIC"]}, "the plan's scope has only ACADEMIC"), ({"exclusions": ["sql.org"]}, None), ({"source_classes": ["STANDARDS"]}, None)])
def test_at_fr_rs_09_a_page_outside_the_scope_is_not_read(scope, why):
    """AT-FR-RS-09, C09.4."""
    w = World(phase=5)
    p = w.std_plan()
    p["scope"].update(scope)
    w.start(p, "ST-1")
    if why is None:
        assert w.fetch()
        return
    with pytest.raises(PolicyDenied, match=why):
        w.fetch()
    assert w.transport.calls == []


def test_at_fr_rs_09_the_rounds_of_a_subtask_bound_what_it_reads():
    """AT-FR-RS-09, C09.6: 9 pages a round, inner_rounds of the plan; pages that could not be read count."""
    w, p = fresh()
    p = w.start(p, "ST-1")
    for n in range(frontier.READS_PER_ROUND):
        (w.fetch() if n % 2 else pytest.raises(Exception, w.fetch, PG_DOC + "?gone"))
    with pytest.raises(PolicyDenied, match="may read 9 pages together, and they have"):
        w.fetch(PG_OTHER)
    p["limits"]["inner_rounds"] = 10
    with pytest.raises(ValidationError, match="`limits` was committed with the first version and stays"):
        w.commit(p)


@pytest.mark.parametrize("states, why", [
    ({"ST-1": "SUCCEEDED"}, "ST-1 goes from PENDING to SUCCEEDED; commit it as RUNNING first"),
    ({"ST-1": "FAILED"}, "ST-1 goes from PENDING to FAILED; commit it as RUNNING first")])
def test_at_fr_rs_09_a_reading_subtask_cannot_end_that_never_started(states, why):
    """AT-FR-RS-09."""
    w, p = fresh()
    with pytest.raises(ValidationError, match=why):
        w.commit(w.set(p, ["ST-1"], **states))


@pytest.mark.parametrize("back", ["PENDING", "RUNNING", "FAILED", "PRUNED"])
def test_at_fr_rs_09_what_has_ended_is_not_run_again(back):
    """AT-FR-RS-09."""
    w, p = fresh()
    p = answered(w, p)
    with pytest.raises(ValidationError, match="ST-1 goes from SUCCEEDED to"):
        w.commit(w.set(p, None, **{"ST-1": back}))


@pytest.mark.parametrize("log", ["reflections", "executions"])
def test_at_fr_rs_09_the_logs_of_the_plan_only_grow(log):
    """AT-FR-RS-09: an agent cannot rewrite what it accepted or ran."""
    w, p = fresh()
    p = answered(w, p)
    for edit in (lambda x: x.clear(), lambda x: x[0].update(iteration=7), lambda x: x.insert(0, dict(x[0], iteration=0))):
        q = copy.deepcopy(p)
        q[log].append({"iteration": 9, "action_ids": ["ST-1"], **({"verdict": "ACCEPT", "reason": "r"} if log == "reflections" else {})})
        edit(q[log])
        with pytest.raises(ValidationError, match=f"`{log}` is a log"):
            w.commit(q)


def test_at_fr_rs_09_an_experiment_waits_for_its_accepted_outcome():
    """AT-FR-RS-09: neither its task is opened nor its report taken without one; every option is measured alike."""
    w, p = fresh()
    p = answered(w, reflect(p, "ST-2", "REJECT", "REJECTED"))
    w.end()
    assert w.ctl.ready_experiments(w.prj, w.task) == []
    with pytest.raises(ValidationError, match="ST-2 has no ACCEPTED reflection outcome"):
        w.spike()
    w.commit(reflect(p, "ST-2", "ACCEPT", "ACCEPTED", iteration=3))
    assert w.ctl.ready_experiments(w.prj, w.task) == ["ST-2"]
    w._sqlite = lambda *_a, **_k: []
    with pytest.raises(ValidationError, match="not comparable: sqlite was measured by nothing"):
        w.spike()
    del w._sqlite
    assert w.spike()


def test_at_fr_rs_09_at_most_three_subtasks_run_at_once():
    """AT-FR-RS-09, C09.3."""
    w = World(phase=5)
    p = w.std_plan()
    for n in (5, 6, 7):
        p["subtasks"].append(dict(p["subtasks"][1], id=f"ST-{n}", question=f"Question {n}?"))
        reflect(p, f"ST-{n}", "ACCEPT", "ACCEPTED")
    p = w.start(p, "ST-1", "ST-5", "ST-6")
    with pytest.raises(ValidationError, match="4 subtasks run at once, at most 3"):
        w.start(p, "ST-7")


# ------------------------------------------------------------------------------------------------ property (Eq. 3)
def test_at_fr_rs_09_property_the_frontier_is_exactly_what_may_run():
    """AT-FR-RS-09 property: over random graphs and states, a PENDING node may start if and only if it is in the ready frontier."""
    rng = random.Random(9)
    for _ in range(300):
        n = rng.randint(2, 7)
        subs = []
        for i in range(n):
            st = rng.choice(["PENDING", "PENDING", "SUCCEEDED", "SUCCEEDED", "FAILED", "PRUNED", "WAIVED", "RUNNING"])
            subs.append({"id": f"ST-{i}", "question": f"q{i}", "type": "READ", "status": st, "addresses": ["U1"], "depth": i,
                         "depends_on": sorted({f"ST-{rng.randrange(i)}" for _ in range(rng.randint(0, 2))}) if i else [],
                         **({"waiver": {"by": "x"}} if st == "WAIVED" else {})})
        accepted = {s["id"] for s in subs if rng.random() < 0.6}
        refl = [{"iteration": 1, "action_ids": [], "verdict": "ACCEPT", "outcomes": [{"action_id": s["id"], "result": "ACCEPTED"} for s in subs]}]
        plan = {"subtasks": subs, "reflections": refl, "executions": []}
        ready = set(S.ready_frontier(plan, accepted))
        for s in subs:
            if s["status"] != "PENDING":
                assert s["id"] not in ready
                continue
            now = copy.deepcopy(plan)
            next(x for x in now["subtasks"] if x["id"] == s["id"])["status"] = "RUNNING"
            errs = [e for e in S.sr09_research_plan(now, accepted=accepted) if e.startswith(f"SR-09: {s['id']} ran")]
            assert (not errs) == (s["id"] in ready), (plan, s["id"], errs)


def test_before_phase_5_nothing_of_this_applies():
    w = World()
    w.commit(w.set(w.std_plan(), ["ST-1"], **{"ST-1": "SUCCEEDED"}))
    assert w.fetch() and "deep" not in w.ctl.control(w.prj, w.task)
