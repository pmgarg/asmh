"""Phase 2 workstream w3: the C09 research controller on the real store (S2.3.2, S2.6.1, S2.6.2, S2.7.3, S2.7.10;
AT-FR-RS-02, -06, -08, -11, -13, -14, -15, -17). Each acceptance case of the frozen baseline (reference kernel paths of
scenario.research, audit7 H07k/kp/k2, final audit J05-d, negatives.failed_research) is replayed through the
controller's own operations."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import NotFound, PolicyDenied, Unavailable, ValidationError
from asmh.research import api as R
from tests.dev.research_world import AGENT, PG_DOC, QA, ScriptedJudge, World


def test_happy_path_reaches_sufficient_and_resolves():
    w = World(phase=5)
    w.happy_path()
    assert w.claims()["CLM-1"]["status"] == "SUPPORTED"
    assert w.claims()["CLM-1"]["checked_by"]["method"] == "HUMAN"          # before phase 4 a QA decision applies it
    assert w.ctl.audit_pass(w.prj, w.task)
    assert w.ctl.outcome(w.prj, w.task) == "SUFFICIENT"
    assert "has not ended (RUNNING)" in w.ctl.resolution(w.prj, w.task)[1]                # a run at work can still find something else
    w.end()
    assert w.ctl.resolution(w.prj, w.task) == (True, "")
    assert w.ctl.project_resolved(w.prj, [w.task]) == (True, "")


def test_calibrated_judge_applies_without_human():
    w = World(judge_route="JUDGE")
    w.commit(w.std_plan())
    w.fetch()
    w.add_evidence(w.ledger([w.pg_claim()], [w.pg_source()]))
    w.check()
    assert w.claims()["CLM-1"]["status"] == "SUPPORTED"
    assert w.claims()["CLM-1"]["checked_by"]["method"] == "ENTAILMENT_JUDGE"


# ---------------------------------------------------------------- AT-FR-RS-06
def test_agent_marking_claim_supported_is_rejected():
    w = World()
    w.commit(w.std_plan())
    with pytest.raises(PolicyDenied, match="independent claim checker"):
        w.add_evidence(w.ledger([w.pg_claim(status="SUPPORTED")], [w.pg_source()]))


def test_uncalibrated_check_waits_for_human_and_only_qa_decides():
    w = World()
    w.commit(w.std_plan())
    w.fetch()
    w.add_evidence(w.ledger([w.pg_claim()], [w.pg_source()]))
    cid = w.check(qa=False)
    assert w.claims()["CLM-1"]["status"] == "PROPOSED"
    with pytest.raises(PolicyDenied):
        w.ctl.decide_claim_check(project_id=w.prj, check_id=cid, decision="PASS", principal=AGENT, idempotency_key="x")
    with pytest.raises(PolicyDenied):
        w.ctl.decide_claim_check(project_id=w.prj, check_id=cid, decision="PASS", principal={"id": "mallory", "kind": "human"}, idempotency_key="y")
    w.ctl.decide_claim_check(project_id=w.prj, check_id=cid, decision="PASS", principal=QA, idempotency_key="z")
    assert w.claims()["CLM-1"]["status"] == "SUPPORTED"


def test_seeded_contradiction_gives_contested_and_not_sufficient():
    w = World(phase=5)
    w.commit(w.std_plan())
    w.fetch()
    con = w.passage("SRC-1", "The Serializable isolation level provides the strictest transaction isolation.")
    w.add_evidence(w.ledger([w.pg_claim(subtasks=["ST-1", "ST-2"], contradicting=[con])], [w.pg_source()]))
    w.check(judge=ScriptedJudge(entail={("Serializable isolation prevents lost updates", "strictest"): "CONTRADICTS"}))
    assert w.claims()["CLM-1"]["status"] == "CONTESTED"
    p = w.set(w.std_plan(), ["ST-1"], **{"ST-1": "SUCCEEDED"})
    w.commit(p)
    with pytest.raises(ValidationError, match="ST-2 ran although dependency ST-1 has no committed accepted evidence"):
        w.commit(w.set(p, ["ST-2"], **{"ST-2": "RUNNING"}))
    assert w.ctl.outcome(w.prj, w.task) != "SUFFICIENT"


def test_checker_must_be_independent_and_bound_to_current_ledger():
    w = World()
    w.commit(w.std_plan())
    w.fetch()
    w.add_evidence(w.ledger([w.pg_claim()], [w.pg_source()]))
    with pytest.raises(PolicyDenied, match="independent verifier"):
        w.check(job_run=(w.order_job(), w.run))                  # the research agent's own session
    b = w.ctl.claim_check_input(w.prj, w.task)
    job, run = w.job_run()
    res = w.checker().check(b)
    w.add_evidence(w.ledger([w.pg_claim(statement="Serializable isolation prevents lost updates.")], [w.pg_source()]))
    with pytest.raises(ValidationError, match="superseded ledger"):
        w.submit(res, job, run)


def test_quote_not_in_snapshot_is_invalid():
    w = World()
    w.commit(w.std_plan())
    w.fetch()
    bad = w.pg_claim(supporting=[w.passage("SRC-1", "Postgres never loses data under any isolation level.")])
    w.add_evidence(w.ledger([bad], [w.pg_source()]))
    w.check()
    c = w.claims()["CLM-1"]
    assert c["passage_verdicts"][0]["valid_quote"] is False and c["status"] == "UNSUPPORTED"


def test_numeric_statement_must_be_stated_by_the_quote():
    w = World()
    w.commit(w.std_plan())
    w.fetch()
    q = "Measured p95 commit latency was 31 ms on the reference setup."
    c1 = w.pg_claim("CLM-1", statement="p95 commit latency is 31 ms", supporting=[w.passage("SRC-1", q, lines="4")])
    c2 = w.pg_claim("CLM-2", statement="p95 commit latency is 12 ms", supporting=[w.passage("SRC-1", q, lines="4")])
    c3 = w.pg_claim("CLM-3", statement="p95 commit latency is 31 ms", supporting=[w.passage("SRC-1", q, lines="2")])
    w.add_evidence(w.ledger([c1, c2, c3], [w.pg_source()]))
    w.check()
    cl = w.claims()
    assert (cl["CLM-1"]["status"], cl["CLM-2"]["status"], cl["CLM-3"]["status"]) == ("SUPPORTED", "UNSUPPORTED", "UNSUPPORTED")


# ---------------------------------------------------------------- AT-FR-RS-13 (H03) through the controller
def test_uncatalogued_sources_are_unverified_and_never_support_a_decisive_claim():
    other = "https://blog.example.org/pg.html"
    w = World(pages={PG_DOC: "x", other: "Serializable isolation prevents lost updates and write skew."})
    w.broker = R.ResearchBroker(w.engine, w.transport, w.catalog, extra_allow=("blog.example.org",))
    w.commit(w.std_plan())
    w.fetch(other)
    q = "Serializable isolation prevents lost updates and write skew."
    srcs = [{"source_id": "SRC-A", "identity": {"authors_or_org": "Blog A", "url": other}, "quality": "PRIMARY_OFFICIAL", "fresh": True, "origin_experiment": "a"},
            {"source_id": "SRC-B", "identity": {"authors_or_org": "Blog B", "url": other}, "quality": "PRIMARY_OFFICIAL", "fresh": True, "origin_experiment": "b"}]
    w.add_evidence(w.ledger([w.pg_claim(supporting=[w.passage("SRC-A", q), w.passage("SRC-B", q)])], srcs))
    led, der = w.ctl.ledger(w.ctl.control(w.prj, w.task)["ledger_id"])
    assert {s["quality"] for s in led["sources"]} == {"UNVERIFIED"}             # agent-declared quality ignored (RX4-15)
    assert der["SRC-A"]["declared_quality"] == "PRIMARY_OFFICIAL"
    w.check()
    assert w.claims()["CLM-1"]["status"] == "UNSUPPORTED"


def test_source_not_fetched_in_this_run_is_unverified():
    w = World()
    w.commit(w.std_plan())
    w.fetch(run="run-old")
    w.add_evidence(w.ledger([w.pg_claim()], [w.pg_source()]))
    led, _ = w.ctl.ledger(w.ctl.control(w.prj, w.task)["ledger_id"])
    assert led["sources"][0]["quality"] == "UNVERIFIED" and led["sources"][0]["fresh"] is False


def test_agent_applicability_and_answers_are_reset():
    w = World()
    w.commit(w.std_plan())
    w.fetch()
    forged = w.pg_claim(answers=[{"subtask_id": "ST-1", "subtask_digest": "sha256:" + "a" * 64, "unknowns": ["U1"]}])
    w.add_evidence(w.ledger([forged], [w.pg_source()]))
    c = w.claims()["CLM-1"]
    assert "answers" not in c and c["applicability"]["match"] == "UNKNOWN"


# ---------------------------------------------------------------- AT-FR-RS-17 (FA-J05-d)
def test_j05d_forged_answer_dropped_and_does_not_answer_blocks_dependant():
    w = World()
    p = w.plan([{"id": "ST-1", "question": "Does Postgres meet p95 < 50 ms?", "depth": 0, "type": "SEARCH", "addresses": ["U-LAT"]},
                {"id": "ST-2", "question": "Design storage on Postgres", "depth": 1, "type": "SEARCH", "depends_on": ["ST-1"], "addresses": ["U-LAT"]},
                {"id": "ST-3", "question": "synthesis", "depth": 2, "type": "SYNTHESIS", "depends_on": ["ST-2"], "addresses": ["U-LAT"]}],
               unknowns=["U-LAT"])
    w.commit(p)
    p = w.set(p, ["ST-1"], **{"ST-1": "SUCCEEDED"})
    w.commit(p)
    w.fetch()
    st = "Serializable isolation prevents lost updates"
    w.add_evidence(w.ledger([w.pg_claim(answers=[{"subtask_id": "ST-1", "subtask_digest": R.subtask_spec_digest(p["subtasks"][0]), "unknowns": ["U-LAT"]}])],
                            [w.pg_source()]))
    assert "answers" not in w.claims()["CLM-1"]                                   # forged link dropped
    w.check(judge=ScriptedJudge(relevance={(st, "Does Postgres meet p95 < 50 ms?"): ("DOES_NOT_ANSWER", None)}))
    c = w.claims()["CLM-1"]
    assert c["status"] == "SUPPORTED" and c["answers"] == []
    with pytest.raises(ValidationError, match="ST-2 ran although dependency ST-1"):
        w.commit(w.set(p, ["ST-2"], **{"ST-2": "RUNNING"}))


def test_j05p_relevant_answer_unlocks_and_changed_question_invalidates():
    w = World()
    p = w.std_plan()
    w.commit(p)
    p = w.set(p, ["ST-1"], **{"ST-1": "SUCCEEDED"})
    w.commit(p)
    w.fetch()
    w.add_evidence(w.ledger([w.pg_claim()], [w.pg_source()]))
    w.check()
    w.commit(w.set(p, ["ST-2"], **{"ST-2": "RUNNING"}))                          # J05-p
    w2 = World()
    q = w2.std_plan()
    w2.commit(q)
    w2.fetch()
    w2.add_evidence(w2.ledger([w2.pg_claim()], [w2.pg_source()]))
    w2.check()
    changed = copy.deepcopy(q)
    changed["subtasks"][0]["question"] = "Does Postgres support logical replication?"
    w2.commit(changed)                                                            # ST-1 has not run: editable
    with pytest.raises(ValidationError, match="ST-2 ran although dependency ST-1"):
        w2.commit(w2.set(changed, ["ST-1", "ST-2"], **{"ST-1": "SUCCEEDED", "ST-2": "RUNNING"}))   # J05-c


# ---------------------------------------------------------------- SR-00 / SR-09 controller rules
def test_agent_outcome_and_derived_flags_refused():
    w = World()
    with pytest.raises(PolicyDenied, match="derived"):
        w.commit(dict(w.std_plan(), outcome="SUFFICIENT"))
    p = w.std_plan()
    p["subtasks"][0]["evidence_accepted"] = True
    with pytest.raises(PolicyDenied, match="evidence_accepted"):
        w.commit(p)


def test_reflection_needed_before_execution():
    w = World()
    p = w.std_plan()
    p["reflections"][0]["outcomes"][0]["result"] = "REJECTED"
    with pytest.raises(ValidationError, match="without an ACCEPTED reflection"):
        w.commit(w.set(p, ["ST-1"], **{"ST-1": "RUNNING"}))


def test_ran_subtask_immutable_and_unknowns_only_grow():
    w = World()
    p = w.set(w.std_plan(), ["ST-1"], **{"ST-1": "RUNNING"})
    w.commit(p)
    redefined = w.set(p, None, **{"ST-1": "PENDING"})
    redefined["subtasks"][0]["question"] = "an easier question"
    with pytest.raises(ValidationError, match="has run"):
        w.commit(redefined)
    swapped = copy.deepcopy(p)
    swapped["unknowns"] = ["U-EASY"]
    for s in swapped["subtasks"]:
        s["addresses"] = ["U-EASY"]
    with pytest.raises(ValidationError):
        w.commit(swapped)


def test_structurally_invalid_plan_refused():
    w = World()
    p = w.std_plan()
    p["subtasks"][2]["type"] = "INTEGRATE"
    with pytest.raises(ValidationError, match="research plan refused"):
        w.commit(p)


def test_waiver_needs_bound_approval_for_this_subtask():
    w = World()
    p = w.std_plan()
    w.commit(p)
    plan_id = w.ctl.control(w.prj, w.task)["plan_id"]
    waived = w.set(p, None, **{"ST-1": "WAIVED"})
    waived["subtasks"][0]["waiver"] = {"by": AGENT, "reason": "docs unavailable", "approval": "apr_self"}
    with pytest.raises(ValidationError, match="WAIVED without a GRANTED"):
        w.commit(waived)
    other = w.approvals.grant("RISK_ACCEPTANCE", R.subtask_subject(plan_id, "ST-2"), R.subtask_spec_digest(p["subtasks"][1]))
    waived["subtasks"][0]["waiver"]["approval"] = other
    with pytest.raises(ValidationError, match="WAIVED without a GRANTED"):
        w.commit(waived)
    ok = w.approvals.grant("RISK_ACCEPTANCE", R.subtask_subject(plan_id, "ST-1"), R.subtask_spec_digest(p["subtasks"][0]))
    waived["subtasks"][0]["waiver"]["approval"] = ok
    w.commit(waived)
    w.commit(w.set(waived, ["ST-2"], **{"ST-2": "RUNNING"}))                      # the waiver unlocks the dependant


# ---------------------------------------------------------------- AT-FR-RS-15 (H07k, kp, k2) and AT-FR-RS-08 replay
def _two_spikes(w):
    p = w.plan([{"id": "ST-1", "question": "a", "depth": 0, "type": "SPIKE", "addresses": ["U1"]},
                {"id": "ST-2", "question": "b", "depth": 0, "type": "SPIKE", "addresses": ["U1"]},
                {"id": "ST-3", "question": "n", "depth": 1, "type": "SEARCH", "depends_on": ["ST-2"], "addresses": ["U1"]},
                {"id": "ST-4", "question": "s", "depth": 2, "type": "SYNTHESIS", "depends_on": ["ST-3"], "addresses": ["U1"]}])
    w.commit(p)
    return p


def test_h07k_one_replay_does_not_unlock_another_spike():
    w = World()
    p = _two_spikes(w)
    sp = w.spike("ST-1", hypothesis="h1")
    assert w.replay(sp.entity_id) == "REPLAYED_CONSISTENT"
    with pytest.raises(ValidationError, match="ST-3 ran although dependency ST-2"):
        w.commit(w.set(p, ["ST-1", "ST-2", "ST-3"], **{"ST-1": "SUCCEEDED", "ST-2": "SUCCEEDED", "ST-3": "RUNNING"}))
    w.commit(w.set(p, ["ST-1"], **{"ST-1": "SUCCEEDED"}))                         # H07kp
    with pytest.raises(ValidationError, match="not a SPIKE subtask"):
        w.spike("ST-3", hypothesis="h3")                                          # H07k2


def test_spike_rules():
    w = World()
    p = _two_spikes(w)
    with pytest.raises(PolicyDenied, match="research_experiment"):
        w.spike("ST-1", profile="research")
    sp = w.spike("ST-1", hypothesis="h1")
    with pytest.raises(ValidationError, match="live spike report"):
        w.spike("ST-1", hypothesis="h1b")
    with pytest.raises(ValidationError, match="one experiment cannot answer two"):
        w.spike("ST-2", hypothesis="h1")                                          # same experiment, other subtask
    assert w.replay(sp.entity_id, value=40.0) == "REPLAY_FAILED"                  # inconsistent replay rejected (SR-16)
    sp2 = w.spike("ST-2", hypothesis="h2")
    redefined = copy.deepcopy(p)
    redefined["subtasks"][1]["question"] = "b, but different"
    w.commit(redefined)
    assert w.replay(sp2.entity_id) == "REPLAY_FAILED"                              # bound to the subtask definition


def test_agent_cannot_submit_replayed_spike():
    w = World()
    _two_spikes(w)
    rep = {"artifact_type": "SpikeReport", "schema_version": "1.0.0-draft.3", "project_id": w.prj, "version": 1,
           "created_at": "2026-12-14T12:00:00.000Z", "produced_by": {"principal": AGENT}, "subtask_id": "ST-1", "hypothesis": "h",
           "options": ["a"], "setup": "s", "environment_digest": "sha256:" + "1" * 64, "commands": ["c"],
           "metrics": [{"name": "m", "option": "a", "value": 1.0, "unit": "ms", "runs": 1}], "conclusion": "c", "limitations": [],
           "status": "REPLAYED_CONSISTENT"}
    with pytest.raises(PolicyDenied, match="CLAIMED"):
        w.ctl.submit_spike(project_id=w.prj, task_id=w.task, report=rep, profile="research_experiment", actor=AGENT, idempotency_key="s")


# ---------------------------------------------------------------- AT-FR-RS-14 (H06) through the controller
def test_report_after_audit_blocks_until_audited_again():
    w = World(phase=5)
    p = w.happy_path()
    assert w.ctl.outcome(w.prj, w.task) == "SUFFICIENT"
    w.report(recommendation="Use SQLite")
    assert not w.ctl.audit_pass(w.prj, w.task)
    assert w.ctl.outcome(w.prj, w.task) != "SUFFICIENT"
    w.check(statements=w.GOOD_STATEMENTS)                                        # recommendation text no longer matches
    assert not w.ctl.audit_pass(w.prj, w.task)
    assert p


def test_writer_may_not_set_audit_fields():
    w = World()
    w.commit(w.std_plan())
    rep = {"artifact_type": "ResearchReport", "audit": {"status": "PASS"}}
    with pytest.raises(PolicyDenied, match="synthesis audit"):
        w.ctl.submit_report(project_id=w.prj, task_id=w.task, report=rep, actor=AGENT, idempotency_key="r")


# ---------------------------------------------------------------- AT-FR-RS-11 failed research (negatives.failed_research)
def test_failed_research_blocks_until_risk_acceptance_bound_to_plan():
    w = World(phase=5)
    p = w.std_plan()
    w.commit(p)
    p = w.set(p, ["ST-1"], **{"ST-1": "FAILED"})
    w.commit(p)
    with pytest.raises(ValidationError, match="ST-2 ran although dependency ST-1 is FAILED"):
        w.commit(w.set(p, ["ST-2"], **{"ST-2": "RUNNING"}))
    pruned = w.set(p, None, **{"ST-2": "PRUNED", "ST-3": "PRUNED"})
    pruned["replans"] = [{"iteration": 1, "trigger": "TASK_FAILED_OR_OFF_TOPIC", "ops": [{"op": "PRUNE", "subtask": "ST-2"}, {"op": "PRUNE", "subtask": "ST-3"}],
                          "rationale": "literature search failed"}]
    rec = w.commit(pruned)
    assert w.ctl.outcome(w.prj, w.task) == "INCONCLUSIVE"
    w.end()
    ok, why = w.ctl.dependency_ok(w.prj, w.task)
    assert not ok and "RISK_ACCEPTANCE" in why
    w.approvals.grant("REVIEW", rec.entity_id, R.plan_record_digest(rec.data))   # the wrong kind does not resolve
    assert not w.ctl.resolution(w.prj, w.task)[0]
    w.approvals.grant("RISK_ACCEPTANCE", rec.entity_id, R.plan_record_digest(rec.data))
    assert w.ctl.resolution(w.prj, w.task) == (True, "")
    edited = copy.deepcopy(pruned)
    edited["question"] = "Which storage engine, really?"
    w.commit(edited)                                                              # a new digest: the approval no longer binds
    assert not w.ctl.resolution(w.prj, w.task)[0]


def test_source_unavailable_never_resolves():
    w = World()
    rec = w.commit(w.std_plan())
    w.ctl.mark(project_id=w.prj, task_id=w.task, flag="source_unavailable", idempotency_key="m")
    w.approvals.grant("RISK_ACCEPTANCE", rec.entity_id, R.plan_record_digest(rec.data))
    w.approvals.grant("REVIEW", rec.entity_id, R.plan_record_digest(rec.data))
    assert w.ctl.outcome(w.prj, w.task) == "SOURCE_UNAVAILABLE"
    assert not w.ctl.resolution(w.prj, w.task)[0]


def test_budget_exhausted_resolves_only_with_risk_acceptance():
    w = World(phase=5)
    rec = w.commit(w.std_plan())
    w.ctl.mark(project_id=w.prj, task_id=w.task, flag="budget_exhausted", idempotency_key="m")
    w.end("FAILED_TERMINAL")
    assert w.ctl.outcome(w.prj, w.task) == "BUDGET_EXHAUSTED"
    assert not w.ctl.resolution(w.prj, w.task)[0]
    w.approvals.grant("RISK_ACCEPTANCE", rec.entity_id, R.plan_record_digest(rec.data))
    assert w.ctl.resolution(w.prj, w.task)[0]


def test_no_plan_and_no_tasks_do_not_resolve():
    w = World()
    assert not w.ctl.resolution(w.prj, w.task)[0]
    assert not w.ctl.project_resolved(w.prj, [])[0]


# ---------------------------------------------------------------- AT-FR-RS-02 level 1 evidence
def level1(w=None, claims=None, judge=None, check=True):
    w = w or World()
    w.fetch()
    w.add_evidence(w.ledger(claims if claims is not None else [w.pg_claim(subtasks=[])], [w.pg_source()]))
    if check:
        w.check(judge=judge)
    return w


def test_level1_research_evidence_with_sources():
    """AT-FR-RS-02 and R7: phase 2 level 1 research resolves without a human REVIEW once every claim is independently
    checked and its evidence is linked."""
    d = R.select_depth(R.DepthSignals(touched_areas=("psycopg", "fastapi"), approved_stack=("FastAPI",)))
    assert (d.level, d.rule, d.detail) == (1, "unfamiliar_area", ("psycopg",))
    w = World()
    assert not w.ctl.level1_linked(w.prj, w.task)
    level1(w, check=False)
    assert w.ctl.outcome(w.prj, w.task) == "IN_PROGRESS" and not w.ctl.resolution(w.prj, w.task)[0]
    w.check()
    ev = w.ctl.resolution_subject(w.prj, w.task).data
    assert ev["level"] == 1 and ev["outcome"] == "SUFFICIENT" and ev["sources"][0]["credibility"] == "PRIMARY"
    assert ev["sources"][0]["source_type"] == "OFFICIAL_DOCS" and ev["claim_ledger"]["artifact_id"]
    assert w.ctl.level1_linked(w.prj, w.task) and w.approvals.rows == {}
    w.end()
    assert w.ctl.resolution(w.prj, w.task) == (True, "") and w.ctl.project_resolved(w.prj, [w.task]) == (True, "")


def test_level1_is_not_automated_when_the_level_is_unknown_higher_or_the_phase_is_1():
    for kw in ({"selected": None}, {"selected": 2}, {"selected": 3}, {"phase": 1}):
        w = level1(World(**kw))
        assert w.ctl.outcome(w.prj, w.task) == "EXPERT_REVIEW_REQUIRED", kw
        assert not w.ctl.resolution(w.prj, w.task)[0], kw


def test_level1_needs_an_answer_to_the_tasks_own_question():
    """Trusted: the committed task objective. Not SUFFICIENT: a claim that does not answer it, a changed objective, a
    claim that is only context, an unsupported decisive claim beside a supported one."""
    class Off(ScriptedJudge):
        def relevance(self, statement, question, unknowns):
            return "DOES_NOT_ANSWER", None
    assert (w := level1(judge=Off())).ctl.outcome(w.prj, w.task) == "INCONCLUSIVE"
    w = level1()
    w.put("task", w.task, "RUNNING", {"objective": "another question"})
    assert w.ctl.outcome(w.prj, w.task) == "INCONCLUSIVE"
    w = World()
    level1(w, [w.pg_claim(materiality="CONTEXT")])
    assert w.ctl.outcome(w.prj, w.task) == "INCONCLUSIVE"
    w = World()
    level1(w, [w.pg_claim(), w.pg_claim("CLM-2", statement="Serializable is free")],
           judge=ScriptedJudge(entail={("Serializable is free", "lost"): "NEUTRAL"}))
    assert w.claims()["CLM-2"]["status"] == "UNSUPPORTED" and w.ctl.outcome(w.prj, w.task) == "INCONCLUSIVE"


def test_level1_failed_research_resolves_only_with_the_bound_risk_acceptance():
    w = level1(judge=ScriptedJudge(entail={("Serializable isolation prevents lost updates", "lost"): "NEUTRAL"}))
    rec = w.ctl.resolution_subject(w.prj, w.task)
    assert rec.entity_type == "record:research_evidence" and w.ctl.outcome(w.prj, w.task) == "INCONCLUSIVE"
    w.end()
    w.approvals.grant("REVIEW", rec.entity_id, R.plan_record_digest(rec.data))
    assert not w.ctl.resolution(w.prj, w.task)[0]
    w.approvals.grant("RISK_ACCEPTANCE", rec.entity_id, R.plan_record_digest(rec.data))
    assert w.ctl.resolution(w.prj, w.task) == (True, "")
    w.add_evidence(w.ledger([w.pg_claim(statement="Serializable isolation prevents lost updates!")], [w.pg_source()]))
    assert not w.ctl.resolution(w.prj, w.task)[0]                # new evidence: the approval no longer binds


def test_level1_sources_unavailable_or_task_ended_without_evidence():
    w = World(pages={})
    with pytest.raises(Unavailable):
        w.fetch()
    assert w.ctl.outcome(w.prj, w.task) == "SOURCE_UNAVAILABLE"            # the broker's own log says so
    w = World()
    assert w.ctl.outcome(w.prj, w.task) == "IN_PROGRESS" and w.ctl.record_level1_evidence(project_id=w.prj, task_id=w.task) is None
    w.put("task", w.task, "FAILED_TERMINAL", {})
    assert w.ctl.outcome(w.prj, w.task) == "INCONCLUSIVE" and not w.ctl.resolution(w.prj, w.task)[0]
    w.put("task", w.task, "FAILED_TERMINAL", {"last_failure_class": "BUDGET_EXHAUSTED"})
    assert w.ctl.outcome(w.prj, w.task) == "BUDGET_EXHAUSTED"


def test_level1_ended_task_waits_for_its_check_and_ends_when_the_check_does():
    w = level1(check=False)
    w.put("task", w.task, "SUCCEEDED", {})
    assert w.ctl.outcome(w.prj, w.task) == "IN_PROGRESS"                    # its check is still to be ordered
    job = w.order_job()
    assert w.ctl.outcome(w.prj, w.task) == "IN_PROGRESS"
    w.put("task", job, "FAILED_TERMINAL", {})
    assert w.ctl.outcome(w.prj, w.task) == "INCONCLUSIVE"


def test_foreign_project_and_non_research_task_never_resolve():
    w = level1().end()
    assert w.ctl.resolution(w.prj, w.task)[0]
    assert not w.ctl.resolution("prj_other", w.task)[0]
    assert not w.ctl.resolution(w.prj, w.order_job())[0]


def test_unknown_claim_check_and_ledger():
    w = World()
    with pytest.raises(NotFound):
        w.ctl.claim_check_input(w.prj, w.task)
    with pytest.raises(NotFound):
        w.ctl.decide_claim_check(project_id=w.prj, check_id="art_none", decision="PASS", principal=QA, idempotency_key="d")


def test_before_phase_5_level2_ends_at_expert_review():
    """FR-RS-03: before phase 5 a level 2 selection ends EXPERT_REVIEW_REQUIRED and needs a REVIEW, even when the
    evidence derived SUFFICIENT; capability-availability.yaml puts research_level2 at phase 5."""
    import yaml
    from pathlib import Path
    cap = yaml.safe_load((Path(__file__).resolve().parents[2] / "asmh/arch/contracts/capability-availability.yaml").read_text())
    lvl2 = next(c for c in cap["capabilities"] if c["capability"] == "research_level2")
    assert lvl2["available_from_phase"] == 5 == R.AUTOMATED_LEVEL2_FROM_PHASE
    w = World(phase=2)
    w.happy_path()
    assert w.ctl.outcome(w.prj, w.task) == "EXPERT_REVIEW_REQUIRED"
    w.end()
    assert not w.ctl.resolution(w.prj, w.task)[0]
    rec = w.ctl._get("research_plan", w.ctl.control(w.prj, w.task)["plan_id"])
    w.approvals.grant("REVIEW", rec.entity_id, R.plan_record_digest(rec.data))
    assert w.ctl.resolution(w.prj, w.task) == (True, "")


def test_contradicting_evidence_stays_recorded_whatever_digest_the_agent_writes():
    """The controller derives quote_digest and retrieved_at (K5 needs both; a model can compute neither)."""
    w = World()
    q = "Transaction Isolation"
    w.fetch()
    junk = lambda quote: dict(w.passage("SRC-1", quote), quote_digest="sha256:" + "0" * 64)      # noqa: E731
    w.add_evidence(w.ledger([w.pg_claim(subtasks=["Q"], contradicting=[junk(q)])], [w.pg_source()]))
    (c,) = w.claims().values()
    assert c["contradicting"][0]["quote_digest"] == w.passage("SRC-1", q)["quote_digest"]
    with pytest.raises(ValidationError, match="was dropped"):
        w.add_evidence(w.ledger([w.pg_claim(subtasks=["Q"], contradicting=[junk("another")])], [w.pg_source()]))


@pytest.mark.parametrize("cited,labelled,resolution,verdict", [
    (False, False, None, "FAIL"), (False, False, "  ", "FAIL"), (False, False, "Measured in one workload only; not relied on.", "PASS"),
    (False, True, None, "PASS"), (True, False, "Measured in one workload only.", "FAIL"), (True, True, None, "PASS")])
def test_a_report_that_is_silent_about_disagreeing_evidence_fails_its_audit(cited, labelled, resolution, verdict):
    """FR-RS-06, C09.5. The status comes from the independent check; the resolution text and the citation are the research
    agent's, the label is the independent checker's reading of the report."""
    w = World(phase=5)
    w.commit(w.std_plan())
    w.fetch()
    other = "Serializable isolation needs no retries"
    con = w.passage("SRC-1", "The Serializable isolation level provides the strictest transaction isolation.")
    w.add_evidence(w.ledger([w.pg_claim(), w.pg_claim("CLM-2", statement=other, contradicting=[con],
                                                      **({"resolution": resolution} if resolution else {}))], [w.pg_source()]))
    judge = ScriptedJudge(entail={(other, "strictest"): "CONTRADICTS"})
    w.check(judge=judge)
    assert {i: c["status"] for i, c in w.claims().items()} == {"CLM-1": "SUPPORTED", "CLM-2": "CONTESTED"}
    w.report(cited=("CLM-1", "CLM-2") if cited else ("CLM-1",))
    said = {"text": other, "material": True, "verdict": "LABELLED_CONTESTED" if labelled else "UNSUPPORTED", "matched_claim": "CLM-2",
            "kind": "UNCERTAINTY", "labelled": True}
    w.check(judge=judge, statements=w.GOOD_STATEMENTS + ([said] if labelled else [{**said, "material": False}] if cited else []))
    audit = w.ctl._list("research_report", w.prj)[-1].data["audit"]
    assert audit["status"] == verdict, audit
    assert ("neither labels nor resolves" in str(audit)) == (verdict == "FAIL")
