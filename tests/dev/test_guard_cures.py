"""Whatever a stage waits for has somebody who gives it (FR-SM-12; FR-02-2, FR-02-3, FR-02-6, FR-03-2, FR-03-1, FR-03-4 of the final review).

First the table: every condition of P05, P07, P10, T12 and the merge check, with who cures it when it is missing, refused or failed. Then
the cures the final review found missing, each driven to its end on the composed plane."""
from __future__ import annotations

import ast
import copy
import importlib
import inspect
import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

import tests.dev.test_integration_flow as F
import tests.dev.test_p2_impact_trace_composed as TC
import tests.dev.test_p2_lane_b_composed as LB
import tests.dev.test_research_slice as RS
from asmh.core.api import InMemoryStateStore, record_digest, thaw
from asmh.core.floors import _state_machines
from asmh.evals.approval_review import NEED_ROUTES
from asmh.policy.api import binds_digest
from asmh.sched import design_stage as DS
from asmh.sched.convergence import ProjectCapabilities
from asmh.sched.integration.controller import PLAN, REASON_KINDS, WAIT
from asmh.sched.project import ProjectLifecycle
from asmh.sched.trace_nodes import interface_version
from asmh.thread import guards as TG
from asmh.thread import trace_report as TR
from asmh.thread.proposals import derived_id
from asmh.thread.trace_maintainer import SCHEMA_VERSION
from asmh.verify import flow as VF
from tests.dev import research_slice as S
from tests.dev.research_world import DictTransport, ScriptedJudge
from tests.dev.test_design_stage import example
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import evidence, needs_grader  # noqa: F401
from tests.dev.test_p2_ancestor_adaptation import shown
from tests.dev.test_p2_lane_b_composed import flow  # noqa: F401
from tests.dev.test_phase2_architecture import end_design_tasks

@pytest.fixture(autouse=True)
def the_slices_request(monkeypatch):
    monkeypatch.setattr(F, "TRIAL_REQUEST", {"text": S.REQUEST})


SECOND = "HTTPServer is faster for one client"
LIMIT = ["throughput under many clients was not measured"]


# ------------------------------------------------------------------------------------------------ the table
# Who gives what a stage waits for:
START = "start"                       # a part that is not composed: the plane fails closed from its first round, never in the middle of a run
STEP = "the plane"                    # the controller writes it itself in its next step
TASK = "task "                        # a task of this kind is opened for it (bounded; at the bound the owner is asked)
ASKS = "asks "                        # a person is asked by name: an approval kind, or a kind of NEED_ROUTES
BOUND = "counted, then asks the owner"         # a WaitBounds record of its own: ESCALATION at the bound
K = "tests.dev."

# guard -> (the functions that refuse, how many places in them refuse, what is missing -> (who gives it, the test that shows it)).
# A new condition, or a new way to refuse an old one, fails test_every_condition_has_somebody_who_gives_it until it has its line here.
CURES = {
    "research_resolved": ([DS.DesignStagePredicates.research_resolved], 5, {
        "no plan, or its task runs": (TASK + "RESEARCH", "test_phase2_research:test_p05_takes_a_level_1_task_on_the_automated_route"),
        "the pipeline is not composed": (START, "test_design_stage:test_research_fails_closed_once_the_pipeline_phase_is_reached"),
        "the research ended without an answer": (ASKS + "RISK_ACCEPTANCE",
                                                 "test_phase2_research:test_unresolved_research_blocks_until_the_owner_accepts_the_risk_of_exactly_that_content"),
        "the plan is not reviewed": (ASKS + "REVIEW", "test_phase2_research:test_a_level_2_plan_needs_the_expert_review_of_its_current_content"),
        "the reviewer said no": (TASK + "RESEARCH", "test_phase2_research:test_a_no_to_the_plan_and_its_evidence_leads_to_other_research_that_is_asked_again")}),
    "adrs_accepted": ([DS.DesignStagePredicates.adrs_accepted], 1, {
        "it leaves a limitation open": (ASKS + "RISK_ACCEPTANCE",
                                        "test_guard_cures:test_an_open_limitation_asks_the_owner_and_an_unsupported_or_older_statement_holds_nothing"),
        "the owner said no to the limitation": (TASK + "DESIGN", "test_guard_cures:test_the_owners_no_to_a_limitation_sends_the_question_to_the_designer"),
        "a claim it cites is not supported": (TASK + "DESIGN",
                                              "test_guard_cures:test_an_open_limitation_asks_the_owner_and_an_unsupported_or_older_statement_holds_nothing")}),
    "design_coverage_complete": ([DS.DesignStagePredicates.design_coverage_complete], 10, {
        "nobody signed how the criteria are verified": (ASKS + "REVIEW", "test_p2_verification_methods:"
                                                        "test_a_compiled_design_is_planned_only_after_the_person_s_yes_and_the_question_waits_for_its_review"),
        "no design, or one that does not cover the criteria": (TASK + "DESIGN", "test_p2_design_waits:test_nobody_answers_and_still_somebody_is_asked_in_every_state"),
        "the compiler is not composed": (START, "test_phase2_design:test_p07_accepts_only_the_compilers_record"),
        "the repository could not be indexed": (ASKS + "ESCALATION", "test_guard_cures:test_a_repository_that_could_not_be_indexed_is_tried_again_or_asked"),
        "the compiler's waits (extraction, alternative, review)": (ASKS + "REVIEW", "test_p2_design_waits:test_a_redesign_is_planned_only_after_what_p07_would_wait_for"),
        "the reviewer said no": (TASK + "DESIGN", "test_p2_design_waits:test_a_design_the_reviewer_denied_is_reworked_and_never_planned"),
        "no approved criteria, or a statement of the request without one": (TASK + "ELICITATION",
                                                                            "test_request_coverage:test_composed_owner_resolution_is_requested_once_and_only_the_owner_grant_excludes"),
        "another version of a requirement": (TASK + "DESIGN", "test_design_stage:test_p07_refuses_a_design_compiled_against_another_requirement_version"),
        "startup settings nobody can check": (TASK + "DESIGN", "test_p2_design_waits:test_nobody_answers_and_still_somebody_is_asked_in_every_state"),
        "a verifier capability gap": (ASKS + "ESCALATION", "test_p2_design_waits:test_a_capability_gap_of_a_redesign_is_the_owners_question")}),
    "arch_checks_registered": ([DS.DesignStagePredicates.arch_checks_registered], 2, {
        "not registered for this design": (STEP, "test_design_stage:test_arch_checks_are_registered_for_the_current_design_record_only")}),
    "protected_suite_ready": ([DS.DesignStagePredicates.protected_suite_ready], 3, {
        "no test store": (START, "test_design_stage:test_protected_suite_needs_a_usable_test_for_every_tier_2_obligation"),
        "a test is missing": (TASK + "VERIFICATION_JOB", "test_design_stage:test_protected_suite_needs_a_usable_test_for_every_tier_2_obligation"),
        "a test cannot be written": (ASKS + "ESCALATION", "test_cp23_fix3_escalations:test_a_granted_test_rework_escalation_is_used_once")}),
    "interface_reviews_resolved": ([DS.DesignStagePredicates.interface_reviews_resolved], 1, {
        "a change nobody could prove compatible": (ASKS + "REVIEW", "test_design_stage:test_an_interface_redefinition_needs_review_unless_identical"),
        "the contract is older than the design": (STEP, "test_guard_cures:test_an_open_limitation_asks_the_owner_and_an_unsupported_or_older_statement_holds_nothing"),
        "it differs from the design in force": (TASK + "DESIGN", "test_design_stage:test_a_contract_is_refused_before_a_compilation_and_for_an_interface_it_does_not_define")}),
    "architecture_selected": ([DS.DesignStagePredicates.architecture_selected, DS.DesignStagePredicates._selected_comparison], 9, {
        "nothing compared yet": (TASK + "DESIGN", "test_phase2_architecture:test_the_control_plane_asks_for_an_alternative_and_derives_the_selection"),
        "nothing can be selected": (ASKS + "ESCALATION", "test_phase2_architecture:test_no_eligible_alternative_selects_nothing_and_asks_the_owner"),
        "the basis changed": (STEP, "test_phase2_architecture:test_a_changed_basis_ends_the_selection_until_it_is_compared_again"),
        "not reviewed, or the reviewer said no": (ASKS + "REVIEW", "test_phase2_architecture:test_a_lapsed_architecture_review_is_asked_again_and_a_denied_one_escalates")}),
    "increment_tasks_succeeded": ([ProjectLifecycle.increment_tasks_succeeded], 5, {
        "a design, planning or build task is open": (TASK + "IMPLEMENTATION", "test_p2_design_waits:test_the_increment_does_not_end_while_its_design_is_open"),
        "a build ended for good": (ASKS + "ESCALATION", "test_verification_failure_route:test_at_the_defect_cap_the_task_is_escalated_not_left_verifying"),
        "a verified build was not merged": (ASKS + "ESCALATION", "test_ir_owner_routes:test_the_owner_leaves_a_refused_build_out_for_good")}),
    "capabilities_verified": ([ProjectCapabilities.capabilities_verified], 3, {
        "a capability went stale": (BOUND, "test_project_capabilities:test_regression_reopens_and_counts_and_recovery_reverifies"),
        "nothing gets better": (ASKS + "ESCALATION", "test_project_capabilities:test_seeded_non_converging_project_is_held_with_an_escalation_after_three_cycles")}),
    "trace_report_complete": ([TR.trace_guards], 4, {
        "the step that writes the report fails": (BOUND, "test_guard_cures:test_an_odd_line_number_is_refused_and_a_trace_step_that_fails_becomes_the_owners_question"),
        "no resolver": (START, "test_p2_lane_b_composed:test_phase_1_composes_none_of_it"),
        "a design, code or test gap": (TASK + "DESIGN, IMPLEMENTATION or VERIFICATION_JOB",
                                       "test_p2_behaviour_composed:test_a_passing_test_that_shows_no_behaviour_leaves_a_gap_with_its_owner"),
        "the gap comes back": (ASKS + "ESCALATION", "test_p2_behaviour_composed:test_gap_rework_is_bounded_and_ends_as_the_owners_question"),
        "the reviewer refused the mapping": (TASK + "DESIGN", "test_guard_cures:test_the_reviewers_no_to_a_mapping_goes_to_the_designer_with_their_words")}),
    "no_unresolved_gap": ([VF.task_verification_guards], 11, {
        "a run is missing or unreadable": (BOUND, "test_cp23_bounded_waits:test_a_task_verification_that_keeps_waiting_is_bounded_and_then_not_run"),
        "a gap of the verifier": (ASKS + "ESCALATION", "test_verification_failure_route:test_a_refusal_that_is_no_candidate_failure_escalates_instead_of_stalling"),
        "a finding of the trajectory monitor": (ASKS + "ESCALATION",
                                                "test_cp29_audit_crash_escalation:test_an_audit_crash_stays_fail_closed_escalates_at_the_bound_and_the_owner_resolves_it"),
        "the environments are not stated": (ASKS + "ESCALATION", "test_p2_statements_composed:test_the_wait_of_t12_names_the_command_and_the_owners_command_ends_it")}),
}
# the conditions of T12 that say the same thing in the same place: a refused T12 goes one way (asmh/verify/flow.py `_route_or_wait`)
T12 = ("test_verification_failure_route:test_a_failing_candidate_goes_failed_retryable_with_one_defect_report_and_is_retried",
       "test_verification_failure_route:test_a_refusal_that_is_no_candidate_failure_escalates_instead_of_stalling",
       "test_cp23_bounded_waits:test_a_task_verification_that_keeps_waiting_is_bounded_and_then_not_run")
SAME_WAY = {"task_authorized": T12, "obligations_complete": T12, "mandatory_obligations_pass": T12, "evidence_current_signed": T12,
            "capability_available(design_compiler)": ("test_phase2_design:test_phase_1_keeps_its_manual_design_record",)}       # by the deployed phase
# the merge check: a reason of the candidate itself goes back to planning; every other one is counted, and the owner is asked at the bound
MERGE = {PLAN: (TASK + "PLANNING", "test_cp22_cold_review_routing"), WAIT: (BOUND, "test_cp23_bounded_waits:test_a_wait_class_merge_refusal_is_bounded_escalates_once_and_never_progresses")}


def refusals(fn) -> int:
    """How many places of the function can say no."""
    import textwrap
    n = 0
    for r in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(fn)))):
        if isinstance(r, ast.Return) and r.value is not None:
            v = r.value
            if isinstance(v, ast.Tuple):                                  # (False or None, why) and (condition, why); not (True, ""), not (id, "")
                n += not (isinstance(v.elts[0], ast.Constant) and v.elts[0].value is True or ast.unparse(v.elts[-1]) == "''")
            else:                                                         # the answer of another function, handed on
                n += isinstance(v, ast.Call)
    return n


def _exists(ref: str) -> bool:
    mod, _, name = ref.partition(":")
    m = importlib.import_module(K + mod)
    return not name or callable(getattr(m, name, None))


def _by_somebody(who: str) -> bool:
    return who in (START, STEP, BOUND) or who.startswith(TASK) or who.startswith(ASKS) and (
        who.removeprefix(ASKS) in ("REVIEW", "RISK_ACCEPTANCE", "ESCALATION") or who.removeprefix(ASKS) in NEED_ROUTES)


def test_every_condition_has_somebody_who_gives_it():
    rows = {t["id"]: t for m in _state_machines().values() if isinstance(m, dict) for t in m.get("transitions") or ()}
    asked = {c for t in ("P05", "P07", "P10", "T12") for c in rows[t]["pre"]}
    assert asked == set(CURES) | set(SAME_WAY)
    for guard, (fns, places, cures) in CURES.items():
        assert sum(map(refusals, fns)) == places, (guard, sum(map(refusals, fns)), "a new way to refuse needs its line: who gives what is missing?")
        for what, (who, test) in cures.items():
            assert _by_somebody(who) and _exists(test), (guard, what, who, test)
    assert all(_exists(t) for ts in SAME_WAY.values() for t in ts)
    assert set(REASON_KINDS.values()) == set(MERGE) and all(_exists(t) for _w, t in MERGE.values())


# ------------------------------------------------------------------------------------------------ whole driven trials
def _research(limits, second_claim):
    """The slice's research agent; its decision names a limitation, and a second one cites a claim that its quote does not support."""
    def research(p, t):
        for x in RS.research(p, t):
            kind, _, body, *_ = x
            if kind == "research_evidence.add" and second_claim:
                led = body["claim_ledger"]
                led["claims"].append({**json.loads(json.dumps(led["claims"][0])), "id": "CLM-2", "statement": SECOND})
            if kind == "adr.draft":
                yield kind, "artifact", {**body, "unresolved_limitations": limits}
                if second_claim:
                    yield kind, "artifact", {**body, "title": "Fallback", "options": [
                        body["options"][0], {**body["options"][1], "evidence_claims": ["CLM-2"]}]}
                continue
            yield x
    return research


def _checked(monkeypatch):
    """The slice's checker, whose judge finds that the quote says nothing about the second claim."""
    monkeypatch.setattr(RS, "ScriptedJudge", lambda: ScriptedJudge(entail={(SECOND, RS.QUOTE): "NEUTRAL"}))


def _contracts(p):
    base = example("artifacts", "interface-contract", "valid-min")
    comp = max(p.listing("record:design_compilation"), key=lambda r: r.last_seq).data["content"]
    return [("interface_contract.update", "artifact", {"contract": {**base, "project_id": p.prj, "interface": thaw(i)}}) for i in comp["interfaces"]]


def _trial(evidence, base_registry, tmp_path, *, script, answer, also=lambda p: {}):
    seen = []

    def owner(p):
        """The owner's stand-in for the one question of this test; the operator leaves a RISK_ACCEPTANCE open."""
        def step(_pid):
            out = []
            for a in p.listing("approval"):
                if a.data["kind"] == "RISK_ACCEPTANCE" and a.state == "REQUESTED":
                    assert a.data["required_role"] == "owner"
                    seen.append(a.data["subject"]["id"])
                    who = {"kind": "human", "id": "olivia"}
                    p.approvals.grant(a.entity_id, who, a.data["binds_digest"]) if answer(len(seen)) else \
                        p.approvals.deny(a.entity_id, who, notes="Measure it, or choose without that gap.")
                    out.append(a.entity_id)
            return out
        return {**RS.qa_stand_in(p), "owner (DEVELOPMENT stand-in)": step, **also(p)}
    p, rec, _op, agents = F.trial(
        InMemoryStateStore(), evidence=evidence, rounds=60, work=tmp_path / "w", merges=True, policy_registry=base_registry,
        script={**RS.SCRIPT, **script}, extra_workers=owner,
        plane_kw={"research_settings": S.settings(transport=DictTransport({S.DOC: RS.PAGE}), claim_check_budget=dict(F.BUDGET),
                                                  require_owner_catalog=False)})
    return p, rec, seen


def _adrs(p):
    acc = {r.data["adr"] for r in p.listing("record:adr_acceptance")}
    no = {r.data["adr"]: r.data for r in p.listing("record:adr_refusal")}
    return acc, no


@needs_grader
def test_an_open_limitation_asks_the_owner_and_an_unsupported_or_older_statement_holds_nothing(evidence, base_registry, tmp_path, monkeypatch):  # noqa: F811
    """BEFORE: STALLED at P05 (`ADRs not ACCEPTED`) for the limitation and for the claim, at P07 for the contracts, and nobody was asked."""
    _checked(monkeypatch)

    def design(p, t):
        (first,) = F._trial_design(p, t)
        yield first
        yield from _contracts(p)
        later = json.loads(json.dumps(first))
        later[2]["compilation"]["interfaces"][0]["semantics"]["postconditions"] = ["the sum of a and b is the answer"]
        yield tuple(later)                                                 # and its contracts are not sent again
    p, rec, seen = _trial(evidence, base_registry, tmp_path, answer=lambda n: True, script={"RESEARCH": _research(LIMIT, True), "DESIGN": design})
    assert rec.outcome == "DONE", (rec.outcome, rec.final_state, rec.blockers, rec.pending_human)
    acc, no = _adrs(p)
    assert seen and set(seen) >= acc and len(acc) == 1 and len(no) == 1 and not acc & set(no)
    assert "CLM-2" in next(iter(no.values()))["why"][0]
    assert len(p.tasks("DESIGN")) == 1                                    # the design task that P05 opened was told: no second one


@needs_grader
def test_the_owners_no_to_a_limitation_sends_the_question_to_the_designer(evidence, base_registry, tmp_path):  # noqa: F811
    """In RESEARCH the design task that follows decides again; in DESIGN one rework does. BEFORE: STALLED, nobody was asked."""
    told = []

    def design(p, t):
        (out,) = F._trial_design(p, t)
        told.append([i for i in p.cp.phase2_research.findings({**thaw(t.data), "id": t.entity_id}) if i[0].startswith("adr-refused/")])
        yield out
        if len(told) == 1:
            led = p.listing("record:claim_ledger")[0]
            yield "adr.draft", "artifact", {
                "title": "HTTP server class", "context": S.QUESTION, "choice": "ThreadingHTTPServer", "unresolved_limitations": LIMIT,
                "options": [{"name": "ThreadingHTTPServer", "pros": ["threads"], "cons": [], "evidence_claims": ["CLM-1"]},
                            {"name": "HTTPServer", "pros": ["simpler"], "cons": ["one at a time"]}],
                "evidence_refs": [{"id": led.entity_id, "version": 1}]}
    p, rec, seen = _trial(evidence, base_registry, tmp_path, answer=lambda n: False, script={"RESEARCH": _research(LIMIT, False), "DESIGN": design})
    assert rec.outcome == "DONE", (rec.outcome, rec.final_state, rec.blockers, rec.pending_human)
    acc, no = _adrs(p)
    assert len(seen) == 2 and set(no) == set(seen) and not acc
    assert [len(x) for x in told] == [1, 2] and "did not accept its unresolved limitations" in told[0][0][1]
    first, again = p.tasks("DESIGN")
    assert [r["type"] for r in again.data["reason"]] == ["ADR_REFUSED"] and first.state == again.state == "SUCCEEDED"


def _recheck(p, status):
    """The independent check of the same ledger again, with another answer about its first claim (the records the research controller writes)."""
    led = p.listing("record:claim_ledger")[0]
    data = thaw(led.data)
    data["ledger"]["claims"][0]["status"] = status
    who = {"kind": "service", "id": "asmh-research-controller"}
    p.cp.engine.put_record("claim_ledger", led.entity_id, data, project_id=p.prj, actor=who, idempotency_key=f"recheck-{status}", expected_version=led.version)
    if status != "PROPOSED":
        rid = derived_id("evd", f"recheck-{status}")
        p.cp.engine.put_record("claim_check", rid, {"project_id": p.prj, "ledger_id": led.entity_id, "status": "APPLIED",
                                                    "applied_ledger_digest": record_digest(data["ledger"])}, project_id=p.prj, actor=who,
                               idempotency_key=f"check-{status}", expected_version=0)


@needs_grader
@pytest.mark.parametrize("status", ["CONTRADICTED", "PROPOSED"])
def test_a_claim_that_turns_out_wrong_after_the_design_reopens_the_decision_that_rests_on_it(evidence, base_registry, tmp_path, status):  # noqa: F811
    """DEC28-C3, FR-02-3 (FR-RS-05, SR-04): the decision was accepted and the product is being built. BEFORE: nothing happened. A ledger whose
    check is merely open again (PROPOSED) says nothing new and reopens nothing. The new design's verification methods are a new question to a
    person: the product task that waits for its verification meanwhile spends no attempt (BEFORE: two refusals, then the task had failed)."""
    late, told = [], []

    def design(p, t):
        (out,) = F._trial_design(p, t)
        told.append([i for i in p.cp.phase2_research.findings({**thaw(t.data), "id": t.entity_id}) if i[0].startswith("adr-refused/")])
        yield out

    def science(p):
        def step(_pid):
            if not late and p.state("project", p.prj) == "IMPLEMENTATION":
                assert _adrs(p)[0] and not _adrs(p)[1]
                _recheck(p, status)
                late.append(1)
            return []
        return {"a later check (stand-in)": step}
    p, rec, _seen = _trial(evidence, base_registry, tmp_path, answer=lambda n: True, script={"RESEARCH": _research([], False), "DESIGN": design}, also=science)
    assert not [t.entity_id for t in p.listing("task") if t.data.get("verification_errors")]
    assert rec.outcome == "DONE" and late, (rec.outcome, rec.final_state, rec.blockers, rec.pending_human)
    acc, no = _adrs(p)
    if status == "PROPOSED":
        assert not no and len(p.tasks("DESIGN")) == 1
        return
    assert set(no) == acc and "is now CONTRADICTED" in next(iter(no.values()))["why"][0]
    _first, again = p.tasks("DESIGN")
    assert [r["type"] for r in again.data["reason"]] == ["ADR_REFUSED"] and again.state == "SUCCEEDED"
    assert [len(x) for x in told] == [0, 1] and "CONTRADICTED" in told[1][0][1]


def test_an_owners_answer_covers_exactly_the_limitation_that_was_shown():
    """DEC28-C3, FR-02-2: the acceptance is bound to the digest of the decision's content; another word in the limitation, or another decision
    with the same one, is a new question."""
    from types import SimpleNamespace as NS
    now = datetime(2026, 12, 28, tzinfo=timezone.utc)
    body = {"project_id": "prj_1", "title": "T", "context": "c", "choice": "a", "options": [{"name": "a", "evidence_claims": ["C"]}, {"name": "b"}],
            "evidence_refs": [], "unresolved_limitations": LIMIT, "status": "PROPOSED"}
    plan = NS(entity_id="p", last_seq=1, version=1, data={"project_id": "prj_1", "plan": {"level": 2}})

    def asks(adr_id, data, granted_for):
        approval = NS(entity_id="apr_1", state="GRANTED", last_seq=2, version=1, data={
            "project_id": "prj_1", "kind": "RISK_ACCEPTANCE", "subject": {"type": "artifact", "id": "art_1"},
            "binds": (binds := {"artifact_digests": [DS.content_digest(granted_for)]}), "binds_digest": binds_digest(binds), "expires_at": "2027-01-28T00:00:00Z"})
        view = NS(projections=lambda t: {"approval": [approval], "record:research_plan": [plan]}.get(t, []), projection=lambda *_a: None)
        return DS.RISK_NEEDED in DS.adr_problems(view, "prj_1", NS(entity_id=adr_id, data=data, last_seq=1, version=1), now)
    assert not asks("art_1", body, body)
    assert asks("art_1", {**body, "unresolved_limitations": [LIMIT[0] + " or few"]}, body)
    assert asks("art_1", {**body, "unresolved_limitations": [*LIMIT, "a second one"]}, body)
    assert asks("art_1", {**body, "choice": "b"}, body)
    assert asks("art_2", body, body)


@needs_grader
def test_a_corrected_mapping_gets_a_review_of_its_own(flow):  # noqa: F811
    """DEC28-C3, FR-03-2: neither the no nor a yes to the first mapping says anything about the corrected one."""
    f = flow(extra=TC.CHAIN, signature={"symbol": "app.service.process", "parameters": {"messages": "array"}, "returns": "string"})
    f.verify()
    f.merge()
    f.worker("phase2")
    (first,) = f.reviews("design_mapping")
    f.p.approvals.deny(first.entity_id, F.REVIEWER, notes="IF-1 does not realise the criterion")
    for n in (1, 2):
        rec = f.p.proj("record:design_compilation", f.design)
        data = thaw(rec.data)
        data["content"]["interfaces"][0]["name"] += f"_{n}"
        f.p.eng.put_record("design_compilation", f.design, data, project_id=f.p.prj, actor=F.SVC, idempotency_key=f"corrected-{n}", expected_version=rec.version)
        f.worker("phase2")
        new = [a for a in f.reviews("design_mapping") if a.state == "REQUESTED"]
        assert [list(a.data["binds"]["artifact_digests"]) for a in new] == [[DS.design_record_digest(data)]] and new[0].entity_id != first.entity_id
        f.p.approvals.grant(new[0].entity_id, F.REVIEWER, new[0].data["binds_digest"])              # the yes to correction 1 is none to correction 2


@needs_grader
def test_the_reviewers_no_to_a_mapping_goes_to_the_designer_with_their_words(flow):  # noqa: F811
    """FR-03-2. BEFORE: P10 waited for the review for good: no task, no question, no hold."""
    f = flow(extra=TC.CHAIN, signature={"symbol": "app.service.process", "parameters": {"messages": "array"}, "returns": "string"})
    f.verify()
    f.merge()
    f.worker("phase2")
    (rev,) = [a for a in f.reviews("design_mapping") if a.data["subject"]["id"] == f.design]
    before = {t.entity_id for t in f.p.listing("task")}
    words = "IF-1 does not realise the criterion: it never says what an empty list gives."
    f.p.approvals.deny(rev.entity_id, F.REVIEWER, notes=words)
    for _ in range(3):
        f.worker("phase2")
    (t,) = [t for t in f.p.listing("task") if t.entity_id not in before]
    assert t.data["kind"] == "DESIGN" and {r["approval"] for r in t.data["reason"]} == {rev.entity_id}
    assert any(words in text for text in shown(f.p, t.entity_id))
    F._request_cancel(f.p, t.entity_id)
    f.p.tick()
    assert f.p.state("task", t.entity_id) == "CANCELLED"
    for _ in range(3):
        f.worker("phase2")                                                 # the design is unchanged after its task: the owner's question
    (q,) = [a for a in f.p.listing("approval") if a.data["kind"] == "ESCALATION" and a.state == "REQUESTED"]
    assert "unchanged after its task ended" in json.dumps(thaw(f.p.proj("record:persistent_wait", q.data["subject"]["id"]).data))


GHOST = {"symbol": "calc.never_written", "parameters": {"a": "integer"}, "returns": "integer"}


@needs_grader
def test_an_agents_word_that_a_commit_implements_an_interface_proves_nothing(flow, monkeypatch):  # noqa: F811
    """FR-03-3. BEFORE: the link was VALIDATED, the trace COMPLETE and P10 open for an interface nobody wrote."""
    compiled, designed = LB.compilation, F.manual_design

    def two(*a, **k):                                                      # beside the product's own interface one that nothing provides
        c = compiled(*a, **k)
        c["interfaces"].append({**copy.deepcopy(c["interfaces"][0]), "id": "IF-GHOST", "name": GHOST["symbol"]})
        return c

    def design(p, comp, **k):
        next(i for i in comp["interfaces"] if i["id"] == "IF-GHOST")["signature"] = GHOST
        return designed(p, comp, **k)
    monkeypatch.setattr(LB, "compilation", two)
    monkeypatch.setattr(F, "manual_design", design)
    f = flow()
    f.verify()
    f.merge()
    f.worker("phase2")
    b = f.rows("verified_baseline")[-1]["commit"]
    link = {"artifact_type": "TraceLink", "schema_version": SCHEMA_VERSION, "project_id": f.p.prj, "version": 1, "created_at": f.p.clock.iso(),
            "produced_by": {"principal": {"id": f.run, "kind": "agent_role"}, "run_id": f.run}, "link_id": derived_id("art", "mine"),
            "from": {"type": "COMMIT", "id": b, "version": b}, "to": {"type": "INTERFACE", "id": "IF-GHOST", "version": interface_version(f.comp["interfaces"][-1])},
            "edge": "implements", "origin": "AGENT_PROPOSED", "artifact_version": {"source_commit": b, "artifact_digest": "sha256:" + "0" * 64},
            "evidence": [{"method": "EXPLICIT_ANNOTATION", "ref": "I did it"}], "validation": {"status": "PROPOSED"}}
    f.p.cp.proposal_pipeline(decide=f.p.cp.policy_engine.decide).committers["trace_link.propose"](SimpleNamespace(
        run=SimpleNamespace(run_id=f.run, project_id=f.p.prj), task={"id": f.task}, body={"link": link}, idempotency_key="key-link-0001"))
    for _ in range(3):
        f.worker("phase2")
    (mine,) = [x for x in f.rows("trace_link") if x["link_id"] == link["link_id"]]
    rep = f.rows("trace_validation_report")[-1]["report"]
    assert mine["validation"]["status"] == "PROPOSED" and rep["unimplemented_interfaces"] == ["IF-GHOST"] and rep["verdict"] == "INCOMPLETE"


def _provenance(f, lines):
    return {"provenance": {"artifact_type": "ImplementationProvenance", "schema_version": "1.0.0-draft.3", "project_id": f.p.prj,
                           "version": 1, "created_at": f.p.clock.iso(), "source_commit": f.sha, "run_id": f.run,
                           "produced_by": {"principal": {"id": f.run, "kind": "agent_role"}, "run_id": f.run},
                           "regions": [{"path": "calc/__init__.py", "lines": lines, "symbol": "add", "realises": [f.iface],
                                        "evidence_ids": [], "inferred_choices": []}]}}


@needs_grader
def test_an_odd_line_number_is_refused_and_a_trace_step_that_fails_becomes_the_owners_question(flow, monkeypatch):  # noqa: F811
    """FR-03-4. BEFORE: accepted, then `int()` raised in every round: no trace report, P10 shut for good, nobody asked."""
    def before(f):
        odd = [f.propose(f.task, f.tok, "implementation_provenance.submit", _provenance(f, x), f"key-prov-{n}")
               for n, x in enumerate(("1-" + "9" * 5000, "9-3"))]
        assert [a["status"] for a in odd] == ["REJECTED"] * 2 and "<first>-<last>" in json.dumps(odd[0]), odd
        f.p.eng.put_record("implementation_provenance", "art_00000000000000000000000001", {              # as the code before stored it
            "project_id": f.p.prj, "task": f.task, "run_id": f.run, "commit": f.sha, "provenance": _provenance(f, "1-" + "9" * 5000)["provenance"]},
            project_id=f.p.prj, actor={"id": f.run, "kind": "agent_role"}, idempotency_key="old-prov", expected_version=0)
    f = flow(before_merge=before)
    f.verify()
    f.merge()
    f.worker("phase2")
    assert f.rows("trace_validation_report")
    monkeypatch.setattr(f.p.cp, "trace_maintainer", lambda: SimpleNamespace(step=lambda _pid: 1 // 0))
    monkeypatch.setattr(f.p.cp.waits, "max_rounds", 3)
    for _ in range(4):
        f.worker("phase2")
    (w,) = [w for w in f.rows("persistent_wait") if w["key"] == "phase2-step:trace"]
    assert w["status"] == "ESCALATED" and "ZeroDivisionError" in w["escalation"]["reason"]
    assert [a for a in f.p.listing("approval") if a.data["kind"] == "ESCALATION" and a.state == "REQUESTED"]


def test_a_repository_that_could_not_be_indexed_is_tried_again_or_asked(tmp_path, monkeypatch):
    """FR-03-1. BEFORE: a full disk during the first indexing made the record FAILED for good: every design was refused, nobody was asked."""
    import errno

    from asmh.sched import phase2_repo as PR
    from tests.dev.repo_fixture import make_repo
    from tests.dev.test_phase2_design import designing
    from tests.dev.test_phase2_repo import baseline
    p, _c = designing()
    baseline(p, tmp_path / "r", make_repo(tmp_path / "r", {"app.py": "x = 1\n"}), 1)
    ru = PR.RepositoryUnderstanding(p.eng, p.prj, repo_of=lambda _p: tmp_path / "r", workdir=tmp_path / "w", clock=p.clock.iso, waits=p.cp.waits)
    real = PR.build_index

    def fails(e):
        def build(*_a, **_k):
            raise e
        monkeypatch.setattr(PR, "build_index", build)

    def said():
        return [a["action"] for a in ru.step()]

    def grant():
        (q,) = [a for a in p.listing("approval") if a.data["kind"] == "ESCALATION" and a.state == "REQUESTED"]
        assert said() == []                                                 # while it is asked nothing is tried, and it is asked once
        p.grant(q.entity_id, F.OWNER)
        p.cp.lifecycle.release_hold(p.prj, actor=F.SVC, expected_version=p.proj("project", p.prj).version)
    fails(OSError(errno.ENOSPC, "No space left on device"))
    monkeypatch.setattr(p.cp.waits, "max_rounds", 3)
    assert said() == said() == ["REPOSITORY_INDEX_WAITING"]                  # the machine's fault: no verdict on the repository
    said()                                                                  # the third round is the bound
    grant()
    fails(KeyError("an odd tree"))                                          # the repository's own: recorded, asked at once
    assert said() == ["WAIT_ESCALATED", "REPOSITORY_INDEX_FAILED"]
    grant()
    assert said() == ["WAIT_ESCALATED", "REPOSITORY_INDEX_FAILED"]           # one try for each answer
    grant()
    monkeypatch.setattr(PR, "build_index", real)
    assert said() == ["REPOSITORY_INDEXED"] and said() == []
