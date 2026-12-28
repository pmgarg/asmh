"""CR-0016 revision 2 / checkpoint 18 CP18-01: one stage-obligation table (asmh.adapters.stages) decides, for every
agent task kind, what completes a run, what is checked at submission and what the agent is told. Parametrised over
every row: a run completes only with its deliverable ACCEPTED, an unknown kind is refused (never passed), and the
instruction, the offered kinds and the K5 schemas agree with the table."""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from asmh.adapters.api import (STAGE_OBLIGATIONS, completion_gate_problem, instruction_lines, obligation_of,
                               proposal_kinds_for, stage_key, submission_findings)
from asmh.adapters.stages import (CHECK_TEXT, CHECKS, CONSTRAINT_CHECKERS, OWNER_CHECKS, derived_field_findings)
from asmh.context.api import DELIVERABLES, objective_text

ROOT = Path(__file__).resolve().parents[2]
CONTRACT = yaml.safe_load((ROOT / "asmh/core/contracts/proposal-kinds.yaml").read_text())["kinds"]
K2 = yaml.safe_load((ROOT / "asmh/core/contracts/state-machines.yaml").read_text())
ROWS = sorted(STAGE_OBLIGATIONS)
ENABLED = [k for k in ROWS if STAGE_OBLIGATIONS[k].enabled]


def _task(key, pid="prj_01ARZ3NDEKTSV4RRFFQ69G5FAV"):
    kind, _, at = key.partition("/")
    role = {"RESEARCH": "research", "IMPLEMENTATION": "builder", "REPAIR": "builder",
            "VERIFICATION_JOB": "verifier"}.get(kind, "planner")
    if kind == "RESEARCH" and at:                          # keyed by the fields only the controller writes (phase 2, C09)
        return {"kind": kind, "role": role, "project_id": pid,
                **({"research_level": 1} if at == "LEVEL1" else {"research_level": 2, "research_of": "tsk_root"}),
                **({"paper_order": {"asked": "GENERATE"}} if at == "REPRODUCTION" else {})}
    if key == "OPERATIONS/INCIDENT":                       # phase 6 (R31 INC-b): keyed by the basis the control plane wrote
        return {"kind": kind, "role": role, "project_id": pid,
                "authorization_basis": {"kind": "INCIDENT", "incident_id": "inc_01M9MRT67F3AF3YG7ZXSA47NTW"}}
    if key == "OPERATIONS/MAINTENANCE":                    # phase 6 (FR-OP-04)
        return {"kind": kind, "role": role, "project_id": pid,
                "authorization_basis": {"kind": "MAINTENANCE", "maintenance_item": "art_01M9MRT67F3AF3YG7ZXSA47NTW"}}
    return {"kind": kind, "role": role, "project_id": pid, **({"assurance_type": at} if at else {})}


class View:
    """A committed-state view with proposal acks (record:proposal_ack) and nothing else."""

    def __init__(self, acks=(), reqs=()):
        self.acks = [SimpleNamespace(entity_id=f"prp_{n}", data=a) for n, a in enumerate(acks)]
        self.reqs = list(reqs)

    def projections(self, t):
        return {"record:proposal_ack": self.acks, "requirement": self.reqs}.get(t, [])


def _ack(run, kind, status="ACCEPTED"):
    return {"run_id": run, "kind": kind, "status": status}


def test_every_agent_task_kind_of_k2_and_every_assurance_type_has_a_row():
    from asmh.verify.api import ASSURANCE
    kinds = set(K2["task"]["kinds"]["pre_specification"] + K2["task"]["kinds"]["specification_bound"])
    keyed = {k.split("/")[0] for k in ROWS}
    assert kinds <= keyed, sorted(kinds - keyed)
    assert {f"VERIFICATION_JOB/{a}" for a in ASSURANCE} <= set(ROWS)


@pytest.mark.parametrize("key", ROWS)
def test_a_run_completes_only_with_its_rows_deliverable_accepted_in_that_run(key):
    ob = STAGE_OBLIGATIONS[key]
    task = SimpleNamespace(data=_task(key))
    run = "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"
    assert completion_gate_problem(View(), task, run)                       # nothing delivered: refused
    if not ob.enabled:
        assert "refused" in completion_gate_problem(View([_ack(run, "x")]), task, run)
        return
    for d in ob.deliverables:
        assert completion_gate_problem(View([_ack(run, d, "REJECTED")]), task, run)    # rejected: refused
        assert completion_gate_problem(View([_ack("run_other", d)]), task, run)        # another run's: refused
        others = [k for k in CONTRACT if k not in ob.deliverables]
        assert completion_gate_problem(View([_ack(run, k) for k in others]), task, run)   # other kinds: refused
        problem = completion_gate_problem(View([_ack(run, d)]), task, run)
        if ob.extra_completion is None:
            assert problem is None, problem


@pytest.mark.parametrize("task", [{"kind": "SOMETHING_NEW", "role": "planner"},
                                  {"kind": "VERIFICATION_JOB", "role": "verifier", "assurance_type": "NEW_TYPE"},
                                  {"kind": "VERIFICATION_JOB", "role": "verifier"}, {"role": "planner"}])
def test_a_kind_without_a_row_is_refused_at_completion_and_at_submission(task):
    run = "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"
    t = SimpleNamespace(data=task)
    assert obligation_of(task) is None
    assert "no stage obligation" in completion_gate_problem(View([_ack(run, k) for k in CONTRACT]), t, run)
    assert submission_findings(View(), task, "memory.propose", {})


@pytest.mark.parametrize("key", ENABLED)
def test_each_deliverable_is_a_contract_kind_offered_to_that_task_and_its_checks_exist(key):
    ob = STAGE_OBLIGATIONS[key]
    t = _task(key)
    offered = proposal_kinds_for(t["role"], t["kind"], phase=6 if key.startswith("OPERATIONS/") else 2)
    for d in ob.deliverables:
        assert d in CONTRACT and d in offered, (key, d)
        ats = CONTRACT[d].get("assurance_types")
        if ats:
            assert t.get("assurance_type") in ats, (key, d)
    for c in ob.submission_checks:
        assert c in CHECKS or c in OWNER_CHECKS, c
        assert c in CHECK_TEXT, c
    for field in ("completion", "feedback", "rework_trigger", "escalation", "independent_decision"):
        assert getattr(ob, field).strip(), (key, field)


@pytest.mark.parametrize("key", ENABLED)
def test_the_instruction_is_generated_from_the_row_and_names_only_offered_contract_kinds(key):
    ob = STAGE_OBLIGATIONS[key]
    t = _task(key)
    offered = proposal_kinds_for(t["role"], t["kind"], phase=6 if key.startswith("OPERATIONS/") else 2)
    text = objective_text(t, offered)
    assert all(line in text for line in instruction_lines(t))
    assert ob.completion in text and ob.independent_decision in text
    for d in ob.deliverables:
        assert d in text
    named = set(re.findall(r"`([a-z_]+\.[a-z_]+)`", DELIVERABLES.get(t["kind"], ""))) & set(CONTRACT)
    assert named <= set(offered), (key, sorted(named - set(offered)))


def test_research_completes_on_the_plan_only_and_design_on_the_compilation():
    run = "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"
    res = SimpleNamespace(data=_task("RESEARCH"))
    assert completion_gate_problem(View([_ack(run, "research_report.submit")]), res, run)   # not phase 1's operation
    assert completion_gate_problem(View([_ack(run, "research_plan.update")]), res, run) is None
    des = SimpleNamespace(data=_task("DESIGN"))
    assert completion_gate_problem(View([_ack(run, "adr.draft"), _ack(run, "interface_contract.update")]), des, run)
    assert completion_gate_problem(View([_ack(run, "design_compilation.submit")]), des, run) is None


def test_elicitation_completes_only_when_the_draft_set_passes_the_specification_review():
    from tests.dev.test_integration_flow import crit
    run = "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"
    t = _task("ELICITATION")
    acks = [_ack(run, "elicitation_report.submit")]
    good = {"id": "req_1", "project_id": t["project_id"], "title": "A", "statement": "A manager approves.",
            "kind": "FUNCTIONAL", "acceptance_criteria": [crit()]}
    req = lambda d: SimpleNamespace(entity_id=d["id"], state="DRAFT", data=d)       # noqa: E731
    assert "no DRAFT requirement" in completion_gate_problem(View(acks), SimpleNamespace(data=t), run)
    assert completion_gate_problem(View(acks, [req(good)]), SimpleNamespace(data=t), run) is None
    bad = {**good, "id": "req_2", "title": "B", "acceptance_criteria": [{**crit(), "then": "it works"}]}
    p = completion_gate_problem(View(acks, [req(good), req(bad)]), SimpleNamespace(data=t), run)
    assert p and "observable outcome" in p
    # run 10: the SPEC was submitted (Q01) while the run was still running; a submitted set passed this review
    for state in ("PROPOSED", "APPROVED"):
        sub = SimpleNamespace(entity_id="req_1", state=state, data=good)
        assert completion_gate_problem(View(acks, [sub]), SimpleNamespace(data=t), run) is None, state
        assert completion_gate_problem(View(acks, [sub, req(bad)]), SimpleNamespace(data=t), run)  # a bad new draft
    other = SimpleNamespace(entity_id="req_9", state="PROPOSED", data={**good, "project_id": "prj_other"})
    assert "no DRAFT requirement" in completion_gate_problem(View(acks, [other]), SimpleNamespace(data=t), run)
    withdrawn = SimpleNamespace(entity_id="req_1", state="WITHDRAWN", data=good)
    assert "no DRAFT requirement" in completion_gate_problem(View(acks, [withdrawn]), SimpleNamespace(data=t), run)


def _plan(pid):
    from tests.dev.stage_fixtures import research_plan_body
    return research_plan_body(pid)


def test_the_research_plan_check_enforces_lld_c09_2_rules_1_to_4_and_derived_outcome():
    t = _task("RESEARCH")
    ok = _plan(t["project_id"])
    assert submission_findings(View(), t, "research_plan.update", ok) == []
    cases = {
        "not this project": lambda p: p["plan"].update(project_id="prj_01ARZ3NDEKTSV4RRFFQ69G5FAW"),
        "exactly one SYNTHESIS": lambda p: p["plan"]["subtasks"].pop(),
        "duplicate persistent_rubric": lambda p: p["plan"]["persistent_rubric"][1].update(id="R1"),
        "own depth": lambda p: p["plan"]["subtasks"][1].update(depth=0),
        "depth 4": lambda p: p["plan"]["subtasks"][1].update(depth=4),
        "unknown subtasks": lambda p: p["plan"]["subtasks"][1].update(depends_on=["ST-9"]),
        "cycle": lambda p: p["plan"]["subtasks"][0].update(depends_on=["ST-2"], depth=2),
        "neither unknowns nor rubric": lambda p: p["plan"]["subtasks"][0].update(addresses=["nope"]),
        "derived by the controller": lambda p: p["plan"].update(outcome="SUFFICIENT"),
    }
    for why, change in cases.items():
        p = copy.deepcopy(ok)
        change(p)
        found = submission_findings(View(), t, "research_plan.update", p)
        assert any(why in f for f in found), (why, found)


def test_derived_fields_are_found_through_schema_references():
    comp = json.loads((ROOT / "asmh/schemas/examples/proposals/design-compilation-submit/valid-min.json").read_text())
    assert derived_field_findings("proposals/design-compilation-submit.schema.json", comp) == []
    if comp["compilation"].get("interfaces"):
        comp["compilation"]["interfaces"][0]["status"] = "VERIFIED"
        assert derived_field_findings("proposals/design-compilation-submit.schema.json", comp)


def test_phase1_leaves_a_stated_constraint_to_its_committer_and_refuses_an_empty_one(monkeypatch):
    """CR-0023 (owner 2026-12-17 02:35 UTC): nothing evaluates a recorded constraint before merge in phase 1, so
    constraint.add is refused in run whatever its check, with a message naming an acceptance criterion and a
    requirement prohibition. The committer refuses it, because only the committer keeps it for its one rewrite (CR-0024,
    V-SDD-01; test_ir2_v_sdd_decisions.py drives it through the run endpoint). The stage text no longer offers it."""
    import asmh.req.records as R
    from asmh.context.task_context import CONSTRAINT_RULE_PHASE1
    refusal = R.constraint_refusal
    monkeypatch.setattr("asmh.req.api.constraint_refusal", lambda body, phase=1: refusal(body, phase=1))      # as phase 1 runs it
    t = _task("ELICITATION")
    for body in ({"statement": "x", "priority": "MANDATORY", "check_kind": "RULE",
                  "checker": {"name": "path_filter", "params": {}}},
                 {"statement": "x", "priority": "MANDATORY", "check_kind": "MANUAL", "evidence_type": "DIFF"},
                 {"statement": "x", "priority": "ADVISORY", "check_kind": "TEST"}):
        assert submission_findings(View(), t, "constraint.add", body) == []
        assert "CR-0023" in refusal(body, phase=1)
    for body in ({}, {"statement": " "}, "not an object"):
        (f,) = submission_findings(View(), t, "constraint.add", body)
        assert "CR-0023" in f and "acceptance criterion" in f and "`prohibitions`" in f, f
    assert "constraint.add` for" not in DELIVERABLES["ELICITATION"]          # no longer offered
    assert "If a `constraint.add` was refused" in DELIVERABLES["ELICITATION"]   # CR-0024: the one rewrite
    assert "Do not send `constraint.add`" in CONSTRAINT_RULE_PHASE1 and "`prohibitions`" in CONSTRAINT_RULE_PHASE1
    # a later phase that registers an evaluator lifts the refusal for that check only; the checker enum still applies
    monkeypatch.setattr(R, "CONSTRAINT_EVALUATORS", frozenset({("RULE", "path_filter"), ("RULE", "endpoint_surface_test")}))
    assert "path_filter" in CONSTRAINT_CHECKERS()
    body = {"statement": "x", "priority": "MANDATORY", "check_kind": "RULE",
            "checker": {"name": "path_filter", "params": {}}}
    assert not submission_findings(View(), t, "constraint.add", body)
    body["checker"]["name"] = "endpoint_surface_test"
    assert any("not one of" in f for f in submission_findings(View(), t, "constraint.add", body))
    body["checker"]["name"] = "file_count"
    assert submission_findings(View(), t, "constraint.add", body) == [] and "CR-0023" in R.constraint_refusal(body)


def test_stage_key_and_rows_for_verification_jobs():
    assert stage_key({"kind": "VERIFICATION_JOB", "assurance_type": "TEST_AUTHORING"}) == \
        "VERIFICATION_JOB/TEST_AUTHORING"
    assert STAGE_OBLIGATIONS["OPERATIONS"].enabled is False
    item = _task("OPERATIONS/MAINTENANCE")
    assert stage_key(item) == "OPERATIONS/MAINTENANCE"
    # a step of a project's retirement (asmh.sched.project) and a task without a basis run no agent
    assert stage_key({**item, "maintenance_item": {"kind": "RETIREMENT_STEP"}}) == stage_key({"kind": "OPERATIONS"}) == "OPERATIONS"
