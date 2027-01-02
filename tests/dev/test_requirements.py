"""C06 requirements (WS-C batch 5): S1.7.1-S1.7.5, S1.16.9, S1.17.7.

Engine tests use the real TransitionEngine on both stores. The C06 guards (REQUIREMENT_GUARDS) are real; predicates
owned by other workstreams (approval_current, checkpoint_current, ...) are allow-all here, and the approval and
job ports are recording stand-ins for workstreams B and D (named as such; integration is a later step)."""
import copy
import dataclasses
import json
from pathlib import Path

import pytest

from asmh.core.api import (Command, Conflict, InMemoryStateStore, PolicyDenied, PreconditionFailed, SqliteStateStore,
                           TransitionEngine, ValidationError, freeze, new_id, record_digest, thaw)
from asmh.req.api import (CHARACTERISTICS_29148, REQUIREMENT_GUARDS, REQUIREMENT_RECORDERS, RequirementsService, STAKEHOLDER_CLASSES,
                          adds_behaviour, answer_consultation, check_set, consultation_record, discovery_problems, discovery_submission, request_ref_of,
                          entity_problems, lint_criteria, lint_criterion, quality_items, requirement_draft,
                          review_rounds, spec_binding, spec_grant_problems, stakeholder_map_problems)
from asmh.core.entities import EntitySchemaViolation
from tests.dev.k5_fixtures import k5_entity, k5_project, k5_task

ROOT = Path(__file__).resolve().parents[2]
EX = ROOT / "asmh/schemas/examples/artifacts"
PRJ = new_id("prj")
TS = "2026-12-12T09:00:00Z"
OWNER = {"id": "prateek", "kind": "human"}
SPEC_APPROVER = {"id": "olivia", "kind": "human"}

ELICIT = {"id": new_id("tsk"), "kind": "ELICITATION", "role": "planner", "project_id": PRJ}
DISCOVER = {"id": new_id("tsk"), "kind": "DISCOVERY", "role": "planner", "project_id": PRJ}
DESIGN = {"id": new_id("tsk"), "kind": "DESIGN", "role": "planner", "project_id": PRJ}
SRC = [{"source_id": "request", "kind": "SECTION", "value": "S1"}]


def crit(given="a manager with a pending expense of 120 EUR", when="the manager approves it",
         then="the expense status is APPROVED and an audit entry is recorded"):
    return {"given": given, "when": when, "then": then}


def body(**over):
    b = {"title": "Approve expense", "statement": "A manager can approve a pending expense of a direct report.",
         "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [crit()], "source_refs": SRC,
         "assumption_ids": []}
    b.update(over)
    return b


def report(**over):
    r = json.loads((EX / "elicitation-report/valid-min.json").read_text())
    r.update(assumptions=[], ambiguities=[], validation_outcome="READY_FOR_SPEC")
    r.update(over)
    return r


# --------------------------------------------------------------------------------------------- linter (S1.7.1)

@pytest.mark.parametrize("c,needle", [
    (crit(given=""), "no Given"), (crit(then=""), "no Then"),
    (crit(given="a user", then="the page loads fast"), "vague quantifier"),
    (crit(given="a user", when="they open the page", then="it is user-friendly"), "vague"),
    (crit(then="the system works correctly"), "no observable outcome"),
    (crit(then="everything proceeds"), "no observable outcome"),
])
def test_linter_rejects(c, needle):
    assert any(needle in e for e in lint_criterion(c))


def test_linter_accepts_observable_numbered_criteria_and_flags_duplicates():
    assert lint_criterion(crit()) == []
    assert lint_criterion(crit(then="the page renders within 200 ms at the 95th percentile")) == []
    assert any("duplicates AC1" in e for e in lint_criteria([crit(), crit()]))
    assert lint_criteria([]) == ["no acceptance criteria"]


def test_draft_gets_stable_criterion_ids_and_lint_results():
    rid = new_id("req")
    d = requirement_draft(req_id=rid, project_id=PRJ, task=ELICIT, created_at=TS,
                          body=body(acceptance_criteria=[crit(), crit(then="the request is fast")]))
    assert d["criteria"] == [f"{rid}.AC1", f"{rid}.AC2"]
    assert [c["id"] for c in d["acceptance_criteria"]] == d["criteria"]
    assert d["lint_errors"] and d["critical"] is True and entity_problems(d, "DRAFT") == []


def test_review_rounds_refine_at_most_three_times_and_recompute_verdicts():
    bad = body(acceptance_criteria=[crit(then="it works correctly")])
    calls = []

    def stubborn(drafts, findings):
        calls.append(findings)
        return drafts
    rev, _ = review_rounds([bad], refine=stubborn)
    assert rev["rounds"] == 3 and len(calls) == 3 and rev["testability"] == "FAIL" and rev["findings"]

    def fixer(drafts, findings):
        return [dict(d, acceptance_criteria=[crit()]) for d in drafts]
    rev, out = review_rounds([bad], refine=fixer)
    assert rev["rounds"] == 1 and all(rev[k] == "PASS" for k in ("unambiguity", "completeness", "consistency",
                                                                   "testability"))
    rep = report(review=rev)
    assert not __import__("asmh.schemas", fromlist=["k5"]).k5().issues(
        "artifacts/elicitation-report.schema.json", rep)


def test_review_finds_inconsistent_and_incomplete_sets():
    a = body(title="A", acceptance_criteria=[crit()])
    b = body(title="B", acceptance_criteria=[crit(then="the expense status is REJECTED")])
    nfr = body(title="C", kind="NON_FUNCTIONAL")
    rev = check_set([a, b, nfr])
    assert rev["consistency"] == "FAIL" and rev["completeness"] == "FAIL"


# --------------------------------------------------------------------------------------------- sourcing (S1.7.4)

def test_unsourced_values_are_rejected():
    with pytest.raises(ValidationError, match="unsourced|anyOf"):
        requirement_draft(req_id=new_id("req"), project_id=PRJ, task=ELICIT, created_at=TS,
                          body=body(source_refs=[], assumption_ids=[]))
    with pytest.raises(ValidationError, match="ASM-9 is not recorded"):
        requirement_draft(req_id=new_id("req"), project_id=PRJ, task=ELICIT, created_at=TS,
                          body=body(source_refs=[], assumption_ids=["ASM-9"]), elicitation_report=report())
    asm = {"id": "ASM-4", "statement": "1,000 events per second", "basis": "AGENT_INFERENCE",
           "risk_if_wrong": "HIGH", "owner": "product owner", "validation_status": "UNVALIDATED", "affects": []}
    d = requirement_draft(req_id=new_id("req"), project_id=PRJ, task=ELICIT, created_at=TS,
                          body=body(source_refs=[], assumption_ids=["ASM-4"]), elicitation_report=report(
                              assumptions=[asm]))
    assert d["assumption_ids"] == ["ASM-4"]


def test_proposal_kind_rules_fr_rq_11():
    with pytest.raises(PolicyDenied):
        requirement_draft(req_id=new_id("req"), project_id=PRJ, task=DESIGN, created_at=TS, body=body())
    with pytest.raises(PolicyDenied):
        requirement_draft(req_id=new_id("req"), project_id=PRJ, task=dict(ELICIT, role="builder"), created_at=TS,
                          body=body())
    requirement_draft(req_id=new_id("req"), project_id=PRJ, task=DISCOVER, created_at=TS, body=body())


# --------------------------------------------------------------------------------------------- engine fixtures

class Approvals:                       # stand-in for the WS-B approvals port (records requests only)
    def __init__(self):
        self.requests = []

    def request(self, kind, subject, *, binds_digest, requested_by, must_acknowledge=(), authors=()):
        self.requests.append({"kind": kind, "subject": subject, "binds": binds_digest, "by": requested_by})
        return new_id("apr")


class Jobs:                            # stand-in for the WS-D verification controller port
    def __init__(self):
        self.ordered = []

    def order_review(self, subject, *, rubric_family, project_id):
        self.ordered.append((subject, rubric_family, project_id))
        return new_id("tsk")


@pytest.fixture(params=["memory", "sqlite"])
def env(request, tmp_path):
    store = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    k2 = TransitionEngine(store, guards={}, effects={}).k2
    preds = {p.split("(")[0].strip() for t in k2.transitions.values() for p in t.pre}
    in_txn = [e for e, v in k2.effect_registry.items() if v.get("timing") == "in_txn"]
    spec_requests = []

    def approval_request(ctx):         # stand-in for B's in-transaction handler: keeps what Q01 asked to bind
        spec_requests.append(thaw(ctx.command.payload).get("approval"))
    guards = {p: (lambda ctx: True) for p in preds} | REQUIREMENT_GUARDS
    effects = {e: (lambda ctx: None) for e in in_txn} | {"approval.request": approval_request}
    eng = TransitionEngine(store, guards=guards, effects=effects)
    # FR-DT-01: Q02 records the approver of the SPEC grant (B's spec_approver in the plane; here a stand-in human
    # approver beside the stand-in approval_current), Q06 records the derived requirement's approver (C's recorder)
    eng.state_recorders.update({"Q02": lambda view, cmd, cur, data: {"approver": dict(SPEC_APPROVER)},
                                **REQUIREMENT_RECORDERS})
    approvals, jobs = Approvals(), Jobs()
    svc = RequirementsService(eng, approvals=approvals, jobs=jobs, clock=lambda: TS)
    yield svc, approvals, jobs, spec_requests
    store.close()


def _state(svc, machine, eid):
    return svc.get(machine, eid).state


def _force(svc, machine, eid, state):
    eng = svc.engine
    with eng.store.transaction() as u:
        cur = u.projections.get(machine, eid)
        eng._write_entity(u, Command(machine, eid, "", 0, {"id": "fx", "kind": "service"}, "fx", PRJ), machine, eid,
                          state, k5_entity(machine, cur.data, state), cur.version, causation_id=None, note="fixture state")


def _approve(svc, rid):                # Q02 as B's approval flow would fire it (approval_current is B's guard)
    p = svc.get("requirement", rid)
    svc.engine.transition(Command("requirement", rid, "Q02", p.version, {"id": "apv", "kind": "service"}, "q02", PRJ))


GOOD_REVIEW = {"rounds": 0, "unambiguity": "PASS", "completeness": "PASS", "consistency": "PASS",
               "testability": "PASS", "findings": []}


# --------------------------------------------------------------------------------------------- Q01 / sign-off (S1.7.2, S1.7.4)

def test_draft_submit_and_approve_binds_the_version(env):
    svc, _, _, spec_requests = env
    rid = svc.draft(ELICIT, body(), idempotency_key="d1", elicitation_report=report())
    assert _state(svc, "requirement", rid) == "DRAFT"
    assert svc.submit_spec(rid, review=GOOD_REVIEW, elicitation_report=report(), idempotency_key="s1") == "PROPOSED"
    (req,) = spec_requests
    data = svc.get("requirement", rid).data
    assert req == {"kind": "SPEC", "subject": {"type": "requirement", "id": rid}, "must_acknowledge": [], "authors": [ELICIT["id"]]}
    assert spec_grant_problems({"expected_binds_digest": spec_binding(data)}, data, "PROPOSED", {}) == []
    _approve(svc, rid)
    assert _state(svc, "requirement", rid) == "APPROVED"


def test_q01_takes_only_the_service_review_of_the_exact_current_version(env):
    """C5 (checkpoint 12): Q01 records the automated review (FR-RQ-07) this service produced for the requirement's
    current content and version; a caller-supplied review that differs (a fabricated PASS, another set's review) and
    a submit naming another version are refused; the recorded review carries the content binding it was made for,
    which is what the SPEC approval binds (requirement_binds: version + spec_binding)."""
    svc, *_ = env
    rid = svc.draft(ELICIT, body(), idempotency_key="d1")
    own = svc.current_review(rid)
    with pytest.raises(ValidationError, match="not the automated review of its current version 1"):
        svc.submit_spec(rid, review={**own, "rounds": 3}, elicitation_report=None, idempotency_key="s0")
    with pytest.raises(ValidationError, match="not the automated review"):
        svc.submit_spec(rid, review={**own, "findings": [{"check": "x", "detail": "y"}]}, elicitation_report=None,
                        idempotency_key="s0b")
    with pytest.raises(Conflict, match="at version 1, not 2"):
        svc.submit_spec(rid, review=own, elicitation_report=None, idempotency_key="s1", version=2)
    assert _state(svc, "requirement", rid) == "DRAFT"
    assert svc.submit_spec(rid, review=own, elicitation_report=None, idempotency_key="s2", version=1) == "PROPOSED"
    d = svc.get("requirement", rid).data
    assert thaw(d["review"]) == own and d["review_binding"] == spec_binding(d)
    assert requirement_binds_of(svc, rid) == {"requirement_versions": [{"id": rid, "version": 1}],
                                              "artifact_digests": [spec_binding(d), record_digest(own)]}


def test_a_review_of_earlier_content_is_refused_after_the_content_changes(env):
    """The review attached before a clarification changed the DRAFT's content binds the old content: refused."""
    svc, *_ = env
    rid = svc.draft(ELICIT, body(), idempotency_key="d")
    svc.attach_review(PRJ)
    old = svc.attached_review(rid)
    assert old is not None
    task = {"id": new_id("tsk"), "kind": "ELICITATION", "role": "planner", "project_id": PRJ}
    _running_task(svc, task)
    cid = svc.consult(task, None, {"requirement_ref": {"id": rid, "version": 1}, "question": "Currency?",
                                   "options": ["EUR", "any"], "blocking": False}, idempotency_key="x")
    svc.answer(task["id"], cid, choice="EUR", principal=OWNER)
    svc.clarify(task, {"requirement_ref": {"id": rid, "version": 1}, "consultation_id": cid, "clarification": "EUR"})
    assert svc.attached_review(rid) is None                     # the attached review is of the old content
    stale = {**old, "findings": old["findings"] + [{"check": "stale", "detail": "of the old content"}]}
    with pytest.raises(ValidationError, match="not the automated review"):
        svc.submit_spec(rid, review=stale, elicitation_report=None, idempotency_key="s1")
    now = svc.current_review(rid)                                # re-reviewed for the current content
    assert svc.submit_spec(rid, review=now, elicitation_report=None, idempotency_key="s2") == "PROPOSED"
    d = svc.get("requirement", rid).data
    assert d["review_binding"] == spec_binding(d) and d["clarifications"]


def requirement_binds_of(svc, rid):
    from asmh.core.api import ReadView
    from asmh.req.api import requirement_binds
    with svc.engine.store.read() as u:
        return thaw(requirement_binds(ReadView(u), rid))


def test_blocking_ambiguity_blocks_submit(env):
    svc, *_ = env
    amb = {"id": "AMB-1", "text": "approve or auto-approve?", "severity": "BLOCKING", "affects": [], "status": "OPEN"}
    rep = report(ambiguities=[amb])
    rep.pop("validation_outcome")
    rid = svc.draft(ELICIT, body(), idempotency_key="d1", elicitation_report=rep)
    with pytest.raises(ValidationError, match="BLOCKING ambiguity"):
        svc.submit_spec(rid, review=GOOD_REVIEW, elicitation_report=rep, idempotency_key="s1")
    p = svc.get("requirement", rid)                          # the guard refuses Q01 even if a caller skips the check
    with pytest.raises(PreconditionFailed):
        svc.engine.transition(Command("requirement", rid, "Q01", p.version, {"id": "x", "kind": "service"}, "q", PRJ))
    resolved = report(ambiguities=[dict(amb, status="RESOLVED", resolution="manager approves")])
    assert svc.submit_spec(rid, review=GOOD_REVIEW, elicitation_report=resolved, idempotency_key="s2") == "PROPOSED"


def test_lint_errors_and_missing_review_block_submit(env):
    svc, *_ = env
    rid = svc.draft(ELICIT, body(acceptance_criteria=[crit(then="it is fast")]), idempotency_key="d")
    with pytest.raises(ValidationError, match="lint errors"):
        svc.submit_spec(rid, review=GOOD_REVIEW, elicitation_report=None, idempotency_key="s")
    rid2 = svc.draft(ELICIT, body(title="Other"), idempotency_key="d2")
    with pytest.raises(ValidationError, match="no automated review"):
        svc.submit_spec(rid2, review={}, elicitation_report=None, idempotency_key="s")


def test_grant_must_acknowledge_unvalidated_assumptions_on_mandatory_requirements(env):
    svc, _, _, spec_requests = env
    asm = {"id": "ASM-1", "statement": "EUR only", "basis": "AGENT_INFERENCE", "risk_if_wrong": "MEDIUM",
           "owner": "owner", "validation_status": "UNVALIDATED", "affects": []}
    rep = report(assumptions=[asm])
    rid = svc.draft(ELICIT, body(assumption_ids=["ASM-1"]), idempotency_key="d", elicitation_report=rep)
    svc.submit_spec(rid, review=GOOD_REVIEW, elicitation_report=rep, idempotency_key="s")
    req = spec_requests[-1]
    assert req["must_acknowledge"] == ["ASM-1"]
    data = svc.get("requirement", rid).data
    asms = {"ASM-1": asm}
    assert "not acknowledged" in spec_grant_problems({"expected_binds_digest": spec_binding(data)}, data,
                                                     "PROPOSED", asms)[0]
    assert spec_grant_problems({"expected_binds_digest": spec_binding(data), "acknowledged_assumptions": ["ASM-1"]},
                               data, "PROPOSED", asms) == []
    assert spec_grant_problems({"expected_binds_digest": "sha256:" + "0" * 64, "acknowledged_assumptions": ["ASM-1"]},
                               data, "PROPOSED", asms) == ["grant binds other content than the current requirement "
                                                           "version"]


def test_build_tasks_reference_only_approved_versions(env):
    """S1.7.2: what the scheduler's AUTH-2 reads (WS-A) is only APPROVED, current requirement versions; a new
    version is a new entity that needs its own Q01 and SPEC approval before it can be referenced."""
    svc, *_ = env
    rid = svc.draft(ELICIT, body(), idempotency_key="d")
    svc.submit_spec(rid, review=GOOD_REVIEW, elicitation_report=None, idempotency_key="s")
    _approve(svc, rid)
    v2 = svc.new_version(rid, ELICIT, body(statement="A manager can approve or reject a pending expense."),
                         idempotency_key="v2")
    d2 = svc.get("requirement", v2).data
    assert d2["version"] == 2 and d2["supersedes"] == rid and _state(svc, "requirement", v2) == "DRAFT"
    assert _state(svc, "requirement", rid) == "APPROVED"
    with pytest.raises(ValidationError, match="only an APPROVED version"):
        svc.new_version(v2, ELICIT, body(), idempotency_key="v3")


def test_a_superseded_version_binds_no_approval_so_its_spec_approval_goes_stale(env):
    """FR-GT-05 (B's A04): once v2 is approved and v1 SUPERSEDED, v1's binds provider returns None, so v1's SPEC
    approval can no longer be current; v2 binds its own version."""
    svc, *_ = env
    rid = svc.draft(ELICIT, body(), idempotency_key="d")
    svc.submit_spec(rid, review=GOOD_REVIEW, elicitation_report=None, idempotency_key="s")
    _approve(svc, rid)
    assert requirement_binds_of(svc, rid) is not None
    v2 = svc.new_version(rid, ELICIT, body(statement="A manager can approve or reject a pending expense."),
                         idempotency_key="v2")
    assert requirement_binds_of(svc, rid) is not None          # v1 is still the current approved version
    svc.submit_spec(v2, review=svc.current_review(v2), elicitation_report=None, idempotency_key="s2")
    _approve(svc, v2)
    p1 = svc.get("requirement", rid)                             # Q04 as A's replanner fires it (its fan-out)
    svc.engine.transition(Command("requirement", rid, "Q04", p1.version, {"id": "owner", "kind": "human"}, "q04", PRJ))
    assert _state(svc, "requirement", rid) == "SUPERSEDED"
    assert requirement_binds_of(svc, rid) is None
    assert requirement_binds_of(svc, v2)["requirement_versions"] == [{"id": v2, "version": 2}]


# --------------------------------------------------------------------------------------------- derivation (S1.16.9)

def _approved_parent(svc):
    rid = svc.draft(ELICIT, body(acceptance_criteria=[crit(), crit(when="the manager rejects it",
                                                                   then="the expense status is REJECTED")]),
                    idempotency_key="p")
    svc.submit_spec(rid, review=svc.current_review(rid), elicitation_report=None, idempotency_key="ps")
    _approve(svc, rid)
    return rid, svc.get("requirement", rid).data


def _derive_body(parent_id, parent_criteria):
    return {"parent": {"id": parent_id, "version": 1}, "title": "Approve API", "statement": "POST /expenses/{id}/approve.",
            "kind": "FUNCTIONAL", "priority": "MANDATORY", "rationale": "interface split",
            "acceptance_criteria": [dict(crit(), parent_criteria=parent_criteria)]}


def test_design_task_cannot_submit_requirement_draft(env):
    """Proves AT-FR-RQ-11: a requirement.draft from a DESIGN task is rejected."""
    svc, *_ = env
    with pytest.raises(PolicyDenied):  # AT-FR-RQ-11: NEGATIVE design-task-draft-rejected
        svc.draft(DESIGN, body(), idempotency_key="d")


def test_behaviour_adding_child_needs_spec_approval(env):
    svc, _, jobs, _ = env
    pid, pdata = _approved_parent(svc)
    child = svc.derive(DESIGN, _derive_body(pid, []), idempotency_key="c")
    d = svc.get("requirement", child).data
    assert d["derived_from"]["adds_behaviour"] is True and d["needs_spec_approval"] and not jobs.ordered
    p = svc.get("requirement", child)
    with pytest.raises(PreconditionFailed):                   # Q06 refused by the C06 guard
        svc.engine.transition(Command("requirement", child, "Q06", p.version, {"id": "x", "kind": "service"}, "q", PRJ))
    assert svc.submit_spec(child, review=GOOD_REVIEW, elicitation_report=None, idempotency_key="cs") == "PROPOSED"


def test_child_within_scope_waits_for_independent_review_then_q06(env):
    svc, _, jobs, _ = env
    pid, pdata = _approved_parent(svc)
    child = svc.derive(DESIGN, _derive_body(pid, [pdata["criteria"][0]]), idempotency_key="c")
    d = svc.get("requirement", child).data
    assert d["derived_from"]["adds_behaviour"] is False and jobs.ordered[0][1] == "derivation_scope"
    assert jobs.ordered[0][2] == DESIGN["project_id"]          # D's review service needs the project (fail closed)
    p = svc.get("requirement", child)
    with pytest.raises(PreconditionFailed):                   # no confirmed review yet
        svc.engine.transition(Command("requirement", child, "Q06", p.version, {"id": "x", "kind": "service"}, "q", PRJ))
    with pytest.raises(ValidationError, match="not by Q01"):
        svc.submit_spec(child, review=GOOD_REVIEW, elicitation_report=None, idempotency_key="cs")
    # an uncalibrated judge PASS before phase 4 is not enough: HUMAN_REVIEW, here no human decision -> Q01 path
    assert svc.record_scope_review(child, verdict="PASS", review_ref="r1", calibrated=False,
                                   idempotency_key="q6") == "DRAFT"
    assert svc.get("requirement", child).data["needs_spec_approval"] is True


def test_child_within_scope_confirmed_by_qa_reaches_approved(env):
    svc, *_ = env
    pid, pdata = _approved_parent(svc)
    # owner decision 10 (checkpoint 30): the approve criterion cited against the parent's REJECT criterion
    # (criteria[1]) drops REJECTED and adds APPROVED: it fails the derivation_scope rubric, so the QA PASS cannot
    # confirm it (it stays DRAFT for Q01 + a SPEC approval)
    wrong = svc.derive(DESIGN, _derive_body(pid, [pdata["criteria"][1]]), idempotency_key="c-wrong")
    assert svc.record_scope_review(wrong, verdict="PASS", review_ref="r0", calibrated=False,
                                   decided_by={"id": "qa-lead", "kind": "human"}, idempotency_key="q6-0") == "DRAFT"
    child = svc.derive(DESIGN, _derive_body(pid, [pdata["criteria"][0]]), idempotency_key="c")
    assert svc.record_scope_review(child, verdict="PASS", review_ref="r1", calibrated=False,
                                   decided_by={"id": "qa-lead", "kind": "human"}, idempotency_key="q6") == "APPROVED"


def test_derive_needs_the_current_approved_parent(env):
    svc, *_ = env
    rid = svc.draft(ELICIT, body(), idempotency_key="p")
    with pytest.raises(ValidationError, match="not APPROVED"):
        svc.derive(DESIGN, _derive_body(rid, []), idempotency_key="c")
    pid, pdata = _approved_parent(svc)
    b = _derive_body(pid, [])
    b["parent"]["version"] = 2
    with pytest.raises(ValidationError, match="not the current parent version"):
        svc.derive(DESIGN, b, idempotency_key="c2")


def test_sr14_matches_the_reference_kernel():
    import importlib
    import sys
    sys.path.insert(0, str(ROOT / "design/baseline/tools"))
    try:
        S = importlib.import_module("asmh_ref.semantic")
    finally:
        sys.path.pop(0)
    rid = new_id("req")
    parent = {"id": rid, "acceptance_criteria": [{"id": f"{rid}.AC1"}, {"id": f"{rid}.AC2"}]}
    cases = [[], [f"{rid}.AC1"], [f"{rid}.AC1", f"{rid}.AC2"], [f"{rid}.AC3"], [f"{new_id('req')}.AC1"]]
    for a in cases:
        for b in cases:
            child = [{"parent_criteria": a}, {"parent_criteria": b}]
            assert adds_behaviour(child, parent) == S.derive_adds_behaviour(child, parent)


# --------------------------------------------------------------------------------------------- consultation (S1.7.3)

def _running_task(svc, task):
    svc.engine.create("task", task["id"], project_id=PRJ, actor={"id": "fx", "kind": "service"},
                      idempotency_key="c", data=k5_task(**{"kind": task["kind"], "role": task["role"], "project_id": PRJ}))
    _force(svc, "task", task["id"], "RUNNING")


def test_consultation_suspends_and_the_answer_is_recorded_against_the_requirement(env):
    svc, approvals, *_ = env
    rid = svc.draft(ELICIT, body(), idempotency_key="d")
    task = {"id": new_id("tsk"), "kind": "ELICITATION", "role": "planner", "project_id": PRJ}
    _running_task(svc, task)
    crit_id = svc.get("requirement", rid).data["criteria"][0]
    cid = svc.consult(task, new_id("run"), {"requirement_ref": {"id": rid, "version": 1}, "criterion_ref": crit_id,
                                            "question": "Can a manager approve their own expense?",
                                            "options": ["no", "yes, below 50 EUR"], "blocking": True},
                      idempotency_key="t07")
    assert _state(svc, "task", task["id"]) == "SUSPENDED"
    assert approvals.requests[-1]["kind"] == "ASK"
    with pytest.raises(ValidationError):
        svc.answer(task["id"], cid, choice="maybe", principal=OWNER)
    with pytest.raises(ValidationError):
        svc.answer(task["id"], cid, choice="no", principal={"id": "planner", "kind": "agent_role"})
    svc.answer(task["id"], cid, choice="no", principal=OWNER)
    svc.clarify(task, {"requirement_ref": {"id": rid, "version": 1}, "criterion_ref": crit_id,
                       "consultation_id": cid, "clarification": "Self-approval is refused."})
    d = svc.get("requirement", rid).data
    assert d["clarifications"][0]["answer"] == "no" and d["clarifications"][0]["consultation"] == cid
    with pytest.raises(ValidationError, match="already applied"):
        svc.clarify(task, {"requirement_ref": {"id": rid, "version": 1}, "consultation_id": cid,
                           "clarification": "again"})


def test_clarification_on_an_approved_requirement_is_a_pending_change(env):
    svc, *_ = env
    rid = svc.draft(ELICIT, body(), idempotency_key="d")
    svc.submit_spec(rid, review=GOOD_REVIEW, elicitation_report=None, idempotency_key="s")
    before = spec_binding(svc.get("requirement", rid).data)
    _approve(svc, rid)
    task = {"id": new_id("tsk"), "kind": "ELICITATION", "role": "planner", "project_id": PRJ}
    _running_task(svc, task)
    cid = svc.consult(task, None, {"requirement_ref": {"id": rid, "version": 1}, "question": "Currency?",
                                   "options": ["EUR", "any"], "blocking": False}, idempotency_key="x")
    assert _state(svc, "task", task["id"]) == "RUNNING"           # non-blocking: no suspension
    svc.answer(task["id"], cid, choice="any", principal=OWNER, changes_scope=True)
    svc.clarify(task, {"requirement_ref": {"id": rid, "version": 1}, "consultation_id": cid, "clarification": "any"})
    d = svc.get("requirement", rid).data
    assert d["pending_change"]["answer"] == "any" and spec_binding(d) == before
    g = REQUIREMENT_GUARDS["change_needed"]

    class Ctx:
        command = Command("project", PRJ, "P06", 1, OWNER, "k", PRJ)

        class view:
            @staticmethod
            def projections(m):
                return [svc.get("requirement", rid)]
    assert g(Ctx)[0] is True


def test_a_re_approval_records_its_own_approver(env):
    """FR-DT-01: the K5 approver of an APPROVED requirement is the approver of ITS approval: a requirement approved
    again (after a change took it back to PROPOSED) records the new approver, not the earlier one."""
    svc, *_ = env
    rid = svc.draft(ELICIT, body(), idempotency_key="d")
    svc.submit_spec(rid, review=GOOD_REVIEW, elicitation_report=None, idempotency_key="s")
    _approve(svc, rid)
    assert thaw(svc.get("requirement", rid).data["approver"]) == SPEC_APPROVER
    _force(svc, "requirement", rid, "PROPOSED")
    second = {"id": "quinn", "kind": "human"}
    svc.engine.state_recorders["Q02"] = lambda view, cmd, cur, data: {"approver": dict(second)}
    p = svc.get("requirement", rid)
    svc.engine.transition(Command("requirement", rid, "Q02", p.version, {"id": "apv", "kind": "service"}, "q02-again",
                                  PRJ))
    p = svc.get("requirement", rid)
    assert p.state == "APPROVED" and thaw(p.data["approver"]) == second


def test_consultation_must_cite_a_current_requirement():
    task = {"id": new_id("tsk"), "kind": "IMPLEMENTATION", "role": "builder", "project_id": PRJ}
    rid = new_id("req")
    req = {"id": rid, "version": 2, "criteria": [f"{rid}.AC1"]}
    b = {"requirement_ref": {"id": rid, "version": 1}, "question": "q", "options": ["a", "b"], "blocking": True}
    with pytest.raises(ValidationError, match="not the current version"):
        consultation_record(consultation_id="c", task=task, run_id=None, body=b, requirement=req,
                            requirement_state="APPROVED")
    with pytest.raises(ValidationError, match="not in"):
        consultation_record(consultation_id="c", task=task, run_id=None,
                            body=dict(b, requirement_ref={"id": rid, "version": 2}, criterion_ref=f"{rid}.AC9"),
                            requirement=req, requirement_state="APPROVED")
    rec = consultation_record(consultation_id="c", task=task, run_id=None,
                              body=dict(b, requirement_ref={"id": rid, "version": 2}), requirement=req,
                              requirement_state="APPROVED")
    assert answer_consultation(rec, choice="a", principal=OWNER, at=TS)["status"] == "ANSWERED"


# --------------------------------------------------------------------------------------------- discovery (S1.7.5)

DREPORT = json.loads((EX / "discovery-report/valid-full.json").read_text())


def _discovery():
    r = copy.deepcopy(DREPORT)
    r["users"] = [{"persona": "manager", "goals": ["approve fast"], "pains": ["email"]}]
    r["journeys"] = [{"id": "J1", "persona": "manager", "steps": ["open", "approve"], "success_signal": "approved"}]
    r["success_metrics"] = [{"id": "M1", "metric": "approval time", "target": "< 1 day", "measurement": "audit log"}]
    r["requirement_seeds"] = [{"title": "Approval", "journey_ids": ["J1"], "metric_ids": ["M1"]}]
    r["project_id"] = PRJ
    return r


def test_minimal_discovery_report_checks():
    r = _discovery()
    assert discovery_problems(r, brownfield=False) == []
    bad = copy.deepcopy(r)
    bad["journeys"][0]["persona"] = "auditor"
    bad["requirement_seeds"][0]["metric_ids"] = ["M9"]
    errs = discovery_problems(bad, brownfield=False)
    assert len(errs) == 2
    nb = copy.deepcopy(r)
    nb.pop("brownfield_baseline", None)
    assert discovery_problems(nb, brownfield=True) == ["brownfield project: the discovery report must reference "
                                                      "the repository baseline index"]
    missing = copy.deepcopy(r)
    missing.pop("success_metrics")
    assert discovery_problems(missing, brownfield=False)[0].startswith("discovery report invalid")


def _accepted_project(svc, *, status="ACCEPTED", request_project=PRJ):
    """A project in DISCOVERY whose request_ref is the K5 artifactRef of its accepted record:project_request."""
    rid = new_id("art")
    rec = svc.engine.put_record("project_request", rid, {"artifact_type": "PROJECT_REQUEST",
                                                         "project_id": request_project, "status": status,
                                                         "text": "An expense approval API."},
                                project_id=request_project, actor=OWNER, idempotency_key="req")
    ref = request_ref_of(rec)
    svc.engine.create("project", PRJ, project_id=PRJ, actor=OWNER, idempotency_key="c",
                      data=k5_project(**{"project_id": PRJ, "request_ref": ref}))
    _force(svc, "project", PRJ, "DISCOVERY")
    return rid, ref


def _citing(ref):
    r = _discovery()
    r["request_ref"] = dict(ref)
    return {"report": r}


def test_project_reaches_requirements_only_after_discovery_approval(env):
    svc, approvals, *_ = env
    _, ref = _accepted_project(svc)
    svc.submit_discovery(DISCOVER, _citing(ref), brownfield=False)
    req = approvals.requests[-1]
    assert req["kind"] == "DISCOVERY" and req["binds"] == svc.get("project", PRJ).data["discovery_report_digest"]
    # P02's approval_current(DISCOVERY) is the approvals guard (WS-B); with it refusing, the project stays
    eng = svc.engine
    refusing = TransitionEngine(eng.store, guards={**eng.guards, "approval_current": lambda ctx: (False, "no grant")},
                                effects=eng.effects)
    p = svc.get("project", PRJ)
    with pytest.raises(PreconditionFailed):
        refusing.transition(Command("project", PRJ, "P02", p.version, OWNER, "p02", PRJ))
    eng.transition(Command("project", PRJ, "P02", p.version, OWNER, "p02b", PRJ))
    assert _state(svc, "project", PRJ) == "REQUIREMENTS"
    with pytest.raises(ValidationError, match="frozen"):
        svc.submit_discovery(DISCOVER, _citing(ref), brownfield=False)


def test_a_discovery_report_must_cite_the_projects_current_accepted_request(env):
    """Batch 22 (A's real-model dev run 2): the binding failed open (a placeholder sha256 of zeros was accepted). A
    report is refused unless its request_ref is exactly the project's ACCEPTED record:project_request
    {artifact_id, digest of its committed data}; nothing is recorded and no DISCOVERY approval is requested."""
    svc, approvals, *_ = env
    rid, ref = _accepted_project(svc)
    bad = [{"artifact_id": rid, "digest": "sha256:" + "0" * 64},           # the scripted trial's placeholder
           {"artifact_id": new_id("art"), "digest": ref["digest"]},       # another artifact
           {"id": rid, "version": 1}]                                     # the old {id, version} shape
    for cited in bad:
        with pytest.raises(ValidationError):
            svc.submit_discovery(DISCOVER, _citing(cited), brownfield=False)
    assert approvals.requests == [] and "discovery_report" not in svc.get("project", PRJ).data
    rec = svc.get("record:project_request", rid)                           # changed after acceptance
    svc.engine.put_record("project_request", rid, {**thaw(rec.data), "text": "something else"}, project_id=PRJ,
                          actor=OWNER, idempotency_key="edit", expected_version=rec.version)
    with pytest.raises(PolicyDenied, match="digest mismatch"):
        svc.submit_discovery(DISCOVER, _citing(ref), brownfield=False)
    assert approvals.requests == []


@pytest.mark.parametrize("case", ["SUBMITTED", "other-project", "no-ref", "legacy-ref"])
def test_a_discovery_report_is_refused_without_a_verified_accepted_request(env, case):
    svc, approvals, *_ = env
    if case == "SUBMITTED":
        _, ref = _accepted_project(svc, status="SUBMITTED")
    elif case == "other-project":
        _, ref = _accepted_project(svc, request_project=new_id("prj"))
    else:
        rid, ref = _accepted_project(svc)
        p = svc.get("project", PRJ)
        bad = None if case == "no-ref" else {"id": rid, "version": 1}
        # FR-DT-01: the engine refuses to write a project whose request_ref is not a K5 artifactRef, commits nothing
        with pytest.raises(EntitySchemaViolation, match="request_ref"):
            svc.engine.record_data("project", PRJ, {"request_ref": bad},
                                   expected_version=p.version, project_id=PRJ, actor=OWNER, note="test")
        assert svc.get("project", PRJ) == p
        # a store written before the K5 check may still hold such a project: the discovery check refuses it too
        with svc.engine.store.transaction() as u:
            u.projections.put(dataclasses.replace(p, data=freeze({**thaw(p.data), "request_ref": bad})),
                              expected_version=p.version)
    with pytest.raises(PolicyDenied, match="discovery report refused"):
        svc.submit_discovery(DISCOVER, _citing(ref), brownfield=False)
    assert approvals.requests == []


def test_discovery_submission_fails_closed_without_the_verified_request():
    task = {"id": new_id("tsk"), "kind": "DISCOVERY", "role": "planner", "project_id": PRJ}
    with pytest.raises(PolicyDenied):
        discovery_submission(task=task, body={"report": _discovery()}, project_state="DISCOVERY", brownfield=False)


# --------------------------------------------------------------------------------------------- S1.17.7

def _smap(**over):
    m = [{"class": c, "concerns": ["x"], "status": "NOT_APPLICABLE", "reason": "internal tool"}
         for c in STAKEHOLDER_CLASSES]
    m[0] = {"class": "end_user", "concerns": ["submit"], "status": "CONSULTED", "stakeholder_ids": ["alice"]}
    return m


def _answered_by(who):
    r = report()
    r["rounds"] = [{"round": 1, "questions": [{"id": "Q1", "text": "?", "status": "ANSWERED", "answer": "a",
                                                "answered_by": who}]}]
    return r


def test_stakeholder_map():
    assert stakeholder_map_problems(_smap(), _answered_by("alice")) == []
    assert "CONSULTED but no real" in stakeholder_map_problems(_smap(), _answered_by("bob"))[0]
    m = _smap()
    m[1] = {"class": "administrator", "concerns": ["users"], "status": "SIMULATED", "reason": "",
            "stakeholder_ids": ["persona-admin"]}
    assert any("needs a reason" in e for e in stakeholder_map_problems(m, _answered_by("alice")))
    m[0]["stakeholder_ids"] = ["persona-admin"]               # a simulated persona never counts as consulted
    m[1]["reason"] = "no admin available"
    assert any("CONSULTED but no real" in e for e in stakeholder_map_problems(m, _answered_by("persona-admin")))
    assert any("missing" in e for e in stakeholder_map_problems(_smap()[:-1], _answered_by("alice")))


def test_simulated_answers_are_not_stakeholder_statements():
    m = _smap()
    m[1] = {"class": "administrator", "concerns": ["u"], "status": "SIMULATED", "reason": "none available",
            "stakeholder_ids": ["persona-admin"]}
    r = _answered_by("alice")
    r["sources"] = [dict(r["sources"][0], source_id="sim-1", stakeholder="persona-admin")]
    r["assumptions"] = [{"id": "ASM-1", "statement": "admins export monthly", "basis": "STAKEHOLDER_STATEMENT",
                         "source_refs": [{"source_id": "sim-1", "kind": "TIMESTAMP", "value": "00:01"}],
                         "risk_if_wrong": "LOW", "owner": "o", "validation_status": "UNVALIDATED", "affects": []}]
    assert any("not a stakeholder statement" in e for e in stakeholder_map_problems(m, r))


def test_ambiguous_or_unverifiable_requirement_blocks_spec(env):
    """Proves AT-FR-RQ-13 clause 1: ambiguous + unverifiable set blocked."""
    svc, *_ = env
    a = svc.draft(ELICIT, body(), idempotency_key="a")
    b = svc.draft(ELICIT, body(title="Reject expense"), idempotency_key="b")
    verdicts = {i: "PASS" for i in quality_items([a, b])}
    verdicts[f"{a}:unambiguous"] = "FAIL"
    verdicts[f"{b}:verifiable"] = "UNVERIFIABLE"
    reviewer = {"id": "verifier-job", "kind": "agent_role"}
    with pytest.raises(ValidationError, match="REQUIREMENT_REVIEW"):
        svc.apply_quality_review([a, b], {"assurance_type": "SEMANTIC_JUDGE", "reviewer": reviewer,
                                          "verdicts": verdicts})
    with pytest.raises(ValidationError, match="author"):
        svc.apply_quality_review([a, b], {"assurance_type": "REQUIREMENT_REVIEW", "reviewer": {"id": ELICIT["id"]},
                                          "verdicts": verdicts})
    partial = {k: v for k, v in verdicts.items() if not k.startswith("SET")}
    with pytest.raises(ValidationError, match="misses items"):
        svc.apply_quality_review([a, b], {"assurance_type": "REQUIREMENT_REVIEW", "reviewer": reviewer,
                                          "verdicts": partial})
    d = svc.apply_quality_review([a, b], {"assurance_type": "REQUIREMENT_REVIEW", "reviewer": reviewer,
                                          "verdicts": verdicts, "job_id": "job1"})
    assert d == {a: ["unambiguous FAIL"], b: ["verifiable UNVERIFIABLE"]}
    for r in (a, b):
        with pytest.raises(ValidationError, match="quality defects"):
            svc.submit_spec(r, review=GOOD_REVIEW, elicitation_report=None, idempotency_key="s")
    assert len(CHARACTERISTICS_29148) == 8 and len(quality_items([a])) == 10


# ------------------------------------------------------------------------------ Q01/Q02 through WS-B's real approvals
def test_spec_approval_through_the_real_approval_effects_and_guards(tmp_path):
    """Integration checkpoint 2 finding: Q01's payload.approval must fit B's contract. Drives Q01 -> B's
    approval.request(SPEC) effect (binds from `requirement_binds`) -> ApprovalService.grant -> Q02 with B's
    approval_current guard, with no stand-in on the approval path."""
    from datetime import datetime, timezone
    from asmh.core.api import Conflict
    from asmh.policy.api import ApprovalGuards, ApprovalService, Directory, dispatch_by_machine, make_effects
    from asmh.req.api import requirement_binds, requirement_review_binds, spec_quality_problem
    now = datetime(2026, 12, 12, 9, 0, tzinfo=timezone.utc)
    store = SqliteStateStore(tmp_path / "s.db")
    k = TransitionEngine(store, guards={}, effects={}).k2
    providers = {"requirement": requirement_binds, "requirement_review": requirement_review_binds}
    b = ApprovalGuards(Directory({"olivia": {"kind": "human", "roles": ["owner"]}}), providers, clock=lambda: now,
                       spec_quality=spec_quality_problem)   # cp22 F-runtime-02: C's real requirement-quality gate
    guards = {p.split("(")[0].strip(): (lambda ctx: True) for t in k.transitions.values() for p in t.pre}
    guards.update(b.guards())
    guards.update({n: dispatch_by_machine(n, ps) for n, ps in b.machine_scoped().items()})
    guards.update(REQUIREMENT_GUARDS)
    effects = {e: (lambda ctx: None) for e, v in k.effect_registry.items() if v.get("timing") == "in_txn"}
    effects.update(make_effects(providers, clock=lambda: now))
    eng = TransitionEngine(store, guards=guards, effects=effects)
    eng.state_recorders.update({"Q02": b.spec_approver, **REQUIREMENT_RECORDERS})   # as the plane composes them
    approvals = ApprovalService(eng, clock=lambda: now)
    # checkpoint 23 pass 2 P2-RV-02: the REVIEW ask of the requirement review is B's real approval (its required role
    # is what the decider must hold), so C is composed onto B's ApprovalService as the plane composes it
    from asmh.sched.composition import ApprovalsPort
    svc = RequirementsService(eng, approvals=ApprovalsPort(approvals, lambda subject: PRJ), jobs=Jobs(),
                              clock=lambda: TS,
                              human_roles=b.directory.human_roles)   # checkpoint 23 B2: the trusted directory
    asm = {"id": "ASM-1", "statement": "EUR only", "basis": "AGENT_INFERENCE", "risk_if_wrong": "MEDIUM",
           "owner": "owner", "validation_status": "UNVALIDATED", "affects": []}
    rep = report(assumptions=[asm])
    rid = svc.draft(ELICIT, body(assumption_ids=["ASM-1"]), idempotency_key="d", elicitation_report=rep)
    assert svc.submit_spec(rid, review=GOOD_REVIEW, elicitation_report=rep, idempotency_key="s") == "PROPOSED"
    with store.read() as u:
        (apr,) = [a for a in u.projections.list("approval") if a.data["subject"] == {"type": "requirement", "id": rid}]
    data = svc.get("requirement", rid).data
    rec = approvals.record(apr.entity_id)
    assert rec["kind"] == "SPEC" and rec["state"] == "REQUESTED"
    assert rec["binds"]["requirement_versions"] == [{"id": rid, "version": 1}]
    # CP33-IR03: the assumption it cites is part of what the owner approves (no report is recorded in this test, so it is bound
    # as an id without a record, never left out)
    assumed = {"assumptions": [{"id": "ASM-1", "statement": None}]}
    assert sorted(rec["binds"]["artifact_digests"]) == sorted([spec_binding(data), record_digest(thaw(data["review"])),
                                                               record_digest(assumed)])
    assert list(apr.data["required_acknowledgements"]) == ["ASM-1"]
    owner = {"id": "olivia", "kind": "human"}
    with pytest.raises(Conflict):
        approvals.grant(apr.entity_id, owner, "sha256:" + "0" * 64, acknowledged_assumptions=["ASM-1"])
    with pytest.raises(ValidationError, match="acknowledge"):
        approvals.grant(apr.entity_id, owner, rec["binds_digest"])
    # cp22 F-runtime-02: no SPEC grant without the human REQUIREMENT_REVIEW of the current set
    with pytest.raises(PreconditionFailed):
        approvals.grant(apr.entity_id, owner, rec["binds_digest"], acknowledged_assumptions=["ASM-1"])
    from asmh.core.api import ReadView
    from asmh.req.review import STAKEHOLDER_CLASSES
    smap = [{"class": c, "concerns": ["x"], "status": "NOT_APPLICABLE", "reason": "test", "stakeholder_ids": []}
            for c in STAKEHOLDER_CLASSES]
    eng.put_record("stakeholder_map", PRJ, {"map": smap, "digest": __import__("asmh.req.review", fromlist=["x"]).stakeholder_map_digest(smap)}, project_id=PRJ,
                   actor={"id": "asmh-requirements", "kind": "service"}, idempotency_key="map")
    rv, rapr = svc.record_quality_review(PRJ, reviewer=owner, verdicts={i: {"verdict": "PASS", "evidence": "checked"} for i in quality_items([rid])},
                                         idempotency_key="qr")
    with store.read() as u:
        rbinds = requirement_review_binds(ReadView(u), rv)
    rrec = approvals.record(rapr)                            # C opened the review's REVIEW ask through B
    assert rrec["kind"] == "REVIEW" and rrec["state"] == "REQUESTED" and rrec["scope"]["target"] == f"requirement_review/{rv}"
    approvals.grant(rapr, owner, rrec["binds_digest"])
    assert approvals.record(rapr)["state"] == "GRANTED" and rbinds
    p = svc.get("requirement", rid)
    with pytest.raises(PreconditionFailed):                  # Q02 refused while the SPEC approval is not granted
        eng.transition(Command("requirement", rid, "Q02", p.version, owner, "q02-early", PRJ))
    approvals.grant(apr.entity_id, owner, rec["binds_digest"], acknowledged_assumptions=["ASM-1"])
    p = svc.get("requirement", rid)
    eng.transition(Command("requirement", rid, "Q02", p.version, owner, "q02", PRJ))
    assert _state(svc, "requirement", rid) == "APPROVED"
    # FR-DT-01: the K5 approver Q02 records is the decider of the current SPEC grant (B's spec_approver)
    assert thaw(svc.get("requirement", rid).data["approver"]) == owner
    store.close()


# ------------------------------------------------------------------ checkpoint 13 C5: every path to Q01 is checked
def _real_approval_plane(tmp_path):
    from datetime import datetime, timezone
    from asmh.policy.api import ApprovalGuards, ApprovalService, Directory, dispatch_by_machine, make_effects
    from asmh.req.api import requirement_binds
    now = datetime(2026, 12, 13, 9, 0, tzinfo=timezone.utc)
    store = SqliteStateStore(tmp_path / "q01.db")
    k = TransitionEngine(store, guards={}, effects={}).k2
    providers = {"requirement": requirement_binds}
    b = ApprovalGuards(Directory({"olivia": {"kind": "human", "roles": ["owner"]}}), providers, clock=lambda: now)
    guards = {p.split("(")[0].strip(): (lambda ctx: True) for t in k.transitions.values() for p in t.pre}
    guards.update(b.guards())
    guards.update({n: dispatch_by_machine(n, ps) for n, ps in b.machine_scoped().items()})
    guards.update(REQUIREMENT_GUARDS)
    effects = {e: (lambda ctx: None) for e, v in k.effect_registry.items() if v.get("timing") == "in_txn"}
    effects.update(make_effects(providers, clock=lambda: now))
    eng = TransitionEngine(store, guards=guards, effects=effects)
    eng.state_recorders.update({"Q02": b.spec_approver, **REQUIREMENT_RECORDERS})   # as the plane composes them
    svc = RequirementsService(eng, approvals=Approvals(), jobs=Jobs(), clock=lambda: TS)
    return store, eng, svc, ApprovalService(eng, clock=lambda: now)


def _direct_q01(eng, svc, rid, key):
    p = svc.get("requirement", rid)
    return eng.transition(Command("requirement", rid, "Q01", p.version, {"id": "asmh-requirements", "kind": "service"}, key, PRJ))


def _spec_approvals(store, rid):
    with store.read() as u:
        return [a for a in u.projections.list("approval") if thaw(a.data)["subject"] == {"type": "requirement", "id": rid}]


def test_a_direct_q01_without_the_exact_current_review_never_commits(tmp_path):
    """C5 (checkpoint 13): Q01 issued straight at the engine (no service, no API) with no review, with a review made
    for earlier content, or with a review forged to claim the current binding for another requirement: the SPEC
    approval effect's binds provider refuses, the transaction rolls back, no approval exists, the requirement stays
    DRAFT. With the service's review of the exact version the same direct command commits and the approval binds
    that review."""
    store, eng, svc, approvals = _real_approval_plane(tmp_path)
    rid = svc.draft(ELICIT, body(), idempotency_key="d")
    # 1. no review attached at all
    with pytest.raises(Exception, match="no binds provider"):
        _direct_q01(eng, svc, rid, "q01-none")
    assert _state(svc, "requirement", rid) == "DRAFT" and not _spec_approvals(store, rid)
    # 2. a review attached, then the content changes (the review is of the earlier content)
    svc.attach_review(PRJ)
    old = thaw(svc.get("requirement", rid).data)
    svc._put("requirement", rid, {"statement": old["statement"] + " (changed)"}, "content changed after review")
    with pytest.raises(Exception, match="no binds provider"):
        _direct_q01(eng, svc, rid, "q01-stale")
    assert _state(svc, "requirement", rid) == "DRAFT" and not _spec_approvals(store, rid)
    # 3. a review whose binding claims this content but whose review set is another requirement's
    cur = thaw(svc.get("requirement", rid).data)
    svc._put("requirement", rid, {"review": old["review"], "review_set": [new_id("req")],
                                  "review_binding": spec_binding(cur)}, "forged review")
    with pytest.raises(Exception, match="no binds provider"):
        _direct_q01(eng, svc, rid, "q01-forged")
    assert _state(svc, "requirement", rid) == "DRAFT" and not _spec_approvals(store, rid)
    # positive: the service's review of the exact current version
    own = svc.current_review(rid)
    assert _direct_q01(eng, svc, rid, "q01-ok").state == "PROPOSED"
    (apr,) = _spec_approvals(store, rid)
    d = thaw(svc.get("requirement", rid).data)
    assert sorted(approvals.record(apr.entity_id)["binds"]["artifact_digests"]) == sorted(
        [spec_binding(d), record_digest(own)])
    store.close()


def test_a_spec_approval_stops_being_current_when_its_review_no_longer_binds(tmp_path):
    """C5: after Q01, a change to the review (or the content) makes the SPEC approval's binds stale: the grant is
    refused (409) and Q02 cannot fire, on whichever path the grant comes."""
    store, eng, svc, approvals = _real_approval_plane(tmp_path)
    rid = svc.draft(ELICIT, body(), idempotency_key="d")
    own = svc.current_review(rid)
    assert svc.submit_spec(rid, review=own, elicitation_report=None, idempotency_key="s") == "PROPOSED"
    (apr,) = _spec_approvals(store, rid)
    digest = approvals.record(apr.entity_id)["binds_digest"]
    svc._put("requirement", rid, {"review": {**own, "findings": list(own["findings"]) + [{"check": "x", "detail": "y"}]}},
             "review replaced after Q01")
    owner = {"id": "olivia", "kind": "human"}
    try:                                   # B refuses a stale grant (409) or records it; Q02 is refused either way
        approvals.grant(apr.entity_id, owner, digest)
    except (Conflict, PreconditionFailed):
        pass
    p = svc.get("requirement", rid)
    with pytest.raises(PreconditionFailed):
        eng.transition(Command("requirement", rid, "Q02", p.version, owner, "q02", PRJ))
    assert _state(svc, "requirement", rid) == "PROPOSED"
    store.close()


def test_every_service_path_to_q01_refuses_a_review_of_other_content(tmp_path):
    """C5: the owner/API path (submit_attached_spec, as spec/submit calls it), the evaluation operator path (the same
    method with a service actor on an evaluation project) and submit_spec all refuse once the attached review is not
    the current content's; none leaves an approval behind."""
    store, eng, svc, approvals = _real_approval_plane(tmp_path)
    svc.operator_allowed = lambda pid: True
    rid = svc.draft(ELICIT, body(), idempotency_key="d")
    svc.attach_review(PRJ)
    old = thaw(svc.get("requirement", rid).data)
    svc._put("requirement", rid, {"statement": old["statement"] + " (changed)"}, "content changed after review")
    for actor in ({"id": "olivia", "kind": "human"}, {"id": "asmh-eval-operator", "kind": "service"}):
        with pytest.raises(ValidationError, match="no automated review attached to its current version"):
            svc.submit_attached_spec(rid, actor=actor, idempotency_key=f"sa-{actor['kind']}")
    tampered = {**old["review"], "findings": list(old["review"]["findings"]) + [{"check": "x", "detail": "y"}]}
    with pytest.raises(ValidationError, match="not the automated review"):
        svc.submit_spec(rid, review=tampered, elicitation_report=None, idempotency_key="ss")
    assert _state(svc, "requirement", rid) == "DRAFT" and not _spec_approvals(store, rid)
    store.close()
