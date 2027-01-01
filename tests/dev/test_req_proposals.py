"""C06 proposal committers (asmh.req.proposals) on A's composed control plane: what an agent run's proposal commits
for requirement.draft / derive / clarify, discovery_report.submit, consultation.request, elicitation_report.submit
and constraint.add. A's ProposalPipeline (K5 envelope, run/lease/fencing, proposal-kinds, K6) sits in front of these
and is exercised by A's tests; here each committer is called with the context the pipeline passes."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from asmh.core.api import (
    NotFound,
    PolicyDenied,
    PreconditionFailed,
    ValidationError,
    new_id,
    thaw,
)
from asmh.req.api import is_brownfield, proposal_committers, request_ref_of
from asmh.req.service import ACTOR as SVC_ACTOR
from tests.dev.test_integration_flow import (
    OWNER,
    quality_review,
    ROOT,
    SVC,
    Platform,
    _workspace,
    crit,
    discovery_report,
    fire_project,
    run_task,
    store,  # noqa: F401 (the memory/sqlite store fixture)
    to_requirements,
)
from tests.dev.test_requirements_composed import body as derive_body
from tests.dev.test_requirements_composed import design_task
from tests.dev.k5_fixtures import k5_project

SRC = [{"source_id": "request", "kind": "SECTION", "value": "S1"}]


def report(project_id, **over):
    r = json.loads((ROOT / "asmh/schemas/examples/artifacts/elicitation-report/valid-min.json").read_text())
    r.update(project_id=project_id, assumptions=[], ambiguities=[], validation_outcome="READY_FOR_SPEC")
    r.update(over)
    return r


def draft_body(**over):
    b = {"title": "Approve expense", "statement": "A manager can approve a pending expense of a direct report.",
         "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [crit()], "source_refs": SRC,
         "assumption_ids": []}
    b.update(over)
    return b


def ctx(p, task, kind, body, key=None, run_id=None):
    t = p.proj("task", task)
    return SimpleNamespace(proposal={"kind": kind}, run=SimpleNamespace(run_id=run_id or t.data.get("current_run_id")),
                           task={**thaw(t.data), "id": task, "state": t.state}, body=body,
                           idempotency_key=key or new_id("evt"))


@pytest.fixture
def p(store, tmp_path):
    ws = _workspace(tmp_path)                      # checkpoints locate the run's workspace (T07 needs one)
    plat = Platform(store, workspace_of=lambda run: ws)
    plat.c = proposal_committers(plat.req)
    return plat


def test_every_committer_returns_what_it_committed_and_kinds_match_proposal_kinds(p):
    import yaml
    kinds = yaml.safe_load((ROOT / "asmh/core/contracts/proposal-kinds.yaml").read_text())["kinds"]
    assert set(p.c) <= set(kinds)
    assert set(p.c) == {"requirement.draft", "requirement.derive", "requirement.clarify", "discovery_report.submit",
                        "consultation.request", "elicitation_report.submit", "constraint.add"}


def test_elicitation_report_then_a_draft_sourced_from_its_assumption(p):
    elic = to_requirements(p).entity_id
    asm = {"id": "ASM-4", "statement": "1,000 approvals per day", "basis": "AGENT_INFERENCE", "risk_if_wrong": "HIGH",
           "owner": "product owner", "validation_status": "UNVALIDATED", "affects": []}
    c = ctx(p, elic, "elicitation_report.submit", {"report": report(p.prj, assumptions=[asm])}, key="er1")
    out = p.c["elicitation_report.submit"](c)
    assert out["entity"] == "record:elicitation_report" and out["version"] == 1
    assert p.c["elicitation_report.submit"](c) == out                              # redelivered: same record
    with pytest.raises(PolicyDenied, match="another project"):
        p.c["elicitation_report.submit"](ctx(p, elic, "elicitation_report.submit",
                                             {"report": report(new_id("prj"))}))
    d = ctx(p, elic, "requirement.draft", draft_body(source_refs=[], assumption_ids=["ASM-4"]), key="d1")
    r = p.c["requirement.draft"](d)
    assert r["entity"] == "requirement" and p.state("requirement", r["id"]) == "DRAFT"
    data = thaw(p.proj("requirement", r["id"]).data)
    assert data["assumption_ids"] == ["ASM-4"] and data["elicitation_report"]["artifact_id"] == out["id"]
    assert data["created_by"] == {"id": elic, "kind": "agent_role"}
    assert p.c["requirement.draft"](d)["id"] == r["id"]                            # no second requirement
    with pytest.raises(ValidationError, match="ASM-9 is not recorded"):
        p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(title="Other", source_refs=[],
                                                                              assumption_ids=["ASM-9"])))


def test_draft_and_derive_keep_fr_rq_11_and_sr_14(p):
    parent, design = design_task(p)
    with pytest.raises(PolicyDenied):                                              # DESIGN cannot draft
        p.c["requirement.draft"](ctx(p, design["id"], "requirement.draft", draft_body()))
    crit_id = thaw(p.proj("requirement", parent).data)["criteria"][0]
    out = p.c["requirement.derive"](ctx(p, design["id"], "requirement.derive", derive_body(parent, [crit_id]),
                                        key="dv1"))
    child = thaw(p.proj("requirement", out["id"]).data)
    assert child["derived_from"]["requirement"]["id"] == parent if isinstance(child["derived_from"], dict) and \
        "requirement" in child["derived_from"] else parent in json.dumps(child["derived_from"])
    assert p.state("requirement", out["id"]) == "DRAFT"


def test_consultation_suspends_the_task_once_and_the_answer_clarifies_the_requirement(p):
    elic = to_requirements(p).entity_id
    rid = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body()))["id"]
    run_task(p, elic)
    p.cp.checkpoints.write(run_id=p.proj("task", elic).data["current_run_id"],
                           context_bundle_digest="sha256:" + "c" * 64)   # T07 needs a current checkpoint
    crit_id = thaw(p.proj("requirement", rid).data)["criteria"][0]
    q = {"requirement_ref": {"id": rid, "version": 1}, "criterion_ref": crit_id,
         "question": "Can a manager approve their own expense?", "options": ["no", "yes, below 50 EUR"],
         "blocking": True}
    c = ctx(p, elic, "consultation.request", q, key="q1")
    out = p.c["consultation.request"](c)
    assert out["entity"] == "task" and p.state("task", elic) == "SUSPENDED"
    cons = thaw(p.proj("task", elic).data)["consultations"]
    assert len(cons) == 1
    p.c["consultation.request"](c)                                                 # redelivered: still one
    assert len(thaw(p.proj("task", elic).data)["consultations"]) == 1
    (cid,) = cons
    p.req.answer(elic, cid, choice="no", principal=OWNER)
    cl = ctx(p, elic, "requirement.clarify", {"requirement_ref": {"id": rid, "version": 1}, "criterion_ref": crit_id,
                                              "consultation_id": cid, "clarification": "Self-approval is refused."},
             key="cl1")
    assert p.c["requirement.clarify"](cl)["id"] == rid
    assert thaw(p.proj("requirement", rid).data)["clarifications"][0]["answer"] == "no"
    assert p.c["requirement.clarify"](cl)["id"] == rid                             # redelivered: applied once
    assert len(thaw(p.proj("requirement", rid).data)["clarifications"]) == 1
    with pytest.raises(ValidationError, match="already used"):
        p.c["requirement.clarify"](ctx(p, elic, "requirement.clarify", {**cl.body, "clarification": "again"}))


def test_discovery_is_judged_brownfield_from_committed_project_data(p):
    assert is_brownfield({}) and is_brownfield({"kind": "BROWNFIELD"})
    assert is_brownfield({"kind": "GREENFIELD", "repository": "https://example.invalid/r.git"})
    assert not is_brownfield({"kind": "GREENFIELD"})
    for kind, ok in (("BROWNFIELD", False), ("GREENFIELD", True)):
        p.prj = new_id("prj")
        ref = request_ref_of(p.eng.put_record("project_request", new_id("art"), {
            "artifact_type": "PROJECT_REQUEST", "project_id": p.prj, "status": "ACCEPTED", "text": "Expenses."},
            project_id=p.prj, actor=SVC, idempotency_key="req"))
        p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c",
                     data=k5_project(**{"project_id": p.prj, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                           "kind": kind, "budget": {"tokens": 10**7, "cost_usd": 100.0, "wall_seconds": 10**6},
                           "request_ref": ref}))
        fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
        p.tick()
        disc = [t for t in p.tasks("DISCOVERY") if t.data.get("project_id") == p.prj][0]
        rep = discovery_report(p.prj)
        rep["report"].pop("brownfield_baseline", None)          # the agent may not decide it is greenfield
        rep["report"]["request_ref"] = ref
        c = ctx(p, disc.entity_id, "discovery_report.submit", rep)
        if not ok:
            with pytest.raises(ValidationError, match="repository baseline index"):
                p.c["discovery_report.submit"](c)
            continue
        out = p.c["discovery_report.submit"](c)
        assert out["entity"] == "project" and thaw(p.proj("project", p.prj).data)["discovery_report_digest"]


@pytest.fixture
def p1(store, tmp_path):
    """The phase 1 plane: no constraint register evaluates anything on it."""
    plat = Platform(store, workspace_of=lambda run: _workspace(tmp_path), deployed_phase=1)
    plat.c = proposal_committers(plat.req)
    return plat


def test_phase1_refuses_constraint_add_and_records_nothing(p1):
    """CR-0023: the committer refuses every constraint in phase 1 (author-fixable ValidationError, so the ack is
    REJECTED with the message), and nothing is recorded."""
    p = p1
    elic = to_requirements(p).entity_id
    body = {"statement": "No authentication.", "priority": "MANDATORY", "check_kind": "MANUAL",
            "evidence_type": "DIFF"}
    with pytest.raises(ValidationError, match="CR-0023") as e:
        p.c["constraint.add"](ctx(p, elic, "constraint.add", body, key="k0"))
    assert "acceptance criterion" in str(e.value) and "`prohibitions`" in str(e.value)
    with p.store.read() as u:
        assert not list(u.projections.list("record:constraint"))


def test_constraint_add_is_a_valid_k5_constraint_bound_to_the_task(p1, monkeypatch):
    """With an evaluator registered for its check (a later phase), the committer records a valid K5 constraint."""
    import asmh.req.records as R
    p = p1
    monkeypatch.setattr(R, "CONSTRAINT_EVALUATORS", frozenset({("RULE", "command_presence"), ("RULE", None)}))
    elic = to_requirements(p).entity_id
    body = {"statement": "Never call the payment provider from tests.", "priority": "MANDATORY",
            "check_kind": "RULE", "checker": {"name": "command_presence", "params": {"forbidden": ["curl"]}},
            "evidence_type": "TRAJECTORY"}
    c = ctx(p, elic, "constraint.add", body, key="k1")
    out = p.c["constraint.add"](c)
    rec = thaw(p.proj("record:constraint", out["id"]).data)
    assert out["id"].startswith("con_") and rec["statement"] == body["statement"] and rec["project_id"] == p.prj
    assert rec["created_by"] == {"id": elic, "kind": "agent_role"} and rec["digest"].startswith("sha256:")
    assert p.c["constraint.add"](c) == out
    with pytest.raises(ValidationError):
        p.c["constraint.add"](ctx(p, elic, "constraint.add", {**body, "check_kind": "RULE", "checker": None}))
    with pytest.raises(ValidationError):
        p.c["constraint.add"](ctx(p, elic, "constraint.add", {"statement": "x"}))


def test_committers_refuse_a_task_outside_their_proposer_pairs(p):
    elic = to_requirements(p).entity_id
    t = ctx(p, elic, "constraint.add", {"statement": "x", "priority": "MANDATORY", "check_kind": "MANUAL",
                                        "evidence_type": "DIFF"})
    t.task = {**t.task, "role": "builder", "kind": "IMPLEMENTATION"}
    for kind in ("constraint.add", "elicitation_report.submit", "requirement.clarify"):
        with pytest.raises((PolicyDenied, ValidationError)):
            p.c[kind](SimpleNamespace(**{**vars(t), "proposal": {"kind": kind}}))
    with pytest.raises((NotFound, PreconditionFailed, ValidationError)):
        p.c["requirement.clarify"](ctx(p, elic, "requirement.clarify",
                                       {"requirement_ref": {"id": new_id("req"), "version": 1},
                                        "consultation_id": new_id("evd"), "clarification": "x"}))


def test_the_automated_review_is_attached_to_every_draft_and_the_spec_submit_reads_it(p):
    """FR-RQ-07 (S1.7.1): each draft and each elicitation report re-runs the deterministic review over the project's
    DRAFT set and attaches it to every draft (no submit); Q01 then works from the attached report, as the
    spec/submit API does. Findings are kept, never turned into a PASS."""
    elic = to_requirements(p).entity_id
    a = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(), key="d1"))["id"]
    first = thaw(p.proj("requirement", a).data)["review"]
    assert first["rounds"] == 0 and first["findings"] == [] and first["testability"] == "PASS"
    bad = draft_body(title="Approve expense", statement="Expenses are approved quickly by managers.")
    with pytest.raises(ValidationError, match="specification review .* fails on this draft") as e:
        p.c["requirement.draft"](ctx(p, elic, "requirement.draft", bad, key="d2"))     # run 7: the run is told
    assert "vague term" in str(e.value) and "same title" not in str(e.value)    # same title = a revision of a
    assert thaw(p.proj("requirement", a).data)["statement"] == draft_body()["statement"]   # refused: a unchanged
    b = p.req.draft({**thaw(p.proj("task", elic).data), "id": elic}, bad, idempotency_key="d2-human")
    p.req.attach_review(p.prj)                  # a draft recorded another way still gets the set's review
    ra, rb = (thaw(p.proj("requirement", r).data) for r in (a, b))
    assert ra["review"] == rb["review"] and sorted(ra["review_set"]) == sorted([a, b])   # one review of the set
    assert ra["review"]["consistency"] == "FAIL" and any("same title" in f for f in ra["review"]["findings"])
    rep = report(p.prj)
    p.c["elicitation_report.submit"](ctx(p, elic, "elicitation_report.submit", {"report": rep}, key="er1"))
    assert p.state("requirement", a) == "DRAFT"                                     # attached, not submitted
    review = thaw(p.proj("requirement", a).data)["review"]
    assert p.req.submit_spec(a, review=review, elicitation_report=rep, idempotency_key="s-a") == "PROPOSED"


def test_a_same_title_draft_revises_the_agents_draft_in_place_and_nothing_else(p):
    """CP18-01 / CR-0016 rev 2 rework: requirement.draft with the title of the run's own DRAFT replaces that draft's
    content (same id, the set re-reviewed); a PROPOSED (or APPROVED) requirement is never revised this way. Run 10:
    the review of a new draft also sees the submitted requirements, so the same title is then refused as a duplicate
    of the PROPOSED requirement (it is changed by clarification or a new version), and nothing is recorded."""
    elic = to_requirements(p).entity_id
    a = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(), key="d1"))["id"]
    better = "A manager can approve a pending expense of a direct report within the approval limit."
    again = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(statement=better), key="d2"))
    assert again["id"] == a and p.state("requirement", a) == "DRAFT"
    assert thaw(p.proj("requirement", a).data)["statement"] == better
    with p.store.read() as u:
        same = [r.entity_id for r in u.projections.list("requirement") if r.data.get("title") == "Approve expense"]
    assert same == [a]                                                                     # no second draft
    assert thaw(p.proj("requirement", a).data)["review"]["findings"] == []               # re-reviewed, clean
    rep = report(p.prj)
    p.c["elicitation_report.submit"](ctx(p, elic, "elicitation_report.submit", {"report": rep}, key="er1"))
    review = thaw(p.proj("requirement", a).data)["review"]
    assert p.req.submit_spec(a, review=review, elicitation_report=rep, idempotency_key="s-a") == "PROPOSED"
    with pytest.raises(ValidationError, match=f"same title as {a}"):      # PROPOSED: never revised, no duplicate
        p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(statement=better + " Also by delegate."),
                                     key="d3"))
    assert p.state("requirement", a) == "PROPOSED" and thaw(p.proj("requirement", a).data)["statement"] == better
    with p.store.read() as u:
        assert [r.entity_id for r in u.projections.list("requirement") if r.data.get("title") == "Approve expense"] == [a]

OPERATOR = {"id": "asmh-eval-operator", "kind": "service"}


def test_the_owner_or_the_evaluation_operator_submits_on_the_attached_review_of_the_current_version(p):
    """CR-0012 amendment 1: submit_attached_spec uses the review attached to the CURRENT content (attached_review),
    resolves the linked elicitation report, and records the actor as given. A service principal is refused unless
    operator_allowed(project) (the composition answers True only for evaluation projects); a changed requirement's
    old review is not current."""
    elic = to_requirements(p).entity_id
    rep = report(p.prj)
    p.c["elicitation_report.submit"](ctx(p, elic, "elicitation_report.submit", {"report": rep}, key="er1"))
    a = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(), key="d1"))["id"]
    b = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(title="Reject expense",
                                     statement="A manager can reject a pending expense."), key="d2"))["id"]
    assert p.req.attached_review(a) == thaw(p.proj("requirement", a).data)["review"]
    with pytest.raises(PolicyDenied, match="evaluation operator"):              # production project: refused
        p.req.submit_attached_spec(a, actor=OPERATOR, idempotency_key="op-a")
    assert p.state("requirement", a) == "DRAFT"
    p.req.operator_allowed = lambda pid: pid == p.prj                            # an evaluation project
    assert p.req.submit_attached_spec(a, actor=OPERATOR, idempotency_key="op-a") == "PROPOSED"
    q01 = [e.as_dict() for e in p.store.iter_events()]
    q01 = [e for e in q01 if (e.get("subject") or {}).get("id") == a and e.get("transition_id") == "Q01"]
    assert q01 and q01[-1]["actor"] == SVC_ACTOR and q01[-1]["payload"]["command"]["payload"]["submitted_by"] == OPERATOR
    assert thaw(p.proj("requirement", a).data)["spec_submitted_by"] == OPERATOR
    p.req._put("requirement", b, {"statement": "A manager can reject any expense."}, "test: content changed")
    assert p.req.attached_review(b) is None                                      # reviewed before the change
    with pytest.raises(ValidationError, match="current version"):
        p.req.submit_attached_spec(b, actor=OWNER, idempotency_key="own-b")
    p.req.attach_review(p.prj, report=rep)                                       # re-reviewed: current again
    assert p.req.submit_attached_spec(b, actor=OWNER, idempotency_key="own-b") == "PROPOSED"
    assert thaw(p.proj("requirement", b).data)["spec_submitted_by"] == OWNER


def test_whoever_submits_the_spec_can_still_grant_it(p):
    """A single-owner project: Q01 runs as the requirements service, so B's approval.request does not make the
    submitting owner (or the evaluation operator) the SPEC approval's requester, and separation of duties lets the
    same owner grant it; the submitter stays on the record."""
    elic = to_requirements(p).entity_id
    rep = report(p.prj)
    p.c["elicitation_report.submit"](ctx(p, elic, "elicitation_report.submit", {"report": rep}, key="er1"))
    a = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(), key="d1"))["id"]
    b = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(title="Reject expense",
                                     statement="A manager can reject a pending expense."), key="d2"))["id"]
    p.req.operator_allowed = lambda pid: pid == p.prj
    assert p.req.submit_attached_spec(a, actor=OWNER, idempotency_key="own-a") == "PROPOSED"
    assert p.req.submit_attached_spec(b, actor=OPERATOR, idempotency_key="op-b") == "PROPOSED"
    quality_review(p)                       # cp22 F-runtime-02: the human REQUIREMENT_REVIEW of the set
    for rid, who in ((a, OWNER), (b, OPERATOR)):
        apr = p.proj("requirement", rid).data["pending_spec_approval"]
        assert p.proj("approval", apr).data.get("created_by") != who
        p.grant(apr, OWNER)                                                  # SoD: not the requester
        p.fire("requirement", rid, "Q02")
        assert p.state("requirement", rid) == "APPROVED", rid
        assert thaw(p.proj("requirement", rid).data)["spec_submitted_by"] == who


def test_a_draft_the_specification_review_would_fail_is_refused_with_its_findings(p):
    """Real-model run 7: drafts were ACCEPTED, then the spec review (computed after the run) failed testability and
    nobody told the run. The committer refuses such a draft with the review's findings for it, so the run can fix it
    in place; a clean draft and an unrelated earlier finding do not block it."""
    elic = to_requirements(p).entity_id
    cases = [
        ([{"given": "a pending expense", "when": "the manager approves it", "then": "it works"}], "observable outcome"),
        ([{"given": "a pending expense", "when": "the manager approves it", "then": ""}], "no Then clause"),
        ([{"given": "a pending expense", "when": "the page loads", "then": "it is fast"}], "vague quantifier"),
    ]
    for n, (criteria, why) in enumerate(cases):
        with pytest.raises(ValidationError, match=why):
            p.c["requirement.draft"](ctx(p, elic, "requirement.draft",
                                         draft_body(title=f"T{n}", acceptance_criteria=criteria), key=f"x{n}"))
    with pytest.raises(ValidationError, match="NON_FUNCTIONAL"):
        p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(title="Latency", kind="NON_FUNCTIONAL"),
                                     key="nf"))
    assert not [r for r in p.listing("requirement") if r.data.get("project_id") == p.prj]    # nothing recorded
    ok = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(), key="ok"))
    assert p.state("requirement", ok["id"]) == "DRAFT"
    assert p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(), key="ok"))["id"] == ok["id"]
    with pytest.raises(ValidationError, match="same Given/When"):
        p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(
            title="Other", acceptance_criteria=[{**crit(), "then": "the expense status is REJECTED"}]), key="c2"))


def test_an_elicitation_run_whose_spec_was_submitted_mid_run_may_complete(p):
    """Run 10: the evaluation operator submitted the SPEC (Q01) as soon as the elicitation report was ACCEPTED, while
    the ELICITATION run was still running; the completion gate then found no DRAFT requirement and failed a finished
    run. On committed state: the submitted set passed the review, so the run may complete; a new draft that
    duplicates the submitted requirement is refused in-run, and the gate still checks any DRAFT left."""
    from asmh.adapters.api import completion_gate_problem
    from asmh.core.api import ReadView
    elic = to_requirements(p).entity_id
    run_task(p, elic)
    run = p.proj("task", elic).data["current_run_id"]
    a = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(), key="d1"))["id"]
    rep = report(p.prj)
    p.c["elicitation_report.submit"](ctx(p, elic, "elicitation_report.submit", {"report": rep}, key="er1"))
    p.eng.put_record("proposal_ack", new_id("prp"), {"run_id": run, "task_id": elic, "status": "ACCEPTED",
                                                     "kind": "elicitation_report.submit"},
                     project_id=p.prj, actor=SVC, idempotency_key="ack-1")

    def gate():
        with p.store.read() as u:
            return completion_gate_problem(ReadView(u), u.projections.get("task", elic), run)
    assert gate() is None                                                    # the DRAFT set is clean
    review = thaw(p.proj("requirement", a).data)["review"]
    assert p.req.submit_spec(a, review=review, elicitation_report=rep, idempotency_key="s-a") == "PROPOSED"
    assert gate() is None                                                    # before the fix: "no DRAFT requirement"


def test_a_refused_draft_sent_again_after_its_cause_was_put_right_is_checked_again(p, tmp_path):  # noqa: F811
    """FR-13-4: the refusal named a conflict with another draft. That one was corrected; the same call got the stored refusal."""
    from datetime import timedelta

    from asmh.adapters.endpoints import RunEndpoints, RunView
    from asmh.adapters.pi.runtime import Runtime
    from asmh.adapters.runflow import EngineRunSink
    from asmh.adapters.sdk import utcnow
    from asmh.adapters.shim import Shim
    from asmh.core.interfaces import AsmhError
    elic = to_requirements(p).entity_id
    rid = p.proj("task", elic).data["current_run_id"]
    view = RunView(rid, elic, p.prj, "l", 1, utcnow() + timedelta(hours=1), False, {})
    keys, lost = [], []

    class Pipe:                                            # the pipeline's committer, with its refusal as the ack
        def accept(self, run, prop):
            ack = {"proposal_id": prop["proposal_id"]}
            try:
                done = p.c[prop["kind"]](ctx(p, elic, prop["kind"], prop["body"], key=prop["idempotency_key"]))
            except AsmhError as e:
                return {**ack, "status": "REJECTED", "errors": [{"message": str(e)}]}
            return {**ack, "status": "ACCEPTED", "committed": done}
    ep = RunEndpoints(store=p.req.engine.store, runs=SimpleNamespace(authenticate=lambda t: rid, view=lambda r: view), policy=None,
                      sink=EngineRunSink(p.req.engine, pipeline=Pipe(), admission=lambda r: None))

    def wire(endpoint, key, body, timeout):
        keys.append(key)
        r = ep.handle(endpoint, rid, token="t", idempotency_key=key, body=body)
        if lost:                                           # the answer does not arrive: the shim delivers the same message again
            raise lost.pop()
        return r.status, r.body
    kind = "requirement.draft"
    rt = Runtime({"run_id": rid, "task_id": elic, "project_id": p.prj, "lease_id": "l", "fencing_token": 1, "token": "t",
                  "workspace": str(tmp_path), "control_sock": "", "proposal_kinds": [kind], "proposal_schemas": {kind: {}}})
    rt.shim = Shim(rt.shim.cfg, wire, stop_runtime=lambda: None)

    def propose(**over):
        return json.loads(rt.proposal_tool("propose", {"kind": kind, "body": draft_body(**over)}, "sha256:" + "0" * 64)["text"])
    other = {"title": "Refuse an expense twice", "acceptance_criteria": [{**crit(), "then": "the answer is 409 and nothing changes"}]}
    assert propose()["status"] == "ACCEPTED"
    lost.append(OSError("the answer is lost"))
    first = propose(**other)
    assert "different Then" in first["errors"][0]["message"] and len(keys) == 3 and keys[1] == keys[2]      # one message, delivered twice
    assert propose(**other)["errors"] == first["errors"] and keys[3] != keys[2]                             # another message, checked again
    corrected = [{**crit(), "when": "the manager rejects expense E1", "then": "E1 is REJECTED"}]
    assert propose(acceptance_criteria=corrected)["status"] == "ACCEPTED"
    assert propose(**other)["status"] == "ACCEPTED"
