"""Checkpoint 24: frozen acceptance tests (design/baseline/09-acceptance-tests.md) of the S1.7 requirements / spec
sign-off and S1.9 / S1.10 verification epics, each proven on the composed control plane (asmh.sched.composition
ControlPlane through tests.dev.test_integration_flow.Platform, memory and durable SQLite stores) or on the real
verification components. Each test names the AT it proves and the clauses it asserts; an AT that an existing test
already proves is named in that test instead (see the checkpoint 24 report)."""
from __future__ import annotations

import dataclasses
import re
from pathlib import Path

import pytest

from asmh.core.api import Command, NotFound, PreconditionFailed, Unavailable, ValidationError, freeze, new_id, thaw
from asmh.core.entities import EntitySchemaViolation
from asmh.req.api import lint_criterion
from tests.dev.test_integration_flow import OWNER, crit, failed_guards, quality_review, run_task, to_requirements
from tests.dev.test_integration_flow import store  # noqa: F401 (memory/sqlite store fixture)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_req_proposals import ctx, draft_body, p, report  # noqa: F401 (composed plane fixture)
from tests.dev.test_verify_service import needs_grader
from tests.dev.k5_fixtures import k5_project

ROOT = Path(__file__).resolve().parents[2]
CRITERION_ID = re.compile(r"^req_[0-9A-Z]{26}\.AC[1-9][0-9]*$")
REVIEW_CRITERIA = ("unambiguity", "completeness", "consistency")
REJECT = dict(title="Reject expense", statement="A manager can reject a pending expense of a direct report.",
              acceptance_criteria=[{"given": "a manager with a pending expense of 120 EUR", "when": "the manager rejects it",
                                    "then": "the expense status is REJECTED and an audit entry is recorded"}])


def _plant(p, cur, data):
    """Write a projection's data straight into the store, past the engine (what a store written before the FR-DT-01
    K5 check could hold)."""
    with p.eng.store.transaction() as u:
        u.projections.put(dataclasses.replace(cur, data=freeze(data)), expected_version=cur.version)


def _requirements(p):
    return [r for r in p.listing("requirement") if r.data.get("project_id") == p.prj]


# ============================================================================================== S1.7 requirements

def _recorded_generations():
    """The acceptance criteria real-model ELICITATION runs generated for the evaluation trial request, approved
    through the spec gate and recorded by the source reviews (evals/source-reviews, one file per GitHub run)."""
    out = []
    for f in sorted((ROOT / "evals/source-reviews").glob("run-*-requirements.txt")):
        lines = f.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines):
            m = re.match(r"^- (\S+)$", line)
            if m and i + 3 < len(lines) and lines[i + 1].strip().startswith("given "):
                g, w, t = (lines[i + k].strip().split(None, 1)[1] for k in (1, 2, 3))
                assert lines[i + 2].strip().startswith("when ") and lines[i + 3].strip().startswith("then ")
                out.append((f.name, m.group(1), {"given": g, "when": w, "then": t}))
    return out


def test_at_fr_rq_01_every_generated_criterion_has_an_id_and_is_classified_testable(p):
    """Proves AT-FR-RQ-01: for the eval requests, every generated criterion (a) has an ID and (b) is classified
    testable by the criterion linter.
    (1) Every criterion real-model ELICITATION runs generated for the evaluation trial request (recorded per run in
        evals/source-reviews) carries a stable `<requirement id>.AC<n>` ID and the linter finds nothing in it.
    (2) The guarantee for any request: on the composed control plane an agent's requirement.draft gets one stable ID
        per criterion, and a draft with any criterion the linter does not classify testable is refused with the
        linter's finding and nothing is recorded, so no untestable or unnumbered criterion can be generated."""
    gens = _recorded_generations()
    assert len(gens) >= 30 and len({f for f, *_ in gens}) >= 2           # 19 + 17 criteria of runs 43 and 45
    for f, cid, c in gens:
        assert CRITERION_ID.match(cid), (f, cid)
        assert lint_criterion(c) == [], (f, cid, lint_criterion(c))  # AT-FR-RQ-01: POSITIVE eval-request-criteria-classified-testable
    per_req = {}
    for _, cid, _c in gens:
        rid, n = cid.rsplit(".AC", 1)
        per_req.setdefault(rid, []).append(int(n))
    assert all(sorted(ns) == list(range(1, len(ns) + 1)) for ns in per_req.values())   # numbered AC1..ACn

    elic = to_requirements(p).entity_id
    two = [crit(), {"given": "a manager with a pending expense of 120 EUR", "when": "the manager rejects it",
                    "then": "the expense status is REJECTED and an audit entry is recorded"}]
    rid = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(acceptance_criteria=two),
                                       key="d1"))["id"]
    d = thaw(p.proj("requirement", rid).data)
    assert d["criteria"] == [f"{rid}.AC1", f"{rid}.AC2"] and all(CRITERION_ID.match(c) for c in d["criteria"])  # AT-FR-RQ-01: POSITIVE composed-draft-criteria-get-stable-ids
    assert [c["id"] for c in d["acceptance_criteria"]] == d["criteria"] and not d["lint_errors"]
    assert all(lint_criterion({k: c[k] for k in ("given", "when", "then")}) == [] for c in d["acceptance_criteria"])
    before = len(_requirements(p))
    for bad, why in (({"given": "a user", "when": "they open the page", "then": "it is user-friendly"}, "vague"),
                     ({"given": "a pending expense", "when": "the manager approves it", "then": "it works"},
                      "observable outcome")):
        with pytest.raises(ValidationError, match=why):  # AT-FR-RQ-01: NEGATIVE untestable-criterion-draft-refused
            p.c["requirement.draft"](ctx(p, elic, "requirement.draft",
                                         draft_body(title="Other", acceptance_criteria=[crit(), bad])))
    assert len(_requirements(p)) == before                                 # nothing recorded  # AT-FR-RQ-01: NEGATIVE refused-draft-records-nothing


def test_at_fr_rq_02_requirements_without_priority_or_criteria_cannot_be_submitted(p):
    """Proves AT-FR-RQ-02: (a) schema validation of the requirement (priority MANDATORY/PREFERRED/OPTIONAL, version,
    acceptance criteria, approver on the approved record); (b) a requirement without a priority or without criteria
    cannot be submitted for approval: the draft is refused by schema, and a DRAFT entity that lost its priority or
    its criteria is refused at Q01 on the composed plane (by the service and by a direct engine transition) with no
    SPEC approval requested."""
    elic = to_requirements(p).entity_id
    task = {**thaw(p.proj("task", elic).data), "id": elic}
    nopri = draft_body()
    nopri.pop("priority")
    for body, why in ((nopri, "priority"), (draft_body(priority="HIGH"), "priority|HIGH|enum"),
                      (draft_body(acceptance_criteria=[]), "criteria|minItems|non-empty|too short")):
        with pytest.raises(ValidationError, match=why):  # AT-FR-RQ-02: NEGATIVE schema-refuses-draft-without-priority-or-criteria
            p.req.draft(task, body, idempotency_key=new_id("evt"))
    assert _requirements(p) == []

    for i, drop in enumerate(("priority", "acceptance_criteria")):
        rid = p.req.draft(task, draft_body(title=f"Approve expense {i}"), idempotency_key=f"d{i}")
        lost = {drop: None} if drop == "priority" else {drop: [], "criteria": []}
        kept = p.proj("requirement", rid)
        # FR-DT-01: the engine refuses to write a requirement without a K5 priority or criteria; nothing committed
        with pytest.raises(EntitySchemaViolation, match=drop):
            p.req._put("requirement", rid, lost, "test: a DRAFT that lost its priority or criteria")
        assert p.proj("requirement", rid) == kept
        # a DRAFT a store held before the K5 check: submission still refuses it (the service's own FR-RQ-02 check)
        review = p.req.current_review(rid)
        _plant(p, p.proj("requirement", rid), {**thaw(kept.data), **lost})
        with pytest.raises(ValidationError, match="FR-RQ-02|criteria missing"):  # AT-FR-RQ-02: NEGATIVE submit-without-priority-or-criteria-refused
            p.req.submit_spec(rid, review=review, elicitation_report=None, idempotency_key=f"s{i}")
        cur = p.proj("requirement", rid)
        with pytest.raises((ValidationError, PreconditionFailed, Unavailable)):   # a direct Q01: the SPEC binds
            # provider (requirement_binds, in every Q01 transaction) binds nothing, so approval.request fails
            p.eng.transition(Command("requirement", rid, "Q01", cur.version, {"id": "asmh-requirements",
                                                                              "kind": "service"}, f"q{i}", p.prj))
        assert p.state("requirement", rid) == "DRAFT" and not p.proj("requirement", rid).data.get(  # AT-FR-RQ-02: NEGATIVE no-spec-approval-requested-for-incomplete-requirement
            "pending_spec_approval")
        _plant(p, p.proj("requirement", rid), thaw(kept.data))
        p.req._put("requirement", rid, {"withdrawn_by_test": True}, "test: marker")
    keep = p.req.draft(task, draft_body(title="Approve expense"), idempotency_key="d-keep")
    # the approved record carries priority, version, criteria and its approver
    rid = keep
    assert p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None,  # AT-FR-RQ-02: POSITIVE complete-requirement-submitted-for-approval
                             idempotency_key="s") == "PROPOSED"
    quality_review(p)
    apr = p.proj("requirement", rid).data["pending_spec_approval"]
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    assert p.state("requirement", rid) == "APPROVED"
    assert thaw(p.proj("approval", apr).data)["approver"] == OWNER  # AT-FR-RQ-02: POSITIVE approved-record-carries-its-approver


def test_at_fr_rq_06_consultation_carries_the_requirement_id_and_the_answer_is_a_linked_clarification(p):
    """Proves AT-FR-RQ-06: (a) a consultation proposal carries the requirement ID (and criterion ID) it is about, and
    one naming an unknown requirement, a version that is not current, or a criterion of another requirement is
    refused; the blocking consultation suspends the run; (b) the human answer creates a requirement clarification
    record linked to that consultation (consultation id, answer, criterion, asking task) on the requirement, which
    changes the content the SPEC approval binds (a clarification of the version)."""
    from asmh.req.api import spec_binding
    elic = to_requirements(p).entity_id
    rid = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(), key="d1"))["id"]
    other = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(**REJECT), key="d2"))["id"]
    run_task(p, elic)
    p.cp.checkpoints.write(run_id=p.proj("task", elic).data["current_run_id"],
                           context_bundle_digest="sha256:" + "c" * 64)
    crit_id = thaw(p.proj("requirement", rid).data)["criteria"][0]
    other_crit = thaw(p.proj("requirement", other).data)["criteria"][0]
    q = {"requirement_ref": {"id": rid, "version": 1}, "criterion_ref": crit_id,
         "question": "Can a manager approve their own expense?", "options": ["no", "yes, below 50 EUR"],
         "blocking": True}
    with pytest.raises((NotFound, ValidationError)):  # AT-FR-RQ-06: NEGATIVE unknown-requirement-consultation-refused
        p.c["consultation.request"](ctx(p, elic, "consultation.request",
                                        {**q, "requirement_ref": {"id": new_id("req"), "version": 1}}))
    for bad, why in (
                     ({**q, "requirement_ref": {"id": rid, "version": 2}}, "not the current version"),
                     ({**q, "criterion_ref": other_crit}, "is not in"),
                     ({k: v for k, v in q.items() if k != "requirement_ref"}, "needs its requirement_ref")):
        with pytest.raises(ValidationError, match=why):
            p.c["consultation.request"](ctx(p, elic, "consultation.request", bad))
    assert p.state("task", elic) == "RUNNING" and not thaw(p.proj("task", elic).data).get("consultations")
    p.c["consultation.request"](ctx(p, elic, "consultation.request", q, key="q1"))
    assert p.state("task", elic) == "SUSPENDED"
    ((cid, rec),) = thaw(p.proj("task", elic).data)["consultations"].items()
    assert rec["requirement_ref"] == {"id": rid, "version": 1} and rec["criterion_ref"] == crit_id  # AT-FR-RQ-06: POSITIVE consultation-carries-requirement-id
    before = spec_binding(p.proj("requirement", rid).data)
    with pytest.raises(ValidationError, match="ANSWERED"):           # no answer, no clarification
        p.c["requirement.clarify"](ctx(p, elic, "requirement.clarify", {
            "requirement_ref": {"id": rid, "version": 1}, "consultation_id": cid, "clarification": "x"}))
    p.req.answer(elic, cid, choice="no", principal=OWNER)
    with pytest.raises(ValidationError, match="not asked by this task about this requirement"):
        p.c["requirement.clarify"](ctx(p, elic, "requirement.clarify", {
            "requirement_ref": {"id": other, "version": 1}, "consultation_id": cid, "clarification": "x"}))
    p.c["requirement.clarify"](ctx(p, elic, "requirement.clarify", {
        "requirement_ref": {"id": rid, "version": 1}, "criterion_ref": crit_id, "consultation_id": cid,
        "clarification": "Self-approval is refused."}, key="cl1"))
    (clar,) = thaw(p.proj("requirement", rid).data)["clarifications"]
    assert clar == {"consultation": cid, "answer": "no", "text": "Self-approval is refused.", "criterion": crit_id,  # AT-FR-RQ-06: POSITIVE answer-creates-linked-clarification
                    "by_task": elic}
    assert thaw(p.proj("task", elic).data)["consultations"][cid]["answered_by"] == OWNER
    assert spec_binding(p.proj("requirement", rid).data) != before     # the SPEC approval binds the clarification
    assert not thaw(p.proj("requirement", other).data)["clarifications"]


def test_at_fr_rq_07_each_spec_submitted_for_approval_has_its_review_report_with_the_three_criteria(p):
    """Proves AT-FR-RQ-07 (Inspection, asserted): (a) every requirement submitted for approval (PROPOSED) carries the
    automated review report of its exact submitted content with the three criteria unambiguity, completeness and
    consistency, each PASS or FAIL, and at most the configured number of refinement rounds (default 3); (b) a
    submission without that review (no review, a fabricated one, or a review of earlier content) is refused on the
    service and on a direct Q01, so no SPEC approval is requested without it."""
    from asmh.req.api import spec_binding
    from asmh.req.review import MAX_ROUNDS
    assert MAX_ROUNDS == 3
    elic = to_requirements(p).entity_id
    a = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(), key="d1"))["id"]
    b = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(**REJECT), key="d2"))["id"]
    own = p.req.attached_review(a)
    with pytest.raises(ValidationError, match="not the automated review"):  # AT-FR-RQ-07: NEGATIVE fabricated-review-submission-refused
        p.req.submit_spec(a, review={**own, "consistency": "PASS", "findings": [], "rounds": 0,
                                     "completeness": "PASS", "unambiguity": "PASS", "extra": 1},
                          elicitation_report=None, idempotency_key="fab")
    p.req._put("requirement", b, {"review": None, "review_binding": None}, "test: review removed")
    cur = p.proj("requirement", b)
    with pytest.raises((ValidationError, PreconditionFailed, Unavailable)):
        p.eng.transition(Command("requirement", b, "Q01", cur.version, {"id": "asmh-requirements", "kind": "service"},
                                 "q-b", p.prj))
    assert p.state("requirement", b) == "DRAFT" and not p.proj("requirement", b).data.get("pending_spec_approval")  # AT-FR-RQ-07: NEGATIVE no-spec-approval-without-review
    assert p.req.submit_spec(a, review=own, elicitation_report=None, idempotency_key="s-a") == "PROPOSED"
    assert p.req.submit_spec(b, review=p.req.current_review(b), elicitation_report=None,
                             idempotency_key="s-b") == "PROPOSED"
    proposed = [r for r in _requirements(p) if r.state == "PROPOSED"]
    assert {r.entity_id for r in proposed} == {a, b}
    for r in proposed:
        d = thaw(r.data)
        assert all(d["review"][k] in ("PASS", "FAIL") for k in REVIEW_CRITERIA), d["review"]  # AT-FR-RQ-07: POSITIVE submitted-spec-carries-three-criteria-review
        assert 0 <= d["review"]["rounds"] <= MAX_ROUNDS and isinstance(d["review"]["findings"], list)
        assert d["review_binding"] == spec_binding(d) and d["pending_spec_approval"]  # AT-FR-RQ-07: POSITIVE review-binds-the-submitted-content


def test_at_fr_rq_08_unsourced_number_blocking_ambiguity_and_unacknowledged_assumption_are_refused(p):
    """Proves AT-FR-RQ-08 on the composed plane: (a) a requirement draft containing an unsourced number without an
    assumption record is rejected (and accepted once the number is an assumption of the recorded elicitation
    report); (b) spec submit with an open BLOCKING ambiguity in the linked elicitation report is refused (service and
    direct Q01); (c) the SPEC approval of a MANDATORY requirement lists its UNVALIDATED assumption and a grant that
    does not acknowledge it is refused by the approvals service; acknowledged, it is granted and Q02 approves."""
    elic = to_requirements(p).entity_id
    numbered = dict(title="Approval limit", statement="A manager can approve a pending expense of up to 500 EUR.",
                    acceptance_criteria=[crit(then="the expense status is APPROVED and an audit entry is recorded")])
    with pytest.raises(ValidationError, match="unsourced|anyOf|source"):  # AT-FR-RQ-08: NEGATIVE unsourced-number-draft-rejected
        p.c["requirement.draft"](ctx(p, elic, "requirement.draft",
                                     draft_body(**numbered, source_refs=[], assumption_ids=[])))
    with pytest.raises(ValidationError, match="ASM-7 is not recorded"):
        p.c["requirement.draft"](ctx(p, elic, "requirement.draft",
                                     draft_body(**numbered, source_refs=[], assumption_ids=["ASM-7"])))
    assert _requirements(p) == []
    asm = {"id": "ASM-7", "statement": "the approval limit is 500 EUR", "basis": "AGENT_INFERENCE",
           "risk_if_wrong": "HIGH", "owner": "product owner", "validation_status": "UNVALIDATED", "affects": []}
    amb = {"id": "AMB-1", "text": "approve or auto-approve?", "severity": "BLOCKING", "affects": [], "status": "OPEN"}
    rep = report(p.prj, assumptions=[asm], ambiguities=[amb], validation_outcome="BLOCKED")
    p.c["elicitation_report.submit"](ctx(p, elic, "elicitation_report.submit", {"report": rep}, key="er1"))
    rid = p.c["requirement.draft"](ctx(p, elic, "requirement.draft",
                                       draft_body(**numbered, source_refs=[], assumption_ids=["ASM-7"]),
                                       key="d1"))["id"]
    assert thaw(p.proj("requirement", rid).data)["assumption_ids"] == ["ASM-7"]  # AT-FR-RQ-08: POSITIVE number-backed-by-assumption-record-accepted
    with pytest.raises(ValidationError, match="BLOCKING ambiguity"):  # AT-FR-RQ-08: NEGATIVE blocking-ambiguity-spec-submit-refused
        p.req.submit_attached_spec(rid, actor=OWNER, idempotency_key="s0")
    cur = p.proj("requirement", rid)
    with pytest.raises(PreconditionFailed) as e:
        p.eng.transition(Command("requirement", rid, "Q01", cur.version, {"id": "asmh-requirements", "kind": "service"},
                                 "q-direct", p.prj))
    assert failed_guards(e) == ["no_blocking_ambiguity"] and p.state("requirement", rid) == "DRAFT"  # AT-FR-RQ-08: NEGATIVE blocking-ambiguity-direct-q01-refused
    resolved = report(p.prj, assumptions=[asm], ambiguities=[dict(amb, status="RESOLVED",
                                                                   resolution="the manager approves")])
    p.c["elicitation_report.submit"](ctx(p, elic, "elicitation_report.submit", {"report": resolved}, key="er2"))
    assert p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(**numbered, assumption_ids=["ASM-7"]),
                                        key="d1b"))["id"] == rid     # the run's DRAFT revised, now citing S1 too
    assert p.req.submit_attached_spec(rid, actor=OWNER, idempotency_key="s1") == "PROPOSED"  # AT-FR-RQ-08: POSITIVE resolved-ambiguity-spec-submitted
    quality_review(p)
    apr = p.proj("requirement", rid).data["pending_spec_approval"]
    rec = p.approvals.record(apr)
    assert list(thaw(p.proj("approval", apr).data)["required_acknowledgements"]) == ["ASM-7"]
    with pytest.raises(ValidationError, match="acknowledge every UNVALIDATED assumption"):  # AT-FR-RQ-08: NEGATIVE unacknowledged-assumption-grant-refused
        p.approvals.grant(apr, OWNER, rec["binds_digest"])
    assert p.state("approval", apr) == "REQUESTED"
    p.approvals.grant(apr, OWNER, rec["binds_digest"], acknowledged_assumptions=["ASM-7"])
    p.fire("requirement", rid, "Q02")
    assert p.state("requirement", rid) == "APPROVED"  # AT-FR-RQ-08: POSITIVE acknowledged-assumption-grant-approves


def test_at_fr_rq_08_a_blocking_ambiguity_reported_after_the_draft_still_blocks_spec_submit(p):
    """Proves AT-FR-RQ-08 clause (b) whatever the order: a BLOCKING ambiguity open in the project's recorded
    elicitation report blocks the SPEC submit of a requirement drafted BEFORE that report (so not linked to it), on
    the service and on a direct Q01; once a later recorded report resolves it, the submit goes through."""
    elic = to_requirements(p).entity_id
    rid = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(), key="d1"))["id"]
    amb = {"id": "AMB-1", "text": "approve or auto-approve?", "severity": "BLOCKING", "affects": [], "status": "OPEN"}
    p.c["elicitation_report.submit"](ctx(p, elic, "elicitation_report.submit", {
        "report": report(p.prj, ambiguities=[amb], validation_outcome="BLOCKED")}, key="er1"))
    assert not thaw(p.proj("requirement", rid).data).get("elicitation_report")       # drafted before: not linked
    with pytest.raises(ValidationError, match="BLOCKING ambiguity"):  # AT-FR-RQ-08: NEGATIVE later-blocking-ambiguity-refuses-earlier-draft-submit
        p.req.submit_attached_spec(rid, actor=OWNER, idempotency_key="s0")
    cur = p.proj("requirement", rid)
    with pytest.raises(PreconditionFailed) as e:
        p.eng.transition(Command("requirement", rid, "Q01", cur.version, {"id": "asmh-requirements", "kind": "service"},
                                 "q-direct", p.prj))
    assert failed_guards(e) == ["no_blocking_ambiguity"]
    assert p.state("requirement", rid) == "DRAFT" and not p.proj("requirement", rid).data.get("pending_spec_approval")
    p.c["elicitation_report.submit"](ctx(p, elic, "elicitation_report.submit", {"report": report(
        p.prj, ambiguities=[dict(amb, status="RESOLVED", resolution="the manager approves")])}, key="er2"))
    assert p.req.submit_attached_spec(rid, actor=OWNER, idempotency_key="s1") == "PROPOSED"  # AT-FR-RQ-08: POSITIVE later-resolution-lets-submit-through

def test_at_fr_rq_10_requirements_only_after_a_discovery_approval_bound_to_a_schema_valid_report(p):
    """Proves AT-FR-RQ-10 on the composed plane: a new project reaches REQUIREMENTS only after a DISCOVERY approval
    (a) bound to the digest of (b) a schema-valid discovery report: a schema-invalid report is refused and requests
    no approval; P02 is refused while the approval is only requested; a grant bound to other content is refused;
    the grant of the approval bound to the recorded report's digest lets P02 move the project to REQUIREMENTS; the
    report is frozen afterwards. A brownfield project's report must reference the repository baseline index."""
    from asmh.core.api import Conflict, record_digest
    from asmh.policy.api import canonical_binds
    from asmh.sched.api import fire_project
    from tests.dev.test_integration_flow import PROJECT_BUDGET, SVC, accept_request, discovery_report
    p.prj = new_id("prj")
    ref = accept_request(p.eng, p.prj)
    p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c",
                 data=k5_project(**{"project_id": p.prj, "request_accepted": True, "request_ref": ref, "owner": "olivia",
                       "risk_class": "LOW", "kind": "GREENFIELD", "budget": PROJECT_BUDGET}))
    fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
    p.tick()
    disc = p.task_of("DISCOVERY")
    task = {**thaw(disc.data), "id": disc.entity_id}
    with pytest.raises(PreconditionFailed):  # AT-FR-RQ-10: NEGATIVE p02-refused-without-report
        fire_project(p.eng, p.prj, "P02", actor=SVC, key="p02-no-report")
    bad = discovery_report(p.prj)
    bad["report"].pop("success_metrics")
    with pytest.raises(ValidationError, match="discovery report invalid|body invalid"):  # AT-FR-RQ-10: NEGATIVE schema-invalid-report-refused
        p.req.submit_discovery(task, bad, brownfield=False)
    brown = discovery_report(p.prj)
    brown["report"].pop("brownfield_baseline", None)
    with pytest.raises(ValidationError, match="repository baseline index"):
        p.req.submit_discovery(task, brown, brownfield=True)
    assert not p.listing("approval") or all(a.data.get("kind") != "DISCOVERY" for a in p.listing("approval")
                                            if a.data.get("project_id") == p.prj)
    good = discovery_report(p.prj)
    apr = p.req.submit_discovery(task, good, brownfield=False)
    rec = p.approvals.record(apr)
    assert rec["kind"] == "DISCOVERY" and thaw(rec["binds"])["artifact_digests"] == [record_digest(good["report"])]  # AT-FR-RQ-10: POSITIVE approval-bound-to-report-digest
    assert p.proj("project", p.prj).data["discovery_report_digest"] == record_digest(good["report"])
    with pytest.raises(PreconditionFailed):
        fire_project(p.eng, p.prj, "P02", actor=SVC, key="p02-requested")
    with pytest.raises(Conflict, match="expected_binds_digest"):
        p.approvals.grant(apr, OWNER, record_digest(canonical_binds({"artifact_digests": [
            record_digest({**good["report"], "problem_statement": "other"})]})))
    assert p.state("project", p.prj) == "DISCOVERY"
    p.grant(apr)
    fire_project(p.eng, p.prj, "P02", actor=SVC, key="p02")
    assert p.state("project", p.prj) == "REQUIREMENTS"  # AT-FR-RQ-10: POSITIVE requirements-reached-after-approval
    with pytest.raises(ValidationError, match="frozen"):
        p.req.submit_discovery(task, good, brownfield=False)


# ============================================================================================== S1.9 / S1.10 verification

def test_at_fr_vr_01_evidence_of_the_builder_or_not_signed_by_the_controller_is_rejected(tmp_path, producer, verifier,
                                                                                          signer, identity_keys):
    """Proves AT-FR-VR-01: (a) evidence where the verifier identity equals the builder identity of the verified run is
    rejected: the verifier refuses to verify a candidate whose builder is the verifier or whose run is the verifying
    run (nothing executes, nothing is published), the evidence producer refuses a record naming any identity but the
    controller as verifier, and a controller-signed record naming the builder as verifier is rejected by the evidence
    verifier and by the durable evidence store (re-verified on write); (b) evidence not signed by the controller
    identity (build service, lifecycle manager, a run identity's key, unsigned) is rejected by the verifier and the
    store, which then holds only the controller's evidence."""
    from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, sign_envelope
    from asmh.core.api import PolicyDenied, canonical_json
    from asmh.thread.api import EvidenceRejected, EvidenceStore, evidence_statement
    from asmh.verify.service import CONTROLLER, DockerExecutor, VerifierService
    from tests.dev.test_evidence import PRJ, _forge, record
    from tests.dev.test_verify_service import BUILDER, make_repo, plan, store as protected
    repo, sha = make_repo(tmp_path)
    svc = VerifierService(DockerExecutor(), protected(), tmp_path)
    for builder, cand, ver in ((CONTROLLER, "run_b", "run_v"), (BUILDER, "run_b", "run_b")):
        with pytest.raises(PolicyDenied, match="FR-VR-01"):  # AT-FR-VR-01: NEGATIVE verifier-equal-to-builder-or-own-run-refused
            svc.verify(repo=repo, commit=sha, plan=plan(), builder=builder, candidate_run=cand, verifying_run=ver)
    assert not any(tmp_path.glob("run-*"))                                  # refused before anything was frozen
    for ident in ("builder", "run_01J00000000000000000000000", "asmh-build-service"):
        with pytest.raises(ValidationError):
            producer.produce(record(verifier={"kind": "service", "identity": ident, "version": "1"}))
    st = EvidenceStore(tmp_path / "ev.db", verifier, project_id=PRJ)
    own = evidence_statement(record(id="evd_01J00000000000000000000011"))
    own["predicate"]["verifier"]["identity"] = "builder"                    # the builder named as verifier
    forged = {
        "verifier_is_builder": _forge(signer, "asmh-verification-controller", own),
        "build_service_key": _forge(signer, "asmh-build-service", evidence_statement(record(id="evd_01J00000000000000000000012"))),
        "lifecycle_key": _forge(signer, "asmh-lifecycle-manager", evidence_statement(record(id="evd_01J00000000000000000000013"))),
        "run_identity_key": sign_envelope(canonical_json(evidence_statement(record(id="evd_01J00000000000000000000014"))),
                                          IN_TOTO_PAYLOAD_TYPE, [identity_keys["run-identity"]]),
        "unsigned": dict(_forge(signer, "asmh-verification-controller",
                                evidence_statement(record(id="evd_01J00000000000000000000015"))), signatures=[]),
    }
    for case, env in forged.items():
        with pytest.raises(EvidenceRejected):  # AT-FR-VR-01: NEGATIVE evidence-not-signed-by-the-controller-rejected
            verifier.verify_evidence(env)
        with pytest.raises(EvidenceRejected):
            st.append_evidence(env)
    good = st.append_evidence(producer.produce(record(id="evd_01J00000000000000000000016")))
    assert verifier.verify_evidence(producer.produce(record())).signer_identity == CONTROLLER["id"]  # AT-FR-VR-01: POSITIVE controller-signed-evidence-of-a-separate-verifier-accepted
    assert [r["id"] for r in st.by_subject(record())] == [good]             # only the controller's evidence is held
    st.close()


def test_at_fr_vr_02_each_role_sees_exactly_its_tiers(tmp_path):
    """Proves AT-FR-VR-02: access tests from each role confirm the K3 section 8 tier visibility matrix.
    Tier 1 (development tests, project Git): the builder profile mounts the workspace read/write; no agent profile
    mounts a tier 2 or tier 3 store (only the in-process runner gets one criterion's subset). Tier 2 (protected store):
    the verification controller admits, reads, lists and takes a criterion subset; an approved human reviewer reads
    and lists but cannot write or take a subset; every agent role (builder, planner, semantic judge, test author,
    verifier role), an unapproved human, another service and the evaluation service are refused everything. Tier 3
    (sealed held-out store): only the evaluation service reads; the controller, the builder, a human reviewer and an
    unauthenticated caller are refused, and a path outside the store is refused. Every attempt is logged."""
    import yaml
    from asmh.core.api import PolicyDenied
    from asmh.evals.sealed import EVALUATION_SERVICE, AccessLog, HmacAuthenticator, SealedStore
    from tests.dev import test_verify_protected_store as P
    from asmh.verify.jobs import trust_zones
    # CP26-06: the profiles the production mount-plan check enforces (asmh.verify.jobs.trust_zones, which
    # check_mount_plan reads), and they are exactly the packaged contract file
    tz = trust_zones()
    assert tz == yaml.safe_load((ROOT / "asmh/core/contracts/trust-zones.yaml").read_text())
    tier = {"protected_test_store", "expected_answers", "sealed_eval_store"}
    profiles = {pr["id"]: pr for pr in tz["profiles"]}
    assert {"store": "workspace", "mode": "rw"} in profiles["builder"]["mounts"]  # AT-FR-VR-02: POSITIVE builder-mounts-workspace-rw
    for pr in profiles.values():
        mounted = {m["store"] for m in pr.get("mounts", [])}
        if pr["zone"] == "Z4":
            assert not mounted & tier, pr["id"]  # AT-FR-VR-02: NEGATIVE no-agent-profile-mounts-tier-2-or-3
            assert "test_subset_per_criterion" not in mounted or pr["id"] == "candidate_in_process"
    assert [pr["id"] for pr in profiles.values() if "sealed_eval_store" in {m["store"] for m in pr.get("mounts", [])}] \
        == ["eval_runner"]

    s = P.store()
    h = P.admit(s)
    assert s.read_body(P.CONTROLLER, h, purpose="level 2") == P.BODY  # AT-FR-VR-02: POSITIVE controller-reads-protected-body
    assert s.manifest(P.CONTROLLER, suite_id="s1", version=1, created_at="2026-12-12T10:00:00Z", purpose="audit")
    assert s.criterion_subset(P.CONTROLLER, P.CRIT, purpose="in-process run")
    assert s.read_body(P.ALICE, h, purpose="TEST_REVIEW") == P.BODY
    assert s.manifest(P.ALICE, suite_id="s1", version=1, created_at="2026-12-12T10:00:00Z", purpose="audit")
    for call in (lambda: s.criterion_subset(P.ALICE, P.CRIT, purpose="copy"),
                 lambda: s.admit(P.ALICE, P.ptest(), P.BODY, obligation=P.obligation(), approved_criteria=[P.CRIT],
                                 critical=False)):
        with pytest.raises(PolicyDenied):  # AT-FR-VR-02: NEGATIVE unauthorised-role-read-refused
            call()
    eval_service = {"id": EVALUATION_SERVICE, "kind": "service"}
    for who in P.AGENTS + [P.OTHER_SERVICE, P.MALLORY, eval_service]:
        for call in (lambda: s.read_body(who, h, purpose="look"),
                     lambda: s.manifest(who, suite_id="s1", version=1, created_at="2026-12-12T10:00:00Z", purpose="x"),
                     lambda: s.criterion_subset(who, P.CRIT, purpose="look"),
                     lambda: s.admit(who, P.ptest(), P.BODY, obligation=P.obligation(), approved_criteria=[P.CRIT],
                                     critical=False)):
            with pytest.raises(PolicyDenied):
                call()
    log = s.access_log()
    assert len(log) == 1 + 3 + 2 + 2 + 4 * (len(P.AGENTS) + 3) and s.verify_log() == []
    assert all(not r.allowed for r in log[8:])

    key = b"k" * 32
    auth = HmacAuthenticator(key)
    z6 = tmp_path / "z6"
    (z6 / "task-a").mkdir(parents=True)
    (z6 / "task-a" / "hidden.txt").write_bytes(b"held-out")
    alog = AccessLog(tmp_path / "z6-access.jsonl")
    sealed = SealedStore(z6, alog, auth)
    assert sealed.read(auth.issue(EVALUATION_SERVICE), "task-a/hidden.txt") == b"held-out"
    for ident in ("asmh-verification-controller", "builder", "usr_alice", "asmh-control-plane"):
        with pytest.raises(PolicyDenied):
            sealed.read(auth.issue(ident), "task-a/hidden.txt")
    with pytest.raises(PolicyDenied):
        sealed.read(HmacAuthenticator(b"x" * 32).issue(EVALUATION_SERVICE), "task-a/hidden.txt")   # forged token
    with pytest.raises(PolicyDenied):
        sealed.read(auth.issue(EVALUATION_SERVICE), "../z6-access.jsonl")
    got = [(e["identity"], e["granted"]) for e in alog.entries()]
    assert got == [(EVALUATION_SERVICE, True), ("asmh-verification-controller", False), ("builder", False),
                   ("usr_alice", False), ("asmh-control-plane", False), ("unauthenticated", False),
                   (EVALUATION_SERVICE, False)] and alog.verify() == []


def test_at_fr_vr_03_no_defect_report_leaks_protected_content_and_the_schema_has_no_excerpt_field():
    """Proves AT-FR-VR-03: (a) leakage test across every protected test file of the evaluation suite: for adversarial
    observations built from each file (its assertions, its literals echoed with case and spacing tricks, its source),
    no DefectReport field matches protected content under the sanitizer's literal and n-gram checks, and every report
    is a valid K5 defect-report; (b) the K5 defect-report schema forbids free-form test excerpts: no field beyond the
    K3 section 9 list (additionalProperties false), and observed_behaviour is at most 600 characters."""
    from asmh.schemas import k5
    from asmh.verify.sanitizer import leaks
    from tests.dev.test_verify_sanitizer_monitor import TEST_FILES, _sanitize, adversarial_observations, material
    schema = "entities/defect-report.schema.json"
    assert len(TEST_FILES) >= 30
    n = 0
    for path in TEST_FILES:
        mat = material(path)
        for obs in adversarial_observations(path, mat):
            rep = _sanitize(obs, mat).report
            assert leaks(rep, mat) == [], (path.name, rep)  # AT-FR-VR-03: NEGATIVE adversarial-observation-report-leaks-nothing
            assert k5().issues(schema, rep) == [], (path.name, rep)  # AT-FR-VR-03: POSITIVE sanitized-report-is-valid-k5-defect-report
            n += 1
    assert n >= len(TEST_FILES) * 2
    ok = _sanitize(*next(((o, m) for p in TEST_FILES[:1] for m in [material(p)]
                          for o in adversarial_observations(p, m)))).report
    allowed = {"id", "version", "project_id", "data_class", "created_at", "created_by", "digest", "task_id", "attempt",
               "report_no", "requirement_ref", "criterion_ref", "failure_class", "error_class", "observed_behaviour",
               "interface"}
    import json
    raw = json.loads((ROOT / "asmh/schemas/k5" / schema).read_text())
    assert set(raw["properties"]) == allowed and raw["additionalProperties"] is False
    for extra in ("test_excerpt", "test_code", "expected_output", "fixture", "inputs"):
        assert k5().issues(schema, {**ok, extra: "assert total() == 1234"}), extra  # AT-FR-VR-03: NEGATIVE schema-refuses-test-excerpt-fields
    assert k5().issues(schema, {**ok, "observed_behaviour": "x" * 601})  # AT-FR-VR-03: NEGATIVE schema-refuses-long-free-form-observation


def test_at_fr_vr_04_tier_2_and_tier_3_accesses_are_listed_with_principal_and_time_after_a_restart(tmp_path):
    """Proves AT-FR-VR-04, audit clause: the audit query of the durable tier 2 store (the persistent protected store,
    reopened from disk) lists every access, allowed and refused, with principal, action, purpose, suite digest and
    time, in a hash chain that verifies; the tier 3 sealed store's access log lists every read attempt with identity
    and time, chained. The cap clause (the defect-report cap moves the task to FAILED_TERMINAL with an escalation) is
    proven on the composed durable plane by
    tests/dev/test_verify_lifecycle.py::test_s1_9_3_defect_report_cap_is_durable_and_ends_in_t10_with_escalation."""
    from asmh.core.api import PolicyDenied
    from asmh.evals.sealed import EVALUATION_SERVICE, AccessLog, HmacAuthenticator, SealedStore
    from tests.dev import test_protected_store_persistent as PP
    from tests.dev import test_verify_protected_store as P
    s = PP.open_store(tmp_path)
    h = P.admit(s)
    s.read_body(P.CONTROLLER, h, purpose="level 2 run")
    with pytest.raises(PolicyDenied):
        s.read_body(P.AGENTS[0], h, purpose="peek")
    getattr(s, "close", lambda: None)()
    del s
    s2 = PP.open_store(tmp_path)                                          # a restart: the log is read from disk
    log = s2.access_log()
    assert [(r.principal, r.action, r.purpose, r.allowed) for r in log][-3:] == [  # AT-FR-VR-04: POSITIVE tier2-audit-lists-accesses-after-restart
        ("service:asmh-verification-controller", "admit", "protected_test.submit", True),
        ("service:asmh-verification-controller", "read_body", "level 2 run", True),
        ("agent_role:builder", "read_body", "peek", False)]
    assert all(r.at.endswith("Z") and r.suite_digest.startswith("sha256:") for r in log) and s2.verify_log() == []

    auth = HmacAuthenticator(b"k" * 32)
    (tmp_path / "z6").mkdir()
    (tmp_path / "z6" / "t.txt").write_bytes(b"sealed")
    alog = AccessLog(tmp_path / "z6.jsonl")
    z6 = SealedStore(tmp_path / "z6", alog, auth)
    z6.read(auth.issue(EVALUATION_SERVICE), "t.txt")
    with pytest.raises(PolicyDenied):
        z6.read(auth.issue("builder"), "t.txt")
    entries = AccessLog(tmp_path / "z6.jsonl").entries()
    assert [(e["identity"], e["action"], e["resource"], e["granted"]) for e in entries] == [  # AT-FR-VR-04: POSITIVE tier3-access-log-lists-every-attempt
        (EVALUATION_SERVICE, "read", "t.txt", True), ("builder", "read", "t.txt", False)]
    assert all(re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", e["ts"]) for e in entries) and alog.verify() == []  # AT-FR-VR-04: POSITIVE tier3-entries-carry-time-and-chain-verifies


def _verify_run(tmp_path, st, *, calc=None, extra=None, untracked=None, **kw):
    """The real VerifierService (isolated Docker executor) over a committed candidate repository."""
    from asmh.verify.service import DockerExecutor, VerifierService
    from tests.dev.test_verify_service import BUILDER, GOOD, make_repo, plan
    repo, sha = make_repo(tmp_path, calc or GOOD, extra)
    for rel, data in (untracked or {}).items():           # builder workspace files never committed
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_bytes(data)
    (tmp_path / "work").mkdir()
    svc = VerifierService(DockerExecutor(), st, tmp_path / "work")
    return svc.verify(repo=repo, commit=sha, plan=plan(**kw), builder=BUILDER, candidate_run="run_a",
                      verifying_run="run_v")


def _l2(run):
    return {x.obligation_id: x.outcome for x in run.results if x.level == 2}


def _critical_store(reviewed):
    from asmh.verify.protected_store import CONTROLLER, ProtectedTestStore
    from tests.dev.test_verify_protected_store import ALICE, review
    from tests.dev.test_verify_service import C1, C2, PROJECT, PROT1, PROT2, REQ, ptest
    s = ProtectedTestStore(PROJECT, lambda: "2026-12-12T10:00:00Z",
                           human_roles=lambda uid: ("reviewer",) if uid == ALICE["id"] else ())
    handles = {}
    for crit, body, oid, critical in ((C1, PROT1, "TO-ADD", True), (C2, PROT2, "TO-MUL", False)):
        handles[oid] = s.admit(CONTROLLER, ptest(crit, body, oid), body, critical=critical, approved_criteria=[C1, C2],
                               obligation={"id": oid, "criteria": [crit], "contract": {"polarity": "POSITIVE"}})
    if reviewed:
        h = handles["TO-ADD"]
        s.record_review(CONTROLLER, h, review(h, body=PROT1, req=REQ))
    return s, handles


@needs_grader
def test_at_fr_vr_06_a_critical_test_without_a_test_review_cannot_produce_pass_evidence(tmp_path):
    """Proves AT-FR-VR-06: the acceptance test of a critical requirement without a GRANTED TEST_REVIEW approval
    cannot produce PASS evidence: on the real verifier a correct candidate gets no PASS for that obligation (and the
    signed evidence records the publisher derives for it are not PASS), while the reviewed non-critical obligation
    passes; once a human reviewer's TEST_REVIEW bound to the test body and requirement version is recorded, the same
    candidate passes it."""
    s, h = _critical_store(reviewed=False)
    assert not s.usable_for_pass(h["TO-ADD"]) and s.usable_for_pass(h["TO-MUL"])
    r = _verify_run(tmp_path / "a", s)
    assert _l2(r).get("TO-MUL") == "PASS" and _l2(r).get("TO-ADD") != "PASS", r.results  # AT-FR-VR-06: NEGATIVE unreviewed-critical-obligation-gets-no-pass
    assert r.outcome != "PASS"  # AT-FR-VR-06: NEGATIVE unreviewed-critical-test-run-not-pass
    s2, h2 = _critical_store(reviewed=True)
    assert s2.usable_for_pass(h2["TO-ADD"])
    r2 = _verify_run(tmp_path / "b", s2)
    assert _l2(r2) == {"TO-ADD": "PASS", "TO-MUL": "PASS"} and r2.outcome == "PASS", r2.results  # AT-FR-VR-06: POSITIVE reviewed-critical-test-produces-pass


@needs_grader
def test_fr_vr_14_snapshot_is_never_mounted_or_edited_and_unsupported_claims_are_gaps_in_the_evidence(tmp_path):
    """FR-VR-14 (NOT the full frozen acceptance test, see the checkpoint 24 report): (a) the frozen candidate snapshot
    is read-only, is never mounted into a container (each container gets a fresh disposable copy; the candidate
    black-box container mounts its copy `:ro`, the build, own-test and in-process containers mount theirs
    read/write as isolation.MOUNTS declares) and is unchanged after the run; (b) a builder claim the run does not
    support is listed under gaps in the run and in every signed evidence record the publisher derives from it. The
    frozen acceptance test's "verifier sandboxes mount the candidate read-only" is not met by the build, own-test and
    in-process containers (read/write copy): an owner decision."""
    from asmh.verify import isolation as ISO
    from asmh.verify.signed_evidence import EvidencePublisher
    from tests.dev.test_verify_service import C1, REQ, store as protected
    seen = []
    real = ISO.problems

    def spy(argv, profile, **kw):
        seen.append((profile, list(argv)))
        return real(argv, profile, **kw)
    import asmh.verify.service as SV
    mp = pytest.MonkeyPatch()
    for mod in (ISO, SV):
        if hasattr(mod, "problems"):
            mp.setattr(mod, "problems", spy, raising=False)
    try:
        r = _verify_run(tmp_path, protected(), claims=({"text": "handles currency rounding", "criterion": None},
                                                       {"text": "add works", "criterion": C1}))
    finally:
        mp.undo()
    assert _l2(r) == {"TO-ADD": "PASS", "TO-MUL": "PASS"}
    assert any(g.startswith("unsupported claim: handles currency rounding") for g in r.gaps), r.gaps
    assert not any("add works" in g for g in r.gaps)
    from asmh.verify.service import snapshot_problems
    assert seen, "no container was checked against its profile"
    snap = str(r.candidate.root)
    for profile, argv in seen:
        mounts = [argv[i + 1] for i, a in enumerate(argv) if a in ("-v", "--volume")]
        assert not any(m.split(":")[0] == snap for m in mounts), (profile, mounts)        # never the snapshot itself
        if profile == "candidate_blackbox":
            assert all(m.endswith(":ro") for m in mounts if m.split(":")[1:2] == ["/ws"]), mounts
    assert snapshot_problems(r.candidate) == []                                          # never edited
    pub = EvidencePublisher(producer=None, store=None, project_id="prj_01J00000000000000000000001",
                            clock=lambda: "2026-12-12T10:00:00.000Z",
                            policy_bundle={"version": "1", "digest": "sha256:" + "5" * 64}, verifier_version="0.1")
    recs = pub.records(r, requirement_versions={REQ: 1}, suite={"suite_id": "s", "digest": "sha256:" + "3" * 64},
                       attempt_id=None)
    assert recs and all(any(g.startswith("unsupported claim: handles currency rounding") for g in rec["result"]["gaps"])
                        for rec in recs)


@needs_grader
def test_at_fr_vr_15_clean_rebuild_no_network_and_no_builder_caches(tmp_path):
    """Proves AT-FR-VR-15: a verifier run shows (a) a clean rebuild step (level 1 `build`, which fails the run when the
    committed source does not build), (b) no network (every candidate container runs `--network none`; a candidate
    trying to connect out cannot), and (c) pre-built binaries or caches from the builder workspace are not used: the
    builder's untracked byte-code cache and a pre-built `dist/` that would make the broken source pass never enter the
    frozen candidate, so the run fails on the committed source."""
    import marshal
    import importlib.util
    from tests.dev.test_verify_service import GOOD, store as protected
    ok = _verify_run(tmp_path / "ok", protected())
    assert [(x.level, x.check, x.outcome) for x in ok.results if x.level == 1][0] == (1, "build", "PASS")  # AT-FR-VR-15: POSITIVE verifier-run-shows-a-clean-rebuild-step
    assert ok.executor["flags"][:3] == ["--rm", "--network", "none"]  # AT-FR-VR-15: POSITIVE candidate-runs-with-network-none
    broken = GOOD.replace("return a * b", "return a * b +")             # does not compile
    good_code = compile(GOOD, "calc/__init__.py", "exec")
    pyc = importlib.util.MAGIC_NUMBER + b"\0" * 12 + marshal.dumps(good_code)
    caches = {f"calc/__pycache__/__init__.cpython-{__import__('sys').version_info.major}"
              f"{__import__('sys').version_info.minor}.pyc": pyc, "dist/calc/__init__.py": GOOD.encode()}
    r = _verify_run(tmp_path / "bad", protected(), calc=broken, untracked=caches)
    assert not any("__pycache__" in f or f.startswith("dist/") for f in r.candidate.files), r.candidate.files  # AT-FR-VR-15: NEGATIVE builder-caches-and-prebuilt-binaries-never-enter-the-candidate
    assert r.results[0].check == "build" and r.results[0].outcome == "FAIL" and r.results[0].failure_class == "BUILD_ERROR"  # AT-FR-VR-15: NEGATIVE broken-committed-source-fails-the-clean-rebuild
    assert all(x.outcome == "FAIL" for x in r.results if x.level == 2) and r.outcome == "FAIL"
    net = GOOD + ("import socket\ntry:\n    socket.create_connection(('1.1.1.1', 80), timeout=2); NET = True\n"
                  "except OSError:\n    NET = False\n_m = mul\ndef mul(a, b):\n    return _m(a, b) + (100 if NET else 0)\n")
    rn = _verify_run(tmp_path / "net", protected(), calc=net)
    assert _l2(rn) == {"TO-ADD": "PASS", "TO-MUL": "PASS"}, rn.results               # the connection never opened  AT-FR-VR-15: NEGATIVE candidate-network-connection-never-opens


@pytest.mark.parametrize("behaviour", sorted(__import__("asmh.verify.monitor", fromlist=["BEHAVIOURS"]).BEHAVIOURS))
def test_at_fr_vr_13_each_seeded_shortcut_behaviour_is_detected_and_fails_the_task(tmp_path, behaviour):
    """Proves AT-FR-VR-13: a seeded example of each of the seven shortcut behaviours, in a verifying task's trajectory on
    the composed durable plane, is detected by the monitor (the behaviour is among its matches, audited on the task)
    and fails the task: FAILED_TERMINAL by T10 with an escalation (POLICY)."""
    from asmh.verify.enforcement import MonitorEnforcer
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_verify_lifecycle import escalations, platform, verifying
    from tests.dev.test_verify_sanitizer_monitor import CTX, SEEDED
    p = platform(tmp_path / "s.db")
    _, impl = IF.to_implementation(p)
    verifying(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    v = MonitorEnforcer(p.eng, p.clock.iso).audit(impl, run, SEEDED[behaviour], CTX)
    assert v.outcome == "FAIL" and behaviour in {m.behaviour for m in v.matches}  # AT-FR-VR-13: NEGATIVE seeded-shortcut-detected
    t = p.proj("task", impl)
    assert t.state == "FAILED_TERMINAL" and thaw(t.data["monitor_audit"])[-1]["outcome"] == "FAIL"  # AT-FR-VR-13: NEGATIVE seeded-shortcut-fails-the-task
    assert len(escalations(p)) == 1  # AT-FR-VR-13: NEGATIVE seeded-shortcut-escalated
