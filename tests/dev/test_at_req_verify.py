"""Checkpoint 24: frozen acceptance tests (design/baseline/09-acceptance-tests.md) of the S1.7 requirements / spec
sign-off and S1.9 / S1.10 verification epics, each proven on the composed control plane (asmh.sched.composition
ControlPlane through tests.dev.test_integration_flow.Platform, memory and durable SQLite stores) or on the real
verification components. Each test names the AT it proves and the clauses it asserts; an AT that an existing test
already proves is named in that test instead (see the checkpoint 24 report)."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from asmh.core.api import Command, NotFound, PreconditionFailed, Unavailable, ValidationError, new_id, thaw
from asmh.req.api import lint_criterion
from tests.dev.test_integration_flow import OWNER, crit, failed_guards, quality_review, run_task, to_requirements
from tests.dev.test_integration_flow import store  # noqa: F401 (memory/sqlite store fixture)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_req_proposals import ctx, draft_body, p, report  # noqa: F401 (composed plane fixture)

ROOT = Path(__file__).resolve().parents[2]
CRITERION_ID = re.compile(r"^req_[0-9A-Z]{26}\.AC[1-9][0-9]*$")
REVIEW_CRITERIA = ("unambiguity", "completeness", "consistency")
REJECT = dict(title="Reject expense", statement="A manager can reject a pending expense of a direct report.",
              acceptance_criteria=[{"given": "a manager with a pending expense of 120 EUR", "when": "the manager rejects it",
                                    "then": "the expense status is REJECTED and an audit entry is recorded"}])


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
        assert lint_criterion(c) == [], (f, cid, lint_criterion(c))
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
    assert d["criteria"] == [f"{rid}.AC1", f"{rid}.AC2"] and all(CRITERION_ID.match(c) for c in d["criteria"])
    assert [c["id"] for c in d["acceptance_criteria"]] == d["criteria"] and not d["lint_errors"]
    assert all(lint_criterion({k: c[k] for k in ("given", "when", "then")}) == [] for c in d["acceptance_criteria"])
    before = len(_requirements(p))
    for bad, why in (({"given": "a user", "when": "they open the page", "then": "it is user-friendly"}, "vague"),
                     ({"given": "a pending expense", "when": "the manager approves it", "then": "it works"},
                      "observable outcome")):
        with pytest.raises(ValidationError, match=why):
            p.c["requirement.draft"](ctx(p, elic, "requirement.draft",
                                         draft_body(title="Other", acceptance_criteria=[crit(), bad])))
    assert len(_requirements(p)) == before                                 # nothing recorded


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
        with pytest.raises(ValidationError, match=why):
            p.req.draft(task, body, idempotency_key=new_id("evt"))
    assert _requirements(p) == []

    for i, drop in enumerate(("priority", "acceptance_criteria")):
        rid = p.req.draft(task, draft_body(title=f"Approve expense {i}"), idempotency_key=f"d{i}")
        p.req._put("requirement", rid, {drop: None} if drop == "priority" else {drop: [], "criteria": []},
                   "test: a DRAFT that lost its priority or criteria")
        with pytest.raises(ValidationError, match="FR-RQ-02|criteria missing"):
            p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None,
                              idempotency_key=f"s{i}")
        cur = p.proj("requirement", rid)
        with pytest.raises((ValidationError, PreconditionFailed, Unavailable)):   # a direct Q01: the SPEC binds
            # provider (requirement_binds, in every Q01 transaction) binds nothing, so approval.request fails
            p.eng.transition(Command("requirement", rid, "Q01", cur.version, {"id": "asmh-requirements",
                                                                              "kind": "service"}, f"q{i}", p.prj))
        assert p.state("requirement", rid) == "DRAFT" and not p.proj("requirement", rid).data.get(
            "pending_spec_approval")
        p.req._put("requirement", rid, {"withdrawn_by_test": True}, "test: marker")
    keep = p.req.draft(task, draft_body(title="Approve expense"), idempotency_key="d-keep")
    # the approved record carries priority, version, criteria and its approver
    rid = keep
    assert p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None,
                             idempotency_key="s") == "PROPOSED"
    quality_review(p)
    apr = p.proj("requirement", rid).data["pending_spec_approval"]
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    assert p.state("requirement", rid) == "APPROVED"
    assert thaw(p.proj("approval", apr).data)["approver"] == OWNER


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
    with pytest.raises((NotFound, ValidationError)):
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
    assert rec["requirement_ref"] == {"id": rid, "version": 1} and rec["criterion_ref"] == crit_id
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
    assert clar == {"consultation": cid, "answer": "no", "text": "Self-approval is refused.", "criterion": crit_id,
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
    with pytest.raises(ValidationError, match="not the automated review"):
        p.req.submit_spec(a, review={**own, "consistency": "PASS", "findings": [], "rounds": 0,
                                     "completeness": "PASS", "unambiguity": "PASS", "extra": 1},
                          elicitation_report=None, idempotency_key="fab")
    p.req._put("requirement", b, {"review": None, "review_binding": None}, "test: review removed")
    cur = p.proj("requirement", b)
    with pytest.raises((ValidationError, PreconditionFailed, Unavailable)):
        p.eng.transition(Command("requirement", b, "Q01", cur.version, {"id": "asmh-requirements", "kind": "service"},
                                 "q-b", p.prj))
    assert p.state("requirement", b) == "DRAFT" and not p.proj("requirement", b).data.get("pending_spec_approval")
    assert p.req.submit_spec(a, review=own, elicitation_report=None, idempotency_key="s-a") == "PROPOSED"
    assert p.req.submit_spec(b, review=p.req.current_review(b), elicitation_report=None,
                             idempotency_key="s-b") == "PROPOSED"
    proposed = [r for r in _requirements(p) if r.state == "PROPOSED"]
    assert {r.entity_id for r in proposed} == {a, b}
    for r in proposed:
        d = thaw(r.data)
        assert all(d["review"][k] in ("PASS", "FAIL") for k in REVIEW_CRITERIA), d["review"]
        assert 0 <= d["review"]["rounds"] <= MAX_ROUNDS and isinstance(d["review"]["findings"], list)
        assert d["review_binding"] == spec_binding(d) and d["pending_spec_approval"]


def test_at_fr_rq_08_unsourced_number_blocking_ambiguity_and_unacknowledged_assumption_are_refused(p):
    """Proves AT-FR-RQ-08 on the composed plane: (a) a requirement draft containing an unsourced number without an
    assumption record is rejected (and accepted once the number is an assumption of the recorded elicitation
    report); (b) spec submit with an open BLOCKING ambiguity in the linked elicitation report is refused (service and
    direct Q01); (c) the SPEC approval of a MANDATORY requirement lists its UNVALIDATED assumption and a grant that
    does not acknowledge it is refused by the approvals service; acknowledged, it is granted and Q02 approves."""
    elic = to_requirements(p).entity_id
    numbered = dict(title="Approval limit", statement="A manager can approve a pending expense of up to 500 EUR.",
                    acceptance_criteria=[crit(then="the expense status is APPROVED and an audit entry is recorded")])
    with pytest.raises(ValidationError, match="unsourced|anyOf|source"):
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
    assert thaw(p.proj("requirement", rid).data)["assumption_ids"] == ["ASM-7"]
    with pytest.raises(ValidationError, match="BLOCKING ambiguity"):
        p.req.submit_attached_spec(rid, actor=OWNER, idempotency_key="s0")
    cur = p.proj("requirement", rid)
    with pytest.raises(PreconditionFailed) as e:
        p.eng.transition(Command("requirement", rid, "Q01", cur.version, {"id": "asmh-requirements", "kind": "service"},
                                 "q-direct", p.prj))
    assert failed_guards(e) == ["no_blocking_ambiguity"] and p.state("requirement", rid) == "DRAFT"
    resolved = report(p.prj, assumptions=[asm], ambiguities=[dict(amb, status="RESOLVED",
                                                                   resolution="the manager approves")])
    p.c["elicitation_report.submit"](ctx(p, elic, "elicitation_report.submit", {"report": resolved}, key="er2"))
    assert p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(**numbered, assumption_ids=["ASM-7"]),
                                        key="d1b"))["id"] == rid     # the run's DRAFT revised, now citing S1 too
    assert p.req.submit_attached_spec(rid, actor=OWNER, idempotency_key="s1") == "PROPOSED"
    quality_review(p)
    apr = p.proj("requirement", rid).data["pending_spec_approval"]
    rec = p.approvals.record(apr)
    assert list(thaw(p.proj("approval", apr).data)["required_acknowledgements"]) == ["ASM-7"]
    with pytest.raises(ValidationError, match="acknowledge every UNVALIDATED assumption"):
        p.approvals.grant(apr, OWNER, rec["binds_digest"])
    assert p.state("approval", apr) == "REQUESTED"
    p.approvals.grant(apr, OWNER, rec["binds_digest"], acknowledged_assumptions=["ASM-7"])
    p.fire("requirement", rid, "Q02")
    assert p.state("requirement", rid) == "APPROVED"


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
    with pytest.raises(ValidationError, match="BLOCKING ambiguity"):
        p.req.submit_attached_spec(rid, actor=OWNER, idempotency_key="s0")
    cur = p.proj("requirement", rid)
    with pytest.raises(PreconditionFailed) as e:
        p.eng.transition(Command("requirement", rid, "Q01", cur.version, {"id": "asmh-requirements", "kind": "service"},
                                 "q-direct", p.prj))
    assert failed_guards(e) == ["no_blocking_ambiguity"]
    assert p.state("requirement", rid) == "DRAFT" and not p.proj("requirement", rid).data.get("pending_spec_approval")
    p.c["elicitation_report.submit"](ctx(p, elic, "elicitation_report.submit", {"report": report(
        p.prj, ambiguities=[dict(amb, status="RESOLVED", resolution="the manager approves")])}, key="er2"))
    assert p.req.submit_attached_spec(rid, actor=OWNER, idempotency_key="s1") == "PROPOSED"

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
                 data={"project_id": p.prj, "request_accepted": True, "request_ref": ref, "owner": "olivia",
                       "risk_class": "LOW", "kind": "GREENFIELD", "budget": PROJECT_BUDGET})
    fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
    p.tick()
    disc = p.task_of("DISCOVERY")
    task = {**thaw(disc.data), "id": disc.entity_id}
    with pytest.raises(PreconditionFailed):
        fire_project(p.eng, p.prj, "P02", actor=SVC, key="p02-no-report")
    bad = discovery_report(p.prj)
    bad["report"].pop("success_metrics")
    with pytest.raises(ValidationError, match="discovery report invalid|body invalid"):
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
    assert rec["kind"] == "DISCOVERY" and thaw(rec["binds"])["artifact_digests"] == [record_digest(good["report"])]
    assert p.proj("project", p.prj).data["discovery_report_digest"] == record_digest(good["report"])
    with pytest.raises(PreconditionFailed):
        fire_project(p.eng, p.prj, "P02", actor=SVC, key="p02-requested")
    with pytest.raises(Conflict, match="expected_binds_digest"):
        p.approvals.grant(apr, OWNER, record_digest(canonical_binds({"artifact_digests": [
            record_digest({**good["report"], "problem_statement": "other"})]})))
    assert p.state("project", p.prj) == "DISCOVERY"
    p.grant(apr)
    fire_project(p.eng, p.prj, "P02", actor=SVC, key="p02")
    assert p.state("project", p.prj) == "REQUIREMENTS"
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
        with pytest.raises(PolicyDenied, match="FR-VR-01"):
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
        with pytest.raises(EvidenceRejected):
            verifier.verify_evidence(env)
        with pytest.raises(EvidenceRejected):
            st.append_evidence(env)
    good = st.append_evidence(producer.produce(record(id="evd_01J00000000000000000000016")))
    assert verifier.verify_evidence(producer.produce(record())).signer_identity == CONTROLLER["id"]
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
    tz = yaml.safe_load((ROOT / "asmh/core/contracts/trust-zones.yaml").read_text())
    tier = {"protected_test_store", "expected_answers", "sealed_eval_store"}
    profiles = {pr["id"]: pr for pr in tz["profiles"]}
    assert {"store": "workspace", "mode": "rw"} in profiles["builder"]["mounts"]
    for pr in profiles.values():
        mounted = {m["store"] for m in pr.get("mounts", [])}
        if pr["zone"] == "Z4":
            assert not mounted & tier, pr["id"]
            assert "test_subset_per_criterion" not in mounted or pr["id"] == "candidate_in_process"
    assert [pr["id"] for pr in profiles.values() if "sealed_eval_store" in {m["store"] for m in pr.get("mounts", [])}] \
        == ["eval_runner"]

    s = P.store()
    h = P.admit(s)
    assert s.read_body(P.CONTROLLER, h, purpose="level 2") == P.BODY
    assert s.manifest(P.CONTROLLER, suite_id="s1", version=1, created_at="2026-12-12T10:00:00Z", purpose="audit")
    assert s.criterion_subset(P.CONTROLLER, P.CRIT, purpose="in-process run")
    assert s.read_body(P.ALICE, h, purpose="TEST_REVIEW") == P.BODY
    assert s.manifest(P.ALICE, suite_id="s1", version=1, created_at="2026-12-12T10:00:00Z", purpose="audit")
    for call in (lambda: s.criterion_subset(P.ALICE, P.CRIT, purpose="copy"),
                 lambda: s.admit(P.ALICE, P.ptest(), P.BODY, obligation=P.obligation(), approved_criteria=[P.CRIT],
                                 critical=False)):
        with pytest.raises(PolicyDenied):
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
            assert leaks(rep, mat) == [], (path.name, rep)
            assert k5().issues(schema, rep) == [], (path.name, rep)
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
        assert k5().issues(schema, {**ok, extra: "assert total() == 1234"}), extra
    assert k5().issues(schema, {**ok, "observed_behaviour": "x" * 601})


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
    assert [(r.principal, r.action, r.purpose, r.allowed) for r in log][-3:] == [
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
    assert [(e["identity"], e["action"], e["resource"], e["granted"]) for e in entries] == [
        (EVALUATION_SERVICE, "read", "t.txt", True), ("builder", "read", "t.txt", False)]
    assert all(re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", e["ts"]) for e in entries) and alog.verify() == []
