"""Checkpoint 24 round 3 (S1.9.8, FR-VR-17): rubric scoring composed into the production plane.

Open integration items of S1.9.8, now composed:
* "HeldEvidence filled from B's EvidenceStore (current, signed, controller-observed records) instead of the in-memory
  holder": ControlPlane.rubric_scorer(project) is a RubricScorer over StoreHeldEvidence(B's signed evidence store of the
  project, the versions in force now); an evd_ citation resolves only to a record that store holds and re-verifies.
* "rubric_score.submit proposal routed to RubricScorer.submit": ControlPlane.proposal_pipeline passes scorer_of and
  judge_job_of to D's committers by default; the judge job, rubric and judge configuration come from the
  VERIFICATION_JOB the controller ordered (ControlPlane.judge_job_of), never from the score.
* "human_review_decide through the API with B's role records": K4 POST .../verification-jobs/{id}:human-decision
  (frozen openapi.yaml; the API's `verification` component is ControlPlane.verification_decision) -> RubricScorer.human_decide
  (roles from the plane's directory: qa, reviewer or owner; separation of duties) -> C's record_scope_review for a
  derivation_scope job (PASS: Q06 approves the child; FAIL: Q01 + a SPEC approval).
OWNER: the derivation_scope rubric ITEMS are an owner decision. ControlPlane.rubric_of is the hook; without it every
rubric_score.submit is refused naming that decision (proven below). The rubric used here is test data supplied through
the hook, not a proposal for the owner's items. RELEASE-BOUND: "fails the gate" of a release (CR draft
candidates/integration/cp23-CR-DRAFT-D-release-bound-gate-items.md); the phase 1 consequence of a failed mandatory item
(the score's outcome FAIL, no human can pass it, the derived child is not approved) is proven here.

TRUST ANCHORS: the judge job (subject, family, criteria, inputs, involved principals) is read from the committed task the
verification controller created (created_by the controller, ASSURANCE_ORDER, review_order) and the committed subject
requirement; the rubric from the owner hook; evd_ evidence from B's signed store (signature re-verified on read, status
derived from the versions in force); human roles from the plane's directory (never the token's claim alone). Probes:
ABSENT (no rubric composed: refused; an evd_ id the store does not hold: the item is reset), EMPTY (a positive score
with no evidence: refused by the K5 schema), ALTERED WITH ITS METADATA (a job input cited with another digest: reset),
OLDER COPY (a decision replayed: one decision, the requirement changed once), ALTERNATE PATH (the decision under another
project's path: 404; an agent or a human without a review role: 403; the subject's author cannot decide)."""
from __future__ import annotations

import pytest

from asmh.core.api import Command, PreconditionFailed, SqliteStateStore, new_id, thaw
from asmh.policy.api import HumanToken
from asmh.req.api import spec_binding
from asmh.verify.api import ReviewJobService, rubric_digest
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_requirements_composed import body, design_task

ALL = frozenset({"owner", "reviewer", "qa", "product_owner"})
RUBRIC_ID, CALIBRATION_ID = new_id("art"), new_id("art")
BUDGET = {"tokens": 1000, "cost_usd": 0.1, "wall_seconds": 600}


def rubric(project_id):
    """Test data through the OWNER hook (the real derivation_scope items are the owner's decision): one mandatory item and
    two heavier optional items, each citing a job input the controller supplies (CODE_REF) or controller-held evidence."""
    bands = [{"min": 0, "max": 3, "meaning": "FAIL"}, {"min": 4, "max": 6, "meaning": "PARTIAL"},
             {"min": 7, "max": 10, "meaning": "PASS"}]
    return {"artifact_type": "VerificationRubric", "schema_version": "1.0.0-draft.3", "project_id": project_id,
            "version": 1, "created_at": "2026-12-18T00:00:00Z",
            "produced_by": {"principal": {"id": "olivia", "kind": "human"}}, "rubric_id": RUBRIC_ID,
            "family": "derivation_scope", "requirement_versions": [{"id": "req_01J00000000000000000000001", "version": 1}],
            "items": [{"id": "RB-SCOPE", "text": "every child criterion is implied by a cited parent criterion",
                       "mandatory": True, "weight": 1, "evidence_required": ["CODE_REF", "TEST_RESULT"], "bands": bands},
                      {"id": "RB-WORDING", "text": "the child is worded testably", "mandatory": False, "weight": 5,
                       "evidence_required": ["CODE_REF"], "bands": bands},
                      {"id": "RB-TRACE", "text": "the criterion trace is complete", "mandatory": False, "weight": 5,
                       "evidence_required": ["CODE_REF"], "bands": bands}],
            "pass_threshold": 0.5,
            "judge": {"model": {"provider": "anthropic", "model_id": "claude-opus-5-5", "model_version": "1"},
                      "prompt_digest": "sha256:" + "a" * 64,
                      "calibration_report": {"artifact_id": CALIBRATION_ID, "digest": "sha256:" + "b" * 64}}}


@pytest.fixture
def plane(tmp_path, producer, verifier, base_registry):  # noqa: F811
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    store = SqliteStateStore(tmp_path / "plane.db")
    p = IF.Platform(store, evidence=ev, policy_engine=IF._policy_engine(base_registry, store),
                    rubric_of=lambda pid, family: rubric(pid) if family == "derivation_scope" else None)
    # D's ReviewJobService as the plane composes it with a review budget (Platform records orders by default)
    p.req.jobs = ReviewJobService(p.eng, p.clock.iso, BUDGET)
    parent, task = design_task(p)
    yield p, parent, task
    store.close()
    ev.close()


def _child(p, parent, task, n):
    pc = thaw(p.proj("requirement", parent).data["criteria"])[0]
    child = p.req.derive(task, dict(body(parent, [pc]), title=f"Approve API {n}"), idempotency_key=f"derive-{n}")
    job = p.proj("requirement", child).data["scope_job"]
    t = p.proj("task", job)
    assert t.data["kind"] == "VERIFICATION_JOB" and t.data["assurance_type"] == "REQUIREMENT_REVIEW"
    return child, job


def _run(p, job):
    """The judge's run of the job: leased by A's scheduler, started (R01/R03/T04 as the runtime does)."""
    p.tick()
    assert p.state("task", job) == "LEASED", p.state("task", job)
    tok = IF.run_task(p, job)
    t = p.proj("task", job)
    from types import SimpleNamespace
    return SimpleNamespace(run_id=t.data["current_run_id"], task_id=job, lease_id=t.data["lease_id"],
                           fencing_token=tok, project_id=p.prj, revoked=False)


def _score(p, child, rub, items):
    return {"artifact_type": "RubricScore", "schema_version": "1.0.0-draft.3", "project_id": p.prj, "version": 1,
            "created_at": "2026-12-18T00:00:00Z", "produced_by": {"principal": {"id": "verifier", "kind": "agent_role"}},
            "rubric": {"artifact_id": rub["rubric_id"], "digest": rubric_digest(rub)},
            "candidate": {"source_commit": "a" * 40, "artifact_digests": ["sha256:" + "c" * 64]},
            "items": [{"item": i, "score": sc, "verdict": v, "evidence": ev, "rationale": "r"}
                      for i, sc, v, ev in items]}


def _propose(pipeline, run, score):
    return pipeline.accept(run, {"run_id": run.run_id, "lease_id": run.lease_id, "fencing_token": run.fencing_token,
                                 "idempotency_key": new_id("evt"), "task_id": run.task_id, "proposal_id": new_id("prp"),
                                 "kind": "rubric_score.submit", "target": {"entity": "task"}, "body": {"score": score}})


def _decide(p, job, verdict, who="rita", project=None, key=None, roles=ALL):
    path_project = project or p.prj
    app = p.cp.api(verify_token=lambda b: HumanToken(who, frozenset(), {p.prj: roles, path_project: roles}))
    return app.handle("POST", f"/v1/projects/{path_project}/verification-jobs/{job}:human-decision",
                      headers={"Authorization": "Bearer t", "Idempotency-Key": key or new_id("evt")},
                      body={"verdict": verdict, "rationale": "read the parent and child criteria"})


def test_at_fr_vr_17_composed_evidence_less_score_refused_and_one_failed_mandatory_item_fails(plane):
    """Proves AT-FR-VR-17 (phase 1 clauses) on the composed plane, durable SQLite store, B's policy engine:
    (1) a rubric score with a positive score and no evidence, proposed by the judge's run through
        ControlPlane.proposal_pipeline, is rejected by the K5 schema (nothing recorded);
    (2) a candidate failing ONE mandatory item fails whatever its weighted score: the score routed to D's RubricScorer
        (StoreHeldEvidence over B's store; citations of an evd_ id the store does not hold and of a job input with another
        digest are reset) derives mandatory_all_pass false with weighted score 1.0, waits for a human (no calibrated judge
        before phase 4), counts as UNVERIFIABLE meanwhile, no human can PASS it through the K4 human-decision route (403),
        and the human FAIL (202) makes its outcome FAIL and sends the derived child to Q01 + a SPEC approval (Q06 refused).
    The gate of a release is release-bound (CR draft cp23-CR-DRAFT-D-release-bound-gate-items)."""
    p, parent, task = plane
    child, job = _child(p, parent, task, 1)
    run = _run(p, job)
    pipeline = p.cp.proposal_pipeline(decide=p.cp.policy_engine.decide)
    assert p.cp.proposal_owners["rubric_score.submit"] == "D"
    rub = rubric(p.prj)
    inp = {"kind": "CODE_REF", "ref": child, "digest": spec_binding(thaw(p.proj("requirement", child).data))}
    assert inp["digest"].startswith("sha256:")

    # (1) EMPTY: positive score, no evidence -> K5 schema
    ack = _propose(pipeline, run, _score(p, child, rub, [("RB-SCOPE", 8, "PASS", []), ("RB-WORDING", 8, "PASS", [inp]),
                                                          ("RB-TRACE", 8, "PASS", [inp])]))
    assert ack["status"] == "REJECTED" and all(e["message"].startswith("schema: body/score/items/0") and "evidence" in e["message"]  # AT-FR-VR-17: NEGATIVE positive-score-without-evidence-rejected-by-schema
                                           for e in ack["errors"]), ack
    assert p.cp.rubric_scorer(p.prj).scores_of(job) == []

    # (2) the mandatory item fails; the optional items (weight 10 of 11) pass on the controller's job input
    absent = {"kind": "TEST_RESULT", "ref": new_id("evd"), "digest": "sha256:" + "d" * 64}    # not in B's store
    altered = dict(inp, digest="sha256:" + "e" * 64)                                       # another digest
    ack = _propose(pipeline, run, _score(p, child, rub, [("RB-SCOPE", 2, "FAIL", [inp]),
                                                          ("RB-WORDING", 9, "PASS", [inp]),
                                                          ("RB-TRACE", 9, "PASS", [inp])]))
    assert ack["status"] == "ACCEPTED" and ack["committed"]["entity"] == "record:rubric_score", ack  # AT-FR-VR-17: POSITIVE score-citing-evidence-accepted
    probes = _propose(pipeline, run, _score(p, child, rub, [("RB-SCOPE", 8, "PASS", [absent]),
                                                             ("RB-WORDING", 9, "PASS", [altered]),
                                                             ("RB-TRACE", 9, "PASS", [inp])]))
    assert probes["status"] == "ACCEPTED", probes
    scorer = p.cp.rubric_scorer(p.prj)
    first, second = scorer.scores_of(job)
    assert first.id == ack["committed"]["id"] and first.status == "AWAITING_HUMAN"
    r = first.record
    assert r["mandatory_all_pass"] is False and r["weighted_score"] == 1.0 and r["verdict"] == "HUMAN_REVIEW"  # AT-FR-SM-14: POSITIVE uncalibrated-judge-score-routes-to-human-review
    assert first.would_pass is False and scorer.outcome(first.id) == "UNVERIFIABLE"  # AT-FR-VR-17: NEGATIVE one-failed-mandatory-item-fails-whatever-the-weighted-score
    assert {x.split(":")[0] for x in second.resets} == {"RB-SCOPE", "RB-WORDING"}, second.resets   # ABSENT, ALTERED
    assert "not current signed controller-observed evidence" in " ".join(second.resets)
    assert second.record["mandatory_all_pass"] is False and second.would_pass is False

    # the human decision through K4 (the plane's API): nobody passes a failed mandatory item
    assert _decide(p, job, "PASS").status == 403
    assert scorer.scores_of(job)[-1].status == "AWAITING_HUMAN"
    out = _decide(p, job, "FAIL")
    assert out.status == 202 and out.body["verdict"] == "FAIL", out.body
    scorer = p.cp.rubric_scorer(p.prj)                              # rebuilt from committed state
    decided = [s for s in scorer.scores_of(job) if s.status == "HUMAN_DECIDED"]
    assert len(decided) == 1 and decided[0].decided_by == "human:rita" and scorer.outcome(decided[0].id) == "FAIL"  # AT-FR-VR-17: NEGATIVE failed-mandatory-item-outcome-fail-after-human-decision
    assert decided[0].rationale == "read the parent and child criteria"
    c = thaw(p.proj("requirement", child).data)
    assert c["scope_review"]["within_scope"] is False and c["scope_review"]["decided_by"]["id"] == "rita"
    assert c["needs_spec_approval"] is True and c["derived_from"]["adds_behaviour"] is True
    with pytest.raises(PreconditionFailed):
        p.eng.transition(Command("requirement", child, "Q06", p.proj("requirement", child).version, IF.SVC, "q06",
                                 p.prj))
    assert p.state("requirement", child) == "DRAFT"


def test_fr_vr_17_human_pass_of_a_passing_score_approves_the_child_and_the_route_trust_anchors(plane):
    """The other half of the routing (S1.9.8 item "human_review_decide through the API"): a score whose every
    mandatory item passes waits for a human; the K4 decision is refused under another project's path (404), for a human
    without a review role and for an agent (403), then the reviewer's PASS confirms the child within scope and Q06
    approves it in the same call; replaying the decision changes nothing (OLDER COPY)."""
    p, parent, task = plane
    child, job = _child(p, parent, task, 2)
    run = _run(p, job)
    pipeline = p.cp.proposal_pipeline(decide=p.cp.policy_engine.decide)
    rub = rubric(p.prj)
    inp = {"kind": "CODE_REF", "ref": child, "digest": spec_binding(thaw(p.proj("requirement", child).data))}
    ack = _propose(pipeline, run, _score(p, child, rub, [("RB-SCOPE", 9, "PASS", [inp]), ("RB-WORDING", 2, "FAIL", [inp]),
                                                          ("RB-TRACE", 9, "PASS", [inp])]))
    assert ack["status"] == "ACCEPTED", ack
    (s,) = p.cp.rubric_scorer(p.prj).scores_of(job)
    assert s.status == "AWAITING_HUMAN" and s.would_pass is True and s.record["mandatory_all_pass"] is True
    assert _decide(p, job, "PASS", project=new_id("prj")).status == 404   # a reviewer there: not this job
    assert _decide(p, job, "PASS", who="pat", roles=frozenset({"product_owner"})).status == 403   # no review role
    assert _decide(p, job, "PASS", who="builder-1").status == 403      # an agent_role in the directory, not a human
    key = new_id("evt")
    out = _decide(p, job, "PASS", key=key)
    assert out.status == 202 and out.body["verdict"] == "PASS", out.body
    assert p.state("requirement", child) == "APPROVED"
    c = thaw(p.proj("requirement", child).data)
    assert c["scope_review"]["within_scope"] is True and c["scope_review"]["review_ref"] == s.id
    again = _decide(p, job, "PASS", key=key)                             # the same request replayed
    assert again.status == 202 and p.state("requirement", child) == "APPROVED"
    assert [x.status for x in p.cp.rubric_scorer(p.prj).scores_of(job)] == ["HUMAN_DECIDED"]


def test_fr_vr_17_without_the_owner_rubric_every_score_is_refused(tmp_path, producer, verifier, base_registry):  # noqa: F811
    """OWNER hook ABSENT (the production default until the owner decides the derivation_scope items): the composed
    rubric_score.submit is refused with the owner decision named; nothing is recorded."""
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    store = SqliteStateStore(tmp_path / "plane.db")
    try:
        p = IF.Platform(store, evidence=ev, policy_engine=IF._policy_engine(base_registry, store))
        p.req.jobs = ReviewJobService(p.eng, p.clock.iso, BUDGET)
        parent, task = design_task(p)
        child, job = _child(p, parent, task, 3)
        run = _run(p, job)
        pipeline = p.cp.proposal_pipeline(decide=p.cp.policy_engine.decide)
        rub = rubric(p.prj)
        inp = {"kind": "CODE_REF", "ref": child, "digest": spec_binding(thaw(p.proj("requirement", child).data))}
        ack = _propose(pipeline, run, _score(p, child, rub, [("RB-SCOPE", 9, "PASS", [inp]),
                                                              ("RB-WORDING", 9, "PASS", [inp]),
                                                              ("RB-TRACE", 9, "PASS", [inp])]))
        assert ack["status"] == "REJECTED" and "OWNER decision" in " ".join(e["message"] for e in ack["errors"]), ack
        assert p.cp.rubric_scorer(p.prj).scores_of(job) == []
    finally:
        store.close()
        ev.close()
