"""Verification controller in the task flow (S1.9.1, S1.16.3 with workstreams A, B and C; LLD C13.2, C13.14; K2 T12).

* `ReviewJobService` is C's `JobPort`: `order_review(subject, rubric_family=...)` orders a VERIFICATION_JOB task
  (assurance type REQUIREMENT_REVIEW, the semantic_judge profile) through `order_verification_job`, created by the
  verification controller as a PENDING task of the subject's project. One job per (subject, rubric family): ordering
  again returns the same task. Unknown rubric families are refused, and so is a subject whose project the service
  cannot establish (fail closed).
* `VerificationController.verify_task` is the T12 producer: it runs the verifier on the frozen candidate, signs one
  evidence record per obligation into B's store (`EvidencePublisher`) and records the obligation set on the task
  (`obligation_set`: by, candidate, expected, observed with evidence ids) as the controller, so the T12 guards
  (obligations_complete, mandatory_obligations_pass, evidence_current_signed) read controller data only.
  It appends every record to the store BEFORE it records the obligation set, and each observation carries the signed
  record's outcome and the run's candidate, which is what B's T12 guard `evidence_current_signed`
  (asmh.thread.api.evidence_guards, B owns it) re-reads and checks.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import NotFound, Unavailable, ValidationError, new_id, record_digest, thaw
from asmh.verify.jobs import CONTROLLER, order_verification_job

# rubric family -> assurance type of the job that applies it (C13.14 table)
REVIEW_FAMILIES = {"derivation_scope": "REQUIREMENT_REVIEW", "requirement_quality": "REQUIREMENT_REVIEW"}


@dataclass
class ReviewJobService:
    engine: Any
    clock: Callable[[], str]
    budget: Mapping[str, Any]
    risk_class: str = "MEDIUM"

    def _existing(self, subject: Mapping, family: str) -> str | None:
        with self.engine.store.read() as u:
            for p in u.projections.list("task"):
                o = p.data.get("review_order")
                if o and o.get("subject") == dict(subject) and o.get("rubric_family") == family:
                    return p.entity_id
        return None

    def order_review(self, subject: Mapping[str, Any], *, rubric_family: str, project_id: str | None = None) -> str:
        subject = thaw(subject)
        if rubric_family not in REVIEW_FAMILIES:
            raise ValidationError(f"no review job for rubric family {rubric_family!r}")
        if not isinstance(subject, dict) or not isinstance(subject.get("type"), str) or not isinstance(subject.get("id"), str):
            raise ValidationError("review subject is {type, id}")
        if project_id is None:
            with self.engine.store.read() as u:
                p = u.projections.get(subject["type"], subject["id"])
            project_id = None if p is None else p.data.get("project_id")
        if not isinstance(project_id, str):
            raise Unavailable(f"project of {subject['type']} {subject['id']} unknown: the review cannot be ordered")
        prior = self._existing(subject, rubric_family)
        if prior is not None:
            return prior
        tid = new_id("tsk")
        ref = {"type": subject["type"], "id": subject["id"]}
        task = order_verification_job(
            ordered_by=CONTROLLER, task_id=tid, project_id=project_id, assurance_type=REVIEW_FAMILIES[rubric_family],
            subject_ref={"artifact_id": subject["id"], "digest": subject.get("digest") or record_digest(ref)},
            request_ref={"artifact_id": subject["id"], "digest": record_digest({**ref, "rubric_family": rubric_family})},
            objective=f"{rubric_family} review of {subject['type']} {subject['id']}",
            completion_check="rubric_score.submit accepted by the rubric scorer",
            requirement_refs=[{"id": subject["id"], "version": int(subject.get("version", 1))}]
            if subject["type"] == "requirement" else [],
            risk_class=self.risk_class, budget=dict(self.budget), created_at=self.clock())
        data = {k: v for k, v in task.items() if k not in ("id", "version", "state")}
        data["review_order"] = {"subject": dict(subject), "rubric_family": rubric_family}
        self.engine.create("task", tid, project_id=project_id, actor=dict(CONTROLLER),
                           idempotency_key=f"review:{record_digest(data['review_order'])}", data=data)
        return tid


@dataclass
class VerificationController:
    engine: Any
    verifier: Any                 # VerifierService
    publisher: Any                # EvidencePublisher
    clock: Callable[[], str]

    def verify_task(self, task_id: str, *, candidate: str, repo: Any, plan: Any, builder: Mapping,
                    candidate_run: str | None, verifying_run: str, expected: Iterable[Mapping],
                    requirement_versions: Mapping[str, int], suite: Mapping[str, str], **verify_kw) -> Any:
        with self.engine.store.read() as u:
            p = u.projections.get("task", task_id)
        if p is None:
            raise NotFound(f"task {task_id}")
        if plan.task_id != task_id:
            raise ValidationError("the verification plan is for another task")
        run = self.verifier.verify(repo=repo, commit=candidate, plan=plan, builder=builder,
                                   candidate_run=candidate_run, verifying_run=verifying_run, **verify_kw)
        ids = self.publisher.publish(run, requirement_versions=requirement_versions, suite=suite)
        obs = {"by": CONTROLLER["id"], "candidate": run.candidate.commit, "expected": [dict(e) for e in expected],
               "observed": run.observations(ids), "gaps": list(run.gaps), "run_outcome": run.outcome,
               "verified_at": self.clock()}
        with self.engine.store.read() as u:
            p = u.projections.get("task", task_id)
        self.engine.record_data("task", task_id, {"obligation_set": obs}, expected_version=p.version,
                                project_id=p.data["project_id"], actor=dict(CONTROLLER),
                                note="verification controller: obligation set")
        return run


__all__ = ["REVIEW_FAMILIES", "ReviewJobService", "VerificationController"]
