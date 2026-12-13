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
  (asmh.thread.api.evidence_guards, B owns it) re-reads and checks. It records nothing for a task that is no longer
  VERIFYING, whose current run changed, or whose run's verification was stopped (a late result is refused).
* `VerificationController.stop` (review A02): signals the running job, waits until it has ended, then records
  `verification_stop` {by, run_id, stopped_at} as the controller; A's T19 guard `run_cancelled` accepts exactly that.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import Conflict, NotFound, Unavailable, ValidationError, new_id, record_digest, thaw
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


ENQUEUE_EFFECT, ENQUEUE_OWNER = "verification.enqueue", "C13.controller"
REQUEST_RECORD = "verification_request"


@dataclass(frozen=True)
class _Job:
    run_id: str | None
    stop: threading.Event
    done: threading.Event


@dataclass
class VerificationController:
    engine: Any
    verifier: Any                 # VerifierService
    publisher: Any                # EvidencePublisher
    clock: Callable[[], str]
    stop_wait_s: float = 900.0    # how long stop() waits for a running job to end (a step ends at its time limit)
    _jobs: dict = field(default_factory=dict, init=False, repr=False)
    _lock: Any = field(default_factory=threading.Lock, init=False, repr=False)

    def _task(self, task_id: str):
        with self.engine.store.read() as u:
            p = u.projections.get("task", task_id)
        if p is None:
            raise NotFound(f"task {task_id}")
        return p

    @staticmethod
    def _late(p, run_id) -> str | None:
        """Why a verification result for ``run_id`` may no longer be recorded on task projection ``p``."""
        if p.state != "VERIFYING":
            return f"task is {p.state}, not VERIFYING"
        if p.data.get("current_run_id") != run_id:
            return f"the task's current run is {p.data.get('current_run_id')}, not {run_id}"
        stop = p.data.get("verification_stop")
        if stop is not None and stop.get("run_id") == run_id:
            return f"the verification job of run {run_id} was stopped"
        return None

    def verify_task(self, task_id: str, *, candidate: str, repo: Any, plan: Any, builder: Mapping,
                    candidate_run: str | None, verifying_run: str, expected: Iterable[Mapping],
                    requirement_versions: Mapping[str, int], suite: Mapping[str, str], **verify_kw) -> Any:
        p = self._task(task_id)
        if plan.task_id != task_id:
            raise ValidationError("the verification plan is for another task")
        run_id = p.data.get("current_run_id")
        why = self._late(p, run_id)
        if why:
            raise Conflict(f"verification refused: {why}")
        job = _Job(run_id, threading.Event(), threading.Event())
        with self._lock:
            cur = self._jobs.get(task_id)
            if cur is not None and not cur.done.is_set():
                raise Conflict(f"a verification job of task {task_id} is running")
            self._jobs[task_id] = job
        try:
            run = self.verifier.verify(repo=repo, commit=candidate, plan=plan, builder=builder,
                                       candidate_run=candidate_run, verifying_run=verifying_run,
                                       stop=job.stop.is_set, **verify_kw)
            if job.stop.is_set():
                raise Conflict("verification stopped by the controller: the result is discarded (A02)")
            ids = self.publisher.publish(run, requirement_versions=requirement_versions, suite=suite)
            obs = {"by": CONTROLLER["id"], "candidate": run.candidate.commit, "expected": [dict(e) for e in expected],
                   "observed": run.observations(ids), "gaps": list(run.gaps), "run_outcome": run.outcome,
                   "verified_at": self.clock(), "run_id": run_id}
            p = self._task(task_id)
            why = self._late(p, run_id) or ("verification stopped by the controller" if job.stop.is_set() else None)
            if why:
                raise Conflict(f"late verification result refused: {why}")
            self.engine.record_data("task", task_id, {"obligation_set": obs}, expected_version=p.version,
                                    project_id=p.data["project_id"], actor=dict(CONTROLLER),
                                    note="verification controller: obligation set")
            return run
        finally:
            job.done.set()

    def stop(self, task_id: str, *, wait_s: float | None = None) -> dict:
        """Stop the verification job of the task's current run (review A02, for A's T19 from VERIFYING): signal the
        running job, OBSERVE that it ended, then record ``verification_stop`` {by, run_id, stopped_at} as the controller.
        A job that does not end within ``wait_s`` is not recorded as stopped (Unavailable: T19 stays refused).
        Idempotent per run: a stop already recorded for the current run is returned unchanged."""
        p = self._task(task_id)
        if p.state != "VERIFYING":
            raise ValidationError(f"task is {p.state}: only a VERIFYING task has a verification job to stop")
        run_id = p.data.get("current_run_id")
        with self._lock:
            job = self._jobs.get(task_id)
        if job is not None and not job.done.is_set():
            job.stop.set()
            if not job.done.wait(self.stop_wait_s if wait_s is None else wait_s):
                raise Unavailable(f"the verification job of task {task_id} has not terminated; stop not recorded")
        p = self._task(task_id)
        prior = thaw(p.data.get("verification_stop"))
        if isinstance(prior, dict) and prior.get("run_id") == run_id and prior.get("by") == CONTROLLER["id"]:
            return prior
        rec = {"by": CONTROLLER["id"], "run_id": run_id, "stopped_at": self.clock()}
        self.engine.record_data("task", task_id, {"verification_stop": rec}, expected_version=p.version,
                                project_id=p.data["project_id"], actor=dict(CONTROLLER),
                                note="verification controller: verification job stopped")
        return rec

    def enqueue(self, item: Any) -> Mapping[str, Any] | None:
        """K2 outbox effect ``verification.enqueue`` (owner C13.controller; T06, T22, P10, L02/L06): record the durable
        verification request for the subject that just entered verification, as the controller. One request per triggering
        event (record id and idempotency key from the event id), so redelivery changes nothing. A subject that has already
        left the state the transition entered is not queued (nothing to verify any more). The request is the work item a
        verification worker takes with :meth:`pending` and runs through :meth:`verify_task`; it decides nothing itself."""
        a = thaw(item.args) or {}
        machine, eid, tid = a.get("machine"), a.get("entity_id"), a.get("transition_id")
        if not (isinstance(machine, str) and isinstance(eid, str) and isinstance(tid, str)):
            raise ValidationError("verification.enqueue needs machine, entity_id and transition_id (fail closed)")
        with self.engine.store.read() as u:
            p = u.projections.get(machine, eid)
            rid = "art_" + str(item.event_id).split("_", 1)[-1]          # one request per triggering event
            prior = u.projections.get(f"record:{REQUEST_RECORD}", rid)
        if p is None:
            raise NotFound(f"{machine} {eid}")
        if prior is not None:
            return thaw(prior.data)
        entered = self.engine.k2.transition(tid).to
        if p.state != entered:
            return None
        pid = p.data.get("project_id") or (eid if machine == "project" else None)
        if not pid:
            raise ValidationError(f"{machine} {eid} has no project")
        data = {"subject": {"machine": machine, "id": eid}, "transition_id": tid, "event_id": item.event_id,
                "scope": a.get("arg"), "run_id": p.data.get("current_run_id") if machine == "task" else None,
                "enqueued_at": self.clock(), "by": CONTROLLER["id"]}
        self.engine.put_record(REQUEST_RECORD, rid, data, project_id=pid, actor=dict(CONTROLLER),
                               idempotency_key=item.event_id)
        return data

    def pending(self, project_id: str) -> list[dict]:
        """Open task verification requests of a project, oldest first: the task is still VERIFYING on the requested run,
        that run has no recorded obligation set and its verification was not stopped."""
        out = []
        with self.engine.store.read() as u:
            reqs = [r for r in u.projections.list(f"record:{REQUEST_RECORD}") if r.data.get("project_id") == project_id]
            for r in reqs:
                d = thaw(r.data)
                if d["subject"]["machine"] != "task":
                    continue
                t = u.projections.get("task", d["subject"]["id"])
                if t is None or self._late(t, d.get("run_id")):
                    continue
                done = thaw(t.data.get("obligation_set"))
                if isinstance(done, dict) and done.get("run_id") == d.get("run_id"):
                    continue
                out.append({"request_id": r.entity_id, **d})
        return sorted(out, key=lambda x: (x["enqueued_at"], x["request_id"]))

    def register(self, dispatcher: Any) -> None:
        """Own the K2 ``verification.enqueue`` outbox effect (C13.controller) on A's dispatcher."""
        dispatcher.register(ENQUEUE_EFFECT, ENQUEUE_OWNER, self.enqueue)


__all__ = ["ENQUEUE_EFFECT", "REVIEW_FAMILIES", "ReviewJobService", "VerificationController"]
