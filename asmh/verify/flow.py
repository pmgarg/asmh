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
* `VerificationController.settle_non_build` (C13.2, K2 T12 for pre-specification and planning kinds): a task that is not
  IMPLEMENTATION or REPAIR and whose expected obligation set is EMPTY (no criteria, or no test obligation covers them) is
  settled by recording that empty set, as the controller, for the current run; the T12 guards then decide as for any other
  task. A non-build task with criteria needs ``expected_of`` (the obligations covering them); a non-empty expected set is
  never settled empty (it needs signed evidence: ``verify_task``).
* `VerificationController.work(project_id, ...)` is the verification worker's turn: every pending request it can serve with
  the ports it was given (``build_job`` for build kinds), then K2 T12 (trigger verifier.done) as the controller; the
  composed guards decide, and a refused T12 is reported, never forced.
* `VerificationController.stop` (review A02): signals the running job, waits until it has ended, then records
  `verification_stop` {by, run_id, stopped_at} as the controller; A's T19 guard `run_cancelled` accepts exactly that,
  and (checkpoint 30) only when the committed event that last changed the field is this controller's own.
  After the owner's cancel request (`cancel_requested`) no result of a job is recorded or decided for the task.
"""
from __future__ import annotations

import logging
import subprocess
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import (AsmhError, Command, Conflict, NotFound, Outage, PolicyDenied, PreconditionFailed, ReadView, Unavailable,
                           ValidationError, new_id, record_digest, thaw)
from asmh.verify.enforcement import monitor_open, unaudited_run
from asmh.verify.attempts import (attempt_mutation, attempt_regression, attempt_tests, executor_of, finish_attempt, level_selection, recover_attempts,
                                   start_attempt)
from asmh.verify.environments import record_environment
from asmh.verify.jobs import CONTROLLER, order_verification_job
from asmh.verify.obligations import BUILD_TASK_KINDS
from asmh.verify.native_verify import own_tests_skipped
from asmh.verify.service import LEVEL4_PENDING, ExecutorUnavailable, own_test_failures
from asmh.thread.api import obligation_set_problem

log = logging.getLogger("asmh.verify.flow")

MAX_VERIFY_ERRORS = 2     # controller refusals of one run's verification job before T10 (run 31)

# rubric family -> assurance type of the job that applies it (C13.14 table)
REVIEW_FAMILIES = {"derivation_scope": "REQUIREMENT_REVIEW", "requirement_quality": "REQUIREMENT_REVIEW"}


# checkpoint 23 F-core-03 N1: task-verification rounds that did not move the task on (counted, never a reset)
COUNTED_VERIFICATION_WAITS = frozenset({"WAITING", "ERROR", "ROUTE_ERROR", "T12_REFUSED"})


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


def task_verification_guards(*, evidence_store_of: Callable[[str], Any], current_versions_of: Callable[[str, Mapping], Any],
                             evidence_status: Callable[..., str]) -> dict[str, Callable]:
    """K2 guard predicates over D's verification records, for A's ControlPlane._verification_guards (S1.16.1):

    * ``no_unresolved_gap`` (T12): false while the controller's obligation set carries run gaps, or any CURRENT
      evidence record it cites for the frozen candidate carries non-empty ``result.gaps`` (C13.2 unsupported claims).
      No obligation set, no store, or an unreadable record: false (fail closed).
      The builder run's trajectory monitor audit is part of it (T12 guard text "no monitor match"): a builder task
      whose current run has no trusted audit by the controller, or with a non-PASS verdict, has an unresolved gap
      (``asmh.verify.enforcement.monitor_open``; checkpoint 28).
    * ``candidate_current`` (T22): the SUSPENDED task came from VERIFYING, its verification job was started by the
      controller for the task's current run, and that frozen candidate is still the source commit in force (not
      superseded) per ``current_versions_of``; otherwise false.
    The three callables are A's composition (B's project evidence store, the versions in force, B's evidence_status)."""

    def no_unresolved_gap(ctx):
        d = thaw(ctx.entity.data)
        obs = d.get("obligation_set")
        if not isinstance(obs, Mapping) or obs.get("by") != CONTROLLER["id"]:
            return False, "no obligation set recorded by the verification controller"
        why = obligation_set_problem(ctx.view, ctx.entity.entity_id)   # checkpoint 30: the controller's own record
        if why:
            return False, why
        if obs.get("gaps"):
            return False, f"unresolved gaps in the verification run: {list(obs['gaps'])[:5]}"
        pid = d.get("project_id") or ctx.command.project_id
        store = evidence_store_of(pid) if evidence_store_of else None
        if store is None:
            return False, "no evidence store: gaps cannot be checked (fail closed)"
        current, revoked = current_versions_of(pid, d), store.revoked_ids()
        open_ = []
        for o in obs.get("observed") or []:
            eid = o.get("evidence_id")
            if not eid:
                continue
            try:
                rec = store.get(eid)
            except Exception as e:                    # NotFound, rejected signature ...: fail closed
                return False, f"evidence {eid} unreadable: {type(e).__name__}"
            if (rec["subject"].get("source_commit") == obs.get("candidate")
                    and evidence_status(rec, current, revoked) == "CURRENT" and (rec["result"].get("gaps") or [])):
                open_.append(eid)
        if open_:
            return False, f"unresolved gaps in current evidence {open_}"
        # T12 guard text "no monitor match" (FR-VR-13, S1.9.4): the builder run's trajectory audit is written after
        # T06, as a separate write; until the controller's audit of the CURRENT run is there, or while its recorded
        # verdict is not PASS, the verification is not complete (fail closed; checkpoint 28)
        monitor = monitor_open(ctx.view, ctx.entity, earlier_runs=False)
        if monitor:
            return False, f"trajectory monitor: {monitor[:3]}"
        return True, "no unresolved gap"

    def candidate_current(ctx):
        d = thaw(ctx.entity.data)
        if ctx.entity.state != "SUSPENDED" or d.get("suspended_from") != "VERIFYING":
            return False, "not a task suspended from VERIFYING"
        job = d.get("verification_job")
        if not isinstance(job, Mapping) or job.get("by") != CONTROLLER["id"]:
            return False, "no verification job started by the controller"
        if job.get("run_id") != d.get("current_run_id"):
            return False, "the verification job is for another run"
        pid = d.get("project_id") or ctx.command.project_id
        cur = current_versions_of(pid, d) if current_versions_of else None
        commit = getattr(cur, "source_commit", None)
        if commit != job.get("candidate"):
            return False, f"candidate {job.get('candidate')} superseded (in force: {commit})"
        return True, "frozen candidate still current"

    return {"no_unresolved_gap": no_unresolved_gap, "candidate_current": candidate_current}
REQUEST_RECORD = "verification_request"


@dataclass(frozen=True)
class _Job:
    run_id: str | None
    stop: threading.Event
    done: threading.Event


@dataclass
class VerificationController:
    timing_of = staticmethod(lambda _pid: None)     # decision 9: project id -> the routers' `timing` port (set by the control plane)
    engine: Any
    verifier: Any                 # VerifierService
    publisher: Any                # EvidencePublisher
    clock: Callable[[], str]
    stop_wait_s: float = 900.0    # how long stop() waits for a running job to end (a step ends at its time limit)
    defects: Any = None           # DefectReportDesk (the only builder-facing report path); default: one on this engine
    # S1.3.1 / FR-CP-04 (CP19-07): A's Checkpoints.write. After each worker turn every VERIFYING task of the project whose
    # VERIFICATION checkpoint is missing or behind the task gets one (asmh.verify.verification_checkpoints). None: none
    # is written and T07 from VERIFYING stays refused (fail closed)
    checkpoint: Any = None
    # CR-0026 addendum (FR-VR-09 start baseline): A's Checkpoints.tag_start(task_id, dependency_id), composed by A
    # (ControlPlane.verification). A regression against the verified tree a task STARTED from is routed as REGRESSION
    # only once this records the start checkpoint the repair restores; None: such a failure stays ordinary (fail closed)
    start_checkpoint: Any = None
    # checkpoint 23 B7: A's bounded waits (asmh.sched.waits.WaitBounds, composed by the verification plane). A task whose
    # verification keeps WAITING (environment changed and not re-pinned, no job inputs, an unavailable dependency) is
    # counted durably per task; at the bound its project is held and the owner escalated once, and the task is not
    # verified until the owner releases it. None: waits are reported only (the old behaviour)
    waits: Any = None
    phase: int = 1                # the control plane's deployed phase: which verification routes exist
    checkpoint_report: list = field(default_factory=list, init=False, repr=False)
    # cp22 Fverify-07: project id -> fn() -> why the project's verification environment is not its pinned one (None:
    # it is), registered by each project's plane (EnvironmentCurrency.problem). A T12 refused while the environment
    # changed is never routed (no defect report, no T10 for an environment change): the task waits for fresh
    # verification after the owner's re-pin (asmh.verify.env_currency.recover_environment)
    environment_problem_of: dict = field(default_factory=dict, init=False, repr=False)
    # phase 2 (R12): {project: fn(task_id) -> reason | None}: T12 waits for a human fact (environment registry, the
    # owner's trajectory review) instead of ending the task. Empty in phase 1 (asmh.sched.phase2 registers it)
    human_wait_of: dict = field(default_factory=dict, init=False, repr=False)
    # and {project: fn(task_id) -> reason | None}: a person answered no, so a task without a failure route of its own (no build) ends
    human_refusal_of: dict = field(default_factory=dict, init=False, repr=False)
    _jobs: dict = field(default_factory=dict, init=False, repr=False)
    _live: set = field(default_factory=set, init=False, repr=False)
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
        if isinstance(stop, Mapping) and stop.get("run_id") == run_id:
            return f"the verification job of run {run_id} was stopped"
        if p.data.get("cancel_requested"):
            # checkpoint 30 (E04): after the owner's cancel request no job result is recorded for the task (the
            # cancellation job stops the job, then T19); nothing a completed or late job produced advances it
            return "a cancel of the task was requested"
        return None

    def verify_task(self, task_id: str, *, candidate: str, repo: Any, plan: Any, builder: Mapping,
                    candidate_run: str | None, verifying_run: str, expected: Iterable[Mapping],
                    requirement_versions: Mapping[str, int], suite: Mapping[str, str],
                    obligation_criteria: Mapping[str, Iterable[str]] | None = None, **verify_kw) -> Any:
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
        try:                                       # FR-05-3: an error in these questions closes the job as well
            pid = p.data["project_id"]
            expected = [dict(e) for e in expected]
            from asmh.verify.build_jobs import committed_task_expected, current_unrouted, expected_set_problem
            # Fverify-02: the expected set is derived from committed state (task + current design), never the caller's
            committed = committed_task_expected(self.engine, task_id)
            mismatch = expected_set_problem(expected, committed) if committed is not None else None
            if mismatch:
                raise PolicyDenied(f"verification refused: {mismatch} (Fverify-02: the committed set is verified, "
                                   "never a caller's)")
            unrouted = current_unrouted(self.engine, pid, committed if committed is not None
                                        else [e.get("id") for e in expected], phase=self.phase, timing=self.timing_of(pid))
            if unrouted:
                # CP22-05: re-checked here from committed state whoever built the job (no alternate route): refused before
                # any attempt or verifier call; the worker takes the bounded refusal route (_verification_error)
                raise PolicyDenied(f"verification refused: obligations without a verification route under the current "
                                   f"approved criteria (CP22-05): {unrouted}")
            # review CP16-01: every execution is its own immutable attempt, committed BEFORE the verifier is called
            aid = start_attempt(self.engine, pid, subject={"kind": "task", "id": task_id}, run_id=run_id,
                                candidate=candidate, clock=self.clock)
            with self._lock:
                self._live.add(aid)
            try:
                prior = thaw(p.data.get("verification_job"))
                if not (isinstance(prior, dict) and prior.get("run_id") == run_id
                        and prior.get("candidate") == candidate):
                    # the frozen candidate of this run's verification job (T22 candidate_current reads it)
                    prior = {"by": CONTROLLER["id"], "run_id": run_id, "candidate": candidate,
                             "started_at": self.clock()}
                self.engine.record_data("task", task_id, {"verification_job": dict(prior, attempt_id=aid)},
                                        expected_version=p.version, project_id=pid, actor=dict(CONTROLLER),
                                        note="verification controller: verification job started")
            except BaseException as e:
                finish_attempt(self.engine, pid, aid, "NOT_EXECUTED", clock=self.clock,
                               reason=f"before the verifier was called: {type(e).__name__}: {e}")
                raise
            return self._execute(task_id, aid, pid, job, run_id, candidate=candidate, repo=repo, plan=plan,
                                 builder=builder, candidate_run=candidate_run, verifying_run=verifying_run,
                                 expected=expected, requirement_versions=requirement_versions, suite=suite,
                                 obligation_criteria=obligation_criteria, **verify_kw)
        finally:
            job.done.set()
            with self._lock:
                self._live.discard(locals().get("aid"))

    def _execute(self, task_id, aid, pid, job, run_id, *, candidate, repo, plan, builder, candidate_run,
                 verifying_run, expected, requirement_versions, suite, obligation_criteria=None, **verify_kw) -> Any:
        run, ids = None, None

        def abort(reason: str):
            finish_attempt(self.engine, pid, aid, "ABORTED", clock=self.clock, reason=reason,
                           executor=executor_of(run), evidence_ids=ids)
        try:
            run = self.verifier.verify(repo=repo, commit=candidate, plan=plan, builder=builder,
                                       candidate_run=candidate_run, verifying_run=verifying_run,
                                       stop=job.stop.is_set, **verify_kw)
            if job.stop.is_set():
                raise Conflict("verification stopped by the controller: the result is discarded (A02)")
            ids = self.publisher.publish(run, requirement_versions=requirement_versions, suite=suite,
                                         attempt_id=aid, obligation_criteria=obligation_criteria)
            obs = {"by": CONTROLLER["id"], "candidate": run.candidate.commit, "expected": [dict(e) for e in expected],
                   "observed": run.observations(ids), "gaps": list(run.gaps), "run_outcome": run.outcome,
                   "verified_at": self.clock(), "run_id": run_id, "attempt_id": aid,
                   "requirement_versions": dict(requirement_versions),      # what the evidence binds (run 31)
                   # run 19: the verifier's failure class per failing obligation (no detail text: it names protected
                   # tests), which the failure route diagnoses (rule labels) when T12 is refused
                   "failures": [{"obligation_id": r.obligation_id, "criterion": r.criterion, "level": r.level,
                                 "outcome": r.outcome, "failure_class": r.failure_class,
                                 **({"facts": dict(r.facts)} if r.facts else {})}
                                for r in run.results if r.obligation_id and r.outcome != "PASS"],
                   # checkpoint 19 (S1.9.6): level 4 human semantic reviews this run waits for ({review, approval});
                   # the failure route waits for them instead of ending the task, build_jobs re-serves once decided
                   "awaiting_review": [dict(r.facts) for r in run.results
                                       if r.level == 4 and r.failure_class == LEVEL4_PENDING and r.facts],
                   # level 1 checks the candidate failed (rebuild, its own tests): repaired like a failing obligation
                   "own_test_failures": own_test_failures(run.results),
                   # and a native suite that is undecided because the candidate's own tests skipped themselves: told to the builder
                   **({"own_tests_skipped": skipped} if (skipped := own_tests_skipped(run.results)) else {}),
                   # the levels this run completed (a VERIFICATION checkpoint records them: FR-CP-04, S1.3.1)
                   "levels": sorted(int(x) for x in run.levels)}
            p = self._task(task_id)
            why = self._late(p, run_id) or ("verification stopped by the controller" if job.stop.is_set() else None)
            if why:
                raise Conflict(f"late verification result refused: {why}")
        except BaseException as e:
            abort(f"{type(e).__name__}: {e}")
            raise
        record_environment(self.engine, pid, dict(run.executor))     # N03/N04: resolvable isolation
        finish_attempt(self.engine, pid, aid, "EXECUTED", clock=self.clock, executor=dict(run.executor),
                       evidence_ids=ids, outcome=run.outcome, tests=attempt_tests(run),
                       regression=attempt_regression(run), mutation=attempt_mutation(run),             # checkpoint 24: FR-VR-07
                       levels=level_selection(run))                                                    # VER-06
        job_rec = dict(thaw(p.data.get("verification_job")) or {})
        if job_rec.get("run_id") == run_id and job_rec.get("by") == CONTROLLER["id"]:
            # what this run verified against (B's current_versions_of reads it back: verification_versions)
            job_rec.update(candidate_digest=run.candidate.digest, environment_digest=record_digest(dict(run.executor)),
                           suite=dict(suite), verified_at=obs["verified_at"], attempt_id=aid,
                           # checkpoint 12 review D7: the isolation class the evidence was produced under
                           isolation=str(dict(run.executor).get("isolation") or "UNDECLARED"))
        self.engine.record_data("task", task_id, {"obligation_set": obs, "verification_job": job_rec},
                                expected_version=p.version, project_id=pid, actor=dict(CONTROLLER),
                                note="verification controller: obligation set")
        return run

    def recover(self, project_id: str) -> list[str]:
        """Controller start / each work pass: ABORT the project's STARTED attempts that no job of this controller runs
        (a crash between STARTED and the terminal state). Returns the attempt ids aborted."""
        with self._lock:
            live = set(self._live)
        return recover_attempts(self.engine, project_id, kind="task", live=live, clock=self.clock)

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
        if isinstance(prior, dict) and prior.get("run_id") == run_id and prior.get("by") == CONTROLLER["id"] \
                and self._own_stop(task_id):
            return prior
        # checkpoint 30 (E02/E04): a stop on the task that is not this controller's own record (another writer's,
        # even with the very same value) is never returned as "already stopped": the controller records its own
        rec = {"by": CONTROLLER["id"], "run_id": run_id, "stopped_at": self.clock()}
        if prior == rec:
            # the same bytes written by another writer: the controller's write must CHANGE the field to own it
            # (ReadView.field_writer); the interim value still stops this run (no late result counts meanwhile)
            p = self.engine.record_data("task", task_id, {"verification_stop": {**rec, "stopped_at": None}},
                                        expected_version=p.version, project_id=p.data["project_id"],
                                        actor=dict(CONTROLLER), note="verification controller: verification job stopped")
        self.engine.record_data("task", task_id, {"verification_stop": rec}, expected_version=p.version,
                                project_id=p.data["project_id"], actor=dict(CONTROLLER),
                                note="verification controller: verification job stopped")
        return rec

    def _own_stop(self, task_id: str) -> bool:
        """The task's verification_stop was last changed by a committed event of this controller's identity, whose
        events are intact (ReadView.field_writer): the same provenance K2 T19's guard run_cancelled requires."""
        with self.engine.store.read() as u:
            try:
                _, actor = ReadView(u).field_writer("task", task_id, "verification_stop")
            except AsmhError:
                return False
        return actor == dict(CONTROLLER)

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

    def settle_non_build(self, task_id: str, *, expected_of: Callable[[str, Mapping], Iterable[Mapping]] | None = None
                         ) -> dict:
        """C13.2 for a task kind without build obligations (DISCOVERY, ELICITATION, RESEARCH, DESIGN, PLANNING ...): record the
        task's EMPTY expected obligation set for its current run, as the controller, so the T12 guards can decide. Refused
        (nothing recorded) for IMPLEMENTATION and REPAIR (INV-14: their set is never empty), for a task that is not VERIFYING
        or whose verification was stopped, and when the expected set is, or may be, non-empty: criteria without
        ``expected_of`` (the obligations covering them; fail closed), or obligations that need evidence. Idempotent per run."""
        p = self._task(task_id)
        d = thaw(p.data)
        kind, run_id = d.get("kind"), d.get("current_run_id")
        if kind in BUILD_TASK_KINDS:
            raise ValidationError(f"{kind} tasks are verified on their frozen candidate (verify_task), never settled empty "
                                  "(INV-14)")
        why = self._late(p, run_id)
        if why:
            raise Conflict(f"settle refused: {why}")
        prior = d.get("obligation_set")
        if isinstance(prior, dict) and prior.get("run_id") == run_id and prior.get("by") == CONTROLLER["id"]:
            return prior
        criteria = [c for c in d.get("acceptance_criteria_refs") or [] if c]
        if criteria and expected_of is None:
            raise Unavailable(f"task {task_id} ({kind}) has criteria {criteria[:3]}: its expected obligations are unknown "
                              "without expected_of (fail closed)")
        expected = [dict(e) for e in (expected_of(d["project_id"], d) if expected_of is not None else ())]
        if expected:
            raise Conflict(f"task {task_id} ({kind}) has {len(expected)} expected obligation(s): they need signed evidence "
                           "(verify_task), not an empty settlement")
        obs = {"by": CONTROLLER["id"], "candidate": None, "expected": [], "observed": [], "gaps": [],
               "run_outcome": "PASS", "verified_at": self.clock(), "run_id": run_id, "kind": kind,
               "basis": "C13.2: no test obligation covers this task (non-build kind, empty expected set)"}
        self.engine.record_data("task", task_id, {"obligation_set": obs}, expected_version=p.version,
                                project_id=d["project_id"], actor=dict(CONTROLLER),
                                note="verification controller: empty obligation set (non-build task)")
        return obs

    def complete(self, task_id: str, *, again: bool = False) -> dict:
        """K2 T12 (VERIFYING -> SUCCEEDED, trigger verifier.done) as the controller, once an obligation set of the current
        run is recorded. The composed guards decide; a refusal is returned with its failed guards, never retried around.
        ``again``: a later turn over a task refused before looks first and records no second rejection: an event per round
        would pass for progress, so a run that only waits for a person would never be seen waiting."""
        p = self._task(task_id)
        cmd = Command("task", task_id, "T12", p.version, dict(CONTROLLER),
                      f"T12:{task_id}:{p.data.get('current_run_id')}", p.data["project_id"])
        if again and (failed := self.engine.check(cmd)):
            return {"task": task_id, "action": "T12_REFUSED", "reason": "T12: guard failed", "failed": [str(f) for f in failed]}
        try:
            self.engine.transition(cmd)
        except PreconditionFailed as e:
            return {"task": task_id, "action": "T12_REFUSED", "reason": str(e),
                    "failed": thaw(e.extensions.get("failed"))}
        return {"task": task_id, "action": "T12"}

    def work(self, project_id: str, *, build_job: Callable[[Mapping], Mapping[str, Any] | None] | None = None,
             expected_of: Callable[[str, Mapping], Iterable[Mapping]] | None = None) -> list[dict]:
        """One turn of the verification worker over the project's pending requests, oldest first. Non-build kinds:
        :meth:`settle_non_build` then :meth:`complete`. Build kinds: ``build_job(request)`` returns the keyword arguments of
        :meth:`verify_task` (candidate, repo, plan, builder, ...) or None when it cannot serve the request yet; then
        :meth:`complete`. A request it cannot serve stays pending and is reported (action WAITING), never settled."""
        out: list[dict] = []
        outage: BaseException | None = None      # SW2-05: an outage met for one task: raised once the others had theirs
        self.recover(project_id)                 # CP16-01: no STARTED attempt outlives a controller crash unrecorded
        for tid in self.settled_unfinished(project_id):
            # a task whose obligation set of the current run is recorded but which is still VERIFYING (the controller
            # stopped between recording and T12, a person had to decide first, or an earlier T12 was refused without a route)
            if self.waits is not None and self.waits.held(project_id, f"task-verification:{tid}"):
                # checkpoint 23 F-core-03 audit: an escalated verification is not completed either until released
                out.append({"task": tid, "action": "HELD",
                            "reason": "the owner's escalation of this verification's wait is open (not run until released)"})
                continue
            try:
                res = self.complete(tid, again=True)
                if res["action"] == "T12_REFUSED":
                    res = self._route_or_wait(project_id, tid, res)
            except (ExecutorUnavailable, Outage, OSError, subprocess.SubprocessError) as e:
                outage = outage or e
                continue
            except Exception as e:  # noqa: BLE001 - SW2-05: contained to this task, counted, never a success
                res = self._contained(project_id, tid, e)
            out.append(res)
        for r in self.pending(project_id):
            tid = r["subject"]["id"]
            if self.waits is not None and self.waits.held(project_id, f"task-verification:{tid}"):
                out.append({"task": tid, "action": "HELD",
                            "reason": "the owner's escalation of this verification's wait is open (not run until released)"})
                continue
            try:
                kind = self._task(tid).data.get("kind")
                if kind in BUILD_TASK_KINDS:
                    envfn = self.environment_problem_of.get(project_id)
                    env_why = envfn(unavailable=False) if envfn is not None else None
                    if env_why:        # cp22 Fverify-07: no verification outside the pinned environment (no attempt)
                        out.append({"task": tid, "action": "WAITING", "environment": env_why, "reason": env_why})
                        continue
                    from asmh.verify.methods import methods_awaited
                    with self.engine.store.read() as u:
                        unsigned = methods_awaited(ReadView(u), project_id, self.engine.confirmed_methods, phase=self.phase, timing=self.timing_of(project_id))
                    if unsigned:       # the person's answer is open: it spends none of the task's attempts
                        out.append({"task": tid, "action": "AWAITING_HUMAN_REVIEW", "reason": unsigned})
                        continue
                    try:
                        kw = build_job(r) if build_job is not None else None
                    except PolicyDenied as e:
                        # CP22-05: a job the controller refuses deterministically (an expected obligation with no
                        # route) takes the bounded refusal path, never an endless ERROR/WAITING loop
                        out.append(self._verification_error(tid, e))
                        continue
                    if kw is None:
                        out.append({"task": tid, "action": "WAITING", "reason": "no build verification job composed for it"})
                        continue
                    try:
                        run = self.verify_task(tid, **kw)
                    except (ValidationError, PolicyDenied) as e:
                        out.append(self._verification_error(tid, e))
                        continue
                    except (AsmhError, ExecutorUnavailable, OSError, subprocess.SubprocessError):
                        raise
                    except Exception as e:  # noqa: BLE001 - SW2-05: an input nobody foresaw is met again by every repeat
                        # of the same verification: recorded and bounded like a job the controller refuses (T10, owner)
                        log.exception("verification of task %s raised", tid)
                        out.append(self._verification_error(tid, e))
                        continue
                    res = self.complete(tid)
                    res["run_outcome"] = getattr(run, "outcome", None)
                    if res["action"] == "T12_REFUSED":
                        # run 19: a refused T12 never leaves the task VERIFYING (T13 with a defect report, or T10),
                        # except while the verification environment changed (cp22 Fverify-07: it waits)
                        res = self._route_or_wait(project_id, tid, res)
                else:
                    self.settle_non_build(tid, expected_of=expected_of)
                    res = self.complete(tid)
                    if res["action"] == "T12_REFUSED":
                        res = self._route_or_wait(project_id, tid, res)
            except Outage as e:
                outage = outage or e
                continue
            except (Unavailable, Conflict, ValidationError) as e:
                res = {"task": tid, "action": "WAITING", "reason": f"{type(e).__name__}: {e}"}
            except AsmhError as e:
                res = {"task": tid, "action": "ERROR", "reason": f"{type(e).__name__}: {e}"}
            except (ExecutorUnavailable, OSError, subprocess.SubprocessError) as e:
                outage = outage or e
                continue
            except Exception as e:  # noqa: BLE001 - SW2-05: contained to this task, counted, never a success
                res = self._contained(project_id, tid, e)
            out.append(res)
        if self.waits is not None:
            out = [self._bounded(project_id, res) for res in out]
        if self.checkpoint is not None:
            from asmh.verify.verification_checkpoints import checkpoint_verifying
            self.checkpoint_report = checkpoint_verifying(self.engine, self.checkpoint, project_id)
        if outage is not None:
            raise outage
        return out

    @staticmethod
    def _contained(project_id: str, task_id: str, e: Exception) -> dict:
        """SW2-05: a refusal or fault of ONE task's turn: logged and reported as that task's ERROR (a counted wait: the
        owner is asked at the bound); the tasks after it have their turn."""
        log.warning("verification turn of task %s (project %s): %s: %s", task_id, project_id, type(e).__name__, e,
                    exc_info=not isinstance(e, AsmhError))
        return {"task": task_id, "action": "ERROR", "reason": f"{type(e).__name__}: {e}"[:1000].encode("utf-8", "backslashreplace").decode()}

    def _bounded(self, project_id: str, res: dict) -> dict:
        """Checkpoint 23 B7: a WAITING verification of a task is counted (escalated at the bound); progress clears it."""
        tid = res.get("task")
        if not isinstance(tid, str) or res.get("action") == "HELD":
            return res
        key = f"task-verification:{tid}"
        # checkpoint 23 F-core-03 N1: an ERROR, a refused T12 left unrouted or a ROUTE_ERROR is no progress: it counts
        # toward the bound like WAITING and never resets it (an alternating WAITING / error task is still escalated)
        if res.get("action") in COUNTED_VERIFICATION_WAITS:
            # a standing refusal is bounded by the clock alone: a record per round would pass for progress, and a trial with
            # nothing left to do would run to its round limit instead of saying STALLED
            b = self.waits.observe(project_id, key, str(res.get("reason") or "waiting"), details={"task": tid}, count=not res.get("standing"))
            res = dict(res, bound=b)
            if b["action"] != "WAIT_COUNTED":
                res["action"] = b["action"]
            return res
        self.waits.clear(project_id, key)
        return res

    def _route_or_wait(self, project_id: str, task_id: str, res: dict) -> dict:
        """cp22 Fverify-07: a T12 refused while the project's verification environment is not its pinned one waits
        (ENVIRONMENT_CHANGED: no defect report, no T10); otherwise the failure route as before."""
        fn = self.environment_problem_of.get(project_id)
        why = fn() if fn is not None else None
        if why:
            return dict(res, action="WAITING", environment=why,
                        reason=f"T12 refused while the verification environment is not current: {why}")
        # checkpoint 28 (S1.9.4): the builder run's trajectory audit is written after T06; until the controller's audit
        # of the current run is there nothing about the run is decided (no defect report, no T13/T10 from here): a
        # match must still be able to end the task by T10 from VERIFYING. A counted wait (escalated at the bound).
        with self.engine.store.read() as u:
            p = u.projections.get("task", task_id)
            unaudited = unaudited_run(ReadView(u), p) if p is not None and p.state == "VERIFYING" else None
        if unaudited:
            return dict(res, action="WAITING", monitor=unaudited,
                        reason=f"T12 refused while the builder run has no trusted trajectory audit: {unaudited}")
        fn = self.human_wait_of.get(project_id)
        why = fn(task_id) if fn is not None else None
        from asmh.verify.failure_route import failed_obligations
        if why and not failed_obligations(thaw(self._task(task_id).data).get("obligation_set") or {}):
            return dict(res, action="AWAITING_HUMAN_REVIEW", reason=f"T12 refused until a person decides: {why}")
        if self._task(task_id).data.get("kind") not in BUILD_TASK_KINDS:
            # no candidate, so nothing to repair: it ends when a person said no, else the refusal stands until a recorded fact changes
            fn = self.human_refusal_of.get(project_id)
            if (why := fn(task_id) if fn is not None else None) is None:
                return dict(res, standing=True)
            from asmh.verify.failure_route import _t10
            return dict(res, route=_t10(self.engine, self._task(task_id), "UNRECOVERABLE", why, self.clock))
        res["route"] = self.route_failure(task_id, f"{res.get('reason')}: {res.get('failed')}")
        return res

    def _verification_error(self, task_id: str, error: Exception) -> dict:
        """Run 31: a verification job that the controller itself refuses (the evidence cannot be published, the plan is
        inconsistent) is deterministic: repeating it would wait forever. Each refusal is recorded on the task
        (``verification_errors``); the first MAX_VERIFY_ERRORS - 1 of a run wait (an input may still change), the next
        one ends the task by T10 with the reason (UNRECOVERABLE, escalated by T10's effects)."""
        from asmh.verify.failure_route import _t10
        p = self._task(task_id)
        run_id = p.data.get("current_run_id")
        why = f"{type(error).__name__}: {error}"
        errs = [dict(e) for e in thaw(p.data.get("verification_errors")) or [] if isinstance(e, Mapping)]
        errs.append({"run_id": run_id, "reason": why[:1000], "at": self.clock()})
        n = sum(1 for e in errs if e.get("run_id") == run_id)
        if n >= MAX_VERIFY_ERRORS and p.state == "VERIFYING":
            p = self._task(task_id)
            self.engine.record_data("task", task_id, {"verification_errors": errs}, expected_version=p.version,
                                    project_id=p.data["project_id"], actor=dict(CONTROLLER),
                                    note="verification controller: verification job refused again")
            r = _t10(self.engine, self._task(task_id), "UNRECOVERABLE",
                     f"the verification job was refused {n} times for run {run_id}: {why}", self.clock)
            return dict(r, action="T10", reason=r["reason"])
        self.engine.record_data("task", task_id, {"verification_errors": errs}, expected_version=p.version,
                                project_id=p.data["project_id"], actor=dict(CONTROLLER),
                                note="verification controller: verification job refused")
        return {"task": task_id, "action": "WAITING", "reason": why, "verification_error": n,
                "limit": MAX_VERIFY_ERRORS}

    def settled_unfinished(self, project_id: str) -> list[str]:
        """Tasks of the project still VERIFYING whose current run already has the controller's obligation set (and was not
        stopped): T12 must be decided for them, then the failure route if refused. A task that is no build is one of them:
        a discovery refused only until the owner answered was never looked at again. Checkpoint 30 cold
        review C1 (finding 5): the controller's OWN record (obligation_set_problem, as the T12 guard), not a set whose
        `by` merely names it."""
        out = []
        with self.engine.store.read() as u:
            view = ReadView(u)
            for t in u.projections.list("task"):
                d = t.data
                if t.state != "VERIFYING" or d.get("project_id") != project_id:
                    continue
                obs, stop = d.get("obligation_set"), d.get("verification_stop")
                run_id = d.get("current_run_id")
                if isinstance(obs, Mapping) and obs.get("by") == CONTROLLER["id"] and obs.get("run_id") == run_id \
                        and not (isinstance(stop, Mapping) and stop.get("run_id") == run_id) \
                        and not d.get("cancel_requested") \
                        and obligation_set_problem(view, t.entity_id) is None:   # checkpoint 30: T19 decides a cancel
                    out.append(t.entity_id)
        return sorted(out)

    def route_failure(self, task_id: str, refusal: str = "") -> dict:
        """K2 T13 (with one sanitized defect report) or T10 for a build task whose T12 was refused
        (asmh.verify.failure_route)."""
        from asmh.verify.enforcement import DefectReportDesk
        from asmh.verify.failure_route import route_failed_verification
        desk = self.defects if self.defects is not None else DefectReportDesk(self.engine, self.clock)
        try:
            return route_failed_verification(self.engine, task_id, desk=desk, clock=self.clock, refusal=refusal,
                                             store=getattr(self.verifier, "store", None),
                                             evidence_store=getattr(self.publisher, "store", None),   # CR-0026
                                             start_checkpoint=self.start_checkpoint)                   # its addendum
        except (Conflict, PreconditionFailed, ValidationError) as e:
            return {"task": task_id, "action": "ROUTE_ERROR", "reason": f"{type(e).__name__}: {e}"}

    def register(self, dispatcher: Any) -> None:
        """Own the K2 outbox effects ``verification.enqueue`` (C13.controller) and ``defect_report.deliver``
        (C13.sanitizer) on A's dispatcher."""
        from asmh.verify.failure_route import DefectDelivery
        dispatcher.register(ENQUEUE_EFFECT, ENQUEUE_OWNER, self.enqueue)
        DefectDelivery(self.engine, self.clock).register(dispatcher)


__all__ = ["ENQUEUE_EFFECT", "REVIEW_FAMILIES", "ReviewJobService", "VerificationController", "task_verification_guards"]
