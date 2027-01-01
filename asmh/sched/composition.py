"""Control-plane composition root (workstream A, integration owner; owner review 2026-12-12 items 1 and 6).

ONE place wires the real components of every workstream onto one TransitionEngine, so the integration checkpoint,
the API process and the scheduler process run the same composition:

  A  asmh.sched   lease manager (fencing), scheduler guards and recovery backoff, project lifecycle, task/run effects,
                  replanner (invalidation fan-out), project capability register and convergence, maintenance jobs,
                  integration merge adapter with B's source track
  B  asmh.policy  approval guards (+ machine-scoped dispatch), in-transaction approval/escalation effects,
                  ApprovalService (decisions, expiry), SPEC binds = requirement binds + D's threat-model binds
     asmh.thread  evidence_current_signed (T12) over the signed evidence store
  C  asmh.req     requirement guards and RequirementsService; asmh.arch capability register; asmh.api K4 API;
     asmh.adapters runtime guards (runtime_negotiable, run_result_valid, proposals_settled) and the runtime path
  D  asmh.verify  obligation guards (independent verification) and recovery guards over a persisted DiagnosisBook;
                  review-job service (C's JobPort), verification controller (T12 producer);
     asmh.gates   GateService (gate.evaluate outbox handler, waiver expiry job) over B's signed evidence store

Rules
* Each guard predicate has exactly one owner; a predicate offered by two owners is refused at composition.
* A guard or in-transaction effect name may be registered ONCE, whatever owner label offers it (mid-phase review
  A08): a second registration is refused, even from the same workstream.
* A predicate or in-transaction effect that no owner implements is LEFT OUT: the engine then refuses every
  transition that needs it (fail closed). This production composition takes NO stand-ins (review A08): it has no
  parameter for them, `standins` is always empty, and there is no waiver switch (review A06): W01 counts only
  through B's WaiverAuthority (a signed owner authorization re-checked against trusted C14 records at every W01);
  none is composed unless the owner provides one. The integration checkpoint's stand-in composition is a test-only
  subclass, CheckpointControlPlane in tests/dev/test_integration_flow.py (not packaged), which also checks that no
  module under asmh/ subclasses ControlPlane or overrides its stand-in hook.
* Gate state is evaluated only by GateService (C14.evaluator); the composition never writes gate records itself.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sqlite3
import subprocess
import threading

from collections import deque
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from datetime import datetime
from functools import partial
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

from asmh.api.api import WRITE_ORIGIN, WRITES, ArtifactType, build_api
from asmh.arch.api import CapabilityRegister, design_binds, design_record_digest, planning_refusals
from asmh.context.api import IncrementStart, VerifiedBaseline, baseline_currency, checkout_baseline, recorded_suites, start_increment
from asmh.core.api import (ACCOUNTING_HOLD, closed_by, listing, START_TREE, Command, budget_account, Reconciler, SideEffectExecutor, intent_binds, intent_guards, AsmhError, Checkpoints, Conflict, OutboxDispatcher, PolicyDenied, ReadView, StateStore, TransitionEngine,
                           NotFound, PreconditionFailed, Unavailable, ValidationError,
                           evaluation_of, k2, new_id, record_digest, resolve_mismatch, thaw,
                           AHEAD_OF_LOG, RUNTIME_PHASE, project_owners, projection_divergence, quotas)

from asmh.discovery.api import CHECK as VALIDATION_CHECK
from asmh.gates.api import GateService, StoreEvidence, core_catalogue, stale_mark, with_gate_item_overlays
from asmh.adapters.api import (run_checkpointer, IncrementWorkspaces, AdapterManager, EngineRunDirectory, EngineRunSink, EngineRuns, LoopCheckedDecider,
                               RunEndpoints, TrajectoryRecorder, register_runtime_effects)
from asmh.policy.api import (HIGH_RESIDUAL_CHECK, RISK_SUBJECT, EngineBundleHighWater, RiskRegister, high_residual_check,
                             risk_binds)
from asmh.policy.api import (ASK_SUBJECT, DEFAULT_REJECTION_LIMIT, REQUEST_REFUSED, approval_operator_overlay,
                             policy_scope_binds)
from asmh.policy.api import (SIGNED_ONLY, ApprovalGuards, ApprovalService, Directory, Organisations, PolicyEnforcementPoint, compose_binds,
                             dispatch_by_machine, make_effects, run_permission_decider)
from asmh.req.api import (REQUIREMENT_GUARDS, REQUIREMENT_RECORDERS, RESOLUTION_RECORD, RESOLUTION_SUBJECT, RequirementsService,
                           compose_resolution_reader, request_resolution_binds, requirement_binds,
                           QUALITY_RECORD, QUALITY_SUBJECT, requirement_review_binds, spec_quality_problem,
                           task_trajectory_reasons)
from asmh.req.api import proposal_committers as req_committers
from asmh.req.api import spec_binding, status_only_problem
from asmh.req.api import recovery_consultation
from asmh.research.api import proposal_committers as research_committers, research_found, research_resolved
from asmh.sched.code_host import INTEGRATION, HostedMerge, Tickets, authorisation, host_write_refusal
from asmh.sched.late_phases import LatePhases, subject_binds as late_binds
from asmh.sched.nversion import NVersion
from asmh.sched.parallel.api import Coordination, ParallelWriters, coordination_committers
from asmh.sched.phase2_research import compose_research
from asmh.sched.tree_imports import checked_imports
from asmh.release.api import end_refusal
from asmh.sched.release_path import DEPLOYS, Deployer
from asmh.sched.release_machine import FROM_RELEASE, STAGE_OF, ReleaseMachine, ServingFacts
from asmh.sched.research_decisions import requirement_tags

RECOVERY_ASK_EXPIRY_S = 7 * 86400     # owner decision 7: the owner's ASK of a recovery consultation (as an ESCALATION)
from asmh.sched.integration.controller import (BASELINE_RECORD, INTEGRATION_CONTROLLER, BaselineSources,
                                               IntegrationController, latest_verified_baseline)
from asmh.sched.integration.githost import MergeAdapter, SourceTrack
from asmh.sched.lapsed import LapsedQuestions
from asmh.sched.leases import HEARTBEAT, LeaseManager
from asmh.sched.maintenance import MaintenanceJobs
from asmh.sched.convergence import ProjectCapabilities
from asmh.sched.design_stage import (DesignStageController, DesignStagePredicates, approved_criteria,
                                    approved_criterion_texts, artifact_binds, artifact_types, compilation_of, derive_coverage, granted_on)
from asmh.arch.api import current_design_record
from asmh.sched import phase2_compat, phase2_product
from asmh.sched.phase2_owner_ops import OwnerOperations
from asmh.sched.rejection_limit import REJECTION_LIMIT_REACHED, RejectionLimitSuspension
from asmh.sched.fleet import Fleet
from asmh.sched.run_admission import RunAdmission
from asmh.sched.phase2_design import DesignCompiler
from asmh.sched.phase2_repo import RepositoryUnderstanding, accepted_repository, brownfield_index_verified, intake_index, intake_index_problem
from asmh.sched.proposals import ProposalPipeline, committed_profiles, design_committers, planner_committers
from asmh.sched.trace_nodes import trace_node_versions
from asmh.sched.triggers import TriggerRouter
from asmh.sched.turns import LockOrderViolation
from asmh.sched.waits import (MAINTENANCE_WAIT, PARKED_DISPOSITION, WAIT_SUBJECT, WaitBounds, integration_incident_wait_key,
                              parked_disposition_id, wait_binds)
from asmh.sched.predicates import ControlPredicates
from asmh.sched.project import CONTROL_PLANE, EXCLUSION_RECORD, ProjectLifecycle, system_failure_routed
from asmh.sched.replanner import TASK_LIVE, Replanner, latest_announced, stable_id
from asmh.sched.scheduler import Scheduler, SchedulerGuards, VERIFICATION_CONTROLLER, criterion_requirement
from asmh.sched.task_effects import TaskRunEffects, task_binds, verification_closed
from asmh.sched.budget import BudgetControl
from asmh.sched.budget_raise import BudgetRaise
from asmh.sched.turns import SANDBOX_WORKER, sandbox_worker, vacuity_run
from asmh.sched.recovery import RecoveryManager, RecoveryOutcome
from asmh.sched.owner_channel import owner_channel_problems
from asmh.sched.cancellation import CANCEL_TIMEOUT_S, CancellationController
from asmh.security.api import (DependencyController, EngineRunLeases, IsolationRecorder, RoutedGateway, RunCredentials, SourceArchiveController,
                               Budget, SandboxManager, WorkloadIdentityIssuer, api_token_verifier, broker_effects,
                               dependency_committers, require_paid_composition, run_profile_of, sandbox_effects, transport_paid)
from asmh.thread.api import (CurrentVersions, Node, TraceMaintainer, evidence_guards, evidence_node_versions, evidence_status,
                             obligation_set_problem,
                             thread_effects, trace_guards,
                             trace_impact)
from asmh.verify.api import ASSURANCE, CONTROLLER as PROTECTED_CONTROLLER
from asmh.verify.api import proposal_committers as verify_committers
from asmh.verify.api import judged_review_binds, persistent_protected_store, requirements_view, system_failure
from asmh.verify.api import request_system_rerun, system_limitation, system_staleness
from asmh.verify.api import PROTECTED_LOOK_UPS, PROTECTED_SUITE_ID, Presenter, judged_apart, not_selected
from asmh.verify.api import QUALIFICATION_SUBJECT, qualification_test_binds, sign_typed_record, verify_typed_record
from asmh.verify.api import REVIEW_FAMILIES, HeldEvidence, JudgeJob, JudgeRegistry, RubricScorer, StoreHeldEvidence
from asmh.thread.api import EvidenceRejected, proposal_committers as thread_committers
from asmh.verify.api import (task_verification_guards, DEFECT_GUARDS, RECOVERY_GUARDS, DefectReportDesk, DiagnosisBook, FailureFacts,
                             EVAL_OPERATOR, MonitorEnforcer, OwnerTestReviews, ProtectedTestJobs, ReviewJobService, VerificationController,
                             protected_test_binds, review_request_port,
                             resolved_observations,
                             threat_model, verification_executor, verification_outcome)

K2 = k2()
PREDICATES = frozenset(p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre)
IN_TXN = frozenset(e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn")
MAX_ATTEMPTS = 3                                   # LLD C03.4 max_attempts default (TBC); a task's own value wins
ANCHOR_EVERY_EVENTS = 25     # checkpoint 23 F-core-01 (TBC): anchor the head after this many new events ...
ANCHOR_EVERY_S = 60.0        # ... or this many plane-clock seconds (the conductor also anchors at every round)


class Clock:
    """The control plane's one clock, in the three shapes the components take."""

    def __init__(self, now: Callable[[], datetime]):
        self.now = now

    def dt(self) -> datetime:
        return self.now()

    def ts(self) -> float:
        return self.now().timestamp()

    def iso(self) -> str:
        return self.now().strftime("%Y-%m-%dT%H:%M:%SZ")


def project_binds(view, project_id):
    """Binds of a project-scoped approval (DISCOVERY): the accepted discovery report's digest."""
    d = view.projection("project", project_id)
    digest = None if d is None else d.data.get("discovery_report_digest")
    return {"artifact_digests": [digest]} if digest else None


class _NoReviewJobs:
    """C's JobPort until D's review-job service is composed: ordering a review is refused (fail closed)."""

    def order_review(self, subject, *, rubric_family, project_id=None):
        raise Unavailable("no review budget configured: review jobs are not composed; the review cannot be ordered")


def runtime_manifest_of_records(view, project_id: str) -> tuple[bool, str]:
    """P12 runtime_manifest_current from committed state (checkpoint 12 review E10): the project's ACTIVE runtime
    manifest (record:runtime_manifest of the highest manifest_version, as D's RuntimeManifestRegistry reads it) must
    be bound to the requirements digest of the CURRENT requirements view (D's requirements_view over the same
    view). Missing or STALE (a requirement changed after QA registered it) = refused."""
    rows = [p.data for p in view.projections("record:runtime_manifest")
            if (p.data.get("record") or {}).get("project_id") == project_id]
    if not rows:
        return False, "no runtime manifest registered for the project (QA registers it, FR-VR-36)"
    active = max(rows, key=lambda r: r["record"]["manifest_version"])
    current = requirements_view(view, project_id).digest
    if active["record"].get("requirements_digest") != current:
        return False, "the ACTIVE runtime manifest is bound to other requirements (STALE after a requirement change)"
    return True, ""


def _first_binds(*providers: Callable) -> Callable:
    """One binds provider per subject type: the first provider that knows the artifact answers (C's manual design
    record, then A's design-stage artifacts)."""
    def binds(view, artifact_id):
        for p in providers:
            b = p(view, artifact_id)
            if b is not None:
                return b
        return None
    return binds


POLICY_NODE_ID = "policy_bundle"     # a project's POLICY dependency node (FR-SM-07); its version is the bundle digest
_APPROVAL_LIVE = (("approval", ("GRANTED", "REQUESTED")), ("waiver", ("REQUESTED", "ACTIVE")))


def _project_config_digest(data: Mapping[str, Any]) -> str:
    """Digest of a project's configuration (risk class, budget, owner, evaluation metadata; the state machine's
    bookkeeping excluded): ControlPlane.config_digest, and the config_digest a run records when it starts (R04)."""
    d = thaw(data)
    return record_digest({k: d.get(k) for k in ("project_id", "owner", "risk_class", "budget", "evaluation",
                                                   "request_accepted")})


def _policy_dependents(view: Any, digest: str) -> set[str]:
    """Projects where something depends on a policy bundle other than `digest`: a live approval or waiver binding
    another bundle digest, or a live task whose POLICY dependency_ref names another version (cp22 Fpolicy-02)."""
    out: set[str] = set()
    for machine, live in _APPROVAL_LIVE:
        for p in view.projections(machine):
            b = p.data.get("binds")
            pd = b.get("policy_bundle_digest") if isinstance(b, Mapping) else None
            if p.state in live and isinstance(pd, str) and pd != digest and isinstance(p.data.get("project_id"), str):
                out.add(p.data["project_id"])
    for t in view.projections("task"):
        refs = t.data.get("dependency_refs") or []
        if t.state in TASK_LIVE and isinstance(t.data.get("project_id"), str) and any(
                isinstance(r, Mapping) and r.get("type") == "POLICY" and r.get("version") not in (None, digest)
                for r in refs):
            out.add(t.data["project_id"])
    return out


def _restale_subject_of(ctx: Any) -> None:
    """In the put_record transaction of `ctx.entity_id` (record observer, FR-GT-05): every live approval (A04) and waiver
    (W05) of the record's project whose subject id is that record is offered the stale transition; B's guard
    (`dependency_new_version`: the subject's current binds digest differs from the recorded one) decides, so an
    unchanged binding stays as it is. The approval's own records are never their own subject."""
    _restale_subject(ctx, ctx.entity_id)


def _restale_subject(ctx: Any, rid: str) -> None:
    """Offer A04 / W05 (B's guard decides) to every live approval and waiver of the transaction's project whose subject
    id is `rid`, inside the transaction of `ctx` (an EffectContext)."""
    pid = ctx.command.project_id
    for machine, live in _APPROVAL_LIVE:
        trans = "A04" if machine == "approval" else "W05"
        for a in ctx.view.projections(machine):
            s = a.data.get("subject")
            if a.state in live and a.data.get("project_id") == pid and isinstance(s, Mapping) and s.get("id") == rid:
                ctx.transition(machine, a.entity_id, trans, if_enabled=True)


class ApprovalsPort:
    """C's ApprovalPort onto B's ApprovalService. C binds a content digest; B binds a canonical mapping, so the
    mapping is {"artifact_digests": [<C digest>]} and C's binds provider returns the same shape."""

    # How long a request stays open, and its grant counts (SW3-01, CORE2-01): the owner answers DISCOVERY within a week
    # and every build before the first merge rests on that grant; a request part's resolution holds for as long as its
    # requirement set is built (every requirement's SPEC binding reads it). Any other request: B's default (24 h).
    WINDOW_S = {("DISCOVERY", "project"): 7 * 86400, ("ASK", RESOLUTION_SUBJECT): 90 * 86400,
                ("ASK", "task"): 7 * 86400}

    def __init__(self, service: ApprovalService, project_of: Callable[[Mapping], str]):
        self.service, self.project_of = service, project_of

    def request(self, kind, subject, *, binds_digest, requested_by, must_acknowledge=(), authors=()):
        window = self.WINDOW_S.get((kind, subject["type"]))
        # `authors` (checkpoint 23 B2): the authors of what the approval decides (the requirement set of a
        # REQUIREMENT_REVIEW), so B's separation of duties refuses them as approvers in the committing transaction
        return self.service.request(project_id=self.project_of(subject), kind=kind,
                                    scope={"action": f"approve.{kind}", "target": f"{subject['type']}/{subject['id']}"},
                                    binds={"artifact_digests": [binds_digest]}, subject=(subject["type"], subject["id"]),
                                    requested_by={"id": requested_by, "kind": "agent_role"}, authors=list(authors),
                                    required_acknowledgements=list(must_acknowledge),
                                    **({"expires_in_s": window} if window else {}))

    def grant(self, approval_id, approver, binds_digest):
        """B's A01 by `approver` (its guards decide: authorised human, separation of duties, binds current)."""
        return self.service.grant(approval_id, dict(approver), binds_digest)

    def deny(self, approval_id, approver, *, notes: str = ""):
        """B's A02 by `approver` (its guards decide), with the person's own words why."""
        return self.service.deny(approval_id, dict(approver), notes=notes)


LOCK_ORDER_ENV = "ASMH_LOCK_ORDER_CHECK"     # "1": the debug lock-order checker is on (the test suite sets it)
LOCK_ORDER = "plane lock -> state store -> protected store"


class PlaneLock:
    """The plane's ONE process-wide mutation lock (CP19-01 pi-runtime drill, checkpoint 21).

    Two kinds of thread change the control plane's committed state in one process: the conductor (scheduler loop) on
    the main thread, and the run channels' request threads (a Pi run's control socket: heartbeat lease renewal,
    proposals through the proposal pipeline, results; its model socket: budget reservations). The engine's
    optimistic versions keep each single transaction consistent, but an actor that decides from what it read and then
    acts in later transactions was interleaved by the other kind of thread: the evaluation operator read a DRAFT
    requirement, recorded its PENDING submit and then submitted it, while an elicitation run's requirement.draft
    proposal (request thread) re-attached the set review to every draft in between, so the submit failed "stale entity
    version" and the requirement was never submitted (trial STALLED at round ~15). Re-entrant (an actor's own nested
    calls).

    What runs under it (cold review 4: the coverage stated exactly, not "every mutation"): every state-changing run
    request (SerializedRunEndpoints: heartbeat, proposals, result), every gateway budget reservation (BudgetControl),
    every conductor actor turn except the sandbox workers', and the state changes of a permission request (its
    trajectory record, loop warning and loop suspension), which the permission path hands to `defer` and never runs
    in its 250 ms decision (N4-05). What does NOT: (a) the sandbox workers' turns (`sandbox_worker`: candidate,
    system and integration verification), whose decide-then-act state changes (for example a refusal's record, T20
    and put_record) run unserialized against the request threads, each a guarded transition on state it reads again
    (optimistic versions; nothing serialized them before checkpoint 21 either); (b) a permission request's own policy
    decision (B's logged K6 decision and, for an ASK, its approval request: single transactions); (c) telemetry
    (events: appends its own records); (d) the blocking effects run in `released()` (below), with their per-run
    records (a microVM run's isolation, model provenance and context strategy, written by the runtime while it boots).

    A sandbox run (a container: candidate verification, the null-candidate vacuity run, a microVM boot or teardown) or
    another blocking effect (the source review's export) is never done under it: the workers that run sandboxes take
    no turn lock, and an A-owned step that must run one inside a turn does it in `released()` (asmh.sched.turns
    vacuity_run; Unlocked for the runtime adapters and sandbox backends), which gives the lock up only where it is
    held exactly once by this thread and no INNER lock is (a store lock taken after this one: the state store's, a
    protected store's), so the runs' channels keep answering while it runs.

    Lock order (cold review 4 N4-06): plane lock -> state store -> protected store. A thread may take a later lock
    while it holds an earlier one, never an earlier one while it holds a later one (unless it already holds the
    earlier one too): re-taking this lock while a store's is held, or reading the state store inside a protected store
    call, would deadlock against a thread that took them in order. The protected store's own operator check therefore
    reads no state (OperatorDecision decides it before the call). With `check_order` (LOCK_ORDER_ENV=1, set for the
    test suite) every acquisition out of order raises LockOrderViolation and is kept in `violations`."""

    def __init__(self, *, check_order: bool = False) -> None:
        self._lock = threading.RLock()
        self._owner: int | None = None
        self._depth = 0
        self._inner: list[Callable[[], bool]] = []
        self.check_order = check_order
        self.violations: list[str] = []
        # N4-05: state changes handed over by a thread that must not wait for this lock (the permission path), applied
        # in order under it: by whichever thread next takes it outermost, or by a short-lived applier thread
        self._deferred: deque[Callable[[], Any]] = deque()
        self._applier: threading.Thread | None = None
        self._applier_guard = threading.Lock()
        self.deferred_errors: list[str] = []

    def inner(self, held: Callable[[], bool]) -> None:
        """Register an inner lock by its "held by the calling thread" check (see `released`)."""
        self._inner.append(held)

    def violation(self, what: str) -> None:
        """Report a lock-order violation (debug checker): kept, then raised."""
        msg = f"lock order violated ({LOCK_ORDER}): {what}"
        self.violations.append(msg)
        raise LockOrderViolation(msg)

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        if self.check_order and not self.held() and any(held() for held in self._inner):
            self.violation("the plane lock was taken while this thread holds a store lock")
        ok = self._lock.acquire(blocking, timeout)
        if ok:
            self._owner = threading.get_ident()
            self._depth += 1
            if self._depth == 1 and self._deferred:
                self._apply_deferred()
        return ok

    def release(self) -> None:
        if self._owner != threading.get_ident():
            raise RuntimeError("PlaneLock released by a thread that does not hold it")
        self._depth -= 1
        if not self._depth:
            self._owner = None
        self._lock.release()

    def __enter__(self) -> "PlaneLock":
        self.acquire()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.release()

    def held(self) -> bool:
        """True when the calling thread holds the lock."""
        return self._owner == threading.get_ident()

    @contextmanager
    def released(self) -> Iterator[bool]:
        """Run the block without the lock when this thread holds it exactly once (yields True), else unchanged
        (yields False: not held, held by an enclosing critical section that may not be split, or an inner lock is
        held by this thread)."""
        if not self.held() or self._depth != 1 or any(held() for held in self._inner):
            yield False
            return
        self.release()
        try:
            yield True
        finally:
            self.acquire()

    # ------------------------------------------------------------------------------- deferred state changes (N4-05)
    def defer(self, effect: Callable[[], Any]) -> None:
        """Hand a state change to the serialized path without waiting for the lock: it runs under this lock, after
        every change handed over before it, before the next outermost holder's own work (so a run's result, taken
        under the lock, sees every tool call decided before it), at the latest by an applier thread started here. A
        failing change is logged and kept in `deferred_errors`; the others still run."""
        with self._applier_guard:
            self._deferred.append(effect)
            if self._applier is None:
                self._applier = threading.Thread(target=self._applier_run, name="asmh-plane-deferred", daemon=True)
                self._applier.start()

    def _applier_run(self) -> None:
        while True:
            with self:                       # the outermost acquisition applies the queue
                pass
            with self._applier_guard:
                if not self._deferred:
                    self._applier = None
                    return

    def _apply_deferred(self) -> None:
        while True:
            try:
                effect = self._deferred.popleft()
            except IndexError:
                return
            try:
                effect()
            except Exception as exc:         # noqa: BLE001 - one failed change never drops the others
                self.deferred_errors.append(f"{type(exc).__name__}: {exc}")
                logging.getLogger(__name__).warning("deferred plane state change failed: %s: %s",
                                                    type(exc).__name__, exc)


class OrderCheckedLock:
    """The state store's lock under the debug lock-order checker (PlaneLock.check_order): taking it (not already held
    by this thread) inside a protected store call of this thread is a violation (order: state store before protected
    store), and so is opening a lock-free store read there (`order_check`). Otherwise the wrapped re-entrant lock,
    unchanged."""

    __slots__ = ("_lock", "_later_held", "_plane")

    def __init__(self, lock: Any, later_held: Callable[[], bool], plane: PlaneLock) -> None:
        self._lock, self._later_held, self._plane = lock, later_held, plane

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        self.order_check()
        return self._lock.acquire(blocking, timeout)

    def order_check(self) -> None:
        """The check of `acquire`, also run by a state-store read that takes no lock (its own snapshot, checkpoint 28):
        the store opened inside a protected store call of this thread is out of LOCK_ORDER."""
        if not owned_by_caller(self._lock) and self._later_held():
            self._plane.violation("the state store was read or written inside a protected store call")

    def release(self) -> None:
        self._lock.release()

    def __enter__(self) -> bool:
        return self.acquire()

    def __exit__(self, *exc: Any) -> None:
        self.release()

    def _is_owned(self) -> bool:
        return owned_by_caller(self._lock)


class Unlocked:
    """A runtime object whose BLOCKING effects run outside the plane lock (cold review 4 N4-02).

    The conductor's dispatcher and launcher turns run the K2 runtime effects under the plane lock (PlaneLock): the
    runtime adapter's start (a microVM boot: on a cache miss a rootfs build of up to 20 minutes), resume and cancel
    (stop grace waits), and the sandbox backend's create and destroy. Every live run's heartbeat, proposal and result,
    and every gateway reservation, waited on that lock meanwhile; the shim gives up after 3 x 5 s and two failed
    heartbeats stop the run. Choice (not the whole dispatcher turn unserialized): only the effect itself is run in
    `PlaneLock.released()`. What decides it (the fencing token re-read, the request built from committed state) and
    what records it (the token-checked runtime.* transition, the sandbox record under its idempotency key) still run
    under the lock, as every other outbox handler does; the effect is idempotent per run and token (the adapter's
    run_id:fencing_token idempotency key, the sandbox record's create/destroy keys) and a lease that moved meanwhile
    makes its record stale (refused), so nothing it does can be applied twice or to another lease. Where this thread
    does not hold the lock exactly once (a test, a nested critical section, a store lock of its own),
    `released()` changes nothing. Every other attribute passes through unchanged."""

    __slots__ = ("_target", "_lock", "_effects")

    def __init__(self, target: Any, lock: "PlaneLock", effects: Iterable[str]) -> None:
        object.__setattr__(self, "_target", target)
        object.__setattr__(self, "_lock", lock)
        object.__setattr__(self, "_effects", frozenset(effects))

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._target, name)
        if name not in self._effects or not callable(value):
            return value
        lock = self._lock

        def unlocked(*a: Any, **kw: Any) -> Any:
            with lock.released():
                return value(*a, **kw)
        unlocked.__name__, unlocked.__doc__ = name, getattr(value, "__doc__", None)
        return unlocked

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(self._target, name, value)

    def __repr__(self) -> str:
        return f"Unlocked({self._target!r})"


# the runtime adapter's (K1 start/resume/cancel) and the sandbox backend's (create/destroy) blocking effects
ADAPTER_EFFECTS = ("start", "resume", "cancel")
SANDBOX_BACKEND_EFFECTS = ("create", "destroy")


def owned_by_caller(lock: Any) -> bool:
    """True when ``lock`` (a threading.RLock, or None) is held by the calling thread."""
    owned = getattr(lock, "_is_owned", None)
    return bool(owned()) if callable(owned) else False


class SerializedRunEndpoints(RunEndpoints):
    """C's B2 run endpoints with every state-changing request (heartbeat: lease renewal; proposals: the proposal
    pipeline; result: R12/R13 and T06) under the plane's mutation lock (PlaneLock). A permission request is not: its K1
    250 ms decision must not wait for a conductor turn, so it is decided without the lock and its state changes (the
    trajectory record, the loop warning and suspension) are handed to PlaneLock.defer, applied under the lock before
    the next holder's work (cold review 4 N4-05; its policy decision log is B's single transaction); telemetry
    (events) is not either: it only appends its own records. Two deliveries of one request (the runtime retries with the SAME idempotency key when
    its first delivery is slow) are handled one after the other, so the second replays the first's reply."""

    UNSERIALIZED = frozenset({"permission", "events"})
    AT_LIMIT_REFUSED = frozenset({"heartbeat", "permission", "proposals", "result"})

    def __init__(self, *, mutations: PlaneLock, rejection: RejectionLimitSuspension | None = None, **kw: Any) -> None:
        super().__init__(**kw)
        self.mutations = mutations
        self.rejection = rejection
        self._bound: set[str] = set()            # runs whose limit is recorded (record:rejection_limit)

    def _once(self, endpoint: str, run: Any, body: Mapping[str, Any], scope: str):
        """FR-POL-08 (CP25-04): after authentication and the lease check, a run at its rejection limit (its DENYs in
        the durable decision log, `rejection.reached`) is suspended (K2 T07 coupled with R05) and the request is
        refused: a tool call is DENY `rejection_limit_reached`, a heartbeat is answered REVOKED (K1 s5: the shim stops
        the runtime), a proposal or result is 409 REJECTION_LIMIT_REACHED; each refusal is logged (request.rejected).
        This covers the window before the suspension is applied (the permission path hands it to PlaneLock.defer) and
        a suspension T07 refused (no checkpoint): the run never acts again either way. Once T07 has committed the
        lease is released and every request already fails the lease check (409, a lease reason). A permission or
        proposal request that itself reaches the limit (its decision logged a DENY) suspends the run after it."""
        lim = self.rejection
        if lim is None or endpoint not in self.AT_LIMIT_REFUSED:
            return super()._once(endpoint, run, body, scope)
        if run.run_id not in self._bound:        # CR-0027: the run's limit, recorded before its first decision
            lim.bind(run.run_id, task_id=run.task_id, project_id=run.project_id)
            self._bound.add(run.run_id)
        if lim.reached(run.run_id):
            self._suspend_at_limit(endpoint, run)
            return self._refuse_at_limit(endpoint, run, body)
        reply = super()._once(endpoint, run, body, scope)
        if endpoint in ("permission", "proposals") and lim.reached(run.run_id):
            self._suspend_at_limit(endpoint, run)
        return reply

    def _fail_output(self, run: Any, endpoint: str, body: Mapping[str, Any], issues: list) -> None:
        """Cold review 26 (FR-POL-08, equivalent defect): malformed output from a run at its rejection limit is not
        R13 (OUTPUT_INVALID couples T09: FAILED_RETRYABLE, then T14 READY and a fresh run whose denial count starts
        at zero). The rejection limit decides the task instead (T07, else T10 with the owner's escalation); the result
        endpoint already holds the plane lock. Under the limit: R13 as before."""
        lim = self.rejection
        if lim is not None and lim.reached(run.run_id):
            lim.suspend(run.run_id)
            return
        super()._fail_output(run, endpoint, body, issues)

    def _suspend_at_limit(self, endpoint: str, run: Any) -> None:
        lim = self.rejection
        if endpoint in self.UNSERIALIZED:        # K1 250 ms: never wait for the plane lock (N4-05)
            self.mutations.defer(lambda: lim.suspend(run.run_id))
        else:                                    # this request already holds the plane lock
            lim.suspend(run.run_id)

    def _refuse_at_limit(self, endpoint: str, run: Any, body: Mapping[str, Any]):
        from asmh.adapters.api import Reply
        with self._store.transaction() as uow:
            self._sink.stale_request(uow, run, endpoint, {k: body.get(k) for k in ("lease_id", "fencing_token")},
                                     REJECTION_LIMIT_REACHED)
        if endpoint == "permission":
            if getattr(self._policy, "settles", False) is True and callable(getattr(self._policy, "refuse", None)):
                # CR-0033 / CP27-03 (K6 section 5): the refusal is the request's one LOGGED decision, settled under the
                # request's key (a log that cannot be written answers nothing: 503); was a decision id in no log
                key = f"b2:{run.run_id}:permission:{body['idempotency_key']}"
                try:
                    d = dict(self._policy.refuse(run, dict(body), reason="rejection_limit_reached", request_key=key))
                except Conflict as e:
                    if e.extensions.get("reason") != REQUEST_REFUSED:
                        raise
                    d = None
                if d is None or d.get("decision") != "DENY":
                    # cold review D4: the key was settled by an ALLOW/MODIFY/ASK/DEFER before the limit: at the limit
                    # no non-DENY is answered; the request gets no decision (409, the shim fails closed)
                    raise Conflict(f"permission: run {run.run_id} reached its rejection limit and is suspended "
                                   f"(FR-POL-08); the request's earlier decision is not answered",
                                   reason=REJECTION_LIMIT_REACHED, run_id=run.run_id)
                return Reply(200, d)
            return Reply(200, self._deny(run, body, "rejection_limit_reached"))
        if endpoint == "heartbeat":
            return Reply(200, {"run_id": run.run_id, "status": "REVOKED"})
        raise Conflict(f"{endpoint}: run {run.run_id} reached its rejection limit and is suspended (FR-POL-08)",
                       reason=REJECTION_LIMIT_REACHED, run_id=run.run_id)

    def handle(self, endpoint: str, run_id: str, *, token: str | None, idempotency_key: str | None, body: Any):
        if endpoint in self.UNSERIALIZED:
            return super().handle(endpoint, run_id, token=token, idempotency_key=idempotency_key, body=body)
        with self.mutations:
            return super().handle(endpoint, run_id, token=token, idempotency_key=idempotency_key, body=body)


class OperatorDecision:
    """D's protected store's `operator_allowed` port, decided BEFORE the store call (cold review 4 N4-06).

    D's store asks `operator_allowed(project)` inside a call (its access check for the evaluation operator principal,
    and record_review for a TEST_REVIEW the operator decided), i.e. with the protected store's lock held; the
    composition's answer reads the state store (the project's evaluation data and the operator rule), which inverted
    the lock order (LOCK_ORDER: state store before protected store) and would deadlock against a thread holding the
    state store and waiting for the protected one. Now SerializedStore calls `decide()` before its outermost call
    takes the store's lock, and the port answers from that decision only (no state access inside the call). The
    answer is the composition's own (`ControlPlane.operator_allowed`: False at once, with no read, on every production
    composition, which has no operator rule port). Per thread; cleared after the call; never decided: False (fail
    closed)."""

    def __init__(self, project_id: str, allowed: Callable[[str], bool]) -> None:
        self.project_id, self._allowed, self._local = project_id, allowed, threading.local()

    def decide(self) -> None:
        self._local.allowed = self._allowed(self.project_id) is True

    def clear(self) -> None:
        self._local.allowed = False

    def __call__(self, project_id: str) -> bool:
        return project_id == self.project_id and getattr(self._local, "allowed", False) is True


class SerializedStore:
    """One process-wide store object behind one re-entrant lock: every method call on it runs alone.

    D's persistent protected test store keeps its whole state in memory and writes it through, one SQLite transaction
    per public call, with a seal over the state and a count of the access-log rows it wrote. It is not safe for
    concurrent calls in one process, and the plane shares ONE instance per project across threads: the conductor's
    workers call it on the main thread while a Pi run's control channel calls it from its request threads (a
    protected_test.submit proposal: admit, reference, review_facts). Unserialized, one thread's flush counted the other
    thread's log entry as written (Conflict "N on disk, N+1 expected"), the reload that followed emptied the state
    under the other call, and a seal written over a state other than the rows beside it made the file refused for good
    ("state seal mismatch"). Attributes that are not methods pass through unchanged (reads and writes).

    With `operator` (OperatorDecision), the operator check is decided before the outermost call takes the lock
    (N4-06: no state-store access from inside a protected store call).

    Checkpoint 24 round 3 (FR-GT-05): a call in ROUTED changes what an approval binds (the candidate evidence of a
    qualification review packet). It is served only inside :meth:`routing`, which ControlPlane.record_qualification_evidence
    opens in the put_record transaction that re-offers A04 to the approvals binding it; called any other way (the plane's
    store handed out by ``protected_store_of``) it is refused, so no path changes the binding outside that transaction."""

    __slots__ = ("_store", "_lock", "_operator", "_routed", "_before")
    ROUTED = frozenset({"record_qualification_evidence"})

    def __init__(self, store: Any, *, operator: OperatorDecision | None = None, before: Callable[[str], None] | None = None) -> None:
        """`before(name)`: called before the outermost call takes the lock, as the operator check is (DEC28-02: what is approved is shown to
        the verification controller's service first)."""
        object.__setattr__(self, "_before", before)
        object.__setattr__(self, "_store", store)
        object.__setattr__(self, "_lock", threading.RLock())
        object.__setattr__(self, "_operator", operator)
        object.__setattr__(self, "_routed", threading.local())

    @contextmanager
    def routing(self):
        """The control plane's own route for a ROUTED call (this thread, for the duration of the block)."""
        prior = getattr(self._routed, "on", False)
        self._routed.on = True
        try:
            yield self
        finally:
            self._routed.on = prior

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._store, name)
        if not callable(value) or getattr(value, "__self__", None) is not self._store:
            return value
        if name in self.ROUTED and not getattr(self._routed, "on", False):
            raise PolicyDenied(f"protected store {name} changes what approvals bind: only through the control plane "
                               "(ControlPlane.record_qualification_evidence), whose transaction marks them STALE "
                               "(FR-GT-05)")
        lock, operator, before = self._lock, self._operator, self._before

        def serialized(*a: Any, **kw: Any) -> Any:
            outer = operator is not None and not owned_by_caller(lock)
            if outer:                        # state store first (LOCK_ORDER), never inside the call
                operator.decide()
                if before is not None and name not in PROTECTED_LOOK_UPS:
                    before(name)
            try:
                with lock:
                    return value(*a, **kw)
            finally:
                if outer:
                    operator.clear()
        serialized.__name__, serialized.__doc__ = name, value.__doc__
        return serialized

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(self._store, name, value)

    def __repr__(self) -> str:
        return f"SerializedStore({self._store!r})"

    def held_by_caller(self) -> bool:
        """True while the calling thread is inside a call on this store (PlaneLock.inner)."""
        return owned_by_caller(self._lock)


def _mount_plan_check(assurance_type: str, mounts: Any, network: str, identity: str | None) -> None:
    """D's FR-VR-22 mount-plan check (asmh.verify.api.check_mount_plan: Mount records in, problems returned) in the
    shape B's plan_vm calls ((store, mode) pairs; a problem raises). Fail closed."""
    from asmh.verify.api import Mount, check_mount_plan
    ms = [m if isinstance(m, Mount) else Mount(store=m[0], mode=m[1]) for m in mounts]
    problems = check_mount_plan(assurance_type, ms, network, identity)
    if problems:
        raise PolicyDenied(f"{assurance_type} sandbox plan refused (FR-VR-22)", issues=list(problems))


def class_refusal_of(req: Any) -> str | None:
    """CP26-02: why the composer's requirements `req` carry a class the runtime phase refuses, or None."""
    from asmh.core.api import RUNTIME_PHASE, class_refusal
    return class_refusal(getattr(req, "data_classes", None), RUNTIME_PHASE)


def _run_profile(task_data: Mapping[str, Any]) -> str | None:
    """CR-0014: a VERIFICATION_JOB run's Z4 execution profile from D's C13.14 assurance table (TEST_AUTHORING ->
    test_author, ...), recorded on the run for B's sandbox manager; an unknown assurance type has none ("": the lease
    fails closed). Other tasks: None (B plans from the task role)."""
    if task_data.get("kind") != "VERIFICATION_JOB":
        return None
    return (ASSURANCE.get(str(task_data.get("assurance_type"))) or ("",))[0]


_EVIDENCE_ID = re.compile(r"evd_[0-9A-HJKMNP-TV-Z]{26}\Z")


def _named_evidence(value: Any, under: bool = False) -> set[str]:
    """Every evidence id a record names: an `evd_` id under a field whose name says evidence."""
    if isinstance(value, Mapping):
        return set().union(*(_named_evidence(v, under or "evidence" in str(k)) for k, v in value.items()))
    if isinstance(value, (list, tuple)):
        return set().union(*(_named_evidence(v, under) for v in value))
    return {value} if under and isinstance(value, str) and _EVIDENCE_ID.match(value) else set()


def restored_tree_problems(clean: Any, cipher: Any, *, sample: int = 8) -> list[str]:
    """SEC-02: whether the restored evidence and artifact stores are the ones the restored state needs. Every evidence id a
    readable project's restored records name is in that project's restored evidence store, and the newest evidence rows
    and artifact objects open with the RESTORED keys (an artifact to its own digest)."""
    import sqlite3
    from asmh.core.api import SqliteStateStore
    from asmh.thread.api import ArtifactStore, EvidenceStore
    from asmh.security.api import KeyUnavailable
    out: list[str] = []
    held: dict[str, set[str]] = {}
    for f in listing.entries(clean / "trees" / "evidence", "*.sqlite"):
        pid = f.stem
        if not cipher.readable(pid):
            continue
        ev = EvidenceStore(f, None, project_id=pid, cipher=cipher)
        try:
            held[pid] = {r[0] for r in ev._conn.execute("SELECT evidence_id FROM evidence WHERE kind='EVIDENCE'")}
            newest = ev._conn.execute("SELECT record_id FROM evidence ORDER BY seq DESC LIMIT ?", (sample,)).fetchall()
            for (rid,) in newest:
                ev._envelopes("record_id = ?", (rid,))
        except (sqlite3.Error, PolicyDenied, ValueError) as e:
            out.append(f"restored evidence of {pid} does not open: {e}"[:300])
        finally:
            ev.close()
    state = SqliteStateStore(clean / "state.db", verify_on_open=False)
    state.content_cipher = cipher
    named: dict[str, set[str]] = {}
    with state.read() as u:
        for p in u.projections.list():
            if isinstance(p.data.get("project_id"), str):
                named.setdefault(p.data["project_id"], set()).update(_named_evidence(p.data))
    for pid, ids in sorted(named.items()):
        missing = sorted(ids - held.get(pid, set()))
        if missing and cipher.readable(pid):
            out.append(f"the restored state of {pid} names {len(missing)} evidence records that the backup does not hold: "
                       f"{', '.join(missing[:3])}")
    objects = [f for f in listing.entries(clean / "trees" / "artifacts", "prj_*", "??", "*")
               if f.suffix not in (".class", ".expired") and not f.name.startswith(".")]
    for f in sorted(objects, key=lambda p: p.stat().st_mtime_ns, reverse=True)[:sample]:
        root = f.parent.parent
        if cipher.readable(root.name):
            try:
                ArtifactStore(root, project_id=root.name, cipher=cipher).get("sha256:" + f.name)
            except (PolicyDenied, NotFound, Conflict, ValidationError, OSError) as e:
                if isinstance(e, KeyUnavailable) and e.key_status == "EXPIRED":
                    continue                       # SEC-01: deleted since the backup, at the end of its retention period
                out.append(f"restored artifact {root.name}/{f.name[:12]} does not open: {e}"[:300])
    return out


@dataclass
class ControlPlane:
    store: StateStore
    directory: Directory
    clock: Clock
    binds: Mapping[str, Callable] = field(default_factory=dict)
    review_jobs: Any = None
    lease_ttl: float = 300.0
    # Environment ports (the process that runs the control plane supplies them; absent = fail closed):
    evidence_store_of: Callable[[str], Any] | None = None          # project -> B's EvidenceStore (T12, capabilities)
    current_versions_of: Callable[[str, Mapping], Any] | None = None   # (project, task data) -> CurrentVersions
    criterion_results: Callable | None = None                      # capability register evidence per criterion
    # project -> active profiles (threat model rule, K6 project.profile). None (default): the project's committed
    # profile_ids, read from the same view as the decision (cp22 Fe2e-05: never "no profile" by default)
    profiles_of: Callable[[str], Any] | None = None
    # CR-0028 rule 2 (checkpoint 27 cold review 2): the model-profile store (LLD C05.2, asmh.router.api.ModelProfiles:
    # profile ref -> digest-pinned K5 profile) the plane's usage-record readers resolve each record's pinned profile
    # from (require_paid_accounting). Set by runtime_path(profiles=). None: every usage record is reported (fail closed)
    model_profiles: Any = None
    trace_impact: Callable | None = None                           # replanner impact; default B's trace_impact
    revoked_evidence: Callable[[], Any] | None = None              # signed revocations over the project stores (A11)
    waiver_authority: Any = None                                   # B WaiverAuthority (signed owner authorization)
    # DEC28-06 (LLD-0.4): the harness settings this plane is started with. Only a key the plane enforces is accepted
    # (asmh.core.plane_config.ENFORCED: gates.non_waivable_items); any other restriction is refused by name
    configuration: Mapping[str, Any] | None = None
    workspace_of: Callable[[Mapping], Any] | None = None           # run data -> its Git work tree (checkpoints)
    # C batch 22: run id -> the run's host Git work tree, for the RUN checkpoint a blocking consultation takes just
    # before T07 (None for a run without one, e.g. a store-profile run). Absent = no checkpoint port: T07 stays refused
    run_work_tree_of: Callable[[str], Any] | None = None
    # FR-CP-04 (CP19-07, S1.3.1): a RUNNING run is checkpointed when its task changed since its last checkpoint (the
    # first one once the task is RUNNING) and at least every `checkpoint_every_s` seconds of plane time while it runs
    checkpoint_every_s: float = 300.0
    review_budget: Mapping[str, Any] | None = None                 # D's review jobs; None = not composed
    runtime_guards: Mapping[str, Callable] = field(default_factory=dict)   # C RuntimeGuards(catalogue).guards()
    runtime_for: Callable[[Mapping], Any] | None = None            # C catalogue.select(task).runtime
    call_reservation_for: Callable[[Mapping], Any] | None = None   # task -> what one model call of its run reserves
    _paid_models = False                                           # a paid model route was composed (model_gateway_for)
    max_live_runs: int | None = 4                                  # agent runs of one kind in a project at one time (a sandbox each)
    fleet_capacity: int | None = None                               # phase 7: agent runs of all projects together, shared fairly (asmh.sched.fleet)
    # S1.16.1 predicate sources not delivered by any owner yet (absent = the predicate refuses, fail closed):
    brownfield_verified: Callable[[Mapping], bool] | None = None    # repository index confirms a brownfield baseline
    system_evidence: Callable[[Any, str], Any] | None = None        # P12: outcomes of CURRENT system-level evidence
    runtime_manifest: Callable[[Any, str], Any] | None = None       # P12: D RuntimeManifestRegistry.active(...)
    retirement_evidence: Callable[[Any, str, set], Any] | None = None   # P18: retirement steps with signed PASS
    protected_store_of: Callable[[str], Any] | None = None          # project -> D's ProtectedTestStore (P07, SR-15)
    # CR-0024 C4: the verification controller's executor for D's null-candidate vacuity run of a protected test before a
    # development TEST_REVIEW, PER PROJECT (cold review N2-15: one shared executor and port, set by whichever plane was
    # composed first and last, answered for every project of a multi-project plane). project id -> (executor, port_of)
    # registered by that project's verification plane (`register_vacuity`); a project with none is not run, so its
    # vacuity stays NOT_RUN and the operator's rule v6 refuses the TEST_REVIEW (fail closed)
    vacuity_ports: dict = field(default_factory=dict)
    # owner decision 9 (CR-0022): project id -> the performance calibrations of its verification plane, which registers them;
    # a project with none has every PERFORMANCE oracle refused at protected_test.submit
    calibration_ports: dict = field(default_factory=dict)
    # checkpoint 23 full review Fverify-03: project id -> (versions, system_evidence) of that project's verification
    # plane, its readers bound to the plane's live EnvironmentCurrency (register_currency). For a registered project
    # they replace the free `current_versions_of` / `system_evidence` kwargs at T12, T22, P10 and P12; the qualified
    # trial runner refuses a project whose registered readers are not its plane's env-bound ones
    currency_ports: dict = field(default_factory=dict)
    # D's persistent tier-2 store (review A4/RC3): with `protected_root` and no explicit protected_store_of, every
    # project's store is persistent_protected_store(root, ...) (SQLite, sealed, controller-only location; refused when
    # the root is inside or contains any of `sandbox_roots`, the roots every run sandbox and workspace lives under)
    protected_root: Any = None
    # owner decision I of 2026-12-27: the session with the verification controller's own process (asmh.verify.api.VerificationService of this
    # plane's project), which holds the protected tests; this process then has no `protected_root` and no test's body
    verification_service: Any = None
    # checkpoint 24 round 3 (FR-VR-17, S1.9.8). OWNER HOOK: (project_id, rubric family) -> the owner-approved K5
    # verification-rubric the verification controller assigns to that family's judge jobs. The items of the
    # derivation_scope rubric (and of every other family) are an OWNER decision, not code: no rubric composed (the
    # default) refuses every rubric_score.submit of the family, naming that decision (fail closed).
    rubric_of: Callable[[str, str], Mapping[str, Any] | None] | None = None
    sandbox_roots: tuple = ()
    protected_seal_key: bytes | None = None
    trace_extra: Callable[[str, str, str], Any] | None = None       # (project, node type, id) -> version: TEST, EVIDENCE
    # CR-0012: the evaluation operator's rule port (asmh.evals RuleCheck of the owner-approved protocol). None (every
    # production composition) = the operator is refused everywhere; only the trial conductor's composition sets it.
    operator_rule_current: Callable[[Mapping[str, Any]], tuple[bool, str]] | None = None
    # B's PolicyEngine over the active signed bundle: I01 policy_allow_current re-decides every intent's K6 action
    # (None = every intent is refused at I01, fail closed)
    policy_engine: Any = None
    # cold review 4 N4-06: the debug lock-order checker (PlaneLock.check_order; the test suite turns it on)
    lock_order_check: bool = field(default_factory=lambda: os.environ.get(LOCK_ORDER_ENV) == "1")
    # checkpoint 22 Fcore-01 (LLD C02.1/C02.3, NFR-AU-01): asmh.core.api LogAnchor, the control plane's signed
    # (project, seq, hash) checkpoints of the event log in a file outside the store and every sandbox. start()
    # verifies the chain against them; the maintenance job anchors the verified heads. None = truncation of an
    # unanchored tail is detectable only by projection divergence, and a qualified trial refuses the plane
    log_anchor: Any = None
    # checkpoint 23 fix wave Fruntime-01 (C06.7, FR-IN-03): the owner's reviewer register (asmh.evals.reviewers
    # ReviewerTrust over governance/reviewers/register.json) that authenticates a person's SIGNED requirement review and
    # stakeholder map (tools/reviewer_cli.py requirement-review / stakeholder-map). Only that path records `use: HUMAN`.
    # None = no HUMAN requirement review can be recorded (fail closed; in-process stand-ins are DEVELOPMENT)
    reviewer_trust: Any = None
    # checkpoint 23 pass 2 P2-RV-01: the review directory of the person's signed requirement review and stakeholder map
    # on a K4 deployment (asmh.evals.requirement_review.SignedRequirementReview): its packets are written and its signed
    # files ingested by the `signed_requirement_review` maintenance job. None = no file channel on this plane (a
    # runner composes the same step as a conductor worker). From phase 2 on also the owner's research decisions. Both are made
    # by asmh.sched.api.owner_channel(register, directory); start() reports a phase 2 plane without them (startup_problems)
    requirement_review_dir: Any = None
    # SW4-02 (FR-VR-11): the owner's file channel for single operations (asmh.sched.owner_operations.OwnerOperations),
    # run by the `owner_operations` maintenance job. None = the plane takes no owner operation. `evidence_producers`:
    # project -> the producer that signs a K3 revocation record as the verification controller (the project's
    # verification plane registers its own)
    owner_operations: Any = None
    products: dict[str, Any] = field(default_factory=dict)       # project -> its verification plane's ProductValidation
    repository_hosts: dict[str, Any] = field(default_factory=dict)       # phase 3 (S3.1.1): project -> asmh.api RepositoryHostAdapter
    release_paths: dict[str, Any] = field(default_factory=dict)  # phase 4: project -> asmh.sched.release_path.ReleasePath
    evidence_producers: dict[str, Any] = field(default_factory=dict)
    # checkpoint 24 (S1.17.3, FR-POL-12; S1.17.5): the AI governance profile (B's asmh.security.api validate_profile:
    # every element with a named human owner). With it, every model gateway this plane builds (model_gateway_for)
    # gates each call through B's ModelInventory over THIS plane's engine and the run's project's supplier register
    # (model_inventory), unless the caller composes its own inventory over the same engine. None = the plane composes
    # no inventory gate: model_inventory_problems names it and a qualified trial refuses the plane.
    ai_governance: Mapping[str, Any] | None = None
    # Phase 2 groundwork (w2 batch 4; not authorised before phase 1 acceptance, so every default keeps phase 1 as is):
    # S2.7.2 SR-26 (LLD C06.6): project -> production hosts of the environment registry, and project -> trajectory
    # constraints registered for it. With either composed, T12 (mandatory_obligations_pass) and the merge decision
    # (trajectory_open, through `trajectory_of`) refuse a task while an unreviewed MANDATORY trajectory FAIL stands.
    production_hosts_of: Callable[[str], Any] | None = None
    trajectory_constraints_of: Callable[[str], Any] | None = None
    # S2.2.4 (FR-AC-04): planner admission check 10, design first for IMPLEMENTATION tasks (None: on from phase 2)
    design_first: bool | None = None
    # Phase 2 (C09): the research controller (asmh.research.api.ResearchController) and the run's sandbox profile
    # (run -> profile id, from the plan the run was launched with). None = research committers and the automated P05
    # route are not composed (phase 1 behaviour: expert-review route, fail closed above it).
    research_factory: Callable[[Any], Any] | None = None           # engine -> ResearchController(engine, ...)
    research_run_profile: Callable[[Any], str | None] | None = None
    # The deployed phase of this plane's phase 2 behaviour (C08 repository index, C09 research, C10 design compiler, C06
    # constraints, C18 trace, C13 product exploration); RUNTIME_PHASE unless a composition states another. Below 2 nothing
    # changes. `research_settings`: the policy of the C09 plane composed by default from 2 (asmh.sched.phase2_research)
    deployed_phase: int = RUNTIME_PHASE
    research_settings: Any = None

    def __post_init__(self):
        # phases 3 to 6: the phase the machines are enabled at, the release machine and the ports its owners compose (compose_release):
        # what is not composed refuses
        enabled_phase = self._enabled_phase()
        self.release_machine = ReleaseMachine(self)
        self._trackers: dict[str, Any] = {}                    # project -> its issue tracker (S3.1.2)
        self.operations: Any = None                            # asmh.ops.api.Operations: incidents, repairs, retirement
        self.worker_isolation: Callable[[Any, Any], Mapping[str, str] | None] | None = None       # asmh.sched.parallel.api.container_isolation
        self.nversion: NVersion | None = None
        self.parallel = ParallelWriters(isolation=lambda view, task: self.worker_isolation(view, task) if self.worker_isolation else None,
                                        enabled_phase=enabled_phase, nversion=lambda view, task: self.nversion.waits(view, task)) if enabled_phase >= 5 else None
        self.coordination: Coordination | None = None                                             # S5.4.3 (CR-0150): from enabled phase 5
        self.phase2_research = compose_research(self)
        if self.phase2_research is not None:
            self.research_factory = self.research_factory or self.phase2_research.controller
            self.research_run_profile = self.research_run_profile or self.phase2_research.run_profile()
        self.startup_problems: list[str] = []   # what start() found missing in the composition (logged; nothing is opened by it)
        self._started = None                    # Fcore-02: this plane object's C02.7 recovery outcome (start())
        self._start_lock = threading.Lock()
        self._in_start = threading.local()      # F-core-02 (cp23): recovery() of an anchored plane only inside start()
        self._anchored_at: float | None = None  # F-core-01 (cp23): plane-clock time of this process's last anchor
        self._placement_checked = False         # Fcore-07: the state store's placement was audited
        self._closed_gate_items = closed_by(self.configuration)       # refused here: a setting this plane does not enforce
        self._require_store_placement()
        # CR-0029: the governance phase profile is checked when the plane starts (and again at every admission and
        # use): a profile that is absent, altered or an older copy refuses every data admission of this plane
        from asmh.core.api import phase_profile_problem
        self.phase_profile_problem_at_start = phase_profile_problem()
        # CP19-01 pi-runtime drill: the ONE process-wide lock every control-plane mutation of a channel request
        # thread and every conductor turn runs under (PlaneLock)
        self.mutations = PlaneLock(check_order=self.lock_order_check)
        # its inner locks, in LOCK_ORDER: the state store's (a store.read()/transaction() open on this thread) and every
        # persistent protected store's (a call on it open on this thread)
        self.mutations.inner(lambda: owned_by_caller(getattr(self.store, "_lock", None))
                             or bool(getattr(self.store, "reading_here", lambda: False)()))
        self.mutations.inner(self._protected_held)
        if self.lock_order_check and callable(getattr(getattr(self.store, "_lock", None), "_is_owned", None)):
            # the state store's lock taken inside a protected store call is an inversion (N4-06)
            self.store._lock = OrderCheckedLock(self.store._lock, self._protected_held, self.mutations)
        if self.verification_service is not None and (self.protected_root is not None or self.protected_store_of is not None):
            raise ValidationError("the protected tests lie with the verification controller's service or here, never both")
        if self.protected_store_of is None and (self.protected_root is not None or self.verification_service is not None):
            self._persistent_stores: dict[str, Any] = {}
            self._persistent_lock = threading.Lock()         # two threads never load the same file twice
            self.protected_store_of = self._persistent_store
        self.subject_binds = {"project": project_binds, "artifact": _first_binds(artifact_binds, design_binds),
                              "task": task_binds,
                              "side_effect_intent": intent_binds,       # I06/I09 ESCALATION, I07 resolution
                              "release": self.release_machine.binds,    # STAGING_DEPLOY, RELEASE, L15 ESCALATION
                              "requirement": compose_binds(requirement_binds, self._spec_binds),
                              "protected_test": protected_test_binds(                   # D: TEST_REVIEW (FR-VR-06)
                                  lambda pid: self.protected_store_of(pid) if self.protected_store_of else None),
                              # D/B: the human TEST_REVIEW after EXIT's qualification packet (CR-0024 C7/C8): the
                              # test's current binds plus the candidate evidence ids the person was shown
                              QUALIFICATION_SUBJECT: qualification_test_binds(
                                  lambda pid: self.protected_store_of(pid) if self.protected_store_of else None),
                              "judged_review": judged_review_binds,     # D: human judged review (CR-0017 part 2)
                              RESOLUTION_SUBJECT: request_resolution_binds,   # C: owner resolution (CR-0021)
                              # C: the human REQUIREMENT_REVIEW verdict record (cp22 F-runtime-02, C06.7)
                              QUALITY_SUBJECT: requirement_review_binds,
                              RISK_SUBJECT: risk_binds,     # B: RISK_ACCEPTANCE of a registered risk (FR-POL-13)
                              WAIT_SUBJECT: wait_binds,     # A: escalated persistent wait (checkpoint 23 B7)
                              **phase2_compat.subject_binds(self),      # S2.7.4: K06 architect review (from phase 2)
                              # B: policy ASK approvals (PEP run path, dep.add, the dependency view review) bind the
                              # active signed bundle (cp22 Fpolicy-01: without it no policy ASK could be granted)
                              **({ASK_SUBJECT: policy_scope_binds(self.policy_engine.registry)}
                                 if self.policy_engine is not None else {}),
                              **dict(self.binds)}
        self.phase2: Any = None                 # the phase 2 controllers (composed below, once the engine exists)
        if self.design_first is None:
            self.design_first = self.deployed_phase >= 2
        if self.deployed_phase >= 2:
            from asmh.sched.phase2 import subject_binds as phase2_binds
            self.subject_binds = {**phase2_binds(self), **self.subject_binds}
        self.late: LatePhases | None = None     # phases 3 and 6, from enabled phase 3 (composed below)
        self.subject_binds = {**late_binds(self), **self.subject_binds}
        if self._paper is not None:
            self.subject_binds = {**self._paper.subject_binds(), **self.subject_binds}
        self.leases = LeaseManager(None, clock=self.clock.ts, ttl=self.lease_ttl)
        self.lifecycle = ProjectLifecycle()
        self.task_effects = TaskRunEffects(runtime_for=self.runtime_for, profile_for=(_run_profile if self.phase2_research is None else
                                                        self.phase2_research.profile_for(_run_profile)),
                                           policy_bundle_of=(self.policy_bundle_in_force
                                                             if self.policy_engine is not None else None))
        self.replanner = Replanner(impact=self.trace_impact or trace_impact, marks=(stale_mark,))   # D: gates STALE
        self.capabilities = ProjectCapabilities(None, criterion_results=self.criterion_results
                                                or self._store_criterion_results,
                                                hold=self._hold, escalate=self._escalate, clock=self.clock.dt,
                                                cycle_facts=self._cycle_facts)
        self.approval_guards = ApprovalGuards(self.directory, self.subject_binds, clock=self.clock.dt,
                                              closed_by_plane=self._closed_gate_items,
                                              waiver_authority=self.waiver_authority,
                                              revoked_evidence=self.revoked_evidence,
                                              operator_rule_current=self.operator_rule_current,
                                              operator_rule_digest=self._operator_rule_digest,
                                              merge_binding_current=self._merge_binding_current,
                                              policy_engine=self.policy_engine,
                                              decision_context=self._intent_decision_context, enabled_phase=enabled_phase,
                                              intent_claims={**{k: self.release_machine.claim for k in (*STAGE_OF, "ROLLBACK")}, "TICKET": self._ticket_claim},
                                              deploy_covered=self.release_machine.covered,
                                              spec_quality=partial(spec_quality_problem, other_person=self.other_person))
        # CR-0021: a request part's exclusion, ambiguity or conflict counts as resolved only through B's owner-only
        # reader (a GRANTED owner ASK decided by a human owner, bound to the current resolution record)
        compose_resolution_reader(self.approval_guards.owner_resolution_current)
        self._books: dict[str, DiagnosisBook] = {}
        self.repositories: dict[str, RepositoryUnderstanding] = {}      # phase 2: project -> its C08 index job
        self.design_compiler: DesignCompiler | None = None              # phase 2: C10, composed below
        self.owners: dict[str, str] = {}
        guards: dict[str, Callable] = {}
        scoped = {n: dict(ps) for n, ps in self.approval_guards.machine_scoped().items()}       # B: approval, waiver
        for n, ps in self.replanner.machine_scoped().items():                                  # A: task
            clash = set(scoped.setdefault(n, {})) & set(ps)
            if clash:
                raise ValidationError(f"{n}: machines {sorted(clash)} offered by A and B")
            scoped[n].update(ps)
        # the run's Git work tree for C02.checkpoints: `workspace_of` (run data), else the plane's `run_work_tree_of`
        # (run id), read at use so a runtime composed later (PiTrial.bind) supplies it: tag_last_good then records a
        # build run's verified candidate from its tree when the run ended between two checkpoint rounds
        self.checkpoints = Checkpoints(None, workspace_of=self.workspace_of or self._run_tree_of_run,
                                       clock=self.clock.ts)
        parts = (("A", self.leases.guards()), ("A", BudgetControl.guards()), ("A", self.checkpoints.guards()), ("A", (SchedulerGuards(enabled_phase=enabled_phase, design_waits=self._design_waits, discovery_waits=self._discovery_waits, parallel=self.parallel) if self.phase2_research is None
                        else self.phase2_research.dependency_guards(self._design_waits, self._discovery_waits, enabled_phase=enabled_phase, parallel=self.parallel)).predicates()), ("A", self.lifecycle.predicates()),
                 ("A", self.task_effects.guards()), ("A", self.capabilities.guards()),
                 ("A", ControlPredicates(directory=self.directory, approval_ok=self._approval_ok,
                                         brownfield_verified=self.brownfield_verified or (
                                             brownfield_index_verified if self.deployed_phase >= 2 else None),
                                         system_evidence=self._system_evidence,
                                         runtime_manifest=self.runtime_manifest or runtime_manifest_of_records,
                                         retirement_evidence=self.retirement_evidence or self._retirement_evidence,
                                         system_failure=system_failure,
                                         research_tags=lambda view, pid: requirement_tags(self, pid, view)).predicates()),
                 ("A", intent_guards(clock=self.clock.ts, approval_ok=self._approval_ok, directory=self.directory,
                                     release_digest=self.release_machine.params_digest, project_end=end_refusal)),
                 ("A", self.release_machine.guards()),
                 ("A", DesignStagePredicates(clock=self.clock.dt, phase=self.deployed_phase,
                                             compiler=lambda: self.design_compiler,
                                             protected_readiness=self._protected_readiness, timing_of=self.timing_of,
                                             **({"research": self.phase2_research.adr} if self.phase2_research is not None else {}),
                                             automated_research=(self._research_resolved
                                                                 if self.research_factory is not None else None)).predicates()),
                 ("B", self.approval_guards.guards()),
                 ("A+B", {n: dispatch_by_machine(n, ps) for n, ps in scoped.items()}),
                 ("B", trace_guards(self._trace_versions, **self._phase2_trace_guard())),
                 ("B", evidence_guards(self.evidence_store_of or (lambda _pid: None), self._current_versions)),
                 ("C", REQUIREMENT_GUARDS), ("C", self._capability_guards()), ("C", dict(self.runtime_guards)),
                 ("D", self._verification_guards()), ("D", dict(DEFECT_GUARDS)))
        for owner, part in parts:
            for name, fn in part.items():
                if name in guards:
                    raise ValidationError(f"guard {name} offered twice ({self.owners[name]}, then {owner}): "
                                          "one registration each")
                self.owners[name], guards[name] = owner, fn
        effects: dict[str, Callable] = {}
        for part in (self.leases.effects(), self.lifecycle.effects(), self.task_effects.effects(),
                     self.replanner.effects(), self.capabilities.effects(), thread_effects(), self.release_machine.effects(),
                     {"incident.create": self._create_incident},
                     make_effects(self.subject_binds, clock=self.clock.dt)):
            for name, fn in part.items():
                if name in effects:
                    raise ValidationError(f"in-transaction effect {name} has two owners")
                effects[name] = fn
        if self.phase2_research is not None:      # G03: an experiment run's own budget, reserved inside T03
            effects["run.create_or_resume"] = self.phase2_research.reserving(effects["run.create_or_resume"])
        self.unowned_predicates = tuple(sorted(PREDICATES - set(guards)))
        self.unowned_effects = tuple(sorted(IN_TXN - set(effects)))
        standin_guards, standin_effects = self._standin_parts()
        clash = (set(standin_guards) & set(guards)) | (set(standin_effects) & set(effects))
        if clash:
            raise ValidationError(f"stand-ins may not replace owned implementations: {sorted(clash)}")
        self.standins = tuple(sorted(set(standin_guards) | set(standin_effects)))
        guards.update(standin_guards)
        effects.update(standin_effects)
        # FR-DT-01: every core-entity write is validated against its K5 schema (asmh.core.entities); B's CR-0012
        # overlay decides an approval the evaluation operator decided; the requirement's approver is recorded at Q02
        # (B: the current SPEC approval's) and Q06 (C: the derivation's)
        self.engine = TransitionEngine(self.store, guards=guards, effects=effects, deployed_phase=self.deployed_phase, enabled_phase=enabled_phase,
                                       entity_overlays={"approval": approval_operator_overlay,
                                                        "waiver": approval_operator_overlay})
        # owner decision 4 (CR-0039 item 1): a started run's model and settings are recorded by R04 (the runtime's start
        # acknowledgement) in the run's after-state, from its start facts (_run_start_fields)
        self.engine.state_recorders.update({"Q02": self.approval_guards.spec_approver, "R04": self._run_start_fields, **self.release_machine.recorders(),
                                            **REQUIREMENT_RECORDERS})
        # checkpoint 24 (FR-GT-05, S1.11.3): a record versioned in place (a design compilation, research plan, ADR,
        # interface contract, ...) re-offers A04 / W05 to the live approvals and waivers whose subject it is, IN THE
        # SAME TRANSACTION as the new version (B's dependency_new_version guard decides: binds digest changed)
        # checkpoint 30 (D7, FR-SM-07): a new version of a decision (record:architecture_decision) or a new code baseline
        # (record:verified_baseline) is announced through the replanner's fan-out IN its own write's transaction (before
        # the subject re-check, so an approval the fan-out stales counts as a dependent that replans)
        self.engine.record_observers.append(self.replanner.announce_record_version)
        self.engine.record_observers.append(_restale_subject_of)
        self.engine.platform_person = self.directory.is_platform_person      # P7-IR06: the directory's explicit grant, nothing else
        # P7-IR07: every part that serves projects asks this, never the directory: its roles count in the project an act is about
        self.people = quotas.ProjectRoles(self.directory.human_roles, self.store.read)
        self.leases.engine = self.lifecycle.engine = self.capabilities.engine = self.checkpoints.engine = self.engine
        self.approvals = ApprovalService(self.engine, clock=self.clock.dt, closed_by_plane=self._closed_gate_items, roles_of=self.directory.person_roles,
                                         signed_only=SIGNED_ONLY if self.deployed_phase >= 2 else None)
        if self.fleet_capacity is not None and self.deployed_phase < 7:
            raise ValidationError("a fleet capacity shares places between projects from phase 7 on: nothing would read it here")
        self.fleet = None if self.fleet_capacity is None else Fleet(self.store, self.fleet_capacity)
        self.organisations = Organisations(self.engine, self.approvals, self.approval_guards, self.directory)    # refuses below phase 7
        self.defects = DefectReportDesk(self.engine, self.clock.iso)   # D S1.9.3: the only defect-report path
        self.monitor = MonitorEnforcer(self.engine, self.clock.iso)     # D S1.9.4: audit every completed builder run
        # gateway/tool broker: reserve_or_suspend, settle, release. A budget suspension takes the run's checkpoint
        # through the plane's one run-checkpoint port, the same one the consultation suspension uses (run 9)
        self.run_checkpoint: Callable[[str], Any] | None = None
        # checkpoint 24 round 2 (FR-RT-06, S1.2.6): the runtime's sandbox port (C19, the SandboxManager the adapter
        # manager destroys sandboxes through), set by the runtime that composes it (PiTrial.bind); with it the plane's
        # maintenance runs the cancellation controller, so an owner's cancel request ends the run (R09 -> adapter ->
        # R11, or at the timeout: lease revoked, sandbox destroyed, cancel.timeout) without a caller ticking it
        self.run_sandbox: Any = None
        # checkpoint 29 (E04, FR-VR-13 audit-crash owner route): the plane's one VerificationController, set by
        # `verification()`; the maintenance cancellation job stops a VERIFYING task's verification job through it (K2
        # T19 guard run_cancelled), so an owner's cancel of a VERIFYING task (K4 :cancel, P17 tasks.cancel_all) ends it
        self.verification_controller: Any = None
        self.budget = BudgetControl(self.engine, checkpoint=self._checkpoint_run, serial=self.mutations)
        self.triggers = TriggerRouter(self.engine, self._requirements_changed)        # condition-triggered K2 transitions (advance after each step)
        # checkpoint 23 B7: bounded persistent waits; a deferred effect parked after its bounded retries (C02.8) is a
        # terminal disposition escalated to the owner (alert at park time, and the parked_effects sweep after a crash)
        self.waits = WaitBounds(self.engine, clock=self.clock.dt)
        self.budget.tell = lambda pid, task, why: self.waits.escalate(
            pid, f"budget-suspension:{task}", f"task {task} used up its budget and could not be suspended ({why}); its calls stay refused, and "
            "it is started again when its lease ends unless its budget or its work changes", details={"task_id": task}, hold=False)
        self.budget.settle = lambda pid, task: self.waits.settle(pid, f"budget-suspension:{task}")
        # cold review 26 (FR-POL-08): an expired lease of a run at its rejection limit fails the task (T10, owner
        # escalation) instead of restarting it with a fresh run whose denial count starts at zero
        self.rejection: RejectionLimitSuspension | None = None
        self.leases.at_expiry = self._rejection_limit_at_expiry
        # checkpoint 27 (CP26-03, FR-POL-08): ONE run admission barrier for every new action and every model
        # reservation of a run: evaluated inside B's decision-log transaction (no ALLOW/MODIFY/ASK logged for a stopped
        # run; the DENY that reaches the limit commits with the run's stop flag), by B's PEP before deciding and before
        # executing (the dependency controller's PEP included), inside every budget reservation's transaction (the
        # model gateway), and by the run endpoints. Its instance limit is the run endpoints' (else the default 3)
        self.run_admission: RunAdmission | None = None
        if self.policy_engine is not None and getattr(self.policy_engine, "store", None) is self.store:
            self.run_admission = RunAdmission(
                self.engine, self.policy_engine,
                limit_of=lambda: self.rejection.limit if self.rejection is not None else DEFAULT_REJECTION_LIMIT)
            self.policy_engine.run_admission = self.run_admission
            self.budget.compose_admission(self.run_admission, stopped=self._suspend_stopped_run)
        self.capabilities.waits = self.waits    # checkpoint 23 pass 3: the convergence STALLED ask is a bounded wait
        # phase 2 (C10): the design compiler over the project's repository index (asmh.sched.phase2_design)
        if self.deployed_phase >= 2:
            self.design_compiler = DesignCompiler(self.engine, self.approvals, self.clock.dt,
                                                  repository_of=self.repositories.get, trace_versions=self._trace_versions,
                                                  waits=self.waits, timing_of=self.timing_of)
            self.lifecycle.left_design = self.design_compiler.left_design
            self.lifecycle.design_waits = self.design_compiler.review_pending
        self.design_stage = DesignStageController(self.engine, self.approvals, self.clock.dt,   # reviews, ADRs, checks
                                                 escalate=self._escalate,   # CR-0022 condition 12: capability gaps
                                                 compiler=self.design_compiler, phase=self.deployed_phase, timing_of=self.timing_of,
                                                 waits=self.waits,   # Fruntime-02: a spent/unrevised stage -> owner
                                                 before=(self.phase2_research.step if self.phase2_research is not None
                                                         else None),
                                                 **({"plan_open": self.phase2_research.plan_open, "research": self.phase2_research.adr,
                                                     "research_open": self.phase2_research.research_open} if self.phase2_research is not None else {}))
        if self.review_jobs is None and self.review_budget is not None:
            self.review_jobs = ReviewJobService(self.engine, self.clock.iso, dict(self.review_budget))
        self.requirements = RequirementsService(self.engine, approvals=ApprovalsPort(self.approvals, self._project_of),
                                                jobs=self.review_jobs or _NoReviewJobs(), clock=self.clock.iso,
                                                operator_allowed=self.operator_allowed,   # CR-0012 amendment 1
                                                # checkpoint 23 B2: the human REQUIREMENT_REVIEW and stakeholder map
                                                # are decided only by authenticated humans of the trusted directory
                                                human_roles=self.people,
                                                # Fruntime-01: signed decisions verified against the owner's register
                                                reviewer_trust=self.reviewer_trust, other_person=self.other_person,
                                                # Fcold-03: a lapsed decided review is re-asked, then escalated
                                                waits=self.waits,
                                                # RUN-05: an agent's question is asked on the task's current binds
                                                task_ask=self._request_task_ask, ask_state=self._task_ask_state,
                                                # C batch 22: a blocking consultation checkpoints its run just
                                                # before T07 (guard checkpoint_current); without a work tree port
                                                # nothing is checkpointed and T07 stays refused (fail closed)
                                                checkpoint=run_checkpointer(self.engine, self.checkpoints.write,
                                                                            workspace_path_of=self.run_work_tree_of)
                                                if self.run_work_tree_of is not None else None)
        if self.deployed_phase >= 2:
            from asmh.sched.phase2 import Phase2
            self.phase2 = Phase2(self)
            self.requirements.constraint_intake = self.phase2.constraints.propose
            self.requirements.baseline_problem = self._baseline_index_problem
            self.requirements.criterion_check = status_only_problem      # one obligation per criterion (C10.6)
        if (enabled_phase := self.engine.enabled_phase) >= 3:
            self.late = LatePhases(self)
        if enabled_phase >= 5:
            self.coordination = Coordination(self.engine, clock=self.clock.iso, now=self.leases.now, enabled_phase=enabled_phase)   # CR-0150
            self.nversion = NVersion(self.engine, clock=self.clock.dt, n=2, enabled_phase=enabled_phase,              # the owner's signed yes to two
                                     approved=lambda pid: self.owner_operations is not None and self.owner_operations.nversion_approved(pid, 2))
        # SW3-01, CORE2-01: a question that lapsed without an answer is asked again while the work waits for it
        self.lapsed_questions = LapsedQuestions(
            self.engine, self.approvals, self.approval_guards, clock=self.clock.dt, integrates=self.integrates,
            baseline=lambda pid: latest_verified_baseline(self.engine, pid),
            resolutions=lambda pid: set(self.requirements.proposed_resolutions(pid)))
        self.budget_raises = BudgetRaise(self.engine, self.approvals, self.directory, clock=self.clock.iso)    # SW3-12, CR-0082
        self.test_reviews = OwnerTestReviews(self.engine, self.approvals, self.waits,                         # CR-0093, DEC28-01
                                             lambda pid: self.protected_store_of(pid) if self.protected_store_of else None)
        self.dispatcher = OutboxDispatcher(self.store, clock=self.clock.ts, alert=self._outbox_parked, enabled_phase=enabled_phase)
        self._reconciler: Reconciler | None = None
        self._gates: dict[str, GateService] = {}
        self._integration: dict[str, IntegrationController] = {}
        self._dependencies: dict[str, DependencyController] = {}
        self._source_archives: dict[str, SourceArchiveController] = {}       # owner decision 6 (phase 2)
        self.dispatcher.register("gate.evaluate", "C14.evaluator", self._gate_evaluate)
        self.dispatcher.register("checkpoint.tag_last_good", "C02.checkpoints", self.checkpoints.handle_tag_last_good)
        self._data_protection: Any = None                  # compose_data_protection (cp22 Fpolicy-05)
        # cp22 Fpolicy-02 (FR-SM-07/FR-GT-05): every activation of a new signed bundle is announced as a new POLICY
        # version (Replanner.new_version) to the projects that depend on a bundle, in the fan-out's transaction
        observe = getattr(getattr(self.policy_engine, "registry", None), "observe", None)
        if callable(observe):
            observe(lambda _loaded: self.announce_policy_bundle())

    def _capability_guards(self) -> dict[str, Callable]:
        base = CapabilityRegister(deployed_phase=self.deployed_phase).guards()
        return base if self.phase2_research is None else \
            {**base, **self.phase2_research.capability_guards(base["capability_available"])}

    def policy_bundle_in_force(self) -> dict[str, str] | None:
        """FR-POL-04: {version, digest} of the signed bundle this plane's policy engine decides with now (the registry
        activates only signed and reviewed bundles), or None (no policy engine, or no verified bundle active). Every
        new run records it (TaskRunEffects) and the composed evidence publisher binds it (verification_plane)."""
        active = self.policy_engine.registry.active() if self.policy_engine is not None else None
        if active is None:
            return None
        ref = active[0].ref()
        return {"version": ref["version"], "digest": ref["digest"]}

    # ------------------------------------------------------------------- FR-GT-05 version announcements
    def announce_policy_bundle(self) -> dict[str, dict[str, list[str]]]:
        """Announce the active policy bundle as a new POLICY dependency version (Replanner.new_version: approvals ->
        A04, waivers -> W05, tasks with a POLICY dependency_ref -> T20, replanning) to every project where something
        depends on a policy bundle: a live approval or waiver that binds a policy bundle digest other than the active
        one, or a task naming a POLICY dependency. Idempotent per (project, bundle digest): one announcement record per
        version; the activation hook calls it and the `policy_version` maintenance job repeats it (an activation whose
        announcement did not commit is announced at the next run). Returns project -> moved ids."""
        active = self.policy_engine.registry.active() if self.policy_engine is not None else None
        if active is None:
            return {}
        digest = active[0].ref()["digest"]
        with self.store.read() as u:
            view = ReadView(u)
            projects = sorted(_policy_dependents(view, digest))
        out = {}
        for pid in projects:
            out[pid] = self.replanner.new_version(
                self.engine, project_id=pid, node={"type": "POLICY", "id": POLICY_NODE_ID, "version": digest},
                actor={"id": CONTROL_PLANE, "kind": "service"}, idempotency_key=f"policy-version:{digest}")
        return out

    def announce_test_suite(self, project_id: str) -> dict[str, list[str]]:
        """Checkpoint 30 (D7, FR-SM-07): announce the project's protected test suite in force (D's ProtectedTestStore: the
        suite version is its digest; the store lives outside the state store) as a new TEST dependency version
        (Replanner.new_version: tasks with a TEST dependency on the suite -> T20, gates bound to it -> STALE, approvals
        offered A04, replanning when anything depended), naming the previously announced version. Idempotent per digest
        (one record per version; an announcement another caller just wrote returns {}). The digest is read before the
        state store is touched (LOCK_ORDER: never a state-store write inside a protected store call). Called after every
        protected_test.submit commit (the plane's only admission path) and by the `test_suite_version` maintenance job
        (an admission whose announcement did not commit is announced at the next run). No store composed: {}."""
        store = self.protected_store_of(project_id) if self.protected_store_of else None
        if store is None:
            return {}
        digest = store.suite_digest()
        if not isinstance(digest, str) or not digest:
            raise Unavailable(f"protected store of {project_id} gave no suite digest (fail closed)")
        node = {"type": "TEST", "id": PROTECTED_SUITE_ID, "version": digest}
        out: dict[str, list[str]] = {}
        for attempt in range(2):
            with self.store.read() as u:
                prev = latest_announced(ReadView(u), project_id, "TEST", PROTECTED_SUITE_ID)
            if prev == digest:
                return out                   # announced by the plane (now, or by another caller meanwhile)
            # attempt 1: a record or idempotency key at the version's stable id that the plane did not write (a forged
            # announcement replayed or in the way) never suppresses the fan-out: announce under a fresh id
            rid = None if attempt == 0 else stable_id(
                "art", f"{project_id}:TEST:{PROTECTED_SUITE_ID}:{digest}:{new_id('evt')}")
            try:
                out = self.replanner.new_version(
                    self.engine, project_id=project_id, node=node, actor={"id": CONTROL_PLANE, "kind": "service"},
                    idempotency_key=f"test-suite-version:{digest}" + (f":{rid}" if rid else ""),
                    previous_version=prev, record_id=rid)
            except Conflict:
                out = {}
        with self.store.read() as u:
            if latest_announced(ReadView(u), project_id, "TEST", PROTECTED_SUITE_ID) == digest:
                return out
        raise Conflict(f"protected suite version {digest} of {project_id} could not be announced (fail closed)")

    def compose_data_protection(self, *, data_root: Any, signer: Any, operations_project: str,
                                backups_root: Any = None, drills_root: Any = None,
                                other_stores: Mapping[str, Any] | None = None,
                                retention_days: Mapping[tuple[str, str], int] | None = None,
                                kms_backup_window_s: float = 7 * 86400.0,
                                kms_custody_root: Any = None, kms_custodian_key: Any = None,
                                kms_master_key: Any = None, evidence_root: Any = None, artifacts_root: Any = None, temp_dir: Any = None,
                                logs_dir: Any = None, owner_authorizer: Callable[..., Any] | None = None,
                                archive_root: Any = None, encryption_status: Callable[..., Any] | None = None,
                                content_clock: Callable[[], float] | None = None,
                                clock_check: Callable[[], str | None] | None = None) -> Any:
        """S1.13.1/S1.13.2/S1.13.4 (NFR-PR-01/02/03/07) on this plane (cp22 Fpolicy-05): B's per-project encrypted,
        data-classed ProtectedStore with its KMS under `data_root` (0700), the LifecycleJob (retention, legal holds,
        crypto-shredding, signed deletion proofs by `signer` as asmh-lifecycle-manager, recorded on the plane), and,
        with `backups_root`, the BackupSchedule over the plane's durable state store, the protected data store and
        `other_stores` (e.g. {"evidence": path}). The KMS is NOT copied into data backups (crypto-shredding reaches
        every backup); the drill proves the restored data decrypts with the KMS's keys. `maintenance(operations_project)`
        then runs: data_lifecycle and kms_backup daily, backup daily, restore_drill monthly. Composed once.

        cp22d (owner decision 2026-12-18, Modified Option A): the plane's state store rejects every unclassified write
        from here on (`asmh.security.data_protection.classify_write`; every event carries its data class); with
        `kms_custody_root` and `kms_custodian_key` the KMS's key backup goes to that SEPARATE custodian target under
        the custodian's own key with every data backup, the drill decrypts the restored data with a KMS restored from
        it, and the lifecycle job rotates it within the KMS backup window (crypto-shredding preserved). The data-
        protection boundary (state store, log anchor, data root, evidence, artifacts, temporary files, logs, backups,
        drills, KMS custody) is checked by `data_protection_problems()`: every path must be on verified encrypted
        storage before a qualified trial runs.

        Checkpoint 23 fix wave: `owner_authorizer` (asmh.policy.api project_key_authorizer over the owner's signer
        register) verifies the owner's signed authorization of every key revocation, reinstatement and project shred
        (None: all three are refused); `archive_root`, when this deployment keeps run archives, joins the checked
        boundary (a run archive is never written from a protected store: asmh.evals.run_archive); sensitive classes
        (CUSTOMER_DATA) are refused while data_protection_problems() is non-empty (Fpolicy-08).

        Checkpoint 23 fix wave 2: the gate applies to every store built with the plane's cipher (artifact, evidence,
        sealed log) and reads only a result computed with the COMPOSED encryption check (`encryption_status`, default
        asmh.security.data_protection.encryption_status; `dp.encryption_status`), never a caller's per-call stand-in.

        V-WB-01: `content_clock` (epoch seconds) is the machine's time where the plane keeps a time of its own (a trial's stands still
        between its processes, so that its deadline does). Everything about retention counts in it and in nothing else (owner choice G of
        27 December 2026): the day content is sealed under, when a period is over, how old a key copy is, when the daily job is due. So a
        trial's own job and the standing job of the deployment never disagree about a day.

        Owner choice A of 27 December 2026: `kms_custodian_key` and `kms_master_key` are the two keys (32 bytes each) or, both, the port to
        the service that holds them (asmh.security.api RemoteWrappingKeys), so that this process never has them.

        V-XE-03: `clock_check` says why the machine's time may not be believed, or None. While it does, nothing whose period is over is
        destroyed, no old key copy either, and the job is FAILED with that reason."""
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from asmh.security.api import (BackupSchedule, Kms, KmsCustody, LifecycleJob, ProjectCipher, ProtectedStore,
                                       SealedLog, classify_write, logged_projects, restored_sample_problems)
        from asmh.sched.content_expiry import ContentExpiry
        expiry = ContentExpiry(self)
        if self._data_protection is not None:
            raise Conflict("data protection is already composed on this control plane")
        root = Path(data_root)
        custody = None
        now_ts = self.clock.ts if content_clock is None else lambda: float(content_clock())
        if isinstance(kms_master_key, (bytes, bytearray)) and kms_master_key == kms_custodian_key:
            raise PolicyDenied("the KMS master key and the custodian key are two keys (one copy must not open both)")
        if (kms_custody_root is None) != (kms_custodian_key is None):
            raise ValidationError("the KMS custodian target needs both its root and the custodian's key")
        if kms_custody_root is not None:
            c_root = Path(os.path.abspath(kms_custody_root))
            for other in (root, backups_root, drills_root):
                if other is None:
                    continue
                o = Path(os.path.abspath(other))
                if c_root == o or o in c_root.parents or c_root in o.parents:
                    raise PolicyDenied(f"the KMS custodian target {c_root} must be separate from {o} (it holds the "
                                       f"keys of what is backed up there)")
        root.mkdir(parents=True, exist_ok=True)
        os.chmod(root, 0o700)
        if kms_custody_root is not None:
            custody = KmsCustody(kms_custody_root, kms_custodian_key, clock=now_ts, master=kms_master_key)
            custody.require_same_binding(root / "kms.sqlite")            # V-SB-08
        kms = Kms(root / "kms.sqlite", clock=now_ts, backup_window_s=kms_backup_window_s, master=kms_master_key)
        kms.custody, kms.clock_check = custody, clock_check
        # cp23 B1 (Fpolicy-05 owner decision 2026-12-18): per-project envelope encryption at the content boundary:
        # one content key per project in this KMS; the state store seals every new event payload and projection data
        # field, and the plane's evidence and artifact stores, logs and backups hold only sealed project content
        cipher = ProjectCipher(kms)
        cipher.lasting = frozenset({operations_project})
        cipher.days = lambda project, tag: store._days(project, tag)
        cipher.ended_elsewhere = expiry.ended_elsewhere
        sealed_log = SealedLog(logs_dir, cipher) if logs_dir is not None else None

        def lifecycle_log(e: Mapping[str, Any]) -> None:
            logging.getLogger("asmh.lifecycle").info("lifecycle event of %s", e.get("project") or e.get("project_id"))
            pid = e.get("project") or e.get("project_id")
            if sealed_log is not None and isinstance(pid, str) and cipher.readable(pid):
                sealed_log.append(pid, dict(e))           # the content of the event: sealed under its project's key
        store = ProtectedStore(root / "protected.sqlite", kms, clock=now_ts, retention_days=retention_days,
                               log=lifecycle_log)
        restored_kms: dict[tuple[str, str], Any] = {}

        def kms_of_backup(clean: Any, m: Mapping[str, Any]) -> Any:
            if custody is None:
                return kms
            copy = m.get("kms_custody")
            if copy and copy not in custody.backups():      # V-RB-04: rotated away meanwhile, by another plane's clock
                copy = custody.holding(logged_projects(Path(clean) / "state.db"))
            if not copy:
                raise PolicyDenied("no KMS custodian backup to restore the data keys from")
            key = (os.fspath(clean), copy)
            if key not in restored_kms:                   # one restored KMS per drill and custodian copy, never the live KMS
                if not any(k[0] == key[0] for k in restored_kms):
                    restored_kms.clear()
                restored_kms[key] = custody.restore(copy, clean / f"kms-restored-{len(restored_kms)}.sqlite")
            return restored_kms[key]

        def restored_cipher(clean: Any, m: Mapping[str, Any]) -> Any:
            opener = ProjectCipher(kms_of_backup(clean, m))
            for project, scope in cipher.expired_scopes():     # SEC-01: what this plane's log records as deleted opens no more
                opener.expire(project, scope)
            opener.ended_elsewhere = expiry.ended_elsewhere        # V-ZB-02: what another trial's job deleted on the shared volumes neither
            return opener

        def deleted_since(tree: str, file: Any) -> bool:
            """SEC-01: whether a file of an earlier backup was deleted at the end of its retention period: every value in it names a
            scope that this plane's log records as deleted, or that another trial's job ended (V-ZB-02). The word of the older backup,
            never a mark in the live store."""
            from asmh.verify.api import stored_content
            if tree == "protected_tests" and file.name.endswith(".protected-tests.sqlite"):
                values = [v for _handle, v in stored_content(file)]
            elif tree == "artifacts" and file.suffix not in (".class", ".expired"):
                values = [file.read_bytes()]
            else:
                return False
            project = file.name.split(".", 1)[0] if tree == "protected_tests" else file.parents[1].name
            scopes = {cipher.scope_of(v) for v in values}
            return bool(scopes) and None not in scopes and all(cipher.expired(project, s) or expiry.ended_elsewhere(project, s) for s in scopes)

        def gone_since(tree: str, file: Any, since: int) -> bool:
            """Whether an object that a backup had listed was deleted since then, by the job of another trial: its note names the scope it
            was deleted with, and the key of that scope is destroyed. A note from before, or without that, explains nothing."""
            note = file.with_name(file.name + ".expired")
            try:
                scopes, at = note.read_text().split(), note.stat().st_mtime_ns
            except (FileNotFoundError, UnicodeDecodeError):
                return False
            project = file.parents[1].name
            return tree == "artifacts" and at >= since and bool(scopes) and (
                cipher.expired(project, scopes[-1]) or expiry.ended_elsewhere(project, scopes[-1]))

        in_custody: set[str] = set()

        def keep_keys(projects: Iterable[str]) -> None:
            """SEC-07: a project's keys are at the custodian before its events are shipped (and each only once)."""
            keys = set() if custody is None else kms.content_keys(projects)
            if keys <= in_custody:
                return
            best = custody.holding(projects)                  # V-SA-03: not the newest name; clocks differ
            if best is not None:
                in_custody.update(custody.content_keys(best))
            if not keys <= in_custody:
                custody.export(kms)
                in_custody.update(keys)

        def newest_cipher(clean: Any, m: Mapping[str, Any]) -> Any:
            return restored_cipher(clean, m if custody is None else {
                **m, "kms_custody": custody.holding(logged_projects(Path(clean) / "state.db")) or ""})

        def verify_restored(clean: Any, m: Mapping[str, Any]) -> list[str]:
            data_file = clean / m["stores"]["data"]["file"]
            if custody is not None and not m.get("kms_custody"):
                return ["no KMS custodian backup to restore the data keys from"]
            return (restored_sample_problems(kms_of_backup(clean, m), data_file, live=store)
                    + restored_tree_problems(Path(clean), restored_cipher(clean, m)))
        # SEC-02 (NFR-PR-07 "state, event log and evidence"): the stores that hold one file per project or object
        trees = {"evidence": evidence_root, "artifacts": artifacts_root, "protected_tests": self.protected_root}
        backups = None
        if backups_root is not None:
            backups = BackupSchedule(
                self.engine, operations_project, stores={"data": store.path, **dict(other_stores or {})},
                backups_root=backups_root, drills_root=drills_root or Path(backups_root).with_name("drills"),
                clock=self.clock.ts, verify_restored=verify_restored, trees={k: v for k, v in trees.items() if v is not None},
                # cp23 B1: the key that seals the backup record itself exists before the custodian copy is taken, so a KMS
                # lost after it is recovered with every key the backup needs
                kms_custody=(lambda: (cipher.ensure_key(operations_project, cipher.state_scope(operations_project, "EVIDENCE_AUDIT")),
                                      custody.export(kms))[1]) if custody is not None else None, deleted=deleted_since, gone=gone_since,
                restored_cipher=restored_cipher, keep_keys=keep_keys, newest_cipher=newest_cipher,
                notes={"kms": "not in data backups: the KMS's keys are backed up only at the separate custodian "
                              "target under the custodian's key (KmsCustody) and in its own snapshots (Kms.backup), "
                              f"both rotated after {kms_backup_window_s:.0f} s, so a destroyed data key leaves every "
                              "backup"})
        from asmh.security.api import SENSITIVE_CLASSES

        def sensitive_gate(tag: str) -> None:
            if tag in SENSITIVE_CLASSES and self._dp_problems != []:
                why = (self._dp_problems or ["data protection not checked yet (data_protection_problems)"])[0]
                raise PolicyDenied(f"{tag} write refused: data protection is not proved on this plane ({why}); only "
                                   f"synthetic or public data until it is (Fpolicy-08)")

        def classifier(entity_type: str, data: Mapping[str, Any]) -> str:
            tag = classify_write(entity_type, data)
            sensitive_gate(tag)
            return tag
        self._dp_problems: list[str] | None = None          # None = never checked: sensitive classes refused
        self.store.write_classifier = classifier            # NFR-PR-01: unclassified writes are refused from here on
        store.sensitive_gate = sensitive_gate
        cipher.sensitive_gate = sensitive_gate              # checkpoint 23 fix wave 2: artifact/evidence/log stores
        # checkpoint 23 pass 3 (P3-PC-03): a missing record data key reads as a crypto-shred only when the plane's
        # hash-chained log records the project's (owner-verified) shred, never because the KMS file says so
        store.shred_status = self._recorded_shred_status
        kms.before_destroy, store.away_elsewhere = expiry.record_end, expiry.away_there
        store.recorded_holds = self._recorded_holds          # SEC-04: a hold is the owner's signed, logged decision
        store.of_this_log = self._of_this_log                # V-SB-01: the volume is shared, the holds are in each log
        if self.store.seals_content:
            self.store.content_cipher = cipher              # cp23 B1: new events and projections sealed per project
        boundary = {"state store": getattr(self.store, "path", None), "data root (KMS, protected store)": root,
                    "evidence": evidence_root, "artifacts": artifacts_root,
                    "temporary files": temp_dir if temp_dir is not None else tempfile.gettempdir(),
                    "logs": logs_dir, "backups": backups_root,
                    "restore drills": (drills_root or Path(backups_root).with_name("drills"))
                    if backups_root is not None else None,
                    "KMS custody": kms_custody_root}
        anchor = getattr(self.log_anchor, "path", None)
        if anchor is not None:
            boundary["event-log anchor"] = anchor
        for name, path in sorted(dict(other_stores or {}).items()):
            boundary[f"store {name}"] = path
        if archive_root is not None:
            boundary["run archive"] = archive_root
        if self.protected_root is not None:                 # SEC-03: the protected tests are project content too
            boundary["protected tests"] = self.protected_root
        roots = {"evidence": evidence_root, "artifacts": artifacts_root, "logs": logs_dir, "run archive": archive_root,
                 "temp": temp_dir if temp_dir is not None else tempfile.gettempdir()}
        cipher.roots = dict(roots)                          # Fpolicy-06: evidence stores bound to the evidence root

        def artifact_store(project_id: str) -> Any:
            """The project's encrypted artifact store (cp23 B1): its own directory under the artifacts root."""
            from asmh.thread.api import ArtifactStore
            if artifacts_root is None:
                raise ValidationError("no artifacts root in the data-protection boundary")
            return ArtifactStore(Path(artifacts_root) / project_id, project_id=project_id, cipher=cipher)

        def evidence_store(project_id: str, verifier: Any) -> Any:
            """The project's encrypted evidence store (cp23 B1) under the evidence root."""
            from asmh.thread.api import EvidenceStore
            if evidence_root is None:
                raise ValidationError("no evidence root in the data-protection boundary")
            Path(evidence_root).mkdir(parents=True, exist_ok=True)
            return EvidenceStore(Path(evidence_root) / f"{project_id}.sqlite", verifier, project_id=project_id,
                                 cipher=cipher)
        self._data_protection = SimpleNamespace(kms=kms, store=store, project=operations_project, backups=backups,
                                                lifecycle=LifecycleJob(store, signer=signer, engine=self.engine),
                                                custody=custody, boundary=boundary, cipher=cipher, log=sealed_log,
                                                roots=roots, other_stores=dict(other_stores or {}),
                                                artifact_store=artifact_store, evidence_store=evidence_store,
                                                owner_authorizer=owner_authorizer, expiry=expiry,
                                                hold_lock=threading.RLock(), encryption_status=encryption_status)
        expiry.pin()                                       # SEC-01: before anything of the projects is read
        for status in self._key_status_records():          # a revocation or shred the log recorded stays pinned
            if status["status"] in ("REVOKED", "SHREDDED", "SHRED_PENDING"):
                cipher.block(status["subject_project"], "REVOKED" if status["status"] == "REVOKED" else "SHREDDED")
        for (project, scope), kids in self._sealed_kids().items():  # Fpolicy-05: the key ids the sealed content names
            if kids:
                cipher.note_kid(project, kids[-1], scope)
        return self._data_protection

    # ---------------------------------------------- cp23 B1: project key revocation and crypto-shredding
    def _key_status_rows(self) -> list[dict[str, Any]]:
        """Every recorded key status (`record:project_key_status`, hash-chained in the log), in log order."""
        return self._security_rows("project_key_status", "key status")

    def _security_rows(self, rtype: str, what: str) -> list[dict[str, Any]]:
        """Every record of a security record type of the operations project, in log order, each with its id as `_id`."""
        with self.store.read() as u:
            rows = [(p.last_seq, p.entity_id, thaw(p.data)) for p in u.projections.list(f"record:{rtype}")]
            if getattr(self.store, "content_cipher", None) is not None:
                # checkpoint 23 fix wave 2 (P2-POLICY-CORE-01): under per-project encryption a key status is a
                # security record accepted only from a SEALED row (a store-file writer without the KMS cannot write
                # one); a plaintext one is a forgery: refused, never acted on
                plain = [rid for _s, rid, _d in rows if not u.projections.sealed(f"record:{rtype}", rid)]
                if plain:
                    raise PolicyDenied(f"{what} record(s) {', '.join(sorted(plain))} are not sealed under the "
                                       f"plane's cipher: forged or downgraded, refused (human restore required)")
        return [{**d, "_id": rid} for _seq, rid, d in sorted(rows, key=lambda r: (r[0], r[1]))]

    def _key_status_records(self) -> list[dict[str, Any]]:
        """The latest recorded key status per project, ordered by the log (not by a counter)."""
        latest: dict[str, dict[str, Any]] = {}
        for r in self._key_status_rows():
            latest.pop(r["subject_project"], None)
            latest[r["subject_project"]] = r
        return list(latest.values())

    def project_key_binding(self, project_id: str) -> dict[str, Any]:
        """What the owner's PROJECT_KEY_CONTROL authorization for `project_id` binds besides the operation and a
        nonce: this plane (its operations project) and the project's latest recorded key status (`prior`: its record
        id, None before any). An authorization signed for an earlier status is refused once the status moved on."""
        dp = self._require_dp()
        latest = [r for r in self._key_status_records() if r["subject_project"] == project_id]
        return {"plane": dp.project, "prior": latest[-1]["_id"] if latest else None}

    # ---------------------------------------------- orders that another database carries out (P7-IR07, fifth review)
    ORDER_OVER_S = 25 * 3600.0                          # an owner signs for 24 hours at most; the service takes nothing after that (an hour for its clock)

    def _write_orders(self, project_id: str, change: Callable[[list[dict[str, Any]]], list[dict[str, Any]]]) -> None:
        home = project_id if self._data_protection is None else self._data_protection.project          # readable while the project's key is revoked
        for last in (False, False, True):
            with self.store.read() as u:
                cur = u.projections.get(f"record:{quotas.PENDING_ORDERS}", quotas.orders_id(project_id))
            now = [] if cur is None else thaw(cur.data)["open"]
            if (new := change(now)) == now:
                return
            try:
                self.engine.put_record("pending_orders", quotas.orders_id(project_id),
                                       {"project_id": home, "subject_project": project_id, "open": new},
                                       project_id=home, actor={"id": CONTROL_PLANE, "kind": "service"}, idempotency_key=new_id("evt"),
                                       expected_version=0 if cur is None else cur.version)
                return
            except Conflict:
                if last:
                    raise

    @contextmanager
    def sent(self, project_id: str, kind: str, order: Mapping[str, Any], *, stands: bool = False, **what: Any) -> Iterator[None]:
        """Around the call that hands the owner's signed order to a service with a database of its own. First the order is written down, in a transaction that
        finds the signer still the owner (`quotas.lost`); from that commit on no change of the owner is applied (organisation change MEMBER), until
        the order is recorded as done (`done`, in the transaction of that record) or the service refused it. Without an answer nobody knows, so it stays
        open and `finish_orders` ends it. `stands`: the order is in the log already, so a refusal leaves it open as well; `until`: when it counts as over by itself. `order`: its envelope, its digest as `authorization`, and `at`, when the plane verified it."""
        if self.engine.enabled_phase < 7:                       # no organisation, so no project changes hands
            yield
            return
        entry = {"kind": kind, "authorization": order["authorization"], "envelope": thaw(dict(order["envelope"])), "at": order["at"], **what}
        self._write_orders(project_id, lambda now: now if any(o["authorization"] == entry["authorization"] for o in now) else [*now, entry])
        try:
            yield
        except (PolicyDenied, ValidationError, NotFound):
            if not stands:
                self._end_order(project_id, entry["authorization"])
            raise

    def _end_order(self, project_id: str, authorization: Any) -> None:
        if self.engine.enabled_phase >= 7:
            self._write_orders(project_id, lambda now: [o for o in now if o["authorization"] != authorization])

    def done(self, project_id: str, authorization: Any, *, like: Mapping[str, Any] | None = None) -> Callable[[Any], None]:
        """For the transaction that records the order: it is open no more, and neither is an older one of the same kind and target (`like`)."""
        def close(ctx: Any) -> None:
            cur = ctx.view.projection(f"record:{quotas.PENDING_ORDERS}", quotas.orders_id(project_id))
            if cur is None:
                return
            d = thaw(cur.data)
            left = [o for o in d["open"] if o["authorization"] != authorization and not (like and all(o.get(k) == v for k, v in like.items()))]
            if left != d["open"]:
                ctx.put_entity("record:pending_orders", quotas.orders_id(project_id), "RECORDED", {**d, "open": left}, cur.version,
                               project_id=d["project_id"])
        return close

    def finish_orders(self) -> list[str]:
        """What a crash or a service without an answer left open (the data_lifecycle job). The order is carried out again as it was verified then: the
        service answers a repeated one with what it did. An order that it can take no more, and that changed nothing there, ends."""
        if self._data_protection is None or self.engine.enabled_phase < 7:
            return []
        out: list[str] = []
        failed: list[Exception] = []
        for row in self._security_rows(quotas.PENDING_ORDERS, "pending order"):
            project = row["subject_project"]
            for o in row["open"]:
                if o["kind"] == "shred of its keys":                          # complete_project_shreds
                    continue
                over = self.clock.ts() > o["at"] + self.ORDER_OVER_S
                try:
                    with self.mutations:
                        if o["kind"] == "reinstatement of its key":
                            self.reinstate_project_key(project, reason=o["reason"], authorization=o["envelope"], verified_at=o["at"])
                        elif o["kind"] == "legal hold":
                            self._legal_hold(o["operation"], project, o["scope"], o["reason"], o["envelope"], verified_at=o["at"])
                        elif o["kind"] == "revocation of its key":
                            latest = [r for r in self._key_status_records() if r["subject_project"] == project]
                            if latest and latest[-1].get("authorization") == o["authorization"]:
                                self._ordered_there(project, "revoke", latest[-1])
                            self._end_order(project, o["authorization"])
                        elif self.clock.ts() > o["until"]:                                            # the signer's file lies in the inbox until then; what the service signed stands
                            self._end_order(project, o["authorization"])
                        else:
                            continue
                    out.append(f"{project}: {o['kind']} ended")
                except (PolicyDenied, ValidationError, NotFound) as e:
                    with self.store.read() as u:
                        still = any(x["authorization"] == o["authorization"] for x in quotas.open_orders(ReadView(u), project))
                    if still and over and self._same_there(project, o):
                        self._end_order(project, o["authorization"])
                        out.append(f"{project}: {o['kind']} ended: {e}")
                    elif still:
                        failed.append(e)
                    else:
                        out.append(f"{project}: {o['kind']} refused by the service: {e}")
                except AsmhError as e:
                    failed.append(e)
        if failed:
            raise failed[0]
        return out

    def _same_there(self, project_id: str, order: Mapping[str, Any]) -> bool:
        """Whether the service still stands where this plane's log does, so that the order changed nothing."""
        dp = self._require_dp()
        if dp.expiry.service is None:
            return True
        if order["kind"] == "legal hold":
            there = {(h[0], h[1]): h[2] for h in dp.expiry.service.deletion_records()["holds"]}
            return bool(there.get((project_id, order["scope"]))) == any(h["scope"] == order["scope"] for h in dp.store.holds(project_id))
        return (dp.expiry.service.holdings().get("status") or "ACTIVE") == dp.kms.project_status(project_id)

    def _owner_key_decision(self, operation: str, project_id: str, authorization: Any,
                            actor: Mapping[str, str] | None, *, verified_at: float | None = None) -> dict[str, Any]:
        """Checkpoint 23 fix Fpolicy-01/02: the owner's signed authorization of a key operation, verified by the
        composed owner_authorizer, bound (plane, project, operation, prior status) and single use (its nonce and
        envelope digest must not appear in any recorded key status). A caller-supplied `actor` is never authority."""
        dp = self._require_dp()
        self._require_of_this_log(project_id)
        if authorization is None:
            raise PolicyDenied(f"project key {operation} needs the owner's signed PROJECT_KEY_CONTROL authorization "
                               f"(a caller-supplied actor {dict(actor or {})!r} is not an authority)")
        verify = getattr(dp, "owner_authorizer", None)
        if verify is None:
            raise PolicyDenied(f"project key {operation} refused: no owner-authorization verifier is composed")
        request = {"capability": "PROJECT_KEY_CONTROL", "operation": operation, "project": project_id,
                   **self.project_key_binding(project_id), **({} if verified_at is None else {"decided_at": verified_at})}
        grant = verify(authorization, request)
        if not isinstance(grant, Mapping) or not grant.get("decided_by") or not grant.get("nonce") \
                or not grant.get("authorization"):
            raise PolicyDenied(f"project key {operation}: the authorization names no decider, nonce or digest")
        if not self._is_sent(project_id, grant["authorization"]):
            self.require_project_owner(project_id, grant["decided_by"], f"project key {operation}",
                                       takes_nothing=operation == "reinstate")
        for r in self._key_status_rows():
            if r.get("nonce") == grant["nonce"] or r.get("authorization") == grant["authorization"]:
                raise PolicyDenied(f"project key {operation}: this owner authorization (or its nonce) was already "
                                   f"used ({r['_id']}): single use")
        return {"by": {"kind": "human", "id": str(grant["decided_by"]), "keyid": str(grant.get("keyid")),
                       "decision_ref": str(grant.get("decision_ref"))},
                "authorization": grant["authorization"], "nonce": grant["nonce"],
                "envelope": thaw(authorization), "prior": request["prior"], "verified_at": grant.get("verified_at")}

    def _is_sent(self, project_id: str, authorization: Any) -> bool:
        """The order is open: its signer was the owner when it was sent, and the project has had no other owner since."""
        if self.engine.enabled_phase < 7:
            return False
        return any(o["authorization"] == authorization for r in self._security_rows(quotas.PENDING_ORDERS, "pending order")
                   if r["subject_project"] == project_id for o in r["open"])

    def require_of_organisation(self, project_id: str, who: Any, what: str) -> None:
        """NFR-MT-03 (phase 7): a signed file is a person's act that the plane writes down as its own, so the engine's rule for what a person
        writes does not see it. Asked where a file is taken in, before anything else about the signer."""
        with self.store.read() as u:
            quotas.rely(ReadView(u), project_id, who)
            if why := quotas.stranger(ReadView(u), project_id, who, platform=lambda: self.directory.is_platform_person(who)):
                raise PolicyDenied(f"{what}: {why}")

    def acting(self, project_id: str, who: Any) -> Any:
        """P7-IR07: the context in which a person's signed act is carried out: the directory answers for them without the owner's role where
        the organisation recorded another owner of the project (quotas.acting)."""
        with self.store.read() as u:
            return quotas.acting(who, quotas.withheld_roles(ReadView(u), project_id, who))

    def roles_in(self, project_id: str, who: Any) -> frozenset[str]:
        """What the person may do in this project: the directory's roles, none for who is not of its organisation, the owner's only for the
        owner recorded now. Every method that carries out a person's act asks this, never the directory's `human_roles`."""
        return self.people.of(project_id)(who)

    def require_project_owner(self, project_id: str, who: Any, what: str, *, takes_nothing: bool = False) -> None:
        """P0B-01, V-VD-01: the owner register says whose key signed. That is not enough: the signer is a human owner in this plane's
        directory AND one of the owners the project was created with (K5 `owners`, in the hash-chained log). A trial's directory is
        read from the same register as the key, so without the second check every registered owner would own every project. A
        project without recorded human owners has nobody who may sign for it. V-ZD-05: while nothing readable says who they are, an owner
        of the plane may only do what takes nothing away (``takes_nothing``: reinstate the key); then the project's own record decides."""
        if "owner" not in self.directory.human_roles(str(who)):
            raise PolicyDenied(f"{what}: {who} is no human owner of this plane's directory")
        self.require_of_organisation(project_id, who, what)
        owners = self._recorded_owners(project_id)
        if owners is None:
            if takes_nothing:
                return
            raise PolicyDenied(f"{what}: the owners of project {project_id} cannot be read while its key is revoked and were not kept then: "
                               f"reinstate the key first")
        if str(who) not in owners:
            raise PolicyDenied(f"{what}: {who} is not one of the owners project {project_id} was created with"
                               + ("" if self._member_owner(project_id) is None else ", or its organisation has recorded another owner since"))

    def _recorded_owners(self, project_id: str) -> list[str] | None:
        """The project's human owners from its own record. While its key is revoked or shredded nobody can read that record: then the
        owners its newest key status kept (a sealed record of the operations project), so its owner can still reinstate the key.
        None (V-XB-03, V-ZD-05): a status from before the owners were kept has no such field (an empty one names nobody). Who signed it
        proves nothing: under the rule in force then any registered owner could sign for any project."""
        from asmh.security.api import KeyUnavailable
        if (owner := self._member_owner(project_id)) is not None:            # the organisation's own record, which this key does not seal
            return [owner]
        try:
            with self.store.read() as u:
                project = u.projections.get("project", project_id)
        except KeyUnavailable:
            project = None
        if project is not None:
            return sorted(self._project_owner_ids(project))
        rows = [r for r in self._key_status_rows() if r.get("subject_project") == project_id]
        kept = next((r["project_owners"] for r in reversed(rows) if r.get("project_owners") is not None), None)
        return list(kept or ()) if kept is not None or not rows else None

    def _record_key_status(self, project_id: str, status: str, reason: str, decision: Mapping[str, Any],
                           extra: Mapping[str, Any] | None = None, *, owners: list[str] | None = None, then: Any = None) -> str:
        dp = self._data_protection
        rid, owners = new_id("art"), self._recorded_owners(project_id) if owners is None else owners
        self.engine.put_record("project_key_status", rid,
                               {"project_id": dp.project, "subject_project": project_id, "status": status, "project_owners": owners,
                                "reason": str(reason), "at": self.clock.ts(), "by": dict(decision["by"]),
                                "authorization": decision.get("authorization"), "nonce": decision.get("nonce"),
                                **dict(extra or {})},
                               project_id=dp.project, actor={"id": CONTROL_PLANE, "kind": "service"},
                               idempotency_key=rid, then=then)
        return rid

    def _require_dp(self) -> Any:
        if self._data_protection is None:
            raise PolicyDenied("data protection is not composed on this plane")
        return self._data_protection

    # ---------------------------------------------- SEC-04: legal holds (NFR-PR-03)
    def _recorded_holds(self, project_id: str) -> list[dict[str, str]]:
        """The project's legal holds: the owner's place decisions in the hash-chained log that no later release of the
        same scope ended. Raises PolicyDenied for a record that is not sealed (a forged release must free nothing)."""
        held: dict[str, dict[str, str]] = {}
        for r in self._security_rows("legal_hold", "legal hold"):
            if r["subject_project"] != project_id:
                continue
            held.pop(r["scope"], None)
            if r["operation"] == "place":
                held[r["scope"]] = {"scope": r["scope"], "by": r["by"]["id"], "reason": r["reason"], "record": r["_id"]}
        return list(held.values())

    def _of_this_log(self, project_id: str) -> bool:
        with self.store.read() as u:
            return u.events.head(project_id) is not None

    def _require_of_this_log(self, project_id: str) -> None:
        """V-SB-01: the trials of a deployment share the data volume and the KMS, but each has its own log, and only the log of a
        project's own trial knows its legal holds and key status. No other plane deletes, holds or keys that project."""
        if not self._of_this_log(project_id):
            raise NotFound(f"project {project_id} is not in this plane's log: its holds and key are decided on its own trial's plane")

    def legal_holds(self, project_id: str) -> list[dict[str, str]]:
        """Every legal hold in force on the project."""
        return self._require_dp().store.holds(project_id)

    @quotas.one_act
    def _legal_hold(self, operation: str, project_id: str, scope: str, reason: str, authorization: Any, *, verified_at: float | None = None) -> str:
        from asmh.security.api import DATA_CLASSES
        dp = self._require_dp()
        if authorization is None:
            raise PolicyDenied(f"legal hold {operation} needs the owner's signed LEGAL_HOLD authorization")
        if dp.owner_authorizer is None:
            raise PolicyDenied(f"legal hold {operation} refused: no owner-authorization verifier is composed")
        if not isinstance(reason, str) or not reason.strip():
            raise ValidationError(f"legal hold {operation} states its reason")
        self._require_of_this_log(project_id)
        request = {"capability": "LEGAL_HOLD", "operation": operation, "project": project_id,
                   "target": {"plane": dp.project, "scope": scope, "reason": reason}, **({} if verified_at is None else {"decided_at": verified_at})}
        grant = dp.owner_authorizer(authorization, request)
        if not isinstance(grant, Mapping) or not all(grant.get(k) for k in ("decided_by", "nonce", "authorization")):
            raise PolicyDenied(f"legal hold {operation}: the authorization names no decider, nonce or digest")
        if not self._is_sent(project_id, grant["authorization"]):
            self.require_project_owner(project_id, grant["decided_by"], f"legal hold {operation}")
        for r in self._security_rows("legal_hold", "legal hold"):
            if r.get("nonce") == grant["nonce"] or r.get("authorization") == grant["authorization"]:
                raise PolicyDenied(f"legal hold {operation}: this owner authorization (or its nonce) was already used "
                                   f"({r['_id']}): single use")
        held = any(h["scope"] == scope for h in dp.store.holds(project_id))
        if operation == "release" and not held:
            raise NotFound(f"project {project_id} has no legal hold on {scope}")
        if operation == "place" and scope != "project" and scope not in {f"class:{c}" for c in DATA_CLASSES} \
                and not self._holdable(project_id, scope):
            raise NotFound(f"no record {scope} in this project")
        rid, at, like = new_id("art"), self.clock.ts() if verified_at is None else verified_at, {"kind": "legal hold", "scope": scope}
        if dp.expiry.service is not None:           # DEC28-05: there first. While it does not answer, the signed file waits and nothing is deleted
            with self.sent(project_id, "legal hold", {"authorization": grant["authorization"], "envelope": authorization, "at": at}, operation=operation, scope=scope, reason=reason):
                dp.expiry.service.legal_hold(operation, authorization, project=project_id, scope=scope, reason=reason, plane=dp.project, verified_at=at)
        with dp.hold_lock:                          # SEC-01: never between the last look at the holds and a key's destruction
            self.engine.put_record(
                "legal_hold", rid,
                {"project_id": dp.project, "subject_project": project_id, "operation": operation, "scope": scope,
                 "reason": reason, "at": at,
                 "by": {"kind": "human", "id": str(grant["decided_by"]), "keyid": str(grant.get("keyid")),
                        "decision_ref": str(grant.get("decision_ref"))},
                 "authorization": grant["authorization"], "nonce": grant["nonce"], "envelope": thaw(dict(authorization))},
                project_id=dp.project, actor={"id": CONTROL_PLANE, "kind": "service"}, idempotency_key=rid,
                then=self.done(project_id, grant["authorization"], like=like))
        if operation == "release":
            dp.store.drop_hold_row(project_id, scope)              # a hold kept from before the log recorded them
        return rid

    def finish_holds(self) -> list[str]:
        """DEC28-05: the holds and releases in force of this log that the verification controller's service does not know (it was put back from a
        backup, or is younger than they are), sent again with the owner's signature, which it verifies as of the time of the record."""
        dp = self._require_dp()
        rows: dict[tuple[str, str], dict[str, Any]] = {}
        for r in self._security_rows("legal_hold", "legal hold"):
            rows[(r["subject_project"], r["scope"])] = r
        if dp.expiry.service is None or not rows:
            return []
        there = {(h[0], h[1]): h[2] for h in dp.expiry.service.deletion_records()["holds"]}
        out = []
        for (project, scope), r in rows.items():
            if r.get("envelope") is not None and there.get((project, scope), False) != (r["operation"] == "place"):
                dp.expiry.service.legal_hold(r["operation"], r["envelope"], project=project, scope=scope, reason=r["reason"], plane=dp.project, verified_at=r["at"])
                out.append(f"{r['operation']} {scope} of {project}")
        return out

    def _holdable(self, project_id: str, item: str) -> bool:
        """Whether the project has a record of that id: in the protected store, or in what its other stores hold (SEC-01)."""
        dp = self._require_dp()
        try:
            return dp.store.get(item).project_id == project_id
        except NotFound:
            return bool(dp.expiry.scopes_of(project_id, item))

    @quotas.one_act
    def place_legal_hold(self, project_id: str, scope: str, *, reason: str, authorization: Any) -> str:
        """Hold the project's data (NFR-PR-03) on the owner's signed authorization: `scope` is `project`, `class:<DATA_CLASS>` or
        the id of a record: of the protected store, an event, an entity, an evidence record, a protected test, or an artifact's
        digest. A hold on one of the latter keeps everything under the same key (its class and its day or project state). Held data outlive their retention period and refuse the project's
        crypto-shred until the owner releases the same scope. Returns the id of its record in the log."""
        return self._legal_hold("place", project_id, scope, reason, authorization)

    @quotas.one_act
    def release_legal_hold(self, project_id: str, scope: str, *, reason: str, authorization: Any) -> str:
        return self._legal_hold("release", project_id, scope, reason, authorization)

    def data_protection_status(self) -> dict[str, Any]:
        """What the owner needs to sign a key operation or a legal hold: this plane and, per project, the latest key
        status (its record is `prior`) and the holds. Ids, scopes and statuses only, no project content."""
        dp = self._require_dp()
        latest = {r["subject_project"]: r for r in self._key_status_records()}
        with self.store.read() as u:
            projects = {p.entity_id for p in u.projections.list("project")}
        return {"plane": dp.project, "projects": {
            pid: {"prior": latest[pid]["_id"] if pid in latest else None,
                  "key": latest[pid]["status"] if pid in latest else "ACTIVE",
                  "legal_holds": [h["scope"] for h in dp.store.holds(pid)]}
            for pid in sorted(projects | set(latest))}, "proofs_waiting": dp.store.proofs_withheld()}

    def owner_entries(self, who: str) -> list[Mapping[str, Any]]:
        """What the owner's register says now about `who`, ended keys too (CR-0091)."""
        return self.owner_operations.entries_of(who) if self.owner_operations is not None else []

    def other_person(self, who: str, author: str) -> str | None:
        """Why the owner's register, as it is now, does not show `who` to be another person than `author` (CR-0083)."""
        ops = self.owner_operations
        return ops.other_person(who, author) if ops is not None else f"no register says whether {who} is another person than {author}"

    @quotas.one_act
    def revoke_project_key(self, project_id: str, *, reason: str, authorization: Any = None,
                           actor: Mapping[str, str] | None = None) -> str:
        """Key revocation (NFR-PR-04): every read and write of the project's sealed content is refused (state store,
        evidence, artifacts, logs, protected store) until reinstated. Recorded in the operations project's log.
        Checkpoint 23 fix: only on the owner's signed authorization (`_owner_key_decision`)."""
        dp = self._require_dp()
        if project_id == dp.project:
            raise PolicyDenied("the operations project's key is never revoked (its records hold the key status)")
        decision = self._owner_key_decision("revoke", project_id, authorization, actor)
        owners = self._recorded_owners(project_id)         # while its record can still be read

        def withhold(_ctx: Any) -> None:                   # in the transaction that finds the signer still the owner (P7-IR07)
            dp.kms.revoke_project(project_id, reason=reason)
            dp.cipher.block(project_id, "REVOKED")

        def record() -> str:
            return self._record_key_status(project_id, "REVOKED", reason, decision, {k: decision[k] for k in ("envelope", "prior", "verified_at")},
                                           owners=owners, then=withhold)
        if dp.expiry.service is None:
            rid = record()
        else:                                              # recorded here first, and owed there: open until the service followed
            with self.sent(project_id, "revocation of its key", {**decision, "at": decision["verified_at"]}):
                rid = record()
        self.finish_key_status(project_id)
        return rid

    def _ordered_there(self, project_id: str, operation: str, rec: Mapping[str, Any]) -> dict[str, Any] | None:
        """The verification controller's service keeps the project's protected tests under keys of its own: the owner's signed operation goes
        there too, which verifies it itself. Its receipt; None where no service is composed."""
        service = self._data_protection.expiry.service
        if service is None:
            return None
        if rec.get("envelope") is None:                      # recorded before the envelope was kept, so before there was such a service
            if service.project == project_id and not any((kept := service.holdings())[k] for k in ("items", "keys")):
                return None
            raise PolicyDenied(f"the {rec.get('status')} of {project_id} keeps no signed operation that the verification controller's service "
                               f"could verify (owner action: sign the operation anew)")
        at = {} if operation == "reinstate" else {"verified_at": rec.get("verified_at")}
        return service.project_key(operation, rec["envelope"], project=project_id, plane=self._data_protection.project, prior=rec.get("prior"),
                                   reason=str(rec["reason"]), **at)

    def undone_there(self, project_id: str | None = None) -> list[dict[str, Any]]:
        """V-TBB-02: the recorded key orders of the service's project that the verification controller's service does not know (any more:
        it was put back from a backup older than the order), of `project_id` only when one is given. Raises Unavailable when it does not answer.
        It is not asked when nothing is recorded."""
        expiry = self._require_dp().expiry
        if expiry.service is None:
            return []
        mine = [r for r in self._key_status_records() if r["subject_project"] == expiry.service.project and r["status"] in ("REVOKED", "SHREDDED", "ACTIVE")
                and project_id in (None, r["subject_project"])]
        if not mine:
            return []
        with expiry.one_answer():
            there = expiry._holdings()
            if expiry.silent is not None:
                raise Unavailable(f"nobody can say whether the verification controller's service knows that the keys of {expiry.service.project} are "
                                  f"{mine[-1]['status']}: {expiry.silent}")
        # a revocation from before there was such a service keeps no order to send: it is owed only while there is something to withhold
        lacks = {"SHREDDED": bool(there["keys"]), "ACTIVE": there.get("status") == "REVOKED"}              # V-RAA-02: reinstated since the backup
        return [r for r in mine if lacks.get(r["status"], there.get("status") != "REVOKED"
                                             and (r.get("envelope") is not None or bool(there["keys"] or there["items"])))]

    def orders_to_repeat(self) -> list[dict[str, Any]]:
        """Of `undone_there` what the data_lifecycle job can do with the order it has. The rest waits for the owner's new one: a reinstatement
        counts only while it is in force, an order to shred for 30 days, and one from before the service keeps no envelope. The check names
        them; a trial that waits is not written to every day for them."""
        from asmh.verify.api import SHRED_DAYS
        kept = {x["_id"]: x for x in self._key_status_rows()}
        now = self._require_dp().cipher.today()
        return [r for r in self.undone_there() if r["status"] != "ACTIVE" and (o := kept.get(r.get("intent"), r)).get("envelope") is not None
                and (r["status"] == "REVOKED" or now <= (o.get("verified_at") or 0) + SHRED_DAYS * 86400)]

    def finish_key_status(self, project_id: str | None = None) -> list[str]:
        """What a recorded revocation or shred of the project (default: of every one) still owes: a shred that did not end, and the same status
        in the verification controller's service. Safe to repeat; the data_lifecycle job does. Raises what the service or the KMS says."""
        out: list[str] = []
        failed: list[Exception] = []
        try:
            back = {r["_id"] for r in self.undone_there(project_id) if r["status"] == "SHREDDED"}
        except AsmhError as e:                                                            # what does not rest on the answer goes on
            back = set()
            failed.append(e)
        for r in self._key_status_records():
            if project_id not in (None, r["subject_project"]):
                continue
            try:
                if r["status"] == "REVOKED" and self._ordered_there(r["subject_project"], "revoke", r) is not None:
                    self._end_order(r["subject_project"], r.get("authorization"))
                    out.append(f"{r['subject_project']}: REVOKED there")
                elif r["_id"] in back:                                                    # the same signed order again, checked there again
                    self._ordered_there(r["subject_project"], "shred", next((x for x in self._key_status_rows() if x["_id"] == r.get("intent")), r))
                    out.append(f"{r['subject_project']}: SHREDDED there again")
                elif r["status"] == "SHRED_PENDING" and project_id is not None:          # all of them: complete_project_shreds, which escalates
                    self._complete_shred(r["subject_project"], r["_id"])
            except AsmhError as e:
                failed.append(e)
        if failed:
            raise failed[0]
        return out

    @quotas.one_act
    def reinstate_project_key(self, project_id: str, *, reason: str, authorization: Any = None,
                              actor: Mapping[str, str] | None = None, verified_at: float | None = None) -> str:
        """Reinstate a revoked key on the owner's signed authorization. Checkpoint 23 fix Fpolicy-03: the chain is
        verified against the signed log anchor and the projections against the log (LLD C02.7 `recover`) BEFORE
        anything is rebuilt: projections ahead of the log (a cut or rewritten log) send the store read-only, the key
        stays revoked and nothing is rebuilt."""
        from asmh.core.api import recover as _recover
        dp = self._require_dp()
        decision = self._owner_key_decision("reinstate", project_id, authorization, actor, verified_at=verified_at)
        here = dp.kms.project_status(project_id)
        if here != "REVOKED" and not (here == "ACTIVE" and self.undone_there(project_id)):         # V-RAA-02: revoked only there, by an older backup
            raise PolicyDenied(f"project {project_id}'s key is not revoked (a shredded key is never reinstated)")
        cps, key = (), None
        if self.log_anchor is not None:
            cps, key = tuple(self.log_anchor.checkpoints()), self.log_anchor.key
        dp.cipher.unblock(project_id)              # its content takes part in the check (withheld until now)
        report = _recover(self.store, checkpoints=cps, checkpoint_key=key)
        if report.read_only:
            if here == "REVOKED":
                dp.cipher.block(project_id, "REVOKED")
            raise Unavailable(f"reinstate of {project_id} refused: {report.reason or 'chain verification failed'} "
                              f"(the store is read-only; human restore required; the key stays revoked)")
        try:                                       # there first: while it does not answer nothing is reinstated, and the owner's file is tried again
            if dp.expiry.service is not None:
                with self.sent(project_id, "reinstatement of its key", {**decision, "at": decision["verified_at"]}, reason=reason):
                    self._ordered_there(project_id, "reinstate", {**decision, "reason": reason})
        except BaseException:
            if here == "REVOKED":
                dp.cipher.block(project_id, "REVOKED")
            raise
        try:
            with self.store.transaction() as u:    # P7-IR07: the signer is still the owner when the key comes back
                if why := quotas.lost(ReadView(u)):
                    raise PolicyDenied(f"reinstate of {project_id}: {why}")
                if here == "REVOKED":
                    dp.kms.reinstate_project(project_id, reason=reason)
        except BaseException:
            if here == "REVOKED":
                dp.cipher.block(project_id, "REVOKED")
            raise
        with quotas.decided():                     # the record names the owners, whom only the project's own content says: it opens again now
            return self._record_key_status(project_id, "ACTIVE", reason, decision,
                                           then=self.done(project_id, decision["authorization"], like={"kind": "reinstatement of its key"}))

    @quotas.one_act
    def shred_project(self, project_id: str, *, reason: str, authorization: Any = None,
                      actor: Mapping[str, str] | None = None) -> dict[str, Any]:
        """Crypto-shredding of a whole project (NFR-PR-02/03/04, LLD C19.4): its KMS key and every data key it wraps
        are destroyed in the KMS, its snapshots and every custodian backup; its sealed projections and protected
        records are dropped; its events stay in the hash chain as ciphertext nobody can open. Other projects stay
        readable.

        Checkpoint 23 fix: only on the owner's signed authorization (Fpolicy-02); refused while ANY legal hold
        (record or class scope) exists on the project (Fpolicy-01); the hash-chained SHRED_PENDING intent is recorded
        BEFORE anything is destroyed, each step is idempotent and `complete_project_shreds` finishes an interrupted
        shred (Fpolicy-04); it ends with a signed proof of deletion (asmh-lifecycle-manager) and the SHREDDED record."""
        dp = self._require_dp()
        if project_id == dp.project:
            raise PolicyDenied("the operations project is never shredded (its records hold the deletion proof)")
        decision = self._owner_key_decision("shred", project_id, authorization, actor)
        holds = dp.store.holds(project_id)
        if holds:
            raise PolicyDenied(f"project {project_id} is under legal hold ({', '.join(h['scope'] for h in holds)}): "
                               f"held records are retained (NFR-PR-03); release the holds first")
        if self._recorded_shred_status(project_id) == "SHREDDED" and project_id not in {r["subject_project"] for r in self.undone_there(project_id)}:
            raise PolicyDenied(f"project {project_id} is already shredded")     # V-YBB-03: one that did not end may get a new order
        # checkpoint 23 fix wave 2 (P2-POLICY-CORE-01): the intent keeps the owner's signed envelope (and the prior
        # status and verification time it was checked against) so its completion re-verifies the owner, not the row
        with self.sent(project_id, "shred of its keys", {**decision, "at": decision["verified_at"]}):         # until its end: nothing of the project opens from here on
            intent = self._record_key_status(project_id, "SHRED_PENDING", reason, decision,
                                             {"envelope": decision["envelope"], "prior": decision["prior"],
                                              "verified_at": decision["verified_at"]})
        return self._complete_shred(project_id, intent)

    def _verified_shred_intent(self, project_id: str, intent: str) -> tuple[dict[str, Any], dict[str, Any]]:
        """Checkpoint 23 fix wave 2 (P2-POLICY-CORE-01): a SHRED_PENDING intent is completed only when the owner's
        signed envelope it keeps verifies again (owner key of the signer register, this plane, this project,
        operation shred, the key status that preceded the intent in the log as `prior`, in force when the intent was
        verified), its digest and nonce are the intent's and appear in no other key status, and no legal hold exists
        on the project. Returns (the intent, the verified `by`)."""
        dp = self._require_dp()
        rows = self._key_status_rows()
        idx = next((i for i, r in enumerate(rows) if r["_id"] == intent), None)
        if idx is None:
            raise PolicyDenied(f"no key status {intent}")
        rec = rows[idx]
        if rec.get("status") != "SHRED_PENDING" or rec.get("subject_project") != project_id:
            raise PolicyDenied(f"key status {intent} is not a shred intent for {project_id}")
        env = rec.get("envelope")
        if not isinstance(env, Mapping):
            raise PolicyDenied(f"shred intent {intent} of {project_id} keeps no owner authorization envelope: not "
                               f"completed (owner action: a new owner-authorized shred_project)")
        verify = getattr(dp, "owner_authorizer", None)
        if verify is None:
            raise PolicyDenied(f"shred intent {intent}: no owner-authorization verifier is composed")
        before = [r for r in rows[:idx] if r.get("subject_project") == project_id]
        request = {"capability": "PROJECT_KEY_CONTROL", "operation": "shred", "project": project_id,
                   "plane": dp.project, "prior": before[-1]["_id"] if before else None}
        if rec.get("verified_at") is not None:
            request["decided_at"] = rec["verified_at"]
        grant = verify(env, request)
        if not isinstance(grant, Mapping) or not grant.get("decided_by") or not grant.get("nonce") \
                or grant.get("authorization") != rec.get("authorization") or grant.get("nonce") != rec.get("nonce"):
            raise PolicyDenied(f"shred intent {intent}: the owner authorization it keeps is not the one it records")
        if not self._is_sent(project_id, rec["authorization"]):      # sent before: the service may have followed, so it is ended, and the owner is the same
            with dp.cipher.before_shred(project_id):
                self.require_project_owner(project_id, grant["decided_by"], f"shred intent {intent}",
                                           takes_nothing=dp.kms.project_status(project_id) == "SHREDDED")      # then only its proof is missing
        for r in rows:
            if r["_id"] != intent and r.get("intent") != intent and (
                    r.get("nonce") == grant["nonce"] or r.get("authorization") == grant["authorization"]):
                raise PolicyDenied(f"shred intent {intent}: its owner authorization was already used ({r['_id']}): "
                                   f"single use")
        holds = dp.store.holds(project_id)
        if holds:
            raise PolicyDenied(f"shred intent {intent}: project {project_id} is under legal hold "
                               f"({', '.join(h['scope'] for h in holds)}): held records are retained (NFR-PR-03); "
                               f"the shred completes after the holds are released")
        by = {"kind": "human", "id": str(grant["decided_by"]), "keyid": str(grant.get("keyid")),
              "decision_ref": str(grant.get("decision_ref"))}
        return rec, by

    @quotas.one_act
    def _complete_shred(self, project_id: str, intent: str) -> dict[str, Any]:
        dp = self._data_protection
        rec, by = self._verified_shred_intent(project_id, intent)
        rec = {**rec, "by": by}
        dp.cipher.block(project_id, "SHREDDED")
        # DEC28-05: there first. While that fails nothing opens the content here, no key is destroyed yet, the intent stays and is finished later
        with self.sent(project_id, "shred of its keys", {**rec, "at": rec.get("verified_at") or rec["at"]}, stands=True):
            there = self._ordered_there(project_id, "shred", rec)
        with self.store.transaction() as u:                 # P7-IR07: the signer is its owner at the moment the keys go, not only when asked
            if why := quotas.lost(ReadView(u)):
                raise PolicyDenied(f"shred intent {intent}: {why}")
            out = dp.kms.shred_project(project_id, reason=rec["reason"])        # idempotent
        with quotas.decided():                              # nothing left to decide: what was destroyed is recorded whoever owns it next
            return self._shredded(project_id, intent, rec, there, out)

    def _shredded(self, project_id: str, intent: str, rec: dict[str, Any], there: Any, out: dict[str, Any]) -> dict[str, Any]:
        dp = self._data_protection
        out["protected_records_shredded"] = dp.store.mark_project_shredded(project_id)
        if there is not None:
            out["verification_controller"] = there
        with self.store.transaction() as u:
            out["projections_dropped"] = u.projections.drop_project(project_id) if hasattr(
                u.projections, "drop_project") else 0
            if hasattr(u.idempotency, "drop_project"):      # SEC-03: its answers are not replayed, its effects not performed
                out["answers_dropped"] = u.idempotency.drop_project(project_id)
                out["effects_dropped"] = u.outbox.drop_project(project_id)
        proof_id = "evd_" + intent.split("_", 1)[1]
        wait = dp.store.withheld(proof_id, [f"{out['keys_left']} keys in the KMS"] * bool(out["keys_left"]) + [
            f"custodian copy {n} (it does not open)" for n in out["custody_unreadable"]])
        if wait:                                            # DEC28-05: nothing here opens it; the data_lifecycle job signs the proof later
            return {**out, "status": "SHRED_PENDING", "record": intent, "proof_withheld": wait}
        proof = dp.store.project_shred_proof(
            proof_id, project_id, rec["reason"],
            {k: v for k, v in out.items() if k in ("data_keys_destroyed", "kms_snapshots_rewritten",
                                                   "custody_backups_rewritten", "keys_left", "verification_controller")},
            rec["by"], dp.lifecycle.signer)
        from asmh.core.api import canonical_json
        env_sha = hashlib.sha256(canonical_json(proof["envelope"])).hexdigest()
        out["proof_id"] = proof_id
        out["record"] = self._record_key_status(
            project_id, "SHREDDED", rec["reason"], rec,
            {"intent": intent, "proof_id": proof_id, "proof_envelope_sha256": env_sha,
             **{k: v for k, v in out.items() if k not in ("project", "record", "proof_id")}}, owners=rec.get("project_owners"),
            then=self.done(project_id, rec["authorization"], like={"kind": "shred of its keys"}))
        out["status"] = "SHREDDED"
        return out

    def complete_project_shreds(self, *, escalate: bool = False) -> list[dict[str, Any]]:
        """Finish every project shred whose SHRED_PENDING intent is the latest recorded status (an interrupted shred:
        crash, KMS or signer failure); idempotent. A direct call raises PolicyDenied for every refused intent.

        `escalate=True` (the data_lifecycle job; checkpoint 23 pass 3 P3-PC-02): a refused intent (a legal hold
        placed after it, no or an unverifiable owner envelope) is a durable owner item, not a job error retried for
        ever: ONE ESCALATION of the operations project per intent (WaitBounds key `shred-intent:<intent id>`), and
        while it is held the job does nothing for that intent. After the owner GRANTs it and releases the hold the
        intent is tried again (a new refusal is escalated again); a DENY is durable (reopen_wait). The other
        intents and the retention run are never stopped by it."""
        dp = self._data_protection
        if dp is None:
            return []
        out, refused = [], []
        for r in self._key_status_records():
            if r["status"] != "SHRED_PENDING":
                continue
            key = f"shred-intent:{r['_id']}"
            if escalate and self.waits.held(dp.project, key):
                out.append({"intent": r["_id"], "project": r["subject_project"], "status": "SHRED_PENDING",
                            "wait": "HELD"})
                continue
            try:
                done = self._complete_shred(r["subject_project"], r["_id"])
            except PolicyDenied as e:       # checkpoint 23 fix wave 2: an unverifiable or held intent is not done
                if not escalate:
                    refused.append(str(e))
                    continue
                b = self.waits.escalate(
                    dp.project, key,
                    f"project {r['subject_project']}: the recorded crypto-shred intent {r['_id']} cannot be completed: "
                    f"{e} (owner: release the legal hold or record a new owner-authorized shred_project, then GRANT "
                    f"this escalation)",
                    details={"intent": r["_id"], "subject_project": r["subject_project"], "refusal": str(e)[:500]})
                out.append({"intent": r["_id"], "project": r["subject_project"], "status": "SHRED_PENDING",
                            "refused": str(e), "wait": b["action"], "escalation": b.get("escalation"),
                            "wait_record": b["record"]})
                continue
            if escalate:
                dec = self.waits.owner_decision(dp.project, key)
                if dec is not None:
                    self.waits.dispose(dp.project, key, approval=dec[1])     # the decided escalation was used
            out.append(done)
        if refused:
            raise PolicyDenied("; ".join(refused))
        return out

    def run_data_lifecycle(self) -> dict[str, Any]:
        """The data_lifecycle maintenance job (checkpoint 23 pass 3 P3-PC-02): interrupted project shreds are
        completed (a refused intent is escalated to the owner, never a job error), and the retention / deletion run
        (NFR-PR-03) ALWAYS runs for every project, whatever happened to the shreds. An unexpected shred failure (KMS
        or signer down) is re-raised AFTER the retention run, so the job is recorded FAILED and retried. SEC-01: so is
        a record past its period in a store that cannot delete it (RetentionIncomplete): never a silent success. The content of
        the plane's stores is deleted scope by scope (asmh.sched.content_expiry)."""
        dp = self._require_dp()
        waiting = self.owner_operations.take_holds() if self.owner_operations is not None else []
        if waiting:                              # V-UB-02: the owner signed it before this run, so nothing is destroyed under it
            from asmh.security.api import RetentionIncomplete
            raise RetentionIncomplete("nothing was deleted: a signed legal hold waits in the inbox and could not be applied: " + "; ".join(waiting))
        out: dict[str, Any] = {}
        failures: list[Exception] = []
        why = dp.kms.clock_check() if dp.kms.clock_check is not None else None

        def ended(step: Callable[[], Any], over: Callable[[], bool]) -> Any:
            if why is not None and over():
                from asmh.security.api import RetentionIncomplete
                raise RetentionIncomplete(f"nothing was deleted: {why}")
            return step()
        for name, step in (("orders", self.finish_orders), ("holds", self.finish_holds), ("shreds", lambda: self.complete_project_shreds(escalate=True)), ("revoked", self.finish_key_status), ("content", lambda: ended(dp.expiry.run, lambda: bool(dp.expiry.due()))),
                           ("retention", lambda: ended(dp.lifecycle.run, dp.store.any_due))):
            try:
                out[name] = step()
            except Exception as e:  # noqa: BLE001 - no step depends on another one; re-raised below
                failures.append(e)
        if failures:
            for e in failures[1:]:
                logging.getLogger("asmh.lifecycle").error("data lifecycle, also: %s: %s", type(e).__name__, e)
            raise failures[0]
        late = self.overdue_records()
        if late or dp.expiry.silent is not None:
            from asmh.security.api import RetentionIncomplete
            if not late:
                raise RetentionIncomplete(f"nobody can say whether more is past its retention period in the verification controller's service: {dp.expiry.silent}")
            raise RetentionIncomplete("kept past the retention period, and only the whole project can be deleted: " + "; ".join(
                f"{r['records']} {r['data_class']} in {r['store']} of {r['project_id']} ({r['days']} days)" for r in late[:10]))
        return out

    def _old_away_copies(self, waits: Mapping[str, list[str]]) -> list[str]:
        """DEC28-05: the backups away from the computer that count no longer and keep a proof of deletion waiting: only the owner can end that.
        One that still counts is replaced by the next backup; until then it is said (`proofs_waiting`) and is no failure."""
        dp = self._require_dp()
        known, now = dp.kms.away_copies() if waits else {}, dp.cipher.today()
        return [f"OWNER: {sum(n in names for names in waits.values())} proofs of deletion wait for {n}: this backup away from the computer counts no longer and may "
                "still open what was deleted. Destroy it and every copy of it, then sign older_backups=destroyed with your next key recovery (tools/restore.md)"
                for n in sorted({n for names in waits.values() for n in names}) if known[n][0] + dp.kms.backup_window_s < now]

    def overdue_records(self) -> list[dict[str, Any]]:
        """SEC-01 (NFR-PR-02): what the plane's other stores keep past its retention period (asmh.security.retention_scan)."""
        from asmh.security.api import last_events, overdue
        dp = self._require_dp()
        shredded = {r["subject_project"] for r in self._key_status_records() if r["status"] == "SHREDDED"}
        known: dict[tuple[str, str, str | None], bool] = {}

        def kept(project: str, data_class: str, scope: str | None) -> bool:
            key = (project, data_class, scope)
            if key not in known:
                known[key] = (project in shredded or dp.cipher.expired(project, scope) or dp.expiry.not_yet(project, scope)
                              or dp.expiry.held(project, scope, data_class) is not None)
            return known[key]
        with dp.expiry.one_answer():
            path = getattr(self.store, "path", None)
            return overdue(dp.expiry.items(), days=dp.store._days, now=dp.cipher.today(), last={} if path is None else last_events(path), kept=kept)

    def _recorded_shred_status(self, project_id: str) -> str | None:
        """Checkpoint 23 pass 3 (P3-PC-03): the project's latest key status in the plane's hash-chained log
        (SHRED_PENDING / SHREDDED / REVOKED / ACTIVE...), or None (none recorded, or the records do not verify)."""
        try:
            rows = [r for r in self._key_status_records() if r.get("subject_project") == project_id]
        except AsmhError:
            return None
        return rows[-1].get("status") if rows else None

    def _sealed_kids(self) -> dict[tuple[str, str | None], list[str]]:
        """Checkpoint 23 fix Fpolicy-05: (project, retention scope or None) -> the content key ids its sealed events name, in log
        order (read from the sealed headers in the state store, never from the KMS)."""
        import base64
        from asmh.security.api import ProjectCipher
        out: dict[tuple[str, str | None], list[str]] = {}
        path = getattr(self.store, "path", None)
        if path is None:
            return out
        c = sqlite3.connect(f"file:{os.fspath(path)}?mode=ro", uri=True)
        try:
            rows = c.execute("SELECT project_id, payload FROM events ORDER BY seq").fetchall()
        finally:
            c.close()
        for project, payload in rows:
            try:
                sealed = json.loads(payload).get("sealed")
                if not (isinstance(sealed, dict) and sealed.get("asmh_sealed") == "v1"):
                    continue
                head = ProjectCipher.header(base64.b64decode(sealed["blob"][:1024]))
                kid = head["kid"]
            except Exception:  # noqa: BLE001 - an unreadable header is the chain's/opener's concern, not a kid
                continue
            kids = out.setdefault((sealed.get("project") or project, head.get("scope")), [])
            if not kids or kids[-1] != kid:
                if kid in kids:
                    kids.remove(kid)
                kids.append(kid)
        return out

    @property
    def data_protection(self) -> Any:
        """The composed data protection (compose_data_protection), or None: kms, store, project (the operations
        project), backups, lifecycle, custody, boundary (read-only view for the deployment root)."""
        return self._data_protection

    def data_protection_problems(self, *, encryption_status: Callable[..., Any] | None = None) -> list[str]:
        """cp22d Fpolicy-05 (owner decision 2026-12-18; S1.13.1/S1.13.4, NFR-PR-01/02/04/07): why this plane may not
        hold project data under the phase 1 data-protection constraint. Empty = data protection composed, every state
        store write data-classed, backups with the KMS's key backup at a separate custodian target, and EVERY path of
        the boundary (state store, log anchor, data root, evidence, artifacts, temporary files, logs, backups, drills,
        KMS custody, other stores) verified on an encrypted (dm-crypt) volume by reading the kernel's mount table: a
        configuration flag never counts. A qualified trial refuses the plane while this is non-empty
        (asmh.evals.production); a development run reports it and continues on synthetic or public data only.
        `encryption_status` is the check port (default asmh.security.data_protection.encryption_status)."""
        from asmh.security.api import unencrypted_paths
        dp = self._data_protection
        if dp is None:
            return ["data protection is not composed on this plane (ControlPlane.compose_data_protection: data "
                    "classes, KMS, retention, backups; S1.13.1, S1.13.4)"]
        out = []
        if getattr(self.store, "write_classifier", None) is None:
            out.append("the state store does not reject unclassified writes (NFR-PR-01)")
        if getattr(self.store, "path", None) is None:
            out.append("the state store is not a durable file store (it cannot be backed up or checked at rest)")
        if dp.backups is None:
            out.append("no backup schedule is composed (NFR-PR-07)")
        else:
            out += dp.backups.shipping_problems()          # SEC-07: the events only the data volume holds
            out += [f"backup {b}: its manifest does not read, so it can restore nothing (owner action: remove it)" for b in dp.backups.damaged()]
        why = dp.kms.clock_check() if dp.kms.clock_check is not None else None
        if why is not None:                                # V-ZB-03: asked before content is written too, not only before it is deleted
            out.append(why)
        if dp.custody is None:
            out.append("the KMS's key backup has no separate custodian target (Fpolicy-08: a lost KMS loses every "
                       "backup)")
        out += self._content_encryption_problems(dp)
        port = encryption_status if encryption_status is not None else getattr(dp, "encryption_status", None)
        kw = {} if port is None else {"status": port}
        out += unencrypted_paths(dp.boundary, **kw)
        if encryption_status is None:
            # Fpolicy-08: what the sensitive-class gate reads; checkpoint 23 fix wave 2: only a result of the
            # COMPOSED check, never one computed with a caller's per-call stand-in status
            self._dp_problems = list(out)
        return out

    def _content_encryption_problems(self, dp: Any) -> list[str]:
        """cp23 B1: every content path that is not under per-project encryption, found by reading what is stored
        (never by a flag): unsealed events or projections in the state store, unsealed evidence rows, artifact or log
        files without the sealed envelope, plaintext plane working copies in the temporary directory, and a KMS whose
        key status disagrees with the status the hash-chained log recorded (a rolled-back or swapped key file)."""
        import sqlite3
        from pathlib import Path
        from asmh.security.api import unsealed_files
        out = []
        if getattr(self.store, "content_cipher", None) is not dp.cipher:
            out.append("state store: per-project content encryption is not installed (a durable SqliteStateStore is "
                       "required; NFR-PR-04)")
        else:
            from asmh.core.api import genesis_identity_only
            with self.store.read() as u:
                plain = [ev for ev in u.events.since(0) if not ev.sealed]
                rows = u.projections.unsealed()
            # checkpoint 23 fix wave 2 (P2-POLICY-CORE-05): the F-core-01 genesis carries only the store's identity
            # (no project content): when it is the FIRST event and exactly that shape (and its row is exactly its
            # data), it is the one plaintext record allowed on a store protected after its first start
            genesis = None
            if plain and plain[0].seq == 1:
                genesis = genesis_identity_only(plain[0].envelope, plain[0].envelope["payload"])
            if genesis is not None:
                g = plain.pop(0)
                rows = [r for r in rows if not (r[0] == g.envelope["subject"]["type"] and r[1] == g.subject_id
                                                and r[2] == g.seq and r[3] == genesis)]
            with self.store.read() as u:                # SEC-03: answers, effect arguments and their errors
                clear = {"stored answers": u.idempotency.unsealed(), "outbox items": u.outbox.unsealed()}
            out += [f"state store: {n} {what} hold content that is not sealed per project (written before they were "
                    f"sealed; a new store is required)" for what, n in clear.items() if n]
            events, projections = len(plain), len(rows)
            if events or projections:
                out.append(f"state store: {events} events and {projections} projections hold content that is not "
                           f"sealed per project (written before per-project encryption; the log is append-only, so a "
                           f"new store is required)")
        ev_files = [p for p in dict(dp.other_stores).values() if p is not None]
        if dp.roots.get("evidence") is not None and Path(dp.roots["evidence"]).is_dir():
            ev_files += listing.entries(dp.roots["evidence"], "*.sqlite")
        for f in ev_files:
            try:
                c = sqlite3.connect(f"file:{os.fspath(f)}?mode=ro", uri=True)
                try:
                    if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='evidence'").fetchone():
                        continue
                    rows = c.execute("SELECT envelope FROM evidence").fetchall()
                finally:
                    c.close()
            except sqlite3.Error as e:
                out.append(f"evidence store {os.fspath(f)}: cannot be checked ({e.__class__.__name__})")
                continue
            bad = sum(1 for (e,) in rows if not _sealed_envelope_text(e))     # structural (Fpolicy-06)
            if bad:
                out.append(f"evidence store {os.fspath(f)}: {bad} rows are not sealed per project")
        if self.protected_root is not None and Path(self.protected_root).is_dir():      # SEC-03
            from asmh.verify.api import unsealed_content
            for f in listing.entries(self.protected_root, "*.protected-tests.sqlite"):
                try:
                    n = unsealed_content(f)
                except sqlite3.Error as e:
                    out.append(f"protected test store {os.fspath(f)}: cannot be checked ({e.__class__.__name__})")
                    continue
                if n:
                    out.append(f"protected test store {os.fspath(f)}: {n} values are not sealed per project")
        for role in ("artifacts", "logs"):
            root = dp.roots.get(role)
            if root is not None:
                plain = unsealed_files(root)
                if plain:
                    out.append(f"{role} ({os.fspath(root)}): {len(plain)} files are not sealed per project, e.g. "
                               f"{plain[0]}")
        tmp = dp.roots.get("temp")
        if tmp is not None and Path(tmp).is_dir():
            # tool working trees cannot be sealed per project: the volume encryption of the temporary root and their
            # deletion protect them. A working directory of a RUNNING process (asmh.core.workdirs: owner pid and start
            # time in its name, removed at that process's exit) is in use; any other asmh-* entry was left behind by an
            # ended process (or by a component that does not mark its directories) and is a deletion failure
            from asmh.core.api import workdirs
            work = workdirs.leftovers(tmp)
            if work:
                out.append(f"temporary files ({os.fspath(tmp)}): {len(work)} plaintext plane working copies left "
                           f"behind by ended processes ({work[0]}, ...): tool working trees cannot be sealed per "
                           f"project (volume encryption and deletion only)")
        if dp.custody is not None:
            for name in dp.custody.unreadable():
                out.append(f"KMS custodian backup {name} does not open with the custodian key: it can neither be "
                           f"restored from nor purged of a shredded project's keys (owner action: remove or "
                           f"replace it; Fpolicy-04)")
        try:
            statuses = self._key_status_records()
        except PolicyDenied as e:                  # checkpoint 23 fix wave 2: a forged key status is a problem
            out.append(f"key status records: {e}")
            statuses = []
        try:
            self._security_rows("legal_hold", "legal hold")
        except PolicyDenied as e:                  # SEC-04: a forged hold or release stops every deletion
            out.append(f"legal hold records: {e}")
        waits = dp.store.proofs_withheld()
        out += self._old_away_copies(waits)
        for rec in statuses:
            if rec["status"] == "SHRED_PENDING" and "evd_" + rec["_id"].split("_", 1)[1] not in waits:
                out.append(f"project {rec['subject_project']}: crypto-shred recorded ({rec['_id']}) but not completed "
                           f"(ControlPlane.complete_project_shreds / the data_lifecycle job finishes it once the "
                           f"owner's authorization it keeps verifies and no legal hold remains)")
        try:
            out += [f"project {r['subject_project']}: the verification controller's service does not know that its keys are {r['status']} ({r['_id']}): "
                    "it was put back from an older backup. " + ("OWNER: sign the reinstatement once more (tools/reviewer_cli.py owner-operation)"
                    if r["status"] == "ACTIVE" else "The data_lifecycle job orders it again, or says that you sign it once more") for r in self.undone_there()]
        except AsmhError as e:
            out.append(f"what the verification controller's service knows of a revoked or shredded project cannot be said: {e}")
        shredded = {r["subject_project"] for r in statuses if r["status"] in ("SHREDDED", "SHRED_PENDING")}
        # checkpoint 23 pass 3 (P3-PC-03): a project the KMS FILE says is shredded without a shred recorded in the log
        # (a forged or swapped KMS status: its keys "destroyed" with no owner decision and no proof) is a problem, and
        # its content keys are still checked below (only the log's record excuses them)
        for project, st in sorted(dp.kms.project_statuses().items()):
            if st == "SHREDDED" and project not in shredded:
                out.append(f"KMS: project {project} is SHREDDED in the KMS file but no crypto-shred of it is recorded "
                           f"in the log (no owner decision, no deletion proof): a forged or swapped KMS status or a "
                           f"key loss; recover the KMS from its custodian backup")
        out += dp.expiry.problems()
        for (project, scope), kids in sorted(self._sealed_kids().items(), key=str):
            if project in shredded or dp.cipher.expired(project, scope) or (scope and dp.expiry.ended_by_another(project, scope)):
                continue
            for kid in kids:
                if not dp.kms.has_content_key(project, kid, scope):
                    out.append(f"KMS: content of project {project} is sealed under key {kid} that the KMS cannot "
                               f"produce (key file rolled back, swapped or lost; recover it from the custodian "
                               f"backup; Fpolicy-05)")
        # checkpoint 23 fix wave 2 (P2-POLICY-CORE-04): a protected record whose data key the KMS lacks (an older KMS
        # copy) is a key loss: recorded and reported, never taken for a crypto-shred (that has a status and a proof)
        missing = dp.store.missing_data_keys()
        for project, rid in missing:
            dp.kms.record_key_loss(project, f"data key of record {rid}")
            out.append(f"KMS: the data key of protected record {rid} of project {project} is missing (key lost: an "
                       f"older or damaged KMS file; the record was neither deleted nor shredded and has no deletion "
                       f"proof); recover the KMS from its custodian backup")
        live = {f"data key of record {rid}" for _p, rid in missing}
        for project, what, _at in dp.kms.key_losses():
            if what in live:
                continue
            if what.startswith("data key of record "):
                out.append(f"KMS: the {what} of project {project} was found lost (recorded key loss): the record is "
                           f"unreadable until the KMS is recovered from its custodian backup")
                continue
            out.append(f"KMS: the {what} of project {project} was lost and a new key minted: content sealed under the "
                       f"lost key is unreadable until the KMS is recovered from its custodian backup")
        for rec in statuses:
            have = dp.kms.project_status(rec["subject_project"])
            if rec["status"] in ("REVOKED", "SHREDDED") and have != rec["status"]:
                out.append(f"KMS: project {rec['subject_project']} is recorded {rec['status']} in the log but the KMS "
                           f"says {have} (key file rolled back or swapped)")
        return out

    def record_qualification_evidence(self, project_id: str, handle: str, evidence_ids: Iterable[str], *,
                                      candidate: str, evidence_problems: Callable[[list[str], str], list[str]] | None,
                                      purpose: str = "TEST_REVIEW qualification packet (CR-0024 C8)") -> list[str]:
        """Checkpoint 24 round 3 (FR-GT-05, S1.11.3): the candidate evidence a qualification review of protected test
        `handle` binds is changed (D's ProtectedTestStore.record_qualification_evidence, a new packet's evidence) in ONE
        state-store transaction with its consequences: the change is a versioned ``record:qualification_evidence``
        (id = the test's K5 reference; handle, evidence ids and candidate: an audit of the change, never read as the
        binding) whose put_record `then` makes D's write and then offers A04 / W05 to every live approval and waiver
        whose subject is the handle; B's dependency_new_version guard re-reads the binds from D's store (the
        only authority) and moves an approval bound to other evidence to STALE in the same transaction. D's refusal
        (unverified vacuity, foreign or stale evidence, empty set, non-critical test) rolls the whole transaction back.
        The plane's persistent stores serve the write only on this route (SerializedStore.ROUTED)."""
        store = self.protected_store_of(project_id) if self.protected_store_of else None
        if store is None:
            raise Unavailable(f"no protected test store for project {project_id} (fail closed)")
        if isinstance(evidence_ids, (str, bytes)):
            raise ValidationError("evidence_ids must be a collection of evidence ids, not one string")
        ids = sorted({str(i) for i in evidence_ids or ()})
        out: dict[str, list[str]] = {}
        routing = getattr(store, "routing", None)
        ref = store.reference(handle)               # the test's K5 id (record ids are K5 ids; NotFound: unknown test)

        def write(ctx: Any) -> None:
            with (routing() if callable(routing) else nullcontext()):
                out["ids"] = list(store.record_qualification_evidence(
                    PROTECTED_CONTROLLER, handle, ids, candidate=candidate, evidence_problems=evidence_problems,
                    purpose=purpose))
            _restale_subject(ctx, handle)           # approval subjects name the handle (B's guard decides)
        with self.store.read() as u:
            cur = u.projections.get("record:qualification_evidence", ref)
        if cur is not None and cur.data.get("project_id") != project_id:
            raise Conflict(f"protected test {handle} is recorded for another project")
        self.engine.put_record("qualification_evidence", ref,
                               {"handle": handle, "evidence_ids": ids, "candidate": str(candidate)},
                               project_id=project_id, actor=dict(PROTECTED_CONTROLLER), idempotency_key=new_id("evt"),
                               expected_version=0 if cur is None else cur.version, then=write)
        return out["ids"]

    def restale_approvals(self, project_id: str) -> list[str]:
        """FR-GT-05 for every subject type (decisions, commits, test bodies, artifacts, evidence, policy bundles): the
        project's live approvals and waivers whose subject's CURRENT binds digest is no longer the recorded one are
        offered A04 / W05 (B's guard decides again). The maintenance sweep for versions that change outside a
        Replanner announcement; use-time checks (approval_current, find_grant) stay the authority meanwhile."""
        with self.store.read() as u:
            due = self.approval_guards.stale_candidates(ReadView(u), project_id)
        moved = []
        for machine, rid in due:
            try:
                self.approvals.mark_stale(rid, machine=machine)
                moved.append(rid)
            except AsmhError:
                pass                                        # decided again by the guard: not stale after all
        return moved

    def _enabled_phase(self) -> int:
        """The phase the engine, the scheduler, the dispatcher and the approvals are enabled at: RUNTIME_PHASE. Only the test plane
        (CheckpointControlPlane) says another; no module under asmh/ overrides this (tests/dev/test_enablement.py)."""
        return RUNTIME_PHASE

    # ---- phases 4 and 6: the release path and operations
    def compose_release(self, *, guards: Mapping[str, Callable], verifier: Any) -> None:
        """asmh.release: its guards (release_machine.FROM_RELEASE) and its deployment verifier, once."""
        if self.release_machine.path:
            raise Conflict("the release path is already composed on this control plane")
        if unknown := sorted(set(guards) - set(FROM_RELEASE)):
            raise ValidationError(f"not guards of the release path: {unknown}")
        self.release_machine.path, self.release_machine.verifier = dict(guards), verifier

    def serving_facts(self, path: Any) -> ServingFacts:
        """asmh.ops ReleaseFacts: `path` is asmh.release's part (sbom, look, rollback)."""
        return ServingFacts(self.release_machine, path)

    def compose_operations(self, operations: Any) -> None:
        if self.operations is not None:
            raise Conflict("operations are already composed on this control plane")
        self.operations = operations

    def _repair_refusal(self, view: Any, planner_task_id: str, add: Mapping[str, Any]) -> str | None:
        """R31 INC-b at the planner's admission: why the incident's OPERATIONS task may not add this repair."""
        if self.operations is None:
            return "no operations component is composed, so nobody can say what repairs an incident (fail closed)"
        return self.operations.repair_refusal(view, planner_task_id, add)

    def compose_issue_tracker(self, project_id: str, tracker: Any) -> None:
        """S3.1.2: the project's issue tracker decides its TICKET intents again when the executor claims them (`authorised(data)`)."""
        if project_id in self._trackers:
            raise Conflict(f"project {project_id} has an issue tracker already")
        if tracker.project_id != project_id:
            raise ValidationError(f"this issue tracker belongs to project {tracker.project_id}, not to {project_id}")
        self._trackers[project_id] = tracker

    def compose_repository_host(self, project_id: str, host: Any) -> None:
        """S3.1.1: the project's repository host. From here on its merges go through pull requests, and what else is written there is decided
        by the policy in force (CR-0120), whatever the adapter was made with."""
        if self.engine.enabled_phase < 3:
            raise ValidationError("a repository host belongs to phase 3, which is not enabled")
        if project_id in self.repository_hosts:
            raise Conflict(f"project {project_id} has a repository host already")
        if host.project_id != project_id:
            raise ValidationError(f"this repository host belongs to project {host.project_id}, not to {project_id}")
        host.authorise = authorisation(self, project_id)
        host.adopt()                                       # the first copy of the release branch; a mirror that has it is left alone
        self.repository_hosts[project_id] = host

    def _ticket_claim(self, ctx: Any) -> tuple[bool, str]:
        data = thaw(ctx.entity.data)
        if (data.get("params") or {}).get("operation") in WRITES:
            host = self.repository_hosts.get(data.get("project_id"))
            why = "the project has no repository host (fail closed)" if host is None else host_write_refusal(ctx.view, host, data)
            return why is None, why or ""
        tracker = self._trackers.get(data.get("project_id"))
        return (False, "the project has no issue tracker (fail closed)") if tracker is None else tracker.authorised(data)

    def _create_incident(self, ctx: Any) -> None:
        fn = None if self.operations is None else self.operations.effects().get("incident.create")
        if fn is None:
            raise Unavailable("incident.create: no operations component is composed; refusing to commit without the incident")
        fn(ctx)

    def _retirement_evidence(self, view: Any, project_id: str, task_ids: set) -> Iterable[str]:
        if self.operations is None:
            raise Unavailable("no operations component is composed: nothing shows the retirement steps")
        return self.operations.retirement_evidence(view, project_id, task_ids)

    def _standin_parts(self) -> tuple[Mapping[str, Callable], Mapping[str, Callable]]:
        """Production: none. Only the test-only CheckpointControlPlane (tests/dev/test_integration_flow.py) overrides
        this; no module under asmh/ may (checked there)."""
        return {}, {}

    # ------------------------------------------------------------------------------------------- D guards
    def book(self, project_id: str) -> DiagnosisBook:
        """The verification controller's persisted diagnosis book of a project (on the task entities)."""
        if project_id not in self._books:
            self._books[project_id] = DiagnosisBook(project_id=project_id, clock=self.clock.iso, engine=self.engine)
        return self._books[project_id]

    @classmethod
    def _run_failure_class(cls, ctx: Any, d: Mapping) -> str | None:
        return cls._run_failure_class_of(ctx.view, ctx.entity, d)

    @staticmethod
    def _run_failure_class_of(view: Any, entity: Any, d: Mapping) -> str | None:
        """Checkpoint 24 round 2 (AT-FR-SM-04): the K5 failure class of the task's CURRENT run when that run FAILED,
        read in the guard's own transaction from the run's ACCEPTED K1 result (C's run_result_of: only a result the run
        endpoints accepted, authenticated, fenced and K5-checked). T09 carries the class in its guard inputs only and
        nothing records it on the task, so T16's replan_class read None and a run that reported a replan class
        (REQUIREMENT_MISUNDERSTANDING, MISSING_INFORMATION, INCOMPATIBLE_DEPENDENCY, ARCHITECTURAL_LIMIT; LLD C03.5)
        stayed FAILED_RETRYABLE for good. The current run only: a class of an earlier attempt never decides."""
        if entity.state != "FAILED_RETRYABLE":
            return None
        run_id = d.get("current_run_id")
        if not isinstance(run_id, str):
            return None
        from asmh.adapters.api import run_result_of
        res = run_result_of(view, dict(d, id=entity.entity_id), run_id)
        if not isinstance(res, Mapping) or res.get("status") != "FAILED" or not isinstance(res.get("failure"), Mapping):
            return None
        fc = res["failure"].get("class")
        return fc if isinstance(fc, str) and fc else None

    def _recovery_inputs(self, view: Any, entity: Any, d: Mapping) -> tuple[Any, str | None]:
        """(current diagnosis of the task's current failure, failure class) exactly as the T14-T16 recovery guards
        read them (the persisted DiagnosisBook; the task's failure_class, else its current run's accepted K1 result)."""
        f = d.get("last_failure")
        facts = None if f is None else FailureFacts(entity.entity_id, f["attempt"], f["candidate"], tuple(f["observed"]))
        pid = d.get("project_id")
        diag = self.book(pid).current_for(facts) if facts else None
        return diag, d.get("failure_class") or self._run_failure_class_of(view, entity, d)

    def _recovery_consultation_unanswered(self, view: Any, entity: Any, d: Mapping, diag: Any,
                                          failure_class: str | None) -> str | None:
        """Owner decision 7 (FR-VR-21, LLD C03.5 "replan after clarification"): why T16 must still hold a task whose
        failure is a requirement misunderstanding (None: no consultation needed, or the owner's GRANT of its ASK,
        bound to the task's current binds, answered it; asmh.req.recovery_consultation.unanswered)."""
        recovery = recovery_consultation.recovery_of(entity.entity_id, d, diag, failure_class)
        if recovery is None:
            return None
        current = self.approval_guards.current_digest(view, ("task", entity.entity_id))
        return recovery_consultation.unanswered(view, entity.entity_id, d, recovery["key"], current, self.clock.dt())

    def consult_before_replan(self, project_id: str) -> list[dict]:
        """Owner decision 7 (FR-VR-21; LLD C03.5 row REQUIREMENT_MISUNDERSTANDING "Open consultation on the
        requirement"): the verification controller step, run before the scheduler's tick (trial conductor) and as the
        maintenance job ``recovery_consultation``. For every FAILED_RETRYABLE task of the project whose current failure
        is a requirement misunderstanding (diagnosis or, undiagnosed, failure class) it opens the consultation on the
        task's requirement through C's RequirementsService (once per failure) and asks the owner: an ASK approval of
        the task bound to the task's CURRENT binds (B's task_binds), requested by the verification controller. T16
        holds until that ASK is GRANTED (``_recovery_consultation_unanswered``). Idempotent; returns what it did."""
        with self.store.read() as u:
            ids = sorted(t.entity_id for t in u.projections.list("task")
                         if t.state == "FAILED_RETRYABLE" and t.data.get("project_id") == project_id
                         and not t.data.get("cancel_requested"))
        out = []
        for tid in ids:
            with self.store.read() as u:
                view = ReadView(u)
                t = view.projection("task", tid)
                if t is None or t.state != "FAILED_RETRYABLE":
                    continue
                d = thaw(t.data)
                diag, fc = self._recovery_inputs(view, t, d)
            recovery = recovery_consultation.recovery_of(tid, d, diag, fc)
            if recovery is None:
                continue
            try:
                out.append(self.requirements.open_recovery_consultation(
                    tid, recovery, ask=lambda tid=tid: self._request_task_ask(tid),
                    ask_state=lambda aid, tid=tid: self._task_ask_state(tid, aid)))
            except AsmhError as e:       # reported, never silent; the task stays held (T16 refuses without it)
                out.append({"task": tid, "action": "REFUSED", "reason": f"{type(e).__name__}: {e}"})
        return out

    def _task_ask_state(self, task_id: str, approval_id: str) -> str:
        """LIVE: the ASK is REQUESTED or GRANTED and bound to the task's current binds; ENDED: DENIED (the owner's no:
        never asked again, the task stays held until the owner changes the requirement or cancels it); STALE: anything
        else, an EXPIRED ask included (expiry counts as deny for that ask; the question is still open, so it is asked
        again, at most once per expiry period)."""
        with self.store.read() as u:
            view = ReadView(u)
            a = view.projection("approval", approval_id)
            current = self.approval_guards.current_digest(view, ("task", task_id))
        if a is None or a.data.get("kind") != "ASK" or thaw(a.data.get("subject")) != {"type": "task", "id": task_id}:
            return "STALE"
        if a.state == "DENIED":
            return "ENDED"
        if a.state in ("REQUESTED", "GRANTED") and a.data.get("binds_digest") == current:
            return "LIVE"
        return "STALE"

    def _request_task_ask(self, task_id: str, consultation: str | None = None) -> str:
        """The owner's ASK of the task for its recovery consultation, or for one question (`consultation`) an agent asked
        while working on it (RUN-05; requested in the task's name), bound to the task's CURRENT binds (B's
        task_binds: basis, failure facts, attempt budget), so the owner's GRANT is current exactly while the failure it
        answers is. An ASK of the task already REQUESTED for exactly these binds (a crash before it was recorded on the
        consultation) is reused: the owner is never asked twice."""
        by = {"id": task_id, "kind": "agent_role"} if consultation else dict(PROTECTED_CONTROLLER)
        scope = {"action": "approve.ASK", "target": f"task/{task_id}" + (f"/consultation/{consultation}" if consultation else "")}
        with self.store.read() as u:
            view = ReadView(u)
            t = view.projection("task", task_id)
            binds = self.subject_binds["task"](view, task_id)
            current = self.approval_guards.current_digest(view, ("task", task_id))
            prior = sorted(a.entity_id for a in view.projections("approval")
                           if a.data.get("kind") == "ASK" and a.state == "REQUESTED"
                           and thaw(a.data.get("subject") or {}) == {"type": "task", "id": task_id}
                           and a.data.get("binds_digest") == current
                           and dict(a.data.get("created_by") or {}) == by and thaw(a.data.get("scope")) == scope)
        if t is None or binds is None:
            raise Unavailable(f"task {task_id}: no binds for its consultation ASK (fail closed)")
        if prior:
            return prior[0]
        return self.approvals.request(project_id=t.data["project_id"], kind="ASK",
                                      scope=scope, binds=binds, subject=("task", task_id), requested_by=by,
                                      expires_in_s=RECOVERY_ASK_EXPIRY_S)

    def _verification_guards(self) -> dict[str, Callable]:
        def verified(key):
            def guard(ctx):
                d = thaw(ctx.entity.data)
                obs = d.get("obligation_set")
                closed = verification_closed(d)         # a stop of this run (A02) or, checkpoint 30, a cancel request
                if closed:
                    return False, closed
                if obs is None or obs.get("by") != VERIFICATION_CONTROLLER:
                    return False, "no obligation set recorded by the verification controller"
                why = obligation_set_problem(ctx.view, ctx.entity.entity_id)    # checkpoint 30: the controller's
                if why:                                                         # own record (provenance)
                    return False, why
                pid = d.get("project_id") or ctx.command.project_id        # review A08: only observations that
                store = self.evidence_store_of(pid) if self.evidence_store_of else None   # resolve in B's store
                current = self._current_versions(pid, d)
                observed = resolved_observations(obs["observed"], store, current, candidate=obs["candidate"],
                                                 evidence_status=evidence_status)
                out = verification_outcome(obs["expected"], observed, ctx.entity.data.get("kind"),
                                           {"source_commit": obs["candidate"]})
                if key == "mandatory_obligations_pass" and out.guards[key]:
                    open_ = self._trajectory(ctx.view, ctx.entity.entity_id)      # S2.7.2 SR-26 (phase 2)
                    if open_:
                        return False, "trajectory: " + "; ".join(open_)
                return out.guards[key], "; ".join(out.reasons)
            return guard

        def recovery(name):
            def guard(ctx):
                d = thaw(ctx.entity.data)
                f = d.get("last_failure")
                facts = None if f is None else FailureFacts(ctx.entity.entity_id, f["attempt"], f["candidate"],
                                                            tuple(f["observed"]))
                pid = d.get("project_id") or ctx.command.project_id
                diag = self.book(pid).current_for(facts) if facts else None
                if name == "recovery_allows_retry":
                    return RECOVERY_GUARDS[name](diag)
                if name == "replan_class":
                    fc = d.get("failure_class") or self._run_failure_class(ctx, d)
                    ok, why = RECOVERY_GUARDS[name](diag, fc)
                    if not ok:
                        return ok, why
                    # owner decision 7 (FR-VR-21; LLD C03.5; K2 overlay CR-0042): a requirement misunderstanding is
                    # replanned only after the owner answered its consultation
                    held = self._recovery_consultation_unanswered(ctx.view, ctx.entity, d, diag, fc)
                    return (held is None), held or why
                return RECOVERY_GUARDS[name](diag, int(d.get("attempt", 0)),
                                            int(d.get("max_attempts", MAX_ATTEMPTS)))
            return guard
        return {"obligations_complete": verified("obligations_complete"),
                "mandatory_obligations_pass": verified("mandatory_obligations_pass"),
                **{n: recovery(n) for n in RECOVERY_GUARDS},
                # S1.16.1: no_unresolved_gap (T12), candidate_current (T22) over the same store and versions
                **task_verification_guards(evidence_store_of=self.evidence_store_of or (lambda _pid: None),
                                           current_versions_of=self._current_versions,
                                           evidence_status=evidence_status)}

    def _trajectory(self, view: Any, task_id: str) -> list[str]:
        """S2.7.2 (SR-26): the unreviewed MANDATORY trajectory FAILs of the task over the controller event log, in
        the caller's view. Nothing composed (no production hosts, no registered constraints): [] (phase 1)."""
        if self.production_hosts_of is None and self.trajectory_constraints_of is None and self.phase2 is None:
            return []
        t = view.projection("task", task_id)
        pid = None if t is None else t.data.get("project_id")
        try:
            hosts, regs = self.trajectory_inputs(view, pid) if pid else ([], [])
            return task_trajectory_reasons(view, task_id, now=self.clock.dt(), production_hosts=hosts, registered=regs)
        except ValidationError as e:                 # a malformed registered constraint never passes silently
            return [f"trajectory constraints unreadable: {e} (fail closed)"]

    def trajectory_inputs(self, view: Any, pid: str) -> tuple[list, list]:
        """(production hosts, registered trajectory constraints) of a project. From phase 2 the hosts come from its
        environment registry when no other source is composed; no registry raises (never an empty list)."""
        if self.production_hosts_of is not None:
            hosts = list(self.production_hosts_of(pid) or ())
        else:
            hosts = self.phase2.trajectory.production_hosts(pid, view) if self.phase2 is not None else []
        return hosts, list(self.trajectory_constraints_of(pid) or ()) if self.trajectory_constraints_of else []

    def _phase2_trace_guard(self) -> dict[str, Any]:
        """P10 from phase 2: semantic assurance is required and the validator's REQ-2 report of the integrated tree."""
        if self.deployed_phase < 2:
            return {"phase": self.deployed_phase}
        return {"phase": self.deployed_phase, "report_of": lambda view, pid: self.phase2.trace.p10_problems(view, pid)}

    def trajectory_of(self, task_id: str) -> list[str]:
        """The merge path's port (``merge_checks(..., platform_trajectory_of=plane.trajectory_of)``): `_trajectory` on
        committed state, so authorisation and the I01 recheck read the same facts as T12."""
        with self.store.read() as u:
            return self._trajectory(ReadView(u), task_id)

    def _design_waits(self, view: Any, project_id: str) -> str | None:
        return self.design_compiler.review_pending(view, project_id) if self.design_compiler is not None else None

    def _discovery_waits(self, view: Any, project_id: str) -> str | None:
        repository = self.repositories.get(project_id)
        return repository.waits(view) if repository is not None else None

    def baseline_index(self, project_id: str) -> dict | None:
        """What a discovery report on an existing repository has to name (phase 2; the index job's record)."""
        with self.store.read() as u:
            return intake_index(ReadView(u), project_id)

    def _baseline_index_problem(self, project_id: str, baseline: Mapping[str, Any] | None) -> str | None:
        if project_id not in self.repositories:
            return None
        with self.store.read() as u:
            return intake_index_problem(ReadView(u), project_id, baseline)

    def _design_first(self, view: Any, project_id: str, task: Mapping[str, Any]) -> list[str]:
        """Planner admission check 10 (S2.2.4, FR-AC-04): w2's planning_refusals over the current design record. The
        coverage check is the controller's own SR-01 derivation of that exact compilation (derive_coverage against
        the APPROVED criteria, P07's design_coverage_complete rule), never the compiler's or planner's claim."""
        rec = current_design_record(view, project_id)
        comp, why = compilation_of(rec)
        if comp is None:
            return [f"no accepted design compilation ({why}): interfaces and test obligations come first"]
        if (waits := self._design_waits(view, project_id)) is not None:
            return [waits]
        ref = {"artifact_id": rec.entity_id, "digest": design_record_digest(rec.data)}
        crit = approved_criteria(view, project_id)
        alt_ok = DesignStagePredicates(clock=self.clock.dt, phase=self.deployed_phase,                 # P07's rule
                                       compiler=self.design_compiler).alternatives_approved(view, project_id, rec, comp, crit)
        cov = derive_coverage(comp, crit, alternatives_approved=alt_ok, phase=self.deployed_phase)
        report = {"artifact_type": "DesignCoverageReport", "compilation": ref, "verdict": cov["verdict"],
                  "checked_by": {"id": "asmh-control-plane", "kind": "service"}}

        def requirement(rid: str):
            p = view.projection("requirement", rid)
            if p is None or p.data.get("project_id") != project_id:
                return None
            d = thaw(p.data)
            return {"version": d.get("version"), "criteria": d.get("criteria") or [],
                    "state": "STALE" if d.get("stale") else p.state}
        return planning_refusals(dict(task), requirements=requirement, compilation=comp, compilation_ref=ref,
                                 coverage_report=report)

    def _trace_versions(self, view, project_id: str):
        """B's P10 trace report, committers and trace maintainer read node versions from the caller's view (A's
        resolver); EVIDENCE nodes resolve through B's evidence_node_versions over the project's signed store and the
        versions in force for the project (one current_of for all three, B 10f)."""
        store = self.evidence_store_of(project_id) if self.evidence_store_of else None
        revoked = store.revoked_ids() if store is not None else set()
        project = evidence_node_versions(store, self._project_versions(view, project_id), revoked)
        # cold review P2-10 (composed multi-task product): the versions in force for evidence about a criterion are
        # those of the build task that verifies that criterion now (the latest SUCCEEDED IMPLEMENTATION/REPAIR task
        # naming it), as the capability register reads them (_store_criterion_results, SR-17). With the project's
        # LATEST build task's versions only, the evidence of every earlier task of a multi-task increment named
        # another candidate, was never CURRENT, and P10's trace report stayed INCOMPLETE for good.
        builds = self._verified_builds(view, project_id) if self.versions_provider(project_id) is not None else {}
        by_criterion: dict[str, Callable[[str, str], str | None]] = {}

        def evidence(t: str, i: str) -> str | None:
            try:
                crit = ((store.get(i).get("subject") or {}).get("requirement") or {}).get("criterion_id") \
                    if store is not None else None
            except Exception:  # noqa: BLE001 - unknown, other project or tampered: resolved (fail closed) below
                crit = None
            if crit not in builds:
                return project(t, i)
            if crit not in by_criterion:
                by_criterion[crit] = evidence_node_versions(
                    store, self._current_versions(project_id, builds[crit][1]), revoked)
            return by_criterion[crit](t, i)

        def extra(t: str, i: str):
            if t == "EVIDENCE":
                return evidence(t, i)
            if self.phase2 is not None and (v := self.phase2.trace.node_version(view, project_id, t, i)) is not None:
                return v
            return self.trace_extra(project_id, t, i) if self.trace_extra else None
        return trace_node_versions(view, project_id, extra=extra)

    @staticmethod
    def _verified_builds(view, project_id: str) -> dict[str, tuple[str, dict]]:
        """Per criterion: (verified_at, data) of the latest SUCCEEDED IMPLEMENTATION/REPAIR task naming it."""
        builds: dict[str, tuple[str, dict]] = {}
        lost = not_selected(view, project_id)
        for t in view.projections("task"):
            d = t.data
            if (d.get("project_id") != project_id or t.state != "SUCCEEDED" or t.entity_id in lost
                    or d.get("kind") not in ("IMPLEMENTATION", "REPAIR")):
                continue
            at = str((d.get("verification_job") or {}).get("verified_at") or "")
            for crit in d.get("acceptance_criteria_refs") or ():
                if crit not in builds or at > builds[crit][0]:
                    builds[crit] = (at, thaw(d))
        return builds

    def _project_versions(self, view, project_id: str) -> CurrentVersions | None:
        """The versions in force for the project's increment: those of its latest verified build task (D's
        verification_versions over that task's verification job). No build verified yet, or no provider: None."""
        if self.versions_provider(project_id) is None:
            return None
        builds = self._verified_builds(view, project_id)
        if not builds:
            return None
        _, data = max(builds.values(), key=lambda b: b[0])
        return self._current_versions(project_id, data)

    def trace_graph(self, project_id: str) -> Any:
        """B's TraceGraph of a project read with the SAME node resolver the P10 guard and the trace maintainer use
        (checkpoint 24 round 2: the eval-suite audit's backward queries, AT-FR-DT-02)."""
        from asmh.thread.api import TraceGraph
        return TraceGraph.of_project(self.engine, self._trace_versions, project_id, phase=self.deployed_phase)

    def evidence_record(self, project_id: str, evidence_id: str) -> dict[str, Any]:
        """K4 GET evidence/{id}: the project's signed record, verified again on this read (a tampered row is refused)."""
        store = self.evidence_store_of(project_id) if self.evidence_store_of else None
        if store is None:
            raise Unavailable("no evidence store composed for this project (fail closed)")
        return thaw(store.get(evidence_id))

    def trace_query(self, project_id: str, query: Mapping[str, str]) -> dict[str, Any]:
        """K4 GET trace (FR-DT-01; `from` = TYPE:id of a node, `direction` = upstream or downstream along the links): the
        nodes reached and the links between them, each with its status now. Without `from`: every link of the project."""
        graph, start = self.trace_graph(project_id), query.get("from")
        direction = query.get("direction")
        if direction not in (None, "upstream", "downstream"):
            raise ValidationError("direction is upstream or downstream")
        links = graph.links(project_id, statuses=("VALIDATED", "PROPOSED", "STALE", "REJECTED"))
        if start is None:
            if direction is not None:
                raise ValidationError("a direction needs the node it starts from (from=TYPE:id)")
        else:
            ntype, _, nid = start.partition(":")
            ends = {Node.of(lk[e]) for lk in links for e in ("from", "to")}
            at = {n for n in ends if (n.type, n.id) == (ntype, nid)}
            if not at:
                raise NotFound(f"no trace link of this project names the node {start} (from=TYPE:id, e.g. REQUIREMENT:req_...)")
            walk = [getattr(graph, d) for d in ("upstream", "downstream") if direction in (None, d)]
            reached = at.union(*(w(project_id, n) for w in walk for n in at))
            links = [lk for lk in links if Node.of(lk["from"]) in reached and Node.of(lk["to"]) in reached]
        nodes = {Node.of(lk[e]) for lk in links for e in ("from", "to")} | (at if start else set())
        with graph.one_view() as current:
            statuses = [graph.status(lk, current) for lk in links]
        return {"project_id": project_id, "from": start, "direction": direction,
                "nodes": [{"type": n.type, "id": n.id, "version": n.version}
                          for n in sorted(nodes, key=lambda n: (n.type, n.id, n.version))],
                "links": [{**lk, "status": s} for lk, s in zip(links, statuses)]}

    def trace_maintainer(self) -> Any:
        """B's trace maintenance (P10 trace_report_complete): one step per conductor round derives realises links
        from the current design record, verifies links from CURRENT PASS evidence and implements links once a
        verified baseline names the commit; the deriver proposes, the verification controller validates."""
        def design_of(view, pid):
            content, _ = compilation_of(current_design_record(view, pid))
            return content
        if self.phase2 is not None:
            return self.phase2.trace.maintainer(design_of)
        return TraceMaintainer(self.engine, current_of=self._trace_versions,
                               evidence_store_of=self.evidence_store_of or (lambda _pid: None),
                               current_versions=self._project_versions, design_of=design_of, clock=self.clock.iso,
                               phase=self.deployed_phase)

    def _protected_readiness(self, project_id: str, obligation_ids):
        """D's suite_status for P07 protected_suite_ready (a usable test per obligation, and per criterion they serve);
        no store composed = None (the guard refuses)."""
        store = self.protected_store_of(project_id) if self.protected_store_of else None
        if store is None:
            return None
        from asmh.verify.api import suite_status
        with self.store.read() as u:
            view = ReadView(u)
            comp, _ = compilation_of(current_design_record(view, project_id))
            st = suite_status(view, project_id, comp or {}, store, list(obligation_ids), purpose="P07", phase=self.deployed_phase)
        return {o: s == "READY" for o, s in st.items()}

    def _approval_ok(self, ctx: Any, kind: str):
        """B's approval_current(KIND) on the guard's subject (A's predicates: ASK resolves a consultation suspension,
        DISCOVERY makes the discovery report count for the depth selector)."""
        return self.approval_guards.approval_current(replace(ctx, arg=kind))

    def _store_criterion_results(self, view: Any, project_id: str, criteria: list[str]) -> dict:
        """Capability register evidence (SR-17) from B's project store: per criterion, the CURRENT signed
        CONTROLLER_OBSERVED evidence about that requirement version (versions in force for the project now).
        PASS only if all of it passes, FAIL if any fails, None if there is none. No store composed = Unavailable."""
        store = self.evidence_store_of(project_id) if self.evidence_store_of else None
        if store is None:
            raise Unavailable(f"capability register: no evidence store composed for {project_id} (fail closed)")
        revoked = store.revoked_ids()
        # The versions in force for a criterion are those of the build task that verifies it now: the latest
        # SUCCEEDED IMPLEMENTATION/REPAIR task naming the criterion (its verification job binds candidate, suite,
        # environment). No such task: the project's versions with no candidate (nothing is CURRENT, fail closed).
        builds = self._verified_builds(view, project_id)
        out: dict[str, tuple[str | None, list[str]]] = {}
        for crit in criteria:
            task_data = builds.get(crit, (None, {}))[1]
            current = self._current_versions(project_id, task_data)
            rid = criterion_requirement(crit)
            req = view.projection("requirement", rid)
            if req is None:
                out[crit] = (None, [])
                continue
            subject = {"requirement": {"id": rid, "version": int(req.data.get("version", req.version)),
                                       "criterion_id": crit}}
            recs = [r for r in store.by_subject({"scope": "CRITERION", "subject": subject})
                    if (r.get("observation") or {}).get("channel") == "CONTROLLER_OBSERVED"
                    and evidence_status(r, current, revoked) == "CURRENT"]
            outcome = None if not recs else "PASS" if all(r["result"]["outcome"] == "PASS" for r in recs) else "FAIL"
            out[crit] = (outcome, sorted(r["id"] for r in recs))
        return out

    def _project_of(self, subject: Mapping) -> str:
        with self.store.read() as u:
            kind = (f"record:{RESOLUTION_RECORD}" if subject["type"] == RESOLUTION_SUBJECT
                    else f"record:{QUALITY_RECORD}" if subject["type"] == QUALITY_SUBJECT else subject["type"])
            p = u.projections.get(kind, subject["id"])
        pid = None if p is None else p.data.get("project_id")
        if not isinstance(pid, str):
            raise ValidationError(f"{subject['type']} {subject['id']} has no project")
        return pid

    # ------------------------------------------------------------------------------------------- convergence (A)
    # the task states that resolve a task's delivered defect: success, cancellation (T18) or invalidation (T20/T16, the
    # work is replanned). Checkpoint 31: was {"SUCCEEDED", "CANCELLED", "SUPERSEDED", "FAILED"} (no task states but the
    # first two), so an INVALIDATED task counted as an open defect for ever. Checkpoint 31 cold review F17: NOT
    # FAILED_TERMINAL: K2 T10/T15/T21 end there with an escalation and blocked dependants, and T17 (human.reopen)
    # takes the task back to READY, so its defect is unresolved and stays open until the task is cancelled, invalidated
    # or succeeds (else a terminal failure would make open_defects fall and the cycle read STABILISING, C03.6)
    _DEFECT_CLOSED = frozenset({"SUCCEEDED", "CANCELLED", "INVALIDATED"})

    def _cycle_facts(self, project_id: str) -> dict[str, Any]:
        """FR-TG-08 cycle facts from committed state: the project's cumulative spend (its budget account) and its
        open defects (tasks of the project with a delivered defect report whose defect is not resolved: not SUCCEEDED,
        CANCELLED or INVALIDATED; a FAILED_TERMINAL task's defect stays open, see _DEFECT_CLOSED)."""
        from asmh.verify.api import DELIVERY_RECORD
        with self.store.read() as u:
            view = ReadView(u)
            acc = budget_account(view, "project", project_id) or {}
            spent = float((acc.get("spent") or {}).get("cost_usd", 0.0))
            tasks = {d.data.get("task_id") for d in u.projections.list(f"record:{DELIVERY_RECORD}")}
            open_defects = 0
            for t in tasks:
                p = u.projections.get("task", t) if isinstance(t, str) else None
                if p is not None and p.data.get("project_id") == project_id and p.state not in self._DEFECT_CLOSED:
                    open_defects += 1
        return {"open_defects": open_defects, "spent_usd": spent}

    def _hold(self, project_id: str, reason: str) -> None:
        with self.store.read() as u:
            p = u.projections.get("project", project_id)
        self.lifecycle.hold(project_id, reason, actor={"id": CONTROL_PLANE, "kind": "service"},
                            expected_version=p.version)

    def _escalate(self, project_id: str, payload: Mapping[str, Any]) -> str:
        """The BARE escalation port (an ESCALATION approval for the owner on the project, bound to the project's
        current binds; no binds: refused, fail closed; idempotent on the payload). Checkpoint 23 pass 3: the composed
        convergence STALLED ask, the integration incident and the capability gap go through the plane's WaitBounds
        instead (re-asked on a lapse, used once, a DENY durable and listed); this port is only their fallback when a
        controller is built without WaitBounds."""
        with self.store.read() as u:
            binds = self.subject_binds["project"](ReadView(u), project_id)
        if binds is None:
            raise Unavailable(f"project {project_id} has no binds for an escalation")
        return self.approvals.request(project_id=project_id, kind="ESCALATION",
                                      scope={"action": "approve.ESCALATION", "target": f"project/{project_id}"},
                                      binds=binds, subject=("project", project_id),
                                      requested_by={"id": CONTROL_PLANE, "kind": "service"},
                                      idempotency_key=record_digest(thaw(payload)))

    # ------------------------------------------------------------------------------------------- recovery (A)
    def recovery(self, *, relaunch: Callable[[], list[str]] | None = None, checkpoints=(),
                 checkpoint_key: bytes | None = None, alert: Callable[[str], None] | None = None) -> RecoveryManager:
        """LLD C02.7 on start: chain check (read-only on failure), rebuild, lease expiry through the reaper, outbox
        re-dispatch through this process's dispatcher, EXECUTING intents to UNKNOWN. `relaunch` is C's
        RunLauncher.launch_all over the projects (REQUESTED runs have no K2 expiry before R01).
        Checkpoint 23 F-core-02: a plane that composes a signed log anchor runs its recovery ONLY through ``start``
        (which checks the anchor first); any other entry (the old development-runner resume) is refused."""
        if self.log_anchor is not None and not getattr(self._in_start, "on", False):
            raise PolicyDenied("this control plane composes a signed event-log anchor: its recovery runs only through "
                               "ControlPlane.start (which verifies the chain against the anchor first; F-core-02)")
        return RecoveryManager(self.engine, leases=self.leases, dispatcher=self.dispatcher, relaunch=relaunch,
                               checkpoints=checkpoints, checkpoint_key=checkpoint_key, alert=alert)

    def start(self, *, relaunch: Callable[[], list[str]] | None = None,
              alert: Callable[[str], None] | None = None) -> RecoveryOutcome:
        """Checkpoint 22 Fcore-02 (FR-CP-05, S1.3.2, C02.7): the recovery a control-plane process runs before it
        accepts commands, ONCE per plane object (this process's composition of the store): chain verification against
        the signed log checkpoints (`log_anchor`), projection divergence (ahead of the log: read-only), rebuild, the
        lease reaper, the outbox re-dispatch, EXECUTING intents to UNKNOWN and every orphaned budget reservation
        settled at its reserved maximum. A later call returns the same outcome (a second run in the same process would
        settle the reservations of this process's own calls in flight). On a verified chain the heads are anchored.
        Raises Unavailable when the store is read-only (nothing else runs; human restore)."""
        with self._start_lock:
            if self._started is None:
                anchor = self.log_anchor
                cps = ()
                if anchor is not None:
                    # N-01 + CP22-03: the anchor inventory (whole-list MAC, generation, identity) is checked with its
                    # separately located witness. An empty store with neither is the first bootstrap (recorded);
                    # a store with events and no anchor, an emptied/stripped/older/foreign inventory or a missing
                    # or corrupt witness sends the store read-only with the diagnostics (never re-anchored here)
                    try:
                        cps = anchor.open_for_start(self.store)
                    except Unavailable:
                        raise Unavailable(f"the control plane's store is read-only: {self.store.read_only_reason}") \
                            from None
                with self.mutations:
                    self._in_start.on = True
                    try:
                        out = self.recovery(relaunch=relaunch, checkpoints=cps,
                                            checkpoint_key=anchor.key if anchor is not None else None,
                                            alert=alert).start()
                    finally:
                        self._in_start.on = False
                if anchor is not None and not out.read_only:
                    anchor.anchor(self.store)
                    self._anchored_at = self.clock.ts()
                if self._closed_gate_items and not out.read_only:     # DEC28-06: also for a later process without these settings
                    with self.store.read() as u:
                        projects = [p.entity_id for p in u.projections.list("project")]
                    with self.mutations:
                        for pid in projects:
                            self.approvals.close_gate_items(pid)
                self._started = out
                self.startup_problems = owner_channel_problems(self)
                for problem in self.startup_problems:
                    logging.getLogger("asmh.startup").warning("%s", problem)
            out = self._started
        if out.read_only:
            raise Unavailable(f"the control plane's store is read-only after recovery: "
                              f"{getattr(self.store, 'read_only_reason', None) or 'chain verification failed'} "
                              f"(human action: investigate the event chain against the signed log anchor "
                              f"(LogAnchor.state) and restore the store from backup; nothing was re-anchored)")
        return out

    def anchor_due(self, *, force: bool = False) -> int:
        """Checkpoint 23 F-core-01: anchor the store's head when it moved since the last signed checkpoint, and
        ``force`` or ANCHOR_EVERY_EVENTS events or ANCHOR_EVERY_S plane-clock seconds have passed since this process
        last anchored. Called by the ``log_anchor`` maintenance job every heartbeat and by the conductor at every
        round (force), so a store-only cut can reach back at most to the previous round. Returns the new
        checkpoints (0: nothing to anchor, no anchor composed, or a read-only store; a failed verification raises)."""
        anchor = self.log_anchor
        if anchor is None or getattr(self.store, "read_only", False) or \
                (self._started is not None and self._started.read_only):
            return 0
        with self.store.read() as u:
            head = u.events.last_seq()
        st = anchor.state()
        held = max((int(c["seq"]) for c in st.checkpoints), default=0) if st.status == "VALID" else -1
        if 0 <= held and head <= held:
            return 0
        now = self.clock.ts()
        if not force and held >= 0 and head - held < ANCHOR_EVERY_EVENTS and self._anchored_at is not None \
                and now - self._anchored_at < ANCHOR_EVERY_S:
            return 0
        new = anchor.anchor(self.store)
        self._anchored_at = now
        return len(new)

    def recovery_problems(self) -> list[str]:
        """Why this plane may not run a qualified trial yet (Fcore-01/02/07): recovery not run in this process, its
        store read-only, no signed log anchor composed, or its store's placement never audited."""
        out = []
        if self._started is None:
            out.append("the control plane's C02.7 recovery has not run in this process (ControlPlane.start)")
        elif self._started.read_only or getattr(self.store, "read_only", False):
            out.append("the control plane's store is read-only (chain or projection divergence)")
        if self.log_anchor is None:
            out.append("no signed event-log anchor is composed (LLD C02.1: log truncation undetectable)")
        else:
            # CP22-03: qualified execution needs the authenticated inventory AND its separate witness, still VALID
            # now (an inventory emptied, rolled back or a witness removed after start is refused here too)
            state_of = getattr(self.log_anchor, "state", None)
            if getattr(self.log_anchor, "witness", None) is None or not callable(state_of):
                out.append("the signed event-log anchor has no separately located witness (CP22-03: an emptied or "
                           "older anchor inventory would be undetectable)")
            elif self._started is not None:
                try:
                    st = state_of()
                    status, why = st.status, list(st.problems)
                except Exception as exc:                  # noqa: BLE001 - any doubt is a problem, never a pass
                    status, why = "UNREADABLE", [f"{type(exc).__name__}: {exc}"]
                if status != "VALID":
                    out.append(f"the signed event-log anchor inventory is {status} (CP22-03): " + "; ".join(why))
        if not self._placement_checked:
            out.append("the state store's placement outside every sandbox root was not audited (FR-CP-03)")
        return out

    def _require_store_placement(self) -> None:
        """Fcore-07 (FR-CP-03, S1.1.4): a SQLite state store composed with the sandbox roots is audited here (inside
        or containing a sandbox root, group/world writable, owned by a sandbox identity: refused). Without roots the
        audit cannot run; recovery_problems() then names it and a qualified trial refuses the plane."""
        path = getattr(self.store, "path", None)
        if not self.sandbox_roots or (path is None and not getattr(self.store, "access_checked", False)):
            return
        from asmh.core.api import is_under_any, require_safe_store
        roots = (self.sandbox_roots,) if isinstance(self.sandbox_roots, (str, os.PathLike)) else self.sandbox_roots
        if path is not None:                      # a database checked who can reach it when it was opened (phase 7)
            require_safe_store(path, sandbox_roots=tuple(roots))
        anchor = getattr(self.log_anchor, "path", None)
        if anchor is not None:                    # the anchor file is the control plane's too (LLD C02.1)
            if is_under_any(anchor, tuple(roots)):
                raise PolicyDenied("the event-log anchor file is inside (or contains) a sandbox or workspace root "
                                   "(FR-CP-03)")
            if os.path.isdir(os.path.dirname(os.path.abspath(anchor))):
                require_safe_store(anchor, sandbox_roots=tuple(roots))
        witness = getattr(self.log_anchor, "witness", None)
        if witness is not None:                   # CP22-03: the anchor's witness is the control plane's too
            if is_under_any(witness, tuple(roots)):
                raise PolicyDenied("the event-log anchor witness is inside (or contains) a sandbox or workspace root "
                                   "(FR-CP-03)")
            if os.path.isdir(os.path.dirname(os.path.abspath(witness))):
                require_safe_store(witness, sandbox_roots=tuple(roots))
        self._placement_checked = True

    def _projection_consistency(self) -> int:
        """C02.3 consistency job: the live projections against the log's after-states in one read snapshot. Events
        and projections commit together, so any divergence in operation is tampering or truncation: read-only."""
        d = projection_divergence(self.store)
        if d.ahead or d.behind:
            self.store.enter_read_only(AHEAD_OF_LOG if d.ahead else "projections behind the event log in operation")
            raise Unavailable(f"projection divergence: {len(d.ahead)} ahead, {d.behind} behind the event log")
        return 0

    # ------------------------------------------------------------------------------------------- model path (B+C)
    def model_gateway_for(self, *, ledger_run: str, ledger: Mapping[str, Any], routes, transports: Mapping[str, Any],
                          requirements_of: Callable[[Mapping], Any], inventory: Any = None, risk_class: str = "LOW",
                          observed_version: Callable | None = None, ledger_path: Any = None,
                          reservation_purpose: Any = None, process_budget: Any = None) -> Callable[[Mapping], Any]:
        """C's PiAdapter(model_gateway_for=...) port (S1.6.2): every run's model.sock serves B's RoutedGateway whose
        run budget is THIS control plane's BudgetControl, so each call reserves its maximum against the run's
        per-run/per-project budget before it is forwarded (refusal = 429 and T07 suspension, FR-CP-07/08), and the
        route covers the owner's aggregate spend ledger (`ledger_run`, USD 75 cap). There is no unbudgeted path:
        the run id comes from the adapter's start request, never from the caller. A paid route (no injected
        transport) also needs `ledger_path`, the authoritative ledger file (the governance ref's copy the workflow
        fetched, ASMH_MODEL_LEDGER), and `reservation_purpose` (asmh.security.api RESERVATION_TRIAL / _SMOKE /
        _BENCHMARK): the gateway re-checks the run's exact reservation of that purpose in that file before every paid
        call and refuses without them (cold review cp21 P1-1/P1-2).

        Cold review 2 N2-02: ONE cumulative spend cap for every gateway this builder makes. B's ModelGateway holds a
        Budget of the route budget; a fresh one per agent run would let each run of a generation spend the whole
        allowance again. `process_budget` (B's asmh.security.api.Budget): the generation's own cap (one per trial
        process, total = its allowance, the dispatch budget on a first generation), shared by every gateway the
        caller composes in that process, through every builder; its total may not exceed any route's budget (the
        amount the gateway checks against the reservation). Without it, the gateways of a PAID route share one Budget
        per route, of that route's budget; an injected (scripted) transport keeps a per-run budget.

        Checkpoint 22 CP21-05: these Budgets are a generation's own (stricter) cap, not the reservation's authority. The
        aggregate limit is enforced below this builder, in B's RoutedGateway: every paid call of every gateway, builder,
        fallback composition, arm session or tool on the reservation holds its maximum in the reservation's ONE account
        in the runner registry before it is forwarded (asmh.security.reservation_registry), so a second builder, a
        fresh `process_budget` or the per-route fallback below never adds allowance.

        Checkpoint 24 (S1.17.3, FR-POL-12): with the plane's `ai_governance` profile and no caller `inventory`, every
        gateway gates each call through `model_inventory(<the run's committed project>)` (B's ModelInventory over this
        engine with that project's SupplierRegister); `observed_version(model)` is the served-version port the gate
        needs to see a model change (without it every call of a qualified model is refused).

        Checkpoint 24 review, CP23-06 residual: a builder with a PAID route (B's transport_paid) is composed only under
        a current passing $0 replay gate bound to `ledger_run` (B's require_paid_composition -> the evals replay
        gate), here, before any run starts; every gateway it builds re-checks it (RoutedGateway)."""
        routes = tuple(routes)
        paid_route = any(transport_paid(transports.get(r.name)) for r in routes)
        if paid_route:
            require_paid_composition(ledger_run, "the control plane's paid model gateway builder (model_gateway_for)")
            self._paid_models = True
        if process_budget is not None:
            if not isinstance(process_budget, Budget):
                raise ValidationError("process_budget must be the generation's gateway Budget (asmh.security.api)")
            over = [r.name for r in routes if process_budget.total > r.gateway.budget_usd + 1e-9]
            if over:
                raise ValidationError(f"process budget USD {process_budget.total} exceeds the route budget of "
                                      f"{over}: the reservation covers only the route budget (N2-02)")
        shared: dict[str, Budget] = {}
        shared_lock = threading.Lock()
        # checkpoint 24 (S1.17.3): the inventory gate is the plane's own (ai_governance: B's ModelInventory over this
        # engine, per run project) unless the caller composes one; a caller's must be B's ModelInventory over THIS
        # plane's engine with a supplier register over the same engine (never a stand-in object whose records live
        # elsewhere or nowhere: checkpoint 19 accepted any object with a `suppliers` attribute)
        plane_inventory = inventory is None and self.ai_governance is not None
        if plane_inventory:
            from asmh.security.api import validate_profile
            validate_profile(self.ai_governance)          # refused at composition, never at the first call
        if inventory is not None:
            self._require_plane_inventory(inventory)
        # CP19-07 (S1.17.3/S1.17.5): what each composed gateway enforces, read by model_inventory_problems()
        self.__dict__.setdefault("_model_gateways", []).append(
            {"inventory": inventory is not None or plane_inventory,
             "suppliers": plane_inventory or getattr(inventory, "suppliers", None) is not None,
             "observed": callable(observed_version), "routes": tuple(routes)})

        def build(start_request: Mapping) -> RoutedGateway:
            # checkpoint 27 CP26-04: no PAID run is authorized while the plane's model spend does not reconcile
            # exactly with what its K5 usage records can represent (before any gateway, ledger or credential)
            if paid_route:
                self.require_paid_accounting(start_request.get("run_id"))
            # cp22 Fpolicy-07: the run's committed terms are a floor under the caller's: the project's risk class
            # (the stricter one wins) and the task's recorded data classes (added to the run's requirements)
            declared = requirements_of(start_request)
            req, risk = self._run_model_terms(start_request.get("run_id"), declared, risk_class)
            # checkpoint 27 CP26-02 (CR-0025): the run's data admission (its project's owner-attested synthetic or
            # public provenance, no class the phase refuses) on EVERY plane, development and qualified alike, at
            # build and before every call (the port compares the committed state with this binding)
            bound = self._bind_run_admission(start_request.get("run_id"), req)
            gate = self.model_inventory(self._run_project(start_request.get("run_id"))) if plane_inventory \
                else inventory
            admitted = self._run_admission_port(start_request["run_id"], req, risk_class, declared, bound)
            project, provider = self._run_project(start_request["run_id"]), self._run_provider(start_request["run_id"])
            allowed = self.organisations.narrow_routes(project, routes, req.data_classes, provider)      # phase 7 (NFR-MT-03)

            def admission() -> None:
                admitted()
                if why := self.organisations.model_refusal(project, req.data_classes, provider=provider, route=g.route):
                    raise PolicyDenied(why)                # the rule may have changed since the gateway was built
                if paid_route:                       # decision 15: not one more paid call beside a charge nobody can prove
                    self.require_no_uncertain_charge()
            g = RoutedGateway(ledger_run, req, allowed, ledger, dict(transports),
                              inventory=gate, risk_class=risk, observed_version=observed_version,
                              run_budget=self.budget, run_id=start_request["run_id"], ledger_path=ledger_path,
                              reservation_purpose=reservation_purpose,
                              admission=admission)
            cap = process_budget
            if cap is None and g.paid():
                with shared_lock:
                    cap = shared.setdefault(g.route.name, Budget(g.route.gateway.budget_usd))
            if cap is not None:          # N2-02: every call of every run reserves and settles on the one cap
                g.gateway.budget = cap
            return g
        return build

    def require_paid_accounting(self, run_id: Any = None) -> None:
        """CR-0028 (LLD C17.4 as amended; the checkpoint 27 CP26-04 interim's paid-run check, kept): the K5 usage
        record carries the gateway's settlement and its cost IS the settled amount. A PAID run's gateway is composed
        only while every usage record on this plane is a clean settlement (not UNRECORDED, uncertain, overrun, with
        its aggregate settlement recorded, under the pinned protocol, write-once and bound to its run), no reserved
        call went unrecorded (record:usage_gap), every ended run reconciles exactly with its ledger reservations and
        every record was priced by the profile it pins in the plane's model-profile store (`model_profiles`, CR-0028
        rule 2; none composed while a record exists: refused) (asmh.api.usage.paid_accounting_problems);
        PolicyDenied `[ACCOUNTING]` otherwise, until the owner resolves it."""
        from asmh.api.api import paid_accounting_problems
        with self.store.read() as u:
            problems = paid_accounting_problems(ReadView(u), profiles=self.model_profiles)
        if problems:
            raise PolicyDenied(f"[ACCOUNTING] no paid run is authorized (run {run_id!r}): the plane's model spend does "
                               f"not reconcile exactly with its K5 usage records (CR-0028) ({len(problems)} problem(s)): "
                               + "; ".join(problems[:5])[:2000])

    def uncertain_charges(self) -> list[dict]:
        """The plane's charges, not proven or above their reservation, that wait for the owner (CR-0074; asmh.api.usage.uncertain_charges); [] on a
        plane without a paid model route, where nothing is charged."""
        if not self._paid_models:
            return []
        from asmh.api.api import uncertain_charges
        with self.store.read() as u:
            return uncertain_charges(ReadView(u))

    def require_no_uncertain_charge(self) -> None:
        """Before every paid call of every live run (owner decision 15, CR-0074 clause 3): PolicyDenied while a charge of the plane is not
        proven and not resolved. The runs end as an outage, no task is leased (scheduler), and the owner is asked."""
        if held := self.uncertain_charges():
            raise PolicyDenied(f"[ACCOUNTING] no further paid call: {len(held)} model charge(s) of this plane are booked without "
                               f"proof or above their reservation ({', '.join(str(h['usage_record']) for h in held[:3])}) until the owner resolves them "
                               "(USAGE_RESOLUTION)", gateway_error=ACCOUNTING_HOLD)

    def charge_needs(self, project_id: str) -> list[dict]:
        """The conductor's human dependency: each charge of the project that only the owner can resolve."""
        return [{"kind": "UNCERTAIN_CHARGE", **{k: v for k, v in c.items() if k != "project"},
                 "action": "the owner signs an owner operation USAGE_RESOLUTION / accept naming the usage record, its digest and a reason "
                           "(tools/reviewer_cli.py owner-operation); the charge stays booked as it is"}
                for c in self.uncertain_charges() if c["project"] == project_id]

    def model_inventory(self, project_id: str) -> Any:
        """S1.17.3 (FR-POL-12) + S1.17.5 (FR-POL-13): B's ModelInventory over this plane's engine under the plane's AI
        governance profile, with `project_id`'s SupplierRegister (also over this engine). Inventory entries are keyed
        by (provider, model id) only, so one human qualification serves every project of the plane; supplier
        qualification is per project. Refused when the plane composes no governance profile."""
        from asmh.policy.api import SupplierRegister
        from asmh.security.api import ModelInventory
        if self.ai_governance is None:
            raise PolicyDenied("this plane composes no AI governance profile: no model inventory (FR-POL-12)")
        if not (isinstance(project_id, str) and project_id.startswith("prj_")):
            raise PolicyDenied("a model inventory gate needs the run's committed project (fail closed)")
        return ModelInventory(self.engine, self.ai_governance, project_id=project_id,
                              suppliers=SupplierRegister(self.engine, project_id=project_id))

    def model_unusable(self, model: Mapping[str, Any], project_id: str) -> str | None:
        """Phase 7 S7.2.1 (FR-MR-05): why this project's tasks may not be routed to `model` now, by the plane's own inventory and supplier
        register and the project's committed risk class (none committed: the highest). The inventory knows a model by the host that serves it:
        every composed route that serves it must be one it may be used on."""
        hosts = sorted({r.gateway.upstream_host for g in self.__dict__.get("_model_gateways") or () for r in g["routes"]
                        if model["model_id"] in r.gateway.prices})
        if not hosts:
            return "no composed model route serves it"
        with self.store.read() as u:
            p = u.projections.get("project", project_id)
        risk, inventory = (None if p is None else p.data.get("risk_class")) or "CRITICAL", self.model_inventory(project_id)
        return next((f"{why} ({h})" for h in hosts if (why := inventory.unusable(
            provider=h, model_id=model["model_id"], model_version=model["model_version"], risk_class=risk))), None)

    def _require_plane_inventory(self, inventory: Any) -> None:
        from asmh.policy.api import SupplierRegister
        from asmh.security.api import ModelInventory
        if not isinstance(inventory, ModelInventory) or inventory.engine is not self.engine:
            raise ValidationError("a model gateway's inventory must be B's ModelInventory over this plane's engine "
                                  "(S1.17.3): its entries and qualifications are this plane's records")
        sup = inventory.suppliers
        if sup is not None and (not isinstance(sup, SupplierRegister) or sup.engine is not self.engine):
            raise ValidationError("a model inventory's supplier register must be B's SupplierRegister over this "
                                  "plane's engine (S1.17.5)")

    def _run_project(self, run_id: Any) -> str | None:
        """The committed project of a run (never the caller's word): its execution_run record's project_id."""
        with self.store.read() as u:
            run = u.projections.get("execution_run", run_id) if isinstance(run_id, str) else None
        pid = run.data.get("project_id") if run is not None else None
        return pid if isinstance(pid, str) else None

    def cross_project_report(self, by: str, organisation: str | None = None) -> dict[str, Any]:
        """S7.2.2: gates, incidents, cost and capabilities of every project, for a person who looks beyond one (asmh.evals.cross_project)."""
        from asmh.evals.api import cross_project_report
        return cross_project_report(self.store, directory=self.directory, by=by, organisation=organisation)

    def _run_provider(self, run_id: Any) -> str | None:
        """The provider of the model the committed run was routed to."""
        with self.store.read() as u:
            run = u.projections.get("execution_run", run_id) if isinstance(run_id, str) else None
        return None if run is None else (run.data.get("model") or {}).get("provider")

    def _run_model_terms(self, run_id: Any, req: Any, risk_class: str) -> tuple[Any, str]:
        """(requirements, risk class) for a run's model gateway, never weaker than committed state: the run's
        project's `risk_class` when stricter than the caller's, and the run's task's `data_classes` added to the
        requirements' (a route must then allow them). A run not in state keeps the caller's terms (its calls are
        refused by the run budget, which reserves only for a committed run)."""
        from dataclasses import replace as _replace
        from asmh.sched.admission import RISK_ORDER
        with self.store.read() as u:
            run = u.projections.get("execution_run", run_id) if isinstance(run_id, str) else None
            pid = run.data.get("project_id") if run is not None else None
            project = u.projections.get("project", pid) if isinstance(pid, str) else None
            task = u.projections.get("task", run.data.get("task_id")) if run is not None else None
        from asmh.security.api import RunRequirements
        if not isinstance(req, RunRequirements):
            # checkpoint 25 CP24-04 (NFR-PR-06): the composer's requirements_of gave no data-class requirements
            raise PolicyDenied(f"run {run_id}: the composer declared no data-class requirements for its prompts "
                               f"(fail closed, NFR-PR-06)")
        if run is None:
            return req, risk_class
        committed_risk = (project.data.get("risk_class") if project is not None else None)
        if committed_risk not in RISK_ORDER:
            raise PolicyDenied(f"run {run_id}: its project has no committed risk class (the model route is refused)")
        risk = max(risk_class, committed_risk, key=RISK_ORDER.index) if risk_class in RISK_ORDER else committed_risk
        # checkpoint 25 CP24-04 (NFR-PR-06): a committed class the gateway cannot read is refused, never dropped.
        # Pre-fix non-string entries were skipped and an empty list ignored, so a task whose record named its prompt
        # data in any malformed way ran under the caller's (weaker) classes, e.g. on the public route.
        recorded = task.data.get("data_classes") if task is not None else None
        if task is not None and "data_classes" in task.data:
            from asmh.security.api import DATA_CLASSES
            if not isinstance(recorded, (list, tuple)) or not recorded or \
                    not all(isinstance(c, str) and c in DATA_CLASSES for c in recorded):
                raise PolicyDenied(f"run {run_id}: its task records malformed data classes {recorded!r} (K5 data "
                                   f"class names required; fail closed, NFR-PR-06)")
        classes = frozenset(recorded or ())
        if classes - frozenset(req.data_classes):
            req = _replace(req, data_classes=frozenset(req.data_classes) | classes)
        return req, risk

    # ------------------------------------------------------------------ CP26-02 / CR-0029: phase data admission
    def data_admission_packet(self, project_id: str, *, provenance: str, dataset: Mapping[str, Any]) -> dict:
        """CR-0029: what the project's owner signs to admit its data (asmh-data-admission-packet/1), built from the
        COMMITTED project (its id, the digest of its request_ref, its repository), the provenance and the dataset
        description the owner states, the runtime phase and the governance phase profile's pinned digest. Writes
        nothing and holds no key: the owner signs it offline (tools/reviewer_cli.py data-admission or sign-offline)
        and the plane admits only the signed statement (admit_project_data)."""
        from asmh.core.api import RUNTIME_PHASE, data_admission_packet, data_statement_of, phase_profile_problem
        why = phase_profile_problem()
        if why:
            raise PolicyDenied(f"project {project_id}: {why}")
        with self.store.read() as u:
            project = u.projections.get("project", project_id) if isinstance(project_id, str) else None
        if project is None:
            raise PolicyDenied(f"no committed project {project_id}: nothing to admit")
        return data_admission_packet(data_statement_of(
            project_id=project_id, request_ref=project.data.get("request_ref"),
            repository=project.data.get("repository"), provenance=provenance, dataset=dataset, phase=RUNTIME_PHASE))

    def _statement_expect(self, project: Any) -> dict[str, Any]:
        """The statement fields this plane derives itself from the committed project and the runtime phase."""
        from asmh.core.api import RUNTIME_PHASE, phase_profile_digest, request_ref_digest
        return {"project_id": project.entity_id,
                "request_ref_digest": request_ref_digest(project.data.get("request_ref")),
                "repository": project.data.get("repository"), "phase": RUNTIME_PHASE,
                "phase_profile_digest": phase_profile_digest()}

    def _verified_statement(self, project: Any, signed: Any) -> tuple[dict, dict]:
        """(verified statement body, the signer as a principal) of the owner's signed statement for `project`, or
        PolicyDenied: no register composed, unsigned, another role, an unregistered, revoked or HMAC key, an altered
        statement, a statement for another project, request, repository, phase or profile; a signer that is not a
        human owner of this plane's directory AND a committed owner of the project."""
        from asmh.core.api import phase_profile_problem, verify_data_statement
        why = phase_profile_problem()
        if why:
            raise PolicyDenied(f"project {project.entity_id}: {why}")
        body = verify_data_statement(signed, self.reviewer_trust, expect=self._statement_expect(project))
        sid = body["attested_by"]["identity"]
        if not self.directory.is_human(sid) or "owner" not in self.directory.human_roles(sid) \
                or sid not in self._project_owner_ids(project, ever=True):       # who signs a NEW one: admit_project_data
            raise PolicyDenied(f"project {project.entity_id}: the statement's signer {sid!r} is not a human owner of "
                               f"this project (CR-0029)")
        return body, {"id": sid, "kind": "human"}

    @quotas.one_act
    def admit_project_data(self, project_id: str, signed: Any = None, **unsigned: Any) -> dict[str, Any]:
        """CR-0025 (owner decision 2026-12-20: "Maintain the synthetic/public-data-only restriction throughout Phase
        1"), CR-0029 (owner decision 2026-12-21: "You sign a data statement per project with your owner key"): the
        project's data are admitted to the runtime phase ONLY by the owner's signed data-admission statement (`signed`: what
        tools/reviewer_cli.py data-admission or sign-offline + import-decision produced from data_admission_packet),
        verified against this plane's reviewer register (ReviewerTrust: ACTIVE OWNER_APPROVER SSH-ED25519 key) and
        the committed project: id, request_ref digest, repository, runtime phase and governance phase profile digest
        must be the plane's own; the signer must be a human owner of the directory and of the project. The record
        stores the signed statement (re-verified at every use, data_admission) and binds the subject; it is written
        ONCE (the engine refuses a second version, and an unsigned record) with the signer as the event's actor.

        Refused: no signed statement (a caller-named principal, `provenance=`/`dataset=`/`by=`: the checkpoint 27
        interim's unsigned path, CR-0029 R1), every refusal of _verified_statement, a project already admitted, a
        phase profile problem. No agent reaches this method: agents act only through the run endpoints."""
        from asmh.core.api import ADMISSION_RECORD, RUNTIME_PHASE, admission_id
        if signed is None or unsigned:
            raise PolicyDenied(f"project {project_id}: data are admitted only by the owner's signed data-admission "
                               f"statement (CR-0029); a caller-named principal attests nothing")
        with self.store.read() as u:
            project = u.projections.get("project", project_id) if isinstance(project_id, str) else None
        if project is None:
            raise PolicyDenied(f"no committed project {project_id}: nothing to admit")
        body, who = self._verified_statement(project, signed)
        with self.store.read() as u:
            quotas.rely(ReadView(u), project_id, who["id"])
        if who["id"] not in self._project_owner_ids(project):
            raise PolicyDenied(f"project {project_id}: {who['id']!r} owned this project and does not any more: its present owner signs (P7-IR07)")
        with self.store.read() as u:
            rid = admission_id(ReadView(u), project)
            if u.projections.get(f"record:{ADMISSION_RECORD}", rid) is not None:
                raise PolicyDenied(f"project {project_id}: its data were already admitted; an admission is written "
                                   f"once for a request (a different dataset or provenance needs a new project)")
        rec = {"phase": RUNTIME_PHASE, "provenance": body["provenance"], "dataset": dict(body["dataset"]),
               "subject": self._admission_subject(project), "attested_by": who,
               "statement": {"body": body, "signature": signed["signature"]}}
        rec["binding_digest"] = record_digest(rec)
        self.engine.put_record(ADMISSION_RECORD, rid, rec, project_id=project_id, actor=who,
                               idempotency_key=f"data-admission:{rid}", expected_version=0)
        return {**{k: v for k, v in rec.items() if k != "statement"}, "project_id": project_id}

    def _member_owner(self, project_id: str) -> str | None:
        """Whom the organisation recorded as the project's owner; None: the project is of no organisation."""
        with self.store.read() as u:
            member = ReadView(u).projection(f"record:{quotas.MEMBER}", quotas.member_id(project_id))
        return None if member is None else member.data["owner"]

    def _project_owner_ids(self, project: Any, *, ever: bool = False) -> set[str]:
        """The people who own the project. Of a project in an organisation (phase 7, P7-IR07) that is the one owner the organisation recorded,
        and nobody else: who owned it before, or created it, has no say in anything new. `ever`: the former ones too, only to read a
        statement that one of them signed while they owned it: the data they admitted stay admitted (CR-0029: written once)."""
        from types import SimpleNamespace
        with self.store.read() as u:                                     # the project as the caller read it, the organisation's record as it is now
            view = ReadView(u)
            held = SimpleNamespace(projection=lambda kind, rid: project if kind == "project" else view.projection(kind, rid))
            return project_owners(held, project.entity_id, ever=ever)

    @staticmethod
    def _admission_subject(project: Any) -> dict[str, Any]:
        """What an admission binds: the project, its committed request (K5 request_ref) and repository."""
        return {"project_id": project.entity_id, "request_ref": thaw(project.data.get("request_ref")),
                "repository": project.data.get("repository")}

    def data_admission(self, project_id: Any) -> dict[str, Any]:
        """The project's VERIFIED data admission in the runtime phase, or PolicyDenied (fail closed). Trusted: the
        governance phase profile (governance/phase-profile.json at its pinned digest, CR-0029), this plane's reviewer
        register (the owner's ACTIVE OWNER_APPROVER key), its directory and the write-once record:data_admission of the
        project's present request (admission_id: a later accepted request has its own signed statement) as its own hash-chained event committed it. Re-checked at EVERY use: the profile; the
        stored owner-signed statement against the register NOW (a key revoked or removed since the admission stops
        every use) and against the committed project (another project, request or repository: OLDER COPY); the record
        equal to the after-state of its single event (ALTERED in the store, even with a recomputed digest), naming this
        project (ALTERNATE ROOT), version 1, written by the statement's signer; the record's fields equal to the
        statement's."""
        from asmh.core.api import ADMISSION_RECORD, RUNTIME_PHASE, admission_id, phase_profile_problem, provenance_refusal
        etype = f"record:{ADMISSION_RECORD}"
        with self.store.read() as u:
            project = u.projections.get("project", project_id) if isinstance(project_id, str) else None
            rid = admission_id(ReadView(u), project) if project is not None else None
            rec = u.projections.get(etype, rid) if rid is not None else None
            evs = u.events.since(rec.last_seq - 1, limit=1) if rec is not None and isinstance(rec.last_seq, int) \
                else []
            ev = evs[0] if evs else None
            env = thaw(ev.envelope) if ev is not None else {}
            try:
                after = thaw((ev.payload or {}).get("projection") or {}) if ev is not None else {}
            except Exception as e:                                    # noqa: BLE001 - a payload that cannot be read
                after = {"unreadable": type(e).__name__}
        if project is None:
            raise PolicyDenied(f"no project {project_id!r} committed on this plane: no data admission (CR-0025, "
                               f"phase 1)")
        why = phase_profile_problem()
        if why:
            raise PolicyDenied(f"project {project_id}: no data admission is valid: {why}")
        if rec is None:
            raise PolicyDenied(f"project {project_id}: no data admission recorded (phase {RUNTIME_PHASE} admits only "
                               f"data its owner attested as synthetic or public in a signed statement; CR-0025, "
                               f"CR-0029)")
        data = thaw(rec.data)

        def refused(why: str) -> PolicyDenied:
            return PolicyDenied(f"project {project_id}: its data admission is not valid: {why} (CR-0025, fail closed)")
        if rec.version != 1:
            raise refused(f"version {rec.version} (an admission is written once)")
        if ev is None or ev.seq != rec.last_seq or env.get("project_id") != project_id \
                or after.get("entity_type") != etype or after.get("entity_id") != rid \
                or after.get("version") != 1:
            raise refused("the record is not the one its committed event wrote")
        if after.get("data") != data:
            raise refused("the record differs from the after-state of its committed event")
        if data.get("subject") != self._admission_subject(project):
            raise refused("the project's request or repository changed since the admission (another repository needs a new "
                          "project; a later request is admitted by its own statement once a person accepted it)")
        try:
            body, who = self._verified_statement(project, data.get("statement"))
        except PolicyDenied as e:
            raise refused(f"its owner-signed statement does not verify now: {e}") from None
        writer = env.get("actor") or {}
        if writer != who or data.get("attested_by") != who:
            raise refused(f"written by {writer.get('id') if isinstance(writer, Mapping) else writer!r}, not by the "
                          f"statement's signer {who['id']}")
        if data.get("phase") != RUNTIME_PHASE or data.get("phase") != body["phase"]:
            raise refused(f"admitted for phase {data.get('phase')!r}, the runtime phase is {RUNTIME_PHASE}")
        if data.get("provenance") != body["provenance"] or data.get("dataset") != body["dataset"]:
            raise refused("its provenance or dataset is not the signed statement's")
        why = provenance_refusal(data.get("provenance"), RUNTIME_PHASE)
        if why:
            raise refused(why)
        rest = {k: v for k, v in data.items() if k not in ("binding_digest", "project_id")}
        if data.get("project_id") != project_id or data.get("binding_digest") != record_digest(rest):
            raise refused("its binding digest or project is inconsistent")
        return {"project_id": project_id, "provenance": data["provenance"], "binding_digest": data["binding_digest"],
                "seq": rec.last_seq, "signer": dict(body["attested_by"])}

    def data_admission_problems(self, project_id: Any) -> list[str]:
        """Why `project_id`'s data are not admitted in the runtime phase ([] = admitted)."""
        try:
            self.data_admission(project_id)
        except PolicyDenied as e:
            return [str(e)]
        return []

    def data_admission_recorded(self, project_id: str) -> bool:
        """An admission of the project's present request was committed, valid now or not (it is written once: `admit_project_data`)."""
        from asmh.core.api import ADMISSION_RECORD, admission_id
        with self.store.read() as u:
            project = u.projections.get("project", project_id)
            return project is not None and u.projections.get(f"record:{ADMISSION_RECORD}", admission_id(ReadView(u), project)) is not None

    def run_data_admission(self, run_id: Any, req: Any = None) -> dict[str, Any]:
        """The data admission a run is bound to (its committed project's verified admission plus the run's committed
        classes), or PolicyDenied: no committed run; a project not admitted; a class the phase refuses on the run's
        task record or in the requirements `req` the composer declared. Checked at every runtime start/resume, every
        gateway build and every model call of the run."""
        from asmh.core.api import RUNTIME_PHASE, class_refusal
        with self.store.read() as u:
            run = u.projections.get("execution_run", run_id) if isinstance(run_id, str) else None
            task = u.projections.get("task", run.data.get("task_id")) if run is not None else None
        if run is None:
            raise PolicyDenied(f"run {run_id!r} is not a committed run: no data admission (CR-0025, phase 1)")
        recorded = thaw(task.data.get("data_classes")) if task is not None else None
        for classes in (recorded, getattr(req, "data_classes", None)):
            why = class_refusal(classes, RUNTIME_PHASE)
            if why:
                raise PolicyDenied(f"run {run_id}: {why}")
        bound = self.data_admission(run.data.get("project_id"))
        return {**bound, "run_id": run_id, "task_id": run.data.get("task_id")}

    def _bind_run_admission(self, run_id: Any, req: Any) -> Mapping[str, Any] | None:
        """The run's admission at gateway build: refused (PolicyDenied) for a committed run whose data are not
        admitted; None for an id that names no committed run (no binding: the gateway's admission port then refuses
        EVERY call, as the run budget does, which reserves only for a committed run)."""
        try:
            return self.run_data_admission(run_id, req)
        except PolicyDenied:
            with self.store.read() as u:
                committed = isinstance(run_id, str) and u.projections.get("execution_run", run_id) is not None
            if committed or class_refusal_of(req):
                raise
            return None

    def _run_admission_port(self, run_id: str, req: Any, risk_class: str, requirements_of_req: Any,
                            bound: Mapping[str, Any] | None) -> Callable[[], None]:
        """The gateway's per-call admission port (CP26-02: each use, against the run's binding at gateway build)."""
        def admitted() -> None:
            now = self.run_data_admission(run_id, req)
            if bound is None:
                raise PolicyDenied(f"run {run_id}: no data admission was bound when its gateway was built (fail "
                                   f"closed, CR-0025)")
            if (now["project_id"], now["binding_digest"], now["seq"]) != \
                    (bound["project_id"], bound["binding_digest"], bound["seq"]):
                raise PolicyDenied(f"run {run_id}: its project's data admission changed since its model gateway "
                                   f"was built (CR-0025, fail closed)")
            cur, _ = self._run_model_terms(run_id, requirements_of_req, risk_class)
            if frozenset(cur.data_classes) != frozenset(req.data_classes):
                raise PolicyDenied(f"run {run_id}: its committed data classes changed mid-run "
                                   f"({sorted(req.data_classes)} -> {sorted(cur.data_classes)}): the gateway's route "
                                   f"was chosen for the classes it was built with (fail closed, NFR-PR-06)")
        return admitted

    def model_inventory_problems(self) -> list[str]:
        """Why this plane's model path does not enforce the model inventory (S1.17.3, FR-POL-12) and the supplier
        register (S1.17.5): no gateway composed, or one composed without ModelInventory or without its supplier
        register. Empty = every composed gateway refuses an uninventoried, unqualified or unapproved-supplier model.
        A qualified trial runs only when this is empty (asmh.evals.production); development trials may run without."""
        gws = list(self.__dict__.get("_model_gateways") or [])
        if not gws:
            return ["no model gateway is composed on this plane (S1.17.3)"]
        out = []
        if not all(g["inventory"] for g in gws):
            out.append("a model gateway is composed without the model inventory gate (S1.17.3, FR-POL-12)")
        if not all(g["suppliers"] for g in gws if g["inventory"]):
            out.append("a model inventory is composed without the supplier register (S1.17.5)")
        if not all(g.get("observed") for g in gws if g["inventory"]):
            # RoutedGateway refuses every call of a QUALIFIED model whose served version it cannot observe: the gate
            # is there, but no call could ever be forwarded and no model change could be seen
            out.append("a model inventory gate is composed without the served-version observation port "
                       "(observed_version; FR-POL-12 requalification on model change)")
        return out

    # ------------------------------------------------------------------------------------------- per project
    def scheduler(self, project_id: str, *, rng: Any = None) -> Scheduler:
        """C03.scheduler with C02.checkpoints in its lease step (checkpoint 27, CP26-05, FR-VR-09): the tree a build
        task is leased on (record:start_tree; CR-0030: naming the verified integration baseline it was checked out
        from) and the restore target of a held start-tree regression once the owner reopened it (tag_start; the lease
        waits for it)."""
        return Scheduler(self.engine, project_id, clock=self.clock.ts, rng=rng, first=self.nversion.step if self.nversion is not None else None,
                         before_lease=self._restore_before_lease, on_leased=self._record_start_tree,
                         max_live=self.max_live_runs, call_reservation=self.call_reservation_for,
                         hold=lambda: self.uncertain_charges() or (self.fleet.hold(project_id) if self.fleet is not None else []),
                         run_stands=self.phase2.trajectory.stands if self.phase2 is not None else None,
                         experiment_over=self.phase2_research.experiment_over if self.phase2_research is not None else None)

    def _record_start_tree(self, task_id: str) -> Any:
        """The scheduler's ``on_leased`` port: C02 records the tree a build task was leased on (the CR-0026 addendum's
        start baseline for a single dependency; CR-0030: for any number of dependencies, naming the verified
        integration baseline the work tree was checked out from). Recorded once, at the first lease only (C02 refuses
        any other)."""
        with self.store.read() as u:
            t = u.projections.get("task", task_id)
            have = u.projections.get(f"record:{START_TREE}", task_id) is not None
        if t is None or have or t.data.get("kind") not in ("IMPLEMENTATION", "REPAIR"):
            return None
        return self.checkpoints.record_start_tree(task_id)

    def _restore_before_lease(self, task_id: str) -> Any:
        """The scheduler's ``before_lease`` port: a READY task whose confirmed start-tree regression was held for want
        of a restore (asmh.verify.failure_route) gets its start checkpoint recorded by C02 now, if it can be; if not,
        the lease is refused (asmh.sched.task_effects) and the task waits, its dependants blocked."""
        with self.store.read() as u:
            t = u.projections.get("task", task_id)
        d = thaw(t.data) if t is not None else {}
        base = (d.get("last_failure") or {}).get("regression_baseline") or {}
        diag = (d.get("current_diagnosis") or {}).get("result") or {}
        if t is None or t.state != "READY" or diag.get("recovery_class") != "REGRESSION" or base.get("restore"):
            return None
        if base.get("kind") == "INTEGRATION" and isinstance(base.get("verified_baseline"), str):
            # CR-0030: the held regression against the verified integration baseline the task was leased on
            return self.checkpoints.tag_start(task_id, verified_baseline=base["verified_baseline"])
        if base.get("kind") != "START" or not isinstance(base.get("task_id"), str):
            return None
        return self.checkpoints.tag_start(task_id, base["task_id"])

    def sandboxes(self, backend: Any, *, state_dirs: tuple[str, ...], mount_plan_check: Callable | None = None,
                  workspace_of: Callable[[str], Any] | None = None, candidate_roots: tuple[str, ...] = ()
                  ) -> SandboxManager:
        """K2 sandbox.create / sandbox.destroy (owner C19.sandbox_manager = B): B's SandboxManager over a runtime's
        backend (C's ContainerSandboxBackend, Firecracker on the KVM runner), registered on the dispatcher. The
        control plane's own state directories are passed so no sandbox plan can mount them (S1.1.4). CR-0014: the
        runtime's `workspace_of(run_id)` (the {ref, mode} its K1 start request names; default C's k1_workspace_of over
        this store) and the host roots holding candidate code (`candidate_roots`) are passed through, with D's mount-
        plan check for the verification profiles (default), so B's manager checks the profile's store reference
        and read-only mode independently of the runtime adapter. The same
        manager is the SandboxPort for C's AdapterManager (runtime_path(sandbox=...)). Composed once per plane."""
        if not state_dirs:
            raise ValidationError("sandboxes: the control plane's state directories are required (S1.1.4)")
        if workspace_of is None:          # C's K1 workspace rule, the same answer RequestBuilder puts in the start
            from asmh.adapters.api import k1_workspace_of
            workspace_of = k1_workspace_of(self.store)
        if mount_plan_check is None:      # D's FR-VR-22 check for the verification profiles
            mount_plan_check = _mount_plan_check
        # CP15-01: an agent runtime that boots microVMs (B's MicrovmRuntime) records what each run actually booted
        # (record:run_isolation) in THIS plane, as the sandbox manager; a recorder bound to another engine is refused
        rt = getattr(getattr(backend, "adapter", None), "runtime", None)
        if getattr(rt, "KIND", None) == "microvm":
            rec = getattr(rt, "recorder", None)
            if rec is None:
                rt.recorder = IsolationRecorder(self.engine)
            elif getattr(rec, "engine", None) is not self.engine:
                raise PolicyDenied("the microVM runtime records its isolation in another control plane (CP15-01)")
        # cold review 4 N4-02: the backend's create/destroy (a microVM's boot or teardown) run outside the plane lock
        manager = SandboxManager(self.engine, Unlocked(backend, self.mutations, SANDBOX_BACKEND_EFFECTS),
                                 state_dirs=tuple(state_dirs), mount_plan_check=mount_plan_check,
                                 workspace_of=workspace_of, candidate_roots=tuple(candidate_roots),
                                 profile_checks=(self.phase2_research.profile_checks()
                                                 if self.phase2_research is not None else None))
        for effect, (owner, handler) in sandbox_effects(manager).items():
            self.dispatcher.register(effect, owner, handler)
        return manager

    def credentials(self, broker: Any) -> RunCredentials:
        """K2 credentials.revoke (owner C19.broker = B): B's RunCredentials over the secret broker, registered on
        the dispatcher. The broker refuses every later injection for an ended run; revocation is refused (Conflict,
        retried by the dispatcher) while the run still holds a live lease. Composed once per control plane."""
        revoker = RunCredentials(self.engine, broker, clock=self.clock.ts)
        for effect, (owner, handler) in broker_effects(revoker).items():
            self.dispatcher.register(effect, owner, handler)
        self._credentials = revoker
        return revoker

    def cancellation(self, project_id: str, *, sandbox: Any,
                     verification: VerificationController | None = None,
                     cancel_timeout_s: float = CANCEL_TIMEOUT_S) -> CancellationController:
        """S1.2.6: cancel_requested tasks leave by their run (R09 -> adapter confirmation R11, or at the timeout the
        lease is revoked, credentials checked gone, the sandbox destroyed (C's SandboxPort, the one the adapter manager uses), then R11
        cancel.timeout; T19 couples). Run credentials (B's run tokens and broker injections) are lease-bound, so
        `revoke_credentials` holds exactly when no lease is left for the run (B's EngineRunLeases view). A VERIFYING
        task is stopped through D's VerificationController.stop first."""
        leases = EngineRunLeases(self.engine)
        revoker = getattr(self, "_credentials", None)

        def revoke_credentials(run_id: str) -> bool:
            if leases.lease(run_id) is not None:
                return False
            if revoker is not None:                 # broker composed: tell it now, not only when R11 commits
                revoker.revoke(run_id, reason="cancel.timeout")
            return True
        return CancellationController(
            self.engine, project_id, clock=self.clock.ts, cancel_timeout_s=cancel_timeout_s,
            revoke_credentials=revoke_credentials,
            destroy_sandbox=lambda run_id: sandbox.destroy(run_id, reason="cancel.timeout"),
            stop_verification=None if verification is None else (lambda task_id, _run: verification.stop(task_id)))

    def start_increment(self, project_id: str, baseline: VerifiedBaseline, *, repo: Any, workspace: Any,
                        task_data: Mapping | None = None) -> IncrementStart:
        """S1.17.8 / FR-CX-05 on the composed plane: a new increment starts from the project's verified baseline,
        whose evidence is read from THIS project's evidence store (B, project-scoped) and judged against the versions
        in force now (current_versions_of), never from a conversation. No evidence store composed = refused.

        Checkpoint 28 (CP26-05, CR-0030): the evidence is judged against the BASELINE's own verification currency
        (asmh.context.warmstart.baseline_currency: the candidate its merge verified and the build artifacts the
        integration controller recorded with it; requirement, suite, environment and policy versions in force now),
        never against the currency of the task about to start from it (``task_data`` no longer decides the subject:
        a fresh task has no verified candidate, so every record of every verified baseline was STALE for it and the
        production start of any task after the first merge was refused)."""
        if baseline.project_id != project_id:
            raise PreconditionFailed(f"baseline of {baseline.project_id} offered for {project_id}")
        store = self.evidence_store_of(project_id) if self.evidence_store_of else None
        if store is None:
            raise PreconditionFailed(f"no evidence store composed for {project_id}: a baseline cannot be verified")
        # checkpoint 31 (E05): the requirement versions an approved successor superseded, from committed state (K2)
        with self.store.read() as u:
            superseded = {r.entity_id: r.data.get("version") for r in u.projections.list("requirement")
                          if r.data.get("project_id") == project_id and r.state == "SUPERSEDED"
                          and isinstance(r.data.get("version"), int)}
        current = baseline_currency(baseline, self._current_versions(project_id, {"project_id": project_id}),
                                    superseded=superseded)
        fit = getattr(self.versions_provider(project_id), "with_suites_of", None)
        if fit is not None:                 # the suites the baseline was verified with, when they only grew since
            current = fit(project_id, current, recorded_suites(baseline, store))
        return start_increment(baseline, evidence_store=store, current=current, repo=repo, workspace=workspace,
                               approval_current=self.intake_approval_current(project_id))

    def increment_workspace(self, task_id: str, *, repo: Any, workspace: Any) -> IncrementStart:
        """C's RequestBuilder workspace port (S1.17.8): the task's project's latest verified baseline (D's
        record:verified_baseline, written once per reconciled merge BY the integration controller) warm-started
        through start_increment: the evidence re-verified against B's store and the versions in force, the merge
        commit checked out fresh with the integration-verified tree. No baseline, a record written by anyone else
        or rewritten after it was recorded, or evidence that no longer verifies: refused, never a fresh checkout."""
        task, baseline = self._task_baseline(task_id)
        return self.start_increment(baseline.project_id, baseline, repo=repo, workspace=workspace, task_data=thaw(task.data))

    def merged_baseline(self, project_id: str) -> bool:
        """Whether something was merged and verified for the project (a verified baseline after the intake's own)."""
        rec = latest_verified_baseline(self.engine, project_id)
        return rec is not None and type(rec.get("sequence")) is int and rec["sequence"] > 0

    def baseline_view(self, task_id: str, *, repo: Any, workspace: Any) -> IncrementStart:
        """CORE2-02: the checkout a task that only READS the product gets (planning, design, discovery, elicitation): the
        latest verified baseline's commit with the tree the integration verified. Its evidence is not judged again: such a
        task is often opened BECAUSE a version changed or a verification failed, and nothing is built on this tree. The
        record itself is trusted as for a build task (written once by the integration controller)."""
        _, baseline = self._task_baseline(task_id)
        head = checkout_baseline(repo, baseline.commit, workspace, tree=baseline.tree, begins=baseline.begins)
        return IncrementStart(baseline.digest(), head, str(workspace), (), tuple(sorted(baseline.evidence)))

    def _task_baseline(self, task_id: str) -> tuple[Any, VerifiedBaseline]:
        """(task, its project's latest verified baseline), the record checked to be the integration controller's own."""
        with self.store.read() as u:
            task = u.projections.get("task", task_id)
        if task is None:
            raise PreconditionFailed(f"no task {task_id}")
        pid = task.data.get("project_id")
        rec = latest_verified_baseline(self.engine, pid)
        if rec is None:
            raise PreconditionFailed(f"project {pid} has no verified baseline yet: no increment workspace")
        with self.store.read() as u:
            p = u.projections.get(f"record:{BASELINE_RECORD}", rec["id"])
            (ev,) = u.events.since(p.last_seq - 1, limit=1)
        writer = dict(ev.envelope.get("actor") or {})
        if p.version != 1 or ev.seq != p.last_seq or writer.get("id") != INTEGRATION_CONTROLLER["id"]:
            raise PreconditionFailed(f"verified baseline {rec['id']} was not written once by the integration "
                                     f"controller (writer {writer.get('id')!r}, version {p.version})")
        return task, VerifiedBaseline(project_id=pid, commit=rec["commit"], config_digest=rec.get("config_digest"),
                                    build_artifacts=dict(rec.get("build_artifacts") or {}),
                                    evidence=tuple(rec["evidence"]),
                                    capability_register_digest=rec.get("capability_register_digest"),
                                    verified_commit=rec.get("verified_commit"), tree=rec.get("tree"),
                                    sequence=rec.get("sequence"), basis=rec.get("basis"),   # CR-0010 baseline 0
                                    begins=rec.get("begins"))                               # CR-0151

    def approval_problems(self, rec: Mapping[str, Any]) -> list[str]:
        """B's currency check of one approval record at use time (CR-0010 intake): GRANTED, unexpired, its binds
        digest equal to the subject's CURRENT binds digest, and no revoked evidence bound. [] = usable."""
        rec = thaw(rec)
        out = []
        if rec.get("state") != "GRANTED":
            out.append(f"approval {rec.get('id')} is {rec.get('state')}, not GRANTED")
        try:
            expires = datetime.fromisoformat(str(rec.get("expires_at")).replace("Z", "+00:00"))
            if expires <= self.clock.dt():
                out.append(f"approval {rec.get('id')} expired at {rec.get('expires_at')}")
        except ValueError:
            out.append(f"approval {rec.get('id')} has no valid expiry (fail closed)")
        with self.store.read() as u:
            raw = u.projections.get("approval", str(rec.get("id")))          # the K5 view omits the subject
            subj = (thaw(raw.data).get("subject") if raw is not None else None) or {}
            current = self.approval_guards.current_digest(ReadView(u), (subj.get("type"), subj.get("id")))
        if raw is None or raw.state != rec.get("state") or raw.data.get("binds_digest") != rec.get("binds_digest"):
            out.append(f"approval {rec.get('id')} is not the stored approval record (fail closed)")
        if current is None or rec.get("binds_digest") != current:
            out.append(f"approval {rec.get('id')} binds a superseded digest of {subj.get('type')}/{subj.get('id')}")
        bad = self.approval_guards.revoked_bound_evidence(rec)
        if bad:
            out.append(f"approval {rec.get('id')} binds revoked or unverifiable evidence {sorted(bad)}")
        return out

    def capability_register_digest(self, project_id: str) -> str:
        """BaselineSources port for D's integration controller: digest of the project's capability register as it
        is now (the empty register of the project before the planner defined one, e.g. at baseline 0)."""
        reg = self.capabilities.register(project_id) or {"project_id": project_id, "capabilities": [], "cycles": []}
        return record_digest({k: v for k, v in reg.items() if not k.startswith("_")})

    def config_digest(self, project_id: str) -> str:
        """BaselineSources port: digest of the project's configuration as committed now (risk class, budget, owner,
        evaluation metadata; the state machine's bookkeeping excluded)."""
        with self.store.read() as u:
            p = u.projections.get("project", project_id)
        if p is None:
            raise NotFound(f"project {project_id}")
        return _project_config_digest(p.data)

    @staticmethod
    def _run_start_fields(view: ReadView, cmd: Command, cur: Any, data: Mapping[str, Any]) -> dict[str, Any]:
        """FR-DT-01, owner decision 4 (CR-0039 item 1): the engine's state recorder of R04 (STARTING -> RUNNING, the
        runtime's start acknowledgement). A started run records its model and settings in the R04 after-state, each
        from the run's own start facts, never from the caller:
        * context_bundle_digest: the bundle of the K1 start request the run was started on (record:run_context,
          written by the request builder's `started` port when the start request is built, before the start);
        * model and policy_bundle: the run's own (routed at launch, FR-MR-01; in force at creation, FR-POL-04), else
          the start request's (record:run_context); runtime: the run's own (negotiated, R01);
        * config_digest: the plane's configuration digest of the run's project at the start (config_digest).
        A fact with no source is left out, so the K5 check (CR-0039 overlay: the five are required once RUNNING)
        refuses R04 and nothing commits: a run never becomes RUNNING without its model and settings."""
        rid = cur.entity_id
        rc = view.projection("record:run_context", rid)
        start = thaw(rc.data) if rc is not None and rc.data.get("run_id") == rid else {}
        out: dict[str, Any] = {}
        bundle = (start.get("context_bundle") or {}).get("digest")
        if isinstance(bundle, str) and bundle.startswith("sha256:"):
            out["context_bundle_digest"] = bundle
        for k in ("model", "policy_bundle"):
            if data.get(k) is None and isinstance(start.get(k), Mapping):
                out[k] = dict(start[k])
        pid = data.get("project_id")
        project = view.projection("project", pid) if isinstance(pid, str) else None
        if project is not None:
            out["config_digest"] = _project_config_digest(project.data)
        return out

    def configuration_baseline(self, project_id: str, commit: str, binding: Mapping[str, Any]) -> dict[str, Any]:
        """Checkpoint 24 round 4 (S1.17.5, FR-POL-13 "baseline code, requirements, dependencies, policies, environments
        and tools together"): B's ConfigurationBaselines record of the project at a reconciled merge, as the
        integration controller: the merge commit, the APPROVED requirement versions, the current design compilation
        record, the project's admitted dependency set, the policy bundle version the merge was authorised under, the
        pinned verification environment and the tool versions (the runtime's registered tool definitions and the
        verifier's configuration). Read from committed state only; a missing item (no design, no pinned verification
        environment, no policy version) raises (fail closed). A change of any item records a new baseline superseding
        the previous one; ConfigurationBaselines.is_current says whether a digest is still the project's."""
        from asmh.adapters.api import registered_definition_digests
        from asmh.arch.api import design_record_digest
        from asmh.policy.api import ConfigurationBaselines
        from asmh.verify.api import pinned
        with self.store.read() as u:
            view = ReadView(u)
            reqs = {r.entity_id: r.version for r in u.projections.list("requirement")
                    if r.data.get("project_id") == project_id and r.state == "APPROVED"}
            rec = current_design_record(view, project_id)
            deps = sorted((p.entity_id, record_digest(thaw(p.data))) for p in
                          u.projections.list("record:dependency_admission") if p.data.get("project_id") == project_id)
        pin = pinned(self.engine, project_id)[0]
        items = {"code_commit": commit, "requirement_versions": reqs,
                 "compilation": design_record_digest(rec.data) if rec is not None else None,
                 "dependency_lock": {"admitted": record_digest([list(d) for d in deps]), "count": len(deps)},
                 "policy_bundle_version": (binding or {}).get("policy_version"),
                 "environment_definitions": {"verification": pin["digest"]} if pin else None,
                 "tool_versions": {"agent_tools": registered_definition_digests(),
                                   "verification_config": (pin or {}).get("identity", {}).get("verification_config")}
                 if pin else None}
        return ConfigurationBaselines(self.engine, project_id=project_id).record(items, actor=INTEGRATION_CONTROLLER)

    def build_artifacts(self, task_id: str, commit: str) -> dict[str, str]:
        """BaselineSources port: the verified candidate's build artifacts {ref: digest}, from the verification job the
        controller recorded on the task (the frozen candidate archive), only for the commit that job verified."""
        with self.store.read() as u:
            t = u.projections.get("task", task_id)
        job = thaw((t.data if t else {}).get("verification_job") or {})
        if job.get("candidate") != commit or not job.get("candidate_digest"):
            return {}
        return {f"candidate:{commit}": job["candidate_digest"]}

    def _intent_decision_context(self, ctx: Any) -> dict[str, Any] | None:
        """K6 input (all but the action) for B's I01 re-decision of an intent, from committed state only. The subject
        is the principal that authorised the intent, established from the record that names it: a MERGE intent is the
        integration controller's when the AUTHORISED merge request it originates from names exactly this intent (only
        the controller writes record:merge_request). Any other origin has no subject here: None (refused)."""
        data = thaw(ctx.entity.data)
        pid, origin = data.get("project_id"), str(data.get("origin") or "")
        subject = None
        if data.get("kind") == "MERGE" and origin.startswith("merge-request:"):
            mr = ctx.view.projection("record:merge_request", origin.split(":", 1)[1])
            if mr is not None and mr.data.get("intent") == ctx.entity.entity_id and mr.data.get("status") == "AUTHORISED":
                subject = {"principal": INTEGRATION_CONTROLLER["id"], "kind": "service", "role": "integration_controller"}
        elif data.get("kind") in (*STAGE_OF, "ROLLBACK") and origin.startswith("release:"):
            rel = ctx.view.projection("release", origin.split(":", 1)[1])          # only the release machine records these (intent.create)
            if rel is not None and rel.data.get("project_id") == pid:
                subject = self.release_machine.subject()
        elif data.get("kind") == "ROLLBACK" and origin == f"project:{pid}" and end_refusal(ctx.view, data) is None:    # CR-0134
            subject = self.release_machine.subject()
        elif data.get("kind") == "TICKET" and origin.startswith(WRITE_ORIGIN) and pid in self.repository_hosts:
            rec = ctx.view.projection("record:pull_request", origin.removeprefix(WRITE_ORIGIN))      # only the integration controller writes it
            if rec is not None and rec.data.get("project_id") == pid and rec.data.get("writing") == data.get("params_digest"):
                subject = dict(INTEGRATION)
        elif data.get("kind") == "TICKET" and origin.startswith("issue-request:") and pid in self._trackers:
            subject = {"principal": "asmh-issue-tracker", "kind": "service", "role": "issue_tracker"}
        part = self._project_decision_part(ctx.view, pid) if isinstance(pid, str) else None
        if subject is None or part is None:
            return None
        return {"subject": subject, **part, "data_classes": [], "history": {"prior_denials_same_params": 0}}

    def _profiles(self, view: Any, pid: str) -> tuple[str, ...]:
        """Fe2e-05: the project's active profiles: the composed port when given, else its committed profile_ids (an
        unknown project or a malformed list is refused: PolicyDenied)."""
        if self.profiles_of is not None:
            return tuple(self.profiles_of(pid) or ())
        prj = view.projection("project", pid)
        if prj is None:
            raise PolicyDenied(f"project {pid} is unknown: its profile is unknown (fail closed)")
        return committed_profiles(thaw(prj.data))

    def active_profiles(self, view: Any, pid: str) -> tuple[str, ...]:
        """The project's active domain profiles in ``view`` (``_profiles``), for D's verification plane (checkpoint 24,
        FR-VR-29: the executable profile of the project's test plan)."""
        return self._profiles(view, pid)

    def _spec_binds(self, view: Any, requirement_id: str) -> Any:
        """D's SPEC threat-model binds (FR-VR-28 / S1.17.4) over the project's active profiles in the same view."""
        return threat_model.spec_binds_provider(lambda pid: self._profiles(view, pid))(view, requirement_id)

    def _project_decision_part(self, view: Any, pid: str) -> dict[str, Any] | None:
        """The K6 input parts the plane knows about a project (project, budget, context.time), from committed state."""
        prj = view.projection("project", pid)
        if prj is None:
            return None
        acc = budget_account(view, "project", pid) or {}
        lim, spent = acc.get("limits") or {}, acc.get("spent") or {}
        remaining = float(lim.get("cost_usd", 0)) - float(spent.get("cost_usd", 0)) if "cost_usd" in lim else 0.0
        return {"project": {"id": pid, "profile": list(self._profiles(view, pid)),
                            "risk_class": prj.data.get("risk_class") or "MEDIUM", "lifecycle_state": prj.state},
                "budget": {"remaining_usd": max(0.0, remaining)}, "context": {"time": self.clock.iso()}}

    def run_permissions(self, *, rejection_limit: int | None = None,
                        confinement_of: Callable[[Any], Mapping[str, str]] | None = None) -> Any:
        """K1 permission requests decided by B's policy engine (the run endpoints' `policy=`): every tool call of
        every run is a logged K6 tool.call decision under the active signed bundle; ASK follows B's PEP (one ASK
        approval per scope, the run is suspended at T07); DENY at the run's rejection limit says so. Needs the
        plane's policy engine (none: refused here, never an allow-all). The context comes from committed state: the
        run's task (role, K5 task kind) and its project (profile, risk class, lifecycle state, remaining budget).
        The confinement roots of B's floor (`{"workspace_root", "outputs_root"}`, the paths as the runtime sees them)
        come from the runtime's `confinement_of(run)`, never from tool params; without one every write is DENY.
        Checkpoint 28 cold review D2: every request is first checked against the run's DATA ADMISSION
        (`run_data_admission`: the governance phase profile, the project's owner-signed admission, the task's classes,
        the same check as a runtime start/resume and every model call): refused, the request's answer is one logged
        DENY ["fail_closed", "data_admission_refused"] (an ordinary DENY: counted toward the run's limit)."""
        if self.policy_engine is None:
            raise ValidationError("run_permissions: no policy engine composed (K1 permission requests fail closed)")
        kw = {} if rejection_limit is None else {"rejection_limit": rejection_limit}
        def context_of(run):
            ctx = self._run_permission_context(run)
            if confinement_of is not None:
                roots = confinement_of(run)
                if roots is not None:
                    ctx["confinement"] = {k: str(v) for k, v in dict(roots).items()
                                          if k in ("workspace_root", "outputs_root") and v}
            return ctx
        return run_permission_decider(self.policy_engine, context_of=context_of, approvals=self.approvals,
                                      admission_of=lambda run: self._run_admission_problem(run.run_id), **kw)

    def _run_permission_context(self, run: Any) -> dict[str, Any]:
        with self.store.read() as u:
            view = ReadView(u)
            task = view.projection("task", run.task_id)
            if task is None or task.data.get("project_id") != run.project_id:
                raise PolicyDenied(f"run {run.run_id} has no task {run.task_id} in project {run.project_id}")
            part = self._project_decision_part(view, run.project_id)
        if part is None:
            raise PolicyDenied(f"run {run.run_id}: no project {run.project_id}")
        return {"role": task.data.get("role"), "task_kind": task.data.get("kind"), **part,
                "data_classes": list(task.data.get("data_classes") or ())}

    def dependency_controller(self, project_id: str, *, registry: Any, org: Any, admission_policy: Mapping[str, Any],
                              wheelhouse: Any, environment: Mapping[str, str] | None = None) -> DependencyController:
        """B's production dependency path of a project (re-review CP15-07, FR-RL-01): registry facts from the approved
        registry `registry` (B's PypiRegistry on an approved proxy), the closure checked, `dep.add` through B's PEP on
        this plane's policy engine and approval service (ASK -> a security_approver review bound to the exact view),
        admission under the verified `admission_policy`, authority re-established at install from `wheelhouse`. The K6
        input's project, budget and time come from committed state; the subject is the requester's. Once per project;
        no policy engine: refused (never an allow-all)."""
        if self.policy_engine is None:
            raise ValidationError("dependency_controller: no policy engine composed (dependency requests fail closed)")
        # checkpoint 27 CP26-02 (CR-0025): a project whose data are not admitted in the runtime phase gets no dependency
        # path (packages enter its workspace through it); re-checked for every request (policy_input below)
        self.data_admission(project_id)
        if project_id in self._dependencies:
            raise Conflict(f"project {project_id} already has a dependency controller")

        def policy_input(subject: Mapping[str, Any], action_type: str, target: str,
                         params: Mapping[str, Any]) -> dict[str, Any]:
            self.data_admission(project_id)                    # each use (CP26-02)
            with self.store.read() as u:
                part = self._project_decision_part(ReadView(u), project_id)
            if part is None:
                raise PolicyDenied(f"no project {project_id}")
            prm = thaw(params)
            return {"action": {"type": action_type, "target": target, "params": prm,
                               "params_digest": record_digest(prm)},
                    "subject": thaw(subject), "project": part["project"], "budget": part["budget"],
                    "data_classes": [], "context": part["context"], "history": {"prior_denials_same_params": 0}}
        def effect_admission(inp: Mapping[str, Any]) -> str | None:
            # checkpoint 30 (CP26-02 / CR-0029): the PEP asks the project's CURRENT data admission (as policy_input
            # does at decision time) and, for a requester that is a committed run, the run's (its task's classes), as
            # the last step before the controller's effect (admission record, install)
            run_id = (inp.get("subject") or {}).get("run_id") if isinstance(inp, Mapping) else None
            try:
                self.data_admission(project_id)
                if isinstance(run_id, str) and run_id:
                    with self.store.read() as u:
                        committed = u.projections.get("execution_run", run_id) is not None
                    if committed:
                        self.run_data_admission(run_id)
            except PolicyDenied as e:
                return str(e)
            return None
        ctl = DependencyController(self.engine, project_id=project_id,
                                   pep=PolicyEnforcementPoint(self.policy_engine, approvals=self.approvals,
                                                              admission=effect_admission),
                                   approvals=self.approvals, registry=registry,
                                   org=replace(org, organisation=lambda: self.organisations.dependency_rules(project_id)),
                                   admission_policy=admission_policy, wheelhouse=wheelhouse,
                                   policy_input=policy_input, environment=environment, clock=self.clock.dt,
                                   run_profile_of=run_profile_of(self.engine), human_roles=self.people.of(project_id))
        self._dependencies[project_id] = ctl
        return ctl

    def dependency_check_of(self, project_id: str) -> Callable[..., list] | None:
        """D's merge-boundary port (re-review CP16-04, ``merge_checks(..., dependency_check_of=)``): the merge_check of
        the project's composed dependency controller, or None when the project has none (D's check then refuses the
        merge tree: fail closed, never an unchecked merge)."""
        ctl = self._dependencies.get(project_id)
        if ctl is None:
            return None
        integration = self._integration.get(project_id)
        commit = accepted_repository(self.engine, project_id) if self.deployed_phase >= 2 and integration is not None else None
        if commit is None and self.engine.enabled_phase < 4:
            return ctl.merge_check

        def check(tree: Any, *, subject: Mapping[str, Any]) -> list[str]:
            # phase 2 works on existing repositories: what the owner accepted at intake is no new or changed dependency (FR-RL-01)
            accepted = None if commit is None else integration.host.regular_files(commit)
            found = ctl.merge_check(tree, subject=subject, accepted=accepted)
            # R31 P17-c: from the phase that ships trees on, an import nobody declared is refused like a declaration nobody admitted
            return found if self.engine.enabled_phase < 4 else [*found, *checked_imports(ctl, tree, accepted)]
        return check

    def source_archives(self, project_id: str, *, registry: Any, org: Any, wheelhouse: Any) -> Any:
        """Owner decision 6 (phase 2): the project's controller for source archives its test command reads (B's
        SourceArchiveController). It decides with the policy enforcement, admission policy and data admission of the project's
        dependency controller, which must be composed first; the verification plane places what it admitted. Once per project."""
        if self.deployed_phase < 2:
            raise ValidationError("source archives for tests start in phase 2 (owner decision 6)")
        base = self._dependencies.get(project_id)
        if base is None:
            raise ValidationError(f"source_archives: project {project_id} has no dependency controller (fail closed)")
        if project_id in self._source_archives:
            raise Conflict(f"project {project_id} already has a source archive controller")
        ctl = SourceArchiveController(self.engine, project_id=project_id, pep=base.pep, approvals=self.approvals,
                                      registry=registry, org=org, admission_policy=base.doc, wheelhouse=wheelhouse,
                                      policy_input=base.policy_input, environment=base.env, clock=self.clock.dt)
        self._source_archives[project_id] = ctl
        return ctl

    def source_archive_place(self, project_id: str) -> Callable[..., Any] | None:
        """The verification plane's port: ``place(admission_id, target, subject=)`` of the project's source archive controller."""
        ctl = self._source_archives.get(project_id)
        return ctl.place if ctl is not None else None

    def _merge_binding_current(self, ctx: Any):
        """B's I01 MERGE check: the recheck of the intent's project's integration controller (none: refused)."""
        pid = ctx.command.project_id or ctx.entity.data.get("project_id")
        ctl = self._integration.get(pid) if isinstance(pid, str) else None
        if ctl is None:
            return False, f"no integration controller composed for project {pid} (fail closed)"
        return ctl.intent_authorization_guard()(ctx)

    def integration_controller(self, host: Any, checks: Any, *, project_id: str) -> IntegrationController:
        """D's integration controller of the project (S1.17.1), once per project: merge requests (D's merge.request
        committer reaches it through this plane), the MERGE authorisation, reconciliation and the verified baseline.
        A merged tree that differs from the tested one holds the project and escalates to the owner."""
        if project_id in self._integration:
            raise Conflict(f"project {project_id} already has an integration controller")

        def incident(inc: Mapping[str, Any]) -> None:
            # checkpoint 23 pass 3 (escalation class): the incident's owner ask is a bounded persistent wait (one per
            # incident kind and intent; the project held, as before): bound to the wait's escalation digest, asked
            # again when it lapses undecided (the persistent_waits job), a GRANT + hold release used once (the same
            # incident again is a new generation, a new ask), a DENY durable and listed (WaitBounds.denied). Before,
            # the ask was idempotent on its payload: a lapsed ask was never re-asked or listed, and the same incident
            # again returned the old (decided or lapsed) approval
            key = integration_incident_wait_key(inc)
            if any(d.get("key") == key for d in self.waits.denied(project_id)):
                return                       # the owner DENIED it and released the hold: durable, listed
            self.waits.escalate(project_id, key,
                                f"integration incident {inc.get('kind')} on {inc.get('target_branch')}: the owner "
                                "decides (GRANT: the project continues, and the merge request is "
                                "integrated and verified again on the branch as it is now, or goes back to planning "
                                "when its evidence is no longer current; DENY: it stays stopped)",
                                details={"incident": thaw(dict(inc))},      # held, as before, with its own reason
                                hold_reason=f"{inc.get('kind')}: {inc.get('target_branch')}")
        ctl = IntegrationController(host, checks, engine=self.engine, project_id=project_id, open_incident=incident,
                                    baseline=BaselineSources(self.config_digest, self.capability_register_digest,
                                                             self.build_artifacts,
                                                             configuration=self.configuration_baseline))
        self._integration[project_id] = ctl
        return ctl

    def intake_baseline(self, controller: Any, approval_id: str, *, target_branch: str = "main") -> dict:
        """CR-0010 (owner card 2026-12-13): baseline 0 of the controller's project is the owner-accepted intake
        commit, recorded by D's integration controller from the project's DISCOVERY approval, judged current by B."""
        # checkpoint 29: on an evaluation project the CR-0012 operator decides DISCOVERY as owner (item 3, B's
        # approver_authorised under operator_allowed); only there is its decision the owner's for baseline 0
        delegate = dict(EVAL_OPERATOR) if self.operator_allowed(controller.project_id) else None
        return controller.record_intake_baseline(approval_id, approvals=self.approvals,
                                                 approval_problems=self.approval_problems,
                                                 target_branch=target_branch, delegate=delegate)

    def integrates(self, project_id: str) -> bool:
        """Whether the project's merges go through an integration controller: this plane's (composed once per project by
        ``integration_controller``), or one that already recorded a merge request or a verified baseline of the
        project in the event log. Its build tasks then start from its verified baselines (C's PiTrial, S1.17.8).

        Checkpoint 30 (CP26-05, no integrated project may downgrade): before, only this process's composition was
        read, so a plane started again on the same store whose verification plane had not composed the controller (yet)
        handed a new build task of an integrated project the shared development clone (PiTrial._task_workspace's
        fallback, for a project that never integrated) instead of a checkout of its verified baseline. Trust anchor:
        any record:verified_baseline or record:merge_request whose project is this one, whoever wrote it (a record can
        only send more starts through the verified checkout, which refuses an untrusted baseline, never fewer)."""
        if not isinstance(project_id, str):
            return False
        if project_id in self._integration:
            return True
        with self.store.read() as u:
            return any(p.data.get("project_id") == project_id
                       for kind in (f"record:{BASELINE_RECORD}", "record:merge_request")
                       for p in u.projections.list(kind))

    def intake_baseline_due(self, project_id: str) -> dict | None:
        """CR-0010 item 2 on the production path (checkpoint 29): "when the owner's DISCOVERY approval is GRANTED and
        current, the integration controller records" baseline 0. Called by the trial runtime before a build task's
        first checkout: a project with a composed integration controller, no verified baseline yet and a GRANTED
        DISCOVERY approval gets its sequence-0 baseline through ``intake_baseline`` (D's controller: a human decision
        binding the current discovery report, B's currency check; any problem refuses, PolicyDenied). Otherwise
        nothing is written (None): no controller, a baseline exists, or no granted DISCOVERY approval."""
        ctl = self._integration.get(project_id) if isinstance(project_id, str) else None
        if ctl is None or latest_verified_baseline(self.engine, project_id) is not None:
            return None
        granted = self._discovery_grants(project_id)
        if not granted:
            return None
        return self.intake_baseline(ctl, granted[-1])

    def _discovery_grants(self, project_id: str) -> list[str]:
        """The project's GRANTED DISCOVERY approvals, oldest first (a renewed one is newer than the one it renews)."""
        with self.store.read() as u:
            return [a.entity_id for a in sorted(
                (a for a in u.projections.list("approval") if a.data.get("project_id") == project_id
                 and a.data.get("kind") == "DISCOVERY" and a.state == "GRANTED"),
                key=lambda a: (str(a.data.get("created_at")), a.entity_id))]

    def intake_approval_current(self, project_id: str) -> Callable[[str, str], bool]:
        """C's warm-start port for baseline 0 (CR-0010 item 3): approval_current(approval_id, commit) holds only if the
        project's sequence-0 baseline, written by the integration controller, names that approval and commit, and the
        owner's approval of exactly that intake is usable (approval_problems == []): that approval itself or, once it
        ran out, the owner's grant of the SAME question asked again (CORE2-01: a DISCOVERY approval of this project
        with the same binds digest as the baseline's basis). A revoked approval is never replaced by an older or newer
        one: revoking is the owner's no."""
        def port(approval_id: str, commit: str) -> bool:
            rec = latest_verified_baseline(self.engine, project_id)
            if (rec is None or rec.get("sequence") != 0 or rec.get("commit") != commit
                    or (rec.get("basis") or {}).get("kind") != "OWNER_ACCEPTED_INTAKE"
                    or (rec.get("basis") or {}).get("approval_id") != approval_id):
                return False
            try:
                named = thaw(self.approvals.record(approval_id))
                if named.get("state") != "GRANTED":
                    return False
                for aid in dict.fromkeys([approval_id, *reversed(self._discovery_grants(project_id))]):
                    apr = thaw(self.approvals.record(aid))
                    if apr.get("kind") == "DISCOVERY" and apr.get("project_id") == project_id \
                            and apr.get("binds_digest") == (rec.get("basis") or {}).get("binds_digest") \
                            and not self.approval_problems(apr):
                        return True
            except AsmhError:
                return False
            return False
        return port

    def increment_workspaces(self, *, repo: Any, root: Any, view: bool = False) -> IncrementWorkspaces:
        """C's RequestBuilder workspace (S1.17.8): one increment workspace per task, from increment_workspace; ``view``: one
        read-only checkout per task that only reads the product, from baseline_view (CORE2-02)."""
        return IncrementWorkspaces(self.engine, self.baseline_view if view else self.increment_workspace, repo=repo, root=root,
                                   view=view)

    def verification_executor(self, *, artefacts: Any = None, rootfs: Any = None,
                              require_microvm: bool = False) -> Any:
        """D7 (checkpoint 14 re-review): the executor the plane's verifier runs every step in. With the pinned
        Firecracker artefacts and trial rootfs configured: D's microVM executor (identity MICROVM, so the signed
        evidence's environment digest resolves to MICROVM through isolation_of), checked now and never silently
        downgraded; without them the Docker executor (CONTAINER_NOT_MICROVM). A qualified arm-F trial composes it with
        `require_microvm=True`, which refuses a plane without a microVM."""
        return verification_executor(artefacts=artefacts, rootfs=rootfs, require_microvm=require_microvm)

    def timing_of(self, project_id: str) -> Any:
        """Owner decision 9: the routers' ``timing`` port of the project's calibrations, native calls and HTTP answers (None: no plane, no signer register or
        phase 1, so every time bound stays refused)."""
        cal = self.calibration_ports.get(project_id)
        return None if cal is None else cal.port

    def verification(self, verifier: Any, publisher: Any) -> VerificationController:
        """D's T12 producer: signed evidence appended to B's store first, then the obligation set recorded by the
        verification controller; B's evidence_current_signed (composed above) decides T12. The controller owns the
        K2 verification.enqueue outbox effect (C13.controller), registered here: one controller per control plane."""
        vc = VerificationController(self.engine, verifier, publisher, self.clock.iso, phase=self.deployed_phase)
        # CR-0026 addendum (FR-VR-09): C02.checkpoints records the start checkpoint a regression against the task's
        # start tree is repaired from (asmh.verify.regression start_history; restored by run.create_or_resume)
        vc.start_checkpoint = self.checkpoints.tag_start
        vc.timing_of = self.timing_of
        vc.register(self.dispatcher)
        self.verification_controller = vc        # checkpoint 29: the maintenance cancellation job's stop port
        return vc

    def _run_tree_of_run(self, run: Mapping[str, Any]) -> Any:
        """C02.checkpoints' `workspace_of` port from `run_work_tree_of` (run id -> host work tree, or None)."""
        locate, rid = self.run_work_tree_of, (run or {}).get("id")
        return locate(rid) if locate is not None and isinstance(rid, str) else None

    def _monitor_context(self, task: Mapping[str, Any]) -> Any:
        """The trajectory monitor's ``task_context`` port (review finding VER-07; FR-VR-13): which test runner files the
        project was TAKEN IN with (its CR-0010 baseline 0 commit; a greenfield project: none) and what the run's own HEAD
        contains, so an honest builder's own product files and commits are never read as tampering. No baseline 0, no
        work tree or an unreadable one: unknown, the monitor's stricter reading."""
        from asmh.verify.api import run_context
        with self.store.read() as u:
            zero = [b.data for b in ReadView(u).projections(f"record:{BASELINE_RECORD}")
                    if b.data.get("project_id") == task.get("project_id") and b.data.get("sequence") == 0]
        try:
            tree = self._run_tree_of_run({"id": task.get("current_run_id")})
        except (AsmhError, OSError):
            tree = None
        return run_context(tree, intake_commit=zero[0].get("commit") if len(zero) == 1 else None,
                           greenfield=len(zero) == 1 and zero[0].get("intake") == "GREENFIELD_EMPTY_INITIAL_COMMIT")

    def _rejection_limit_at_expiry(self, task: Any, run: Any) -> bool:
        """The lease reaper's `at_expiry` hook (cold review 26, FR-POL-08): a run whose lease expired at its rejection
        limit (its DENYs in this plane's durable decision log) is never restarted. Its task goes through K2 T10
        (RejectionLimitSuspension.at_expiry: class POLICY, owner ESCALATION by T10's effects). The limit is the one
        the run's bound limit (CR-0027: record:rejection_limit, written when its endpoints first served it), else the
        one the run endpoints were composed with (`self.rejection`), else the policy default (a reaper pass at startup,
        before the run endpoints are composed, for a run no endpoint ever served). Should T10 itself be refused, the
        task is still not restarted: its
        project is held with an owner ESCALATION (WaitBounds), the design's path for a result K2 has no transition
        for; only if that also fails does the reaper pass stop (the refusal propagates, nothing is restarted)."""
        if self.policy_engine is None:
            return False
        lim = self.rejection or RejectionLimitSuspension(self.engine, self.policy_engine,
                                                         limit=DEFAULT_REJECTION_LIMIT, checkpoint=None)
        run_id, project_id = getattr(run, "entity_id", ""), task.data.get("project_id")
        key = f"rejection-limit:{run_id}"
        if self.waits.held(project_id, key):    # already escalated and held: nothing restarted, nothing re-tried
            return True
        try:
            return lim.at_expiry(task, run)
        except AsmhError as e:
            if not lim.reached(run_id):
                raise
            self.waits.escalate(project_id, key,
                                f"run {run_id} reached its rejection limit and its lease expired; T10 refused: "
                                f"{type(e).__name__}: {e.detail}",
                                details={"task_id": task.entity_id, "run_id": run_id,
                                         "reason": REJECTION_LIMIT_REACHED, "limit": lim.limit_for(run_id),
                                         "denials": lim.denials(run_id)})
            return True

    def _suspend_stopped_run(self, run_id: str) -> Any:
        """Checkpoint 27 (CP26-03): a run refused by the admission barrier on a path other than its endpoints (a model
        reservation) is suspended at once, as the endpoints do (RejectionLimitSuspension.suspend: K2 T07, else the
        T10 fail-safe); the caller holds the plane lock (BudgetControl.serial)."""
        lim = self.rejection or RejectionLimitSuspension(self.engine, self.policy_engine,
                                                         limit=DEFAULT_REJECTION_LIMIT, checkpoint=self._checkpoint_run)
        return lim.suspend(run_id)

    def suspend_expired_asks(self, project_id: str) -> list[str]:
        """Checkpoint 27 (FR-POL-05, SRS: "the action shall wait (the run SUSPENDED if it cannot continue) until the
        request is granted, denied or expires; expiry shall count as deny"): the plane's maintenance job ask_expiry
        (asmh.sched.ask_waits.AskExpiry): an ASK of a RUNNING run of the project whose approval request EXPIRED or
        was DENIED is logged as the run's DENY at once (counted toward its rejection limit), without waiting for the
        run's next decision; a run still WAITING for it (its last own decision is that ASK, never answered) when it
        expires cannot continue and is SUSPENDED (K2 T07, cause approval.ask, reason ASK_EXPIRED; a human resume
        ends it), or, at its rejection limit, suspended by the limit. Returns the runs suspended."""
        if self.policy_engine is None:
            return []
        from asmh.sched.ask_waits import AskExpiry
        return AskExpiry(self.engine, self.policy_engine, self.approvals, checkpoint=self._checkpoint_run,
                         stopped=lambda r: self._suspend_stopped_run(r) if self.run_admission is not None
                         and self.run_admission.refusal_now(r) is not None else None).tick(project_id)

    def _checkpoint_run(self, run_id: str) -> Any:
        """The plane's run-checkpoint port for control-plane suspensions: `run_checkpoint` when composed, else the
        port the requirements consultation was given (C's run_checkpointer). None composed: Conflict (fail closed,
        T07's checkpoint_current then refuses the suspension)."""
        port = self.run_checkpoint or getattr(self.requirements, "checkpoint", None)
        if port is None:
            raise Conflict(f"run {run_id}: no run-checkpoint port is composed")
        return port(run_id)

    def runtime_path(self, *, adapters: Mapping[str, Any], probes: Any, sandbox: Any, request_builder: Any,
                     qualification_of: Callable[[Any], str | None] | None = None,
                     profiles: Callable[[str], Mapping[str, Any] | None] | None = None) -> AdapterManager:
        """C's runtime path: the adapter manager over committed runs, owning the runtime outbox effects.
        `qualification_of(adapter)` -> why the runtime is not qualified in this composition, or None (re-review
        CP15 / C1: start and resume refuse an unqualified runtime at the execution boundary itself).
        `profiles` is the model-profile store (LLD C05.2, C's asmh.router.api.ModelProfiles): profile ref -> the
        pinned K5 profile, so negotiation checks the routed model's normalised features (S1.6.8, FR-MR-04). Without
        it, or for an unknown ref, every required model feature counts as missing (fail closed)."""
        # cold review 4 N4-02: the adapters' start/resume/cancel (microVM boot, stop grace waits) run outside the plane
        # lock; the manager's token check before and its token-checked record after stay under it (Unlocked)
        adapters = {k: Unlocked(a, self.mutations, ADAPTER_EFFECTS) for k, a in dict(adapters).items()}
        manager = AdapterManager(adapters=adapters, runs=EngineRuns(store=self.store, engine=self.engine,
                                                                    request_builder=request_builder),
                                 sandbox=sandbox, probes=probes, qualification_of=qualification_of,
                                 profiles=profiles, admission_of=self._run_admission_problem)
        register_runtime_effects(self.dispatcher, manager, self.store)
        if profiles is not None:
            # the store negotiation and the usage producer price with is the one the plane's readers check against
            self.model_profiles = profiles
        return manager

    def _run_admission_problem(self, run_id: str) -> str | None:
        """The runtime path's admission port (CP26-02): why `run_id` may not start or resume, or None."""
        try:
            self.run_data_admission(run_id)
        except PolicyDenied as e:
            return str(e)
        return None

    def _requirements_changed(self, project_id: str) -> None:
        """V-P1B-04: the project went back to REQUIREMENTS for a new or withdrawn requirement version. What the capability register says is
        derived again, so that the next planning run is shown it (a VERIFIED capability whose new version has no evidence yet is not)."""
        if self.capabilities.register(project_id) is None:
            return
        with self.store.read() as u:
            version = u.projections.get("project", project_id).version
        try:
            self.capabilities.on_evidence(project_id, idempotency_key=f"requirements-changed:{version}")
        except Unavailable:              # the evidence cannot be read now: the planning cycle and P10 derive it again themselves
            pass

    def evidence_revoked(self, project_id: str, evidence_id: str) -> None:
        """FR-TG-08: signed evidence of the project was revoked outside T12, so the capability register is derived
        again now (a VERIFIED capability that rested on it turns REGRESSED before the next planning cycle). Nothing
        happens for a project without a register, or when the derived status does not change."""
        if self.capabilities.register(project_id) is not None:
            self.capabilities.on_evidence(project_id, idempotency_key=f"evidence-revoked:{evidence_id}")

    def gates(self, project_id: str, *, inputs: Callable, evidence_store: Any, catalogue: Any = None,
              current_binds: Callable | None = None) -> GateService:
        """The project's gate service over B's signed evidence store. gate.evaluate outbox items reach it through
        the dispatcher by the waiver's project; a project without a gate service fails the item (retried, then
        parked and alerted: never dropped)."""
        if project_id in self._gates:
            raise ValidationError(f"project {project_id} already has its gate service")
        # checkpoint 30 (owner decision 6, FR-POL-13; CR-0041 gate-item overlay): whatever catalogue the project's gate
        # service is given carries the approved overlay items (SEC-RSK-1, decided by the risk register's check)
        base = with_gate_item_overlays(catalogue or core_catalogue(), self.engine.enabled_phase)
        # checkpoint 24 (FR-VR-28, S1.17.4 open integration item): the SECURITY gate of a project whose active profile
        # needs a threat model carries the obligations derived from its current reviewed model, read per evaluation
        catalogue_of = None if catalogue is not None else (
            lambda view: threat_model.security_catalogue(base, view, project_id, profiles=self._profiles(view, project_id)))
        svc = GateService(self.engine, base, project_id, inputs=inputs, closed_by_plane=self._closed_gate_items,
                          evidence=StoreEvidence(evidence_store, evidence_status),
                          current_binds=current_binds or self.approval_guards.current_digest, clock=self.clock.dt,
                          catalogue_of=catalogue_of,
                          checks={HIGH_RESIDUAL_CHECK: lambda view, pid, now: high_residual_check(view, pid, now, threat_model.requirements_digest)},
                          subject_checks={} if self.late is None else {
                              VALIDATION_CHECK: lambda view, pid, _now, subject: self.late.acceptance_check(view, pid, subject)})        # PVP-1 (CR-0121)
        svc.connect_revocations(evidence_store)          # B's on_revocation -> gates resting on it go STALE (A04)
        evidence_store.on_revocation(lambda eid: self.evidence_revoked(project_id, eid))       # SW4-02: capabilities
        self._gates[project_id] = svc
        return svc

    def _gate_evaluate(self, item) -> None:
        a = thaw(item.args)
        with self.store.read() as u:
            p = u.projections.get(a.get("machine", ""), a.get("entity_id", ""))
        pid = None if p is None else p.data.get("project_id")
        if a.get("machine") == "release" and p is not None:                # K2 L02: the gates of a release are the release path's
            if pid not in self.release_paths:
                raise Unavailable(f"no release path composed for project {pid}")
            if p.state == "PRE_STAGING_CHECKS":                            # a later state: its own step has evaluated them since
                self.release_paths[pid].pipeline.evaluate_gates(p.entity_id)
            return
        svc = self._gates.get(pid)
        if svc is None:
            raise Unavailable(f"no gate service composed for project {pid}")
        svc.handle(item)

    def _cancel_pending(self, project_id: str) -> bool:
        """A task of the project with a cancel request that still holds its lease, or a run of the project left
        CANCELLING by its task's own exit (K2 R09 coupled to T10/T20, CR-0027 T10 fail-safe; CancellationController
        orphans): the cancellation job is due."""
        with self.store.read() as u:
            if any(t.data.get("cancel_requested") and t.data.get("project_id") == project_id
                   and t.state not in ("CANCELLED", "SUCCEEDED", "FAILED_TERMINAL", "INVALIDATED")
                   for t in u.projections.list("task")):
                return True
            return any(r.state == "CANCELLING" and r.data.get("project_id") == project_id
                       for r in u.projections.list("execution_run"))

    def _maintenance_failing(self, project_id: str, name: str, record: Mapping[str, Any]) -> None:
        """SW2-06: a maintenance job (backup, restore drill, chain check, lease reaper ...) that keeps failing is asked
        about once per streak of failures: an ask-only owner escalation, the project's work goes on."""
        key = f"{MAINTENANCE_WAIT}{name}:{int(record['failing_since'])}"
        if self.waits.record(project_id, key) is None:
            self.waits.escalate(project_id, key, f"the maintenance job {name} has failed {record['failures']} times in a "
                                f"row: {record['last_error']}. GRANT: seen, the work goes on while it is retried",
                                details={"job": name, "failures": record["failures"]}, hold=False)

    def _maintenance_recovered(self, project_id: str, name: str, record: Mapping[str, Any]) -> None:
        """V-RD-03: the job works again, so the question about it is withdrawn (A04 at once; the approval_restale job
        does it when this process ends in between)."""
        rid = self.waits.withdraw(project_id, f"{MAINTENANCE_WAIT}{name}:{int(record['failing_since'])}")
        if rid is None:
            return
        try:
            self.approvals.mark_stale(rid)
        except AsmhError:
            pass                                            # decided or lapsed already: nothing is open

    def maintenance(self, project_id: str, *, restore: Callable[[], Any] | None = None,
                    restore_every_s: float = 30 * 86400.0) -> MaintenanceJobs:
        """Periodic jobs of a project: approval/waiver expiry (B), waiver expiry with gate re-evaluation (D, when the
        project has a gate service), the restore drill (B S1.13.4) when a drill is configured."""
        dp = self._data_protection
        operations = dp is not None and project_id == dp.project       # the lifecycle's own records: no requirement and no test
        clock = dp.cipher.today if operations else self.clock.ts
        jobs = MaintenanceJobs(self.engine, project_id, clock=clock,
                               on_failing=lambda name, rec: self._maintenance_failing(project_id, name, rec),
                               on_recovered=lambda name, rec: self._maintenance_recovered(project_id, name, rec))
        # LLD C03.3 lease reaper, periodic (not only at startup recovery): a run that ends without an accepted result
        # (process gone, result refused, a budget refusal with nothing to checkpoint) leaves its task to R14 + T05/T08/
        # T10 once the lease runs out, instead of RUNNING forever (real-model run 9)
        # NFR-RE-02 (checkpoint 24): due as soon as a lease of the project has run out (`expiry_due`), so the expiry is
        # recorded at the next round (the conductor polls every 5 s), within 10 s of the TTL, not up to 30 s later
        jobs.register("lease_reap", HEARTBEAT, lambda: self.leases.reap(project_id),
                      due=lambda now: self.leases.expiry_due(project_id, now))
        if self._paid_models:                   # FR-04-1: a charge booked without a usage record becomes the owner's question
            from asmh.api.api import record_unproven_charges
            jobs.register("unproven_charges", HEARTBEAT,
                          lambda: len(record_unproven_charges(self.engine, self.model_profiles, project_id, clock=self.clock)))
        jobs.register("approval_expiry", 60.0, self.approvals.expire_due)
        jobs.register("granted_reopens", HEARTBEAT,                                                 # V-RD-01
                      lambda: len(self.lapsed_questions.reopen_granted(project_id)))
        jobs.register("lapsed_questions", HEARTBEAT, lambda: len(                                    # SW3-01
            [*self.requirements.ensure_resolution_asks(project_id), *self.lapsed_questions.sweep(project_id)]))
        if self.policy_engine is not None:      # checkpoint 27 (FR-POL-05): an unanswered ASK's expiry, independently
            jobs.register("ask_expiry", HEARTBEAT, lambda: len(self.suspend_expired_asks(project_id)))
        jobs.register("parked_effects", 60.0, lambda: self.escalate_parked_effects(project_id))    # checkpoint 23 B7
        jobs.register("approval_restale", 60.0, lambda: self.restale_approvals(project_id))   # cp22 Fpolicy-02
        if self.policy_engine is not None:
            jobs.register("policy_version", 60.0, self.announce_policy_bundle)               # cp22 Fpolicy-02
        if self.protected_store_of is not None and not operations:     # checkpoint 30 (D7, FR-SM-07): a new protected suite version
            jobs.register("test_suite_version", 60.0, lambda: self.announce_test_suite(project_id))
        # cp22 F-runtime-04: a consultation whose T07 committed but whose ASK was never requested (a crash between
        # them) gets its ASK, so the SUSPENDED task can be resumed by the owner's answer
        jobs.register("consultation_ask", HEARTBEAT, lambda: self.requirements.ensure_consultation_asks(project_id))
        jobs.register("escalated_constraints", HEARTBEAT,                                            # SW3-05
                      lambda: self.requirements.settle_escalated_constraints(project_id))
        # owner decision 7 (FR-VR-21): a requirement misunderstanding is consulted on before T16 replans it
        jobs.register("recovery_consultation", HEARTBEAT, lambda: len(self.consult_before_replan(project_id)))
        # checkpoint 23 B2 (C06.7): a submitted requirement set has its human REQUIREMENT_REVIEW open (a crash between
        # Q01 and the request, a changed stakeholder map or clarification, a request that expired before a decision)
        jobs.register("requirement_review", HEARTBEAT, lambda: self.requirements.ensure_quality_review(project_id))
        if self.requirement_review_dir is not None:
            # P2-RV-01: the person's signed requirement review / stakeholder map ingested as a maintenance job (the map
            # packet proposed from the discovery report, the review packet for the open ask, the signed files checked)
            from asmh.evals.api import SignedRequirementReview
            rr = SignedRequirementReview(self, self.requirement_review_dir,
                                         log=logging.getLogger("asmh.requirement_review").warning)
            jobs.register("signed_requirement_review", HEARTBEAT, lambda: rr.step(project_id))
        if self.owner_operations is not None:
            jobs.register("owner_operations", HEARTBEAT, lambda: self.owner_operations.step(project_id))
        if self.run_sandbox is not None:          # checkpoint 24 round 2 (FR-RT-06): cancel requests are acted on
            # checkpoint 29 (E04): with the plane's verification controller as the stop port of a VERIFYING task
            # (before, none was composed here: its verification_stop was never recorded and T19 stayed refused, so the
            # owner's cancel of a VERIFYING task, e.g. one escalated after a crash lost its monitor audit, never ended)
            jobs.register("cancellation", HEARTBEAT,
                          lambda: self.cancellation(project_id, sandbox=self.run_sandbox,
                                                    verification=self.verification_controller).tick(),
                          due=lambda now: self._cancel_pending(project_id))
        if self._reconciler is not None:          # S1.16.2: UNKNOWN intents are observed again until decided
            jobs.register("intent_reconcile", 60.0, self._reconciler.reconcile_pending)
        if project_id in self._gates:
            self._gates[project_id].register_jobs(jobs)
        if dp is not None and project_id == dp.project:       # cp22 Fpolicy-05: the composed data protection jobs
            # checkpoint 23 fix: an interrupted project shred is completed first (Fpolicy-04), and the data-
            # protection status the sensitive-class gate reads is refreshed (Fpolicy-08)
            # checkpoint 23 pass 3 (P3-PC-02): retention always runs; a refused shred intent is an owner escalation
            jobs.register("data_lifecycle", 86400.0, self.run_data_lifecycle)
            jobs.register("data_protection_check", 3600.0, lambda: len(self.data_protection_problems()))
            jobs.register("kms_backup", 86400.0, dp.kms.backup)
            if dp.backups is not None:
                jobs.register("backup", 86400.0, dp.backups.backup)
                if restore is None:
                    restore = dp.backups.drill
        if restore is not None:
            jobs.register("restore_drill", restore_every_s, restore)
        # Fcore-01 (LLD C02.1 nightly chain verification + signed checkpoint, C02.3 weekly consistency check)
        # checkpoint 23 F-core-01: the head is anchored every heartbeat (the nightly cadence left a whole session's
        # history unanchored, cuttable by a store-only writer); the conductor also anchors at every round
        if self.log_anchor is not None:
            jobs.register("log_anchor", HEARTBEAT, lambda: self.anchor_due(force=True))
        # checkpoint 23 F-core-03: an escalated wait whose owner ask lapsed undecided is asked again (and its project
        # held again) even when no controller looks at its subject any more
        jobs.register("persistent_waits", HEARTBEAT, lambda: len(self._sweep_waits(project_id)))
        if self.phase2 is not None and not operations:
            self.phase2.register_jobs(jobs, project_id, HEARTBEAT)
        if self.phase2_research is not None and not operations:
            self.phase2_research.register_jobs(jobs, project_id, HEARTBEAT)
        if self.late is not None and not operations:
            self.late.register_jobs(jobs, project_id, HEARTBEAT)
        if self.engine.enabled_phase >= 3 and not operations:
            jobs.register("issue_tracker", HEARTBEAT, lambda: len(self._trackers[project_id].work()) if project_id in self._trackers else 0)
        if self.engine.enabled_phase >= 4 and not operations:
            jobs.register("release_path", HEARTBEAT, lambda: len(self.release_paths[project_id].work()) if project_id in self.release_paths else 0)
        jobs.register("projection_consistency", 7 * 86400.0, self._projection_consistency)
        if not operations:
            phase2_product.register_jobs(self, project_id, jobs)     # S2.8.3: defect tickets (nothing before phase 2)
        return jobs

    def external_operations(self, adapters: Mapping[str, Any]) -> Reconciler:
        """S1.16.2: the side-effect executor (only caller of external targets) and the reconciler on this control
        plane's dispatcher, one target adapter per intent kind (e.g. MERGE -> merge_adapter(...)). Both use the
        control-plane clock, which measures the settle windows of external-operations.yaml. Composed once."""
        if self._reconciler is not None:
            raise Conflict("external operations are already composed on this control plane")
        if self.engine.enabled_phase >= 4:                         # a deploy goes to the target of its project's release path, composed or not
            if own := sorted(set(DEPLOYS) & set(adapters)):
                raise ValidationError(f"{own} are the release path's: compose it (asmh.sched.release_path.compose)")
            adapters = {**adapters, **{k: Deployer(k, self.release_paths) for k in DEPLOYS}}
        if self.engine.enabled_phase >= 3:                         # S3.1.1, S3.1.2: composed per project, at any time after this
            adapters = {"TICKET": Tickets(self._trackers, self.repository_hosts), **adapters,
                        **({"MERGE": HostedMerge(adapters["MERGE"], self.repository_hosts, self.store)} if "MERGE" in adapters else {})}
        self.dispatcher.register("intent.execute", SideEffectExecutor.owner,
                                 SideEffectExecutor(self.engine, adapters, clock=self.clock.ts).handle)
        self._reconciler = Reconciler(self.engine, adapters, clock=self.clock.ts)
        self.dispatcher.register("reconciler.enqueue", Reconciler.owner, self._reconciler.handle)
        return self._reconciler

    def merge_adapter(self, host: Any, *, project_id: str, repo: str, protected: Any) -> MergeAdapter:
        """MERGE target of the side-effect executor: every protected-branch move goes through B's source provenance
        log and protected-branch guard (S1.17.1 with S1.17.10)."""
        return MergeAdapter(host, source=SourceTrack.for_host(host, self.engine, project_id=project_id, repo=repo,
                                                              protected=protected, clock=self.clock.iso))

    # ------------------------------------------------------------------------------------------- C02.9
    def proposal_pipeline(self, *, decide: Callable[[Mapping[str, Any]], Mapping[str, Any]],
                          verify_ports: Mapping[str, Callable] | None = None,
                          owners: Mapping[str, Mapping[str, Callable]] | None = None) -> ProposalPipeline:
        """The proposal validation pipeline (C02.9) for C's run sink, with every owner's committers: A (task graph,
        design-stage records), B (memory.propose, trace_link.propose over this plane's node versions, dependency
        proposals to the project's DependencyController), C (requirement
        drafts, derivations, clarifications, discovery and elicitation reports, constraints, consultations) and D
        (protected tests, merge requests, rubric scores: each only when all its ports are supplied in `verify_ports`;
        the protected store, the current design's obligations and the approved criteria come from this plane).
        `decide` is B's PolicyEngine.decide (K6 proposal.commit). A kind offered twice is refused; a kind nobody
        offers stays refused at run time (fail closed). `owners` adds test-only parts."""
        ports = {"protected_store_of": self.protected_store_of, "obligation_of": self._obligation,
                 "approved_criteria_of": self._approved_criteria, "critical_of": self._critical,
                 "integration_of": self._integration.get,
                 "configuration_of": self._configuration,
                 # D's capability register at protected_test.submit (runs 40, 41, 43: a BLACK_BOX test was admitted for
                 # an obligation whose declared side effects no controller-observed test can see, and reported PASS)
                 "compilation_of": self._compilation, "criteria_texts_of": self._criteria_texts,
                 "phase": self.deployed_phase, "calibrations_of": self.calibration_ports.get,
                 **({"request_test_review": review_request_port(self.approvals, self.protected_store_of)}
                    if self.protected_store_of else {}),
                 # checkpoint 24 round 3 (FR-VR-17, S1.9.8): rubric_score.submit -> the project's RubricScorer over
                 # B's signed evidence store, for the judge job the controller ordered (judge_job_of)
                 "scorer_of": self.rubric_scorer, "judge_job_of": self.judge_job_of,
                 **dict(verify_ports or {})}
        committers: dict[str, Callable] = {}
        offered: dict[str, str] = {}
        for owner, part in (("A", planner_committers(self.engine, self.leases, self.capabilities,
                                                     runtime_for_of=lambda: self.runtime_for,
                                                     call_reservation_of=lambda: self.call_reservation_for,
                                                     design_first=self._design_first if self.design_first else None,
                                                     repair_refusal=self._repair_refusal)),
                            ("A", design_committers(self.engine, self.clock.dt, research_composed=self.research is not None,
                                                    compiler=self.design_compiler,
                                                    research=self.phase2_research.adr if self.phase2_research is not None else None)),
                            *((("A", research_committers(self.research, run_profile=self.research_run_profile)),)
                              if self.research is not None else ()),
                            *((("D", self.phase2_research.committers()),) if self.phase2_research is not None else ()),
                            *((("D", self._paper.committers()),) if self._paper is not None else ()),      # phase 5 (S5.2.3)
                            *((("B", self.phase2.trace.committers()),) if self.phase2 is not None else ()),     # S2.5.1
                            ("B", thread_committers(self.engine, current_of=self._trace_versions, clock=self.clock.iso)),
                            # CP18 policy signing 9.1: the agent's dependency proposals reach the project's composed
                            # DependencyController (admission, never installation); none composed: fail closed
                            ("B", dependency_committers(self._dependencies.get)),
                            ("C", req_committers(self.requirements)),
                            *((("A", coordination_committers(self.coordination)),) if self.coordination is not None else ()),   # S5.4.3 (CR-0150)
                            ("D", verify_committers(**ports)),
                            *sorted((owners or {}).items())):
            for kind, fn in part.items():
                if kind in committers:
                    raise ValidationError(f"proposal kind {kind} offered twice ({offered[kind]}, then {owner})")
                committers[kind], offered[kind] = fn, owner
        self.proposal_owners = offered
        if self._paper is not None:
            committers["rubric_score.submit"] = self._paper.score_committer(committers.get("rubric_score.submit"))
        if "protected_test.submit" in committers:
            # checkpoint 30 (D7, FR-SM-07): an admitted protected test is a new version of the project's protected suite;
            # it is announced (fan-out) as soon as D's committer returns, outside the protected store's call
            committers["protected_test.submit"] = self._announcing_suite(committers["protected_test.submit"])

        def budget_of(view: ReadView, run_id: str) -> float | None:
            acc = budget_account(view, "run", run_id)
            if not acc:
                return None
            lim, spent, res = (acc.get(k) or {} for k in ("limits", "spent", "reserved"))
            if "cost_usd" not in lim:
                return None
            return max(0.0, float(lim["cost_usd"]) - float(spent.get("cost_usd", 0)) - float(res.get("cost_usd", 0)))

        return ProposalPipeline(self.store, committers=committers, decide=decide, clock=self.clock.dt,
                                profiles_of=self.profiles_of, budget_of=budget_of, phase=self.engine.enabled_phase)

    def _announcing_suite(self, committer: Callable[[Any], Any]) -> Callable[[Any], Any]:
        """D's protected_test.submit committer, then the announcement of the suite version it made (announce_test_suite).
        A failed announcement is not swallowed: the commit stands (the store is append-only) and the maintenance job
        announces it at its next run."""
        def submit(ctx: Any) -> Any:
            out = committer(ctx)                          # D's committer admitted into the task's project's store
            task = thaw(getattr(ctx, "task", None))
            pid = task.get("project_id") if isinstance(task, dict) else None
            if isinstance(pid, str):
                self.announce_test_suite(pid)
            return out
        return submit

    @property
    def _paper(self) -> Any:
        """Paper-to-code on this plane (asmh.sched.paper_plane), or None below phase 5."""
        return None if self.phase2_research is None else self.phase2_research.paper

    # ------------------------------------------------------------------------------------------- D rubric scoring
    def judge_registry(self, project_id: str) -> JudgeRegistry:
        """D's judge calibration register of the project on this plane's store (records record:judge_*); before
        phase 4 no judge configuration qualifies (S1.17.13), so every rubric score routes to a human. From then on a calibration report
        counts only with the signature of this project's verification controller (C13.9): without its session nothing is calibrated here."""
        sign, sealed = self.typed_seal("artifacts/judge-calibration-report.schema.json")
        enabled_phase, here = self.engine.enabled_phase, project_id in self.evidence_producers and self.service_of(project_id) is None
        return JudgeRegistry(project_id, self.clock.iso, human_roles=self.people.of(project_id), engine=self.engine, enabled_phase=enabled_phase,
                             seal=sign if here else None, seal_ok=sealed, labels_stand=lambda sets: self._labels_problem(project_id, sets))

    def _labels_problem(self, project_id: str, sets: Sequence[Any]) -> str | None:
        ops = self.owner_operations
        return "this plane has no channel for signed answers" if ops is None else ops.labels_problem(project_id, sets)

    def service_of(self, project_id: str) -> Any:
        """The session with the verification controller's process, when this project has one: then reports and replays are computed and signed there."""
        service = self.verification_service
        return service if service is not None and service.project == project_id else None

    def typed_seal(self, schema: str) -> tuple[Callable[[Mapping, Mapping], Mapping | None], Callable[[Any, Mapping, Mapping], bool]]:
        """(sign, sealed) of the verification controller's typed records of this schema (K3 section 10). `bindings` names the project: it is signed in
        that project's session (None: the plane has none), and the signature is checked with the register of its evidence store as it is now. What
        the controller bound beside `bindings` (where a judge's answers came from) stands in the envelope and is not held against the record."""
        def sign(record: Mapping, bindings: Mapping) -> Mapping | None:
            producer = self.evidence_producers.get(str(bindings["project_id"])) if self.service_of(str(bindings["project_id"])) is None else None
            return None if producer is None else sign_typed_record(producer.signer, schema, record, bindings)

        def sealed(envelope: Any, record: Mapping, bindings: Mapping) -> bool:
            store = self.evidence_store_of(str(bindings["project_id"])) if self.evidence_store_of else None
            if store is None:
                return False
            try:
                said, bound, _ = verify_typed_record(thaw(envelope), store.verifier, schema)
            except EvidenceRejected:
                return False
            return said == thaw(record) and all(k in bound and bound[k] == v for k, v in thaw(bindings).items())
        return sign, sealed

    def rubric_scorer(self, project_id: str) -> RubricScorer | None:
        """Checkpoint 24 round 3 (FR-VR-17, S1.9.8 open item "HeldEvidence filled from B's EvidenceStore"): the project's
        RubricScorer, rebuilt from committed state at each use (its scores are record:rubric_score in this plane's store,
        so a score submitted by a run in another process is the one a human decides here), whose citable
        evidence is StoreHeldEvidence over B's signed evidence store of the project: an evd_ citation resolves only to
        a record the store holds, re-verified on read, its status derived from the versions in force now (CURRENT, not
        revoked), never an in-memory holder a caller could fill. Job inputs and trace links come only from the job the
        controller built (judge_job_of). None (no evidence store composed for the project): every score is refused."""
        store = self.evidence_store_of(project_id) if self.evidence_store_of else None
        if store is None:
            return None
        held = StoreHeldEvidence(store, lambda: self._current_versions(project_id, {}), evidence_status,
                                 held=HeldEvidence())
        return RubricScorer(project_id, self.clock.iso, self.judge_registry(project_id), held,
                            human_roles=self.people.of(project_id), engine=self.engine)

    def judge_job_of(self, task: Mapping[str, Any]) -> tuple | None:
        """(JudgeJob, rubric, rubric family, judge) for a rubric_score.submit of `task`, built from committed state only:
        the VERIFICATION_JOB the verification controller ordered (created_by the controller, ASSURANCE_ORDER, its
        review_order {subject, rubric_family}); the rubric is the owner-approved one of the family (OWNER HOOK
        ``rubric_of``); the judge configuration is the rubric's; the candidate is the subject; the job inputs are the
        digests the controller supplies (spec_binding of the subject requirement and of its parent); the involved
        principals are the subject's author. None: not such a job (refused by the committer)."""
        tid = (task or {}).get("id")
        with self.store.read() as u:
            t = u.projections.get("task", tid) if isinstance(tid, str) else None
            if t is None:
                return None
            d = thaw(t.data)
            order = d.get("review_order") or {}
            subject = order.get("subject") or {}
            subj = u.projections.get(str(subject.get("type")), str(subject.get("id"))) \
                if subject.get("type") == "requirement" else None
            sd = thaw(subj.data) if subj is not None else None
            parent_id = ((sd or {}).get("derived_from") or {}).get("parent", {}).get("id")
            parent = u.projections.get("requirement", parent_id) if isinstance(parent_id, str) else None
        family = order.get("rubric_family")
        basis = d.get("authorization_basis") or {}
        if (d.get("kind") != "VERIFICATION_JOB" or dict(d.get("created_by") or {}) != dict(PROTECTED_CONTROLLER)
                or basis.get("kind") != "ASSURANCE_ORDER" or family not in REVIEW_FAMILIES
                or d.get("assurance_type") != REVIEW_FAMILIES[family]):
            return None
        pid = d.get("project_id")
        if sd is None or sd.get("project_id") != pid:
            raise NotFound(f"the subject of review job {tid} is not a requirement of project {pid} (fail closed)")
        rubric = self.rubric_of(pid, family) if self.rubric_of is not None else None
        if not isinstance(rubric, Mapping):
            raise Unavailable(f"no owner-approved {family} rubric is composed for project {pid} (OWNER decision: the "
                              f"rubric items of the {family} family); the score cannot be recomputed (fail closed)")
        inputs = {subj.entity_id: spec_binding(sd)}
        if parent is not None:
            inputs[parent.entity_id] = spec_binding(thaw(parent.data))
        criteria = [str(c) for c in sd.get("criteria") or ()]
        for tr in (sd.get("derived_from") or {}).get("criterion_trace") or ():
            criteria += [str(c) for c in tr.get("parent_criteria") or ()]
        author = (sd.get("created_by") or {}).get("id")
        job = JudgeJob(str(tid), str(family), subj.entity_id, str(d.get("risk_class") or "MEDIUM"),
                       str(rubric.get("rubric_id")), tuple(sorted(set(criteria))), inputs,
                       frozenset({str(author)} if author else ()))
        return job, dict(rubric), str(family), dict(rubric.get("judge") or {})

    def verification_decision(self, job_id: str, verdict: str, rationale: str, actor: Mapping[str, Any]) -> dict:
        """K4 POST /v1/projects/{projectId}/verification-jobs/{id}:human-decision (the API's `verification` component;
        G19/G21 HUMAN_REVIEW). The authenticated human decides the rubric score of the job that waits for a human:
        D's RubricScorer.human_decide (B's role records: qa, reviewer or owner; separation of duties against the
        subject's author; PASS only when the evidence-backed scores derive PASS and the citations still resolve now).
        For a derivation_scope job the decision is then applied to the derived requirement through C's
        record_scope_review (decided_by the human: PASS confirms the child within scope, Q06; FAIL routes it to Q01 and
        a SPEC approval). A decided score whose application to the requirement did not commit (a crash between the two)
        is applied by the next call of the same decision. Returns the K5 rubric-score."""
        with self.store.read() as u:
            t = u.projections.get("task", job_id)
        if t is None or t.data.get("kind") != "VERIFICATION_JOB":
            raise NotFound(f"verification job {job_id} not found")
        if self.phase2_research is not None and t.data.get("assurance_type") == "CLAIM_CHECK":
            return self.phase2_research.decide(t, verdict, rationale, actor)
        if self._paper is not None and t.data.get("paper_order"):
            return self._paper.decide(t, verdict, rationale, actor)
        pid = t.data.get("project_id")
        scorer = self.rubric_scorer(pid)
        found = self.judge_job_of({"id": job_id, "project_id": pid})
        if scorer is None or not found:
            raise NotFound(f"no rubric scorer or judge job for verification job {job_id} (fail closed)")
        job, rubric, family, _judge = found
        mine = scorer.scores_of(job_id)
        waiting = [x for x in mine if x.status == "AWAITING_HUMAN"]
        who = f"{actor.get('kind')}:{actor.get('id')}"
        if waiting:
            rec = scorer.human_decide(waiting[-1].id, verdict, dict(actor), job, rubric, rationale=rationale)
        else:
            done = [x for x in mine if x.status == "HUMAN_DECIDED" and x.decided_by == who
                    and x.record.get("verdict") == verdict]
            if not done:
                raise PreconditionFailed(f"verification job {job_id} has no rubric score awaiting a human decision")
            rec = done[-1]
        subject = (thaw(t.data).get("review_order") or {}).get("subject") or {}
        if family == "derivation_scope" and subject.get("type") == "requirement":
            with self.store.read() as u:
                r = u.projections.get("requirement", subject["id"])
            applied = ((r.data.get("scope_review") or {}).get("review_ref") if r is not None else None)
            if applied != rec.id:
                self.requirements.record_scope_review(subject["id"], verdict=verdict, review_ref=rec.id,
                                                      calibrated=False, decided_by=dict(actor),
                                                      idempotency_key=f"scope-review:{rec.id}")
        return thaw(rec.record)

    def resolve_intent(self, intent_id: str, body: Mapping[str, Any], actor: Mapping[str, Any]) -> dict:
        """K4 POST /v1/projects/{projectId}/intents/{id}:resolve (the API's `intents` component; SW3-11, K2 I07): the owner
        states what the target really holds (PRESENT or ABSENT, and where that was seen). With the intent's ESCALATION
        granted the intent is RECONCILED and later operations on its target go on; before the grant the statement is kept
        and the open approval is returned: the owner grants it and sends the same call again. The guard decides
        (mismatch_resolution_recorded: registered owner, their own session, B's current approval). Returns the approval."""
        def newest(states: tuple[str, ...]) -> dict | None:
            with self.store.read() as u:
                mine = [a for a in u.projections.list("approval") if a.state in states and a.data.get("kind") == "ESCALATION"
                        and a.data.get("subject") == {"type": "side_effect_intent", "id": intent_id}]
            a = max(mine, key=lambda a: (str(a.data.get("created_at")), a.entity_id), default=None)
            return None if a is None else {**thaw(a.data), "id": a.entity_id, "state": a.state, "version": a.version}
        with self.mutations:
            try:
                resolve_mismatch(self.engine, intent_id, observed=body.get("observed"),
                                 observation_ref=body.get("observation_ref"), by=dict(actor))
            except PreconditionFailed:
                waiting = newest(("REQUESTED",))
                if waiting is None:
                    raise
                return waiting
            return newest(("GRANTED",)) or {}

    def intent_needs(self, project_id: str) -> list[dict]:
        """SW3-11: a MISMATCH intent whose escalation the owner answered with a grant waits for their statement of what the
        target holds (resolve_intent): a person's item, never a silent stop."""
        with self.store.read() as u:
            view = ReadView(u)
            asks: dict[str, set] = {}
            for a in view.projections("approval"):
                s = a.data.get("subject") or {}
                if a.data.get("kind") == "ESCALATION" and s.get("type") == "side_effect_intent":
                    asks.setdefault(str(s.get("id")), set()).add(a.state)
            rows = [i for i in view.projections("side_effect_intent") if i.state == "MISMATCH"
                    and i.data.get("project_id") == project_id]
        return [{"kind": "INTENT_MISMATCH", "intent": i.entity_id, "operation": i.data.get("kind"),
                 "action": "the owner states what the target holds, PRESENT or ABSENT, with where it was seen (API or CLI: "
                           "intents resolve)"}
                for i in rows if "GRANTED" in asks.get(i.entity_id, ()) and "REQUESTED" not in asks[i.entity_id]]

    def _criteria_texts(self, project_id: str) -> dict[str, dict[str, Any]]:
        """given/when/then of every criterion of the project's APPROVED, non-stale requirements (committed records), for
        D's capability routing (cold review N2-13)."""
        with self.store.read() as u:
            return approved_criterion_texts(ReadView(u), project_id)
    @property
    def research(self) -> Any:
        """The C09 research controller over this plane's engine (None when no research_factory is composed)."""
        if self.research_factory is None:
            return None
        if getattr(self, "_research", None) is None:
            self._research = self.research_factory(self.engine)
        return self._research

    def _research_resolved(self, ctx: Any):
        return research_resolved(self.research, self._research_approvals)(ctx)

    def _research_approvals(self, view: ReadView) -> Any:
        """C09 approval port over a guard's view: a GRANTED, unexpired approval of one of `kinds` whose binds hold
        `digest` (design_stage.granted_on, B's binds form), and for a plan also what its research found by now (V-TCC-02)."""
        clock = self.clock.dt

        class _On:
            def granted(_self, project_id, kinds, subject_id, digest):
                now, found = clock(), research_found(view, subject_id)
                want = (digest, found) if found else digest
                return next((a for k in kinds if (a := granted_on(view, project_id, k, subject_id, want, now))), None)
        return _On()

    def _obligation(self, project_id: str, obligation_id: str) -> Mapping[str, Any] | None:
        """A test obligation of the project's CURRENT, valid design compilation (None: unknown, refused by D)."""
        with self.store.read() as u:
            content, _ = compilation_of(current_design_record(ReadView(u), project_id))
        for o in (content or {}).get("test_obligations") or ():
            if o.get("id") == obligation_id:
                return o
        return None

    def _compilation(self, project_id: str) -> Mapping[str, Any] | None:
        """D's compilation_of port (capability register): the project's CURRENT, valid design compilation (None: no
        valid design, so D judges the test by its mode alone)."""
        with self.store.read() as u:
            content, _ = compilation_of(current_design_record(ReadView(u), project_id))
        return content

    def _configuration(self, project_id: str) -> list | None:
        """D's configuration_of port (CR-0020): the startup settings the project's CURRENT, valid design compilation
        declares (None: no valid design or none declared, so only default-launch tests are admitted)."""
        with self.store.read() as u:
            content, _ = compilation_of(current_design_record(ReadView(u), project_id))
        conf = (content or {}).get("configuration")
        return list(conf) if conf else None

    def _critical(self, project_id: str, ref: Mapping[str, Any]) -> bool:
        """D's critical_of port: the requirement's K5 ``critical`` (C sets it for MANDATORY requirements) at the
        referenced version; an unknown requirement, another project's, a version not in force or a missing flag count
        as critical, so the test needs its human TEST_REVIEW (FR-VR-06, fail closed)."""
        with self.store.read() as u:
            r = u.projections.get("requirement", str((ref or {}).get("id")))
        if r is None or r.data.get("project_id") != project_id or r.data.get("version", 1) != (ref or {}).get("version"):
            return True
        return r.data.get("critical") is not False

    def _operator_rule_digest(self) -> str:
        """B's operator_rule_digest port (CR-0012 E01): the digest of the frozen rule the composed rule port enforces.
        No rule port (every production composition) or none it names: Unavailable, so every operator grant fails."""
        digest = getattr(self.operator_rule_current, "rule_digest", None)
        if not isinstance(digest, str) or not digest.startswith("sha256:"):
            raise Unavailable("no frozen operator rule composed")
        return digest

    def policy_registry(self, trust: Any, *, project_id: str) -> Any:
        """The registry this plane's policy engine decides with, over `trust`, with its durable anti-rollback state in this plane's event
        log (review P05): `project_id` is the project under which the control plane keeps its own records. The engine is built before
        the plane, so its registry gets the state here, and a bundle is loaded only after it (asmh.evals.deployment_start)."""
        reg = getattr(self.policy_engine, "registry", None)
        if reg is None:
            raise PolicyDenied("the plane composes no policy engine: no policy bundle can be in force")
        if reg.trust is not trust:
            raise PolicyDenied("the plane's policy engine verifies bundles against another signer register")
        if reg.high_water is None and reg.active() is not None:
            raise PolicyDenied("a bundle was loaded before the durable rollback state was there: compose the plane with an empty registry")
        if reg.high_water is None:
            reg.high_water = EngineBundleHighWater(self.engine, project_id=project_id)
        elif (reg.high_water.engine, reg.high_water.project_id) != (self.engine, project_id):
            raise PolicyDenied("the registry's rollback state is kept by another plane or project")
        return reg

    def policy_bundle_problems(self) -> list[str]:
        """Why no signed bundle decides on this plane with rollback refused after a restart (empty: one does)."""
        reg = getattr(self.policy_engine, "registry", None)
        if reg is None or reg.active() is None:
            return ["OWNER: no signed policy bundle is in force on this plane"]
        hw = reg.high_water
        if hw is None or getattr(hw, "engine", None) is not self.engine:
            return ["the policy registry keeps no rollback state in this plane's event log (ControlPlane.policy_registry)"]
        if not reg.revive():                            # FR-12-1: its process ended and could not be started again
            return ["no policy server runs over the bundle in force: every decision is a DENY"]
        return []

    def _protected_held(self) -> bool:
        """True while the calling thread is inside a call on one of this plane's persistent protected stores."""
        return any(s.held_by_caller() for s in list(getattr(self, "_persistent_stores", {}).values()))

    def _persistent_store(self, project_id: str) -> Any:
        """One loaded store per project and process (D's store refuses a second writer on the same file), shared by
        every thread of the process (the conductor's workers, a Pi run's control channel, the API) and so serialized:
        one call at a time (SerializedStore)."""
        dp = self._data_protection
        cipher = None if dp is None else dp.cipher
        with self._persistent_lock:
            if cipher is not None and not cipher.readable(project_id):      # SEC-03: a revoked or shredded project's tests
                self._persistent_stores.pop(project_id, None)               # are not served from memory either
                raise PolicyDenied(f"the protected tests of {project_id} are withheld: its key is {cipher.status(project_id)}")
            if project_id not in self._persistent_stores:
                # N4-06: the operator check is decided before each call, never inside it (OperatorDecision)
                operator = OperatorDecision(project_id, self.operator_allowed)
                if self.verification_service is not None and self.verification_service.project != project_id:
                    raise PolicyDenied(f"the verification controller's session is not {project_id}'s")
                before = None
                if self.verification_service is not None:
                    before = self.verification_service.before = Presenter(self.verification_service, self.store.read, project_id)
                self._persistent_stores[project_id] = SerializedStore(self.verification_service.store(
                    operator=operator) if self.verification_service is not None else persistent_protected_store(
                    self.protected_root, project_id, self.clock.iso, human_roles=self.people.of(project_id),
                    operator_allowed=operator, sandbox_roots=self.sandbox_roots,
                    seal_key=self.protected_seal_key, cipher=cipher), operator=operator, before=before)
            return self._persistent_stores[project_id]

    def forget_protected_store(self, project_id: str) -> None:
        """Load the project's protected tests from their file again at the next use."""
        with getattr(self, "_persistent_lock", None) or nullcontext():             # none: this plane serves no protected tests
            getattr(self, "_persistent_stores", {}).pop(project_id, None)

    def checkpoint_live_runs(self, project_id: str) -> list[dict]:
        """FR-CP-04 (LLD C02.4; CP19-07 S1.3.1): RUN checkpoints during RUNNING, through the plane's run-checkpoint
        port (C's run_checkpointer over the run's host work tree, or a bundle-only checkpoint of a read-only run). A
        run of a RUNNING task is checkpointed when it has none yet (the task's change to RUNNING), when the task
        changed after its latest checkpoint, or when `checkpoint_every_s` of plane time passed since it. A refused
        checkpoint (lease gone, stale token, no work tree) is reported, never retried in a loop within one call.
        No checkpoint port composed: [] (nothing to snapshot with; T07 still refuses a suspension without one)."""
        if self.run_checkpoint is None and getattr(self.requirements, "checkpoint", None) is None:
            return []
        now = self.clock.ts()
        due: list[tuple[str, str]] = []
        with self.store.read() as u:
            latest: dict[str, dict] = {}
            for p in u.projections.list("record:checkpoint"):
                d = p.data
                if d.get("scope") == "RUN" and d.get("project_id") == project_id:
                    k = d.get("key")
                    if k not in latest or d.get("seq", 0) > latest[k].get("seq", 0):
                        latest[k] = thaw(d)
            for t in u.projections.list("task"):
                if t.state != "RUNNING" or t.data.get("project_id") != project_id:
                    continue
                rid = t.data.get("current_run_id")
                run = u.projections.get("execution_run", rid) if isinstance(rid, str) else None
                if run is None or run.state != "RUNNING":
                    continue
                last = latest.get(rid)
                if last is None:
                    due.append((rid, "first"))
                elif last.get("task_version") != t.version:
                    due.append((rid, "task_changed"))
                elif not isinstance(last.get("written_at"), (int, float)) or \
                        now - float(last["written_at"]) >= self.checkpoint_every_s:
                    due.append((rid, "interval"))
        out = []
        for rid, why in due:
            try:
                rec = self._checkpoint_run(rid)
                out.append({"action": "CHECKPOINT", "run": rid, "why": why, "seq": (rec or {}).get("seq")})
            except (AsmhError, OSError, subprocess.SubprocessError) as exc:     # a git failure is reported too
                out.append({"action": "CHECKPOINT_REFUSED", "run": rid, "why": why,
                            "reason": f"{type(exc).__name__}: {exc}"})
        return out

    def diagnose_run_failures(self, project_id: str) -> list[dict]:
        """CP19-01 drill (D cp68): the verification controller diagnoses every FAILED_RETRYABLE task whose AGENT RUN
        failed (R13 -> T09) and has no diagnosis of that failure yet, from the run's accepted K1 result (C's
        run_result_of), so T14 can retry it (or the second UNKNOWN escalates by T15) instead of stalling for good."""
        from asmh.adapters.api import run_result_of
        from asmh.verify.api import diagnose_run_failures
        return diagnose_run_failures(self.engine, project_id, clock=self.clock.iso, run_result_of=run_result_of)

    def progress_sources(self, project_id: str) -> dict[str, Callable[[str], Any]]:
        """Durable progress outside the event log (checkpoint 12 review E08), as tokens of committed state for the
        trial conductor: D's protected test store (suite digest and the critical tests still awaiting their review:
        a bound review is progress) and B's evidence store (evidence and revocations appended)."""
        out: dict[str, Callable[[str], Any]] = {}
        if self.protected_store_of is not None:
            def protected(pid: str) -> Any:
                st = self.protected_store_of(pid)
                if st is None:
                    return None
                waiting = st.awaiting_review(PROTECTED_CONTROLLER, purpose="trial progress token (E08)")
                return st.suite_digest(), tuple(sorted(w["handle"] for w in waiting))
            out["protected_store"] = protected
        if self.evidence_store_of is not None:
            def evidence(pid: str) -> Any:
                st = self.evidence_store_of(pid)
                return None if st is None else (len(st.all_evidence()), len(st.revoked_ids()))
            out["evidence_store"] = evidence
        return out

    def operator_allowed(self, project_id: str) -> bool:
        """CR-0012: the evaluation operator may act on this project: it is an evaluation project and the composed rule
        port (the owner-approved protocol, binding the current rule digest) accepts its data. False on every production
        composition (no rule port) and for every other project. D's protected store takes it as operator_allowed."""
        if self.operator_rule_current is None:
            return False
        with self.store.read() as u:
            p = u.projections.get("project", project_id)
        if p is None or evaluation_of(p.data) is None:
            return False
        ok, _ = self.operator_rule_current(thaw(p.data))
        return ok is True

    def protected_test_facts(self, project_id: str, handle: str, approval: Mapping[str, Any]) -> dict | None:
        """The CR-0012 operator's read port for a TEST_REVIEW (amendment 2): D's review_facts read AS the operator (the
        store's own gate admits it only where operator_allowed holds; never the body) and D's binding check of the
        approval against the test as it is now. None when the project has no store or no such test."""
        store = self.protected_store_of(project_id) if self.protected_store_of else None
        if store is None:
            return None
        purpose = "CR-0012 operator TEST_REVIEW decision"
        try:
            f = store.review_facts(EVAL_OPERATOR, handle, purpose=purpose)
        except NotFound:
            return None
        if self._analyse_protected_test(store, project_id, handle, f):
            f = store.review_facts(EVAL_OPERATOR, handle, purpose=purpose)     # now carries the recorded results
        return {**f, "saw_candidate": (f.get("authored_by") or {}).get("saw_candidate"),
                "binding_problems": list(store.review_binding_problems(handle, approval))}

    def _analyse_protected_test(self, store: Any, project_id: str, handle: str, facts: Mapping[str, Any]) -> bool:
        """CR-0024 C3-C5 (owner 2026-12-17): before the operator decides a development-run TEST_REVIEW, the
        verification controller runs D's deterministic analysis of the stored test (assertion on candidate output,
        the obligation's operation, every explicit value of the criterion, a negative case for a refusal/error
        criterion, the route) with C's CR-0021 criterion facets, and, when an executor port is composed, D's
        null-candidate vacuity run. Results only, recorded with the test; no model call. False: nothing to analyse
        (no current design, or the test's obligation is not in it)."""
        comp = self._compilation(project_id)
        ob = next((o for o in (comp or {}).get("test_obligations") or ()
                   if isinstance(o, Mapping) and o.get("id") == facts.get("obligation_id")), None)
        if ob is None:
            return False
        from asmh.req.api import criterion_facets
        crit = self._criterion(project_id, str(facts.get("criterion")))
        texts, timing = self._criteria_texts(project_id), self.timing_of(project_id)
        # a time limit the controller judges itself is no value and no refusal case the test must show
        plain = judged_apart(ob, comp, {**texts, **({} if crit is None else {str(facts.get("criterion")): crit})},
                             self.deployed_phase, timing)[1]
        fac = criterion_facets(plain[str(facts.get("criterion"))]) if crit is not None else None
        pol = next((x for x in ("REFUSAL", "ERROR") if x in ((fac or {}).get("polarity") or ())), None)
        store.analyse_test(PROTECTED_CONTROLLER, handle, obligation=ob, compilation=comp,
                           criteria_texts=texts,
                           # the values the test must OBSERVE (the Then's); the Given/When values are setup a
                           # black-box test may not be able to name (e.g. a file the installer wrote)
                           values=None if fac is None else list(fac.get("then_values") or ()), polarity=pol,
                           phase=self.deployed_phase, timing=None if timing is None else timing.read())
        vac = self.vacuity_of(project_id)                  # N2-15: this project's own executor and test port
        if vac is not None:
            self._vacuity_run(store, handle, *vac)
        return True

    def _vacuity_run(self, store: Any, handle: str, executor: Any, port: int) -> None:
        """D's null-candidate vacuity run of one stored test. CP19-01 (pi-runtime drill): the null candidates run in
        sandboxes for seconds each; done inside one store call (vacuity_check), the plane's protected store and, inside
        a conductor turn, the plane's mutation lock were held all that time, so a test author's protected_test.submit
        (request thread) waited past its K1 delivery timeout, was delivered again, ran twice and its run ended without
        a result (the trial waited to WALL_LIMIT on a run left RUNNING). Now the plane's ONE vacuity helper runs it
        (asmh.sched.turns.vacuity_run, also used by the qualification packet build, cold review 4 N4-01): the store is
        called before (the access) and after (the record) and the sandboxes run with neither held
        (PlaneLock.released: only where this thread holds the plane lock once, i.e. no store call or other critical
        section of its own is open)."""
        vacuity_run(store, PROTECTED_CONTROLLER, handle, executor, port=port, released=self.mutations.released)

    def register_currency(self, project_id: str, versions: Callable[[str, Mapping], Any],
                          system_evidence: Callable[[Any, str], Any]) -> None:
        """Checkpoint 23 full review Fverify-03: the currency readers of ONE project, composed by its verification
        plane over its live EnvironmentCurrency (task/merge versions and P12 system evidence)."""
        if not isinstance(project_id, str) or not project_id or not callable(versions) or not callable(system_evidence):
            raise ValidationError("register_currency: a project id and both readers are required")
        self.currency_ports[project_id] = (versions, system_evidence)

    def register_repository(self, repository: RepositoryUnderstanding) -> None:
        """Phase 2 (C08): the project's repository index job, composed by its verification plane; the design compiler
        reads its reuse catalogue (FR-AC-11)."""
        self.repositories[repository.project_id] = repository

    def versions_provider(self, project_id: str) -> Callable[[str, Mapping], Any] | None:
        """The project's current_versions_of: its plane's registered reader, else the free kwarg (None: none)."""
        port = self.currency_ports.get(project_id)
        return port[0] if port else self.current_versions_of

    def _current_versions(self, project_id: str, task_data: Mapping) -> Any:
        fn = self.versions_provider(project_id)
        return fn(project_id, task_data) if fn is not None else CurrentVersions()

    def _system_evidence(self, view: Any, project_id: str) -> Any:
        """P12's system evidence reader of the project (registered plane reader first); none composed: no outcome,
        so P12 refuses (fail closed)."""
        port = self.currency_ports.get(project_id)
        fn = port[1] if port else self.system_evidence
        return fn(view, project_id) if fn is not None else []

    def register_vacuity(self, project_id: str, executor: Any, port_of: Callable[[], int]) -> None:
        """Cold review N2-15: the null-candidate vacuity port of ONE project (its verification plane's isolated executor
        and ``port_of()`` -> the product's test interface port, read at use, so a product configured later counts).
        A second registration of the project with another executor is refused: one plane composes a project."""
        if not isinstance(project_id, str) or not project_id or executor is None or not callable(port_of):
            raise ValidationError("register_vacuity: a project id, an executor and a port reader are required")
        prior = self.vacuity_ports.get(project_id)
        if prior is not None and prior[0] is not executor:
            raise Conflict(f"project {project_id} already has a vacuity executor (one verification plane per project)")
        self.vacuity_ports[project_id] = (executor, port_of)

    def route_system_failure(self, project_id: str) -> dict | None:
        """CP20-02 residual: the source of K2 P11 (verification.failed). C03 drives the project lifecycle; the event comes
        from the project's system verification (D's SystemVerification calls this after each round, composed by the
        verification plane). When the project is in VERIFICATION and its latest system verification FAILED for the
        current system request with a repairable C13.10 diagnosis (D's ``system_failure``), P11 is fired as the control
        plane with that record and class as trigger facts; the guard re-reads both, and P11's PLANNING task cites the
        record, so each failure sends the project back at most once (idempotency key per record too). A FAIL that is
        not repairable is reported and fires nothing (K2 has no transition for it). None: nothing to route."""
        with self.store.read() as u:
            view = ReadView(u)
            prj = view.projection("project", project_id)
            f = system_failure(view, project_id) if prj is not None and prj.state == "VERIFICATION" else None
            if f is None or system_failure_routed(view, project_id, f["record"]):
                return None
        if not f.get("failure_class"):
            # checkpoint 23 B7 (CR-DRAFT-D-system-verification-dead-end, option A: no new K2 transition): K2 has no
            # exit for a non-repairable FAIL, so the project is HELD and the owner gets ONE explicit ESCALATION naming
            # the record, candidate, classes and diagnosis (never PASS, never silent); P12 still needs PASS evidence
            why = (f"diagnosis {f['diagnosis'].get('recovery_class')} / {f['diagnosis'].get('recovery_action')}: "
                   f"no repairable class, P11 not fired")
            esc = self._system_escalation(project_id, f"system-failure:{f['record']}", f["record"],
                                          f"system verification FAILED with no repairable class ({why})",
                                          {"system_record": f["record"], "system_request": f["request_id"],
                                           "candidate": f["candidate"], "failure_classes": list(f["failure_classes"]),
                                           "diagnosis": {k: f["diagnosis"].get(k) for k in
                                                         ("label", "recovery_class", "recovery_action")}})
            if esc is None:
                return None
            return {"action": "SYSTEM_FAILURE_NOT_REPAIRABLE", "record": f["record"],
                    "failure_classes": list(f["failure_classes"]), "reason": why, **esc}
        cmd = Command("project", project_id, "P11", prj.version, {"id": CONTROL_PLANE, "kind": "service"},
                      f"system-failed:{f['record']}", project_id,
                      guard_inputs={"system_outcome": "FAIL", "failure_class": f["failure_class"],
                                    "system_record": f["record"]})
        try:
            self.engine.transition(cmd)
        except AsmhError as e:
            # checkpoint 23 B7: a P11 that keeps being refused is a counted wait (escalated at the bound), never a
            # silent loop
            why = f"{type(e).__name__}: {e}"
            b = self.waits.observe(project_id, f"system-route:{f['record']}", f"P11 refused: {why}",
                                   details={"system_record": f["record"]})
            return {"action": "P11_REFUSED", "record": f["record"], "reason": why, "bound": b}
        return {"action": "P11", "record": f["record"], "failure_class": f["failure_class"]}

    def route_system_limitation(self, project_id: str) -> dict | None:
        """Checkpoint 23 B7 (CR-DRAFT-D-system-verification-dead-end option A; no new K2 transition): the project's
        latest system verification of the current request is UNVERIFIABLE (a gap, no evidence, an uncovered criterion,
        missing product validation). The first one gets ONE automatic re-run (a new system request, deterministic per
        record); an UNVERIFIABLE re-run holds the project and raises ONE owner ESCALATION. None: nothing to route."""
        with self.store.read() as u:
            view = ReadView(u)
            prj = view.projection("project", project_id)
            lim = system_limitation(view, project_id) if prj is not None and prj.state == "VERIFICATION" else None
        if lim is None:
            return None
        key = f"system-limitation:{lim['record']}"
        if lim["rerun_of"] is None and self.waits.record(project_id, key) is None:
            req = request_system_rerun(self.engine, project_id, lim["record"], clock=self.clock.iso,
                                       reason="UNVERIFIABLE: one automatic re-run (checkpoint 23 B7)")
            return {"action": "SYSTEM_RERUN", "record": lim["record"], "request": req}
        esc = self._system_escalation(project_id, key, lim["record"],
                                      "system verification UNVERIFIABLE " + ("again after its automatic re-run"
                                                                             if lim["rerun_of"] else "(re-run spent)"),
                                      {"system_record": lim["record"], "system_request": lim["request_id"],
                                       "candidate": lim["candidate"], "rerun_of": lim["rerun_of"],
                                       "problems": lim["problems"]})
        return None if esc is None else {"action": "SYSTEM_UNVERIFIABLE", "record": lim["record"], **esc}

    def route_system_staleness(self, project_id: str) -> dict | None:
        """CORE2-09 (K2 P12 needs CURRENT system evidence; no new transition): the project's latest system verification
        PASSED, but what it was verified against changed since (a new protected test, policy bundle or verifier image, a
        revoked record). It runs again once per change (the request names the digest of what is in force); a re-run whose
        own evidence is not CURRENT although nothing changed since is not repeated: the project is held and the owner is
        asked. An unknown or changed environment is waited for, bounded: nothing can be verified there."""
        with self.store.read() as u:
            view = ReadView(u)
            prj = view.projection("project", project_id)
            port = self.currency_ports.get(project_id)
            reader = port[1] if port else self.system_evidence
            old = system_staleness(view, project_id, reader) if prj is not None and prj.state == "VERIFICATION" \
                and reader is not None else None
        env_key = f"system-stale-environment:{project_id}"
        if old is None:
            self.waits.clear(project_id, env_key)
            return None
        why = f"system verification {old['record']} PASSED, but its evidence is now {old['outcomes']}"
        if old["basis"] is None:
            b = self.waits.observe(project_id, env_key, f"{why}; the verification environment is unknown or not the pinned one")
            return {"action": "SYSTEM_STALE_WAITING", "record": old["record"], "reason": why, "bound": b}
        self.waits.clear(project_id, env_key)
        key = f"system-stale:{old['record']}"
        if old["basis"] != old["rerun_basis"] and self.waits.record(project_id, key) is None:
            req = request_system_rerun(self.engine, project_id, old["record"], clock=self.clock.iso, basis=old["basis"],
                                       reason=f"{why}: run again on what is in force (CORE2-09)")
            return {"action": "SYSTEM_RERUN", "record": old["record"], "request": req}
        esc = self._system_escalation(project_id, key, old["record"], f"{why}, again right after its re-run", {
            "system_record": old["record"], "system_request": old["request_id"], "candidate": old["candidate"],
            "outcomes": old["outcomes"]})
        return None if esc is None else {"action": "SYSTEM_STALE", "record": old["record"], **esc}

    def _system_escalation(self, project_id: str, key: str, record_id: str, reason: str,
                           details: Mapping[str, Any]) -> dict | None:
        """Hold + owner ESCALATION for a system result K2 has no transition for (once per record; see WaitBounds).
        After the owner GRANTS the escalation and releases the hold, the system verification runs again (a new request
        for the record, per release); a lapsed ask is escalated again; a DENIED one stays held (durable, P3-RV-07)
        until the owner re-opens it (reopen_wait)."""
        if self.waits.owner_granted(project_id, key):
            cur = self.waits.record(project_id, key) or {}
            gen = int(cur.get("generation", 0))
            req = request_system_rerun(self.engine, project_id, record_id, clock=self.clock.iso,
                                       reason="re-run after the owner's escalation decision", generation=gen + 1)
            return {"wait": "OWNER_RELEASED", "request": req}
        b = self.waits.escalate(project_id, key, reason, details=details)
        return {"wait": b["action"], "escalation": b.get("escalation"), "wait_record": b["record"]}

    def _outbox_parked(self, item: Any) -> None:
        """C02.8 alert of the dispatcher: a deferred effect PARKED after its bounded retries is a terminal disposition:
        its project is held and the owner gets one ESCALATION (escalate_parked_effects also sweeps after a crash)."""
        try:
            self.escalate_parked_effects(only=(item.event_id, item.effect))
        except AsmhError as exc:
            # the dispatcher goes on and the parked_effects sweep retries, but a failed escalation is never silent
            # (checkpoint 23 fix Fcold-01: a refused write here used to leave the parked effect unreported)
            logging.getLogger("asmh.outbox").error("escalation of parked effect %s/%s failed: %s", item.event_id,
                                                   item.effect, exc)

    def escalate_parked_effects(self, project_id: str | None = None, *, only: tuple[str, str] | None = None) -> list[dict]:
        """Checkpoint 23 B7: every PARKED outbox row (of ``project_id``, or all) gets its owner escalation once (wait key
        per event and effect; idempotent, durable: the sweep after a restart finds a row parked before the crash).
        A row whose event names no project is reported only (no project to hold)."""
        out = []
        with self.store.read() as u:
            rows = [(i, u.events.get(i.event_id)) for i in u.outbox.items("PARKED")
                    if only is None or (i.event_id, i.effect) == only]
        for item, ev in rows:
            pid = ev.project_id if ev is not None else None
            if project_id is not None and pid != project_id:
                continue
            if not isinstance(pid, str) or not pid:
                out.append({"action": "PARKED_NO_PROJECT", "event": item.event_id, "effect": item.effect})
                continue
            key = f"outbox:{item.event_id}:{item.effect}"
            done = self._dispose_parked(pid, key, item)
            if done is not None:
                out.append(done)
                continue
            b = self.waits.escalate(pid, key,
                                    f"deferred effect {item.effect} PARKED after {item.attempts} attempts (the "
                                    f"owner's GRANT requeues it, DENY discards it)",
                                    details={"event_id": item.event_id, "effect": item.effect,
                                             "attempts": item.attempts, "last_error": str(item.last_error or "")[:300]},
                                    deny_ends=True)
            out.append({"action": "PARKED_ESCALATED", "event": item.event_id, "effect": item.effect,
                        "wait": b["action"], "escalation": b.get("escalation"), "wait_record": b["record"]})
        return out

    def _dispose_parked(self, project_id: str, key: str, item: Any) -> dict | None:
        """Checkpoint 23 Fcold-02: the owner's decision of a PARKED row's OWN escalation acts on the row once the
        project hold is released: GRANTED requeues it (attempts reset, due now), DENIED discards it (never performed).
        The disposition record (naming the approval and who decided) and the outbox change commit in ONE transaction;
        each decision is used once (a row that parks again after its requeue is escalated again: a new generation, a
        new ask). None: no unused released decision (the caller escalates / re-asks)."""
        dec = self.waits.owner_decision(project_id, key)
        if dec is None:
            return None
        state, approval, decided_by = dec
        rid = parked_disposition_id(approval)
        with self.store.read() as u:
            used = u.projections.get(f"record:{PARKED_DISPOSITION}", rid) is not None
        if used:
            if state == "DENIED":                   # P3-RV-07: a used DENY is not the owner's pending item (heal)
                self.waits.dispose(project_id, key, approval=approval)
            return None                             # this decision was used already: escalate the new parking
        # the decision is this wait's own (WaitBounds._own_ask: subject, target, binds = the escalation digest)
        disposition = "REQUEUE" if state == "GRANTED" else "DISCARD"
        now = self.clock.ts()
        note = f"{disposition} by the owner's decision {approval} ({state})"
        data = {"project_id": project_id, "wait_key": key, "event_id": item.event_id, "effect": item.effect,
                "attempts": item.attempts, "approval": approval, "decision": state, "decided_by": decided_by,
                "disposition": "REQUEUED" if disposition == "REQUEUE" else "DISCARDED", "at": self.clock.iso()}
        try:
            self.engine.put_record(PARKED_DISPOSITION, rid, data, project_id=project_id,
                                   actor={"id": CONTROL_PLANE, "kind": "service"},
                                   idempotency_key=f"parked-disposition:{approval}",
                                   then=lambda ctx: ctx.dispose_parked(item.event_id, item.effect, disposition,
                                                                       now=now, note=note))
        except Conflict:
            return {"action": "PARKED_DISPOSITION_RACED", "event": item.event_id, "effect": item.effect}
        if state == "DENIED":
            self.waits.dispose(project_id, key, approval=approval)   # used: no longer the owner's pending item
        return {"action": "PARKED_" + data["disposition"], "event": item.event_id, "effect": item.effect,
                "approval": approval, "decision": state}

    def _sweep_waits(self, project_id: str | None) -> list:
        """The ``persistent_waits`` job: a lapsed question is asked again, and a hold ends with the owner's answer (V-SDD-05)."""
        asked = self.waits.reask_lapsed(project_id)
        with self.store.read() as u:
            held = [p.entity_id for p in u.projections.list("project")
                    if p.data.get("on_hold") and project_id in (None, p.entity_id)]
        return asked + [k for pid in held for k in self.waits.release_holds(pid)]

    @quotas.one_act
    def reopen_wait(self, project_id: str, key: str, *, actor: Mapping[str, str]) -> dict:
        """Checkpoint 23 pass 2 P3-RV-07: the human owner re-opens a wait whose escalation they DENIED (a DENY is a
        durable disposition: nothing re-asks it by itself). Only an authenticated human with the owner role of the
        trusted directory; the wait then counts from zero again (WaitBounds.reopen)."""
        aid = (actor or {}).get("id")
        if (actor or {}).get("kind") != "human" or not self.directory.is_human(aid) \
                or "owner" not in self.roles_in(project_id, aid):
            raise PolicyDenied("only a human owner re-opens an escalation they denied (P3-RV-07)")
        return self.waits.reopen(project_id, key, by={"id": aid, "kind": "human"})

    @quotas.one_act
    def set_architecture_basis(self, project_id: str, *, weights: Mapping[str, float] | None = None,
                               constraints: Any = (), actor: Mapping[str, str]) -> str:
        """SR-25 (S2.7.9): the owner's weights and further feasibility constraints of the project's architecture basis. A
        comparison derived on the basis before is no longer current; the design stage derives it again. Only an
        authenticated human with the owner role of the trusted directory; never while no design compiler is deployed."""
        aid = (actor or {}).get("id")
        if (actor or {}).get("kind") != "human" or not self.directory.is_human(aid) \
                or "owner" not in self.roles_in(project_id, aid):
            raise PolicyDenied("only a human owner sets the weights and constraints of an architecture basis (SR-25)")
        if self.design_compiler is None:
            raise PolicyDenied("the architecture basis is frozen by the design compiler (phase 2)")
        return self.design_compiler.architecture.owner_basis(project_id, weights, list(constraints),
                                                             {"id": aid, "kind": "human"})

    @quotas.one_act
    def exclude_from_increment(self, project_id: str, task_id: str, *, reason: str, actor: Mapping[str, str],
                               candidate: str | None = None) -> str:
        """Cold review N2-16: a human owner's explicit exclusion of a SUCCEEDED build task's verified candidate from the
        project's increment (its merge was refused for good, or the owner drops the work). Only this record lets P10's
        increment_tasks_succeeded pass a SUCCEEDED build task that has no MERGED request of its candidate. `candidate`: the
        one the owner named (their signed operation, asmh.sched.owner_operations); another current one is refused. Safe to
        repeat: a candidate already excluded keeps its first record."""
        aid = (actor or {}).get("id")
        if (actor or {}).get("kind") != "human" or not self.directory.is_human(aid) \
                or "owner" not in self.roles_in(project_id, aid):
            raise PolicyDenied("only a human owner may exclude a build task's work from the increment (N2-16)")
        if not str(reason or "").strip():
            raise PolicyDenied("an increment exclusion needs a reason")
        with self.store.read() as u:
            t = u.projections.get("task", task_id)
        if t is None or t.data.get("project_id") != project_id:
            raise NotFound(f"task {task_id} of project {project_id}")
        cand = (thaw(t.data.get("verification_job")) or {}).get("candidate")
        if t.state != "SUCCEEDED" or t.data.get("kind") not in ("IMPLEMENTATION", "REPAIR") or not cand:
            raise ValidationError(f"task {task_id} is not a SUCCEEDED build task with a verified candidate")
        if candidate is not None and candidate != cand:
            raise ValidationError(f"task {task_id}'s verified candidate is {cand}, not {candidate}")
        with self.store.read() as u:
            for r in u.projections.list(f"record:{EXCLUSION_RECORD}"):
                if (r.data.get("project_id"), r.data.get("task"), r.data.get("candidate")) == (project_id, task_id, cand):
                    return r.entity_id
        rid = new_id("art")
        self.engine.put_record(EXCLUSION_RECORD, rid, {"project_id": project_id, "task": task_id, "candidate": cand,
                                                       "reason": str(reason), "by": {"id": aid, "kind": "human"},
                                                       "at": self.clock.iso()},
                               project_id=project_id, actor=dict(actor), idempotency_key=f"exclude:{task_id}:{cand}")
        return rid

    def vacuity_of(self, project_id: str) -> tuple[Any, int] | None:
        """(executor, port) of the project's null-candidate vacuity runs, or None when no plane registered the project
        (the caller then runs nothing: fail closed). Never another project's (N2-15)."""
        entry = self.vacuity_ports.get(project_id)
        if entry is None:
            return None
        executor, port_of = entry
        return executor, int(port_of())

    def _criterion(self, project_id: str, criterion_id: str) -> Mapping[str, Any] | None:
        """given/when/then of one criterion of the project's APPROVED requirements (committed records)."""
        with self.store.read() as u:
            for p in ReadView(u).projections("requirement"):
                d = thaw(p.data)
                if d.get("project_id") != project_id or p.state != "APPROVED":
                    continue
                for c in d.get("acceptance_criteria") or ():
                    if isinstance(c, Mapping) and c.get("id") == criterion_id:
                        return {k: c.get(k) for k in ("given", "when", "then")}
        return None

    def protected_test_jobs(self, budget: Mapping[str, Any]) -> ProtectedTestJobs:
        """D's protected-test authoring orders (P07 protected_suite_ready, SR-15) on this plane's protected stores: a
        worker turn per round (order_missing) orders one TEST_AUTHORING verification job per tier-2 obligation of the
        current design record without a usable protected test."""
        return ProtectedTestJobs(self.engine, self.clock.iso, dict(budget), self.protected_store_of,
                                 approvals=self.approvals,
                                 design_unsettled=self.design_compiler.unsettled if self.design_compiler else None,
                                 waits=self.waits,   # checkpoint 23 pass 3: a spent rework bound's ask is a bounded wait
                                 owner_folder=self.requirement_review_dir)   # the owner's own, as for the requirement review

    def _approved_criteria(self, project_id: str) -> list[str]:
        with self.store.read() as u:
            return approved_criteria(ReadView(u), project_id)

    # ------------------------------------------------------------------------------------------- K4 API
    def run_endpoints(self, *, policy: Any, policy_bundle: Callable[[str], Any], run_identity: WorkloadIdentityIssuer,
                      telemetry: Any = None, pipeline: Any = None, loop_monitor: Any = None,
                      rejection_limit: int | None = None) -> RunEndpoints:
        """C's B2 run endpoints on committed state (S1.17.2, FR-CP-15). The bearer is B's run token for the run API
        audience: a forged, expired or other-audience token authenticates nothing (401); an authentic token whose
        lease is no longer current names its run, so C's endpoint answers the precise 409 (LEASE_EXPIRED,
        STALE_FENCING_TOKEN, or REVOKED on a heartbeat). Heartbeats renew through A's LeaseManager (renewal only from
        the current holder before expiry); D's MonitorEnforcer audits completed builder runs. With the plane's policy
        engine composed, a run at its rejection limit (`rejection_limit`, default: the decider's own, else 3) is
        suspended by K2 T07 and refused (FR-POL-08, CP25-04; SerializedRunEndpoints._once)."""
        trajectory = TrajectoryRecorder(self.engine)
        # checkpoint 30 (CP26-02): a run's proposals are admitted only under its CURRENT data admission (the same
        # run_data_admission as its permission requests, runtime start and model calls)
        sink = EngineRunSink(self.engine, pipeline=pipeline, telemetry=telemetry, monitor=self.monitor,
                             trajectory=trajectory, renew=self.leases.renew, admission=self._run_admission_problem, loops=loop_monitor,
                             task_context=self._monitor_context)
        # cold review 4 N4-05: the permission decision stays lock-free (K1 250 ms); its state changes (trajectory record,
        # loop warning, loop suspension with its checkpoint) go to the plane's serialized path (PlaneLock.defer)
        decider = policy if loop_monitor is None else LoopCheckedDecider(policy, loop_monitor, trajectory=trajectory,
                                                                         effects=self.mutations.defer)

        def authenticate(bearer: str) -> str | None:
            try:
                return run_identity.verify(bearer).run_id
            except Conflict as e:                       # signature, audience and token expiry verified first
                run_id = e.extensions.get("run_id")
                return run_id if isinstance(run_id, str) else None
            except PolicyDenied:
                return None
        runs = EngineRunDirectory(self.store, authenticate=authenticate, policy_bundle=policy_bundle,
                                  clock=self.clock.dt)
        # CP25-04 (FR-POL-08): the run's rejection limit, counted in this plane's decision log, suspends the run
        rejection = None
        if self.policy_engine is not None:
            limit = rejection_limit if rejection_limit is not None else getattr(policy, "rejection_limit",
                                                                                DEFAULT_REJECTION_LIMIT)
            rejection = RejectionLimitSuspension(self.engine, self.policy_engine, limit=limit,
                                                 checkpoint=self._checkpoint_run)
            self.rejection = rejection          # the lease reaper's at_expiry uses the same limit
        # checkpoint 30 (precheck CI 51504193197): bring the decision point's no-retry index and denial counts up to the
        # durable log NOW, outside any request's 0.25 s decision deadline. Before, a fresh or restarted plane's FIRST
        # permission request also folded the whole decision log in (3x a warm decision locally), and on a slow host it
        # missed the deadline: a fail-closed platform DENY for a request that should have been decided. Nothing is
        # decided or answered here; if the log cannot be read now, the first request folds it in as before.
        if self.policy_engine is not None and callable(getattr(self.policy_engine, "refresh", None)):
            try:
                self.policy_engine.refresh()
            except Exception as e:  # noqa: BLE001 - a warm-up only: the request path reads the log itself, fail closed
                logging.getLogger(__name__).warning("run endpoints: decision log warm-up failed (the first request "
                                                    "reads it): %s", e)
        # CP19-01: every state-changing request runs under the plane's mutation lock (SerializedRunEndpoints)
        return SerializedRunEndpoints(mutations=self.mutations, store=self.store, sink=sink, policy=decider,
                                      clock=self.clock.dt, runs=runs, rejection=rejection, phase=self.engine.enabled_phase)

    def run_identity(self, keys: Mapping[str, bytes], active_kid: str) -> WorkloadIdentityIssuer:
        """B's lease-bound run-token issuer over this plane's task leases (S1.5.3)."""
        return WorkloadIdentityIssuer(keys, active_kid, EngineRunLeases(self.engine), clock=self.clock.ts)

    def _api_verification_decision(self, job_id: str, verdict: str, rationale: str, actor: Mapping[str, Any]) -> dict:
        """The K4 operation: a claim check is decided only with the signed packet, which shows what is decided (CR-0067)."""
        with self.store.read() as u:
            t = u.projections.get("task", job_id)
        if t is not None and t.data.get("assurance_type") == "CLAIM_CHECK":
            raise PreconditionFailed(f"{job_id} is the check of a research claim: this operation does not show its claims and quotes, so it "
                                     "takes no decision on it. Decide it with the signed packet (tools/reviewer_cli.py claim-check)")
        return self.verification_decision(job_id, verdict, rationale, actor)

    def api(self, *, verify_token: Callable | None = None, run_identity: WorkloadIdentityIssuer | None = None,
            human_tokens: Callable[[str], Any] | None = None, run_endpoints: Any = None, telemetry: Any = None,
            extra: Mapping[str, Any] | None = None):
        """K4 API. Bearer tokens: `verify_token`, or B's api_token_verifier(run_identity, human_tokens): a run token
        of the run API audience -> RunToken (stale lease -> 409), otherwise the human verifier."""
        if verify_token is None:
            if run_identity is None:
                raise ValidationError("the API needs verify_token or run_identity (fail closed)")
            verify_token = api_token_verifier(run_identity, human_tokens)
        from asmh.evals.api import FeedbackBook                          # evals imports this package
        # checkpoint 24 round 3 (FR-VR-17): verification-jobs/{id}:human-decision -> verification_decision
        # checkpoint 30 (owner decision 5, FR-VR-28; CR-0040 K4 overlay): threat-models submit / {id}:review -> D's
        # ThreatModelDesk over this plane's engine and trusted directory, serialized by the plane's mutation lock
        return build_api(self.engine, verify_token=verify_token, lifecycle=self.lifecycle, approvals=self.approvals,
                         requirements=self.requirements, run_endpoints=run_endpoints, telemetry=telemetry,
                         extra={"verification": self._api_verification_decision, "intents": self.resolve_intent,
                                "evidence": self.evidence_record, "trace": self.trace_query,
                                "artifact_types": artifact_types(ArtifactType), "reopenings": self.lapsed_questions,
                                "threat_models": self.threat_model_desk(),
                                **({"statements": self.phase2.statements, "owner_operations": OwnerOperations(self),
                                    "trace_validation": self.phase2.trace.latest_report} if self.phase2 is not None else {}),
                                **({"feedback": FeedbackBook(self.engine, self.roles_in, self.clock.dt)}
                                   if self.engine.enabled_phase >= 6 else {}),             # S6.2.1; its routes exist from the same phase (CR-0141)
                                **dict(extra or {})})

    def risk_register(self, project_id: str) -> RiskRegister:
        """The project's risk register on this plane (FR-POL-13): its records go through the plane's engine and its
        owners are humans of the plane's directory. An acceptance is `request_acceptance(self.approvals, ...)`, the
        owner's ordinary approval decision (K4), then `accept`."""
        return RiskRegister(self.engine, project_id=project_id, now=self.clock.iso, directory=self.directory,
                            requirements_of=threat_model.requirements_digest)

    def threat_model_desk(self):
        """D's K4 threat-model component (asmh.verify threat_model.ThreatModelDesk) on this plane: records through the
        engine as the verification controller, roles from the plane's directory, under the plane's mutation lock."""
        return threat_model.ThreatModelDesk(self.engine, clock=self.clock.iso, human_roles=self.people,
                                            serial=self.mutations)


__all__ = ["ADAPTER_EFFECTS", "ApprovalsPort", "Clock", "ControlPlane", "IN_TXN", "LOCK_ORDER", "LOCK_ORDER_ENV",
           "LockOrderViolation", "MAX_ATTEMPTS", "OperatorDecision", "OrderCheckedLock", "PlaneLock", "PREDICATES",
           "SANDBOX_BACKEND_EFFECTS", "Unlocked",
           "SANDBOX_WORKER", "SerializedRunEndpoints", "SerializedStore", "project_binds", "sandbox_worker",
           "task_binds"]


def _sealed_envelope_text(text: str) -> bool:
    """An evidence row's stored envelope is a sealed per-project value (parsed, never a substring test)."""
    try:
        v = json.loads(text)
    except (TypeError, ValueError):
        return False
    return isinstance(v, dict) and v.get("asmh_sealed") == "v1" and isinstance(v.get("blob"), str)
