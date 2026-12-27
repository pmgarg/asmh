"""Scheduler-owned in-transaction effects of the task and run machines (S1.2.1, S1.3.5 resume rule; LLD C03.2,
C03.4, C03.5; K2 effect registry owners C03.scheduler).

Each handler runs inside the transition's transaction (EffectContext), so its writes commit or roll back with the
transition and become events that `rebuild` reproduces. Field names follow K5 (task.schema.json: `attempt`,
`max_attempts`, `rejected_runtimes`; execution-run.schema.json: `task_ref`, `mode`, `restart_of`). The run also
carries `task_id` and `fencing_token` (the task's lease token when the run was issued): C's EngineRuns and the API
authoriser read them (checkpoint 1 rule: the task holds the lease token, the run copies it).

* run.create_or_resume (T03): the task's current run is resumed when it is SUSPENDED and resumable (R06 couples in
  the same transaction and moves it to RESUMING); otherwise a new REQUESTED run is created: RESTART with
  `restart_of` and `checkpoint_seq` after an EXPIRED, FAILED or SUPERSEDED run or a suspended run that could not be
  resumed (R08 then supersedes it in the same transaction); START otherwise (FR-SM-11). The outbox effect runtime.negotiate follows from R01, never from here.
* run.create_restart (R10): a new REQUESTED run (mode RESTART) under the SAME lease token, from the superseded one.
* attempt.increment (T14) / attempt.reset (T17): the repair-attempt counter; a reopened task (T17, owner decision)
  also gets a fresh lease-expiry budget (as asmh_ref eff_attempt_reset) and a new generation of its other per-task
  bounds: defect reports, UNKNOWN diagnoses, rejected runtimes (SW3-03, SW3-07).
* dependants.block (T10, T15, T18, T19, T21): direct and transitive PENDING/READY dependants become BLOCKED in the
  same transaction (FR-SM-06); the scheduler's T01 unblocks them only when their dependencies succeed, so a reopened
  task (T17) that later succeeds releases them.
* runtime.exclude_if_rejected (T05): when the run was REJECTED in negotiation (R02 couples T05), its runtime is
  recorded in `rejected_runtimes` so the next negotiation excludes it.

Guards: attempts_remaining (T14; `attempt` < `max_attempts`, default 3), suspended_from(STATE) (T11/T22),
run_cancelled (T19), and the TRIGGER_FACT failure-class guards retryable_class (T09), repairable_class (T13) and
terminal_condition (T10), which read the failure class the trigger reported (command guard inputs). Run machine: resume_supported / resume_not_supported (R06 / R08) follow the LLD guard text: the adapter
declared resume=session AND the checkpoint has an adapter_resume_token. Anything else is not resumable (fail safe:
the run restarts from its checkpoint instead of resuming without a token).
"""
from __future__ import annotations

from collections import namedtuple
from typing import Any, Callable, Mapping

from asmh.core.api import Conflict, EffectContext, GuardContext, new_id, record_digest, thaw
from asmh.sched.budget_raise import reopened_limits

VERIFICATION_CONTROLLER = "asmh-verification-controller"   # D's CONTROLLER identity (asmh.verify.jobs)
VERIFICATION_CONTROLLER_ACTOR = {"id": VERIFICATION_CONTROLLER, "kind": "service"}
_StopContext = namedtuple("_StopContext", "view entity")      # what run_cancelled reads of a GuardContext


def verification_stop_problem(view, task) -> str | None:
    """Why a VERIFYING task's ``verification_stop`` is NOT the verification controller's own record of the stop of the
    task's CURRENT run (None: it is), exactly as K2 T19's guard `TaskRunEffects.run_cancelled` decides it (the
    cancellation controller asks before it relies on a stop already being there)."""
    if task is None or task.state != "VERIFYING":
        return f"task is {None if task is None else task.state}, not VERIFYING"
    ok, why = TaskRunEffects.run_cancelled(_StopContext(view, task))
    return None if ok else why


def verification_closed(data: Mapping) -> str | None:
    """Why no verification result may move a VERIFYING task on any more (checkpoint 30, E04: a completed or late
    job never advances the task after the owner's cancel), or None: a cancel of the task was requested (the
    cancellation job stops the job and T19 cancels the task), or a stop of the current run's verification job is on the
    task, whoever wrote it (refusing more is fail closed; only T19 needs the stop to be the controller's own)."""
    if data.get("cancel_requested"):
        return "a cancel of the task was requested: no verification result advances it (T19 decides)"
    stop = data.get("verification_stop")
    if isinstance(stop, Mapping) and stop.get("run_id") == data.get("current_run_id"):
        return "the verification job of this run was stopped: a late result never counts (A02)"
    return None


# Failure classes of the trigger facts (K2 guard-predicates.yaml TRIGGER_FACT). Two vocabularies reach these guards:
# the reference kernel's trigger facts (asmh_ref.predicates; D's verification failure names on T13), and the K5
# recovery classes (common.schema.json failureClass, LLD C03.5) that a run-result `failure.class` carries on R13.
# K5 classes are routed per the C03.5 table: retry or repair -> T09 (FAILED_RETRYABLE; the replan classes leave
# FAILED_RETRYABLE by T16 through D's recovery routing), no retry -> T10. BUDGET_EXHAUSTED and
# VERIFICATION_LIMITATION SUSPEND (C03.5); R13 couples no suspension, so a FAILED result with those classes couples
# neither T09 nor T10 and is refused (the run stays until its suspension or lease expiry; see NOT_ON_R13).
REF_RETRYABLE = frozenset({"TIMEOUT", "SANDBOX_OR_INFRA", "RUNTIME_EXCEPTION", "TEST_ASSERTION", "COMPILE_ERROR"})
REF_REPAIRABLE = frozenset({"TEST_ASSERTION", "COMPILE_ERROR", "INTERFACE_MISMATCH", "PASS_TO_PASS_BROKEN",
                            "PERFORMANCE_TARGET_MISSED"})
REF_TERMINAL = frozenset({"POLICY_DENIAL", "UNRECOVERABLE", "INFRA_LIMIT"})
K5_RETRYABLE = frozenset({"LOCAL_DEFECT", "REGRESSION", "ENVIRONMENT", "INFRASTRUCTURE", "OUTPUT_INVALID", "UNKNOWN",
                          "REQUIREMENT_MISUNDERSTANDING", "MISSING_INFORMATION", "INCOMPATIBLE_DEPENDENCY",
                          "ARCHITECTURAL_LIMIT"})
K5_REPAIRABLE = frozenset({"LOCAL_DEFECT", "REGRESSION"})
K5_TERMINAL = frozenset({"POLICY", "REPEATED_FAILURE"})
NOT_ON_R13 = frozenset({"BUDGET_EXHAUSTED", "VERIFICATION_LIMITATION"})     # C03.5: SUSPENDED, not a failure route
RETRYABLE = REF_RETRYABLE | K5_RETRYABLE
REPAIRABLE = REF_REPAIRABLE | K5_REPAIRABLE
TERMINAL = REF_TERMINAL | K5_TERMINAL
MAX_ATTEMPTS = 3                       # LLD C03.4 default (TBC); the task's own max_attempts wins
RUN_TERMINAL = frozenset({"REJECTED", "CANCELLED", "COMPLETED", "FAILED", "EXPIRED", "SUPERSEDED"})
BLOCKABLE = ("PENDING", "READY")
RESTART_FROM = frozenset({"EXPIRED", "FAILED", "SUPERSEDED", "SUSPENDED"})   # SUSPENDED only when not resumable


def _checkpoint_seq(run) -> int:
    """The last checkpoint the old run recorded (K5 execution-run checkpoint_seq); 0 = the task's starting point when
    the run wrote none (the K1 checkpoint writer, S1.3.1, records it on the run)."""
    seq = None if run is None else run.data.get("checkpoint_seq")
    return seq if isinstance(seq, int) and not isinstance(seq, bool) and seq >= 0 else 0


def _last_good_after_regression(view, task) -> tuple[str, int] | None:
    """(run id, checkpoint seq) of the task's last-good checkpoint when its current diagnosis is a REGRESSION and
    one is tagged; None otherwise (no regression, or the task never verified: its own last checkpoint applies)."""
    from asmh.core.api import LAST_GOOD, checkpoint_id
    diag = (thaw(task.data).get("current_diagnosis") or {}).get("result") or {}
    if diag.get("recovery_class") != "REGRESSION":
        return None
    p = view.projection(f"record:{LAST_GOOD}", checkpoint_id(task.entity_id, 0))
    if p is None:
        return _start_after_regression(view, task)
    if p.data.get("task_id") != task.entity_id:
        # checkpoint 27 (CP26-05 equivalent-defect audit): a REGRESSION whose last-good record names another task has
        # no verified restore target; the repair is never started from the regressed work (fail closed)
        raise Conflict(f"task {task.entity_id}: its last-good record names another task (fail closed)")
    if p.data.get("tagged") is False:
        # C02.checkpoints recorded that the verified run had no work tree (NO_WORK_TREE): nothing to restore, the
        # repair starts from its own last checkpoint. Only a non-build task can have one: on a build task it is not
        # tag_last_good's record (fail closed)
        if task.data.get("kind") in ("IMPLEMENTATION", "REPAIR") or p.data.get("outcome") != "NO_WORK_TREE":
            raise Conflict(f"task {task.entity_id}: an untagged last-good record on a build task (fail closed)")
        return None
    run_id, seq = p.data.get("run_id"), p.data.get("seq")
    if not isinstance(run_id, str) or not isinstance(seq, int) or isinstance(seq, bool) or seq <= 0:
        raise Conflict(f"task {task.entity_id}: its last-good record names no run checkpoint (fail closed)")
    return run_id, seq


def _start_after_regression(view, task) -> tuple[str, int] | None:
    """CR-0026 addendum (FR-VR-09 start baseline): a task with NO last-good record whose REGRESSION the verification
    controller observed against the verified tree it STARTED from (``last_failure.regression_baseline.kind`` START,
    asmh.verify.regression start_history) restarts from its START checkpoint: the RUN checkpoint of its regressing run
    that C02.checkpoints recorded from its only dependency's last-good tree (Checkpoints.tag_start, ``start_of``).
    The record must still name that dependency's CURRENT last-good tree (same checkpoint, commit and digest) and the
    dependency must be the task's only one; otherwise the lease is refused (fail closed: never a restart from the
    regressed work). A REGRESSION without a start baseline keeps the earlier behaviour (None: its own last checkpoint)."""
    from asmh.core.api import LAST_GOOD, checkpoint_id
    d = thaw(task.data)
    base = (d.get("last_failure") or {}).get("regression_baseline") or {}
    if base.get("kind") == "INTEGRATION":
        return _integration_start_after_regression(view, task, d, base)
    if base.get("kind") != "START":
        return None
    run_id = d.get("current_run_id")
    dep = base.get("task_id")
    starts = [thaw(c.data) for c in view.projections("record:checkpoint")
              if c.data.get("key") == run_id and c.data.get("task_id") == task.entity_id
              and c.data.get("scope") == "RUN" and isinstance(c.data.get("start_of"), Mapping)
              and c.data["start_of"].get("task_id") == dep]
    if not starts or list(d.get("depends_on") or ()) != [dep]:
        raise Conflict(f"task {task.entity_id}: a REGRESSION against its start tree has no start checkpoint of its "
                       f"run {run_id} (fail closed)")
    cp = max(starts, key=lambda c: c["seq"])
    lg = view.projection(f"record:{LAST_GOOD}", checkpoint_id(dep, 0))
    lgd = thaw(lg.data) if lg is not None else {}
    if lgd.get("tagged") is False or lgd.get("task_id") != dep \
            or cp["start_of"].get("checkpoint") != lgd.get("checkpoint") \
            or cp.get("workspace_commit") != lgd.get("workspace_commit") \
            or cp.get("workspace_snapshot_digest") != lgd.get("workspace_snapshot_digest") \
            or not isinstance(cp.get("seq"), int) or isinstance(cp.get("seq"), bool) or cp["seq"] <= 0:
        raise Conflict(f"task {task.entity_id}: its start checkpoint no longer names {dep}'s last-good tree "
                       "(fail closed)")
    return run_id, cp["seq"]


def _integration_start_after_regression(view, task, d: Mapping, base: Mapping) -> tuple[str, int]:
    """CR-0030 (FR-VR-09 integration baseline): a REGRESSION observed against the verified integration baseline the task
    was leased on (``regression_baseline.kind`` INTEGRATION, asmh.verify.regression integration_history) restarts from
    the START checkpoint C02 recorded from the task's start tree (Checkpoints.tag_start(verified_baseline=...)). The
    checkpoint must still name that baseline and hold the task's recorded start tree (commit and digest of its
    record:start_tree, which names the same baseline, commit and tree as the baseline record); otherwise the lease is
    refused (fail closed: never a restart from the regressed work)."""
    from asmh.core.api import START_TREE, VERIFIED_BASELINE
    run_id, bid = d.get("current_run_id"), base.get("verified_baseline")
    starts = [thaw(c.data) for c in view.projections("record:checkpoint")
              if c.data.get("key") == run_id and c.data.get("task_id") == task.entity_id
              and c.data.get("scope") == "RUN" and isinstance(c.data.get("start_of"), Mapping)
              and c.data["start_of"].get("verified_baseline") == bid]
    if not isinstance(bid, str) or not starts:
        raise Conflict(f"task {task.entity_id}: a REGRESSION against its verified integration baseline has no start "
                       f"checkpoint of its run {run_id} (fail closed)")
    cp = max(starts, key=lambda c: c["seq"])
    stp = view.projection(f"record:{START_TREE}", task.entity_id)
    st = thaw(stp.data) if stp is not None else {}
    bp = view.projection(f"record:{VERIFIED_BASELINE}", bid)
    bd = thaw(bp.data) if bp is not None else {}
    vb = st.get("verified_baseline") if isinstance(st.get("verified_baseline"), Mapping) else {}
    if vb.get("id") != bid or st.get("task_id") != task.entity_id \
            or cp.get("workspace_commit") != st.get("workspace_commit") \
            or cp.get("workspace_snapshot_digest") != st.get("workspace_snapshot_digest") \
            or (cp["start_of"].get("commit"), cp["start_of"].get("tree")) != (bd.get("commit"), bd.get("tree")) \
            or (st.get("head"), st.get("tree")) != (bd.get("commit"), bd.get("tree")) \
            or not isinstance(cp.get("seq"), int) or isinstance(cp.get("seq"), bool) or cp["seq"] <= 0:
        raise Conflict(f"task {task.entity_id}: its start checkpoint no longer names the verified merge tree it was "
                       "leased on (fail closed)")
    return run_id, cp["seq"]


def resumable(run_data) -> bool:
    d = thaw(run_data)
    return d.get("resume") == "session" and isinstance(d.get("adapter_resume_token"), str) \
        and bool(d["adapter_resume_token"])


class TaskRunEffects:
    """Owner of the C03.scheduler in-transaction effects and the run resume guards.

    `runtime_for(task_data) -> {name, version, adapter_digest} | None` (optional; the composition root passes the K1
    local negotiation, C's RuntimeCatalogue.select(...).runtime): a new run records the runtime T03's
    runtime_negotiable guard just accepted, as K5 execution_run.runtime requires. Given and returning no runtime
    with a name, the lease transaction fails closed.

    `profile_for(task_data) -> execution profile id | None` (optional; the composition root passes D's C13.14
    assurance table for VERIFICATION_JOB tasks): the run records its Z4 execution profile, which B's sandbox manager
    plans the sandbox from (role `verifier` has no profile of its own: a TEST_AUTHORING job runs as `test_author`).
    None leaves the run without one (B then falls back to the task role).

    `policy_bundle_of() -> {version, digest} | None` (optional; the composition root passes the version and digest of
    the signed bundle its policy engine has in force, ControlPlane.policy_bundle_in_force): FR-POL-04, every new run
    records the bundle in force when it is created (K5 execution_run.policy_bundle), in the lease transaction. Given
    and returning no bundle (no verified bundle active), the lease transaction fails closed: no run without a bundle."""

    def __init__(self, runtime_for: Callable[[dict], Mapping[str, str] | None] | None = None,
                 profile_for: Callable[[dict], str | None] | None = None,
                 policy_bundle_of: Callable[[], Mapping[str, str] | None] | None = None):
        self.runtime_for, self.profile_for, self.policy_bundle_of = runtime_for, profile_for, policy_bundle_of

    def effects(self) -> dict[str, Callable[[EffectContext], None]]:
        return {"run.create_or_resume": self.create_or_resume, "run.create_restart": self.create_restart,
                "attempt.increment": self.attempt_increment, "attempt.reset": self.attempt_reset,
                "dependants.block": self.dependants_block,
                "runtime.exclude_if_rejected": self.exclude_if_rejected}

    def guards(self) -> dict[str, Callable[[GuardContext], object]]:
        return {"resume_supported": self.resume_supported, "resume_not_supported": self.resume_not_supported,
                "attempts_remaining": self.attempts_remaining, "suspended_from": self.suspended_from,
                "run_cancelled": self.run_cancelled, "retryable_class": self._class_in("retryable", RETRYABLE),
                "repairable_class": self._class_in("repairable", REPAIRABLE),
                "terminal_condition": self._class_in("terminal", TERMINAL)}

    # ------------------------------------------------------------------------------------------------ runs
    @staticmethod
    def _task(ctx: EffectContext):
        if ctx.machine != "task":
            raise Conflict(f"{ctx.effect} applies to a task, not a {ctx.machine}")
        return ctx.view.projection("task", ctx.entity_id)

    def _new_run(self, ctx: EffectContext, task, *, token, mode: str, restart_of: str | None,
                 checkpoint_seq: int | None = None) -> str:
        d = thaw(task.data)
        run_id = new_id("run")
        data = {"task_id": task.entity_id, "task_ref": {"id": task.entity_id, "version": task.version},
                "project_id": d.get("project_id") or ctx.command.project_id, "mode": mode,
                "fencing_token": token, "created_by_transition": ctx.command.transition_id,
                "created_by_event": ctx.event_id}
        prof = self.profile_for(d) if self.profile_for is not None else None
        if prof is not None:
            if not isinstance(prof, str) or not prof:
                raise Conflict(f"no execution profile for task {task.entity_id} (fail closed)")
            data["profile"] = prof
        if restart_of:
            data["restart_of"] = restart_of
            data["checkpoint_seq"] = checkpoint_seq if checkpoint_seq is not None else 0     # K5: RESTART needs both
        if self.runtime_for is not None:
            rt = thaw(self.runtime_for(d))
            if not isinstance(rt, dict) or not isinstance(rt.get("name"), str) or not rt["name"]:
                raise Conflict(f"no runtime negotiates locally for task {task.entity_id} (fail closed)")
            data["runtime"] = rt
        if self.policy_bundle_of is not None:
            b = thaw(self.policy_bundle_of())
            if not isinstance(b, dict) or not isinstance(b.get("version"), str) or not b["version"] \
                    or not isinstance(b.get("digest"), str) or not b["digest"].startswith("sha256:"):
                raise Conflict(f"no verified policy bundle in force: no run for task {task.entity_id} (fail closed)")
            data["policy_bundle"] = {"version": b["version"], "digest": b["digest"]}
        ctx.put_entity("execution_run", run_id, "REQUESTED", data, 0)
        return run_id

    def create_or_resume(self, ctx: EffectContext) -> None:
        task = self._task(ctx)
        d = thaw(task.data)
        token = d.get("lease_token")
        if not isinstance(token, int) or isinstance(token, bool):
            raise Conflict("run.create_or_resume needs the lease granted in the same transaction (lease.grant first)")
        cur_id = d.get("current_run_id")
        cur = ctx.view.projection("execution_run", cur_id) if isinstance(cur_id, str) else None
        if cur is not None and cur.state not in RUN_TERMINAL and cur.state != "SUSPENDED":
            raise Conflict(f"task {task.entity_id} still has a live run {cur_id} ({cur.state})")
        if cur is not None and cur.state == "SUSPENDED" and resumable(cur.data):
            ctx.put_entity("execution_run", cur.entity_id, cur.state,
                           {**thaw(cur.data), "fencing_token": token, "mode": "RESUME"}, cur.version)
            return                                       # R06 couples and moves it to RESUMING in this transaction
        # FR-SM-11 / K1 (mid-phase review A01): a run that ended EXPIRED, FAILED or SUPERSEDED, or a SUSPENDED one
        # that cannot be resumed (R08 supersedes it in this transaction), is never resumed: the next run RESTARTs
        # from its last checkpoint with restart_of set. REJECTED (refused in negotiation: nothing ran), CANCELLED
        # and COMPLETED (a repair attempt after verification) leave nothing to restart from: a fresh START.
        restart_of = cur.entity_id if cur is not None and cur.state in RESTART_FROM else None
        seq = _checkpoint_seq(cur) if restart_of else None
        good = _last_good_after_regression(ctx.view, task)
        if good is not None:
            # FR-VR-09 (LLD C03.5 REGRESSION: restore last-good, block dependants, repair): the repair run restarts
            # from the task's last checkpoint whose evidence was all PASS (record:last_good, tagged at T12; CR-0026
            # addendum: without one, the start checkpoint on its dependency's verified tree), never from the
            # regressed work. Its dependants stay unleasable until it succeeds again.
            restart_of, seq = good
        run_id = self._new_run(ctx, task, token=token, mode="RESTART" if restart_of else "START",
                               restart_of=restart_of, checkpoint_seq=seq)
        ctx.patch(current_run_id=run_id)

    def create_restart(self, ctx: EffectContext) -> None:
        if ctx.machine != "execution_run":
            raise Conflict(f"run.create_restart applies to a run, not a {ctx.machine}")
        old = ctx.view.projection("execution_run", ctx.entity_id)
        task_id = old.data.get("task_id")
        task = ctx.view.projection("task", task_id) if isinstance(task_id, str) else None
        if task is None or task.data.get("current_run_id") != old.entity_id:
            raise Conflict(f"run {old.entity_id} is not its task's current run: no restart")
        run_id = self._new_run(ctx, task, token=task.data.get("lease_token"), mode="RESTART",
                               restart_of=old.entity_id, checkpoint_seq=_checkpoint_seq(old))
        ctx.put_entity("task", task.entity_id, task.state, {**thaw(task.data), "current_run_id": run_id},
                       task.version)

    # ------------------------------------------------------------------------------------------------ attempts
    def attempt_increment(self, ctx: EffectContext) -> None:
        d = thaw(self._task(ctx).data)
        ctx.patch(attempt=int(d.get("attempt", 0)) + 1, retry_backoff=None)     # the scheduler's backoff is spent

    def attempt_reset(self, ctx: EffectContext) -> None:
        self._task(ctx)
        # SW3-03: a reopened task may be negotiated with every runtime again (T21 would end it at once otherwise)
        patch: dict[str, Any] = {"attempt": 0, "lease_expiries": 0, "retry_backoff": None, "rejected_runtimes": []}
        # P0C-03: the limits the owner stated for the reopened task (K4 task-reopen), checked in this transaction
        patch |= reopened_limits(ctx.view, self._task(ctx), thaw(ctx.command.payload or {}))
        # SW3-07: the new attempt budget starts its other bounds again too. Before, the defect report cap and the UNKNOWN
        # diagnoses counted over the task's whole life, so a task reopened after its cap had no report, no T10 and no ask
        # left. The ended generation is kept as history, never counted again.
        defects = thaw(self._task(ctx).data.get("defect_reports")) or {}
        if defects.get("count") or defects.get("cap_reached_at"):
            earlier = defects.pop("earlier", [])
            patch["defect_reports"] = {"count": 0, "reports": [], "earlier": [*earlier, defects]}
        if self._task(ctx).data.get("unknown_diagnoses"):
            patch["unknown_diagnoses"] = 0
            # a second consecutive UNKNOWN escalates: the ended generation's is not the first of this one. Any other
            # diagnosis stays (a held regression is restored from it before the next lease)
            diag = (thaw(self._task(ctx).data.get("current_diagnosis")) or {}).get("result") or {}
            if diag.get("recovery_class") == "UNKNOWN":
                patch["current_diagnosis"] = None
        ctx.patch(**patch)

    # ------------------------------------------------------------------------------------------------ dependants
    def dependants_block(self, ctx: EffectContext) -> None:
        task = self._task(ctx)
        pid = task.data.get("project_id") or ctx.command.project_id
        tasks = [t for t in ctx.view.projections("task") if t.data.get("project_id") == pid]
        by_dep: dict[str, list] = {}
        for t in tasks:
            for dep in t.data.get("depends_on") or ():
                by_dep.setdefault(dep, []).append(t)
        seen, frontier = {task.entity_id}, [task.entity_id]
        while frontier:
            nxt = []
            for dep in frontier:
                for t in sorted(by_dep.get(dep, ()), key=lambda x: x.entity_id):
                    if t.entity_id in seen:
                        continue
                    seen.add(t.entity_id)
                    nxt.append(t.entity_id)
                    if t.state in BLOCKABLE:
                        cur = ctx.view.projection("task", t.entity_id)
                        blocked = sorted(set(cur.data.get("blocked_by") or ()) | {task.entity_id})
                        ctx.put_entity("task", t.entity_id, "BLOCKED", {**thaw(cur.data), "blocked_by": blocked},
                                       cur.version)
            frontier = nxt

    # ------------------------------------------------------------------------------------------------ runtimes
    def exclude_if_rejected(self, ctx: EffectContext) -> None:
        d = thaw(self._task(ctx).data)
        run_id = d.get("current_run_id")
        run = ctx.view.projection("execution_run", run_id) if isinstance(run_id, str) else None
        if run is None or run.state != "REJECTED":
            return                                       # T05 for a lease that expired before negotiation ended
        name = (thaw(run.data).get("runtime") or {}).get("name")
        if not isinstance(name, str) or not name:
            raise Conflict(f"rejected run {run_id} names no runtime: cannot exclude it (fail closed)")
        rejected = list(d.get("rejected_runtimes") or [])
        if name not in rejected:
            ctx.patch(rejected_runtimes=rejected + [name])

    # ------------------------------------------------------------------------------------------------ guards
    @staticmethod
    def resume_supported(ctx: GuardContext):
        return resumable(ctx.entity.data), "runtime cannot resume (needs resume=session and an adapter_resume_token)"

    @staticmethod
    def resume_not_supported(ctx: GuardContext):
        return (not resumable(ctx.entity.data)), "runtime can resume"

    @staticmethod
    def attempts_remaining(ctx: GuardContext):
        d = ctx.entity.data
        n, cap = int(d.get("attempt", 0)), int(d.get("max_attempts", MAX_ATTEMPTS))
        return n < cap, f"attempts exhausted ({n} of {cap})"

    @staticmethod
    def suspended_from(ctx: GuardContext):
        return ctx.entity.data.get("suspended_from") == ctx.arg, f"suspended from {ctx.entity.data.get('suspended_from')}"

    @staticmethod
    def run_cancelled(ctx: GuardContext):
        """T19 (mid-phase review A02; K2 guard: "run reached CANCELLED (adapter confirmed, or cancel timeout passed
        with lease and credentials revoked and sandbox destroyed); for VERIFYING the verification job was stopped").

        * LEASED / RUNNING: the run is CANCELLED (R11 applied first, from the adapter's confirmation or the
          cancel-timeout path), or it never started (REQUESTED / NEGOTIATING: R16 couples in the same transaction).
          A run still CANCELLING is NOT confirmed and is refused; any other run state belongs to another path.
        * VERIFYING: the COMPLETED run stays (INV-01..06), and the verification controller must have recorded that
          it stopped the verification job of THIS run (`verification_stop` {by, run_id, stopped_at}); the
          composition's obligation guards then refuse any later result for that run (no late T12/T13).
          Checkpoint 30: the field alone is no proof (trust anchor below: the committed event that last changed the
          field is the controller's own, for the current run).
        """
        d = ctx.entity.data
        run_id = d.get("current_run_id")
        run = ctx.view.projection("execution_run", run_id) if isinstance(run_id, str) else None
        if ctx.entity.state == "VERIFYING":
            stop = d.get("verification_stop")
            if not isinstance(stop, Mapping) or stop.get("by") != VERIFICATION_CONTROLLER:
                return False, "verification job not stopped by the verification controller"
            if not isinstance(run_id, str) or stop.get("run_id") != run_id:
                return False, f"verification stop is for run {stop.get('run_id')}, not the current run {run_id}"
            # checkpoint 30 (E02/E04): the field alone is no proof. Trust anchor: the committed events of the task,
            # read through the guard's view (ReadView.field_writer over record_provenance: own hash, payload digest
            # and the next event's link); the event that last CHANGED the field must be the controller's identity
            # (only VerificationController.stop writes it, once it observed the job end) and the projection must hold
            # exactly what that event recorded. Another writer's insertion, alteration or byte-for-byte restore, a
            # value an unrelated controller write merely carried forward, the controller's stop of another run, a
            # rewritten event and a projection written around the engine are refused; so is a view that cannot show
            # the provenance (fail closed).
            writer = getattr(ctx.view, "field_writer", None)
            if writer is None:
                return False, "the guard's view shows no provenance of the verification stop (fail closed)"
            try:
                _, actor = writer("task", ctx.entity.entity_id, "verification_stop")
            except Exception as e:  # noqa: BLE001 - a stop whose events cannot be trusted is no stop (fail closed)
                return False, (f"verification stop of run {run_id} refused: the task's events are not trusted "
                               f"({type(e).__name__}: {getattr(e, 'detail', e)}) (fail closed)")
            if actor != {"id": VERIFICATION_CONTROLLER, "kind": "service"}:
                return False, (f"verification stop of run {run_id} was written by {actor}, not by the verification "
                               "controller (fail closed)")
            return True, "verification job stopped (the verification controller's own record of the current run)"
        if run is None:
            return True, "no run was issued"
        if run.state in ("CANCELLED", "REQUESTED", "NEGOTIATING"):
            return True, f"run {run.state}"
        return False, f"run {run.state}: cancellation not confirmed"

    @staticmethod
    def _class_in(kind: str, classes: frozenset):
        """TRIGGER_FACT guards: the failure class the trigger reported (command guard inputs). T13 (repairable, the
        only transition from VERIFYING among them that a verification result fires) is also refused once the task's
        verification is closed (checkpoint 30: `verification_closed`, no late T13 after a stop or the owner's cancel)."""
        def guard(ctx: GuardContext):
            if kind == "repairable" and ctx.entity.state == "VERIFYING":
                why = verification_closed(thaw(ctx.entity.data))
                if why:
                    return False, why
            fc = (ctx.command.guard_inputs or {}).get("failure_class")
            return fc in classes, f"failure class {fc!r} is not {kind}"
        return guard


__all__ = ["VERIFICATION_CONTROLLER_ACTOR", "verification_closed", "verification_stop_problem", "BLOCKABLE", "K5_REPAIRABLE", "K5_RETRYABLE", "K5_TERMINAL", "MAX_ATTEMPTS", "NOT_ON_R13", "REPAIRABLE", "RETRYABLE", "RUN_TERMINAL", "TERMINAL", "TaskRunEffects", "resumable"]


# --------------------------------------------------------------------------------------------- approval binds (A03)
# What a task-scoped approval (ESCALATION, ASK, suspension resolution) is bound to (mid-phase review A03). The task's
# version is NOT bound: effects of the escalating transition itself (lease.revoke after escalation.create at T10,
# lease.release before it at T07) change it inside the same transaction. Everything bound below is fixed by then.
TASK_BASIS_KEYS = ("project_id", "kind", "role", "objective", "requirement_refs", "acceptance_criteria_refs",
                   "component_refs", "interface_refs", "depends_on", "authorization_basis", "assurance_type",
                   "completion_check", "required_policies", "data_class", "risk_class", "budget",
                   "experiment_budget", "nversion_group", "created_by", "digest")
TASK_FAILURE_KEYS = ("last_failure", "last_failure_class", "rejected_runtimes")


def task_binding(data: Mapping) -> dict:
    """The bound facts of a task: the escalation generation the engine stamps before escalation.create runs, the
    immutable task basis, the failure evidence that led here and the attempt budget at the time."""
    d = thaw(data)
    return {"escalation": d.get("escalation"),
            "basis": {k: d.get(k) for k in TASK_BASIS_KEYS},
            "failure": {k: d.get(k) for k in TASK_FAILURE_KEYS},
            "attempt_budget": {"attempt": int(d.get("attempt", 0)),
                               "max_attempts": int(d.get("max_attempts", MAX_ATTEMPTS))}}


def task_binds(view, task_id: str) -> dict | None:
    """B's SubjectBinds provider for subject type task: the requirement versions the task builds on plus one digest
    over task_binding(). A granted approval stays current only for the escalation it was requested for: a later
    escalation (new generation), a new failure, a different attempt budget or a changed basis makes it stale."""
    t = view.projection("task", task_id)
    if t is None:
        return None
    binding = task_binding(t.data)
    binds: dict = {"artifact_digests": [record_digest({"task": task_id, **binding})]}
    refs = [r for r in binding["basis"]["requirement_refs"] or () if isinstance(r, Mapping)
            and isinstance(r.get("id"), str) and isinstance(r.get("version"), int)]
    if refs:
        binds["requirement_versions"] = [{"id": r["id"], "version": r["version"]} for r in refs]
    return binds

