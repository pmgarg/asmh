"""Public interface of C03 (LLD-C03).

Implemented so far: the lease manager with fencing tokens, heartbeats and reaper (S1.2.2; LLD C03.3, C03.11) and the
scheduler with dependency, approval, authorisation (AUTH-1..4), kind-per-project-state, hold, intent and one-writer
guards (S1.2.3, S1.2.7; LLD C03.1, C03.2); the project lifecycle predicates, planning-task and cancel-all effects and
the hold attribute (S1.2.8); the task and run machines' scheduler-owned in-transaction effects (run creation, resume
or restart, attempts, blocking dependants, runtime exclusion) and the run resume guards (S1.2.1); maintenance slots for periodic jobs (MaintenanceJobs: expiry, restore drill); the scheduler's recovery pass with
retry backoff (S1.2.1); the replanner's invalidation fan-out (S1.2.5); the project capability register and convergence stall rule
(S1.2.10); the recovery manager (S1.3.2; LLD C02.7).
Implementation status is tracked per story in governance/implementation-ledger.json.
"""
from asmh.sched.admission import (MAX_OBJECTIVES, PLANNING_MEMBERS, PlannerAdmission, Rejected, body_problems,
                                  kahn_acyclic, split_planning_proposal)
from asmh.sched.maintenance import MaintenanceJobs
from asmh.sched.owner_operations import OwnerOperations
from asmh.sched.leases import EXPIRY_LIMIT, HEARTBEAT, LEASE_TTL, LeaseManager, LeaseView, lease_of
from asmh.sched.phase2_adaptation import kept_criteria, shown as adaptation_shown  # noqa: F401
from asmh.sched.project import CONTROL_PLANE, ProjectLifecycle, approved_requirement_refs, fire_project, is_control_plane_task  # noqa: F401
from asmh.sched.task_effects import TaskRunEffects, resumable, task_binding, task_binds
from asmh.sched.recovery import RTO_LIMIT_S, RecoveryManager, RecoveryOutcome
from asmh.sched.cancellation import CANCEL_TIMEOUT_S, CancellationController
from asmh.sched.design_stage import (RESEARCH_PLAN, TASK_ENDED, adr_refusal, approved_criteria, compilation_of, current_design_record,
                                     derive_coverage, spec_denial, spec_review_failure)
from asmh.sched.budget import BUDGET_EXHAUSTED, FIRST_CALL_FLOOR, BudgetControl, budget_reserved
from asmh.sched.proposals import too_long
from asmh.sched.triggers import left_behind
from asmh.sched.turns import SANDBOX_WORKER, LockOrderViolation, sandbox_worker, vacuity_run
from asmh.sched.waits import maintenance_questions, wait_question
from asmh.sched.convergence import HOLD_REASON, ProjectCapabilities, convergence, derive_status
from asmh.sched.replanner import DEPENDENCY_TYPES, Replanner, task_dependencies
from asmh.sched.scheduler import (BACKOFF_BASE_S, BACKOFF_CAP_S, Scheduler, backoff_cap, SchedulerGuards, VERIFICATION_CONTROLLER, allowed_task_kinds,
                                  criterion_requirement, critical_path, task_kinds)

__all__ = ["too_long", "left_behind", "maintenance_questions", "wait_question", "SANDBOX_WORKER", "LockOrderViolation", "sandbox_worker", "vacuity_run", "spec_denial", "spec_review_failure", "CANCEL_TIMEOUT_S", "CancellationController", "EXPIRY_LIMIT", "HEARTBEAT", "LEASE_TTL", "LeaseManager", "LeaseView", "lease_of", "Scheduler",
           "SchedulerGuards", "VERIFICATION_CONTROLLER", "allowed_task_kinds", "critical_path", "task_kinds",
           "CONTROL_PLANE", "ProjectLifecycle", "approved_requirement_refs", "fire_project", "criterion_requirement",
           "MAX_OBJECTIVES", "PLANNING_MEMBERS", "PlannerAdmission", "Rejected", "body_problems", "kahn_acyclic",
           "split_planning_proposal", "MaintenanceJobs", "TaskRunEffects", "resumable",
           "task_binding", "task_binds",
           "DEPENDENCY_TYPES", "Replanner", "task_dependencies", "BACKOFF_BASE_S", "BACKOFF_CAP_S", "backoff_cap",
           "HOLD_REASON", "ProjectCapabilities", "convergence", "derive_status",
           "BUDGET_EXHAUSTED", "FIRST_CALL_FLOOR", "BudgetControl", "budget_reserved",
           "RTO_LIMIT_S", "RecoveryManager", "RecoveryOutcome",
           "RESEARCH_PLAN", "TASK_ENDED", "approved_criteria", "compilation_of", "current_design_record", "derive_coverage"]


def currency_problem(cp, plane):
    """Checkpoint 23 full review Fverify-03: why the control plane's currency readers of the plane's project are not the
    plane's env-bound readers (None: they are); asmh.sched.integration.plane.currency_problem."""
    from asmh.sched.integration.plane import currency_problem as _problem
    return _problem(cp, plane)


__all__ += ["currency_problem"]


def latest_verified_baseline(engine, project_id):
    """The project's most recent verified merged increment (asmh.sched.integration.controller), or None."""
    from asmh.sched.integration.controller import latest_verified_baseline as _latest
    return _latest(engine, project_id)


def verification_plane(cp, project_id, **ports):
    """CP19-07: the production composition of the verification and integration plane of one project
    (asmh.sched.integration.plane.verification_plane; the deployment root composes it, asmh.evals.deployment)."""
    from asmh.sched.integration.plane import verification_plane as _plane
    return _plane(cp, project_id, **ports)


def control_plane(store, directory, clock, **ports):
    """A ControlPlane (asmh.sched.composition), for the start of a deployment (asmh.evals.deployment_start)."""
    from asmh.sched.composition import ControlPlane
    return ControlPlane(store, directory, clock, **ports)


def wall_clock():
    """The control plane's clock on the machine's time."""
    from datetime import datetime, timezone
    from asmh.sched.composition import Clock
    return Clock(lambda: datetime.now(timezone.utc))


__all__ += ["latest_verified_baseline", "verification_plane", "control_plane", "wall_clock"]


from asmh.sched.owner_channel import only_written_by, owner_channel, owner_channel_problems  # noqa: E402
__all__ += ["only_written_by", "owner_channel", "owner_channel_problems"]


def data_protection_plane(store, directory, now, protected_root=None):
    """The composition a store's data-protection jobs run on while no trial holds it (SEC-07; asmh.evals.standing_maintenance);
    `now` is a callable returning the time."""
    from asmh.sched.composition import Clock, ControlPlane
    return ControlPlane(store, directory, Clock(now), protected_root=protected_root)


__all__ += ["data_protection_plane"]


def restored_tree_problems(clean, cipher):
    """Whether the evidence and the artifacts of a restored backup (its directory `clean`) are there and open (SEC-02, V-UB-06)."""
    from asmh.sched.composition import restored_tree_problems as _problems
    return _problems(clean, cipher)


__all__ += ["restored_tree_problems"]
