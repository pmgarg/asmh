"""Outbox handlers for the run-lifecycle effects workstream B owns (K2 effect registry, state-machines.yaml):

* `sandbox.create` (R03), `sandbox.destroy` (R08, R10-R15) and `sandbox.pause_or_destroy` (R05: destroyed), owner
  C19.sandbox_manager (S1.5.1);
* `credentials.revoke` (R14), owner C19.broker (S1.5.2, NFR-SE-03).

`SandboxManager(engine, backend)` is the C19 sandbox manager: for a run it derives the execution profile from the
task's role (or the run's `profile`), builds the VM plan with `plan_vm` (exactly the profile's stores, modes,
routes and network class; state directories refused; verification profiles need the verify service's mount-plan
check) and asks the backend to create it; `destroy` asks the backend to tear it down. Each change is a
`record:sandbox` record keyed by the run id (ACTIVE, then DESTROYED), so a redelivered outbox row is a no-op and the
event log shows every sandbox the plane ever asked for. The manager is also the adapter manager's `SandboxPort`
(`destroy(run_id, reason=...)`, workstream C).

`RunCredentials(engine, broker, clock)` serves `credentials.revoke`: run credentials are lease-bound run tokens
(EngineRunLeases), so the handler first requires that no live lease remains for the run (otherwise it raises
Conflict and the dispatcher retries), then tells the broker to refuse every further injection for that run, and
records `record:credential_revocation` for the run. On construction it re-applies every recorded revocation to the
broker, so a restarted control plane keeps refusing runs revoked before a crash. Delivery is at least once; both steps are idempotent.

`sandbox_effects(manager)` / `broker_effects(revoker)` return {effect: (owner, handler)} for
OutboxDispatcher.register.
"""
from __future__ import annotations

import time
from typing import Any, Callable, Mapping, Protocol

from asmh.core.api import Conflict, NotFound, PolicyDenied, thaw
from asmh.security.agent_vm import CONTAINER_ISOLATION_CLASS, ISOLATION_CLASS, IsolationRecorder
from asmh.security.agent_vm import KIND as AGENT_VM_KIND
from asmh.security.identity import EngineRunLeases
from asmh.security.roles import (PRIMARY_INPUT, VERIFICATION_PROFILES, VmPlan, host_path_problems, plan_vm, role_matrix,
                                 workspace_problems)

SANDBOX_OWNER = "C19.sandbox_manager"
CHECKED_PROFILES = frozenset({"research_experiment"})   # launched only through a composed plan check
BROKER_OWNER = "C19.broker"
ACTOR = {"id": "asmh-sandbox-manager", "kind": "service"}
BROKER_ACTOR = {"id": "asmh-secret-broker", "kind": "service"}


class SandboxBackend(Protocol):
    """What actually runs a sandbox (Firecracker on the KVM runner, the container runtime of an adapter)."""

    def host_paths(self, run_id: str, profile: str) -> Mapping[str, str]:
        """Host path per store the profile mounts (exactly those)."""

    def create(self, run_id: str, plan: VmPlan) -> Mapping[str, Any]:
        """Create the sandbox for the plan (idempotent per run id); returns a description for the record."""

    def destroy(self, run_id: str, *, reason: str) -> None:
        """Tear the run's sandbox down (idempotent; a missing sandbox is already destroyed)."""


def _run_and_task(engine, run_id: str):
    with engine.store.read() as u:
        run = u.projections.get("execution_run", run_id)
        task_id = None if run is None else run.data.get("task_id")
        task = u.projections.get("task", task_id) if isinstance(task_id, str) else None
        rec = u.projections.get("record:sandbox", run_id)
    if run is None:
        raise NotFound(f"no execution_run {run_id}")
    return run, task, rec


SANDBOX_RECORD_FIELDS = ("run_id", "status", "profile", "network", "identity", "routes", "limits", "stores",
                         "workspace", "backend")


def sandbox_plan(engine: Any, run_id: str) -> dict[str, Any] | None:
    """The run's sandbox record as the manager wrote it (stable reader for the runtime side): {run_id, status
    ACTIVE|DESTROYED, profile, network, identity, routes, limits, stores {store: ro|rw}, backend {...as the backend
    returned it}, version}; None when sandbox.create has not run yet. Callers refuse anything but ACTIVE."""
    with engine.store.read() as u:
        p = u.projections.get("record:sandbox", run_id)
    if p is None:
        return None
    d = thaw(p.data)
    return {**{k: d.get(k) for k in SANDBOX_RECORD_FIELDS}, "version": p.version}


class SandboxManager:
    def __init__(self, engine: Any, backend: SandboxBackend, *, state_dirs: tuple[str, ...] = (),
                 mount_plan_check: Callable[..., Any] | None = None,
                 workspace_of: Callable[[str], "Mapping[str, str] | None"] | None = None,
                 candidate_roots: tuple[str, ...] = (),
                 profile_checks: "Mapping[str, Callable[[str, str | None, VmPlan], list[str]]] | None" = None):
        """`workspace_of(run_id)` -> the run's K1 start-request workspace {ref, mode} (None: the run has none).
        With it every run's workspace is checked against its profile (CR-0014: the sandbox enforces the reference and
        mode independently of the runtime adapter); without it no research / test_author / trace_discovery /
        semantic_judge run is created, and the other profiles keep their trust-zone mounts and modes only.
        `candidate_roots`: host directories holding candidate code,
        builder output or protected suites, never reachable by the candidate-isolated profiles (SR-15).
        `profile_checks`: {profile: check(run_id, task_id, plan) -> problems}, run on the exact plan before the backend
        is asked to create it; a profile in CHECKED_PROFILES (research_experiment, C09 G03) is refused when no check
        for it is composed."""
        self.engine, self.backend = engine, backend
        self.state_dirs, self.mount_plan_check = tuple(state_dirs), mount_plan_check
        self.workspace_of, self.candidate_roots = workspace_of, tuple(candidate_roots)
        self.profile_checks = dict(profile_checks or {})

    def profile_of(self, run, task) -> str:
        d = thaw(run.data)
        prof = d.get("profile") or (None if task is None else thaw(task.data).get("role"))
        row = role_matrix().get(prof) if isinstance(prof, str) else None
        if row is None or row.get("zone") != "Z4":
            raise PolicyDenied(f"run {run.entity_id}: no Z4 execution profile for role {prof!r} (fail closed)")
        return prof

    def plan_of(self, run_id: str) -> dict[str, Any] | None:
        return sandbox_plan(self.engine, run_id)

    def create(self, run_id: str) -> None:
        run, task, rec = _run_and_task(self.engine, run_id)
        if rec is not None:
            return                                         # already created (or destroyed): redelivery is a no-op
        prof = self.profile_of(run, task)
        assurance = None if task is None else thaw(task.data).get("assurance_type")
        if prof in VERIFICATION_PROFILES and self.mount_plan_check is None:
            raise PolicyDenied(f"profile {prof} needs the verify service's mount-plan check (fail closed)")
        ws = None if self.workspace_of is None else self.workspace_of(run_id)
        if self.workspace_of is None and prof in PRIMARY_INPUT:
            raise PolicyDenied(f"run {run_id}: profile {prof} names its input store as K1 workspace and no workspace "
                               "check is composed (CR-0014, fail closed)")
        bad = [] if self.workspace_of is None else workspace_problems(prof, None if ws is None else thaw(ws))
        host_paths = dict(self.backend.host_paths(run_id, prof))
        bad += host_path_problems(prof, host_paths, self.candidate_roots)
        if bad:
            raise PolicyDenied(f"run {run_id}: sandbox refused for profile {prof}: {bad}")
        plan = plan_vm(prof, host_paths, state_dirs=self.state_dirs,
                       mount_plan_check=self.mount_plan_check, assurance_type=assurance)
        check = self.profile_checks.get(prof)
        if check is None and prof in CHECKED_PROFILES:
            raise PolicyDenied(f"run {run_id}: profile {prof} needs its plan check composed (fail closed)")
        if check is not None:
            bad = list(check(run_id, run.data.get("task_id"), plan))
            if bad:
                raise PolicyDenied(f"run {run_id}: sandbox plan refused for profile {prof}: {bad}")
        info = thaw(self.backend.create(run_id, plan))
        self.engine.put_record("sandbox", run_id, {
            "run_id": run_id, "status": "ACTIVE", "profile": prof, "network": plan.network,
            "identity": plan.identity, "routes": list(plan.routes), "limits": dict(plan.limits),
            "stores": {d["drive_id"]: "ro" if d["is_read_only"] else "rw" for d in plan.drives},
            **({"workspace": dict(thaw(ws))} if ws is not None else {}), "backend": info},
            project_id=run.data.get("project_id"), actor=ACTOR, idempotency_key=f"create:{run_id}")
        if info.get("isolation_class") == CONTAINER_ISOLATION_CLASS:
            # CP15-01: a container sandbox is recorded as what it is, so no resolver can mistake it for a microVM.
            prev, _ver = IsolationRecorder(self.engine).current(run_id)
            if prev is None:
                IsolationRecorder(self.engine).write(run_id, {
                    "status": "CONTAINER", "isolation_class": CONTAINER_ISOLATION_CLASS,
                    "executor": str(info.get("kind") or "container"), "profile": prof})
        elif info.get("kind") == AGENT_VM_KIND and info.get("isolation_class") != ISOLATION_CLASS:
            raise PolicyDenied(f"run {run_id}: microVM backend description without isolation class (fail closed)")

    def destroy(self, run_id: str, *, reason: str) -> None:
        run, _task, rec = _run_and_task(self.engine, run_id)
        if rec is not None and rec.data.get("status") == "DESTROYED":
            return
        self.backend.destroy(run_id, reason=reason)
        data = {**(thaw(rec.data) if rec is not None else {"run_id": run_id}), "status": "DESTROYED",
                "destroy_reason": reason}
        self.engine.put_record("sandbox", run_id, data, project_id=run.data.get("project_id"), actor=ACTOR,
                               idempotency_key=f"destroy:{run_id}", expected_version=0 if rec is None else rec.version)


class RunCredentials:
    def __init__(self, engine: Any, broker: Any, *, clock: Callable[[], float] = time.time):
        self.engine, self.broker, self.clock = engine, broker, clock
        self.leases = EngineRunLeases(engine)
        self.restored = self.restore()

    def restore(self) -> int:
        """Re-apply every durable revocation to the broker (startup after a crash: the broker's own set is in
        memory). Returns how many runs were re-revoked."""
        with self.engine.store.read() as u:
            runs = [p.entity_id for p in u.projections.list("record:credential_revocation")]
        for run_id in runs:
            self.broker.revoke_run(run_id)
        return len(runs)

    def revoke(self, run_id: str, *, reason: str) -> None:
        with self.engine.store.read() as u:
            run = u.projections.get("execution_run", run_id)
            rec = u.projections.get("record:credential_revocation", run_id)
        if run is None:
            raise NotFound(f"no execution_run {run_id}")
        lease = self.leases.lease(run_id)
        if lease is not None and lease[1] > self.clock():
            raise Conflict(f"run {run_id} still holds a live lease: credentials are revoked only after it ends",
                           run_id=run_id)
        self.broker.revoke_run(run_id)                     # idempotent: the broker refuses this run from now on
        if rec is None:
            self.engine.put_record("credential_revocation", run_id, {"run_id": run_id, "reason": reason,
                                                                     "revoked_at": self.clock()},
                                   project_id=run.data.get("project_id"), actor=BROKER_ACTOR,
                                   idempotency_key=f"revoke:{run_id}")


def _reason(item) -> str:
    a = thaw(item.args)
    return f"{a.get('machine')}.{a.get('transition_id')}"


def sandbox_effects(manager: SandboxManager) -> dict[str, tuple[str, Callable]]:
    """`sandbox.pause_or_destroy` (R05, the run suspended with its task by T07: budget, consultation, loop, rejection
    limit) destroys the sandbox: no phase 1 adapter resumes a session (K1 declaration resume "none"), so a suspended
    run is only ever superseded by a RESTART run from its checkpoint (R08, whose own sandbox.destroy then finds it
    gone). Before checkpoint 26 (CP25-04) no handler served it, so the row stayed unowned and a suspended run's
    sandbox kept running."""
    def destroy(item):
        manager.destroy(item.args["entity_id"], reason=_reason(item))
    return {"sandbox.create": (SANDBOX_OWNER, lambda item: manager.create(item.args["entity_id"])),
            "sandbox.destroy": (SANDBOX_OWNER, destroy),
            "sandbox.pause_or_destroy": (SANDBOX_OWNER, destroy)}


def broker_effects(revoker: RunCredentials) -> dict[str, tuple[str, Callable]]:
    return {"credentials.revoke": (BROKER_OWNER, lambda item: revoker.revoke(item.args["entity_id"],
                                                                              reason=_reason(item)))}


__all__ = ["BROKER_OWNER", "RunCredentials", "SANDBOX_OWNER", "SANDBOX_RECORD_FIELDS", "SandboxBackend",
           "SandboxManager", "broker_effects", "sandbox_effects", "sandbox_plan"]
