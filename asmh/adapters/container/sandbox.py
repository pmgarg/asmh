"""Container backend for the C19 sandbox manager (S1.6.4 with B's S1.5.1; K2 effects sandbox.create / sandbox.destroy;
LLD C19 sandbox manager, C11 adapters; trust-zones.yaml profiles).

Workstream B's `SandboxManager(engine, backend)` owns the policy: it picks the execution profile from the task's role,
builds the VM plan (`plan_vm`: exactly the profile's stores and modes, no state directories, the network class) and
records `record:sandbox` per run. This module is the backend for the container runtimes (ContainerAdapter, PiAdapter):

* `host_paths(run_id, profile)`: exactly the profile's stores, as the adapter will mount them: `workspace` -> the
  task's worktree under the adapter's workspace root, `context_bundle` -> the run's bundle file; a research
  experiment's scratch workspace, product snapshot and datasets (`experiment_paths`). A profile naming any
  other store is refused (the container adapter cannot mount it, fail closed);
* `create(run_id, plan)`: checks that the adapter can enforce the plan (container network `none` enforces every
  network class: no interface at all, the run reaches the control plane and the model only through its two Unix
  sockets; any other container network enforces only `none`), and returns the description stored in the record:
  `{kind, adapter_digest, paths, network_enforced}`. The container itself is created by runtime.start, because R03
  queues sandbox.create and runtime.start as separate outbox rows with no order between them;
* `destroy(run_id, reason)`: removes the run's container.

The adapter's start then consumes the plan (`ContainerAdapter(sandbox_plan=...)`, normally reading `record:sandbox`):
no record yet -> SandboxNotReady (a Conflict: the dispatcher retries runtime.start); a destroyed record, or mounts that
differ from the plan's stores, modes or paths -> the start is refused. So no container runs outside a recorded plan,
after a crash too (the record is durable).
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import Conflict, PolicyDenied

MOUNTABLE = ("workspace", "context_bundle", "assurance_inputs")
CONTAINER_KIND = "container"


class SandboxNotReady(Conflict):
    """runtime.start arrived before sandbox.create recorded the run's plan: retried by the outbox dispatcher."""


class ContainerSandboxBackend:
    def __init__(self, adapter: Any, *, workspace_ref_of: Callable[[str], str]):
        if getattr(adapter, "isolation", "container") != "container":     # CP15-01: never a microVM adapter's backend
            raise PolicyDenied(f"ContainerSandboxBackend cannot back a {adapter.isolation!r} runtime")
        self.adapter, self.workspace_ref_of = adapter, workspace_ref_of

    def host_paths(self, run_id: str, profile: str) -> Mapping[str, str]:
        from asmh.security.api import role_matrix
        row = role_matrix().get(profile)
        if row is None:
            raise PolicyDenied(f"unknown execution profile {profile!r}")
        stores = sorted(s for s, mode in row["stores"].items() if mode != "none")
        if "scratch_workspace" in stores and hasattr(self.adapter, "experiment_paths"):
            return {**self.adapter.experiment_paths(run_id=run_id),
                    "context_bundle": str(self.adapter.store_dir("context_bundle", run_id))}
        other = sorted(set(stores) - set(MOUNTABLE))
        if other:
            raise PolicyDenied(f"profile {profile}: the container adapter cannot mount {other} (fail closed)")
        if "workspace" in stores:
            paths = {"workspace": str(self.adapter.workspace(self.workspace_ref_of(run_id))),
                     "context_bundle": str(self.adapter.bundle_path(run_id))}
        else:                                       # CR-0014: the profile's own input store is its working directory
            paths = {s: str(self.adapter.store_dir(s, run_id)) for s in stores}
        return {s: paths[s] for s in stores}

    def create(self, run_id: str, plan: Any) -> Mapping[str, Any]:
        enforced = self.adapter.network
        if enforced != "none" and plan.network != "none":
            raise PolicyDenied(f"container network {enforced!r} cannot enforce network class {plan.network!r}")
        paths = {d["drive_id"]: d["path_on_host"] for d in plan.drives}
        want = self.host_paths(run_id, plan.role)
        if paths != dict(want):
            raise PolicyDenied("the plan's drives are not the paths this adapter mounts for the run")
        return {"kind": CONTAINER_KIND, "adapter_digest": self.adapter.declare()["adapter"]["digest"],
                "paths": paths, "network_enforced": enforced,
                # CP15-01: said explicitly, so an evaluation resolver refuses it rather than by absence
                "isolation_class": "CONTAINER_NOT_MICROVM"}

    def destroy(self, run_id: str, *, reason: str) -> None:
        self.adapter.destroy(run_id, reason=reason)


def plan_mount_problems(record: Mapping[str, Any] | None, mounts: Mapping[str, tuple[str, str]], *,
                        network: str, kind: str = CONTAINER_KIND) -> list[str]:
    """Problems between the run's recorded sandbox plan (asmh.security.api sandbox_plan) and the container the adapter
    is about to create: its mounts ({store: (host_path, mode)}) and its container network. Empty means it may
    start. Fail closed both ways: the network the backend enforced must be the adapter's network now, and it must be
    `none` or exactly the plan's class."""
    if record is None:
        raise SandboxNotReady("no sandbox plan recorded for the run yet (sandbox.create pending)")
    if record.get("status") != "ACTIVE":
        return [f"sandbox is {record.get('status')}: no container may start for this run"]
    backend = record.get("backend") or {}
    if backend.get("kind") != kind:          # CP15-01: a microVM runtime never starts on a container plan, nor back
        return [f"the run's sandbox was planned for a {backend.get('kind')!r} backend, not {kind!r}"]
    stores, paths = dict(record.get("stores") or {}), dict(backend.get("paths") or {})
    out = []
    enforced = backend.get("network_enforced")
    if enforced != network:
        out.append(f"the backend enforced network {enforced!r}, the container would use {network!r}")
    elif enforced != "none" and enforced != record.get("network"):
        out.append(f"network class {record.get('network')!r} is not enforced by container network {enforced!r}")
    for store, (path, mode) in mounts.items():
        if store not in stores:
            out.append(f"{store} is not a store of profile {record.get('profile')}")
        elif stores[store] != mode:
            out.append(f"{store} would be mounted {mode}, the plan says {stores[store]}")
        elif Path(paths.get(store, "")).resolve() != Path(path).resolve():
            out.append(f"{store} would be mounted from another host path than the plan's")
    missing = sorted(set(stores) - set(mounts))
    if missing:
        out.append(f"the plan's stores {missing} would not be mounted")
    return out


__all__ = ["ContainerSandboxBackend", "SandboxNotReady", "plan_mount_problems"]
