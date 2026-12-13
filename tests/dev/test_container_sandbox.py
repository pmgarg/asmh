"""C's container backend for B's C19 sandbox manager (S1.6.4 + S1.5.1): plan checks at create and at start.
The composed path (B's SandboxManager on the outbox, Pi container started only on the recorded plan) is
tests/dev/test_pi_composed.py."""
from __future__ import annotations

from pathlib import Path

import pytest

from asmh.adapters.container.sandbox import ContainerSandboxBackend, SandboxNotReady, plan_mount_problems
from asmh.core.api import Conflict, PolicyDenied
from asmh.security.api import plan_vm


class FakeContainer:
    """Only the attributes the backend reads (paths and network of a real ContainerAdapter)."""

    def __init__(self, root: Path, network="none"):
        self.root, self.network, self.destroyed = root, network, []

    def workspace(self, ref):
        return self.root / ref

    def bundle_path(self, run_id):
        return self.root / "bundles" / f"{run_id}.json"

    def declare(self):
        return {"adapter": {"digest": "sha256:" + "a" * 64}}

    def destroy(self, run_id, *, reason):
        self.destroyed.append((run_id, reason))


def record(backend, run="run_1", role="builder"):
    plan = plan_vm(role, backend.host_paths(run, role))
    info = backend.create(run, plan)
    return {"run_id": run, "status": "ACTIVE", "profile": role, "network": plan.network,
            "stores": {d["drive_id"]: "ro" if d["is_read_only"] else "rw" for d in plan.drives}, "backend": info}


def mounts(c, run="run_1", mode="rw"):
    return {"workspace": (str(c.workspace("wt/1")), mode), "context_bundle": (str(c.bundle_path(run)), "ro")}


def test_builder_plan_matches_the_container_mounts(tmp_path):
    c = FakeContainer(tmp_path)
    b = ContainerSandboxBackend(c, workspace_ref_of=lambda run: "wt/1")
    rec = record(b)
    assert rec["backend"]["network_enforced"] == "none" and rec["network"] == "proxy_only"
    assert plan_mount_problems(rec, mounts(c), network="none") == []
    b.destroy("run_1", reason="R10")
    assert c.destroyed == [("run_1", "R10")]


def test_start_before_the_plan_is_retried_not_refused(tmp_path):
    c = FakeContainer(tmp_path)
    with pytest.raises(SandboxNotReady) as e:
        plan_mount_problems(None, mounts(c), network="none")
    assert isinstance(e.value, Conflict)                    # the dispatcher retries runtime.start


@pytest.mark.parametrize("change,needle", [
    (lambda r, m: r.update(status="DESTROYED"), "DESTROYED"),
    (lambda r, m: m.update(workspace=(m["workspace"][0], "ro")), "plan says rw"),
    (lambda r, m: m.update(workspace=("/elsewhere", "rw")), "another host path"),
    (lambda r, m: m.pop("context_bundle"), "would not be mounted"),
    (lambda r, m: m.update(evidence_store=("/x", "ro")), "not a store of profile"),
    (lambda r, m: r["backend"].update(kind="microvm"), "container backend"),
    (lambda r, m: r["backend"].update(network_enforced="bridge"), "would use 'none'"),
])
def test_any_difference_from_the_plan_refuses_the_start(tmp_path, change, needle):
    c = FakeContainer(tmp_path)
    rec, m = record(ContainerSandboxBackend(c, workspace_ref_of=lambda run: "wt/1")), mounts(c)
    change(rec, m)
    problems = plan_mount_problems(rec, m, network="none")
    assert problems and any(needle in p for p in problems), problems


def test_a_planner_plan_mounts_the_workspace_read_only(tmp_path):
    c = FakeContainer(tmp_path)
    rec = record(ContainerSandboxBackend(c, workspace_ref_of=lambda run: "wt/1"), role="planner")
    assert plan_mount_problems(rec, mounts(c, mode="ro"), network="none") == []
    assert plan_mount_problems(rec, mounts(c, mode="rw"), network="none")


def test_profiles_the_container_cannot_mount_or_enforce_are_refused(tmp_path):
    c = FakeContainer(tmp_path)
    b = ContainerSandboxBackend(c, workspace_ref_of=lambda run: "wt/1")
    with pytest.raises(PolicyDenied, match="cannot mount"):
        b.host_paths("run_1", "research_experiment")       # scratch_workspace, product_snapshot, dataset_registry
    bridged = ContainerSandboxBackend(FakeContainer(tmp_path, network="bridge"), workspace_ref_of=lambda run: "wt/1")
    with pytest.raises(PolicyDenied, match="cannot enforce"):
        bridged.create("run_1", plan_vm("builder", bridged.host_paths("run_1", "builder")))
