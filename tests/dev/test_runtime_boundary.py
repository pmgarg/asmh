"""Checkpoint 15 (C): the runtime's qualification and isolation are enforced by the plane's own execution boundary,
not only by the trial harness.

* C1: RuntimeCatalogue(qualification_of=) never offers an unqualified runtime, so T03 (runtime_negotiable) and R01
  (RunLauncher, also for a run whose runtime was chosen earlier) refuse it, and the adapter manager's runtime.start
  refuses it even when R01 was fired by someone else: the adapter is never called.
* CP15-01: the adapter's sandbox launcher is a seam (container CLI or B's microVM launcher, KIND); a run whose C19
  plan was made for the other kind of backend never starts; an evaluation PiTrial refuses a container runtime and
  ContainerSandboxBackend."""
from __future__ import annotations

import pytest

from asmh.adapters.container import compat
from asmh.adapters.container.sandbox import ContainerSandboxBackend, plan_mount_problems
from asmh.core.api import PolicyDenied, PreconditionFailed, thaw
from tests.dev.test_integration_flow import to_implementation
from tests.dev.test_runflow import plat  # noqa: F401 (fixture)
from tests.dev.k5_fixtures import k5_project


def _requested(p):
    _, impl = to_implementation(p)
    p.tick()
    t = p.proj("task", impl)
    return impl, t.data.get("current_run_id"), t


def test_an_unqualified_runtime_is_never_selected_so_t03_holds_the_task(plat):
    from tests.dev.test_integration_flow import PROJECT_BUDGET, SVC, fire_project
    from asmh.core.api import new_id
    plat.catalogue.qualification_of = lambda decl: "not qualified in this composition"
    sel = plat.catalogue.select({"required_policies": ["cancel"]})
    assert sel.runtime is None and "not qualified" in sel.reason
    plat.prj = new_id("prj")
    plat.eng.create("project", plat.prj, project_id=plat.prj, actor=SVC, idempotency_key="c",
                    data=k5_project(**{"project_id": plat.prj, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                          "budget": PROJECT_BUDGET}))
    fire_project(plat.eng, plat.prj, "P01", actor=SVC, key="p01")
    plat.tick()
    disc = plat.task_of("DISCOVERY")
    assert disc.state == "READY" and not disc.data.get("current_run_id")    # T03 runtime_negotiable refused it
    assert plat.adapter.launches == 0
    plat.catalogue.qualification_of = None                                # qualified: the same tick leases it
    plat.tick()
    assert plat.task_of("DISCOVERY").state == "LEASED"


def test_r01_refuses_a_runtime_chosen_earlier_that_is_no_longer_qualified(plat):
    impl, run, t = _requested(plat)
    assert plat.state("execution_run", run) == "REQUESTED"
    chosen = thaw(plat.proj("execution_run", run).data).get("runtime")
    plat.catalogue.qualification_of = lambda decl: "qualification expired"
    with pytest.raises((PolicyDenied, PreconditionFailed), match="not qualified|qualification expired"):
        plat.launcher.launch(run)
    if chosen:                                         # the run already named its runtime: R01's own re-check
        with pytest.raises(PolicyDenied, match="qualification expired"):
            plat.launcher.launch(run)
    assert plat.launcher.relaunch_requested() == []                     # recovery leaves it REQUESTED
    plat.cp.dispatcher.drain()
    assert plat.state("execution_run", run) == "REQUESTED" and plat.adapter.launches == 0
    plat.catalogue.qualification_of = None                              # qualified again: it starts
    plat.launcher.launch(run)
    plat.cp.dispatcher.drain()
    assert plat.state("execution_run", run) == "RUNNING" and plat.adapter.launches == 1


def test_the_adapter_manager_never_starts_an_unqualified_runtime_whoever_fired_r01(plat):
    impl, run, t = _requested(plat)
    plat.launcher.launch(run)                                           # R01 committed while still qualified
    plat.manager.qualification_of = lambda adapter: "probe record revoked"
    plat.cp.dispatcher.drain()                                          # runtime.start reaches the manager
    assert plat.adapter.launches == 0                                    # the adapter was never called
    assert plat.state("execution_run", run) == "FAILED"
    with plat.store.read() as u:
        evs = [e for e in u.events.since(0, project_id=plat.prj) if e.subject_id == run]
    assert "not qualified: probe record revoked" in str([thaw(e.payload) for e in evs])


# ------------------------------------------------------------------------------------------------ CP15-01 seam
class FakeVm:
    """Only the launcher interface (B's MicrovmRuntime mirrors compat's)."""
    KIND = "microvm"

    def __init__(self):
        self.started = []

    def name_for(self, rid):
        return f"vm-{rid}"

    def exists(self, name):
        return False

    def start_detached(self, name, image, argv, flags):
        self.started.append(name)
        return True, ""

    def running(self, name):
        return False

    def stop(self, name, t):
        pass

    def remove(self, name):
        pass

    def run_once(self, image, argv, flags, timeout_s):
        return 0, ""


class NotIsolated(FakeVm):
    KIND = "process"


def _trial(tmp_path, **kw):
    from asmh.adapters.api import PiTrial
    from tests.dev.test_pi_adapter import PROFILE
    return PiTrial(root=tmp_path / "t", model_profiles=[PROFILE], probe=False, **kw)


class VmBackend:
    def __init__(self, adapter, *, workspace_ref_of):
        self.adapter = adapter


def test_the_compat_launcher_is_a_container_and_a_microvm_launcher_declares_a_microvm(tmp_path):
    assert compat.KIND == "container"
    c = _trial(tmp_path / "c", require_qualification=False)
    v = _trial(tmp_path / "v", runtime=FakeVm(), require_qualification=False)
    assert c.adapter.isolation == "container" and c.adapter.declare()["sandbox_types"] == ["container"]
    assert v.adapter.isolation == "microvm" and v.adapter.declare()["sandbox_types"] == ["microvm"]
    # a container qualification never stands for the microVM adapter (different adapter digest)
    assert c.adapter.declare()["adapter"]["digest"] != v.adapter.declare()["adapter"]["digest"]
    with pytest.raises(Exception, match="unknown kind"):
        _trial(tmp_path / "x", runtime=NotIsolated(), require_qualification=False)
    with pytest.raises(PolicyDenied, match="cannot back a 'microvm'"):
        ContainerSandboxBackend(v.adapter, workspace_ref_of=lambda r: "wt/1")


def test_a_plan_made_for_the_other_kind_of_backend_never_starts():
    rec = {"status": "ACTIVE", "backend": {"kind": "container", "network_enforced": "none"}, "stores": {}}
    assert any("planned for a 'container' backend, not 'microvm'" in x
               for x in plan_mount_problems(rec, {}, network="none", kind="microvm"))
    rec["backend"]["kind"] = "microvm"
    assert any("planned for a 'microvm' backend, not 'container'" in x
               for x in plan_mount_problems(rec, {}, network="none"))


def test_an_evaluation_trial_refuses_container_isolation(tmp_path):
    with pytest.raises(PolicyDenied, match="microVM runtime"):
        _trial(tmp_path / "a", evaluation=True)                                  # the container CLI
    with pytest.raises(PolicyDenied, match="ContainerSandboxBackend"):
        _trial(tmp_path / "b", evaluation=True, runtime=FakeVm())                # default backend
    with pytest.raises(PolicyDenied, match="ContainerSandboxBackend"):
        _trial(tmp_path / "c", evaluation=True, runtime=FakeVm(), sandbox_backend=ContainerSandboxBackend)
    with pytest.raises(PolicyDenied, match="requires a current runtime qualification"):
        _trial(tmp_path / "d", evaluation=True, runtime=FakeVm(), sandbox_backend=VmBackend,
               require_qualification=False)
    t = _trial(tmp_path / "e", evaluation=True, runtime=FakeVm(), sandbox_backend=VmBackend)
    assert t.adapter.isolation == "microvm" and t.evaluation
    decl = t.adapter.declare()
    assert t.catalogue.select({}).runtime is None                       # not yet qualified: never offered
    assert "has not been qualified" in t.catalogue.qualification_problem(decl)


def test_an_evaluation_trial_composes_with_bs_real_microvm_runtime_and_backend(tmp_path):
    """CP15-01 with B's real classes (asmh.security.api): PiTrial(runtime=MicrovmRuntime, sandbox_backend=
    MicrovmSandboxBackend, evaluation=True) composes; the backend's description is a microVM one, which the adapter's
    plan check accepts for its own kind and a container adapter refuses; B's backend refuses a container adapter.
    The boot itself (Firecracker, /dev/kvm) is exercised on the KVM runner (tools/agent_vm_exercise.py)."""
    from types import SimpleNamespace
    from asmh.core.api import InMemoryStateStore  # noqa: F401
    from asmh.security.api import MicrovmRuntime, MicrovmSandboxBackend
    import shutil
    import tempfile
    vms = tempfile.mkdtemp(prefix="asmh-vms-")         # short: B's runtime bounds the vsock socket path (107 bytes)
    rt = MicrovmRuntime(tmp_path / "artefacts", vms)
    t = _trial(tmp_path / "e", evaluation=True, runtime=rt, sandbox_backend=MicrovmSandboxBackend)
    assert t.adapter.isolation == "microvm" and t.adapter.runtime is rt
    be = MicrovmSandboxBackend(t.adapter, workspace_ref_of=lambda r: "wt/1")
    run = "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"
    paths = be.host_paths(run, "builder")
    plan = SimpleNamespace(role="builder", network="none",
                           drives=[{"drive_id": k, "path_on_host": v} for k, v in paths.items()])
    desc = be.create(run, plan)
    assert desc["kind"] == "microvm" and desc["isolation_class"] == "MICROVM"
    rec = {"status": "ACTIVE", "backend": dict(desc), "stores": {"workspace": "rw", "context_bundle": "ro"}}
    mine = plan_mount_problems(rec, {}, network="none", kind=t.adapter.isolation)
    assert not any("backend, not" in x for x in mine)
    assert any("planned for a 'microvm' backend, not 'container'" in x
               for x in plan_mount_problems(rec, {}, network="none"))
    c = _trial(tmp_path / "c", require_qualification=False)
    with pytest.raises(PolicyDenied, match="only an adapter running on MicrovmRuntime"):
        MicrovmSandboxBackend(c.adapter, workspace_ref_of=lambda r: "wt/1")
    shutil.rmtree(vms, ignore_errors=True)


# ------------------------------------------------------------------------------------------------ RESTART runs
def _fail_first_start(adapter):
    from asmh.adapters.sdk import LaunchRefused
    real, calls = adapter._launch, []

    def launch(request, bundle):
        calls.append(request["run_id"])
        if len(calls) == 1:
            raise LaunchRefused("first start fails (KVM trial: socket path too long)")
        return real(request, bundle)
    adapter._launch = launch
    return calls


def _restart_run(plat, impl, first):
    for _ in range(3):
        plat.tick()
        plat.cp.dispatcher.drain()
        run = plat.proj("task", impl).data.get("current_run_id")
        if run and run != first:
            return run
    raise AssertionError(f"no restart run after {first}: task {plat.proj('task', impl).state}")


def test_a_restart_after_a_failed_first_start_starts_with_a_k1_valid_request(plat):
    """A's KVM trial (run 49230355924): the first run fails at start, T03 leases again and creates a RESTART run
    (restart_of, checkpoint_seq 0). Nothing was checkpointed, so its start request is a K1-valid START from the
    task's starting point (a RESTART without a checkpoint fails runtime/start-request.schema.json and was retried
    for ever); the run starts."""
    calls = _fail_first_start(plat.adapter)
    impl, first, t = _requested(plat)
    plat.launcher.launch(first)
    plat.cp.dispatcher.drain()
    assert plat.state("execution_run", first) == "FAILED" and plat.adapter.launches == 0
    run = _restart_run(plat, impl, first)
    r = thaw(plat.proj("execution_run", run).data)
    assert r["mode"] == "RESTART" and r["restart_of"] == first and r.get("checkpoint_seq", 0) == 0
    req = plat.manager._runs.build_request(run, "start", idempotency_key=f"{run}:{r['fencing_token']}")
    from asmh.adapters.sdk import OPS, message_issues
    assert message_issues(OPS["start"].request, req) == [] and req["mode"] == "START" and "checkpoint" not in req
    plat.launcher.launch(run)
    plat.cp.dispatcher.drain()
    assert plat.state("execution_run", run) == "RUNNING" and plat.adapter.launches == 1 and calls[-1] == run


def test_a_restart_from_a_recorded_checkpoint_names_it_and_its_bundle_or_refuses(plat, tmp_path):
    """A RESTART from checkpoint seq > 0 carries the K1 `checkpoint` (seq, workspace commit, bundle digest) and
    starts on the bundle that checkpoint recorded; a missing record or bundle refuses (fail closed)."""
    from asmh.adapters.api import RequestBuilder
    from asmh.core.api import Conflict
    from tests.dev.k1_support import BUNDLE_DIGEST
    impl, first, t = _requested(plat)
    commit = "a" * 40
    plat.eng.put_record("checkpoint", "art_01ARZ3NDEKTSV4RRFFQ69G5FCP",
                        {"scope": "RUN", "key": first, "run_id": first, "task_id": impl, "seq": 2,
                         "workspace_commit": commit, "context_bundle_digest": BUNDLE_DIGEST},
                        project_id=plat.prj, actor={"id": "asmh-checkpoints", "kind": "service"},
                        idempotency_key="cp-2")
    r = {**thaw(plat.proj("execution_run", first).data), "mode": "RESTART", "restart_of": first, "checkpoint_seq": 2}
    found = {BUNDLE_DIGEST: "bundle/1"}
    b = RequestBuilder(plat.store, context=lambda run, task: {"ref": "fresh", "digest": "sha256:" + "f" * 64},
                       credentials=lambda r: "h", policy_bundle=lambda r: {}, model=lambda t: ({}, "p"),
                       workspace=lambda t: {"ref": "wt/1", "mode": "rw"}, checkpoint_context=found.get)
    assert b._restart_checkpoint(r) == {"seq": 2, "workspace_commit": commit, "context_bundle_digest": BUNDLE_DIGEST}
    with pytest.raises(Conflict, match="no RUN checkpoint 3"):
        b._restart_checkpoint({**r, "checkpoint_seq": 3})
    assert b._restart_checkpoint({**r, "checkpoint_seq": 0}) is None
    from asmh.context.api import BundleStore
    assert BundleStore().find(BUNDLE_DIGEST) is None
