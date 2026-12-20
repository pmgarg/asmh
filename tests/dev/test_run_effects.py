"""K2 outbox effects owned by workstream B: sandbox.create / sandbox.destroy (C19.sandbox_manager, S1.5.1) and
credentials.revoke (C19.broker, S1.5.2). The backend here is a recording test double of the sandbox runtime; the
engine, plans, broker and dispatcher registration are the real ones."""
from __future__ import annotations

import re

import pytest

from asmh.core.api import (Conflict, InMemoryStateStore, OutboxDispatcher, PolicyDenied, TransitionEngine, freeze,
                           new_id, thaw)
from asmh.core.store import OutboxItem
from asmh.security.api import (CredentialGrant, RunCredentials, SandboxManager, SecretBroker, broker_effects,
                               sandbox_effects)
from tests.dev.k5_fixtures import k5_run, k5_task

PRJ = new_id("prj")
ACT = {"id": "t", "kind": "service"}
NOW = 1_800_000_000.0


class Backend:
    def __init__(self):
        self.created, self.destroyed = [], []

    def host_paths(self, run_id, profile):
        from asmh.security.sandbox import profile as prof
        return {m["store"]: f"/srv/asmh/runs/{run_id}/{m['store']}.ext4" for m in prof(profile)["mounts"]}

    def create(self, run_id, plan):
        self.created.append((run_id, plan))
        return {"vm": f"fc-{run_id}"}

    def destroy(self, run_id, *, reason):
        self.destroyed.append((run_id, reason))


K5_ROLES = ("planner", "builder", "verifier", "research")


def world(role="builder", lease_expires=NOW - 1, lease_id="x#1"):
    """A leased task and its run under Z4 profile `role`: a K5 task role is the task's; any other profile (an
    assurance job's, or one Z4 does not know) is recorded on the run, as the lease records it (CR-0014), for a
    verifier task (FR-DT-01: K5 task.role is planner/builder/verifier/research)."""
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    tid, rid = new_id("tsk"), new_id("run")
    own = role in K5_ROLES
    eng.create("task", tid, project_id=PRJ, actor=ACT, idempotency_key="k",
               data=k5_task(**{"role": role if own else "verifier", "lease_token": 1, "lease_id": lease_id,
                               "lease_expires": lease_expires, "current_run_id": rid}))
    eng.create("execution_run", rid, project_id=PRJ, actor=ACT, idempotency_key="k",
               data=k5_run(tid, **{"task_id": tid, **({} if own else {"profile": role})}))
    return eng, rid


def item(effect, rid, tid="R14"):
    return OutboxItem(new_id("evt"), effect, freeze({"machine": "execution_run", "entity_id": rid,
                                                     "transition_id": tid, "arg": None}), "d", 0, 0.0, "PENDING",
                      None, 1)


def rec(eng, kind, rid):
    with eng.store.read() as u:
        return u.projections.get(f"record:{kind}", rid)


def test_handlers_register_under_the_k2_owners(tmp_path):
    eng, _ = world()
    d = OutboxDispatcher(eng.store)
    m = SandboxManager(eng, Backend())
    rc = RunCredentials(eng, SecretBroker([], lambda r: "", lambda e: None))
    for effect, (owner, fn) in {**sandbox_effects(m), **broker_effects(rc)}.items():
        d.register(effect, owner, fn)
    assert dict(d.owners()) == {"sandbox.create": "C19.sandbox_manager", "sandbox.destroy": "C19.sandbox_manager",
                                "sandbox.pause_or_destroy": "C19.sandbox_manager",   # R05 (CP25-04)
                                "credentials.revoke": "C19.broker"}


def test_sandbox_create_plans_the_profile_and_is_idempotent():
    eng, rid = world()
    be = Backend()
    h = sandbox_effects(SandboxManager(eng, be))
    h["sandbox.create"][1](item("sandbox.create", rid, "R03"))
    h["sandbox.create"][1](item("sandbox.create", rid, "R03"))                 # redelivery
    assert len(be.created) == 1 and be.created[0][1].role == "builder"
    r = rec(eng, "sandbox", rid)
    assert r.data["status"] == "ACTIVE" and r.data["profile"] == "builder" and r.data["network"] == "proxy_only"
    assert thaw(r.data["stores"])["workspace"] == "rw"
    from asmh.security.api import sandbox_plan
    plan = sandbox_plan(eng, rid)
    assert plan["status"] == "ACTIVE" and plan["backend"] == {"vm": f"fc-{rid}"} and plan["stores"]["workspace"] == "rw"
    assert sandbox_plan(eng, new_id("run")) is None
    h["sandbox.destroy"][1](item("sandbox.destroy", rid, "R12"))
    h["sandbox.destroy"][1](item("sandbox.destroy", rid, "R12"))
    assert be.destroyed == [(rid, "execution_run.R12")]
    assert rec(eng, "sandbox", rid).data["status"] == "DESTROYED"


def test_destroy_without_create_still_tears_down_and_records():
    eng, rid = world()
    be = Backend()
    SandboxManager(eng, be).destroy(rid, reason="cancel deadline missed")      # the adapter manager's SandboxPort
    assert be.destroyed == [(rid, "cancel deadline missed")] and rec(eng, "sandbox", rid).data["status"] == "DESTROYED"


def test_no_profile_or_verification_profile_without_mount_check_fails_closed():
    eng, rid = world(role="orchestrator")
    with pytest.raises(PolicyDenied):
        SandboxManager(eng, Backend()).create(rid)
    eng, rid = world(role="semantic_judge")
    with pytest.raises(PolicyDenied, match="mount-plan"):
        SandboxManager(eng, Backend()).create(rid)
    assert rec(eng, "sandbox", rid) is None


def test_state_directories_are_never_mounted():
    eng, rid = world()

    class StateBackend(Backend):
        def host_paths(self, run_id, profile):
            return {k: "/var/lib/asmh/state/x" for k in super().host_paths(run_id, profile)}
    with pytest.raises(PolicyDenied):
        SandboxManager(eng, StateBackend(), state_dirs=("/var/lib/asmh/state",)).create(rid)


def test_credentials_revoke_waits_for_the_lease_then_refuses_injection():
    eng, rid = world(lease_expires=NOW + 60)
    log = []
    grant = CredentialGrant("cred:api", PRJ, frozenset({"builder"}), frozenset({"api.example.com:443"}),
                            secret_ref="ref")
    broker = SecretBroker([grant], lambda r: "s3cret", log.append)
    clock = [NOW]
    rc = RunCredentials(eng, broker, clock=lambda: clock[0])
    fn = broker_effects(rc)["credentials.revoke"][1]
    with pytest.raises(Conflict, match="live lease"):
        fn(item("credentials.revoke", rid))                                    # dispatcher retries later
    assert broker.inject(run_id=rid, project_id=PRJ, role="builder", handle="cred:api", host="api.example.com",
                         port=443).secret == "s3cret"
    clock[0] = NOW + 61                                                        # the lease ended
    fn(item("credentials.revoke", rid))
    fn(item("credentials.revoke", rid))                                        # redelivery
    assert rec(eng, "credential_revocation", rid).data["reason"] == "execution_run.R14"
    with pytest.raises(PolicyDenied, match="revoked"):
        broker.inject(run_id=rid, project_id=PRJ, role="builder", handle="cred:api", host="api.example.com", port=443)
    assert [e["event"] for e in log].count("broker.revoke_run") == 1


def test_revocations_survive_a_restart(tmp_path):
    from asmh.core.api import SqliteStateStore
    db = tmp_path / "state.sqlite"
    store = SqliteStateStore(str(db))
    eng = TransitionEngine(store, guards={}, effects={})
    tid, rid = new_id("tsk"), new_id("run")
    eng.create("task", tid, project_id=PRJ, actor=ACT, idempotency_key="k",
               data=k5_task(**{"role": "builder", "lease_token": 1, "lease_id": None, "current_run_id": rid}))
    eng.create("execution_run", rid, project_id=PRJ, actor=ACT, idempotency_key="k", data=k5_run(tid, **{"task_id": tid}))
    grant = CredentialGrant("cred:api", PRJ, frozenset({"builder"}), frozenset({"api.example.com:443"}),
                            secret_ref="ref")
    RunCredentials(eng, SecretBroker([grant], lambda r: "s", lambda e: None)).revoke(rid, reason="execution_run.R14")
    store.close()
    eng2 = TransitionEngine(SqliteStateStore(str(db)), guards={}, effects={})         # control plane restarted
    fresh = SecretBroker([grant], lambda r: "s", lambda e: None)
    assert RunCredentials(eng2, fresh).restored == 1
    with pytest.raises(PolicyDenied, match="revoked"):
        fresh.inject(run_id=rid, project_id=PRJ, role="builder", handle="cred:api", host="api.example.com", port=443)


# ------------------------------------------------------------------ CR-0014: the K1 workspace, enforced by the sandbox
class PathBackend(Backend):
    def __init__(self, paths=None):
        super().__init__()
        self.paths = paths or {}

    def host_paths(self, run_id, profile):
        return {**super().host_paths(run_id, profile), **self.paths}


@pytest.mark.parametrize("role, ws", [("research", {"ref": "context_bundle", "mode": "ro"}),
                                      ("semantic_judge", {"ref": "context_bundle", "mode": "ro"}),
                                      ("test_author", {"ref": "assurance_inputs", "mode": "ro"}),
                                      ("trace_discovery", {"ref": "assurance_inputs", "mode": "ro"}),
                                      ("builder", {"ref": "piws/tsk_1", "mode": "rw"}),
                                      ("planner", {"ref": "piws/tsk_1", "mode": "ro"})])
def test_profiles_start_with_their_own_workspace_reference(role, ws):
    eng, rid = world(role)
    be = Backend()
    SandboxManager(eng, be, workspace_of=lambda r: ws, mount_plan_check=lambda *a: None).create(rid)
    assert be.created and thaw(rec(eng, "sandbox", rid).data["workspace"]) == ws
    stores = thaw(rec(eng, "sandbox", rid).data["stores"])
    assert "workspace" not in stores or role in ("builder", "planner")       # trust-zone mounts unchanged


@pytest.mark.parametrize("role, ws, why", [
    ("research", {"ref": "workspace", "mode": "ro"}, "own input store"),
    ("research", {"ref": "assurance_inputs", "mode": "ro"}, "own input store"),
    ("test_author", {"ref": "context_bundle", "mode": "ro"}, "own input store"),
    ("test_author", {"ref": "frozen_candidate", "mode": "ro"}, "own input store"),
    ("test_author", {"ref": "assurance_inputs", "mode": "rw"}, "allows only 'ro'"),
    ("research", {"ref": "context_bundle", "mode": "rw"}, "allows only 'ro'"),
    ("planner", {"ref": "piws/tsk_1", "mode": "rw"}, "allows only 'ro'"),
    ("builder", {"ref": "../tsk_2", "mode": "rw"}, "plain relative name"),
    ("builder", {"ref": "piws/../../etc", "mode": "rw"}, "plain relative name"),
    ("builder", {"ref": "/srv/other", "mode": "rw"}, "plain relative name"),
    ("test_author", {"ref": "assurance_inputs/../frozen_candidate", "mode": "ro"}, "plain relative name"),
    ("test_author", None, "needs a K1 workspace"),
    ("test_author", {"ref": "assurance_inputs", "mode": "ro", "extra": 1}, "needs a K1 workspace"),
    ("candidate_blackbox", {"ref": "frozen_candidate", "mode": "ro"}, "has no K1 workspace"),
])
def test_unauthorized_workspace_references_and_modes_are_refused(role, ws, why):
    eng, rid = world(role)
    be = Backend()
    with pytest.raises(PolicyDenied, match=re.escape(why)):
        SandboxManager(eng, be, workspace_of=lambda r: ws, mount_plan_check=lambda *a: None).create(rid)
    assert be.created == [] and rec(eng, "sandbox", rid) is None


@pytest.mark.parametrize("role", ["research", "test_author", "trace_discovery", "semantic_judge"])
def test_input_store_profiles_need_the_composed_workspace_check(role):
    eng, rid = world(role)
    with pytest.raises(PolicyDenied, match="no workspace check is composed"):
        SandboxManager(eng, Backend(), mount_plan_check=lambda *a: None).create(rid)


def test_host_path_traversal_and_symlink_escapes_are_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "link").symlink_to(real, target_is_directory=True)
    for bad, why in ((str(tmp_path / "link" / "assurance_inputs.ext4"), "symlink"),
                     ("/srv/asmh/runs/x/../../../etc/passwd", "absolute without '..'"),
                     ("relative/assurance_inputs.ext4", "absolute without '..'")):
        eng, rid = world("test_author")
        be = PathBackend({"assurance_inputs": bad})
        with pytest.raises(PolicyDenied, match=why):
            SandboxManager(eng, be, workspace_of=lambda r: {"ref": "assurance_inputs", "mode": "ro"},
                           mount_plan_check=lambda *a: None).create(rid)
        assert be.created == []


def test_test_author_never_reaches_candidate_code_or_builder_output(tmp_path):
    cand, ws_root = tmp_path / "frozen", tmp_path / "piws"
    for d in (cand, ws_root):
        d.mkdir()
    roots = (str(cand), str(ws_root))
    good = {"ref": "assurance_inputs", "mode": "ro"}
    for path in (str(cand / "c1" / "assurance_inputs.ext4"), str(ws_root / "tsk_1"), str(tmp_path)):
        eng, rid = world("test_author")
        with pytest.raises(PolicyDenied, match="SR-15"):
            SandboxManager(eng, PathBackend({"assurance_inputs": path}), workspace_of=lambda r: good,
                           candidate_roots=roots, mount_plan_check=lambda *a: None).create(rid)
    eng, rid = world("test_author")                                           # its own inputs elsewhere: fine
    SandboxManager(eng, PathBackend({"assurance_inputs": str(tmp_path.parent / "inputs.ext4")}),
                   workspace_of=lambda r: good, candidate_roots=roots, mount_plan_check=lambda *a: None).create(rid)
    eng, rid = world("trace_discovery")                                       # product snapshot is its own input
    SandboxManager(eng, PathBackend({"product_snapshot": str(cand / "snap.ext4")}), workspace_of=lambda r: good,
                   candidate_roots=roots, mount_plan_check=lambda *a: None).create(rid)
    eng, rid = world("builder")                                               # the builder is not candidate-isolated
    SandboxManager(eng, PathBackend({"workspace": str(ws_root / "tsk_1")}),
                   workspace_of=lambda r: {"ref": "piws/tsk_1", "mode": "rw"}, candidate_roots=roots).create(rid)
