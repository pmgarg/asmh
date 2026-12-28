"""Comparison arms under shared run controls (owner decision 2026-12-17 14:13 UTC, conditions 1, 3, 4, 7, 8; FR-EV-13,
FR-EV-17, LLD C17.14, S1.15.2): a non-K2 arm session gets a session-scoped run identity, and its tool calls are decided
and logged by the SAME policy engine, signed base bundle, deny floor and decider class as a K2 run on the composed
plane. Its microVM is recorded by the same isolation recorder, and observed_controls reads it the same way. No arm can
use another run's identity or sign another arm's sessions as its own."""
from __future__ import annotations

import pytest

from asmh.core.api import Conflict, InMemoryStateStore, NotFound, PolicyDenied, ReadView, ValidationError, record_digest
from asmh.security import agent_vm as av
from asmh.security.api import (FIRECRACKER_SHA256, KERNEL_SHA256, ArmSessionPolicy, ArmSessions, IsolationRecorder,
                               WorkloadIdentityIssuer, arm_session_permissions, arm_session_problems,
                               observed_controls)
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_integration_flow import (RUN_KEYS, Clock, Platform, _b2_call, _policy_engine, run_task,
                                             to_implementation)
from tests.dev.timely import needs_timely_decisions

WORK = "/work/repo"
ROOTS = {"workspace_root": WORK, "outputs_root": WORK + "/outputs"}
MECH_A = "sha256:" + "a" * 64
MECH_C = "sha256:" + "c" * 64


def make_plane(base_registry):
    store = InMemoryStateStore()
    p = Platform(store, Clock(), policy_engine=_policy_engine(base_registry, store))
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    rid = p.proj("task", impl).data["current_run_id"]
    k2_ids = p.cp.run_identity(RUN_KEYS, "k1")
    k2_bearer = k2_ids.issue(run_id=rid, task_id=impl, project_id=p.prj, fencing_token=tok,
                             audience="control_plane_run_api").token
    b2 = p.cp.run_endpoints(policy=p.cp.run_permissions(confinement_of=lambda r: ROOTS),
                            policy_bundle=lambda r: POLICY_BUNDLE, run_identity=k2_ids)

    def part(pid):
        with p.store.read() as u:
            return p.cp._project_decision_part(ReadView(u), pid)
    sessions = ArmSessions(p.cp.engine, clock=p.cp.clock.ts)
    issuer = WorkloadIdentityIssuer(RUN_KEYS, "k1", sessions, clock=p.cp.clock.ts)   # even the same keys never cross
    arms = ArmSessionPolicy(sessions, arm_session_permissions(p.cp.policy_engine, sessions, project_part_of=part,
                                                              data_admission_of=p.cp.data_admission,
                                                              approvals=p.cp.approvals), issuer)
    return p, rid, k2_bearer, b2, sessions, arms


@pytest.fixture
def plane(base_registry):
    return make_plane(base_registry)


def open_a(p, sessions, arm="A", mech=MECH_A, role="builder", kind="IMPLEMENTATION"):
    return sessions.open(project_id=p.prj, arm=arm, mechanism_digest=mech, role=role, task_kind=kind,
                         trial_id="trial-1", data_classes=["SOURCE_CODE"], confinement=ROOTS)


def req(s, tool, params, **over):
    return {"run_id": s.run_id, "lease_id": s.lease_id, "fencing_token": s.fencing_token, "idempotency_key": "k",
            "tool": tool, "params": params, "params_digest": record_digest(params), **over}


CALLS = [("read_file", {"path": "src/app.py"}),
         ("write_file", {"path": WORK + "/src/app.py", "content": "x"}),
         ("write_file", {"path": "/etc/passwd", "content": "x"}),
         ("shell", {"argv": ["pip", "install", "requests"]}),
         ("launch_rocket", {"path": "src/app.py"})]


def tool_decisions(p, run_id):
    return [e.payload for e in p.store.iter_events() if e.type == "policy.decided"
            and e.payload.get("action_type") == "tool.call" and e.payload.get("run_id") == run_id]


@needs_timely_decisions
def test_an_arm_sessions_tool_calls_are_decided_and_logged_exactly_like_a_k2_runs(base_registry):
    p, rid, k2_bearer, b2, sessions, arms = make_plane(base_registry)
    s = open_a(p, sessions)
    bearer = arms.token(s)
    for tool, params in CALLS:
        k2 = _b2_call(p, b2, "permission", rid, k2_bearer, {"tool": tool, "params": params,
                                                             "params_digest": record_digest(params)}).body
        arm = arms.permission(bearer, req(s, tool, params))
        assert (arm["decision"], arm["reasons"], arm["bundle"]) == (k2["decision"], k2["reasons"], k2["bundle"]), tool
    got = [d["decision"] for d in tool_decisions(p, s.run_id)]
    assert got == [d["decision"] for d in tool_decisions(p, rid)] and "ALLOW" in got and "DENY" in got
    for d in tool_decisions(p, s.run_id):
        subj = d["input_redacted"]["subject"]
        assert subj["run_id"] == s.run_id and subj["kind"] == "agent_role" and subj["task_id"] == s.task_id
        assert p.proj("task", s.task_id) is None                         # the session's own id: never a K2 task
        assert d["enforcement"]["deny_floor"] in ("passed", "denied")
    pip = [d for d in tool_decisions(p, s.run_id) if any("unadmitted_package_install" in r for r in d["reasons"])]
    assert pip and pip[0]["decision"] == "DENY"
    # observed_controls reads the session's decisions exactly as the K2 run's (no records skipped, same verdict)
    obs = observed_controls(p.cp.engine, [s.run_id, rid], protected_roots=["/srv/p"], secret_paths=["/srv/s"])
    arm_pol, k2_pol = obs["runs"][s.run_id]["policy_floor"], obs["runs"][rid]["policy_floor"]
    assert arm_pol["evidence"]["decisions"] == k2_pol["evidence"]["decisions"] == len(CALLS)
    assert [x.split(" ", 2)[2] for x in arm_pol["problems"]] == [x.split(" ", 2)[2] for x in k2_pol["problems"]]


def test_no_arm_session_can_use_another_runs_identity(plane):
    p, rid, k2_bearer, b2, sessions, arms = plane
    s, other = open_a(p, sessions), open_a(p, sessions, arm="C", mech=MECH_C)
    bearer = arms.token(s)
    params = {"path": "src/app.py"}
    with pytest.raises((PolicyDenied, Conflict)):                       # a K2 run token is not an arm-session token
        arms.permission(k2_bearer, req(s, "read_file", params))
    r = b2.handle("permission", s.run_id, token=bearer, idempotency_key="x",   # nor the reverse on the K2 endpoints
                  body=req(s, "read_file", params))
    assert r.status in (401, 404, 409), r
    with pytest.raises(PolicyDenied, match="another run"):              # the request names the other arm's session
        arms.permission(bearer, req(other, "read_file", params))
    with pytest.raises(PolicyDenied, match="another run"):              # a stale fencing token
        arms.permission(bearer, req(s, "read_file", params, fencing_token=2))
    with pytest.raises(PolicyDenied):                                   # a forged token
        arms.permission(bearer[:-4] + "AAAA", req(s, "read_file", params))
    assert not tool_decisions(p, s.run_id)                              # nothing was decided for any of them
    sessions.close(s.run_id, outcome="done")
    with pytest.raises((PolicyDenied, Conflict)):                       # a closed session's token stops verifying
        arms.permission(bearer, req(s, "read_file", params))
    with pytest.raises(PolicyDenied):                                   # and no new token is issued for it
        arms.token(s)
    with pytest.raises(Conflict):
        sessions.close(s.run_id, outcome="again")
    other_bearer = arms.token(other)
    p.cp.clock.advance(hours=5)                                         # past the session lease
    assert sessions.session(other.run_id) is None
    with pytest.raises((PolicyDenied, Conflict)):
        arms.permission(other_bearer, req(other, "read_file", params))
    with pytest.raises(PolicyDenied):
        arms.token(other)


def test_the_session_microvm_is_recorded_by_the_same_recorder_and_observed(plane):
    p, _rid, _b, _b2, sessions, _arms = plane
    s = open_a(p, sessions)
    rec = {"status": "EXITED", "isolation_class": "MICROVM", "executor": "firecracker",
           "firecracker": {"version": av.FIRECRACKER_VERSION, "sha256": FIRECRACKER_SHA256},
           "kernel": {"sha256": KERNEL_SHA256}, "rootfs": {"sha256": "sha256:" + "1" * 64, "source_image": "sha256:b"},
           "guest_files": {av.INIT_PATH: "sha256:" + "2" * 64},
           "vm": {"vcpu": 2, "mem_mib": 2048, "network": "none", "boot_args": av.BOOT_ARGS, "drives": [],
                  "vsock_ports": [1024, 1025], "exposed_host_paths": ["/srv/runs/a/ws"]},
           "config_digest": "sha256:" + "3" * 64}
    rec["identity_digest"] = av.identity_digest(rec)
    ir = IsolationRecorder(p.cp.engine)
    ir.write(s.run_id, {**rec, "status": "BOOTING"})
    ir.write(s.run_id, rec)
    obs = observed_controls(p.cp.engine, [s.run_id], protected_roots=["/srv/protected"], secret_paths=["/srv/secret"])
    run = obs["runs"][s.run_id]
    assert run["sandbox"]["problems"] == [] and run["protected_tests"]["problems"] == []
    sessions.close(s.run_id, outcome="done")
    with pytest.raises(PolicyDenied, match="open arm session"):         # no microVM for a closed session
        ir.write(s.run_id, {**rec, "status": "FAILED"})
    with pytest.raises(PolicyDenied):                                   # nor for a run id that is no run at all
        ir.write("run_" + "1" * 26, rec)


def test_a_set_of_sessions_signs_only_as_its_own_arm_and_mechanism(plane):
    p, _rid, _b, _b2, sessions, _arms = plane
    a1, a2, c1 = open_a(p, sessions), open_a(p, sessions), open_a(p, sessions, arm="C", mech=MECH_C)
    assert any("not CLOSED" in x for x in arm_session_problems(p.cp.engine, [a1.run_id], arm="A",
                                                               mechanism_digest=MECH_A))
    for s in (a1, a2, c1):
        sessions.close(s.run_id, outcome="done")
    assert arm_session_problems(p.cp.engine, [a1.run_id, a2.run_id], arm="A", mechanism_digest=MECH_A) == []
    assert any("arm 'C'" in x for x in arm_session_problems(p.cp.engine, [a1.run_id, c1.run_id], arm="A",
                                                            mechanism_digest=MECH_A))
    assert any("mechanism" in x for x in arm_session_problems(p.cp.engine, [a1.run_id], arm="A",
                                                              mechanism_digest="sha256:" + "f" * 64))
    assert any("not an arm session" in x for x in arm_session_problems(p.cp.engine, ["run_" + "1" * 26], arm="A",
                                                                       mechanism_digest=MECH_A))
    assert arm_session_problems(p.cp.engine, [], arm="A", mechanism_digest=MECH_A)
    # a version written by anyone but the session manager taints the session
    d = sessions.record(a2.run_id)
    with p.store.read() as u:
        ver = u.projections.get("record:arm_session", a2.run_id).version
    p.cp.engine.put_record("arm_session", a2.run_id, {k: v for k, v in d.items() if k != "project_id"},
                           project_id=p.prj, actor={"id": "someone-else", "kind": "service"},
                           idempotency_key="forge", expected_version=ver)
    assert any("someone-else" in x for x in arm_session_problems(p.cp.engine, [a2.run_id], arm="A",
                                                                 mechanism_digest=MECH_A))


def test_opening_a_session_validates_arm_mechanism_kind_and_project(plane):
    p, _rid, _b, _b2, sessions, _arms = plane
    for kw in ({"arm": "F"}, {"arm": "Z"}, {"mech": "sha256:short"}, {"mech": "md5:" + "a" * 64},
               {"kind": "QA"}, {"role": ""}):
        with pytest.raises(ValidationError):
            open_a(p, sessions, **kw)
    with pytest.raises(NotFound):
        sessions.open(project_id="prj_" + "1" * 26, arm="A", mechanism_digest=MECH_A, role="builder",
                      task_kind="IMPLEMENTATION", trial_id="t")
