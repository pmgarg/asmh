"""Checkpoint 22 full review, area policy (Fpolicy-01..09): regression tests on the production path.

Each test failed on the unfixed code (078be72) for the reason named in its docstring.
"""
from __future__ import annotations

import shutil
from datetime import timedelta

import pytest

from asmh.core.api import InMemoryStateStore, new_id
from asmh.policy.api import Directory, PolicyBundleRegistry, PolicyEngine, run_permission_decider
from tests.dev.conftest import *  # noqa: F401,F403
from tests.dev.policy_fixtures import AGENT, set_meta, sign
from tests.dev.test_approvals import H, World
from tests.dev.test_dep_controller import ORG, Registry, publish
from tests.dev.test_dependency_admission import DOC
from tests.dev.test_integration_flow import DIRECTORY, Clock, Platform
from tests.dev.test_run_permissions import CTX, ask_bundle, ask_world, request, run_view  # noqa: F401

SEC = {"id": "sam-sec", "kind": "human"}
SEC_DIRECTORY = Directory({**DIRECTORY.principals, "sam-sec": {"kind": "human", "roles": ["security_approver"]}})


def _approvals(store):
    with store.read() as u:
        return sorted(((p.data["created_at"], p.entity_id, p.state, p.data["binds_digest"])
                       for p in u.projections.list("approval")))


def _plane(registry):
    store = InMemoryStateStore()
    p = Platform(store, Clock(), directory=SEC_DIRECTORY, policy_engine=PolicyEngine(registry, store))
    return store, p


def _v2(ask_bundle, policy_keys, tmp_path):
    b2 = tmp_path / "b2"
    shutil.copytree(ask_bundle, b2)
    set_meta(b2, version="9.9.2-ask", serial=2)              # same rules, a new signed version (a routine update)
    sign(b2, policy_keys)
    return b2


# ------------------------------------------------------------------------------------------ Fpolicy-01 (P1)
def test_composed_plane_grants_a_dependency_ask_end_to_end(base_registry, tmp_path):
    """Fpolicy-01. Pre-fix: the human's grant was refused at A01 ("binds_digest_current: subject unknown or has no
    binds provider (fail closed)"): ControlPlane.subject_binds had no `policy_scope` provider."""
    store, p = _plane(base_registry)
    pid = new_id("prj")
    p.eng.create("project", pid, project_id=pid, actor={"id": "asmh-scheduler", "kind": "service"},
                 idempotency_key="c", data={"project_id": pid, "request_accepted": True, "owner": "olivia",
                                            "risk_class": "LOW", "budget": {"tokens": 1000, "cost_usd": 5.0,
                                                                            "wall_seconds": 3600}})
    reg = Registry(tmp_path / "registry")
    ctl = p.cp.dependency_controller(pid, registry=reg.pypi(clock=p.clock.dt), org=ORG, admission_policy=DOC,
                                     wheelhouse=tmp_path / "wheelhouse")
    publish(reg)
    reg.add("asmhnew", "0.1.0", "X = 'new'\n",
            uploaded=(p.clock.dt() - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    lock = [{"name": "asmhnew", "version": "0.1.0"}]
    out = ctl.request(lock, root="asmhnew", subject=AGENT)
    assert out.status == "APPROVAL_REQUIRED", out
    granted = set()
    for _ in range(3):                                   # every ASK on the way (policy dep.add, the view review)
        if out.status != "APPROVAL_REQUIRED":
            break
        assert out.approval_id not in granted, "the same ASK is asked again after its grant"
        rec = p.cp.approvals.record(out.approval_id)
        p.cp.approvals.grant(out.approval_id, SEC, rec["binds_digest"])          # the authorised human approves
        assert p.cp.approvals.record(out.approval_id)["state"] == "GRANTED"
        granted.add(out.approval_id)
        out = ctl.request(lock, root="asmhnew", subject=AGENT)
    assert out.status != "APPROVAL_REQUIRED", out
    reg.close()


def test_composed_plane_grants_a_run_ask(policy_trust, ask_bundle):
    """Fpolicy-01 on the K1 run path (PEP._ask through the plane's approval service). Pre-fix: grant refused at A01,
    no binds provider for `policy_scope`."""
    registry = PolicyBundleRegistry(policy_trust)
    registry.load(ask_bundle)
    store, p = _plane(registry)
    dec = run_permission_decider(p.cp.policy_engine, context_of=lambda r: CTX, approvals=p.cp.approvals)
    req = request("shell", {"command": "make"})
    assert dec.decide(run_view(), req)["decision"] == "ASK"
    ((_, rid, state, digest),) = _approvals(store)
    p.cp.approvals.grant(rid, SEC, digest)
    d = dec.decide(run_view(), req)
    assert d["decision"] == "ALLOW" and "ask_approval_granted" in d["reasons"]
    registry.close()


# ------------------------------------------------------------------------------------------ Fpolicy-02 (P2)
def test_pending_ask_goes_stale_on_a_bundle_update_and_is_asked_again(policy_trust, policy_keys, ask_bundle, tmp_path):
    """Fpolicy-02 (unit, PEP). Pre-fix: after the bundle update the v1 request stayed REQUESTED ("waiting"), no v2
    request was made, and after its expiry the scope answered DENY forever."""
    b2 = _v2(ask_bundle, policy_keys, tmp_path)
    reg = PolicyBundleRegistry(policy_trust)
    reg.load(ask_bundle)
    store = InMemoryStateStore()
    w = World(store, registry=reg)
    dec = run_permission_decider(PolicyEngine(reg, store, clock=w.clock), context_of=lambda r: CTX, approvals=w.svc)
    req = request("shell", {"command": "make"})
    assert dec.decide(run_view(), req)["decision"] == "ASK"
    ((_, v1, _, d1),) = _approvals(store)
    reg.load(b2)
    assert dec.decide(run_view(), req)["decision"] == "ASK"
    rows = _approvals(store)
    assert [(r[1], r[2]) for r in rows if r[1] == v1] == [(v1, "STALE")]
    (new,) = [r for r in rows if r[1] != v1]
    assert new[2] == "REQUESTED" and new[3] != d1
    w.clock.advance(seconds=1800)
    w.svc.grant(new[1], H("sec"), new[3])                    # the human approves what they are shown under v2
    d = dec.decide(run_view(), req)
    assert d["decision"] == "ALLOW" and "ask_approval_granted" in d["reasons"]
    reg.close()


def test_expired_request_of_a_superseded_bundle_is_not_a_permanent_deny(policy_trust, policy_keys, ask_bundle,
                                                                        tmp_path):
    """Fpolicy-02. Pre-fix: an EXPIRED v1 request answered DENY ('ask_approval_denied_or_expired') for the scope under
    every later bundle; now a v2 request is made."""
    b2 = _v2(ask_bundle, policy_keys, tmp_path)
    reg = PolicyBundleRegistry(policy_trust)
    reg.load(ask_bundle)
    store = InMemoryStateStore()
    w = World(store, registry=reg)
    dec = run_permission_decider(PolicyEngine(reg, store, clock=w.clock), context_of=lambda r: CTX, approvals=w.svc)
    req = request("shell", {"command": "make"})
    dec.decide(run_view(), req)
    w.clock.advance(seconds=3601)
    w.svc.expire_due()
    reg.load(b2)
    d = dec.decide(run_view(), req)
    assert d["decision"] == "ASK", d
    assert sorted(r[2] for r in _approvals(store)) == ["EXPIRED", "REQUESTED"]
    reg.close()


def test_bundle_activation_on_the_plane_marks_bound_approvals_stale(policy_trust, policy_keys, ask_bundle, tmp_path):
    """Fpolicy-02 (composed): activating a new bundle announces a POLICY version (Replanner.new_version) and the
    plane's approvals bound to the old bundle go STALE in that transaction. Pre-fix: new_version had no production
    caller; the approval stayed REQUESTED (and a GRANTED one stayed GRANTED)."""
    b2 = _v2(ask_bundle, policy_keys, tmp_path)
    registry = PolicyBundleRegistry(policy_trust)
    registry.load(ask_bundle)
    store, p = _plane(registry)
    pid = new_id("prj")
    p.eng.create("project", pid, project_id=pid, actor={"id": "asmh-scheduler", "kind": "service"},
                 idempotency_key="c", data={"project_id": pid, "request_accepted": True, "owner": "olivia",
                                            "risk_class": "LOW", "budget": {"tokens": 1000, "cost_usd": 5.0,
                                                                            "wall_seconds": 3600}})
    ctx = {**CTX, "project": {**CTX["project"], "id": pid}}
    dec = run_permission_decider(p.cp.policy_engine, context_of=lambda r: ctx, approvals=p.cp.approvals)
    view = run_view(project_id=pid)
    dec.decide(view, request("shell", {"command": "make"}))
    dec.decide(view, request("shell", {"command": "make test"}))
    (a, b) = [r[1] for r in _approvals(store)]
    p.cp.approvals.grant(b, SEC, p.cp.approvals.record(b)["binds_digest"])
    registry.load(b2)                                       # the activation hook announces the new version
    assert not [h for h in registry.history if h["result"] == "OBSERVER_FAILED"], registry.history
    states = {r[1]: r[2] for r in _approvals(store)}
    assert states[a] == "STALE" and states[b] == "STALE", states
    with store.read() as u:
        assert any(q.data.get("type") == "POLICY" for q in u.projections.list("record:dependency_version"))
    assert "policy_version" in p.cp.maintenance(pid).jobs and "approval_restale" in p.cp.maintenance(pid).jobs
    registry.close()


def test_maintenance_restales_an_approval_whose_bound_subject_changed():
    """Fpolicy-02 for subjects other than the policy bundle (artifact/decision/test bodies): the plane's
    `approval_restale` job moves a GRANTED approval whose subject's current binds changed to STALE. Pre-fix: no job
    and no caller; the approval stayed GRANTED in state."""
    store = InMemoryStateStore()
    current = {"artifact_digests": ["sha256:" + "1" * 64]}
    p = Platform(store, Clock(), directory=SEC_DIRECTORY, binds={"cp22_subject": lambda _v, _sid: dict(current)})
    pid = new_id("prj")
    rid = p.cp.approvals.request(project_id=pid, kind="ASK", required_role="security_approver",
                                 scope={"action": "x", "target": "y", "params_digest": "sha256:" + "2" * 64},
                                 binds=dict(current), subject=("cp22_subject", "s1"),
                                 requested_by={"id": "asmh-scheduler", "kind": "service"})
    p.cp.approvals.grant(rid, SEC, p.cp.approvals.record(rid)["binds_digest"])
    assert p.cp.restale_approvals(pid) == []                 # nothing changed: nothing moves
    current["artifact_digests"] = ["sha256:" + "3" * 64]     # the bound artifact gets a new version
    jobs = p.cp.maintenance(pid)
    assert "approval_restale" in jobs.jobs
    assert p.cp.restale_approvals(pid) == [rid]
    assert p.cp.approvals.record(rid)["state"] == "STALE"


# ------------------------------------------------------------------------------------------ Fpolicy-03 (P2)
def test_human_denied_ask_counts_toward_the_rejection_limit(ask_world):
    """Fpolicy-03 (a). Pre-fix: ten retries all answered DENY 'ask_approval_denied_or_expired', none was logged as a
    DENY, run_denials stayed 0 and the run never reached rejection_limit_reached."""
    w, dec = ask_world
    dec.decide(run_view(), request("shell", {"command": "make deploy"}))
    with w.store.read() as u:
        (apr,) = u.projections.list("approval")
    w.svc.deny(apr.entity_id, H("sec"))
    answers = [dec.decide(run_view(), request("shell", {"command": "make deploy"})) for _ in range(4)]
    assert all(a["decision"] == "DENY" for a in answers)
    assert "ask_approval_denied_or_expired" in answers[0]["reasons"]
    assert all("retry_after_deny" in a["reasons"] for a in answers[1:])     # the same parameters are not retried
    assert dec.engine.run_denials(run_view().run_id) == 4
    assert "rejection_limit_reached" in answers[2]["reasons"]
    logged = [e.payload for e in w.store.iter_events() if e.type == "policy.decided"]
    assert [x["decision"] for x in logged] == ["ASK", "ASK", "DENY", "DENY", "DENY", "DENY"]
    assert logged[2]["decision_id"] == answers[0]["decision_id"]           # the answer is the logged decision


def test_denials_are_counted_per_run_across_engine_objects(base_registry):
    """Fpolicy-03 (b). Pre-fix: engine 2 over the same durable log answered 'tool_unregistered' (no retry_after_deny)
    for the same params and restarted the run's rejection count."""
    store = InMemoryStateStore()
    e1, e2 = PolicyEngine(base_registry, store), PolicyEngine(base_registry, store)
    d1 = run_permission_decider(e1, context_of=lambda r: CTX)
    d2 = run_permission_decider(e2, context_of=lambda r: CTX)
    r1 = [d1.decide(run_view(), request("launch_rocket", {"n": i}))["reasons"] for i in range(3)]
    assert "rejection_limit_reached" in r1[2]
    r2 = [d2.decide(run_view(), request("launch_rocket", {"n": i}))["reasons"] for i in range(2)]
    assert all("retry_after_deny" in r and "rejection_limit_reached" in r for r in r2), r2
    assert e2.run_denials(run_view().run_id) == 5
