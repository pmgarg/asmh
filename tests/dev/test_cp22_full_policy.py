"""Checkpoint 22 full review, area policy (Fpolicy-01..09): regression tests on the production path.

Each test failed on the unfixed code (078be72) for the reason named in its docstring.
"""
from __future__ import annotations

import shutil
from datetime import timedelta

import pytest

from asmh.core.api import InMemoryStateStore, new_id
from asmh.policy.api import Directory, PolicyBundleRegistry, PolicyEngine, run_permission_decider
from tests.dev.policy_fixtures import signed_answer
from tests.dev.conftest import *  # noqa: F401,F403
from tests.dev.policy_fixtures import AGENT, set_meta, sign
from tests.dev.test_approvals import H, World
from tests.dev.test_dep_controller import ORG, Registry, publish
from tests.dev.test_dependency_admission import DOC
from tests.dev.test_integration_flow import DIRECTORY, Clock, Platform
from tests.dev.test_run_permissions import CTX, ask_bundle, ask_rules, fresh_ask, request, run_view  # noqa: F401
from tests.dev.timely import needs_timely_decisions
from tests.dev.k5_fixtures import admit_synthetic, k5_project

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
                 idempotency_key="c", data=k5_project(**{"project_id": pid, "request_accepted": True, "owner": "olivia",
                                            "risk_class": "LOW", "budget": {"tokens": 1000, "cost_usd": 5.0,
                                                                            "wall_seconds": 3600}}))
    admit_synthetic(p.cp, pid)          # checkpoint 27 CP26-02: no dependency path for an unadmitted project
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
        p.cp.approvals.grant(out.approval_id, SEC, rec["binds_digest"], decision=signed_answer(out.approval_id, SEC["id"]))          # the authorised human approves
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
    p.cp.approvals.grant(rid, SEC, digest, decision=signed_answer(rid, SEC["id"]))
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
    caller; the approval stayed REQUESTED (and a GRANTED one stayed GRANTED).
    Proves AT-FR-GT-05 (policy bundle version, composed plane): activating a new bundle marks the approvals bound to the old one STALE in the announcement's transaction."""
    b2 = _v2(ask_bundle, policy_keys, tmp_path)
    registry = PolicyBundleRegistry(policy_trust)
    registry.load(ask_bundle)
    store, p = _plane(registry)
    pid = new_id("prj")
    p.eng.create("project", pid, project_id=pid, actor={"id": "asmh-scheduler", "kind": "service"},
                 idempotency_key="c", data=k5_project(**{"project_id": pid, "request_accepted": True, "owner": "olivia",
                                            "risk_class": "LOW", "budget": {"tokens": 1000, "cost_usd": 5.0,
                                                                            "wall_seconds": 3600}}))
    ctx = {**CTX, "project": {**CTX["project"], "id": pid}}
    dec = run_permission_decider(p.cp.policy_engine, context_of=lambda r: ctx, approvals=p.cp.approvals)
    view = run_view(project_id=pid)
    dec.decide(view, request("shell", {"command": "make"}))
    dec.decide(view, request("shell", {"command": "make test"}))
    (a, b) = [r[1] for r in _approvals(store)]
    p.cp.approvals.grant(b, SEC, p.cp.approvals.record(b)["binds_digest"], decision=signed_answer(b, SEC["id"]))
    registry.load(b2)                                       # the activation hook announces the new version
    assert not [h for h in registry.history if h["result"] == "OBSERVER_FAILED"], registry.history
    states = {r[1]: r[2] for r in _approvals(store)}
    assert states[a] == "STALE" and states[b] == "STALE", states  # AT-FR-GT-05: NEGATIVE new-policy-bundle-marks-bound-approvals-stale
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
    p.cp.approvals.grant(rid, SEC, p.cp.approvals.record(rid)["binds_digest"], decision=signed_answer(rid, SEC["id"]))
    assert p.cp.restale_approvals(pid) == []                 # nothing changed: nothing moves
    current["artifact_digests"] = ["sha256:" + "3" * 64]     # the bound artifact gets a new version
    jobs = p.cp.maintenance(pid)
    assert "approval_restale" in jobs.jobs
    assert p.cp.restale_approvals(pid) == [rid]
    assert p.cp.approvals.record(rid)["state"] == "STALE"


# ------------------------------------------------------------------------------------------ Fpolicy-03 (P2)
@needs_timely_decisions
def test_human_denied_ask_counts_toward_the_rejection_limit(ask_rules):  # noqa: F811
    """Fpolicy-03 (a). Pre-fix: ten retries all answered DENY 'ask_approval_denied_or_expired', none was logged as a
    DENY, run_denials stayed 0 and the run never reached rejection_limit_reached."""
    w, dec = fresh_ask(ask_rules)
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
    # CR-0033 / CP27-03: each request is ONE logged decision equal to its answer (was: the second request logged an
    # ASK and then a derived DENY, two records for one request)
    assert [x["decision"] for x in logged] == ["ASK", "DENY", "DENY", "DENY", "DENY"]
    assert [x["decision_id"] for x in logged[1:]] == [a["decision_id"] for a in answers]  # the answers are the log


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


# ------------------------------------------------------------------------------------------ Fpolicy-04 (P2)
class _Signer:
    def __init__(self, fail=False):
        self.fail, self.calls = fail, 0

    def sign(self, identity, payload, payload_type):
        from asmh.core.api import Unavailable
        self.calls += 1
        if self.fail:
            raise Unavailable("signer zone unreachable")
        return {"payload": "x", "payloadType": payload_type, "signatures": []}


PRJ0 = "prj_01J00000000000000000000000"


def test_crypto_shredded_data_key_leaves_the_kms_file(tmp_path):
    """Fpolicy-04 (a). Pre-fix: the wrapped data key was still on disk in kms.sqlite / its WAL after the 'shred', and
    with the KEK from the same file and a data backup taken before, the plaintext came back."""
    from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap
    import sqlite3
    from asmh.security.privacy import Kms, ProtectedStore
    kms = Kms(tmp_path / "kms.sqlite")
    store = ProtectedStore(tmp_path / "data.sqlite", kms)
    # CR-0029 R3-a: CUSTOMER_DATA is refused by every store in phase 1; the shredded canary is a synthetic class tag
    rid = store.write(PRJ0, "TEST_DATA", b"customer: Jane Roe, card 4111-1111-1111-1111")
    store.backup(tmp_path / "data-backup.sqlite")
    assert store.delete(PRJ0, [rid], reason="erasure", signer=_Signer())["proof"]["records"][0]["outcome"] == "DELETED"
    kms._c.close()
    store._c.close()
    raw = b"".join(p.read_bytes() for p in tmp_path.glob("kms.sqlite*"))
    keks = [r[0] for r in sqlite3.connect(tmp_path / "kms.sqlite").execute("SELECT key FROM kek")]
    found = []
    for i in range(len(raw) - 39):
        for kek in keks:
            try:
                found.append(aes_key_unwrap(kek, raw[i:i + 40]))
            except (InvalidUnwrap, ValueError):
                pass
    assert found == [], "a destroyed data key is still recoverable from the KMS file"


def test_a_deletion_interrupted_before_its_proof_gets_the_proof_at_the_next_run(tmp_path):
    """Fpolicy-04 (b). Pre-fix: with the signer down the record was DELETED with no proof, and the next retention run
    returned [] (the record was no longer ACTIVE): no proof ever."""
    from asmh.core.api import Unavailable
    from asmh.security.privacy import Kms, ProtectedStore
    now = [1_000_000.0]
    kms = Kms(tmp_path / "kms.sqlite", clock=lambda: now[0])
    store = ProtectedStore(tmp_path / "data.sqlite", kms, clock=lambda: now[0])
    rid = store.write(PRJ0, "PROMPT_TRACE", b"trace")
    now[0] += 91 * 86400
    with pytest.raises(Unavailable):
        store.retention_job(signer=_Signer(fail=True))
    assert len(store.pending_deletions()) == 1               # the durable intent survives the failure
    with pytest.raises(Unavailable):
        store.retention_job(signer=_Signer(fail=True))       # still down: still pending, nothing lost
    (out,) = store.retention_job(signer=_Signer())
    assert [(r["record"], r["outcome"]) for r in out["proof"]["records"]] == [(rid, "DELETED")]
    assert store.pending_deletions() == [] and [p["proof"]["proof_id"] for p in store.proofs()] == \
        [out["proof"]["proof_id"]]


def test_lifecycle_job_records_a_stored_proof_whose_plane_record_did_not_commit(tmp_path):
    """Fpolicy-04 (b), LifecycleJob window. Pre-fix: a proof stored by the store but whose record:deletion_proof did
    not commit was never recorded on the plane."""
    from asmh.security.privacy import DELETION_RECORD, Kms, LifecycleJob, ProtectedStore
    store_ = InMemoryStateStore()
    p = Platform(store_, Clock())
    kms = Kms(tmp_path / "kms.sqlite", clock=p.clock.ts)
    data = ProtectedStore(tmp_path / "data.sqlite", kms, clock=p.clock.ts)
    rid = data.write(PRJ0, "SPEC", b"spec")
    out = data.delete(PRJ0, [rid], reason="owner request", signer=_Signer())   # the process stops here
    LifecycleJob(data, signer=_Signer(), engine=p.eng).run()
    with store_.read() as u:
        recs = [x.data["proof_id"] for x in u.projections.list(f"record:{DELETION_RECORD}")]
    assert recs == [out["proof"]["proof_id"]]


# ------------------------------------------------------------------------------------------ Fpolicy-05/08 (P2/P3)
@pytest.fixture
def protected_plane(tmp_path, identity_keys):
    from asmh.core.api import SqliteStateStore
    from asmh.security.api import SigningService
    from tests.dev.test_evidence import TRUST
    from tests.dev.test_integration_flow import SVC
    store = SqliteStateStore(tmp_path / "state.db")
    p = Platform(store, Clock())
    pid = new_id("prj")
    p.eng.create("project", pid, project_id=pid, actor=SVC, idempotency_key="c",
                 data=k5_project(**{"project_id": pid, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "budget": {"tokens": 1000, "cost_usd": 5.0, "wall_seconds": 3600}}))
    signer = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    dp = p.cp.compose_data_protection(data_root=tmp_path / "data", signer=signer, operations_project=pid,
                                      backups_root=tmp_path / "backups", drills_root=tmp_path / "drills",
                                      retention_days={(pid, "PROMPT_TRACE"): 1})
    return p, pid, dp


def test_the_plane_composes_lifecycle_backup_and_drill_jobs(protected_plane):
    """Fpolicy-05. Pre-fix: no ControlPlane composed ProtectedStore/LifecycleJob/BackupSchedule (AttributeError:
    compose_data_protection); maintenance() registered no backup or lifecycle job."""
    from asmh.core.api import NotFound
    from asmh.security.privacy import DELETION_RECORD
    p, pid, dp = protected_plane
    trace = dp.store.write(pid, "PROMPT_TRACE", b"prompt: approve expense 42")
    keep = dp.store.write(pid, "SPEC", b"managers approve expenses")
    jobs = p.cp.maintenance(pid)
    assert {"data_lifecycle", "kms_backup", "backup", "restore_drill"} <= set(jobs.jobs)
    ran = jobs.run_due()
    assert all(ran[n] == "RAN" for n in ("data_lifecycle", "kms_backup", "backup", "restore_drill")), ran
    p.clock.advance(days=2)
    assert jobs.run_due()["data_lifecycle"] == "RAN"
    with pytest.raises(NotFound):
        dp.store.read(pid, trace)
    assert dp.store.read(pid, keep) == b"managers approve expenses"
    with p.store.read() as u:
        assert [[dict(o) for o in x.data["outcomes"]] for x in u.projections.list(f"record:{DELETION_RECORD}")] \
            == [[{"record": trace, "outcome": "DELETED"}]]
        (drill,) = [x.data for x in u.projections.list("record:restore_drill")]
    assert drill["verdict"] == "PASS"


def test_the_drill_fails_when_restored_data_cannot_be_decrypted(protected_plane):
    """Fpolicy-08. Pre-fix: the drill only row-counted the data store, so a backup whose records no key can decrypt
    (the KMS lost) still PASSed."""
    from asmh.security.api import DrillFailed
    p, pid, dp = protected_plane
    dp.store.write(pid, "SPEC", b"managers approve expenses")
    dp.backups.backup()
    with dp.kms._lock:
        dp.kms._c.execute("DELETE FROM dek")                  # the KMS's keys are lost
    with pytest.raises(DrillFailed, match="KMS cannot decrypt"):
        dp.backups.drill()


# ------------------------------------------------------------------------------------------ Fpolicy-06 (P2)
def test_gateway_redacts_tool_use_input_thinking_and_the_telemetry_patterns():
    """Fpolicy-06. Pre-fix: tool_use input strings and thinking text were forwarded unredacted; github_pat_, bearer
    tokens and card numbers passed (0 redactions)."""
    import json
    from asmh.security.model_routes import redact_request
    akia, ghp, pat = "AKIAABCDEFGHIJKLMNOP", "ghp_" + "a" * 30, "github_pat_" + "B" * 30
    msgs = [{"role": "user", "content": f"{pat} / Authorization: Bearer {'Zz9' * 10} / card 4111 1111 1111 1111 "
                                        "/ git as builder@asmh.invalid"},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": f"the token is {ghp}", "signature": "sig-unchanged"},
                {"type": "tool_use", "id": "toolu_1", "name": "shell",
                 "input": {"command": f"aws configure set aws_access_key_id {akia}", "env": [akia]}}]}]
    out, n = redact_request(json.dumps({"model": "m", "max_tokens": 10, "messages": msgs}).encode())
    sent = out.decode()
    for leaked in (akia, ghp, pat, "Zz9Zz9Zz9", "4111 1111 1111 1111"):
        assert leaked not in sent, leaked
    body = json.loads(sent)
    blocks = body["messages"][1]["content"]
    assert blocks[0]["signature"] == "sig-unchanged" and blocks[1]["id"] == "toolu_1" and blocks[1]["name"] == "shell"
    assert "builder@asmh.invalid" in sent and n >= 6


# ------------------------------------------------------------------------------------------ Fpolicy-07 (P3)
def test_gateway_builder_takes_the_committed_risk_class_and_task_data_classes():
    """Fpolicy-07. Pre-fix: the builder used the caller's risk_class ("LOW") and data classes (SOURCE_CODE) for a run
    of a HIGH-risk project whose task records CUSTOMER_DATA."""
    from asmh.core.store import projection
    from asmh.security.api import RunRequirements
    store = InMemoryStateStore()
    p = Platform(store, Clock())
    pid, tid, rid = new_id("prj"), new_id("tsk"), new_id("run")
    with store.transaction() as u:
        u.projections.put(projection("project", pid, "ACTIVE", 1, {"project_id": pid, "risk_class": "HIGH"}))
        u.projections.put(projection("task", tid, "RUNNING", 1, {"project_id": pid, "data_classes": ["CUSTOMER_DATA"]}))
        u.projections.put(projection("execution_run", rid, "RUNNING", 1, {"project_id": pid, "task_id": tid}))
    req, risk = p.cp._run_model_terms(rid, RunRequirements(frozenset({"SOURCE_CODE"})), "LOW")
    assert risk == "HIGH" and req.data_classes == frozenset({"SOURCE_CODE", "CUSTOMER_DATA"})


# ------------------------------------------------------------------------------------------ Fpolicy-09 (P3)
def test_run_token_claims_are_bound_to_the_runs_committed_task_and_project():
    """Fpolicy-09. Pre-fix: `issue` signed any caller-supplied project/task claim for a run with a valid lease, and a
    task without current_run_id lent its lease to any run id naming it."""
    from asmh.core.api import PolicyDenied
    from asmh.core.store import projection
    from asmh.security.api import EngineRunLeases, WorkloadIdentityIssuer
    store = InMemoryStateStore()
    p = Platform(store, Clock())
    pid, other, tid, rid = new_id("prj"), new_id("prj"), new_id("tsk"), new_id("run")
    exp = p.clock.ts() + 600
    with store.transaction() as u:
        u.projections.put(projection("task", tid, "RUNNING", 1, {"project_id": pid, "lease_token": 3,
                                                                  "lease_id": "lse_01J00000000000000000000001", "lease_expires": exp}))
        u.projections.put(projection("execution_run", rid, "RUNNING", 1, {"project_id": pid, "task_id": tid}))
    leases = EngineRunLeases(p.eng)
    assert leases.lease(rid) is None                          # no current_run_id: the lease is lent to no run
    with store.transaction() as u:
        t = u.projections.get("task", tid)
        u.projections.put(projection("task", tid, "RUNNING", 2, {**dict(t.data), "current_run_id": rid}))
    iss = WorkloadIdentityIssuer({"k1": b"k" * 32}, "k1", leases, clock=p.clock.ts)
    iss.issue(run_id=rid, task_id=tid, project_id=pid, fencing_token=3, audience="control_plane_run_api")
    with pytest.raises(PolicyDenied, match="committed task and project"):
        iss.issue(run_id=rid, task_id=tid, project_id=other, fencing_token=3, audience="control_plane_run_api")
