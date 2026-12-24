"""Checkpoint 30 (E03, CP26-02 / CR-0029; checkpoint 29 re-review section 3 R1a and its equivalent-defect audit): every
route that lets a run COMMIT, CONTINUE or EXECUTE asks the run's CURRENT data admission, not only the permission and
proposals routes.

The equivalent defects (same class as R1a, inside gate E03):
(1) the B2 RESULT route (asmh/adapters/runflow.py EngineRunSink._result: K2 R12 coupled with T06) recorded the run's
    result and completed the run without asking the run's current data admission: with the owner's key revoked, the
    admission record altered, the project's repository changed after the signed admission or the governance phase
    profile unusable, a COMPLETED result was ACCEPTED, record:run_result written and the task moved to VERIFYING;
(2) the B2 HEARTBEAT route (EngineRunSink._heartbeat) renewed the run's lease in the same situation (the run kept its
    authority to act);
(3) the dependency controller's PEP (asmh/policy/pep.py PolicyEnforcementPoint.admitted_effect, used by
    DependencyController for its admission record and its install) re-checked only the run's stop barrier at effect
    time: an admission revoked after `dep.add` was decided (while the controller bound the closure) still got its
    admission record written.

Required now: (1) a result while the admission does not hold commits no result (no record:run_result, no R12) and the
run fails closed (K2 R13 with failure class POLICY, coupled T10: the task FAILED_TERMINAL with the owner's escalation and
its lease revoked); the reply is a REJECTED result-ack naming the data admission; a CANCELLED result still belongs to
the cancel path. (2) a heartbeat is answered REVOKED (K1 s5: the shim stops the runtime) and renews nothing; the refusal
is logged (request.rejected). (3) the dependency controller's PEP asks the project's (and the requesting run's) current
data admission immediately before the effect, inside the run's admission linearization point. A sink or PEP that
cannot ask refuses (fail closed).

TRUST ANCHOR (unchanged, the one the permission and proposals routes use): ControlPlane.run_data_admission /
data_admission: the governance phase profile at its pinned sha256 (owner-written governance file, reviewed-code pin),
the plane's reviewer register (the owner's ACTIVE OWNER_APPROVER key), the write-once record:data_admission equal to the
after-state of its own hash-chained event and to the committed project, and the run's committed task classes. Who can
write it: the owner (governance file, register, signed statement); any store-level writer can alter the record (that
is detected: the record must equal its own event) or the register file (E02 trusted-store class, named residual).
Probes (each on the result, heartbeat and dependency routes): ABSENT (profile absent), EMPTY (profile empty), OLDER COPY
(profile older copy; the project's repository changed after the signed admission), ALTERED TOGETHER WITH ITS OWN
METADATA (profile with a recomputed sha256 field; the admission record rewritten with its binding digest recomputed),
ALTERNATE PATH / ROOT (profile at another path / root); plus the owner key revoked.
"""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, new_id, thaw
from tests.dev.test_cp26_pol08_suspension import escalations, result_body, settle
from tests.dev.test_cp27_run_admission import Run, _dep_request, _dependency
from tests.dev.test_cp28_profile_fail_closed import _use_profile
from tests.dev.test_cp29_reply_cache_admission import INVALIDATIONS, _invalidate
from tests.dev.test_integration_flow import _b2_call
from tests.dev.test_run_permissions import ask_bundle  # noqa: F401  (session fixture: base bundle + shell ASK)

RESULT_RECORD = "record:run_result"


# ------------------------------------------------------------------------------------------------------- helpers
def _post(w, endpoint, body, *, key=None):
    t = w.p.proj("task", w.impl)
    full = {"run_id": w.run, "lease_id": t.data["lease_id"], "fencing_token": t.data["lease_token"],
            "idempotency_key": key or "k-" + new_id("evt"), **body}
    return w.b2.handle(endpoint, w.run, token=w.bearer, idempotency_key=full["idempotency_key"], body=full), full


def _result_record(w):
    return w.p.proj(RESULT_RECORD, w.run)


def _run_events(w, transition):
    return [e for e in w.p.store.iter_events() if e.subject_id == w.run and e.type != "request.rejected"
            and (thaw(e.payload).get("command") or {}).get("transition_id") == transition]


def _rejections(w, endpoint):
    return [thaw(e.payload) for e in w.p.store.iter_events() if e.type == "request.rejected"
            and e.subject_id == w.run and thaw(e.payload).get("endpoint") == endpoint]


def _heartbeat(w):
    return _b2_call(w.p, w.b2, "heartbeat", w.run, w.bearer, {"ts": w.p.clock.iso()})


# ================================================================================================ positive controls
def test_positive_control_an_admitted_run_heartbeats_and_completes(tmp_path, base_registry):
    """Valid owner-signed admission and the pinned profile: the heartbeat renews the lease and the COMPLETED result is
    ACCEPTED (record:run_result ACCEPTED, run COMPLETED, task VERIFYING)."""
    w = Run(tmp_path, base_registry)
    exp0 = w.p.proj("task", w.impl).data["lease_expires"]
    w.clock.advance(seconds=30)
    hb = _heartbeat(w)
    assert hb.status == 200 and hb.body["status"] == "OK", hb.body
    assert w.p.proj("task", w.impl).data["lease_expires"] > exp0  # AT-NFR-PR-06: POSITIVE admitted-run-heartbeat-renews
    r, _ = _post(w, "result", result_body(w.impl))
    assert r.status == 202 and r.body["status"] == "ACCEPTED", r.body  # AT-NFR-PR-06: POSITIVE admitted-run-result-accepted
    assert _result_record(w).data["outcome"] == "ACCEPTED"
    assert w.p.state("execution_run", w.run) == "COMPLETED" and w.p.state("task", w.impl) == "VERIFYING"


# ======================================================================= (1) the result route asks the admission
@pytest.mark.parametrize("case", INVALIDATIONS)
def test_a_result_is_not_committed_when_the_runs_current_admission_does_not_hold(tmp_path, base_registry,
                                                                                monkeypatch, case):
    """After the run's admission is invalidated (each trust-anchor probe), a COMPLETED result commits nothing of the
    run's: no record:run_result, no R12, the task never reaches VERIFYING. The run fails closed: R13 with failure class
    POLICY coupled with T10 (the task FAILED_TERMINAL, the owner's escalation, the lease revoked). Pre-fix: ACCEPTED,
    record:run_result ACCEPTED, run COMPLETED, task VERIFYING."""
    w = Run(tmp_path, base_registry)
    _invalidate(w, case, tmp_path, monkeypatch)
    assert w.p.cp._run_admission_problem(w.run)
    r, _ = _post(w, "result", result_body(w.impl))
    assert r.status == 202 and r.body["status"] == "REJECTED", r.body  # AT-NFR-PR-06: NEGATIVE invalid-admission-result-not-committed
    assert "data admission" in r.body["errors"][0], r.body
    assert _result_record(w) is None
    assert _run_events(w, "R12") == []
    assert w.p.state("execution_run", w.run) == "FAILED"
    settle(w.p)
    t = w.p.proj("task", w.impl)
    assert t.state == "FAILED_TERMINAL", t.state  # AT-NFR-PR-06: NEGATIVE invalid-admission-result-fails-the-run-closed
    (r13,) = _run_events(w, "R13")
    cmd = thaw(r13.payload["command"]["payload"])
    assert cmd["failure"]["class"] == "POLICY" and "result" not in cmd and "data admission" in cmd["failure"]["detail"]
    assert escalations(w.p.store, w.impl)


@pytest.mark.parametrize("status", ["COMPLETED", "FAILED"])
def test_a_failed_or_completed_result_after_the_owner_key_revocation_never_records_the_runs_result(tmp_path,
                                                                                                  base_registry,
                                                                                                  status):
    """Whatever the run reports (COMPLETED, or FAILED with a retryable class that would give it another attempt) its
    result content is not stored and the run fails closed with POLICY."""
    w = Run(tmp_path, base_registry)
    _invalidate(w, "owner-key-revoked", None, None)
    body = result_body(w.impl)
    if status == "FAILED":
        body = {**body, "status": "FAILED", "failure": {"class": "INFRASTRUCTURE", "detail": "host lost"}}
        del body["commit"]
    r, _ = _post(w, "result", body)
    assert r.body["status"] == "REJECTED" and _result_record(w) is None, r.body
    settle(w.p)
    assert w.p.state("execution_run", w.run) == "FAILED" and w.p.state("task", w.impl) == "FAILED_TERMINAL"


def test_a_result_accepted_before_the_revocation_is_replayed_as_its_receipt_and_commits_nothing_new(tmp_path,
                                                                                                   base_registry):
    """Exactly-once: a result ACCEPTED while the run was admitted, re-sent with the same key after the owner's key was
    revoked, gets its stored ack; no new event, the run stays COMPLETED."""
    w = Run(tmp_path, base_registry)
    first, body = _post(w, "result", result_body(w.impl), key="k-result-retry-0000000001")
    assert first.body["status"] == "ACCEPTED", first.body
    _invalidate(w, "owner-key-revoked", None, None)
    n = len(list(w.p.store.iter_events()))
    again = w.b2.handle("result", w.run, token=w.bearer, idempotency_key=body["idempotency_key"], body=dict(body))
    assert again.status == first.status and again.body == first.body
    assert len(list(w.p.store.iter_events())) == n
    assert w.p.state("execution_run", w.run) == "COMPLETED"


def test_a_cancelled_result_still_belongs_to_the_cancel_path(tmp_path, base_registry):
    """Stop bookkeeping keeps working: a CANCELLED result is acknowledged (the cancel path, R09/R11, owns the run's
    end) and nothing else is changed by the admission check."""
    w = Run(tmp_path, base_registry)
    _invalidate(w, "owner-key-revoked", None, None)
    body = {**result_body(w.impl), "status": "CANCELLED"}
    del body["commit"]
    r, _ = _post(w, "result", body)
    assert r.status == 202 and r.body["status"] == "ACCEPTED", r.body
    assert w.p.state("execution_run", w.run) == "RUNNING" and _result_record(w) is None


def test_a_refused_admission_check_that_raises_refuses_the_result(tmp_path, base_registry, monkeypatch):
    """A data-admission port that cannot answer refuses (fail closed), as on the proposals route."""
    w = Run(tmp_path, base_registry)

    def broken(run_id):
        raise OSError("register unreadable")
    monkeypatch.setattr(w.p.cp, "_run_admission_problem", broken)
    w2 = w.p.cp.run_endpoints(policy=w.p.cp.run_permissions(), policy_bundle=lambda r: None, run_identity=w.ids)
    t = w.p.proj("task", w.impl)
    body = {"run_id": w.run, "lease_id": t.data["lease_id"], "fencing_token": t.data["lease_token"],
            "idempotency_key": "k-result-broken-000000001", **result_body(w.impl)}
    r = w2.handle("result", w.run, token=w.bearer, idempotency_key=body["idempotency_key"], body=body)
    assert r.body["status"] == "REJECTED" and "could not be checked" in r.body["errors"][0], r.body
    assert _result_record(w) is None and w.p.state("execution_run", w.run) == "FAILED"


# ==================================================================== (2) the heartbeat route asks the admission
@pytest.mark.parametrize("case", INVALIDATIONS)
def test_a_heartbeat_renews_nothing_when_the_runs_current_admission_does_not_hold(tmp_path, base_registry,
                                                                                 monkeypatch, case):
    """After the invalidation the heartbeat is answered REVOKED (the shim stops the runtime) and the lease is NOT
    renewed; the refusal is logged as request.rejected naming the data admission. Pre-fix: 200 OK and the lease
    renewed (the run kept its authority to act)."""
    w = Run(tmp_path, base_registry)
    _invalidate(w, case, tmp_path, monkeypatch)
    exp0 = w.p.proj("task", w.impl).data["lease_expires"]
    w.clock.advance(seconds=30)
    hb = _heartbeat(w)
    assert hb.status == 200 and hb.body["status"] == "REVOKED", hb.body  # AT-NFR-PR-06: NEGATIVE invalid-admission-heartbeat-revoked
    assert w.p.proj("task", w.impl).data["lease_expires"] == exp0  # AT-NFR-PR-06: NEGATIVE invalid-admission-lease-not-renewed
    (rej,) = _rejections(w, "heartbeat")
    assert rej["reason"] == "DATA_ADMISSION_REFUSED" and "data admission" in rej["detail"], rej


@pytest.mark.parametrize("case", ["absent", "altered-with-metadata"])
def test_the_heartbeat_check_keeps_no_state_a_restored_profile_renews_again(tmp_path, base_registry, monkeypatch,
                                                                            case):
    w = Run(tmp_path, base_registry)
    _use_profile(case, tmp_path, monkeypatch)
    w.clock.advance(seconds=30)
    assert _heartbeat(w).body["status"] == "REVOKED"
    monkeypatch.undo()
    exp0 = w.p.proj("task", w.impl).data["lease_expires"]
    w.clock.advance(seconds=30)
    hb = _heartbeat(w)
    assert hb.body["status"] == "OK" and w.p.proj("task", w.impl).data["lease_expires"] > exp0, hb.body


def test_a_sink_without_an_admission_port_renews_and_completes_nothing(tmp_path, base_registry):
    """Fail closed: C's run sink composed with a lease renewal port but no data-admission port renews nothing, and a
    result is not committed (the run fails closed)."""
    from asmh.adapters.runflow import EngineRunDirectory, EngineRunSink
    from tests.dev.k1_support import POLICY_BUNDLE
    w = Run(tmp_path, base_registry)
    sink = EngineRunSink(w.p.cp.engine, renew=w.p.cp.leases.renew)
    view = EngineRunDirectory(w.p.store, authenticate=lambda b: None, policy_bundle=lambda r: POLICY_BUNDLE,
                              clock=w.clock.dt).view(w.run)
    t = w.p.proj("task", w.impl)
    head = {"run_id": w.run, "lease_id": t.data["lease_id"], "fencing_token": t.data["lease_token"]}
    pre = sink.prepare("heartbeat", view, {**head, "idempotency_key": "k-hb-no-port-0000001", "ts": w.p.clock.iso()})
    assert pre.get("status") == "REVOKED", pre
    assert w.p.proj("task", w.impl).data["lease_expires"] == t.data["lease_expires"]
    ack = sink.prepare("result", view, {**head, "idempotency_key": "k-res-no-port-000001", **result_body(w.impl)})
    assert ack["status"] == "REJECTED" and _result_record(w) is None, ack
    assert w.p.state("execution_run", w.run) == "FAILED"


# ======================================================== (3) the dependency controller's PEP asks the admission
@pytest.mark.parametrize("case", INVALIDATIONS)
def test_a_dependency_admission_revoked_after_dep_add_was_decided_records_nothing(tmp_path, base_registry,
                                                                                 monkeypatch, case):
    """The run's dep.add is decided (policy_input checked the data admission then); while the controller binds the
    closure the admission is invalidated. Pre-fix: the PEP's effect-time check asked only the run's stop barrier and
    the closure's admission record was written (ADMITTED). Now: refused immediately before the effect (PolicyDenied
    naming the data admission), no record:dependency_admission exists."""
    import asmh.security.dep_controller as dc
    w = Run(tmp_path, base_registry)
    ctl, reg = _dependency(w, tmp_path)
    real = dc.bind_closure

    def bind(*a, **kw):
        _invalidate(w, case, tmp_path, monkeypatch)
        return real(*a, **kw)
    monkeypatch.setattr(dc, "bind_closure", bind)
    try:
        with pytest.raises(PolicyDenied, match="data admission") as exc:  # AT-NFR-PR-06: NEGATIVE invalid-admission-dependency-effect-refused
            _dep_request(ctl, w)
        assert "admits no new action" not in str(exc.value)          # not the stop barrier: the data admission
        with w.p.store.read() as u:
            assert list(u.projections.list("record:dependency_admission")) == []
    finally:
        reg.close()


def test_the_install_effect_asks_the_admission_immediately_before_it_runs(tmp_path, base_registry, monkeypatch):
    """An admission recorded while the run was admitted; the install's authority is re-established (current: dep.add
    re-enforced, data admission checked), then the owner key is revoked before the install effect runs: the install
    is refused at the effect (pre-fix: installed)."""
    import asmh.security.dep_controller as dc
    w = Run(tmp_path, base_registry)
    ctl, reg = _dependency(w, tmp_path)
    try:
        out = _dep_request(ctl, w)
        assert out.status == "ADMITTED", out  # AT-NFR-PR-06: POSITIVE admitted-run-dependency-admitted
        installed = []
        real_current = ctl.current

        def current(*a, **kw):
            got = real_current(*a, **kw)
            _invalidate(w, "owner-key-revoked", None, None)      # revoked after the authority check, before the effect
            return got
        monkeypatch.setattr(ctl, "current", current)
        monkeypatch.setattr(dc, "install_admitted", lambda *a, **kw: installed.append(a) or "installed")
        with pytest.raises(PolicyDenied, match="data admission"):
            ctl.install(out.admission_id, tmp_path / "target", subject=w.subject)
        assert installed == []
    finally:
        reg.close()


def test_a_pep_composed_with_an_admission_port_refuses_when_the_port_fails(tmp_path, base_registry):
    """Unit form at the PEP: the admission port's answer (or its failure) decides before the effect runs; without a
    port the PEP behaves as before (the run permission decider's PEP: B2 has its own final check)."""
    from asmh.policy.api import PolicyEnforcementPoint
    w = Run(tmp_path, base_registry)
    ran = []

    def broken(inp):
        raise OSError("unreadable")
    for port, expect in ((lambda inp: "the project's data admission is revoked", "revoked"), (broken, "could not")):
        pep = PolicyEnforcementPoint(w.p.cp.policy_engine, admission=port)
        with pytest.raises(PolicyDenied, match=expect):
            pep.admitted_effect({"subject": w.subject}, lambda: ran.append(1))
    assert ran == []
    pep = PolicyEnforcementPoint(w.p.cp.policy_engine, admission=lambda inp: None)
    assert pep.admitted_effect({"subject": w.subject}, lambda: "ran") == "ran"
