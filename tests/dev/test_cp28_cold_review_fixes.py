"""Checkpoint 28, cold review of the checkpoint 28 integration head (cp28i): four defects and one audit gap.

D1 (regression from CP27-01, NFR-PR-06 / FR-POL-08): while the governance phase profile was unusable the engine's
write rule (asmh.core.data_admission.data_refusal, every engine write) and the state store's own class gate refused
EVERY record that names a data class, so the control plane could no longer stop a run: T07 (its checkpoint of the
run's record, its escalation), the T10 fallback, lease expiry and cancellation were all refused, and the task stayed
RUNNING (reviewer probes C / C2: "task RUNNING"). Required: a profile problem refuses what ADMITS or MOVES data (a
record created with a class, a class added to an existing record, content stores, the model gateway, a runtime start or
resume, a tool call) and NOT a stop/cleanup/fail write that rewrites an existing record without adding a class; a stop
transition (STOP_TRANSITIONS) may create the audit record of the stop (its escalation approval, EVIDENCE_AUDIT).

D2 (CP27-01 route missed): the B2 permission route never consulted the run's data admission, so a tool call of a run
whose admission was refused (its task names SOURCE_CODE, no usable profile) was ALLOWed (probe D). Required: one LOGGED
DENY ["fail_closed", "data_admission_refused"], settled once per request key. It is NOT one of CR-0033's platform causes
(decision_deadline, pdp_error:*, no_verified_bundle, endpoint_timeout, endpoint_error:*): an ordinary, counted DENY.

D3 (CP27-03 / NFR-PF-01): the engine checked its deadline before COMMIT, the endpoint's settlement waited without bound
for the engine's lock and then replayed the late ALLOW (probe B: commit delayed 0.4 s -> ALLOW logged and answered after
827 ms), latency_ms was measured before the log write, the endpoint's window started at `_decide` instead of at the
request's receipt, and the server window equalled the shim's own 250 ms. Required: the write is bounded (lock wait to the
deadline, the deadline checked after the append and again after COMMIT: a non-DENY committed late is never answered or
replayed), the settlement waits a bounded time (then 503), the window starts at receipt, and the server window plus its
settlement bound plus a transport margin fits inside the shim's 250 ms (the frozen K1 / NFR-PF-01 numbers unchanged).

D4 (CP27-02/03 boundary): at the rejection limit a re-send of an earlier ALLOWed request key was answered 200 ALLOW (the
refusal found the settled ALLOW under the key and returned it) beside a request.rejected REJECTION_LIMIT_REACHED (probe
A). Required: a refusal never answers a settled non-DENY: 409 REJECTION_LIMIT_REACHED with no decision body; the same
for the loop monitor's refusal and an engine replay for a stopped run (Conflict REQUEST_REFUSED).

Audit gap: a logged ALLOW decided by an ASK's GRANTED approval did not name the grant: its record now carries
`ask_approval: {approval_id, outcome}`.

TRUST ANCHOR (D1/D2): the phase profile rule trusts governance/phase-profile.json at the module's own repository root,
accepted only at its pinned sha256 (owner-written file, reviewed-code pin; unchanged); the D1 relaxation trusts the
record's data as COMMITTED in the same store transaction (written only through the engine / the store) and the K2
transition id the transition engine is applying (code; STOP_TRANSITIONS is a code constant). D2 trusts the plane's own
run_data_admission (committed run, committed task classes, the owner-signed admission re-verified with the register).
Probes: ABSENT / EMPTY / ALTERED TOGETHER WITH ITS OWN METADATA / OLDER COPY / ALTERNATE PATH / ALTERNATE ROOT of the
profile (each: the stop still commits, a new class is still refused, the tool call is a logged DENY).
"""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager

import pytest

from asmh.core import data_admission as DA
from asmh.core.api import Conflict, PolicyDenied, Unavailable, new_id, record_digest, thaw
from asmh.core.eventlog import EventDraft
from asmh.core.transitions import CREATED_TYPE
from asmh.policy.engine import platform_cause
from tests.dev.policy_fixtures import signed_answer
from tests.dev.test_cp26_pol08_suspension import (ALLOWED, DENIED, _production_checkpoint_port, ask, escalations,
                                                  settle, suspensions, terminal_failures)
from tests.dev.test_cp27_run_admission import SHELL, SVC, Run
from tests.dev.test_cp28_profile_fail_closed import NEGATIVE_CASES, _use_profile
from tests.dev.test_run_permissions import ask_bundle  # noqa: F401  (session fixture: base bundle + shell ASK)
from tests.dev.timely import late_on_purpose, needs_timely_decisions

REQUEST_REFUSED = "REQUEST_REFUSED"          # asmh.policy.api.REQUEST_REFUSED (literal: the pre-fix probe imports it not)

PRJ_SVC = {"id": "asmh-cp", "kind": "service"}


# ------------------------------------------------------------------------------------------------------- helpers
def _body(w, key, call):
    tool, params = call
    t = w.p.proj("task", w.impl)
    return {"run_id": w.run, "lease_id": t.data["lease_id"], "fencing_token": t.data["lease_token"],
            "idempotency_key": key, "tool": tool, "params": params, "params_digest": record_digest(params)}


def _send(w, key, call):
    return w.b2.handle("permission", w.run, token=w.bearer, idempotency_key=key, body=_body(w, key, call))


def _decided(w, decision_id=None):
    out = [e for e in w.p.store.iter_events() if e.type == "policy.decided" and e.payload.get("run_id") == w.run]
    return [e for e in out if decision_id is None or e.payload.get("decision_id") == decision_id]


def _rejected(w):
    return [e for e in w.p.store.iter_events() if e.type == "request.rejected"]


def _source_code_task(w):
    """The run's task names its data class (as a composer that declares the run's classes does)."""
    t = w.p.proj("task", w.impl)
    w.p.cp.engine.record_data("task", w.impl, {"data_classes": ["SOURCE_CODE"]}, expected_version=t.version,
                              project_id=w.p.prj, actor=SVC, note="the task names its data class")


# ========================================================================================== D1: stop still commits
@pytest.mark.parametrize("case", NEGATIVE_CASES)
def test_d1_broken_profile_run_at_its_limit_is_suspended_by_t07(tmp_path, base_registry, monkeypatch, case):
    """Reviewer probe C on the real path, every profile probe: the run reaches its rejection limit while the profile
    is unusable; the deferred T07 (checkpoint of the run's EXISTING record, its escalation approval) commits. Pre-fix:
    the task stayed RUNNING (every write of a record naming a class refused)."""
    w = Run(tmp_path, base_registry)
    _use_profile(case, tmp_path, monkeypatch)
    w.deny(3)
    settle(w.p)
    t = w.p.proj("task", w.impl)
    assert t.state == "SUSPENDED", t.state  # AT-NFR-PR-06: NEGATIVE profile-problem-run-at-limit-still-suspended
    assert len(suspensions(w.p.store, w.impl)) == 1
    assert w.p.state("execution_run", w.run) == "SUSPENDED"
    assert [a.data["kind"] for a in escalations(w.p.store, w.impl)] == ["ESCALATION"]


def test_d1_broken_profile_checkpoint_refused_the_t10_fallback_fails_the_task(tmp_path, base_registry, monkeypatch):
    """The T10 fallback: the plane's production checkpoint port refuses (no context bundle), T07 is impossible; with
    no usable profile T10 (FAILED_TERMINAL, owner escalation, the run cancelled) still commits. Pre-fix: refused
    ("task write refused: data classified SPEC ..."), the task stayed RUNNING."""
    w = Run(tmp_path, base_registry)
    w.p.cp.run_checkpoint = _production_checkpoint_port(w.p)
    _use_profile("absent", tmp_path, monkeypatch)
    w.deny(3)
    settle(w.p)
    t = w.p.proj("task", w.impl)
    assert t.state == "FAILED_TERMINAL", t.state  # AT-NFR-PR-06: NEGATIVE profile-problem-t10-fallback-still-commits
    assert len(terminal_failures(w.p.store, w.impl)) == 1
    assert w.p.state("execution_run", w.run) in ("CANCELLING", "CANCELLED")
    assert len(escalations(w.p.store, w.impl)) == 1


def test_d1_reviewer_probe_c2_suspend_directly(tmp_path, base_registry, monkeypatch):
    """Reviewer probe C2: RejectionLimitSuspension.suspend with no usable profile. Pre-fix: {'suspended': False,
    'failed': False, 'state': 'RUNNING'} (checkpoint: execution_run write refused; T10: task write refused)."""
    w = Run(tmp_path, base_registry)
    _use_profile("altered-with-metadata", tmp_path, monkeypatch)
    with w.p.cp.mutations:                                  # the deferred suspension cannot run in between
        w.deny(3)
        res = w.p.cp.rejection.suspend(w.run)
    assert res.get("suspended") is True and res["state"] == "SUSPENDED", res  # AT-NFR-PR-06: NEGATIVE profile-problem-suspend-commits


@pytest.mark.parametrize("case", ["absent", "older-copy", "alternate-root"])
def test_d1_broken_profile_lease_expiry_commits_and_no_new_run_starts(tmp_path, base_registry, monkeypatch, case):
    """Lease expiry (R14 + T08) is a stop: it commits with no usable profile; the restart it would lead to is a NEW
    run (a record created with its class): refused, so the task is not leased to a new runtime."""
    w = Run(tmp_path, base_registry)
    _use_profile(case, tmp_path, monkeypatch)
    w.clock.advance(hours=2)
    w.p.cp.leases.reap()
    assert w.p.state("execution_run", w.run) == "EXPIRED"  # AT-NFR-PR-06: NEGATIVE profile-problem-lease-expiry-commits
    assert w.p.state("task", w.impl) == "READY"
    try:
        w.p.tick()
    except PolicyDenied:
        pass
    with w.p.store.read() as u:
        runs = [r.entity_id for r in u.projections.list("execution_run") if r.data.get("task_id") == w.impl]
    assert runs == [w.run], runs  # AT-NFR-PR-06: NEGATIVE profile-problem-no-new-runtime-start
    assert w.p.state("task", w.impl) == "READY"


def test_d1_broken_profile_cancellation_commits(tmp_path, base_registry, monkeypatch):
    """An owner's cancel request, R09 and (the adapter never answering) the controller's forced R11 + T19 commit while
    the profile is unusable: the lease is revoked and the task is CANCELLED."""
    from tests.dev.test_at_recovery_cancel import _request_cancel

    class Sandbox:
        destroyed: list = []

        def destroy(self, run_id, *, reason):
            self.destroyed.append((run_id, reason))
    w = Run(tmp_path, base_registry)
    _use_profile("empty", tmp_path, monkeypatch)
    _request_cancel(w.p, w.impl)
    sb = Sandbox()
    cc = w.p.cp.cancellation(w.p.prj, sandbox=sb)
    cc.tick()
    assert w.p.state("execution_run", w.run) == "CANCELLING"
    w.clock.advance(minutes=5)
    out = cc.tick()
    assert out.get("forced") == [w.impl], out
    assert w.p.state("task", w.impl) == "CANCELLED"  # AT-NFR-PR-06: NEGATIVE profile-problem-cancel-commits
    assert w.p.state("execution_run", w.run) == "CANCELLED" and (w.run, "cancel.timeout") in sb.destroyed


@pytest.mark.parametrize("case", NEGATIVE_CASES)
def test_d1_a_new_class_is_still_refused_on_every_write_path(tmp_path, base_registry, monkeypatch, case):
    """What ADMITS data stays refused with no usable profile, every probe: a class added to an existing task, a record
    created with a class (engine and direct store), an existing record re-tagged with another class, a stop scope
    creating anything but its own audit class, and an audit record created outside a stop transition."""
    w = Run(tmp_path, base_registry)
    st = w.p.store
    _use_profile(case, tmp_path, monkeypatch)
    t = w.p.proj("task", w.impl)
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-class-added-to-task-refused
        w.p.cp.engine.record_data("task", w.impl, {"data_classes": ["SOURCE_CODE"]}, expected_version=t.version,
                                  project_id=w.p.prj, actor=SVC, note="adds a class")
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-record-created-with-class-refused
        w.p.cp.engine.put_record("note", new_id("art"), {"data_class": "SPEC", "text": "synthetic"},
                                 project_id=w.p.prj, actor=SVC, idempotency_key="k-" + new_id("evt"))
    run = w.p.proj("execution_run", w.run)
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-retag-refused
        w.p.cp.engine.record_data("execution_run", w.run, {"data_class": "SOURCE_CODE"},
                                  expected_version=run.version, project_id=w.p.prj, actor=SVC, note="re-tag")
    before = _last_seq(st)

    def direct(entity_id, data_class, version=1):
        after = {"entity_type": "record:note", "entity_id": entity_id, "state": "RECORDED", "version": version,
                 "data": {"data_class": data_class, "text": "synthetic"}}
        with st.transaction() as u:
            u.events.append(EventDraft(w.p.prj, CREATED_TYPE, "record:note", entity_id, PRJ_SVC,
                                       {"projection": after}, subject_version=version,
                                       idempotency_key=f"note:{entity_id}:{version}"))
    with pytest.raises(PolicyDenied, match="phase profile"):
        direct(new_id("art"), "TEST_DATA")                             # direct state store: a new record
    with pytest.raises(PolicyDenied, match="phase profile"):
        direct(new_id("art"), "EVIDENCE_AUDIT")                        # the audit class outside a stop transition
    with DA.stop_scope("T07"):
        with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-stop-scope-admits-no-data-class
            direct(new_id("art"), "SOURCE_CODE")
        assert DA.data_refusal("task", {"data_classes": ["SPEC"]}, None, 1)
        assert DA.data_refusal("record:note", {"data_class": "PROMPT_TRACE"}, None, 1)
    assert _last_seq(st) == before
    with pytest.raises(ValueError):
        with DA.stop_scope("T04"):                                  # a start is never a stop scope
            pass
    # the runtime start/resume port and the model gateway still refuse the run (CP27-01 routes, unchanged); the K2
    # lease/start/resume transitions are refused by the transition engine itself, stops are not
    assert w.p.cp._run_admission_problem(w.run) is not None
    for tid in ("T03", "T04", "R03", "R04", "R06", "R07"):
        assert "phase profile" in (DA.start_refusal(tid) or ""), tid  # AT-NFR-PR-06: NEGATIVE profile-problem-start-transitions-refused
    assert DA.start_refusal("T07") is None and DA.start_refusal("T10") is None


@pytest.mark.parametrize("case", ["absent", "altered-with-metadata", "alternate-path"])
def test_d1_outbox_refuses_starting_effects_and_performs_cleanup(tmp_path, base_registry, monkeypatch, case):
    """The outbox re-check at dispatch (asmh.core.outbox OutboxDispatcher._refused): with no usable profile an effect
    that starts an execution environment (runtime.start, sandbox.create, runtime.resume, ...) is refused, a cleanup
    effect of the same run (sandbox.destroy, credentials.revoke, runtime.cancel) is performed. Pre-fix: every effect
    of a subject naming a class was refused (the run's cleanup never happened)."""
    from types import SimpleNamespace
    w = Run(tmp_path, base_registry)
    disp = w.p.cp.dispatcher

    def item(effect):
        return SimpleNamespace(effect=effect, event_id=new_id("evt"),
                               args={"machine": "execution_run", "entity_id": w.run})
    assert disp._refused(item("runtime.start")) is None                 # pinned profile: as before
    _use_profile(case, tmp_path, monkeypatch)
    for eff in ("sandbox.destroy", "credentials.revoke", "runtime.cancel", "lease.revoke"):
        assert disp._refused(item(eff)) is None, eff  # AT-NFR-PR-06: NEGATIVE profile-problem-cleanup-effects-performed
    for eff in ("runtime.start", "sandbox.create", "runtime.resume", "runtime.negotiate"):
        assert "phase profile" in (disp._refused(item(eff)) or ""), eff  # AT-NFR-PR-06: NEGATIVE profile-problem-starting-effects-refused


def test_d1_positive_pinned_profile_and_rewrites_without_a_new_class(tmp_path, base_registry, monkeypatch):
    """POSITIVE: with the pinned profile everything is as before (a class added and a record created are admitted);
    with a broken profile an existing record rewritten with its own classes commits (no admission)."""
    w = Run(tmp_path, base_registry)
    assert DA.phase_profile_problem() is None
    _source_code_task(w)
    assert w.p.proj("task", w.impl).data["data_classes"] == ("SOURCE_CODE",)  # AT-NFR-PR-06: POSITIVE pinned-profile-admits-class
    _use_profile("altered-with-metadata", tmp_path, monkeypatch)
    t = w.p.proj("task", w.impl)
    # checkpoint 30 (CP26-02): a rewrite with the record's own classes commits when it changes only stop / lifecycle
    # bookkeeping fields; an arbitrary field (pre-fix: committed) is refused
    with pytest.raises(PolicyDenied, match="phase profile"):
        w.p.cp.engine.record_data("task", w.impl, {"note_rewrite": True}, expected_version=t.version,
                                  project_id=w.p.prj, actor=SVC, note="not bookkeeping: an arbitrary field")
    w.p.cp.engine.record_data("task", w.impl, {"last_failure": {"source": "bookkeeping"}}, expected_version=t.version,
                              project_id=w.p.prj, actor=SVC, note="a rewrite with the record's own classes")
    assert w.p.proj("task", w.impl).data["last_failure"] == {"source": "bookkeeping"}  # AT-NFR-PR-06: POSITIVE profile-problem-rewrite-without-new-class-commits
    assert DA.data_refusal("task", {"data_classes": ["SOURCE_CODE"], "data_class": "SPEC"}, "RUNNING", 1,
                           previous={"data_classes": ["SOURCE_CODE"], "data_class": "SPEC"}) is None
    assert DA.data_refusal("task", {"data_classes": ["SOURCE_CODE", "SPEC"], "data_class": "SPEC"}, "RUNNING", 1,
                           previous={"data_classes": ["SOURCE_CODE"], "data_class": "SPEC"})


def _last_seq(st):
    with st.read() as u:
        return u.events.last_seq()


# ========================================================================================= D2: the tool-call route
@pytest.mark.parametrize("case", NEGATIVE_CASES)
def test_d2_tool_call_of_a_run_without_data_admission_is_one_logged_counted_deny(tmp_path, base_registry,
                                                                                  monkeypatch, case):
    """Reviewer probe D, every profile probe: the run's task names SOURCE_CODE, the profile is unusable. The tool call
    is answered with ONE logged DENY ["fail_closed", "data_admission_refused"] (engine-written, stage control_plane,
    settled under the request key: a re-send replays it), counted toward the run's limit (not a CR-0033 platform
    cause). Pre-fix: 200 ALLOW ['tool_registered']."""
    w = Run(tmp_path, base_registry)
    _source_code_task(w)
    _use_profile(case, tmp_path, monkeypatch)
    eng = w.p.cp.policy_engine
    before = eng.run_denials(w.run)
    key = "k-" + new_id("evt")
    r = _send(w, key, ALLOWED)
    assert r.status == 200 and r.body["decision"] == "DENY", r.body  # AT-NFR-PR-06: NEGATIVE profile-problem-tool-call-denied
    assert r.body["reasons"][:2] == ["fail_closed", "data_admission_refused"], r.body
    (rec,) = _decided(w, r.body["decision_id"])
    assert rec.payload["decision"] == "DENY" and rec.payload["enforcement"]["stage"] == "control_plane"
    assert platform_cause(rec.payload) is None                      # an ordinary DENY (CR-0033 list unchanged)
    eng.refresh()
    assert eng.run_denials(w.run) == before + 1 and eng.run_platform_denials(w.run) == 0
    again = _send(w, key, ALLOWED)
    assert again.body == r.body and len(_decided(w, r.body["decision_id"])) == 1


def test_d2_admission_port_failure_is_a_logged_deny(tmp_path, base_registry):
    """An admission port that cannot answer counts as a refusal (fail closed), logged once."""
    w = Run(tmp_path, base_registry)
    pol = getattr(w.b2._policy, "inner", w.b2._policy)

    def broken(run):
        raise RuntimeError("admission store unavailable")
    pol.admission_of = broken
    r = _send(w, "k-" + new_id("evt"), ALLOWED)
    assert r.body["decision"] == "DENY" and "data_admission_refused" in r.body["reasons"], r.body  # AT-NFR-PR-06: NEGATIVE admission-port-failure-denied
    assert len(_decided(w, r.body["decision_id"])) == 1


@needs_timely_decisions
def test_d2_positive_admitted_run_is_decided_by_policy(tmp_path, base_registry):
    """POSITIVE: the run's admission holds (pinned profile, admitted project): the bundle decides (ALLOW)."""
    w = Run(tmp_path, base_registry)
    _source_code_task(w)
    assert w.p.cp._run_admission_problem(w.run) is None
    r = _send(w, "k-" + new_id("evt"), ALLOWED)
    assert r.body["decision"] == "ALLOW" and r.body["reasons"] == ["tool_registered"], r.body  # AT-NFR-PR-06: POSITIVE admitted-run-tool-call-decided-by-bundle


# ===================================================================================== D3: bounded decision window
class SlowCommitStore:
    """The engine's view of the plane's store: every transaction's body runs normally; its COMMIT takes `delay` s."""

    def __init__(self, store, delay):
        self._s, self.delay, self.on = store, delay, False

    @contextmanager
    def transaction(self):
        with self._s.transaction() as u:
            yield u
            if self.on:
                time.sleep(self.delay)

    def __getattr__(self, n):
        return getattr(self._s, n)


def test_d3_reviewer_probe_b_an_allow_committed_after_the_deadline_is_never_answered(tmp_path, base_registry):
    """Reviewer probe B on the real path: the decision's COMMIT takes 0.4 s. The answer is no decision (503) within
    the server's budget, never the ALLOW; the log holds the late ALLOW, which this engine never replays (a re-send is
    503 too). Pre-fix: 200 ALLOW after 827 ms (window 250 ms)."""
    from asmh.adapters.sdk import PERMISSION_TIMEOUT_S
    w = Run(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    slow = SlowCommitStore(eng.store, 0.4)
    eng.store = slow
    slow.on = True
    key = "k-" + new_id("evt")
    t0 = time.perf_counter()
    r = _send(w, key, ALLOWED)
    took = time.perf_counter() - t0
    assert not (r.status == 200 and r.body.get("decision") != "DENY"), (r, took)  # AT-NFR-PF-01: NEGATIVE late-commit-never-answered-allow
    assert r.status == 503 and took < PERMISSION_TIMEOUT_S, (r.status, took)
    time.sleep(0.5)                                                   # the decision thread's commit has landed
    slow.on = False
    again = _send(w, key, ALLOWED)
    assert not (again.status == 200 and again.body.get("decision") != "DENY"), again  # AT-NFR-PF-01: NEGATIVE late-commit-never-replayed


@needs_timely_decisions
def test_d3_engine_never_returns_a_non_deny_committed_after_its_deadline(tmp_path, base_registry):
    """The engine's own entry point: a decision whose COMMIT ends after its deadline raises Unavailable (logged, not
    answered); with a fast commit the same decision is ALLOW."""
    w = Run(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    pol = getattr(w.b2._policy, "inner", w.b2._policy)
    run = w.b2.run_view(w.run)
    slow = SlowCommitStore(eng.store, 0.3)
    eng.store = slow
    slow.on = True
    with late_on_purpose(), pytest.raises(Unavailable):  # AT-NFR-PF-01: NEGATIVE engine-late-commit-raises
        pol.decide(run, _body(w, "k-late", ALLOWED), request_key=f"b2:{w.run}:permission:k-late",
                   deadline=time.perf_counter() + 0.1)
    slow.on = False
    d = pol.decide(run, _body(w, "k-fast", ("read_file", {"path": "README9.md"})),
                   request_key=f"b2:{w.run}:permission:k-fast", deadline=time.perf_counter() + 0.25)
    assert d["decision"] == "ALLOW"  # AT-NFR-PF-01: POSITIVE engine-fast-commit-allow


def test_d3_the_settlement_waits_a_bounded_time_for_the_decision_log(tmp_path, base_registry):
    """The decision log is held (a decision still writing): the fail-closed settlement gives up after its bound with
    Unavailable (nothing answered) instead of waiting without limit and replaying whatever settled meanwhile."""
    w = Run(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    pol = getattr(w.b2._policy, "inner", w.b2._policy)
    run = w.b2.run_view(w.run)
    held, release = threading.Event(), threading.Event()

    def hold():
        with eng._lock:
            held.set()
            release.wait(5)
    th = threading.Thread(target=hold)
    th.start()
    held.wait(5)
    try:
        t0 = time.perf_counter()
        with pytest.raises(Unavailable):  # AT-NFR-PF-01: NEGATIVE settlement-wait-is-bounded
            pol.settle(run, _body(w, "k-held", ALLOWED), request_key=f"b2:{w.run}:permission:k-held",
                       cause="endpoint_timeout", wait_s=0.02)
        assert time.perf_counter() - t0 < 0.2
    finally:
        release.set()
        th.join(5)


def test_d3_the_window_starts_at_receipt(tmp_path, base_registry):
    """The time the request spends before the decision is asked (authentication, the run view, the limit check) is
    part of its window: a request that reaches `_decide` with its window gone is never answered ALLOW. Pre-fix: the
    window started at `_decide`: ALLOW answered 0.3 s after receipt."""
    from asmh.adapters.sdk import PERMISSION_TIMEOUT_S
    w = Run(tmp_path, base_registry)
    real = w.b2._runs.view

    def slow_view(run_id):
        time.sleep(0.3)
        return real(run_id)
    w.b2._runs.view = slow_view
    t0 = time.perf_counter()
    r = _send(w, "k-" + new_id("evt"), ALLOWED)
    took = time.perf_counter() - t0
    w.b2._runs.view = real
    assert took > PERMISSION_TIMEOUT_S
    assert not (r.status == 200 and r.body.get("decision") != "DENY"), (r, took)  # AT-NFR-PF-01: NEGATIVE window-starts-at-receipt


def test_d3_server_budget_fits_inside_the_shims_timeout():
    """K1 s2 / NFR-PF-01 (frozen 250 ms, unchanged): the server's decision window plus its settlement bound plus the
    transport margin fits inside the shim's timeout; an endpoint configured otherwise is refused. Pre-fix: server
    window == shim timeout == 250 ms."""
    from asmh.adapters.api import RunEndpoints
    from asmh.adapters.sdk import PERMISSION_TIMEOUT_S
    assert PERMISSION_TIMEOUT_S == 0.25
    with pytest.raises(ValueError):  # AT-NFR-PF-01: NEGATIVE server-window-equal-to-shim-timeout-refused
        RunEndpoints(store=None, runs=None, sink=None, policy=None, permission_timeout_s=PERMISSION_TIMEOUT_S)
    from asmh.adapters.sdk import (PERMISSION_DECISION_WINDOW_S, PERMISSION_SETTLE_WAIT_S,
                                   PERMISSION_TRANSPORT_MARGIN_S)
    assert PERMISSION_TRANSPORT_MARGIN_S > 0
    assert PERMISSION_DECISION_WINDOW_S < PERMISSION_TIMEOUT_S - PERMISSION_TRANSPORT_MARGIN_S  # AT-NFR-PF-01: NEGATIVE server-window-inside-shim-timeout
    assert PERMISSION_DECISION_WINDOW_S + PERMISSION_SETTLE_WAIT_S + PERMISSION_TRANSPORT_MARGIN_S <= \
        PERMISSION_TIMEOUT_S + 1e-9


def test_d3_logged_latency_includes_the_wait_for_the_log(tmp_path, base_registry):
    """latency_ms is measured through the append (the lock wait and BEGIN included), not before the log write.
    Pre-fix: a decision that waited 80 ms for the decision log logged a latency of a few ms."""
    w = Run(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    pol = getattr(w.b2._policy, "inner", w.b2._policy)
    run = w.b2.run_view(w.run)
    pol.decide(run, _body(w, "k-warm", ("read_file", {"path": "README7.md"})))   # warm the path
    orig = eng._write

    def delayed_write(*a, **kw):
        time.sleep(0.08)                                    # the log is busy: the lock and BEGIN wait
        return orig(*a, **kw)
    eng._write = delayed_write
    d = pol.decide(run, _body(w, "k-lat", ("read_file", {"path": "README8.md"})))
    eng._write = orig
    (rec,) = _decided(w, d["decision_id"])
    assert rec.payload["latency_ms"] >= 80, rec.payload["latency_ms"]  # AT-NFR-PF-01: NEGATIVE latency-measured-through-the-write


# ============================================================================================ D4: at the limit
@needs_timely_decisions
def test_d4_reviewer_probe_a_at_limit_resend_of_a_settled_allow_gets_no_decision(tmp_path, base_registry):
    """Reviewer probe A: the run at its limit re-sends an ALLOWed request key. Answer: 409 REJECTION_LIMIT_REACHED with
    no decision body; nothing new is logged for the key; the refusal is recorded (request.rejected). Pre-fix: 200
    ALLOW (the settled ALLOW replayed by the refusal) beside request.rejected REJECTION_LIMIT_REACHED."""
    w = Run(tmp_path, base_registry)
    key = "k-" + new_id("evt")
    body = _body(w, key, ALLOWED)                           # the run's current lease, as the runtime holds it
    r1 = w.b2.handle("permission", w.run, token=w.bearer, idempotency_key=key, body=body)
    assert r1.body["decision"] == "ALLOW"
    with w.p.cp.mutations:  # the at-limit window: the T07 the permission path deferred cannot be applied yet
        w.deny(3)
        assert w.stop_records() and w.p.cp.policy_engine.admission_refusal(w.run) is not None
        n_rej = len(_rejected(w))
        r2 = w.b2.handle("permission", w.run, token=w.bearer, idempotency_key=key, body=body)
    assert r2.status == 409 and r2.body.get("reason") == "REJECTION_LIMIT_REACHED", r2  # AT-FR-POL-08: NEGATIVE at-limit-settled-allow-not-answered
    assert "decision" not in r2.body
    assert len(_decided(w, r1.body["decision_id"])) == 1 and len(_rejected(w)) == n_rej + 1


def test_d4_positive_at_limit_an_unsettled_key_is_one_logged_deny(tmp_path, base_registry):
    """POSITIVE control: at the limit, a request key nothing settled is answered with its one logged DENY
    rejection_limit_reached (CP27-03, unchanged)."""
    w = Run(tmp_path, base_registry)
    key2 = "k-" + new_id("evt")
    body2 = _body(w, key2, ("read_file", {"path": "README5.md"}))
    with w.p.cp.mutations:  # the at-limit window (the deferred T07 not applied yet)
        w.deny(3)
        fresh = w.b2.handle("permission", w.run, token=w.bearer, idempotency_key=key2, body=body2)
    assert fresh.status == 200 and fresh.body["decision"] == "DENY", fresh  # AT-FR-POL-08: POSITIVE at-limit-unsettled-key-logged-deny
    assert "rejection_limit_reached" in fresh.body["reasons"] and len(_decided(w, fresh.body["decision_id"])) == 1


@needs_timely_decisions
def test_d4_at_limit_resend_of_a_settled_modify_gets_no_decision(tmp_path, base_registry):
    """The same for a settled MODIFY (the shell call's network narrowed): 409, no decision."""
    w = Run(tmp_path, base_registry)
    shell = ("shell", {"command": "python -m pytest -q", "network": "host"})
    key = "k-" + new_id("evt")
    body = _body(w, key, shell)
    r1 = w.b2.handle("permission", w.run, token=w.bearer, idempotency_key=key, body=body)
    assert r1.body["decision"] == "MODIFY", r1.body
    with w.p.cp.mutations:  # the at-limit window (the deferred T07 not applied yet)
        w.deny(3)
        r2 = w.b2.handle("permission", w.run, token=w.bearer, idempotency_key=key, body=body)
    assert r2.status == 409 and "decision" not in r2.body, r2  # AT-FR-POL-08: NEGATIVE at-limit-settled-modify-not-answered


@needs_timely_decisions
def test_d4_engine_refusal_and_replay_never_answer_a_settled_non_deny(tmp_path, base_registry):
    """The engine itself: `refuse` under a key a non-DENY settled raises Conflict REQUEST_REFUSED (pre-fix: returned
    the ALLOW); a replay of that key for a run that is now stopped raises it too (pre-fix: the ALLOW)."""
    w = Run(tmp_path, base_registry)
    pol = getattr(w.b2._policy, "inner", w.b2._policy)
    run = w.b2.run_view(w.run)
    key = f"b2:{w.run}:permission:k-settled"
    body = _body(w, "k-settled", ALLOWED)
    assert pol.decide(run, body, request_key=key, deadline=time.perf_counter() + 0.25)["decision"] == "ALLOW"
    with pytest.raises(Conflict) as e:  # AT-FR-POL-08: NEGATIVE refusal-never-answers-settled-allow
        pol.refuse(run, body, reason="LOOP_DETECTED", request_key=key)
    assert e.value.extensions["reason"] == REQUEST_REFUSED
    w.deny(3)
    with pytest.raises(Conflict) as e2:  # AT-FR-POL-08: NEGATIVE replay-for-stopped-run-not-answered
        pol.decide(run, body, request_key=key, deadline=time.perf_counter() + 0.25)
    assert e2.value.extensions["reason"] == REQUEST_REFUSED
    assert len([x for x in _decided(w) if x.payload.get("settlement", {}).get("request_key") == key]) == 1


@needs_timely_decisions
def test_d4_loop_monitor_refusal_of_a_settled_allow_is_no_decision(tmp_path, base_registry):
    """LoopCheckedDecider: the loop monitor suspends on a request whose key an ALLOW settled: no decision (409
    REQUEST_REFUSED at the endpoint), never the ALLOW."""
    from asmh.adapters.api import LoopCheckedDecider
    w = Run(tmp_path, base_registry)
    pol = getattr(w.b2._policy, "inner", w.b2._policy)
    run = w.b2.run_view(w.run)
    key = f"b2:{w.run}:permission:k-loop"
    body = _body(w, "k-loop", ALLOWED)
    assert pol.decide(run, body, request_key=key)["decision"] == "ALLOW"

    class Verdict:
        action, reason = "SUSPEND", "LOOP_DETECTED"

    class Monitor:
        def observe(self, **kw):
            return Verdict()
    loop = LoopCheckedDecider(pol, Monitor())
    with pytest.raises(Conflict) as e:  # AT-FR-POL-08: NEGATIVE loop-refusal-never-answers-settled-allow
        loop.decide(run, body, request_key=key)
    assert e.value.extensions["reason"] == REQUEST_REFUSED


# ======================================================================================== audit: the grant is named
@pytest.fixture
def ask_registry(policy_trust, ask_bundle):
    from asmh.policy.api import PolicyBundleRegistry
    reg = PolicyBundleRegistry(policy_trust)
    reg.load(ask_bundle)
    yield reg
    reg.close()


def test_audit_a_granted_ask_allow_names_its_grant_in_the_log(tmp_path, ask_registry):
    """The ALLOW an ASK's GRANTED approval decides is logged with the grant's id. Pre-fix: the record held only the
    reason ask_approval_granted."""
    w = Run(tmp_path, ask_registry)
    first = ask(w.p, w.b2, w.run, w.bearer, SHELL).body
    assert first["decision"] == "ASK", first      # CI 51614395180: a DENY here printed no reasons
    with w.p.store.read() as u:
        (apr,) = [a for a in u.projections.list("approval") if a.data.get("kind") == "ASK"]
    rec = w.p.cp.approvals.record(apr.entity_id)
    w.p.cp.approvals.grant(apr.entity_id, {"id": "sam-sec", "kind": "human"}, rec["binds_digest"],
                               decision=signed_answer(apr.entity_id, "sam-sec"))
    r = ask(w.p, w.b2, w.run, w.bearer, SHELL)
    assert r.body["decision"] == "ALLOW" and "ask_approval_granted" in r.body["reasons"], r.body
    (logged,) = _decided(w, r.body["decision_id"])
    assert thaw(logged.payload.get("ask_approval")) == {"approval_id": apr.entity_id, "outcome": "GRANTED"}  # AT-FR-POL-05: NEGATIVE granted-allow-names-its-grant
