"""Checkpoint 30, review R1a (checkpoint 29 re-review section 3, CP27-03 / CP26-02 class, exit gate E03): ONE final
authorization check before any non-DENY permission answer reaches the run.

The finding: the run endpoints' cache-loss / log-settlement fallback and their first-response path did not re-check the
run's CURRENT admission before answering a non-DENY. `RunEndpoints._settled_decision` (asmh/adapters/endpoints.py)
answers, after its decision worker timed out or threw, the decision `settle` returns, which is the decision that
settled the request first (a re-send of a request whose ALLOW was logged and released but whose reply was lost
before the reply cache committed); `_answerable -> _answer_window_refusal` asked only the decider's `answer_refusal`
(PolicyEngine.answer_refusal: the decision log's release / window check), never the run's data admission (governance
phase profile, owner-signed admission, committed classes: CR-0029) nor its run barrier (stop record, limit, lease).
The fresh path checked the admission only at the START of the decision (RunPermissionDecider.decide), not at delivery.
So an ALLOW was answered after the admission had been revoked.

Required (review): a real two-delivery test with no reply cache (the reply lost between the decision log and the reply
cache), the admission revoked (profile, owner attestation, stop admission), the decision worker stalled (or failing)
until the endpoint's fallback: no non-DENY, no effect; a revocation injected after the first evaluation before the
reply cache commits, and before the final answer is released; positive: an unchanged admission answers ALLOW once and a
same-key retry the same decision (exactly-once settlement); historical receipts (the logged ALLOW, the stored reply)
are not invalidated.

TRUST ANCHOR of the final check (RunEndpoints._authorization_refusal -> RunPermissionDecider.replay_refusal, called
for every non-DENY before it is cached and again after the reply cache committed, as the last step before the answer
leaves the server): (1) the run's CURRENT lease (RunDirectory.view re-read from committed state: the task's lease id,
fencing token, expiry and the run's live state; written by A's lease manager / engine transitions); (2) the run's data
admission (ControlPlane.run_data_admission: the governance phase profile at its pinned sha256, the plane's reviewer
register, the write-once record:data_admission, the run's committed classes); (3) the run admission barrier (the
engine-written record:run_admission_stop, record:rejection_limit and the run's DENYs in the hash-chained decision log);
(4) the decision log (the policy.decided record the engine settled and released under the request key, not superseded,
inside its answer window). The decision a worker or `settle` returns, and a stored reply, are trusted for nothing but
the bytes to answer once (1)-(4) hold now. Probes: ABSENT / EMPTY / OLDER COPY / ALTERED WITH ITS OWN METADATA /
ALTERNATE ROOT of the profile are run below through the fallback path (the admission check itself is the CP28/CP29 one,
whose stores the same probes cover in test_cp28_profile_fail_closed and test_cp29_reply_cache_admission).
"""
from __future__ import annotations

import functools
import threading
import time

import pytest

from asmh.core.api import PolicyDenied, ReadView, new_id
from asmh.policy.api import settled_decision_id
from asmh.policy.engine import DEADLINE_REASONS, RELEASE_SCOPE
from tests.dev.test_arm_sessions_composed import open_a, plane, req  # noqa: F401  (fixture: the composed arms)
from tests.dev.test_cp26_pol08_suspension import ALLOWED
from tests.dev.test_cp28_profile_fail_closed import NEGATIVE_CASES, _use_profile
from tests.dev.test_cp29_reply_cache_admission import (_admission_refused, _body, _decided, _invalidate, _send)
from tests.dev.test_cp27_run_admission import Run

REQUEST_REFUSED = "REQUEST_REFUSED"
ADMISSION_REVOCATIONS = ["profile-altered-with-metadata", "owner-key-revoked", "stop-admission"]
MIDFLIGHT_REVOCATIONS = ADMISSION_REVOCATIONS + ["lease-expired"]


# ------------------------------------------------------------------------------------------------------- helpers
def _rk(w, key):
    return f"b2:{w.run}:permission:{key}"


def _stop_run(w):
    """Stop admission: the run's write-once stop record, written by the plane's own run admission barrier (the record
    the engine writes with a run's limit-reaching DENY; here an operator-style stop with no DENY)."""
    adm = w.p.cp.policy_engine.run_admission
    with w.p.store.transaction() as u:
        view = ReadView(u)
        adm._stop(u, view, view.projection("execution_run", w.run), "stopped by the operator (synthetic)",
                  denials=0, decision_id=None)


def _revoke(w, case, tmp_path, monkeypatch):
    if case == "stop-admission":
        _stop_run(w)
    elif case == "lease-expired":
        w.clock.advance(days=2)                    # past the task lease's expiry (the plane's clock)
    else:
        _invalidate(w, case, tmp_path, monkeypatch)


def _revoked(w, case):
    """The revocation is real on the plane's own checks."""
    if case == "stop-admission":
        return w.p.cp.policy_engine.admission_refusal(w.run) is not None
    if case == "lease-expired":
        v = w.b2.run_view(w.run)
        return v.expires_at <= w.clock.dt()
    return _admission_refused(w) is not None


def _executed(reply):
    """What the runtime does with an answer (asmh.adapters.pi.runtime): it runs the tool only on 200 ALLOW / MODIFY."""
    return reply.status == 200 and isinstance(reply.body, dict) and reply.body.get("decision") in ("ALLOW", "MODIFY")


def _first_delivery_lost(w, b2, monkeypatch, *, tries=3):
    """The first permission delivery is decided and its decision logged and released by the engine, then the endpoint
    dies before its reply-cache transaction commits (no stored reply): the K1 shim re-sends the SAME key. Returns the
    key, its body and the decision id. Setup only: a first delivery not decided inside its window (a loaded host:
    its DENY fail_closed endpoint_timeout, a platform DENY, not counted) is retried with a fresh key, at most `tries`
    (fewer than CR-0033's five consecutive platform DENYs)."""
    real = b2._effect
    armed = []

    def crash(endpoint, uow, run, body, decision, pre=None):
        if endpoint == "permission" and armed:
            armed.clear()
            raise RuntimeError("crash between the decision log and the reply cache (synthetic)")
        return real(endpoint, uow, run, body, decision, pre)
    monkeypatch.setattr(b2, "_effect", crash)
    for _ in range(tries):
        key = "k-" + new_id("evt")
        body = _body(w, key, ALLOWED)
        armed.append(True)
        with pytest.raises(RuntimeError):
            _send(w, b2, key, ALLOWED, body)
        did = settled_decision_id(_rk(w, key))
        logged = _decided(w.p.store, w.run, did)
        assert len(logged) == 1
        if logged[0].payload["decision"] == "ALLOW":
            break
    assert logged[0].payload["decision"] == "ALLOW", logged[0].payload
    with w.p.store.read() as u:
        assert u.idempotency.get(f"b2:{w.run}:permission", key) is None     # no reply cache: lost before its commit
    return key, body, did


class _Outcomes(list):
    def __init__(self):
        super().__init__()
        self.causes = []
        self.ended = []                            # when each settlement had its outcome (the release's own clock)


def _spy_settle(pol, monkeypatch, before=None):
    """Observe the endpoint's fallback: what `settle` returned (the decision that settled the request first), or the
    reason of its refusal (the engine refuses a settled non-DENY of a STOPPED run itself: cold review D4), and its
    cause. `before` (an Event) orders the test's revocation before the fallback whatever the machine's speed."""
    real = pol.settle
    out = _Outcomes()
    causes = out.causes

    def spy(*a, **kw):
        causes.append(kw.get("cause"))
        if before is not None:
            before.wait(5)
        try:
            d = real(*a, **kw)
        except Exception as e:
            out.append({"raised": getattr(e, "extensions", {}).get("reason") or type(e).__name__})
            raise
        finally:
            out.ended.append(time.time())
        out.append(dict(d))
        return d
    monkeypatch.setattr(pol, "settle", spy)
    return out


def _fallback_returned_the_logged_allow(settled, did, case):
    """The endpoint took its fallback; `settle` returned the request's logged ALLOW (the R1a path). For a stopped run
    the engine's settlement refuses it already (D4, `_settled(stopped=...)`: not the R1a defect, kept as a control)."""
    if case == "stop-admission":
        return bool(settled) and settled[0] == {"raised": REQUEST_REFUSED}
    return bool(settled) and settled[0].get("decision") == "ALLOW" and settled[0].get("decision_id") == did


class _TooLate(Exception):
    """The host was slower than the first delivery's answer window: its ALLOW was too old for `settle`."""


def _settled_in_its_window(w, did, settled, r):
    """The fallback can only return the logged ALLOW inside the first delivery's answer window (its release's persisted bound, 270 ms).
    A host that needs longer for the revocation gets the outcome of an ALLOW that is too old, a refusal or later the engine's own DENY
    for the deadline: as safe, but another path than the one under test, so the test is set up again (`_again_when_too_late`). The same
    outcomes inside the window are no slow host and stay the test's to judge."""
    with w.p.store.read() as u:
        bound = u.idempotency.get(RELEASE_SCOPE, did).response["deadline_at"]
    old = settled and (settled[0] == {"raised": REQUEST_REFUSED} or settled[0].get("reasons") == list(DEADLINE_REASONS))
    if old and settled.ended[0] > bound:
        assert not _executed(r), r
        raise _TooLate(f"settled {settled.ended[0] - bound:.3f} s after the answer window")


def _again_when_too_late(test, tries=5):
    @functools.wraps(test)
    def run(tmp_path, base_registry, monkeypatch, **kw):
        for n in range(tries):
            (tmp_path / str(n)).mkdir()
            try:
                with monkeypatch.context() as patches:
                    return test(tmp_path / str(n), base_registry, patches, **kw)
            except _TooLate as e:
                late = e
        raise AssertionError(f"the host was too slow {tries} times: {late}")
    return run


def _short_window_endpoints(w, window_s):
    """A second B2 endpoint instance over the SAME composed plane (store, sink, decider, run directory, rejection
    limit), configured with a shorter decision window (a legal configuration: window + settlement bound + transport
    margin inside the K1 timeout). Its fallback after the window therefore runs while the first delivery's released
    ALLOW is still inside its own answer window: the case the decision log's window check alone does not refuse."""
    from asmh.sched.composition import SerializedRunEndpoints
    b = w.b2
    return SerializedRunEndpoints(mutations=w.p.cp.mutations, store=b._store, sink=b._sink, policy=b._policy,
                                  clock=b._clock, runs=b._runs, rejection=b.rejection, permission_timeout_s=window_s)


# ============================== (1) two deliveries, no reply cache, decision worker STALLED until the endpoint fallback
# stop admission committed BEFORE the re-send is refused by the serialized endpoints' at-limit check before anything is
# decided (CP25-04, 409 REJECTION_LIMIT_REACHED): it is covered mid-flight in (2)-(4)
@pytest.mark.parametrize("case", ["owner-key-revoked"] + [f"profile-{c}" for c in NEGATIVE_CASES])
@_again_when_too_late
def test_r1a_lost_reply_stalled_worker_timeout_fallback_answers_no_allow(tmp_path, base_registry, monkeypatch, case):
    """The first delivery's ALLOW is logged and released, its reply lost before the reply cache; the admission is
    revoked; the shim re-sends the same key and the decision worker stalls (in the admission port) until the
    endpoint's window passes. The endpoint's fallback `settle` returns the request's logged ALLOW: it must not be
    answered (409 REQUEST_REFUSED, no decision), nothing new is settled and no effect runs.
    Pre-fix: 200 ALLOW (the fallback asked the decision log only)."""
    w = Run(tmp_path, base_registry)
    key, body, did = _first_delivery_lost(w, w.b2, monkeypatch)
    _revoke(w, case, tmp_path, monkeypatch)
    assert _revoked(w, case)
    b2 = _short_window_endpoints(w, 0.1)
    settled = _spy_settle(w.b2._policy, monkeypatch)
    real = w.p.cp._run_admission_problem
    gate, calls = threading.Event(), []

    def stalled(run_id):                      # the decision worker's admission read hangs; later calls are the real port
        calls.append(run_id)
        if len(calls) == 1:
            gate.wait(5)
        return real(run_id)
    monkeypatch.setattr(w.p.cp, "_run_admission_problem", stalled)
    n0 = len(_decided(w.p.store, w.run))
    try:
        r = _send(w, b2, key, ALLOWED, body)
    finally:
        gate.set()
        b2._pool.shutdown(wait=True)          # the stalled worker finishes (its late answer goes nowhere)
    _settled_in_its_window(w, did, settled, r)
    assert _fallback_returned_the_logged_allow(settled, did, case), (settled, r)   # the fallback path was taken
    assert not _executed(r), r  # AT-NFR-PR-06: NEGATIVE timeout-fallback-settled-allow-after-revocation-not-answered
    assert "decision" not in r.body and r.status in (409, 503), r       # no decision: the shim fails closed
    assert r.status == 503 or r.body.get("reason") == REQUEST_REFUSED, r   # 409: refused by the final check
    assert len(_decided(w.p.store, w.run)) == n0 and len(_decided(w.p.store, w.run, did)) == 1  # exactly once
    with w.p.store.read() as u:
        assert u.idempotency.get(f"b2:{w.run}:permission", key) is None   # nothing cached for the refused answer
    assert _send(w, w.b2, key, ALLOWED, body).status == 409             # the shim's next re-send: still no decision


# =================================== (2) two deliveries, no reply cache, decision worker FAILS (endpoint_error fallback)
@pytest.mark.parametrize("case", MIDFLIGHT_REVOCATIONS)
@_again_when_too_late
def test_r1a_lost_reply_failing_worker_error_fallback_answers_no_allow(tmp_path, base_registry, monkeypatch, case):
    """As (1), the default endpoint: the re-send's decision worker passes the admission check, then the revocation
    commits while it reads the run's context and the context port fails; the fallback `settle` returns the logged
    ALLOW inside its answer window. It must not be answered. Pre-fix: 200 ALLOW."""
    w = Run(tmp_path, base_registry)
    key, body, did = _first_delivery_lost(w, w.b2, monkeypatch)
    revoked = threading.Event()
    settled = _spy_settle(w.b2._policy, monkeypatch, before=revoked)

    def failing(run):
        try:
            _revoke(w, case, tmp_path, monkeypatch)
        finally:
            revoked.set()
        raise OSError("context port failed (synthetic)")
    monkeypatch.setattr(w.p.cp, "_run_permission_context", failing)
    n0 = len(_decided(w.p.store, w.run))
    r = _send(w, w.b2, key, ALLOWED, body)
    assert _revoked(w, case)
    if case != "stop-admission":                                       # refused for the stop itself, whatever its age
        _settled_in_its_window(w, did, settled, r)
    assert _fallback_returned_the_logged_allow(settled, did, case), (settled, r)
    assert not _executed(r), r  # AT-NFR-PR-06: NEGATIVE error-fallback-settled-allow-after-revocation-not-answered
    assert "decision" not in r.body and r.status in (409, 503), r
    if settled.causes[0].startswith("endpoint_error"):                 # the worker failed in time: refused, not late
        assert r.status == 409 and r.body.get("reason") == REQUEST_REFUSED, r
    assert len(_decided(w.p.store, w.run)) == n0 and len(_decided(w.p.store, w.run, did)) == 1


# ==================================== (3) revocation after the first evaluation, before the reply cache commits
@pytest.mark.parametrize("case", MIDFLIGHT_REVOCATIONS)
def test_r1a_revocation_after_evaluation_before_reply_cache_commit(tmp_path, base_registry, monkeypatch, case):
    """A FIRST delivery: the decider checks the admission, the engine decides, logs and releases ALLOW; the revocation
    commits before the endpoint caches and answers it. No decision is answered; the logged ALLOW stays in the log
    (historical receipt) and is the key's one settlement. Pre-fix: 200 ALLOW."""
    w = Run(tmp_path, base_registry)
    pol = w.b2._policy
    real = pol.decide

    done = threading.Event()

    def decided_then_revoked(run, request, **kw):
        try:
            return real(run, request, **kw)
        finally:                                  # after the evaluation, whatever it answered
            try:
                _revoke(w, case, tmp_path, monkeypatch)
            finally:
                done.set()
    monkeypatch.setattr(pol, "decide", decided_then_revoked)
    key = "k-" + new_id("evt")
    body = _body(w, key, ALLOWED)
    r = _send(w, w.b2, key, ALLOWED, body)
    assert done.wait(15) and _revoked(w, case)
    assert not _executed(r), r  # AT-NFR-PR-06: NEGATIVE revoked-before-reply-cache-commit-not-answered
    logged = _decided(w.p.store, w.run, settled_decision_id(_rk(w, key)))
    assert len(logged) == 1                                              # one settlement, kept in the log
    if logged[0].payload["decision"] == "ALLOW":                         # decided in time: no decision is answered
        assert r.status in (409, 503) and "decision" not in (r.body or {}), r
    monkeypatch.setattr(pol, "decide", real)
    r2 = _send(w, w.b2, key, ALLOWED, body)                              # the same key again: still no decision
    assert not _executed(r2), r2
    assert r2.status in (401, 409) or r2.body == r.body, r2   # no decision (401: the expired lease's token), or the
    #                                                          same DENY when the window passed first (a slow host)
    assert len(_decided(w.p.store, w.run, settled_decision_id(_rk(w, key)))) == 1


# ===================================== (4) revocation after the reply cache committed, before the answer is released
@pytest.mark.parametrize("case", MIDFLIGHT_REVOCATIONS)
def test_r1a_revocation_after_reply_cache_commit_before_release(tmp_path, base_registry, monkeypatch, case):
    """The reply cache committed the ALLOW; the revocation commits before the endpoint releases the answer. The final
    check (the last step before the answer leaves) refuses it: no decision. The stored reply is kept (historical
    receipt, not rewritten); a re-send of the key is refused by the replay check. Pre-fix: 200 ALLOW."""
    w = Run(tmp_path, base_registry)
    real = w.b2._once

    def committed_then_revoked(*a, **kw):
        reply = real(*a, **kw)
        _revoke(w, case, tmp_path, monkeypatch)
        return reply
    monkeypatch.setattr(w.b2, "_once", committed_then_revoked)
    key = "k-" + new_id("evt")
    body = _body(w, key, ALLOWED)
    r = _send(w, w.b2, key, ALLOWED, body)
    assert _revoked(w, case)
    assert not _executed(r) and r.status == 409 and r.body.get("reason") == REQUEST_REFUSED, r  # AT-NFR-PR-06: NEGATIVE revoked-after-reply-cache-commit-not-released
    with w.p.store.read() as u:
        stored = u.idempotency.get(f"b2:{w.run}:permission", key)
    assert stored is not None and stored.response["body"]["decision"] == "ALLOW"   # the receipt is not rewritten
    monkeypatch.setattr(w.b2, "_once", real)
    assert not _executed(_send(w, w.b2, key, ALLOWED, body))
    assert len(_decided(w.p.store, w.run, settled_decision_id(_rk(w, key)))) == 1


# ======================================================================================== (5) positive controls
def test_r1a_positive_unchanged_admission_allows_once_and_same_key_retry_is_the_same_decision(tmp_path,
                                                                                            base_registry):
    """Unchanged admission: one ALLOW, logged once; the same key re-sent gets the same decision (same id and body)
    and nothing new is settled; the final check runs and admits it every time."""
    w = Run(tmp_path, base_registry)
    key = "k-" + new_id("evt")
    body = _body(w, key, ALLOWED)
    n0 = len(_decided(w.p.store, w.run))
    r1 = _send(w, w.b2, key, ALLOWED, body)
    assert r1.status == 200 and r1.body["decision"] == "ALLOW", r1  # AT-NFR-PR-06: POSITIVE final-check-admits-unchanged-admission
    r2 = _send(w, w.b2, key, ALLOWED, body)
    assert r2.status == 200 and r2.body == r1.body, r2  # AT-NFR-PR-06: POSITIVE final-check-same-key-retry-same-decision
    assert len(_decided(w.p.store, w.run)) == n0 + 1 and len(_decided(w.p.store, w.run, r1.body["decision_id"])) == 1


@_again_when_too_late
def test_r1a_positive_lost_reply_resend_and_fallback_answer_the_logged_allow_once(tmp_path, base_registry,
                                                                                 monkeypatch):
    """Unchanged admission, reply lost before the reply cache: the re-send whose worker fails gets, through the
    fallback `settle`, the logged ALLOW (same decision id) inside its answer window; a further re-send replays it from
    the reply cache; the key has ONE settlement. The final check does not over-refuse a legal same-key retry."""
    w = Run(tmp_path, base_registry)
    key, body, did = _first_delivery_lost(w, w.b2, monkeypatch)
    settled = _spy_settle(w.b2._policy, monkeypatch)
    real = w.p.cp._run_permission_context
    fails = []

    def failing_once(run):
        if not fails:
            fails.append(True)
            raise OSError("context port failed (synthetic)")
        return real(run)
    monkeypatch.setattr(w.p.cp, "_run_permission_context", failing_once)
    r2 = _send(w, w.b2, key, ALLOWED, body)
    _settled_in_its_window(w, did, settled, r2)
    assert settled and settled[0]["decision_id"] == did
    assert r2.status == 200 and r2.body["decision"] == "ALLOW" and r2.body["decision_id"] == did, r2  # AT-NFR-PR-06: POSITIVE fallback-settled-allow-answered-while-admitted
    r3 = _send(w, w.b2, key, ALLOWED, body)
    assert r3.status == 200 and r3.body == r2.body, r3
    assert len(_decided(w.p.store, w.run, did)) == 1


# ================================================================ (6) the decider's own answer check (review probe)
@pytest.mark.parametrize("case", ADMISSION_REVOCATIONS)
def test_r1a_decider_answer_check_rechecks_current_admission(tmp_path, base_registry, monkeypatch, case):
    """The reviewer's exact-method probe, on the composed plane: the decider's `answer_refusal` of a logged, released
    ALLOW answers None while the admission holds and a refusal once it is revoked (it is the same final check as
    `replay_refusal`). Pre-fix: None after the revocation (the decision log's window check only)."""
    w = Run(tmp_path, base_registry)
    key = "k-" + new_id("evt")
    body = _body(w, key, ALLOWED)
    r = _send(w, w.b2, key, ALLOWED, body)
    assert r.body["decision"] == "ALLOW"
    pol, view = w.b2._policy, w.b2.run_view(w.run)
    assert pol.answer_refusal(view, body, request_key=_rk(w, key), answered=r.body, grace_s=5.0) is None
    _revoke(w, case, tmp_path, monkeypatch)
    why = pol.answer_refusal(view, body, request_key=_rk(w, key), answered=r.body, grace_s=5.0)
    assert why is not None, why  # AT-NFR-PR-06: NEGATIVE decider-answer-check-refuses-after-revocation
    assert why == pol.replay_refusal(view, body, request_key=_rk(w, key), answered=r.body, grace_s=5.0)


def test_r1a_a_stalled_final_check_answers_nothing(tmp_path, base_registry, monkeypatch):
    """The final check is bounded by the server's budget: an admission port that hangs during the final check does not
    hang the request into a late answer; no non-DENY is answered (503 / 409: the shim fails closed)."""
    w = Run(tmp_path, base_registry)
    real = w.p.cp._run_admission_problem
    gate, calls = threading.Event(), []

    def hangs_on_second(run_id):              # the decider's own check passes; the final check's port hangs
        calls.append(run_id)
        if len(calls) >= 2:
            gate.wait(5)
        return real(run_id)
    monkeypatch.setattr(w.p.cp, "_run_admission_problem", hangs_on_second)
    key = "k-" + new_id("evt")
    t0 = time.perf_counter()
    try:
        r = _send(w, w.b2, key, ALLOWED)
    finally:
        elapsed = time.perf_counter() - t0
        gate.set()
    assert not _executed(r) and r.status in (409, 503), r
    assert elapsed < 1.0, elapsed


# ============================== (7) equivalent path: an arm session's tool call (ArmSessionPolicy.permission, no B2)
ARM_REVOCATIONS = ["profile-altered-with-metadata", "profile-absent", "session-closed"]


@pytest.mark.parametrize("case", ARM_REVOCATIONS)
def test_r1a_arm_session_revocation_after_evaluation_answers_no_allow(plane, tmp_path, monkeypatch, case):  # noqa: F811
    """An arm session's tool call is decided by the same decider (admission checked when the decision starts) and
    answered directly by ArmSessionPolicy.permission. The governance profile is revoked (or the session closed)
    after the evaluation and before the answer: no decision is answered (PolicyDenied REQUEST_REFUSED: the arm runner
    executes nothing); the logged ALLOW stays in the log. Pre-fix: ALLOW returned."""
    p, _rid, _k2, _b2, sessions, arms = plane
    s = open_a(p, sessions)
    bearer = arms.token(s)
    real = arms.decider.decide

    def decided_then_revoked(run, request, **kw):
        d = real(run, request, **kw)
        if case == "session-closed":
            sessions.close(s.run_id, outcome="closed by the harness (synthetic)")
        else:
            _use_profile(case[len("profile-"):], tmp_path, monkeypatch)
        return d
    monkeypatch.setattr(arms.decider, "decide", decided_then_revoked)
    n0 = len([e for e in p.store.iter_events() if e.type == "policy.decided"])
    with pytest.raises(PolicyDenied) as ei:  # AT-NFR-PR-06: NEGATIVE arm-session-allow-after-revocation-not-answered
        arms.permission(bearer, req(s, "read_file", {"path": "src/app.py"}))
    assert ei.value.extensions.get("reason") == REQUEST_REFUSED, ei.value
    logged = [e.payload for e in p.store.iter_events() if e.type == "policy.decided"]
    assert len(logged) == n0 + 1 and logged[-1]["decision"] == "ALLOW"       # one decision, kept in the log


def test_r1a_positive_arm_session_unchanged_admission_answers_allow(plane):  # noqa: F811
    p, _rid, _k2, _b2, sessions, arms = plane
    s = open_a(p, sessions)
    d = arms.permission(arms.token(s), req(s, "read_file", {"path": "src/app.py"}))
    assert d["decision"] == "ALLOW", d  # AT-NFR-PR-06: POSITIVE arm-session-final-check-admits-unchanged-admission
