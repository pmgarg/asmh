"""Checkpoint 30 (V02): CP27-03 R2a, a release fact cannot prove that its COMMIT was timely (and R3's residual).

Checkpoint 29 independent re-review, R2a (P1, exit gate E03; K1 s2, K6 s4/s5, CR-0033): the release row binds the
request's deadline (`deadline_at`) but nothing in it can say WHEN its COMMIT happened. The deciding engine checks the
deadline after the COMMIT, but only a surviving writer can; a second process reads the release in the interval before
the writer's supersession, or forever after the writer died. `answer_refusal` granted through deadline + grace (20 ms),
so a release committed at deadline + 10 ms was answered as if it were timely; `decide` replay and `_prior_outcome`
returned ALLOW with an expired bound; a restart folded a structurally released ALLOW into the run's history and reset
the CR-0033 consecutive platform-DENY streak. R3 residual (E02): `answer_refusal` compared id / decision / parameters,
not the whole answer, with the settlement digest.

The rule under test (asmh.policy.engine module docstring, "Checkpoint 30"):
* ONE persisted bound. The release fact's `deadline_at` is the request's whole authorization bound: its decision
  deadline plus the settlement bound (ANSWER_GRACE_S), folded in ONCE when the release is written. Every check is
  strict against it, with no further grace: the writer before and after the release COMMIT, `answer_refusal`, the
  `decide` replay and `_prior_outcome`.
* Authority to ACT comes only from a reader that observes the release at a time <= that bound on its own clock (a
  release observed before the bound was necessarily committed before it). Past the bound nothing is answered for the
  request (409 REQUEST_REFUSED, Conflict), whatever its history.
* Historical receipt is kept apart from authority. A released non-DENY is a final decision of the run (its history,
  its CR-0033 streak) only when its timeliness is established: observed inside the bound, or, once the bound is past,
  the B2 endpoints' delivery record of exactly that decision (the stored reply, written only after the engine's answer
  check passed inside the bound). Without either it is unconfirmed: left out of the run's history and counts, and once
  no endpoint can still deliver it (CLASSIFY_AFTER_S past the bound) superseded by ONE logged platform DENY
  ["fail_closed", "decision_deadline"] (cause `unconfirmed_release`), written by whichever engine meets it first (an
  access, a catch-up, a restart).

The world is the composed one of checkpoint 29 (A's scheduler lease on a durable SQLite plane, B's engine over the
signed base bundle with real OPA, B's run permission decider, C's SerializedRunEndpoints, the K1 shim). Two planes on
the same file are two SQLite connections, two engines, two endpoint sets (two processes). Faults are injected only
around the store's transactions: the release COMMIT held until its own persisted bound plus an offset, the writer
paused at the COMMIT's return, the writer's process gone after it, the B2 reply lost.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any

import pytest

from asmh.adapters.api import Shim, ShimConfig
from asmh.core.api import Conflict, record_digest, thaw
from asmh.policy.api import RELEASE_SCOPE, PolicyEngine, settled_decision_id, superseding_decision_id
from tests.dev.test_cp26_pol08_suspension import ALLOWED, settle
from tests.dev.test_integration_flow import _b2_call
from tests.dev.test_cp28_cr0033_platform_denials import platform_deny, suspensions, task_events
from tests.dev.test_cp29_durable_late_settlement import (DEADLINE, Paced, _tamper, body_for, executed, full,
                                                         records, restarted, rk, send, world)

DUE_S = 0.32            # past a release's bound by more than CLASSIFY_AFTER_S (0.25 s): no endpoint can still deliver it
SETUPS = 8              # tries to read inside a 10 or 60 ms window on the real clock
PAST_S = 0.03           # past a request's bound (and past the former 20 ms grace)


# ------------------------------------------------------------------------------------------------- fault injection
class _Idem:
    def __init__(self, idem: Any, flags: dict):
        self._idem, self._flags = idem, flags

    def __getattr__(self, name: str) -> Any:
        return getattr(self._idem, name)

    def put(self, scope: str, key: str, digest: Any, response: Any, *a: Any, **kw: Any) -> Any:
        if scope == RELEASE_SCOPE:
            self._flags["fact"] = dict(response)
        return self._idem.put(scope, key, digest, response, *a, **kw)


class _Uow:
    def __init__(self, uow: Any, flags: dict):
        self._uow = uow
        self.idempotency = _Idem(uow.idempotency, flags)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._uow, name)


class TimedRelease(Paced):
    """The engine's real store. `offset`: the next transaction that writes a RELEASE fact holds its COMMIT until the
    fact's own persisted bound (`deadline_at`, wall clock) plus `offset` seconds (every check the writer makes inside
    the transaction has run). After that COMMIT returns: `die` - the writer's process is gone (every later transaction
    of this store fails: no post-COMMIT supersession can be written); `pause` - the writer waits (`committed` set,
    until `resume`), so other processes read the release before the writer's post-COMMIT check. `holding` is set
    while the COMMIT is held (the decision record is committed; the release is not visible yet)."""

    def __init__(self, inner: Any):
        super().__init__(inner)
        self.offset: float | None = None
        self.die = self.pause = False
        self.holding, self.committed, self.resume = threading.Event(), threading.Event(), threading.Event()
        self.bound: float | None = None
        self.commit_returned: float | None = None

    @contextmanager
    def transaction(self):
        if self.crashed:
            raise sqlite3.OperationalError("injected: the writer's process is gone")
        flags: dict = {}
        with self.inner.transaction() as uow:
            yield _Uow(uow, flags)
            timed = "fact" in flags and self.offset is not None
            if timed:
                self.holding.set()
                target = float(flags["fact"]["deadline_at"]) + self.offset
                time.sleep(max(0.0, target - time.time()))
        if timed:
            self.offset, self.bound, self.commit_returned = None, float(flags["fact"]["deadline_at"]), time.time()
            if self.die:
                self.crashed = True
            if self.pause:
                self.committed.set()
                self.resume.wait(10)


class _SameProcess:
    """The B2 endpoints' store in the writer's process: gone with it (`TimedRelease.die`)."""

    def __init__(self, inner: Any, timed: TimedRelease):
        self._inner, self._timed = inner, timed

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    @contextmanager
    def transaction(self):
        if self._timed.crashed:
            raise sqlite3.OperationalError("injected: the endpoints' process is gone")
        with self._inner.transaction() as uow:
            yield uow


def timed_world(tmp_path, registry):
    w, paced = world(tmp_path, registry)
    eng = w.p.cp.policy_engine
    timed = TimedRelease(paced.inner)
    eng.store = timed
    w.b2._store = _SameProcess(w.b2._store, timed)
    return w, timed


def lost_reply(w) -> Paced:
    reply = Paced(w.b2._store)
    w.b2._store = reply
    return reply


def release_row(store, w, key) -> dict[str, Any]:
    with store.read() as u:
        row = u.idempotency.get(RELEASE_SCOPE, settled_decision_id(rk(w, key)))
    assert row is not None, key
    return thaw(row.response)


def reply_row(store, w, key) -> dict[str, Any] | None:
    with store.read() as u:
        row = u.idempotency.get(f"b2:{w.run}:permission", full(key))
    return None if row is None else thaw(row.response)


def answer_of(store, w, key) -> dict[str, Any]:
    """The decision the request's non-DENY record answers (rebuilt from the log, digest-checked)."""
    (rec,) = [r for r in records(store, w, key) if r["decision"] != "DENY"]
    return PolicyEngine._settled(None, rec, rec["params_digest"], "tool.call")


def replay(engine, w, key, call=ALLOWED) -> dict[str, Any]:
    """The engine's public entry asked for the settled request (a re-send's decision; the reviewer's probe)."""
    params = call[1]
    return dict(engine.decide({"action": {"type": "tool.call", "target": call[0], "params": params,
                                          "params_digest": record_digest(params)}},
                              request_key=rk(w, key), deadline=time.perf_counter() + 0.25))


def refused_conflict(fn) -> bool:
    try:
        fn()
    except Conflict as e:
        return e.extensions.get("reason") == "REQUEST_REFUSED"
    return False


def refused(r) -> bool:
    return r.status == 409 and isinstance(r.body, dict) and "decision" not in r.body \
        and r.body.get("reason") == "REQUEST_REFUSED"


def sleep_until(t: float) -> None:
    time.sleep(max(0.0, t - time.time()))


def history(engine, run) -> list[tuple[str, str, bool]]:
    engine.refresh()
    return [(d.decision_id, d.decision, d.platform) for d in engine.run_decisions(run)]


def assert_one_unconfirmed_supersession(store, w, key) -> dict[str, Any]:
    recs = records(store, w, key)
    deny = [r for r in recs if r["decision"] == "DENY"]
    assert len(deny) == 1 and len(recs) == 2, recs                 # the record kept, ONE terminal DENY
    (s,) = deny
    assert s["reasons"] == DEADLINE and s["decision_id"] == superseding_decision_id(rk(w, key)), s
    assert s["supersedes"]["decision_id"] == settled_decision_id(rk(w, key)), s
    assert s["supersedes"]["cause"] == "unconfirmed_release", s
    return s


# ======================================================================== the release COMMIT against its own bound
@pytest.mark.parametrize("offset", [-0.060, -0.010, 0.001, 0.010])
def test_a_release_whose_writer_dies_at_commit_return_authorizes_only_if_committed_by_its_bound(
        tmp_path, base_registry, offset):
    """The reviewer's R2a test: the release COMMIT ends at its persisted bound + `offset`; the writer pauses at the
    COMMIT's return (a second process reads the release first) and then its process is gone (no post-COMMIT check or
    supersession). The second plane (its own SQLite connection and engine) reads at once: at -10 ms (and -60 ms) its
    engine's answer check and its decide replay authorize (observed inside the bound, so committed inside it); at +1 /
    +10 ms nothing authorizes, neither the engine nor the second plane's B2 endpoint (no grace after an uncertain
    release). At -60 ms the second plane's B2 endpoint has time to deliver the ALLOW inside the bound (a stored reply
    cites it). Then, once no endpoint can still deliver it, a restart (a third connection) classifies the release:
    delivered (-60 ms) it stays the run's ALLOW in history but is never authority again; never delivered (-10, +1,
    +10 ms) it is superseded by ONE platform DENY, which every later reader answers and every index counts once.
    Pre-fix: +1 and +10 ms were authorized (deadline + 20 ms grace), the replay answered ALLOW past the bound, and a
    restart folded the released ALLOW into the run's history."""
    for attempt in range(SETUPS):
        where = tmp_path / str(attempt)
        where.mkdir()
        if _dies_at_commit_return(where, base_registry, offset):
            return
    raise AssertionError(f"this machine missed the window before the bound {SETUPS} times: nothing was shown")


def _dies_at_commit_return(tmp_path, base_registry, offset) -> bool:
    """One run of the case above. False: the machine was too slow for the setup (a read meant to be inside the bound ended after it
    on the real clock). A refusal is then the right answer and is checked as such; a refusal inside the bound still fails the test."""
    w, timed = timed_world(tmp_path, base_registry)
    key = f"k-dies{offset:+.3f}"
    q, b2q = restarted(w, base_registry)                 # the second process, up before the request
    timed.offset, timed.pause, timed.die = offset, True, True
    first: list[Any] = []

    def deliver():
        try:
            first.append(send(w, key))
        except Exception as e:  # noqa: BLE001 - the writer's process is gone: its delivery answers nothing
            first.append(e)
    th = threading.Thread(target=deliver, daemon=True)
    th.start()
    assert timed.holding.wait(5)
    answered = answer_of(q.store, w, key)                # the decision record (committed before its release)
    assert timed.committed.wait(5)
    why = q.cp.policy_engine.answer_refusal(rk(w, key), answered, grace_s=0.02, run_id=w.run)
    replayed: Any = None
    if offset < 0:
        try:
            replayed = replay(q.cp.policy_engine, w, key)
        except Conflict as e:
            replayed = e                                  # right past the bound (below), a failure inside it
    observed = time.time()
    second = send(w, key, p=q, b2=b2q) if offset != -0.010 else None   # another delivery, to the second plane
    answered_at = time.time()
    timed.resume.set()
    th.join(10)
    assert first and (isinstance(first[0], Exception) or executed(first[0]) == 0), first   # the dead writer: nothing
    delivered = offset == -0.060
    if offset < 0 and observed > timed.bound:            # the setup failed: an answer past the bound may only be a refusal
        assert second is None or refused(second) and executed(second) == 0, second
        return False
    if delivered and answered_at > timed.bound and refused(second):
        assert executed(second) == 0, second
        return False
    if offset < 0:
        assert why is None, why  # AT-NFR-PF-01: POSITIVE release-observed-inside-its-bound-authorizes
        assert replayed == answered, replayed
        if delivered:
            assert second.status == 200 and second.body == answered and executed(second) == 1, second
    else:
        assert why is not None, why  # AT-NFR-PF-01: NEGATIVE release-committed-past-its-bound-never-authorizes
        assert refused_conflict(lambda: replay(q.cp.policy_engine, w, key))
        assert executed(second) == 0 and refused(second), second
    sleep_until(timed.bound + DUE_S)
    q2, b2q2 = restarted(w, base_registry)               # a restart (a third connection) past the classification point
    later = send(w, key, p=q2, b2=b2q2)
    assert executed(later) == 0, later
    did = settled_decision_id(rk(w, key))
    if delivered:                                        # delivered in time: history, never authority again
        assert reply_row(q.store, w, key)["body"] == answered
        assert refused(later), later
        assert refused_conflict(lambda: replay(PolicyEngine(base_registry, q2.store), w, key))
        assert (did, "ALLOW", False) in history(q2.cp.policy_engine, w.run)
        assert len(records(q2.store, w, key)) == 1
    else:
        s = assert_one_unconfirmed_supersession(q2.store, w, key)
        assert later.status == 200 and later.body["decision_id"] == s["decision_id"], later
        for e in (q.cp.policy_engine, q2.cp.policy_engine, PolicyEngine(base_registry, q2.store)):
            h = history(e, w.run)
            assert not [x for x in h if x[0] == did], h  # AT-NFR-PF-01: NEGATIVE unconfirmed-release-never-history-allow
            assert (s["decision_id"], "DENY", True) in h, h
            assert e.run_platform_denials(w.run) == 1 and e.run_denials(w.run) == 0
        assert replay(PolicyEngine(base_registry, q2.store), w, key)["decision_id"] == s["decision_id"]
    return True


def test_readers_before_and_after_the_bound_and_in_the_former_grace(tmp_path, base_registry):
    """A timely release (the writer alive): the persisted bound is the request's whole budget (first receipt + window
    + settlement bound, the stored reply's `answer_by`), folded in once. A second engine's answer check authorizes up
    to the bound and never after it (1 ms after, inside the former 20 ms grace, 30 ms after, also with the caller's
    grace_s); its decide replay answers the ALLOW inside the bound and no decision after it (Conflict REQUEST_REFUSED),
    while the log keeps the decision (history). Pre-fix: the bound was the decision deadline, answers were authorized
    until 20 ms after it, and the replay answered ALLOW whenever asked."""
    w, _ = timed_world(tmp_path, base_registry)
    q, _ = restarted(w, base_registry)
    r = send(w, "k-reader")
    assert r.status == 200 and r.body["decision"] == "ALLOW", r
    fact, stored = release_row(q.store, w, "k-reader"), reply_row(q.store, w, "k-reader")
    bound = fact["deadline_at"]
    assert abs(bound - stored["answer_by"]) < 0.005, (fact, stored)  # one bound: decision deadline + settlement bound
    eng, key = q.cp.policy_engine, rk(w, "k-reader")
    assert eng.answer_refusal(key, r.body, run_id=w.run, now=bound - 0.001) is None
    assert replay(eng, w, "k-reader") == r.body                         # inside the bound: the decision
    for late in (0.001, 0.010, PAST_S):
        why = eng.answer_refusal(key, r.body, grace_s=0.02, run_id=w.run, now=bound + late)
        assert why is not None, late  # AT-NFR-PF-01: NEGATIVE reader-past-the-bound-no-grace
    sleep_until(bound + 0.005)                                         # the former grace, on the real clock
    assert eng.answer_refusal(key, r.body, grace_s=0.02, run_id=w.run) is not None
    assert refused_conflict(lambda: replay(eng, w, "k-reader"))  # AT-NFR-PF-01: NEGATIVE replay-past-the-bound-no-authority
    assert refused_conflict(lambda: replay(PolicyEngine(base_registry, q.store), w, "k-reader"))
    assert len(records(q.store, w, "k-reader")) == 1                  # nothing logged; the ALLOW stays history
    assert (r.body["decision_id"], "ALLOW", False) in history(eng, w.run)


def test_a_timely_release_whose_reply_was_lost_is_superseded_once_on_restart(tmp_path, base_registry):
    """Cache missing: the decision is released in time but the B2 reply is lost (503; no stored reply) and the runtime
    does not re-send in time. Nothing delivered it, so it is no final ALLOW of the run: past the classification point a
    restarted plane supersedes it once (logged once), its history and CR-0033 counts show one platform DENY, every
    later delivery answers that DENY and a second restart adds nothing. Pre-fix: the restart folded the ALLOW into
    the run's history (an ALLOW no caller was ever answered)."""
    w, _ = timed_world(tmp_path, base_registry)
    lost_reply(w).fail_reply = 1
    first = send(w, "k-lost")
    assert first.status == 503 and executed(first) == 0, first
    assert reply_row(w.p.store, w, "k-lost") is None
    bound = release_row(w.p.store, w, "k-lost")["deadline_at"]
    sleep_until(bound + DUE_S)
    q, b2q = restarted(w, base_registry)
    did = settled_decision_id(rk(w, "k-lost"))
    h = history(q.cp.policy_engine, w.run)
    assert not [x for x in h if x[0] == did], h  # AT-NFR-PF-01: NEGATIVE lost-reply-release-not-history-after-restart
    s = assert_one_unconfirmed_supersession(q.store, w, "k-lost")
    again = send(w, "k-lost", p=q, b2=b2q)
    assert again.status == 200 and again.body["decision_id"] == s["decision_id"] and executed(again) == 0, again
    q2, _ = restarted(w, base_registry)
    assert len(records(q2.store, w, "k-lost")) == 2
    for e in (q.cp.policy_engine, q2.cp.policy_engine):
        assert e.run_platform_denials(w.run) == 1 and e.run_denials(w.run) == 0


def test_a_delivered_allow_is_history_but_no_executable_authority_after_its_bound(tmp_path, base_registry):
    """Historical receipt vs current authority: an ALLOW answered in time (its stored reply cites it) stays the run's
    ALLOW across restarts and is never superseded; past its bound no reader answers it: the engine's replay and its
    fail-closed settlement raise REQUEST_REFUSED, the answer check refuses, B2 answers 409. Pre-fix: the replay and
    the settlement answered ALLOW past the bound."""
    w, _ = timed_world(tmp_path, base_registry)
    r = send(w, "k-delivered")
    assert r.status == 200 and executed(r) == 1, r
    bound = release_row(w.p.store, w, "k-delivered")["deadline_at"]
    sleep_until(bound + DUE_S)
    q, b2q = restarted(w, base_registry)
    did = r.body["decision_id"]
    for e in (w.p.cp.policy_engine, q.cp.policy_engine):
        assert (did, "ALLOW", False) in history(e, w.run)
    dec, run = b2q._policy, b2q.run_view(w.run)
    assert refused_conflict(lambda: replay(q.cp.policy_engine, w, "k-delivered"))  # AT-NFR-PF-01: NEGATIVE delivered-allow-no-authority-past-bound
    assert refused_conflict(lambda: dec.settle(run, body_for(w, "k-delivered"), request_key=rk(w, "k-delivered"),
                                               cause="endpoint_timeout"))
    assert q.cp.policy_engine.answer_refusal(rk(w, "k-delivered"), r.body, run_id=w.run) is not None
    assert refused(send(w, "k-delivered", p=q, b2=b2q))
    assert len(records(q.store, w, "k-delivered")) == 1                # never superseded: it was delivered in time


# ===================================================================================== CR-0033 around a failed release
def test_five_consecutive_platform_denials_around_a_failed_release_end_the_run_infra_once(tmp_path, base_registry):
    """Two platform DENYs, then a request whose release COMMIT ends 10 ms past its bound and whose writer's process
    dies at the COMMIT's return, then two platform DENYs on the second plane. The failed release authorizes nothing
    (its first delivery 503, its re-send no decision), it never resets the run's consecutive platform DENYs in any
    index, and once it can no longer be delivered a restart supersedes it with ONE platform DENY: the fifth consecutive
    one. The run's admission stops it (PLATFORM_DENIAL_LIMIT), its next request fails the task INFRA (T10), and every
    index (second plane, restarted plane, a new engine) counts 5 platform DENYs and 0 policy denials; a second restart
    and replays add nothing. Pre-fix: the released ALLOW was folded into every index and reset the streak (2)."""
    w, timed = timed_world(tmp_path, base_registry)
    for i in range(2):
        platform_deny(w.p, w.b2, w.run, w.bearer, (ALLOWED[0], {"path": f"p{i}.md"}))
    q, b2q = restarted(w, base_registry)
    timed.offset, timed.die = 0.010, True
    first = send(w, "k-failed-release")
    with w.p.cp.policy_engine._lock:                     # the dead writer's thread has finished
        pass
    assert executed(first) == 0, first
    for i in range(2, 4):
        platform_deny(q, b2q, w.run, w.bearer, (ALLOWED[0], {"path": f"p{i}.md"}))
    again = send(w, "k-failed-release", p=q, b2=b2q)
    assert executed(again) == 0, again
    assert q.cp.policy_engine.run_platform_denials(w.run) >= 4, history(q.cp.policy_engine, w.run)
    sleep_until(timed.bound + DUE_S)
    q2, b2q2 = restarted(w, base_registry)               # a restart past the failed release's classification point
    hb = _b2_call(q2, b2q2, "heartbeat", w.run, w.bearer, {"ts": q2.clock.iso()})   # the run's next request
    settle(q2)
    assert_one_unconfirmed_supersession(q2.store, w, "k-failed-release")         # the 5th consecutive platform DENY
    assert hb.status == 200 and hb.body["status"] == "REVOKED", hb
    for e in (q.cp.policy_engine, q2.cp.policy_engine, PolicyEngine(base_registry, q2.store)):
        e.refresh()
        assert e.run_platform_denials(w.run) == 5, history(e, w.run)  # AT-FR-POL-08: NEGATIVE failed-release-never-resets-platform-streak
        assert e.run_denials(w.run) == 0
    t = q2.proj("task", w.impl)
    assert t.state == "FAILED_TERMINAL" and t.data["last_failure_class"] == "INFRASTRUCTURE", (t.state, t.data)
    assert t.data["last_failure"]["source"] == "platform_denials" and t.data["last_failure"]["platform_denials"] == 5
    t10s = task_events(q2.store, w.impl, "T10")
    assert len(t10s) == 1, [(e.type, e.payload.get("command", {}).get("transition_id"))
                            for e in q2.store.iter_events() if e.subject_id == w.impl]
    t10 = t10s[0]
    assert thaw(t10.payload["command"])["payload"]["trigger"] == "infra.limit"
    assert suspensions(q2.store, w.impl) == []
    (stop,) = w.stop_records(q2.store)
    assert thaw(stop.payload["projection"]["data"])["reason"].startswith("PLATFORM_DENIAL_LIMIT")
    q3, b2q3 = restarted(w, base_registry)
    assert executed(send(w, "k-failed-release", p=q3, b2=b2q3)) == 0
    assert len(records(q3.store, w, "k-failed-release")) == 2 and len(w.stop_records(q3.store)) == 1
    assert q3.cp.policy_engine.run_platform_denials(w.run) == 5


def test_the_k1_shim_gets_no_authority_from_a_release_committed_past_its_bound(tmp_path, base_registry):
    """Through the real K1 shim: the shim's permission request is decided by a writer whose release COMMIT ends 1 ms
    past its bound and whose process dies at the COMMIT's return; the shim re-sends inside its own 250 ms to the second
    plane if it can. The runtime runs nothing, and the restarted plane's history holds the request's platform DENY,
    never its ALLOW (pre-fix: ALLOW in history)."""
    w, timed = timed_world(tmp_path, base_registry)
    q, b2q = restarted(w, base_registry)
    timed.offset, timed.die = 0.001, True
    t = w.p.proj("task", w.impl)
    cfg = ShimConfig(run_id=w.run, task_id=w.impl, project_id=w.p.prj, lease_id=t.data["lease_id"],
                     fencing_token=t.data["lease_token"], workspace=tmp_path)
    seen: list[tuple[str, int]] = []

    def wire(endpoint, key, body, timeout_s):
        b2 = w.b2 if not seen else b2q
        r = b2.handle(endpoint, w.run, token=w.bearer, idempotency_key=key, body=dict(body))
        seen.append((key, r.status))
        return r.status, r.body
    d = Shim(cfg, wire, stop_runtime=lambda: None).request_permission(*ALLOWED)
    assert not Shim.allowed(d), (d, seen)  # AT-NFR-PF-01: NEGATIVE shim-no-authority-from-late-release
    with w.p.cp.policy_engine._lock:
        pass
    sleep_until(timed.bound + DUE_S)
    key = seen[0][0]
    did = settled_decision_id(f"b2:{w.run}:permission:{key}")
    q2, _ = restarted(w, base_registry)
    h = history(q2.cp.policy_engine, w.run)
    assert not [x for x in h if x[0] == did] and q2.cp.policy_engine.run_platform_denials(w.run) == 1, h


# ======================================================================= R3 residual: the whole answer, digest-checked
def test_answer_check_verifies_the_whole_answer_against_the_settlement_digest(tmp_path, base_registry):
    """R3 residual (E02): an answer with the request's decision id, decision and parameters but other reasons (or other
    obligations) is not the logged decision: the engine's answer check refuses it, and a stored reply altered that way
    (its own `answer_by` kept) is not replayed by B2. The genuine answer is. Pre-fix (the reviewer's probe "R3 altered
    reasons same identity accepted"): accepted."""
    w, _ = timed_world(tmp_path, base_registry)
    r = send(w, "k-r3")
    assert r.status == 200 and r.body["decision"] == "ALLOW", r
    eng, key = w.p.cp.policy_engine, rk(w, "k-r3")
    assert eng.answer_refusal(key, r.body, run_id=w.run) is None
    for altered in ({**r.body, "reasons": ["other"]}, {**r.body, "obligations": [{"type": "log"}]}):
        assert eng.answer_refusal(key, altered, run_id=w.run) is not None  # AT-NFR-PF-01: NEGATIVE altered-answer-same-identity-refused
    stored = reply_row(w.p.store, w, "k-r3")
    forged = {**stored, "body": {**stored["body"], "reasons": ["other"]}}
    scope = f"b2:{w.run}:permission"
    _tamper(w.tmp / "plane.db", ("DELETE FROM idempotency WHERE scope=? AND key=?", (scope, full("k-r3"))),
            ("INSERT INTO idempotency(scope, key, request_digest, response) VALUES (?,?,?,?)",
             (scope, full("k-r3"), record_digest(body_for(w, "k-r3")), json.dumps(forged, sort_keys=True))))
    again = send(w, "k-r3", b2=w.b2)
    assert executed(again) == 0 and refused(again), again


# ====================================================================== trust anchor: the delivery record (stored reply)
@pytest.mark.parametrize("case", ["control", "absent", "empty", "older_copy", "altered_with_metadata",
                                  "alternate_path", "alternate_root"])
def test_trust_anchor_the_delivery_record(tmp_path, base_registry, case):
    """What the new classification trusts: past its bound, a released non-DENY is a final decision of the run only with
    the B2 endpoints' delivery record of exactly that decision (checkpoint 30 cold review finding 3: scope
    b2:<run>:permission:delivered, key = the request's idempotency key, {status 200, decision id, decision, settlement
    digest} under its own digest; was the stored reply, scope b2:<run>:permission, which is committed before the
    endpoint's last checks). Who writes it: the run endpoints, only after their final authorization and budget checks
    passed inside the bound; any holder of the store's write access can forge it (named residual, the CP22-03
    whole-store class). The request's reply was lost (503) and the probe's row is put in place before the
    classification point. CONTROL (the genuine record, re-sent in time) and ALTERED WITH ITS OWN METADATA (a forged
    record consistent with the decision, under its own digest: the residual): the ALLOW stays the run's. ABSENT, EMPTY
    ({}), OLDER COPY (an earlier request's delivery record copied under this key), ALTERNATE PATH (the genuine stored
    reply, under the reply cache's scope: no longer delivery evidence) and ALTERNATE ROOT (keyed by the request key):
    superseded, one platform DENY. Pre-fix (checkpoint 29): every case kept the ALLOW in the run's history."""
    w, _ = timed_world(tmp_path, base_registry)
    db = w.tmp / "plane.db"
    earlier = send(w, "k-earlier")
    assert earlier.status == 200
    lost_reply(w).fail_reply = 1
    assert send(w, "k-anchor").status == 503
    scope, k = f"b2:{w.run}:permission:delivered", full("k-anchor")
    answered = answer_of(w.p.store, w, "k-anchor")
    genuine = {"status": 200, "decision_id": answered["decision_id"], "decision": answered["decision"],
               "decision_digest": record_digest(answered)}
    if case == "control":
        assert send(w, "k-anchor").body == answered                     # re-sent in time: the genuine record
    elif case != "absent":
        digest = None
        if case == "empty":
            resp = {}
        elif case == "older_copy":
            with w.p.store.read() as u:
                resp = thaw(u.idempotency.get(scope, full("k-earlier")).response)
        else:
            resp = genuine
        if case == "alternate_path":                                    # the stored reply (the reply cache's scope)
            scope, digest = f"b2:{w.run}:permission", record_digest(body_for(w, "k-anchor"))
            resp = {"status": 200, "body": answered,
                    "answer_by": release_row(w.p.store, w, "k-anchor")["deadline_at"]}
        elif case == "alternate_root":
            k = rk(w, "k-anchor")
        _tamper(db, ("INSERT INTO idempotency(scope, key, request_digest, response) VALUES (?,?,?,?)",
                     (scope, k, digest or record_digest(resp), json.dumps(resp, sort_keys=True))))
    sleep_until(release_row(w.p.store, w, "k-anchor")["deadline_at"] + DUE_S)
    q, _ = restarted(w, base_registry)
    did = settled_decision_id(rk(w, "k-anchor"))
    h = history(q.cp.policy_engine, w.run)
    if case in ("control", "altered_with_metadata"):
        assert (did, "ALLOW", False) in h and len(records(q.store, w, "k-anchor")) == 1, h
        return
    assert not [x for x in h if x[0] == did], h  # AT-NFR-PF-01: NEGATIVE delivery-record-probe-never-history-allow
    assert_one_unconfirmed_supersession(q.store, w, "k-anchor")
    assert q.cp.policy_engine.run_platform_denials(w.run) == 1


def test_the_folded_bound_is_the_b2_servers_budget_and_classification_waits_for_k1():
    """The grace folded into the persisted bound is the B2 server's settlement bound (the server answers up to its window
    plus that bound, from the request's receipt), and a release is classified only after one whole K1 permission
    timeout past its bound (no K1 caller can still be answered then)."""
    from asmh.adapters.sdk import PERMISSION_SETTLE_WAIT_S, PERMISSION_TIMEOUT_S
    from asmh.policy.engine import ANSWER_GRACE_S, CLASSIFY_AFTER_S
    assert ANSWER_GRACE_S == PERMISSION_SETTLE_WAIT_S
    assert CLASSIFY_AFTER_S >= PERMISSION_TIMEOUT_S
