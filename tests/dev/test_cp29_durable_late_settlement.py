"""Checkpoint 29 (Z01): CP27-03 R2, the durable settlement of a permission request at its deadline.

Checkpoint 28 independent review, R2 (P1, exit gate E03): asmh/policy/engine.py persisted a non-DENY decision whose
decision-log COMMIT finished after its deadline and remembered that only in the process-local `_late` set; `_settled`
refused a replay of the request only if its id was in that set. The reviewer's probe: the same engine REFUSED, a new
engine (a restart: an empty set) answered ALLOW. A decision the caller was told was unavailable (NFR-PF-01 "slower
decisions time out to deny") became an authorizing ALLOW after a restart and could be replayed.

Required (the review's acceptance tests): ONE durable authoritative terminal outcome per request, consistent with K1
and CR-0033; a timed-out decision never authorizes, also after a restart of the engine, the store / plane or the
caller, for the same request repeated and for concurrent retries; the B2 reply cache never answers ALLOW for it; the
runtime executes nothing; the late result is a platform fail-closed DENY (CR-0033: not a policy denial), counted
exactly once also on replay (five consecutive platform DENYs still end the run INFRA); late cases stay visible.

The rule under test (asmh.policy.engine, module docstring "Checkpoint 29"): a request's non-DENY record is its
authoritative decision only with a durable RELEASE fact written by the deciding engine after the record's COMMIT and
before the request's deadline; a record that was not released in time is SUPERSEDED by one logged platform DENY
["fail_closed", "decision_deadline"] of the request (written by its writer, or by whichever reader meets it first:
crash between the record and its release fails closed). Every reader honours it: the engine's replay, its run
counts, the B2 endpoints and their reply cache (a reply is cached only for a released decision, and no non-DENY is
answered past the server's budget).

The world is real: A's scheduler lease on a durable SQLite plane, B's policy engine over the signed base bundle (real
OPA), B's run permission decider and C's composed B2 run endpoints (SerializedRunEndpoints with the plane's
RejectionLimitSuspension); the K1 runtime shim for "the runtime executes nothing". Faults are injected only around the
store's transactions (a late COMMIT, a writer stalled after its COMMIT, a writer that dies after its COMMIT, the store
lock held by another thread), at the decision point's port and at the engine's optional risk-hint port.
"""
from __future__ import annotations

import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any

import pytest

from asmh.adapters.api import Shim, ShimConfig
from asmh.core.api import Conflict, Unavailable, record_digest, thaw
from asmh.policy.api import PolicyEngine, settled_decision_id
from tests.dev.test_cp26_pol08_suspension import ALLOWED, settle
from tests.dev.test_cp27_run_admission import Run, _endpoints, _plane
from tests.dev.test_cp28_cr0033_platform_denials import assert_failed_infra, platform_deny

LATE_S = 0.4                       # well past the server's window (0.2 s from receipt) and the engine's 0.25 s deadline
BUDGET_S = 0.22                    # the server's budget for an answer: window 0.2 s + settlement bound 0.02 s (K1 s2)
DEADLINE = ["fail_closed", "decision_deadline"]


# ------------------------------------------------------------------------------------------------- fault injection
class _Events:
    def __init__(self, events: Any, uow: "_Uow"):
        self._events, self._uow = events, uow

    def __getattr__(self, name: str) -> Any:
        return getattr(self._events, name)

    def append(self, draft: Any) -> Any:
        if draft.type == "policy.decided":
            self._uow.decided = True
        return self._events.append(draft)


class _Idem:
    def __init__(self, idem: Any, uow: "_Uow", paced: "Paced"):
        self._idem, self._uow, self._paced = idem, uow, paced

    def __getattr__(self, name: str) -> Any:
        return getattr(self._idem, name)

    def put(self, scope: str, key: str, *a: Any, **kw: Any) -> Any:
        if scope.startswith("b2:") and scope.endswith(":permission"):
            self._uow.replied = True
            if self._paced.fail_reply:                      # the B2 reply is lost (its transaction rolls back)
                self._paced.fail_reply -= 1
                raise Unavailable("injected: the reply could not be stored")
        return self._idem.put(scope, key, *a, **kw)


class _Uow:
    def __init__(self, uow: Any, paced: "Paced"):
        self._uow, self.decided, self.replied = uow, False, False
        self.events = _Events(uow.events, self)
        self.idempotency = _Idem(uow.idempotency, self, paced)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._uow, name)


class Paced:
    """The plane's real SQLite store; faults only around the COMMIT of chosen transactions (every check the writer
    makes inside its transaction has run): `decided_commit` - the next transactions that append a decision-log record
    finish their COMMIT that many seconds late; `after_decided` - the writer stalls that long after such a COMMIT
    returned (the store paused before the writer's next transaction); `crash_after_decided` - after the next such
    COMMIT the writer's process is gone (every later transaction of it fails); `reply_commit` - the next B2 permission
    reply transactions finish their COMMIT that late; `fail_reply` - the next B2 permission replies are lost."""

    def __init__(self, inner: Any):
        self.inner = inner
        self.decided_commit: list[float] = []
        self.after_decided: list[float] = []
        self.reply_commit: list[float] = []
        self.crash_after_decided = False
        self.crashed = False
        self.fail_reply = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    @contextmanager
    def transaction(self):
        if self.crashed:
            raise sqlite3.OperationalError("injected: the writer's process is gone")
        with self.inner.transaction() as uow:
            spy = _Uow(uow, self)
            yield spy
            if spy.decided and self.decided_commit:
                time.sleep(self.decided_commit.pop(0))
            if spy.replied and self.reply_commit:
                time.sleep(self.reply_commit.pop(0))
        if spy.decided:
            if self.crash_after_decided:
                self.crash_after_decided, self.crashed = False, True
            elif self.after_decided:
                time.sleep(self.after_decided.pop(0))


def hold_store_lock(store: Any, seconds: float) -> threading.Thread:
    """Another thread holds the store's write lock (every transaction of this store object waits) for `seconds`."""
    held = threading.Event()

    def hold():
        with store._lock:
            held.set()
            time.sleep(seconds)
    th = threading.Thread(target=hold, daemon=True)
    th.start()
    held.wait(5)
    return th


# ------------------------------------------------------------------------------------------------------ the world
def world(tmp_path, registry) -> tuple[Run, Paced]:
    w = Run(tmp_path, registry)
    # warm: the run's limit bound, validators, the decision point. The first decision of a fresh plane also loads them,
    # and on a slow CI runner it can miss the 0.25 s decision deadline (precheck CI 51504193197 shard 16): that is the
    # engine's fail-closed platform DENY (CR-0033: not counted, reset by the next decision), never an ALLOW. Up to three
    # distinct warm-up requests (below the five-platform-DENY run limit); every one that is not ALLOW must be exactly
    # that fail-closed DENY, and the run must reach an ALLOW before the test itself starts.
    # CI 51528647859 shard 9 (checkpoint 30): on a slower runner the warm-up reply itself can also end past the budget,
    # and the endpoint then answers 503 with NO decision (fails closed; the engine supersedes the unanswered ALLOW
    # with its fail-closed DENY). Both are the platform's fail-closed outcome of a missed deadline, never an ALLOW.
    for i in (99, 98, 97):
        r = w.allow(i)
        body = r.body
        if body.get("decision") == "ALLOW":
            break
        assert fail_closed(r), (r.status, body)
    assert body.get("decision") == "ALLOW", body
    eng = w.p.cp.policy_engine
    paced = Paced(eng.store)
    eng.store = paced
    return w, paced


def full(key: str) -> str:
    """A K1 idempotency key (at least 8 characters) for a test's short request name."""
    return key if len(key) >= 24 else f"{key}-req-0001"


def rk(w: Run, key: str) -> str:
    return f"b2:{w.run}:permission:{full(key)}"


def body_for(w: Run, key: str, call=ALLOWED, p: Any = None) -> dict[str, Any]:
    t = (p or w.p).proj("task", w.impl)
    tool, params = call
    return {"run_id": w.run, "lease_id": t.data["lease_id"], "fencing_token": t.data["lease_token"],
            "idempotency_key": full(key), "tool": tool, "params": dict(params), "params_digest": record_digest(params)}


def send(w: Run, key: str, call=ALLOWED, *, p: Any = None, b2: Any = None):
    """One delivery of the permission request `key` (the runtime re-sends a request with the SAME key)."""
    return (b2 or w.b2).handle("permission", w.run, token=w.bearer, idempotency_key=full(key),
                               body=body_for(w, key, call, p))


def fail_closed(r) -> bool:
    """The platform's own outcome of a missed deadline: 503 with no decision, or its fail-closed DENY. Never an ALLOW."""
    return (r.status == 503 and "decision" not in r.body) or (
        r.body.get("decision") == "DENY" and list(r.body.get("reasons") or [])[:1] == ["fail_closed"])


def allowed(w: Run, name: str) -> tuple[str, Any]:
    """(key, answer) of a request that was answered ALLOW in time: the starting point of a test about something else. On a busy
    machine an answer can end past its deadline; what is asked again is then a NEW request (the late one stays refused), twice at most."""
    for key in (name, f"{name}-b", f"{name}-c"):
        r = send(w, key)
        if r.status == 200 and r.body.get("decision") == "ALLOW":
            return key, r
        assert fail_closed(r), (r.status, r.body)
    raise AssertionError(f"no request of {name} was answered in time")


def restarted(w: Run, registry) -> tuple[Any, Any]:
    """The control plane restarted: a new store connection, policy engine, decider and endpoints on the same file."""
    q = _plane(w.tmp / "plane.db", w.clock, registry, prj=w.p.prj)
    return q, _endpoints(q)[1]


def probe(registry, store, w: Run, key: str, call=ALLOWED) -> dict[str, Any]:
    """The reviewer's probe: a NEW engine (nothing in memory) asked for the settled request through its public entry."""
    params = call[1]
    return dict(PolicyEngine(registry, store).decide(
        {"action": {"type": "tool.call", "target": call[0], "params": params, "params_digest": record_digest(params)}},
        request_key=rk(w, key), deadline=time.perf_counter() + 0.25))


def records(store, w: Run, key: str) -> list[dict[str, Any]]:
    """Every decision-log record of the request `key` (the request's own and any written for it)."""
    return [thaw(e.payload) for e in store.iter_events() if e.type == "policy.decided"
            and (e.payload.get("settlement") or {}).get("request_key") == rk(w, key)]


def quiesce(eng: Any, started: float, at_least: float = LATE_S + 0.15) -> None:
    """Wait until the request's decision thread has finished (its late COMMIT landed, its engine lock released)."""
    time.sleep(max(0.0, started + at_least - time.monotonic()))
    with eng._lock:
        pass


def executed(reply: Any) -> int:
    """What the runtime executes for this reply (the shim's own rule: ALLOW or MODIFY of a 200 decision)."""
    return int(reply.status == 200 and Shim.allowed(reply.body))


def assert_superseded(store, w: Run, key: str, answer: dict[str, Any]) -> dict[str, Any]:
    """The request's authoritative outcome is ONE logged platform DENY that supersedes its late non-DENY record, and
    the answer IS that logged decision (same id, decision, reasons, parameters)."""
    recs = records(store, w, key)
    late = [r for r in recs if r["decision"] != "DENY"]
    deny = [r for r in recs if r["decision"] == "DENY"]
    assert len(deny) == 1 and len(late) <= 1, recs                  # one terminal outcome per request
    (s,) = deny
    assert s["reasons"] == DEADLINE and s["enforcement"]["stage"] == "pdp_error", s
    assert answer["decision_id"] == s["decision_id"] and answer["decision"] == "DENY", (answer, s)
    assert answer["reasons"] == DEADLINE and answer["params_digest"] == s["params_digest"], answer
    if late:                                                         # the late record stays visible, superseded
        assert s["supersedes"]["decision_id"] == late[0]["decision_id"] == settled_decision_id(rk(w, key)), s
    return s


# ===================================================================================================== controls
def test_control_a_timely_allow_is_answered_and_replays_identically_after_every_restart(tmp_path, base_registry):
    """Positive control: a decision inside its window is answered, logged once and replayed identically by the same
    endpoints, restarted endpoints (caller), a restarted plane (store + engine) and a new engine's public entry.
    Checkpoint 29 cold review P1-1: a B2 re-send is answered only inside the request's answer window (K1 s2: 250 ms
    from the first send), so the restarted plane is brought up before the request (as a restart inside the window
    would be) and, past the window, every B2 path answers no decision while the log still replays the decision."""
    w, _ = world(tmp_path, base_registry)
    q, b2 = restarted(w, base_registry)                 # up before the request: its re-send is inside the window
    r = send(w, "k-timely")
    assert r.status == 200 and r.body["decision"] == "ALLOW" and executed(r) == 1, r
    (rec,) = records(w.p.store, w, "k-timely")
    assert rec["decision_id"] == r.body["decision_id"] == settled_decision_id(rk(w, "k-timely"))
    assert send(w, "k-timely").body == r.body
    assert send(w, "k-timely", b2=_endpoints(w.p)[1]).body == r.body
    assert send(w, "k-timely", p=q, b2=b2).body == r.body
    assert probe(base_registry, q.store, w, "k-timely") == r.body  # AT-NFR-PF-01: POSITIVE timely-allow-replays-after-restart
    assert len(records(q.store, w, "k-timely")) == 1
    time.sleep(0.3)                                     # past the request's answer window (cold review P1-1)
    for x in (send(w, "k-timely"), send(w, "k-timely", p=q, b2=b2)):
        assert x.status == 409 and "decision" not in x.body and x.body["reason"] == "REQUEST_REFUSED", x
    # checkpoint 30 (CP27-03 R2a): past its bound the request's decision is history, not executable authority: the
    # engine's replay answers no decision (was: ALLOW); the log keeps the one timely ALLOW as the run's decision
    with pytest.raises(Conflict) as e:
        probe(base_registry, q.store, w, "k-timely")
    assert e.value.extensions.get("reason") == "REQUEST_REFUSED", e.value
    assert len(records(q.store, w, "k-timely")) == 1
    assert (r.body["decision_id"], "ALLOW") in [(d.decision_id, d.decision)
                                                for d in PolicyEngine(base_registry, q.store).run_decisions(w.run)]


def test_control_a_late_evaluation_is_one_platform_deny_before_and_after_restart(tmp_path, base_registry):
    """Control (the evaluation itself is late): one logged DENY fail_closed with its timeout cause, answered and
    replayed identically after a restart; CR-0033: one platform DENY, not counted."""
    w, _ = world(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    eng.risk_hint = lambda inp: time.sleep(0.32)
    t0 = time.monotonic()
    try:
        r = send(w, "k-slow-eval")
    finally:
        eng.risk_hint = None
    quiesce(eng, t0, 0.45)
    assert executed(r) == 0, r
    (rec,) = records(w.p.store, w, "k-slow-eval")
    assert rec["decision"] == "DENY" and rec["reasons"][0] == "fail_closed", rec
    again = send(w, "k-slow-eval")
    assert again.status == 200 and again.body["decision_id"] == rec["decision_id"] and executed(again) == 0
    q, b2 = restarted(w, base_registry)
    assert send(w, "k-slow-eval", p=q, b2=b2).body == again.body
    assert probe(base_registry, q.store, w, "k-slow-eval")["decision"] == "DENY"
    assert q.cp.policy_engine.run_platform_denials(w.run) == 1 and q.cp.policy_engine.run_denials(w.run) == 0


@pytest.mark.parametrize("hold, allowed", [(0.05, True), (0.35, False)])
def test_control_store_lock_paused_on_either_side_of_the_deadline(tmp_path, base_registry, hold, allowed):
    """The durable store's lock held by another thread while the request is decided: released before the deadline,
    the decision is ALLOW (answered, logged, replayed after restart); released after it, never an ALLOW anywhere.
    Checkpoint 29 cold review P1-1: B2 replays of the ALLOW are inside the request's answer window (the restarted
    plane is up before the request); past the window B2 answers no decision."""
    w, paced = world(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    q, b2 = restarted(w, base_registry)                 # up before the request: its re-send is inside the window
    t0 = time.monotonic()
    th = hold_store_lock(paced.inner, hold)
    r = send(w, "k-held")
    th.join(5)
    early = [send(w, "k-held"), send(w, "k-held", p=q, b2=b2)] if allowed else []
    quiesce(eng, t0, hold + 0.1)
    replays = early or [send(w, "k-held"), send(w, "k-held", p=q, b2=b2)]
    fresh = probe(base_registry, q.store, w, "k-held")
    if allowed:
        assert r.status == 200 and r.body["decision"] == "ALLOW", r
        assert all(x.body == r.body for x in replays) and fresh == r.body
        time.sleep(0.3)
        late = [send(w, "k-held"), send(w, "k-held", p=q, b2=b2)]
        assert all(x.status == 409 and "decision" not in x.body for x in late), late
    else:
        assert executed(r) == 0 and not any(executed(x) for x in replays), (r, replays)
        assert fresh["decision"] == "DENY" and fresh["reasons"][0] == "fail_closed", fresh
        assert all(x["decision"] == "DENY" for x in records(q.store, w, "k-held"))


# ===================================================================================================== negatives
@pytest.mark.parametrize("fault", ["late_commit", "stalled_after_commit"])
def test_a_decision_not_final_by_its_deadline_never_authorizes_on_any_replay_or_restart(tmp_path, base_registry,
                                                                                       fault):
    """R2 (the reviewer's probe on the real path): the decision point answers ALLOW at once, but the decision-log
    COMMIT ends after the deadline (`late_commit`), or the COMMIT is in time and the store then pauses the writer past
    the deadline before anything else (`stalled_after_commit`). The first delivery answers no ALLOW; every later
    delivery (same endpoints, restarted endpoints, restarted plane) and a new engine answer the request's ONE logged
    platform DENY; the late record is kept and visibly superseded; CR-0033: one platform DENY, not counted.
    Pre-fix: the restarted plane and the new engine answered ALLOW (the `_late` set was empty)."""
    w, paced = world(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    (paced.decided_commit if fault == "late_commit" else paced.after_decided).append(LATE_S)
    t0 = time.monotonic()
    first = send(w, "k-late")
    quiesce(eng, t0)
    assert executed(first) == 0 and first.status in (200, 503), first
    same = send(w, "k-late")
    caller = send(w, "k-late", b2=_endpoints(w.p)[1])
    q, b2 = restarted(w, base_registry)
    plane = send(w, "k-late", p=q, b2=b2)
    fresh = probe(base_registry, q.store, w, "k-late")
    assert fresh["decision"] == "DENY", fresh  # AT-NFR-PF-01: NEGATIVE late-decision-never-allow-after-engine-restart
    assert executed(plane) == 0, plane  # AT-NFR-PF-01: NEGATIVE late-decision-never-allow-after-plane-restart
    assert executed(same) == 0 and executed(caller) == 0, (same, caller)
    for r in (same, caller, plane):
        assert r.status == 200 and r.body == same.body, (r, same)
    s = assert_superseded(q.store, w, "k-late", same.body)
    assert fresh == same.body
    if first.status == 200:
        assert first.body == same.body
    assert s["latency_ms"] >= eng.deadline_s() * 1000, s          # the late case is visible at its full latency
    for e in (eng, q.cp.policy_engine, PolicyEngine(base_registry, q.store)):
        assert e.run_platform_denials(w.run) == 1 and e.run_denials(w.run) == 0  # CR-0033: platform, once


def test_late_reply_commit_is_never_answered_past_the_budget(tmp_path, base_registry):
    """The decision is final in time (its record and release committed inside the window) but the endpoint's reply
    transaction ends its COMMIT past the server's budget: no ALLOW is answered past the budget (503: the runtime
    fails closed). The request's logged outcome is the timely, released ALLOW, but its answer was not delivered in
    time: checkpoint 29 cold review P1-1, the re-send (after the request's answer window, counted from its first
    receipt) is answered with NO decision (409 REQUEST_REFUSED), so the runtime executes it at most once (here: never;
    K1 s2: no caller can act on an answer past 250 ms from its first send). Was: the re-send got the ALLOW from the
    reply cache (the cold review's probe: the K1 shim returned ALLOW at 0.465 s).
    Pre-fix: 200 ALLOW answered ~0.4 s after receipt (past the 0.22 s budget and the shim's 0.25 s timeout)."""
    w, _ = world(tmp_path, base_registry)
    reply_store = Paced(w.b2._store)
    w.b2._store = reply_store
    reply_store.reply_commit.append(LATE_S)
    t0 = time.perf_counter()
    first = send(w, "k-late-reply")
    took = time.perf_counter() - t0
    late_allow = first.status == 200 and first.body.get("decision") != "DENY" and took > BUDGET_S
    assert not late_allow, (first, took)  # AT-NFR-PF-01: NEGATIVE late-reply-commit-no-allow-past-budget
    (rec,) = [r for r in records(w.p.store, w, "k-late-reply") if r["decision"] != "DENY"]
    assert rec["decision"] == "ALLOW"                                  # decided and released in time
    again = send(w, "k-late-reply")
    assert _no_decision_or_its_supersession(w, "k-late-reply", again), again
    assert executed(first) + executed(again) == 0                      # at most once: its answer was never in time
    q, b2 = restarted(w, base_registry)
    assert _no_decision_or_its_supersession(w, "k-late-reply", send(w, "k-late-reply", p=q, b2=b2), q.store)
    # checkpoint 30 cold review (finding 3): the 503 answer was never delivered (the reply cache is no delivery
    # record): once no endpoint can deliver it, the ALLOW is superseded ONCE (was: kept as delivered, 1 record)
    time.sleep(0.3)
    PolicyEngine(base_registry, q.store).refresh()
    recs = records(q.store, w, "k-late-reply")
    assert len(recs) == 2 and recs[1]["decision"] == "DENY" and recs[1]["supersedes"]["cause"] == "unconfirmed_release"


def _no_decision_or_its_supersession(w: Run, key: str, reply: Any, store: Any = None) -> bool:
    """A re-send past the bound of a released ALLOW nobody was answered: no decision (409 REQUEST_REFUSED) while a
    delivery could still be committing, then the request's ONE superseding platform DENY; never the ALLOW."""
    if reply.status == 409 and "decision" not in reply.body and reply.body.get("reason") == "REQUEST_REFUSED":
        return True
    deny = [r for r in records(store or w.p.store, w, key) if r["decision"] == "DENY"]
    return (reply.status == 200 and executed(reply) == 0 and len(deny) == 1
            and reply.body["decision_id"] == deny[0]["decision_id"]
            and deny[0]["supersedes"]["cause"] == "unconfirmed_release")


@pytest.mark.parametrize("late", [True, False])
def test_a_writer_that_dies_between_its_decision_record_and_its_release_fails_closed(tmp_path, base_registry, late):
    """Crash between: the decision record is committed (late, or in time) and the writer's process dies before
    anything else is written. Nobody can tell afterwards whether it was final in time, so it is never authoritative:
    the restarted plane answers the request with ONE logged platform DENY that supersedes it, and so does a second
    restart and a new engine. Pre-fix (late): the restarted plane answered ALLOW."""
    w, paced = world(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    paced.crash_after_decided = True
    if late:
        paced.decided_commit.append(LATE_S)
    t0 = time.monotonic()
    first = send(w, "k-crash")
    quiesce(eng, t0, (LATE_S + 0.15) if late else 0.3)
    assert executed(first) == 0, first
    q, b2 = restarted(w, base_registry)
    r = send(w, "k-crash", p=q, b2=b2)
    assert executed(r) == 0, r  # AT-NFR-PF-01: NEGATIVE crash-between-record-and-release-fails-closed
    q2, b22 = restarted(w, base_registry)
    assert send(w, "k-crash", p=q2, b2=b22).body == r.body
    assert probe(base_registry, q2.store, w, "k-crash") == r.body
    assert_superseded(q2.store, w, "k-crash", r.body)
    assert q2.cp.policy_engine.run_platform_denials(w.run) == 1 and q2.cp.policy_engine.run_denials(w.run) == 0


def test_same_key_repeated_and_concurrent_retries_on_restarted_planes_get_one_settlement(tmp_path, base_registry):
    """A late decision record left unresolved (its writer died); two restarted planes (two store connections, two
    engines) receive the SAME request concurrently, three times each: every answer is the same logged platform DENY,
    exactly one superseding record exists, and the platform DENY is counted once. Pre-fix: ALLOW."""
    w, paced = world(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    paced.crash_after_decided = True
    paced.decided_commit.append(LATE_S)
    t0 = time.monotonic()
    send(w, "k-race")
    quiesce(eng, t0)
    planes = [restarted(w, base_registry) for _ in range(2)]
    out: list[Any] = []
    errors: list[BaseException] = []
    go = threading.Barrier(2)

    def retry(q, b2):
        try:
            go.wait(5)
            for _ in range(3):
                out.append(send(w, "k-race", p=q, b2=b2))
        except BaseException as e:  # noqa: BLE001 - reported below
            errors.append(e)
    ths = [threading.Thread(target=retry, args=pq) for pq in planes]
    for th in ths:
        th.start()
    for th in ths:
        th.join(20)
    assert not errors, errors
    assert len(out) == 6 and not any(executed(r) for r in out), out  # AT-NFR-PF-01: NEGATIVE concurrent-retry-no-late-allow
    assert all(r.status == 200 and r.body == out[0].body for r in out), out
    q3, _ = restarted(w, base_registry)
    assert_superseded(q3.store, w, "k-race", out[0].body)
    assert PolicyEngine(base_registry, q3.store).run_platform_denials(w.run) == 1


def test_five_consecutive_platform_denials_ending_with_a_late_decision_fail_the_run_infra_counted_once(
        tmp_path, base_registry):
    """CR-0033: four platform DENYs (decision point down), then a request whose ALLOW is committed after its deadline:
    its superseding platform DENY is the fifth consecutive one, so the run fails INFRA (T10), never a policy denial.
    Replays of the late request and a restart neither add a record nor count it again. Pre-fix: the late ALLOW reset
    the consecutive count (the run kept RUNNING) and a restarted plane answered it ALLOW."""
    w, paced = world(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    for i in range(4):
        platform_deny(w.p, w.b2, w.run, w.bearer, (ALLOWED[0], {"path": f"p{i}.md"}))
    paced.decided_commit.append(LATE_S)
    t0 = time.monotonic()
    first = send(w, "k-fifth")
    quiesce(eng, t0)
    replays = [send(w, "k-fifth") for _ in range(3)]
    settle(w.p)
    assert not any(executed(r) for r in [first] + replays), (first, replays)
    assert eng.run_platform_denials(w.run) == 5 and eng.run_denials(w.run) == 0, eng.run_platform_denials(w.run)
    t = assert_failed_infra(w)
    assert t.data["last_failure_class"] == "INFRASTRUCTURE"  # AT-FR-POL-08: NEGATIVE late-decision-is-the-fifth-platform-denial
    q, b2 = restarted(w, base_registry)
    r = send(w, "k-fifth", p=q, b2=b2)
    assert executed(r) == 0, r
    assert q.cp.policy_engine.run_platform_denials(w.run) == 5 and q.cp.policy_engine.run_denials(w.run) == 0
    assert len([x for x in records(q.store, w, "k-fifth") if x["decision"] == "DENY"]) == 1
    assert len(w.stop_records(q.store)) == 1


def test_the_runtime_shim_re_sending_across_a_control_plane_restart_executes_nothing(tmp_path, base_registry):
    """The K1 runtime shim (the runtime's enforcement point) asks for a permission; the decision's COMMIT is late and
    the control plane restarts before the shim's re-send (same idempotency key). The shim gets the request's logged
    platform DENY; the tool never runs. Pre-fix: the re-send to the restarted plane returned ALLOW and the shim let
    the tool run."""
    w, paced = world(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    paced.decided_commit.append(LATE_S)
    t = w.p.proj("task", w.impl)
    cfg = ShimConfig(run_id=w.run, task_id=w.impl, project_id=w.p.prj, lease_id=t.data["lease_id"],
                     fencing_token=t.data["lease_token"], workspace=tmp_path)
    deliveries: list[tuple[str, int]] = []
    state: dict[str, Any] = {}

    def wire(endpoint, key, body, timeout_s):
        if not deliveries:
            state["t0"] = time.monotonic()
            r = w.b2.handle(endpoint, w.run, token=w.bearer, idempotency_key=key, body=dict(body))
        else:
            if "b2" not in state:                                       # the control plane restarts
                quiesce(eng, state["t0"])
                state["q"], state["b2"] = restarted(w, base_registry)
            r = state["b2"].handle(endpoint, w.run, token=w.bearer, idempotency_key=key, body=dict(body))
        deliveries.append((key, r.status))
        return r.status, r.body
    shim = Shim(cfg, wire, stop_runtime=lambda: None)
    d = shim.request_permission("read_file", ALLOWED[1])
    # the runtime runs the tool only on what the shim allows (Shim.allowed: ALLOW or MODIFY)
    assert not Shim.allowed(d), (d, deliveries)  # AT-NFR-PF-01: NEGATIVE shim-resend-after-restart-executes-nothing
    assert len({k for k, _ in deliveries}) == 1                        # one request, re-sent under its key
    if deliveries[-1][1] == 200:
        key = deliveries[0][0]
        assert_superseded(state["q"].store, w, key, d)


# ================================================================================ trust anchor: the release fact
def _row(db: Any, scope: str, key: str) -> tuple | None:
    con = sqlite3.connect(db)
    try:
        return con.execute("SELECT scope, key, request_digest, response FROM idempotency WHERE scope=? AND key=?",
                           (scope, key)).fetchone()
    finally:
        con.close()


def _tamper(db: Any, *statements: tuple[str, tuple]) -> None:
    con = sqlite3.connect(db)
    with con:
        for sql, args in statements:
            con.execute(sql, args)
    con.close()


@pytest.mark.parametrize("probe_case", ["control", "absent", "empty", "older_copy", "altered_with_metadata",
                                        "alternate_path", "alternate_root"])
def test_trust_anchor_the_release_fact(tmp_path, base_registry, probe_case):
    """What the new check trusts: a request's non-DENY record is authoritative only with its RELEASE row (the store's
    immutable idempotency table, scope RELEASE_SCOPE, key = the decision id), bound to the record's event seq, event
    hash, decision digest and request key, written by the deciding engine only after the record's COMMIT and before
    the deadline. Who can write it: the policy engine, and (named residual, the CP22-03 whole-store class) any holder
    of the store's write access. The request's B2 reply was lost (503), so the re-send is decided from the log.
    CONTROL: the genuine release -> the ALLOW replays. ABSENT (deleted; also a store copy taken between the record and
    its release), EMPTY ({}), OLDER COPY (the release of an earlier request's decision copied under this id): the
    record is superseded, DENY. ALTERED WITH ITS OWN METADATA: a forged release consistent with a late, unreleased
    record (and, checkpoint 29 cold review P1-2, binding a forged future deadline) is honoured (the named residual: a
    store writer), but never against a record already superseded. ALTERNATE PATH (the release under another scope)
    and ALTERNATE ROOT (keyed by the request key instead of the decision id): ignored, DENY. The restarted plane is up
    before the request, so its re-send of the genuine release is inside the request's answer window (P1-1)."""
    from asmh.policy.api import RELEASE_SCOPE, release_fact
    w, paced = world(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    q, b2 = restarted(w, base_registry)                 # up before the request (P1-1: re-send inside the window)
    db = w.tmp / "plane.db"
    reply_store = Paced(w.b2._store)
    w.b2._store = reply_store
    did0 = settled_decision_id(rk(w, allowed(w, "k-earlier")[0]))      # an earlier request's genuine release
    if probe_case in ("altered_with_metadata", "alternate_path", "alternate_root"):
        paced.crash_after_decided, key = True, "k-unreleased"         # a late record its dead writer never resolved
        paced.decided_commit.append(LATE_S)
        t0 = time.monotonic()
        send(w, key)
        quiesce(eng, t0)
    else:
        key = "k-released"
        reply_store.fail_reply = 1
        assert send(w, key).status == 503                              # decided, released, the reply lost
    did = settled_decision_id(rk(w, key))
    with w.p.store.read() as u:
        ev = u.events.find(did, rk(w, key))
    genuine = _row(db, RELEASE_SCOPE, did)
    if probe_case == "control":
        assert genuine is not None
    elif probe_case == "absent":
        _tamper(db, ("DELETE FROM idempotency WHERE scope=? AND key=?", (RELEASE_SCOPE, did)))
    elif probe_case == "empty":
        _tamper(db, ("DELETE FROM idempotency WHERE scope=? AND key=?", (RELEASE_SCOPE, did)),
                ("INSERT INTO idempotency(scope, key, request_digest, response) VALUES (?,?,?,?)",
                 (RELEASE_SCOPE, did, genuine[2], "{}")))
    elif probe_case == "older_copy":
        old = _row(db, RELEASE_SCOPE, did0)
        _tamper(db, ("DELETE FROM idempotency WHERE scope=? AND key=?", (RELEASE_SCOPE, did)),
                ("INSERT INTO idempotency(scope, key, request_digest, response) VALUES (?,?,?,?)",
                 (RELEASE_SCOPE, did, old[2], old[3])))
    else:
        import json
        fact = release_fact(ev, deadline_at=time.time() + 600)        # consistent, with a forged deadline (P1-2)
        scope, k = RELEASE_SCOPE, did
        if probe_case == "alternate_path":
            scope = f"b2:{w.run}:permission"
        elif probe_case == "alternate_root":
            k = rk(w, key)
        _tamper(db, ("INSERT INTO idempotency(scope, key, request_digest, response) VALUES (?,?,?,?)",
                     (scope, k, record_digest(fact), json.dumps(fact, sort_keys=True))))
    r = send(w, key, p=q, b2=b2)
    if probe_case in ("control", "altered_with_metadata"):
        # control: the genuine release; altered with its own metadata: the named residual (a store writer)
        assert r.status == 200 and r.body["decision"] == "ALLOW" and r.body["decision_id"] == did, r
        assert len(records(q.store, w, key)) == 1
        return
    assert executed(r) == 0, r  # AT-NFR-PF-01: NEGATIVE release-fact-probe-never-allow
    assert_superseded(q.store, w, key, r.body)
    assert probe(base_registry, q.store, w, key) == r.body


def test_trust_anchor_a_forged_release_never_revives_a_superseded_decision(tmp_path, base_registry):
    """ALTERED WITH ITS OWN METADATA, after supersession: a release forged consistently for a late record that is
    already superseded by its platform DENY is not honoured: the superseding DENY is the outcome (fail closed)."""
    import json
    from asmh.policy.api import RELEASE_SCOPE, release_fact
    w, paced = world(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    paced.decided_commit.append(LATE_S)
    t0 = time.monotonic()
    send(w, "k-superseded")
    quiesce(eng, t0)
    denied = send(w, "k-superseded")
    did = settled_decision_id(rk(w, "k-superseded"))
    with w.p.store.read() as u:
        ev = u.events.find(did, rk(w, "k-superseded"))
    fact = release_fact(ev, deadline_at=time.time() + 600)
    _tamper(w.tmp / "plane.db", ("INSERT INTO idempotency(scope, key, request_digest, response) VALUES (?,?,?,?)",
                                 (RELEASE_SCOPE, did, record_digest(fact), json.dumps(fact, sort_keys=True))))
    q, b2 = restarted(w, base_registry)
    r = send(w, "k-superseded", p=q, b2=b2)
    assert executed(r) == 0 and r.body == denied.body, (r, denied)  # AT-NFR-PF-01: NEGATIVE forged-release-never-revives
    assert probe(base_registry, q.store, w, "k-superseded") == denied.body
    assert PolicyEngine(base_registry, q.store).run_platform_denials(w.run) == 1


# ========================================================================= equivalent defect: no request key (PEP path)
def test_a_decision_without_a_request_key_committed_late_is_superseded_in_the_log(tmp_path, base_registry):
    """Equivalent-defect audit (the PEP's own path: `decide(input)`, no request key, no replay): a decision whose
    COMMIT ends after its deadline is not answered (Unavailable: nothing executes) and, durably, superseded by one
    logged platform DENY naming it, so a restarted engine's run index and counts (CR-0033) see a platform DENY, never
    the unanswered ALLOW. Pre-fix: the record stayed an ALLOW of the run in every restarted engine's index."""
    from asmh.core.api import SqliteStateStore
    from tests.dev.test_at_policy_runtime import _input
    db = SqliteStateStore(str(tmp_path / "pep.db"))
    paced = Paced(db)
    eng = PolicyEngine(base_registry, paced)
    inp = _input("tool.call")
    run = inp["subject"].get("run_id")
    assert run, inp["subject"]
    paced.decided_commit.append(LATE_S)
    with pytest.raises(Unavailable):  # AT-NFR-PF-01: NEGATIVE pep-late-commit-not-answered
        eng.decide(inp)
    fresh = PolicyEngine(base_registry, db)
    assert [d.decision for d in fresh.run_decisions(run)] == ["DENY"], fresh.run_decisions(run)  # AT-NFR-PF-01: NEGATIVE late-unkeyed-decision-is-no-allow-after-restart
    (d,) = fresh.run_decisions(run)
    assert d.platform and list(d.reasons) == DEADLINE and fresh.run_platform_denials(run) == 1
    logged = [thaw(e.payload) for e in db.iter_events() if e.type == "policy.decided"]
    assert [x["decision"] for x in logged] == ["ALLOW", "DENY"], logged
    assert logged[1]["supersedes"]["decision_id"] == logged[0]["decision_id"]
    assert eng.run_decisions(run) == fresh.run_decisions(run)
    db.close()


def test_composing_the_run_endpoints_folds_the_decision_log_before_any_request(tmp_path, base_registry):
    """Checkpoint 30 (precheck CI 51504193197): the plane folds its durable decision log into the decision point when
    it composes the run endpoints, so a fresh or restarted plane's first permission request does not also pay for the
    decisions logged since inside its 0.25 s decision deadline. A second plane on the same store (a restart) whose
    decision point is behind the log has folded every logged decision once its run endpoints are composed, before it
    answers anything."""
    w = Run(tmp_path, base_registry)
    p2 = _plane(tmp_path / "plane.db", w.clock, base_registry)
    eng = p2.cp.policy_engine
    for i in (11, 12, 13):                                  # logged by the first plane after the second one started
        assert w.allow(i).body["decision"] in ("ALLOW", "DENY")
    with w.p.store.read() as u:
        last = max(ev.seq for ev in u.events.since(0) if ev.type == "policy.decided")
    assert eng._seq < last                                  # the second plane's decision point is behind the log
    _endpoints(p2)
    assert eng._seq >= last                                 # folded at composition, before any request
