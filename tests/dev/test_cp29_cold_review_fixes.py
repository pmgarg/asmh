"""Checkpoint 29 (Z07): the cold review of the integrated checkpoint 29 branch (workers Z01-Z06) on CP27-03 R2 / R1.

A decision that missed its deadline must never authorize (also after a restart, a retry and a concurrent retry); one
durable authoritative outcome per request; the answer equals the log. The cold review found:

P1-1  The endpoint answered 503 once the reply cache had committed an ALLOW past the server's budget, but the K1 shim
      gave EACH delivery attempt its own 250 ms timeout and re-sent 5xx / timeouts with the same key, and the re-send
      was answered 200 ALLOW from the cache: the reviewer's probe (reply COMMIT delayed 0.4 s) saw deliveries
      [(503, 0.41 s), (200 ALLOW, 0.004 s)] and the shim returned ALLOW at 0.465 s. K1 s2 gives the permission
      operation 250 ms, fail closed.
      Rule followed (K1 s2 table "permission: 250 ms, fail closed"; NFR-PF-01 "slower decisions time out to deny"; the
      shim's at-least-once re-send with the SAME idempotency key, LLD C02 error table): the 250 ms belong to the
      permission OPERATION, counted from its FIRST send. (1) The shim re-sends the same key only inside that window,
      bounds every attempt and back-off by what is left of it, and never acts on an answer that arrives after it (a
      local fail-closed DENY). (2) The server answers a non-DENY, first answer or replay, only inside the request's
      own answer window counted from its FIRST receipt (the window plus the settlement bound: the same budget as the
      first answer). The first receipt is bound durably into the decision's release fact (`deadline_at`) and into the
      stored reply (`answer_by`). Past it no K1 caller can act on any answer (its first send is no later than the
      first receipt), so a replay is answered with no decision (409 REQUEST_REFUSED). Lost-reply exactly-once, which
      K1 needs only inside the window, is kept there: a re-send inside it gets the same decision, settled once.
P1-2  The release deadline was checked before the release COMMIT only: the release COMMIT delayed 0.4 s gave ALLOW at
      0.406 s against a 0.198 s deadline, and the endpoint's re-send then 200 ALLOW. Now the deciding engine checks
      the deadline again after the release COMMIT (checkpoint 28 D3 check (3), restored for keyed requests): a release
      that committed late is superseded at once (a supersession outranks a release) and nothing is answered; and the
      release fact binds the request's absolute deadline, which every B2 reader honours (a writer that died between a
      late release and its supersession still hands nothing out).
P2-1  RunPermissionDecider.replay_refusal matched the stored answer against the settled record only, ignoring the
      supersession and the release: a timely ALLOW whose release row is missing (a pre-checkpoint-29 store) was
      superseded by a new engine (DENY decision_deadline logged) and still replayed 200 ALLOW by the endpoint. Now the
      replay is checked against the engine's AUTHORITATIVE outcome (PolicyEngine.answer_refusal: the settled record,
      not superseded AND released, inside its answer window).
P2-2  The data rule's lifecycle set was a hand list (task, execution_run, approval, project): with the phase profile
      unusable the fail-safe transitions of the waiver (W03 expiry, W04 revocation, W05 stale), release (L04, L12,
      L16) and requirement (Q04 superseded, Q05 withdrawn) machines were refused. Now the lifecycle set is DERIVED
      from the K2 machines (asmh.core.statemachines.MACHINES) and a K2 transition rewrites its own entity's record
      while the profile is unusable (no class added); an arbitrary rewrite of a product record, or of a K2 record's
      content outside a transition, stays refused.
P3    Old-store disposition: a settled non-DENY written before the release mechanism (no release row) is never an
      authorization: superseded on its request's next access (cause `unreleased`), never replayed (P2-1). A request
      key replayed with an input that names no action type is answered its authoritative outcome (it was refused as
      IDEMPOTENCY_KEY_REUSED only when the record was unresolved).

TRUST ANCHOR (new checks). (a) The release fact's `deadline_at` (wall-clock deadline of the request's decision): written
only by the deciding engine, in the release row (scope RELEASE_SCOPE, store idempotency table: immutable), digested;
any holder of the store's write access can forge it (named residual, CP22-03 whole-store class). (b) The stored
reply's `answer_by`: written by the B2 endpoint in the reply's own transaction; same residual. A replay needs BOTH
(and the engine's authoritative outcome), so altering one alone hands out nothing. Probes: ABSENT, EMPTY, OLDER COPY,
ALTERED TOGETHER WITH ITS OWN METADATA, ALTERNATE PATH / ROOT (section "trust anchor").
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any

import pytest

from asmh.adapters.shim import Shim, ShimConfig
from asmh.core.api import Conflict, PolicyDenied, Unavailable, new_id, record_digest, thaw
from asmh.policy.api import RELEASE_SCOPE, PolicyEngine, settled_decision_id
from tests.dev.test_cp26_pol08_suspension import ALLOWED
from tests.dev.test_cp28_profile_fail_closed import _use_profile
from tests.dev.test_cp29_durable_late_settlement import (DEADLINE, LATE_S, Paced, _row, _tamper, assert_superseded,
                                                         body_for, executed, full, probe, quiesce, records,
                                                         restarted, rk, send, world)

WINDOW_PAST_S = 0.3             # past the server's answer window (0.2 s + 0.02 s from the first receipt) and K1's 250 ms


# ------------------------------------------------------------------------------------------------- fault injection
class _IdemSpy:
    def __init__(self, idem: Any, flags: dict):
        self._idem, self._flags = idem, flags

    def __getattr__(self, name: str) -> Any:
        return getattr(self._idem, name)

    def put(self, scope: str, key: str, *a: Any, **kw: Any) -> Any:
        if scope == RELEASE_SCOPE:
            self._flags["release"] = True
        return self._idem.put(scope, key, *a, **kw)


class _UowSpy:
    def __init__(self, uow: Any, flags: dict):
        self._uow = uow
        self.idempotency = _IdemSpy(uow.idempotency, flags)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._uow, name)


class ReleasePaced(Paced):
    """The engine's real store; `release_commit`: the next transactions that write a RELEASE fact finish their COMMIT
    that many seconds late; `crash_after_release`: after the next such COMMIT the writer's process is gone."""

    def __init__(self, inner: Any):
        super().__init__(inner)
        self.release_commit: list[float] = []
        self.crash_after_release = False

    @contextmanager
    def transaction(self):
        if self.crashed:
            raise sqlite3.OperationalError("injected: the writer's process is gone")
        flags: dict = {}
        with self.inner.transaction() as uow:
            yield _UowSpy(uow, flags)
            if flags.get("release") and self.release_commit:
                time.sleep(self.release_commit.pop(0))
        if flags.get("release") and self.crash_after_release:
            self.crash_after_release, self.crashed = False, True


def release_world(tmp_path, registry):
    w, _ = world(tmp_path, registry)
    eng = w.p.cp.policy_engine
    paced = ReleasePaced(eng.store.inner)
    eng.store = paced
    return w, paced


def reply_paced(w) -> Paced:
    reply_store = Paced(w.b2._store)
    w.b2._store = reply_store
    return reply_store


def refused(r) -> bool:
    """The B2 answer carries no decision (409 REQUEST_REFUSED): nothing to act on (K1 s2: the shim fails closed)."""
    return r.status == 409 and isinstance(r.body, dict) and "decision" not in r.body \
        and r.body.get("reason") == "REQUEST_REFUSED"


def shim_for(w, tmp_path, wire) -> Shim:
    t = w.p.proj("task", w.impl)
    cfg = ShimConfig(run_id=w.run, task_id=w.impl, project_id=w.p.prj, lease_id=t.data["lease_id"],
                     fencing_token=t.data["lease_token"], workspace=tmp_path)
    return Shim(cfg, wire, stop_runtime=lambda: None)


class Wire:
    """In-process K1 transport to the composed endpoints, synchronous (a delivery returns when the server answers)."""

    def __init__(self, w):
        self.w, self.deliveries = w, []
        self.t0: float | None = None

    def __call__(self, endpoint, key, body, timeout_s):
        if self.t0 is None:
            self.t0 = time.perf_counter()
        r = self.w.b2.handle(endpoint, self.w.run, token=self.w.bearer, idempotency_key=key, body=dict(body))
        self.deliveries.append((r.status, (r.body or {}).get("decision"), round(time.perf_counter() - self.t0, 3)))
        return r.status, r.body


# ======================================================================================== P1-1: the K1 shim window
def test_p1_1_reviewer_probe_shim_never_acts_on_an_answer_after_its_window(tmp_path, base_registry):
    """The reviewer's probe on the real path: the decision is final in time, the endpoint's reply COMMIT ends 0.4 s
    late (503, past the budget). The real K1 shim must not act on anything that arrives after 250 ms from its FIRST
    send. Pre-fix: deliveries [(503, 0.41 s), (200 ALLOW)] and the shim returned ALLOW (the tool ran)."""
    w, _ = world(tmp_path, base_registry)
    reply_paced(w).reply_commit.append(LATE_S)
    wire = Wire(w)
    shim = shim_for(w, tmp_path, wire)
    d = shim.request_permission(*ALLOWED)
    assert not Shim.allowed(d), (d, wire.deliveries)  # AT-NFR-PF-01: NEGATIVE shim-acts-on-no-answer-past-k1-window
    assert d["reasons"] == ["NO_DECISION_FAIL_CLOSED"], d
    assert len(wire.deliveries) == 1, wire.deliveries          # no re-send once the operation's window has passed


def test_p1_1_server_replays_no_authorization_past_the_answer_window(tmp_path, base_registry):
    """The same late reply, re-sent by any caller (same endpoints, other endpoints, a restarted plane): no 200 ALLOW
    and nothing settled but the request's one supersession; the log keeps the timely, released decision (the engine's
    identity replay), which no B2 path hands out past its window. Pre-fix: the re-send was answered 200 ALLOW from the
    reply cache. Checkpoint 30 cold review (finding 3): the 503 answer was never delivered (the reply cache is no
    delivery record), so past its bound the ALLOW is no decision of the run: no decision (409) while a delivery could
    still be committing, then its ONE superseding platform DENY (cause unconfirmed_release); was: the cached reply
    counted as delivered and the ALLOW stayed the run's history."""
    w, _ = world(tmp_path, base_registry)
    reply_paced(w).reply_commit.append(LATE_S)
    first = send(w, "k-late-reply")
    assert first.status == 503 and executed(first) == 0, first
    again = send(w, "k-late-reply")
    assert unauthorized_past_bound(w, "k-late-reply", again), again  # AT-NFR-PF-01: NEGATIVE late-reply-replay-past-window-no-allow
    from tests.dev.test_cp27_run_admission import _endpoints
    assert unauthorized_past_bound(w, "k-late-reply", send(w, "k-late-reply", b2=_endpoints(w.p)[1]))
    q, b2 = restarted(w, base_registry)
    assert unauthorized_past_bound(w, "k-late-reply", send(w, "k-late-reply", p=q, b2=b2), q.store)
    (rec,) = [r for r in records(q.store, w, "k-late-reply") if r["decision"] != "DENY"]   # one settlement
    assert rec["decision"] == "ALLOW"
    # checkpoint 30 (CP27-03 R2a): past its bound the engine's replay is no authority either (was: the replay answered
    # the ALLOW): no decision while unclassified, then the request's superseding DENY
    try:
        replayed = probe(base_registry, q.store, w, "k-late-reply")
    except Conflict as e:
        assert e.extensions.get("reason") == "REQUEST_REFUSED", e
    else:
        assert replayed["decision"] == "DENY" and replayed["reasons"] == ["fail_closed", "decision_deadline"], replayed
    time.sleep(0.3)                                                  # past the classification point (bound + 0.25 s)
    eng = PolicyEngine(base_registry, q.store)
    eng.refresh()
    assert (rec["decision_id"], "ALLOW") not in [(d.decision_id, d.decision) for d in eng.run_decisions(w.run)]
    deny = [r for r in records(q.store, w, "k-late-reply") if r["decision"] == "DENY"]
    assert len(deny) == 1 and deny[0]["supersedes"]["cause"] == "unconfirmed_release", deny


def test_p1_1_engine_replay_route_past_the_window_hands_out_nothing(tmp_path, base_registry):
    """The reply is lost (its transaction fails: 503) and the same key is re-sent after the window: the endpoint has no
    stored reply, so the engine replays the request's released ALLOW; the endpoint must not answer it. Pre-fix: 200
    ALLOW on the re-send (the new delivery's own budget was checked, not the request's)."""
    w, _ = world(tmp_path, base_registry)
    reply_paced(w).fail_reply = 1
    assert send(w, "k-lost").status == 503
    time.sleep(WINDOW_PAST_S)
    r = send(w, "k-lost")
    assert unauthorized_past_bound(w, "k-lost", r), r  # AT-NFR-PF-01: NEGATIVE engine-replay-past-window-no-allow
    q, b2 = restarted(w, base_registry)
    assert unauthorized_past_bound(w, "k-lost", send(w, "k-lost", p=q, b2=b2), q.store)
    recs = records(q.store, w, "k-lost")
    assert recs[0]["decision"] == "ALLOW" and len(recs) <= 2, recs
    # a second record can only be the one platform DENY superseding that ALLOW (unconfirmed release), never another
    assert all(x["decision"] == "DENY" and (x.get("supersedes") or {}).get("decision_id") == recs[0]["decision_id"]
               for x in recs[1:]), recs


def unauthorized_past_bound(w, key, reply, store=None) -> bool:
    """Checkpoint 30 (CP27-03 R2a): what a re-send past the request's bound may get for a released ALLOW that nobody was
    answered (its reply lost, so no stored reply cites it): no decision (409 REQUEST_REFUSED) while a delivery could
    still be committing, then the request's ONE superseding platform DENY (cause unconfirmed_release), never the ALLOW.
    Was: always 409 and the ALLOW left the run's decision for ever."""
    if refused(reply):
        return True
    recs = records(store or w.p.store, w, key)
    deny = [x for x in recs if x["decision"] == "DENY"]
    return (reply.status == 200 and executed(reply) == 0 and len(deny) == 1 and len(recs) == 2
            and reply.body["decision_id"] == deny[0]["decision_id"]
            and deny[0]["supersedes"]["cause"] == "unconfirmed_release")


def test_p1_1_positive_lost_reply_resend_inside_the_window_is_exactly_once(tmp_path, base_registry):
    """POSITIVE control (K1 at-least-once delivery inside the window): the reply is lost (503 at once), the real shim
    re-sends the same key inside its 250 ms and gets the request's ONE decision (same id, settled once); the tool is
    allowed exactly once."""
    w, _ = world(tmp_path, base_registry)
    reply_paced(w).fail_reply = 1
    wire = Wire(w)
    d = shim_for(w, tmp_path, wire).request_permission(*ALLOWED)
    assert [s for s, _, _ in wire.deliveries] == [503, 200], wire.deliveries
    assert Shim.allowed(d) and d["decision"] == "ALLOW", (d, wire.deliveries)  # AT-NFR-PF-01: POSITIVE lost-reply-resend-in-window-same-decision
    (rec,) = [r for r in (thaw(e.payload) for e in w.p.store.iter_events() if e.type == "policy.decided")
              if r["decision_id"] == d["decision_id"]]
    assert rec["decision"] == "ALLOW"


def _decision(pd: str, decision: str = "ALLOW") -> dict[str, Any]:
    return {"decision_id": new_id("pol"), "decision": decision, "reasons": ["ok"], "obligations": [],
            "params_digest": pd, "bundle": {"version": "1", "digest": "sha256:" + "0" * 64}}


def _unit_shim(tmp_path, transport) -> Shim:
    cfg = ShimConfig(run_id=new_id("run"), task_id=new_id("tsk"), project_id=new_id("prj"), lease_id="lease-unit-0001",
                     fencing_token=1, workspace=tmp_path)
    return Shim(cfg, transport, stop_runtime=lambda: None)


def test_p1_1_shim_a_valid_allow_that_arrives_late_is_a_local_deny(tmp_path):
    """K1 s2 at the shim (unit): a schema-valid ALLOW for the right parameters that arrives 0.3 s after the send (the
    transport did not enforce the timeout) is not acted on. Pre-fix: returned ALLOW."""
    def late(endpoint, key, body, timeout_s):
        time.sleep(0.3)
        return 200, _decision(body["params_digest"])
    d = _unit_shim(tmp_path, late).request_permission(*ALLOWED)
    assert not Shim.allowed(d) and d["reasons"] == ["NO_DECISION_FAIL_CLOSED"], d  # AT-NFR-PF-01: NEGATIVE shim-late-valid-allow-is-deny


def test_p1_1_shim_does_not_resend_after_its_window_and_bounds_each_attempt(tmp_path):
    """The first attempt times out after the whole 250 ms: no re-send (the window is the operation's, not the
    attempt's), and the attempt was given no more than the window. Pre-fix: three sends, each with its own 250 ms."""
    sends: list[float] = []

    def slow(endpoint, key, body, timeout_s):
        sends.append(timeout_s)
        time.sleep(min(timeout_s, 0.26))
        raise TimeoutError("no answer")
    d = _unit_shim(tmp_path, slow).request_permission(*ALLOWED)
    assert not Shim.allowed(d) and len(sends) == 1 and sends[0] <= 0.25, (d, sends)  # AT-NFR-PF-01: NEGATIVE shim-no-resend-after-k1-window


def test_p1_1_positive_shim_retries_a_fast_failure_inside_its_window(tmp_path):
    """POSITIVE: a delivery that fails at once (503) is re-sent with the SAME key inside the window, with the time
    left as its timeout, and a timely valid ALLOW is acted on."""
    seen: list[tuple[str, float]] = []

    def flaky(endpoint, key, body, timeout_s):
        seen.append((key, timeout_s))
        if len(seen) == 1:
            return 503, {"title": "Unavailable"}
        return 200, _decision(body["params_digest"])
    d = _unit_shim(tmp_path, flaky).request_permission(*ALLOWED)
    assert Shim.allowed(d), (d, seen)  # AT-NFR-PF-01: POSITIVE shim-retry-in-window-acts
    assert len(seen) == 2 and seen[0][0] == seen[1][0] and seen[1][1] < seen[0][1] <= 0.25, seen


# =================================================================================== P1-2: a release COMMIT late
def test_p1_2_reviewer_probe_a_release_committed_past_the_deadline_never_authorizes(tmp_path, base_registry):
    """The reviewer's probe: only the RELEASE transaction's COMMIT is delayed 0.4 s. The deciding engine must not answer
    (pre-fix: ALLOW at 0.406 s against a 0.198 s deadline) and the request's outcome is ONE logged platform DENY that
    supersedes the record; the endpoint's re-send (pre-fix: 200 ALLOW) and every later reader answer that DENY."""
    w, paced = release_world(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    dec, run = w.b2._policy, w.b2.run_view(w.run)
    paced.release_commit.append(LATE_S)
    t0 = time.perf_counter()
    got: Any
    try:
        got = dec.decide(run, body_for(w, "k-late-release"), request_key=rk(w, "k-late-release"), deadline=t0 + 0.198)
    except Unavailable as e:
        got = e
    took = time.perf_counter() - t0
    assert isinstance(got, Unavailable), (got, took)  # AT-NFR-PF-01: NEGATIVE late-release-commit-not-answered
    again = send(w, "k-late-release")
    assert again.status == 200 and again.body["decision"] == "DENY" and again.body["reasons"] == DEADLINE, again
    s = assert_superseded(w.p.store, w, "k-late-release", again.body)
    assert s["supersedes"]["cause"] == "late_release", s
    q, b2 = restarted(w, base_registry)
    assert send(w, "k-late-release", p=q, b2=b2).body == again.body
    assert probe(base_registry, q.store, w, "k-late-release") == again.body
    for e in (eng, q.cp.policy_engine):
        assert e.run_platform_denials(w.run) == 1 and e.run_denials(w.run) == 0  # CR-0033: platform, once


def test_p1_2_endpoint_path_late_release_then_resend_is_the_superseding_deny(tmp_path, base_registry):
    """The same fault through the composed endpoint: the first delivery is not answered with an ALLOW (503) and its
    re-send is the request's logged platform DENY. Pre-fix: 503 then 200 ALLOW."""
    w, paced = release_world(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    paced.release_commit.append(LATE_S)
    t0 = time.monotonic()
    first = send(w, "k-late-release-b2")
    quiesce(eng, t0)
    assert executed(first) == 0, first
    again = send(w, "k-late-release-b2")
    assert executed(again) == 0, again  # AT-NFR-PF-01: NEGATIVE late-release-resend-no-allow
    assert again.status == 200
    assert_superseded(w.p.store, w, "k-late-release-b2", again.body)


def test_p1_2_writer_dead_after_a_late_release_hands_nothing_out_after_restart(tmp_path, base_registry):
    """Crash between: the release COMMIT ends late and the writer dies before it can supersede. A re-send to the
    restarted plane gets no authorization: the release binds the request's deadline (`deadline_at`) and no B2 reader
    answers a non-DENY past it. Pre-fix: the restarted plane answered 200 ALLOW."""
    w, paced = release_world(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    paced.release_commit.append(LATE_S)
    paced.crash_after_release = True
    t0 = time.monotonic()
    first = send(w, "k-dead-release")
    quiesce(eng, t0)
    assert executed(first) == 0, first
    q, b2 = restarted(w, base_registry)
    r = send(w, "k-dead-release", p=q, b2=b2)
    assert executed(r) == 0, r  # AT-NFR-PF-01: NEGATIVE dead-writer-late-release-no-allow-after-restart
    with q.store.read() as u:
        row = u.idempotency.get(RELEASE_SCOPE, settled_decision_id(rk(w, "k-dead-release")))
    assert row is not None and isinstance(thaw(row.response).get("deadline_at"), float), row


# ============================================================================== P2-1: the replay honours the outcome
def _drop_release(w, key):
    _tamper(w.tmp / "plane.db", ("DELETE FROM idempotency WHERE scope=? AND key=?",
                                 (RELEASE_SCOPE, settled_decision_id(rk(w, key)))))


def test_p2_1_reviewer_probe_superseded_timely_allow_is_not_replayed(tmp_path, base_registry):
    """The reviewer's probe: a timely ALLOW whose release row is missing (a store from before the release mechanism).
    A new engine supersedes it (DENY decision_deadline logged, cause `unreleased`); the replay check must then refuse
    the stored ALLOW. Pre-fix: replay_refusal returned None (it compared the answer with the record only) and the
    endpoint's re-send answered 200 ALLOW."""
    w, _ = world(tmp_path, base_registry)
    r = send(w, "k-legacy")
    assert r.status == 200 and r.body["decision"] == "ALLOW", r
    _drop_release(w, "k-legacy")
    fresh = probe(base_registry, w.p.store, w, "k-legacy")
    s = assert_superseded(w.p.store, w, "k-legacy", fresh)
    assert s["supersedes"]["cause"] == "unreleased", s           # P3: the old-store disposition, fail closed
    why = w.b2._policy.replay_refusal(w.b2.run_view(w.run), body_for(w, "k-legacy"), request_key=rk(w, "k-legacy"),
                                      answered=r.body)
    assert why is not None and "supersed" in why, why  # AT-NFR-PF-01: NEGATIVE replay-check-honours-supersession
    again = send(w, "k-legacy")
    assert executed(again) == 0, again
    assert refused(again) and "supersed" in again.body.get("detail", ""), again.body


def test_p2_1_an_unreleased_record_is_not_replayed_before_any_engine_saw_it(tmp_path, base_registry):
    """The release row is missing and nothing superseded the record yet: the stored ALLOW is not replayed (no
    release, no authorization). Pre-fix: replay_refusal returned None and the re-send answered 200 ALLOW."""
    w, _ = world(tmp_path, base_registry)
    r = send(w, "k-unreleased")
    _drop_release(w, "k-unreleased")
    why = w.b2._policy.replay_refusal(w.b2.run_view(w.run), body_for(w, "k-unreleased"),
                                      request_key=rk(w, "k-unreleased"), answered=r.body)
    assert why is not None and "released" in why, why  # AT-NFR-PF-01: NEGATIVE replay-check-needs-the-release
    assert executed(send(w, "k-unreleased")) == 0


def test_p2_1_positive_a_released_answer_inside_its_window_is_replayed(tmp_path, base_registry):
    """POSITIVE control: with its genuine release and inside the window, the replay check passes and the re-send is
    the same decision (exactly once)."""
    w, _ = world(tmp_path, base_registry)
    r = send(w, "k-ok")
    assert w.b2._policy.replay_refusal(w.b2.run_view(w.run), body_for(w, "k-ok"), request_key=rk(w, "k-ok"),
                                       answered=r.body) is None
    again = send(w, "k-ok")
    assert again.status == 200 and again.body == r.body, again  # AT-NFR-PF-01: POSITIVE replay-in-window-same-decision
    assert len(records(w.p.store, w, "k-ok")) == 1


# =========================================================== trust anchor: the bound deadline and the stored answer_by
def _reply_row(w, key):
    con = sqlite3.connect(w.tmp / "plane.db")
    try:
        return con.execute("SELECT request_digest, response FROM idempotency WHERE scope=? AND key=?",
                           (f"b2:{w.run}:permission", full(key))).fetchone()
    finally:
        con.close()


def _rewrite(w, scope, key, response, digest=None):
    _tamper(w.tmp / "plane.db", ("DELETE FROM idempotency WHERE scope=? AND key=?", (scope, key)),
            ("INSERT INTO idempotency(scope, key, request_digest, response) VALUES (?,?,?,?)",
             (scope, key, digest if digest is not None else record_digest(response), json.dumps(response))))


@pytest.mark.parametrize("probe_case", ["absent", "empty", "older_copy", "altered_with_metadata", "alternate_path",
                                        "alternate_root"])
def test_trust_anchor_answer_window(tmp_path, base_registry, probe_case):
    """The new checks trust (a) the release fact's `deadline_at` (engine-written, immutable row, digested) and (b) the
    stored reply's `answer_by` (endpoint-written with the reply). After a timely ALLOW and its window:
    ABSENT (answer_by removed from the stored reply), EMPTY (answer_by null), OLDER COPY (the reply row of an earlier
    request of the run copied under this key), ALTERED TOGETHER WITH ITS OWN METADATA (answer_by pushed a day ahead in
    the stored reply; and, separately, deadline_at pushed ahead in the release fact with its digest recomputed),
    ALTERNATE PATH (a release fact with a later deadline under another scope), ALTERNATE ROOT (keyed by the request
    key): none hands out the ALLOW. Altering BOTH anchors together with their digests is the named residual (a
    store writer), not probed as corrected."""
    w, _ = world(tmp_path, base_registry)
    earlier = send(w, "k-earlier")
    r = send(w, "k-anchor")
    assert earlier.body["decision"] == r.body["decision"] == "ALLOW"
    did = settled_decision_id(rk(w, "k-anchor"))
    digest, resp = _reply_row(w, "k-anchor")
    resp = json.loads(resp)
    scope = f"b2:{w.run}:permission"
    if probe_case == "absent":
        resp.pop("answer_by", None)
        _rewrite(w, scope, full("k-anchor"), resp, digest)
    elif probe_case == "empty":
        resp["answer_by"] = None
        _rewrite(w, scope, full("k-anchor"), resp, digest)
    elif probe_case == "older_copy":
        old_digest, old = _reply_row(w, "k-earlier")
        _rewrite(w, scope, full("k-anchor"), json.loads(old), old_digest)
    elif probe_case == "altered_with_metadata":
        resp["answer_by"] = time.time() + 86400                       # the reply's own fields, consistently
        resp["body"] = dict(resp["body"])
        _rewrite(w, scope, full("k-anchor"), resp, digest)
    elif probe_case in ("alternate_path", "alternate_root"):
        fact = thaw(json.loads(_row(w.tmp / "plane.db", RELEASE_SCOPE, did)[3]))
        fact["deadline_at"] = time.time() + 86400
        if probe_case == "alternate_path":
            _rewrite(w, f"b2:{w.run}:permission:release", did, fact)
        else:
            _rewrite(w, RELEASE_SCOPE, rk(w, "k-anchor"), fact)
    time.sleep(WINDOW_PAST_S)
    again = send(w, "k-anchor")
    assert executed(again) == 0, (probe_case, again)  # AT-NFR-PF-01: NEGATIVE answer-window-anchor-probe-no-allow


def test_trust_anchor_one_anchor_altered_alone_is_not_enough(tmp_path, base_registry):
    """ALTERED TOGETHER WITH ITS OWN METADATA, one anchor at a time: the stored reply's answer_by pushed ahead (the
    release fact unchanged), then the release fact's deadline_at pushed ahead with its digest (the reply unchanged):
    each alone hands out nothing past the window."""
    w, _ = world(tmp_path, base_registry)
    r1, r2 = send(w, "k-one"), send(w, "k-two")
    assert r1.body["decision"] == r2.body["decision"] == "ALLOW"
    scope = f"b2:{w.run}:permission"
    digest, resp = _reply_row(w, "k-one")
    resp = json.loads(resp)
    resp["answer_by"] = time.time() + 86400
    _rewrite(w, scope, full("k-one"), resp, digest)
    did = settled_decision_id(rk(w, "k-two"))
    fact = thaw(json.loads(_row(w.tmp / "plane.db", RELEASE_SCOPE, did)[3]))
    fact["deadline_at"] = time.time() + 86400
    _rewrite(w, RELEASE_SCOPE, did, fact)
    time.sleep(WINDOW_PAST_S)
    assert refused(send(w, "k-one")) and refused(send(w, "k-two"))


# ==================================================================== P2-2: K2 lifecycle transitions, profile broken
def _k2_engine(phase: int):
    from asmh.core.api import InMemoryStateStore, TransitionEngine
    from asmh.core.statemachines import k2
    from asmh.core.transitions import base_name
    m = k2()
    guards = {base_name(p): (lambda ctx: True) for t in m.transitions.values() for p in t.pre}
    effects = {e: (lambda ctx: None) for e, reg in m.effect_registry.items() if reg.get("timing") == "in_txn"}
    return TransitionEngine(InMemoryStateStore(), guards=guards, effects=effects, enabled_phase=phase)


SVC = {"id": "asmh-cp", "kind": "service"}
FAIL_SAFE = {  # transition -> (machine, path to its source state, record data)
    "W03": ("waiver", ["W01"]), "W04": ("waiver", ["W01"]), "W05": ("waiver", ["W01"]),
    "Q04": ("requirement", ["Q01", "Q02"]), "Q05": ("requirement", ["Q01", "Q02"]),
    "L04": ("release", ["L01", "L02"]), "L12": ("release", ["L01", "L02", "L03", "L05"]),
    "L16": ("release", ["L01", "L02"]),
}


def _record(machine: str) -> dict[str, Any]:
    from tests.dev.k5_fixtures import k5_decided, k5_entity, k5_release, k5_requirement, k5_waiver
    data = {"waiver": lambda: {**k5_waiver(), **k5_decided(), "data_class": "EVIDENCE_AUDIT"},
            "requirement": lambda: {**k5_requirement(), **k5_decided(), "data_class": "SPEC"},
            "release": lambda: k5_release()}[machine]()
    return k5_entity(machine, data)


def _seeded(machine: str, path: list[str]):
    from asmh.core.api import Command
    eng = _k2_engine(4 if machine == "release" else 1)     # release is a later-phase machine (R31): contract engine
    prj, eid = new_id("prj"), new_id({"waiver": "apr", "requirement": "req", "release": "rel"}[machine])
    eng.create(machine, eid, project_id=prj, actor=SVC, idempotency_key="c", data=_record(machine))

    def fire(tid):
        with eng.store.read() as u:
            cur = u.projections.get(machine, eid)
        return eng.transition(Command(machine, eid, tid, cur.version, SVC, f"{tid}:{cur.version}", prj))
    for t in path:
        fire(t)
    return eng, prj, eid, fire


@pytest.mark.parametrize("tid", sorted(FAIL_SAFE))
@pytest.mark.parametrize("case", ["absent", "altered-with-metadata"])
def test_p2_2_fail_safe_lifecycle_transitions_commit_while_the_profile_is_unusable(tmp_path, monkeypatch, tid, case):
    """With the phase profile unusable, the K2 fail-safe transitions of the waiver (W03 expiry, W04 revocation, W05
    stale), requirement (Q04 superseded, Q05 withdrawn) and release (L04, L12, L16) machines still commit: the K2
    machine's own transition rewrites its own record and adds no class. Pre-fix: PolicyDenied (the lifecycle set was
    a hand list of task, execution_run, approval and project)."""
    machine, path = FAIL_SAFE[tid]
    eng, prj, eid, fire = _seeded(machine, path)
    to = eng.k2.transition(tid).to
    _use_profile(case, tmp_path, monkeypatch)
    res = fire(tid)
    assert res.response["state"] == to  # AT-NFR-PR-06: POSITIVE profile-problem-k2-fail-safe-transition-commits


@pytest.mark.parametrize("machine", ["waiver", "requirement"])
def test_p2_2_a_k2_records_content_outside_a_transition_and_product_records_stay_refused(tmp_path, monkeypatch,
                                                                                        machine):
    """The negative side: with the profile unusable, a rewrite of a waiver's or requirement's CONTENT outside a K2
    transition (record_data) and a rewrite of a product record are refused; a class added by a transition too."""
    from tests.dev.test_cp29_reply_cache_admission import _direct_rewrite
    eng, prj, eid, fire = _seeded(machine, ["W01"] if machine == "waiver" else ["Q01"])
    nid = new_id("art")
    eng.put_record("note", nid, {"data_class": "SPEC", "text": "v1"}, project_id=prj, actor=SVC, idempotency_key="n1")
    _use_profile("empty", tmp_path, monkeypatch)
    with eng.store.read() as u:
        cur = u.projections.get(machine, eid)
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-k2-record-content-rewrite-refused
        eng.record_data(machine, eid, {"statement": "arbitrary new content"}, expected_version=cur.version,
                        project_id=prj, actor=SVC, note="not a transition")
    with pytest.raises(PolicyDenied, match="phase profile"):
        eng.put_record("note", nid, {"data_class": "SPEC", "text": "arbitrary"}, project_id=prj, actor=SVC,
                       idempotency_key="n2", expected_version=1)
    with pytest.raises(PolicyDenied, match="phase profile"):
        _direct_rewrite(eng.store, prj, nid, {"data_class": "SPEC", "text": "direct", "project_id": prj}, 2)
    from asmh.core import data_admission as DA
    other = "requirement" if machine == "waiver" else "waiver"   # ALTERNATE PATH: another machine's transition scope
    with DA.transition_scope(other):
        assert not DA.rewrite_allowed(machine) and not DA.rewrite_allowed("record:note")
    assert set(DA.LIFECYCLE_ENTITIES) == set(eng.k2.machines)       # derived from the K2 contract, not a hand list


# ======================================================================= P3: malformed replay of an unresolved key
class _BeforeWrite:
    """A store whose next write transaction first lets `hook` run (another engine acting on the same store between
    this engine's read and its write)."""

    def __init__(self, inner: Any, hook):
        self.inner, self.hook = inner, hook

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    @contextmanager
    def transaction(self):
        hook, self.hook = self.hook, None
        if hook is not None:
            hook()
        with self.inner.transaction() as uow:
            yield uow


def test_p3_an_input_without_action_type_gets_the_requests_outcome_not_a_key_reuse(tmp_path, base_registry):
    """A request whose late record was never resolved (its writer died) is asked again, by an engine, with an input
    that names no action type; another engine supersedes the record between that engine's read and its write. The
    answer is the request's authoritative outcome (its superseding platform DENY), as a released or denied request
    already answered such an input. Pre-fix: Conflict IDEMPOTENCY_KEY_REUSED (`_resolve_locked` compared "" with
    tool.call)."""
    w, paced = world(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    paced.crash_after_decided = True
    paced.decided_commit.append(LATE_S)
    t0 = time.monotonic()
    send(w, "k-malformed")
    quiesce(eng, t0)
    q, _ = restarted(w, base_registry)
    other: dict = {}
    hooked = _BeforeWrite(q.store, lambda: other.update(probe(base_registry, q.store, w, "k-malformed")))
    params = ALLOWED[1]
    inp = {"action": {"target": ALLOWED[0], "params": params, "params_digest": record_digest(params)}}
    try:
        got = PolicyEngine(base_registry, hooked).decide(inp, request_key=rk(w, "k-malformed"),
                                                         deadline=time.perf_counter() + 0.25)
    except Conflict as e:
        got = e
    assert other.get("decision") == "DENY", other                     # the other engine superseded it first
    assert isinstance(got, dict) and got == other, got  # AT-NFR-PF-01: NEGATIVE malformed-replay-gets-authoritative-outcome
    assert_superseded(q.store, w, "k-malformed", got)


def test_concurrent_resends_inside_and_past_the_window_get_at_most_one_authorization(tmp_path, base_registry):
    """Concurrent re-sends of a timely ALLOW whose reply was lost: those inside the window get the same decision, any
    past it gets no decision; together the runtime could act on at most the one decision."""
    w, _ = world(tmp_path, base_registry)
    reply_paced(w).fail_reply = 1
    assert send(w, "k-conc").status == 503
    out: list[Any] = []
    go = threading.Barrier(3)

    def resend():
        go.wait(5)
        out.append(send(w, "k-conc"))
    ths = [threading.Thread(target=resend) for _ in range(3)]
    for th in ths:
        th.start()
    for th in ths:
        th.join(10)
    allowed = {r.body["decision_id"] for r in out if executed(r)}
    assert len(out) == 3 and len(allowed) <= 1, out
    assert all(executed(r) or refused(r) for r in out), out
    time.sleep(WINDOW_PAST_S)
    assert refused(send(w, "k-conc"))
    assert len(records(w.p.store, w, "k-conc")) == 1
