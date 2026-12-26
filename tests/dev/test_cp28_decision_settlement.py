"""Checkpoint 28 (CP27-03, P1): one permission request, one settled decision.

Re-review finding: the B2 run endpoint (asmh.adapters RunEndpoints._decide) answered a decision that missed its 250 ms
window with a DENY `PDP_TIMEOUT` it made up itself (a fresh decision id that is in no log), while the decision thread,
which `fut.cancel()` cannot stop, went on and could log an ALLOW for the same request; and the policy engine checked
its deadline before its log write but not after it, so a slow log write returned (and logged) an ALLOW past the
deadline (the reviewer's probe: log 25 ms, deadline 10 ms -> ALLOW after 25 ms).

Required: one authoritative request id; the decision returned to the runtime IS the durably logged one (same id, same
decision); a late decision can neither grant nor disagree with it; exactly one durable record per request (a time-out
is one logged DENY `fail_closed` with its platform cause as the second reason); a failed or lost log commit and a hung
decision thread never yield an unlogged answer or a late ALLOW; a re-send of the request gets the same settled
decision; nothing executes on a DENY. CR-0033 (owner-approved 2026-12-22): such a platform fail-closed DENY is logged once
but not counted toward the FR-POL-08 rejection limit (tests/dev/test_cp28_cr0033_platform_denials.py).

The world is real: the shipped base bundle (signed, real OPA) in the registry, the PolicyEngine on a durable SQLite
decision log, B's RunPermissionDecider and C's RunEndpoints with their production 250 ms windows. Faults are injected
only around the store (a slow, failing or acknowledgement-losing decision-log transaction), into the decider's
context port (a hung decision thread) and into the engine's optional risk-hint port (a slow evaluation).
"""
from __future__ import annotations

import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any

import pytest

from asmh.adapters.api import RunEndpoints, Shim
from asmh.core.api import SqliteStateStore, Unavailable, record_digest
from asmh.policy.api import PolicyEngine, run_permission_decider
from tests.dev.k1_support import Clock, Runs, Sink, header

READ = {"path": "src/app.py"}
TIMEOUT_S = 0.25                    # K1 s2 / NFR-PF-01: the endpoint's window and the engine's deadline (production)
SLOW_S = 0.4                        # well past both


# ------------------------------------------------------------------------------------------------- fault injection
class _Events:
    def __init__(self, events: Any, log: "FaultyLog", uow: "_Uow"):
        self._events, self._log, self._uow = events, log, uow

    def __getattr__(self, name: str) -> Any:
        return getattr(self._events, name)

    def append(self, draft: Any) -> Any:
        if draft.type == "policy.decided":
            self._uow.decided = True
            if self._log.append_delays:                           # a slow decision-log write (inside its transaction)
                time.sleep(self._log.append_delays.pop(0))
        return self._events.append(draft)


class _Replies:
    def __init__(self, idem: Any, log: "FaultyLog"):
        self._idem, self._log = idem, log

    def __getattr__(self, name: str) -> Any:
        return getattr(self._idem, name)

    def put(self, scope: str, *a: Any, **kw: Any) -> Any:
        # checkpoint 29: only the B2 endpoint's reply (scope b2:<run>:<endpoint>); the policy engine's own release
        # facts (asmh.policy.engine RELEASE_SCOPE) in the same table are not the reply this fault loses
        if self._log.fail_reply_puts and scope.startswith("b2:"):  # the endpoint's stored reply is lost (rolled back)
            self._log.fail_reply_puts -= 1
            raise Unavailable("injected: the reply could not be stored")
        return self._idem.put(scope, *a, **kw)


class _Uow:
    def __init__(self, uow: Any, log: "FaultyLog"):
        self._uow, self.decided = uow, False
        self.events = _Events(uow.events, log, self)
        self.idempotency = _Replies(uow.idempotency, log)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._uow, name)


class FaultyLog:
    """The real SQLite store; faults only in transactions that append a decision-log record (policy.decided) or store
    a B2 reply. `fail_commits`: the next N such commits fail and roll back. `ack_lost`: the next N commit, then the
    caller gets an error (the commit landed, its acknowledgement was lost)."""

    def __init__(self, inner: SqliteStateStore):
        self.inner = inner
        self.append_delays: list[float] = []
        self.fail_commits = 0
        self.ack_lost = 0
        self.fail_reply_puts = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    @contextmanager
    def transaction(self):
        with self.inner.transaction() as uow:
            spy = _Uow(uow, self)
            yield spy
            if spy.decided and self.fail_commits:
                self.fail_commits -= 1
                raise sqlite3.OperationalError("injected: disk I/O error at COMMIT")
        if spy.decided and self.ack_lost:
            self.ack_lost -= 1
            raise sqlite3.OperationalError("injected: connection lost after COMMIT")


# ------------------------------------------------------------------------------------------------------ the world
class World:
    def __init__(self, registry: Any, tmp_path: Any):
        self.db = SqliteStateStore(str(tmp_path / "plane.db"))
        self.store = FaultyLog(self.db)
        self.slow_hint: list[float] = []                           # the next evaluations' extra time (risk-hint port)
        self.engine = PolicyEngine(registry, self.store, risk_hint=self._hint)
        self.clock = Clock()
        self.runs = Runs(self.clock)
        self.run = self.runs.add()
        self.gate: threading.Event | None = None                   # set: the decision thread hangs until released
        self.decisions_done = threading.Semaphore(0)
        self.decider = _Observed(run_permission_decider(self.engine, context_of=self._context), self.decisions_done)
        self.ep = RunEndpoints(store=self.store, runs=self.runs, sink=Sink(), policy=self.decider, clock=self.clock)

    def _hint(self, inp: Any) -> None:
        if self.slow_hint:
            time.sleep(self.slow_hint.pop(0))
        return None                                                 # never a stricter hint: only time passes

    def _context(self, run: Any) -> dict[str, Any]:
        if self.gate is not None:
            self.gate.wait(10)
        return {"role": "builder", "task_kind": "IMPLEMENTATION",
                "project": {"id": run.project_id, "profile": ["web_saas"], "risk_class": "LOW",
                            "lifecycle_state": "IMPLEMENTATION"},
                "data_classes": ["SOURCE_CODE"], "context": {"time": "2026-12-13T00:00:00Z"}}

    def body(self, key: str, params: dict | None = None) -> dict[str, Any]:
        p = dict(READ if params is None else params)
        b = header(self.run, key)
        b.update({"tool": "read_file", "params": p, "params_digest": record_digest(p)})
        return b

    def ask(self, key: str, params: dict | None = None):
        return self.ep.handle("permission", self.run.run_id, token=f"tok-{self.run.run_id}", idempotency_key=key,
                              body=self.body(key, params))

    def logged(self) -> list[dict[str, Any]]:
        return [dict(e.payload) for e in self.db.iter_events() if e.type == "policy.decided"]

    def wait_decisions(self, n: int = 1) -> None:
        """Wait until n decision threads have returned (or raised): their late outcome is on disk by then."""
        for _ in range(n):
            assert self.decisions_done.acquire(timeout=15), "a decision thread never finished"

    def close(self) -> None:
        if self.gate is not None:
            self.gate.set()
        self.ep.close()
        self.db.close()


class _Observed:
    """The real decider, unchanged (every attribute is its own); only notes when a decision thread has finished."""

    def __init__(self, inner: Any, done: threading.Semaphore):
        self._inner, self._done = inner, done

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def decide(self, run: Any, request: Any, **kw: Any) -> Any:
        try:
            return self._inner.decide(run, request, **kw)
        finally:
            self._done.release()


@pytest.fixture
def world(base_registry, tmp_path):
    w = World(base_registry, tmp_path)
    yield w
    w.close()


def executed(reply: Any) -> int:
    """What the runtime executes for this reply (the shim's own rule: ALLOW or MODIFY of a 200 decision)."""
    return int(reply.status == 200 and Shim.allowed(reply.body))


def assert_settled(w: World, reply: Any) -> dict[str, Any]:
    """The answer IS the request's one durable decision: same id, same decision, same parameters."""
    assert reply.status == 200, reply
    mine = [p for p in w.logged() if p["decision_id"] == reply.body["decision_id"]]
    assert len(mine) == 1, (reply.body, w.logged())                 # CP27-03: NEGATIVE answered-decision-is-logged
    assert mine[0]["decision"] == reply.body["decision"] and mine[0]["params_digest"] == reply.body["params_digest"]
    assert len(w.logged()) == 1, w.logged()                         # CP27-03: NEGATIVE one-record-per-request
    return mine[0]


# ----------------------------------------------------------------------------------------------------- positive
def test_a_decision_inside_the_window_is_answered_exactly_as_logged(world):
    w = world
    r = w.ask("key-fast")
    w.wait_decisions()
    rec = assert_settled(w, r)
    assert r.body["decision"] == "ALLOW" and rec["enforcement"]["pdp"] and executed(r) == 1
    again = w.ask("key-fast")                                         # re-send: the same settled decision
    assert again.status == 200 and again.body == r.body and len(w.logged()) == 1


# ----------------------------------------------------------------------------------------------------- negative
def test_a_slow_evaluation_is_one_logged_fail_closed_deny_and_that_is_the_answer(world):
    w = world
    w.slow_hint.append(SLOW_S)
    t = time.monotonic()
    r = w.ask("key-slow-eval")
    answered = time.monotonic() - t
    w.wait_decisions()                                              # the late evaluation has finished (and logged?)
    rec = assert_settled(w, r)
    assert r.body["decision"] == "DENY" and r.body["reasons"][0] == "fail_closed" and executed(r) == 0
    assert rec["reasons"][1] in ("endpoint_timeout", "decision_deadline"), rec   # its platform cause, second
    assert answered < SLOW_S + 0.2, answered
    # CR-0033 (owner-approved, "Separate infra count"): a platform fail-closed DENY is logged once but not counted
    # toward the FR-POL-08 limit; it is one of the run's consecutive platform DENYs
    assert w.engine.run_denials(w.run.run_id) == 0 and w.engine.run_platform_denials(w.run.run_id) == 1
    assert w.ask("key-slow-eval").body == r.body and len(w.logged()) == 1


def test_a_slow_log_write_never_answers_or_logs_an_allow_past_the_deadline(world):
    """AT-NFR-PF-01 NEGATIVE (pre-fix: the endpoint answered an unlogged DENY PDP_TIMEOUT and the engine then logged
    an ALLOW): the reviewer's probe on the real path, the decision point answers ALLOW at once, its log write is slow."""
    w = world
    w.store.append_delays.append(SLOW_S)
    r = w.ask("key-slow-log")
    w.wait_decisions()
    assert [p["decision"] for p in w.logged()].count("ALLOW") == 0, w.logged()  # AT-NFR-PF-01: NEGATIVE endpoint-slow-log-no-late-allow
    # checkpoint 28 cold review D3: the endpoint's fail-closed settlement waits for the decision log at most its bound
    # (was: without limit, answering 0.4 s late). The decision thread holds the log through its slow write, so the
    # request is answered with no decision (503, the shim fails closed), or, had the settlement reached the log
    # first, with its one logged DENY; never an ALLOW, and the log holds exactly one DENY for the request
    assert r.status in (200, 503) and executed(r) == 0, r
    (rec,) = w.logged()
    assert rec["decision"] == "DENY" and rec["reasons"][0] == "fail_closed", rec
    if r.status == 200:
        assert_settled(w, r)
    again = w.ask("key-slow-log")                                     # the re-send: the request's one logged decision
    assert again.status == 200 and again.body["decision_id"] == rec["decision_id"] and executed(again) == 0
    assert again.body["decision"] == "DENY" and len(w.logged()) == 1


def test_reviewer_probe_the_engine_itself_turns_an_allow_whose_log_write_passes_the_deadline_into_deny(world):
    """AT-NFR-PF-01 NEGATIVE (pre-fix: ALLOW after ~0.4 s): exact public entry point of the engine (no endpoint),
    evaluation fast, log write slower than the deadline."""
    w = world
    from tests.dev.test_at_policy_runtime import _input
    w.store.append_delays.append(SLOW_S)
    t = time.perf_counter()
    d = w.engine.decide(_input("tool.call"))
    took = time.perf_counter() - t
    assert took > w.engine.deadline_s()                             # the log write did pass the deadline
    assert d["decision"] == "DENY" and d["reasons"] == ["fail_closed", "decision_deadline"], (d, took)  # AT-NFR-PF-01: NEGATIVE slow-log-write-times-out-to-deny
    (rec,) = w.logged()
    assert rec["decision_id"] == d["decision_id"] and rec["decision"] == "DENY"


def test_a_hung_decision_thread_cannot_log_a_late_allow_or_a_second_record(world):
    """AT-NFR-PF-01 NEGATIVE (pre-fix: the woken thread logged an ALLOW after the endpoint had answered an unlogged
    DENY PDP_TIMEOUT): a decision thread that cannot be cancelled hangs past the endpoint's window."""
    w = world
    w.gate = threading.Event()                                      # the decision thread hangs in its context port
    r = w.ask("key-hung")
    assert r.status == 200 and r.body["decision"] == "DENY" and executed(r) == 0
    w.gate.set()                                                    # it wakes up long after the window
    w.wait_decisions()
    assert all(p["decision"] == "DENY" for p in w.logged()), w.logged()  # AT-NFR-PF-01: NEGATIVE endpoint-hung-decision-no-late-allow
    rec = assert_settled(w, r)
    assert list(rec["reasons"])[:2] == ["fail_closed", "endpoint_timeout"], rec
    # one logged DENY; CR-0033: its platform cause (endpoint_timeout) makes it a platform DENY, not counted
    assert w.engine.run_denials(w.run.run_id) == 0 and w.engine.run_platform_denials(w.run.run_id) == 1
    assert w.ask("key-hung").body == r.body and len(w.logged()) == 1  # re-send: the same settled decision


def test_a_failed_log_commit_is_settled_as_one_logged_deny(world):
    w = world
    w.store.fail_commits = 1                                        # the decision's own commit fails (rolled back)
    r = w.ask("key-commit-failed")
    w.wait_decisions()
    rec = assert_settled(w, r)
    assert rec["decision"] == "DENY" and rec["reasons"][0] == "fail_closed" and executed(r) == 0
    assert w.ask("key-commit-failed").body == r.body and len(w.logged()) == 1


def test_a_lost_commit_acknowledgement_answers_the_decision_that_landed(base_registry, tmp_path):
    for n in range(3):
        (tmp_path / str(n)).mkdir()
        w = World(base_registry, tmp_path / str(n))
        w.store.ack_lost = 1                                        # the ALLOW committed; its caller saw an error
        r = w.ask("key-ack-lost")
        w.wait_decisions()
        if r.status == 200:
            break
        # CI 51752367768: on a busy machine the settlement itself can end past the deadline: nothing is answered, and nothing ever runs
        assert r.status == 503 and "decision" not in r.body and executed(w.ask("key-ack-lost")) == 0, r
        w.close()
    rec = assert_settled(w, r)                                      # whatever is answered is what landed, once
    assert executed(r) == (1 if rec["decision"] == "ALLOW" else 0)
    assert w.ask("key-ack-lost").body == r.body and len(w.logged()) == 1
    w.close()


def test_a_decision_log_that_stays_down_answers_no_unlogged_decision_and_the_resend_settles_once(world):
    w = world
    w.store.fail_commits = 1000                                     # nothing can be logged
    r = w.ask("key-log-down")
    w.wait_decisions()
    assert w.logged() == []
    # no decision that is in no log: the runtime gets no 200 decision (it fails closed: NO_DECISION_FAIL_CLOSED)
    assert r.status != 200, r                                       # CP27-03: NEGATIVE log-down-no-unlogged-answer
    assert executed(r) == 0
    w.store.fail_commits = 0                                        # the log is back; the runtime re-sends the key
    again = w.ask("key-log-down")
    w.wait_decisions()
    assert_settled(w, again)
    assert w.ask("key-log-down").body == again.body and len(w.logged()) == 1


def test_a_settled_request_whose_reply_was_not_stored_is_replayed_from_the_log_never_decided_twice(world):
    w = world
    w.store.fail_reply_puts = 1                                     # the decision is logged, the B2 reply is lost
    first = w.ask("key-reply-lost")
    w.wait_decisions()
    assert first.status == 503 and len(w.logged()) == 1
    (rec,) = w.logged()
    again = w.ask("key-reply-lost")                                   # the runtime re-sends the same request
    assert again.status == 200 and again.body["decision_id"] == rec["decision_id"], (again, rec)
    assert again.body["decision"] == rec["decision"]
    assert len(w.logged()) == 1, w.logged()                         # CP27-03: NEGATIVE resend-not-decided-twice
    # the same key with other parameters is not this request: refused, nothing decided or logged
    other = w.ask("key-reply-lost", {"path": "src/other.py"})
    assert other.status == 409 and len(w.logged()) == 1, (other, w.logged())


def test_a_settled_modify_is_replayed_exactly_from_the_log(world):
    """The K6 payload of a settled MODIFY (its modified action) is replayed exactly, checked by its logged digest."""
    w = world
    shell = {"command": "python -m pytest -q", "network": "host"}
    w.store.fail_reply_puts = 1
    w.ep.handle("permission", w.run.run_id, token=f"tok-{w.run.run_id}", idempotency_key="key-modify-01",
                body={**w.body("key-modify-01", shell), "tool": "shell"})
    w.wait_decisions()
    (rec,) = w.logged()
    assert rec["decision"] == "MODIFY", rec
    again = w.ep.handle("permission", w.run.run_id, token=f"tok-{w.run.run_id}", idempotency_key="key-modify-01",
                        body={**w.body("key-modify-01", shell), "tool": "shell"})
    assert again.status == 200 and again.body["decision_id"] == rec["decision_id"]
    assert again.body["decision"] == "MODIFY" and again.body["modified_action"]["params"]["network"] == "none"
    assert len(w.logged()) == 1


# ----------------------------------------------------------------------------- trust anchor: the settling record
def _plant(w: World, key: str, **change: Any) -> None:
    """Write a decision-log record for the request `key` directly through the store (what any holder of store write
    access could do), as the engine would have settled it, then apply `change` to its payload."""
    from asmh.core.api import EventDraft
    from asmh.policy.api import settled_decision_id
    body = w.body(key)
    did = settled_decision_id(f"b2:{w.run.run_id}:permission:{key}")
    out = {"decision_id": did, "decision": "DENY", "reasons": ["fail_closed", "endpoint_timeout"], "obligations": [],
           "params_digest": body["params_digest"], "bundle": dict(w.engine.registry.active()[0].ref())}
    payload = {"decision_id": did, "decision": "DENY", "reasons": out["reasons"], "params_digest": out["params_digest"],
               "bundle_digest": out["bundle"]["digest"], "bundle_version": out["bundle"]["version"],
               "action_type": "tool.call", "run_id": w.run.run_id, "latency_ms": 1.0,
               "settlement": {"request_key": f"b2:{w.run.run_id}:permission:{key}",
                              "decision_digest": record_digest(out), "obligations": []}}
    payload.update(change)
    with w.db.transaction() as uow:
        uow.events.append(EventDraft(project_id=w.run.project_id, type="policy.decided",
                                     subject_type="policy_decision", subject_id=did,
                                     actor={"id": w.run.run_id, "kind": "agent_role"}, payload=payload,
                                     correlation_id=w.run.run_id,
                                     idempotency_key=f"b2:{w.run.run_id}:permission:{key}"))


@pytest.mark.parametrize("case, change", [
    ("empty", {"settlement": {}}),                                              # EMPTY: no replayable settlement
    ("altered", {"decision": "ALLOW", "reasons": ["tool_registered"]}),         # ALTERED, its digest not updated
])
def test_trust_anchor_a_settling_record_that_does_not_replay_exactly_answers_nothing(world, case, change):
    w = world
    _plant(w, "key-planted-1", **change)
    r = w.ask("key-planted-1")
    w.wait_decisions()
    if case == "empty":
        assert r.status == 503 and executed(r) == 0, r              # no decision rebuilt from a record it cannot trust
        assert len(w.logged()) == 1                                  # and nothing decided beside it
        return
    # checkpoint 29 (CP27-03 R2): a non-DENY record without its engine's release fact is never the request's decision
    # (was: 503, the request left without a terminal outcome); it is superseded by ONE logged platform DENY, answered
    assert executed(r) == 0 and r.status == 200, r                  # no decision rebuilt from a record it cannot trust
    assert r.body["decision"] == "DENY" and r.body["reasons"] == ["fail_closed", "decision_deadline"], r.body
    (planted, superseding) = w.logged()
    assert superseding["decision_id"] == r.body["decision_id"]
    assert superseding["supersedes"]["decision_id"] == planted["decision_id"]
    assert w.ask("key-planted-1").body == r.body and len(w.logged()) == 2


def test_trust_anchor_a_planted_record_settles_its_request_exactly_as_logged(world):
    """ALTERED TOGETHER WITH ITS OWN METADATA is the named trust: a record whose digest matches is what the store's
    writers logged; it is answered as logged (a DENY here), never decided again."""
    w = world
    _plant(w, "key-planted-2")
    r = w.ask("key-planted-2")
    w.wait_decisions()
    rec = assert_settled(w, r)
    assert rec["decision"] == "DENY" and executed(r) == 0


def test_trust_anchor_another_runs_request_with_the_same_key_is_its_own_request(base_registry, tmp_path):
    """ALTERNATE PATH: the request id is made by the endpoint from the AUTHENTICATED run and the key, so one run's
    settled request never answers another run's request with the same idempotency key."""
    for n in range(3):
        (tmp_path / str(n)).mkdir()
        w = World(base_registry, tmp_path / str(n))
        w.gate = threading.Event()
        r1 = w.ask("key-shared-01")                                 # run 1: settled DENY endpoint_timeout
        w.gate.set()
        w.gate = None
        w.wait_decisions()
        other = w.runs.add()
        b = header(other, "key-shared-01")
        b.update({"tool": "read_file", "params": dict(READ), "params_digest": record_digest(READ)})
        r2 = w.ep.handle("permission", other.run_id, token=f"tok-{other.run_id}", idempotency_key="key-shared-01", body=b)
        w.wait_decisions()
        assert r1.body["decision"] == "DENY" and r1.body["decision_id"] != r2.body.get("decision_id"), (r1, r2)
        if r2.status == 200:
            break
        # CI 51795579552: on a busy machine run 2's own ALLOW can be final only past its deadline: it is answered as
        # nothing (fail closed), never as run 1's settled DENY, and nothing runs; the positive control is tried again
        assert r2.status == 503 and "decision" not in r2.body and executed(r2) == 0, r2
        w.close()
    assert r2.status == 200 and r2.body["decision"] == "ALLOW", r2
    assert r1.body["decision_id"] != r2.body["decision_id"] and len(w.logged()) == 2
    w.close()
