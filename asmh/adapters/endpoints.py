"""B2 run endpoints, control-plane side (S1.6.1, S1.6.6; K1 s2, s5, s8, s9; LLD C11.1 last paragraph; trust zone B2).

The shim inside the microVM reaches the control plane only through these five endpoints: heartbeat, events,
permission, proposals and result. For every request, in this order:

 1. the endpoint must be one of the five (404);
 2. the run workload token must authenticate, and only for its own run's endpoints (401 / 403);
 3. the body must be a JSON object whose idempotency_key equals the Idempotency-Key header (400);
 4. the body must validate against its K5 schema (400). A malformed run result is also recorded as failure class
    OUTPUT_INVALID and never repaired (FR-RT-08, A-ARC-8);
 5. the shim header must name this run, its current lease and current fencing token; a stale or revoked lease is
    rejected with 409 and the attempt is logged (A-LLD-01). A revoked lease answers a heartbeat with REVOKED (K1 s5);
 6. a repeated idempotency key replays the stored response; the same key with a different body is 409 (FR-SM-09).
    A duplicate that arrives while the first delivery is still being applied (the shim re-sends after its delivery
    timeout) waits for it and replays its answer: deliveries of one key are applied one at a time. Every 409 names
    its `reason`; only LEASE_REASONS mean the run's lease is gone (the shim stops only on those). Checkpoint 29
    (review R1): a stored permission answer other than DENY is replayed only while the run's current admission holds
    and the decision log settled that decision for the key (the decider's `replay_refusal`); otherwise 409
    REQUEST_REFUSED with no decision (`_replay`). Checkpoint 29 cold review (P1-1, P2-1): every non-DENY permission
    answer, a replay or the decision the engine replays for a re-send, is answered only as the request's authoritative
    outcome (not superseded, released) and only inside the request's answer window counted from its FIRST receipt
    (the window plus the settlement bound: K1 s2, 250 ms from the first send, fail closed); past it 409
    REQUEST_REFUSED, no decision. Checkpoint 30 (review R1a): these are ONE final authorization check
    (`_authorization_refusal`: the run's current lease, data admission and run barrier, then the decision log), made
    for every non-DENY on every path (fresh decision, `settle`'s fallback, stored reply) before it is cached and once
    more as the last step before it is released (`_release_check`). Checkpoint 30 cold review (finding 3): only
    after that check and the budget check pass is the answer's DELIVERY record written (`_mark_delivered`), the
    policy engine's only evidence that it went out (never the reply cache, which precedes those checks);
 7. the endpoint's effect is recorded through the `RunSink` port inside one state-store transaction together with
    the idempotency record, so a crash cannot record the effect without the replayable answer or the reverse.
    A sink whose heartbeat (lease renewal) / proposal / result effect is a write of the core engine (which opens its
    own transaction) offers `prepare(endpoint, run, body)`: it runs first, keyed by the same idempotency key so the engine applies
    it once, and its acknowledgement is what the endpoint then stores (asmh.adapters.runflow.EngineRunSink).

Recording effects (transitions R04 to R13, proposal validation C02.9) belongs to the core transition function; this
module reaches it only through `RunSink`, so the B2 surface holds no state of its own (K1 s1).
"""
from __future__ import annotations

import concurrent.futures
import gc
import logging
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Mapping, Protocol

from asmh.core.api import RUNTIME_PHASE, StateStore
from asmh.core.interfaces import (AsmhError, Conflict, NotFound, PolicyDenied, Unavailable, ValidationError, new_id,
                                  record_digest)
from asmh.adapters.sdk import (OP_BY_ENDPOINT, PERMISSION_DECISION_WINDOW_S, PERMISSION_SETTLE_WAIT_S,
                              PERMISSION_TIMEOUT_S, PERMISSION_TRANSPORT_MARGIN_S, message_issues,
                              proposal_message_issues, rfc3339, utcnow, validate_message, same_token, warm_validators)

_LOG = logging.getLogger(__name__)
REQUEST_REFUSED = "REQUEST_REFUSED"       # asmh.policy engine: a refusal whose key a non-DENY settled (no decision)
# checkpoint 30 cold review (finding 3): the delivery record of a non-DENY permission answer and its retraction, the
# scopes the policy engine reads (asmh.policy.engine DELIVERED_SCOPE / UNDELIVERED_SCOPE, b2_delivered)
DELIVERED_SCOPE, UNDELIVERED_SCOPE = "b2:{run}:permission:delivered", "b2:{run}:permission:undelivered"


class Unauthenticated(AsmhError):
    status, title, type_uri = 401, "Unauthenticated", "urn:asmh:problem:unauthenticated"


OTHER_TASK_ISSUE = {"pointer": "/task_id", "keyword": "const", "message": "task_id differs from the run's task",
                    "schema_path": ""}


@dataclass(frozen=True)
class RunView:
    """What B2 needs to know about a run (read from committed state)."""
    run_id: str
    task_id: str
    project_id: str
    lease_id: str
    fencing_token: int
    expires_at: datetime
    revoked: bool
    policy_bundle: Mapping[str, str]          # {version, digest}; used for fail-closed decisions


class RunDirectory(Protocol):
    def authenticate(self, token: str) -> str | None:
        """Run workload token -> the run_id it is bound to, or None (identity service, NFR-SE-02)."""

    def view(self, run_id: str) -> RunView | None: ...


class RunSink(Protocol):
    """Recording port implemented by the core transition function. Each call runs inside the caller's unit of work."""

    def heartbeat(self, uow: Any, run: RunView, msg: Mapping[str, Any]) -> None: ...
    def telemetry(self, uow: Any, run: RunView, batch: Mapping[str, Any]) -> None: ...
    def proposal(self, uow: Any, run: RunView, proposal: Mapping[str, Any]) -> dict[str, Any]: ...
    def result(self, uow: Any, run: RunView, result: Mapping[str, Any]) -> dict[str, Any]: ...
    def output_invalid(self, uow: Any, run: RunView, endpoint: str, issues: list[dict[str, str]]) -> None: ...
    def stale_request(self, uow: Any, run: RunView, endpoint: str, presented: Mapping[str, Any], reason: str) -> None: ...


class PermissionDecider(Protocol):
    """Checkpoint 28 (CP27-03): a decider whose `settles` is true keeps a decision log (B's RunPermissionDecider over
    the policy engine). It is called as `decide(run, request, request_key=..., deadline=...)` and, when the endpoint's
    window passed or the decision failed, `settle(run, request, request_key=..., cause=..., latency_ms=...)`; both
    return the request's ONE logged decision (whoever logs first for the key settles it). A decider without a log
    (`settles` absent or false) is called as `decide(run, request)` and its failures are answered with the endpoint's
    own fail-closed DENY, as before."""

    def decide(self, run: RunView, request: Mapping[str, Any]) -> Mapping[str, Any]:
        """Return a K6 policy/decision for the tool call (policy engine, C04)."""


@dataclass(frozen=True)
class Reply:
    status: int
    body: dict[str, Any] | None = None


SUCCESS_STATUS = {"heartbeat": 200, "events": 204, "permission": 200, "proposals": 202, "result": 202}
REQUIRED_SPAN_ATTRIBUTES = ("asmh.project_id", "asmh.task_id", "asmh.run_id")


# Checkpoint 32 (NFR-PF-01, K1 s2 on the composed plane): the longest a thread that is ready to run waits for the
# interpreter lock while another thread of the plane computes (CPython's switch interval; its default is 5 ms). A
# permission answer hands the lock over dozens of times (store reads, the decision pool, the final check); behind a
# busy thread of the same process (the conductor's round, a verification report) each hand-over waited up to the
# default 5 ms, and on the KVM runner the first answers of a builder run passed the server's 220 ms budget while the
# request's own work was 6-12 ms of CPU (runs 51613916750, 51637861713: fail closed, unconfirmed_release). The
# endpoints lower it to this bound when the process's is higher, never raise it; nothing about the decision changes.
PERMISSION_SWITCH_INTERVAL_S = 0.0005


def bound_switch_interval(limit: float = PERMISSION_SWITCH_INTERVAL_S) -> float:
    """Lower the process's interpreter switch interval to `limit` when it is higher; returns the interval in force."""
    if sys.getswitchinterval() > limit:
        sys.setswitchinterval(limit)
    return sys.getswitchinterval()


# Checkpoint 32 (NFR-PF-01): a full (generation 2) garbage collection stops every thread of the process, a pending
# permission answer included. On the composed plane (local E05 on 4acfdf0c) they took 70-110 ms each and ran about
# every 7 s, because the conductor's rounds and the verification reports load many short-lived records that survive
# the young collections; the slowest permission answers were the ones caught in such a pause. The endpoints raise the
# number of generation 1 collections between full collections to this bound (never lower it, never disable the
# collector): full collections become about ten times rarer; garbage without cycles is still freed at once.
FULL_COLLECTION_EVERY = 100


def bound_full_collections(every: int = FULL_COLLECTION_EVERY) -> tuple[int, int, int]:
    """Raise the collector's third threshold to `every` when it is lower; returns the thresholds in force."""
    t0, t1, t2 = gc.get_threshold()
    if t2 < every:
        gc.set_threshold(t0, t1, every)
    return gc.get_threshold()


class RunEndpoints:
    def __init__(self, *, store: StateStore, runs: RunDirectory, sink: RunSink, policy: PermissionDecider,
                 clock: Callable[[], datetime] = utcnow, permission_timeout_s: float = PERMISSION_DECISION_WINDOW_S,
                 settle_wait_s: float = PERMISSION_SETTLE_WAIT_S, phase: int = RUNTIME_PHASE):
        """`permission_timeout_s`: the server's decision window, from the request's receipt; with `settle_wait_s` and
        the transport margin it must fit in the shim's K1 timeout (checkpoint 28 cold review D3), else ValueError."""
        if not (0 < permission_timeout_s and 0 <= settle_wait_s
                and permission_timeout_s + settle_wait_s + PERMISSION_TRANSPORT_MARGIN_S <= PERMISSION_TIMEOUT_S + 1e-9):
            raise ValueError(f"the permission window ({permission_timeout_s} s) plus its settlement bound "
                             f"({settle_wait_s} s) and the transport margin ({PERMISSION_TRANSPORT_MARGIN_S} s) must "
                             f"fit in the shim's K1 timeout ({PERMISSION_TIMEOUT_S} s)")
        self._store, self._runs, self._sink, self._policy = store, runs, sink, policy
        self.phase = phase                         # the phase the plane is enabled at: which proposal kinds there are (CR-0150)
        self._clock = clock
        self._permission_timeout = permission_timeout_s
        self._settle_wait = settle_wait_s
        self._received = threading.local()          # the receipt instant of this thread's request (D3)
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="asmh-pdp")
        self._key_locks: dict[tuple[str, str], list] = {}   # (scope, key) -> [lock, holders]
        self._key_guard = threading.Lock()
        bound_switch_interval()
        bound_full_collections()
        warm_validators()

    def close(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)

    def authenticate(self, token: str) -> str | None:
        """The run id the run token authenticates (B's run identity through the run directory), or None."""
        try:
            return self._runs.authenticate(token)
        except Exception:                                   # noqa: BLE001 - any failure is "not authenticated"
            return None

    def run_view(self, run_id: str) -> RunView | None:
        """The control plane's own view of a run (project, task, lease): adapters take identity from here, never
        from what the runtime reports (K1 section 9 span identity)."""
        return self._runs.view(run_id)

    # ------------------------------------------------------------------------------------------------- dispatch
    def handle(self, endpoint: str, run_id: str, *, token: str | None, idempotency_key: str | None,
               body: Any) -> Reply:
        outer = getattr(self._received, "t", None)
        if outer is None:                           # cold review D3: the window starts at the request's receipt
            self._received.t = time.perf_counter()
            self._received.wall = time.time()       # checkpoint 29 cold review P1-1: bound into the stored reply
        try:
            reply = self._handle(endpoint, run_id, token, idempotency_key, body)
            if endpoint == "permission" and outer is None:
                self._release_check(run_id, body, reply)
                self._in_budget_reply(reply)
                self._mark_delivered(run_id, body, reply)
            return reply
        except AsmhError as e:
            return Reply(e.status, e.problem())
        finally:
            if outer is None:
                self._received.t = self._received.wall = None

    def _release_check(self, run_id: str, body: Any, reply: Reply) -> None:
        """Checkpoint 30 (review R1a): the final authorization check (`_authorization_refusal`) once more as the last
        step before a non-DENY permission answer is released, after the reply cache's COMMIT and every post-check of a
        composed endpoint: a revocation committed after the decision (or after the cache commit) is not answered (409
        REQUEST_REFUSED, no decision; the stored reply stays as the request's receipt and is re-checked on any
        re-send). Was: the answer was released on the strength of the checks made before the decision."""
        answer = reply.body if isinstance(reply.body, Mapping) else None
        if reply.status != 200 or answer is None or answer.get("decision") in (None, "DENY") \
                or not isinstance(body, Mapping):
            return
        why = self._authorization_refusal(run_id, body, answer)
        if why is not None:
            raise Conflict(f"permission: the request's {answer.get('decision')} is not answered: {why}",
                           reason=REQUEST_REFUSED, decision_id=answer.get("decision_id"))

    def _in_budget_reply(self, reply: Reply) -> None:
        """Checkpoint 29 (CP27-03 R2): the LAST check before a permission answer leaves the server, after the reply
        cache's COMMIT and every post-check of a composed endpoint: no non-DENY is answered once the server's budget
        (window + settlement bound, from receipt; D3) has passed (Unavailable, 503: the runtime fails closed and
        re-sends the same key). The decision itself is unchanged: a reply is cached only for what the decider answered
        (a RELEASED decision, final inside its deadline), which the re-send gets; a decision that was not final in time
        is superseded in the decision log and never reaches the cache."""
        body = reply.body if isinstance(reply.body, Mapping) else None
        if reply.status != 200 or body is None or body.get("decision") in (None, "DENY"):
            return
        start = getattr(self._received, "t", None)
        if start is not None and time.perf_counter() > start + self._permission_timeout + self._settle_wait:
            raise Unavailable("the permission answer was ready only after the server's budget: it is not answered "
                              "(the runtime fails closed and re-sends; NFR-PF-01, K1 s2)",
                              decision_id=body.get("decision_id"))

    def _mark_delivered(self, run_id: str, body: Any, reply: Reply) -> None:
        """Checkpoint 30 cold review (finding 3): the DELIVERY record of a non-DENY permission answer, the policy
        engine's only evidence that the answer went out (asmh.policy.engine b2_delivered: a release past its bound is a
        decision of the run only with it). Written here, after the final authorization check (`_release_check`) and
        the budget check (`_in_budget_reply`) passed, as the last step before the answer leaves: scope
        DELIVERED_SCOPE of the run, key = the request's idempotency key, exactly {status, decision id, decision, digest
        of the whole answer}. Was: the engine read the reply cache, committed BEFORE those checks, so an answer refused
        by them (409 admission revoked after the cache commit, 503 past the budget) counted as delivered: it folded
        into the run's decisions, reset the CR-0033 platform-DENY sequence and was never superseded.

        The budget is checked again inside the record's transaction (before its COMMIT) and after it: a record whose
        COMMIT ended past the budget is RETRACTED (UNDELIVERED_SCOPE, same key) and the answer is not released (503);
        a retracted request is never answered. A record already there (an earlier delivery of the same answer: a
        same-key re-send) is kept; one for another answer refuses (409, no decision). A store failure answers nothing
        (503). Crash between the record and the answer: the record stands (an answer handed to the transport can be
        lost too); crash before it: no record, the release is superseded once DUE (fail closed)."""
        answer = reply.body if isinstance(reply.body, Mapping) else None
        if reply.status != 200 or answer is None or answer.get("decision") in (None, "DENY") \
                or not isinstance(body, Mapping) or not isinstance(body.get("idempotency_key"), str):
            return
        key = body["idempotency_key"]
        record = {"status": 200, "decision_id": answer.get("decision_id"), "decision": answer.get("decision"),
                  "decision_digest": record_digest(answer)}
        digest = record_digest(record)
        try:
            with self._store.transaction() as uow:
                if uow.idempotency.get(UNDELIVERED_SCOPE.format(run=run_id), key) is not None:
                    raise Unavailable("the request's answer was retracted (its delivery record committed past the "
                                      "server's budget): it is never answered (K1 s2, fail closed)",
                                      decision_id=answer.get("decision_id"))
                prior = uow.idempotency.get(DELIVERED_SCOPE.format(run=run_id), key)
                if prior is not None:
                    if prior.request_digest != digest:
                        raise Conflict("permission: another answer of the request was delivered: this one is not "
                                       "answered", reason=REQUEST_REFUSED, decision_id=answer.get("decision_id"))
                    return                          # delivered before (a same-key re-send of the same answer)
                self._in_budget_reply(reply)        # the last step before the record's COMMIT
                uow.idempotency.put(DELIVERED_SCOPE.format(run=run_id), key, digest, record)
        except AsmhError:
            raise
        except Exception as e:                      # noqa: BLE001 - no delivery record: nothing is answered
            raise Unavailable(f"the answer's delivery record could not be written ({type(e).__name__}): it is not "
                              f"answered (the runtime fails closed)", decision_id=answer.get("decision_id")) from e
        try:
            self._in_budget_reply(reply)
        except Unavailable:
            retraction = {"decision_id": answer.get("decision_id"), "decision_digest": record["decision_digest"],
                          "reason": "delivery record committed past the server's budget"}
            try:
                with self._store.transaction() as uow:
                    uow.idempotency.put(UNDELIVERED_SCOPE.format(run=run_id), key, record_digest(retraction),
                                        retraction)
            except Exception as e:                  # noqa: BLE001 - named residual: the record stands unretracted
                _LOG.error("permission %s: the delivery record committed past the budget could not be retracted "
                           "(%s): the engine may take the unanswered %s for a delivered one", key, e,
                           answer.get("decision"))
            raise

    def _handle(self, endpoint, run_id, token, idem_header, body) -> Reply:
        op = OP_BY_ENDPOINT.get(endpoint)
        if op is None:
            raise NotFound(f"no run endpoint {endpoint!r}")
        bound = self._runs.authenticate(token) if token else None
        if bound is None:
            raise Unauthenticated("missing or invalid run workload token")
        if bound != run_id:
            raise PolicyDenied("a run token is accepted only on its own run's endpoints")
        run = self._runs.view(run_id)
        if run is None:
            raise NotFound(f"run {run_id} not found")
        if not isinstance(body, dict):
            raise ValidationError("request body must be a JSON object")
        if not idem_header or body.get("idempotency_key") != idem_header:
            raise ValidationError("Idempotency-Key header missing or different from the body idempotency_key")

        issues = (proposal_message_issues(op.request, body, phase=self.phase) if endpoint == "proposals"
                  else message_issues(op.request, body))
        if issues:
            if endpoint == "result" and self._lease_problem(run, body) is None:
                self._fail_output(run, endpoint, body, issues)
                with self._store.transaction() as uow:
                    self._sink.output_invalid(uow, run, endpoint, issues)
            extra = {"failure_class": "OUTPUT_INVALID"} if endpoint == "result" else {}
            raise ValidationError(f"{endpoint} body fails {op.request}", issues=issues, **extra)
        if body["run_id"] != run_id:
            raise ValidationError("body run_id differs from the path run")

        problem = self._lease_problem(run, body)
        if problem is not None:
            if endpoint == "heartbeat" and problem == "LEASE_REVOKED" and self._header_current(run, body):
                return Reply(200, {"run_id": run_id, "status": "REVOKED"})
            with self._store.transaction() as uow:
                self._sink.stale_request(uow, run, endpoint, {k: body.get(k) for k in ("lease_id", "fencing_token")},
                                         problem)
            raise Conflict(f"{endpoint}: {problem}", reason=problem)

        scope = f"b2:{run_id}:{endpoint}"
        with self._key_lock(scope, body["idempotency_key"]):
            return self._once(endpoint, run, body, scope)

    def _key_lock(self, scope: str, key: str):
        """One delivery of an idempotency key at a time (real-Pi drill, A cp21): a re-send after the shim's delivery
        timeout used to run the effect a second time beside the first, whose second admission was refused as a
        Conflict, answered 409 and taken by the shim as a lost lease. Now the duplicate waits and replays."""
        endpoints = self

        class _Held:
            def __enter__(self):
                with endpoints._key_guard:
                    slot = endpoints._key_locks.setdefault((scope, key), [threading.Lock(), 0])
                    slot[1] += 1
                slot[0].acquire()
                self.slot = slot

            def __exit__(self, *exc):
                self.slot[0].release()
                with endpoints._key_guard:
                    self.slot[1] -= 1
                    if self.slot[1] == 0:
                        endpoints._key_locks.pop((scope, key), None)
        return _Held()

    def _fail_output(self, run: RunView, endpoint: str, body: Mapping[str, Any], issues: list) -> None:
        """FR-RT-08: a sink that marks the run failed on malformed output (EngineRunSink.fail_output: an engine
        transition, so outside the endpoint transaction) does it before the rejection is recorded."""
        fail = getattr(self._sink, "fail_output", None)
        if callable(fail):
            fail(run, endpoint, body, issues)

    def _once(self, endpoint: str, run: RunView, body: Mapping[str, Any], scope: str) -> Reply:
        digest = record_digest(body)
        with self._store.read() as r:
            prior = r.idempotency.get(scope, body["idempotency_key"])
        if prior is not None:
            if prior.request_digest != digest:
                raise Conflict("idempotency key reused with a different request", reason="IDEMPOTENCY_KEY_REUSED")
            return self._replay(endpoint, run, body, prior)
        if endpoint == "result" and body.get("task_id") != run.task_id:
            self._fail_output(run, endpoint, body, [OTHER_TASK_ISSUE])

        try:
            decision = self._decide(run, body) if endpoint == "permission" else None
            prepare = getattr(self._sink, "prepare", None)
            pre = (prepare(endpoint, run, body) if callable(prepare) and endpoint in ("heartbeat", "proposals", "result")
                   and body.get("task_id", run.task_id) == run.task_id else None)
            with self._store.transaction() as uow:
                prior = uow.idempotency.get(scope, body["idempotency_key"])   # lost a race: replay the winner
                if prior is not None:
                    if prior.request_digest != digest:
                        raise Conflict("idempotency key reused with a different request",
                                       reason="IDEMPOTENCY_KEY_REUSED")
                    won = prior
                else:
                    won = None
                    reply = self._effect(endpoint, uow, run, body, decision, pre)
                    stored: dict[str, Any] = {"status": reply.status, "body": reply.body}
                    if endpoint == "permission":       # checkpoint 29 cold review P1-1: the answer window's end
                        stored["answer_by"] = self._answer_by()
                    uow.idempotency.put(scope, body["idempotency_key"], digest, stored, project_id=run.project_id)
            if won is not None:                       # checkpoint 29 R1: replayed outside the transaction
                return self._replay(endpoint, run, body, won)
            return reply
        except Conflict as e:
            if e.extensions.get("reason") == REQUEST_REFUSED:
                raise                                 # refused (a replay, or the decider): never a stored answer
            # another process applied the same delivery first: its stored answer is the answer (idempotent)
            with self._store.read() as r:
                prior = r.idempotency.get(scope, body["idempotency_key"])
            if prior is not None and prior.request_digest == digest:
                return self._replay(endpoint, run, body, prior)
            if e.extensions.get("reason") is None:
                # an effect's own conflict (a stale version, an append-only refusal) is not a lost lease: it is
                # named so the shim tells the two apart (only LEASE_REASONS stop a run)
                raise Conflict(e.detail, **{**e.extensions, "reason": "STATE_CONFLICT"}) from e
            raise

    # ------------------------------------------------------------------- checkpoint 29 R1: replay under admission
    def _replay(self, endpoint: str, run: RunView, body: Mapping[str, Any], prior: Any) -> Reply:
        """The stored answer of an already applied delivery (step 6). Checkpoint 29 (review R1, CP27-01 class): a
        stored permission answer that AUTHORIZES something (200 with a decision other than DENY: ALLOW, MODIFY, ASK,
        DEFER) is replayed only when the run's CURRENT admission still holds and the decision log settled exactly that
        decision for the request (`_authorization_refusal`); otherwise the request gets NO decision (409 REQUEST_REFUSED, the
        shim fails closed: K1 s2) and nothing is logged, settled or executed for it. Was: replayed before anything was
        checked, so an ALLOW whose answer was lost was answered again after the data admission was revoked."""
        reply = Reply(int(prior.response["status"]), _thaw(prior.response.get("body")))
        if endpoint != "permission" or reply.status != 200 or not isinstance(reply.body, Mapping) \
                or reply.body.get("decision") == "DENY":
            return reply                    # a DENY or a refusal authorizes nothing; other endpoints: no authority
        why = self._stored_window_refusal(prior.response) or self._authorization_refusal(run.run_id, body, reply.body)
        if why is not None:
            raise Conflict(f"permission: the request's stored {reply.body.get('decision')} is not answered: {why}",
                           reason=REQUEST_REFUSED, decision_id=reply.body.get("decision_id"))
        return reply

    # --------------------------------------------- checkpoint 29 cold review P1-1: the request's answer window
    def _answer_by(self) -> float:
        """The wall-clock end of this request's answer window: its first receipt plus the window and the settlement
        bound (the same budget as the first answer, D3)."""
        received = getattr(self._received, "wall", None)
        return round((received if received is not None else time.time())
                     + self._permission_timeout + self._settle_wait, 6)

    @staticmethod
    def _stored_window_refusal(response: Any) -> str | None:
        """Why a stored non-DENY reply is past its answer window (`answer_by`, written with the reply), or None. A
        reply without a readable `answer_by` (written before checkpoint 29, or altered) is past it (fail closed)."""
        end = response.get("answer_by") if isinstance(response, Mapping) else None
        if not isinstance(end, (int, float)) or isinstance(end, bool):
            return "the stored reply names no answer window (fail closed)"
        if time.time() > float(end):
            return (f"the request's answer window ended {time.time() - float(end):.3f} s ago (from its first "
                    f"receipt): no K1 caller can act on an answer now (K1 s2, fail closed)")
        return None

    def _budget_end(self) -> float:
        """The end of this request's server budget (D3): its receipt plus the window and the settlement bound."""
        start = getattr(self._received, "t", None) or time.perf_counter()
        return start + self._permission_timeout + self._settle_wait

    def _authorization_refusal(self, run_id: str, body: Mapping[str, Any], decision: Mapping[str, Any], *,
                               budget_end: float | None = None) -> str | None:
        """Checkpoint 30 (review R1a, CP27-03 / CP26-02 class): THE final authorization check of a non-DENY permission
        answer (ALLOW, MODIFY, ASK, DEFER), used by EVERY path that delivers one to the run: the fresh decision, the
        decision `settle` returns after the window passed or the decision failed (the cache-loss / log-settlement
        fallback), a stored reply (cache hit, a lost transaction race, Conflict recovery: `_replay`), each before the
        reply is cached, and once more after the cache commit as the last step before the answer leaves
        (`_release_check`). Why `decision` may not be answered now, or None (a DENY authorizes nothing: None).

        Checked NOW, against committed state, never against what was true when the decision was taken: (1) the run's
        CURRENT lease (the run directory's view re-read: the lease id and fencing token the request names, not revoked,
        not expired); (2) the decider's `replay_refusal` (RunPermissionDecider: the run's current data admission,
        CR-0029; its run admission barrier, stop record and rejection limit; and the decision log: the request's
        settled, released, not superseded decision inside its answer window). A settling decider without the check
        refuses (fail closed); a decider without a log has none (lease only, as before). Was (R1a): the first-response
        and fallback paths asked the decision log only (`answer_refusal`), so `settle`'s logged ALLOW of a re-send whose
        reply was lost was answered after the run's admission was revoked.

        Bounded by the server's budget (D3: a hung port must not hang the answer): the check runs on the endpoint's
        pool and one not finished by `budget_end` (or with no budget left) raises Unavailable (503, nothing answered:
        the runtime fails closed and re-sends the same key), as `_in_budget` does; a check that fails refuses."""
        if not isinstance(decision, Mapping) or decision.get("decision") == "DENY":
            return None
        check = getattr(self._policy, "replay_refusal", None)
        if not callable(check) and getattr(self._policy, "settles", False) is True:
            return "the decider offers no authorization check (fail closed)"
        key = f"b2:{run_id}:permission:{body['idempotency_key']}"
        answered, request = dict(decision), dict(body)

        def final() -> str | None:
            current = self._runs.view(run_id)
            if current is None:
                return "the run is no longer known (fail closed)"
            problem = self._lease_problem(current, request)
            if problem is not None:
                return f"the run's lease is no longer current ({problem})"
            if not callable(check):
                return None
            why = check(current, request, request_key=key, answered=answered, grace_s=self._settle_wait)
            return None if why is None else str(why)

        end = self._budget_end() if budget_end is None else budget_end
        left = end - time.perf_counter()
        if left <= 0:
            raise Unavailable("the request's answer was ready only after the server's permission budget: it is not "
                              "answered (the runtime fails closed; NFR-PF-01, K1 s2)",
                              decision_id=decision.get("decision_id"))
        fut = self._pool.submit(final)
        try:
            return fut.result(timeout=left)
        except concurrent.futures.TimeoutError:
            fut.cancel()
            raise Unavailable("the final authorization check did not finish inside the server's permission budget: "
                              "nothing is answered (the runtime fails closed; K1 s2)",
                              decision_id=decision.get("decision_id")) from None
        except Exception as e:                      # noqa: BLE001 - a check that cannot be made refuses the answer
            return f"the authorization check failed ({type(e).__name__}: {e})"

    # -------------------------------------------------------------------------------------------------- checks
    @staticmethod
    def _header_current(run: RunView, body: Mapping[str, Any]) -> bool:
        return body.get("lease_id") == run.lease_id and same_token(body.get("fencing_token"), run.fencing_token)

    def _lease_problem(self, run: RunView, body: Mapping[str, Any]) -> str | None:
        if not self._header_current(run, body):
            return "STALE_FENCING_TOKEN"
        if run.revoked:
            return "LEASE_REVOKED"
        if run.expires_at <= self._clock():
            return "LEASE_EXPIRED"
        return None

    # ------------------------------------------------------------------------------------------------- effects
    def _effect(self, endpoint, uow, run: RunView, body, decision, pre=None) -> Reply:
        if endpoint == "heartbeat":
            if isinstance(pre, Mapping) and pre.get("status") == "REVOKED":
                # checkpoint 30 (CP26-02 / CR-0029): the sink refused the renewal (the run's current data admission
                # does not hold): REVOKED, K1 s5, the shim stops the runtime; nothing was renewed
                ack = {"run_id": run.run_id, "status": "REVOKED"}
                validate_message("runtime/heartbeat-ack", ack)
                return Reply(200, ack)
            self._sink.heartbeat(uow, run, body)
            expires = pre["expires_at"] if isinstance(pre, Mapping) and "expires_at" in pre else run.expires_at
            ack = {"run_id": run.run_id, "status": "OK", "expires_at": rfc3339(expires)}   # the renewed expiry
            validate_message("runtime/heartbeat-ack", ack)
            return Reply(200, ack)
        if endpoint == "events":
            for i, span in enumerate(body["spans"]):
                attrs = span["attributes"]
                want = {"asmh.project_id": run.project_id, "asmh.task_id": run.task_id, "asmh.run_id": run.run_id}
                bad = [k for k, v in want.items() if attrs.get(k) != v]
                if bad:
                    raise ValidationError(f"span {i} ({span['name']}) lacks or misstates {', '.join(bad)}",
                                          pointer=f"/spans/{i}/attributes")
            self._sink.telemetry(uow, run, body)
            return Reply(204, None)
        if endpoint == "permission":
            return Reply(200, decision)
        if endpoint == "proposals":
            if body["task_id"] != run.task_id:
                raise ValidationError("proposal task_id differs from the run's task")
            ack = pre if pre is not None else self._sink.proposal(uow, run, body)
            validate_message("runtime/proposal-ack", ack)
            return Reply(202, dict(ack))
        if endpoint == "result":
            if body["task_id"] != run.task_id:
                issue = [dict(OTHER_TASK_ISSUE)]
                self._sink.output_invalid(uow, run, endpoint, issue)
                return Reply(400, ValidationError("run result for another task", issues=issue,
                                                  failure_class="OUTPUT_INVALID").problem())
            ack = pre if pre is not None else self._sink.result(uow, run, body)
            validate_message("runtime/result-ack", ack)
            return Reply(202, dict(ack))
        raise NotFound(endpoint)

    def _decide(self, run: RunView, body: Mapping[str, Any]) -> dict[str, Any]:
        """K1 s2: 250 ms, fail closed. Anything other than a schema-valid decision for this request is DENY.

        Checkpoint 28 (CP27-03): with a settling decider (one that keeps the decision log) the request has ONE
        authoritative id, `b2:<run>:permission:<idempotency key>`, and one deadline, this window, shared with the
        engine. The answer is always the request's logged decision: the decider's, or, when the window passed (a
        thread cannot be cancelled once it runs) or the decision failed, `settle`'s DENY fail_closed with its platform
        cause, or the decision that settled the request first. A request that cannot be settled (the log is down) is
        answered with no decision (503: the runtime fails closed), never with one that is in no log."""
        if record_digest(body["params"]) != body["params_digest"]:
            raise ValidationError("params_digest does not match params")
        if getattr(self._policy, "settles", False) is True:
            return self._settled_decision(run, body)
        fut = self._pool.submit(self._policy.decide, run, dict(body))
        try:
            decision = dict(fut.result(timeout=self._permission_timeout))
        except concurrent.futures.TimeoutError:
            fut.cancel()
            return self._deny(run, body, "PDP_TIMEOUT")
        except Exception as e:                      # fail closed on any decider failure; the reason is recorded
            return self._deny(run, body, f"PDP_ERROR:{type(e).__name__}")
        if message_issues("policy/decision", decision):
            return self._deny(run, body, "PDP_DECISION_INVALID")
        if decision["params_digest"] != body["params_digest"]:
            return self._deny(run, body, "PDP_DECISION_FOR_OTHER_PARAMS")
        return decision

    def _settled_decision(self, run: RunView, body: Mapping[str, Any]) -> dict[str, Any]:
        """Checkpoint 28 cold review D3: the window (`permission_timeout_s`) starts at the request's RECEIPT (`handle`),
        not here; the decision thread and the engine share its deadline (the engine bounds its log write by it and
        never answers a non-DENY committed after it); the fail-closed settlement after the window waits for the log at
        most `settle_wait_s` (then 503, nothing answered); and no non-DENY is answered once the server's whole budget
        (window + settlement bound, strictly inside the shim's K1 timeout minus the transport margin) has passed:
        503, the shim fails closed. D4 / D2: a refusal whose key was settled by a non-DENY is 409 REQUEST_REFUSED (no
        decision)."""
        start = getattr(self._received, "t", None) or time.perf_counter()
        deadline = start + self._permission_timeout
        budget_end = deadline + self._settle_wait
        key = f"b2:{run.run_id}:permission:{body['idempotency_key']}"
        fut = self._pool.submit(self._policy.decide, run, dict(body), request_key=key, deadline=deadline)
        try:
            decision = dict(fut.result(timeout=max(0.0, deadline - time.perf_counter())))
        except concurrent.futures.TimeoutError:
            cause = "endpoint_timeout"
        except Conflict as e:
            if e.extensions.get("reason") == REQUEST_REFUSED:
                raise                               # refused; its key's settled non-DENY is not answered (409)
            cause = f"endpoint_error:{type(e).__name__}"
        except Exception as e:                      # noqa: BLE001 - settled below; a reused key is refused there
            cause = f"endpoint_error:{type(e).__name__}"
        else:
            if message_issues("policy/decision", decision):
                cause = "endpoint_decision_invalid"
            elif decision["params_digest"] != body["params_digest"]:
                cause = "endpoint_decision_for_other_params"
            else:
                return self._in_budget(self._answerable(run, body, decision, budget_end=budget_end), budget_end)
        settled = dict(self._policy.settle(run, dict(body), request_key=key, cause=cause,
                                           latency_ms=(time.perf_counter() - start) * 1000,
                                           wait_s=max(0.0, budget_end - time.perf_counter())))
        if message_issues("policy/decision", settled) or settled["params_digest"] != body["params_digest"]:
            raise Unavailable("the request's settled decision is not a decision for it (nothing is answered)")
        return self._in_budget(self._answerable(run, body, settled, budget_end=budget_end), budget_end)

    def _answerable(self, run: RunView, body: Mapping[str, Any], decision: dict[str, Any], *,
                    budget_end: float | None = None) -> dict[str, Any]:
        """Checkpoint 29 cold review P1-1: a non-DENY is answered only as the request's authoritative outcome inside
        its answer window from its FIRST receipt; otherwise 409 REQUEST_REFUSED, no decision. Was: a re-send after the
        window (the reply lost, or answered 503 past the budget) got the request's released ALLOW replayed by the
        engine inside the re-send's own budget. Checkpoint 30 (review R1a): the check is THE final authorization check
        (`_authorization_refusal`: the run's current lease, data admission and run barrier, then the decision log), for
        the fresh decision and for `settle`'s alike. Was: the decision log only."""
        why = self._authorization_refusal(run.run_id, body, decision, budget_end=budget_end)
        if why is not None:
            raise Conflict(f"permission: the request's {decision.get('decision')} is not answered: {why}",
                           reason=REQUEST_REFUSED, decision_id=decision.get("decision_id"))
        return decision

    @staticmethod
    def _in_budget(decision: dict[str, Any], budget_end: float) -> dict[str, Any]:
        """A DENY is answered whenever it is settled; anything else only inside the server's budget (D3)."""
        if decision.get("decision") != "DENY" and time.perf_counter() > budget_end:
            raise Unavailable("the request's decision was ready only after the server's permission budget: it is not "
                              "answered (the runtime fails closed; NFR-PF-01, K1 s2)",
                              decision_id=decision.get("decision_id"))
        return decision

    @staticmethod
    def _deny(run: RunView, body: Mapping[str, Any], reason: str) -> dict[str, Any]:
        d = {"decision_id": new_id("pol"), "decision": "DENY", "reasons": [reason],
             "params_digest": body["params_digest"], "bundle": dict(run.policy_bundle)}
        validate_message("policy/decision", d)
        return d


def _thaw(v: Any) -> Any:
    if isinstance(v, Mapping):
        return {k: _thaw(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_thaw(x) for x in v]
    return v
