"""Policy decision pipeline and decision log (S1.4.1; FR-POL-01, FR-POL-02, FR-POL-03, NFR-PF-01; LLD C04.1; K6).

    decide(input):
      validate input against K5 policy/decision-input; params_digest must be the digest of params   -> else DENY
      history.prior_denials_same_params is set by the engine from its own log (callers cannot lower it)
      d1 = deny floor (floor.py; non-overridable)                                                       -> DENY
      no active, verified bundle                                                                       -> DENY fail_closed
      d2 = OPA asmh/main/decision within 250 ms (includes the asmh.autonomy matrix, which only tightens)
           timeout | error | malformed                                                                 -> DENY fail_closed
      d4 = optional risk hint (an LLM classifier output): counted only when it is STRICTER; never an allow
      d  = worst_of(d2, d4)   (DENY > ASK > DEFER > MODIFY > ALLOW)
      same (run, action type, params_digest) denied before                                             -> DENY retry_after_deny
      MODIFY: the engine computes the modified action's own params_digest
      validate d against K5 policy/decision (payload rule)                                             -> else DENY fail_closed
      the whole evaluation (history read included) took longer than the deadline (NFR-PF-01)           -> DENY fail_closed
      append a `policy.decided` event (K6 section 5 fields + redacted input) in its own transaction; only then return
      the deadline is checked again INSIDE that transaction, after the append (lock waits and a slow write included):
      a non-DENY past it is rolled back and the decision is logged as DENY fail_closed decision_deadline instead
      checkpoint 28 cold review D3: a non-DENY waits for the log's lock only until its deadline (then it is that DENY),
      latency_ms is measured through the append, and the deadline is checked once more AFTER the COMMIT: a non-DENY
      whose commit ended late is in the log but is never answered (Unavailable); checkpoint 29: it is SUPERSEDED
      durably (below), never replayed by any engine

Checkpoint 28 (CP27-03), settlement of a request: a caller that names its request (`request_key`, e.g. the B2 run
endpoint's `b2:<run>:permission:<idempotency key>`) and its deadline gets ONE durable decision for it: the decision id is
derived from the key (`settled_decision_id`), the log record carries the key as its idempotency key, and whoever writes
first for the key (this evaluation, or `settle_fail_closed`: the caller's own DENY fail_closed with its platform cause
when its window passed or the decision failed) settles it. Every later evaluation or settlement of the key logs
nothing and returns the settled decision (replayed from the log, digest-checked), so a late decision can neither grant
nor disagree with it; the same key with other parameters is a Conflict (IDEMPOTENCY_KEY_REUSED).

CR-0033 (owner decision 2026-12-22, "Separate infra count"), platform fail-closed DENYs: a DENY whose ONLY cause is the
platform (`platform_cause`: reasons exactly ["fail_closed", decision_deadline | pdp_error:* | no_verified_bundle |
endpoint_timeout | endpoint_error:*], logged by this engine with the enforcement it writes for that cause) is enforced
and logged like every decision, but it is not a denial of the action for the no-retry rule and is not counted toward
the run's FR-POL-08 rejection limit (`run_denials`, the no-retry index). The run's CONSECUTIVE platform DENYs (any other
decision of the run resets them) are counted from the log (`run_platform_denials`: the longest such sequence of the
run); at PLATFORM_DENIAL_LIMIT (5) the run admission barrier stops the run and the control plane fails it (K2 T10,
failure class INFRA). Trust anchor: the classification is read only from a `policy.decided` record that is the only
event of its decision id and matches its own hash, payload digest and the next event's link (ReadView.record_provenance);
nothing from the runtime's request is read; anything else is an ordinary DENY (counted).

Checkpoint 29 (CP27-03 R2, review of checkpoint 28: a late-committed ALLOW was refused only by the process-local set
`_late`, so a restarted engine replayed it as ALLOW), the DURABLE terminal outcome of a request at its deadline:
* RELEASE. A non-DENY record of a settled request (its own decision id, `settled_decision_id(key)`) is the request's
  decision only once the deciding engine has RELEASED it: after the record's COMMIT returned, in a second transaction
  whose last step before COMMIT checks the deadline again, it writes the release fact (`release_fact`: the record's
  decision id, request key, event seq, event hash and decision digest) into the store's immutable idempotency table
  (scope RELEASE_SCOPE, key = the decision id). Only then is the decision answered.
* SUPERSESSION. A record that was not released by its deadline (its COMMIT or its release came late, or its writer
  died in between) is never answered: it is superseded by ONE logged DENY ["fail_closed", "decision_deadline"] of the
  request (stage pdp_error: a CR-0033 platform DENY; its own decision id `superseding_decision_id(key)`, written under
  the request key, carrying `supersedes` {decision_id, decision, seq, event_hash, cause} and its own settlement), written
  by the writer when it sees the deadline passed, or by the first later access to the request that finds the record
  neither released nor superseded (crash between: fail closed). The release and the supersession exclude each other in
  the store's single-writer transactions (each is written only if the other is absent; first wins; a supersession
  outranks a release when both exist).
* EVERY READER honours it: the replay of a request (`decide`, `settle_fail_closed`, `refuse`, a racing writer) answers
  a released record, else the superseding DENY (written now if missing); the run's decision index and counts
  (`run_decisions`, `run_denials`, `run_platform_denials`, `*_in`) leave an unreleased record out and fold the
  superseding DENY once as a platform DENY (the superseded record is dropped from the run's decisions); the B2
  endpoints cache a reply only for what the engine answered and answer no non-DENY past their budget. A non-DENY
  decision without a request key (the PEP's own path) whose COMMIT ended late is superseded the same way (keyed by its
  decision id) so that the index and the audit see a platform DENY, not an ALLOW nobody was answered.
* Trust anchor of the release: written only by this engine through the store's transaction; a holder of the store's
  write access can forge a consistent release for an unreleased record (named residual, the CP22-03 whole-store
  class); absent, empty, copied from another decision, under another scope or key: not a release (superseded).
* Cold review of checkpoint 29 (P1-2): the release's OWN COMMIT is bounded too. After it returns the writer checks the
  deadline again (checkpoint 28 D3 check (3), restored for a settled request); a release that committed late is
  superseded at once (a supersession outranks a release) and nothing is answered. The release fact binds the
  request's absolute deadline (`deadline_at`, wall clock); a release row without it is no release. Every reader that
  ANSWERS a decision (`answer_refusal`: the B2 endpoints' replay and re-send) answers a non-DENY only as the
  request's authoritative outcome (not superseded, released) and only until that deadline plus the caller's
  settlement bound, so a writer that died between a late release and its supersession hands nothing out (named
  residual: such a release stays an ALLOW of the run in the log and the index, never answered). P3, old stores: a
  settled non-DENY written before the release mechanism (no release row) is superseded on its request's next access
  (cause `unreleased`) and never answered; until then the index leaves it out (pending).

Checkpoint 30 (CP27-03 R2a, review of checkpoint 29: a release fact cannot prove that its COMMIT was timely when its
writer dies right after the COMMIT; readers granted until deadline + a 20 ms grace, the replay and `_prior_outcome`
answered a released ALLOW with an expired bound, and a restart folded it into the run's history, resetting the CR-0033
sequence). Within K1 s2 / K6 s4-s5 / CR-0033, no semantics changed:
* ONE BOUND. The release fact's `deadline_at` is the request's whole authorization bound: its decision deadline plus
  the settlement bound ANSWER_GRACE_S (the B2 server's PERMISSION_SETTLE_WAIT_S), folded in ONCE by the writer and
  never past the engine's own deadline. The record's COMMIT is still bounded by the decision deadline; the release is
  checked against the bound strictly by the writer (before its COMMIT and after it) and by every reader
  (`answer_refusal`, the `decide` replay, `_prior_outcome`); no reader adds a grace (`grace_s` is accepted and ignored).
* AUTHORITY comes only from a reader that observes the release at a time <= the bound on its own clock (read after the
  release row: a release observed before the bound was necessarily committed before it): `_release_state` LIVE. Past
  the bound nothing is answered for the request (Conflict REQUEST_REFUSED / 409), whatever its history.
* HISTORY. A released non-DENY is a decision of the run (index, counts, CR-0033 sequence) only while its timeliness
  is established: observed LIVE (by this engine), or, past the bound, FINAL: its delivery record exists (the B2
  endpoints' delivery record of exactly that decision, written only after their last answer checks passed inside the
  bound, never their reply cache, which precedes those checks: cold review finding 3; `b2_delivered`, the `delivered`
  port). One function decides this (`release_state`) for the engine and the shared resolver asmh.policy.settled.
  Without one it is OPEN (left out of the run's decisions; a delivery may still be committing) and, CLASSIFY_AFTER_S
  past the bound, DUE: superseded by ONE logged platform DENY ["fail_closed", "decision_deadline"] (cause
  `unconfirmed_release`) by whichever engine meets it first (a catch-up, a restart, an access), so a release nobody
  was answered never resets the run's consecutive platform DENYs, and the run's history shows what the runtime got.
  A record folded LIVE and never delivered is folded out again at that point.
* TRUSTED CLOCK: writers check `time.perf_counter()` and persist the same instant in wall-clock seconds; readers in
  other processes compare `time.time()`. Assumed: one host's wall clock for every process sharing the store, not
  stepped by more than CLASSIFY_AFTER_S while a request is open (named residual otherwise). Trust anchor of the
  delivery record: written by the run endpoints only; a holder of the store's write access can forge it (CP22-03).

The decision log is the hash-chained event log of the core state store (S1.1.1), so it shares its tamper evidence.
If the log write fails the decision is not returned (the enforcement point raises; nothing executes).
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, replace
import hashlib
import logging
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from asmh.core.api import (Conflict, DuplicateEvent, EventDraft, ReadView, StateStore, Unavailable, ValidationError,
                           new_id, record_digest, same_json, thaw)
from asmh.policy.bundle import PolicyBundleRegistry
from asmh.policy.floor import Confinement, deny_floor
from asmh.policy.pdp import PdpError
from asmh.security.api import telemetry_redact

_LOG = logging.getLogger(__name__)
RANK = {"DENY": 0, "ASK": 1, "DEFER": 2, "MODIFY": 3, "ALLOW": 4}
PAYLOAD = {"MODIFY": "modified_action", "ASK": "ask", "DEFER": "defer"}
NO_BUNDLE = {"version": "none", "digest": "sha256:" + "0" * 64}
DEFAULT_DEADLINE_S = 0.250        # NFR-PF-01: decisions slower than the p99 bound time out to deny
PLATFORM_DENIAL_LIMIT = 5         # CR-0033: consecutive platform fail-closed DENYs that fail a run (class INFRA)
# checkpoint 28 cold review D4: the Conflict reason of a refusal (or a replay for a stopped run) whose request was
# settled by a non-DENY: the caller answers no decision (a settled ALLOW is never answered once the run is refused)
REQUEST_REFUSED = "REQUEST_REFUSED"
# checkpoint 29 (CP27-03 R3): the reason of a counted DENY at (or past) the run's rejection limit. It is a reason OF THE
# DECISION, added before the decision is logged and its settlement digest taken (`label_limit`), never to an answer
# afterwards: K5 policy/decision has no other place for it and the answer must be the logged decision, byte for byte
REJECTION_LIMIT_REACHED = "rejection_limit_reached"


STAGES = ("invalid_input", "floor", "no_bundle", "pdp_error", "pdp", "history", "modify", "invalid_decision",
          "approval", "settlement", "ask_outcome", "control_plane")

# CR-0033: the platform causes of a fail-closed DENY (its second reason) and the enforcement stage the engine logs
# with each: decided by the engine (deadline, decision point, bundle) or settled by the caller (its window, its error)
PLATFORM_CAUSES = {"decision_deadline": "pdp_error", "no_verified_bundle": "no_bundle",
                   "endpoint_timeout": "settlement"}
PLATFORM_CAUSE_PREFIXES = {"pdp_error:": "pdp_error", "endpoint_error:": "settlement"}


def enforcement(stage: str) -> dict[str, Any]:
    """What a logged decision shows about the mandatory pipeline that produced it (re-review CP18-03: controls are
    derived from these committed records, never copied from a registered configuration). `deny_floor` is `passed`
    when the deny floor ran and let the request through to the decision point, `denied` when the floor (or its
    failure) decided, `not_reached` when the input was refused before the floor. `pdp` is `true` when the signed
    bundle's decision point answered (the logged bundle digest names that bundle). `settlement`: a DENY fail_closed
    the caller settled its request with (checkpoint 28): no step of the pipeline decided it. `ask_outcome` (CR-0033):
    an ASK of the decision point answered by its approval's known outcome (granted: ALLOW; denied or expired: DENY) in
    the same decision. `control_plane`: a refusal the control plane answers a run's request with before any policy
    step (its loop monitor's suspension, the run endpoints' refusal at the rejection limit)."""
    if stage not in STAGES:
        stage = "unknown"
    floor = {"invalid_input": "not_reached", "floor": "denied", "unknown": "unknown",
             "settlement": "not_reached", "control_plane": "not_reached"}.get(stage, "passed")
    return {"stage": stage, "deny_floor": floor,
            "pdp": stage in ("pdp", "history", "modify", "invalid_decision", "approval", "ask_outcome")}


def platform_cause(payload: Mapping[str, Any]) -> str | None:
    """CR-0033: the platform cause of a logged DENY whose ONLY cause is the platform, else None. Read from the logged
    record only (never from its input): decision DENY, reasons exactly ["fail_closed", <cause>] with a platform cause,
    `enforcement` exactly what this engine logs for that cause, and for a settled request (stage settlement) a decision
    id derived from its own request key. Whether the record itself is trusted (written once, unaltered) is the
    caller's check (PolicyEngine._trusted_platform)."""
    try:
        if payload.get("decision") != "DENY":
            return None
        reasons = payload.get("reasons")
        if not isinstance(reasons, (list, tuple)) or len(reasons) != 2 or reasons[0] != "fail_closed" \
                or not isinstance(reasons[1], str):
            return None
        cause = reasons[1]
        stage = PLATFORM_CAUSES.get(cause) or next((s for p, s in PLATFORM_CAUSE_PREFIXES.items()
                                                    if cause.startswith(p)), None)
        enf = payload.get("enforcement")
        if stage is None or not isinstance(enf, Mapping) or not same_json(thaw(enf), enforcement(stage)):
            return None
        if stage == "settlement":
            rec = payload.get("settlement")
            key = rec.get("request_key") if isinstance(rec, Mapping) else None
            if not isinstance(key, str) or payload.get("decision_id") != settled_decision_id(key):
                return None
        return cause
    except Exception:  # noqa: BLE001 - a record that cannot be read as one is no platform DENY (it counts)
        return None


def redact(value: Any) -> Any:
    """Decision-log redaction (K6 section 5 "full input stored redacted"): the shared telemetry pipeline (S1.13.3,
    asmh.security telemetry): secret-like keys, secret-shaped values, registered secrets and personal data."""
    return telemetry_redact(value)


def worst_of(*decisions: Mapping[str, Any] | None) -> Mapping[str, Any]:
    ds = [d for d in decisions if d is not None]
    return min(ds, key=lambda d: RANK[d["decision"]])


@dataclass(frozen=True)
class RunDecision:
    """One logged decision of a run (checkpoint 27): its log position and what it decided for which scope."""
    seq: int
    decision_id: str
    decision: str
    action_type: str
    target: str | None
    params_digest: str
    bundle_digest: str
    reasons: tuple[str, ...]
    stage: str
    platform: bool = False         # CR-0033: a trusted platform fail-closed DENY (not counted, no retry block)

    @property
    def counted(self) -> bool:
        """CR-0033: a DENY that counts toward the run's rejection limit and blocks the retry of its parameters."""
        return self.decision == "DENY" and not self.platform

    @classmethod
    def of(cls, payload: Mapping[str, Any], seq: int, *, platform: bool = False) -> "RunDecision":
        inp = payload.get("input_redacted") if isinstance(payload.get("input_redacted"), Mapping) else {}
        action = inp.get("action") if isinstance(inp.get("action"), Mapping) else {}
        target = action.get("target") if isinstance(action.get("target"), str) else None
        enf = payload.get("enforcement") if isinstance(payload.get("enforcement"), Mapping) else {}
        return cls(int(seq), str(payload.get("decision_id", "")), str(payload.get("decision", "")),
                   str(payload.get("action_type", "")), target, str(payload.get("params_digest", "")),
                   str(payload.get("bundle_digest", "")), tuple(str(r) for r in payload.get("reasons") or ()),
                   str(enf.get("stage", "unknown")), bool(platform))


def settled_decision_id(request_key: str) -> str:
    """Checkpoint 28 (CP27-03): the one decision id of a settled request, derived from its key alone (whoever settles
    the request, and whenever, names the same decision)."""
    h = hashlib.sha256(("asmh.policy.settlement\0" + request_key).encode()).digest()
    return new_id("pol", ms=int.from_bytes(h[:6], "big"), rand=h[6:16])


# checkpoint 29 (CP27-03 R2): the store idempotency scope of release facts (module docstring)
RELEASE_SCOPE = "asmh.policy.release"
DEADLINE_REASONS = ("fail_closed", "decision_deadline")


def superseding_decision_id(key: str) -> str:
    """Checkpoint 29: the decision id of the DENY that supersedes the request `key`'s unreleased non-DENY record (for a
    decision without a request key, `key` is that decision's own id). Derived from the key alone: every writer names
    the same one, and the store's unique (decision id, idempotency key) lets only the first be written."""
    h = hashlib.sha256(("asmh.policy.superseded\0" + key).encode()).digest()
    return new_id("pol", ms=int.from_bytes(h[:6], "big"), rand=h[6:16])


def release_fact(event: Any, deadline_at: float | None = None) -> dict[str, Any]:
    """Checkpoint 29: the release fact of a settled request's non-DENY record `event`: what its release row holds (and,
    digested, its request digest). Bound to that exact record: its decision id, request key, log position, event hash
    and the digest of the decision as answered. Cold review P1-2: and to the request's ABSOLUTE deadline `deadline_at`
    (wall-clock seconds since the epoch: the deadline the decision was released under), which every reader that
    answers the decision honours (`answer_refusal`); a release row without it is no release (fail closed). Without
    `deadline_at` the event-bound part only (what a reader can recompute from the record)."""
    p = event.payload
    st = p.get("settlement") if isinstance(p.get("settlement"), Mapping) else {}
    fact = {"decision_id": str(p.get("decision_id")), "request_key": st.get("request_key"), "seq": int(event.seq),
            "event_hash": str(event.envelope["hash"]), "decision_digest": st.get("decision_digest")}
    if deadline_at is not None:
        fact["deadline_at"] = round(float(deadline_at), 6)
    return fact


# Checkpoint 30 (CP27-03 R2a): the settlement bound folded ONCE into a release's persisted bound (`deadline_at` = the
# request's decision deadline + this, never past the engine's own deadline): the B2 server answers a decision up to its
# window plus its settlement bound (asmh.adapters.sdk PERMISSION_SETTLE_WAIT_S, the same 20 ms), so the release and
# every answer of it are checked strictly against that one bound and no reader adds a grace of its own.
ANSWER_GRACE_S = 0.02
# Checkpoint 30: how long past a release's bound its timeliness may still be unknown to a reader (a delivery, i.e. the
# B2 stored reply, may still be committing): one K1 permission timeout (250 ms). Past it no K1 caller of any valid
# endpoint configuration (window + settlement bound + transport margin <= 250 ms from the first send) can still be
# answered, so a release with no delivery record is classified fail closed (superseded).
CLASSIFY_AFTER_S = DEFAULT_DEADLINE_S
# Checkpoint 30: what a reader can establish about a release (PolicyEngine._release_state)
LIVE, FINAL, OPEN, DUE = "live", "final", "open", "due"
_B2_KEY = re.compile(r"^b2:([^:]+):permission:(.+)$", re.S)


# Checkpoint 30 cold review (finding 3): the B2 run endpoints' DELIVERY record of a non-DENY permission answer, apart
# from their reply cache: scope `b2:<run>:permission:delivered`, key = the request's idempotency key, written ONLY after
# the endpoint's last checks passed (the final authorization check and the budget, after the reply cache's COMMIT), as
# the last step before the answer leaves; one whose own COMMIT ended past the budget is RETRACTED (scope
# `b2:<run>:permission:undelivered`, same key) and not answered (asmh.adapters RunEndpoints._mark_delivered, which
# writes these exact scopes).
DELIVERED_SCOPE, UNDELIVERED_SCOPE = "b2:{run}:permission:delivered", "b2:{run}:permission:undelivered"
_DELIVERY_KEYS = frozenset({"status", "decision_id", "decision", "decision_digest"})


def b2_delivered(u: Any, request_key: str, payload: Mapping[str, Any]) -> bool:
    """Checkpoint 30 (CP27-03 R2a): the DELIVERY record of the settled request `request_key`'s non-DENY record
    `payload`. Cold review (finding 3): the B2 run endpoints' delivery record (DELIVERED_SCOPE of the request's run,
    key = the request's idempotency key), NOT their reply cache: the reply is cached BEFORE the endpoint's last checks (the final
    authorization check, 409 when the admission was revoked after the cache commit; the budget, 503), so a cached reply
    may never have been answered; the delivery record is written only after both passed, as the last step before the
    answer leaves, and is retracted (UNDELIVERED_SCOPE) when its own COMMIT ended past the budget (not answered). It
    must hold exactly {status 200, the logged decision id, decision and the record's settlement digest of the whole
    answer} under that record's digest, with no retraction. So a delivered answer always has one, and a release with
    one was timely (the endpoint's answer check observed it inside its bound). Trust anchor: written by the run
    endpoints only (their own transaction); a holder of the store's write access can forge it (named residual, the
    CP22-03 whole-store class). Absent, empty, another request's, altered with its own digest, under another scope or
    key (the reply cache's, another run's), or retracted: no delivery. Named residual: a reader in the interval between
    a delivery COMMIT that ended past the budget and its retraction COMMIT (one transaction of the same thread) reads a
    delivery. `u`: a unit of work or a ReadView. Never raises."""
    m = _B2_KEY.match(request_key) if isinstance(request_key, str) else None
    if m is None or payload.get("run_id") != m.group(1):
        return False
    try:
        run, key = m.group(1), m.group(2)
        if _idem(u, UNDELIVERED_SCOPE.format(run=run), key) is not None:
            return False
        rec = _idem(u, DELIVERED_SCOPE.format(run=run), key)
        resp = thaw(rec.response) if rec is not None else None
        st = payload.get("settlement")
        return (isinstance(resp, Mapping) and set(resp) == _DELIVERY_KEYS and resp.get("status") == 200
                and isinstance(st, Mapping) and resp.get("decision_id") == payload.get("decision_id")
                and resp.get("decision") == payload.get("decision")
                and resp.get("decision_digest") == st.get("decision_digest")
                and rec.request_digest == record_digest(resp))
    except Exception:  # noqa: BLE001 - a record that cannot be read as one is no delivery (fail closed)
        return False


def release_state(u: Any, ev: Any, now: float | None = None, *,
                  delivered: Callable[[Any, str, Mapping[str, Any]], bool] = b2_delivered
                  ) -> tuple[str | None, float | None]:
    """Checkpoint 29/30: THE release state of the settled request's non-DENY record `ev`, as (state, the release's
    persisted bound `deadline_at`); (None, None) when it has no release: superseded, no request key, or no release row
    holding exactly its release fact (bound to the record: decision id, request key, seq, event hash, decision digest;
    and its bound) under that fact's digest. `u`: a unit of work or a ReadView; `delivered`: the delivery-record port
    (b2_delivered). One function for the engine (PolicyEngine._release_state) and the shared resolver
    (asmh.policy.settled): cold review finding 2, the resolver checked the release row's structure only.

    Checkpoint 30 (CP27-03 R2a): the release row cannot say when its COMMIT happened, only a reader's own clock
    can: `now` (wall clock, read AFTER the release row was read: the row was committed before it) <= the bound ->
    LIVE (the release was committed inside its bound; the request's decision is answerable now); past the bound,
    with the request's delivery record (`delivered`: an answer of it was handed out after a reader observed it inside
    the bound) -> FINAL (a timely decision of the run's history, answerable never again); with none -> OPEN while one
    may still be committing (up to CLASSIFY_AFTER_S past the bound), then DUE (its timeliness can no longer be
    established: superseded fail closed, never a decision of the run). Only LIVE and FINAL are decisions. `now`: for a
    probe only."""
    key = settled_key(ev.payload)
    if key is None or _find(u, superseding_decision_id(key), key) is not None:
        return None, None
    rec = _idem(u, RELEASE_SCOPE, str(ev.payload.get("decision_id")))
    if rec is None:
        return None, None
    try:
        resp, fact = thaw(rec.response), release_fact(ev)
        if not (isinstance(resp, Mapping) and set(resp) == set(fact) | {"deadline_at"}
                and all(resp.get(k) == v for k, v in fact.items()) and _deadline_at(resp) is not None
                and rec.request_digest == record_digest(resp)):
            return None, None
        end = float(_deadline_at(resp))
        t = time.time() if now is None else float(now)
        if t <= end:
            return LIVE, end
        if delivered(u, key, ev.payload):
            return FINAL, end
        return (DUE if t > end + CLASSIFY_AFTER_S else OPEN), end
    except Exception:  # noqa: BLE001 - a release that cannot be read as one is no release (fail closed)
        return None, None


def _wall(deadline: float | None) -> float:
    """The wall-clock instant of the `time.perf_counter()` instant `deadline` (now, when there is none)."""
    now = time.time()
    return now if deadline is None else now + (float(deadline) - time.perf_counter())


def _deadline_at(fact: Any) -> float | None:
    v = fact.get("deadline_at") if isinstance(fact, Mapping) else None
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _past_bound(state: str) -> str:
    """Checkpoint 30: why a released non-DENY past its persisted bound is not answered (Conflict REQUEST_REFUSED)."""
    if state == FINAL:
        return ("its persisted bound has passed: the decision is the run's history (it was delivered in time), not an "
                "authority to act now (K1 s2, fail closed)")
    return ("its persisted bound has passed and its timeliness is not established (no reader saw its release inside "
            "the bound that left a delivery record): no authority to act (K1 s2, fail closed)")


def settled_key(payload: Mapping[str, Any]) -> str | None:
    """The request key of a settled request's OWN record (its decision id derived from its key), else None."""
    st = payload.get("settlement")
    key = st.get("request_key") if isinstance(st, Mapping) else None
    return key if isinstance(key, str) and payload.get("decision_id") == settled_decision_id(key) else None


def superseded_id(payload: Mapping[str, Any]) -> str | None:
    """Checkpoint 29: the decision id the record supersedes, when it is a superseding DENY bound to it (its own decision
    id derived from the superseded request's key, or from the superseded decision's id); else None. Whether the record
    is the engine's (trusted platform DENY) is the caller's check."""
    sup = payload.get("supersedes")
    did = sup.get("decision_id") if isinstance(sup, Mapping) else None
    if not isinstance(did, str) or list(payload.get("reasons") or []) != list(DEADLINE_REASONS):
        return None
    st = payload.get("settlement")
    key = st.get("request_key") if isinstance(st, Mapping) else None
    if isinstance(key, str):
        ok = did == settled_decision_id(key) and payload.get("decision_id") == superseding_decision_id(key)
    else:
        ok = payload.get("decision_id") == superseding_decision_id(did)
    return did if ok else None


def _find(u: Any, subject_id: str, key: str) -> Any:
    return u.event_by_key(subject_id, key) if isinstance(u, ReadView) else u.events.find(subject_id, key)


def _idem(u: Any, scope: str, key: str) -> Any:
    return u.idempotency_record(scope, key) if isinstance(u, ReadView) else u.idempotency.get(scope, key)


_RELEASED: dict[str, Any] = {"released": True}      # _log_write's marker: the writer's own record was released


class _PastDeadline(Exception):
    """A non-DENY decision whose log transaction reached the deadline: the transaction is rolled back."""


def _ts(now: datetime) -> str:
    now = now.astimezone(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


class PolicyEngine:
    def __init__(self, registry: PolicyBundleRegistry, store: StateStore, *,
                 risk_hint: Callable[[Mapping[str, Any]], Mapping[str, Any] | None] | None = None,
                 clock: Callable[[], datetime] | None = None, query_timeout_s: float | None = None):
        from asmh.schemas import k5
        self.registry, self.store = registry, store
        self.risk_hint = risk_hint
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.query_timeout_s = query_timeout_s
        self._input_validator = k5().validator("policy/decision-input.schema.json")
        self._decision_validator = k5().validator("policy/decision.schema.json")
        self._lock = threading.Lock()
        self._denied: dict[tuple[str, str, str], int] = {}
        # checkpoint 27 (CP26-03, FR-POL-05): every logged decision of a run, in log order (RunDecision), so that the
        # control plane can see what a run is waiting for without scanning the log
        self._runs: dict[str, list[RunDecision]] = {}
        # checkpoint 27 (CP26-03, FR-POL-08): the control plane's run admission barrier (asmh.sched RunAdmission),
        # composed by the ControlPlane over this engine's store. It is evaluated INSIDE the decision log's transaction:
        # `in_decision_log(uow, run_id, denials=...)` -> the reason the run is stopped (or None), and
        # `after_denial(uow, run_id, denials=..., decision_id=...)` records the run's write-once stop flag in the SAME
        # transaction as the DENY that reaches its limit. None: no barrier composed (a bare engine).
        self.run_admission: Any = None
        # checkpoint 28 (CP27-02, FR-POL-08): the effects of each run admitted at the linearization point
        # (`admit_effect`) and not yet settled (`settle_effect`), guarded by self._lock like every stop writer
        self._in_flight: dict[str, int] = {}
        # CR-0033: per run, its current and its longest sequence of consecutive platform fail-closed DENYs
        self._streak: dict[str, int] = {}
        self._platform_max: dict[str, int] = {}
        self._seq = 0                                      # the last log sequence folded into the index
        # checkpoint 29: settled requests' non-DENY records folded past while not (yet) released: decision id -> event;
        # each is folded when its release appears, dropped when its superseding DENY does
        self._pending: dict[str, Any] = {}
        # checkpoint 30 (CP27-03 R2a): released records folded on an observation inside their bound but with no
        # delivery record yet: decision id -> (event, bound); each is re-classified once its bound + CLASSIFY_AFTER_S
        # has passed (its delivery record found: final; none: folded out and superseded)
        self._unconfirmed: dict[str, tuple[Any, float | None]] = {}
        # checkpoint 30: released records whose timeliness can no longer be established (no delivery record, past
        # bound + CLASSIFY_AFTER_S): decision id -> event, each superseded once by `_resolve_due` (a write)
        self._due: dict[str, Any] = {}
        # checkpoint 30: the delivery record of a released non-DENY (see b2_delivered; the B2 endpoints are the only
        # callers that settle requests). A port: (unit of work or ReadView, request key, record payload) -> bool
        self.delivered: Callable[[Any, str, Mapping[str, Any]], bool] = b2_delivered
        with self._lock, store.read() as u:                # build the no-retry index from the durable log
            self._catch_up(u)                              # checkpoint 30: a DUE release found here is superseded at
                                                           # the first refresh / decision (the barrier is composed then)

    # ------------------------------------------------------------------ index of prior denials (FR-POL-08)
    def _note(self, payload: Mapping[str, Any], seq: int = 0, *, platform: bool = False) -> None:
        """Fold one logged decision into the index. `platform` (CR-0033): it is a trusted platform fail-closed DENY:
        logged and listed, but no denial of its parameters, not counted, and one more of the run's consecutive
        platform DENYs (any other decision of the run ends the sequence)."""
        platform = bool(platform) and payload.get("decision") == "DENY"
        if payload.get("decision") == "DENY" and payload.get("run_id") and not platform:
            k = (payload["run_id"], payload["action_type"], payload["params_digest"])
            self._denied[k] = self._denied.get(k, 0) + 1
        run = payload.get("run_id")
        if isinstance(run, str) and run:
            decisions = self._runs.setdefault(run, [])
            sup = superseded_id(payload) if platform else None
            if sup is not None:                            # checkpoint 29: the superseded record is no decision of it
                decisions[:] = [d for d in decisions if d.decision_id != sup or d.decision == "DENY"]
            in_order = not decisions or decisions[-1].seq <= seq
            decisions.append(RunDecision.of(payload, seq, platform=platform))
            if not in_order:                               # checkpoint 29: a record released after later events
                decisions.sort(key=lambda d: d.seq)
            if sup is None and in_order:
                streak = self._streak.get(run, 0) + 1 if platform else 0
                self._streak[run] = streak
                self._platform_max[run] = max(self._platform_max.get(run, 0), streak)
            else:                                          # the run's sequences again, without the superseded record
                streak = longest = 0
                for d in decisions:
                    streak = streak + 1 if d.platform else 0
                    longest = max(longest, streak)
                self._streak[run] = streak
                self._platform_max[run] = max(self._platform_max.get(run, 0), longest)

    def _release_state(self, u: Any, ev: Any, now: float | None = None) -> tuple[str | None, float | None]:
        """Checkpoint 29/30: what a reader can establish about the settled request's non-DENY record `ev` (LIVE, FINAL,
        OPEN, DUE, or None: no release), with this engine's delivery-record port: the module's `release_state`, the
        one rule the shared resolver (asmh.policy.settled) applies too. `now`: for a probe only."""
        return release_state(u, ev, now, delivered=self.delivered)

    def _released(self, u: Any, ev: Any, now: float | None = None) -> bool:
        """Checkpoint 29: the settled request's non-DENY record `ev` is its authoritative decision: not superseded, and
        its release row (RELEASE_SCOPE, its decision id) holds exactly its release fact under that fact's digest.
        Checkpoint 30 (R2a): and the release is established as timely (`_release_state` LIVE or FINAL): a release
        that no reader saw inside its bound and that no delivery record cites is no decision (it may have committed
        after its bound). `u`: a unit of work or a ReadView. A record without a request key has no release (False)."""
        return self._release_state(u, ev, now)[0] in (LIVE, FINAL)

    def _unreleased(self, u: Any, ev: Any) -> bool:
        """Checkpoint 29: a settled request's non-DENY record that is not (or not yet) its decision: no run decision.
        Checkpoint 30: also a released one whose timeliness is not established (`_released`)."""
        return ev.payload.get("decision") != "DENY" and settled_key(ev.payload) is not None \
            and not self._released(u, ev)

    def _unfold(self, run: Any, decision_id: str) -> None:
        """Checkpoint 30: the released non-DENY `decision_id` is no decision of the run after all (folded on an
        observation inside its bound, never delivered): out of the run's decisions, its platform DENY sequences
        recounted (the longest never decreases). Caller holds self._lock."""
        decisions = self._runs.get(run) if isinstance(run, str) else None
        if not decisions:
            return
        decisions[:] = [d for d in decisions if d.decision_id != decision_id or d.decision == "DENY"]
        streak = longest = 0
        for d in decisions:
            streak = streak + 1 if d.platform else 0
            longest = max(longest, streak)
        self._streak[run] = streak
        self._platform_max[run] = max(self._platform_max.get(run, 0), longest)

    def _fold_settled(self, u: Any, ev: Any) -> None:
        """Checkpoint 29/30: fold a settled request's non-DENY record by what can be established about its release:
        LIVE or FINAL -> a decision of the run (LIVE: re-classified once its bound has passed), else pending (no
        decision of the run; DUE: superseded by `_resolve_due`). Caller holds self._lock."""
        did = str(ev.payload.get("decision_id"))
        st, end = self._release_state(u, ev)
        if st in (LIVE, FINAL):
            self._pending.pop(did, None)
            self._due.pop(did, None)
            self._note(ev.payload, ev.seq)
            if st == LIVE:
                self._unconfirmed[did] = (ev, end)
            return
        self._pending[did] = ev
        if st == DUE:
            self._due[did] = ev

    def _trusted_platform(self, u: Any, ev: Any) -> bool:
        """CR-0033 trust anchor: the event is a platform fail-closed DENY as THIS engine writes it (`platform_cause`)
        and the FIRST event of its decision id, every event of that id matching its own hash, payload digest and the
        next event's link (ReadView.record_provenance): a copy (a later event of the id), a record rewritten with its
        own hash or any other shape is an ordinary DENY (counted). `u`: a unit of work or a ReadView."""
        if ev.type != "policy.decided" or platform_cause(ev.payload) is None:
            return False
        view = u if isinstance(u, ReadView) else ReadView(u)
        try:
            events = view.record_provenance("policy_decision", str(ev.payload.get("decision_id", "")))
        except Exception:  # noqa: BLE001 - altered or unreadable: not trusted as the engine's platform DENY
            return False
        return bool(events) and int(events[0].seq) == int(ev.seq)

    def _catch_up(self, u: Any) -> None:
        """cp22 Fpolicy-03 (b): fold every policy.decided event the durable log gained since the last fold, whoever
        wrote it (another engine object or process on the same store), into the index. Caller holds self._lock.
        Checkpoint 30 (R2a): a settled request's released non-DENY is folded only while its timeliness is established
        (`_fold_settled`); one folded on an observation inside its bound is re-classified once no endpoint can still
        deliver it: with its delivery record it stays a decision of the run (history), without one it is folded out
        again and superseded (`_resolve_due`), so an undelivered release never resets the run's CR-0033 sequence."""
        for ev in u.events.since(self._seq):
            if ev.type == "policy.decided":
                if ev.payload.get("decision") != "DENY" and settled_key(ev.payload) is not None:
                    self._fold_settled(u, ev)              # checkpoint 29/30: a decision of the run only if released
                else:
                    self._note(ev.payload, ev.seq, platform=self._trusted_platform(u, ev))
            self._seq = max(self._seq, ev.seq)
        for did, ev in list(self._pending.items()):        # released or superseded since (another writer)
            key = settled_key(ev.payload)
            if key is None or _find(u, superseding_decision_id(key), key) is not None:
                self._pending.pop(did, None)
                self._due.pop(did, None)
            else:
                self._fold_settled(u, ev)
        if self._unconfirmed:
            now = time.time()
            for did, (ev, end) in list(self._unconfirmed.items()):
                if end is not None and now <= end + CLASSIFY_AFTER_S:
                    continue
                self._unconfirmed.pop(did, None)
                key = settled_key(ev.payload)
                if key is None or _find(u, superseding_decision_id(key), key) is not None \
                        or self.delivered(u, key, ev.payload):
                    continue                               # superseded (its DENY folds it out), or delivered: final
                self._unfold(ev.payload.get("run_id"), did)
                self._pending[did], self._due[did] = ev, ev
                _LOG.error("decision %s (%s): released but never delivered (no delivery record past its bound): "
                           "no decision of the run; superseded", did, ev.payload.get("decision"))

    def _resolve_due(self) -> None:
        """Checkpoint 30 (R2a): supersede every released non-DENY whose timeliness can no longer be established (DUE:
        past its bound + CLASSIFY_AFTER_S, no delivery record) with ONE logged platform DENY ["fail_closed",
        "decision_deadline"] (cause `unconfirmed_release`; the store's unique key lets only the first writer of any
        engine write it). Caller holds self._lock and no store transaction of this thread is open (a write). A failure
        leaves it pending (still no decision of the run) for the next access."""
        for did, ev in list(self._due.items()):
            key = settled_key(ev.payload)
            if key is None:
                self._due.pop(did, None)
                continue
            try:
                self._resolve_locked(key, str(ev.payload.get("params_digest")),
                                     str(ev.payload.get("action_type") or "") or None)
            except Conflict as e:
                if e.extensions.get("reason") not in (REQUEST_REFUSED, "IDEMPOTENCY_KEY_REUSED"):
                    return                                 # e.g. a store transaction of the caller is open: later
                self._due.pop(did, None)                   # final after all (a delivery record), or not this request
                _LOG.warning("decision %s: not superseded (%s)", did, e.detail)
            except Exception as e:  # noqa: BLE001 - the log is down: pending (no decision), retried at the next access
                _LOG.error("decision %s: its unconfirmed release could not be superseded now: %s", did, e)
                return
            else:
                self._due.pop(did, None)

    def refresh(self) -> None:
        """Bring the no-retry index and the per-run rejection counts up to the durable log. Checkpoint 30 (R2a): and
        supersede the released non-DENYs the fold found DUE (`_resolve_due`: a write, skipped and retried later when
        the caller holds a store transaction), so a restarted plane's first access classifies them."""
        with self._lock:
            with self.store.read() as u:
                self._catch_up(u)
            if self._due:
                self._resolve_due()

    def prior_denials(self, run_id: str | None, action_type: str, params_digest: str) -> int:
        return self._denied.get((run_id, action_type, params_digest), 0) if run_id else 0

    def run_denials(self, run_id: str) -> int:
        """The run's DENYs that count toward its rejection limit (CR-0033: platform fail-closed DENYs do not)."""
        # a snapshot of the index (another thread may be folding a decision in: never iterate the live dict)
        return sum(n for (r, _, _), n in list(self._denied.items()) if r == run_id)

    def run_platform_denials(self, run_id: str) -> int:
        """CR-0033: the longest sequence of consecutive platform fail-closed DENYs the run has in the decision log (as
        of the last fold). It never decreases: a run that once reached PLATFORM_DENIAL_LIMIT stays stopped."""
        return self._platform_max.get(run_id, 0)

    def run_decisions(self, run_id: str) -> list["RunDecision"]:
        """Checkpoint 27: the run's logged decisions, oldest first, as of the last refresh."""
        return list(self._runs.get(run_id, ()))

    def admission_refusal(self, run_id: str | None) -> str | None:
        """Checkpoint 27 (CP26-03): why the run may not be admitted to any new action now (its stop flag, a refused
        limit binding, its denials at its limit), from the composed run admission barrier over the durable log
        brought up to date first; None when it may, or when no barrier is composed (the PEP then applies its own
        count)."""
        adm = self.run_admission
        if not run_id or adm is None:
            return None
        self.refresh()
        return adm.refusal_now(run_id, denials=self.run_denials(run_id), platform=self.run_platform_denials(run_id))

    # ------------------------------------------------------------------ the admission linearization point
    def admit_effect(self, run_id: str, *, limit: int) -> str | None:
        """Checkpoint 28 (CP27-02, FR-POL-08): THE linearization point of a run's effect. In one critical section with
        every stop writer of this engine (self._lock: `_log` writes the limit-reaching DENY and the run's write-once
        stop record under it), the durable log is folded in, the run's stop is read from the store (the composed run
        admission barrier: its stop record, its limit binding, its DENYs at its bound limit; without one, `limit`
        DENYs in the durable log) and, when the run is not stopped, the effect is registered in flight. Returns why the
        run is stopped (nothing registered), or None (admitted: the caller runs the effect and then MUST call
        `settle_effect`). Admitted before a stop, the effect may settle (the stop record lists it, `in_flight`); a stop
        committed first refuses it. A stop written by another engine or process on the same store is ordered by the
        store: committed before this read, it refuses; committed after it, the effect was admitted before it."""
        with self._lock, self.store.read() as u:
            self._catch_up(u)
            denials, platform = self.run_denials(run_id), self.run_platform_denials(run_id)
            adm = self.run_admission
            if adm is not None:
                why = adm.refusal(ReadView(u), run_id, denials=denials, platform=platform)
            elif denials >= limit:
                why = f"{denials} denials, rejection limit {limit}"
            elif platform >= PLATFORM_DENIAL_LIMIT:
                why = f"{platform} consecutive platform fail-closed denials, limit {PLATFORM_DENIAL_LIMIT}"
            else:
                why = None
            if why is None:
                self._in_flight[run_id] = self._in_flight.get(run_id, 0) + 1
            return why

    def settle_effect(self, run_id: str) -> None:
        """The admitted effect (`admit_effect`) of the run has ended (returned or raised): no longer in flight."""
        with self._lock:
            n = self._in_flight.get(run_id, 0) - 1
            if n > 0:
                self._in_flight[run_id] = n
            else:
                self._in_flight.pop(run_id, None)

    def in_flight(self, run_id: str) -> int:
        """The run's effects admitted by this engine and not yet settled (read by the stop writer under self._lock)."""
        return self._in_flight.get(run_id, 0)

    def run_denials_in(self, view: Any, run_id: str) -> int:
        """Checkpoint 28 (CP27-02): the run's DENYs as of the caller's store transaction (`view`, a ReadView), exactly, without this
        engine's lock (a reservation's committing transaction must not wait for the decision log's lock: that order is
        the decision log's own, lock then store). The index up to its fold position plus the durable log after it: a
        DENY that another engine or process logged (also one logged without its stop record) is counted. CR-0033: a
        trusted platform fail-closed DENY is not."""
        return self._run_counts_in(view, run_id)[0]

    def run_platform_denials_in(self, view: Any, run_id: str) -> int:
        """CR-0033: `run_platform_denials` as of the caller's store transaction (see `run_denials_in`)."""
        return self._run_counts_in(view, run_id)[1]

    def _run_counts_in(self, view: Any, run_id: str) -> tuple[int, int]:
        seq = self._seq                                     # every event up to here is folded into the index
        known = [d for d in self.run_decisions(run_id) if 0 < d.seq <= seq]
        for ev in view.events_since(seq):
            if ev.type != "policy.decided" or ev.payload.get("run_id") != run_id or self._unreleased(view, ev):
                continue                                    # checkpoint 29: an unreleased record is no decision
            platform = self._trusted_platform(view, ev)
            sup = superseded_id(ev.payload) if platform else None
            if sup is not None:
                known = [d for d in known if d.decision_id != sup or d.decision == "DENY"]
            known.append(RunDecision.of(ev.payload, ev.seq, platform=platform))
        denials = sum(1 for d in known if d.counted)
        streak = longest = 0
        for d in known:
            streak = streak + 1 if d.platform else 0
            longest = max(longest, streak)
        return denials, longest

    # ------------------------------------------------------------------ cold review P1-1 / P2-1: answering
    def answer_refusal(self, request_key: str, answered: Mapping[str, Any], *, grace_s: float = 0.0,
                       run_id: str | None = None, now: float | None = None) -> str | None:
        """Checkpoint 29 cold review (P2-1, P1-1, P1-2): why the non-DENY `answered` may not be ANSWERED now for the
        request `request_key` (a B2 reply replayed, or the decision the engine replays for a re-send), or None. It is
        answerable only as the request's AUTHORITATIVE outcome inside its answer window: the policy.decided record the
        engine settled under the key is exactly this answer, it is NOT superseded, it IS released, and its release is
        observed by THIS read at a time <= the release's persisted bound. Past it no K1 caller can act on any answer
        (K1 s2: 250 ms from the first send, fail closed), so none is handed out. Reads only (lock-free); nothing is
        logged, settled or superseded here. Was (P2-1): the replay compared the stored answer with the record only, so
        a superseded or unreleased ALLOW (also one written before the release mechanism existed) was replayed.

        Checkpoint 30 (CP27-03 R2a): STRICT against the persisted bound, which already holds the settlement bound
        (ANSWER_GRACE_S, folded in once by the writer): `grace_s` (the caller's settlement bound) no longer extends it.
        Was: bound + grace_s, so a release committed up to 20 ms past its writer's own deadline (a writer that died
        before its post-COMMIT check) was answered as timely; a reader cannot tell when a release COMMIT happened,
        only that it happened before its own read (`_release_state`). The clock is the wall clock read after the
        release row was read (`now`: a probe's). R3 residual (E02): the WHOLE answer must be the logged decision: its
        digest is the record's settlement digest (was: decision id, decision and parameters only, so an answer with
        other reasons or obligations under the same identity was accepted)."""
        did = settled_decision_id(request_key)
        with self.store.read() as u:
            ev = _find(u, did, request_key)
            if ev is None or ev.type != "policy.decided":
                return "the decision log settled no decision for the request"
            logged, ans = thaw(ev.payload), thaw(answered)
            if any(logged.get(k) != ans.get(k) for k in ("decision_id", "decision", "params_digest")) \
                    or (run_id is not None and logged.get("run_id") != run_id):
                return "the answer is not the request's logged decision"
            if logged.get("decision") == "DENY":
                return None                                # a DENY authorizes nothing
            rec = logged.get("settlement") if isinstance(logged.get("settlement"), Mapping) else {}
            try:
                same = isinstance(ans, Mapping) and record_digest(ans) == rec.get("decision_digest")
            except Exception:  # noqa: BLE001 - an answer that cannot be digested is not the logged one
                same = False
            if not same:
                return ("the answer is not the request's logged decision as settled (its digest differs from the "
                        "record's settlement digest: other reasons, obligations or payload)")
            if _find(u, superseding_decision_id(request_key), request_key) is not None:
                return (f"the request's {logged.get('decision')} was superseded by its DENY fail_closed "
                        f"decision_deadline (it was not final by its deadline)")
            state, end = self._release_state(u, ev, now)
        if state is None:
            return (f"the request's {logged.get('decision')} was never released (no proof that it was final by "
                    f"its deadline: written before the release mechanism, or by a writer that did not finish)")
        if state != LIVE:
            late = (time.time() if now is None else float(now)) - float(end)
            return (f"the request's answer window ended {late:.3f} s ago (its persisted bound: decision deadline plus "
                    f"settlement bound, from its first receipt; no grace after it): no K1 caller can act on an answer "
                    f"now (K1 s2, fail closed)")
        return None

    # ------------------------------------------------------------------ decide
    def deadline_s(self) -> float:
        """The decision deadline (NFR-PF-01 "slower decisions time out to deny"): the engine's query timeout if set,
        else the registry's (the decision point's own timeout), else 250 ms. It bounds the whole evaluation - the
        history read, the deny floor, the decision point, the optional risk hint and a MODIFY re-check - not only the
        decision point's query."""
        t = self.query_timeout_s if self.query_timeout_s is not None else getattr(self.registry, "query_timeout_s", None)
        return float(t) if isinstance(t, (int, float)) and not isinstance(t, bool) and t > 0 else DEFAULT_DEADLINE_S

    def decide(self, raw_input: Mapping[str, Any], *, confinement: Confinement | None = None,
               request_key: str | None = None, deadline: float | None = None,
               ask_outcome: Callable[[Mapping[str, Any], Mapping[str, Any]], tuple[str, str] | None] | None = None,
               label_limit: int | None = None) -> dict[str, Any]:
        """`confinement`: the run's trusted write roots (from control-plane data, never from the input's params).
        Checkpoint 28 (CP27-03): `request_key` names the caller's request; its decision is settled once (see the module
        docstring) and an already settled request is answered from the log without being decided again. `deadline`
        (a `time.perf_counter()` instant): the caller's own deadline for the request; the earlier of it and this
        engine's deadline bounds the evaluation AND the log transaction. `ask_outcome(input, decision)` (CR-0033 /
        CP27-03, the run permission decider's approval lookup): for an ASK of the decision point, the known outcome of
        its approval scope, ("GRANTED" | "DENIED" | "EXPIRED", approval id) or None; a known outcome is the decision
        logged and returned (`_ask_outcome`), so the request has ONE logged decision equal to its answer.
        `label_limit` (checkpoint 29, CP27-03 R3; the run permission decider's rejection limit): a counted DENY that is
        the run's `label_limit`-th counted DENY or later carries REJECTION_LIMIT_REACHED as its last reason IN the logged
        decision (`_log_write`); a settled request is replayed exactly as logged, never relabelled."""
        return self._decide_request(raw_input, confinement, request_key, deadline, ask_outcome, label_limit)

    def _decide_request(self, raw_input: Mapping[str, Any], confinement: Confinement | None, request_key: str | None,
                        deadline: float | None, ask_outcome: Any, label_limit: int | None) -> dict[str, Any]:
        """`decide`'s body. Checkpoint 30: a release found DUE by the fold is superseded first (its platform DENY counts
        toward the run's CR-0033 sequence before this decision is made).

        Checkpoint 30 (CP27-03 R2a), the replay of a settled request's released non-DENY: answered only while this
        read observes its release inside the persisted bound (LIVE). Past the bound it is no executable authority:
        delivered (FINAL: a decision of the run's history) or still unclassified (OPEN), the replay raises Conflict
        REQUEST_REFUSED (no decision is answered; nothing is logged); DUE (no delivery record, no longer deliverable) is
        superseded now and its DENY answered. Was: the replay answered the released ALLOW whenever asked. The bound a
        release is written under (`release_by`) is the decision deadline plus ANSWER_GRACE_S, never past the engine's
        own deadline (NFR-PF-01): one bound for the writer and every reader."""
        start = time.perf_counter()
        own = start + self.deadline_s()
        deadline = own if deadline is None else min(own, deadline)
        release_by = min(own, deadline + ANSWER_GRACE_S)
        decision_id = settled_decision_id(request_key) if request_key is not None else None
        stopped = expired = None
        unresolved = False
        with self._lock, self.store.read() as u:           # history from the durable log, not this object's memory
            self._catch_up(u)
            prior = u.events.find(decision_id, request_key) if request_key is not None else None
            if prior is not None and prior.payload.get("decision") != "DENY":
                sup = u.events.find(superseding_decision_id(request_key), request_key)
                if sup is not None:                        # checkpoint 29: superseded: its DENY is the answer
                    prior = sup
                else:
                    state, _ = self._release_state(u, prior)
                    if state == LIVE:
                        stopped = self._stop_of(ReadView(u), prior.payload.get("run_id"))
                    elif state in (FINAL, OPEN):           # checkpoint 30: past its bound: no authority now
                        expired = _past_bound(state)
                    else:                                  # checkpoint 29: neither released nor superseded (30: DUE)
                        unresolved = True
        if self._due:                                      # checkpoint 30: unconfirmed releases met by the fold
            with self._lock:
                self._resolve_due()
        if prior is not None:                               # settled already (a re-send, or a thread woken up late)
            act = raw_input.get("action") if isinstance(raw_input, Mapping) else None
            pd = self._params_digest(raw_input if isinstance(raw_input, Mapping) else {})
            atype = act.get("type") if isinstance(act, Mapping) else None
            if unresolved:
                return self._resolve(request_key, pd, atype)
            return self._settled(prior.payload, pd, atype, stopped=stopped, expired=expired)
        inp, out, stage, audit = self._evaluate_audited(raw_input, confinement, deadline, decision_id, ask_outcome)
        latency_ms = round((time.perf_counter() - start) * 1000, 3)
        return self._log(inp, out, latency_ms, confinement, stage, request_key=request_key, deadline=deadline,
                         started=start, audit=audit, label_limit=label_limit, release_by=release_by)

    def settle_fail_closed(self, raw_input: Mapping[str, Any], *, request_key: str, cause: str,
                           latency_ms: float = 0.0, wait_s: float | None = None,
                           label_limit: int | None = None) -> dict[str, Any]:
        """Checkpoint 28 (CP27-03): settle the request `request_key` as DENY ["fail_closed", `cause`] (its platform
        cause: `endpoint_timeout`, `endpoint_error:<type>`, ...) unless it is settled already; returns the request's one
        logged decision (this DENY, or the decision that settled it first). Logged like every decision (K6 section 5).
        CR-0033: a platform cause (`endpoint_timeout`, `endpoint_error:*`) makes it a platform fail-closed DENY: not
        counted toward the run's rejection limit and no retry block, one of the run's consecutive platform DENYs; any
        other cause is an ordinary DENY. Raises if the log cannot be written (nothing is answered; the caller must not
        execute). Checkpoint 28 cold review D3: `wait_s` bounds the wait for the decision log (the engine's lock, held
        by a decision still writing): not acquired in time, Unavailable (nothing is answered; the caller's runtime
        fails closed), never an unbounded wait that ends in a late answer."""
        inp = copy.deepcopy(dict(raw_input)) if isinstance(raw_input, Mapping) else {}
        active = self.registry.active()
        out = {"decision_id": settled_decision_id(request_key), "decision": "DENY", "reasons": ["fail_closed", cause],
               "obligations": [], "params_digest": self._params_digest(inp),
               "bundle": active[0].ref() if active is not None else NO_BUNDLE}
        if list(self._decision_validator.iter_errors(out)):
            out = {**out, "reasons": ["fail_closed", "invalid_decision"]}
        return self._log(inp, out, round(float(latency_ms), 3), None, "settlement", request_key=request_key,
                         wait_s=wait_s, label_limit=label_limit)

    def refuse(self, raw_input: Mapping[str, Any], *, reasons: list[str], request_key: str | None = None,
               label_limit: int | None = None) -> dict[str, Any]:
        """CR-0033 / CP27-03 (K6 section 5 "every decision is logged"): a DENY the control plane answers a run's
        request with before any policy step (its loop monitor's suspension LOOP_DETECTED, the run endpoints' refusal
        at the rejection limit) is logged like every decision (stage control_plane, counted like any DENY: it is no
        platform cause), settled under the request's key when given (an already settled request answers its settled
        DENY). Raises if the log cannot be written (nothing is answered).

        Checkpoint 28 cold review D4: a refusal NEVER answers a non-DENY. A request whose key was settled by an ALLOW,
        MODIFY, ASK or DEFER (a re-send of an answered request, after the run reached its limit, its loop suspension
        or its data-admission refusal) raises Conflict reason REQUEST_REFUSED (`decision_id` the settled one): the
        caller answers it with no decision (its own refusal status), and nothing new is logged for the key."""
        inp = copy.deepcopy(dict(raw_input)) if isinstance(raw_input, Mapping) else {}
        active = self.registry.active()
        did = settled_decision_id(request_key) if request_key is not None else new_id("pol")
        out = {"decision_id": did, "decision": "DENY", "reasons": [str(r) for r in reasons] or ["fail_closed"],
               "obligations": [], "params_digest": self._params_digest(inp),
               "bundle": active[0].ref() if active is not None else NO_BUNDLE}
        if list(self._decision_validator.iter_errors(out)):
            out = {**out, "reasons": ["fail_closed", "invalid_decision"]}
        d = self._log(inp, out, 0.0, None, "control_plane", request_key=request_key, label_limit=label_limit)
        if d.get("decision") != "DENY":
            raise Conflict(f"the request was settled as {d.get('decision')} before this refusal ({', '.join(reasons)}): "
                           f"a refusal answers no settled non-DENY", reason=REQUEST_REFUSED,
                           decision_id=d.get("decision_id"), refused=[str(r) for r in reasons])
        return d

    def derived_deny(self, raw_input: Mapping[str, Any], decision: Mapping[str, Any], reason: str) -> dict[str, Any]:
        """cp22 Fpolicy-03 (a): the DENY an ASK ends in when its approval was DENIED or EXPIRED, logged as its own
        policy.decided event (same bundle and parameters as the ASK it follows, reasons + `reason`), so that it counts
        toward the run's rejection limit and blocks a retry of the same parameters like any other DENY. Returns the
        logged decision."""
        out = {"decision_id": new_id("pol"), "decision": "DENY",
               "reasons": list(decision.get("reasons") or []) + [reason], "obligations": [],
               "params_digest": decision.get("params_digest") or self._params_digest(raw_input),
               "bundle": dict(decision.get("bundle") or NO_BUNDLE)}
        if list(self._decision_validator.iter_errors(out)):
            out = {**out, "reasons": ["fail_closed", "invalid_decision"]}
        inp = copy.deepcopy(dict(raw_input)) if isinstance(raw_input, Mapping) else {}
        return self._log(inp, out, 0.0, None, "approval")

    def recheck(self, raw_input: Mapping[str, Any], *, confinement: Confinement | None = None) -> dict[str, Any]:
        """The same pipeline WITHOUT its own log write, for guards that re-decide inside a committing transaction
        (INV-16: `policy_allow_current` at I01), where the store refuses a nested transaction. The caller's
        transition records the outcome (its event on success, a `request.rejected` event with the reasons on
        failure), so the result is still in the hash-chained log. Never use it to authorise anything else."""
        return self._evaluate(raw_input, confinement, time.perf_counter() + self.deadline_s())[1]

    def _evaluate(self, raw_input: Mapping[str, Any], confinement: Confinement | None = None,
                  deadline: float | None = None, decision_id: str | None = None,
                  ask_outcome: Callable[..., Any] | None = None) -> tuple[dict[str, Any], dict[str, Any], str]:
        return self._evaluate_audited(raw_input, confinement, deadline, decision_id, ask_outcome)[:3]

    def _evaluate_audited(self, raw_input: Mapping[str, Any], confinement: Confinement | None = None,
                          deadline: float | None = None, decision_id: str | None = None,
                          ask_outcome: Callable[..., Any] | None = None
                          ) -> tuple[dict[str, Any], dict[str, Any], str, dict[str, Any] | None]:
        """`_evaluate` plus what the decision log records beside the decision (the approval an ASK outcome came
        from: checkpoint 28 cold review, the grant that authorised a logged ALLOW is named in its record)."""
        audit: dict[str, Any] | None = None
        decision_id = decision_id or new_id("pol")
        inp = copy.deepcopy(dict(raw_input)) if isinstance(raw_input, Mapping) else {}
        bundle_ref = NO_BUNDLE
        active = self.registry.active()          # ONE snapshot per decision: it evaluates, is logged and is returned
        d, stage = self._decide(inp, confinement, active, deadline)
        if active is not None and stage not in ("invalid_input",):
            bundle_ref = active[0].ref()
        out = {"decision_id": decision_id, "decision": d["decision"], "reasons": list(d["reasons"]),
               "obligations": list(d.get("obligations", [])), "params_digest": self._params_digest(inp),
               "bundle": bundle_ref}
        try:                       # copy every payload the decision point returned; the K6 schema then decides
            for key in PAYLOAD.values():
                if key in d:
                    out[key] = copy.deepcopy(d[key])
            m = out.get("modified_action")
            if isinstance(m, dict) and isinstance(m.get("params"), dict):
                m["params_digest"] = record_digest(m["params"])
            errors = list(self._decision_validator.iter_errors(out))
        except Exception:  # noqa: BLE001 - an unrepresentable payload is an engine error: fail closed
            errors = [True]
        if not errors and out["decision"] == "ASK" and ask_outcome is not None:
            out, stage, audit = self._ask_outcome(inp, out, stage, ask_outcome)
            errors = list(self._decision_validator.iter_errors(out))
        if errors:
            out = {"decision_id": decision_id, "decision": "DENY", "reasons": ["fail_closed", "invalid_decision"],
                   "obligations": [], "params_digest": out["params_digest"], "bundle": bundle_ref}
            stage = "invalid_decision"
        elif deadline is not None and out["decision"] != "DENY" and time.perf_counter() > deadline:
            # NFR-PF-01: a decision slower than the deadline times out to deny, whichever step was slow
            out = {"decision_id": decision_id, "decision": "DENY", "reasons": ["fail_closed", "decision_deadline"],
                   "obligations": [], "params_digest": out["params_digest"], "bundle": bundle_ref}
            stage = "pdp_error"
        if stage != "ask_outcome":
            audit = None
        return inp, out, stage, audit

    @staticmethod
    def _ask_outcome(inp: Mapping[str, Any], out: dict[str, Any], stage: str,
                     lookup: Callable[..., Any]) -> tuple[dict[str, Any], str, dict[str, Any] | None]:
        """CR-0033 / CP27-03: an ASK whose approval scope has a known outcome is decided by it, in this decision: a
        grant is ALLOW (reason ask_approval_granted, the ASK's obligations kept), a refusal or expiry is DENY (reasons
        ask_approval_denied|revoked|expired and ask_approval_denied_or_expired: expiry counts as deny, FR-POL-05). No known
        outcome: the ASK. A lookup that fails raises (the caller fails closed; nothing is logged as granted). The
        lookup (PolicyEnforcementPoint.known_ask_outcome) answers GRANTED only for a grant whose binds digest equals
        the ASK's current binds digest (approvals.find_grant), so the grant this ALLOW rests on is bound to it.
        Checkpoint 28 cold review: the third element names the approval the outcome came from ({"approval_id",
        "outcome"}); the decision log records it beside the decision, so a logged ALLOW names its grant."""
        known = lookup(inp, out)
        if not known:
            return out, stage, None
        state = known[0]
        ref = {"approval_id": str(known[1]) if len(known) > 1 and known[1] is not None else None, "outcome": state}
        base = {k: v for k, v in out.items() if k not in PAYLOAD.values()}
        if state == "GRANTED":
            return {**base, "decision": "ALLOW", "reasons": list(out["reasons"]) + ["ask_approval_granted"]}, \
                "ask_outcome", ref
        if state in ("DENIED", "REVOKED", "EXPIRED"):
            return {**base, "decision": "DENY", "obligations": [],
                    "reasons": list(out["reasons"]) + [f"ask_approval_{state.lower()}",
                                                       "ask_approval_denied_or_expired"]}, "ask_outcome", ref
        return out, stage, None

    def _query_timeout(self, active: Any, deadline: float | None) -> float | None:
        """What is left of the decision's deadline for one decision-point query (never more than its own timeout)."""
        if deadline is None:
            return self.query_timeout_s
        left = deadline - time.perf_counter()
        if left <= 0:
            raise PdpError("decision deadline passed before the decision point was asked")
        own = self.query_timeout_s if self.query_timeout_s is not None else getattr(active[1], "timeout_s", None)
        return min(left, own) if isinstance(own, (int, float)) and own > 0 else left

    @staticmethod
    def _params_digest(inp: Mapping[str, Any]) -> str:
        a = inp.get("action") if isinstance(inp.get("action"), Mapping) else {}
        pd = a.get("params_digest")
        return pd if isinstance(pd, str) and re.match(r"^sha256:[0-9a-f]{64}\Z", pd) else NO_BUNDLE["digest"]

    def _decide(self, inp: dict[str, Any], confinement: Confinement | None = None,
                active: Any = None, deadline: float | None = None) -> tuple[Mapping[str, Any], str]:
        def deny(*reasons: str) -> dict[str, Any]:
            return {"decision": "DENY", "reasons": list(reasons), "obligations": []}

        if list(self._input_validator.iter_errors(inp)):
            return deny("fail_closed", "invalid_input"), "invalid_input"
        action = inp["action"]
        try:
            if record_digest(action["params"]) != action["params_digest"]:
                return deny("params_digest_mismatch"), "invalid_input"
        except Exception:  # noqa: BLE001 - params JCS cannot represent (NaN, non-string keys): refuse
            return deny("fail_closed", "invalid_input"), "invalid_input"
        run_id = inp["subject"].get("run_id")
        prior = self.prior_denials(run_id, action["type"], action["params_digest"])
        inp["history"] = {"prior_denials_same_params": prior}
        try:
            floor = deny_floor(inp, confinement)
        except Exception:  # noqa: BLE001 - the floor itself failed: fail closed
            return deny("fail_closed", "deny_floor_error"), "floor"
        if floor:
            # what the reason is about (redacted, one line), so that the agent can tell which part of its call it is
            part = " ".join(redact(getattr(floor, "matched", "")).split())[:120]
            return deny("deny_floor", str(floor), *([f"at: {part}"] if part else [])), "floor"
        if active is None:
            return deny("fail_closed", "no_verified_bundle"), "no_bundle"
        if deadline is not None and time.perf_counter() >= deadline:
            return deny("fail_closed", "decision_deadline"), "pdp_error"      # NFR-PF-01: e.g. a long history wait
        try:
            d2 = active[1].query(inp, timeout_s=self._query_timeout(active, deadline))
            if d2.get("decision") not in RANK or not d2.get("reasons"):
                raise PdpError("malformed decision")
        except PdpError as e:
            self.registry.revive()                              # FR-12-1: for the next decision; this one stays a DENY
            return deny("fail_closed", "pdp_error:" + str(e)[:80]), "pdp_error"
        d = d2
        if self.risk_hint is not None:
            try:
                d4 = self.risk_hint(inp)
            except Exception:  # noqa: BLE001 - an optional classifier failing never loosens anything
                d4 = None
            if d4 is not None and d4.get("decision") in RANK and RANK[d4["decision"]] < RANK[d2["decision"]]:
                d4 = {**d4, "reasons": ["risk_hint"] + list(d4.get("reasons", []))}
                d = worst_of(d2, d4)
        if prior > 0:
            return deny("retry_after_deny"), "history"
        if d.get("decision") == "MODIFY":
            why = self._modified_problem(inp, d.get("modified_action"), confinement, active, deadline)
            if why == "modified_action_malformed":
                return deny("fail_closed", why), "modify"
            if why:
                return deny("modified_action_refused", why), "modify"
        return d, "pdp"

    def _modified_problem(self, inp: Mapping[str, Any], m: Any, confinement: Confinement | None,
                          active: Any, deadline: float | None = None) -> str | None:
        """Review P03: a MODIFY is returned only if the modified action, as it will execute, passes everything an
        original request must pass: same action type and target (MODIFY narrows, never redirects), a valid K6 input,
        the deny floor, and the same bundle snapshot answering ALLOW for it (or MODIFY to these exact params)."""
        if not isinstance(m, Mapping) or not isinstance(m.get("params"), Mapping):
            return "modified_action_malformed"
        action = inp["action"]
        if m.get("type") != action["type"] or m.get("target") != action["target"]:
            return "modified_action_changes_type_or_target"
        try:
            params = copy.deepcopy(dict(m["params"]))
            inp2 = {**inp, "action": {"type": action["type"], "target": action["target"], "params": params,
                                      "params_digest": record_digest(params)}}
        except Exception:  # noqa: BLE001 - unrepresentable params
            return "modified_action_malformed"
        if list(self._input_validator.iter_errors(inp2)):
            return "modified_action_invalid_input"
        try:
            floor = deny_floor(inp2, confinement)
        except Exception:  # noqa: BLE001
            return "modified_action_floor_error"
        if floor:
            return "deny_floor:" + floor
        try:
            again = active[1].query(inp2, timeout_s=self._query_timeout(active, deadline))
        except PdpError:
            return "modified_action_pdp_error"
        if again.get("decision") == "ALLOW":
            return None
        if again.get("decision") == "MODIFY" and isinstance(again.get("modified_action"), Mapping) \
                and again["modified_action"].get("params") == params:
            return None
        return "modified_action_not_authorized"

    # ------------------------------------------------------------------ decision log (K6 section 5)
    def _log(self, inp: Mapping[str, Any], out: Mapping[str, Any], latency_ms: float,
             confinement: Confinement | None = None, stage: str = "unknown", *, request_key: str | None = None,
             deadline: float | None = None, started: float | None = None, audit: Mapping[str, Any] | None = None,
             wait_s: float | None = None, label_limit: int | None = None,
             release_by: float | None = None) -> dict[str, Any]:
        """Log the decision (K6 section 5) and return it. Checkpoint 28 cold review D3, the decision's deadline bounds
        its WRITE, not only its evaluation: (1) a non-DENY waits for the decision log's lock only until its deadline
        (then it is logged as DENY fail_closed decision_deadline instead); (2) inside the log transaction the deadline
        is checked after the append, the last step before COMMIT (a non-DENY past it is rolled back and logged as that
        DENY); (3) after the COMMIT returns it is checked again: a non-DENY whose commit finished after the deadline
        is in the log but is NOT answered (Unavailable: the caller answers nothing, its runtime fails closed).
        Checkpoint 29 (CP27-03 R2): (3) is durable. A settled request's non-DENY is answered only once RELEASED in a
        second transaction before its deadline (`_finalize`); otherwise it is superseded by the request's logged DENY
        fail_closed decision_deadline, which every later access answers (module docstring); a decision without a
        request key whose COMMIT ended late is superseded the same way (`_supersede_late`). `started`: the decision's
        start; the logged latency_ms is measured through the append (evaluation, lock waits, BEGIN), the commit itself
        by (3) (a superseding DENY logs the whole latency). `wait_s` (a settlement): the bound on the wait for the lock,
        else Unavailable. Checkpoint 30 (CP27-03 R2a): `release_by` (a `time.perf_counter()` instant, default the deadline):
        the persisted bound a settled request's non-DENY is released under (the decision deadline plus ANSWER_GRACE_S,
        from `decide`); the record's own COMMIT is still bounded by `deadline`."""
        subj = inp.get("subject") if isinstance(inp.get("subject"), Mapping) else {}
        proj = inp.get("project") if isinstance(inp.get("project"), Mapping) else {}
        action = inp.get("action") if isinstance(inp.get("action"), Mapping) else {}
        project_id = proj.get("id") if isinstance(proj.get("id"), str) else None
        try:
            input_digest = record_digest(inp)
        except Exception:  # noqa: BLE001 - unrepresentable input: digest of its redacted text form
            input_digest = record_digest({"unrepresentable": repr(inp)[:4096]})
        payload = {"decision_id": out["decision_id"], "input_digest": input_digest, "decision": out["decision"],
                   "reasons": out["reasons"], "bundle_digest": out["bundle"]["digest"],
                   "bundle_version": out["bundle"]["version"], "latency_ms": latency_ms,
                   "ts": _ts(self.clock()), "action_type": str(action.get("type", "")),
                   "params_digest": out["params_digest"], "run_id": subj.get("run_id"),
                   "input_redacted": redact(inp) if out["reasons"][-1:] != ["invalid_input"] else {"invalid": True}}
        payload["enforcement"] = enforcement(stage)    # CP18-03: which mandatory step actually decided, as observed
        if confinement is not None:                    # the trusted roots the floor used, so the decision is auditable
            payload["confinement"] = {"workspace_root": confinement.workspace_root,
                                      "outputs_root": confinement.outputs_root,
                                      **({"run_profile": confinement.run_profile} if confinement.run_profile else {})}
        if audit:                                      # the approval an ASK outcome came from (its grant, its refusal)
            payload["ask_approval"] = dict(audit)
        if project_id is None or not re.match(r"^prj_", project_id):
            raise Unavailable("decision has no valid project id: refused without logging (nothing may execute)",
                              decision=out["decision"])
        kind = subj.get("kind") if subj.get("kind") in ("human", "agent_role", "service") else "service"
        actor = {"id": str(subj.get("principal") or "unknown"), "kind": kind}
        draft = EventDraft(project_id=project_id, type="policy.decided", subject_type="policy_decision",
                           subject_id=out["decision_id"], actor=actor, payload=payload,
                           correlation_id=subj.get("run_id"), idempotency_key=request_key or out["decision_id"])
        if not self._acquire(out, deadline, wait_s):
            if wait_s is not None:
                raise Unavailable("the decision log is busy beyond the settlement's bound: nothing is answered "
                                  "(the runtime fails closed)", decision_id=out["decision_id"])
            # (1) the non-DENY could not reach its log before its deadline: it times out to deny (NFR-PF-01)
            out = {"decision_id": out["decision_id"], "decision": "DENY", "reasons": ["fail_closed", "decision_deadline"],
                   "obligations": [], "params_digest": out["params_digest"], "bundle": out["bundle"]}
            payload = {**payload, "decision": "DENY", "reasons": out["reasons"],
                       "enforcement": enforcement("pdp_error")}
            payload.pop("ask_approval", None)
            draft = replace(draft, payload=payload)
            self._lock.acquire()
        try:
            try:
                try:
                    ev, out, payload, settled = self._write(draft, out, payload, request_key, deadline, started,
                                                            label_limit=label_limit)
                except _PastDeadline:
                    # checkpoint 28 (CP27-03): the non-DENY reached the deadline inside its own log transaction (a slow
                    # write, a lock wait): that transaction is rolled back and THIS is the decision, logged instead
                    out = {"decision_id": out["decision_id"], "decision": "DENY",
                           "reasons": ["fail_closed", "decision_deadline"], "obligations": [],
                           "params_digest": out["params_digest"], "bundle": out["bundle"]}
                    payload = {**payload, "decision": "DENY", "reasons": out["reasons"],
                               "enforcement": enforcement("pdp_error")}
                    payload.pop("ask_approval", None)
                    draft = replace(draft, payload=payload)
                    ev, out, payload, settled = self._write(draft, out, payload, request_key, None, started,
                                                            label_limit=label_limit)
            except ValidationError:
                raise
            except Exception as e:  # noqa: BLE001 - log unavailable: the caller must not execute
                if isinstance(e, Conflict) and e.extensions.get("reason") in ("IDEMPOTENCY_KEY_REUSED",
                                                                              REQUEST_REFUSED):
                    raise                              # checkpoint 28: settled for another request / run stopped (D4)
                if isinstance(e, DuplicateEvent) and request_key is not None:
                    # another writer settled this request between our read and our append: its outcome is the answer
                    return self._resolve_locked(request_key, out["params_digest"], payload["action_type"] or None)
                if request_key is not None and deadline is not None and out["decision"] != "DENY":
                    # checkpoint 29: the write failed, but its COMMIT may have landed (a lost acknowledgement): our
                    # record, found and still inside its deadline, is released and answered; otherwise nothing is
                    landed = self._release_landed(request_key, out, payload,
                                                  deadline if release_by is None else release_by, started)
                    if landed is not None:
                        return landed
                raise Unavailable(f"decision log write failed: {e}") from e
            if settled is not None:                    # the request was settled already: nothing was written
                return settled
            if (request_key is not None and out["decision"] != "DENY"
                    and payload.get("decision_id") == settled_decision_id(request_key)):
                # checkpoint 29 (CP27-03 R2): the request's non-DENY record is in the log; it becomes the request's
                # decision only by its release before the deadline, else it is superseded (never answered)
                return self._finalize(ev, out, payload, request_key, deadline if release_by is None else release_by,
                                      started)
            if deadline is not None and out["decision"] != "DENY" and time.perf_counter() > deadline:
                # (3) its COMMIT finished after the deadline: logged, never answered (NFR-PF-01); checkpoint 29: and
                # durably superseded by a platform DENY, so the index and the audit never see it as an ALLOW
                self._seq = max(self._seq, ev.seq)
                self._supersede_late(ev, started)
                _LOG.error("decision %s (%s) committed after its deadline: not answered", out["decision_id"],
                           out["decision"])
                raise Unavailable("the decision's log commit finished after its deadline: it is not answered (the "
                                  "runtime fails closed; NFR-PF-01)", decision_id=out["decision_id"])
            # CR-0033: written by this engine in this call; a later fold (restart, another engine) re-checks the record
            self._note(payload, ev.seq, platform=platform_cause(payload) is not None)
            self._seq = max(self._seq, ev.seq)
        finally:
            self._lock.release()
        return out

    def _finalize(self, ev: Any, out: Mapping[str, Any], payload: Mapping[str, Any], request_key: str,
                  deadline: float | None, started: float | None) -> dict[str, Any]:
        """Checkpoint 29 (CP27-03 R2): the writer's own non-DENY record `ev` of the request `request_key` is committed.
        In a second transaction (caller holds self._lock): its release, written only if the deadline has not passed
        at the last step before that transaction's COMMIT and nothing superseded it, makes it the request's decision
        (returned); otherwise the request's superseding DENY is written (or was) and NOTHING is answered
        (Unavailable: the runtime fails closed). A failure of that transaction answers nothing either; the record then
        has no release, so the request's next access supersedes it (crash between: fail closed).

        Checkpoint 30 (CP27-03 R2a): `deadline` is the release's bound (`release_by`: the decision deadline plus
        ANSWER_GRACE_S), persisted in the release fact and checked STRICTLY by the writer before and after the
        release COMMIT exactly as by every reader (`_release_state`), so a release this writer answers is one any
        reader observing it at the same instant would answer too. Trusted clock: the writer checks its own monotonic
        clock (`time.perf_counter`) and persists the same instant as wall-clock seconds (`_wall`); a reader in
        another process compares its wall clock (`time.time`, read after the release row) with it. Assumed: every
        process sharing the store reads one host's wall clock, which is not stepped by more than CLASSIFY_AFTER_S
        while a request is open (NTP slew only); a clock stepped backwards past that could let a reader take a late
        release for a timely one (named residual: single-host SQLite deployment, the frozen K1 / C04 design)."""
        try:
            fev, _, fpayload, settled = self._write(None, out, dict(payload), request_key, None, started,
                                                    release=(int(ev.seq), deadline))
        except Exception as e:  # noqa: BLE001 - neither released nor superseded now: nothing is answered
            _LOG.error("decision %s (%s): its release could not be written (%s): not answered", out["decision_id"],
                       out["decision"], e)
            raise Unavailable("the decision could not be released: it is not answered (the runtime fails closed; "
                              "its request's next access supersedes it)", decision_id=out["decision_id"]) from e
        self._pending.pop(str(out["decision_id"]), None)  # folded below (released) or superseded: not pending
        if settled is _RELEASED:
            if deadline is not None and time.perf_counter() > deadline:
                # cold review P1-2 (checkpoint 28 D3 check (3), restored for a settled request): the release's own
                # COMMIT ended after the deadline: superseded now (a supersession outranks a release), not answered
                self._supersede_late_release(ev, out, payload, request_key, started)
                raise Unavailable("the decision's release committed after its deadline: it is superseded by its "
                                  "request's DENY fail_closed decision_deadline and not answered (the runtime fails "
                                  "closed; NFR-PF-01)", decision_id=out["decision_id"])
            self._note(payload, ev.seq)
            if deadline is not None:                   # checkpoint 30: re-classified once its bound has passed
                self._unconfirmed[str(out["decision_id"])] = (ev, _wall(deadline))
            return dict(out)
        if settled is None:                            # the superseding DENY was written now
            self._note(fpayload, fev.seq, platform=platform_cause(fpayload) is not None)
            self._seq = max(self._seq, fev.seq)
        _LOG.error("decision %s (%s) was not final by its deadline: superseded by its request's DENY fail_closed "
                   "decision_deadline, not answered", out["decision_id"], out["decision"])
        raise Unavailable("the decision's log commit finished after its deadline (or its release did): it is "
                          "superseded by its request's DENY fail_closed decision_deadline and not answered (the "
                          "runtime fails closed; NFR-PF-01)", decision_id=out["decision_id"])

    def _supersede_late_release(self, ev: Any, out: Mapping[str, Any], payload: Mapping[str, Any], request_key: str,
                                started: float | None) -> None:
        """Cold review P1-2: the request's record `ev` was released by a transaction whose COMMIT ended after the
        deadline: write the request's superseding DENY (cause `late_release`; caller holds self._lock). Its failure
        leaves the late release in the log (named residual: no B2 reader answers it past its bound deadline).
        Checkpoint 30: the writer's clock past the bound says only that IT cannot tell; a release already cited by a
        delivery record (another process observed it inside its bound and answered it) was timely and is kept as the
        request's decision (nothing is answered here). Checkpoint 30 (R2a): a writer that dies before this point leaves
        the release unconfirmed: no reader answers it, no index counts it, and it is superseded once it can no longer
        be delivered (`_resolve_due`)."""
        try:
            with self.store.read() as u:
                if self.delivered(u, request_key, ev.payload):
                    _LOG.warning("decision %s: its release committed after this writer's bound check but was "
                                 "delivered in time by another reader: kept", out["decision_id"])
                    return
        except Exception:  # noqa: BLE001 - unknown: supersede (fail closed)
            pass
        try:
            fev, _, fpayload, settled = self._write(None, out, dict(payload), request_key, None, started,
                                                    supersede_cause="late_release")
        except Exception as e:  # noqa: BLE001
            _LOG.error("decision %s: its release committed late and could not be superseded (%s)",
                       out["decision_id"], e)
            return
        if settled is None:
            self._note(fpayload, fev.seq, platform=platform_cause(fpayload) is not None)
            self._seq = max(self._seq, fev.seq)
        _LOG.error("decision %s (%s): its release committed after its deadline: superseded, not answered",
                   out["decision_id"], out["decision"])

    def _release_landed(self, request_key: str, out: Mapping[str, Any], payload: Mapping[str, Any],
                        deadline: float, started: float | None) -> dict[str, Any] | None:
        """Checkpoint 29: after a failed decision-log write of the request's non-DENY (caller holds self._lock): when
        its record landed anyway (the same decision digest) and the deadline has not passed at the last step before
        the release's COMMIT, the record is released and answered (the decision as logged); otherwise None (nothing is
        answered; a record that landed is superseded by the request's next access). Never raises."""
        try:
            digest = record_digest(out)
            ev, _, _, settled = self._write(None, out, dict(payload), request_key, None, started,
                                            release=(None, deadline, digest))
        except Exception:  # noqa: BLE001 - not in the log, or the log is down: nothing is answered
            return None
        if settled is None:                            # it landed too late: superseded now
            self._note(ev.payload, ev.seq, platform=platform_cause(ev.payload) is not None)
            self._seq = max(self._seq, ev.seq)
        if settled is not _RELEASED:
            return None
        self._pending.pop(str(ev.payload.get("decision_id")), None)
        if time.perf_counter() > deadline:             # cold review P1-2: the release itself committed late
            self._supersede_late_release(ev, out, payload, request_key, started)
            return None
        self._note(ev.payload, ev.seq)
        self._unconfirmed[str(ev.payload.get("decision_id"))] = (ev, _wall(deadline))
        return self._settled(ev.payload, out["params_digest"], payload.get("action_type"))

    def _supersede_late(self, ev: Any, started: float | None) -> None:
        """Checkpoint 29: a decision WITHOUT a request key whose COMMIT ended after its deadline (never answered) is
        superseded by its logged platform DENY (keyed by its decision id; caller holds self._lock), so that the run's
        index and the audit see what the caller got (no decision), not an ALLOW. Best effort: it cannot be replayed (no
        request key), so a failure here leaves only the unanswered record (logged as an error)."""
        try:
            fev, _, fpayload, settled = self._write(None, {"decision_id": "", "decision": "DENY", "params_digest": ""},
                                                    {"action_type": "", "run_id": None}, None, None, started,
                                                    supersede=ev)
        except Exception as e:  # noqa: BLE001
            _LOG.error("decision %s committed after its deadline could not be superseded: %s",
                       ev.payload.get("decision_id"), e)
            return
        if settled is None:
            self._note(fpayload, fev.seq, platform=platform_cause(fpayload) is not None)
            self._seq = max(self._seq, fev.seq)

    def _resolve(self, request_key: str, params_digest: str, action_type: str | None) -> dict[str, Any]:
        """Checkpoint 29: the outcome of a settled request whose non-DENY record is not released (see `_resolve_locked`)."""
        with self._lock:
            return self._resolve_locked(request_key, params_digest, action_type)

    def _resolve_locked(self, request_key: str, params_digest: str, action_type: str | None) -> dict[str, Any]:
        """Checkpoint 29: the request's authoritative outcome, from the log, in a write transaction (caller holds
        self._lock): its DENY or released record as settled, else its superseding DENY (written now if missing)."""
        try:
            ev, _, payload, settled = self._write(
                None, {"decision_id": settled_decision_id(request_key), "decision": "DENY",
                       "params_digest": params_digest}, {"action_type": action_type or None, "run_id": None},
                request_key, None)
        except ValidationError:
            raise
        except Exception as e:  # noqa: BLE001
            if isinstance(e, Conflict) and e.extensions.get("reason") in ("IDEMPOTENCY_KEY_REUSED", REQUEST_REFUSED):
                raise
            raise Unavailable(f"decision log write failed: {e}") from e
        if settled is not None:
            return settled
        self._note(payload, ev.seq, platform=platform_cause(payload) is not None)
        self._seq = max(self._seq, ev.seq)
        sup = payload.get("supersedes") if isinstance(payload.get("supersedes"), Mapping) else None
        if sup is not None:                            # logged once: only the writer of the superseding DENY gets here
            _LOG.error("decision %s (%s) of request %s superseded by its DENY fail_closed decision_deadline (cause %s)",
                       sup.get("decision_id"), sup.get("decision"), request_key, sup.get("cause"))
        return self._settled(payload, params_digest, action_type)

    def _acquire(self, out: Mapping[str, Any], deadline: float | None, wait_s: float | None) -> bool:
        """The decision log's lock, waited for at most until `deadline` (a non-DENY with a deadline) or `wait_s` (a
        settlement); otherwise without bound (a DENY: it never grants, its record is what matters)."""
        if wait_s is not None:
            return self._lock.acquire(timeout=max(0.0, float(wait_s)))
        if deadline is not None and out.get("decision") != "DENY":
            return self._lock.acquire(timeout=max(0.0, deadline - time.perf_counter()))
        return self._lock.acquire()

    def _stop_of(self, view: Any, run_id: Any) -> str | None:
        """Checkpoint 28 cold review D4: why the run is stopped now (the composed run admission barrier over `view`),
        or None (not stopped, no run, no barrier). Caller holds self._lock with the log folded in."""
        adm = self.run_admission
        if adm is None or not isinstance(run_id, str) or not run_id:
            return None
        return adm.refusal(view, run_id, denials=self.run_denials(run_id),
                           platform=self.run_platform_denials(run_id))

    def _catch_up_now(self) -> None:
        """Fold the durable log into the index (caller holds self._lock)."""
        with self.store.read() as u:
            self._catch_up(u)

    def _write(self, draft: EventDraft | None, out: Mapping[str, Any], payload: dict, request_key: str | None,
               deadline: float | None, started: float | None = None, *, release: tuple[Any, ...] | None = None,
               supersede: Any = None, label_limit: int | None = None, supersede_cause: str | None = None
               ) -> tuple[Any, Mapping[str, Any], dict, dict | None]:
        """`_log_write`, with its fallback when the run's stop record cannot be written."""
        more = {"release": release, "supersede": supersede, "supersede_cause": supersede_cause}
        try:
            return self._log_write(draft, out, payload, request_key=request_key, deadline=deadline, started=started,
                                   label_limit=label_limit, **more)
        except Unavailable as e:
            if not e.extensions.get("stop_record_unwritten"):
                raise
            # checkpoint 27 cold review (fail closed): the run's stop record could not be written. The decision
            # is logged WITHOUT it (the whole first transaction rolled back): a DENY still counts, so the run's
            # logged denials reach its limit and every later decision of the run is refused by that count (a
            # logged DENY, rejection_limit_reached), never an ALLOW because the limit-reaching DENY was lost
            _LOG.error("decision %s: %s; logged without the stop record (the run stays stopped by its "
                       "denial count)", out["decision_id"], e.detail)
            return self._log_write(draft, out, payload, stop_records=False, request_key=request_key,
                                   deadline=deadline, started=started, label_limit=label_limit, **more)

    def _settled(self, logged: Mapping[str, Any], params_digest: str, action_type: str | None, *,
                 stopped: str | None = None, expired: str | None = None) -> dict[str, Any]:
        """Checkpoint 28 (CP27-03): the K6 decision a settled request was answered with, rebuilt from its log record
        and checked against the digest logged with it (a payload the log keeps redacted cannot be replayed: refused,
        nothing is answered). The same key for other parameters is not this request (Conflict). Checkpoint 30 (R2a):
        `expired` (why its release's persisted bound has passed): a non-DENY is not answered (Conflict REQUEST_REFUSED;
        the log keeps it as it is: history, never authority)."""
        logged = thaw(logged)
        if logged.get("params_digest") != params_digest or (action_type is not None
                                                            and logged.get("action_type") != action_type):
            raise Conflict("the request's key was settled for other parameters", reason="IDEMPOTENCY_KEY_REUSED",
                           decision_id=logged.get("decision_id"))
        rec = logged.get("settlement") if isinstance(logged.get("settlement"), Mapping) else {}
        out = {"decision_id": logged.get("decision_id"), "decision": logged.get("decision"),
               "reasons": list(logged.get("reasons") or []), "params_digest": logged.get("params_digest"),
               "bundle": {"version": logged.get("bundle_version"), "digest": logged.get("bundle_digest")}}
        if "obligations" in rec:
            out["obligations"] = list(rec["obligations"])
        out.update(rec.get("payload") or {})
        if rec.get("decision_digest") != record_digest(out):
            raise Unavailable("the settled decision cannot be replayed exactly from the decision log (fail closed)",
                              decision_id=out["decision_id"])
        if out.get("decision") != "DENY":
            # checkpoint 29: callers pass a non-DENY only when it is RELEASED (never one superseded or unreleased)
            if stopped is not None:                            # cold review D4: the run is stopped now
                raise Conflict(f"the request was settled as {out['decision']} but its run is stopped ({stopped}): "
                               f"no settled non-DENY is answered for it", reason=REQUEST_REFUSED,
                               decision_id=out["decision_id"])
            if expired is not None:                            # checkpoint 30: past its persisted bound
                raise Conflict(f"the request was settled as {out['decision']} but {expired}", reason=REQUEST_REFUSED,
                               decision_id=out["decision_id"])
        return out

    def _prior_outcome(self, uow: Any, prior: Any, request_key: str, params_digest: str, action_type: str | None,
                       release: tuple[Any, ...] | None, *, ignore_release: bool = False) -> Any:
        """Checkpoint 29: the outcome of the request `request_key` whose record `prior` is in the log, in the caller's
        write transaction: (event, the decision to answer) for its DENY, its superseding DENY (which outranks any
        release) or its released record; _RELEASED when this call releases the writer's own record (`release`, still
        inside its deadline: the release row is the last write before COMMIT); None when it must be superseded.
        `ignore_release` (cold review P1-2): the record's release committed after its deadline: it is superseded
        whether or not its release row is there. The release row binds the request's absolute deadline.
        Checkpoint 30 (CP27-03 R2a): strictly. A release observed in this transaction inside its persisted bound (LIVE)
        is answered; past it, delivered (FINAL) or not yet classified (OPEN), the request is answered with no decision
        (Conflict REQUEST_REFUSED from `_settled`; nothing is written); DUE (no delivery record, no longer deliverable)
        returns None: superseded now (cause `unconfirmed_release`). Was: any structurally valid release was answered
        whenever met. The writer's own `release` is written only while `time.perf_counter()` <= its bound."""
        p = prior.payload
        if p.get("decision") == "DENY":
            return prior, self._settled(p, params_digest, action_type)
        sup = uow.events.find(superseding_decision_id(request_key), request_key)
        if sup is not None:
            return sup, self._settled(sup.payload, params_digest, action_type)
        state = None if ignore_release else self._release_state(uow, prior)[0]
        if state == LIVE:
            stopped = self._stop_of(ReadView(uow), p.get("run_id"))
            return prior, self._settled(p, params_digest, action_type, stopped=stopped)
        if state in (FINAL, OPEN):
            return prior, self._settled(p, params_digest, action_type, expired=_past_bound(state))
        st = p.get("settlement") if isinstance(p.get("settlement"), Mapping) else {}
        if release is not None and settled_key(p) == request_key \
                and (release[0] is None or int(prior.seq) == int(release[0])) \
                and (len(release) < 3 or st.get("decision_digest") == release[2]) \
                and (release[1] is None or time.perf_counter() <= release[1]):
            fact = release_fact(prior, deadline_at=_wall(release[1]))
            uow.idempotency.put(RELEASE_SCOPE, fact["decision_id"], record_digest(fact), fact)
            return _RELEASED
        return None

    def _superseding(self, prior: Any, key: str, *, keyed: bool, cause: str
                     ) -> tuple[EventDraft, dict[str, Any], dict[str, Any]]:
        """Checkpoint 29: the DENY fail_closed decision_deadline (stage pdp_error: a CR-0033 platform DENY) that
        supersedes the non-DENY record `prior`: its own decision id derived from `key` (the request key, or the
        superseded decision's id), the superseded record's input, parameters, bundle and run, and `supersedes` naming
        that record (decision id, decision, seq, event hash) and why (`late`: its writer saw the deadline pass;
        `unreleased`: found without a release, its writer did not finish; `late_release`: its release committed after
        its bound; checkpoint 30 `unconfirmed_release`: released, but neither observed inside its bound nor delivered
        by the time no endpoint could deliver it). The caller's transaction adds the
        settlement (`keyed`: under the request key) and the full latency (its writer)."""
        p = thaw(prior.payload)
        sid = superseding_decision_id(key)
        bundle = {"version": str(p.get("bundle_version")), "digest": str(p.get("bundle_digest"))}
        out = {"decision_id": sid, "decision": "DENY", "reasons": list(DEADLINE_REASONS), "obligations": [],
               "params_digest": p.get("params_digest"), "bundle": bundle}
        payload = {"decision_id": sid, "input_digest": p.get("input_digest"), "decision": "DENY",
                   "reasons": out["reasons"], "bundle_digest": bundle["digest"], "bundle_version": bundle["version"],
                   "latency_ms": p.get("latency_ms", 0.0), "ts": _ts(self.clock()),
                   "action_type": str(p.get("action_type", "")), "params_digest": p.get("params_digest"),
                   "run_id": p.get("run_id"), "input_redacted": p.get("input_redacted", {}),
                   "enforcement": enforcement("pdp_error"),
                   "supersedes": {"decision_id": p.get("decision_id"), "decision": p.get("decision"),
                                  "seq": int(prior.seq), "event_hash": str(prior.envelope["hash"]), "cause": cause,
                                  "keyed": bool(keyed)}}
        if "confinement" in p:
            payload["confinement"] = p["confinement"]
        env_actor = prior.envelope.get("actor")
        actor = thaw(env_actor) if isinstance(env_actor, Mapping) else {}
        actor = {"id": str(actor.get("id") or "unknown"),
                 "kind": actor.get("kind") if actor.get("kind") in ("human", "agent_role", "service") else "service"}
        draft = EventDraft(project_id=prior.project_id, type="policy.decided", subject_type="policy_decision",
                           subject_id=sid, actor=actor, payload=payload, correlation_id=p.get("run_id"),
                           idempotency_key=key)
        return draft, out, payload

    def _limit_label_due(self, run_id: Any, out: Mapping[str, Any], payload: Mapping[str, Any],
                         request_key: str | None, limit: int) -> bool:
        """Checkpoint 29 (CP27-03 R3): whether the DENY about to be logged is a counted DENY that is the run's `limit`-th
        counted DENY or later (the index is caught up in the caller's log transaction) and does not carry the label yet.
        A CR-0033 platform fail-closed DENY (judged on the record as it will be written) is not counted: never."""
        if not isinstance(run_id, str) or not run_id or out.get("decision") != "DENY" \
                or REJECTION_LIMIT_REACHED in out.get("reasons", ()):
            return False
        record = {**payload, "settlement": {"request_key": request_key}} if request_key is not None else payload
        if platform_cause(record) is not None:
            return False
        return self.run_denials(run_id) + 1 >= int(limit)

    @staticmethod
    def _settlement(request_key: str, out: Mapping[str, Any]) -> dict[str, Any]:
        """What the log keeps of a settled decision so that it can be replayed exactly: its key, its obligations, its
        K6 payload (redacted like the input) and the digest of the decision as answered."""
        rec: dict[str, Any] = {"request_key": request_key, "decision_digest": record_digest(out)}
        if "obligations" in out:
            rec["obligations"] = list(out["obligations"])
        extra = {k: out[k] for k in PAYLOAD.values() if k in out}
        if extra:
            rec["payload"] = redact(extra)
        return rec

    def _log_write(self, draft: EventDraft | None, out: Mapping[str, Any], payload: dict, *,
                   stop_records: bool = True, request_key: str | None = None,
                   deadline: float | None = None, started: float | None = None,
                   release: tuple[Any, ...] | None = None, supersede: Any = None, label_limit: int | None = None,
                   supersede_cause: str | None = None) -> tuple[Any, Mapping[str, Any], dict, dict | None]:
        """One decision-log transaction (under ``self._lock``): (the appended event, the decision, its payload, None),
        or (the settling event, its decision, its payload, that decision) when the request ``request_key`` was
        settled already (nothing is written). ``stop_records=False``: the run admission barrier still decides (a
        stopped run gets a DENY) but writes no stop record (the fallback of ``_log`` when that record cannot be
        written). ``deadline``: a non-DENY still in this transaction after it raises _PastDeadline (rolled back).

        Checkpoint 29 (CP27-03 R2): a settled request whose non-DENY record is neither released nor superseded is
        superseded in THIS transaction (its DENY fail_closed decision_deadline is what is appended and returned), except
        that ``release`` = (the writer's own record's seq, its deadline) releases that record when the deadline has not
        passed at this last step before COMMIT (returns the marker _RELEASED). ``supersede`` (an event): supersede that
        decision without a request key (its COMMIT ended late). ``draft`` None: nothing of the caller's to append.

        ``label_limit`` (checkpoint 29, CP27-03 R3): a counted DENY that brings the run's counted DENYs (this one included,
        as of this transaction) to ``label_limit`` or past it gets REJECTION_LIMIT_REACHED as its last reason HERE, before
        the append and the settlement digest; a CR-0033 platform fail-closed DENY never does (a third reason would make
        it a counted DENY)."""
        kw = {} if stop_records else {"write_stop": False}
        with self.store.transaction() as uow:
            # cp22 Fpolicy-03 (b): a DENY of these exact parameters for this run that another writer logged
            # after this decision was evaluated still refuses it (decided again in the log's transaction)
            self._catch_up(uow)
            if supersede is not None:                # checkpoint 29: a late decision without a request key
                key = str(supersede.payload.get("decision_id"))
                existing = uow.events.find(superseding_decision_id(key), key)
                if existing is not None:
                    return existing, out, payload, thaw(existing.payload)
                draft, out, payload = self._superseding(supersede, key, keyed=False, cause="late")
            elif request_key is not None:            # checkpoint 28: settled first by another writer -> that decision
                prior = uow.events.find(settled_decision_id(request_key), request_key)
                if prior is not None:
                    got = self._prior_outcome(uow, prior, request_key, out["params_digest"], payload["action_type"],
                                              release, ignore_release=supersede_cause is not None)
                    if got is _RELEASED:
                        return prior, out, payload, _RELEASED
                    if got is not None:
                        return got[0], out, payload, got[1]
                    # checkpoint 29: neither released nor superseded (late, or its writer died): superseded now
                    draft, out, payload = self._superseding(
                        prior, request_key, keyed=True,
                        cause=supersede_cause or ("late" if release is not None else (
                            "unconfirmed_release" if self._release_state(uow, prior)[0] == DUE else "unreleased")))
            if draft is None:
                raise Unavailable("the request's decision record is not in the log (nothing is answered)")
            run_id = payload["run_id"]
            if (run_id and out["decision"] != "DENY"
                    and self.prior_denials(run_id, payload["action_type"], payload["params_digest"]) > 0):
                out = {"decision_id": out["decision_id"], "decision": "DENY", "reasons": ["retry_after_deny"],
                       "obligations": [], "params_digest": out["params_digest"], "bundle": out["bundle"]}
                payload = {**payload, "decision": "DENY", "reasons": out["reasons"],
                           "enforcement": enforcement("history")}
                draft = replace(draft, payload=payload)
            adm = self.run_admission if isinstance(run_id, str) and run_id else None
            # checkpoint 27 (CP26-03, FR-POL-08): the run admission barrier, decided in THIS transaction: a
            # stopped run (its stop flag, its limit binding refused, its denials at its limit; CR-0033: its
            # consecutive platform DENYs at PLATFORM_DENIAL_LIMIT) gets no ALLOW, MODIFY, ASK or DEFER logged, so no
            # path that executes only on a logged decision can act for it
            denials = self.run_denials(run_id) if adm else 0
            platform = self.run_platform_denials(run_id) if adm else 0
            stop = adm.in_decision_log(uow, run_id, denials=denials, platform=platform, **kw) if adm else None
            if stop and out["decision"] != "DENY":
                out = {"decision_id": out["decision_id"], "decision": "DENY",
                       "reasons": ["rejection_limit_reached"], "obligations": [],
                       "params_digest": out["params_digest"], "bundle": out["bundle"]}
                payload = {**payload, "decision": "DENY", "reasons": out["reasons"],
                           "enforcement": enforcement("history")}
                draft = replace(draft, payload=payload)
            if label_limit is not None and self._limit_label_due(run_id, out, payload, request_key, label_limit):
                out = {**out, "reasons": list(out["reasons"]) + [REJECTION_LIMIT_REACHED]}
                payload = {**payload, "reasons": out["reasons"]}
                draft = replace(draft, payload=payload)
            if request_key is not None:
                payload = {**payload, "settlement": self._settlement(request_key, out)}
            if started is not None:                  # cold review D3: through the lock waits and BEGIN, to the append
                payload = {**payload, "latency_ms": round((time.perf_counter() - started) * 1000, 3)}
            draft = replace(draft, payload=payload)
            ev = uow.events.append(draft)
            if adm is not None and payload["decision"] == "DENY" and stop_records:
                # the DENY that reaches the run's limit and the run's stop flag commit together, or (the stop record
                # unwritable: _log's fallback) the DENY alone, whose count keeps the run stopped. CR-0033: a platform
                # fail-closed DENY (written here by this engine) is not counted but continues the run's consecutive
                # platform DENYs; at PLATFORM_DENIAL_LIMIT the stop flag is written with it
                if platform_cause(payload) is not None:
                    streak = self._streak.get(run_id, 0) + 1
                    adm.after_denial(uow, run_id, denials=denials, platform=max(platform, streak),
                                     decision_id=out["decision_id"])
                else:
                    adm.after_denial(uow, run_id, denials=denials + 1, platform=platform,
                                     decision_id=out["decision_id"])
            if deadline is not None and payload["decision"] != "DENY" and time.perf_counter() > deadline:
                # checkpoint 28 (CP27-03): the last step before COMMIT. A non-DENY that is not final by its deadline
                # is never committed (NFR-PF-01 "slower decisions time out to deny", the log write included)
                raise _PastDeadline()
        return ev, out, payload, None
