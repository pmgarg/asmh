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

Checkpoint 28 (CP27-03), settlement of a request: a caller that names its request (`request_key`, e.g. the B2 run
endpoint's `b2:<run>:permission:<idempotency key>`) and its deadline gets ONE durable decision for it: the decision id is
derived from the key (`settled_decision_id`), the log record carries the key as its idempotency key, and whoever writes
first for the key (this evaluation, or `settle_fail_closed`: the caller's own DENY fail_closed with its platform cause
when its window passed or the decision failed) settles it. Every later evaluation or settlement of the key logs
nothing and returns the settled decision (replayed from the log, digest-checked), so a late decision can neither grant
nor disagree with it; the same key with other parameters is a Conflict (IDEMPOTENCY_KEY_REUSED).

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
                           new_id, record_digest, thaw)
from asmh.policy.bundle import PolicyBundleRegistry
from asmh.policy.floor import Confinement, deny_floor
from asmh.policy.pdp import PdpError
from asmh.security.api import telemetry_redact

_LOG = logging.getLogger(__name__)
RANK = {"DENY": 0, "ASK": 1, "DEFER": 2, "MODIFY": 3, "ALLOW": 4}
PAYLOAD = {"MODIFY": "modified_action", "ASK": "ask", "DEFER": "defer"}
NO_BUNDLE = {"version": "none", "digest": "sha256:" + "0" * 64}
DEFAULT_DEADLINE_S = 0.250        # NFR-PF-01: decisions slower than the p99 bound time out to deny


STAGES = ("invalid_input", "floor", "no_bundle", "pdp_error", "pdp", "history", "modify", "invalid_decision",
          "approval", "settlement")


def enforcement(stage: str) -> dict[str, Any]:
    """What a logged decision shows about the mandatory pipeline that produced it (re-review CP18-03: controls are
    derived from these committed records, never copied from a registered configuration). `deny_floor` is `passed`
    when the deny floor ran and let the request through to the decision point, `denied` when the floor (or its
    failure) decided, `not_reached` when the input was refused before the floor. `pdp` is `true` when the signed
    bundle's decision point answered (the logged bundle digest names that bundle). `settlement`: a DENY fail_closed
    the caller settled its request with (checkpoint 28): no step of the pipeline decided it."""
    if stage not in STAGES:
        stage = "unknown"
    floor = {"invalid_input": "not_reached", "floor": "denied", "unknown": "unknown",
             "settlement": "not_reached"}.get(stage, "passed")
    return {"stage": stage, "deny_floor": floor,
            "pdp": stage in ("pdp", "history", "modify", "invalid_decision", "approval")}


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

    @classmethod
    def of(cls, payload: Mapping[str, Any], seq: int) -> "RunDecision":
        inp = payload.get("input_redacted") if isinstance(payload.get("input_redacted"), Mapping) else {}
        action = inp.get("action") if isinstance(inp.get("action"), Mapping) else {}
        target = action.get("target") if isinstance(action.get("target"), str) else None
        enf = payload.get("enforcement") if isinstance(payload.get("enforcement"), Mapping) else {}
        return cls(int(seq), str(payload.get("decision_id", "")), str(payload.get("decision", "")),
                   str(payload.get("action_type", "")), target, str(payload.get("params_digest", "")),
                   str(payload.get("bundle_digest", "")), tuple(str(r) for r in payload.get("reasons") or ()),
                   str(enf.get("stage", "unknown")))


def settled_decision_id(request_key: str) -> str:
    """Checkpoint 28 (CP27-03): the one decision id of a settled request, derived from its key alone (whoever settles
    the request, and whenever, names the same decision)."""
    h = hashlib.sha256(("asmh.policy.settlement\0" + request_key).encode()).digest()
    return new_id("pol", ms=int.from_bytes(h[:6], "big"), rand=h[6:16])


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
        self._seq = 0                                      # the last log sequence folded into the index
        with self._lock, store.read() as u:                # build the no-retry index from the durable log
            self._catch_up(u)

    # ------------------------------------------------------------------ index of prior denials (FR-POL-08)
    def _note(self, payload: Mapping[str, Any], seq: int = 0) -> None:
        if payload.get("decision") == "DENY" and payload.get("run_id"):
            k = (payload["run_id"], payload["action_type"], payload["params_digest"])
            self._denied[k] = self._denied.get(k, 0) + 1
        run = payload.get("run_id")
        if isinstance(run, str) and run:
            self._runs.setdefault(run, []).append(RunDecision.of(payload, seq))

    def _catch_up(self, u: Any) -> None:
        """cp22 Fpolicy-03 (b): fold every policy.decided event the durable log gained since the last fold, whoever
        wrote it (another engine object or process on the same store), into the index. Caller holds self._lock."""
        for ev in u.events.since(self._seq):
            if ev.type == "policy.decided":
                self._note(ev.payload, ev.seq)
            self._seq = max(self._seq, ev.seq)

    def refresh(self) -> None:
        """Bring the no-retry index and the per-run rejection counts up to the durable log."""
        with self._lock, self.store.read() as u:
            self._catch_up(u)

    def prior_denials(self, run_id: str | None, action_type: str, params_digest: str) -> int:
        return self._denied.get((run_id, action_type, params_digest), 0) if run_id else 0

    def run_denials(self, run_id: str) -> int:
        # a snapshot of the index (another thread may be folding a decision in: never iterate the live dict)
        return sum(n for (r, _, _), n in list(self._denied.items()) if r == run_id)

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
        return adm.refusal_now(run_id, denials=self.run_denials(run_id))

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
            denials = self.run_denials(run_id)
            adm = self.run_admission
            if adm is not None:
                why = adm.refusal(ReadView(u), run_id, denials=denials)
            else:
                why = f"{denials} denials, rejection limit {limit}" if denials >= limit else None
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
        DENY that another engine or process logged (also one logged without its stop record) is counted."""
        seq = self._seq                                     # every event up to here is folded into the index
        known = sum(1 for d in self.run_decisions(run_id) if d.decision == "DENY" and 0 < d.seq <= seq)
        later = sum(1 for ev in view.events_since(seq) if ev.type == "policy.decided"
                    and ev.payload.get("run_id") == run_id and ev.payload.get("decision") == "DENY")
        return known + later

    # ------------------------------------------------------------------ decide
    def deadline_s(self) -> float:
        """The decision deadline (NFR-PF-01 "slower decisions time out to deny"): the engine's query timeout if set,
        else the registry's (the decision point's own timeout), else 250 ms. It bounds the whole evaluation - the
        history read, the deny floor, the decision point, the optional risk hint and a MODIFY re-check - not only the
        decision point's query."""
        t = self.query_timeout_s if self.query_timeout_s is not None else getattr(self.registry, "query_timeout_s", None)
        return float(t) if isinstance(t, (int, float)) and not isinstance(t, bool) and t > 0 else DEFAULT_DEADLINE_S

    def decide(self, raw_input: Mapping[str, Any], *, confinement: Confinement | None = None,
               request_key: str | None = None, deadline: float | None = None) -> dict[str, Any]:
        """`confinement`: the run's trusted write roots (from control-plane data, never from the input's params).
        Checkpoint 28 (CP27-03): `request_key` names the caller's request; its decision is settled once (see the module
        docstring) and an already settled request is answered from the log without being decided again. `deadline`
        (a `time.perf_counter()` instant): the caller's own deadline for the request; the earlier of it and this
        engine's deadline bounds the evaluation AND the log transaction."""
        start = time.perf_counter()
        own = start + self.deadline_s()
        deadline = own if deadline is None else min(own, deadline)
        decision_id = settled_decision_id(request_key) if request_key is not None else None
        with self._lock, self.store.read() as u:           # history from the durable log, not this object's memory
            self._catch_up(u)
            prior = u.events.find(decision_id, request_key) if request_key is not None else None
        if prior is not None:                               # settled already (a re-send, or a thread woken up late)
            act = raw_input.get("action") if isinstance(raw_input, Mapping) else None
            return self._settled(prior.payload, self._params_digest(raw_input if isinstance(raw_input, Mapping)
                                                                    else {}),
                                 act.get("type") if isinstance(act, Mapping) else None)
        inp, out, stage = self._evaluate(raw_input, confinement, deadline, decision_id)
        latency_ms = round((time.perf_counter() - start) * 1000, 3)
        return self._log(inp, out, latency_ms, confinement, stage, request_key=request_key, deadline=deadline)

    def settle_fail_closed(self, raw_input: Mapping[str, Any], *, request_key: str, cause: str,
                           latency_ms: float = 0.0) -> dict[str, Any]:
        """Checkpoint 28 (CP27-03): settle the request `request_key` as DENY ["fail_closed", `cause`] (its platform
        cause: `endpoint_timeout`, `endpoint_error:<type>`, ...) unless it is settled already; returns the request's one
        logged decision (this DENY, or the decision that settled it first). Logged like every decision (K6 section 5),
        so it counts toward the run's rejection limit like every logged DENY (frozen FR-POL-08 counting). Raises if
        the log cannot be written (nothing is answered; the caller must not execute)."""
        inp = copy.deepcopy(dict(raw_input)) if isinstance(raw_input, Mapping) else {}
        active = self.registry.active()
        out = {"decision_id": settled_decision_id(request_key), "decision": "DENY", "reasons": ["fail_closed", cause],
               "obligations": [], "params_digest": self._params_digest(inp),
               "bundle": active[0].ref() if active is not None else NO_BUNDLE}
        if list(self._decision_validator.iter_errors(out)):
            out = {**out, "reasons": ["fail_closed", "invalid_decision"]}
        return self._log(inp, out, round(float(latency_ms), 3), None, "settlement", request_key=request_key)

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
                  deadline: float | None = None,
                  decision_id: str | None = None) -> tuple[dict[str, Any], dict[str, Any], str]:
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
        if errors:
            out = {"decision_id": decision_id, "decision": "DENY", "reasons": ["fail_closed", "invalid_decision"],
                   "obligations": [], "params_digest": out["params_digest"], "bundle": bundle_ref}
            stage = "invalid_decision"
        elif deadline is not None and out["decision"] != "DENY" and time.perf_counter() > deadline:
            # NFR-PF-01: a decision slower than the deadline times out to deny, whichever step was slow
            out = {"decision_id": decision_id, "decision": "DENY", "reasons": ["fail_closed", "decision_deadline"],
                   "obligations": [], "params_digest": out["params_digest"], "bundle": bundle_ref}
            stage = "pdp_error"
        return inp, out, stage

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
        return pd if isinstance(pd, str) and re.match(r"^sha256:[0-9a-f]{64}$", pd) else NO_BUNDLE["digest"]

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
            return deny("deny_floor", floor), "floor"
        if active is None:
            return deny("fail_closed", "no_verified_bundle"), "no_bundle"
        if deadline is not None and time.perf_counter() >= deadline:
            return deny("fail_closed", "decision_deadline"), "pdp_error"      # NFR-PF-01: e.g. a long history wait
        try:
            d2 = active[1].query(inp, timeout_s=self._query_timeout(active, deadline))
            if d2.get("decision") not in RANK or not d2.get("reasons"):
                raise PdpError("malformed decision")
        except PdpError as e:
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
             deadline: float | None = None) -> dict[str, Any]:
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
                                      "outputs_root": confinement.outputs_root}
        if project_id is None or not re.match(r"^prj_", project_id):
            raise Unavailable("decision has no valid project id: refused without logging (nothing may execute)",
                              decision=out["decision"])
        kind = subj.get("kind") if subj.get("kind") in ("human", "agent_role", "service") else "service"
        actor = {"id": str(subj.get("principal") or "unknown"), "kind": kind}
        draft = EventDraft(project_id=project_id, type="policy.decided", subject_type="policy_decision",
                           subject_id=out["decision_id"], actor=actor, payload=payload,
                           correlation_id=subj.get("run_id"), idempotency_key=request_key or out["decision_id"])
        with self._lock:
            try:
                try:
                    ev, out, payload, settled = self._write(draft, out, payload, request_key, deadline)
                except _PastDeadline:
                    # checkpoint 28 (CP27-03): the non-DENY reached the deadline inside its own log transaction (a slow
                    # write, a lock wait): that transaction is rolled back and THIS is the decision, logged instead
                    out = {"decision_id": out["decision_id"], "decision": "DENY",
                           "reasons": ["fail_closed", "decision_deadline"], "obligations": [],
                           "params_digest": out["params_digest"], "bundle": out["bundle"]}
                    payload = {**payload, "decision": "DENY", "reasons": out["reasons"],
                               "enforcement": enforcement("pdp_error")}
                    draft = replace(draft, payload=payload)
                    ev, out, payload, settled = self._write(draft, out, payload, request_key, None)
            except ValidationError:
                raise
            except Exception as e:  # noqa: BLE001 - log unavailable: the caller must not execute
                if isinstance(e, Conflict) and e.extensions.get("reason") == "IDEMPOTENCY_KEY_REUSED":
                    raise                              # checkpoint 28: the key was settled for another request
                if isinstance(e, DuplicateEvent) and request_key is not None:
                    # another writer settled this request between our read and our append: its decision is the answer
                    self._catch_up_now()
                    return self._settled(e.existing.payload, out["params_digest"], payload["action_type"])
                raise Unavailable(f"decision log write failed: {e}") from e
            if settled is not None:                    # the request was settled already: nothing was written
                return settled
            self._note(payload, ev.seq)
            self._seq = max(self._seq, ev.seq)
        return out

    def _catch_up_now(self) -> None:
        """Fold the durable log into the index (caller holds self._lock)."""
        with self.store.read() as u:
            self._catch_up(u)

    def _write(self, draft: EventDraft, out: Mapping[str, Any], payload: dict, request_key: str | None,
               deadline: float | None) -> tuple[Any, Mapping[str, Any], dict, dict | None]:
        """`_log_write`, with its fallback when the run's stop record cannot be written."""
        try:
            return self._log_write(draft, out, payload, request_key=request_key, deadline=deadline)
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
                                   deadline=deadline)

    def _settled(self, logged: Mapping[str, Any], params_digest: str, action_type: str | None) -> dict[str, Any]:
        """Checkpoint 28 (CP27-03): the K6 decision a settled request was answered with, rebuilt from its log record
        and checked against the digest logged with it (a payload the log keeps redacted cannot be replayed: refused,
        nothing is answered). The same key for other parameters is not this request (Conflict)."""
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
        return out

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

    def _log_write(self, draft: EventDraft, out: Mapping[str, Any], payload: dict, *,
                   stop_records: bool = True, request_key: str | None = None,
                   deadline: float | None = None) -> tuple[Any, Mapping[str, Any], dict, dict | None]:
        """One decision-log transaction (under ``self._lock``): (the appended event, the decision, its payload, None),
        or (the settling event, its decision, its payload, that decision) when the request ``request_key`` was
        settled already (nothing is written). ``stop_records=False``: the run admission barrier still decides (a
        stopped run gets a DENY) but writes no stop record (the fallback of ``_log`` when that record cannot be
        written). ``deadline``: a non-DENY still in this transaction after it raises _PastDeadline (rolled back)."""
        kw = {} if stop_records else {"write_stop": False}
        with self.store.transaction() as uow:
            # cp22 Fpolicy-03 (b): a DENY of these exact parameters for this run that another writer logged
            # after this decision was evaluated still refuses it (decided again in the log's transaction)
            self._catch_up(uow)
            if request_key is not None:              # checkpoint 28: settled first by another writer -> that decision
                prior = uow.events.find(out["decision_id"], request_key)
                if prior is not None:
                    return prior, out, payload, self._settled(prior.payload, out["params_digest"],
                                                              payload["action_type"])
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
            # stopped run (its stop flag, its limit binding refused, its denials at its limit) gets no ALLOW,
            # MODIFY, ASK or DEFER logged, so no path that executes only on a logged decision can act for it
            stop = adm.in_decision_log(uow, run_id, denials=self.run_denials(run_id), **kw) if adm else None
            if stop and out["decision"] != "DENY":
                out = {"decision_id": out["decision_id"], "decision": "DENY",
                       "reasons": ["rejection_limit_reached"], "obligations": [],
                       "params_digest": out["params_digest"], "bundle": out["bundle"]}
                payload = {**payload, "decision": "DENY", "reasons": out["reasons"],
                           "enforcement": enforcement("history")}
                draft = replace(draft, payload=payload)
            if request_key is not None:
                payload = {**payload, "settlement": self._settlement(request_key, out)}
                draft = replace(draft, payload=payload)
            ev = uow.events.append(draft)
            if adm is not None and payload["decision"] == "DENY" and stop_records:
                # the DENY that reaches the run's limit and the run's stop flag commit together, or (the stop record
                # unwritable: _log's fallback) the DENY alone, whose count keeps the run stopped
                adm.after_denial(uow, run_id, denials=self.run_denials(run_id) + 1,
                                 decision_id=out["decision_id"])
            if deadline is not None and payload["decision"] != "DENY" and time.perf_counter() > deadline:
                # checkpoint 28 (CP27-03): the last step before COMMIT. A non-DENY that is not final by its deadline
                # is never committed (NFR-PF-01 "slower decisions time out to deny", the log write included)
                raise _PastDeadline()
        return ev, out, payload, None
