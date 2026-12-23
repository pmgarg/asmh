"""Adapter manager: the single owner of runtime control operations (S1.6.1; LLD C11.1; K1 s1; K2 effect_registry).

Only the outbox dispatcher (C02.8) calls `AdapterManager.handle`, for the effects runtime.negotiate, runtime.start,
runtime.resume and runtime.cancel; the scheduler, recovery manager and API never call an adapter (INV-10, CHK-10
single_site for start and resume). Delivery is at least once, so every branch is idempotent:

* a stale fencing token (a newer lease exists) drops the effect without calling the adapter;
* start uses idempotency key `run_id:fencing_token` and resume `run_id:fencing_token:resume`, so a repeated
  dispatch gets the adapter's stored answer and the runtime starts once;
* the outcome is recorded as a K2 run trigger through the `ManagedRuns` port (the core transition function), which
  applies the transition only if the run is still in a state that accepts it.

Every adapter answer is validated against its K5 schema here as well, so an adapter implementation that does not
use `AdapterBase` still cannot hand the control plane a malformed answer (FR-RT-08: recorded, never repaired).
"""
from __future__ import annotations

from typing import Any, Callable, Mapping, Protocol

from asmh.core.interfaces import ValidationError
from asmh.adapters.conformance import ProbeLedger, negotiate, subagents_off_problem
from asmh.adapters.sdk import (OPS, AdapterBase, CancelDeadlineMissed, message_issues, resume_idempotency_key,
                               same_token, start_idempotency_key)

EFFECTS = ("runtime.negotiate", "runtime.start", "runtime.resume", "runtime.cancel")
STALE_DROP = "STALE_DROP"


class ManagedRuns(Protocol):
    """Port to committed run state and the transition function (core, WS-A)."""

    def fencing_token(self, run_id: str) -> int | None:
        """Current lease fencing token of the run, or None when the run has no lease."""

    def adapter_id(self, run_id: str) -> str: ...

    def build_request(self, run_id: str, op: str, *, idempotency_key: str | None) -> dict[str, Any]:
        """The K1 request for `op` built from committed state (start-request, resume-request, ...), carrying the
        given idempotency key (negotiate-request has none: negotiation is a pure query, recorded idempotently)."""

    def record(self, run_id: str, trigger: str, payload: Mapping[str, Any], *, fencing_token: int) -> None:
        """Record a K2 run trigger (negotiation.pass, runtime.start_ack, ...). Idempotent by (run_id, trigger, token)."""


class SandboxPort(Protocol):
    def destroy(self, run_id: str, *, reason: str) -> None: ...


class AdapterManager:
    def __init__(self, *, adapters: Mapping[str, AdapterBase], runs: ManagedRuns, sandbox: SandboxPort,
                 probes: ProbeLedger | None = None, log: Any = None,
                 profiles: Callable[[str], Mapping[str, Any] | None] | None = None,
                 qualification_of: Callable[[AdapterBase], str | None] | None = None,
                 admission_of: Callable[[str], str | None] | None = None):
        self._adapters = dict(adapters)
        # checkpoint 27 CP26-02 (CR-0025): `admission_of(run_id)` -> why the run's data are not admitted in the runtime
        # phase, or None. start and resume refuse such a run before its request (task, workspace, request text) is
        # built or reaches a runtime. The control plane composes it (runtime_path) on every plane.
        self.admission_of = admission_of
        # C1 (checkpoint 15): the execution boundary itself. `qualification_of(adapter)` -> why the runtime is not
        # currently qualified in this composition, or None. start and resume are the only effects that make a
        # runtime run anything; they refuse an unqualified runtime here, whoever fired R01 or R07.
        self.qualification_of = qualification_of
        self._runs = runs
        self._sandbox = sandbox
        self._probes = probes if probes is not None else ProbeLedger()     # no evidence: every capability absent
        self._log = log
        self._profiles = profiles or (lambda ref: None)          # model-profile store (C05.2); unknown = None
        self._profile_store = profiles is not None              # composed: an unknown ref fails every model check

    def handle(self, effect: str, run_id: str, fencing_token: int) -> str:
        if effect not in EFFECTS:
            raise ValidationError(f"adapter manager does not own effect {effect!r}")
        if not same_token(fencing_token, self._runs.fencing_token(run_id)):
            return STALE_DROP
        adapter = self._adapters.get(self._runs.adapter_id(run_id))
        if adapter is None:
            self._runs.record(run_id, "runtime.error", {"failure": {"class": "INFRASTRUCTURE",
                                                                    "detail": "adapter not registered"}},
                              fencing_token=fencing_token)
            return "runtime.error"
        op = effect.split(".", 1)[1]
        return getattr(self, f"_{op}")(adapter, run_id, fencing_token)

    # ------------------------------------------------------------------------------------------------- effects
    def _negotiate(self, adapter: AdapterBase, run_id: str, token: int) -> str:
        req = self._runs.build_request(run_id, "negotiate", idempotency_key=None)
        res = negotiate(adapter, req, self._probes, now=adapter.now(), log=self._log,
                        profile=self._profiles(req["model_profile"]),      # probe- and profile-filtered (K1 s3)
                        profile_store=self._profile_store)
        if self._invalid(run_id, token, "negotiate", res):
            return "runtime.error"
        trigger = "negotiation.pass" if res["outcome"] == "ACCEPTED" else "negotiation.fail"
        self._runs.record(run_id, trigger, res, fencing_token=token)
        return trigger

    def _unqualified(self, adapter: AdapterBase, run_id: str, token: int) -> bool:
        # owner decision 3: a runtime that declares it can start a subagent never runs anything in phase 1, whoever
        # fired R01 or R07 and whatever qualification_of says
        why = subagents_off_problem(adapter.declare()) or (
            self.qualification_of(adapter) if self.qualification_of is not None else None)
        if not why:
            return False
        self._runs.record(run_id, "runtime.error", {"failure": {"class": "POLICY",
                                                                "detail": f"runtime not qualified: {why}"[:1000]}},
                          fencing_token=token)
        return True

    def _not_admitted(self, run_id: str, token: int) -> bool:
        why = self.admission_of(run_id) if self.admission_of is not None else None
        if not why:
            return False
        self._runs.record(run_id, "runtime.error", {"failure": {"class": "POLICY",
                                                                "detail": f"data not admitted: {why}"[:1000]}},
                          fencing_token=token)
        return True

    def _start(self, adapter: AdapterBase, run_id: str, token: int) -> str:
        if self._unqualified(adapter, run_id, token) or self._not_admitted(run_id, token):   # never reaches the adapter
            return "runtime.error"
        key = start_idempotency_key(run_id, token)
        req = self._runs.build_request(run_id, "start", idempotency_key=key)
        if req.get("idempotency_key") != key or not same_token(req.get("lease", {}).get("fencing_token"), token):
            raise ValidationError("start request does not carry the current lease and run_id:fencing_token key")
        ack = adapter.start(req)
        if self._invalid(run_id, token, "start", ack):
            return "runtime.error"
        if ack["status"] == "STARTED" and ack["idempotency_key"] == key and same_token(ack["fencing_token"], token):
            self._runs.record(run_id, "runtime.start_ack", ack, fencing_token=token)
            return "runtime.start_ack"
        detail = ack.get("reason") or "start-ack does not match the current lease"
        self._runs.record(run_id, "runtime.error", {"failure": {"class": "ENVIRONMENT", "detail": detail}, "ack": ack},
                          fencing_token=token)
        return "runtime.error"

    def _resume(self, adapter: AdapterBase, run_id: str, token: int) -> str:
        if self._unqualified(adapter, run_id, token) or self._not_admitted(run_id, token):
            return "runtime.error"
        key = resume_idempotency_key(run_id, token)
        req = self._runs.build_request(run_id, "resume", idempotency_key=key)
        if req.get("idempotency_key") != key or not same_token(req.get("new_lease", {}).get("fencing_token"), token):
            raise ValidationError("resume request does not carry the current lease and run_id:fencing_token:resume")
        resp = adapter.resume(req)
        if self._invalid(run_id, token, "resume", resp):
            return "runtime.error"
        trigger = "runtime.resume_ok" if resp["outcome"] == "RESUMED" else "runtime.resume_impossible"
        self._runs.record(run_id, trigger, resp, fencing_token=token)
        return trigger

    def _cancel(self, adapter: AdapterBase, run_id: str, token: int) -> str:
        req = self._runs.build_request(run_id, "cancel", idempotency_key=f"{run_id}:{token}:cancel")
        try:
            res = adapter.cancel(req)
        except CancelDeadlineMissed as e:
            # K1 s7: the control plane destroys the microVM itself and records run.cancel_forced; the coupled
            # transition revokes the lease and credentials. No cancel-result is fabricated.
            self._sandbox.destroy(run_id, reason="cancel deadline missed")
            self._runs.record(run_id, "cancel.timeout", {"forced": True, "detail": str(e),
                                                         "event": "run.cancel_forced"}, fencing_token=token)
            return "cancel.timeout"
        if self._invalid(run_id, token, "cancel", res):
            self._sandbox.destroy(run_id, reason="invalid cancel-result")
            self._runs.record(run_id, "cancel.timeout", {"forced": True, "detail": "invalid cancel-result",
                                                         "event": "run.cancel_forced"}, fencing_token=token)
            return "cancel.timeout"
        self._runs.record(run_id, "runtime.cancel_ack", res, fencing_token=token)
        return "runtime.cancel_ack"

    def _invalid(self, run_id: str, token: int, op: str, answer: Any) -> bool:
        issues = message_issues(OPS[op].response, answer)
        if not issues:
            return False
        if op != "cancel":
            self._runs.record(run_id, "runtime.error", {"failure": {"class": "OUTPUT_INVALID",
                                                                    "detail": f"{op} answer fails its schema"},
                                                        "issues": issues}, fencing_token=token)
        return True
