"""The common fail-closed run admission barrier (FR-POL-08, CR-0027; checkpoint 27, finding CP26-03).

The checkpoint 26 independent re-review found that only the run endpoints refused a run at its rejection limit: B's
PEP executed an ALLOW/MODIFY before it looked at the run's denials, the plane's dependency controller (its own PEP) and
the model gateway's budget reservation admitted new work in the window before K2 T07 committed (and after a crash in
that window), and the run's limit binding (record:rejection_limit) was trusted as any well-formed projection, so a
same-run rewrite to 99 left a run with three denials admitted.

`RunAdmission` is the one barrier every new action and every model reservation of a run passes:

* every action of a run is decided in B's decision log (PolicyEngine.decide / derived_deny: tool calls through the
  run endpoints, proposal.commit, dep.add through the dependency controller's PEP, an ASK's grant). The engine calls
  `in_decision_log` INSIDE the log's transaction: a stopped run gets no ALLOW/MODIFY/ASK/DEFER logged (the decision is
  logged as DENY `rejection_limit_reached`), and `after_denial` writes the run's write-once stop flag
  (record:run_admission_stop) in the SAME transaction as the DENY that reaches the limit, so no committed state has the
  limit reached and no stop flag (a crash rolls both back). The first decision of a run also records its limit
  binding there when none exists yet.
* B's PEP asks `refusal_now` before it decides (PolicyEngine.admission_refusal: an early refusal, not the admission).
* checkpoint 28 (CP27-02), the admission LINEARIZATION POINT: an effect of a run is admitted at the instant its final
  stop check passes and it is registered in flight, as ONE step with every stop writer. Work admitted before the stop
  may settle as in flight (the stop record lists it, `in_flight`); no work is first admitted after the stop.
  - PEP effects (ALLOW, MODIFY, a granted ASK) and the dependency controller's admission record and install:
    PolicyEngine.admit_effect, under the decision log's lock (the limit-reaching DENY and this stop record are
    written under it), reading the durable store; it is taken after the caller's `decided` callback and immediately
    before the effect, and the registration is held while the effect runs.
  - model reservations: `in_reservation`, inside the reservation's committing transaction (the store orders it
    against the DENY's transaction), with the run's DENYs counted exactly in that transaction.
  - tool calls and proposal commits of the run endpoints: the decision itself (`in_decision_log`, in the decision
    log's transaction): an ALLOW logged before the stop is admitted; after it, the decision is a logged DENY.
* every model reservation (BudgetLedger.reserve, the model gateway's only reservation path for a run) asks
  `in_reservation` inside the reservation's committing transaction; the gateway forwards nothing when it is refused.
* the run endpoints (SerializedRunEndpoints) refuse and suspend a stopped run (RejectionLimitSuspension.reached uses
  the same rules).

CR-0033 (owner decision 2026-12-22, "Separate infra count"): the run's platform fail-closed DENYs (PolicyEngine
`platform_cause`) are not counted in `denials`; the barrier also stops a run whose CONSECUTIVE platform DENYs in the
decision log reached PLATFORM_DENIAL_LIMIT (5; `platform`, the longest such sequence, PolicyEngine.run_platform_denials):
reason PLATFORM_DENIAL_LIMIT, its stop flag written with the DENY that reaches it. The control plane then fails the run
with failure class INFRA (RejectionLimitSuspension.fail_infra: K2 T10, trigger infra.limit), not a T07 suspension.

Settling or releasing a reservation, cancelling a run and the suspension itself (T07/T10) are not admissions and are
never refused here.

Trust anchor (what this barrier trusts and who can write it):
* the decision log: `policy.decided` events in the hash-chained event log of the state store, written by B's policy
  engine only (counted by its index, refreshed from the durable log);
* the limit binding `record:rejection_limit` (id = run id): trusted only as a FIRST and ONLY version written by the
  control plane's service identity (asmh-control-plane) through the engine, whose event matches its own hash and
  payload digest and the link of the next event of its project (ReadView.record_provenance), whose live projection is
  exactly that event's after-state, and whose run, task and project are the committed execution_run's. Absent: the
  instance's configured limit (and the run's first decision records it). Anything else (a second version, even one
  restoring older values; a projection without its event or an event without its projection; another writer; a
  rewritten event; another run's record) is REFUSED and the run is stopped (fail closed): a limit is never raised
  after the run's first decision, also not on restart.
* the stop flag `record:run_admission_stop` (id = run id): write-once by the control plane; any record or event under
  the run's id, valid or not, stops the run (a forged stop only ever refuses more).
Residual (named): a store-level writer that holds the database file can write a well-formed FIRST binding with the
service identity before the run's first decision, or roll the whole store back to before the denials; those are the
whole-store rollback / external anchor class (signed log anchor, CP22-03), not something a record can prove.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import Conflict, ReadView, Unavailable, thaw
from asmh.policy.api import PLATFORM_DENIAL_LIMIT, RejectionLimitReached

LIMIT_RECORD = "rejection_limit"              # record:rejection_limit, id = run id: the limit bound to the run
STOP_RECORD = "run_admission_stop"            # record:run_admission_stop, id = run id: the run admits nothing new
ACTOR = {"id": "asmh-control-plane", "kind": "service"}
REJECTION_LIMIT_REACHED = "REJECTION_LIMIT_REACHED"
BINDING_REFUSED = "REJECTION_LIMIT_BINDING_REFUSED"
PLATFORM_LIMIT_REACHED = "PLATFORM_DENIAL_LIMIT"   # CR-0033: consecutive platform fail-closed DENYs (class INFRA)


def _int_limit(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 1 else None


class RunAdmission:
    """`limit_of()`: the instance's configured limit (the composed run endpoints', else the policy default), used for
    a run with no binding yet and written as its binding at its first decision."""

    def __init__(self, engine: Any, policy_engine: Any, *, limit_of: Callable[[], int],
                 actor: Mapping[str, str] = ACTOR):
        self.engine, self.policy_engine, self.limit_of, self.actor = engine, policy_engine, limit_of, dict(actor)

    # ------------------------------------------------------------------ the limit binding (trust anchor)
    def binding(self, view: ReadView, run_id: str) -> tuple[int | None, str | None]:
        """(limit, None) for a trusted binding; (None, None) when the run has none; (None, why) when it is refused."""
        etype = f"record:{LIMIT_RECORD}"
        proj = view.projection(etype, run_id)
        try:
            events = view.record_provenance(etype, run_id)
        except Conflict as e:
            return None, f"binding event refused: {e.detail}"
        if proj is None and not events:
            return None, None
        if len(events) != 1:
            return None, (f"binding has {len(events)} recorded versions (write-once: only the first, by the control "
                          f"plane, is trusted)")
        if proj is None:
            return None, "binding projection is absent while its event exists"
        env = events[0].envelope
        if thaw(env["actor"]) != self.actor:
            return None, f"binding written by {thaw(env['actor'])}, not by the control plane"
        after = thaw(events[0].payload).get("projection") or {}
        if proj.version != 1 or after.get("version") != 1 or proj.last_seq != events[0].seq \
                or thaw(proj.data) != after.get("data") or after.get("entity_id") != run_id:
            return None, "binding projection is not the first and only version its event recorded"
        d = thaw(proj.data)
        run = view.projection("execution_run", run_id)
        if run is None:
            return None, "binding names no committed execution run"
        if d.get("run_id") != run_id or d.get("task_id") != run.data.get("task_id") \
                or d.get("project_id") != run.data.get("project_id") or env["project_id"] != run.data.get("project_id"):
            return None, "binding's run, task or project is not the committed run's"
        lim = _int_limit(d.get("limit"))
        if lim is None:
            return None, f"binding limit {d.get('limit')!r} is not a positive integer"
        return lim, None

    def limit_for(self, view: ReadView, run_id: str) -> int:
        """The run's trusted bound limit, else (no binding, or a refused one) the instance's configured limit."""
        lim, _ = self.binding(view, run_id)
        return lim if lim is not None else self.limit_of()

    # ------------------------------------------------------------------ the stop flag
    def stop_flag(self, view: ReadView, run_id: str) -> str | None:
        etype = f"record:{STOP_RECORD}"
        proj = view.projection(etype, run_id)
        try:
            events = view.record_provenance(etype, run_id)
        except Conflict as e:                       # a rewritten stop record still stops the run
            return f"stop record altered: {e.detail}"
        if proj is None and not events:
            return None
        d = thaw(proj.data) if proj is not None else (thaw(events[-1].payload).get("projection") or {}).get("data", {})
        return str(d.get("reason") or "stopped")

    # ------------------------------------------------------------------ the barrier
    def _platform(self, run_id: str, platform: int | None) -> int:
        """CR-0033: the run's longest sequence of consecutive platform DENYs, as given, else from the policy engine."""
        if platform is not None:
            return int(platform)
        count = getattr(self.policy_engine, "run_platform_denials", None)
        return int(count(run_id)) if callable(count) else 0

    def refusal(self, view: ReadView, run_id: str, *, denials: int, platform: int | None = None) -> str | None:
        """Why the run admits no new action, read in `view` (the caller's transaction), or None. `denials`: its
        counted DENYs; `platform` (CR-0033): its longest sequence of consecutive platform fail-closed DENYs."""
        if not isinstance(run_id, str) or not run_id:
            return None
        flag = self.stop_flag(view, run_id)
        if flag is not None:
            return flag
        lim, why = self.binding(view, run_id)
        if why is not None:
            return f"{BINDING_REFUSED}: {why}"
        lim = lim if lim is not None else self.limit_of()
        if denials >= lim:
            return f"{REJECTION_LIMIT_REACHED}: {denials} denials, limit {lim}"
        n = self._platform(run_id, platform)
        if n >= PLATFORM_DENIAL_LIMIT:
            return f"{PLATFORM_LIMIT_REACHED}: {n} consecutive platform fail-closed denials, limit {PLATFORM_DENIAL_LIMIT}"
        return None

    def refusal_now(self, run_id: str, *, denials: int | None = None, platform: int | None = None) -> str | None:
        """`refusal` in a read of its own, the run's denials from the decision log brought up to date first."""
        if denials is None:
            self.policy_engine.refresh()
            denials = int(self.policy_engine.run_denials(run_id))
        with self.engine.store.read() as u:
            return self.refusal(ReadView(u), run_id, denials=denials, platform=platform)

    def admit(self, run_id: str, what: str) -> None:
        why = self.refusal_now(run_id)
        if why is not None:
            raise RejectionLimitReached(f"{what}: run {run_id} is stopped and admits no new action ({why})",
                                        run_id=run_id, suspend_run=True, reason=why)

    # ------------------------------------------------------------------ hooks (in the caller's transaction)
    def in_decision_log(self, uow: Any, run_id: str, *, denials: int, platform: int | None = None,
                        write_stop: bool = True) -> str | None:
        """PolicyEngine._log, before the decision is appended: bind an unbound committed run (its first decision; the
        instance's limit, write-once), then the barrier. A stopped run that has no stop flag yet gets it here
        (``write_stop=False``: _log's fallback when the stop record cannot be written; the refusal still stands)."""
        view = ReadView(uow)
        run = view.projection("execution_run", run_id)
        if run is not None and view.projection(f"record:{LIMIT_RECORD}", run_id) is None \
                and not view.record_provenance(f"record:{LIMIT_RECORD}", run_id):
            self.engine.put_record_in(uow, LIMIT_RECORD, run_id,
                                      {"run_id": run_id, "task_id": run.data.get("task_id"),
                                       "limit": int(self.limit_of())},
                                      project_id=run.data.get("project_id"), actor=self.actor,
                                      note="the run's rejection limit, bound at its first decision (CR-0027)")
        platform = self._platform(run_id, platform)
        why = self.refusal(view, run_id, denials=denials, platform=platform)
        if why is not None and run is not None and write_stop and self.stop_flag(view, run_id) is None:
            self._stop(uow, view, run, why, denials=denials, decision_id=None, platform=platform)
        return why

    def after_denial(self, uow: Any, run_id: str, *, denials: int, decision_id: str,
                     platform: int | None = None) -> None:
        """PolicyEngine._log, after a DENY of the run was appended: at the limit (CR-0033: or at the consecutive
        platform DENY limit), the run's stop flag, in the same transaction (write-once)."""
        view = ReadView(uow)
        run = view.projection("execution_run", run_id)
        if run is None or self.stop_flag(view, run_id) is not None:
            return
        platform = self._platform(run_id, platform)
        why = self.refusal(view, run_id, denials=denials, platform=platform)
        if why is not None:
            self._stop(uow, view, run, why, denials=denials, decision_id=decision_id, platform=platform)

    def _stop(self, uow: Any, view: ReadView, run: Any, why: str, *, denials: int, decision_id: str | None,
              platform: int = 0) -> None:
        """The run's write-once stop record, in the caller's transaction. Checkpoint 27 cold review: a failure to write
        it (an unclassified write on a protected plane was one) is raised as Unavailable marked
        ``stop_record_unwritten``: the caller's transaction is abandoned and PolicyEngine._log logs the decision again
        without the record (a DENY still counts toward the limit, so the run stays stopped: fail closed)."""
        try:
            self.engine.put_record_in(uow, STOP_RECORD, run.entity_id,
                                      {"run_id": run.entity_id, "task_id": run.data.get("task_id"), "reason": why,
                                       "denials": denials, "limit": self.limit_for(view, run.entity_id),
                                       "platform_denials": int(platform), "decision_id": decision_id,
                                       "in_flight": self._in_flight(view, run.entity_id)},
                                      project_id=run.data.get("project_id"), actor=self.actor,
                                      note=f"run admission stopped: {why[:300]}")
        except Exception as e:  # noqa: BLE001 - any failure: the transaction is abandoned, see the docstring
            raise Unavailable(f"run admission stop record of {run.entity_id} could not be written: "
                              f"{type(e).__name__}: {e}"[:500], stop_record_unwritten=run.entity_id) from e

    def _in_flight(self, view: ReadView, run_id: str) -> dict[str, Any]:
        """Checkpoint 28 (CP27-02): what the stop finds admitted before it and not yet settled (it may settle): the
        run's effects admitted by this plane's policy engine (PolicyEngine.admit_effect; the stop is written under the
        same lock) and its open model reservations (committed before the stop, in the store's order)."""
        count = getattr(self.policy_engine, "in_flight", None)
        res = sorted(p.entity_id for p in view.projections("record:budget_reservation")
                     if p.data.get("run_id") == run_id and p.data.get("state") == "RESERVED")
        return {"effects": int(count(run_id)) if callable(count) else 0, "reservations": res}

    def in_reservation(self, view: ReadView, run_id: str) -> None:
        """BudgetLedger.reserve, inside the reservation's transaction: the reservation's linearization point. The stop
        flag (written with the DENY that reached the limit) and the binding read in that transaction; checkpoint 28
        (CP27-02): the run's DENYs counted exactly as of that transaction too (PolicyEngine.run_denials_in: the index up
        to its fold position plus the durable log after it), so a DENY another engine or process logged after the
        gateway's pre-check (also one logged without its stop record, the fail-closed fallback) refuses it. Was: this
        process's index alone, which lagged such a DENY: reserved and forwarded after the stop."""
        exact = getattr(self.policy_engine, "run_denials_in", None)
        denials = exact(view, run_id) if callable(exact) else self.policy_engine.run_denials(run_id)
        exact_p = getattr(self.policy_engine, "run_platform_denials_in", None)
        platform = exact_p(view, run_id) if callable(exact_p) else None
        why = self.refusal(view, run_id, denials=int(denials), platform=platform)
        if why is not None:
            raise RejectionLimitReached(f"model reservation refused: run {run_id} is stopped and admits no new "
                                        f"action ({why})", run_id=run_id, suspend_run=True, reason=why)


__all__ = ["ACTOR", "BINDING_REFUSED", "LIMIT_RECORD", "PLATFORM_LIMIT_REACHED", "REJECTION_LIMIT_REACHED",
           "RunAdmission", "STOP_RECORD"]
