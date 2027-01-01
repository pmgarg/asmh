"""Budget ledger with reservations (S1.3.4; LLD C02.5; FR-CP-07, FR-CP-08).

Accounts per PROJECT and per RUN for tokens, model cost, wall time and sandbox CPU (`DIMENSIONS`). Limits come from
the K5 `budget` of the project (project account) and of the task the run belongs to (run account: every run of a task
gets the task's budget; the project account caps the sum). Before each model or tool call the caller (model gateway,
tool broker) reserves the call's MAXIMUM figures; the reservation is settled with the actual figures after the call or
released when the call is not made. A reservation that would take the run or the project over a limit is refused
with `BudgetExhausted` and nothing is recorded; the control plane then suspends the task (asmh.sched.budget).

Everything is event-sourced through the TransitionEngine: reservations are `record:budget_reservation` records and
the two accounts `record:budget_account` records, written in the reservation's own transaction (`put_record(then=)`),
so a crash never leaves an account and its reservations out of step and `rebuild` reproduces both.

Amounts are non-negative numbers; a limit that is missing on either account refuses every reservation (fail closed:
no budget, no spend). Settling more than was reserved is recorded as spent (the provider-reported actual wins) and
makes the next reservation fail if a limit is passed. No gate, approval or evidence is ever touched here (FR-CP-08).

Recovery (checkpoint 13 re-review A4/E09): a reservation still RESERVED when the control plane restarts belongs to a
call whose gateway died with the old process, so whether the provider billed it is unknown. `settle_orphans` books
each one at its reserved MAXIMUM (never under-counted; the record says `recovered`), so the accounts after a restart
never show less spend than before it and the reserved headroom is not lost forever.
"""
from __future__ import annotations

import hashlib
import math
from typing import Any, Callable, Mapping

from asmh.core import quotas
from asmh.core.frozen import thaw
from asmh.core.interfaces import Conflict, NotFound, PolicyDenied, ValidationError
from asmh.core.transitions import ReadView

DIMENSIONS = ("tokens", "cost_usd", "wall_seconds", "sandbox_cpu_seconds")
ACCOUNT, RESERVATION = "budget_account", "budget_reservation"
LEDGER = {"id": "asmh-budget-ledger", "kind": "service"}
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


class BudgetExhausted(PolicyDenied):
    """A reservation would exceed a run or project limit (or no limit is set)."""


def _stable_id(prefix: str, *parts: str) -> str:
    n = int.from_bytes(hashlib.sha256("\x1f".join(parts).encode()).digest()[:17], "big") >> 6
    return prefix + "_" + "".join(_CROCKFORD[(n >> (5 * i)) & 31] for i in reversed(range(26)))


def project_account_id(project_id: str) -> str:
    return _stable_id("art", "budget", "project", project_id)


def run_account_id(run_id: str) -> str:
    return _stable_id("art", "budget", "run", run_id)


def amounts(m: Mapping[str, Any] | None) -> dict[str, float]:
    """Validated amounts: only known dimensions, each a non-negative number (bools refused)."""
    out = {d: 0 for d in DIMENSIONS}
    for k, v in (m or {}).items():
        if k not in DIMENSIONS:
            raise ValidationError(f"unknown budget dimension {k!r} (dimensions: {', '.join(DIMENSIONS)})")
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v < math.inf:      # NaN is neither
            raise ValidationError(f"budget amount {k}={v!r} is not a non-negative number")
        out[k] = v
    return out


def _limits(budget: Any) -> dict[str, float] | None:
    """K5 budget {tokens, cost_usd, wall_seconds} (+ optional sandbox_cpu_seconds); None when not set."""
    if not isinstance(budget, Mapping) or not all(k in budget for k in ("tokens", "cost_usd", "wall_seconds")):
        return None
    return {k: v for k, v in amounts(budget).items() if k in budget}


def over(account: Mapping[str, Any], extra: Mapping[str, float]) -> list[str]:
    """Dimensions where spent + reserved + extra would exceed the account's limit."""
    lim, spent, held = account["limits"], account["spent"], account["reserved"]
    return [f"{d} {spent[d] + held[d] + extra.get(d, 0):g} > {lim[d]:g}" for d in sorted(lim)
            if spent[d] + held[d] + extra.get(d, 0) > lim[d]]


def account(view, kind: str, owner_id: str) -> dict[str, Any] | None:
    """The current account (limits, spent, reserved) of a project or a run, or None when not yet opened."""
    aid = project_account_id(owner_id) if kind == "project" else run_account_id(owner_id)
    p = view.projection(f"record:{ACCOUNT}", aid)
    return None if p is None else thaw(p.data)


def _open(view, kind: str, owner_id: str, limits: Mapping[str, float] | None, project_id: str) -> dict[str, Any]:
    cur = account(view, kind, owner_id)
    if cur is not None:
        if limits is not None:
            cur["limits"] = dict(limits)    # the CURRENT budget decides (budget.raised resumes a suspended run, T11)
        return cur
    if limits is None:
        raise BudgetExhausted(f"no budget set for {kind} {owner_id}: nothing may be spent (fail closed)")
    zero = {d: 0 for d in DIMENSIONS}
    return {"kind": kind, "owner_id": owner_id, "project_id": project_id, "limits": dict(limits), "spent": dict(zero),
            "reserved": dict(zero), "_version": 0}


def _put(ctx, kind: str, owner_id: str, acc: Mapping[str, Any]) -> None:
    aid = project_account_id(owner_id) if kind == "project" else run_account_id(owner_id)
    cur = ctx.view.projection(f"record:{ACCOUNT}", aid)
    data = {k: v for k, v in acc.items() if k != "_version"}
    ctx.put_entity(f"record:{ACCOUNT}", aid, "RECORDED", data, 0 if cur is None else cur.version)


def headroom(view, task: Any, extra: Mapping[str, float] | None = None) -> list[str]:
    """Why a NEW run of `task` could not reserve `extra` (empty = it can): the project account and a fresh run
    account under the task's budget, each including `extra`. Used by the T03 guard `budget_reserved`."""
    d = thaw(task.data)
    pid = d.get("project_id")
    need = amounts(extra)
    why: list[str] = []
    proj = view.projection("project", pid) if isinstance(pid, str) else None
    plim = _limits(None if proj is None else proj.data.get("budget"))
    pacc = account(view, "project", pid) if isinstance(pid, str) else None
    if pacc is None and plim is None:
        why.append(f"project {pid}: no budget set")
    else:
        why += [f"project {x}" for x in over(pacc or {"limits": plim, "spent": {k: 0 for k in DIMENSIONS},
                                                       "reserved": {k: 0 for k in DIMENSIONS}}, need)]
        if not why and pacc is not None and _exhausted(pacc):
            why.append("project budget exhausted")
        why += quotas.refusals(view, pid, need, new_run=True)       # phase 7 (NFR-MT-03); none outside an organisation
    rlim = _limits(d.get("budget"))
    if rlim is None:
        why.append(f"task {task.entity_id}: no budget set")
    else:
        why += [f"run {x}" for x in over({"limits": rlim, "spent": {k: 0 for k in DIMENSIONS},
                                          "reserved": {k: 0 for k in DIMENSIONS}}, need)]
    return why


def resume_headroom(view, task: Any, extra: Mapping[str, float] | None = None) -> list[str]:
    """Why `task`, suspended for budget, could not take `extra` when it runs again (empty = it can, the budget was
    raised): the project account as in `headroom`, and the suspended run's own account (spent and reserved so far)
    under the task's CURRENT budget, since a resumed run (R06) keeps its account. A task with no run yet is judged
    as a fresh run. Used by the T11/T22 guard `suspension_resolved`."""
    why = headroom(view, task, extra)
    d = thaw(task.data)
    run_id = d.get("current_run_id")
    racc = account(view, "run", run_id) if isinstance(run_id, str) else None
    rlim = _limits(d.get("budget"))
    if racc is not None and rlim is not None:
        why = [w for w in why if not w.startswith("run ")]
        why += [f"run {x}" for x in over({**racc, "limits": rlim}, amounts(extra))]
    return why


def _exhausted(acc: Mapping[str, Any]) -> bool:
    lim = acc["limits"]
    return any(lim[d] > 0 and acc["spent"][d] + acc["reserved"][d] >= lim[d] for d in lim)


class BudgetLedger:
    """C02.5. `reserve` before a call, then `settle` (actual figures) or `release` (call not made)."""

    def __init__(self, engine: Any, *, admission: Callable[[Any, str], None] | None = None):
        self.engine = engine
        # checkpoint 27 (CP26-03, FR-POL-08): the control plane's run admission barrier, evaluated INSIDE every
        # reservation's committing transaction (admission(view, run_id) raises to refuse): a run that is stopped (its
        # rejection limit reached, its limit binding refused) gets no new reservation, whatever composed the gateway.
        # Settling or releasing an existing reservation is not an admission and is never refused.
        self.admission = admission

    def _run_and_task(self, u_view, run_id: str):
        run = u_view.projection("execution_run", run_id)
        if run is None:
            raise NotFound(f"no execution_run {run_id}")
        task_id = run.data.get("task_id")
        task = u_view.projection("task", task_id) if isinstance(task_id, str) else None
        if task is None:
            raise NotFound(f"run {run_id} has no task")
        return run, task

    def reserve(self, run_id: str, maximum: Mapping[str, Any], *, purpose: str, idempotency_key: str,
                actor: Mapping[str, str] = LEDGER) -> str:
        """Reserve the maximum figures of one call for a run. Refused (BudgetExhausted, nothing recorded) when the run
        or its project would pass a limit or has none. Returns the reservation id (stable per run and key)."""
        need = amounts(maximum)
        rid = _stable_id("art", "budget", "reservation", run_id, idempotency_key)
        with self.engine.store.read() as u:
            run, task = self._run_and_task(ReadView(u), run_id)
        pid = task.data.get("project_id")

        def apply(ctx):
            view = ctx.view
            r, t = self._run_and_task(view, run_id)
            if r.state not in ("REQUESTED", "NEGOTIATING", "STARTING", "RUNNING", "RESUMING"):
                raise Conflict(f"run {run_id} is {r.state}: no new spend")
            if self.admission is not None:          # CP26-03: the run admission barrier, in this transaction
                self.admission(view, run_id)
            proj = view.projection("project", pid)
            pacc = _open(view, "project", pid, _limits(None if proj is None else proj.data.get("budget")), pid)
            racc = _open(view, "run", run_id, _limits(t.data.get("budget")), pid)
            why = [f"run {x}" for x in over(racc, need)] + [f"project {x}" for x in over(pacc, need)]
            why += quotas.refusals(view, pid, need)
            if why:
                raise BudgetExhausted("budget reservation refused: " + "; ".join(why), run_id=run_id,
                                      task_id=t.entity_id, reasons=why)
            for kind, owner, acc in (("project", pid, pacc), ("run", run_id, racc)):
                acc["reserved"] = {d: acc["reserved"][d] + need[d] for d in DIMENSIONS}
                _put(ctx, kind, owner, acc)
            if quotas.hold(ctx, pid, need) != stands_on:
                raise Conflict("the project's quotas changed while the call was reserved: try again")

        with self.engine.store.read() as u:
            made = u.projections.get(f"record:{RESERVATION}", rid)            # the same call again: it stands on what it stood on
            stands_on = list(made.data.get("quota_accounts") or ()) if made is not None else \
                [q["account"] for q in quotas.quotas_of(ReadView(u), pid)]
        self.engine.put_record(RESERVATION, rid, {"state": "RESERVED", "run_id": run_id, "task_id": task.entity_id,
                                                  "project_id": pid, "purpose": purpose, "maximum": need,
                                                  **({"quota_accounts": stands_on} if stands_on else {})},
                               project_id=pid, actor=actor, idempotency_key=f"reserve:{idempotency_key}", then=apply)
        return rid

    def _close(self, rid: str, state: str, actual: Mapping[str, float] | None, actor,
               note: str | None = None) -> None:
        with self.engine.store.read() as u:
            cur = u.projections.get(f"record:{RESERVATION}", rid)
        if cur is None:
            raise NotFound(f"no budget reservation {rid}")
        d = thaw(cur.data)
        if d["state"] != "RESERVED":
            raise Conflict(f"reservation {rid} is already {d['state']}")
        spent = amounts(actual) if actual is not None else {k: 0 for k in DIMENSIONS}

        def apply(ctx):
            for kind, owner in (("project", d["project_id"]), ("run", d["run_id"])):
                acc = account(ctx.view, kind, owner)
                acc["reserved"] = {k: max(0, acc["reserved"][k] - d["maximum"][k]) for k in DIMENSIONS}
                acc["spent"] = {k: acc["spent"][k] + spent[k] for k in DIMENSIONS}
                _put(ctx, kind, owner, acc)
            quotas.settle(ctx, d.get("quota_accounts"), d["maximum"], spent)

        self.engine.put_record(RESERVATION, rid, {**d, "state": state, "actual": spent,
                                                  **({"recovered": note} if note else {})}, project_id=d["project_id"],
                               actor=actor, idempotency_key=f"{state.lower()}:{rid}", expected_version=cur.version,
                               then=apply)

    def settle(self, reservation_id: str, actual: Mapping[str, Any], *, actor: Mapping[str, str] = LEDGER) -> None:
        """Book the provider-reported actual figures and free the reservation (actual may exceed the maximum)."""
        self._close(reservation_id, "SETTLED", actual, actor)

    def release(self, reservation_id: str, *, actor: Mapping[str, str] = LEDGER) -> None:
        """The call was not made: free the reservation, spend nothing."""
        self._close(reservation_id, "RELEASED", None, actor)

    def settle_orphans(self, *, actor: Mapping[str, str] = LEDGER) -> list[str]:
        """On a control-plane restart (C02.7): settle every still-RESERVED reservation at its maximum (module
        docstring). Returns the reservation ids settled. Idempotent: a second call finds none."""
        with self.engine.store.read() as u:
            open_ = sorted(r.entity_id for r in u.projections.list(f"record:{RESERVATION}")
                           if r.data.get("state") == "RESERVED")
        done = []
        for rid in open_:
            with self.engine.store.read() as u:
                cur = u.projections.get(f"record:{RESERVATION}", rid)
            if cur is None or cur.data.get("state") != "RESERVED":
                continue
            self._close(rid, "SETTLED", thaw(cur.data)["maximum"], actor,
                        note="unsettled when the control plane restarted: charged at the reserved maximum")
            done.append(rid)
        return done


def reserve_separate(ctx, project_id: str, grant: Mapping[str, Any]) -> None:
    """Phase 2 (LLD C09.14 G03): reserve a grant that is NOT a run's product budget (a research experiment's own budget)
    on the project account, in the caller's transaction. BudgetExhausted when the project has no budget or no room; the
    run account is never touched, so the experiment and the product budget stay separate."""
    need = amounts(grant)
    proj = ctx.view.projection("project", project_id)
    acc = _open(ctx.view, "project", project_id, _limits(None if proj is None else proj.data.get("budget")), project_id)
    why = [f"project {x}" for x in over(acc, need)] + quotas.refusals(ctx.view, project_id, need)
    if why:
        raise BudgetExhausted("experiment budget refused: " + "; ".join(why), reasons=why)
    acc["reserved"] = {d: acc["reserved"][d] + need[d] for d in DIMENSIONS}
    _put(ctx, "project", project_id, acc)
    quotas.hold(ctx, project_id, need, spend=True)              # `settle_separate` books the whole grant as spent


def separate_refused(view, project_id: str, grant: Any, *, reserved: bool = True) -> list[str]:
    """Why `reserve_separate` would refuse this grant now; empty: the project has room for it. `reserved` False: were nothing reserved, only spent."""
    proj = view.projection("project", project_id)
    try:
        acc = _open(view, "project", project_id, _limits(None if proj is None else proj.data.get("budget")), project_id)
        return over(acc if reserved else {**acc, "reserved": dict.fromkeys(DIMENSIONS, 0)}, amounts(grant)) \
            + (quotas.refusals(view, project_id, amounts(grant)) if reserved else [])
    except (BudgetExhausted, ValidationError) as e:
        return [str(e)]


def settle_separate(ctx, project_id: str, grant: Mapping[str, Any]) -> None:
    """Close a `reserve_separate`: the whole grant counts as spent (nothing meters an experiment's cost, and an unknown
    cost is never booked as zero)."""
    need, acc = amounts(grant), account(ctx.view, "project", project_id)
    if acc is None:
        raise NotFound(f"no budget account of project {project_id}")
    acc["reserved"] = {d: max(0, acc["reserved"][d] - need[d]) for d in DIMENSIONS}
    acc["spent"] = {d: acc["spent"][d] + need[d] for d in DIMENSIONS}
    _put(ctx, "project", project_id, acc)


__all__ = ["reserve_separate", "separate_refused", "settle_separate", "DIMENSIONS", "BudgetExhausted", "BudgetLedger", "account", "amounts", "headroom", "over",
           "project_account_id", "run_account_id"]
