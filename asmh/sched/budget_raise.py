"""The owner raises one stopped task's budget (CR-0082, review finding SW3-12; K2 T11/T22 trigger ``budget.raised``, FR-CP-08).

A task whose run used up the task's own budget is SUSPENDED (BUDGET_EXHAUSTED) and T11/T22 resume it only when its budget allows the
refused call. Nothing could raise it. The owner now signs one operation (TASK_BUDGET / ``raise``, asmh.sched.owner_operations)
that names the task, the ``digest`` of exactly this stop, the new amounts and a reason.

* The new amounts are the task's whole budget, never below the present one, and must let the refused call through.
* Each raised amount must fit what the project's own budget has left after everything spent and reserved. The project budget and the
  model gateway's cap (the run's reservation) are not touched and still refuse a call of their own accord.
* The budget and its history (``budget_raises``) are written in one step on the exact task version that was checked. No account changes:
  what was spent and reserved stays, and T11/T22's own guard decides the resumption.
* A registered trial runs at its preregistered budget: refused there.

K2 T17 and the K4 body of a reopening carry the owner's new limits for a FAILED_TERMINAL task (P0C-03, `reopened_limits`): the number of
attempts and a budget that is not above the present one. More money or time is given only by the signed operation (owner decision 24), so
a reopening or a resumption that asks for more is refused and names it; nothing the owner states is left out of a 2xx answer.

Trusts: the caller's verified signature and the composed directory for who the owner is; the committed task, project and accounts.
"""
from __future__ import annotations

import math
from typing import Any, Callable, Mapping

from asmh.core.api import (Conflict, NotFound, PolicyDenied, PreconditionFailed, ReadView, ValidationError, budget_account, budget_amounts, quotas,
                           budget_resume_headroom, evaluation_of, record_digest, thaw)
from asmh.sched.budget import first_call
from asmh.sched.predicates import BUDGET_REASONS

RAISABLE = ("tokens", "cost_usd", "wall_seconds")
ACTION = ("the owner signs an owner operation TASK_BUDGET / raise (tools/reviewer_cli.py owner-operation, targets task, digest, reason and "
          "the new cost_usd, tokens or wall_seconds), or cancels the task")


def stop_digest(task_id: str, data: Mapping[str, Any]) -> str:
    """Exactly this stop: the task, its budget now, the run that was refused and what it asked for."""
    d = thaw(data)
    return record_digest({"task": task_id, "budget": d.get("budget"), "run": d.get("current_run_id"),
                          "need": d.get("suspension_need"), "raises": len(d.get("budget_raises") or [])})


def reopened_limits(view: Any, task: Any, payload: Mapping[str, Any]) -> dict[str, Any]:
    """The checked `max_attempts` and `budget` of a T17 command as task fields; {} for one that states neither (the reopening by the
    owner's grant alone keeps both). Refused: more budget than the task has, a budget that no call fits, other limits for a
    registered trial, which runs as it was preregistered."""
    if not {"max_attempts", "budget"} & set(payload):
        return {}
    d = thaw(task.data)
    attempts, now = payload.get("max_attempts"), d["budget"]
    asked = payload.get("budget")
    if type(attempts) is not int or attempts < 1 or not isinstance(asked, Mapping) or set(asked) != set(RAISABLE):
        raise ValidationError(f"a reopening states max_attempts (1 or more) and a budget of {', '.join(RAISABLE)}")
    budget_amounts(asked)                                                   # finite and not negative
    new = {**now, **thaw(asked)}
    if (new, attempts) != (now, d.get("max_attempts")) and BudgetRaise._registered(view, d["project_id"]):
        raise PolicyDenied("a registered trial runs at its preregistered limits: nobody changes them")
    more = [f"{k} {new[k]:g} > {now.get(k, 0):g}" for k in RAISABLE if new[k] > now.get(k, 0)]
    if more:
        raise Conflict(f"more than the task's present budget: {'; '.join(more)}. Only a signed decision raises it (CR-0082); nothing was "
                       f"changed. Reopen the task within its budget; once it has stopped at it, {ACTION}")
    short = {k: v for k, v in first_call(None).items() if v > new.get(k, v)}
    if short:
        raise Conflict(f"the task could never run: its first call needs at least {', '.join(f'{k} {v:g}' for k, v in sorted(short.items()))}")
    return {"budget": new, "max_attempts": attempts}


def _amount(name: str, text: Any) -> float | int:
    try:
        v = float(str(text))
    except ValueError:
        raise ValidationError(f"{name}={text!r} is not a number") from None
    if not math.isfinite(v) or v < 0 or name != "cost_usd" and v != int(v):
        raise ValidationError(f"{name}={text!r} is not a budget amount")
    return v if name == "cost_usd" else int(v)


class _WithBudget:
    """The task as it would be with the new budget (what T11's guard will read)."""

    def __init__(self, task: Any, budget: Mapping[str, Any]):
        self.entity_id, self.data = task.entity_id, {**thaw(task.data), "budget": dict(budget)}


class BudgetRaise:
    def __init__(self, engine: Any, approvals: Any, directory: Any, *, clock: Callable[[], str]):
        self.engine, self.approvals, self.directory, self.clock = engine, approvals, directory, clock

    # -------------------------------------------------------------------------------------------- what waits
    @staticmethod
    def _registered(view: Any, project_id: str) -> bool:
        p = view.projection("project", project_id)
        return bool((evaluation_of(None if p is None else p.data) or {}).get("registration"))

    @staticmethod
    def _left(view: Any, project_id: str) -> dict[str, float]:
        """What the project's budget has left: its limit less everything spent and reserved."""
        p = view.projection("project", project_id)
        limits = thaw((p.data.get("budget") if p is not None else None) or {})
        acc = budget_account(view, "project", project_id) or {"spent": {}, "reserved": {}}
        return {k: max(0, limits.get(k, 0) - acc["spent"].get(k, 0) - acc["reserved"].get(k, 0)) for k in RAISABLE}

    @staticmethod
    def _least(view: Any, task: Any) -> dict[str, float]:
        """The least budget that lets the refused call through, never below the present one."""
        d = thaw(task.data)
        run = budget_account(view, "run", str(d.get("current_run_id"))) or {"spent": {}, "reserved": {}}
        need, floor = budget_amounts(d.get("suspension_need") or {}), first_call(None)
        return {k: max(d["budget"].get(k, 0), run["spent"].get(k, 0) + run["reserved"].get(k, 0) + max(need[k], floor[k]))
                for k in RAISABLE}

    def needs(self, project_id: str) -> list[dict[str, Any]]:
        """The tasks stopped by their own budget that a raise within the project's budget would let go on."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            if self._registered(view, project_id):
                return []
            left, out = self._left(view, project_id), []
            for t in view.projections("task"):
                if t.data.get("project_id") != project_id or t.state != "SUSPENDED" \
                        or t.data.get("suspension_reason") not in BUDGET_REASONS:
                    continue
                now, least = thaw(t.data["budget"]), self._least(view, t)
                raised = [k for k in RAISABLE if least[k] > now.get(k, 0)]
                if raised and all(least[k] <= left[k] for k in raised) \
                        and not budget_resume_headroom(view, _WithBudget(t, {**now, **least}), self._need(t)):
                    out.append({"kind": "TASK_BUDGET", "task": t.entity_id, "digest": stop_digest(t.entity_id, t.data),
                                "budget": now, "at_least": {k: least[k] for k in raised}, "project_has_left": left, "action": ACTION})
        return out

    def _owns(self, project_id: str, who: Any) -> bool:
        with self.engine.store.read() as u:
            return "owner" in quotas.roles_there(ReadView(u), project_id, who, self.directory.human_roles(who))

    @staticmethod
    def _need(task: Any) -> dict[str, float]:
        need, floor = budget_amounts(task.data.get("suspension_need") or {}), first_call(None)
        return {k: max(floor[k], need[k]) for k in floor}

    # -------------------------------------------------------------------------------------------- the owner's decision
    @quotas.one_act
    def apply(self, project_id: str, target: Mapping[str, Any], principal: Mapping[str, str]) -> dict[str, Any]:
        """Raise the budget the signed ``target`` names. Safe to repeat after a crash: a raise already recorded is returned."""
        who = (principal or {}).get("id")
        if (principal or {}).get("kind") != "human" or not self.directory.is_human(who) \
                or not self._owns(project_id, who):
            raise PolicyDenied("only a human owner raises a task's budget (CR-0082)")
        names = set(target) - {"task", "digest", "reason"}
        if not {"task", "digest", "reason"} <= set(target) or not names or not names <= set(RAISABLE) \
                or not str(target["reason"]).strip():
            raise ValidationError(f"a budget raise names the task, the stop's digest, a reason and new amounts of {', '.join(RAISABLE)}")
        amounts = {k: _amount(k, target[k]) for k in sorted(names)}
        task_id = str(target["task"])
        with self.engine.store.read() as u:
            view = ReadView(u)
            t = view.projection("task", task_id)
            if t is None or t.data.get("project_id") != project_id:
                raise NotFound(f"task {task_id} of project {project_id}")
            for done in thaw(t.data.get("budget_raises") or []):
                if done["stop"] == target["digest"] and done["asked"] == amounts:
                    return {"task": task_id, "budget": done["to"]}
            now = thaw(t.data["budget"])
            new = {**now, **amounts}
            self._check(view, project_id, t, str(target["digest"]), now, new)
            ask = next((a for a in view.projections("approval") if a.state == "REQUESTED" and a.data.get("kind") == "ESCALATION"
                        and thaw(a.data.get("subject")) == {"type": "task", "id": task_id}), None)
        if ask is not None:                  # the question of this stop is answered by the same decision
            try:
                self.approvals.grant(ask.entity_id, dict(principal), ask.data["binds_digest"])
            except PreconditionFailed as e:
                raise PolicyDenied(f"{who} may not decide the escalation {ask.entity_id}: "
                                   f"{(e.extensions or {}).get('failed') or e}"[:1000]) from None
        entry = {"stop": target["digest"], "asked": amounts, "from": now, "to": new, "reason": str(target["reason"]),
                 "by": {"id": who, "kind": "human"}, "at": self.clock()}
        self.engine.record_data("task", task_id, {"budget": new, "budget_raises": [*thaw(t.data.get("budget_raises") or []), entry]},
                                expected_version=t.version, project_id=project_id, actor=dict(principal),
                                note="the owner raised the task's budget (CR-0082)")
        return {"task": task_id, "budget": new}

    def _check(self, view: Any, project_id: str, t: Any, digest: str, now: Mapping[str, Any], new: Mapping[str, Any]) -> None:
        if self._registered(view, project_id):
            raise PolicyDenied("a registered trial runs at its preregistered budget: nobody raises it")
        if t.state != "SUSPENDED" or t.data.get("suspension_reason") not in BUDGET_REASONS:
            raise ValidationError(f"task {t.entity_id} is not stopped by its budget")
        if stop_digest(t.entity_id, t.data) != digest:
            raise ValidationError(f"task {t.entity_id} is stopped otherwise than this raise was signed for (another digest)")
        raised = [k for k in RAISABLE if new[k] > now.get(k, 0)]
        lower = [k for k in RAISABLE if new[k] < now.get(k, 0)]
        if lower or not raised:
            raise ValidationError(f"a raise only raises: now {dict(now)}, asked {dict(new)}")
        left = self._left(view, project_id)
        beyond = [f"{k} {new[k]:g} > {left[k]:g}" for k in raised if new[k] > left[k]]
        if beyond:
            raise ValidationError(f"more than the project's budget has left: {'; '.join(beyond)}")
        why = budget_resume_headroom(view, _WithBudget(t, new), self._need(t))
        if why:
            raise ValidationError(f"the raised budget still refuses the call the task stopped at: {'; '.join(why)}")


__all__ = ["ACTION", "BudgetRaise", "RAISABLE", "reopened_limits", "stop_digest"]
