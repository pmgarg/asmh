"""Research proposal committers and research guards for composition (phase 2 w3 batch 2; K1 proposal kinds
research_plan.update, research_evidence.add, spike_report.submit, research_report.submit; K2 P05; FR-RS-11).

`proposal_committers(controller, ...)` returns {kind: committer} in the shape asmh.sched.composition expects of an
owner part (like asmh.req.api.proposal_committers): each committer takes A's ProposalContext (ctx.run with run_id,
task_id, project_id; ctx.task; ctx.body; ctx.idempotency_key) after A's pipeline has checked lease, fencing token,
role, task kind, profile and the K6 decision, and returns {entity, id, version}.

* produced_by.principal of every artifact must be the proposing run ({"id": "<role>:<run_id>", "kind": "agent_role"},
  A's agent_of form); an artifact naming another author is refused.
* A retried proposal (same run, same idempotency key) returns the reference it committed the first time; the same
  key with a different body is a Conflict. The controller's writes are versioned, so a replay never re-applies them.
* spike_report.submit takes the run's execution profile from `run_profile(run)` (the sandbox plan the run was
  launched with, composed by B/A). Without that port every spike is refused (fail closed): a project-level profile
  list says what MAY run, not what this run IS.

`research_resolved(controller, approvals_on_view)` is the P05 predicate on the automated route (C09.14 G16): every
non-cancelled RESEARCH task of the project resolves. `research_dependency(controller, approvals_on_view)` is the
dependency check for a task that depends on a RESEARCH task (FR-RS-11). Both read the guard's ReadView only.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import Conflict, PolicyDenied, ValidationError, record_digest, thaw
from asmh.research.controller import (CLAIM_LEDGER, CONTROLLER, EXPERIMENT_PROFILE, REPORT, RESEARCH_OF, RESEARCH_PLAN, SPIKE,
                                      ResearchController)
from asmh.research.deep.rounds import ROUND_OF
from asmh.research.semantics import derived_id

PROPOSAL_RECORD = "research_proposal"
KINDS = ("research_plan.update", "research_evidence.add", "spike_report.submit", "research_report.submit")
INACTIVE_TASK_STATES = frozenset({"CANCELLED", "INVALIDATED"})


def run_actor(ctx: Any) -> dict[str, str]:
    return {"id": f"{(ctx.task or {}).get('role') or 'research'}:{ctx.run.run_id}", "kind": "agent_role"}


def _key(ctx: Any) -> str:
    k = getattr(ctx, "idempotency_key", None)
    if not isinstance(k, str) or not k:
        raise ValidationError("a proposal commit needs an idempotency key")
    return k


def proposal_committers(controller: ResearchController, *,
                        run_profile: Callable[[Any], str | None] | None = None) -> dict[str, Callable]:
    engine = controller.engine

    def guarded(kind: str, artifact_key: str | None, commit: Callable[[Any, dict, Mapping, str], Any], entity: str):
        def committer(ctx: Any) -> dict[str, Any]:
            run, key = ctx.run, _key(ctx)
            body = thaw(ctx.body)
            if not isinstance(body, Mapping):
                raise ValidationError(f"{kind} body must be an object")
            pid = derived_id("art", f"{PROPOSAL_RECORD}:{run.run_id}:{key}")
            bd = record_digest({"kind": kind, "body": body})
            with engine.store.read() as u:
                prior = u.projections.get(f"record:{PROPOSAL_RECORD}", pid)
            if prior is not None:
                if prior.data.get("body_digest") != bd:
                    raise Conflict(f"idempotency key {key} was used for a different {kind} proposal")
                return dict(thaw(prior.data["committed"]))
            if (ctx.task or {}).get("kind") != "RESEARCH" or (ctx.task or {}).get("id") != run.task_id:
                raise PolicyDenied(f"{kind} is committed only for the proposing RESEARCH task")
            actor = run_actor(ctx)
            art = body.get(artifact_key) if artifact_key else body
            if not isinstance(art, Mapping):
                raise ValidationError(f"{kind} body needs {artifact_key}")
            by = (art.get("produced_by") or {}) if isinstance(art.get("produced_by"), Mapping) else {}
            if dict(by.get("principal") or {}) != actor or by.get("run_id", run.run_id) != run.run_id \
                    or by.get("task_id", run.task_id) != run.task_id:
                raise PolicyDenied("produced_by must be the proposing run (principal <role>:<run_id>, agent_role)")
            proj = commit(ctx, dict(art), actor, key)
            committed = {"entity": f"record:{entity}", "id": proj.entity_id, "version": int(proj.version)}
            engine.put_record(PROPOSAL_RECORD, pid, {"kind": kind, "run_id": run.run_id, "body_digest": bd,
                                                    "committed": committed},
                              project_id=run.project_id, actor=CONTROLLER, idempotency_key=f"proposal:{key}")
            return committed
        return committer

    def plan(ctx, art, actor, key):
        return controller.commit_plan_update(project_id=ctx.run.project_id, task_id=controller.root(ctx.run.task_id),
                                             run_id=ctx.run.run_id, plan=art, actor=actor, idempotency_key=key)

    def evidence(ctx, art, actor, key):
        return controller.add_evidence(project_id=ctx.run.project_id, task_id=controller.root(ctx.run.task_id), run_id=ctx.run.run_id,
                                       ledger=art, actor=actor, idempotency_key=key,
                                       stopping_reason=thaw(ctx.body).get("stopping_reason"))

    def spike(ctx, art, actor, key):
        prof = run_profile(ctx.run) if run_profile is not None else None
        if prof != EXPERIMENT_PROFILE:
            raise PolicyDenied(f"spike_report.submit: the run's sandbox profile is {prof!r}, not {EXPERIMENT_PROFILE} "
                               "(no run-profile port composed = refused)")
        return controller.submit_spike(project_id=ctx.run.project_id, task_id=controller.root(ctx.run.task_id), report=art,
                                       profile=prof, actor=actor, idempotency_key=key)

    def report(ctx, art, actor, key):
        return controller.submit_report(project_id=ctx.run.project_id, task_id=controller.root(ctx.run.task_id), report=art,
                                        actor=actor, idempotency_key=key)

    return {"research_plan.update": guarded("research_plan.update", "plan", plan, RESEARCH_PLAN),
            "research_evidence.add": guarded("research_evidence.add", "claim_ledger", evidence, CLAIM_LEDGER),
            "spike_report.submit": guarded("spike_report.submit", "report", spike, SPIKE),
            "research_report.submit": guarded("research_report.submit", "report", report, REPORT)}


# ---------------------------------------------------------------------------------------------- guards
REPEATS = "repeats"          # task data the controller writes: the ended research task whose question this one asks again


def repeated_by(view: Any, project_id: str, task_id: str) -> str:
    """The task that now stands for this research question: itself, or the last one that repeats it."""
    by = {t.data[REPEATS]: t.entity_id for t in view.projections("task") if t.data.get("project_id") == project_id
          and t.data.get("kind") == "RESEARCH" and t.data.get(REPEATS) and t.state not in INACTIVE_TASK_STATES
          and (t.data.get("created_by") or {}).get("kind") == "service"}
    seen = {task_id}
    while (n := by.get(task_id)) is not None and n not in seen:
        task_id = n
        seen.add(n)
    return task_id


def asks_no_more(view: Any, project_id: str, task_id: str) -> str | None:
    """Why this research task does not ask its question any more (it is gone, was withdrawn, or another task asks it again); None: it does.
    The one rule for its experiments and for their reports (V-ZAE-03, V-ZCE-01)."""
    t = view.projection("task", task_id)
    if t is None or t.state in INACTIVE_TASK_STATES:
        return f"its research task {task_id} is {'gone' if t is None else t.state}"
    now_by = repeated_by(view, project_id, task_id)
    return f"research task {now_by} asks the question of {task_id} again" if now_by != task_id else None


def research_task_ids(view: Any, project_id: str) -> list[str]:
    return sorted(p.entity_id for p in view.projections("task")
                  if p.data.get("project_id") == project_id and p.data.get("kind") == "RESEARCH"
                  and p.state not in INACTIVE_TASK_STATES and not p.data.get(RESEARCH_OF) and not p.data.get(ROUND_OF)
                  and repeated_by(view, project_id, p.entity_id) == p.entity_id)


def research_resolved(controller: ResearchController, approvals_on_view: Callable[[Any], Any]) -> Callable:
    """P05 on the automated route: (ctx) -> (ok, reason). `approvals_on_view(view)` gives the approval port over the
    guard's view (A: design_stage.granted_on with the guard clock)."""
    def guard(ctx: Any):
        pid = ctx.entity.entity_id if ctx.machine == "project" else ctx.command.project_id
        return controller.on_view(ctx.view, approvals_on_view(ctx.view)).project_resolved(pid, research_task_ids(ctx.view, pid))
    return guard


def research_dependency(controller: ResearchController, approvals_on_view: Callable[[Any], Any]) -> Callable:
    """(view, project_id, research_task_id) -> (ok, reason) for a dependant of a RESEARCH task (FR-RS-11)."""
    def check(view: Any, project_id: str, research_task_id: str):
        return controller.on_view(view, approvals_on_view(view)).dependency_ok(
            project_id, repeated_by(view, project_id, research_task_id))
    return check


__all__ = ["KINDS", "PROPOSAL_RECORD", "proposal_committers", "research_dependency", "research_resolved",
           "research_task_ids", "run_actor", "REPEATS", "repeated_by", "asks_no_more"]
