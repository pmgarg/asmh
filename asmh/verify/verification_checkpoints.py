"""VERIFICATION checkpoints of verifying tasks (S1.3.1 with A; FR-CP-04, LLD C02.4; CP19-07 equivalent search).

FR-CP-04: a checkpoint at every task state change and at intervals. A writes RUN checkpoints while a run is RUNNING
(ControlPlane.checkpoint_live_runs). Nothing wrote the VERIFICATION scope, so a VERIFYING task never had one and every
transition guarded by ``checkpoint_current`` from VERIFYING (T07) was refused for good.

The verification controller knows what a verification checkpoint records: ``verification_checkpoint(task)`` gives
{completed_levels, evidence_ids} from the controller's OWN obligation set of the task's CURRENT run (nothing completed
while the job runs or after the run's set was set aside) and the context digest of the verification job the controller
recorded (candidate, run, suite, environment: what a restart would verify again). ``checkpoint_verifying(engine, write,
project_id)`` writes one through A's ``Checkpoints.write`` for each VERIFYING task of the project whose latest
VERIFICATION checkpoint is missing or behind the task (task version changed: the entry into VERIFYING, the job record,
the obligation set, a route step), and nothing for a task whose checkpoint is current, so it serves both the
"every state change" and the "interval" rule from one call: the controller calls it after each worker turn (port
``VerificationController.checkpoint``) and A may call it from its periodic loop.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, record_digest, thaw
from asmh.verify.jobs import CONTROLLER

CHECKPOINT_RECORD = "record:checkpoint"


def verification_checkpoint(task: Mapping) -> tuple[str, dict]:
    """(context_bundle_digest, {completed_levels, evidence_ids}) for a verifying task's data (controller record only)."""
    d = thaw(task)
    run_id = d.get("current_run_id")
    obs = d.get("obligation_set")
    done = isinstance(obs, Mapping) and obs.get("by") == CONTROLLER["id"] and obs.get("run_id") == run_id
    levels = sorted({int(x) for x in (obs.get("levels") or []) if isinstance(x, int)}) if done else []
    evidence = sorted({str(o["evidence_id"]) for o in (obs.get("observed") or []) if isinstance(o, Mapping)
                       and o.get("evidence_id")}) if done else []
    job = d.get("verification_job")
    job = dict(job) if isinstance(job, Mapping) and job.get("by") == CONTROLLER["id"] and job.get("run_id") == run_id \
        else {}
    context = record_digest({"task_id": d.get("id"), "run_id": run_id,
                             **{k: job.get(k) for k in ("candidate", "candidate_digest", "environment_digest", "suite",
                                                        "attempt_id")}})
    return context, {"completed_levels": levels, "evidence_ids": evidence}


def _latest(view_u: Any, task_id: str) -> dict | None:
    best = None
    for p in view_u.projections.list(CHECKPOINT_RECORD):
        d = thaw(p.data)
        if d.get("key") == task_id and d.get("scope") == "VERIFICATION" and (best is None or d["seq"] > best["seq"]):
            best = d
    return best


def checkpoint_verifying(engine: Any, write: Callable[..., Any], project_id: str) -> list[dict]:
    """Write a VERIFICATION checkpoint for every VERIFYING task of the project whose latest one is missing or behind
    the task. Returns one entry per task considered: {task, action WRITTEN|CURRENT|ERROR, seq?, reason?}. An error
    (a task that moved on meanwhile, a store refusal) is reported, never raised: T07 then stays refused (fail closed)."""
    out = []
    with engine.store.read() as u:
        tasks = [(p.entity_id, p.version, thaw(p.data)) for p in u.projections.list("task")
                 if p.state == "VERIFYING" and p.data.get("project_id") == project_id]
        latest = {tid: _latest(u, tid) for tid, _v, _d in tasks}
    for tid, version, data in sorted(tasks):
        cp = latest[tid]
        if cp is not None and cp.get("task_version") == version:
            out.append({"task": tid, "action": "CURRENT", "seq": cp["seq"]})
            continue
        ctx, facts = verification_checkpoint(dict(data, id=tid))
        try:
            rec = write(task_id=tid, context_bundle_digest=ctx, verification=facts)
            out.append({"task": tid, "action": "WRITTEN", "seq": rec.get("seq")})
        except AsmhError as e:
            out.append({"task": tid, "action": "ERROR", "reason": f"{type(e).__name__}: {e}"[:300]})
    return out


__all__ = ["checkpoint_verifying", "verification_checkpoint"]
