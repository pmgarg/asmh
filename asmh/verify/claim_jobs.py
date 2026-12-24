"""CLAIM_CHECK jobs (LLD C09.5, C13.14; K2 AUTH-4; FR-RS-06, SR-12, SR-13): the verification controller orders the
independent claim check of one research task's claim ledger (and of its latest report, when that is not audited).

Only this service creates the job: service principal asmh-verification-controller, basis ASSURANCE_ORDER, role
verifier, profile semantic_judge. The job runs as its own task and run, so its session is never the research agent's.

What is trusted: the committed records the caller read (ledger id and content digest, research plan (level 1: the
task's research record) id and digest,
report id and version digest), written on the job as its order. A job answers for exactly those versions: the research
controller refuses a submission when the ledger moved on. Absent ledger or digest: no job (ValidationError). The same
versions ordered twice give the same job (idempotent, also after a restart), a new version gives a new job.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping

from asmh.core.api import NotFound, PolicyDenied, ValidationError, new_id, record_digest, thaw
from asmh.verify.jobs import CONTROLLER, order_verification_job

CLAIM_CHECK_ORDER = "claim_check_order"


@dataclass
class ClaimCheckJobService:
    engine: Any
    clock: Callable[[], str]
    max_attempts: int = 2

    def jobs(self, project_id: str, research_task_id: str) -> list[Any]:
        """Every claim-check job of one research task, oldest first (task projections)."""
        with self.engine.store.read() as u:
            return sorted((p for p in u.projections.list("task") if p.data.get("project_id") == project_id
                           and (p.data.get(CLAIM_CHECK_ORDER) or {}).get("task_id") == research_task_id),
                          key=lambda p: (str(p.data.get("created_at")), p.entity_id))

    def order(self, *, project_id: str, research_task_id: str, ledger_id: str, ledger_digest: str, request_id: str,
              request_digest: str, report_id: str | None, report_digest: str | None, budget: Mapping[str, Any]) -> str:
        for name, v in (("ledger_id", ledger_id), ("ledger_digest", ledger_digest), ("request_id", request_id),
                        ("request_digest", request_digest)):
            if not isinstance(v, str) or not v:
                raise ValidationError(f"a claim check is ordered for committed records only: {name} is missing")
        if (report_id is None) != (report_digest is None):
            raise ValidationError("a report is ordered with its version digest")
        with self.engine.store.read() as u:
            t = u.projections.get("task", research_task_id)
        if t is None or t.data.get("kind") != "RESEARCH":
            raise NotFound(f"no research task {research_task_id}")
        if t.data.get("project_id") != project_id:
            raise PolicyDenied("the research task belongs to another project")
        binding = {"task_id": research_task_id, "ledger_id": ledger_id, "ledger_digest": ledger_digest,
                   "report_id": report_id, "report_digest": report_digest}
        same = [p for p in self.jobs(project_id, research_task_id) if thaw(p.data[CLAIM_CHECK_ORDER]) == binding]
        if same:                                 # one job per checked version, whatever became of it: a job that
            return same[-1].entity_id            # failed terminally is escalated by K2 T14, never silently repeated
        tid = new_id("tsk")
        task = order_verification_job(
            ordered_by=CONTROLLER, task_id=tid, project_id=project_id, assurance_type="CLAIM_CHECK",
            subject_ref={"artifact_id": ledger_id, "digest": ledger_digest},
            request_ref={"artifact_id": request_id, "digest": request_digest},
            objective=f"Independent claim check of research task {research_task_id}",
            completion_check="claim_verdict.submit accepted by the research controller",
            requirement_refs=[], risk_class=str(t.data.get("risk_class") or "MEDIUM"), budget=dict(budget),
            created_at=self.clock(), max_attempts=self.max_attempts)
        data = {k: v for k, v in task.items() if k not in ("id", "version", "state")}
        data[CLAIM_CHECK_ORDER] = binding
        self.engine.create("task", tid, project_id=project_id, actor=dict(CONTROLLER),
                           idempotency_key=f"claim-check:{record_digest(binding)}", data=data)
        return tid


__all__ = ["CLAIM_CHECK_ORDER", "ClaimCheckJobService"]
