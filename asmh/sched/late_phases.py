"""Composition of phases 3 and 6 on the control plane (phase 4 and 5: `release_machine`, `parallel`). One object per plane, from enabled
phase 3; below it nothing of this exists and the plane works as before.

Phase 3: the full discovery review (S3.2.1), the acceptance of increments by the people the discovery plan names (S3.3.2), the project's
knowledge (S3.2.2, S3.3.1) and their owner operations. Phase 6: the binds of the operations loop's own approvals and its round.

CR-0121 is not approved: until it is, `ProductValidation.review` (which demands a validation plan in every discovery report) does not decide a
submission; `review_report` does, and a project whose report declares no plan has none in force, which its check says."""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, ReadView, thaw
from asmh.discovery.api import CHECK, SUBJECT, ProductValidation, review_report
from asmh.discovery.api import CAPABILITY as VALIDATION
from asmh.knowledge.api import CAPABILITY as KNOWLEDGE
from asmh.knowledge.api import KnowledgeService
from asmh.ops.api import BUDGET_RISK, ITEM
from asmh.sched.design_stage import ADR, ADR_ACCEPTANCE, acceptance_id, adr_problems, content_digest


def subject_binds(cp: Any) -> dict[str, Callable[[Any, str], Any]]:
    """What approvals of phases 3 and 6 are bound to, for the plane's approval guards."""
    phase = cp._enabled_phase()
    out: dict[str, Callable[[Any, str], Any]] = {}
    if phase >= 3:
        out[SUBJECT] = lambda view, i: cp.late.validation.binds(view, i)
    if phase >= 6:
        out |= {k: (lambda view, i, k=k: None if cp.operations is None else cp.operations.subject_binds()[k](view, i)) for k in (BUDGET_RISK, ITEM)}
    return out


class LatePhases:
    def __init__(self, cp: Any):
        self.cp, self.phase = cp, cp.engine.enabled_phase
        self.validation = ProductValidation(cp.engine, cp.approvals, clock=cp.clock.iso, human_roles=cp.directory.human_roles,
                                            profiles_of=cp._profiles)
        self.knowledge = KnowledgeService(cp.engine, clock=cp.clock.iso, evidence_of=self._evidence_of, revoked=self._revoked,
                                          adr_accepted=self._adr)
        cp.requirements.discovery_review = review_report

    # ---------------------------------------------------------------------------------------------- what the plane knows
    def _evidence_of(self, task_id: str) -> list[Mapping[str, Any]]:
        """The rows the project's own integration controller reads before a merge; no controller attached: none (nothing is verified)."""
        with self.cp.store.read() as u:
            t = u.projections.get("task", task_id)
        ctl = None if t is None or self.cp.phase2 is None else self.cp.phase2.controller(t.data["project_id"])
        return [] if ctl is None else list(ctl.checks.evidence(task_id))

    def _revoked(self, project_id: str) -> list[str]:
        store = self.cp.evidence_store_of(project_id) if self.cp.evidence_store_of else None
        return [] if store is None else sorted(store.revoked_ids())

    def _adr(self, project_id: str, adr_id: str) -> str | None:
        """None: the ADR is accepted in its present text and still valid (what the design gate asks of it)."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            adr = view.projection(f"record:{ADR}", adr_id)
            if adr is None or adr.data.get("project_id") != project_id:
                return f"{adr_id} is no ADR of this project"
            acc = view.projection(f"record:{ADR_ACCEPTANCE}", acceptance_id(adr_id))
            if acc is None or acc.data.get("adr_digest") != content_digest(adr.data):
                return f"{adr_id} is not accepted in its present text"
            return next(iter(adr_problems(view, project_id, adr, self.cp.clock.dt())), None)

    # ---------------------------------------------------------------------------------------------- the rounds
    def register_jobs(self, jobs: Any, project_id: str, every: float) -> None:
        jobs.register("knowledge", every, lambda: len(self.knowledge.round(project_id)))
        jobs.register("increment_acceptance", every, lambda: len(self.validation.ask(project_id)))
        if self.phase >= 6 and self.cp.operations is not None:
            jobs.register("operations_look", every, lambda: self.cp.operations.operations_look(project_id))

    def acceptance_check(self, view: Any, project_id: str, release_id: str | None = None) -> tuple[str, str]:
        """The gate check `product_validation.accepted` (profile PVP-1)."""
        return self.validation.check(view, project_id, self.cp.clock.dt(), release_id)

    # ---------------------------------------------------------------------------------------------- the owner's operations
    def owner_operation(self, capability: str, operation: str) -> Callable[[str, dict, dict], dict] | None:
        service = {KNOWLEDGE: self.knowledge, VALIDATION: self.validation}.get(capability)
        if service is None:
            return None

        def apply(project_id: str, target: dict, grant: dict) -> dict:
            done = service.decide(project_id, operation, target, {"decided_by": grant["decided_by"], "authorization": grant["authorization"]})
            return {"entry": done.entry_id, "status": done.status.value} if capability == KNOWLEDGE else {"reading": thaw(done)}
        return apply

    def questions(self, project_id: str) -> dict[str, Any]:
        """What of phase 3 waits for the owner, for the signing round's file; a part that cannot be read says so."""
        def entries() -> Any:
            got = self.knowledge.open_items(project_id)
            return got if got["entries"] else None
        out: dict[str, Any] = {}
        for name, read in (("knowledge", entries), ("outcomes", lambda: self.validation.outcome_items(project_id))):
            try:
                if got := read():
                    out[name] = got
            except AsmhError as e:
                out[name] = {"unread": e.detail}
        return out
