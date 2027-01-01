"""Composition of phases 3 and 6 on the control plane (phase 4 and 5: `release_machine`, `parallel`). One object per plane, from enabled
phase 3; below it nothing of this exists and the plane works as before.

Phase 3: the full discovery review (S3.2.1), the acceptance of increments by the people the discovery plan names (S3.3.2), the project's
knowledge (S3.2.2, S3.3.1) and their owner operations. Phase 6: the binds of the operations loop's own approvals and its round.

CR-0121 (approved 31 December 2026) is in force from phase 3: `ProductValidation.review` demands a validation plan in every discovery report. Where the
text is not deployed (`takes_plans`), `review_report` decides, and a project whose report declares no plan has none in force, which its check says."""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.arch.api import current_design_record
from asmh.core.api import AsmhError, ReadView, Unavailable, thaw
from asmh.discovery.api import EVALUATION, SUBJECT, UPDATE, ProductValidation, review_report, takes_plans
from asmh.discovery.api import CAPABILITY as VALIDATION
from asmh.knowledge.api import CAPABILITY as KNOWLEDGE
from asmh.knowledge.api import CITATIONS, KnowledgeService, approved_names, context_entries, stack_text
from asmh.ops.api import BUDGET_RISK, ITEM
from asmh.policy.api import ORGANISATION_CHANGE, ORGANISATION_TRANSFER, change_binds, transfer_binds
from asmh.sched.design_stage import ADR, ADR_ACCEPTANCE, acceptance_id, adr_problems, content_digest
from asmh.sched.sign_in_reviews import sign_in_binds
from asmh.verify.api import DEPS_FILE, SIGN_IN_SUBJECT, compiled_validation, declared_versions, release_run


def subject_binds(cp: Any) -> dict[str, Callable[[Any, str], Any]]:
    """What approvals of phases 3, 4 and 6 are bound to, for the plane's approval guards."""
    phase = cp._enabled_phase()
    out: dict[str, Callable[[Any, str], Any]] = {}
    if phase >= 3:
        out |= {k: (lambda view, i, k=k: cp.late.validation.binds(view, i, k)) for k in (SUBJECT, EVALUATION, UPDATE)}
    if phase >= 4:
        out[SIGN_IN_SUBJECT] = lambda view, i: sign_in_binds(cp, view, i)      # CR-0132 point 3
    if phase >= 6:
        out |= {k: (lambda view, i, k=k: None if cp.operations is None else cp.operations.subject_binds()[k](view, i)) for k in (BUDGET_RISK, ITEM)}
    if phase >= 7:
        out[ORGANISATION_CHANGE] = change_binds                                # S7.2.2
        out[ORGANISATION_TRANSFER] = transfer_binds
    return out


class LatePhases:
    def __init__(self, cp: Any):
        self.cp, self.phase = cp, cp.engine.enabled_phase
        self.validation = ProductValidation(cp.engine, cp.approvals, clock=cp.clock.iso, human_roles=cp.people,
                                            profiles_of=cp._profiles, compiled=lambda view, pid, commit: compiled_validation(release_run(view, pid, commit)))
        self.knowledge = KnowledgeService(cp.engine, clock=cp.clock.iso, evidence_of=self._evidence_of, versions_of=self._versions_of, revoked=self._revoked,
                                          adr_accepted=self._adr, keep_days=self._keep_days)
        self.retirement: Any = None                             # asmh.ops RetirementRound (S6.1.5), where the plane's data protection is composed
        cp.requirements.discovery_review = lambda *a: (self.validation.review if takes_plans() else review_report)(*a)

    # ---------------------------------------------------------------------------------------------- what the plane knows
    def _evidence_of(self, task_id: str) -> list[Mapping[str, Any]]:
        """The rows the project's own integration controller reads before a merge; no controller attached: none (nothing is verified)."""
        with self.cp.store.read() as u:
            t = u.projections.get("task", task_id)
        ctl = None if t is None or self.cp.phase2 is None else self.cp.phase2.controller(t.data["project_id"])
        return [] if ctl is None else list(ctl.checks.evidence(task_id))

    def _versions_of(self, project_id: str, commit: str) -> dict[str, str]:
        """What the commit declares for the product (asmh.deps.json, the only file that may: CP16-04)."""
        ctl = None if self.cp.phase2 is None else self.cp.phase2.controller(project_id)
        if ctl is None:
            raise Unavailable("no integration controller is composed: the versions of a commit cannot be read")
        return declared_versions(ctl.host.file_reader(commit)(DEPS_FILE))

    def _data_statement(self, project_id: str) -> dict[str, Any] | None:
        """A later request that a person accepted has no data statement yet (CR-0029); no task of it starts before."""
        with self.cp.store.read() as u:
            project = ReadView(u).projection("project", project_id)
        if project is None or project.data.get("change_request") is None or self.cp.data_admission_recorded(project_id):
            return None
        return {"change_request": project.data["change_request"], "request_ref": thaw(project.data["request_ref"]),
                "action": "sign where the data of this request come from, as for the first one (tools/reviewer_cli.py data-admission)"}

    def _revoked(self, project_id: str) -> list[str]:
        store = self.cp.evidence_store_of(project_id) if self.cp.evidence_store_of else None
        return [] if store is None else sorted(store.revoked_ids())

    def _keep_days(self, project_id: str) -> int | None:
        """The project's retention period of its memory (NFR-PR-02); None: this plane has no data protection, and no period either."""
        dp = self.cp.data_protection
        return None if dp is None else dp.store._days(project_id, "PROJECT_MEMORY")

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

    # ---------------------------------------------------------------------------------------------- the approved stack (S3.2.2, FR-KN-02)
    def _stack(self, project_id: str, view: Any = None) -> tuple[Mapping[str, Any] | None, str | None]:
        """The catalogue in the owner's signed research decision in force, and the profile its entries are read for: the project's, if it has one."""
        if view is None:
            with self.cp.store.read() as u:
                return self._stack(project_id, ReadView(u))
        research = self.cp.phase2_research
        if research is None or (catalogue := research.granted(project_id, "stack_catalogue", view)) is None:
            return None, None
        profiles = self.cp.active_profiles(view, project_id)
        return catalogue, profiles[0] if len(profiles) == 1 else None

    def stack_names(self, project_id: str, view: Any = None) -> tuple[str, ...]:
        """What the depth of a research (C09.1) and the admission of a dependency (C19.5) take as approved."""
        catalogue, profile = self._stack(project_id, view)
        return approved_names(catalogue, profile=profile)

    def memory_entries(self, view: Any, project_id: str, *, query: str, max_chars: int) -> tuple[list[dict[str, Any]], list[str]]:
        """What an agent is served of the project's memory (S3.3.1): verified, fresh and bound to nothing the project left."""
        return context_entries(view, project_id, now=self.cp.clock.iso(), query=query, max_chars=max_chars,
                               keep_days=self._keep_days(project_id))

    def stack_text(self, project_id: str) -> str | None:
        """The approved stack as an input of a task's context."""
        catalogue, profile = self._stack(project_id)
        return stack_text(catalogue, profile=profile)

    def cite(self, project_id: str) -> int:
        """AT-FR-KN-02: what the current design record rests on, recorded once for each design, catalogue and set of versions."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            design = current_design_record(view, project_id)
            catalogue, profile = self._stack(project_id, view)
            before = len(view.projections(f"record:{CITATIONS}"))
        if design is None or catalogue is None:
            return 0
        self.knowledge.cite(project_id, catalogue, content_digest(design.data), profile=profile)
        with self.cp.store.read() as u:
            return len(u.projections.list(f"record:{CITATIONS}")) - before

    # ---------------------------------------------------------------------------------------------- the rounds
    def register_jobs(self, jobs: Any, project_id: str, every: float) -> None:
        jobs.register("knowledge", every, lambda: len(self.knowledge.round(project_id)) + self.cite(project_id))
        jobs.register("increment_acceptance", every, lambda: self.validation.round(project_id))
        if (paper := self.cp._paper) is not None:      # its checks and the clean replay take long: a job of its own
            jobs.register("paper_to_code", every, lambda: None if self.ending(project_id) else paper.turn(project_id))
        if self.phase >= 5:                                     # S5.4.3 (CR-0150): change requests that are answered, notices nobody waits for
            jobs.register("coordination", every, lambda: len(self.cp.coordination.step(project_id)))
        if self.phase >= 6:                                     # composed with the release path, which may come after the jobs
            jobs.register("operations_look", every, lambda: self.cp.operations and self.cp.operations.operations_look(project_id))
            jobs.register("retirement", every, lambda: self.retirement and self.retirement.turn(project_id))

    def ending(self, project_id: str) -> bool:
        """Its owner ended the project: a job that writes to its folders would bring back what the retirement deletes."""
        with self.cp.store.read() as u:
            p = ReadView(u).projection("project", project_id)
        return p is not None and p.state in ("RETIRING", "RETIRED")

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
            return {"entry": done.entry_id, "status": done.status.value} if capability == KNOWLEDGE else {operation: thaw(done)}
        return apply

    def questions(self, project_id: str) -> dict[str, Any]:
        """What of phase 3 waits for the owner, for the signing round's file; a part that cannot be read says so."""
        def entries() -> Any:
            got = self.knowledge.open_items(project_id)
            return got if got["entries"] else None
        out: dict[str, Any] = {}
        for name, read in (("knowledge", entries), ("outcomes", lambda: self.validation.outcome_items(project_id)),
                           ("discovery_report", lambda: self.validation.report_question(project_id)),
                           ("data_statement", lambda: self._data_statement(project_id))):
            try:
                if got := read():
                    out[name] = got
            except AsmhError as e:
                out[name] = {"unread": e.detail}
        return out
