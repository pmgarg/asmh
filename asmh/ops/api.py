"""Public interface of C16 (LLD-C16): the operations loop of a project whose product serves.

`Operations` is composed by the control plane over its own transition engine. Below phase 6 every operation refuses (R31).
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import PreconditionFailed
from asmh.ops.drills import DrillTarget, Drills
from asmh.ops.incidents import IncidentBook
from asmh.ops.interface import *  # noqa: F401,F403
from asmh.ops.interface import Alert, EvidenceReader, Incident, IncidentRef, OpsPolicy, ProtectedTests, ReleaseFacts, TickReport
from asmh.ops.interface import __all__ as _interface
from asmh.ops.look import HealthLog, Round
from asmh.ops.maintenance import ITEM, Maintenance
from asmh.ops.records import ENDING, Records
from asmh.ops.reported import WAIT as REPORTED_TEST_WAIT, ShownByTest
from asmh.ops.resilience import BUDGET_RISK, Resilience, checked_declaration, fault_obligation, watch_answer
from asmh.ops.disposal import RetirementRound, WorkFolders
from asmh.ops.retirement import P18_STEPS, Retirement, RetirementReport, RetirementTarget


class Operations:
    def __init__(self, engine: Any, *, facts: ReleaseFacts, evidence: EvidenceReader, clock: Any, waits: Any,
                 approvals: Any = None, policy: OpsPolicy = OpsPolicy(),
                 lifecycle_verify: Callable[[Mapping[str, Any]], bytes | None] | None = None, tests: ProtectedTests | None = None,
                 roles: Callable[[str], Any] | None = None, design: Callable[[Any, str], str | None] = lambda view, project_id: None):
        """`design(view, project)`: the digest of the approved design in force, to which a drill of a product without data is bound (CR-0133). `clock`: the plane's clock (`dt()`, `ts()`). `waits`: the plane's WaitBounds, through which every question goes to
        the owner once and durably. `approvals`: its ApprovalService, for the RISK_ACCEPTANCE of a used-up error budget.
        `lifecycle_verify(envelope)`: the payload signed by the lifecycle manager's key, or None; without it no project is ever
        shown to be retired. `tests`, `roles(who)`: the project's protected tests and the roles a human holds in the plane's directory; without
        them an item about a reported vulnerability stays open."""
        self.engine, self.facts, self.evidence, self.clock = engine, facts, evidence, clock
        self.waits, self.policy = waits, policy
        self.records = Records(engine)
        self.health = HealthLog(self.records, clock)
        self.incidents = IncidentBook(self.records, facts, clock, policy, waits, self.health.healthy_now)
        self.resilience = Resilience(self.records, facts, evidence, clock, self.health, approvals, self.incidents.ask,
                                     self.incidents.said_yes, design)
        self.maintenance = Maintenance(self.records, facts, clock, policy, self.resilience, approvals, self.incidents.ask,
                                       self.incidents.answer, waits, self.incidents.open, ShownByTest(tests, roles, clock))
        self.retirement = Retirement(self.records, clock, approvals, self.incidents.ask, self.incidents.said_yes, lifecycle_verify)

    # ---- S6.1.1, S6.1.3: incidents
    def ingest_alert(self, project_id: str, alert: Alert) -> IncidentRef:
        """Alert in: attached to the open incident of the same fault, else a new incident with its own OPERATIONS task."""
        return self.incidents.ingest(project_id, alert)

    def operations_look(self, project_id: str) -> TickReport:
        """One round (called by the plane's maintenance tick): looks at every exposed release, runs the release decision
        again, opens incidents, asks for rollbacks, and resolves what the owner agreed is over. A project whose owner ended it is looked
        at no more: what is taken away does not answer, and the repairs of that would never let the project end."""
        p = self.records.read(lambda v: v.projection("project", project_id))
        if p is not None and p.state in ENDING:
            return TickReport()
        return Round(self.records, self.incidents, self.health, self.facts, self.policy, {
            "operations declaration": self.resilience.settle, "error budget": self.resilience.ask_for_risk,
            "maintenance": self.maintenance.round}).run(project_id)

    def triage(self, incident_id: str, *, diagnosis: str, evidence_refs: Sequence[Mapping[str, Any]]) -> None:
        """The root cause the incident's own OPERATIONS task found, attached to the incident."""
        self.incidents.triage(incident_id, diagnosis=diagnosis, evidence_refs=evidence_refs)

    def root_cause_evidence(self, incident_id: str) -> Mapping[str, Any]:
        """Release, what serves, changes since the release a rollback would restore, ranked suspects (LLD C16.2)."""
        return self.records.read(lambda v: self.incidents.cause(v, incident_id))

    def resolve(self, incident_id: str) -> None:
        """OPEN or MITIGATED -> RESOLVED. PreconditionFailed unless what serves now holds the repair and is healthy, and the
        owner's own answer to this incident's question is a yes."""
        self.incidents.resolve(incident_id)

    def close(self, incident_id: str) -> None:
        """RESOLVED -> CLOSED, once its tasks have ended."""
        self.incidents.close(incident_id)

    def priority_queue(self, project_id: str) -> list[str]:
        """The open incidents, worst first: severity, then blast radius, then age."""
        return [i.incident_id for i in self.records.read(lambda v: self.incidents.open(v, project_id))]

    # ---- S6.2.2: what must hold before a release goes to production
    def declare(self, project_id: str, declaration: Mapping[str, Any]) -> str | None:
        """Propose the operating targets (objective, dependencies, drills, disclosure intake); they count once the owner said
        yes to exactly this text. Returns the approval asked for."""
        return self.resilience.declare(project_id, declaration)

    def run_drills(self, project_id: str, release_id: str, target: DrillTarget, *, sign: Any, bundle: Any, version: str,
                   **kw: Any) -> dict[str, tuple[str, str]]:
        """Every drill the declaration in force asks of this release, on an isolated copy; signed evidence of each."""
        self.records.require_phase()
        declared = self.records.read(lambda v: self.resilience.in_force(v, project_id))
        if declared is None:
            raise PreconditionFailed("the owner has approved no operations declaration, so nobody knows what a drill must show")
        return Drills(self.records.read, self.clock, sign, bundle, version, **kw).run(project_id, release_id, declared, target)

    # ---- S6.1.4, S6.2.3: maintenance
    def report_vulnerability(self, project_id: str, *, reporter: str, summary: str, severity: str, components: Sequence[str] = ()) -> str:
        """A report from the disclosure intake becomes an item with a deadline; the item's id."""
        return self.maintenance.report(project_id, reporter=reporter, summary=summary, severity=severity, components=components)

    def state_test(self, project_id: str, item_id: str, said: Any, by: Mapping[str, Any]) -> None:
        """`said` {obligation_id, reason}: which test obligation shows that a reported vulnerability is gone. `by`: the authenticated person;
        their role qa is read from the plane's directory."""
        self.maintenance.state_test(project_id, item_id, said, by)

    def unstated_tests(self, project_id: str) -> list[dict[str, Any]]:
        """The reported vulnerabilities that wait for `state_test`, each with the reason."""
        return self.records.read(lambda v: self.maintenance.unstated(v, project_id))

    def note_expiry(self, project_id: str, kind: str, name: str, at: str, source: str) -> None:
        """The day a certificate (CERTIFICATE_EXPIRY) or a dependency (DEPENDENCY_EOL, by package URL) ends."""
        self.maintenance.note_expiry(project_id, kind, name, at, source)

    def accept_risk(self, project_id: str, item_id: str, *, reason: str, until: str) -> str:
        """Ask the owner to live with an item until a day; refused for a critical vulnerability. The approval asked for."""
        return self.maintenance.accept_risk(project_id, item_id, reason=reason, until=until)

    def subject_binds(self) -> Mapping[str, Any]:
        """Binds providers of the approval subjects this component asks about, for the plane's approval guards."""
        return {BUDGET_RISK: self.resilience.risk_binds, ITEM: self.maintenance.risk_binds}

    # ---- the planner's admission (asmh/sched/admission.py, R31 INC-b)
    def repair_refusal(self, view: Any, planner_task_id: str, add_task: Mapping[str, Any]) -> str | None:
        """Why `add_task` may not be added by this OPERATIONS task; None = it may. An incident's task adds REPAIR tasks that name
        `repairs_incident`; a maintenance item's task adds REPAIR tasks, which belong to the item by who added them."""
        planner = view.projection("task", planner_task_id)
        basis = (planner.data.get("authorization_basis") or {}) if planner is not None and planner.data.get("kind") == "OPERATIONS" else {}
        if "repairs_incident" not in add_task and basis.get("kind") == "MAINTENANCE":
            return self.maintenance.repair_refusal(view, planner, add_task)
        return self.incidents.repair_refusal(view, planner_task_id, add_task)

    # ---- read by the release machine (asmh/sched/release_machine.py), in its transaction
    def open_incidents(self, view: Any, project_id: str) -> list[Incident]:
        """Every incident that is not RESOLVED or CLOSED, worst first; `suspends` = only a repair goes to production."""
        return self.incidents.open(view, project_id)

    def repairs(self, view: Any, release_id: str, incident_id: str) -> bool:
        """A merge in that release came from a REPAIR task that this incident's own OPERATIONS task added; for a refused
        release: any other release, because the same decision is run on it at every step (A-R8-3)."""
        return self.incidents.repairs(view, release_id, incident_id)

    def had_health_incident(self, view: Any, release_id: str) -> bool:
        """R31 RB-a: this release once failed in production (whatever became of the incident): never a rollback target."""
        return self.incidents.had_health_incident(view, release_id)

    def promotion_refusals(self, view: Any, project_id: str, release_id: str, now: datetime) -> list[str]:
        """S6.2.2 (SLOs, error budget, drills, fault injection) and S6.2.3 (overdue critical vulnerabilities, published
        intake) together: every reason against promoting this release to production; empty = none."""
        return [*self.resilience.refusals(view, project_id, release_id, now), *self.maintenance.refusals(view, project_id, release_id, now)]

    def monitoring_answer(self, view: Any, project_id: str, release_id: str) -> tuple[str | None, str, dict[str, Any]]:
        """Gate item OPS-3 (asmh/sched/release_gates.py): monitoring, alerts and runbook are present for every component of this release.
        ("PASS" | "FAIL" | None, why, facts); None = nobody can say yet. The facts hold no time and no digest of the declaration: they
        change when the answer does."""
        return self.resilience.watched(view, project_id, release_id, self.clock.dt())

    def effects(self) -> Mapping[str, Any]:
        """The in-transaction K2 effects this component owns: `incident.create` (L15)."""
        return {"incident.create": self.incidents.rollback_failed}

    # ---- S6.1.5, S6.1.2: the end of a project
    def ask_end(self, project_id: str, reason: str, *, target: RetirementTarget, binds: Mapping[str, Any] | None) -> str:
        """Ask the owner to end a project in operation, with the legal holds that `target` finds listed; the approval asked for."""
        return self.retirement.ask_end(project_id, reason, target, binds)

    def end_agreed(self, project_id: str) -> bool:
        """Whether the owner's yes to exactly that question is in force."""
        return self.retirement.agreed(project_id)

    def begin_retirement(self, project_id: str) -> None:
        """P16, once the owner said yes to exactly that question."""
        self.retirement.begin(project_id)

    def retire(self, project_id: str, target: RetirementTarget) -> RetirementReport:
        """One round of the retirement of a RETIRING project (called by the plane's maintenance tick): does and checks the steps
        in their order, up to the first that is not shown to be done."""
        return self.retirement.round(project_id, target)

    def decline_archive(self, project_id: str, reason: str) -> str | None:
        """Ask the owner to retire the project without an archive; until their yes, one is exported."""
        return self.retirement.decline_archive(project_id, reason)

    # P18 (asmh/sched/predicates.py `retirement_evidence`), in its transaction
    def retirement_evidence(self, view: Any, project_id: str, task_ids: set) -> set[str]:
        """Both steps P18 asks for, or none: the signed statement covers the whole checklist."""
        return set() if self.retirement.problem(view, project_id, set(task_ids), self.clock.dt()) else set(P18_STEPS)


__all__ = [*_interface, "DrillTarget", "Drills", "Operations", "REPORTED_TEST_WAIT", "RetirementReport", "RetirementRound",
           "RetirementTarget", "WorkFolders", "checked_declaration", "fault_obligation", "watch_answer"]
