"""Public interface of C16 (LLD-C16): the operations loop of a project whose product serves.

`Operations` is composed by the control plane over its own transition engine. Below phase 6 every operation refuses (R31).
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping, NoReturn, Sequence

from asmh.core.api import Unavailable
from asmh.ops.incidents import IncidentBook
from asmh.ops.interface import *  # noqa: F401,F403
from asmh.ops.interface import Alert, EvidenceReader, Incident, IncidentRef, OpsPolicy, ReleaseFacts, TickReport
from asmh.ops.interface import __all__ as _interface
from asmh.ops.look import HealthLog, Round
from asmh.ops.records import Records


def _not_built(what: str, story: str) -> NoReturn:
    raise Unavailable(f"asmh.ops {what} ({story}) is not built yet and refuses", operation=what, story=story)


class Operations:
    def __init__(self, engine: Any, *, facts: ReleaseFacts, evidence: EvidenceReader, clock: Any, waits: Any,
                 policy: OpsPolicy = OpsPolicy()):
        """`clock`: the plane's clock (`dt()`). `waits`: the plane's WaitBounds, through which every question goes to the
        owner once and durably."""
        self.engine, self.facts, self.evidence, self.clock = engine, facts, evidence, clock
        self.waits, self.policy = waits, policy
        self.records = Records(engine)
        self.health = HealthLog(self.records, clock)
        self.incidents = IncidentBook(self.records, facts, clock, policy, waits, self.health.healthy_now)

    # ---- S6.1.1, S6.1.3: incidents
    def ingest_alert(self, project_id: str, alert: Alert) -> IncidentRef:
        """Alert in: attached to the open incident of the same fault, else a new incident with its own OPERATIONS task."""
        return self.incidents.ingest(project_id, alert)

    def operations_look(self, project_id: str) -> TickReport:
        """One round (called by the plane's maintenance tick): looks at every exposed release, runs the release decision
        again, opens incidents, asks for rollbacks, and resolves what the owner agreed is over."""
        return Round(self.records, self.incidents, self.health, self.facts, self.policy).run(project_id)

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

    # ---- the planner's admission (asmh/sched/admission.py, R31 INC-b)
    def repair_refusal(self, view: Any, planner_task_id: str, add_task: Mapping[str, Any]) -> str | None:
        """Why `add_task` (it names `repairs_incident`) may not be added by this planner task; None = it may."""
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
        _not_built("promotion_refusals", "S6.2.2, S6.2.3")

    def effects(self) -> Mapping[str, Any]:
        """The in-transaction K2 effects this component owns: `incident.create` (L15)."""
        return {"incident.create": self.incidents.rollback_failed}

    # ---- P18 (asmh/sched/predicates.py `retirement_evidence`)
    def retirement_evidence(self, view: Any, project_id: str, task_ids: set) -> set[str]:
        _not_built("retirement_evidence", "S6.1.5")


__all__ = [*_interface, "Operations"]
