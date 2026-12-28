"""Public interface of C16 (LLD-C16): the operations loop of a project whose product serves.

`Operations` is composed by the control plane over its own transition engine. Below phase 6 every operation refuses.
SIGNATURES ONLY in this commit: each body refuses by name until its story is built.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping, NoReturn, Sequence

from asmh.core.api import Unavailable
from asmh.ops.interface import *  # noqa: F401,F403
from asmh.ops.interface import Alert, EvidenceReader, Incident, IncidentRef, OpsPolicy, ReleaseFacts, TickReport
from asmh.ops.interface import __all__ as _interface


def _not_built(what: str, story: str) -> NoReturn:
    raise Unavailable(f"asmh.ops {what} ({story}) is not built yet and refuses", operation=what, story=story)


class Operations:
    def __init__(self, engine: Any, *, facts: ReleaseFacts, evidence: EvidenceReader, clock: Any, approvals: Any = None,
                 policy: OpsPolicy = OpsPolicy()):
        self.engine, self.facts, self.evidence, self.clock = engine, facts, evidence, clock
        self.approvals, self.policy = approvals, policy

    # ---- S6.1.1, S6.1.3: incidents
    def ingest_alert(self, project_id: str, alert: Alert) -> IncidentRef:
        """Alert in: attached to the open incident of the same fault, else a new incident with its own OPERATIONS task."""
        _not_built("ingest_alert", "S6.1.1")

    def operations_look(self, project_id: str) -> TickReport:
        """One round (called by the plane's maintenance tick): looks at every exposed release, runs the release decision
        again, opens incidents, asks for rollbacks, and resolves what the owner agreed is over."""
        _not_built("operations_look", "S6.1.1")

    def triage(self, incident_id: str, *, diagnosis: str, evidence_refs: Sequence[Mapping[str, Any]]) -> None:
        """The root cause the incident's own OPERATIONS task found, attached to the incident."""
        _not_built("triage", "S6.1.3")

    def root_cause_evidence(self, incident_id: str) -> Mapping[str, Any]:
        """Deployment, release, changes since the last healthy release and ranked suspect changes (LLD C16.2)."""
        _not_built("root_cause_evidence", "S6.1.3")

    def resolve(self, incident_id: str) -> None:
        """OPEN or MITIGATED -> RESOLVED. PreconditionFailed unless what serves now holds the repair and is healthy, and the
        owner's ESCALATION approval on this incident is granted and current."""
        _not_built("resolve", "S6.1.1")

    def close(self, incident_id: str) -> None:
        """RESOLVED -> CLOSED, once its repair tasks have ended."""
        _not_built("close", "S6.1.1")

    def priority_queue(self, project_id: str) -> list[str]:
        _not_built("priority_queue", "S6.1.3")

    # ---- the planner's admission (asmh/sched/admission.py, R31 INC-b)
    def repair_refusal(self, view: Any, planner_task_id: str, add_task: Mapping[str, Any]) -> str | None:
        """Why `add_task` (a REPAIR naming `repairs_incident`) may not be added by this planner task; None = it may."""
        _not_built("repair_refusal", "S6.1.1")

    # ---- read by the release machine (asmh/sched/release_machine.py), in its transaction
    def open_incidents(self, view: Any, project_id: str) -> list[Incident]:
        """Every incident that is not RESOLVED or CLOSED, worst first; `required_action` in SUSPENDING suspends production."""
        _not_built("open_incidents", "S6.1.1")

    def repairs(self, view: Any, release_id: str, incident_id: str) -> bool:
        """Only when a merge in that release came from a REPAIR task that names the incident and was merged after it opened;
        for a refused release: any other release, because the same decision is run on it at every step (A-R8-3)."""
        _not_built("repairs", "S6.1.1")

    def had_health_incident(self, view: Any, release_id: str) -> bool:
        """R31 RB-a: this release once failed in production (whatever became of the incident): never a rollback target."""
        _not_built("had_health_incident", "S6.1.1")

    def promotion_refusals(self, view: Any, project_id: str, release_id: str, now: datetime) -> list[str]:
        """S6.2.2 (SLOs, error budget, drills, fault injection) and S6.2.3 (overdue critical vulnerabilities, published
        intake) together: every reason against promoting this release to production; empty = none."""
        _not_built("promotion_refusals", "S6.2.2, S6.2.3")

    def effects(self) -> Mapping[str, Any]:
        """The in-transaction K2 effects this component owns: `incident.create` (L15)."""
        _not_built("effects", "S6.1.1")

    # ---- P18 (asmh/sched/predicates.py `retirement_evidence`)
    def retirement_evidence(self, view: Any, project_id: str, task_ids: set) -> set[str]:
        _not_built("retirement_evidence", "S6.1.5")


__all__ = [*_interface, "Operations"]
