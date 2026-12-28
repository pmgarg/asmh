"""What the operations loop (C16) takes and gives: the records it is told, the facts it reads from the release pipeline
(C15) and the settings it is run with (LLD-C16; FR-OP-01 to FR-OP-07).

Trust: an `Alert` is the word of a monitoring system and decides nothing but that somebody looks. Everything that opens a
way to production is read from the control plane's own state, from signed evidence, or through `ReleaseFacts`, whose
implementation is C15's and reads the release machine, the settled MERGE intents and the target itself.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol, Sequence

OPERATIONS_PHASE = 6
SEVERITIES = ("SEV1", "SEV2", "SEV3", "SEV4")                       # K5 entities/incident, worst first
HEALTHY, FAILED, UNKNOWN = "HEALTHY", "FAILED", "UNKNOWN"

# the kinds of incident; the kind says what must be true before the incident is over
HEALTH_FAILURE = "PRODUCTION_HEALTH_FAILURE"      # a release exposed to production answered its health question wrongly
RELEASE_REFUSED = "DEPLOYED_RELEASE_REFUSED"      # the release decision, run again, refuses what production is exposed to
HEALTH_UNOBSERVED = "PRODUCTION_HEALTH_UNOBSERVED"    # nobody could look, several times running
MONITORING_ALERT = "MONITORING_ALERT"             # an alert of the monitoring integration
ROLLBACK_FAILED = "ROLLBACK_FAILED"               # K2 L15: a rollback could not be confirmed

# what the incident asks of the release pipeline while it is open
ROLLBACK, SUSPEND, ESCALATE, WATCH = "ROLLBACK", "SUSPEND_AND_REPAIR", "ESCALATE", "REPAIR"
SUSPENDING = (ROLLBACK, SUSPEND, ESCALATE)        # no release but a repair goes to production (A-R7-2, A-R8-3)


@dataclass(frozen=True)
class Alert:
    """One alert of the monitoring integration (LLD C16.1 `{source, service, signal, labels, value, ts}`), with the
    severity its alert rule carries. Untrusted text: bounded on entry, never an instruction."""
    source: str
    service: str
    signal: str
    ts: str
    severity: str = "SEV3"
    labels: Mapping[str, str] = field(default_factory=dict)
    value: Any = None


@dataclass(frozen=True)
class HealthLook:
    """The answer of ONE real question put to a release where it serves. `status` FAILED: it was reached and answered
    wrongly, or refuses connections while its target answers. UNKNOWN: the look itself could not be made."""
    release_id: str
    status: str
    question: str
    answer: str
    observed_at: str


@dataclass(frozen=True)
class Incident:
    """An open incident as the release machine reads it."""
    incident_id: str
    kind: str
    severity: str
    required_action: str
    release_id: str | None
    opened_seq: int                               # the event sequence it was opened at: order without a clock
    task_id: str | None

    @property
    def suspends(self) -> bool:
        return self.required_action in SUSPENDING


@dataclass(frozen=True)
class IncidentRef:
    incident_id: str
    severity: str
    state: str
    created: bool                                 # False: the alert was attached to an incident that is already open
    task_id: str | None = None                    # the incident's own OPERATIONS task


@dataclass(frozen=True)
class TickReport:
    """What one round of the operations loop saw and did, for one project."""
    looked: tuple[HealthLook, ...] = ()
    opened: tuple[str, ...] = ()
    rollbacks: tuple[str, ...] = ()               # releases whose rollback was asked of the pipeline
    asked: tuple[str, ...] = ()                   # approvals asked of the owner
    resolved: tuple[str, ...] = ()
    problems: tuple[str, ...] = ()                # steps that could not be made; the others went on


class ReleaseFacts(Protocol):
    """What the release machine and C15 tell the operations loop. `view` is a ReadView, so every read belongs to the caller's transaction."""

    def serving(self, view: Any, project_id: str) -> str | None: ...
    def exposed(self, view: Any, project_id: str) -> Sequence[str]: ...
        # every release production traffic reaches now: the serving one and each in CANARY or PROMOTING (R31 CAN-a)
    def rollback_target(self, view: Any, release_id: str) -> str | None: ...
        # the release a rollback of `release_id` would restore now; None = there is none, the incident escalates
    def merged_tasks(self, view: Any, release_id: str) -> Mapping[str, str]: ...
        # task id -> the settled MERGE intent of its change that the release's tree was composed from
    def decision(self, view: Any, release_id: str) -> Sequence[str]: ...
        # the release decision run now, WITHOUT this module's incident refusals: every reason against; empty = passes
    def sbom(self, release_id: str) -> tuple[str, bytes]: ...       # (sha256 digest named by the release, its exact bytes)
    def look(self, release_id: str) -> HealthLook: ...              # asks the running product one real question
    def rollback(self, release_id: str, *, incident_id: str, reason: str) -> None: ...
        # L12 (canary, promotion) or L17 (deployed); idempotent per incident


class EvidenceReader(Protocol):
    """Signed evidence of a project, as the project's evidence store verified it."""

    def current_pass(self, project_id: str, obligation_id: str) -> Sequence[Mapping[str, Any]]: ...
        # K5 verification-evidence records of the obligation: signature verified, not revoked, outcome PASS,
        # CONTROLLER_OBSERVED, oldest first


@dataclass(frozen=True)
class OpsPolicy:
    """The values the LLD marks TBC, with the LLD's own numbers."""
    dedupe_hours: float = 24.0
    blast_radius_threshold: int = 5
    unknown_looks: int = 3                        # looks that could not be made, in a row, before somebody is told
    repair_budget: Mapping[str, float] = field(default_factory=lambda: {"cost_usd": 5.0, "tokens": 2_000_000, "wall_seconds": 7200.0})
    vulnerability_days: Mapping[str, int] = field(default_factory=lambda: {"CRITICAL": 7, "HIGH": 30, "MEDIUM": 90, "LOW": 180})
    eol_notice_days: int = 30
    certificate_notice_days: int = 30
    health_check_days: int = 7


__all__ = [n for n in dict(globals()) if n[:1].isupper() and n not in ("Any", "Mapping", "Protocol", "Sequence")]
