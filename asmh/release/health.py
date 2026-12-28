"""Health of a deployed release, measured at the target by the plane itself (FR-RL-06; K2 L11, L12, L14; avoid-list 40)."""
from __future__ import annotations

from dataclasses import dataclass


from asmh.release._refuse import not_built

HEALTH = "release_health"                      # record:release_health


@dataclass(frozen=True)
class HealthReading:
    environment: str
    release_id: str
    revision: str | None                       # the intent id of the deployment that answered
    percent: int                               # share of the traffic this revision had while it was measured
    asked: int
    failed: int
    slowest_ms: float
    started_at: str
    ended_at: str
    verdict: str                               # HEALTHY | FAILED (reached, answered wrongly or too late) | UNKNOWN (could not ask)
    reason: str


class HealthWatch:
    def read(self, release_id: str, environment: str) -> HealthReading:
        """Asks real questions of the product at the target now. Records nothing."""
        not_built("S4.2.1", "health reading")

    def observe(self, release_id: str) -> HealthReading:
        """`read` for a release that is exposed to production, kept as a record that `health_ok` reads."""
        not_built("S4.2.1", "health watch")
