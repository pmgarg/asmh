"""S4.2.1: level 5 checks of a release in staging: smoke, recovery, rollback rehearsal, and with data the migration (FR-RL-06, FR-RL-07)."""
from __future__ import annotations



from asmh.release._refuse import not_built

SMOKE, RECOVERY, ROLLBACK_REHEARSAL, MIGRATION = "smoke", "recovery", "rollback_rehearsal", "migration"
CHECKS = (SMOKE, RECOVERY, ROLLBACK_REHEARSAL)


class StagingChecks:
    def run(self, release_id: str) -> tuple[str, ...]:
        """Runs every due check on the deployed release and has the verification controller sign one level 5 record each; their ids."""
        not_built("S4.2.1", "staging checks")
