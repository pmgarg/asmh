"""S4.1.2 and S4.5.2: the deployment verifier (FR-RL-03, FR-RL-04, NFR-SE-09; K3 sections 5 and 6)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from asmh.release._refuse import not_built

ACCEPT, REFUSE = "ACCEPT", "REFUSE"


@dataclass(frozen=True)
class VerifyDecision:
    decision_id: str
    outcome: str                               # ACCEPT | REFUSE
    first_failing_check: str | None            # e.g. "provenance.builder_id"
    reason: str
    checked: tuple[str, ...]                   # the checks that passed, in the order of K3 section 5
    digests: tuple[str, ...]


class DeploymentVerifier:
    def verify_for_deploy(self, view: Any, release_id: str, stage: str) -> VerifyDecision:
        """K3 section 5 on what is in force now. Any failure and any exception is a REFUSE; it never raises and writes nothing."""
        not_built("S4.1.2", "deployment verification")

    def claim_refusal(self, view: Any, intent: Mapping[str, Any]) -> str | None:
        """For the executor's claim (I01, beside `intent_authorization_current`): why this DEPLOY_* intent may not be performed now, or None.
        A refused claim aborts the intent (I08). ROLLBACK is not decided here (K2: always authorised). Other kinds: None."""
        not_built("S4.1.2", "deployment verification at the claim")


def manifest_refusal(manifest: Mapping[str, Any]) -> str | None:
    """FR-RL-04: why a deployment manifest is refused: every artifact is named by its sha256 digest, never by a tag."""
    not_built("S4.1.2", "digest-only manifests")
