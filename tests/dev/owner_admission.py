"""The owner's signed data admission for a paid run whose driver makes its own project: a paired baseline (research_slice.py) and the design
evaluation with a model (design_eval_model.py). Owner decision 21 of 2026-12-27: a paid run's data are admitted by the owner's registered
key only, before the first model call; a key the driver makes admits nothing that is paid for (review findings V-TB-02, V-TB-04)."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import TRIAL_RUNNER
from asmh.evals.api import DataAdmissionChannel, RequirementReviewChannel, protocol_digest
from tests.dev import kvm_real_model_trial as K
from tests.dev import test_integration_flow as F
from tests.dev.k5_fixtures import k5_project

FOLDER = "data-admission"                       # below the run's state directory, where tools/owner_round.py looks


def wait_s() -> float:
    return float(os.environ.get("ASMH_DATA_ADMISSION_WAIT_S") or K.DATA_ADMISSION_WAIT_S)


def owners(trust: Any, directory: Path) -> dict[str, dict]:
    """The people who may sign: each identity with an active owner key in `trust`, the governance reviewer register."""
    return dict(RequirementReviewChannel(directory, trust).principals)


def plane_kw(trust: Any, people: Mapping[str, Any]) -> dict[str, Any]:
    """What a plane needs to verify their signature: the register and the identity directory that knows them."""
    return {"directory": F.Directory({**F.OPERATOR_DIRECTORY.principals, **people}), "reviewer_trust": trust}


def admit(cp: Any, project_id: str, state: Path, people: Mapping[str, Any], *, what: str, source: str, protocol: Mapping[str, Any], trial_id: str,
          arm: str, wait: float) -> None:
    """Create the run's project, owned by `people`, and wait for the owner's signed admission of `what`. Unavailable when none came."""
    cp.engine.create("project", project_id, project_id=project_id, actor=TRIAL_RUNNER, idempotency_key=f"paid-{project_id}", data=k5_project(
        project_id=project_id, risk_class="LOW", owners=[{"kind": "human", "id": o} for o in sorted(people)],
        evaluation={"trial_id": trial_id, "arm": arm, "protocol_digest": protocol_digest(protocol)}))
    DataAdmissionChannel(state / FOLDER, provenance="SYNTHETIC_FIXTURE", wait_s=wait, dataset={"description": what, "source": source}).admit(cp, project_id)
