"""Numeric tolerance comparison and computed reproduction verdict (S5.3.5; LLD C13.17; FR-VR-24; SR-06, SR-00).

PHASE 5 SKELETON: every operation refuses (asmh/verify/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

compare: mode ABS | REL | ABS_OR_REL (numpy.isclose style) | ABS_AND_REL; REL relative to |paper value|; stochastic
metrics aggregate over seeds_min runs (median or mean); NaN/Inf, overflow and convergence health checks.
derive_reproduction: tolerances, seeds and aggregation come from the FROZEN paper contract, never the replay record;
a contract target without a comparison -> NOT_REPRODUCED; no frozen contract -> never REPRODUCED; UNVERIFIABLE when the
replay did not run cleanly or a dataset is MISSING; REPRODUCED needs every mandatory leaf 1, every comparison pass,
R >= 0.9 and an expert ACCEPT or ACCEPT_WITH_LIMITATIONS; PARTIALLY_REPRODUCED needs every mandatory MODELING leaf
1, R >= 0.5 and expert acceptance. An agent-set verdict is rejected (SR-00). Port asmh_ref semantic.derive_replay,
sr06_replay; cases CX-5a/b/c.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.verify._skeleton import refuse
from asmh.schemas.models.artifacts.paper_contract_schema import PaperContract
from asmh.schemas.models.artifacts.scientific_replay_record_schema import ScientificReplayRecord

PHASE = 5
STORIES = ("S5.3.5",)
RECORDS = ("artifacts/scientific-replay-record.schema.json", "artifacts/paper-contract.schema.json")
OPERATIONS = ("compare", "derive_reproduction")


def compare(observed: Sequence[float], *, paper_value: float, target: Mapping[str, Any]) -> Mapping[str, Any]:
    """Return {pass, aggregate, health} for one numeric comparison under the contract target's tolerance."""
    refuse(__name__, "compare", "S5.3.5", PHASE)


def derive_reproduction(record: ScientificReplayRecord, *, contract: PaperContract,
                        expert_review: Mapping[str, Any] | None) -> str:
    """Return REPRODUCED | PARTIALLY_REPRODUCED | NOT_REPRODUCED | UNVERIFIABLE, computed (SR-06)."""
    refuse(__name__, "derive_reproduction", "S5.3.5", PHASE)
