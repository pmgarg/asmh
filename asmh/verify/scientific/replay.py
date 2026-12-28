"""Clean scientific replay with hierarchical rubric and expert review (S5.2.4; LLD C13.11; FR-VR-20; P21 §3.3-§3.4).

PHASE 5 SKELETON: every operation refuses (asmh/verify/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

Copy the submission and delete every output, log, figure, table and cached result; run the declared reproduce entry
point in Z4 candidate_build + candidate_blackbox with network disabled, datasets mounted read-only by digest, under
time and compute caps. Only artifacts regenerated in this replay are admissible (RAW_OUTPUT, LOG, METRIC,
CONVERGENCE_RECORD, FIGURE, TABLE); non-regenerable cached outputs earn no credit. Hierarchical rubric (MODELING,
EXECUTION, VALIDATION leaves; DETERMINISTIC | TOLERANCE | JUDGE | EXPERT). The verdict is computed by numeric.py.
"""
from __future__ import annotations

from typing import Any, Mapping

from asmh.verify._skeleton import refuse
from asmh.schemas.models.artifacts.paper_contract_schema import PaperContract
from asmh.schemas.models.artifacts.scientific_replay_record_schema import ScientificReplayRecord

PHASE = 5
STORIES = ("S5.2.4",)
RECORDS = ("artifacts/scientific-replay-record.schema.json",)
OPERATIONS = ("replay",)


def replay(submission: Mapping[str, Any], *, contract: PaperContract,
           limits: Mapping[str, Any]) -> ScientificReplayRecord:
    """Run the clean replay and return the replay record (seeds, input and source digests, regenerated artifacts)."""
    refuse(__name__, "replay", "S5.2.4", PHASE)
