"""Diagnose, propose, validate, promote loop (S8.1.1; LLD C17.6; FR-EV-08 MC; P22 §3, §4.4; P23 §II).

PHASE 8 SKELETON: every operation refuses (asmh/evals/_skeleton.py). Build plan: candidates/skeletons/phase8/build-plan.md.

diagnose TRAINING failures -> root cause (HARNESS_DEFECT, CONTEXT_FAILURE, TOOL_LIMITATION, MODEL_CAPABILITY,
MISSING_INFORMATION, VERIFICATION_LIMITATION); MODEL_CAPABILITY, MISSING_INFORMATION and VERIFICATION_LIMITATION ->
ABSTAIN routed to MODEL_ROUTER | REQUIREMENTS | VERIFIER_BACKLOG | HUMAN (schema-enforced). Otherwise propose ONE small
change to ONE optimisable key (never a mandatory_config_keys key; touches_mc false), validate on VALIDATION with the
full regression suite, ROLLBACK when predicted fixes do not appear, cross-model transfer on a second pinned model,
behavioural security suite PASS, sealed held-out comparison against matched-budget baselines; PROMOTE only through
SR-23 (asmh/evals/promotion.py) plus a HARNESS_PROMOTION approval. Held-out tasks never enter any optimiser input.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.evals._skeleton import refuse
from asmh.schemas.models.artifacts.diagnosis_schema import Diagnosis
from asmh.schemas.models.artifacts.harness_optimization_candidate_schema import HarnessOptimizationCandidate

PHASE = 8
STORIES = ("S8.1.1",)
RECORDS = ("artifacts/harness-optimization-candidate.schema.json", "artifacts/diagnosis.schema.json")
OPERATIONS = ("diagnose_failures", "propose_change", "validate_candidate", "request_promotion")


def diagnose_failures(training_runs: Sequence[Mapping[str, Any]]) -> list[Diagnosis]:
    """Diagnose TRAINING-pool failures into root causes with cited trace spans."""
    refuse(__name__, "diagnose_failures", "S8.1.1", PHASE)


def propose_change(diagnoses: Sequence[Diagnosis], *, config: Mapping[str, Any]) -> HarnessOptimizationCandidate:
    """Return a candidate manifest: one change to one optimisable key, or an ABSTAIN decision with its route."""
    refuse(__name__, "propose_change", "S8.1.1", PHASE)


def validate_candidate(candidate: HarnessOptimizationCandidate, *, validation_pool: str,
                       reservation_id: str) -> HarnessOptimizationCandidate:
    """Run the full regression suite on VALIDATION; record observed fixes and regressions; ROLLBACK if falsified."""
    refuse(__name__, "validate_candidate", "S8.1.1", PHASE)


def request_promotion(candidate: HarnessOptimizationCandidate, *, report: Mapping[str, Any]) -> Mapping[str, Any]:
    """Hand a validated candidate to the SR-23 check and the HARNESS_PROMOTION approval; never promotes by itself."""
    refuse(__name__, "request_promotion", "S8.1.1", PHASE)
