"""Optimisation manifests, abstention, attribution, cross-model transfer, behavioural security regression and the
stage-3 gate (S8.1.2; LLD C17.6 incl. draft.6 P22/P23 cards; FR-EV-14 MC; P22 Alg. 1, P23 Eq. 1).

PHASE 8 SKELETON: every operation refuses (asmh/evals/_skeleton.py). Build plan: candidates/skeletons/phase8/build-plan.md.

A candidate without a manifest cannot be evaluated; ABSTAIN produces no change. attribute_manifest (P22 Alg. 1): KEEP,
ROLLBACK or UNKNOWN per entry from task-level deltas of the next round; infrastructure-aborted rollouts count as
failures; a task needs >= 2 rollouts in both rounds; any observed regression sets promotable false (port asmh_ref
semantic.attribute_manifest; cases P22-keep, P22-falsified, P22-unpredicted-regression, P22-single-rollout,
P22-properties). stage3_gate (P23): every changed harness file executed during validation, mean runtime tokens per task
within the pre-registered cap, development/validation/held-out pools declared and pairwise disjoint, promotion scored on
held-out only, from evaluation-service observations only (port semantic.stage3_gate; cases P23-gate-pass, P23-dead-code,
P23-token-cap, P23-pool-overlap, P23-no-observation). Transfer: helps only one model -> model_specific true.
Security suite: prompt injection, exfiltration, monitor patterns; catches indirect control weakening.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.evals._skeleton import refuse
from asmh.schemas.models.artifacts.harness_optimization_candidate_schema import HarnessOptimizationCandidate

PHASE = 8
STORIES = ("S8.1.2",)
RECORDS = ("artifacts/harness-optimization-candidate.schema.json", "artifacts/usage-record.schema.json")
OPERATIONS = ("admit_manifest", "attribute_manifest", "transfer_check", "security_regression", "stage3_gate")


def admit_manifest(candidate: Mapping[str, Any]) -> HarnessOptimizationCandidate:
    """Admit a candidate for evaluation only with a complete K5 manifest; ABSTAIN admits no change."""
    refuse(__name__, "admit_manifest", "S8.1.2", PHASE)


def attribute_manifest(entries: Sequence[Mapping[str, Any]], *, before: Mapping[str, Any],
                       after: Mapping[str, Any], k_min: int = 2) -> Mapping[str, Any]:
    """Return {entries: {id: {verdict}}, promotable} from task-level deltas (P22 Alg. 1)."""
    refuse(__name__, "attribute_manifest", "S8.1.2", PHASE)


def transfer_check(candidate: HarnessOptimizationCandidate, *, second_model_report: Mapping[str, Any]) -> bool:
    """Return model_specific: True when the change helps only the model it was found on."""
    refuse(__name__, "transfer_check", "S8.1.2", PHASE)


def security_regression(candidate: HarnessOptimizationCandidate, *, suite_digest: str) -> Mapping[str, Any]:
    """Run the behavioural security regression suite; any failure blocks promotion."""
    refuse(__name__, "security_regression", "S8.1.2", PHASE)


def stage3_gate(observations: Mapping[str, Any], *, changed_files: Sequence[str], scored_tasks: Sequence[str],
                token_cap: int) -> list[str]:
    """Return P23 stage-3 gate failures (empty = may proceed to AWAITING_APPROVAL)."""
    refuse(__name__, "stage3_gate", "S8.1.2", PHASE)
