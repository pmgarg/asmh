"""Vertical slice 3 (research-paper algorithm with clean replay) and the controlled evaluations against baselines
(S5.4.5, S5.4.6; LLD C17.10, C17.13, C17.14; FR-EV-17, FR-EV-20).

PHASE 5 SKELETON: every operation refuses (asmh/evals/_skeleton.py). Build plan: candidates/skeletons/phase5/build-plan.md.

SLICE-3 is Al-Mohy and Higham 2009 (matrix exponential), owner decision OI-3 of 2026-12-12. Controlled evaluations
run through the existing runner, protocol and statistics (asmh/evals/runner.py, protocol.py, stats.py): full ASMH and
its ablations vs standalone agent, spec-driven agent, matched-budget best-of-N and sequential refinement, minimal
HoH orchestration; protocol digest owner-approved before any run; per-category paired differences with intervals and
failure classes, unfavourable results included; non-finish counted as failure. Paid runs only through workstream A's
reservations (governance/budget/model-spend.json), each under USD 5. Never touches held-out or SEALED material outside
the protocol.
"""
from __future__ import annotations

from typing import Any, Mapping

from asmh.evals._skeleton import refuse
from asmh.schemas.models.artifacts.eval_manifest_schema import EvaluationManifest

PHASE = 5
STORIES = ("S5.4.5", "S5.4.6")
RECORDS = ("artifacts/eval-manifest.schema.json", "artifacts/usage-record.schema.json")
OPERATIONS = ("run_research_slice", "run_controlled_evaluation")


def run_research_slice(manifest: EvaluationManifest, *, reservation_id: str) -> Mapping[str, Any]:
    """Run SLICE-3 end to end and replay its numerical results independently within frozen tolerances."""
    refuse(__name__, "run_research_slice", "S5.4.5", PHASE)


def run_controlled_evaluation(protocol_digest: str, *, category: str, reservation_id: str) -> Mapping[str, Any]:
    """Run one registered controlled evaluation category; returns the paired-difference report."""
    refuse(__name__, "run_controlled_evaluation", "S5.4.6", PHASE)
