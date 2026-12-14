"""Mandatory-control diff checker for optimiser candidates (S8.1.1; LLD C17.6 last paragraph; FR-EV-08 MC).

PHASE 8 SKELETON: every operation refuses (asmh/evals/_skeleton.py). Build plan: candidates/skeletons/phase8/build-plan.md.

Rejects any candidate touching keys in mandatory_config_keys (asmh/core/contracts/optimisable-capabilities.yaml) or
paths of policy bundles, gates, sandbox, identity, signer, sanitizer, approvals, budget suspension, audit chain or
dependency admission (the mandatory-control path map C17.6 asks for; promotion.py rule 3 rejects every source-tree
change until this map exists). AT-FR-EV-08: seeded candidates that modify policy bundles, gates, sandbox or identity
configuration are rejected. While this skeleton refuses, no candidate can pass, which is the fail-closed direction.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.evals._skeleton import refuse
from asmh.schemas.models.artifacts.harness_optimization_candidate_schema import HarnessOptimizationCandidate

PHASE = 8
STORIES = ("S8.1.1",)
RECORDS = ("artifacts/harness-optimization-candidate.schema.json",)
OPERATIONS = ("mandatory_control_paths", "check_candidate_diff")


def mandatory_control_paths(repo_root: str) -> list[str]:
    """Return the reviewed path map of mandatory-control code and configuration."""
    refuse(__name__, "mandatory_control_paths", "S8.1.1", PHASE)


def check_candidate_diff(candidate: HarnessOptimizationCandidate, *, changed_keys: Sequence[str],
                         changed_paths: Sequence[str], config_before: Mapping[str, Any],
                         config_after: Mapping[str, Any]) -> list[str]:
    """Return the reasons the candidate is rejected (empty = touches no mandatory control); keys are derived from the
    two configuration documents, never taken from the candidate."""
    refuse(__name__, "check_candidate_diff", "S8.1.1", PHASE)
