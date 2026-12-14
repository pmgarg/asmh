"""Layered multi-trajectory diagnosis (S8.2.1; LLD C17.8; FR-EV-16; P22 AHE §3.2, P23 §II-IV, P25 MAST).

PHASE 8 SKELETON: every operation refuses (asmh/evals/_skeleton.py). Build plan: candidates/skeletons/phase8/build-plan.md.

Per task, several successful and failed trajectories are analysed into a per-task diagnostic report citing raw trace
spans; recurring failures are clustered across tasks into a benchmark-level overview. A cause seen in one run of a
stochastic task is UNKNOWN or STOCHASTIC, never HARNESS_DEFECT, unless it recurs above a threshold. Diagnosis accuracy
is measured against independent human labels (MAST method); UNKNOWN escalates, never repeated repair of a guessed
cause. Reuses the C13.10 label vocabulary of asmh/verify/diagnosis.py (through asmh.verify.api when built).
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from asmh.evals._skeleton import refuse
from asmh.schemas.models.artifacts.diagnosis_schema import Diagnosis

PHASE = 8
STORIES = ("S8.2.1",)
RECORDS = ("artifacts/diagnosis.schema.json",)
OPERATIONS = ("diagnose_task", "cluster_failures", "label_accuracy")


def diagnose_task(task_id: str, *, trajectories: Sequence[Mapping[str, Any]], recurrence_threshold: int) -> Diagnosis:
    """Per-task diagnosis over several trajectories; single-occurrence causes are UNKNOWN or STOCHASTIC."""
    refuse(__name__, "diagnose_task", "S8.2.1", PHASE)


def cluster_failures(diagnoses: Sequence[Diagnosis]) -> list[Mapping[str, Any]]:
    """Benchmark-level overview: recurring failure clusters with their task ids and trace spans."""
    refuse(__name__, "cluster_failures", "S8.2.1", PHASE)


def label_accuracy(diagnoses: Sequence[Diagnosis], *, human_labels: Mapping[str, str]) -> Mapping[str, Any]:
    """Accuracy of diagnosis labels against independent human labels, reported with the phase 8 exit."""
    refuse(__name__, "label_accuracy", "S8.2.1", PHASE)
