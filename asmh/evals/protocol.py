"""Vertical-slice evaluation protocol (S0.5.2, FR-EV-17; LLD C17.3, C17.10, C17.13, C17.14; document 24).

The protocol is a pre-registration: arms, budgets, endpoints, trials, analysis plan, slices with hidden seeded-defect
and false-alarm variants. This module

* loads it deep-frozen and checks it against the rules of document 24 and C17.3 (`check_protocol`);
* gives it a content digest (`protocol_digest`);
* refuses any run unless an owner review is bound to that exact digest, the reviewer is not the author, the review
  APPROVED it, the slice's subject is selected and no open item remains (`run_authorised`);
* executes the registered analysis plan on per-trial scores (`analyse`), using the S0.3.9 statistics, so the plan
  is executable before any data exists. Comparisons with fewer paired tasks than `acceptance_min_tasks` are
  DESCRIPTIVE (verdict NOT_QUALIFIED); infrastructure failures (None) score 0.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from statistics import fmean
from typing import Any, Mapping, Sequence

import yaml

from asmh.core.api import FrozenDict, PolicyDenied, ValidationError, freeze, record_digest, thaw
from asmh.evals.capabilities import CapabilityRegistry
from asmh.evals.stats import ACCEPTANCE_MIN_TASKS, DEFAULT_MMI, MIN_TRIALS, PairedComparison, compare_paired

REQUIRED_ARMS = {"A": "STANDALONE", "B": "SPEC_DRIVEN", "C": "BEST_OF_N", "D": "REFINEMENT", "E": "MINIMAL_HOH",
                 "F": "ASMH"}
REQUIRED_ENDPOINTS = ("complete_product_success", "mandatory_criteria", "missing_requirements",
                      "architecture_violations", "escaped_defects", "security_findings", "human_interventions",
                      "cost_per_verified_project", "seeded_defect_detection_rate", "false_alarm_rate")
REQUIRED_SLICES = ("SLICE-1", "SLICE-2", "SLICE-3")
REQUIRED_BUDGET_PARTS = {"model_tokens", "infrastructure", "human_review_minutes", "harness_optimisation_spend"}
REQUIRED_LABELS = ["PLANNED", "SIMULATED", "IMPLEMENTED", "RUNTIME_VERIFIED"]


@lru_cache(maxsize=1)
def load_protocol() -> FrozenDict:
    text = resources.files("asmh.evals").joinpath("contracts/vertical-slice-protocol.yaml").read_text("utf-8")
    return freeze(yaml.safe_load(text))


def protocol_digest(protocol: Mapping[str, Any]) -> str:
    return record_digest(thaw(protocol))


def check_protocol(p: Mapping[str, Any], registry: CapabilityRegistry | None = None) -> list[str]:
    """Problems with the pre-registration; empty means it satisfies the rules (it may still have open items)."""
    reg = registry or CapabilityRegistry()
    out: list[str] = []
    gov = p.get("governance") or {}
    for k in ("same_mandatory_controls", "same_model", "frozen_independent_grader"):
        if gov.get(k) is not True:
            out.append(f"governance.{k} must be true (equal governance in every arm)")
    if list(gov.get("labels") or []) != REQUIRED_LABELS:
        out.append(f"governance.labels must be {REQUIRED_LABELS}")

    arms = {a.get("id"): a for a in p.get("arms") or []}
    for aid, kind in REQUIRED_ARMS.items():
        if aid not in arms:
            out.append(f"arm {aid} ({kind}) missing")
        elif arms[aid].get("kind") != kind:
            out.append(f"arm {aid} must be kind {kind}")
    for aid in ("C", "D"):
        if aid in arms and arms[aid].get("matched_to") != "A":
            out.append(f"arm {aid} must be matched to A (matched-budget scaling baseline)")

    b = p.get("budget") or {}
    if b.get("matched_to") != "F":
        out.append("budget.matched_to must be F")
    tol = b.get("tolerance")
    if not isinstance(tol, (int, float)) or not 0 <= tol <= 0.05:
        out.append("budget.tolerance must be a number in [0, 0.05]")
    missing = REQUIRED_BUDGET_PARTS - set(b.get("includes") or [])
    if missing:
        out.append(f"budget.includes lacks {sorted(missing)}")

    a = p.get("analysis") or {}
    n = a.get("trials_per_arm_task")
    if not isinstance(n, int) or isinstance(n, bool) or n < MIN_TRIALS:
        out.append(f"analysis.trials_per_arm_task must be an integer >= {MIN_TRIALS}")
    if a.get("infrastructure_failure_score") != 0:
        out.append("analysis.infrastructure_failure_score must be 0 (infrastructure failures count as failures)")
    for k, v in (("unit", "task"), ("pairing", "task"), ("correction", "holm"), ("candidate", "F"),
                 ("inside_noise_band", "NO_DIFFERENCE"), ("primary_endpoint", "complete_product_success")):
        if a.get(k) != v:
            out.append(f"analysis.{k} must be {v}")
    mmi = a.get("mmi")
    if not isinstance(mmi, (int, float)) or isinstance(mmi, bool) or not math.isfinite(mmi) or mmi < DEFAULT_MMI:
        out.append(f"analysis.mmi must be a number >= {DEFAULT_MMI}")
    if a.get("acceptance_min_tasks") != ACCEPTANCE_MIN_TASKS:
        out.append(f"analysis.acceptance_min_tasks must be {ACCEPTANCE_MIN_TASKS}")
    if sorted(a.get("comparisons") or []) != ["A", "B", "C", "D", "E"]:
        out.append("analysis.comparisons must be exactly A, B, C, D, E")
    if a.get("report_losses") is not True:
        out.append("analysis.report_losses must be true")

    eps = [e.get("id") for e in p.get("endpoints") or []]
    for e in REQUIRED_ENDPOINTS:
        if e not in eps:
            out.append(f"endpoint {e} missing")
    for e in p.get("endpoints") or []:
        if not e.get("measure") or e.get("direction") not in ("higher", "lower"):
            out.append(f"endpoint {e.get('id')} needs a measure and direction higher|lower")
    if len(eps) != len(set(eps)):
        out.append("duplicate endpoint ids")

    slices = {s.get("id"): s for s in p.get("slices") or []}
    all_tasks: list[str] = []
    for sid in REQUIRED_SLICES:
        s = slices.get(sid)
        if s is None:
            out.append(f"slice {sid} missing")
            continue
        if not s.get("tasks"):
            out.append(f"{sid}: no tasks")
        all_tasks += list(s.get("tasks") or [])
        if not s.get("seeded_defects"):
            out.append(f"{sid}: no seeded-defect variants")
        if not s.get("false_alarm_controls"):
            out.append(f"{sid}: no false-alarm control (correct variant)")
        if s.get("hidden_from_arms") is not True:
            out.append(f"{sid}: variants must be hidden from all arms")
        if not s.get("exit_evidence"):
            out.append(f"{sid}: no exit evidence")
        sel = s.get("selection") or {}
        if sel.get("status") not in ("FIXED", "OPEN", "SELECTED"):
            out.append(f"{sid}: selection.status must be FIXED, OPEN or SELECTED")
        if not s.get("ablations"):
            out.append(f"{sid}: no F- ablation")
        for ab in s.get("ablations") or []:
            cap = ab.get("disables")
            if cap not in reg.capabilities:
                out.append(f"{sid}: ablation {ab.get('id')} disables {cap!r}, which is not an optimisable "
                           f"capability (mandatory controls are never ablated)")
    if len(all_tasks) != len(set(all_tasks)):
        out.append("task ids must be unique across slices")
    return out


def total_tasks(p: Mapping[str, Any]) -> int:
    return sum(len(s.get("tasks") or []) for s in p.get("slices") or [])


@dataclass(frozen=True)
class ProtocolReview:
    protocol_digest: str
    reviewer: str
    decision: str            # APPROVED | CHANGES_REQUESTED
    reviewed_at: str
    closed_items: tuple[str, ...] = ()


def run_authorised(p: Mapping[str, Any], review: ProtocolReview | None, slice_id: str) -> None:
    """Raise PolicyDenied unless this exact protocol was reviewed and approved and the slice can run."""
    problems = check_protocol(p)
    if problems:
        raise PolicyDenied("protocol fails its own rules", issues=problems)
    if review is None:
        raise PolicyDenied("protocol not reviewed: no run before the pre-registration review (FR-EV-17)")
    if review.protocol_digest != protocol_digest(p):
        raise PolicyDenied("review is bound to a different protocol digest (protocol changed after review)")
    if review.decision != "APPROVED":
        raise PolicyDenied(f"review decision is {review.decision}")
    if not review.reviewer or review.reviewer == p.get("author"):
        raise PolicyDenied("the author cannot review their own protocol")
    open_ids = {o.get("id") for o in p.get("open_items") or []} - set(review.closed_items)
    if open_ids:
        raise PolicyDenied(f"open items not closed by the review: {sorted(open_ids)}")
    s = next((s for s in p.get("slices") or [] if s.get("id") == slice_id), None)
    if s is None:
        raise ValidationError(f"unknown slice {slice_id}")
    if (s.get("selection") or {}).get("status") == "OPEN":
        raise PolicyDenied(f"{slice_id}: subject not selected yet")


def _task_means(p: Mapping[str, Any], arm: str, trials: Mapping[str, Sequence[float | None]],
                tasks: Sequence[str]) -> dict[str, float]:
    need = p["analysis"]["trials_per_arm_task"]
    fail = p["analysis"]["infrastructure_failure_score"]
    if set(trials) != set(tasks):
        raise ValidationError(f"arm {arm} must report exactly the registered tasks {sorted(tasks)}")
    out = {}
    for t in tasks:
        xs = list(trials[t])
        if len(xs) < need:
            raise ValidationError(f"arm {arm} task {t}: {len(xs)} trials, protocol requires {need}")
        vals = [fail if x is None else x for x in xs]
        for v in vals:
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or not 0 <= v <= 1:
                raise ValidationError(f"arm {arm} task {t}: scores must be finite numbers in [0, 1] or None")
        out[t] = fmean(vals)
    return out


def analyse(p: Mapping[str, Any], scores: Mapping[str, Mapping[str, Sequence[float | None]]],
            slice_ids: Sequence[str] | None = None, reviewed: bool = False) -> list[PairedComparison]:
    """Registered analysis: F against each comparison arm, paired over the registered tasks of `slice_ids`
    (default all), with the registered MMI. ACCEPTANCE only for a reviewed protocol with enough paired tasks."""
    ids = list(slice_ids or REQUIRED_SLICES)
    tasks = [t for s in p["slices"] if s["id"] in ids for t in s["tasks"]]
    if not tasks:
        raise ValidationError("no registered tasks selected")
    a = p["analysis"]
    arms = [a["candidate"], *a["comparisons"]]
    missing = [x for x in arms if x not in scores]
    if missing:
        raise ValidationError(f"no scores for arms {missing}")
    means = {x: _task_means(p, x, scores[x], tasks) for x in arms}
    qual = "ACCEPTANCE" if reviewed and len(tasks) >= a["acceptance_min_tasks"] else "DESCRIPTIVE"
    return compare_paired(a["candidate"], means[a["candidate"]], {x: means[x] for x in a["comparisons"]},
                          mmi=a["mmi"], qualification=qual)
