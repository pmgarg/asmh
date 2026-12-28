"""Numeric tolerance comparison and computed reproduction verdict (S5.3.5; LLD C13.17; FR-VR-24; SR-06, SR-00).

Tolerance, mode, paper value, number of seeds and aggregation come from the FROZEN paper contract; only what the runs showed comes from the
replay. A deterministic metric is compared in every run, and the run farthest from the paper value stands for it. A stochastic one is
aggregated as the contract says, over runs whose seeds the controller chose. A run that showed no value, or a value that is no finite number,
fails the comparison and is said by name; it is never left out of the record. The verdict is computed (rules.derive_replay): one that was
written into a record is compared with it and refused when it differs.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from asmh.core.api import RUNTIME_PHASE, ValidationError
from asmh.verify.scientific.phase import require_phase
from asmh.verify.scientific.rules import aggregate, contract_targets, derive_replay, finite, numeric_pass, sr06_replay

STORY = "S5.3.5"


@dataclass(frozen=True)
class Shown:
    """What one run showed for one metric. `value` None: nothing readable (`problem` says why)."""
    seed: int
    value: float | None
    overflow: bool = False
    converged: bool = True
    artifact: str = ""
    problem: str | None = None


def frozen_targets(contract: Mapping[str, Any]) -> dict[str, dict]:
    if not contract.get("frozen"):
        raise ValidationError("SR-06: values are compared only with a frozen paper contract")
    return contract_targets(contract)


def compare(observed: float, *, metric: str, contract: Mapping[str, Any], phase: int = RUNTIME_PHASE) -> bool:
    """Does one value pass the frozen contract's target for `metric`? A metric the contract does not name never passes."""
    require_phase(phase, "compare", STORY)
    tg = contract_targets(contract).get(metric) if contract.get("frozen") else None
    return tg is not None and numeric_pass(tg["paper_value"], observed, tg["mode"], tg["abs_tol"], tg["rel_tol"])


def comparison(metric: str, target: Mapping[str, Any], runs: Sequence[Shown]) -> tuple[dict[str, Any], list[str]]:
    """The K5 comparison of one metric over all runs, and what is wrong with it (in words). `pass` is left for the verdict to set."""
    if not runs:
        raise ValidationError(f"{metric}: no run to compare")
    good = [r for r in runs if finite(r.value)]
    why = [f"{metric}, seed {r.seed}: {r.problem or f'{r.value!r} is no finite number'}" for r in runs if not finite(r.value)]
    why += [f"{metric}, seed {r.seed}: overflow" for r in good if r.overflow] + [f"{metric}, seed {r.seed}: did not converge"
                                                                                for r in good if not r.converged]
    paper, proto = target["paper_value"], target.get("stochastic")
    row: dict[str, Any] = {"metric": metric, "paper_value": paper, "abs_tol": target["abs_tol"] or 0, "rel_tol": target["rel_tol"] or 0,
                           "mode": target["mode"], "tolerance_source": target["source"], "pass": False,
                           "artifact": next((r.artifact for r in runs if r.artifact), "(none)"),
                           # K5 has no field for "no value": a missing one is recorded as not finite, which never passes
                           "numerics": {"nan_or_inf": len(good) != len(runs), "overflow": any(r.overflow for r in runs),
                                        "converged": all(r.converged for r in runs)}}
    if proto:
        values = [float(r.value) for r in good]
        agg = aggregate(values, proto["aggregation"])
        row["reproduced_value"] = agg if agg is not None else 0.0
        if values:
            row["stochastic"] = {"runs": len(values), "values": values, "aggregate": agg, "seeds_min": proto["seeds_min"],
                                 "aggregation": proto["aggregation"]}
    else:
        row["reproduced_value"] = float(max(good, key=lambda r: abs(r.value - paper)).value) if good else 0.0
    return row, why


def derive_reproduction(record: Mapping[str, Any], *, contract: Mapping[str, Any], phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    """The computed verdict, stage scores and pass flags of a replay record (SR-06). What the record says of itself is not read."""
    require_phase(phase, "derive_reproduction", STORY)
    return derive_replay(record, contract)


def with_verdict(record: Mapping[str, Any], *, contract: Mapping[str, Any], phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    """The record with every derived field computed: verdict, scores, pass flags."""
    d = derive_reproduction(record, contract=contract, phase=phase)
    return {**record, "stage_scores": d["stage_scores"], "total_score": d["total_score"], "verdict": d["verdict"],
            "numeric_comparisons": [{**c, "pass": ok} for c, ok in zip(record["numeric_comparisons"], d["numeric_pass"], strict=True)]}


def refuse_claimed_verdict(record: Mapping[str, Any], *, contract: Mapping[str, Any], phase: int = RUNTIME_PHASE) -> None:
    """SR-00: a verdict, score or pass flag that somebody set and that is not the computed one is refused, with each difference."""
    require_phase(phase, "refuse_claimed_verdict", STORY)
    if errors := sr06_replay(record, contract):
        raise ValidationError("; ".join(errors), problems=errors)
