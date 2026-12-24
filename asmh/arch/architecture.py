"""C10.12 architecture basis, feasibility and comparison (SR-25; FR-AC-08, FR-AC-13; S2.6.3, S2.7.9; final audit J02).

Ported from the frozen reference kernel (design/baseline/tools/asmh_ref/kernel.py freeze_architecture_basis,
record_feasibility_check, _design_fingerprint, _spike_meets, _feasibility_verdict, compare_architectures; current.py
feasibility keys) as functions over explicit records, so the control plane supplies the artifacts it holds and keeps
the store:

1 freeze: `freeze_basis` builds ONE record of the feasibility constraints (MANDATORY unless stated), the approved
  criteria, the quality targets and the weights; every comparison binds its digest;
2 evaluate: per alternative the full SR-01 coverage of its own compilation and a DERIVED verdict for every constraint,
  from controller-held evidence only (`feasibility_verdict`);
3 filter: incomplete coverage or a mandatory constraint not PASS makes an alternative INELIGIBLE, whatever its score;
4 compare: only eligible alternatives are scored (asmh.policy select_architecture, the SR-25 scorer of phase 1);
  none eligible gives NO_ELIGIBLE_ALTERNATIVE and nothing is selected;
5 approve: every selection goes to an architect's REVIEW approval bound to the comparison record (the basis and the
  alternatives are caller data). `comparison_problems` re-checks a submitted comparison: an agent-selected
  architecture that differs from the derived one is refused (AT-FR-AC-08).
"""
from __future__ import annotations

import math
import operator
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from asmh.arch.coverage import derive_coverage
from asmh.arch.semantic import BoundaryError, code_id
from asmh.core.api import ValidationError, record_digest
from asmh.policy.api import select_architecture

ARCH_DIMENSIONS = ("REQUIREMENT_SATISFACTION", "PERFORMANCE", "SECURITY", "MAINTAINABILITY", "DEPLOYMENT_COMPLEXITY",
                   "RESOURCE_EFFICIENCY", "COST", "MIGRATION_COMPATIBILITY")
DESIGN_VOLATILE = ("id", "created_at", "updated_at", "submitted_by", "created_by", "author", "session", "name", "title",
                   "description", "produced_by", "version")
_OPS = {"<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge}


def _finite(v: Any) -> bool:
    return type(v) in (int, float) and math.isfinite(v)


def _is_code(x: Any) -> bool:
    try:
        return code_id(x) == x
    except BoundaryError:
        return False


# ------------------------------------------------------------------------------------------------ 1 freeze
def freeze_basis(constraints: Sequence[Mapping[str, Any]], approved_criteria: Iterable[str],
                 weights: Mapping[str, float] | None = None,
                 quality_targets: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The FROZEN architecture-basis record. Constraint ids are ASCII codes in canonical form, unique; a target is
    {metric, op, finite value[, option]}; weights cover exactly the eight SR-25 dimensions with finite values >= 0."""
    if not constraints or any(not isinstance(c, Mapping) or not _is_code(c.get("id")) for c in constraints):
        raise ValidationError("SR-25: feasibility constraint ids must be ASCII codes")
    if len({c["id"] for c in constraints}) != len(constraints):
        raise ValidationError("SR-25: duplicate constraint ids")
    for c in constraints:
        t = c.get("target")
        if t is not None and not (isinstance(t, Mapping) and t.get("op") in _OPS and _finite(t.get("value"))
                                  and isinstance(t.get("metric"), str)):
            raise ValidationError(f"SR-25: constraint {c['id']} target must be {{metric, op, finite value[, option]}}")
    w = dict(weights) if weights is not None else {d: 1 for d in ARCH_DIMENSIONS}
    if set(w) != set(ARCH_DIMENSIONS) or not all(_finite(x) and x >= 0 for x in w.values()):
        raise ValidationError("SR-25: weights must cover the eight dimensions with finite non-negative numbers")
    return {"constraints": [dict(c, mandatory=c.get("mandatory", True) is not False,
                                 established_by=sorted(str(x) for x in c.get("established_by") or []))
                            for c in constraints],
            "criteria": sorted(approved_criteria), "quality_targets": dict(quality_targets or {}), "weights": w,
            "status": "FROZEN"}


def constraint_digest(basis: Mapping[str, Any], constraint_id: str) -> str:
    c = next((c for c in basis["constraints"] if c["id"] == constraint_id), None)
    if c is None:
        raise ValidationError(f"J02: constraint {constraint_id!r} is not in the frozen architecture basis")
    return record_digest(c)


def design_fingerprint(compilation: Mapping[str, Any] | None) -> str | None:
    """The design content of a compilation without volatile metadata: the same design re-submitted with a new timestamp
    or name has the same fingerprint for feasibility purposes."""
    if not isinstance(compilation, Mapping):
        return None
    return record_digest({k: v for k, v in compilation.items() if k not in DESIGN_VOLATILE})


# ------------------------------------------------------------------------------------------------ 2 evaluate
def feasibility_check(basis: Mapping[str, Any], constraint_id: str, outcome: str, method: str,
                      compilation: Mapping[str, Any]) -> dict[str, Any]:
    """Controller-observed result of a verification tool for ONE constraint of the current basis on ONE compilation;
    anything but PASS is FAIL. Bound to the constraint's definition, the compilation digest and its design fingerprint."""
    if not isinstance(compilation, Mapping) or compilation.get("artifact_type") != "DesignCompilation":
        raise ValidationError("J02: a feasibility check names the design compilation it ran on")
    if not _is_code(constraint_id):
        raise ValidationError("J02: a feasibility check names a constraint by its ASCII code id")
    return {"constraint_id": constraint_id, "method": str(method), "compilation_digest": record_digest(compilation),
            "design_fingerprint": design_fingerprint(compilation),
            "constraint_digest": constraint_digest(basis, constraint_id),
            "outcome": "PASS" if outcome == "PASS" else "FAIL"}


def spike_meets(spike: Mapping[str, Any], target: Mapping[str, Any] | None) -> str:
    """A replayed spike shows a number is reproducible; it meets a constraint only when every claimed and replayed value
    of the target's metric (and option) satisfies {op value}. No target or no such metric is UNKNOWN."""
    if not isinstance(target, Mapping) or target.get("op") not in _OPS or not _finite(target.get("value")) \
            or not isinstance(target.get("metric"), str):
        return "UNKNOWN"
    vals = [m.get("value") for m in list(spike.get("metrics") or []) + list((spike.get("replay") or {}).get("metrics") or [])
            if isinstance(m, Mapping) and m.get("name") == target["metric"]
            and (target.get("option") is None or m.get("option") == target["option"])]
    if not vals or not all(_finite(v) for v in vals):
        return "UNKNOWN"
    return "PASS" if all(_OPS[target["op"]](v, target["value"]) for v in vals) else "FAIL"


@dataclass
class HeldArtifacts:
    """What the controller holds, by id: feasibility checks in recording order ({id, record}), spike reports ({status,
    record: {subtask_id, metrics, replay}}), and the ids of other held artifacts and evidence records (citable by a
    dimension, never feasibility evidence)."""
    checks: list[dict[str, Any]] = field(default_factory=list)
    spikes: dict[str, dict[str, Any]] = field(default_factory=dict)
    other: set[str] = field(default_factory=set)
    evidence: set[str] = field(default_factory=set)

    def current_check(self, cid: str, cdef: str, comp_digest: str, fp: str | None) -> dict[str, Any] | None:
        """The LATEST check of key (constraint id, constraint definition, compilation digest or design fingerprint)."""
        cur = None
        for a in self.checks:
            r = a["record"]
            if r["constraint_id"] == cid and r["constraint_digest"] == cdef and \
                    (r["compilation_digest"] == comp_digest or (fp is not None and r["design_fingerprint"] == fp)):
                cur = a
        return cur

    def any_check(self, cid: str) -> bool:
        return any(a["record"]["constraint_id"] == cid for a in self.checks)

    def holds(self, ref: str) -> bool:
        return ref in self.other or ref in self.evidence or ref in self.spikes or any(a["id"] == ref for a in self.checks)


def feasibility_verdict(declared: Mapping[str, Any] | None, constraint: Mapping[str, Any], basis: Mapping[str, Any],
                        compilation: Mapping[str, Any], held: HeldArtifacts) -> str:
    """Derived from controller-held evidence for THIS constraint, never from the agent's verdict (an agent FAIL is kept:
    it can only restrict). Counts: the CURRENT feasibility check of this key (its latest FAIL supersedes an earlier
    PASS); a REPLAYED_CONSISTENT spike for a research subtask in the constraint's established_by whose values meet its
    target, and only while no design-specific check exists for the constraint unless the current one is PASS. An ADR,
    an evidence record or any other artifact is UNKNOWN. PASS needs at least one cited item and all of them PASS."""
    if declared is None:
        return "MISSING"
    if str(declared.get("verdict", "")).strip().upper() == "FAIL":
        return "FAIL"
    cid = constraint.get("id")
    if not _is_code(cid):
        return "UNKNOWN"
    cdef = record_digest(constraint)
    comp_digest = record_digest(compilation)
    fp = design_fingerprint(compilation)
    cur = held.current_check(cid, cdef, comp_digest, fp)
    if cur is not None and cur["record"]["outcome"] != "PASS":
        return "FAIL"
    by = set(constraint.get("established_by") or [])
    out = []
    for ref in declared.get("evidence") or []:
        if cur is not None and ref == cur["id"]:
            out.append("PASS")
        elif ref in held.spikes and held.spikes[ref]["record"].get("subtask_id") in by:
            s = held.spikes[ref]
            if held.any_check(cid) and cur is None:
                out.append("UNKNOWN")
            elif s["status"] == "REPLAY_FAILED":
                out.append("FAIL")
            elif s["status"] != "REPLAYED_CONSISTENT":
                out.append("UNKNOWN")
            else:
                out.append(spike_meets(s["record"], constraint.get("target")))
        else:
            out.append("UNKNOWN")
    if "FAIL" in out:
        return "FAIL"
    return "PASS" if out and all(x == "PASS" for x in out) else "UNKNOWN"


# ------------------------------------------------------------------------------------------------ 3-5 compare
def compare_architectures(alternatives: Sequence[Mapping[str, Any]], basis: Mapping[str, Any], basis_digest: str,
                          current_basis_digest: str | None, approved_criteria: Iterable[str], held: HeldArtifacts,
                          weights: Mapping[str, float] | None = None) -> dict[str, Any]:
    """alternatives: [{name, compilation (K5 design-compilation record), feasibility: [{constraint_id, verdict, evidence}],
    dimensions: [{dimension, value, method, evidence}]}]. Returns the architecture-comparison record with `outcome`
    SELECTED (status AWAITING_REVIEW: an architect's REVIEW approval binds it), HUMAN_TIEBREAK or
    NO_ELIGIBLE_ALTERNATIVE, and `problems` (SR-25 errors; a comparison with problems is refused)."""
    crit = sorted(approved_criteria)
    if basis.get("status") != "FROZEN" or basis_digest != current_basis_digest or record_digest(basis) != basis_digest:
        raise ValidationError("SR-25: the current FROZEN architecture basis is required (J02)")
    if basis["criteria"] != crit:
        raise ValidationError("SR-25: the architecture basis was frozen for other approved criteria; freeze it again")
    if weights is not None and dict(weights) != basis["weights"]:
        raise ValidationError("SR-25: weights come from the frozen basis, not the caller")
    sat: dict[str, float] = {}
    alts: list[dict[str, Any]] = []
    errs: list[str] = []
    estimated = False
    for a in alternatives:
        rec = a["compilation"]
        # C10.19: an ALTERNATIVE realisation is judged as the REVIEW of this comparison would approve it; otherwise a
        # design declaring one could never be selected, and only a reviewed selection can approve it
        cov = derive_coverage(rec, crit, alternatives_approved=True, phase=2)      # architectures are compared from phase 2
        sat[a["name"]] = round(1 - len(cov["criteria_without_interface"]) / max(len(crit), 1), 6)
        feas = []
        for c in basis["constraints"]:
            f = next((x for x in a.get("feasibility") or [] if x.get("constraint_id") == c["id"]), None)
            feas.append({"constraint_id": c["id"], "mandatory": c["mandatory"],
                         "evidence": list((f or {}).get("evidence") or []),
                         "verdict": feasibility_verdict(f, c, basis, rec, held),
                         "declared_verdict": (f or {}).get("verdict")})
        reasons = ([f"coverage {cov['verdict']}: " + ", ".join(k for k, v in cov.items() if v and k != "verdict")]
                   if cov["verdict"] != "COMPLETE" else []) + \
                  [f"mandatory constraint {x['constraint_id']} is {x['verdict']}" for x in feas
                   if x["mandatory"] and x["verdict"] != "PASS"]
        dims = []
        for d in a.get("dimensions") or []:
            d = dict(d)
            if d.get("dimension") == "REQUIREMENT_SATISFACTION":
                d.update(value=sat[a["name"]], method="COMPUTED", evidence=["SR-01"])
            else:
                cited = list(d.get("evidence") or [])
                held_refs = [r for r in cited if held.holds(r)]
                if not held_refs or len(held_refs) != len(cited):
                    errs.append(f"SR-25: {a['name']} {d.get('dimension')} cites evidence the controller does not hold: "
                                f"{cited}")
                if d.get("method") == "MEASURED":
                    if not any(held.spikes.get(r, {}).get("status") == "REPLAYED_CONSISTENT" for r in held_refs):
                        errs.append(f"SR-25: {a['name']} {d.get('dimension')} MEASURED without a replayed spike")
                else:
                    d["method"] = "ESTIMATED"
                    estimated = True
            dims.append(d)
        alts.append({"name": a["name"], "compilation": {"digest": record_digest(rec)}, "coverage": cov["verdict"],
                     "feasibility": feas, "eligible": not reasons, "ineligible_reasons": reasons, "dimensions": dims})
    cmpr = {"basis": {"digest": basis_digest}, "alternatives": alts, "weights": basis["weights"]}
    scorable = {"weights": basis["weights"], "alternatives": [a for a in alts if a["eligible"]]}
    sel = select_architecture(scorable, sat) if scorable["alternatives"] else \
        {"selected": "NO_ELIGIBLE_ALTERNATIVE", "eligible": [], "ineligible": {}, "scores": {}}
    for name, why in sel["ineligible"].items():
        errs += [f"SR-25: {name} {w}" for w in why if "covers" not in w and "mandatory" not in w]
        for a in alts:
            if a["name"] == name:
                a["eligible"] = False
                a["ineligible_reasons"] = a["ineligible_reasons"] + list(why)
    selected = sel["selected"]
    outcome = ("NO_ELIGIBLE_ALTERNATIVE" if selected == "NO_ELIGIBLE_ALTERNATIVE" else
               "HUMAN_TIEBREAK" if selected == "HUMAN_TIEBREAK" else "SELECTED")
    return dict(cmpr, selected=None if outcome == "NO_ELIGIBLE_ALTERNATIVE" else selected, satisfaction=sat,
                scores=sel["scores"], outcome=outcome, estimated=estimated,
                status="NO_ELIGIBLE_ALTERNATIVE" if outcome == "NO_ELIGIBLE_ALTERNATIVE" else "AWAITING_REVIEW",
                review_required=outcome != "NO_ELIGIBLE_ALTERNATIVE", problems=errs)


def comparison_problems(submitted: Mapping[str, Any], derived: Mapping[str, Any]) -> list[str]:
    """SR-25 on a submitted comparison: the selection, the eligibility and the requirement satisfaction must equal the
    controller's derivation (an agent-selected architecture is rejected)."""
    out = []
    if submitted.get("selected") != derived.get("selected"):
        out.append(f"SR-25: selected {submitted.get('selected')!r} but derived {derived.get('selected')!r}")
    for a in submitted.get("alternatives") or []:
        d = next((x for x in derived["alternatives"] if x["name"] == a.get("name")), None)
        if d is None:
            out.append(f"SR-25: alternative {a.get('name')!r} is not in the derived comparison")
            continue
        if "eligible" in a and bool(a["eligible"]) != d["eligible"]:
            out.append(f"SR-25: {a['name']} eligibility {a['eligible']} but derived {d['eligible']}")
        rs = {x.get("dimension"): x.get("value") for x in a.get("dimensions") or []}.get("REQUIREMENT_SATISFACTION")
        if rs is not None and (not _finite(rs) or abs(rs - derived["satisfaction"][a["name"]]) > 1e-9):
            out.append(f"SR-25: {a['name']} REQUIREMENT_SATISFACTION {rs} but recomputed "
                       f"{derived['satisfaction'][a['name']]}")
    return out


def still_current(comparison: Mapping[str, Any], basis_digest: str | None,
                  compilations: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """Guard P07 (architecture_selected) re-check: the basis and the selected alternative's compilation are current."""
    out = []
    if comparison.get("basis", {}).get("digest") != basis_digest:
        out.append("P07: the comparison's architecture basis is no longer the current frozen basis")
    sel = comparison.get("selected")
    alt = next((a for a in comparison.get("alternatives", []) if a["name"] == sel), None)
    if alt is None:
        out.append("P07: no selected alternative")
    elif sel not in compilations or record_digest(compilations[sel]) != alt["compilation"]["digest"]:
        out.append(f"P07: the compilation of {sel} changed after the comparison")
    return out


__all__ = ["ARCH_DIMENSIONS", "HeldArtifacts", "compare_architectures", "comparison_problems", "constraint_digest",
           "design_fingerprint", "feasibility_check", "feasibility_verdict", "freeze_basis", "spike_meets",
           "still_current"]
