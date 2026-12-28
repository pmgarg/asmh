"""Capability register and phase fallbacks (S1.16.8; FR-SM-14; G21; K2 guard `capability_available`; CHK-16).

The register is the frozen `capability-availability.yaml` (packaged byte copy, checked by a test). For each
capability it states the phase whose exit delivers it and, for every earlier use, the fallback that keeps the guard
satisfiable or refuses the work. A fallback is never a silent pass (draft.3, reviewer G21):

* MANUAL_DESIGN_RECORD (design_compiler, before phase 2): P07 passes only when a GRANTED REVIEW approval binds the
  digest of the CURRENT manual design-compilation record; any change to the record makes the approval stop counting.
* EXPERT_REVIEW_ROUTE (research_level2, before phase 5): a level 2 or 3 RESEARCH task may become READY only on the
  expert-review route (a human expert writes the ADR; P05 resolves only with a GRANTED REVIEW approval). From phase 5 on
  the route is no fallback any more but stays an option a person may choose (S5.3.6, `OPTIONS`), on the same terms.
* HUMAN_REVIEW (calibrated_judge, before phase 4): judge jobs run, but `judge_calibrated()` is False, so SR-07
  yields HUMAN_REVIEW and a QA reviewer or the owner decides (K4 :human-decision, roles reviewer/owner).
* STRUCTURAL_ONLY (independent_trace_discovery, before phase 2) and SINGLE_VERSION (nversion, before phase 5):
  the unavailable work itself is refused.

The deployed phase is `asmh.core.api.RUNTIME_PHASE` (raised only by a reviewed change), the same switch that keeps
release, deploy and operations closed.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any, Callable, Mapping

import yaml

from asmh.core.api import GuardContext, RUNTIME_PHASE, record_digest, thaw

FALLBACKS = ("MANUAL_DESIGN_RECORD", "EXPERT_REVIEW_ROUTE", "HUMAN_REVIEW", "STRUCTURAL_ONLY", "SINGLE_VERSION",
             "NONE_NEEDED")
OPTIONS = {"research_level2": "EXPERT_REVIEW_ROUTE"}      # what a person may still choose once the capability is deployed (S5.3.6)
DESIGN_RECORD = "record:design_compilation"


@lru_cache(maxsize=1)
def register_bytes() -> bytes:
    return resources.files("asmh.arch").joinpath("contracts", "capability-availability.yaml").read_bytes()


@lru_cache(maxsize=1)
def register() -> dict[str, Any]:
    return yaml.safe_load(register_bytes())


def register_problems(reg: Mapping[str, Any]) -> list[str]:
    """CHK-16: every capability names its story and phase; every use before availability has a fallback, and the
    fallback is one of the defined ones."""
    out = []
    seen = set()
    for c in reg.get("capabilities") or []:
        name = c.get("capability")
        if not name or name in seen:
            out.append(f"capability {name!r} missing or duplicated")
            continue
        seen.add(name)
        if not c.get("story"):
            out.append(f"{name}: no delivering story")
        phase = c.get("available_from_phase")
        if not isinstance(phase, int):
            out.append(f"{name}: available_from_phase is not a phase number")
            continue
        fb = c.get("fallback")
        if fb not in FALLBACKS:
            out.append(f"{name}: unknown fallback {fb!r}")
        for use in c.get("used_by") or []:
            if not isinstance(use.get("use_phase"), int):
                out.append(f"{name}: use {use.get('use')!r} has no phase")
            elif use["use_phase"] < phase and fb in (None, "NONE_NEEDED"):
                out.append(f"{name}: used in phase {use['use_phase']} before phase {phase} without a fallback")
        if fb not in ("NONE_NEEDED", None) and not c.get("fallback_rule"):
            out.append(f"{name}: fallback {fb} has no rule")
    return out


@dataclass(frozen=True)
class Capability:
    name: str
    available_from_phase: int
    fallback: str
    story: str


class CapabilityRegister:
    """`capability_available` guard and the phase queries other components ask (judge calibration, trace mode)."""

    def __init__(self, *, deployed_phase: int = RUNTIME_PHASE, reg: Mapping[str, Any] | None = None,
                 research_depth: Callable[[Any, str], int] | None = None) -> None:
        reg = reg if reg is not None else register()
        errs = register_problems(reg)
        if errs:
            raise ValueError("capability register invalid: " + "; ".join(errs))
        self.deployed_phase = deployed_phase
        self.caps = {c["capability"]: Capability(c["capability"], c["available_from_phase"], c["fallback"], c["story"])
                     for c in reg["capabilities"]}
        # C09.1 depth selector is controller-derived; until the research component writes it, it is read from the
        # project record (`research_depth`, written by the controller), never from task data an agent proposes.
        self.research_depth = research_depth or (lambda view, pid: int(
            ((view.projection("project", pid) or _Empty).data or {}).get("research_depth", 0) or 0))

    def available(self, cap: str) -> bool:
        return self.deployed_phase >= self.caps[cap].available_from_phase

    def judge_calibrated(self) -> bool:
        """SR-07 input: before phase 4 every judge is NOT_CALIBRATED, so any rubric verdict is HUMAN_REVIEW."""
        return self.available("calibrated_judge")

    def trace_mode(self) -> str:
        """FULL once independent trace discovery is deployed; STRUCTURAL_ONLY (semantic NOT_RUN) before."""
        return "FULL" if self.available("independent_trace_discovery") else "STRUCTURAL_ONLY"

    def status(self) -> list[dict[str, Any]]:
        return [{"capability": c.name, "available": self.available(c.name), "available_from_phase":
                 c.available_from_phase, "fallback": None if self.available(c.name) else c.fallback, "option": OPTIONS.get(c.name) if self.available(c.name) else None, "story": c.story}
                for c in self.caps.values()]

    # ---------------------------------------------------------------------------------------------- the guard
    def guards(self) -> dict[str, Callable[[GuardContext], tuple[bool, str]]]:
        return {"capability_available": self.capability_available}

    def capability_available(self, ctx: GuardContext) -> tuple[bool, str]:
        cap = ctx.arg
        e = thaw(ctx.entity.data)
        if cap == "task_kind":
            pid = e.get("project_id") or ctx.command.project_id
            if e.get("kind") == "RESEARCH" and self.research_depth(ctx.view, pid) >= 2:
                cap = "research_level2"
            elif e.get("assurance_type") == "TEST_AUTHORING":
                cap = "protected_test_authoring"
            elif e.get("assurance_type") == "TRACE_DISCOVERY":
                cap = "independent_trace_discovery"
            elif e.get("nversion_group"):
                cap = "nversion"
            else:
                return True, ""
        if cap not in self.caps:
            return False, f"capability {cap!r} is not in the register (fail closed)"
        if self.available(cap):
            return True, ""
        fb = self.caps[cap].fallback
        if fb == "MANUAL_DESIGN_RECORD":
            pid = ctx.entity.entity_id if ctx.machine == "project" else ctx.command.project_id
            ok = manual_design_reviewed(ctx.view, pid)
            return ok, "design compiler not deployed and no reviewed manual design record"
        if fb == "EXPERT_REVIEW_ROUTE":
            return (e.get("kind") != "RESEARCH" or e.get("route") == "EXPERT_REVIEW"), \
                "level 2 research before phase 5 must use the expert-review route"
        if fb == "STRUCTURAL_ONLY":
            return False, "independent trace discovery not deployed: links are validated structurally and " \
                          "behaviourally only"
        if fb == "SINGLE_VERSION":
            return False, "N-version not deployed before phase 5: single version with TEST_REVIEW"
        if fb in ("HUMAN_REVIEW", "NONE_NEEDED"):
            return True, ""
        return False, f"{cap} unavailable"


class _Empty:
    data: Mapping[str, Any] = {}


def design_record_digest(data: Mapping[str, Any]) -> str:
    return record_digest({k: v for k, v in thaw(data).items() if k not in ("project_id",)})


def current_design_record(view, project_id: str):
    recs = [p for p in view.projections(DESIGN_RECORD) if p.data.get("project_id") == project_id
            and not p.data.get("superseded")]
    return max(recs, key=lambda p: (p.last_seq, p.version)) if recs else None


REVIEWED_RECORDS = (DESIGN_RECORD, "record:research_plan", "record:interface_contract",
                    "record:architecture_comparison")


def design_binds(view, artifact_id: str) -> dict[str, Any] | None:
    """Binds provider for approval subject type `artifact` when the artifact is a design-stage record that a REVIEW
    approves (WS-B make_effects / ApprovalGuards / grant): the manual design-compilation record (P07), a research plan
    on the expert-review route (P05), an interface contract or an architecture comparison. The approval binds the
    record's content digest (its data without the project address), so an edit after review makes the approval
    stale until it is re-reviewed. None for any other artifact."""
    for etype in REVIEWED_RECORDS:
        p = view.projection(etype, artifact_id)
        if p is not None:
            return {"artifact_digests": [design_record_digest(p.data)]}
    return None


def manual_design_reviewed(view, project_id: str) -> bool:
    """A GRANTED REVIEW approval whose binds include the digest of the current manual design-compilation record."""
    rec = current_design_record(view, project_id)
    if rec is None:
        return False
    digest = design_record_digest(rec.data)
    for a in view.projections("approval"):
        d = a.data
        if (a.state == "GRANTED" and d.get("kind") == "REVIEW" and d.get("project_id") == project_id
                and (d.get("subject") or {}).get("id") == rec.entity_id
                and digest in ((d.get("binds") or {}).get("artifact_digests") or [])):
            return True
    return False


__all__ = ["CapabilityRegister", "Capability", "DESIGN_RECORD", "FALLBACKS", "current_design_record",
           "design_binds", "design_record_digest", "manual_design_reviewed", "register", "register_bytes", "register_problems"]
