"""C09.1 depth selector (FR-RS-01; AT-FR-RS-01; reviewer 3 case RX3-06).

First matching rule wins. Every input is a controller-derived signal (approved requirement versions, the DISCOVERY-
approved report, the approved-stack documents, the project's existing ResearchEvidence, the dependency admission
register); none is read from a field a research or planner agent proposes. An LLM may contribute only the optional
novelty score, which is recorded with the decision and never decides on its own (FR-RS-01: "an LLM may only be
consulted for the judgment inputs it is allowed to provide").

| Rule | Level |
|---|---|
| paper_based_requirement / novel_algorithm / numeric_reproduction | 3 |
| new_product / dependency_outside_stack / major_decision / feasibility | 2 |
| unfamiliar_area (an API, library or repository area with no earlier ResearchEvidence, not in approved stack docs) | 1 |
| otherwise | 0 |

The project-level selector of phase 1 (asmh.sched predicates research_depth: levels 0, 2, 3 for P03/P04) is the same
rule table restricted to project signals; this module adds the task-level rule 1 that level 1 research needs (S2.3.1).
Overrides: a human (owner, architect or expert) may raise the level; lowering it below the rule result needs a
GRANTED REVIEW approval bound to the decision digest.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError
from asmh.research.semantics import canon_name, digest

PAPER_LOCATOR_KINDS = frozenset({"EQUATION", "ALGORITHM"})
NUMERIC_PROFILES = frozenset({"scientific_computing", "ml"})
RISKY_FEASIBILITY = frozenset({"RISKY", "UNKNOWN"})
RAISE_ROLES = frozenset({"owner", "architect", "expert"})


@dataclass(frozen=True)
class DepthSignals:
    """Controller-derived inputs of one research decision (task or project).

    approved_requirements: APPROVED requirement versions (their source_refs and flags) the task is bound to.
    domain_profile: the project's domain profile id.
    numeric_claim_to_reproduce: an approved criterion asks to reproduce a published numeric result.
    new_product: no verified brownfield baseline in the DISCOVERY-approved report (or no approved report).
    feasibility_technical / research_needed: from the DISCOVERY-approved report.
    dependencies_outside_stack: dependency names the task needs that are not on the approved stack.
    major_decision: a decision the task serves is tagged MAJOR.
    touched_areas: APIs, libraries and repository areas the task touches (from its interface refs and the index).
    approved_stack: names documented in the approved stack documents.
    researched_areas: areas already covered by ACCEPTED ResearchEvidence of this project.
    novelty_score: optional judge input in [0, 1]; recorded, never decisive."""
    approved_requirements: tuple[Mapping, ...] = ()
    domain_profile: str = ""
    numeric_claim_to_reproduce: bool = False
    new_product: bool = False
    feasibility_technical: str | None = None
    research_needed: tuple[str, ...] = ()
    dependencies_outside_stack: tuple[str, ...] = ()
    major_decision: bool = False
    touched_areas: tuple[str, ...] = ()
    approved_stack: tuple[str, ...] = ()
    researched_areas: tuple[str, ...] = ()
    novelty_score: float | None = None


@dataclass(frozen=True)
class DepthDecision:
    level: int
    rule: str
    detail: tuple[str, ...] = ()
    novelty_score: float | None = None
    signals_digest: str = ""
    raised_by: str | None = None
    lowered_with: str | None = None

    def as_record(self) -> dict:
        return {"level": self.level, "rule": self.rule, "detail": list(self.detail), "novelty_score": self.novelty_score,
                "signals_digest": self.signals_digest, "raised_by": self.raised_by, "lowered_with": self.lowered_with}


def _names(xs: Iterable[str]) -> set[str]:
    return {n for n in (canon_name(x) for x in xs) if n}


def unfamiliar_areas(signals: DepthSignals) -> list[str]:
    known = _names(signals.approved_stack) | _names(signals.researched_areas)
    return sorted({a for a in signals.touched_areas if canon_name(a) and canon_name(a) not in known})


def signals_digest(signals: DepthSignals) -> str:
    return digest({"approved_requirements": [dict(r) for r in signals.approved_requirements],
                   "domain_profile": signals.domain_profile, "numeric": signals.numeric_claim_to_reproduce,
                   "new_product": signals.new_product, "feasibility": signals.feasibility_technical,
                   "research_needed": sorted(signals.research_needed),
                   "outside_stack": sorted(signals.dependencies_outside_stack), "major": signals.major_decision,
                   "touched": sorted(signals.touched_areas), "stack": sorted(signals.approved_stack),
                   "researched": sorted(signals.researched_areas)})


def select_depth(signals: DepthSignals) -> DepthDecision:
    """The rule table of C09.1, first matching rule wins. The novelty score is recorded only."""
    if signals.novelty_score is not None and not (isinstance(signals.novelty_score, (int, float))
                                                  and 0.0 <= float(signals.novelty_score) <= 1.0):
        raise ValidationError("novelty_score must be a number in [0, 1]")
    sd = signals_digest(signals)

    def out(level: int, rule: str, detail: Iterable[str] = ()) -> DepthDecision:
        return DepthDecision(level, rule, tuple(detail), signals.novelty_score, sd)

    for r in signals.approved_requirements:
        locs = [s for s in r.get("source_refs") or () if isinstance(s, Mapping) and s.get("kind") in PAPER_LOCATOR_KINDS]
        if locs:
            return out(3, "paper_based_requirement", [str(r.get("id"))])
        if r.get("novel_algorithm") is True:
            return out(3, "novel_algorithm", [str(r.get("id"))])
    if signals.domain_profile in NUMERIC_PROFILES and signals.numeric_claim_to_reproduce:
        return out(3, "numeric_reproduction", [signals.domain_profile])
    if signals.new_product:
        return out(2, "new_product")
    if signals.dependencies_outside_stack:
        return out(2, "dependency_outside_stack", sorted(signals.dependencies_outside_stack))
    if signals.major_decision:
        return out(2, "major_decision")
    if signals.feasibility_technical in RISKY_FEASIBILITY or signals.research_needed:
        return out(2, "feasibility", [str(signals.feasibility_technical or "")] + sorted(signals.research_needed))
    un = unfamiliar_areas(signals)
    if un:
        return out(1, "unfamiliar_area", un)
    return out(0, "otherwise")


def apply_override(derived: DepthDecision, level: int, *, by: Mapping, roles: Iterable[str],
                   review_granted_for: str | None = None) -> DepthDecision:
    """A human raises the level; lowering below the rule result needs `review_granted_for` = the signals digest a
    GRANTED REVIEW approval binds (checked by the caller against the approval store)."""
    if type(level) is not int or not 0 <= level <= 3:
        raise ValidationError("research level must be an integer 0..3")
    if not isinstance(by, Mapping) or by.get("kind") != "human" or not set(roles) & RAISE_ROLES:
        raise PolicyDenied("only a human owner, architect or expert may change the research depth (C09.1)")
    if level >= derived.level:
        return DepthDecision(level, derived.rule if level == derived.level else f"raised:{derived.rule}", derived.detail,
                             derived.novelty_score, derived.signals_digest, raised_by=str(by.get("id")))
    if review_granted_for != derived.signals_digest:
        raise PolicyDenied("lowering the research depth below the rule result needs a GRANTED REVIEW approval bound "
                           "to this decision (C09.1)")
    return DepthDecision(level, f"lowered:{derived.rule}", derived.detail, derived.novelty_score,
                         derived.signals_digest, lowered_with=review_granted_for)


__all__ = ["DepthDecision", "DepthSignals", "apply_override", "select_depth", "signals_digest", "unfamiliar_areas"]
