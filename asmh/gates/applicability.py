"""Gate applicability rules (C14, FR-GT-02, FR-AD-02; S1.11.1).

NOT_APPLICABLE is produced only here: every other module asks `applies()` and never writes that state itself
(checked by tools/check_gate_state_writers.py in CI).

Each gate in gates.yaml declares its applicability as text. This module maps every text of the catalogue to a typed,
deterministic rule over (profile, risk class, change type, declared compliance regimes, deployment targets) and
records the rule id and the rule-table version with every decision (FR-AD-02). A catalogue whose applicability text
has no rule is refused when it is loaded (`check_catalogue_rules`), so a new gate can never be silently skipped.

Fail-safe direction: a gate is NOT_APPLICABLE only when its rule says so from declared facts. A missing fact never
makes a gate inapplicable; an unknown change type or risk class is refused (ValidationError) instead of guessed.

Builder interpretation (recorded in governance/handoffs/phase1-ws-d-batch-01.md): K6 leaves `change_type` a free
string; the closed vocabulary CHANGE_TYPES below is this module's, versioned with RULES_VERSION.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable

from asmh.core.api import ValidationError

RULES_VERSION = "gate-applicability/1"
RISK_CLASSES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
CHANGE_TYPES = frozenset({"CODE", "CONFIG", "DEPENDENCY", "SCHEMA", "DATA", "DATA_RETENTION", "INFRA", "DOCS", "TEST"})
DATA_CHANGE_TYPES = frozenset({"SCHEMA", "DATA", "DATA_RETENTION"})


@dataclass(frozen=True)
class ApplicabilityContext:
    """Declared facts about the release scope. Every field comes from stored records (project profile, the release's
    change set classification, the organisation policy), never from an agent's statement about applicability."""
    risk_class: str
    change_types: frozenset[str]
    profiles: frozenset[str] = field(default_factory=frozenset)
    compliance_regimes: frozenset[str] = field(default_factory=frozenset)     # profile or organisation declared
    deploy_targets: frozenset[str] = field(default_factory=frozenset)         # running environments the release goes to

    def __post_init__(self):
        if self.risk_class not in RISK_CLASSES:
            raise ValidationError(f"applicability: unknown risk class {self.risk_class!r}")
        for name in ("change_types", "profiles", "compliance_regimes", "deploy_targets"):
            v = getattr(self, name)
            if isinstance(v, (str, bytes)) or not isinstance(v, Iterable):
                raise ValidationError(f"applicability: {name} must be a set of strings")
            v = frozenset(v)
            if not all(isinstance(x, str) and x.strip() for x in v):
                raise ValidationError(f"applicability: {name} must hold non-empty strings")
            object.__setattr__(self, name, v)
        if not self.change_types:
            raise ValidationError("applicability: the release change set has no change type")
        unknown = sorted(self.change_types - CHANGE_TYPES)
        if unknown:
            raise ValidationError(f"applicability: unknown change types {unknown} (rule table {RULES_VERSION})")

    def as_record(self) -> dict:
        return {"risk_class": self.risk_class, "change_types": sorted(self.change_types),
                "profiles": sorted(self.profiles), "compliance_regimes": sorted(self.compliance_regimes),
                "deploy_targets": sorted(self.deploy_targets)}


@dataclass(frozen=True)
class Applicability:
    gate: str
    applies: bool
    rule_id: str
    rules_version: str
    reason: str


def _always(ctx: ApplicabilityContext) -> tuple[bool, str]:
    return True, "applies to every release"


def _compliance(ctx: ApplicabilityContext) -> tuple[bool, str]:
    if ctx.compliance_regimes:
        return True, f"compliance regimes declared: {sorted(ctx.compliance_regimes)}"
    return False, "no compliance regime declared by the profile or the organisation"


def _data(ctx: ApplicabilityContext) -> tuple[bool, str]:
    hit = sorted(ctx.change_types & DATA_CHANGE_TYPES)
    if hit:
        return True, f"change types {hit} touch schema, data or retention"
    return False, f"change types {sorted(ctx.change_types)} touch no schema, data or retention rule"


def _deployed(ctx: ApplicabilityContext) -> tuple[bool, str]:
    if ctx.deploy_targets:
        return True, f"deployed to {sorted(ctx.deploy_targets)}"
    return False, "the release is not deployed to a running environment"


# exact applicability text of gates.yaml -> (rule id, rule). Text is matched exactly: an edited text needs a reviewed
# rule-table change (and a new RULES_VERSION), never a guess.
RULES: dict[str, tuple[str, Callable[[ApplicabilityContext], tuple[bool, str]]]] = {
    "always": ("APP-ALWAYS", _always),
    "profile or organisation declares a compliance regime": ("APP-COMPLIANCE-REGIME", _compliance),
    "the release changes a schema, data or a data-retention rule": ("APP-DATA-CHANGE", _data),
    "the release is deployed to a running environment": ("APP-DEPLOYED", _deployed),
}


def rule_for(text: str) -> tuple[str, Callable[[ApplicabilityContext], tuple[bool, str]]]:
    try:
        return RULES[text]
    except KeyError:
        raise ValidationError(f"applicability text {text!r} has no rule in {RULES_VERSION}") from None


def check_catalogue_rules(gates: dict) -> None:
    """Refuse a catalogue with a gate whose applicability text has no rule (called when a catalogue is evaluated)."""
    missing = sorted(g for g, spec in gates.items() if spec.get("applicability") not in RULES)
    if missing:
        raise ValidationError(f"gates without an applicability rule in {RULES_VERSION}: {missing}")


def applies(gate_id: str, gate_spec, ctx: ApplicabilityContext) -> Applicability:
    if not isinstance(ctx, ApplicabilityContext):
        raise ValidationError("applicability needs an ApplicabilityContext")
    rule_id, fn = rule_for(gate_spec.get("applicability"))
    ok, why = fn(ctx)
    return Applicability(gate_id, bool(ok), rule_id, RULES_VERSION, why)


# The only place the gate state NOT_APPLICABLE is written (FR-GT-02).
NOT_APPLICABLE = "NOT_APPLICABLE"
