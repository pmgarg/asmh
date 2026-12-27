"""Metric catalogue and phase exit reports (FR-EV-04, FR-EV-07 mandatory control, FR-EV-13; S0.3.6, S0.3.9).

Two separate questions (IR06):
* `check_exit_report(report)` - STRUCTURAL validity. The expected obligation set of the phase is derived
  independently of the report (IR02) from the frozen inventory (phase-obligations.json, generated and checked by
  tools/gen_exit_templates.py) plus owner-approved decisions (obligation-decisions.json). The report must list
  exactly that set, each id once and in the right section, for the right phase name and baseline version. Only
  optimisable capabilities may be listed as removable. Every comparison claim must be what the statistics support,
  and only qualified ACCEPTANCE comparisons may claim a difference (IR05).
* `phase_exit_decision(report, candidate_digest, resolver)` - whether the exit criteria are MET according to
  trusted evidence. A non-empty evidence string proves nothing: each PASS item needs evidence resolved by a trusted
  `EvidenceResolver`, bound to that obligation, to the exact candidate digest, with outcome PASS, fresh, and
  produced by an identity other than the builder. Without a resolver (the K3 evidence store is phase 1 work) the
  decision is UNVERIFIABLE. Neither function is acceptance: acceptance is the owner's decision after independent
  review.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from importlib import resources
from typing import Any, Mapping, Protocol

import yaml
from jsonschema import Draft202012Validator

from asmh.core.api import PolicyDenied, ValidationError, config_model, freeze, named_in, thaw
from asmh.evals.capabilities import CapabilityRegistry
from asmh.evals.stats import Interval, established, qualified_verdict
from asmh.schemas import validator_for

SECTIONS = ("mandatory_acceptance", "functional_acceptance", "optimisation_target")
CATEGORIES = ("AGENT", "MULTI_STEP", "PROJECT", "PRODUCT", "DELIVERY", "BUSINESS", "COST_TELEMETRY")
BUILDER_IDENTITIES = frozenset({"builder", "agent:builder", "asmh-implementation"})
DEFAULT_MAX_EVIDENCE_AGE = timedelta(days=14)


def _read(name: str) -> str:
    return resources.files("asmh.evals").joinpath("contracts", name).read_text(encoding="utf-8")


@lru_cache(maxsize=1)
def metric_catalogue() -> Mapping:
    doc = yaml.safe_load(_read("metric-catalogue.yaml"))
    ids, problems = set(), []
    for m in doc["metrics"]:
        missing = {"id", "category", "unit", "direction", "phase0_baseline", "source", "definition"} - set(m)
        if missing:
            problems.append(f"{m.get('id')}: missing {sorted(missing)}")
        if m.get("category") not in CATEGORIES:
            problems.append(f"{m.get('id')}: unknown category")
        if m.get("direction") not in ("higher", "lower", "none"):
            problems.append(f"{m.get('id')}: bad direction")
        if m.get("id") in ids:
            problems.append(f"duplicate metric {m.get('id')}")
        ids.add(m.get("id"))
    if set(doc["categories"]) != set(CATEGORIES) or {m["category"] for m in doc["metrics"]} != set(CATEGORIES):
        problems.append("every category must be declared and have at least one metric")
    if problems:
        raise ValidationError("metric catalogue invalid", issues=problems)
    return freeze(doc)


@lru_cache(maxsize=1)
def _validator() -> Draft202012Validator:
    schema = json.loads(_read("phase-exit-report.schema.json"))
    Draft202012Validator.check_schema(schema)
    return validator_for(schema)


@lru_cache(maxsize=1)
def _obligations() -> Mapping:
    return freeze(json.loads(_read("phase-obligations.json")))


@lru_cache(maxsize=1)
def _decisions() -> tuple:
    doc = json.loads(_read("obligation-decisions.json"))
    for d in doc["decisions"]:
        if set(d) != {"id", "phase", "action", "approved_by", "decision_ref"} or \
                d["action"] not in ("NOT_APPLICABLE", "ADD_MANDATORY", "ADD_FUNCTIONAL"):
            raise ValidationError(f"malformed obligation decision {d}")
    return freeze(doc["decisions"])


@dataclass(frozen=True)
class ExpectedObligations:
    phase: int
    name: str
    baseline_version: str
    criteria: Mapping[str, str]
    mandatory: tuple[str, ...]
    functional: tuple[str, ...]


def expected_obligations(phase: int) -> ExpectedObligations:
    obl = _obligations()
    p = obl["phases"].get(str(phase))
    if p is None or isinstance(phase, bool):
        raise ValidationError(f"unknown phase {phase!r}")
    mand, func = set(p["mandatory"]), set(p["functional"])
    for d in _decisions():
        if d["phase"] != phase:
            continue
        if d["action"] == "NOT_APPLICABLE":
            mand.discard(d["id"])
            func.discard(d["id"])
        elif d["action"] == "ADD_MANDATORY":
            mand.add(d["id"])
        else:
            func.add(d["id"])
    return ExpectedObligations(phase, p["name"], obl["baseline_version"], p["criteria"], tuple(sorted(mand)),
                               tuple(sorted(func)))


def template(phase: int) -> dict:
    """Exit-report skeleton for a phase: three sections with the expected obligations, every item PENDING."""
    e = expected_obligations(phase)

    def sec(key, items):
        return {"criterion": e.criteria[key], "verdict": "PENDING",
                "items": [{"id": i, "verdict": "PENDING", "evidence": []} for i in items]}
    return {"phase": phase, "name": e.name, "baseline_version": e.baseline_version,
            "mandatory_acceptance": sec("mandatory_acceptance", e.mandatory),
            "functional_acceptance": sec("functional_acceptance", e.functional),
            "optimisation_target": {**sec("optimisation_target", []),
                                    "statistics": {"mmi": 0.03, "comparisons": []}, "removable_or_rework": []}}


def _with_lost_trials(c: Mapping[str, Any], supported: str, mmi: float, any_lost: bool) -> tuple[str, str | None]:
    """V-SBX-01 (FR-EV-13; owner, 27 December 2026: no superiority from incomplete measurements): (what the figures support once lost trials
    are looked at, what the report still has to say). The figures are the evaluation report's, as the rest of a comparison is."""
    if "lost_trials" not in c:
        return supported, "a difference needs lost_trials, how many trials of each side the infrastructure lost (0 when none)"
    second = c.get("if_lost_passed")
    if second is None:
        return supported, ("trials were lost, so a difference needs if_lost_passed, the same analysis with the lost trials of the side that comes "
                           "off worse counted as passed (the evaluation report has it)") if any_lost else None
    low, high = second["corrected_interval"]
    first, then = c["mean_difference"], second["mean_difference"]
    lost = c["lost_trials"]["baseline" if first > 0 else "candidate"]
    if low > high or first * then > 0 and (abs(then) >= abs(first) if lost else abs(then) > abs(first)):
        return supported, ("if_lost_passed cannot be right: a lost trial of the side that comes off worse, counted as passed, makes the difference "
                           "smaller (V-QAA-05)")
    return established(supported, second, mmi, c["n_tasks"], c["qualification"]), None


def check_exit_report(report: Mapping[str, Any], registry: CapabilityRegistry | None = None) -> None:
    """Structural validity (see module docstring). Raises ValidationError (schema) or PolicyDenied (rules)."""
    report = thaw(report)
    errs = sorted(_validator().iter_errors(report), key=lambda e: list(e.absolute_path))
    if errs:
        raise ValidationError("exit report does not conform to the template schema",
                              issues=[f"/{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in errs])
    exp = expected_obligations(report["phase"])
    problems: list[str] = []
    if report["name"] != exp.name:
        problems.append(f"phase name {report['name']!r} is not {exp.name!r}")
    if report["baseline_version"] != exp.baseline_version:
        problems.append(f"baseline version {report['baseline_version']!r} is not {exp.baseline_version!r}")
    for key, want in (("mandatory_acceptance", set(exp.mandatory)), ("functional_acceptance", set(exp.functional)),
                      ("optimisation_target", set())):
        ids = [i["id"] for i in report[key]["items"]]
        other = (set(exp.mandatory) | set(exp.functional)) - want
        dup = sorted({i for i in ids if ids.count(i) > 1})
        if dup:
            problems.append(f"{key}: duplicate obligations {dup}")
        missing = sorted(want - set(ids))
        if missing:
            problems.append(f"{key}: missing obligations {missing}")
        misplaced = sorted(set(ids) & other)
        if misplaced:
            problems.append(f"{key}: obligations belong to another section {misplaced}")
        unknown = sorted(set(ids) - want - other)
        if unknown:
            problems.append(f"{key}: unknown obligations {unknown}")
    reg = registry or CapabilityRegistry()
    opt = report["optimisation_target"]
    mand_keys = config_model().mandatory
    for r in opt.get("removable_or_rework", []):
        if r in mand_keys:
            problems.append(f"{r} is a mandatory-control configuration key and cannot be removable")
        elif r not in reg.capabilities:
            problems.append(f"{r} is not an optimisable capability; only optimisable capabilities may be removed or "
                            f"reworked")
    stats = opt.get("statistics")
    if stats:
        any_lost = any(sum(c.get("lost_trials", {}).values()) for c in stats["comparisons"])
        for c in stats["comparisons"]:
            lo, hi = c["corrected_interval"]
            if lo > hi:
                problems.append(f"{c['candidate']} vs {c['baseline']}: interval bounds reversed")
                continue
            supported = qualified_verdict(c["mean_difference"], Interval(lo, hi, 0.95), stats["mmi"], c["p_holm"],
                                          c["n_tasks"], c["qualification"])
            if supported in ("BETTER", "WORSE"):
                supported, missing = _with_lost_trials(c, supported, stats["mmi"], any_lost)
                if missing:
                    problems.append(f"{c['candidate']} vs {c['baseline']}: {missing}")
                    continue
            if c["claimed"] != supported:
                problems.append(f"{c['candidate']} vs {c['baseline']}: claimed {c['claimed']} but the statistics "
                                f"support {supported} (minimum meaningful improvement {stats['mmi']}, "
                                f"{c['qualification']}, n = {c['n_tasks']})")
    for s in SECTIONS:
        sec = report[s]
        if sec["verdict"] == "PASS" and any(i["verdict"] != "PASS" for i in sec["items"]):
            problems.append(f"{s} is PASS but has items that are not PASS")
    if opt["verdict"] in ("PASS", "FAIL") and not (stats and stats["comparisons"]):
        problems.append("optimisation verdict needs the comparison statistics (FR-EV-13)")
    if problems:
        raise PolicyDenied("exit report refused", issues=problems)


@dataclass(frozen=True)
class EvidenceRecord:
    ref: str
    obligation_id: str
    candidate_digest: str
    outcome: str                    # PASS | FAIL
    verified_at: datetime
    verifier: str                   # identity that produced and signed the verification
    trusted: bool                   # the resolver verified provenance (signature, store, chain)
    problems: tuple[str, ...] = ()  # why the record's own observations do not support its outcome (P0EV-06)


class EvidenceResolver(Protocol):
    def resolve(self, ref: str) -> EvidenceRecord | None: ...

    def trusted_failures(self, obligation_id: str, candidate_digest: str) -> list[str]:
        """Refs of every trusted FAIL of the obligation at the candidate, cited by the report or not."""
        ...


def phase_exit_decision(report: Mapping[str, Any], candidate_digest: str, resolver: EvidenceResolver | None = None,
                        now: datetime | None = None, max_age: timedelta = DEFAULT_MAX_EVIDENCE_AGE) -> dict:
    """CRITERIA_MET only when the report is structurally valid, the mandatory and functional sections and every
    item are PASS, and every item has trusted, bound, fresh evidence. CRITERIA_NOT_MET when a check fails.
    UNVERIFIABLE when evidence cannot be resolved (including when no trusted resolver exists yet)."""
    check_exit_report(report)
    report = thaw(report)
    now = now or datetime.now(timezone.utc)
    reasons: list[str] = []
    unverifiable: list[str] = []
    for key in ("mandatory_acceptance", "functional_acceptance"):
        sec = report[key]
        if sec["verdict"] == "FAIL" or any(i["verdict"] == "FAIL" for i in sec["items"]):
            reasons.append(f"{key}: FAIL")
        if sec["verdict"] != "PASS":
            reasons.append(f"{key} is {sec['verdict']}")
        for item in sec["items"]:
            if item["verdict"] != "PASS":
                continue
            if resolver is None:
                unverifiable.append(f"{item['id']}: no trusted evidence resolver available")
                continue
            failed = resolver.trusted_failures(item["id"], candidate_digest)
            if failed:                          # P0EV-06: a trusted FAIL is never outvoted by a PASS beside it
                reasons.append(f"{item['id']}: trusted FAIL evidence for this candidate ({', '.join(failed)})")
            if not item.get("evidence"):
                reasons.append(f"{item['id']}: PASS without evidence")
                continue
            ok = False
            for ref in item["evidence"]:
                rec = resolver.resolve(ref)
                if rec is None:
                    unverifiable.append(f"{item['id']}: evidence {ref} cannot be resolved")
                    continue
                bad = []
                if not rec.trusted:
                    bad.append("provenance not verified")
                if rec.obligation_id != item["id"]:
                    bad.append(f"bound to {rec.obligation_id}")
                if rec.candidate_digest != candidate_digest:
                    bad.append("bound to another candidate")
                if rec.outcome != "PASS":
                    bad.append(f"outcome {rec.outcome}")
                bad += rec.problems
                if named_in(rec.verifier, BUILDER_IDENTITIES):
                    bad.append("produced by the builder")
                if not (now - max_age <= rec.verified_at <= now):
                    bad.append("stale or from the future")
                if bad:
                    reasons.append(f"{item['id']}: evidence {ref} rejected ({', '.join(bad)})")
                else:
                    ok = True
            if not ok and not any(r.startswith(item["id"] + ":") for r in unverifiable):
                reasons.append(f"{item['id']}: no acceptable evidence")
    if reasons:
        status = "CRITERIA_NOT_MET"
    elif unverifiable:
        status = "UNVERIFIABLE"
    else:
        status = "CRITERIA_MET"
    return {"status": status, "candidate_digest": candidate_digest, "reasons": reasons,
            "unverifiable": unverifiable, "note": "not an acceptance decision; acceptance is the owner's"}
