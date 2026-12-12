"""Risk-based test plan and the executable Web/SaaS domain profile (S1.17.6; FR-VR-29, LLD C13.19, audit H22;
ISO/IEC/IEEE 29119, ISO/IEC 25010).

* ``derive_test_plan``: deterministic. Each product risk of the risk register (workstream B's ``RiskRegister`` entries:
  risk_key, source, likelihood, impact, treatment, residual) gets a priority (likelihood x impact), test levels, design
  techniques and exit criteria from fixed tables; each non-functional requirement must name its ISO/IEC 25010
  characteristic and a measurable acceptance (metric, comparator, finite target, unit) and becomes a metric obligation;
  each mandatory check of the active domain profile becomes an obligation with the environment it needs. The plan lists
  the 29119-3 documentation items generated from the plan, the protected suite and the evidence, and is bound to the
  digest of its inputs (a changed risk, NFR or profile makes it stale).
* ``profile_check_outcomes`` / ``profile_gate_evidence_outcomes``: a domain-mandatory check whose environment is
  unavailable is FAIL (ENVIRONMENT_UNAVAILABLE), never skipped and never not-applicable; a check with no controller
  result is UNVERIFIABLE; the per-gate-item outcome is the worst of its checks, so a missing E2E environment fails the
  profile's gate item.

The mapping of Web/SaaS checks to the profile's gate items (WEB-FUN-1, WEB-QLT-1/2, WEB-SEC-1/2) is this module's
controller table (``WEB_SAAS_CHECK_ITEMS``); the profile bundle names the items but not which check feeds which.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Iterable, Mapping

from asmh.core.api import ValidationError, record_digest, thaw

LEVELS3 = ("LOW", "MEDIUM", "HIGH")
ISO25010 = ("FUNCTIONAL_SUITABILITY", "PERFORMANCE_EFFICIENCY", "COMPATIBILITY", "INTERACTION_CAPABILITY", "RELIABILITY",
            "SECURITY", "MAINTAINABILITY", "FLEXIBILITY", "SAFETY")          # ISO/IEC 25010:2023 product quality model
COMPARATORS = ("<", "<=", ">", ">=")
TEST_LEVELS = ("unit", "contract", "integration", "system", "acceptance")
LEVELS_BY_PRIORITY = {"LOW": ("unit",), "MEDIUM": ("unit", "contract", "integration"),
                      "HIGH": ("unit", "contract", "integration", "system", "acceptance")}
TECHNIQUES_BY_PRIORITY = {"LOW": ("equivalence_partitioning",),
                          "MEDIUM": ("equivalence_partitioning", "boundary_values", "decision_tables"),
                          "HIGH": ("equivalence_partitioning", "boundary_values", "decision_tables", "state_transition",
                                   "property_based")}
EXTRA_TECHNIQUES_BY_SOURCE = {"THREAT_MODEL": ("fuzzing",), "OPERATIONS": ("state_transition",)}
DOCUMENTATION_ITEMS = ("test_plan", "test_design_specification", "test_case_specification", "test_procedure_specification",
                       "test_data_readiness_report", "test_environment_readiness_report", "test_completion_report")
# Web/SaaS: mandatory check -> environment it needs, and the profile gate item it feeds
WEB_SAAS_CHECK_ENV = {"browser-e2e": "browser", "accessibility-scan-wcag-2.2-aa": "browser",
                      "api-contract-tests": "product_runtime", "multi-tenancy-isolation": "product_runtime",
                      "load-and-resilience": "load_generator", "asvs-derived-security-requirements": "product_runtime"}
WEB_SAAS_CHECK_ITEMS = {"browser-e2e": "WEB-FUN-1", "api-contract-tests": "WEB-FUN-1",
                        "accessibility-scan-wcag-2.2-aa": "WEB-QLT-1", "load-and-resilience": "WEB-QLT-2",
                        "asvs-derived-security-requirements": "WEB-SEC-1", "multi-tenancy-isolation": "WEB-SEC-2"}
CHECK_ENV = {"web-saas": WEB_SAAS_CHECK_ENV}
CHECK_ITEMS = {"web-saas": WEB_SAAS_CHECK_ITEMS}
OUTCOME_RANK = {"PASS": 0, "UNVERIFIABLE": 1, "FAIL": 2}


def _finite(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def risk_priority(risk: Mapping) -> str:
    li, im = risk.get("likelihood"), risk.get("impact")
    if li not in LEVELS3 or im not in LEVELS3:
        raise ValidationError(f"risk {risk.get('risk_key')!r}: likelihood and impact must be LOW, MEDIUM or HIGH")
    s = (LEVELS3.index(li) + 1) * (LEVELS3.index(im) + 1)
    return "HIGH" if s >= 6 else "MEDIUM" if s >= 3 else "LOW"


def nfr_problems(nfr: Mapping) -> list[str]:
    p = []
    nid = nfr.get("id") if isinstance(nfr, Mapping) else None
    if not isinstance(nfr, Mapping) or not isinstance(nid, str) or not nid:
        return ["non-functional requirement without an id"]
    if nfr.get("characteristic") not in ISO25010:
        p.append(f"{nid}: no ISO/IEC 25010 characteristic")
    if not isinstance(nfr.get("metric"), str) or not nfr["metric"].strip():
        p.append(f"{nid}: no metric")
    if nfr.get("comparator") not in COMPARATORS:
        p.append(f"{nid}: comparator must be one of {COMPARATORS}")
    if not _finite(nfr.get("target")):
        p.append(f"{nid}: target is not a finite number")
    if not isinstance(nfr.get("unit"), str) or not nfr["unit"].strip():
        p.append(f"{nid}: no unit")
    return p


@dataclass(frozen=True)
class PlanObligation:
    id: str
    kind: str                      # RISK | NFR | PROFILE_CHECK
    ref: str                       # risk key, NFR id or check name
    levels: tuple[str, ...]
    techniques: tuple[str, ...]
    exit_criteria: tuple[str, ...]
    environment: str | None = None
    gate_item: str | None = None


@dataclass(frozen=True)
class TestPlan:
    __test__ = False               # not a pytest class
    project_id: str
    profile: str | None
    inputs_digest: str
    obligations: tuple[PlanObligation, ...]
    documentation: tuple[str, ...]

    def digest(self) -> str:
        return record_digest({"project": self.project_id, "profile": self.profile, "inputs": self.inputs_digest,
                              "obligations": [o.__dict__ for o in self.obligations]})

    def mandatory_checks(self) -> tuple[PlanObligation, ...]:
        return tuple(o for o in self.obligations if o.kind == "PROFILE_CHECK")


def inputs_digest(risks, nfrs, profile_definition) -> str:
    return record_digest({"risks": thaw(list(risks)), "nfrs": thaw(list(nfrs)),
                          "profile": thaw(profile_definition) if profile_definition else None})


def derive_test_plan(project_id: str, risks: Iterable[Mapping], nfrs: Iterable[Mapping],
                     profile_definition: Mapping | None = None) -> TestPlan:
    risks, nfrs = list(risks), list(nfrs)
    problems = [x for n in nfrs for x in nfr_problems(n)]
    keys = [r.get("risk_key") for r in risks]
    if len(set(keys)) != len(keys) or not all(isinstance(k, str) and k for k in keys):
        problems.append("risk keys must be unique non-empty strings")
    if len({n.get("id") for n in nfrs if isinstance(n, Mapping)}) != len(nfrs):
        problems.append("NFR ids must be unique")
    if problems:
        raise ValidationError("test plan inputs refused: " + "; ".join(problems))
    obl: list[PlanObligation] = []
    for r in sorted(risks, key=lambda r: r["risk_key"]):
        pr = risk_priority(r)
        tech = TECHNIQUES_BY_PRIORITY[pr] + tuple(t for t in EXTRA_TECHNIQUES_BY_SOURCE.get(r.get("source"), ())
                                                  if t not in TECHNIQUES_BY_PRIORITY[pr])
        exit_ = ["every obligation tracing to the risk PASSES with controller-observed evidence"]
        if pr == "HIGH":
            exit_ += ["level 3 adversarial tests and mutation score at or above the verification policy minimum"]
        if r.get("residual") == "HIGH":
            exit_ += ["current RISK_ACCEPTANCE of the HIGH residual risk"]
        obl.append(PlanObligation(f"TP-R-{r['risk_key']}", "RISK", r["risk_key"], LEVELS_BY_PRIORITY[pr], tech, tuple(exit_)))
    for n in sorted(nfrs, key=lambda n: n["id"]):
        obl.append(PlanObligation(f"TP-N-{n['id']}", "NFR", n["id"], ("system",), ("measurement",),
                                  (f"{n['characteristic']}: {n['metric']} {n['comparator']} {n['target']} {n['unit']} "
                                   "measured by the controller",)))
    pid = None
    if profile_definition is not None:
        pid = str(profile_definition.get("profile_id", "")).strip().lower()
        env_of, item_of = CHECK_ENV.get(pid), CHECK_ITEMS.get(pid)
        if env_of is None:
            raise ValidationError(f"no executable domain profile {pid!r} (phase 1 has web-saas)")
        checks = list(profile_definition.get("extra_checks") or [])
        unknown = [c for c in checks if c not in env_of]
        if unknown or set(env_of) - set(checks):
            raise ValidationError(f"profile checks differ from the executable profile: unknown {unknown}, "
                                  f"missing {sorted(set(env_of) - set(checks))}")
        for c in checks:
            obl.append(PlanObligation(f"TP-P-{c}", "PROFILE_CHECK", c, ("system",), ("profile_check",),
                                      ("domain-mandatory: PASS with its environment available; never skipped",),
                                      env_of[c], item_of[c]))
    if not obl:
        raise ValidationError("an empty test plan never covers a release")
    return TestPlan(project_id, pid, inputs_digest(risks, nfrs, profile_definition), tuple(obl), DOCUMENTATION_ITEMS)


def plan_current(plan: TestPlan, risks, nfrs, profile_definition) -> bool:
    return plan.inputs_digest == inputs_digest(risks, nfrs, profile_definition)


def profile_check_outcomes(plan: TestPlan, environments: Mapping[str, bool],
                           results: Mapping[str, str]) -> dict[str, tuple[str, str | None]]:
    """check -> (outcome, failure class). Environment unavailable (or not reported) -> FAIL ENVIRONMENT_UNAVAILABLE;
    no controller result -> UNVERIFIABLE; only an explicit PASS is PASS."""
    out = {}
    for o in plan.mandatory_checks():
        if environments.get(o.environment) is not True:
            out[o.ref] = ("FAIL", "ENVIRONMENT_UNAVAILABLE")
            continue
        r = results.get(o.ref)
        out[o.ref] = ("PASS", None) if r == "PASS" else ("FAIL", "CHECK_FAILED") if r in ("FAIL", "ERROR") \
            else ("UNVERIFIABLE", "NO_RESULT")
    return out


def profile_gate_evidence_outcomes(plan: TestPlan, environments: Mapping[str, bool],
                                   results: Mapping[str, str]) -> dict[str, str]:
    """gate item -> outcome, the worst of the checks feeding it (FAIL > UNVERIFIABLE > PASS)."""
    per = profile_check_outcomes(plan, environments, results)
    items: dict[str, str] = {}
    for o in plan.mandatory_checks():
        cur, new = items.get(o.gate_item, "PASS"), per[o.ref][0]
        items[o.gate_item] = new if OUTCOME_RANK[new] > OUTCOME_RANK[cur] else cur
    return items
