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

Checkpoint 24 (S1.17.6 open integration items; FR-VR-29), the production inputs, read from committed state:

* ``risks_of``: the project's risks are workstream B's ``RiskRegister`` entries (``record:risk``);
* ``nfrs_of``: the project's NFRs are its APPROVED ``NON_FUNCTIONAL`` requirements of asmh.req, with the ISO/IEC 25010
  characteristic their ``quality_characteristic`` names and the measurable acceptance parsed from their ``target``
  ("<metric> <comparator> <number> <unit>"); a target that does not parse leaves the NFR unmeasurable, so the plan is
  refused (never guessed);
* ``profile_definition_of``: the active domain profile's definition is the packaged profile bundle (digest-checked
  ``asmh.gates.profiles.read_bundle``);
* ``runner_environments``: the environments the verification runner (its executor) reports; one it does not report is
  unavailable;
* ``project_test_plan`` / ``plan_problems``: the plan in force for a project and, for the system verification of the
  release scope (asmh.verify.system), the domain-mandatory checks that are not PASS: a check whose environment is
  unavailable FAILS the system verification (ENVIRONMENT_UNAVAILABLE), one without a controller result keeps it
  UNVERIFIABLE; a plan that cannot be derived keeps it UNVERIFIABLE. Never skipped, never not-applicable.

The mapping of Web/SaaS checks to the profile's gate items (WEB-FUN-1, WEB-QLT-1/2, WEB-SEC-1/2) is this module's
controller table (``WEB_SAAS_CHECK_ITEMS``); the profile bundle names the items but not which check feeds which.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, ReadView, ValidationError, record_digest, thaw
from asmh.verify import cxx_profile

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
CHECK_ENV = {"web-saas": WEB_SAAS_CHECK_ENV}                 # the one profile of phase 1 (CR-0046)
CHECK_ITEMS = {"web-saas": WEB_SAAS_CHECK_ITEMS, cxx_profile.PROFILE: cxx_profile.CHECK_ITEMS}
PHASE2_CHECK_ENV = {**CHECK_ENV, cxx_profile.PROFILE: cxx_profile.CHECK_ENV}       # owner decision 7: from phase 2 only
# parts of a profile whose check is not defined yet: named in every plan record, never with an outcome (owner decision 7)
NOT_YET_DEFINED = {cxx_profile.PROFILE: cxx_profile.NOT_YET_DEFINED}
# profiles whose mandatory check without a result FAILS (owner decision 7); Web/SaaS keeps UNVERIFIABLE (phase 1)
NO_RESULT_FAILS = frozenset({cxx_profile.PROFILE})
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
    kind: str                      # RISK | NFR | PROFILE_CHECK | USABILITY | ACCESSIBILITY (CR-0121)
    ref: str                       # risk key, NFR id, check name or id of the validation obligation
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


VALIDATION_KINDS = ("USABILITY", "ACCESSIBILITY")
VALIDATION_PREFIX = "TP-V-"        # the obligations of the approved product validation plan (FR-RQ-14), decided by gate item PVP-1


def compiled_validation(record: Mapping | None) -> tuple[str, ...]:
    """The ids of the validation obligations that the test plan of a system verification record held."""
    plan = (record or {}).get("test_plan") or {}
    return tuple(o.removeprefix(VALIDATION_PREFIX) for o in plan.get("obligations") or () if o.startswith(VALIDATION_PREFIX))


def inputs_digest(risks, nfrs, profile_definition, validation=()) -> str:
    return record_digest({"risks": thaw(list(risks)), "nfrs": thaw(list(nfrs)),
                          "profile": thaw(profile_definition) if profile_definition else None,
                          **({"validation": thaw(list(validation))} if validation else {})})


def derive_test_plan(project_id: str, risks: Iterable[Mapping], nfrs: Iterable[Mapping],
                     profile_definition: Mapping | None = None, validation: Iterable[Mapping] = ()) -> TestPlan:
    """`validation`: the usability and accessibility obligations of the approved product validation plan (asmh.discovery `obligations`)."""
    risks, nfrs, validation = list(risks), list(nfrs), list(validation)
    problems = [x for n in nfrs for x in nfr_problems(n)]
    keys = [r.get("risk_key") for r in risks]
    if len(set(keys)) != len(keys) or not all(isinstance(k, str) and k for k in keys):
        problems.append("risk keys must be unique non-empty strings")
    if len({n.get("id") for n in nfrs if isinstance(n, Mapping)}) != len(nfrs):
        problems.append("NFR ids must be unique")
    problems += [f"validation obligation {o.get('id')!r} is no usability or accessibility check" for o in validation if o.get("kind") not in VALIDATION_KINDS]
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
        env_of, item_of = PHASE2_CHECK_ENV.get(pid), CHECK_ITEMS.get(pid)
        if env_of is None:
            raise ValidationError(f"no executable domain profile {pid!r} (there are {sorted(PHASE2_CHECK_ENV)})")
        checks = list(profile_definition.get("extra_checks") or [])
        unknown = [c for c in checks if c not in env_of]
        if unknown or set(env_of) - set(checks):
            raise ValidationError(f"profile checks differ from the executable profile: unknown {unknown}, "
                                  f"missing {sorted(set(env_of) - set(checks))}")
        for c in checks:
            obl.append(PlanObligation(f"TP-P-{c}", "PROFILE_CHECK", c, ("system",), ("profile_check",),
                                      ("domain-mandatory: PASS with its environment available; never skipped",),
                                      env_of[c], item_of[c]))
    for o in validation:
        obl.append(PlanObligation(f"{VALIDATION_PREFIX}{o['id']}", o["kind"], o["id"], ("acceptance",), ("expert_evaluation",),
                                  (f"{o['what']}, journey {o['journey_id']}: PASS of an independent evaluation of the exact increment; no other "
                                   "result stands for it",), "staging", "PVP-1"))
    if not obl:
        raise ValidationError("an empty test plan never covers a release")
    return TestPlan(project_id, pid, inputs_digest(risks, nfrs, profile_definition, validation), tuple(obl), DOCUMENTATION_ITEMS)


def plan_current(plan: TestPlan, risks, nfrs, profile_definition, validation=()) -> bool:
    return plan.inputs_digest == inputs_digest(risks, nfrs, profile_definition, validation)


def profile_check_outcomes(plan: TestPlan, environments: Mapping[str, bool],
                           results: Mapping[str, str]) -> dict[str, tuple[str, str | None]]:
    """check -> (outcome, failure class). Environment unavailable (or not reported) -> FAIL ENVIRONMENT_UNAVAILABLE;
    no controller result -> UNVERIFIABLE, or FAIL for a profile of ``NO_RESULT_FAILS``; only an explicit PASS is PASS."""
    out = {}
    for o in plan.mandatory_checks():
        if environments.get(o.environment) is not True:
            out[o.ref] = ("FAIL", "ENVIRONMENT_UNAVAILABLE")
            continue
        r = results.get(o.ref)
        out[o.ref] = ("PASS", None) if r == "PASS" else ("FAIL", "CHECK_FAILED") if r in ("FAIL", "ERROR") \
            else ("FAIL" if plan.profile in NO_RESULT_FAILS else "UNVERIFIABLE", "NO_RESULT")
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


# ------------------------------------------------------------------ checkpoint 24: production inputs (S1.17.6)
_TARGET = re.compile(r"^\s*(?P<metric>[A-Za-z][\w .%/-]*?)\s*(?P<cmp><=|>=|<|>)\s*(?P<num>[-+]?\d+(?:\.\d+)?)\s*"
                     r"(?P<unit>[A-Za-z%/][\w%/ .-]*)\s*$")


_NUM_NEXT = r"(?=\s*\d)"
# usual wordings of a bound -> the one form _TARGET reads; a word counts only right before the number ("latency under load" is a metric)
_WORDS = tuple((re.compile(p, re.I), r) for p, r in (
    (r"\u2264", "<="), (r"\u2265", ">="),
    (rf"\s(?:(?:is|of|stays|must be|to be)\s+)?(?:at most|no more than|not more than|not over|not above|up to|within){_NUM_NEXT}", " <= "),
    (rf"\s(?:(?:is|of|stays|must be|to be)\s+)?(?:at least|no less than|not less than|not below|not under){_NUM_NEXT}", " >= "),
    (rf"\s(?:(?:is|of|stays|must be|to be)\s+)?(?:under|below|less than|lower than|faster than){_NUM_NEXT}", " < "),
    (rf"\s(?:(?:is|of|stays|must be|to be)\s+)?(?:over|above|more than|higher than){_NUM_NEXT}", " > "),
    (r"^\s*(\d\d)\s*%\s+of\s+(?:all\s+)?(?:the\s+)?(?:requests|answers|responses)\s*(?=<)", r"p\1 response time "),
    (r"^\s*(\d+(?:\.\d+)?)\s*%\s+(?:uptime|availability)\s*$", r"availability >= \1 %"),
    (r"^\s*(latency|response time)\s*\((p\d\d)\)", r"\2 \1")))


def target_text(text: Any) -> str:
    """A requirement's target with its bound written as an operator."""
    out = str(text or "")
    for pattern, form in _WORDS:
        out = pattern.sub(form, out)
    return out


def characteristic_of(text: Any) -> str | None:
    """The ISO/IEC 25010 characteristic a requirement's ``quality_characteristic`` names (case, spaces and hyphens
    ignored; e.g. "performance efficiency"); None when it names none."""
    if not isinstance(text, str):
        return None
    key = re.sub(r"[\s-]+", "_", text.strip()).upper()
    return key if key in ISO25010 else None


def nfr_of_requirement(req_id: str, data: Mapping) -> dict:
    """The test-plan NFR of one NON_FUNCTIONAL requirement (asmh.req record data). Fields that cannot be read stay
    absent, so ``nfr_problems`` names them and the plan is refused."""
    out: dict[str, Any] = {"id": req_id, "characteristic": characteristic_of(data.get("quality_characteristic"))}
    m = _TARGET.match(target_text(data.get("target")))
    if m:
        out.update(metric=m["metric"].strip(), comparator=m["cmp"], target=float(m["num"]), unit=m["unit"].strip())
    return out


def nfrs_of(view: Any, project_id: str) -> list[dict]:
    """The project's NFRs: every APPROVED NON_FUNCTIONAL requirement of asmh.req (committed records), by id."""
    out = []
    for p in view.projections("requirement"):
        d = thaw(p.data)
        if d.get("project_id") == project_id and p.state == "APPROVED" and d.get("kind") == "NON_FUNCTIONAL":
            out.append(nfr_of_requirement(p.entity_id, d))
    return sorted(out, key=lambda n: n["id"])


def risks_of(engine: Any, project_id: str) -> list[dict]:
    """The project's product risks: workstream B's RiskRegister entries (``record:risk``), by risk key."""
    from asmh.policy.api import RiskRegister
    return sorted(RiskRegister(engine, project_id=project_id, now=lambda: "").entries(), key=lambda r: r["risk_key"])


def profile_definition_of(profiles: Iterable[str], phase: int = 1) -> Mapping | None:
    """The definition of the active executable domain profile from its packaged, digest-checked bundle (None: no
    profile active). More than one executable profile is refused; so is one whose bundle is not packaged or was altered."""
    from asmh.gates.api import builtin_bundle_path, read_bundle
    executable = PHASE2_CHECK_ENV if phase >= 2 else CHECK_ENV
    names = sorted({str(p).strip().lower() for p in profiles or () if str(p).strip().lower() in executable})
    if not names:
        return None
    if len(names) > 1:
        raise ValidationError(f"more than one executable domain profile is active: {names}")
    return thaw(read_bundle(builtin_bundle_path(names[0])).definition)


def safety_critical_components(engine: Any, project_id: str, profiles_of: Any, phase: int) -> tuple[str, ...]:
    """The components the project's active profile marks safety-critical (CR-0062, LLD C08.3), read from its packaged bundle."""
    with engine.store.read() as u:
        profiles = profiles_of(ReadView(u), project_id)
    return tuple((profile_definition_of(profiles, phase) or {}).get("safety_critical_components") or ())


def runner_environments(executor: Any, native: Any = None) -> dict[str, bool]:
    """The environments the verification runner reports (``executor.environments()`` -> {name: bool}); a runner that
    reports none has none: every domain environment is then unavailable (only an explicit True counts). ``native`` (phase 2):
    the C++ toolchain, whose environment is there when its pinned image is."""
    fn = getattr(executor, "environments", None)
    env = fn() if callable(fn) else {}
    out = {str(k): v is True for k, v in dict(env or {}).items()}
    return out if native is None else {**out, **cxx_profile.environments(native)}


@dataclass(frozen=True)
class ProjectPlan:
    plan: TestPlan | None          # None with no problem: nothing to plan from (no risk, NFR or domain profile)
    problem: str | None
    profile: str | None


def project_test_plan(engine: Any, view: Any, project_id: str, profiles: Iterable[str], phase: int = 1, *,
                      native: bool = False, validation: Callable[[Any, str], Iterable[Mapping]] | None = None) -> ProjectPlan:
    """The test plan in force for a project now, from committed state only (module doc). ``problem`` when the inputs
    refuse a plan (an unmeasurable NFR, two profiles, an unknown profile). ``native``: the trusted product configuration makes
    the product a C or C++ one; from phase 2 on its project must have the C++ profile, or none of that profile's mandatory checks
    would run (owner decision 7). A product of any other kind still needs no profile (FR-AD-01). ``validation``: reads the usability and accessibility
    obligations of the discovery report in force (FR-RQ-14); one that cannot be read refuses the plan."""
    profiles = tuple(profiles or ())
    if native and phase >= 2 and cxx_profile.PROFILE not in {str(p).strip().lower() for p in profiles}:
        return ProjectPlan(None, f"the product is built with the C and C++ toolchain, but project {project_id} names no "
                                 f"{cxx_profile.PROFILE} profile (it names {sorted(map(str, profiles)) or 'none'}): the mandatory C++ "
                                 "checks would not run", None)
    try:
        definition = profile_definition_of(profiles, phase)
        risks, nfrs = risks_of(engine, project_id), nfrs_of(view, project_id)
        checks = [] if validation is None else list(validation(view, project_id))
        if definition is None and not risks and not nfrs and not checks:
            return ProjectPlan(None, None, None)          # nothing to plan from: no plan obligation is added
        plan = derive_test_plan(project_id, risks, nfrs, definition, checks)
    except AsmhError as e:
        return ProjectPlan(None, str(e)[:500], None)
    return ProjectPlan(plan, None, plan.profile)


def plan_problems(pp: ProjectPlan, environments: Mapping[str, bool], results: Mapping[str, str]
                  ) -> tuple[str, list[str], list[dict], dict]:
    """For the system verification of the release scope: (worst outcome PASS | UNVERIFIABLE | FAIL, problems,
    failures [{obligation_id, failure_class}], record {plan digest, profile, checks, environments}). No profile and a
    derivable plan: PASS with nothing to add."""
    if pp.plan is None and pp.problem is None:
        return "PASS", [], [], {"digest": None, "reason": "no risk, NFR or executable domain profile to plan from"}
    if pp.plan is None:
        return "UNVERIFIABLE", [f"test plan refused (FR-VR-29): {pp.problem}"], [], {"problem": pp.problem}
    checks = profile_check_outcomes(pp.plan, environments, results)
    worst, probs, fails = "PASS", [], []
    for c, (o, cls) in sorted(checks.items()):
        if OUTCOME_RANK[o] > OUTCOME_RANK[worst]:
            worst = o
        if o != "PASS":
            probs.append(f"domain-mandatory check {c} ({pp.profile}): {o} {cls}")
        if o == "FAIL":
            fails.append({"obligation_id": f"TP-P-{c}", "failure_class": cls})
    rec = {"digest": pp.plan.digest(), "inputs_digest": pp.plan.inputs_digest, "profile": pp.profile,
           "obligations": [o.id for o in pp.plan.obligations],
           "checks": {c: {"outcome": o, "failure_class": cls} for c, (o, cls) in sorted(checks.items())},
           "environments": dict(sorted(environments.items())),
           **({"not_defined": dict(NOT_YET_DEFINED[pp.profile])} if pp.profile in NOT_YET_DEFINED else {})}
    return worst, probs, fails, rec
