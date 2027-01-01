"""SR-23 harness promotion check (S0.4.3; LLD C17.3; semantic rule SR-23; FR-EV-15). Fail closed (review 05 IR20).

PROMOTE only when ALL of these hold; anything missing or failing is REJECT with the reasons:

1. Trusted evaluation evidence: a record signed by an ACTIVE EVALUATION_SERVICE credential of the reviewer register
   (verified with ReviewerTrust, never on the caller's word), binding the report digest and spec digest (both
   recomputed here), the candidate id and configuration digest, the sealed-set use (state RETIRED, bound to this
   report digest, identical to the report's own sealed_use) and the candidate and baseline source trees.
2. The report: COMPLETE, ACCEPTANCE purpose, digest verifies, graded where the candidate cannot reach (P0EV-01).
3. Control changes derived here, not supplied: the candidate's and the plain baseline's configuration documents
   must reproduce the configuration digests in the report (validate_config, which also enforces the mandatory
   floors and ACTIVE policies); the changed keys are computed from the two documents and must all be optimisable
   keys of the registry in force (optimisable-capabilities.yaml with the approved overlays), never mandatory keys. The
   mandatory-controls digests in the report must be equal. A candidate whose source tree differs from the
   baseline's is REJECTED unless the two built harnesses are given (`harnesses`): they must have exactly the source trees that the evidence
   binds, and the control map of the optimiser (C17.6, asmh.evals.optimiser.control_map) must find nothing in their difference but what a
   candidate may change. Only numbers that the map lists pass it; every other change of code needs a reviewed change by people.
4. The statistical rule: the three matched-budget baselines (BEST_OF_N, SEQUENTIAL_REFINEMENT, HARNESS_SCALING)
   within 5% of the candidate's budget; at least 10 paired tasks; against each, the Bonferroni-corrected 95% lower
   bound of the mean paired difference >= the minimum meaningful improvement (a policy may raise it, never lower). It holds as well with
   the trials that the infrastructure lost for that baseline counted as passed (V-WAA-02): their zero is no merit of the candidate.

This module decides; it installs nothing. CR-0006's baseline is DESCRIPTIVE and never promotes."""
from __future__ import annotations

import hmac
from typing import Any, Mapping

from asmh.core.api import PolicyDenied, ValidationError, config_model, record_digest, validate_config
from asmh.evals.admission import _mac
from asmh.evals.optimiser.control_map import Harness, check_candidate
from asmh.evals.reviewers import EVALUATION_SERVICE, LoadedCredential, ReviewerTrust
from asmh.evals.runner import grading_problem, lost_as_passed, verify_report_digest
from asmh.evals.stats import ACCEPTANCE_MIN_TASKS, paired_lower_bound_t

SR23_BASELINES = ("BEST_OF_N", "SEQUENTIAL_REFINEMENT", "HARNESS_SCALING")
BUDGET_TOLERANCE = 0.05
EVIDENCE_FIELDS = ("report_digest", "spec_digest", "candidate", "candidate_config_digest", "sealed_use",
                   "candidate_tree", "baseline_tree")


def _registry() -> tuple[frozenset[str], frozenset[str]]:
    """(optimisable keys, mandatory keys) of the registry in force: the frozen contract with the owner's approved overlays, from the one
    place that merges them (P0A-09: read here from the contract file alone, the five keys of CR-0002 were refused)."""
    m = config_model()
    return frozenset(k for keys in m.optimisable.values() for k in keys), frozenset(m.mandatory)


def evaluation_evidence(report: Mapping, candidate: str, *, candidate_tree: str, baseline_tree: str) -> dict:
    """The body the evaluation service signs for one report (what the signature binds)."""
    cfg = {c["id"]: c for c in report["configurations"]}[candidate]
    return {"report_digest": report["report_digest"], "spec_digest": report["spec_digest"], "candidate": candidate,
            "candidate_config_digest": cfg["config_digest"], "sealed_use": report.get("sealed_use"),
            "candidate_tree": candidate_tree, "baseline_tree": baseline_tree}


def sign_evaluation(body: Mapping[str, Any], credential: LoadedCredential) -> dict:
    """Run by the evaluation service with its own credential (never by the builder)."""
    if credential.role != EVALUATION_SERVICE:
        raise PolicyDenied(f"a {credential.role} credential cannot sign evaluation evidence")
    return {"body": dict(body), "signer": credential.identity, "key_id": credential.key_id,
            "signature": _mac(credential._key, dict(body))}


def _verify_evidence(evidence: Mapping | None, trust: ReviewerTrust | None) -> tuple[dict | None, str | None]:
    if not evidence or trust is None:
        return None, "no trusted evaluation evidence (signed by an EVALUATION_SERVICE credential): advisory only"
    body = evidence.get("body")
    if not isinstance(body, Mapping) or set(body) != set(EVIDENCE_FIELDS):
        return None, "evaluation evidence is malformed"
    try:
        key = trust.key_for(evidence.get("signer"), EVALUATION_SERVICE, evidence.get("key_id"))
    except PolicyDenied as e:
        return None, f"evaluation evidence not trusted: {e}"
    if not hmac.compare_digest(str(evidence.get("signature")), _mac(key, dict(body))):
        return None, "evaluation evidence signature does not verify"
    return dict(body), None


def _config_changes(report: Mapping, candidate: str, candidate_config: Mapping | None,
                    baseline_config: Mapping | None) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    if candidate_config is None or baseline_config is None:
        return [], ["SR-23: candidate and baseline configuration documents are required to derive the changes"]
    cfgs = {c["id"]: c for c in report["configurations"]}
    plain = [c for c in cfgs.values() if c["role"] == "PLAIN_AGENT"]
    if len(plain) != 1:
        return [], ["SR-23: the report needs exactly one PLAIN_AGENT configuration to derive the changes from"]
    try:
        if validate_config(candidate_config) != cfgs[candidate]["config_digest"]:
            errors.append("SR-23: the candidate configuration document does not match the report's digest")
        if validate_config(baseline_config) != plain[0]["config_digest"]:
            errors.append("SR-23: the baseline configuration document does not match the report's digest")
    except (ValidationError, PolicyDenied) as e:
        errors.append(f"SR-23: configuration rejected by the mandatory floors: {e}")
    if len({c["mandatory_controls_digest"] for c in cfgs.values()}) != 1:
        errors.append("SR-23: mandatory controls differ between configurations")
    keys = set(candidate_config) | set(baseline_config)
    changed = sorted(k for k in keys if record_digest({"v": candidate_config.get(k)}) !=
                     record_digest({"v": baseline_config.get(k)}))
    opt, mandatory = _registry()
    bad_m = [k for k in changed if k in mandatory]
    bad_o = [k for k in changed if k not in opt and k not in mandatory]
    if bad_m:
        errors.append(f"SR-23: candidate changes mandatory controls {bad_m}; mandatory controls are never optimised")
    if bad_o:
        errors.append(f"SR-23: candidate changes keys outside the optimisable registry {bad_o}")
    return changed, errors


def _source_changes(body: Mapping, harnesses: tuple[Harness, Harness] | None) -> list[str]:
    trees = (body.get("baseline_tree"), body.get("candidate_tree"))
    if trees[0] == trees[1]:
        return []
    if harnesses is None:
        return ["SR-23: the candidate changes source code; without the two built harnesses the mandatory-control path map (C17.6) cannot show "
                "that no mandatory control changed"]
    if trees != tuple(h.source_digest() for h in harnesses):
        return ["SR-23: the built harnesses are not the source trees that the evaluation evidence binds"]
    return [f"SR-23: {p}" for p in check_candidate(*harnesses).problems]


def sr23_promotion(report: Mapping, candidate: str, *, evidence: Mapping | None = None,
                   trust: ReviewerTrust | None = None, candidate_config: Mapping | None = None,
                   baseline_config: Mapping | None = None, policy_mmi: float | None = None,
                   harnesses: tuple[Harness, Harness] | None = None) -> dict:
    """`harnesses`: the built baseline and candidate harness, for a candidate whose source differs."""
    errors: list[str] = []
    if not verify_report_digest(report):
        return _out("REJECT", ["SR-23: report digest does not verify"], {})
    body, why = _verify_evidence(evidence, trust)
    if why:
        errors.append(f"SR-23: {why}")
    cfgs = {c["id"]: c for c in report.get("configurations", [])}
    cand = cfgs.get(candidate)
    if cand is None:
        return _out("REJECT", errors + [f"SR-23: candidate {candidate!r} not in the report"], {})
    if body is not None:
        want = {"report_digest": report["report_digest"], "spec_digest": report.get("spec_digest"),
                "candidate": candidate, "candidate_config_digest": cand["config_digest"],
                "sealed_use": report.get("sealed_use")}
        for k, v in want.items():
            if body.get(k) != v:
                errors.append(f"SR-23: evaluation evidence does not bind this report ({k})")
        su = body.get("sealed_use") or {}
        if su.get("state") != "RETIRED" or su.get("report_digest") != report["report_digest"]:
            errors.append("SR-23: no sealed final evaluation bound to this report (sealed set RETIRED for it)")
        errors += _source_changes(body, harnesses)
    if report.get("status") != "COMPLETE":
        errors.append(f"SR-23: report status {report.get('status')!r}, not COMPLETE")
    if report.get("purpose") != "ACCEPTANCE":
        errors.append(f"SR-23: report purpose {report.get('purpose')!r}; only an ACCEPTANCE comparison can promote")
    if grading_problem(report):
        errors.append(f"SR-23: {grading_problem(report)}")
    changed, cerr = _config_changes(report, candidate, candidate_config, baseline_config)
    errors += cerr
    by_role: dict[str, list[dict]] = {}
    for c in cfgs.values():
        if c["id"] != candidate:
            by_role.setdefault(c["role"], []).append(c)
    mmi = max(float(report.get("mmi", 0.0)), float(policy_mmi) if policy_mmi is not None else 0.0)
    tasks = list(report.get("tasks", []))
    per_c = cand.get("per_task") or {}
    if set(per_c) != set(tasks) or len(tasks) < ACCEPTANCE_MIN_TASKS:
        errors.append(f"SR-23: paired per-task results on at least {ACCEPTANCE_MIN_TASKS} pre-registered tasks are "
                      f"required (candidate has {len(per_c)} of {len(tasks)})")
    bounds = {}
    budget = cand["total_budget_usd"]
    for role in SR23_BASELINES:
        found = by_role.get(role, [])
        if len(found) != 1:
            errors.append(f"SR-23: baseline {role} {'missing' if not found else 'ambiguous'}")
            continue
        b = found[0]
        if abs(b["total_budget_usd"] - budget) > BUDGET_TOLERANCE * budget:
            errors.append(f"SR-23: {role} budget {b['total_budget_usd']} not within 5% of the candidate's {budget}")
        per_b = b.get("per_task") or {}
        if set(per_b) != set(per_c) or not per_c:
            errors.append(f"SR-23: {role} was not run on the same pre-registered tasks as the candidate")
            continue
        lo = paired_lower_bound_t([per_c[t] - per_b[t] for t in sorted(per_c)], comparisons=len(SR23_BASELINES))
        bounds[role] = lo
        if not lo >= mmi:
            errors.append(f"SR-23: paired difference vs {role} has lower bound {lo:.4f}, below the minimum "
                          f"meaningful improvement {mmi}")
        elif b.get("infra_failures") or any(t["status"] == "INFRA_FAILURE" for t in b.get("trials", ())):
            high = lost_as_passed(b.get("trials", ()))
            at = paired_lower_bound_t([per_c[t] - high.get(t, 1.0) for t in sorted(per_c)], comparisons=len(SR23_BASELINES))
            if not at >= mmi:
                errors.append(f"SR-23: the difference vs {role} rests on trials of {role} that the infrastructure lost: counted as passed they "
                              f"give the lower bound {at:.4f}, below {mmi}, so it is not established (measure again)")
    out = _out("REJECT" if errors else "PROMOTE", errors, bounds, mmi)
    out["changed_keys"] = changed
    return out


def _out(decision: str, errors: list[str], bounds: dict, mmi: float | None = None) -> dict:
    return {"rule": "SR-23", "decision": decision, "errors": errors, "lower_bounds": bounds, "mmi": mmi}
