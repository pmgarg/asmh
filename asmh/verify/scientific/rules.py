"""Trusted rules of the scientific-reproduction profile: numeric comparison, paper-contract freeze validation (SR-03),
computed reproduction verdict (SR-06) and behavioural preservation of repairs (SR-20).

Phase 5 stories S5.3.4, S5.3.5, S5.4.2 (LLD C13.17, C13.18; FR-RS-12, FR-VR-24, FR-VR-27 MC). Ported from the frozen
reference kernel (design/baseline/tools/asmh_ref/semantic.py: numeric_pass, validate_before_freeze,
sr03_paper_contract, contract_targets, derive_replay, sr06_replay, derive_reverify, sr20_repair); differential and
case tests in tests/dev/test_phase5_rules.py. Pure functions over controller-held records: they decide nothing by
themselves and are reached at runtime only through the services of this package and of asmh.research.paper, which refuse below
runtime phase 5 (asmh/core/enablement.py). Every derived value is computed here; values an agent writes into a record are
compared against it, never trusted.

Stricter than the reference in three places, each where the reference accepts what the contract text (C13.17) does not:
* two metric targets of one name are refused at the freeze (the second would silently replace the first, with its tolerance);
* the seeds of a stochastic metric come from the comparison or, as the K5 record keeps them, from `replay.seeds`; a record that names
  no seeds has run none (the reference counts the values as if each had its own seed);
* the median of an even number of runs is their median, not the upper of the two middle values.
"""
from __future__ import annotations

import math
import statistics
from typing import Any, Iterable, Mapping, Sequence

ALLOWED_LICENCES = ("MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause")
TOLERANCE_SOURCES = ("PAPER", "EXPERT_APPROVED", "AUTHOR_CODE", "STATISTICAL")
STOCHASTIC_UNIT_TYPES = ("TRAINING", "EVALUATION", "METRIC")
NUMERIC_MODES = ("ABS", "REL", "ABS_OR_REL", "ABS_AND_REL")
_Z = {0.9: 1.645, 0.95: 1.96, 0.99: 2.576}


def finite(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def numeric_pass(ref: Any, val: Any, mode: str, abs_tol: Any = 0.0, rel_tol: Any = 0.0) -> bool:
    """P21 comparison: REL is relative to |ref|; ABS_OR_REL is numpy.isclose style. Every operand must be finite and the
    tolerances non-negative (RV11-J07-c); an unknown mode never passes."""
    if mode not in NUMERIC_MODES or not all(finite(x) for x in (ref, val, abs_tol, rel_tol)) or abs_tol < 0 or rel_tol < 0:
        return False
    d = abs(val - ref)
    a, r = d <= abs_tol, d <= rel_tol * abs(ref)
    return {"ABS": a, "REL": r, "ABS_OR_REL": a or r, "ABS_AND_REL": a and r}[mode]


# ---------------------------------------------------------------------------------------------- SR-03 freeze validation

def _dups(xs: Sequence[str]) -> list[str]:
    return sorted({x for x in xs if xs.count(x) > 1})


def _cyclic(deps: Mapping[str, list[str]]) -> bool:
    state: dict[str, int] = {}

    def visit(w: str) -> bool:
        state[w] = 1
        for d in deps.get(w, []):
            if d in deps and (state.get(d) == 1 or (d not in state and visit(d))):
                return True
        state[w] = 2
        return False
    return any(w not in state and visit(w) for w in deps)


def validate_before_freeze(pc: Mapping[str, Any], allowed_licences: Iterable[str] = ALLOWED_LICENCES) -> dict:
    """SR-03 and audit H05 graph integrity. Returns {status PASS|FAIL, violations [{unit_id, rule}]}."""
    v: list[dict] = []

    def bad(unit: str, rule: str) -> None:
        v.append({"unit_id": unit, "rule": rule})

    units = list(pc.get("units", []))
    names = [_target_name(u, t) for u, t in _metric_targets(pc)]
    for x in _dups(names):
        bad(x, "DUPLICATE_METRIC_TARGET")
    packages = list(pc.get("work_packages", []))
    evidence = list(pc.get("reference_evidence", []))
    plan = pc.get("validation_plan", {}) or {}
    wp_units: dict[str, list[str]] = {}
    for w in packages:
        for u in w["units"]:
            wp_units.setdefault(u, []).append(w["id"])
    ev = {e["evidence_id"]: e for e in evidence}
    checks = {c["unit_id"] for c in plan.get("unit_checks", [])}
    if not plan.get("requirement_review"):
        bad("*", "REQUIREMENT_REVIEW_DISABLED")
    uids = [u["unit_id"] for u in units]
    pids = [w["id"] for w in packages]
    for x in _dups(uids):
        bad(x, "DUPLICATE_UNIT_ID")
    for x in _dups(pids):
        bad(x, "DUPLICATE_PACKAGE_ID")
    deps = {w["id"]: list(w.get("depends_on", [])) for w in packages}
    for w, ds in deps.items():
        for d in ds:
            if d not in deps:
                bad(w, "PACKAGE_DEPENDS_ON_UNKNOWN_PACKAGE")
    if _cyclic(deps):
        bad("*", "PACKAGE_DEPENDENCY_CYCLE")
    for w in packages:
        for e in w.get("evidence_ids", []):
            if e not in ev:
                bad(w["id"], "PACKAGE_EVIDENCE_UNRESOLVED")
    for e in ev.values():
        if e.get("package") and e["package"] not in deps:
            bad(e["evidence_id"], "EVIDENCE_PACKAGE_UNKNOWN")
    tree = set((pc.get("architecture") or {}).get("file_tree") or [])
    for x in _dups([e["evidence_id"] for e in evidence]):
        bad(x, "DUPLICATE_EVIDENCE_ID")
    if not tree and any(u.get("implementation_surfaces") and u.get("status") != "DESCOPED" for u in units):
        bad("*", "FILE_TREE_MISSING")
    if not [u for u in units if u.get("status") != "DESCOPED"]:
        bad("*", "NO_ACTIVE_UNITS")
    for u in units:
        if u.get("status") == "DESCOPED" and not u.get("descope_approval"):
            bad(u["unit_id"], "DESCOPE_WITHOUT_APPROVAL")
    for w in packages:                        # evidence a package lists may support only units that package owns
        for eid in w.get("evidence_ids", []):
            for uid in (ev.get(eid) or {}).get("units", []):
                if uid in wp_units and w["id"] not in wp_units[uid]:
                    bad(uid, "EVIDENCE_UNIT_OUTSIDE_PACKAGE")
    for e in evidence:
        if e.get("package") in deps:
            for uid in e.get("units", []):
                if uid in wp_units and e["package"] not in wp_units[uid]:
                    bad(uid, "EVIDENCE_UNIT_OUTSIDE_PACKAGE")
    for c in plan.get("unit_checks", []):
        if c["unit_id"] not in set(uids):
            bad(c["unit_id"], "PLAN_CHECK_UNKNOWN_UNIT")
    for u in units:
        if u.get("status") == "DESCOPED":
            continue
        for pe in u.get("paper_evidence", []):
            ref = pe.get("evidence_id") if isinstance(pe, dict) else (
                pe if isinstance(pe, str) and pe.startswith("REF-") else None)
            if ref is not None and ref not in ev:
                bad(u["unit_id"], "UNIT_EVIDENCE_UNRESOLVED")
        if tree:
            for sf in u.get("implementation_surfaces", []):
                path = sf.get("path") if isinstance(sf, dict) else str(sf).split("::")[0].split("#")[0]
                if not path or path not in tree:          # an empty path is refused, never skipped (RV10-H05-a)
                    bad(u["unit_id"], "SURFACE_NOT_IN_FILE_TREE")
        for op in u.get("owner_packages", []):
            if op not in deps:
                bad(u["unit_id"], "OWNER_PACKAGE_UNKNOWN")
    unit_ids: set[str] = set()
    for u in units:
        uid = u["unit_id"]
        unit_ids.add(uid)
        if u.get("status") == "DESCOPED":
            continue
        if not u.get("source") or not u.get("paper_evidence"):
            bad(uid, "NO_SOURCE_PASSAGE")
        if len(wp_units.get(uid, [])) != 1:
            bad(uid, "OWNERSHIP_NOT_EXACTLY_ONE")
        if uid in wp_units and set(u.get("owner_packages", [])) != set(wp_units[uid]):
            bad(uid, "OWNER_PACKAGE_MISMATCH")
        if not u.get("implementation_surfaces"):
            bad(uid, "NO_SURFACE")
        if not u.get("verification_targets"):
            bad(uid, "NO_VERIFICATION_TARGET")
        for t in u.get("verification_targets", []):
            if t["kind"] != "METRIC":
                continue
            tol = t.get("tolerance") or {}
            if not tol:
                bad(uid, "METRIC_WITHOUT_TOLERANCE")
            if not t.get("metric") or t.get("paper_value") is None:
                bad(uid, "METRIC_TARGET_WITHOUT_NAME_OR_PAPER_VALUE")
            elif tol.get("source") not in TOLERANCE_SOURCES:
                bad(uid, "TOLERANCE_SOURCE")
            if u.get("type") in STOCHASTIC_UNIT_TYPES and not u.get("stochastic"):
                bad(uid, "STOCHASTIC_PROTOCOL_MISSING")
        if uid not in checks:
            bad(uid, "NOT_IN_VALIDATION_PLAN")
    for w in packages:
        for uid in w["units"]:
            if uid not in unit_ids:
                bad(uid, "PACKAGE_REFERS_UNKNOWN_UNIT")
    allowed = {x.lower() for x in allowed_licences}
    for e in evidence:                        # every entry, so a duplicate id cannot shadow one (RV7-H05-a)
        if e["role"] == "LOCAL_REUSE" and str(e.get("licence") or "").strip().lower() not in allowed:
            bad(",".join(e["units"]), "REFERENCE_LICENCE_NOT_AUTHORISED")
        for uid in e["units"]:
            if uid not in unit_ids:
                bad(uid, "EVIDENCE_REFERS_UNKNOWN_UNIT")
    return {"status": "FAIL" if v else "PASS", "violations": v}


def sr03_paper_contract(pc: Mapping[str, Any]) -> list[str]:
    """A contract that claims to be frozen must pass the recomputed freeze validation."""
    if not pc.get("frozen"):
        return []
    res = validate_before_freeze(pc)
    errors = [f"SR-03: {x['rule']} ({x['unit_id']})" for x in res["violations"]]
    if (pc.get("freeze_validation") or {}).get("status") == "PASS" and res["status"] == "FAIL":
        errors.append("SR-03: freeze_validation PASS contradicts recomputation")
    return errors


# ---------------------------------------------------------------------------------------------- SR-06 reproduction verdict

def _metric_targets(contract: Mapping[str, Any] | None) -> list[tuple[Mapping[str, Any], Mapping[str, Any]]]:
    """(unit, target) of every METRIC target of the active units."""
    return [(u, t) for u in (contract or {}).get("units", []) if u.get("status") != "DESCOPED"
            for t in u.get("verification_targets", []) if t.get("kind") == "METRIC"]


def _target_name(unit: Mapping[str, Any], target: Mapping[str, Any]) -> str:
    return str(target.get("metric") or target.get("name") or unit["unit_id"])


def contract_targets(contract: Mapping[str, Any] | None) -> dict[str, dict]:
    """METRIC targets of a paper contract: {metric: {paper_value, mode, abs_tol, rel_tol, stochastic}}."""
    targets: dict[str, dict] = {}
    for u, t in _metric_targets(contract):
        tol = t.get("tolerance") or {}
        targets[_target_name(u, t)] = {
            "paper_value": t.get("paper_value", t.get("value")), "mode": tol.get("mode", "ABS_OR_REL"),
            "abs_tol": tol.get("abs", tol.get("abs_tol", 0)), "rel_tol": tol.get("rel", tol.get("rel_tol", 0)),
            "source": tol.get("source"), "stochastic": u.get("stochastic")}
    return targets


def aggregate(values: Sequence[float], how: str) -> float | None:
    """The contract's aggregation over the runs; None: no run, or a value that is no finite number."""
    if not values or not all(finite(v) for v in values):
        return None
    return float(statistics.median(values) if how == "MEDIAN" else sum(values) / len(values))


def _comparison_pass(c: Mapping[str, Any], tg: Mapping[str, Any], replay_seeds: Sequence[Any] = ()) -> bool:
    st = c.get("stochastic")
    val = c["reproduced_value"]
    ok_proto = True
    proto = tg["stochastic"]
    vals: list = []
    if proto:
        vals = list((st or {}).get("values", []))
        seeds = list((st or {}).get("seeds", replay_seeds))
        need = proto.get("seeds_min", proto.get("runs_min", 3))
        ok_proto = len(vals) >= need and len(seeds) == len(vals) and len(set(seeds)) >= need
        val = aggregate(vals, proto.get("aggregation", "MEDIAN"))
    if val is None:
        return False
    if proto and proto.get("test", "NONE") != "NONE" and len(vals) >= 2:
        # the paper value must lie in the replay's confidence interval widened by the contract tolerance (P21)
        m = sum(vals) / len(vals)
        sd = (sum((x - m) ** 2 for x in vals) / (len(vals) - 1)) ** 0.5
        hw = _Z.get(round(proto.get("ci_level", 0.95), 2), 1.96) * sd / len(vals) ** 0.5
        tol = max(tg["abs_tol"] or 0, (tg["rel_tol"] or 0) * abs(tg["paper_value"]))
        ok_proto = ok_proto and (m - hw - tol) <= tg["paper_value"] <= (m + hw + tol)
    nm = c.get("numerics", {})
    base = c.get("baseline")
    return bool(ok_proto and not nm.get("nan_or_inf") and not nm.get("overflow") and nm.get("converged", True)
                and numeric_pass(tg["paper_value"], val, tg["mode"], tg["abs_tol"], tg["rel_tol"])
                and (base is None or (base["reproduced"] and base["same_conditions"])))


def derive_replay(rec: Mapping[str, Any], contract: Mapping[str, Any] | None = None) -> dict:
    """Computed verdict of a scientific replay record (C13.11, C13.17; reviewer CX-5): tolerances, seeds, aggregation and
    paper values come only from a FROZEN contract that passes freeze validation; every contract target needs a
    comparison; without a bound contract the verdict is never REPRODUCED."""
    frozen = bool(contract and contract.get("frozen") and validate_before_freeze(contract)["status"] == "PASS")
    targets = contract_targets(contract) if frozen else {}
    numeric: list[bool] = []
    seen: set[str] = set()
    for c in rec.get("numeric_comparisons", []):
        tg = targets.get(c["metric"])
        seen.add(c["metric"])
        numeric.append(False if tg is None else _comparison_pass(c, tg, (rec.get("replay") or {}).get("seeds") or ()))
    leaves = rec.get("rubric", [])
    total_w = sum(leaf["weight"] for leaf in leaves) or 1
    stage = {}
    for name in ("MODELING", "EXECUTION", "VALIDATION"):
        ls = [leaf for leaf in leaves if leaf["stage"] == name]
        w = sum(leaf["weight"] for leaf in ls)
        stage[name] = round(sum(leaf["weight"] * leaf.get("score", 0) for leaf in ls) / w, 6) if w else 0.0
    r = round(sum(leaf["weight"] * leaf.get("score", 0) for leaf in leaves) / total_w, 6)
    mand_ok = all(leaf.get("score", 0) >= 1 for leaf in leaves if leaf["mandatory"])
    mod_ok = all(leaf.get("score", 0) >= 1 for leaf in leaves if leaf["mandatory"] and leaf["stage"] == "MODELING")
    rp = rec.get("replay", {})
    ran = rp.get("cleaned_outputs") and rp.get("exit_status") == 0 and rec.get("dataset_availability") != "MISSING"
    er = rec.get("expert_review") or {}
    expert_ok = er.get("decision") in ("ACCEPT", "ACCEPT_WITH_LIMITATIONS") and er.get("tolerances_approved") is True
    plat = rec.get("platform", {})
    plat_ok = plat.get("variation_policy") != "IDENTICAL_REQUIRED" or plat["reference_hardware"] == plat["replay_hardware"]
    missing = sorted(set(targets) - seen)
    numeric_ok = frozen and bool(numeric) and all(numeric) and not missing
    if not ran:
        verdict = "UNVERIFIABLE"
    elif mand_ok and numeric_ok and r >= 0.9 and expert_ok and plat_ok:
        verdict = "REPRODUCED"
    elif mod_ok and r >= 0.5 and expert_ok:
        verdict = "PARTIALLY_REPRODUCED"
    else:
        verdict = "NOT_REPRODUCED"
    return {"stage_scores": stage, "total_score": r, "verdict": verdict, "numeric_pass": numeric,
            "missing_targets": missing, "contract_bound": frozen}


def sr06_replay(rec: Mapping[str, Any], contract: Mapping[str, Any] | None = None) -> list[str]:
    """Reject a replay record whose verdict, total score or pass flags differ from the computed ones."""
    d = derive_replay(rec, contract)
    errors = []
    if rec.get("verdict") == "REPRODUCED" and not d["contract_bound"]:
        errors.append("SR-06: REPRODUCED without a frozen, validated paper contract to bind tolerances and protocol")
    if d["missing_targets"] and rec.get("verdict") == "REPRODUCED":
        errors.append(f"SR-06: contract metric targets without a comparison: {d['missing_targets']}")
    if rec.get("verdict") != d["verdict"]:
        errors.append(f"SR-06: verdict {rec.get('verdict')} but computed {d['verdict']} (R={d['total_score']})")
    if abs(rec.get("total_score", -1) - d["total_score"]) > 1e-6:
        errors.append(f"SR-06: total_score {rec.get('total_score')} but computed {d['total_score']}")
    for c, ok in zip(rec.get("numeric_comparisons", []), d["numeric_pass"]):
        if c.get("pass") != ok:
            errors.append(f"SR-06: numeric pass flag for {c['metric']} is {c.get('pass')} but computed {ok}")
    return errors


# ---------------------------------------------------------------------------------------------- SR-20 preservation

def derive_reverify(ticket_files: Iterable[str], file_deps: Mapping[str, Iterable[str]],
                    unit_files: Mapping[str, Iterable[str]], config_changed: bool = False) -> list[str]:
    """Units to re-verify: every unit with a changed file or a file that transitively depends on one."""
    changed = set(ticket_files)
    grew = True
    while grew:
        grew = False
        for f, deps in file_deps.items():
            if f not in changed and (set(deps) & changed or config_changed):
                changed.add(f)
                grew = True
    return sorted(u for u, fs in unit_files.items() if set(fs) & changed)


def sr20_repair(ticket: Mapping[str, Any], file_deps: Mapping[str, Iterable[str]],
                unit_files: Mapping[str, Iterable[str]], passed_units: Iterable[str], config_changed: bool = False,
                granted_approvals: Iterable[str] = ()) -> list[str]:
    """Reviewer CX-6: an edit to a passed (protected) unit counts only with an approval reference the control plane holds
    as granted (`granted_approvals`, never the ticket's word) and a justification; reverify_units is mandatory and must
    equal the impact closure."""
    errors = []
    need = derive_reverify(ticket["target_files"], file_deps, unit_files, config_changed)
    targets = set(ticket["target_files"])
    touched = [u for u in passed_units if set(unit_files.get(u, [])) & targets]
    approvals = set(granted_approvals)
    auth = {e["unit_id"] for e in ticket.get("protected_region_edits", [])
            if e.get("approval_ref") in approvals and e.get("justification")}
    if "reverify_units" not in ticket:
        errors.append(f"SR-20: reverify_units missing; impact closure gives {need}")
    for u in touched:
        if u not in auth:
            errors.append(f"SR-20: repair edits protected unit {u} without authorisation")
    if "reverify_units" in ticket and set(ticket["reverify_units"]) != set(need):
        errors.append(f"SR-20: reverify_units {ticket['reverify_units']} but impact closure gives {need}")
    return errors
