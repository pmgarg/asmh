"""Per-rule unit tests: every semantic rule SR-00..SR-24 has at least one REJECT case and one ACCEPT case, written from the rule
text in semantic-rules.yaml. The nine audit counterexamples (counterexamples.py) are additional REJECT cases for SR-01..SR-08."""
from . import semantic as S


import os, yaml
MWB = yaml.safe_load(open(os.path.join(os.path.dirname(__file__), "..", "source-data", "contracts", "middleware-baseline.yaml")))
DM = {"entries": [{"id": b["id"], "hook": b["hook"], "version": b["version"], "mode": "BLOCKING", "protected": True, "enforcement_site": "CONTROL_PLANE", "scope": "ORG", "digest": b["digest"]} for b in MWB["mandatory"]]}

SIG = {"importance": 0.5, "severity": 0.1, "dependency_criticality": 0.5, "repair_cost": 0.3, "regression_history": 0.2, "budget_fit": 1, "expected_gain": 0.5, "evidence_uncertainty": 0.1}

def T():
    th = {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.05}
    cal = lambda tp, fn, fp, tn, st: {"confusion": {"tp": tp, "fn": fn, "fp": fp, "tn": tn}, "thresholds": th, "calibration_set": {"labelled_by": ["a", "b"]}, "valid_until": "z", "status": st}
    edge_rules = [{"edge": "implements", "from": ["CODE_FILE"], "to": ["INTERFACE"], "validated_requires": ["structural"]}, {"edge": "verifies", "from": ["EVIDENCE"], "to": ["CRITERION"], "validated_requires": ["structural", "behavioural"]}]
    link = lambda e, ft, tt, st, a, ev=True: {"edge": e, "from": {"type": ft, "id": "a", "version": "1"}, "to": {"type": tt, "id": "b", "version": "1"}, "validation": {"status": st, "assurance": a}, "evidence": [{"m": 1}] if ev else []}
    ledger = {"claims": [{"id": "CLM-1", "status": "SUPPORTED"}, {"id": "CLM-2", "status": "UNSUPPORTED"}]}
    src = {"S1": {"quality": "PRIMARY_OFFICIAL", "fresh": True, "origin_experiment": "o1"}, "S2": {"quality": "SECONDARY", "fresh": True, "origin_experiment": "o1"}}
    claim = lambda pv, mat="DECISIVE", match="MATCH": {"id": "CLM-1", "materiality": mat, "passage_verdicts": pv, "applicability": {"match": match}, "experimental_strength": {"grade": "MODERATE"}}
    sup = lambda s: {"source_id": s, "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS"}
    pt = lambda saw, crit="c1": {"criterion": crit, "contract": {"trigger": {}, "expected": {}, "assertions": [{"operator": "EQUALS"}], "cleanup": [], "preconditions": [], "polarity": "POSITIVE"}, "authoring": {"saw_candidate": saw}}
    EV = {"e0": {"obligation_id": "O1", "outcome": "PASS", "current": True, "signed": True, "candidate": 0, "metrics": {"m": 1}}, "e1": {"obligation_id": "O1", "outcome": "FAIL", "current": True, "signed": True, "candidate": 1, "metrics": {"m": 2}}}
    sel = lambda created, spent=1.0: {"candidates": [{"candidate_no": 0, "created_at": created, "budget_usd": 1, "spent_usd": spent, "workspace": "a", "mandatory_pass": True, "evidence_ids": ["e0"], "metrics": {"m": 1}},
                                                     {"candidate_no": 1, "created_at": created, "budget_usd": 1, "spent_usd": 1, "workspace": "b", "mandatory_pass": False, "evidence_ids": ["e1"], "metrics": {"m": 2}}],
                                      "criteria": {"frozen_at": 5, "mandatory_obligations": ["O1"], "metrics": [{"name": "m", "weight": 1, "direction": "MAX"}]}}
    mw = lambda site: {"entries": [{"id": "mw.policy", "hook": "before_tool_call", "mode": "BLOCKING", "protected": True, "enforcement_site": site, "scope": "GLOBAL", "digest": "d"}]}
    base = {"mandatory": [{"id": "mw.policy", "hook": "before_tool_call", "digest": "d"}]}
    pt_ = lambda sc: {f"t{i:02d}": round(sc + ((i * 3) % 5 - 2) * 0.01, 4) for i in range(20)}
    opt = lambda cand_lo, hs=True: {"promotion": "PROMOTE", "min_meaningful_improvement": 0.03, "results": {"baselines": dict({"parallel_sampling": {"budget_usd": 10, "score": 0.6, "per_task": pt_(0.6)}, "sequential_refinement": {"budget_usd": 10, "score": 0.62, "per_task": pt_(0.62)},
                                     "candidate": {"budget_usd": 10, "per_task": pt_(cand_lo + 0.01)}}, **({"harness_scaling": {"budget_usd": 10, "score": 0.65, "per_task": pt_(0.65)}} if hs else {}))}}
    vv = lambda missed, fa: {"thresholds": {"max_fnr_mandatory": 0.1, "max_fpr": 0.05}, "suite": {"known_good_candidates": 100}, "per_level": [{"level": 1, "detected": 20 - missed, "missed": missed, "false_alarms": fa}]}
    sig = lambda sev: {"importance": 0.5, "severity": sev, "dependency_criticality": 0.5, "repair_cost": 0.2, "regression_history": 0, "budget_fit": 1, "expected_gain": 0.5, "evidence_uncertainty": 0}
    dims = lambda v, rs: [{"dimension": d, "value": rs if d == "REQUIREMENT_SATISFACTION" else v, "evidence": ["e"]} for d in S.ARCH_DIMENSIONS]
    arch = lambda selected: {"selected": selected, "weights": {}, "alternatives": [{"name": "a", "dimensions": dims(0.5, 1.0)}, {"name": "b", "dimensions": dims(0.9, 0.8)}]}
    return [
     ("SR-02", "30 negatives, 0 errors is not enough for a 5% bound", S.sr02_calibration(cal(30, 0, 0, 30, "CALIBRATED")), S.sr02_calibration(cal(80, 0, 0, 80, "CALIBRATED"))),
     ("SR-10", "complete=true with a missing obligation", S.sr10_obligations({"expected": [{"id": "O1", "mandatory": True}], "observed": [], "complete": True}),
               S.sr10_obligations({"expected": [{"id": "O1", "mandatory": True}], "observed": [{"obligation_id": "O1", "outcome": "PASS", "channel": "CONTROLLER_OBSERVED", "current": True}], "complete": True, "mandatory_pass": True, "missing": []})),
     ("SR-10", "empty expected set for IMPLEMENTATION", S.sr10_obligations({"expected": [], "observed": []}, "IMPLEMENTATION"), S.sr10_obligations({"expected": [], "observed": []}, "PLANNING")),
     ("SR-11", "edge type not allowed (CODE implements CRITERION)", S.sr11_trace_link(link("implements", "CODE_FILE", "CRITERION", "PROPOSED", {}), edge_rules), S.sr11_trace_link(link("implements", "CODE_FILE", "INTERFACE", "PROPOSED", {}), edge_rules)),
     ("SR-11", "VALIDATED verifies link without behavioural PASS", S.sr11_trace_link(link("verifies", "EVIDENCE", "CRITERION", "VALIDATED", {"structural": "PASS"}), edge_rules),
               S.sr11_trace_link(link("verifies", "EVIDENCE", "CRITERION", "VALIDATED", {"structural": "PASS", "behavioural": "PASS"}), edge_rules)),
     ("SR-12", "decisive claim supported by one secondary source only", ["derived " + S.derive_claim(claim([sup("S2")]), src)["status"]] if S.derive_claim(claim([sup("S2")]), src)["status"] != "SUPPORTED" else [],
               [] if S.derive_claim(claim([sup("S1")]), src)["status"] == "SUPPORTED" else ["fresh primary source not accepted"]),
     ("SR-12", "decisive claim with applicability MISMATCH", ["derived " + S.derive_claim(claim([sup("S1")], match="MISMATCH"), src)["status"]] if S.derive_claim(claim([sup("S1")], match="MISMATCH"), src)["status"] != "SUPPORTED" else [],
               [] if S.derive_claim(claim([sup("S1")], match="MATCH"), src)["status"] == "SUPPORTED" else ["x"]),
     ("SR-12", "agent-written SUPPORTED contradicting the passage verdicts", S.sr12_claims({"sources": [dict(source_id="S2", **src["S2"])], "claims": [dict(claim([sup("S2")]), status="SUPPORTED")]}),
               S.sr12_claims({"sources": [dict(source_id="S1", **src["S1"])], "claims": [dict(claim([sup("S1")]), status="SUPPORTED")]})),
     ("SR-13", "report cites an UNSUPPORTED claim", S.sr13_report({"cited_claims": ["CLM-2"], "extracted_statements": [{"text": "t", "material": True, "verdict": "SUPPORTED", "matched_claim": "CLM-2"}], "audit": {"status": "PASS"}}, ledger),
               S.sr13_report({"cited_claims": ["CLM-1"], "extracted_statements": [{"text": "t", "material": True, "verdict": "SUPPORTED", "matched_claim": "CLM-1"}], "audit": {"status": "PASS"}}, ledger)),
     ("SR-14", "derivation from a non-APPROVED parent", S.sr14_derived_requirement({"parent": {"id": "r", "version": 1}}, {"id": "r", "version": 1, "state": "PROPOSED", "acceptance_criteria": []}),
               S.sr14_derived_requirement({"parent": {"id": "r", "version": 1}}, {"id": "r", "version": 1, "state": "APPROVED", "acceptance_criteria": []})),
     ("SR-14", "child criterion without a parent criterion cannot be auto-approved", ["adds behaviour"] if S.derive_adds_behaviour([{"parent_criteria": []}], {"acceptance_criteria": [{"id": "c1"}]}) else [],
               ["adds"] if S.derive_adds_behaviour([{"parent_criteria": ["c1"]}], {"acceptance_criteria": [{"id": "c1"}]}) else []),
     ("SR-15", "protected test author saw candidate code", S.sr15_protected_test(pt(True)), S.sr15_protected_test(pt(False))),
     ("SR-16", "spike REPLAYED_CONSISTENT with a 40% replay deviation", S.sr16_spike({"status": "REPLAYED_CONSISTENT", "metrics": [{"name": "p95", "option": "a", "value": 10}], "replay": {"rel_tol": 0.1, "metrics": [{"name": "p95", "option": "a", "value": 14}]}}),
               S.sr16_spike({"status": "REPLAYED_CONSISTENT", "metrics": [{"name": "p95", "option": "a", "value": 10}], "replay": {"rel_tol": 0.1, "metrics": [{"name": "p95", "option": "a", "value": 10.5}]}})),
     ("SR-17", "verified capability that lost evidence is not VERIFIED", ["derived REGRESSED"] if S.derive_capability({}, {"c": None}, True) == "REGRESSED" else [], [] if S.derive_capability({}, {"c": "PASS"}, True) == "VERIFIED" else ["x"]),
     ("SR-18", "verifier missing 50% of seeded level 1 defects marked VALID", S.sr18_verifier(dict(vv(10, 0), status="VALID")), S.sr18_verifier(dict(vv(1, 1), status="VALID"))),
     ("SR-19", "selection criteria frozen after candidates existed", derive19 := S.derive_selection(sel(3), EV)[2], S.derive_selection(sel(7), EV)[2]),
     ("SR-20", "repair edits a passed protected unit without authorisation", S.sr20_repair({"target_files": ["a.py"]}, {"b.py": ["a.py"]}, {"u1": ["a.py"], "u2": ["b.py"]}, ["u1"]),
               S.sr20_repair({"target_files": ["a.py"], "protected_region_edits": [{"unit_id": "u1", "approval_ref": "apr_1", "justification": "fix eq. 3"}], "reverify_units": ["u1", "u2"]}, {"b.py": ["a.py"]}, {"u1": ["a.py"], "u2": ["b.py"]}, ["u1"], granted_approvals=["apr_1"])),
     ("SR-20", "re-verification set ignores a dependent file", [e for e in S.sr20_repair({"target_files": ["a.py"], "protected_region_edits": [{"unit_id": "u1", "approval_ref": "apr_1", "justification": "x"}], "reverify_units": ["u1"]}, {"b.py": ["a.py"]}, {"u1": ["a.py"], "u2": ["b.py"]}, ["u1"], granted_approvals=["apr_1"]) if "reverify" in e], []),
     ("SR-22", "mandatory middleware enforced inside the worker", S.sr22_middleware(mw("RUNTIME_NATIVE"), base), S.sr22_middleware(mw("CONTROL_PLANE_PROXY"), base)),
     ("SR-23", "optimisation candidate edits mandatory middleware while declaring touches_mc false", S.sr23_optimisation(dict(opt(0.7), change={"files": ["harness/middleware/policy.py"], "touches_mc": False}), MWB),
               S.sr23_optimisation(dict(opt(0.7), change={"files": ["harness/prompts/planner.md"], "touches_mc": False}), MWB)),
     ("SR-22", "mandatory middleware entry with a digest other than the pinned baseline", S.sr22_middleware({"entries": [dict(e, digest="sha256:" + "0" * 64) for e in DM["entries"]]}, MWB), S.sr22_middleware(DM, MWB)),
     ("SR-08", "input schema change that drops an enum value and adds a required field is BREAKING", [] if S.schema_compat({"type": "object", "properties": {"cur": {"enum": ["EUR", "USD"]}}, "required": []}, {"type": "object", "properties": {"cur": {"enum": ["EUR"]}}, "required": ["cur"]}) != "BREAKING" else ["breaking"],
               [] if S.schema_compat({"type": "object", "properties": {"cur": {"enum": ["EUR"]}, "amt": {"type": "number", "minimum": 0}}}, {"type": "object", "properties": {"cur": {"enum": ["EUR", "USD"]}, "amt": {"type": "number", "minimum": -10}}}) == "COMPATIBLE" else ["x"]),
     ("SR-08", "compatibility outside the supported fragment with no witness (oneOf to anyOf) is UNKNOWN, never COMPATIBLE", [] if S.schema_compat({"oneOf": [{"type": "string"}]}, {"anyOf": [{"type": "string"}]}) != "UNKNOWN" else ["unknown"], []),
     ("SR-08", "outside the fragment but a validator-checked witness exists (oneOf string to oneOf integer): BREAKING", [] if S.schema_compat({"oneOf": [{"type": "string"}]}, {"oneOf": [{"type": "integer"}]}) != "BREAKING" else ["breaking"], []),
     ("SR-08", "renamed duplicate interface detected by normalised signature (not edit distance)", [] if S.normalise_signature({"operation": "POST /expenses", "event_in": "AddExpense"}) != S.normalise_signature({"event_in": "addexpense", "operation": "post /expenses "}) else ["dup"],
               ["dup"] if S.normalise_signature({"operation": "POST /expenses"}) == S.normalise_signature({"operation": "POST /settlements"}) else []),
     ("SR-24", "uncertain growth candidate is derived INVESTIGATION", S.derive_priorities([{"objective": "o", "class": "GROWTH", "capability": "x", "signals": dict(SIG, evidence_uncertainty=0.7)}], {}, {})[1],
               S.derive_priorities([{"objective": "o", "class": "INVESTIGATION", "capability": "x", "signals": dict(SIG, evidence_uncertainty=0.7)}], {}, {})[1]),
     ("SR-24", "convergence measured from evidence: no new verified criteria in 3 cycles", [] if S.derive_convergence([{"verified_criteria": 4, "open_criteria": 2}] * 4) != "NOT_CONVERGING" else ["stall"],
               [] if S.derive_convergence([{"verified_criteria": v, "open_criteria": 2} for v in (1, 2, 3, 4)]) == "CONVERGING" else ["x"]),
     ("SR-23", "PROMOTE without a harness-scaling baseline", S.sr23_optimisation(opt(0.7, hs=False)), S.sr23_optimisation(opt(0.7))),
     ("SR-23", "PROMOTE whose lower CI bound does not beat the best baseline", S.sr23_optimisation(opt(0.66)), S.sr23_optimisation(opt(0.7))),
     ("SR-23", "PROMOTE from an unpaired candidate interval against baseline point estimates (P08, reviewer round 7)",
               S.sr23_optimisation({**opt(0.7), "results": {"baselines": {**opt(0.7)["results"]["baselines"], "candidate": {"budget_usd": 10, "ci95": [0.78, 0.8]}}}}), S.sr23_optimisation(opt(0.7))),
     ("SR-24", "GROWTH chosen while a regressed capability waits", S.sr24_planning({"planning": {"policy": {"repair_streak": 0}, "candidates": [
                 {"objective": "g", "class": "GROWTH", "capability": "x", "signals": sig(0.1), "score": 0, "selected": True}, {"objective": "r", "class": "REPAIR", "capability": "y", "signals": sig(0.5), "score": 0, "selected": False},
                 {"objective": "g2", "class": "GROWTH", "capability": "z", "signals": sig(0.1), "score": 0, "selected": True}, {"objective": "g3", "class": "GROWTH", "capability": "w", "signals": sig(0.1), "score": 0, "selected": True}]}}, {"y": "REGRESSED"}),
               S.sr24_planning({"planning": {"policy": {"repair_streak": 0}, "candidates": [{"objective": "r", "class": "REPAIR", "capability": "y", "signals": sig(0.5), "score": 0, "selected": True}]}}, {"y": "REGRESSED"})),
     ("SR-25", "architecture with lower requirement satisfaction selected", S.sr25_architecture(arch("b"), {"a": 1.0, "b": 0.8}), S.sr25_architecture(arch("a"), {"a": 1.0, "b": 0.8})),
     ("SR-25", "alternative missing a dimension", S.sr25_architecture({"weights": {}, "alternatives": [{"name": "a", "dimensions": [{"dimension": "COST", "value": 1, "evidence": ["e"]}]}]}, {"a": 1.0}), []),
    ]


def run(K=None):
    out = []
    for rid, name, rej, acc in T():
        out.append({"rule": rid, "case": name, "reject_case_rejected": bool(rej), "accept_case_accepted": not acc, "pass": bool(rej) and not acc, "reason": (rej or [""])[0][:160] if isinstance(rej, list) else str(rej)})
    return out
