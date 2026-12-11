"""The auditor's nine counterexamples (second-round audit, section 2), encoded literally and independently of the rule code.
Each case is run through BOTH layers: the K5 JSON Schema (structural) and the semantic rule (semantic-rules.yaml). A case is
closed only if the combined admission rejects it AND a positive control for the same rule is accepted (so the rule is not
rejecting everything). Results report which layer rejected."""
import copy, json
from jsonschema import Draft202012Validator
from . import semantic as S


def _schema(K, key, overrides):
    import validate_contracts as V
    ex, reg = V.examples({"schemas": K.C["schemas"]}) if not hasattr(K, "_ex") else (K._ex, K.reg)
    K._ex = ex
    inst = V.merge(ex[key], overrides)
    errs = [e.message[:120] for e in Draft202012Validator(K.C["schemas"][key], registry=K.reg).iter_errors(inst)]
    return inst, errs


def cases(K):
    C = []
    # 1 Design COMPLETE despite an untested interface
    comp = {"interfaces": [{"id": "IF-A", "realises": ["c1"]}, {"id": "IF-B", "realises": ["c1"]}],
            "test_obligations": [{"id": "TO-1", "interfaces": ["IF-A"], "criteria": ["c1"], "tier": 2, "level": "UNIT", "contract": {"assertions": [{"subject": "x", "operator": "EQUALS", "expected": 1}]}}],
            "events": [], "implementation_order": [], "call_edges": [], "data_flows": []}
    rep = {"verdict": "COMPLETE", "criteria_without_interface": [], "criteria_without_test_obligation": [], "interfaces_without_criterion": [], "interfaces_without_test": [],
           "dangling_events": [], "order_violations": [], "unresolved_low_confidence": []}
    _, se = _schema(K, "artifacts/design-coverage-report.schema.json", {"verdict": "COMPLETE", "interfaces_without_test": ["IF-B"]})
    good = copy.deepcopy(comp); good["test_obligations"][0]["interfaces"] = ["IF-A", "IF-B"]; good["implementation_order"] = [{"interfaces": ["IF-A", "IF-B"]}]   # draft.4 (H04): a complete design orders every interface
    # draft.5 correction (review round 12, RV12-J06-a/b): one obligation proves a criterion shared by two interfaces only at an integration-capable
    # level; a UNIT obligation listing both is the case round 12 showed to be unsafe, so the positive control uses a CONTRACT obligation
    good["test_obligations"][0]["level"] = "CONTRACT"
    C.append(("CE-1", "Design marked COMPLETE despite an untested interface", se, S.sr01_coverage_report(rep, comp, ["c1"]),
              S.derive_coverage(good, ["c1"])["verdict"] == "COMPLETE"))
    # 2 Judge CALIBRATED with 100% false-positive rate
    th = {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.05}
    bad = {"confusion": {"tp": 100, "fn": 0, "fp": 100, "tn": 0}, "thresholds": th, "calibration_set": {"labelled_by": ["a", "b"]}, "valid_until": "2027", "status": "CALIBRATED",
           "metrics": {"false_positive_rate": 0.0}}
    small = {"confusion": {"tp": 30, "fn": 0, "fp": 0, "tn": 30}, "thresholds": th, "calibration_set": {"labelled_by": ["a", "b"]}, "valid_until": "2027", "status": "CALIBRATED"}
    okc = {"confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, "thresholds": th, "calibration_set": {"labelled_by": ["a", "b"]}, "valid_until": "2027", "status": "CALIBRATED"}
    _, se = _schema(K, "artifacts/judge-calibration-report.schema.json", {"status": "CALIBRATED", "metrics": {"false_positive_rate": 1.0}})
    C.append(("CE-2", "Judge marked CALIBRATED with 100% false-positive rate", se, S.sr02_calibration(bad) + S.sr02_calibration(small), not S.sr02_calibration(okc)))
    # 3 Research SUFFICIENT while research work remains pending
    plan = {"level": 2, "unknowns": ["U1"], "ephemeral_rubric": [{"gap_type": "NONE"}], "reflections": [], "executions": [], "outcome": "SUFFICIENT",
            "subtasks": [{"id": "ST-1", "type": "SEARCH", "status": "PENDING", "depends_on": [], "addresses": ["U1"]}]}
    _, se = _schema(K, "artifacts/research-plan.schema.json", {"outcome": "SUFFICIENT"})
    auth = S.sr00_authority({"plan": {"outcome": "SUFFICIENT"}}, K.C["schemas"]["proposals/research-plan-update.schema.json"], K.resolve)
    ledger = {"claims": [{"id": "CLM-1", "status": "SUPPORTED", "materiality": "DECISIVE", "subtask_ids": ["ST-1"]}]}
    done = copy.deepcopy(plan); done["subtasks"][0]["status"] = "SUCCEEDED"
    # draft.5 (J05): the positive control now carries the independent relevance verdict for ST-1 (bound to its current definition)
    okledger = copy.deepcopy(ledger); okledger["claims"][0]["answers"] = [{"subtask_id": "ST-1", "subtask_digest": S.subtask_spec_digest(done["subtasks"][0])}]
    C.append(("CE-3", "Research marked SUFFICIENT while research work remains pending", se, S.sr09_research_plan(plan, ledger, True) + auth,
              S.derive_outcome(done, okledger, True) == "SUFFICIENT" and S.derive_outcome(done, ledger, True) != "SUFFICIENT"))
    # 4 Frozen paper contract with requirement review disabled and inconsistent ownership
    unit = lambda uid, owners: {"unit_id": uid, "type": "ALGORITHM", "source": "§3", "paper_evidence": ["eq 1"], "owner_packages": owners, "implementation_surfaces": ["f"],
                                "verification_targets": [{"kind": "BEHAVIOUR"}], "status": "IN_SCOPE"}
    pc = {"frozen": True, "units": [unit("unit_001", ["wp_a"]), unit("unit_002", ["wp_b"])], "work_packages": [{"id": "wp_a", "units": ["unit_001", "unit_002"]}, {"id": "wp_b", "units": ["unit_002"]}],
          "validation_plan": {"requirement_review": False, "unit_checks": [{"unit_id": "unit_001"}, {"unit_id": "unit_002"}]}, "reference_evidence": []}
    okpc = copy.deepcopy(pc); okpc["work_packages"] = [{"id": "wp_a", "units": ["unit_001"]}, {"id": "wp_b", "units": ["unit_002"]}]; okpc["validation_plan"]["requirement_review"] = True; okpc["architecture"] = {"file_tree": ["f"]}
    _, se = _schema(K, "artifacts/paper-contract.schema.json", {"frozen": True})
    C.append(("CE-4", "Frozen paper contract with requirement review disabled and inconsistent ownership", se, S.sr03_paper_contract(pc), not S.sr03_paper_contract(okpc)))
    # 5 ADR with no evidence and a choice absent from its options
    adr = {"options": [{"name": "A", "evidence_claims": []}, {"name": "B", "evidence_claims": []}], "choice": "C", "status": "ACCEPTED", "evidence_refs": [], "unresolved_limitations": []}
    okadr = {"options": [{"name": "A", "evidence_claims": ["CLM-1"]}, {"name": "B", "evidence_claims": []}], "choice": "A", "status": "ACCEPTED", "evidence_refs": [{"id": "x"}], "unresolved_limitations": []}
    se = K.schema_errors("proposals/adr-draft.schema.json", {"title": "t", "context": "c", "options": [{"name": "A", "pros": [], "cons": []}, {"name": "B", "pros": [], "cons": []}], "choice": "C", "evidence_refs": [], "unresolved_limitations": []})
    C.append(("CE-5", "Architecture decision with no evidence and a choice absent from its options", se, S.sr04_adr(adr, {}), not S.sr04_adr(okadr, {"CLM-1": "SUPPORTED"})))
    # 6 Gate catalogue with duplicate gates and no mandatory items
    cat = {"gates": [{"id": "SECURITY", "items": [{"id": "S1", "mandatory": False}], "threshold": 1}, {"id": "SECURITY", "items": [{"id": "S1", "mandatory": False}], "threshold": 1}]}
    _, se = _schema(K, "artifacts/gate-catalogue.schema.json", {})
    C.append(("CE-6", "Gate catalogue containing duplicate gates and no mandatory items", se, S.sr05_gate_catalogue(cat), not S.sr05_gate_catalogue(K.C["gates"])))
    # 7 REPRODUCED with a zero score and rejected expert review
    rec = {"verdict": "REPRODUCED", "total_score": 0.0, "rubric": [{"stage": "MODELING", "weight": 1, "score": 0, "mandatory": True}],
           "numeric_comparisons": [{"metric": "acc", "paper_value": 0.9, "reproduced_value": 0.1, "mode": "ABS", "abs_tol": 0.01, "numerics": {}, "pass": True}],
           "replay": {"cleaned_outputs": True, "exit_status": 0}, "expert_review": {"decision": "REJECT", "tolerances_approved": False}, "platform": {"variation_policy": "TOLERANT"}}
    good7 = {"rubric": [{"stage": "MODELING", "weight": 1, "score": 1, "mandatory": True}], "numeric_comparisons": [{"metric": "acc", "paper_value": 0.9, "reproduced_value": 0.905, "mode": "ABS", "abs_tol": 0.01, "numerics": {}}],
             "replay": {"cleaned_outputs": True, "exit_status": 0}, "expert_review": {"decision": "ACCEPT", "tolerances_approved": True}, "platform": {"variation_policy": "TOLERANT"}}
    _, se = _schema(K, "artifacts/scientific-replay-record.schema.json", {"verdict": "REPRODUCED", "total_score": 0, "expert_review": {"decision": "REJECT"}})
    C.append(("CE-7", "Scientific result marked REPRODUCED with a zero score and rejected expert review", se, S.sr06_replay(rec), S.derive_replay(good7, S.metric_contract([("acc", 0.9, "ABS", 0.01, 0)]))["verdict"] == "REPRODUCED"))
    # 8 Rubric item PASS with score zero and no evidence
    rub = {"items": [{"id": "I1", "mandatory": True, "weight": 1, "bands": [{"min": 4, "meaning": "PASS"}], "evidence_required": ["TEST_RESULT"]}], "pass_threshold": 0.5}
    sc = {"items": [{"item": "I1", "score": 0, "verdict": "PASS", "evidence": []}], "verdict": "PASS", "mandatory_all_pass": True, "weighted_score": 1.0}
    okr = {"items": [{"item": "I1", "score": 5, "verdict": "PASS", "evidence": [{"kind": "TEST_RESULT"}]}]}
    _, se = _schema(K, "artifacts/rubric-score.schema.json", {"items": [{"item": "I1", "score": 0, "verdict": "PASS", "evidence": [], "rationale": "x"}]})
    C.append(("CE-8", "Rubric item marked PASS with score zero and no evidence", se, S.sr07_rubric_score(sc, rub), S.derive_rubric(okr, dict(rub, _judge_calibrated=True))[0]["verdict"] == "PASS"))
    # 9 Interface VERIFIED with an empty signature
    iface = {"id": "IF-A", "kind": "API_OPERATION", "signature": {}, "semantics": {"postconditions": []}, "status": "VERIFIED", "verification": {"implements_links": [], "obligations": []}}
    okif = {"id": "IF-A", "kind": "API_OPERATION", "signature": {"event_in": "E", "operation": "POST /a", "event_out": "F"}, "semantics": {"postconditions": ["stored"]}, "status": "VERIFIED",
            "verification": {"implements_links": ["L1"], "obligations": ["TO-1"]}}
    links = {"L1": {"edge": "implements", "validation": {"status": "VALIDATED", "assurance": {"structural": "PASS"}}}}
    ev = {"e1": {"obligation_id": "TO-1", "outcome": "PASS", "current": True}}
    _, se = _schema(K, "artifacts/interface-contract.schema.json", {"interface": {"signature": {}, "status": "VERIFIED"}})
    C.append(("CE-9", "Interface marked VERIFIED with an empty signature", se, S.sr08_interface(iface, {}, {}), not S.sr08_interface(okif, links, ev)))
    return C


def run(K):
    out = []
    for cid, text, schema_errs, sem_errs, positive_ok in cases(K):
        layers = (["schema"] if schema_errs else []) + (["semantic"] if sem_errs else [])
        out.append({"id": cid, "counterexample": text, "audit_expected": "Reject", "draft2_actual": "Accepted", "draft3_rejected_by": layers,
                    "schema_reason": schema_errs[0] if schema_errs else None, "semantic_reason": sem_errs[0] if sem_errs else None,
                    "positive_control_accepted": positive_ok, "closed": bool(layers) and positive_ok and bool(sem_errs)})
    return out
