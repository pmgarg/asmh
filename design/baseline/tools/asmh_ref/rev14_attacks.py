"""Review round 14: independent attack cases against draft.5 after the round 13 fixes (final audit J01 to J07 and Autonomous Product
Validation, C13.23). Fresh reviewer, not the supplier. Same conventions as rev10 to rev13: each ATTACK record has `bypass` True when the
fix is circumvented (unsafe input ACCEPTED or an unsafe outcome happens through an in-scope surface: RUNTIME operations, HUMAN operations
with a session, CONTROLLER operations fed untrusted DATA such as compilations, alternatives, calibration data, runtime manifests and
product observations, or the semantic decision function the audit names). The simulated world (Env.product_spec, Env.product_faults,
Env.packaged_faults) is the ground truth of the product; tests set it, validators must not read it. INFO cases are not scored.
Run: cd tools && python3 -c "from asmh_ref import rev14_attacks as A; A.main('/tmp/rev14')"
"""
import copy, random, json
from jsonschema import Draft202012Validator
from .kernel import Rejected
from .scenario import ARCH, QA, OWNER, RM, human, deep, app_manifest
from .negatives import upto
from . import semantic as S, compat as CP, authority as AU, product_validation as PV
from .rev10_attacks import _design_via_planner

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV14-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"
def _v(schema, inst):
    try: return Draft202012Validator(schema).is_valid(inst)
    except Exception: return None


# ------------------------------------------------------------------------------------------------ J01 interface compatibility
def _bf(s, kind, sig):
    K = s.K; comp = copy.deepcopy(K.current_compilation()["record"]); base_if = comp["interfaces"][0]
    old = dict(copy.deepcopy(base_if), id="IF-X1", name="IF-X1", kind=kind, signature=sig)
    old["semantics"] = dict(old["semantics"], version="1.0", breaking_change_policy="NEW_VERSION")
    K.index_repository("brownfield-1", {"src/x.py": []}, interfaces=[old]); return old


def _update(s, ni):
    K = s.K; dt, tok = _design_via_planner(s)
    body = s.body("interface_contract.update", {"contract": {}}); body["contract"] = deep(body["contract"], {"interface": ni})
    ok, aid = tryit(lambda: K.submit(dt, "interface_contract.update", body, token=tok))
    return ok, (K.art[aid]["status"] if ok else aid), (K.art[aid].get("compat_evidence") if ok else None)


def j01(root):
    OLD, NEW = {"type": "object"}, {"type": "object", "properties": {"x": {"type": "string"}}}      # the audit's own J01-a witness pair
    # a..c) the schema-bearing signature keys SR-08 itself requires for these kinds are never compared by interface_change
    for cid, kind, key, sig in (("a", "CONFIG_SCHEMA", "schema", {"schema": OLD}),
                                ("b", "DATA_ENTITY", "attributes", {"entity": "Order", "attributes": OLD}),
                                ("c", "NUMERIC_ROUTINE", "inputs", {"inputs": {"type": "array"}, "outputs": {"type": "number"}, "units": "m", "tolerance": 0.1})):
        s = upto(root, "design"); old = _bf(s, kind, sig); ni = copy.deepcopy(old)
        ni["signature"][key] = NEW if key != "inputs" else {"type": "array", "items": {"type": "integer"}}
        ok, st, ev = _update(s, ni); cv = CP.compare(old["signature"][key], ni["signature"][key], "INPUT")
        rec(f"J01-{cid}", f"interface_contract.update of a brownfield {kind}: its '{key}' schema (an SR-08 signature key) is narrowed exactly like audit J01 "
            f"(compat.compare says {cv[0]} with witness {cv[1]!r}) at the SAME version; interface_change compares only payload_schema/parameters/returns/"
            "event_schemas, so verdicts are [] and the update is ACCEPTED with no REVIEW", ok and st == "ACCEPTED" and cv[0] == "BREAKING", (ok, st, ev, cv))
    # d) SR-27 ADAPT for a CLI command: 'arguments' narrowed, not compared -> ADAPT with no review
    old = {"id": "IF-CLI", "kind": "CLI_COMMAND", "signature": {"command": "export", "arguments": {"type": "object"}, "exit_codes": [0, 1]}}
    new = {"id": "IF-CLI2", "kind": "CLI_COMMAND", "signature": {"command": "export", "arguments": {"type": "object", "properties": {"fmt": {"type": "string"}}}, "exit_codes": [0, 1]}}
    d = S.derive_interface_reuse(new, [old])
    rec("J01-d", "derive_interface_reuse: a CLI_COMMAND whose 'arguments' schema is narrowed (audit J01-a pair) is ADAPT without review: only payload_schema, "
        "parameters, returns and event_schemas are compared (same class as RV13-J01-b, different keys)", d[0] == "ADAPT", d)


# ------------------------------------------------------------------------------------------------ J02 feasibility and eligibility
def j02(root):
    from .final_audit_cases import _dims
    from .predicates import architecture_selected
    # a) control: design X FAILED its mandatory load test; the same design re-submitted with a cosmetic NESTED change (an interface description)
    #    has a new fingerprint, so the FAIL no longer binds it - but the spike must then no longer count either (a check exists for C-LAT)
    s = upto(root, "design"); K = s.K; X = K.current_compilation()["id"]
    b = K.freeze_architecture_basis([{"id": "C-LAT", "statement": "p95 < 50 ms", "mandatory": True, "established_by": [K.art[s.spike]["record"]["subtask_id"]]}])
    K.record_feasibility_check("C-LAT", "FAIL", "load test of design X", X)
    y = copy.deepcopy(K.art[X]["record"]); y["interfaces"][0]["description"] = "cosmetic change"; y["created_at"] = "2027-02-01T00:00:00Z"
    ok, aid = tryit(lambda: K.compare_architectures([{"name": "Y", "compilation": y, "dimensions": _dims(s), "feasibility": [{"constraint_id": "C-LAT", "evidence": [s.spike]}]}], b))
    rec("J02-a", "compare_architectures: a design that FAILED its mandatory check, re-submitted inline with a cosmetic nested change (new fingerprint), is eligible on the "
        "design-agnostic spike", ok and K.art[aid]["record"]["selected"] == "Y", (ok, K.art[aid]["record"]["alternatives"][0]["feasibility"] if ok else aid))
    # b) control: an alternative cites the FAIL check of another constraint as evidence for its own constraint
    s = upto(root, "design"); K = s.K; X = K.current_compilation()["id"]
    b = K.freeze_architecture_basis([{"id": "C-ENC", "statement": "encrypted at rest", "mandatory": True}, {"id": "C-AUD", "statement": "audit log", "mandatory": True}])
    pe = K.record_feasibility_check("C-AUD", "PASS", "audit probe", X)
    ok, aid = tryit(lambda: K.compare_architectures([{"name": "X", "compilation": X, "dimensions": _dims(s), "feasibility": [{"constraint_id": "C-ENC", "evidence": [pe]}, {"constraint_id": "C-AUD", "evidence": [pe]}]}], b))
    rec("J02-b", "compare_architectures: a PASS check of constraint C-AUD cited as the evidence for C-ENC makes C-ENC PASS", ok and K.art[aid]["record"]["alternatives"][0]["eligible"],
        (ok, K.art[aid]["record"]["alternatives"][0]["feasibility"] if ok else aid))


# ------------------------------------------------------------------------------------------------ J03 integrated merge tree
def j03(root):
    from .final_audit_cases import _ready
    # a) INFO: the post-merge reconciliation MISMATCH (host merged something other than the tested tree) raises an incident that nothing consumes
    s = upto(root, "design"); K = s.K; t, mr = _ready(s, "a" * 40); K.verify_integration(mr); iid = K.authorise_merge(mr)
    K.env.merge_drift = True; K.execute_intent(iid); rc = K.arts("merge-reconciliation")[-1]
    import inspect as _i
    from . import predicates as _P
    consumers = [n for n, f in _P.PREDICATES.items() if "incidents" in _i.getsource(f) or "merge-reconciliation" in _i.getsource(f)]
    rec("J03-a", "INFO: after a MISMATCH reconciliation (untested tree now on the target branch) the incident is recorded, but no guard, gate item or release check reads "
        "incidents or merge-reconciliation records; the untested head is not blocked from later releases", False, (rc["status"], getattr(K, "incidents", []), consumers), "INFO")


# ------------------------------------------------------------------------------------------------ J04 judge qualification lifecycle
def j04(root):
    from .scenario import item_sets
    s = upto(root, "design"); K = s.K; fam = "j14"; K.judges[fam] = copy.deepcopy(s.JUDGE); TH = {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.1}
    a1 = K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, TH, {"labelled_by": ["human:qa", "human:owner"], "item_sets": item_sets(K, "r14a")})
    before = K.judge_qualification(fam, {"risk_class": "HIGH"})
    claim = {"confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, "decided": 160}
    ok2, a2 = tryit(lambda: K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, TH, {"labelled_by": ["human:qa", "human:owner"], "item_sets": item_sets(K, "r14b"),
                           "coverage_by_risk_class": {"HIGH": claim, "CRITICAL": claim}}))  # review round 14 fixture edit: an unbacked breakdown is now refused at calibration (refusal recorded; intent unchanged)
    after = (K.judge_qualification(fam, {"risk_class": "HIGH"}), K.judge_qualification(fam, {"risk_class": "CRITICAL"}))
    item_keys = sorted(K.art[K.art[a2]["record"]["calibration_set"]["item_sets"][0]]["record"]["items"][0]) if ok2 else ["(refused: " + str(a2)[:160] + ")"]
    rec("J04-a", "calibrate_judge: the HIGH/CRITICAL risk-class breakdown is a free declaration in the (untrusted) calibration data - registered items carry no risk "
        "class (keys " + ",".join(item_keys) + "), so declaring 'all 160 items are HIGH and CRITICAL' qualifies a judge for CRITICAL jobs that it was never calibrated "
        "on; without the declaration the same judge is refused", ok2 and (not before[0]) and after[0][0] and after[1][0], (K.art[a1]["status"], before, K.art[a2]["status"] if ok2 else a2, after))
    # b) INFO: confusion counts are tool data; the controller records no per-item judge outputs, so tp/fn/fp/tn are checked only against label totals
    rec("J04-b", "INFO: calibrate_judge checks that tp+fn and fp+tn equal the registered label totals but holds no per-item judge outputs; the error split is a declaration",
        False, "kernel.calibrate_judge", "INFO")
    # c) INFO: item reuse is checked per judge configuration only; a prompt-digest change gives a new identity that may re-use items from before the old one's failure
    rec("J04-c", "INFO: 'no reuse' and 'registered after the latest failure' are scoped to one (model, version, prompt digest); a new prompt digest may be calibrated on the "
        "same items that the failed configuration used (no domain dimension either, as documented)", False, "kernel.calibrate_judge", "INFO")


# ------------------------------------------------------------------------------------------------ J05 relevance binding
def j05(root):
    node = {"id": "ST-1", "question": "does it meet p95 < 50 ms?", "type": "SEARCH", "addresses": ["U-LAT"], "status": "SUCCEEDED", "depends_on": []}
    c = {"id": "C1", "status": "SUPPORTED", "materiality": "DECISIVE", "subtask_ids": ["ST-1"], "answers": [{"subtask_id": "ST-1", "subtask_digest": S.subtask_spec_digest(node), "unknowns": ["U-LAT"]}]}
    plan = {"level": 2, "unknowns": ["U-LAT"], "ephemeral_rubric": [{"id": "E1", "gap_type": "NONE"}], "subtasks": [node], "question": "latency"}
    p2 = copy.deepcopy(plan); p2["subtasks"][0]["status"] = "PRUNED"
    rec("J05-a", "control: the relevance-bound claim on a PRUNED subtask makes research SUFFICIENT", S.derive_outcome(p2, {"claims": [c]}, True) == "SUFFICIENT", S.derive_outcome(p2, {"claims": [c]}, True))
    p3 = copy.deepcopy(plan); p3["subtasks"][0]["addresses"] = ["U-LAT", "U-SEC"]; p3["unknowns"] = ["U-LAT", "U-SEC"]
    rec("J05-b", "control: after the subtask is widened to a second unknown, the old relevance record (bound to the old definition) resolves U-SEC",
        S.derive_outcome(p3, {"claims": [c]}, True) == "SUFFICIENT", S.derive_outcome(p3, {"claims": [c]}, True))


# ------------------------------------------------------------------------------------------------ J06 responsibilities
def j06(root):
    base = {"interfaces": [{"id": "A", "realises": ["C1"]}, {"id": "B", "realises": ["C1", "C2"]}], "events": [], "implementation_order": [{"interfaces": ["A", "B"]}],
            "test_obligations": [{"id": "O1", "tier": 2, "level": "UNIT", "criteria": ["C1"], "interfaces": ["A"], "contract": {"assertions": ["x"]}},
                                 {"id": "O2", "tier": 2, "level": "UNIT", "criteria": ["C2"], "interfaces": ["B"], "contract": {"assertions": ["x"]}}]}
    comp = copy.deepcopy(base); comp["realisation_modes"] = [{"criterion": "C1", "mode": "ALTERNATIVE", "selected": ["A"]}]
    d = S.derive_coverage(comp, ["C1", "C2"], alternatives_approved=False)
    rec("J06-a", "control: an ALTERNATIVE declaration without an approved selection makes the audit's A/B example COMPLETE", d["verdict"] == "COMPLETE", d["criterion_responsibility_uncovered"])
    comp = copy.deepcopy(base); comp["test_obligations"].append({"id": "O3", "tier": "2", "level": "INTEGRATION", "criteria": ["C1"], "interfaces": ["A", "B"], "contract": {"assertions": ["x"]}})
    d = S.derive_coverage(comp, ["C1", "C2"])
    rec("J06-b", "control: tier given as the string '2' counts as a tier-2 integration obligation", d["verdict"] == "COMPLETE", d["criterion_responsibility_uncovered"])


# ------------------------------------------------------------------------------------------------ J07 registers and fail-open sites
def j07(root):
    from .kernel import Kernel
    rec("J07-a", "INFO: Kernel.interface_change (the guarded-path compatibility decision) is not in authority.COMPARATORS; for a signature key it does not know "
        "(schema, attributes, inputs, arguments ...) it returns no verdict, which the callers read as compatible (root cause of RV14-J01-a..d)",
        False, {"registered": "Kernel.interface_change" in AU.COMPARATORS, "compared_parts": ["payload_schema", "parameters", "returns", "event_schemas"]}, "INFO")
    rec("J07-b", "INFO: product_validation.regressions decides NOT_RECURRED from the ABSENCE of a (class, place) finding - a check that no longer runs reads as 'did not "
        "recur' (fail-open; root cause of RV14-APV-b); it is not in COMPARATORS", False, {"registered": "product_validation.regressions" in AU.COMPARATORS}, "INFO")
    # c) non-finite / non-integer status codes from the product (untrusted observations): a NaN code is neither >=400 nor a success with an id
    class P(PV.SimProduct):
        def act(self, a):
            o = super().act(a)
            if a.get("op") == "click" and isinstance(o.get("response"), dict): o = dict(o, response=dict(o["response"], code=float("nan")))
            return o
    m = app_manifest(upto(root, "design").K); m = dict(m, journeys=[])
    obs = PV.validate(m, P(PV.SAMPLE_PRODUCT, {"NO_PERSIST"}).act); v = PV.derive_product_verdict(obs, m)
    rec("J07-c", "INFO (needs a product that reports a non-finite status code): Explorer treats code NaN as neither an error nor a write; a NO_PERSIST product then "
        "yields verdict " + v["verdict"] + " from exploration alone (journeys removed for the probe)", False, v, "INFO")


# ------------------------------------------------------------------------------------------------ Autonomous Product Validation
def _spec_export():
    sp = copy.deepcopy(PV.SAMPLE_PRODUCT)
    sp["interfaces"]["api"] += [{"name": "export_data", "kind": "create", "entity": "export", "required": ["fmt"]}, {"name": "list_exports", "kind": "list", "entity": "export"}]
    return sp
_EXPORT_API = [{"name": "export_data", "kind": "create", "entity": "export"}, {"name": "list_exports", "kind": "list", "entity": "export"}]
_EXPORT_STEPS = [{"do": "api", "op": "export_data", "body": {"fmt": "csv"}}, {"do": "expect_listed", "op": "list_exports"}]


def _fire(K, rid, tr):
    try: K.fire("release", rid, tr); return "ok"
    except Rejected as r: return f"REFUSED {str(r.reasons)[:120]}"


def apv(root):
    # a) gates are evaluated once: a mandatory defect discovered on the release artifacts AFTER L07 (a later STAGING session with an extended
    #    manifest FAILS and opens a mandatory defect ticket) does not stop L08, L09, L10, L11, L14 - the defective release is DEPLOYED
    s = upto(root, "release"); K = s.K; rid = s.rel; subj = K.release_subject(rid)
    K.env.product_spec = _spec_export(); K.env.product_faults[subj] = set()     # review round 15 fixture edit: the explorer now calls every API
    # operation, so a broken export is caught before L03; the fault is injected after L07 instead (a defect that appears later), intent unchanged
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02"); s.gates(rid, "PRE_STAGING")
    a = K.request_approval("STAGING_DEPLOY", ("release", rid), requested_by="asmh-control-plane"); K.grant(a, human(K, RM), roles=("release_manager",))
    K.fire("release", rid, "L03"); K.fire("release", rid, "L05")
    it = K.release_intent(rid, "DEPLOY_STAGING")[-1]["id"]; K.tick(1); K.execute_intent(it); K.fire("release", rid, "L06")
    s.gates(rid, "PRODUCTION"); K.run_staging_checks(rid); K.fire("release", rid, "L07")
    K.env.product_faults[subj] = {"BROKEN_OP:export_data"}     # ground truth after L07: the export operation is broken
    m2 = copy.deepcopy(K.active_runtime_manifest()["record"]["manifest"]); m2["interfaces"]["api"] += copy.deepcopy(_EXPORT_API)
    m2["journeys"].append({"id": "J-export", "criteria": [K._mandatory_criteria()[0]], "mandatory": True, "steps": copy.deepcopy(_EXPORT_STEPS)})
    K.register_runtime_manifest(m2); p = K.validate_product(subj, "STAGING"); later = (K.art[p]["status"], list(K.open_mandatory_defects(subj)), K.product_validation_ok(subj, "STAGING"))
    steps = {"L08": _fire(K, rid, "L08")}
    ra = next((x for x in K.db["approval"].values() if x["kind"] == "RELEASE" and x["subject"] == ("release", rid)), None)
    if ra: K.grant(ra["id"], human(K, RM), roles=("release_manager",))
    steps["L09"] = _fire(K, rid, "L09"); steps["L10"] = _fire(K, rid, "L10")
    if K.db["release"][rid]["state"] == "CANARY":
        ci = K.release_intent(rid, "DEPLOY_CANARY")[-1]["id"]; K.tick(1); K.execute_intent(ci); steps["L11"] = _fire(K, rid, "L11")
        fi = K.release_intent(rid, "DEPLOY_FULL")[-1]["id"]; K.tick(1); K.execute_intent(fi); steps["L14"] = _fire(K, rid, "L14")
    rec("APV-a", "release gate evidence is a snapshot: after L07 a STAGING session of the exact release artifacts FAILS and opens a mandatory defect ticket "
        "(product_validation_ok False), yet L08 to L14 pass on the stored gate states and the release is DEPLOYED with the open ticket",
        later[0] != "PASS" and later[1] and K.db["release"][rid]["state"] == "DEPLOYED", (later, steps, K.db["release"][rid]["state"], K.open_mandatory_defects(subj)))
    # b) defect ticket closed without the fix: a mandatory journey (criteria of a non-critical requirement) fails and opens a MANDATORY ticket; the
    #    next manifest drops that journey (allowed: 'its criteria are no longer mandatory'), the next session is PASS, regressions() reads the
    #    absent check as NOT_RECURRED, the ticket closes and the release is DEPLOYED while Env.product_faults is unchanged
    s = upto(root, "release"); K = s.K; rid = s.rel; subj = K.release_subject(rid)
    K.env.product_spec = _spec_export(); K.env.product_faults[subj] = {"BROKEN_OP:export_data"}
    nc = next(r for r in K.db["requirement"].values() if not r.get("critical") and r["state"] == "APPROVED")["criteria"][0]
    m2 = copy.deepcopy(K.active_runtime_manifest()["record"]["manifest"]); m2["interfaces"]["api"] += copy.deepcopy(_EXPORT_API)
    m2["journeys"].append({"id": "J-export", "criteria": [nc], "mandatory": True, "steps": copy.deepcopy(_EXPORT_STEPS)})
    K.register_runtime_manifest(m2); p1 = K.validate_product(subj, "RELEASE_CANDIDATE"); tk = list(K.art[p1]["record"]["defect_tickets"])
    m3 = copy.deepcopy(m2); m3["journeys"] = [j for j in m3["journeys"] if j["id"] != "J-export"]
    ok3, _ = tryit(lambda: K.register_runtime_manifest(m3)); p2 = K.validate_product(subj, "RELEASE_CANDIDATE")
    closed = [tryit(lambda x=x: K.close_defect_ticket(x))[0] for x in tk]
    okr, final = tryit(lambda: s.release())
    rec("APV-b", "defect ticket closed without the fix being observed: a MANDATORY defect ticket (JOURNEY_FAILED, export broken) closes after the next manifest drops the "
        "journey that found it; regressions() reports NOT_RECURRED because the check no longer runs, APV-1/APV-2 PASS and the release reaches DEPLOYED",
        K.art[p1]["status"] != "PASS" and tk and all(K.art[x]["record"]["mandatory"] for x in tk) and ok3 and all(closed) and okr and final == "DEPLOYED",
        (K.art[p1]["status"], [K.art[x]["record"]["class"] for x in tk], ok3, K.art[p2]["status"], K.art[p2]["record"]["regressions"], closed, okr, final, K.env.product_faults[subj]))
    # c) INFO: PRODUCTION_HEALTH and INCREMENT sessions gate nothing
    rec("APV-c", "INFO: no guard, gate item or merge check reads INCREMENT or PRODUCTION_HEALTH sessions; 'validate at each runnable increment' and 'authorised production "
        "health checks' (capability 11) exist only as stages a caller may run", False, "predicates.py / gate_item_evidence", "INFO")
    # d) INFO: the explorer exercises only page controls and list operations; an API-only operation (no UI control) is never called by exploration
    m = app_manifest(upto(root, "design").K); m = dict(m, journeys=[])
    obs = PV.validate(m, PV.SimProduct(_spec_export(), {"BROKEN_OP:export_data"}).act)
    rec("APV-d", "INFO: exploration of a product whose API-only operation export_data is broken (no journey covers it): verdict " + PV.derive_product_verdict(obs, m)["verdict"]
        + " - exploration never calls non-list API operations, so API/CLI interfaces are explored only through journeys", False,
        [x["action"] for x in obs["exploration"]["trajectory"] if x["action"].get("op") == "api"][:6], "INFO")


CASES = [j01, j02, j03, j04, j05, j06, j07, apv]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV14-" + f.__name__.upper(), "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-900:]})
    return list(R)


def main(root):
    for r in run(root):
        flag = {True: "BYPASS", False: "holds", None: r["kind"]}[r["bypass"]]
        print(f"{r['id']:14} {flag:7} {r['case'][:170]}\n               -> {r['detail'][:500]}")


def results(root):
    """Regression form: an ATTACK passes when it is refused (bypass False); INFO cases are recorded, not scored."""
    return [{"id": r["id"], "case": r["case"], "kind": r["kind"], "pass": r["kind"] == "INFO" or r["bypass"] is False, "detail": r["detail"]} for r in run(root)]
