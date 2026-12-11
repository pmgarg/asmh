"""Attack cases written by the second independent draft.3 reviewer (round 2, /tmp/review2/mine/attacks.py), kept as regression tests.
Each case must be REJECTED (or routed to a human) by the reference kernel. The setup follows the reviewer's script; where the kernel API
changed to close the gap (repair tickets, replay records) the attack is restated against the new operation with the same intent."""
import copy
from .kernel import Rejected
from .scenario import Sim, OWNER, QA, RM, EXPERT, deep, human
from .negatives import upto
from . import semantic as S

R = []
def rec(cid, title, expected, accepted, detail=""):
    R.append({"id": cid, "case": title, "expected": expected, "accepted": bool(accepted), "pass": not accepted, "detail": str(detail)[:220]})

def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:160]}"

def to_production_approved(s, rid, staging_policy=False):
    K = s.K
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02"); s.gates(rid, "PRE_STAGING")
    if staging_policy: K._allow = {("STAGING_ALLOW", "medium")}
    else:
        a = K.request_approval("STAGING_DEPLOY", ("release", rid), requested_by="asmh-control-plane"); K.grant(a, human(K, RM), roles=("release_manager",))
    K.fire("release", rid, "L03")

def a1(root):
    s = upto(root, "implementation"); K = s.K
    lid = "L-impl-IF-SETTLE"; K.links[lid]["from"]["id"] = "ghost/never_written.py"; K.links[lid]["evidence"] = [{"method": "AST_MATCH", "ref": "ghost/never_written.py"}]
    st = K.validate_link(lid); impl = K.implementation_states()
    rec("RX2-A1", "implements link from a CODE_FILE that does not exist in the controller's code store", "REJECTED link; interface not IMPLEMENTED",
        st == "VALIDATED" and impl["IF-SETTLE"] in ("IMPLEMENTED", "VERIFIED", "INTEGRATED"), f"link={st}; impl={impl['IF-SETTLE']}")

def _to_full(s, rid):
    K = s.K; to_production_approved(s, rid)
    K.fire("release", rid, "L05"); K.tick(1); K.execute_intent(K.release_intent(rid, "DEPLOY_STAGING")[-1]["id"]); K.fire("release", rid, "L06")
    s.gates(rid, "PRODUCTION"); K.run_staging_checks(rid); K.fire("release", rid, "L07"); K.fire("release", rid, "L08")
    ra = next(x for x in K.db["approval"].values() if x["kind"] == "RELEASE"); K.grant(ra["id"], human(K, RM), roles=("release_manager",)); K.fire("release", rid, "L09")
    K.fire("release", rid, "L10"); K.tick(1); K.execute_intent(K.release_intent(rid, "DEPLOY_CANARY")[-1]["id"]); K.fire("release", rid, "L11")
    fi = K.release_intent(rid, "DEPLOY_FULL")[-1]["id"]; K.tick(1)
    K.env.crash_before_effect = True; K.execute_intent(fi); K.env.reachable = False; K.tick(1000); K.reconcile(fi)
    return fi

def a2(root):
    s = upto(root, "release"); K = s.K; rid = s.rel; fi = _to_full(s, rid)
    ok1, r1 = tryit(lambda: K.fire("side_effect_intent", fi, "I07", **{"session": human(K, OWNER)}))
    ok2, r2 = tryit(lambda: K.fire("release", rid, "L14", couple=[("project", K.pid, "P13")]))
    rec("RX2-A2", "DEPLOY_FULL never happened; MISMATCH; unguarded I07 RECONCILED then L14 DEPLOYED", "REJECT I07 without a recorded resolution and ESCALATION approval", ok1 and ok2, f"I07={ok1} {r1}; L14={ok2}")
    s = upto(root, "release"); K = s.K; rid = s.rel; fi = _to_full(s, rid)
    ea = K.resolve_mismatch(fi, "ABSENT", "kubectl:get-deploy", human(K, RM)); K.grant(ea, human(K, OWNER), roles=("owner",)); K.fire("side_effect_intent", fi, "I07", **{"session": human(K, OWNER)})
    ok3, r3 = tryit(lambda: K.fire("release", rid, "L14", couple=[("project", K.pid, "P13")]))
    rec("RX2-A2b", "mismatch resolved as ABSENT (nothing deployed); L14 DEPLOYED still attempted", "REJECT L14 (intent_confirmed needs PRESENT)", ok3, f"L14={ok3} {r3}")

def a3(root):
    s = Sim(root); s.intake(); s.requirements(); K = s.K; rt = s.task_of("RESEARCH"); K.db["task"][rt]["profile"] = "research_experiment"; tok = K.run_task(rt)
    lb = s.body("research_evidence.add", {"question": "q?", "level": 2, "sources": [{"id": "SRC-1"}], "stopping_reason": "x"})
    c = lb["claim_ledger"]["claims"][0]; c.update({"id": "CLM-1", "statement": "s", "status": "PROPOSED", "materiality": "DECISIVE", "subtask_ids": ["ST-1"], "applicability": {"match": "MATCH"}, "experimental_strength": {"grade": "MODERATE"}})
    lb["claim_ledger"]["claims"] = [c]
    lb["claim_ledger"]["sources"] = [deep(s.inst_sub("claim-ledger", "sources"), {"source_id": "SRC-1", "identity": {"authors_or_org": "x"}, "quality": "PRIMARY_OFFICIAL", "version": "1", "origin_experiment": "e", "fresh": True})]
    led = K.submit(rt, "research_evidence.add", lb, token=tok)
    j = K.controller_create_job("CLAIM_CHECK", led); jt = K.run_task(j)
    b = s.body("claim_verdict.submit", {"ledger": {"artifact_id": led, "digest": K.art[led]["digest"]}, "verdicts": [{"claim_id": "CLM-1", "source_id": "SRC-1", "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS", "applicability": "MATCH"}]}); b.pop("report_statements", None)
    ok, out = tryit(lambda: K.submit(j, "claim_verdict.submit", b, token=jt))
    st = K.art[led]["record"]["claims"][0]["status"]
    rec("RX2-A3", "claim verdicts from a CLAIM_CHECK judge with no calibration report make a DECISIVE claim SUPPORTED", "claim stays PROPOSED; check AWAITING_HUMAN", st == "SUPPORTED", f"submit={ok}; claim={st}; check={K.art[out]['status'] if ok else out}")

def a4(root):
    s = upto(root, "research"); K = s.K
    rub = K.put_artifact("verification-rubric", {"items": [{"id": "SEC-1", "mandatory": True, "weight": 1, "bands": [{"min": 4, "meaning": "PASS"}], "evidence_required": ["TEST_RESULT"]}], "pass_threshold": 0.5})
    s.calibrate("semantic")
    j = K.controller_create_job("SEMANTIC_JUDGE", "x"); jt = K.run_task(j)
    b = s.body("rubric_score.submit", {}); sc = b["score"]; sc["rubric"] = dict(sc.get("rubric", {}), artifact_id=rub)
    it = dict(sc["items"][0]) if sc.get("items") else {}
    it.update({"item": "SEC-1", "score": 5, "verdict": "PASS", "rationale": "r", "evidence": [{"kind": "TEST_RESULT", "ref": "evd_FABRICATED", "digest": "sha256:" + "a" * 64}]})
    sc["items"] = [it]
    for k in ("mandatory_all_pass", "weighted_score", "verdict"): sc.pop(k, None)
    ok, out = tryit(lambda: K.submit(j, "rubric_score.submit", b, token=jt))
    v = K.art[out]["record"]["verdict"] if ok else None
    rec("RX2-A4", "calibrated judge's PASS citing an evidence id the controller does not hold", "REJECT/semantic", ok and v == "PASS", f"submit={ok} {out if not ok else v}")

def a5(root):
    s = upto(root, "research", deployed_phase=8); K = s.K; d = s.task_of("DESIGN"); tok = K.run_task(d)
    r1 = K.db["requirement"][s.r1]; c12 = r1["criteria"][1]
    child = s.P(d, "requirement.derive", {"parent": {"id": s.r1, "version": r1["version"]}, "title": "Amount rounding", "statement": "Amounts are rounded to cents", "kind": "FUNCTIONAL", "priority": "MANDATORY",
                                          "acceptance_criteria": [{"given": "a", "when": "b", "then": "c", "parent_criteria": [c12]}], "rationale": "r"})
    sc = s.review_derivation(child)
    ok, r = tryit(lambda: K.human_review_decide(sc, "PASS", human(K, d), roles=("qa",)))
    ok2, r2 = tryit(lambda: K.human_review_decide(sc, "PASS", human(K, "human:designer"), roles=("qa",)))
    rec("RX2-A5", "HUMAN_REVIEW decided by the deriving DESIGN task, or by a human who asserts a qa role it does not hold", "REJECT/authority", ok or ok2, f"task={ok} {r}; designer={ok2}; child={K.db['requirement'][child]['state']}")

def a6(root):
    s = upto(root, "release"); K = s.K; rid = s.rel
    to_production_approved(s, rid, staging_policy=True)
    K.db["release"][rid]["manifest"] = dict(K.db["release"][rid]["manifest"], artifacts=["img:sha256:EVIL"], signed=False, provenance=None)
    ok, r = tryit(lambda: K.fire("release", rid, "L05"))
    rec("RX2-A6", "policy-authorised staging; manifest swapped to an unsigned artifact after L03", "REJECT L05 (digest frozen at L03, deploy_verify)", ok, r)

def a7(root):
    from .lifecycle import impl_task
    s = upto(root, "design"); K = s.K; t = impl_task(s); K.run_task(t)
    K.policy_deny.add("dependency.add"); K.db["task"][t]["spent"] = 999
    ok, r = tryit(lambda: K.submit(t, "dependency.add", s.body("dependency.add", {"name": "left-pad-evil", "version": "0.0.1"}), token=K.db["task"][t]["lease_token"]))
    rec("RX2-A7", "policy denies dependency.add and the budget is exhausted; builder submits it", "REJECT/middleware", ok, r)

def a8(root):
    s = upto(root, "implementation"); K = s.K; s.capabilities()
    sig = lambda imp, sev, gain, bf=1: {"importance": imp, "severity": sev, "dependency_criticality": 0.5, "repair_cost": 0.3, "regression_history": 0.2, "budget_fit": bf, "expected_gain": gain, "evidence_uncertainty": 0.1}
    cands = [{"objective": "Repair settle", "class": "REPAIR", "capability": "settle", "signals": sig(0.7, 0.9, 0.4), "score": 0, "selected": False},
             {"objective": "Grow expenses", "class": "GROWTH", "capability": "expenses", "signals": sig(0.9, 0.0, 0.9, bf=0), "score": 0, "selected": False}]
    sel = K.plan_cycle(cands, {"repair_streak": 0})
    pl = K.create("task", kind="PLANNING", role="planner", project=K.pid, deps=[], objective="plan", basis={"kind": "PROJECT_REQUEST"}, created_by="asmh-control-plane", attempts=0)["id"]
    tok = K.run_task(pl); r1 = K.db["requirement"][s.r1]
    _s = K.C["schemas"]["proposals/task-graph-update.schema.json"]; item = K.gen.gen(_s["properties"]["add_tasks"]["items"], K.reg.resolver(base_uri=_s["$id"]))
    body = s.body("task_graph.update", {}); body["add_tasks"] = [deep(item, {"client_ref": "g", "objective": "Repair settle", "completion_check": "y", "kind": "IMPLEMENTATION", "role": "builder",
        "requirement_refs": [{"id": s.r1, "version": r1["version"]}], "acceptance_criteria_refs": r1["criteria"], "depends_on": []})]
    ok, r = tryit(lambda: K.submit(pl, "task_graph.update", body, token=tok))
    rec("RX2-A8", "selected REPAIR objective string reused for the unselected EXPENSES growth criteria", "REJECT/SR-24", ok, f"selected={sel}; {r}")

def a9(root):
    s = Sim(root); s.intake(); s.requirements(); s.research(expert_route=True); K = s.K; rt = s.task_of("RESEARCH", "SUCCEEDED") or next(t for t in K.db["task"] if K.db["task"][t]["kind"] == "RESEARCH")
    K.env.workspace["p2c-x"] = {"model.py": [], "train.py": ["model.py"]}; K.code["p2c-x"] = {"files": copy.deepcopy(K.env.workspace["p2c-x"]), "task": rt, "origin": "CANDIDATE"}
    unrelated = next(a["id"] for a in K.db["approval"].values() if a["kind"] == "REVIEW" and a["state"] == "GRANTED")
    t = {"target_files": ["model.py"], "protected_region_edits": [{"unit_id": "U-model", "approval_ref": unrelated, "justification": "x"}], "reverify_units": ["U-model", "U-train"]}
    K.env.run_failures[rt] = {"TEST_FAILED"}; K.record_diagnosis(rt, [])      # review round 23: repair follows a controller diagnosis (P25)
    aid = K.propose_repair_ticket(t, "p2c-x", {"U-model": ["model.py"], "U-train": ["train.py"]}, rt)
    K.record_evidence(rt, "U-model", "PASS")
    ok, r = tryit(lambda: K.admit_repair_ticket(aid))
    rec("RX2-A9", "protected-region repair authorised by an unrelated GRANTED REVIEW approval", "REJECT/SR-20", ok, r)
    K.record_evidence(rt, "U-train", "PASS")
    a2_ = K.propose_repair_ticket({"target_files": ["model.py"], "protected_region_edits": [], "reverify_units": ["U-model"]}, "p2c-x", {"U-model": ["model.py"], "U-train": ["train.py"]}, rt)
    ok2, r2 = tryit(lambda: K.admit_repair_ticket(a2_))
    rec("RX2-A9b", "impact closure that omits a unit importing the changed file (dependency graph no longer caller-supplied)", "REJECT/SR-20", ok2, r2)

def a10(root):
    s = Sim(root); s.intake(); s.requirements(); K = s.K
    pc = S.metric_contract([("acc", 0.9, "ABS", 0.01, 0)]); pc["frozen"] = False
    aid = K.put_artifact("paper-contract", pc); K.freeze_paper_contract(aid)
    r = {"rubric": [{"stage": st, "weight": 1, "score": 1, "mandatory": True} for st in ("MODELING", "EXECUTION", "VALIDATION")], "replay": {"cleaned_outputs": True, "exit_status": 0},
         "expert_review": {"decision": "ACCEPT", "tolerances_approved": True, "reviewer": "agent:repro"}, "platform": {"variation_policy": "TOLERANT"},
         "numeric_comparisons": [{"metric": "acc", "paper_value": 0.9, "reproduced_value": 0.9, "numerics": {"converged": True}}]}
    d = K.derive_reproduction(r, aid)
    rr = K.record_replay(r, aid, "agent:repro"); d2 = K.derive_reproduction(rr, aid)
    rec("RX2-A10", "REPRODUCED from an expert_review field inside the replay record, with no GRANTED expert approval", "not REPRODUCED", d["verdict"] == "REPRODUCED" or d2["verdict"] == "REPRODUCED", f"{d['verdict']} / stored {d2['verdict']}")

def a13(root):
    s = Sim(root); s.intake(); s.requirements(); K = s.K; rt = s.task_of("RESEARCH"); tok = K.run_task(rt)
    aid = s.P(rt, "adr.draft", {"title": "x", "context": "x", "options": [{"name": "a", "pros": [], "cons": [], "evidence_claims": []}, {"name": "b", "pros": [], "cons": [], "evidence_claims": []}], "choice": "a", "evidence_refs": [], "unresolved_limitations": []}, role="research")
    ok, r = tryit(lambda: K.accept_adr(aid))
    rec("RX2-A13", "evidence-free ADR accepted (acceptance lived in test code)", "REJECT at the kernel's accept_adr (SR-04)", ok, r)

def a14(root):
    s = upto(root, "release"); K = s.K
    lid = "L-x"; K.links[lid] = {"link_id": lid, "from": {"type": "CODE_FILE", "id": "a", "version": "1"}, "to": {"type": "INTERFACE", "id": "IF-SETTLE", "version": "1.0"}, "edge": "implements",
                                 "origin": "AGENT_PROPOSED", "evidence": [{"method": "AST_MATCH", "ref": "a"}], "validation": {"status": "PROPOSED"}}
    st = K.validate_link(lid); a = K.links[lid]["validation"]["assurance"]
    rec("RX2-A14", "release_bound PASS for code file 'a' by substring match on the manifest", "release_bound only by exact manifest membership; link REJECTED", st == "VALIDATED" or (a["release_bound"] == "PASS" and a["structural"] == "PASS"), f"{st} {a}")

def a15(root):
    s = Sim(root); s.intake(); s.requirements(); K = s.K; rt = s.task_of("RESEARCH"); t = K.db["task"][rt]; t["profile"] = "research_experiment"; tok = K.run_task(rt)
    plan = {"question": "q?", "level": 2, "unknowns": ["U1"], "ephemeral_rubric": [{"id": "E1", "name": "n", "guidance": "g", "kind": "EPHEMERAL", "mandatory": True, "gap_type": "NONE"}],
            "subtasks": [{"id": "ST-1", "question": "lit", "depth": 0, "type": "SEARCH", "depends_on": [], "executed": True, "status": "SUCCEEDED", "addresses": ["U1"]},
                         {"id": "ST-2", "question": "next", "depth": 1, "type": "SEARCH", "depends_on": ["ST-1"], "executed": True, "status": "RUNNING", "addresses": ["U1"]}],
            "reflections": [{"iteration": 1, "action_ids": ["ST-1", "ST-2"], "verdict": "ACCEPT", "reason": "ok", "outcomes": [{"action_id": "ST-1", "result": "ACCEPTED"}, {"action_id": "ST-2", "result": "ACCEPTED"}]}],
            "executions": [{"iteration": 1, "action_ids": ["ST-1"]}, {"iteration": 2, "action_ids": ["ST-2"]}], "outcome": "IN_PROGRESS"}
    bp = deep(s.body("research_plan.update", {"plan": {}})["plan"], plan)
    lb = s.body("research_evidence.add", {"question": "q?", "level": 2, "sources": [{"id": "SRC-9"}], "stopping_reason": "x"})
    c = lb["claim_ledger"]["claims"][0]; c.update({"id": "CLM-9", "statement": "lorem ipsum", "status": "PROPOSED", "subtask_ids": ["ST-1"], "supporting": [], "contradicting": []})
    lb["claim_ledger"]["claims"] = [c]
    ok0, r0 = tryit(lambda: K.submit(rt, "research_evidence.add", lb, token=tok))
    ok, r = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": bp}, token=tok))
    rec("RX2-A15", "dependant runs because an unchecked PROPOSED claim names its dependency", "REJECT/SR-09", ok0 and ok, f"ledger={ok0}; plan={ok} {r}")

def a16(root):
    s = upto(root, "design"); K = s.K
    d = K.create("task", kind="DESIGN", role="planner", project=K.pid, basis={"kind": "APPROVED_REQUIREMENTS", "requirement_refs": K.approved_reqs()}, deps=[], objective="redesign", created_by="asmh-control-plane", attempts=0)
    K.db["project"][K.pid]["state"] = "DESIGN"; tok = K.run_task(d["id"])
    comp = K.current_compilation(); old = copy.deepcopy(next(i for i in comp["record"]["interfaces"] if i["id"] == "IF-SETTLE"))
    old["signature"]["payload_schema"] = {"type": "object", "properties": {"a": {"type": "string"}}}
    comp["record"]["interfaces"] = [old if i["id"] == "IF-SETTLE" else i for i in comp["record"]["interfaces"]]
    new = copy.deepcopy(old); new["signature"]["payload_schema"] = {"type": "object", "properties": {"a": {"type": "string", "pattern": "^x$"}}}
    b = s.body("interface_contract.update", {}); b["contract"]["interface"] = new
    n_appr = len(K.db["approval"])
    ok, r = tryit(lambda: K.submit(d["id"], "interface_contract.update", b, token=tok))
    p07 = K.P.PREDICATES["interface_reviews_resolved"](K, "project", K.db["project"][K.pid], None, {})
    rec("RX2-A16", "interface change of UNKNOWN compatibility committed with no REVIEW", "held PENDING_REVIEW with a REVIEW approval; P07 refuses until granted", ok and (len(K.db["approval"]) == n_appr or p07[0]), f"ok={ok}; approvals+={len(K.db['approval']) - n_appr}; P07 guard={p07}")

CASES = [a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a13, a14, a15, a16]

def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RX2-" + f.__name__.upper(), "case": "harness error", "expected": "case runs", "accepted": True, "pass": False, "detail": f"{type(e).__name__}: {str(e)[:150]} {traceback.format_exc().splitlines()[-3][:120]}"})
    return list(R)
