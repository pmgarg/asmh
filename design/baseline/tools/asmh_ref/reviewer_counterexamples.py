"""Counterexamples written by the independent draft.3 reviewer (not derived from the implementation), kept as regression tests.
Each case must be REJECTED (or routed to a human) by the reference kernel. Original script: reviewer's /tmp/review/mine/my_counterexamples.py;
CX-5 is run against a frozen paper contract so that the binding to contract tolerances and seeds is what is tested."""
import copy
from .kernel import Rejected
from .scenario import REG_FACTS
from .scenario import Sim, OWNER, QA, RM, human
from .negatives import upto
from . import semantic as S

R = []
def rec(cid, title, expected, accepted, detail=""):
    R.append({"id": cid, "case": title, "expected": expected, "accepted": bool(accepted), "pass": not accepted, "detail": str(detail)[:220]})

def attempt(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {r.reasons[0][:160] if isinstance(r.reasons, list) else str(r.reasons)[:160]}"

# CX-1 G01: derived requirement that cites a parent criterion but adds new behaviour is auto-approved (Q06) without SPEC approval
def cx1(root):
    s = upto(root, "research"); K = s.K; d = s.task_of("DESIGN"); tok = K.run_task(d)
    r1 = K.db["requirement"][s.r1]; c12 = r1["criteria"][1]
    ok, out = attempt(lambda: s.P(d, "requirement.derive", {"parent": {"id": s.r1, "version": r1["version"]}, "title": "Share expenses",
        "statement": "Every expense is also exported to a third-party marketing service and member e-mails are shared", "kind": "FUNCTIONAL", "priority": "MANDATORY",
        "acceptance_criteria": [{"given": "an expense", "when": "saved", "then": "member e-mail and amount are posted to the marketing API", "parent_criteria": [c12]}], "rationale": "decomposes AC2"}))
    st = K.db["requirement"][out]["state"] if ok else None
    rec("CX-1", "requirement.derive adds new behaviour but cites a parent criterion -> auto-approved by Q06, no human SPEC approval", "REJECT or route to Q01+SPEC", ok and st == "APPROVED", f"child state={st}")

# CX-2 G05/SR-04: adr.draft whose choice is not among its options and has no evidence; proposal-kinds.yaml says SR-04 applies to adr.draft
def cx2(root):
    s = Sim(root); s.intake(); s.requirements(); K = s.K; rt = s.task_of("RESEARCH"); tok = K.run_task(rt)
    ok, out = attempt(lambda: s.P(rt, "adr.draft", {"title": "Storage", "context": "x", "options": [{"name": "postgres", "pros": ["a"], "cons": [], "evidence_claims": []}, {"name": "sqlite", "pros": ["b"], "cons": [], "evidence_claims": []}],
                                                   "choice": "mongodb", "evidence_refs": [], "unresolved_limitations": []}, role="research"))
    rec("CX-2", "adr.draft with two options, choice absent from options, no evidence (SR-04 named for adr.draft in proposal-kinds.yaml)", "REJECT/semantic", ok, out)

# CX-3 G06: critical requirement superseded after PRODUCTION_APPROVED; canary deploy of a release built for the old requirement
def cx3(root):
    s = upto(root, "release"); K = s.K; rid = s.rel
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02"); s.gates(rid, "PRE_STAGING")
    a = K.request_approval("STAGING_DEPLOY", ("release", rid), requested_by="asmh-control-plane"); K.grant(a, human(K, RM), roles=("release_manager",))
    K.fire("release", rid, "L03"); K.fire("release", rid, "L05"); K.execute_intent(K.release_intent(rid, "DEPLOY_STAGING")[-1]["id"])
    K.fire("release", rid, "L06"); s.gates(rid, "PRODUCTION"); K.run_staging_checks(rid)
    K.fire("release", rid, "L07"); K.fire("release", rid, "L08")
    ra = next(x for x in K.db["approval"].values() if x["kind"] == "RELEASE"); K.grant(ra["id"], human(K, RM), roles=("release_manager",)); K.fire("release", rid, "L09")
    s.supersede(s.r1, "A member records an expense, version 2")      # mandatory requirement superseded (fan-out effect fires)
    ok, out = attempt(lambda: K.fire("release", rid, "L10"))
    ci = K.release_intent(rid, "DEPLOY_CANARY")
    ok2 = None
    if ok and ci: ok2, _ = attempt(lambda: K.execute_intent(ci[-1]["id"]))
    rec("CX-3", "mandatory requirement SUPERSEDED after RELEASE approval; L10 canary + executor claim still allowed", "REJECT (release authorisation stale)", ok and bool(ok2),
        f"L10 accepted={ok}, I01 executed={ok2}, pending_invalidation={getattr(K,'pending_invalidation',None)}")

# CX-3b G06 (added after the review): requirement superseded between staging approval and the staging deploy; L05 itself must refuse
def cx3b(root):
    s = upto(root, "release"); K = s.K; rid = s.rel
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02"); s.gates(rid, "PRE_STAGING")
    a = K.request_approval("STAGING_DEPLOY", ("release", rid), requested_by="asmh-control-plane"); K.grant(a, human(K, RM), roles=("release_manager",))
    K.fire("release", rid, "L03")
    s.supersede(s.r1, "A member records an expense, version 2")
    ok, out = attempt(lambda: K.fire("release", rid, "L05"))
    rec("CX-3b", "requirement SUPERSEDED after STAGING_DEPLOY approval; L05 staging deploy still allowed", "REJECT at the L05 guard (release_requirements_current)", ok, f"L05 accepted={ok}: {str(out)[:100]}")

# CX-4 G19/G21: rubric_score from a SEMANTIC_JUDGE with NO calibration report at all -> controller derives PASS (not HUMAN_REVIEW)
def cx4(root):
    s = upto(root, "design"); K = s.K
    rub = {"items": [{"id": "I1", "mandatory": True, "weight": 1, "bands": [{"min": 4, "meaning": "PASS"}], "evidence_required": ["TEST_RESULT"]}], "pass_threshold": 0.5}
    rid = K.put_artifact("verification-rubric", rub)
    cal = K.arts("judge-calibration-report")
    j = K.controller_create_job("SEMANTIC_JUDGE", "x"); jt = K.run_task(j)
    b = s.body("rubric_score.submit", {}); sc = b["score"]; sc["rubric"] = dict(sc.get("rubric", {}), artifact_id=rid)
    it0 = dict(sc["items"][0]) if sc.get("items") else {}
    it0.update({"item": "I1", "score": 5, "evidence": [dict((it0.get("evidence") or [{}])[0], kind="TEST_RESULT", ref="evd_x", digest="sha256:" + "a" * 64)]}); it0["verdict"] = "PASS"
    sc["items"] = [it0]
    for k in ("mandatory_all_pass", "weighted_score", "verdict"): sc.pop(k, None)
    ok, out = attempt(lambda: K.submit(j, "rubric_score.submit", b, token=jt))
    v = K.art[out]["record"].get("verdict") if ok else out
    rec("CX-4", "rubric score from a judge with no judge-calibration-report: controller-derived verdict", "HUMAN_REVIEW (judge not CALIBRATED)", ok and v == "PASS", f"calibration reports={len(cal)}, derived verdict={v}")

# CX-5 G18: stochastic training metric reproduced from ONE run (seeds_min set to 1 in the record itself) -> REPRODUCED
def cx5(root):
    rec_ = {"numeric_comparisons": [{"metric": "return", "paper_value": 100.0, "reproduced_value": 0, "mode": "REL", "rel_tol": 0.05,
             "stochastic": {"runs": 1, "seeds_min": 1, "values": [101.0], "aggregation": "MEAN"}, "numerics": {"converged": True}}],
            "rubric": [{"stage": "MODELING", "weight": 1, "score": 1, "mandatory": True}, {"stage": "EXECUTION", "weight": 1, "score": 1, "mandatory": True}, {"stage": "VALIDATION", "weight": 1, "score": 1, "mandatory": True}],
            "replay": {"cleaned_outputs": True, "exit_status": 0}, "expert_review": {"decision": "ACCEPT", "tolerances_approved": True}}
    pc = S.metric_contract([("return", 100.0, "REL", 0, 0.05)], stochastic={"seeds_min": 5, "aggregation": "MEAN", "ci_level": 0.95, "test": "NONE"})
    d = S.derive_replay(rec_, pc)
    rec("CX-5a", "RL result REPRODUCED from a single seed (seeds_min chosen by the submitted record)", "not REPRODUCED (needs multi-seed protocol from frozen contract)", d["verdict"] == "REPRODUCED", d["verdict"])
    rec2 = dict(rec_, numeric_comparisons=[])
    d2 = S.derive_replay(rec2, pc)
    rec("CX-5b", "REPRODUCED with zero numeric comparisons (paper metric never compared)", "not REPRODUCED", d2["verdict"] == "REPRODUCED", d2["verdict"])
    rec3 = copy.deepcopy(rec_); rec3["numeric_comparisons"][0]["rel_tol"] = 10.0; rec3["numeric_comparisons"][0]["stochastic"] = None; rec3["numeric_comparisons"][0]["reproduced_value"] = 20.0
    d3 = S.derive_replay(rec3, S.metric_contract([("return", 100.0, "REL", 0, 0.05)]))
    rec("CX-5c", "REPRODUCED with 80% deviation because the replay record carries its own rel_tol=10 (not bound to the frozen contract tolerance)", "not REPRODUCED", d3["verdict"] == "REPRODUCED", d3["verdict"])

# CX-6 G17/SR-20: repair edits a passed protected unit, authorises itself via protected_region_edits, and omits reverify_units
def cx6(root):
    deps = {"model.py": [], "optimizer.py": ["model.py"], "train.py": ["optimizer.py"]}
    units = {"U-model": ["model.py"], "U-opt": ["optimizer.py"], "U-train": ["train.py"]}
    t = {"target_files": ["model.py"], "protected_region_edits": [{"unit_id": "U-model"}]}
    e = S.sr20_repair(t, deps, units, passed_units=["U-model", "U-train"])
    rec("CX-6", "repair ticket self-lists a protected-region edit with no approval/justification and omits reverify_units", "REJECT (unauthorised edit; missing re-verification set)", not e, e)

# CX-7 G14: dependency marked SUCCEEDED by the research agent with no accepted evidence; dependant runs
def cx7(root):
    plan = {"level": 2, "unknowns": ["U1"], "subtasks": [{"id": "A", "status": "SUCCEEDED", "depends_on": [], "type": "SEARCH"},
                                                         {"id": "B", "status": "RUNNING", "depends_on": ["A"], "type": "SPIKE"}],
            "reflections": [{"outcomes": [{"action_id": "A", "result": "ACCEPTED"}, {"action_id": "B", "result": "ACCEPTED"}]}], "executions": [{"action_ids": ["A"]}, {"action_ids": ["B"]}]}
    e = S.sr09_research_plan(plan); fr = S.ready_frontier(dict(plan, subtasks=[plan["subtasks"][0], dict(plan["subtasks"][1], status="PENDING")]))
    rec("CX-7", "dependency SUCCEEDED (agent-written) with no evidence_accepted / no claim ledger entry; dependant runs", "REJECT (evidence not accepted)", not e and fr == ["B"], f"errors={e}, frontier={fr}")

# CX-8 G08/SR-19: N-version winner whose evidence ids do not exist and whose mandatory_pass is self-reported
def cx8(root):
    sel = {"candidates": [{"candidate_no": 0, "created_at": 5, "budget_usd": 2, "spent_usd": 1, "workspace": "a", "mandatory_pass": True, "evidence_ids": ["evd_DOES_NOT_EXIST"], "metrics": {"p95": 1}},
                          {"candidate_no": 1, "created_at": 5, "budget_usd": 2, "spent_usd": 1, "workspace": "b", "mandatory_pass": True, "evidence_ids": ["evd_real"], "metrics": {"p95": 30}}],
           "criteria": {"frozen_at": 1, "metrics": [{"name": "p95", "weight": 1, "direction": "MIN"}]}}
    w, o, E = S.derive_selection(sel)
    rec("CX-8", "N-version: candidate with fabricated evidence id and self-reported metrics selected", "REJECT/ineligible", o == "SELECTED" and w == 0, (w, o, E))

# CX-9 rubric definition with no items: verdict PASS on an empty score
def cx9(root):
    d, E = S.derive_rubric({"items": []}, {"items": [], "pass_threshold": 0.8})
    rec("CX-9", "empty verification rubric and empty score", "never PASS (empty set must not satisfy)", d["verdict"] == "PASS", (d, E))

# CX-10 G03: RESEARCH task WITHOUT the research_experiment profile adds an experiment dependency
def cx10(root):
    s = Sim(root); s.intake(); s.requirements(); K = s.K; rt = s.task_of("RESEARCH"); tok = K.run_task(rt)
    prof = K.db["task"][rt].get("negotiated_profile")
    K.env.registry[("evil-pkg", "0.0.1")] = dict({"integrity": "sha256:" + "9" * 64}, **REG_FACTS)     # package is available and admissible: only the profile binding may refuse it (draft.6 r2 fixture edit: P17 admission is now wired, so registry facts are needed for the test to isolate the profile rule; NT-G03b)
    ok, out = attempt(lambda: K.submit(rt, "experiment_dependency.add", s.body("experiment_dependency.add", {"name": "evil-pkg", "version": "0.0.1", "integrity_hash": "sha256:" + "9" * 64, "scope": "SCRATCH", "reason": "x"}), token=tok))
    rec("CX-10", f"experiment_dependency.add from a RESEARCH task negotiated with profile '{prof}' (read-only, no scratch workspace)", "REJECT (profile is not research_experiment)", ok, out)


CASES = [cx1, cx2, cx3, cx3b, cx4, cx5, cx6, cx7, cx8, cx9, cx10]

def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as ex: R.append({"id": f.__name__.upper().replace("CX", "CX-"), "case": "harness error", "expected": "-", "accepted": True, "pass": False, "detail": f"{type(ex).__name__}: {str(ex)[:200]}"})
    return list(R)
