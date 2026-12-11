"""Guard predicates (guard-predicates.yaml). Each predicate is f(kernel, machine, entity, arg, ctx) -> (ok, reason) and reads CURRENT
state at evaluation time: the kernel evaluates them inside the transaction that commits the transition (G06, INV-16).
`ctx` carries only facts that arrive with the trigger (a failure class, a fencing token, a run result); authorisation facts are
never taken from ctx."""
from . import semantic as S
from . import current as CUR

PRE_SPEC = {"DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING"}
RETRYABLE = {"TIMEOUT", "SANDBOX_OR_INFRA", "RUNTIME_EXCEPTION", "TEST_ASSERTION", "COMPILE_ERROR"}
REPAIRABLE = {"TEST_ASSERTION", "COMPILE_ERROR", "INTERFACE_MISMATCH", "PASS_TO_PASS_BROKEN", "PERFORMANCE_TARGET_MISSED"}
REPLAN = {"SPEC_AMBIGUITY", "MISSING_CONTEXT", "ARCHITECTURAL_LIMIT", "INCOMPATIBLE_DEPENDENCY"}
TERMINAL = {"POLICY_DENIAL", "UNRECOVERABLE", "INFRA_LIMIT"}
MAX_ATTEMPTS = 3; DEFECT_CAP = 5


def R(ok, why=""): return (bool(ok), "" if ok else why)

def proj(K, e):
    return K.db["project"].get(e.get("project", "prj")) or next(iter(K.db["project"].values()))

def approval_ok(K, kind, subject):
    """A GRANTED approval of this kind bound to the CURRENT digest of the subject (stale bindings do not count)."""
    for a in K.db["approval"].values():
        if a["kind"] == kind and a["subject"] == subject and a["state"] == "GRANTED":
            try:
                if a["binds"] == K.digest_of(subject): return True
            except KeyError: pass
    return False

def subject_for(K, m, e, kind):
    if m == "release": return ("release", e["id"])
    if m == "requirement": return ("requirement", e["id"])
    if m == "task": return ("task", e["id"])
    if m == "side_effect_intent": return ("intent", e["id"])
    if m == "project":
        if kind == "DISCOVERY": return ("artifact", e.get("discovery_report"))
        return ("project", e["id"])
    return None

# ------------------------------------------------------------------------------------------------ project
def request_accepted(K, m, e, a, c): return R(e.get("request_accepted") and e.get("owner") and e.get("risk_class"), "request not accepted or owner/risk class unset")
def approval_current(K, m, e, kind, c):
    if m == "task" and kind == "ESCALATION": return R(approval_ok(K, "ESCALATION", ("task", e["id"])), "no current ESCALATION approval")
    if m == "project" and kind == "ESCALATION": return R(approval_ok(K, "ESCALATION", ("project", e["id"])), "no current ESCALATION approval")
    return R(approval_ok(K, kind, subject_for(K, m, e, kind)), f"no GRANTED {kind} approval bound to the current digest")
def requirement_approved(K, m, e, a, c): return R(K.approved_reqs(), "no APPROVED requirement")
def _depth(K): return K.depth()[0]      # C09.1 depth selector, derived by the controller (reviewer 3, AT3-06)
def research_required(K, m, e, a, c): return R(_depth(K) >= 2, "depth selector below level 2")
def no_research_required(K, m, e, a, c): return R(_depth(K) < 2, "level 2 or 3 research required")
def research_resolved(K, m, e, a, c):
    plans = K.arts("research-plan")
    if not plans: return R(False, "no research plan")
    expert_route = any(t["kind"] == "RESEARCH" and t.get("route") == "EXPERT_REVIEW" for t in K.db["task"].values())
    for p in plans:
        rec = p["record"]; led = K.arts("claim-ledger"); led = led[-1]["record"] if led else None
        if expert_route:
            if approval_ok(K, "REVIEW", ("artifact", p["id"])): continue
            return R(False, f"research plan {p['id']} on the expert-review route needs a GRANTED REVIEW approval")
        # reviewer round 7 (RV7-H06-c): the LATEST report must itself be audited PASS against its current version; a later unaudited
        # report (for example a new recommendation submitted after the audit) blocks resolution.
        rep = K.arts("research-report"); last = rep[-1] if rep else None
        audit_pass = bool(last and last.get("audit") and last["audit"]["status"] == "PASS"
                          and last["record"].get("extraction_report_digest") == K.report_version_digest(last["id"])
                          and (led is None or last.get("audit_claims_digest") == K.report_claims_digest(last["record"], led)))     # RV9-H06-a
        out = S.derive_outcome(rec, led, audit_pass, budget_exhausted=rec.get("_budget_exhausted", False), source_unavailable=rec.get("_source_unavailable", False))
        p["derived_outcome"] = out
        if out == "SUFFICIENT": continue
        if out == "EXPERT_REVIEW_REQUIRED" and approval_ok(K, "REVIEW", ("artifact", p["id"])): continue
        if out in ("INCONCLUSIVE", "BUDGET_EXHAUSTED") and approval_ok(K, "RISK_ACCEPTANCE", ("artifact", p["id"])): continue
        return R(False, f"research plan {p['id']} outcome {out} not resolved")
    return R(True)
def adrs_accepted(K, m, e, a, c):
    adrs = K.arts("adr")
    bad = [x["id"] for x in adrs if x["status"] != "ACCEPTED"]
    return R(not bad, f"ADRs not ACCEPTED: {bad}")
def interface_reviews_resolved(K, m, e, a, c):
    """Reviewer 2 A16: an interface change whose compatibility could not be decided needs a GRANTED REVIEW approval before implementation."""
    bad = [x["id"] for x in K.arts("interface-contract") if x["status"] == "PENDING_REVIEW" and not approval_ok(K, "REVIEW", ("artifact", x["id"]))]
    return R(not bad, f"interface changes awaiting REVIEW: {bad}")
def architecture_selected(K, m, e, a, c):
    """Reviewer 2 G11: for risk class MEDIUM or above the controller's SR-25 comparison must select the CURRENT compilation; estimated
    dimensions need a GRANTED REVIEW approval."""
    if e.get("risk_class", "LOW") not in ("MEDIUM", "HIGH", "CRITICAL"): return R(True, "")
    comp = K.current_compilation()
    if not comp: return R(False, "no current compilation")
    # structural (9 Dec): the current comparison of this compilation comes from the one resolver (current.comparison): the LATEST
    # comparison that assessed it decides, a newer one that selected nothing is never skipped (RV18-J02-a)
    x = CUR.comparison(K, comp["digest"])
    if x is not None:
        r = x["record"]; chosen = next((al for al in r["alternatives"] if al["name"] == r.get("selected")), None)
        if not (chosen and chosen["compilation"]["digest"] == comp["digest"]):
            return R(False, f"the latest architecture comparison of the current compilation selected nothing for it ({r.get('outcome')}) (review round 18)")
        if True:
            # draft.5 (J02): the frozen basis must still be the current one, for the current approved criteria, and the choice eligible
            bas = K.art.get((r.get("basis") or {}).get("artifact_id"))
            latest = CUR.basis(K)
            if not bas or bas is not latest or bas["digest"] != r["basis"]["digest"] or bas["record"]["criteria"] != sorted(K.approved_criteria()):
                return R(False, "architecture basis changed since the comparison (J02): compare again")
            if not chosen.get("eligible"): return R(False, "selected alternative is not eligible (J02)")
            # review round 11 (RV11-J02-c): feasibility is re-derived now; evidence that has since failed (a spike REPLAY_FAILED, a check FAIL)
            # makes the selection stale
            cons = {c_["id"]: c_ for c_ in bas["record"]["constraints"]}
            stale = [f["constraint_id"] for f in chosen.get("feasibility", []) if f.get("mandatory") and K._feasibility_verdict(f, cons.get(f["constraint_id"]), chosen["compilation"]["digest"], comp["record"]) != "PASS"]
            if stale: return R(False, f"feasibility evidence for mandatory constraint(s) {stale} is no longer PASS (J02): compare again")
            return R(approval_ok(K, "REVIEW", ("artifact", x["id"])), "architecture comparison not REVIEWED by an architect (review round 17: every selection is reviewed)")
    return R(False, "no controller-derived architecture selection for the current compilation (SR-25)")
def change_needed(K, m, e, a, c):
    return R(any(r["state"] in ("SUPERSEDED", "WITHDRAWN") or r.get("pending_change") for r in K.db["requirement"].values()), "no superseded, withdrawn or changed requirement")
def design_coverage_complete(K, m, e, a, c):
    comp = K.current_compilation()
    if not comp: return R(False, "no accepted design compilation")
    # J06: an ALTERNATIVE realisation counts only if an architect REVIEWED an architecture selection of exactly this compilation
    # review round 19 (RV19-J06-a): the same rule as architecture_selected - only the LATEST comparison that assessed this compilation counts
    latest = CUR.comparison(K, comp["digest"])
    alt_ok = bool(latest) and any(al["name"] == latest["record"].get("selected") and al["compilation"]["digest"] == comp["digest"] for al in latest["record"]["alternatives"]) \
        and approval_ok(K, "REVIEW", ("artifact", latest["id"]))
    d = S.derive_coverage(comp["record"], K.approved_criteria(), alternatives_approved=alt_ok); comp["coverage"] = d
    return R(d["verdict"] == "COMPLETE", "coverage INCOMPLETE: " + ", ".join(k for k, v in d.items() if v and k != "verdict"))
def arch_checks_registered(K, m, e, a, c):
    comp = K.current_compilation(); return R(comp and comp.get("architecture_checks"), "no architecture checks registered")
def protected_suite_ready(K, m, e, a, c):
    comp = K.current_compilation()
    if not comp: return R(False, "no compilation")
    tests = {t["record"]["obligation_id"]: t for t in K.arts("protected-test")}
    missing = []
    for o in comp["record"]["test_obligations"]:
        if o.get("tier") != 2: continue
        t = tests.get(o["id"])
        if not t: missing.append(o["id"]); continue
        if t.get("review") and not approval_ok(K, "TEST_REVIEW", ("artifact", t["id"])): missing.append(o["id"] + "(TEST_REVIEW)")
        elif t.get("review"): t["status"] = "ACCEPTED"
    return R(not missing, f"protected tests missing or unreviewed: {missing}")
def capability_available(K, m, e, cap, c):
    if cap == "task_kind":
        if e.get("kind") == "RESEARCH" and _depth(K) >= 2: cap = "research_level2"
        elif e.get("assurance_type") == "TEST_AUTHORING": cap = "protected_test_authoring"
        elif e.get("assurance_type") == "TRACE_DISCOVERY": cap = "independent_trace_discovery"
        elif e.get("nversion_group"): cap = "nversion"
        else: return R(True)
    d = K.caps[cap]
    if K.deployed_phase >= d["available_from_phase"]: return R(True)
    fb = d["fallback"]
    if fb == "MANUAL_DESIGN_RECORD":
        comp = K.current_compilation(); return R(comp and approval_ok(K, "REVIEW", ("artifact", comp["id"])), "design compiler not deployed and no reviewed manual design record")
    if fb == "EXPERT_REVIEW_ROUTE": return R(e.get("kind") != "RESEARCH" or e.get("route") == "EXPERT_REVIEW", "level 2 research before phase 5 must use the expert-review route")
    # draft.3 (reviewer G21): a fallback is never a silent pass. STRUCTURAL_ONLY and SINGLE_VERSION refuse the unavailable work itself
    # (the trace report then applies the structural-only rule; critical components take one version plus TEST_REVIEW). HUMAN_REVIEW lets
    # the judge job run, but Kernel.judge_calibrated() is False before the phase, so SR-07 yields HUMAN_REVIEW and a QA person decides.
    if fb == "STRUCTURAL_ONLY": return R(False, "independent trace discovery not deployed: links are validated structurally and behaviourally only")
    if fb == "SINGLE_VERSION": return R(False, "N-version not deployed before phase 5: single version with TEST_REVIEW")
    if fb in ("HUMAN_REVIEW", "NONE_NEEDED"): return R(True)
    return R(False, f"{cap} unavailable")
def redesign_needed(K, m, e, a, c): return R(c.get("failure_class") == "ARCHITECTURAL_LIMIT" or c.get("unimplementable_interface"), "no architectural limit reported")
def increment_tasks_succeeded(K, m, e, a, c):
    bad = [t["id"] for t in K.db["task"].values() if t["kind"] in ("IMPLEMENTATION", "REPAIR") and t["state"] not in ("SUCCEEDED", "CANCELLED", "INVALIDATED")]
    return R(not bad and any(t["kind"] == "IMPLEMENTATION" and t["state"] == "SUCCEEDED" for t in K.db["task"].values()), f"implementation tasks not SUCCEEDED: {bad}")
def capabilities_verified(K, m, e, a, c):
    st = K.capability_status(); bad = [k for k, v in st.items() if v != "VERIFIED"]
    return R(st and not bad, f"capabilities not VERIFIED: {bad}")
def trace_report_complete(K, m, e, a, c):
    r = K.trace_report(); K.last_trace = r; return R(r["verdict"] == "COMPLETE", f"trace INCOMPLETE {r}")
def system_verification_failed(K, m, e, a, c): return R(c.get("system_outcome") == "FAIL" and c.get("failure_class") in REPAIRABLE, "no repairable system failure")
def system_evidence_current(K, m, e, a, c):
    ev = [x for x in K.evidence.values() if x["obligation_id"] == "SYSTEM" and x["current"]]
    return R(ev and all(x["outcome"] == "PASS" for x in ev), "no CURRENT PASS system evidence")
def release_deployed(K, m, e, a, c): return R(any(r["state"] == "DEPLOYED" for r in K.db["release"].values()), "no DEPLOYED release")
def release_not_deployed(K, m, e, a, c): return R(any(r["state"] in ("ROLLED_BACK", "FAILED") for r in K.db["release"].values()), "no rolled back or failed release")
def change_request_accepted(K, m, e, a, c):
    cr = K.art.get(e.get("change_request")); return R(cr and cr["type"] == "change-request" and "owner" in K.roles_of(cr["record"]["accepted_by"]), "no change request accepted by an owner")
def owner_action(K, m, e, a, c): return R(bool(c.get("session")) and "owner" in K.roles_of(c.get("actor"), ("owner",)), "only an authenticated principal holding the owner role may take this action")
def retirement_complete(K, m, e, a, c):
    """Reviewer 3 (G22): every retirement step has current, signed evidence from the project's retirement OPERATIONS task."""
    ops = {t["id"] for t in K.db["task"].values() if t["kind"] == "OPERATIONS" and t["project"] == e["id"]}
    done = {ev["obligation_id"].split(":", 1)[1] for ev in K.evidence.values() if ev["task"] in ops and ev["current"] and ev["signed"] and ev["outcome"] == "PASS" and ev["obligation_id"].startswith("retire:")}
    return R(set(K.RETIREMENT_STEPS) <= done, f"retirement records incomplete: missing {sorted(set(K.RETIREMENT_STEPS) - done)}")

# ------------------------------------------------------------------------------------------------ task
def deps_succeeded(K, m, e, a, c):
    bad = [d for d in e.get("deps", []) if K.db["task"][d]["state"] != "SUCCEEDED"]; return R(not bad, f"dependencies not SUCCEEDED: {bad}")
def task_authorized(K, m, e, a, c):
    k = e["kind"]; pj = proj(K, e); b = e.get("basis", {})
    if k == "VERIFICATION_JOB":
        return R(e.get("created_by") == "asmh-verification-controller" and b.get("kind") == "ASSURANCE_ORDER" and e.get("role") == "verifier", "AUTH-4: job not ordered by the verification controller")
    if k in PRE_SPEC:
        if b.get("kind") == "PROJECT_REQUEST": return R(pj.get("request_accepted"), "AUTH-1: request not accepted")
    if k == "OPERATIONS": return R(b.get("kind") in ("INCIDENT", "MAINTENANCE"), "AUTH-3: no incident or maintenance item")
    refs = b.get("requirement_refs", [])
    if not refs: return R(False, "AUTH-2: no requirement references")
    bad = [r for r in refs if K.db["requirement"][r]["state"] != "APPROVED" or K.db["requirement"][r].get("stale")]
    if bad: return R(False, f"AUTH-2: requirement versions not APPROVED or STALE: {bad}")
    if k in ("IMPLEMENTATION", "REPAIR"):
        crit = e.get("criteria", []); allc = {c_ for r in refs for c_ in K.db["requirement"][r]["criteria"]}
        if not crit or not set(crit) <= allc: return R(False, "AUTH-2: acceptance criteria empty or not in the referenced requirement versions")
    return R(True)
def project_allows_kind(K, m, e, a, c):
    pj = proj(K, e); return R(e["kind"] in K.sm["project"]["allowed_task_kinds"][pj["state"]], f"project {pj['state']} does not allow {e['kind']}")
def project_not_on_hold(K, m, e, a, c): return R(not proj(K, e).get("on_hold"), "project on hold")
def no_unreconciled_dependent_intent(K, m, e, a, c):
    for d in e.get("deps", []):
        for it in K.db["side_effect_intent"].values():
            if it.get("subject") == ("task", d) and it["state"] in ("EXECUTING", "UNKNOWN"): return R(False, f"INV-11: dependency {d} has unreconciled intent {it['id']}")
    return R(True)
def not_ready(K, m, e, a, c):
    for p in ("deps_succeeded", "task_authorized", "project_allows_kind", "project_not_on_hold", "no_unreconciled_dependent_intent"):
        ok, _ = PREDICATES[p](K, m, e, None, c)
        if not ok: return R(True)
    return R(False, "task is ready")
def runtime_negotiable(K, m, e, a, c):
    prof = e.get("profile") or ("research_experiment" if e.get("experiment") else {"planner": "planner", "builder": "builder", "research": "research", "verifier": "semantic_judge"}[e["role"]])
    man = e.get("middleware_manifest") or K.default_manifest(); e["negotiated_profile"] = prof
    err = S.sr22_middleware(man, K.middleware_baseline)
    if err: return R(False, "; ".join(err))
    return R(any(prof in rt["profiles"] for rt in K.env.runtimes if rt["id"] not in e.get("excluded_runtimes", [])), f"no runtime supports profile {prof}")
def write_lease_free(K, m, e, a, c):
    ws = set(e.get("write_scope", []))
    for t in K.db["task"].values():
        if t["id"] != e["id"] and t["state"] in ("LEASED", "RUNNING") and ws & set(t.get("write_scope", [])): return R(False, f"write scope held by {t['id']}")
    return R(True)
def budget_reserved(K, m, e, a, c): return R(K.budget >= e.get("budget", 1.0) + (e.get("experiment_budget", 0) or 0), "budget exhausted")
def lease_token_current(K, m, e, a, c):
    """Runtime callbacks carry the fencing token (ctx); a run transition coupled to a scheduler transition uses the token the
    run was issued (run.create_or_resume)."""
    t = e if m == "task" else K.db["task"][e["task"]]
    tok = c["token"] if "token" in c else (e.get("token") if m == "execution_run" else None)
    return R(type(tok) is int and tok == t.get("lease_token") and K.clock < t.get("lease_expires", -1), f"fencing token {tok} != {t.get('lease_token')} or lease expired")
INFRA_LIMIT = 3
def lease_expiry_within_limit(K, m, e, a, c):
    # round 5 (RV26-P25-b): restarts after an expired or never-started run are counted on their own (T05/T08 effect expiry.increment)
    return R(e.get("lease_expiries", 0) < INFRA_LIMIT and e.get("attempts", 0) < MAX_ATTEMPTS, "lease-expiry restarts exhausted (infra limit)")
def run_result_valid(K, m, e, a, c):
    t = e if m == "task" else K.db["task"][e["task"]]
    return R(c.get("result", {}).get("valid") and c.get("token") == t.get("lease_token"), "run result invalid or from a stale run")
def proposals_settled(K, m, e, a, c): return R(not e.get("pending_proposals"), "proposals pending")
def checkpoint_current(K, m, e, a, c):
    """Reviewer 3 (G09): the checkpoint is the one K.checkpoint wrote through mw.checkpoint at the task's current version and fencing token."""
    cp = e.get("checkpoint") or {}
    return R(cp.get("task_version") == e["version"] and cp.get("token") == e.get("lease_token") and cp.get("digest"), "no checkpoint written at the current task version")
def retryable_class(K, m, e, a, c): return R(c.get("failure_class") in RETRYABLE, "failure class not retryable")
def repairable_class(K, m, e, a, c): return R(c.get("failure_class") in REPAIRABLE, "failure class not repairable")
def _diag_action(K, e):
    d = K.current_failure_diagnosis(e["id"]) if hasattr(K, "current_failure_diagnosis") and e.get("id") in K.db.get("task", {}) else None
    return d["record"]["result"]["recovery_action"] if d else None
# Round 4 (RV25-P25-a, architecture bug: six of the nine recovery actions had no transition, so a task the diagnosis routed to ESCALATE, SUSPEND,
# REPLAN, RESEARCH or REDESIGN stayed in FAILED_RETRYABLE with no owner). Every recovery action of the diagnosis table now has exactly one
# transition out of FAILED_RETRYABLE: RETRY, REPAIR, DIAGNOSE, SWITCH_MODEL_OR_STRATEGY -> T14 (READY); REPLAN, RESEARCH, REDESIGN -> T16
# (INVALIDATED, planning task); ESCALATE, SUSPEND -> T15 (FAILED_TERMINAL with an escalation; T17 reopens with the owner's approval).
RETRY_ACTIONS = ("RETRY", "REPAIR", "DIAGNOSE", "SWITCH_MODEL_OR_STRATEGY")
REPLAN_ACTIONS = ("REPLAN", "RESEARCH", "REDESIGN")
ESCALATE_ACTIONS = ("ESCALATE", "SUSPEND")
def replan_class(K, m, e, a, c):
    # round 5 (RV26-P25-a): when the task has a diagnosis of its current failure, the diagnosis alone decides; the transition's failure
    # class is used only for a failure nobody diagnosed
    act = _diag_action(K, e)
    if act is not None: return R(act in REPLAN_ACTIONS, f"the current diagnosis chose {act}, not a replan")
    return R(c.get("failure_class") in REPLAN, "failure class does not need replanning")
def terminal_condition(K, m, e, a, c): return R(c.get("failure_class") in TERMINAL, "no terminal condition")
def suspended_from(K, m, e, st, c): return R(e.get("suspended_from") == st, f"suspended from {e.get('suspended_from')}")
def suspension_resolved(K, m, e, a, c):
    why = e.get("suspension")
    if why == "budget.exhausted": return R(K.budget > 0, "budget not raised")
    if why in ("approval.ask", "consultation"): return R(approval_ok(K, "ASK", ("task", e["id"])), "ASK approval not granted")
    return R(True)
def obligations_complete(K, m, e, a, c):
    os_ = K.obligation_set(e); d = S.derive_obligations(os_); e["obligations"] = {**os_, **d}
    if e["kind"] in ("IMPLEMENTATION", "REPAIR") and not os_["expected"]: return R(False, "INV-14: empty expected obligation set")
    if e["kind"] not in ("IMPLEMENTATION", "REPAIR") and not os_["expected"]: return R(True)
    return R(d["complete"], f"obligations without CURRENT evidence: {d['missing']}")
def mandatory_obligations_pass(K, m, e, a, c):
    open_v = K.trajectory_gate(e["id"]) if m == "task" and e["id"] in K.db["task"] else [v for v in e.get("trajectory_violations", []) if not approval_ok(K, "REVIEW", ("artifact", v))]
    if open_v: return R(False, f"MANDATORY trajectory constraint failed and is not reviewed: {open_v} (SR-26)")
    os_ = K.obligation_set(e)
    if not os_["expected"] and e["kind"] not in ("IMPLEMENTATION", "REPAIR"): return R(True)
    return R(S.derive_obligations(os_)["mandatory_pass"], "a mandatory obligation did not PASS")
def evidence_current_signed(K, m, e, a, c):
    ev = [x for x in K.evidence.values() if x["task"] == e["id"] and x["candidate"] == e.get("candidate")]
    if e["kind"] in ("IMPLEMENTATION", "REPAIR") and not ev: return R(False, "no evidence")
    bad = [x["id"] for x in ev if x["outcome"] == "PASS" and x["current"] and not x["signed"] and x["channel"] == "CONTROLLER_OBSERVED"]
    return R(not bad, f"unsigned evidence {bad}")
def no_unresolved_gap(K, m, e, a, c): return R(not e.get("open_gaps"), f"unresolved gaps {e.get('open_gaps')}")
def defect_cap_not_reached(K, m, e, a, c): return R(e.get("defects", 0) < DEFECT_CAP, "defect cap reached")
def attempts_remaining(K, m, e, a, c): return R(e.get("attempts", 0) < MAX_ATTEMPTS, "attempts exhausted")
def recovery_allows_retry(K, m, e, a, c):
    """Round 3 (RV24-P25-b, architecture bug: the T14 guard text says 'recovery action is RETRY, REPAIR or DIAGNOSE' but only the attempt count
    was checked, so a task the diagnosis routed to ESCALATE or REPLAN was simply retried). The task needs a diagnosis of its CURRENT failure
    whose recovery action allows another attempt."""
    d = K.current_failure_diagnosis(e["id"])
    act = d["record"]["result"]["recovery_action"] if d else None
    return R(act in RETRY_ACTIONS, f"P25: no diagnosis of the current failure allows a retry (recovery {act or 'not diagnosed'})")
def attempts_exhausted(K, m, e, a, c):
    return R(e.get("attempts", 0) >= MAX_ATTEMPTS or (m == "task" and _diag_action(K, e) in ESCALATE_ACTIONS), "attempts remain and the current diagnosis does not escalate")
def no_live_lease(K, m, e, a, c): return R(K.clock >= e.get("lease_expires", -1) or e["state"] not in ("LEASED", "RUNNING"), "live lease")
def run_cancelled(K, m, e, a, c):
    r = K.db["execution_run"].get(e.get("run")); return R(r is None or r["state"] in ("CANCELLING", "CANCELLED") or c.get("run_cancel_coupled"), "run not cancelled")
def dependency_new_version(K, m, e, a, c):
    ch = set(c.get("changed", []))
    if m == "task": return R(ch & (set(e.get("basis", {}).get("requirement_refs", [])) | set(e.get("deps", []))), "no dependency changed")
    if m in ("approval", "waiver"):
        subj = e["subject"]; gone = {r for r in ch if r in K.db["requirement"] and K.db["requirement"][r]["state"] in ("SUPERSEDED", "WITHDRAWN")}
        if gone and (subj in [("requirement", r) for r in gone] or (subj[0] == "release" and set(K.db["release"].get(subj[1], {}).get("stale_requirements", [])) & gone)):
            return R(True)
        try: return R(e["binds"] != K.digest_of(e["subject"]), "binding still current")
        except KeyError: return R(False, "unknown subject")
    if m == "gate": return R(ch, "nothing changed")
    return R(False, "n/a")
def all_runtimes_rejected(K, m, e, a, c): return R(len(e.get("excluded_runtimes", [])) >= len(K.env.runtimes), "a runtime remains")
def candidate_current(K, m, e, a, c): return R(e.get("candidate") and not e.get("candidate_stale"), "candidate superseded")

# ------------------------------------------------------------------------------------------------ run
def resume_supported(K, m, e, a, c): return R(e.get("resumable", True), "runtime cannot resume")
def resume_not_supported(K, m, e, a, c): return R(not e.get("resumable", True), "runtime can resume")

# ------------------------------------------------------------------------------------------------ gate / waiver
def _gate_items(K, e):
    g = K.gates[e["gate"]]; ev = K.db["release"][e["release"]].get("gate_evidence", {}).get(e["gate"], {})
    return g, ev
def gate_not_applicable(K, m, e, a, c): return R(not K.gates[e["gate"]].get("applicability", True) or e.get("not_applicable"), "gate applicable")
def gate_input_blocked(K, m, e, a, c): return R(e.get("input_blocked"), "inputs available")
def gate_evidence_incomplete(K, m, e, a, c):
    g, ev = _gate_items(K, e); return R(any(i["mandatory"] and i["id"] not in ev for i in g["items"]), "evidence complete")
def gate_items_pass(K, m, e, a, c):
    g, ev = _gate_items(K, e)
    mand = [i for i in g["items"] if i["mandatory"]]
    return R(all(ev.get(i["id"]) == "PASS" for i in mand), f"mandatory items not PASS: {[i['id'] for i in mand if ev.get(i['id']) != 'PASS']}")
def gate_items_fail(K, m, e, a, c):
    g, ev = _gate_items(K, e); return R(any(i["mandatory"] and ev.get(i["id"]) == "FAIL" for i in g["items"]), "no failing mandatory item")
def waivers_cover_failures(K, m, e, a, c):
    g, ev = _gate_items(K, e); fails = {i["id"] for i in g["items"] if ev.get(i["id"]) == "FAIL"}
    cov = {x for w in K.db["waiver"].values() if w["state"] == "ACTIVE" and w.get("gate") == e["gate"] for x in w["items"]}
    return R(fails <= cov, f"failures not waived: {fails - cov}")
def items_waivable(K, m, e, a, c):
    g = K.gates[e["gate"]]; bad = [i["id"] for i in g["items"] if i["id"] in e["items"] and not i.get("waivable", False)]
    return R(not bad, f"non-waivable items {bad}")

# ------------------------------------------------------------------------------------------------ approval
APPROVER_ROLES = {"SPEC": {"owner", "product"}, "DISCOVERY": {"owner"}, "TEST_REVIEW": {"qa", "owner"}, "ASK": {"owner"}, "ESCALATION": {"owner"}, "REVIEW": {"owner", "expert", "architect"},
                  "STAGING_DEPLOY": {"owner", "release_manager"}, "RELEASE": {"owner", "release_manager"}, "POLICY_CHANGE": {"security"}, "HARNESS_PROMOTION": {"owner"}, "RISK_ACCEPTANCE": {"owner"}}
def approver_authorised(K, m, e, a, c):
    roles = c.get("approver_roles", set()); kind = e["kind"] if m == "approval" else "RELEASE"
    return R(roles & APPROVER_ROLES.get(kind, {"owner"}), f"approver roles {sorted(roles)} cannot decide {kind}")
def separation_of_duties(K, m, e, a, c):
    ap = c.get("approver"); return R(ap and ap not in (e.get("requested_by"), e.get("author")) and not str(ap).startswith(("tsk_", "agent:")), "approver is the requester, the author or an agent")
def deny_authorised_or_rule(K, m, e, a, c):
    """W02 (round 6): a human deny needs an authorised session; without a session only the rule branch (a non-waivable item) applies."""
    if c.get("session"): return approver_authorised(K, m, e, a, c)
    return R(not items_waivable(K, m, e, a, c)[0], "no authorised human deny and every item is waivable")
def abandon_authorised_or_refused(K, m, e, a, c):
    """L16 (round 6): a human abandon needs an owner or release-manager session; without a session only a recorded verification refusal applies."""
    if c.get("session"): return R({"owner", "release_manager"} & set(c.get("approver_roles") or ()), f"roles {sorted(c.get('approver_roles') or ())} may not abandon a release")
    return R(e.get("verify_refused"), "no recorded verification refusal and no authorised abandon")
def binds_digest_current(K, m, e, a, c):
    try: return R(e["binds"] == K.digest_of(e["subject"]), "approval binds a superseded digest")
    except KeyError: return R(False, "subject missing")

# ------------------------------------------------------------------------------------------------ requirement
def criteria_linted(K, m, e, a, c): return R(e.get("criteria") and not e.get("lint_errors"), "criteria missing or lint errors")
def no_blocking_ambiguity(K, m, e, a, c): return R(not e.get("blocking_ambiguity"), "blocking ambiguity open")
def parent_approved_current(K, m, e, a, c):
    df = e.get("derived_from"); p = K.db["requirement"].get(df["parent"]) if df else None
    return R(p and p["state"] == "APPROVED" and p["version"] == df["parent_version"], "parent not APPROVED at the derived version")
def derivation_within_parent_scope(K, m, e, a, c):
    df = e.get("derived_from") or {}; return R(df.get("adds_behaviour") is False, "derived requirement adds behaviour: needs Q01 and SPEC approval")

# ------------------------------------------------------------------------------------------------ side-effect intent
def _intent_release(K, e):
    s = e.get("subject"); return K.db["release"][s[1]] if s and s[0] == "release" else None
def policy_allow_current(K, m, e, a, c): return R((e["kind"], e["target"]) not in K.policy_deny and e["kind"] not in K.policy_deny, f"policy denies {e['kind']} on {e['target']}")
def fencing_current(K, m, e, a, c):
    rel = _intent_release(K, e)
    if rel is None: return R(True)
    expected = {"DEPLOY_STAGING": {"DEPLOYING_STAGING"}, "DEPLOY_CANARY": {"CANARY"}, "DEPLOY_FULL": {"PROMOTING"}, "ROLLBACK": {"ROLLING_BACK"}}[e["kind"]]
    return R(rel["state"] in expected and K.digest_of(("release", rel["id"])) == e["params_digest"], f"release is {rel['state']} or its manifest changed")
def no_conflicting_intent(K, m, e, a, c):
    other = [x for x in K.db["side_effect_intent"].values() if x["id"] != e["id"] and x["target"] == e["target"] and x["state"] == "EXECUTING"]
    return R(not other, f"intent {other[0]['id'] if other else ''} executing on the same target")
def _merge_authorisation_current(K, e):
    """Draft.4 (audit H08): just before the MERGE call the executor re-reads the binding: candidate task still SUCCEEDED with the same
    candidate, the bound evidence still current and PASS, the target branch still at the bound revision, and the policy version unchanged."""
    b = e.get("merge_binding")
    if not b: return R(False, "MERGE intent without a controller merge authorisation (a builder cannot authorise its own merge)")
    t = K.db["task"].get(b["task"]) or {}
    evs = [K.evidence.get(x) for x in b["evidence"]]
    ok = (t.get("state") == "SUCCEEDED" and t.get("candidate") == b["commit"] and all(v and v["current"] and v["outcome"] == "PASS" for v in evs)
          and S.digest(evs) == b["evidence_digest"] and K.env.branches.get(b["target_branch"]) == b["target_revision"] and K.policy_version == b["policy_version"]
          and S.digest(b) == e["params_digest"])
    if ok and t and K.trajectory_gate(t["id"]): ok = False      # review round 8 (RV8-H08-a): a later MANDATORY trajectory FAIL blocks the merge
    if ok:      # draft.5 (J03): the bound integration verification of the exact tree is still the current one and still PASS
        iv = K.art.get((b.get("integration") or {}).get("artifact_id"))
        mr = (e.get("subject") or (None, None))[1]
        cur = K.current_integration(mr) if mr in K.art else None
        ok = bool(iv and cur and cur["id"] == iv["id"] and iv["digest"] == b["integration"]["digest"] and iv["status"] == "PASS" and iv["record"]["tree"] == b.get("tree"))
    # review round 12 (RV12-APV-d): the bound product validation of the tree is still current and PASS. Round 3 (RV24-K04-e): whether one is
    # needed is decided by the same predicate the authoriser used (merge_needs_product_validation), recomputed now, not by "any manifest exists"
    if ok and (b.get("product_validation") or K.merge_needs_product_validation(b["task"])):
        pb = b.get("product_validation") or {}
        cur = K.current_product_validation(b.get("tree"), "MERGE_CANDIDATE")
        ok = bool(pb and cur and cur["id"] == pb["artifact_id"] and cur["digest"] == pb["digest"] and K.product_validation_ok(b.get("tree"), "MERGE_CANDIDATE"))
    if ok and t:      # reviewer round 7 (RV7-H08-b): the CURRENT obligation set (e.g. a mandatory obligation added after authorisation) must still be met
        d = S.derive_obligations(K.obligation_set(t)); ok = bool(d["complete"] and d["mandatory_pass"])
    if ok:      # round 4 (RV25-P13-b): the executor re-evaluates the COMPLETE merge decision (constraints, dependencies, ...) on the bound tree
        mr = (e.get("subject") or (None, None))[1]
        if mr in K.art:
            E_, x_ = K.merge_decision(mr)
            ok = not E_ and x_["iv"] is not None and x_["iv"]["record"]["tree"] == b.get("tree")
    return R(ok, "merge authorisation no longer current (candidate, evidence, obligations, target revision or policy changed)")
def intent_authorization_current(K, m, e, a, c):
    if e["kind"] == "MERGE": return _merge_authorisation_current(K, e)
    rel = _intent_release(K, e)
    if rel is None: return R(True)
    if e["kind"] == "ROLLBACK": return R(True)    # ROLLBACK is always authorised (safety action); what it restores is reviewed by C16 (round 7)
    if rel.get("stale_requirements"): return R(False, f"release scope requirements changed: {rel['stale_requirements']}")
    # round 7 (RV28-DEP-a/b, architecture bug: the release decision ran at L05/L10/L11 but not when the executor performs the deploy, so a
    # dependency flagged or an incident opened in between was deployed anyway): the executor re-runs the same release decision at I01
    if e["kind"] == "DEPLOY_STAGING":
        ok = staging_authorization_current(K, "release", rel, None, c)
        if not ok[0]: return ok
        _, E = K.release_tree_decision("STAGING", rid=rel["id"]); return R(not E, "; ".join(E))
    if e["kind"] in ("DEPLOY_CANARY", "DEPLOY_FULL"):
        if not approval_ok(K, "RELEASE", ("release", rel["id"])): return R(False, "RELEASE approval no longer current")
        _, E = K.release_tree_decision("PRODUCTION", rid=rel["id"]); return R(not E, "; ".join(E))
    return R(True)
def _settled(K, e):
    op = K.ops[e["kind"]]; return K.clock - e.get("created", 0) >= op["settle_seconds"]
def confirmed_absent(K, m, e, a, c):
    op = K.ops[e["kind"]]
    return R(op["idempotency"] in ("NATIVE", "KEY_LOOKUP") and e.get("observation") == "ABSENT" and _settled(K, e), "absence not confirmable (no lookup, not settled or not observed ABSENT)")
def _receipt_ok(K, e, who):
    r = e.get("receipt") or {}; body = {k: v for k, v in r.items() if k != "digest"}
    return r.get("by") == who and r.get("intent") == e["id"] and r.get("digest") in K._receipts and S.digest(body) == r["digest"]
def executor_response_recorded(K, m, e, a, c):
    """Reviewer 3 AT3-02: I02 needs the executor's receipt for this intent's external call."""
    return R(_receipt_ok(K, e, "executor"), "no executor receipt for the external call")
def observed_present(K, m, e, a, c):
    """Reviewer 3 AT3-02: I04 needs the reconciler's receipt that observed the effect PRESENT."""
    return R(_receipt_ok(K, e, "reconciler") and e["receipt"]["value"] == "PRESENT" and e.get("observation") == "PRESENT", "reconciler did not observe the effect PRESENT")
def new_version_approved(K, m, e, a, c):
    """Reviewer 3: Q04 needs an APPROVED requirement that supersedes this one."""
    return R(any(r.get("supersedes") == e["id"] and r["state"] == "APPROVED" for r in K.db["requirement"].values()), "no APPROVED requirement supersedes this version")
def observed_different(K, m, e, a, c): return R(e.get("observation") == "DIFFERENT", "observation not DIFFERENT")
def reconcile_indeterminate(K, m, e, a, c): return R(e.get("observation") == "INDETERMINATE", "observation determinate")

# ------------------------------------------------------------------------------------------------ release
def build_provenance_present(K, m, e, a, c): return R(e.get("manifest", {}).get("provenance"), "no build provenance")
def gates_pass(K, m, e, which, c):
    need = [g for g in K.gates.values() if (which == "ALL" or g["stage"] == "PRE_STAGING")]
    gs = {g["gate"]: g for g in K.db["gate"].values() if g["release"] == e["id"]}
    bad = [g["id"] for g in need if gs.get(g["id"], {}).get("state") not in ("PASS", "WAIVED", "NOT_APPLICABLE")]
    return R(not bad, f"gates not passing: {bad}")
def deploy_verify(K, m, e, env, c):
    man = e.get("manifest", {}); return R(man.get("signed") and man.get("provenance") and env not in e.get("verify_refused", []), f"artifact signature or provenance verification failed for {env}")
def staging_authorization_current(K, m, e, a, c):
    return R(approval_ok(K, "STAGING_DEPLOY", ("release", e["id"])) or ("STAGING_ALLOW", str(proj(K, e).get("risk_class") or "CRITICAL").lower()) in K.policy_allow(), "no current staging authorisation")
def release_authorization_stale(K, m, e, a, c):
    st = e["state"]
    if st == "PRE_STAGING_CHECKS": return R(not gates_pass(K, m, e, "PRE_STAGING", c)[0], "gates still pass")
    if st == "STAGING_AUTHORIZED": return R(not staging_authorization_current(K, m, e, a, c)[0] or not gates_pass(K, m, e, "PRE_STAGING", c)[0], "staging authorisation current")
    if st in ("STAGING_VERIFIED", "READY_FOR_PRODUCTION_APPROVAL"): return R(not staging_evidence_current(K, m, e, a, c)[0] or not gates_pass(K, m, e, "PRE_STAGING", c)[0], "evidence current")
    if st == "PRODUCTION_APPROVED": return R(not approval_ok(K, "RELEASE", ("release", e["id"])) or not gates_pass(K, m, e, "ALL", c)[0], "release approval current")
    return R(False, "n/a")
def release_requirements_current(K, m, e, a, c):
    """Draft.3 (reviewer CX-3): no requirement in the release scope was superseded or withdrawn after authorisation."""
    return R(not e.get("stale_requirements"), f"release scope requirements changed: {e.get('stale_requirements')}")
def release_digests_unchanged(K, m, e, a, c):
    """Draft.3 reviewer 2 (A6): the digest frozen at L03 (effect release.freeze_digest) must exist and equal the current manifest digest."""
    return R(e.get("frozen_digest") and S.digest(e["manifest"]) == e["frozen_digest"] and not e.get("manifest_changed"), "release artifacts changed after authorisation (or no authorised digest)")
def intent_confirmed(K, m, e, kind, c):
    """CONFIRMED, or RECONCILED by a human resolution that observed the effect PRESENT. A RECONCILED intent whose effect is ABSENT is not a deploy (reviewer 2, A2)."""
    its = K.release_intent(e["id"], kind)
    return R(any(x["state"] == "CONFIRMED" or x["state"] == "RECONCILED" and (x.get("resolution") or {}).get("observed") == "PRESENT" for x in its), f"no CONFIRMED {kind} intent")
def mismatch_resolution_recorded(K, m, e, a, c):
    r = e.get("resolution") or {}
    return R(r.get("observed") in ("PRESENT", "ABSENT") and r.get("observation_ref") and r.get("by") and K.roles_of(r["by"]), "no resolution with an observed external state by a registered human")
def staging_evidence_current(K, m, e, a, c): return R(e.get("staging_evidence") == "PASS", "no current level 5 staging evidence")
def runtime_manifest_current(K, m, e, a, c):
    """FR-VR-36 (draft.5): a release candidate is created only when an ACTIVE application runtime manifest, bound to the current
    requirements, covers every mandatory criterion with a mandatory verification obligation (a journey or, since draft.6, a check)."""
    ma = K.active_runtime_manifest()
    obl = [] if ma is None else list(ma["record"]["manifest"]["journeys"]) + list(ma["record"]["manifest"].get("checks") or [])     # draft.6 (K07): journeys or checks
    miss = [] if ma is None else [x for x in K._mandatory_criteria() if x not in {c_ for j in obl if j.get("mandatory", True) for c_ in j.get("criteria", [])}]
    return R(ma is not None and not miss, "no current application runtime manifest covering every mandatory criterion" + (f" (uncovered {miss})" if miss else ""))
def product_validation_pass(K, m, e, stage, c):
    """FR-VR-37/38 (draft.5): CURRENT PASS product validation session of this stage for the release's exact artifacts, and no OPEN mandatory
    defect ticket. Missing, failed or unverifiable evidence is False; a passing test suite does not change it."""
    ok = K.product_validation_ok(K.release_subject(e["id"]), stage); od = K.open_mandatory_defects(K.release_subject(e["id"]))
    return R(ok and not od, f"product validation {stage} not PASS for the release artifacts" + (f"; open mandatory defects {od}" if od else ""))
def product_evidence_current(K, m, e, a, c):
    """Review round 14 (RV14-APV-a): product evidence is re-derived at EVERY later release step (L08 to L14), never taken from a gate snapshot:
    CURRENT PASS RELEASE_CANDIDATE and STAGING sessions for the release artifacts (bound to the active manifest and current requirements),
    the latest session of EVERY stage run on these artifacts is PASS, and no OPEN mandatory defect ticket on them."""
    subj = K.release_subject(e["id"]); bad = []
    for st in ("RELEASE_CANDIDATE", "STAGING"):
        if not K.product_validation_ok(subj, st): bad.append(f"{st} product validation not CURRENT PASS")
    last = CUR.product_sessions_by_stage(K, subj)
    bad += [f"latest {st} session is {x['status']}" for st, x in sorted(last.items()) if x["status"] != "PASS"]
    od = K.open_mandatory_defects(subj)
    if od: bad.append(f"open mandatory defects {od}")
    return R(not bad, "; ".join(bad) or "product evidence current")
def health_ok(K, m, e, a, c): return R(K.env.health, "health breach")
def release_admissible(K, m, e, stage, c):
    """Round 5 (RV26-P17-g, INT-b, INT-c): the release decision of composition re-run at the deploy step: no unsettled release-branch merge,
    no unresolved MISMATCH, every imported dependency admitted now, and for PRODUCTION no open incident that suspends releases."""
    _, E = K.release_tree_decision(stage, rid=e["id"]); return R(not E, "; ".join(E))
def incident_requires_rollback(K, m, e, a, c):
    return R(any(x.get("release") == e["id"] and x.get("required_action") == "ROLLBACK" for x in K.open_incidents()), "no open incident requires a rollback of this release")


PREDICATES = {k: v for k, v in dict(globals()).items() if callable(v) and not k.startswith("_") and k not in ("R", "proj", "approval_ok", "subject_for")}
