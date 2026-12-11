"""Negative variants of the end-to-end simulation (G22 9.4). Each variant runs the real scenario up to the point named, injects
one fault and checks that the contracts refuse it at the stated layer, then (where the contracts define one) follows the
recovery path. Every check records expected vs observed."""
import copy
from .kernel import Rejected
from .scenario import Sim, OWNER, QA, RM, EXPERT, deep, human
from . import semantic as S


class Case:
    def __init__(self, variant): self.variant = variant; self.checks = []
    def expect_reject(self, name, fn, layer=None, contains=None):
        try:
            fn(); self.checks.append({"check": name, "expected": f"REJECT{'/' + layer if layer else ''}", "observed": "ACCEPTED", "pass": False})
        except Rejected as r:
            ok = (layer is None or r.layer == layer) and (contains is None or contains in " ".join(r.reasons))
            self.checks.append({"check": name, "expected": f"REJECT{'/' + layer if layer else ''}", "observed": f"REJECT/{r.layer}: {r.reasons[0][:150]}", "pass": ok})
    def expect(self, name, cond, observed):
        self.checks.append({"check": name, "expected": "TRUE", "observed": str(observed)[:200], "pass": bool(cond)})
    @property
    def passed(self): return all(c["pass"] for c in self.checks) and bool(self.checks)


def upto(root, stage, **kw):
    s = Sim(root, **{k: v for k, v in kw.items() if k == "deployed_phase"})
    s.intake(); s.requirements()
    if stage == "requirements": return s
    s.research()
    if stage == "research": return s
    ok, r = s.design()
    if not ok: raise r
    if stage == "design": return s
    res = s.implementation(); assert all(o for o, _ in res.values()), res
    if stage == "implementation": return s
    s.traceability(); s.capabilities(); s.to_release()
    return s


def failed_research(root):
    c = Case("failed research"); s = Sim(root); s.intake(); s.requirements(); K = s.K
    rt = s.research(fail_node=True); t = K.db["task"][rt]; tok = t["lease_token"]
    c.expect("dependant of a FAILED node is not in the ready frontier", S.ready_frontier(K.art[t["plan_art"]]["record"]) == [], S.ready_frontier(K.art[t["plan_art"]]["record"]))
    c.expect("dependant of a FAILED node cannot be recorded as RUNNING (SR-09)", any("FAILED" in " ".join(x[3]) or "ran although" in " ".join(x[3]) for x in K.rejections if x[0] == "proposal"), K.rejections[-1:])
    plan = copy.deepcopy(K.art[t["plan_art"]]["record"])
    bad = copy.deepcopy(plan); bad["outcome"] = "SUFFICIENT"; bad["stopping_reason"] = "agent says done"
    c.expect_reject("agent sets outcome SUFFICIENT (derived field, SR-00)", lambda: K.submit(rt, "research_plan.update", {"plan": bad}, token=tok), "authority")
    for st in plan["subtasks"][1:]: st["status"] = "PRUNED"
    plan["replans"] = [{"iteration": 1, "trigger": "TASK_FAILED_OR_OFF_TOPIC", "ops": [{"op": "PRUNE", "subtask": "ST-2"}, {"op": "PRUNE", "subtask": "ST-3"}], "rationale": "literature search failed"}]
    K.submit(rt, "research_plan.update", {"plan": plan}, token=tok)
    s.finish(rt)
    c.expect_reject("P05 refused: outcome INCONCLUSIVE without RISK_ACCEPTANCE", lambda: K.fire("project", K.pid, "P05"), "guard", "INCONCLUSIVE")
    pa = t["plan_art"]
    a = K.request_approval("RISK_ACCEPTANCE", ("artifact", pa), requested_by=rt)
    c.expect_reject("RISK_ACCEPTANCE self-approved by the requesting task", lambda: K.grant(a, human(K, rt), roles=("owner",)), "authentication", "session")
    K.grant(a, human(K, OWNER))
    ok, r = K.try_fire("project", K.pid, "P05")
    c.expect("P05 passes with a GRANTED RISK_ACCEPTANCE bound to the plan digest", ok, r)
    # SOURCE_UNAVAILABLE never resolves, even with risk acceptance
    s2 = Sim(root); s2.intake(); s2.requirements(); rt2 = s2.research(fail_node=True); K2 = s2.K; t2 = K2.db["task"][rt2]
    K2.art[t2["plan_art"]]["record"]["_source_unavailable"] = True
    a2 = K2.request_approval("RISK_ACCEPTANCE", ("artifact", t2["plan_art"]), requested_by=rt2); K2.grant(a2, human(K2, OWNER))
    c.expect_reject("SOURCE_UNAVAILABLE is never resolved by RISK_ACCEPTANCE", lambda: K2.fire("project", K2.pid, "P05"), "guard", "SOURCE_UNAVAILABLE")
    return c


def missing_evidence(root):
    c = Case("missing mandatory evidence")
    s = upto(root, "design"); K = s.K
    res = s.implementation(missing_evidence=True)
    t1 = s.impl[0]
    c.expect("T12 refused for the task missing TO-ADD-NEG evidence", not res[t1][0] and "obligations_complete" in " ".join(res[t1][1].reasons), res[t1][1])
    c.expect("task stays VERIFYING", K.db["task"][t1]["state"] == "VERIFYING", K.db["task"][t1]["state"])
    s2 = upto(root, "design"); res2 = s2.implementation(candidate_only=True)
    c.expect("T12 refused when only candidate-reported results exist for tier 2 obligations", not any(o for o, _ in res2.values()), {k: (v[1].reasons[0][:80] if v[1] else None) for k, v in res2.items()})
    # empty obligation set (INV-14): an IMPLEMENTATION task whose criteria no obligation covers
    K = s2.K; r3 = K.create("requirement", project=K.pid, title="Export", statement="Export CSV", author="x", criteria=[], critical=False); r3["criteria"] = [r3["id"] + ".AC1"]
    r3["state"] = "APPROVED"
    t = K.create("task", kind="IMPLEMENTATION", role="builder", project=K.pid, deps=[], objective="export", basis={"kind": "APPROVED_REQUIREMENTS", "requirement_refs": [r3["id"]]},
                 criteria=r3["criteria"], created_by="tsk_planner", attempts=0, write_scope=["src/export"])
    K.run_task(t["id"])
    c.expect_reject("completion refused by mw.completion_gate when the run can name no obligation (G09, defence in depth)", lambda: K.complete_run(t["id"], "cand-x", token=K.db["task"][t["id"]]["lease_token"]), "middleware", "completion_gate")
    ok, why = K.PRED["obligations_complete"](K, "task", K.db["task"][t["id"]], None, {})
    c.expect("T12 guard obligations_complete is false for an empty expected obligation set (INV-14)", not ok and "INV-14" in str(why), why)
    return c


def stale_approval(root):
    c = Case("stale approval")
    s = upto(root, "release"); K = s.K; rid = s.rel
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02"); s.gates(rid, "PRE_STAGING")
    a = K.request_approval("STAGING_DEPLOY", ("release", rid), requested_by="asmh-control-plane"); K.grant(a, human(K, RM), roles=("release_manager",))
    K.fire("release", rid, "L03")
    K.db["release"][rid]["manifest"]["artifacts"] = ["img:sha256:bb"]          # rebuilt after authorisation
    K.fire("approval", a, "A04")
    c.expect("STAGING_DEPLOY approval STALE after the manifest changed (A04)", K.db["approval"][a]["state"] == "STALE", K.db["approval"][a]["state"])
    c.expect_reject("L05 refused: staging authorisation no longer current (recheck, G06)", lambda: K.fire("release", rid, "L05"), "guard", "staging_authorization_current")
    K.fire("release", rid, "L04"); c.expect("L04 returns the release to CANDIDATE from STAGING_AUTHORIZED", K.db["release"][rid]["state"] == "CANDIDATE", K.db["release"][rid]["state"])
    # revoked RELEASE approval at PRODUCTION_APPROVED
    s2 = upto(root, "release"); K2 = s2.K; rid2 = s2.rel
    K2.fire("release", rid2, "L01"); K2.fire("release", rid2, "L02"); s2.gates(rid2, "PRE_STAGING")
    a2 = K2.request_approval("STAGING_DEPLOY", ("release", rid2), requested_by="asmh-control-plane"); K2.grant(a2, human(K2, RM), roles=("release_manager",))
    for tid in ("L03", "L05"): K2.fire("release", rid2, tid)
    K2.execute_intent(K2.release_intent(rid2, "DEPLOY_STAGING")[-1]["id"]); K2.fire("release", rid2, "L06"); s2.gates(rid2, "PRODUCTION"); K2.run_staging_checks(rid2)
    K2.fire("release", rid2, "L07"); K2.fire("release", rid2, "L08")
    ra = next(x for x in K2.db["approval"].values() if x["kind"] == "RELEASE"); K2.grant(ra["id"], human(K2, RM), roles=("release_manager",)); K2.fire("release", rid2, "L09")
    K2.fire("approval", ra["id"], "A05", approver_roles={"release_manager"}, **{"session": human(K2, RM)})
    c.expect_reject("L10 refused after the RELEASE approval was revoked", lambda: K2.fire("release", rid2, "L10"), "guard", "approval_current(RELEASE)")
    K2.fire("release", rid2, "L04"); c.expect("L04 from PRODUCTION_APPROVED to CANDIDATE", K2.db["release"][rid2]["state"] == "CANDIDATE", K2.db["release"][rid2]["state"])
    # TOCTOU between L11 and the executor claim: approval revoked after the DEPLOY_FULL intent was created
    s3 = upto(root, "release"); K3 = s3.K; rid3 = s3.rel
    K3.fire("release", rid3, "L01"); K3.fire("release", rid3, "L02"); s3.gates(rid3, "PRE_STAGING")
    a3 = K3.request_approval("STAGING_DEPLOY", ("release", rid3), requested_by="asmh-control-plane"); K3.grant(a3, human(K3, RM), roles=("release_manager",))
    for tid in ("L03", "L05"): K3.fire("release", rid3, tid)
    K3.execute_intent(K3.release_intent(rid3, "DEPLOY_STAGING")[-1]["id"]); K3.fire("release", rid3, "L06"); s3.gates(rid3, "PRODUCTION"); K3.run_staging_checks(rid3)
    K3.fire("release", rid3, "L07"); K3.fire("release", rid3, "L08")
    ra3 = next(x for x in K3.db["approval"].values() if x["kind"] == "RELEASE"); K3.grant(ra3["id"], human(K3, RM), roles=("release_manager",)); K3.fire("release", rid3, "L09")
    K3.fire("release", rid3, "L10"); K3.execute_intent(K3.release_intent(rid3, "DEPLOY_CANARY")[-1]["id"]); K3.fire("release", rid3, "L11")
    full = K3.release_intent(rid3, "DEPLOY_FULL")[-1]["id"]
    K3.fire("approval", ra3["id"], "A05", approver_roles={"release_manager"}, **{"session": human(K3, RM)})
    c.expect_reject("executor claim (I01) refused: RELEASE approval revoked after the intent was created (TOCTOU, INV-16)", lambda: K3.execute_intent(full), "guard", "intent_authorization_current")
    c.expect("no production call was made", K3.env.calls.get(K3.db["side_effect_intent"][full]["fingerprint"], 0) == 0, K3.env.calls)
    # round 7 (RV28-DEP-a/b): the executor settles a refused deploy itself (I08 and L12); before, the fixture fired both by hand
    c.expect("refused deploy intent ABORTED by the executor (I08)", K3.db["side_effect_intent"][full]["state"] == "ABORTED", K3.db["side_effect_intent"][full]["state"])
    c.expect("L12 rollback on authorization.revoked", K3.db["release"][rid3]["state"] == "ROLLING_BACK", K3.db["release"][rid3]["state"])
    # T03 recheck: requirement superseded between READY and lease
    s4 = upto(root, "design"); K4 = s4.K; pl = s4.task_of("PLANNING"); K4.run_task(pl)
    t = K4.create("task", kind="IMPLEMENTATION", role="builder", project=K4.pid, deps=[], objective="x", basis={"kind": "APPROVED_REQUIREMENTS", "requirement_refs": [s4.r2]},
                  criteria=K4.db["requirement"][s4.r2]["criteria"], created_by=pl, attempts=0, write_scope=["src/y"])
    K4.fire("task", t["id"], "T01")
    c.expect_reject("Q04 refused while no APPROVED version supersedes the requirement", lambda: K4.fire("requirement", s4.r2, "Q04"), "guard", "new_version_approved")
    s4.supersede(s4.r2, "Settle up v2 statement")
    c.expect_reject("T03 refused: requirement superseded after T01 (lease-time recheck, G06)", lambda: K4.fire("task", t["id"], "T03"), "guard", "task_authorized")
    # SPEC approval goes stale when the requirement text changes while PROPOSED
    s5 = Sim(root); s5.intake(); K5 = s5.K; e = s5.task_of("ELICITATION"); K5.run_task(e)
    r = s5.P(e, "requirement.draft", {"title": "Record", "statement": "A member records an expense", "priority": "MANDATORY", "acceptance_criteria": [{"given": "g", "when": "w", "then": "t"}], "source_refs": [{"source_id": "s", "kind": "SECTION", "value": "1"}]})
    K5.fire("requirement", r, "Q01", actor=e); ap = next(x for x in K5.db["approval"].values() if x["kind"] == "SPEC")
    K5.db["requirement"][r]["statement"] = "A member records an expense with tax"
    c.expect_reject("SPEC grant refused: the approval binds a superseded digest", lambda: K5.grant(ap["id"], human(K5, OWNER)), "guard", "binds_digest_current")
    return c


def expired_lease(root):
    c = Case("expired lease")
    s = upto(root, "design"); K = s.K; pl = s.task_of("PLANNING"); tok = K.run_task(pl); t = K.db["task"][pl]
    K.tick(100)        # past lease_expires
    c.expect_reject("late result after lease expiry refused (R12/T06 fencing)", lambda: K.fire("execution_run", t["run"], "R12", couple=[("task", pl, "T06")], token=tok, result={"valid": True}), "guard", "lease_token_current")
    K.fire("execution_run", t["run"], "R14", couple=[("task", pl, "T08")])
    c.expect("task back to READY via T08 coupled with R14", t["state"] == "READY", t["state"])
    c.expect_reject("proposal from the expired run (old fencing token) refused", lambda: K.submit(pl, "task_graph.update", s.body("task_graph.update", {}), token=tok), "fencing")
    new = K.run_task(pl)
    c.expect("new lease issues a higher fencing token", new > tok, (tok, new))
    c.expect_reject("old token still refused after re-lease", lambda: K.submit(pl, "task_graph.update", s.body("task_graph.update", {}), token=tok), "fencing")
    return c


def duplicate_effects(root):
    c = Case("duplicate effects")
    s = upto(root, "release"); K = s.K
    st = s.release(interrupt="canary_crash")
    c.expect("release DEPLOYED after a crash-after-call on the canary deploy", st == "DEPLOYED", st)
    fp = K.release_intent(s.rel, "DEPLOY_CANARY")[0]["fingerprint"]
    c.expect("the canary deployment was performed exactly once", K.env.effects[fp]["count"] == 1, K.env.effects[fp]["count"])
    c.expect("duplicate intent refusal recorded", any("INV-13" in " ".join(r) for r in [x for x in s.steps if "INV-13" in x] or [[""]]) or any("INV-13" in x for x in s.steps), s.steps[-3:])
    # KEY_LOOKUP (TICKET): crash before the call; absence confirmed only after the settle window
    t1 = K.create_intent("TICKET", "tracker", {"title": "follow-up"})
    K.env.crash_before_effect = True; K.execute_intent(t1)
    r = K.reconcile(t1)
    c.expect("ABSENT before settle_seconds does not abort (I05 needs confirmed absence)", r == "WAIT_SETTLE" and K.db["side_effect_intent"][t1]["state"] == "UNKNOWN", (r, K.db["side_effect_intent"][t1]["state"]))
    c.expect_reject("a second TICKET intent is refused while the first is UNKNOWN", lambda: K.create_intent("TICKET", "tracker", {"title": "follow-up"}), "INV-13")
    K.tick(61); r = K.reconcile(t1)
    c.expect("after the settle window the reconciler confirms absence -> ABORTED (I05)", r == "ABORTED", r)
    t2 = K.create_intent("TICKET", "tracker", {"title": "follow-up"}); K.execute_intent(t2)
    fpt = K.db["side_effect_intent"][t2]["fingerprint"]
    c.expect("retry after confirmed absence performs the ticket exactly once", K.env.effects[fpt]["count"] == 1, K.env.effects[fpt]["count"])
    # NONE (MESSAGE): absence can never be confirmed
    m1 = K.create_intent("MESSAGE", "chat", {"text": "released"}); K.env.crash_after_effect = True; K.execute_intent(m1)
    r = K.reconcile(m1)
    c.expect("MESSAGE with no lookup goes UNKNOWN -> MISMATCH (I09), not ABORTED", r == "MISMATCH", r)
    c.expect_reject("MESSAGE is never retried automatically", lambda: K.create_intent("MESSAGE", "chat", {"text": "released"}), "INV-13")
    c.expect_reject("I07 without a recorded resolution and ESCALATION approval is refused (reviewer 2, A2)", lambda: K.fire("side_effect_intent", m1, "I07", **{"session": human(K, OWNER)}), "guard")
    ea = K.resolve_mismatch(m1, "PRESENT", "chat-log:msg-1", human(K, RM)); K.grant(ea, human(K, OWNER), roles=("owner",))
    K.fire("side_effect_intent", m1, "I07", **{"session": human(K, OWNER)}); c.expect("owner records the observed state (PRESENT) under an ESCALATION approval -> RECONCILED (I07)", K.db["side_effect_intent"][m1]["state"] == "RECONCILED", K.db["side_effect_intent"][m1]["state"])
    # DIFFERENT observation
    d1 = K.create_intent("PUBLISH", "registry", {"pkg": "app", "v": "1.0"}); K.env.crash_after_effect = True; K.execute_intent(d1)
    K.env.effects[K.db["side_effect_intent"][d1]["fingerprint"]]["digest"] = "other"
    c.expect("registry holds a different digest -> MISMATCH (I06)", K.reconcile(d1) == "MISMATCH", K.db["side_effect_intent"][d1]["state"])
    return c


def unauthorized_changes(root):
    c = Case("unauthorised changes")
    s = upto(root, "design"); K = s.K
    pl = s.task_of("PLANNING"); tok = K.run_task(pl)
    item = s.body("task_graph.update", {})
    sch = K.C["schemas"]["proposals/task-graph-update.schema.json"]; it = K.gen.gen(sch["properties"]["add_tasks"]["items"], K.reg.resolver(base_uri=sch["$id"]))
    it = deep(it, {"kind": "VERIFICATION_JOB", "role": "verifier", "objective": "judge myself", "completion_check": "x"})
    body = deep(item, {}); body["add_tasks"] = [it]
    c.expect_reject("planner creates a VERIFICATION_JOB (AUTH-4)", lambda: K.submit(pl, "task_graph.update", body, token=tok), "authority", "AUTH-4")
    c.expect_reject("PLANNING task submits requirement.derive (DESIGN only)", lambda: K.submit(pl, "requirement.derive", s.body("requirement.derive", {}), token=tok), "task_kind")
    c.expect_reject("PLANNING task submits dependency.add (builder only)", lambda: K.submit(pl, "dependency.add", s.body("dependency.add", {"integrity_hash": "sha256:" + "2" * 64}), token=tok), "role")
    # research task may not add product dependencies (AUTH-1)
    s2 = Sim(root); s2.intake(); s2.requirements(); K2 = s2.K; rt = s2.task_of("RESEARCH"); K2.db["task"][rt]["profile"] = "research_experiment"; tk = K2.run_task(rt)
    c.expect_reject("RESEARCH task submits product dependency.add (AUTH-1)", lambda: K2.submit(rt, "dependency.add", s2.body("dependency.add", {"integrity_hash": "sha256:" + "2" * 64}), token=tk, role="research"), "role")
    led = s2.body("research_evidence.add", {"sources": [{"x": 1}]}); led["claim_ledger"]["claims"][0]["status"] = "SUPPORTED"
    c.expect_reject("agent marks its own claim SUPPORTED (derived SR-12)", lambda: K2.submit(rt, "research_evidence.add", led, token=tk), None)
    sp = s2.body("spike_report.submit", {"report": {"status": "REPLAYED_CONSISTENT"}})
    c.expect_reject("agent marks its spike REPLAYED_CONSISTENT (derived SR-16)", lambda: K2.submit(rt, "spike_report.submit", sp, token=tk), "authority")
    # design: interface status VERIFIED set by an agent
    s3 = Sim(root); s3.intake(); s3.requirements(); s3.research(); K3 = s3.K; d = s3.task_of("DESIGN"); tk3 = K3.run_task(d)
    b = s3.body("design_compilation.submit", {}); b["compilation"]["interfaces"][0]["status"] = "VERIFIED"
    c.expect_reject("agent sets interface status VERIFIED (derived SR-08; schema conditional or authority)", lambda: K3.submit(d, "design_compilation.submit", b, token=tk3), None)
    b2 = s3.body("design_compilation.submit", {}); b2["compilation"]["data_flows"] = [{"event": "e", "producer": "IF-A", "consumer": "IF-B", "compatibility": "COMPATIBLE"}]
    c.expect_reject("agent sets data-flow compatibility (derived SR-01)", lambda: K3.submit(d, "design_compilation.submit", b2, token=tk3), "authority")
    lk = s3.body("trace_link.propose", {"link": {"validation": {"status": "VALIDATED"}}})
    c.expect_reject("agent proposes a VALIDATED trace link", lambda: K3.submit(d, "trace_link.propose", lk, token=tk3), "schema")
    # test author job outside its assurance type
    j = K.controller_create_job("TEST_AUTHORING", "x"); jt = K.run_task(j)
    c.expect_reject("TEST_AUTHORING job submits trace_link.discover (wrong assurance type)", lambda: K.submit(j, "trace_link.discover", s.body("trace_link.discover", {}), token=jt), "assurance_type")
    pt = s.body("protected_test.submit", {}); pt["test"]["authoring"]["saw_candidate"] = True
    pt["test"]["obligation_id"] = "TO-ADD"; pt["test"]["criterion"] = K.db["requirement"][s.r1]["criteria"][0]
    c.expect_reject("protected test written by an author who saw candidate code (SR-15)", lambda: K.submit(j, "protected_test.submit", pt, token=jt), None)
    # a VERIFICATION_JOB not ordered by the controller never becomes READY
    fake = K.create("task", kind="VERIFICATION_JOB", role="verifier", assurance_type="SEMANTIC_JUDGE", project=K.pid, deps=[], objective="x", basis={"kind": "ASSURANCE_ORDER", "ordered_by": pl}, created_by=pl, attempts=0)
    c.expect_reject("VERIFICATION_JOB created by a planner is not authorised (T01)", lambda: K.fire("task", fake["id"], "T01"), "guard", "AUTH-4")
    # self-approval and agent approval
    a = K.request_approval("ESCALATION", ("task", pl), requested_by=pl)
    c.expect_reject("agent grants an approval", lambda: K.grant(a, human(K, "agent:planner"), roles=("owner",)), "authentication", "session")
    c.expect_reject("approver without the role for the kind", lambda: K.grant(a, human(K, QA), roles=("qa",)), "guard", "approver_authorised")
    return c


def interrupted_deployment(root):
    c = Case("interrupted deployment")
    s = upto(root, "release"); K = s.K
    st = s.release(interrupt="health_breach")
    c.expect("health breach during canary ends ROLLED_BACK with a CONFIRMED rollback", st == "ROLLED_BACK" and any(x["state"] == "CONFIRMED" for x in K.release_intent(s.rel, "ROLLBACK")), [(x["id"], x["state"]) for x in K.release_intent(s.rel, "ROLLBACK")])
    c.expect("the rollback was performed exactly once", sum(K.env.effects[x["fingerprint"]]["count"] for x in K.release_intent(s.rel, "ROLLBACK")[:1]) == 1, K.env.effects)
    c.expect("project returned to VERIFICATION (P14)", K.db["project"][K.pid]["state"] == "VERIFICATION", K.db["project"][K.pid]["state"])
    c.expect_reject("L11 promotion refused while health is breached", lambda: K.fire("release", s.rel, "L11"), None)
    return c


def early_phase_fallbacks(root):
    """G21: before the design compiler (phase 2) the P07 guard is satisfiable only through the reviewed manual record."""
    c = Case("cross-phase fallbacks")
    s = Sim(root, deployed_phase=1); s.intake(); s.requirements()
    rt = s.task_of("RESEARCH")
    c.expect_reject("phase 1: level 2 research task not READY without the expert-review route", lambda: s.K.fire("task", rt, "T01"), "guard", "expert-review")
    s.research(expert_route=True)
    c.expect("phase 1: research resolved through the expert-review route (REVIEW approval)", s.K.db["project"][s.K.pid]["state"] == "DESIGN", s.K.db["project"][s.K.pid]["state"])
    ok, r = s.design()
    c.expect("phase 1: P07 refused without a REVIEW approval of the manual design record", not ok and "design_compiler" in " ".join(r.reasons), r)
    K = s.K; comp = K.current_compilation()["id"]
    a = K.request_approval("REVIEW", ("artifact", comp), requested_by="human:designer"); K.grant(a, human(K, ARCH_ := "human:architect"), roles=("architect",))
    ok, r = K.try_fire("project", K.pid, "P07")
    c.expect("phase 1: P07 passes with the reviewed manual record (coverage still recomputed by SR-01)", ok, r)
    s.calibrate("semantic_ui")                                       # even a report that would pass does not count before phase 4
    rub = K.put_artifact("verification-rubric", {"items": [{"id": "I1", "mandatory": True, "weight": 1, "bands": [{"min": 4, "meaning": "PASS"}], "evidence_required": ["TEST_RESULT"]}], "pass_threshold": 0.5})
    K.rubric_family[rub] = "semantic_ui"
    sc = s.judge_job("SEMANTIC_JUDGE", "ui", rub, [("I1", 9, "TEST_RESULT")])
    c.expect("phase 1: a judge job's score is HUMAN_REVIEW, never PASS, even with a calibration report (kernel path, SR-07)", K.art[sc]["record"]["verdict"] == "HUMAN_REVIEW" and K.art[sc]["status"] == "AWAITING_HUMAN", (K.art[sc]["record"]["verdict"], K.art[sc]["status"]))
    c.expect_reject("phase 1: a non-QA person cannot decide the human review", lambda: K.human_review_decide(sc, "PASS", human(K, "human:dev"), roles=("builder",)), "authority")
    j = K.controller_create_job("TRACE_DISCOVERY", "x")
    c.expect_reject("phase 1: TRACE_DISCOVERY job cannot start (STRUCTURAL_ONLY fallback refuses the work, it is not a silent pass)", lambda: K.fire("task", j, "T01"), "guard", "trace discovery")
    nv = K.create("task", kind="IMPLEMENTATION", role="builder", project=K.pid, basis={"kind": "APPROVED_REQUIREMENTS", "requirement_refs": K.approved_reqs()}, deps=[], objective="nv", criteria=[], attempts=0, nversion_group="NV-1")
    c.expect_reject("phase 1: an N-version task cannot start (SINGLE_VERSION fallback)", lambda: K.fire("task", nv["id"], "T01"), "guard", "N-version")
    return c


VARIANTS = [failed_research, missing_evidence, stale_approval, expired_lease, duplicate_effects, unauthorized_changes, interrupted_deployment, early_phase_fallbacks]

def run_all(root):
    out = []
    for f in VARIANTS:
        try: c = f(root)
        except Exception as e:
            c = Case(f.__name__); c.checks.append({"check": "variant ran", "expected": "no error", "observed": f"{type(e).__name__}: {str(e)[:300]}", "pass": False})
        out.append(c)
    return out
