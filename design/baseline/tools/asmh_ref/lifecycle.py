"""Lifecycle excursions (G22): reach the transitions, proposal kinds, roles and profiles that the main scenario and its negative
variants do not, each through its real guard. Every excursion starts from a world built by the scenario. Disclosure (reviewer G22):
some excursions then set a field directly to stage a condition the scenario cannot produce on its own (for example a failure class
reported by a runtime, an expired clock or a simulated external observation); these are TRIGGER_FACT or EXTERNAL_OBSERVATION inputs,
never authoritative state, and every transition still has to pass its own guard."""
import copy
from .kernel import Rejected
from .scenario import Sim, OWNER, QA, RM, EXPERT, ARCH, deep, human
from .scenario import REG_FACTS
from .negatives import Case, upto
from . import semantic as S


def impl_task(s, crit=None, deps=(), scope=None):
    K = s.K; r1 = K.db["requirement"][s.r1]
    t = K.create("task", kind="IMPLEMENTATION", role="builder", project=K.pid, deps=list(deps), objective="x", basis={"kind": "APPROVED_REQUIREMENTS", "requirement_refs": [s.r1]},
                 criteria=crit or r1["criteria"], created_by="tsk_planner", attempts=0, write_scope=[scope or K.nid("scope")], budget=1.0)
    return t["id"]


def task_and_run(root):
    c = Case("task and run lifecycle"); s = upto(root, "design"); K = s.K
    # T02 / T01: blocked on an unfinished dependency
    a = impl_task(s); b = impl_task(s, deps=[a])
    K.fire("task", b, "T02"); c.expect("T02 BLOCKED while the dependency is not SUCCEEDED", K.db["task"][b]["state"] == "BLOCKED", K.db["task"][b]["state"])
    c.expect_reject("T01 refused while blocked", lambda: K.fire("task", b, "T01"), "guard", "deps_succeeded")
    # T07/R05 suspend (budget), T11 resume, T03+R06 resume run, R07+T04
    t = impl_task(s); K.run_task(t); T = K.db["task"][t]; run = T["run"]; T["suspension"] = "budget.exhausted"
    c.expect_reject("T07 refused without a checkpoint written through mw.checkpoint at the current task version (G09)", lambda: K.fire("task", t, "T07", couple=[("execution_run", run, "R05")]), "guard", "checkpoint")
    K.checkpoint(t, {"step": 1}, K.db["task"][t].get("lease_token")); K.fire("task", t, "T07", couple=[("execution_run", run, "R05")])
    K.fire("task", t, "T11")
    K.fire("task", t, "T03", couple=[("execution_run", run, "R06")])
    K.fire("execution_run", run, "R07", couple=[("task", t, "T04")], token=T["lease_token"])
    c.expect("suspended run resumed (T07, R05, T11, T03+R06, R07+T04)", T["state"] == "RUNNING" and K.db["execution_run"][run]["state"] == "RUNNING", (T["state"], K.db["execution_run"][run]["state"]))
    # T07 again; runtime cannot resume -> R08 SUPERSEDED, new run
    K.checkpoint(t, {"step": 1}, K.db["task"][t].get("lease_token")); K.fire("task", t, "T07", couple=[("execution_run", run, "R05")]); K.fire("task", t, "T11")
    K.db["execution_run"][run]["resumable"] = False
    K.fire("task", t, "T03", couple=[("execution_run", run, "R08")])
    c.expect("R08 superseded the old run and a new run was created", K.db["execution_run"][run]["state"] == "SUPERSEDED" and T["run"] != run, (K.db["execution_run"][run]["state"], T["run"]))
    nr = T["run"]; K.fire("execution_run", nr, "R01"); K.fire("execution_run", nr, "R03")
    # R10: resume impossible while RESUMING (separate task)
    t2 = impl_task(s); K.run_task(t2); T2 = K.db["task"][t2]; r2 = T2["run"]; T2["suspension"] = "human.pause"
    K.checkpoint(t2, {"step": 1}, K.db["task"][t2].get("lease_token")); K.fire("task", t2, "T07", couple=[("execution_run", r2, "R05")]); K.fire("task", t2, "T11"); K.fire("task", t2, "T03", couple=[("execution_run", r2, "R06")])
    K.fire("execution_run", r2, "R10"); c.expect("R10 RESUMING -> SUPERSEDED with a restart run", K.db["execution_run"][r2]["state"] == "SUPERSEDED", K.db["execution_run"][r2]["state"])
    # R13+T09 retryable failure, T14 backoff, T15 exhausted, T17 reopen with ESCALATION approval
    t3 = impl_task(s)
    for n in range(3):
        K.run_task(t3); T3 = K.db["task"][t3]
        K.fire("execution_run", T3["run"], "R13", couple=[("task", t3, "T09")], failure_class="TIMEOUT")
        if n < 2:
            K.env.run_failures[t3] = {"TIMEOUT"}; K.record_diagnosis(t3, [])      # round 3 (P25): T14 needs a diagnosis of the current failure
            K.fire("task", t3, "T14")
    T3["attempts"] = 3
    c.expect_reject("T14 refused when attempts are exhausted", lambda: K.fire("task", t3, "T14"), "guard", "attempts_remaining")
    K.fire("task", t3, "T15")
    c.expect_reject("T17 reopen refused without an ESCALATION approval", lambda: K.fire("task", t3, "T17", **{"session": human(K, OWNER)}), "guard", "ESCALATION")
    ap = K.request_approval("ESCALATION", ("task", t3), requested_by="asmh-control-plane"); K.grant(ap, human(K, OWNER))
    K.fire("task", t3, "T17", **{"session": human(K, OWNER)}); c.expect("T17 reopened to READY with attempts reset", K.db["task"][t3]["state"] == "READY" and K.db["task"][t3]["attempts"] == 0, K.db["task"][t3])
    # T13 repairable verifier failure, then T16 replan
    t4 = impl_task(s); K.run_task(t4); K.complete_run(t4, "cand4", token=K.db["task"][t4]["lease_token"])
    K.fire("task", t4, "T13", failure_class="TEST_ASSERTION")
    c.expect_reject("T16 needs a replanning class", lambda: K.fire("task", t4, "T16", failure_class="TEST_ASSERTION"), "guard")
    K.fire("task", t4, "T16", failure_class="SPEC_AMBIGUITY")
    # T10 terminal with R09, then R11
    t5 = impl_task(s); K.run_task(t5); T5 = K.db["task"][t5]
    K.fire("task", t5, "T10", couple=[("execution_run", T5["run"], "R09")], failure_class="POLICY_DENIAL")
    K.fire("execution_run", T5["run"], "R11")
    # cancel: T18 (no lease), T19 with R09/R11, R16 before start, R15 suspended
    t6 = impl_task(s); K.fire("task", t6, "T18")
    t7 = impl_task(s); K.run_task(t7); T7 = K.db["task"][t7]
    K.fire("execution_run", T7["run"], "R09"); K.fire("execution_run", T7["run"], "R11", couple=[("task", t7, "T19")])
    t8 = impl_task(s); K.fire("task", t8, "T01"); K.fire("task", t8, "T03"); T8 = K.db["task"][t8]
    K.fire("execution_run", T8["run"], "R16", couple=[("task", t8, "T19")])
    c.expect("R16 cancels a run that never started", K.db["execution_run"][T8["run"]]["state"] == "CANCELLED" and T8["state"] == "CANCELLED", (K.db["execution_run"][T8["run"]]["state"], T8["state"]))
    t9 = impl_task(s); K.run_task(t9); T9 = K.db["task"][t9]; T9["suspension"] = "human.pause"
    K.checkpoint(t9, {"step": 1}, K.db["task"][t9].get("lease_token")); K.fire("task", t9, "T07", couple=[("execution_run", T9["run"], "R05")])
    K.tick(200); K.fire("task", t9, "T18", couple=[("execution_run", T9["run"], "R15")])
    # T05 + R02 negotiation failure; T21 all runtimes rejected
    t10 = impl_task(s); K.fire("task", t10, "T01"); K.fire("task", t10, "T03"); T10 = K.db["task"][t10]
    K.fire("execution_run", T10["run"], "R01"); K.fire("execution_run", T10["run"], "R02", couple=[("task", t10, "T05")])
    T10["excluded_runtimes"] = ["pi"]
    c.expect_reject("T03 refused when no runtime supports the profile", lambda: K.fire("task", t10, "T03"), "guard", "runtime_negotiable")
    K.fire("task", t10, "T21")
    # T22: suspended while VERIFYING, resumed to VERIFYING
    t11 = impl_task(s); K.run_task(t11); K.complete_run(t11, "cand11", token=K.db["task"][t11]["lease_token"]); K.db["task"][t11]["suspension"] = "human.pause"
    K.verification_checkpoint(t11, {"step": 1}); K.fire("task", t11, "T07"); K.fire("task", t11, "T22")     # verification job's checkpoint (RV10-H09-d)
    c.expect("T22 returns a suspended verification to VERIFYING", K.db["task"][t11]["state"] == "VERIFYING", K.db["task"][t11]["state"])
    # write-lease conflict
    t12 = impl_task(s, scope="src/shared"); t13 = impl_task(s, scope="src/shared"); K.run_task(t12); K.fire("task", t13, "T01")
    c.expect_reject("T03 refused while another task holds the write lease", lambda: K.fire("task", t13, "T03"), "guard", "write_lease_free")
    return c


def gates_and_waivers(root):
    c = Case("gates and waivers"); s = upto(root, "release"); K = s.K; rid = s.rel
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02")
    rel = K.db["release"][rid]
    g = K.create("gate", release=rid, gate="CMP-X" if False else "COMPLIANCE"); g["not_applicable"] = True; K.fire("gate", g["id"], "G01")
    g2 = K.create("gate", release=rid, gate="SECURITY"); g2["input_blocked"] = True; K.fire("gate", g2["id"], "G02")
    g3 = K.create("gate", release=rid, gate="QUALITY"); rel.setdefault("gate_evidence", {})["QUALITY"] = {}
    K.fire("gate", g3["id"], "G03")
    rel["gate_evidence"]["QUALITY"] = {"QLT-1": "FAIL", "QLT-2": "PASS"}; K.fire("gate", g3["id"], "G05")
    w = K.create("waiver", gate="QUALITY", items=["QLT-1"], subject=("release", rid), binds=K.digest_of(("release", rid)), requested_by="tsk_x", author="tsk_x")
    K.fire("waiver", w["id"], "W01", approver_roles={"owner"}, **{"session": human(K, OWNER)})
    K.fire("gate", g3["id"], "G06"); c.expect("FAIL gate WAIVED by an ACTIVE waiver (W01, G06)", K.db["gate"][g3["id"]]["state"] == "WAIVED", K.db["gate"][g3["id"]]["state"])
    K.fire("waiver", w["id"], "W03"); K.fire("gate", g3["id"], "G08"); c.expect("waiver expiry returns the gate to FAIL (W03, G08)", K.db["gate"][g3["id"]]["state"] == "FAIL", K.db["gate"][g3["id"]]["state"])
    w2 = K.create("waiver", gate="QUALITY", items=["QLT-1"], subject=("release", rid), binds=K.digest_of(("release", rid)), requested_by="tsk_x", author="tsk_x")
    K.fire("waiver", w2["id"], "W01", approver_roles={"owner"}, **{"session": human(K, OWNER)}); K.fire("waiver", w2["id"], "W04", **{"session": human(K, OWNER)})
    w3 = K.create("waiver", gate="SECURITY", items=["SEC-1"], subject=("release", rid), binds=K.digest_of(("release", rid)), requested_by="tsk_x", author="tsk_x")
    c.expect_reject("waiver of a non-waivable item refused (SEC-1)", lambda: K.fire("waiver", w3["id"], "W01", approver_roles={"owner"}, **{"session": human(K, OWNER)}), "guard", "items_waivable")
    K.fire("waiver", w3["id"], "W02")
    w4 = K.create("waiver", gate="QUALITY", items=["QLT-1"], subject=("release", rid), binds=K.digest_of(("release", rid)), requested_by="tsk_x", author="tsk_x")
    rel["manifest"]["artifacts"] = ["img:sha256:cc"]; K.fire("waiver", w4["id"], "W05")
    K.fire("gate", g3["id"], "G07", changed=["manifest"])
    # approvals: deny, expire
    a1 = K.request_approval("RELEASE", ("release", rid), requested_by="asmh-control-plane"); K.fire("approval", a1, "A02", **{"session": human(K, RM)})
    a2 = K.request_approval("RELEASE", ("release", rid), requested_by="asmh-control-plane"); K.fire("approval", a2, "A03")
    # release abandon
    c.expect_reject("L16 abandon refused for a builder session (round 6)", lambda: K.fire("release", rid, "L16", session=human(K, "human:dev")), "guard", "abandon")
    K.fire("release", rid, "L16", session=human(K, RM))
    return c


def requirements_and_project(root):
    c = Case("requirements and project lifecycle")
    # Q03 deny and Q05 withdraw; P04 without research
    s = Sim(root); s.intake(brownfield_commit="a" * 40); K = s.K; e = s.task_of("ELICITATION"); tok = K.run_task(e)
    mk = lambda t: s.P(e, "requirement.draft", {"title": t, "statement": "statement for " + t, "priority": "MANDATORY", "acceptance_criteria": [{"given": "g", "when": "w", "then": "t"}], "source_refs": [{"source_id": "s", "kind": "SECTION", "value": "1"}]})
    r = mk("first"); r2 = mk("second")
    K.submit(e, "elicitation_report.submit", s.body("elicitation_report.submit", {}), token=tok)
    K.submit(e, "constraint.add", s.body("constraint.add", {"statement": "GDPR", "priority": "MANDATORY", "check_kind": "MANUAL"}), token=tok)
    con = K.submit(e, "consultation.request", s.body("consultation.request", {"question": "Which currency?", "options": ["EUR", "USD"], "blocking": False, "requirement_ref": {"id": r, "version": K.db["requirement"][r]["version"]}}), token=tok)
    rref = lambda rid: {"id": rid, "version": K.db["requirement"][rid]["version"]}
    c.expect_reject("requirement.clarify refused before the consultation is answered", lambda: K.submit(e, "requirement.clarify", s.body("requirement.clarify", {"clarification": "EUR only", "requirement_ref": rref(r), "consultation_id": con}), token=tok), "semantic", "ANSWERED")
    K.answer_consultation(con, "EUR", human(K, OWNER))
    K.submit(e, "requirement.clarify", s.body("requirement.clarify", {"clarification": "EUR only", "requirement_ref": rref(r), "consultation_id": con}), token=tok)
    c.expect("clarification recorded on the DRAFT requirement from the answered consultation", K.db["requirement"][r].get("clarifications", [{}])[-1].get("answer") == "EUR", K.db["requirement"][r].get("clarifications"))
    K.fire("requirement", r, "Q01", actor=e); a = next(x for x in K.db["approval"].values() if x["kind"] == "SPEC" and x["subject"] == ("requirement", r))
    K.fire("approval", a["id"], "A02", **{"session": human(K, OWNER)}); K.fire("requirement", r, "Q03")
    K.fire("requirement", r2, "Q05", **{"session": human(K, OWNER)})
    K.fire("requirement", r, "Q01", actor=e); a = [x for x in K.db["approval"].values() if x["kind"] == "SPEC" and x["subject"] == ("requirement", r)][-1]
    K.grant(a["id"], human(K, OWNER)); K.fire("requirement", r, "Q02")
    c.expect_reject("P03 refused when no level 2 research is required", lambda: K.fire("project", K.pid, "P03"), "guard", "research_required")
    K.fire("project", K.pid, "P04"); c.expect("P04 REQUIREMENTS -> DESIGN without research", K.db["project"][K.pid]["state"] == "DESIGN", K.db["project"][K.pid]["state"])
    # P08 DESIGN -> RESEARCH (new level 2 decision), P06 back to REQUIREMENTS on a requirement change, P17 abandon, P18 retire
    c.expect_reject("a research depth change needs an authenticated human (C09.1)", lambda: K.set_depth(2, human(K, "agent:planner")), "authentication")
    K.set_depth(2, human(K, OWNER)); c.expect("owner raises the derived depth (brownfield, rule 'otherwise') to level 2 (C09.1)", K.depth()[0] == 2, K.depth())
    K.fire("project", K.pid, "P08")
    con2 = K.submit(e, "consultation.request", s.body("consultation.request", {"question": "Multi-currency now?", "options": ["yes", "no"], "blocking": False, "requirement_ref": {"id": r, "version": K.db["requirement"][r]["version"]}}), token=tok)
    K.answer_consultation(con2, "yes", human(K, OWNER), changes_scope=True)
    K.submit(e, "requirement.clarify", s.body("requirement.clarify", {"clarification": "support all currencies", "requirement_ref": rref(r), "consultation_id": con2}), token=tok)
    K.fire("project", K.pid, "P06")
    c.expect_reject("P17 abandon refused for a non-owner", lambda: K.fire("project", K.pid, "P17", **{"session": human(K, "human:dev")}), "guard", "owner")
    K.fire("project", K.pid, "P17", **{"session": human(K, OWNER)})
    pj = K.db["project"][K.pid]
    c.expect_reject("P18 refused before deletion proofs exist", lambda: K.fire("project", K.pid, "P18"), "guard")
    c.expect_reject("a retirement step is refused before the retirement OPERATIONS task runs (round 4, B12)", lambda: K.record_retirement("deletion_proof", "dp1"), "state")
    ops = [t_ for t_ in K.db["task"].values() if t_["kind"] == "OPERATIONS"][-1]["id"]; K.run_task(ops)
    K.record_retirement("deletion_proof", "dp1")
    c.expect_reject("P18 refused while credential revocation is not observed", lambda: K.fire("project", K.pid, "P18"), "guard", "retirement")
    K.record_retirement("credentials_revoked", "iam-audit-1"); K.fire("project", K.pid, "P18")
    c.expect("project RETIRED", pj["state"] == "RETIRED", pj["state"])
    # P09 redesign, P11 system verification failure, P16 decommission
    s2 = upto(root, "release"); K2 = s2.K
    s3 = upto(root, "implementation"); K3 = s3.K
    K3.fire("project", K3.pid, "P09", failure_class="ARCHITECTURAL_LIMIT"); c.expect("P09 IMPLEMENTATION -> DESIGN on ARCHITECTURAL_LIMIT", K3.db["project"][K3.pid]["state"] == "DESIGN", K3.db["project"][K3.pid]["state"])
    s4 = upto(root, "implementation"); s4.traceability(); s4.capabilities(); K4 = s4.K; K4.fire("project", K4.pid, "P10")
    c.expect_reject("P12 refused without CURRENT PASS system evidence", lambda: K4.fire("project", K4.pid, "P12"), "guard", "system_evidence_current")
    K4.fire("project", K4.pid, "P11", system_outcome="FAIL", failure_class="TEST_ASSERTION")
    s5 = upto(root, "release"); st = s5.release(); K5 = s5.K
    ap = K5.request_approval("ESCALATION", ("project", K5.pid), requested_by="human:ops"); K5.grant(ap, human(K5, OWNER))
    K5.fire("project", K5.pid, "P16"); c.expect("P16 OPERATIONS -> RETIRING with owner approval", K5.db["project"][K5.pid]["state"] == "RETIRING", K5.db["project"][K5.pid]["state"])
    return c


def rollback_failure(root):
    c = Case("rollback failure")
    s = upto(root, "release"); K = s.K; rid = s.rel
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02"); s.gates(rid, "PRE_STAGING")
    a = K.request_approval("STAGING_DEPLOY", ("release", rid), requested_by="asmh-control-plane"); K.grant(a, human(K, RM), roles=("release_manager",))
    K.fire("release", rid, "L03"); K.fire("release", rid, "L05"); it = K.release_intent(rid, "DEPLOY_STAGING")[-1]["id"]
    K.env.crash_after_effect = True; K.execute_intent(it); K.reconcile(it); K.fire("release", rid, "L06")
    K.fire("release", rid, "L12"); rb = K.release_intent(rid, "ROLLBACK")[-1]["id"]
    K.env.reachable = False; K.env.crash_after_effect = True; K.execute_intent(rb)
    r = K.reconcile(rb); c.expect("unreachable target: rollback UNKNOWN -> MISMATCH (I09)", r == "MISMATCH", r)
    K.fire("release", rid, "L15"); c.expect("L15 release FAILED with escalation and incident", K.db["release"][rid]["state"] == "FAILED", K.db["release"][rid]["state"])
    return c


def deployed_rollback(root):
    """Round 5 (RV26-INT-c): a production-health failure of a DEPLOYED release at HIGH risk rolls it back through L17 and L13; the incident
    owns a repair task and production deploys are suspended until it is resolved."""
    c = Case("deployed rollback")
    s = Sim(root); s.intake(); s.requirements(); s.research(); s.design(); K = s.K
    s.implementation(); s.traceability(); s.capabilities(); s.to_release(); st = s.release(); rid = s.rel
    c.expect("main lifecycle reaches DEPLOYED", st == "DEPLOYED", st)
    K.db["project"][K.pid]["risk_class"] = "HIGH"; subj = K.release_subject(rid); K.env.product_faults[subj] = {"NO_PERSIST"}   # ground truth
    try: K.validate_product(subj, "PRODUCTION_HEALTH")
    except Rejected: pass
    c.expect("L17: DEPLOYED -> ROLLING_BACK on an incident requiring ROLLBACK", K.db["release"][rid]["state"] == "ROLLING_BACK", K.db["release"][rid]["state"])
    rb = K.release_intent(rid, "ROLLBACK")[-1]["id"]; K.execute_intent(rb); K.fire("release", rid, "L13")
    c.expect("L13: rolled back", K.db["release"][rid]["state"] == "ROLLED_BACK", K.db["release"][rid]["state"])
    inc = [x for x in K.open_incidents() if x["kind"] == "PRODUCTION_HEALTH_FAILURE"]
    c.expect("the incident is open and owns a repair maintenance item", bool(inc) and bool(inc[0].get("maintenance_item")), inc[:1])
    return c


def remaining_proposals(root):
    """Proposal kinds not used by the main path, each submitted by a permitted (role, task kind) and committed."""
    c = Case("remaining proposal kinds"); s = upto(root, "design"); K = s.K
    t = impl_task(s); tok = K.run_task(t)
    K.env.registry[("requests", "2.32.0")] = dict({"integrity": "sha256:" + "4" * 64}, **REG_FACTS)      # served by the registry proxy (C19.5)
    for kind, over in [("artifact.register", {"kind": "SOURCE_COMMIT", "path": "src/a.py", "digest": "sha256:" + "3" * 64, "media_type": "text/x-python", "bytes": 10}),
                       ("dependency.add", {"name": "requests", "version": "2.32.0", "integrity_hash": "sha256:" + "4" * 64, "reason": "http"}),
                       ("implementation_provenance.submit", {}), ("memory.propose", {"entry_kind": "LESSON", "text": "use decimals", "origin_run": t}),
                       ("merge.request", {"source_branch": "f", "target_branch": "main", "commit": "b" * 40})]:
        try: K.submit(t, kind, s.body(kind, over), token=tok); c.expect(f"{kind} committed", True, "ok")
        except Rejected as r: c.expect(f"{kind} committed", False, r)
    # draft.4 (audit H08): the draft.3 version of this test merged while the builder was RUNNING with no evidence and called that a pass.
    c.expect("merge.request by a RUNNING builder creates NO MERGE intent (request only)", not [x for x in K.db["side_effect_intent"].values() if x["kind"] == "MERGE"], "MERGE intent exists")
    mr = K.db["task"][t]["merge_request"]
    c.expect_reject("controller refuses to authorise the merge of an unverified RUNNING candidate", lambda: K.authorise_merge(mr), "semantic", "not SUCCEEDED")
    c.expect_reject("a MERGE intent created without a controller authorisation is refused at I01", lambda: K.execute_intent(K.create_intent("MERGE", "main", {"commit": "c" * 40})), "guard", "merge authorisation")

    d = impl_task(s); K.db["task"][d]["kind"] = "DESIGN"; K.db["task"][d]["role"] = "planner"; tk = K.run_task(d)
    ic = s.body("interface_contract.update", {}); ic["contract"]["interface"] = deep(ic["contract"]["interface"], {"kind": "CLI_COMMAND", "signature": {"command": "export", "arguments": ["--csv"], "exit_codes": [0, 1]}})
    try: K.submit(d, "interface_contract.update", ic, token=tk); c.expect("interface_contract.update committed", True, "ok")
    except Rejected as r: c.expect("interface_contract.update committed", False, r)
    j = K.controller_create_job("SEMANTIC_JUDGE", "x"); jt = K.run_task(j)
    rb = s.body("rubric_score.submit", {})
    for it in rb["score"]["items"]: it["verdict"] = "FAIL"
    try: K.submit(j, "rubric_score.submit", rb, token=jt); c.expect("rubric_score.submit committed (verdict derived later)", True, "ok")
    except Rejected as r: c.expect("rubric_score.submit committed", False, r)
    s2 = Sim(root); s2.intake(); s2.requirements(); K2 = s2.K; rt = s2.task_of("RESEARCH"); tk2 = K2.run_task(rt)
    try: K2.submit(rt, "paper_contract.submit", s2.body("paper_contract.submit", {}), token=tk2); c.expect("paper_contract.submit committed (not frozen)", True, "ok")
    except Rejected as r: c.expect("paper_contract.submit committed", False, r)
    return c


def merge_positive(root):
    """Positive control for H08: frozen candidate, independent verification evidence, current target revision -> authorised MERGE,
    executed by the trusted executor, rechecked at I01; a moved target branch or stale evidence refuses it."""
    c = Case("verified merge (positive control and rechecks)"); s = upto(root, "design"); K = s.K
    t = impl_task(s); tok = K.run_task(t); cand = "d" * 40
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f", "target_branch": "main", "commit": cand}), token=tok)
    mr = K.db["task"][t]["merge_request"]
    K.complete_run(t, cand, token=K.db["task"][t]["lease_token"])
    for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"])
    K.fire("task", t, "T12")
    t2 = impl_task(s); tok2 = K.run_task(t2); cand2 = "e" * 40           # second candidate requests integration against the same head
    K.submit(t2, "merge.request", s.body("merge.request", {"source_branch": "g", "target_branch": "main", "commit": cand2}), token=tok2); mr2 = K.db["task"][t2]["merge_request"]
    K.verify_integration(mr); mi = K.authorise_merge(mr); r = K.execute_intent(mi)      # J03: the exact merge tree is verified first
    c.expect("verified candidate merged through an authorised intent (CONFIRMED)", r == "CONFIRMED" and K.art[mr]["status"] == "AUTHORISED", (r, K.art[mr]["status"]))
    K.complete_run(t2, cand2, token=K.db["task"][t2]["lease_token"])
    for o in K.obligation_set(K.db["task"][t2])["expected"]: K.record_evidence(t2, o["id"], "PASS", criteria=K.db["task"][t2]["criteria"])
    K.fire("task", t2, "T12")
    c.expect_reject("target branch moved since the request (first merge landed): re-integrate first", lambda: K.authorise_merge(mr2), "semantic", "target branch moved")
    t3 = impl_task(s); tok3 = K.run_task(t3); cand3 = "f" * 40
    K.submit(t3, "merge.request", s.body("merge.request", {"source_branch": "h", "target_branch": "main", "commit": cand3}), token=tok3); mr3 = K.db["task"][t3]["merge_request"]
    K.complete_run(t3, cand3, token=K.db["task"][t3]["lease_token"]); ids = []
    for o in K.obligation_set(K.db["task"][t3])["expected"]: ids.append(K.record_evidence(t3, o["id"], "PASS", criteria=K.db["task"][t3]["criteria"]))
    K.fire("task", t3, "T12"); K.verify_integration(mr3); mi3 = K.authorise_merge(mr3)
    K.evidence[ids[0]]["current"] = False
    c.expect_reject("evidence retired after authorisation: I01 recheck refuses the MERGE call", lambda: K.execute_intent(mi3), "guard", "merge authorisation")
    return c


def nversion(root):
    """P03 5.6 N-version for a critical component through kernel operations (reviewer 2, G08): criteria frozen first, equal budgets,
    separate workspaces, winner derived from the evidence store; fabricated evidence and late criteria refused."""
    c = Case("N-version implementation"); s = upto(root, "design"); K = s.K
    g = K.nversion_open("NV-1", [{"name": "p95_ms", "weight": 1, "direction": "MIN"}], 2.0, K.db["requirement"][s.r1]["criteria"])
    ts = [impl_task(s) for n in range(2)]
    for n, t in enumerate(ts): K.nversion_add(g, t, f"nv/{n}")
    c.expect_reject("a third candidate in the same workspace is refused", lambda: K.nversion_add(g, impl_task(s), "nv/0"), "semantic", "separate workspaces")
    for n, t in enumerate(ts):
        K.run_task(t); K.env.workspace[f"nv-cand-{n}"] = {f"nv/{n}/settle.py": []}; K.complete_run(t, f"nv-cand-{n}", token=K.db["task"][t]["lease_token"])
        for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"], metrics={"p95_ms": [40, 31][n]})
        K.fire("task", t, "T12")
    aid = K.nversion_select(g); r = K.art[aid]["record"]
    c.expect("both candidates SUCCEEDED independently in separate workspaces", all(K.db["task"][t]["state"] == "SUCCEEDED" for t in ts), [K.db["task"][t]["state"] for t in ts])
    c.expect("winner derived by the kernel from frozen criteria and controller evidence (lower p95)", (r["selected"], r["outcome"]) == (1, "SELECTED"), (r["selected"], r["outcome"]))
    late = copy.deepcopy(r); late["criteria"]["frozen_at"] = K.clock + 1
    c.expect("criteria frozen after the candidates existed is refused", any("frozen" in e for e in S.derive_selection(late, K.evidence)[2]), S.derive_selection(late, K.evidence)[2])
    fake = copy.deepcopy(r); fake["candidates"][0]["evidence_ids"] = ["evd_FABRICATED"]
    c.expect("a candidate citing fabricated evidence is not selected (reviewer CX-8)", S.derive_selection(fake, K.evidence)[0] != 0, S.derive_selection(fake, K.evidence))
    c.expect("an agent-chosen loser is refused (SR-19)", bool(S.sr19_selection(dict(r, selected=0, outcome="SELECTED"), K.evidence)), None)
    return c


def _paired(score, budget, n=20):
    """Evaluation-service observation on n pre-registered tasks (same task ids for every configuration): per-task scores around `score`."""
    return {"score": score, "budget_usd": budget, "per_task": {f"task-{i:02d}": round(score + ((i * 7) % 5 - 2) * 0.01, 4) for i in range(n)}}
def _rollouts(tasks, fixes=("task-03",), k=3):
    """Evaluation-service per-task rollouts (P22): the current harness fails the tasks the change predicts to fix and passes the rest; the
    candidate passes every task (no regression)."""
    before = {t: (["FAIL"] * k if t in fixes else ["PASS"] * k) for t in tasks}
    return {"before": before, "after": {t: ["PASS"] * k for t in tasks}}
def _manifest(files, fixes=("task-03",)):
    return [{"id": f"chg-{i}", "file": f, "predicted_fixes": list(fixes), "predicted_regressions": []} for i, f in enumerate(files)]
def harness_promotion(root):
    """P08 harness scaling and SR-23 through the kernel (reviewer 2, G10): baselines observed by the evaluation service at a matched budget;
    a candidate that does not beat the best baseline, or that touches mandatory middleware, is not promoted; PROMOTE needs a human approval."""
    c = Case("harness promotion against matched-budget baselines"); s = upto(root, "design"); K = s.K
    K.env.eval_runs = {"parallel_sampling": _paired(0.61, 100), "sequential_refinement": _paired(0.63, 100), "harness_scaling": _paired(0.66, 100), "candidate": _paired(0.72, 100)}
    K.env.eval_stage3 = {"executed_lines": {"harness/context/compaction_v2.py": 41}, "tokens_per_task": 46700, "token_cap": 110000,
                         "pools": {"dev": [f"dev-{i}" for i in range(12)], "val": [f"val-{i}" for i in range(8)], "test": [f"task-{i:02d}" for i in range(20)]},
                         "rollouts": _rollouts([f"task-{i:02d}" for i in range(20)]), "changed_files": ["harness/context/compaction_v2.py"], "candidate_digest": "sha256:" + "c" * 64}
    a = K.evaluate_harness_candidate(["harness/context/compaction_v2.py"], 100, _manifest(["harness/context/compaction_v2.py"]))
    c.expect("candidate beating the best matched-budget baseline by the minimum improvement goes to a HARNESS_PROMOTION approval", K.art[a]["status"] == "AWAITING_APPROVAL" and K.db["approval"][K.art[a]["approval"]]["kind"] == "HARNESS_PROMOTION", K.art[a]["record"].get("errors"))
    K.env.eval_runs["candidate"] = _paired(0.67, 100)
    b = K.evaluate_harness_candidate(["harness/context/compaction_v2.py"], 100, _manifest(["harness/context/compaction_v2.py"]))
    c.expect("candidate within noise of the harness-scaling baseline is rejected (SR-23)", K.art[b]["status"] == "REJECTED", K.art[b]["record"]["errors"])
    K.env.eval_runs["harness_scaling"]["budget_usd"] = 150; K.env.eval_runs["candidate"] = _paired(0.80, 100)
    d = K.evaluate_harness_candidate(["harness/context/compaction_v2.py"], 100, _manifest(["harness/context/compaction_v2.py"]))
    c.expect("baseline at an unmatched budget is rejected (SR-23)", K.art[d]["status"] == "REJECTED" and any("budget" in e for e in K.art[d]["record"]["errors"]), K.art[d]["record"]["errors"])
    mw = K.middleware_baseline["mandatory"][0]["implementation_path"]
    K.env.eval_stage3 = dict(K.env.eval_stage3, changed_files=[mw])
    e = K.evaluate_harness_candidate([mw], 100, _manifest([mw]))
    c.expect("candidate that changes a mandatory middleware file is rejected (SR-23)", K.art[e]["status"] == "REJECTED" and any("mandatory" in x for x in K.art[e]["record"]["errors"]), K.art[e]["record"]["errors"])
    return c


def trace_and_regression(root):
    """G13/G22: an unconfirmed compiler link leaves the trace INCOMPLETE; a regression failure after a change blocks the increment."""
    c = Case("trace confirmation and regression after change")
    s = upto(root, "implementation"); K = s.K
    rep = s.traceability(unconfirmed=True)
    c.expect("compiler realises link without independent discovery leaves its criterion unrealised (semantic NOT_ASSESSED)", rep["verdict"] == "INCOMPLETE" and rep["unrealised_criteria"], rep)
    s2 = upto(root, "release"); s2.release(); s2.change(); K2 = s2.K
    K2.env.regression = {"TO-ADD": "FAIL"}
    try: s2.second_increment(); c.expect("second increment stops on a regression", False, "completed")
    except AssertionError as e: c.expect("second increment stops on a regression", True, str(e)[:120])
    except Rejected as e:       # draft.6 r2 fixture edit: the repair now reaches main only through the merge controller, which refuses it
        c.expect("second increment stops on a regression (merge controller refuses the repair)", "regression" in str(e.reasons), e.reasons)
    c.expect("capability with a regressed obligation is REGRESSED (SR-17)", K2.capability_status().get("expenses") == "REGRESSED", K2.capability_status())
    ok, r = K2.try_fire("project", K2.pid, "P10")
    c.expect("P10 refused while a capability is REGRESSED", not ok, r)
    return c


def middleware_hooks(root):
    """G09: the run's middleware executes at its hooks, mandatory entries first and outside the worker; pinned digests are enforced."""
    c = Case("middleware hooks")
    s = upto(root, "design"); K = s.K; t = impl_task(s, scope="src/mw"); tok = K.run_task(t)
    K.policy_deny.add("curl")
    c.expect("before_tool_call: mw.policy blocks a denied tool", K.run_hook(t, "before_tool_call", {"tool": "curl", "target": "evil.example"}) == ("BLOCK", "mw.policy"), K.run_hook(t, "before_tool_call", {"tool": "curl"}))
    d, ev = K.run_hook(t, "after_tool_result", {"stdout": "token=SECRET-abc123"})
    c.expect("after_tool_result: mw.secret_scan redacts before the result enters context", d == "MODIFY" and "SECRET" not in str(ev), (d, ev))
    c.expect("before_model_call: mw.budget blocks a call over the task budget", K.run_hook(t, "before_model_call", {"estimated_cost": 99})[0] == "BLOCK", None)
    d, ev = K.run_hook(t, "before_context_build", {"context": "summary only"})
    c.expect("before_context_build: mw.compaction_guard restores the task contract after compaction", d == "MODIFY" and K.db["task"][t]["objective"] in ev["context"], ev)
    c.expect("before_checkpoint: mw.checkpoint refuses a stale fencing token", K.run_hook(t, "before_checkpoint", {"token": tok - 1, "state": {}})[0] == "BLOCK", None)
    c.expect("before_completion: mw.completion_gate blocks a completion that names no obligations", K.run_hook(t, "before_completion", {"obligations": []})[0] == "BLOCK", None)
    c.expect("before_completion: allowed when obligations are named", K.run_hook(t, "before_completion", {"obligations": ["TO-ADD"]})[0] == "ALLOW", None)
    t2 = impl_task(s, scope="src/mw2"); man = K.default_manifest(); man["entries"][0]["digest"] = "sha256:" + "0" * 64; K.db["task"][t2]["middleware_manifest"] = man
    K.fire("task", t2, "T01")
    c.expect_reject("T03 refuses a run whose mw.policy digest differs from the pinned baseline (SR-22)", lambda: K.fire("task", t2, "T03"), "guard", "digest")
    return c


def paper_to_code(root):
    """G17/G18 through the kernel: the agent submits an unfrozen paper contract; only the controller's freeze step sets frozen (SR-03);
    the reproduction verdict is derived against the FROZEN contract the control plane holds (SR-06); a repair ticket is admitted only
    with a GRANTED approval for a protected edit and the full impact closure (SR-20)."""
    c = Case("paper-to-code freeze, reproduction and repair")
    s = Sim(root); s.intake(); s.requirements(); K = s.K; rt = s.task_of("RESEARCH"); K.db["task"][rt]["profile"] = "research_experiment"; tk = K.run_task(rt)
    b = s.body("paper_contract.submit", {}); pc = b["contract"]; u0 = pc["units"][0]
    u0.update({"type": "METRIC", "status": "ACTIVE", "owner_packages": ["wp_core"], "stochastic": {"seeds_min": 5, "aggregation": "MEAN", "ci_level": 0.95, "test": "CI_OVERLAP"},
               "verification_targets": [{"kind": "METRIC", "description": "return", "method": "REPLAY_METRIC", "metric": "return", "paper_value": 100.0, "tolerance": {"rel": 0.05, "mode": "REL", "source": "PAPER"}}]})
    pc["work_packages"][0]["units"] = ["unit_001"]; pc["validation_plan"]["unit_checks"] = [{"unit_id": "unit_001", "check": "replay return over 5 seeds"}]
    bad = copy.deepcopy(b); bad["contract"]["frozen"] = True
    c.expect_reject("the agent cannot submit a contract marked frozen (SR-03 at submit)", lambda: K.submit(rt, "paper_contract.submit", bad, token=tk), None)
    pc["validation_plan"]["requirement_review"] = False
    aid = K.submit(rt, "paper_contract.submit", b, token=tk)
    c.expect_reject("freeze refused while requirement review is disabled (validate_before_freeze)", lambda: K.freeze_paper_contract(aid), "semantic", "REQUIREMENT_REVIEW_DISABLED")
    rec2 = copy.deepcopy(K.art[aid]["record"]); rec2["validation_plan"]["requirement_review"] = True; rec2["validation_plan"]["unit_checks"] = [{"unit_id": "unit_001", "check": "replay return over 5 seeds"}]
    K.put_artifact("paper-contract", rec2, aid); K.freeze_paper_contract(aid)
    c.expect("controller froze the contract after validation", K.art[aid]["status"] == "FROZEN" and K.art[aid]["record"]["frozen"], K.art[aid]["status"])
    base = {"rubric": [{"stage": st, "weight": 1, "score": 1, "mandatory": True} for st in ("MODELING", "EXECUTION", "VALIDATION")], "replay": {"cleaned_outputs": True, "exit_status": 0},
            "expert_review": {"decision": "ACCEPT", "tolerances_approved": True}, "platform": {"variation_policy": "TOLERANT"}}
    good = dict(base, numeric_comparisons=[{"metric": "return", "paper_value": 100.0, "reproduced_value": 0, "stochastic": {"values": [99.0, 101.5, 100.2, 98.8, 100.9], "seeds": [1, 2, 3, 4, 5]}, "numerics": {"converged": True}}])
    one = dict(base, numeric_comparisons=[{"metric": "return", "paper_value": 100.0, "reproduced_value": 0, "rel_tol": 10, "stochastic": {"values": [101.0], "seeds": [1]}, "numerics": {"converged": True}}])
    rr = K.record_replay(good, aid, rt)
    c.expect("replay record stored by the controller is not REPRODUCED before the expert's REVIEW approval (reviewer 2, A10)", K.derive_reproduction(rr, aid)["verdict"] != "REPRODUCED", K.derive_reproduction(rr, aid)["verdict"])
    c.expect("an expert_review field inside a bare record is ignored", K.derive_reproduction(good, aid)["verdict"] != "REPRODUCED", K.derive_reproduction(good, aid)["verdict"])
    c.expect_reject("a non-expert cannot give the expert acceptance", lambda: K.grant(K.art[rr]["review"], human(K, "human:dev"), roles=("expert",)), "guard")
    K.grant(K.art[rr]["review"], human(K, "human:expert"), roles=("expert",))
    c.expect("five-seed replay within the contract tolerance and CI, accepted by the expert, is REPRODUCED", K.derive_reproduction(rr, aid)["verdict"] == "REPRODUCED", K.derive_reproduction(rr, aid))
    r1 = K.record_replay(one, aid, rt); K.grant(K.art[r1]["review"], human(K, "human:expert"), roles=("expert",))
    c.expect("one-seed replay with its own rel_tol is not REPRODUCED (contract seeds and tolerance bind)", K.derive_reproduction(r1, aid)["verdict"] != "REPRODUCED", K.derive_reproduction(r1, aid)["verdict"])
    r0 = K.record_replay(dict(base, numeric_comparisons=[]), aid, rt); K.grant(K.art[r0]["review"], human(K, "human:expert"), roles=("expert",))
    c.expect("no comparison for the contract metric is not REPRODUCED", K.derive_reproduction(r0, aid)["verdict"] != "REPRODUCED", None)
    # behavioural preservation: dependency graph from the controller's code store, passed units from controller evidence
    K.env.workspace["p2c-1"] = {"model.py": [], "optimizer.py": ["model.py"], "train.py": ["optimizer.py"]}; K.complete_run(rt, "p2c-1", token=K.db["task"][rt]["lease_token"])
    for u in ("U-model", "U-opt", "U-train"): K.record_evidence(rt, u, "PASS")
    units = {"U-model": ["model.py"], "U-opt": ["optimizer.py"], "U-train": ["train.py"]}
    t = {"target_files": ["model.py"], "protected_region_edits": [{"unit_id": "U-model", "approval_ref": "apr_none", "justification": "fix eq. 3"}], "reverify_units": ["U-model", "U-opt", "U-train"]}
    K.env.run_failures[rt] = {"TEST_FAILED"}; K.record_diagnosis(rt, [])      # review round 23: repair follows a controller diagnosis (P25)
    tk1 = K.propose_repair_ticket(t, "p2c-1", units, rt)
    c.expect_reject("repair ticket with a protected edit is refused before its own REVIEW approval is granted (SR-20)", lambda: K.admit_repair_ticket(tk1), "semantic", "without authorisation")
    other = K.request_approval("REVIEW", ("artifact", aid), requested_by=rt); K.grant(other, human(K, "human:expert"), roles=("expert",))
    c.expect_reject("an unrelated GRANTED REVIEW approval does not authorise the edit (reviewer 2, A9)", lambda: K.admit_repair_ticket(tk1), "semantic", "without authorisation")
    K.grant(K.art[tk1]["review"], human(K, "human:expert"), roles=("expert",))
    c.expect("repair ticket with its own GRANTED REVIEW approval and the full impact closure is admitted", K.admit_repair_ticket(tk1) == tk1, K.art[tk1]["status"])
    tk2 = K.propose_repair_ticket(dict(t, target_files=["optimizer.py"], protected_region_edits=[], reverify_units=["U-opt"]), "p2c-1", units, rt)
    c.expect_reject("re-verification closure is computed from the observed imports: omitting U-train is refused (reviewer 2, A9b)", lambda: K.admit_repair_ticket(tk2), "semantic", "impact closure")
    return c


EXCURSIONS = [deployed_rollback, paper_to_code, middleware_hooks, trace_and_regression, harness_promotion, nversion, task_and_run, gates_and_waivers, requirements_and_project, rollback_failure, remaining_proposals, merge_positive]

def run_all(root):
    out = []
    for f in EXCURSIONS:
        try: c = f(root)
        except Exception as e:
            import traceback; c = Case(f.__name__); c.checks.append({"check": "excursion ran", "expected": "no error", "observed": f"{type(e).__name__}: {str(e)[:300]} @ {traceback.format_exc().splitlines()[-3][:200]}", "pass": False})
        out.append(c)
    return out
