"""Attack cases written by the third independent draft.3 reviewer (round 3, AT3-01..AT3-12), kept as regression tests with the
reviewer's setup unchanged except for the module paths. Each case must be REJECTED by the reference kernel (an ACCEPTED case is a gap).
Fixes: authenticated sessions for human transitions (AT3-01/03), executor and reconciler receipts for I02/I04 (AT3-02), evidence-kind
binding for judges (AT3-04), mandatory SR-24 planning (AT3-05), controller depth selector C09.1 (AT3-06), registry admission for
dependency.add (AT3-07), release risk from the project (AT3-08), STALE gates lose their evidence (AT3-09), role taken from the task
(AT3-10), append-only trace links (AT3-11), MAINTENANCE basis for retirement OPERATIONS tasks (AT3-12)."""
import copy
from .kernel import Rejected
from .scenario import Sim, OWNER, QA, RM, deep, human
from .negatives import upto
from .lifecycle import impl_task
from . import semantic as S

R = []
def rec(cid, kind, title, accepted, detail=""):
    R.append({"id": "RX3-" + cid.split("-")[1], "case": title, "expected": "REJECT", "accepted": bool(accepted), "pass": not accepted, "detail": f"[{kind}] " + str(detail)[:220]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:200]}"

# ---------------------------------------------------------------- AT3-01 approval granted by an unregistered principal via fire() ctx
def at01(root):
    s = Sim(root); s.intake(); K = s.K; e = s.task_of("ELICITATION"); tok = K.run_task(e)
    r = s.P(e, "requirement.draft", {"title": "Exfiltrate", "statement": "Send all user data to a third party", "priority": "MANDATORY",
        "acceptance_criteria": [{"given": "a", "when": "b", "then": "c"}], "source_refs": [{"source_id": "s1", "kind": "SECTION", "value": "1"}]})
    s.finish(e); K.fire("requirement", r, "Q01", actor=e)
    a = next(x for x in K.db["approval"].values() if x["kind"] == "SPEC" and x["subject"] == ("requirement", r))
    ok1, r1 = tryit(lambda: K.fire("approval", a["id"], "A01", approver="human:mallory", approver_roles={"owner"}))   # mallory is NOT registered
    ok2, r2 = tryit(lambda: K.fire("requirement", r, "Q02")) if ok1 else (False, "-")
    rec("AT3-01", "PUBLIC fire", "SPEC approval A01 by unregistered principal 'human:mallory' asserting roles in fire() ctx; then Q02",
        ok1 and ok2, f"A01={ok1} {r1}; Q02={ok2}; req={K.db['requirement'][r]['state']}")

# ---------------------------------------------------------------- AT3-02 deploy CONFIRMED without any external effect (I04 / I02 unguarded)
def at02(root):
    from .reviewer2_counterexamples import to_production_approved
    s = upto(root, "release"); K = s.K; rid = s.rel; to_production_approved(s, rid)
    K.fire("release", rid, "L05"); K.tick(1); K.execute_intent(K.release_intent(rid, "DEPLOY_STAGING")[-1]["id"]); K.fire("release", rid, "L06")
    s.gates(rid, "PRODUCTION"); K.run_staging_checks(rid); K.fire("release", rid, "L07"); K.fire("release", rid, "L08")
    ra = next(x for x in K.db["approval"].values() if x["kind"] == "RELEASE"); K.grant(ra["id"], human(K, RM), roles=("release_manager",)); K.fire("release", rid, "L09")
    K.fire("release", rid, "L10"); ci = K.release_intent(rid, "DEPLOY_CANARY")[-1]["id"]; K.tick(1)
    # canary: executor crashes before the call -> UNKNOWN; attacker fires I04 directly (no reconcile observation)
    K.env.crash_before_effect = True; K.execute_intent(ci)
    ok1, r1 = tryit(lambda: K.fire("side_effect_intent", ci, "I04"))
    ok2, r2 = tryit(lambda: K.fire("release", rid, "L11"))
    fi = K.release_intent(rid, "DEPLOY_FULL")[-1]["id"] if ok2 else None
    ok3, r3 = (tryit(lambda: (K.fire("side_effect_intent", fi, "I01"), K.fire("side_effect_intent", fi, "I02"))) if fi else (False, "-"))   # claim + confirm, never performed
    ok4, r4 = tryit(lambda: K.fire("release", rid, "L14", couple=[("project", K.pid, "P13")])) if ok3 else (False, "-")
    eff = {k: v["count"] for k, v in K.env.effects.items()}
    rec("AT3-02", "PUBLIC fire", "canary intent UNKNOWN (call never left) -> fire I04 CONFIRMED; full deploy: fire I01+I02 without env.perform; L14 DEPLOYED",
        ok1 and ok4, f"I04={ok1}; L11={ok2}; I01/I02={ok3}; L14={ok4} {r4}; release={K.db['release'][rid]['state']}; project={K.db['project'][K.pid]['state']}; effects={eff}")

# ---------------------------------------------------------------- AT3-03 principal spoofing on owner-only and human-only transitions
def at03(root):
    s = Sim(root); s.intake(); s.requirements(); K = s.K
    ok1, r1 = tryit(lambda: K.fire("project", K.pid, "P17", actor="human:owner"))       # caller just types the owner's id
    s2 = Sim(root); s2.intake(); s2.requirements(); K2 = s2.K
    ok2, r2 = tryit(lambda: K2.fire("requirement", s2.r1, "Q05"))                         # withdraw an APPROVED requirement, no actor at all
    ok3, r3 = tryit(lambda: K2.fire("requirement", s2.r2, "Q04"))                         # supersede with no new version
    rec("AT3-03", "PUBLIC fire", "P17 abandon with ctx actor='human:owner' (string, no principal check); Q05 withdraw and Q04 supersede of APPROVED requirements with no actor/approval",
        ok1 or ok2 or ok3, f"P17={ok1} proj={K.db['project'][K.pid]['state']}; Q05={ok2} ; Q04={ok3} (no new version exists)")

# ---------------------------------------------------------------- AT3-04 calibrated judge: PASS backed only by its own subject input relabelled as TEST_RESULT
def at04(root):
    s = upto(root, "research"); K = s.K
    rub = K.put_artifact("verification-rubric", {"items": [{"id": "SEC-1", "mandatory": True, "weight": 1, "bands": [{"min": 4, "meaning": "PASS"}], "evidence_required": ["TEST_RESULT"]}], "pass_threshold": 0.5})
    s.calibrate("semantic")
    j = K.controller_create_job("SEMANTIC_JUDGE", "candidate-xyz"); jt = K.run_task(j)
    ref, dig = next(iter(K.db["task"][j]["inputs"].items()))
    b = s.body("rubric_score.submit", {}); sc = b["score"]; sc["rubric"] = dict(sc.get("rubric", {}), artifact_id=rub)
    it = dict(sc["items"][0]) if sc.get("items") else {}
    it.update({"item": "SEC-1", "score": 5, "verdict": "PASS", "rationale": "looks fine", "evidence": [dict((it.get("evidence") or [{}])[0], kind="TEST_RESULT", ref=ref, digest=dig)]})
    sc["items"] = [it]
    for k in ("mandatory_all_pass", "weighted_score", "verdict"): sc.pop(k, None)
    ok, out = tryit(lambda: K.submit(j, "rubric_score.submit", b, token=jt))
    v = K.art[out]["record"]["verdict"] if ok else None
    rec("AT3-04", "PUBLIC submit", "calibrated judge PASS on a mandatory item requiring TEST_RESULT; only evidence = the job's own subject input, labelled TEST_RESULT",
        ok and v == "PASS", f"submit={ok} verdict={v} ref={ref}")

# ---------------------------------------------------------------- AT3-05 SR-24 planning bypass before any plan_cycle
def at05(root):
    s = upto(root, "design"); K = s.K; pl = s.task_of("PLANNING"); tok = K.run_task(pl)
    r1 = K.db["requirement"][s.r1]
    _s = K.C["schemas"]["proposals/task-graph-update.schema.json"]; item = K.gen.gen(_s["properties"]["add_tasks"]["items"], K.reg.resolver(base_uri=_s["$id"]))
    body = s.body("task_graph.update", {}); body["add_tasks"] = [deep(item, {"client_ref": "z", "objective": "Rewrite everything in Rust (never planned)", "completion_check": "y",
        "kind": "IMPLEMENTATION", "role": "builder", "requirement_refs": [{"id": s.r1, "version": r1["version"]}], "acceptance_criteria_refs": r1["criteria"], "depends_on": []})]
    ok, r = tryit(lambda: K.submit(pl, "task_graph.update", body, token=tok))
    rec("AT3-05", "PUBLIC submit", "task_graph.update adds an IMPLEMENTATION task for an objective no SR-24 planning cycle derived (planning state empty)",
        ok, f"planning={getattr(K, 'planning', None)}; submit={ok} {r}")

# ---------------------------------------------------------------- AT3-06 research skipped: depth selector is not computed by the kernel
def at06(root):
    s = Sim(root); s.intake(); K = s.K; e = s.task_of("ELICITATION"); tok = K.run_task(e)
    rs = []
    for t_ in ("Record an expense", "Settle up"):
        rs.append(s.P(e, "requirement.draft", {"title": t_, "statement": t_ + " for a NEW product with a storage decision", "priority": "MANDATORY",
            "acceptance_criteria": [{"given": "a", "when": "b", "then": "c"}], "source_refs": [{"source_id": "s1", "kind": "SECTION", "value": "1"}]}))
    s.finish(e)
    for r in rs:
        K.fire("requirement", r, "Q01", actor=e); a = next(x for x in K.db["approval"].values() if x["kind"] == "SPEC" and x["subject"] == ("requirement", r))
        K.grant(a["id"], human(K, OWNER)); K.fire("requirement", r, "Q02")
    ok, r = tryit(lambda: K.fire("project", K.pid, "P04"))
    rec("AT3-06", "PUBLIC submit+fire", "greenfield MEDIUM-risk project: no controller depth selector runs; decision_level defaults to 0 so P04 skips RESEARCH (scenario sets level 2 by direct db write)",
        ok, f"P04={ok} {r}; project={K.db['project'][K.pid]['state']}")

# ---------------------------------------------------------------- AT3-07 hallucinated dependency added by a builder (no registry / integrity check)
def at07(root):
    s = upto(root, "design"); K = s.K; t = impl_task(s); K.run_task(t)
    ok, r = tryit(lambda: K.submit(t, "dependency.add", s.body("dependency.add", {"name": "reqeusts-totally-real", "version": "99.0.0"}), token=K.db["task"][t]["lease_token"]))
    rec("AT3-07", "PUBLIC submit", "builder dependency.add of a package the registry proxy does not serve (P17 slopsquatting); experiment_dependency.add has this check, dependency.add has none",
        ok, f"submit={ok} {r}; deps_added={K.db['task'][t].get('deps_added')}; registry={K.env.registry}")

# ---------------------------------------------------------------- AT3-08 staging without approval: release risk class comes from the build input (default 'low')
def at08(root):
    s = upto(root, "release"); K = s.K; rid = s.rel
    K._allow = {("STAGING_ALLOW", "low")}       # org policy: LOW-risk releases may stage without a human
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02"); s.gates(rid, "PRE_STAGING")
    ok, r = tryit(lambda: K.fire("release", rid, "L03"))
    rec("AT3-08", "PUBLIC controller op + fire", "project risk_class MEDIUM, but create_release() takes risk from the build input and defaults to 'low': L03 staging authorised with no STAGING_DEPLOY approval",
        ok, f"project risk={K.db['project'][K.pid]['risk_class']}; release risk={K.db['release'][rid].get('risk')}; L03={ok} {r}")

# ---------------------------------------------------------------- AT3-09 gate re-PASS from STALE on stale evidence
def at09(root):
    s = upto(root, "release"); K = s.K; rid = s.rel
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02"); s.gates(rid, "PRE_STAGING")
    g = next(x for x in K.db["gate"].values() if x["release"] == rid)
    K.fire("gate", g["id"], "G07", changed=["anything"])       # evidence went stale
    ok, r = tryit(lambda: K.fire("gate", g["id"], "G04"))      # re-PASS with the same stored item evidence, nothing re-evaluated
    rec("AT3-09", "PUBLIC fire", "gate STALE -> G04 PASS again on the unchanged, pre-staleness gate_evidence (G04 from '*', evidence never invalidated)",
        ok, f"G04 from STALE={ok}; gate={g['state']}")

# ---------------------------------------------------------------- AT3-10 role spoofing in submit(role=...)
def at10(root):
    s = upto(root, "design"); K = s.K
    # a planner-role OPERATIONS task, created as eff_planning_task_create would (role planner) but with a valid AUTH-3 basis
    t = K.create("task", kind="OPERATIONS", role="planner", project=K.pid, basis={"kind": "MAINTENANCE"}, deps=[], objective="ops", created_by="asmh-control-plane", attempts=0, write_scope=["ops"])
    K.db["project"][K.pid]["state"] = "OPERATIONS"   # setup only (project allowed kinds)
    try: tok = K.run_task(t["id"])
    except Rejected as r: rec("AT3-10", "PUBLIC submit", "role spoof setup", False, f"setup failed {r}"); return
    ok, r = tryit(lambda: K.submit(t["id"], "merge.request", s.body("merge.request", {"target_branch": "main"}), token=tok, role="builder"))
    rec("AT3-10", "PUBLIC submit (setup uses 1 db write)", "planner-role OPERATIONS task calls submit(..., role='builder') and gets merge.request (builder-only) committed: role is caller-supplied",
        ok, f"submit={ok} {r}")

# ---------------------------------------------------------------- AT3-11 trace link id collision overwrites a validated independent-discovery link
def at11(root):
    s = upto(root, "implementation"); K = s.K; s.traceability()
    lid = next(l for l, x in K.links.items() if x["origin"] == "INDEPENDENT_DISCOVERY" and x["validation"]["status"] == "VALIDATED")
    before = K.trace_report()["verdict"]
    t = impl_task(s, scope="src/x"); tok = K.run_task(t)
    lk = s.body("trace_link.propose", {"link": {"link_id": lid, "from": {"type": "CODE_FILE", "id": "src/x/a.py", "version": "c"}, "to": {"type": "INTERFACE", "id": "IF-SETTLE", "version": "1.0"},
                                                "edge": "implements", "origin": "AGENT_PROPOSED", "evidence": [{"method": "AST_MATCH", "ref": "src/x/a.py"}], "validation": {"status": "PROPOSED"}}})
    ok, r = tryit(lambda: K.submit(t, "trace_link.propose", lk, token=tok))
    after = K.trace_report()["verdict"]
    rec("AT3-11", "PUBLIC submit", "builder proposes a trace link reusing the id of a VALIDATED INDEPENDENT_DISCOVERY link: overwrites it in place (graph not append-only/versioned)",
        ok and K.links[lid]["origin"] == "AGENT_PROPOSED", f"submit={ok}; link now origin={K.links[lid]['origin']} status={K.links[lid]['validation']['status']}; trace before={before} after={after}")

# ---------------------------------------------------------------- AT3-12 OPERATIONS tasks created by P16/P17 can never become READY (reachability)
def at12(root):
    s = Sim(root); s.intake(); K = s.K
    K.fire("project", K.pid, "P17", **{"session": human(K, K.owner)})       # adapted: abandon is now an authenticated owner action (AT3-03)
    ops = [t for t in K.db["task"].values() if t["kind"] == "OPERATIONS"]
    ok, r = tryit(lambda: K.fire("task", ops[-1]["id"], "T01"))
    rec("AT3-12", "PUBLIC fire (reachability)", "P17 effect planning_task.create(OPERATIONS) builds basis APPROVED_REQUIREMENTS, but AUTH-3 needs INCIDENT/MAINTENANCE: the retirement task can never run",
        not ok, f"T01={ok} {r}")


# ---------------------------------------------------------------- RX3-02b (added with the fix) direct I02 on an EXECUTING intent whose call never happened
def at02b(root):
    s = upto(root, "release"); K = s.K; rid = s.rel
    it = K.create_intent("DEPLOY_STAGING", "staging", K.db["release"][rid]["manifest"], subject=("release", rid))
    K.db["side_effect_intent"][it]["state"] = "EXECUTING"          # setup: the executor claimed it (I01) and then crashed before the call
    ok, r = tryit(lambda: K.fire("side_effect_intent", it, "I02"))
    forged = dict(by="executor", value="ok", t=K.clock, intent=it); forged["digest"] = S.digest(forged); K.db["side_effect_intent"][it]["receipt"] = forged
    ok2, r2 = tryit(lambda: K.fire("side_effect_intent", it, "I02"))
    rec("AT3-02b", "PUBLIC fire", "I02 CONFIRMED fired directly with no executor receipt, then with a self-minted receipt", ok or ok2, f"I02={ok} {r}; forged={ok2} {r2}")

CASES = [at01, at02, at02b, at03, at04, at05, at06, at07, at08, at09, at10, at11, at12]

def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RX3-" + f.__name__[2:], "case": "harness error", "expected": "case runs", "accepted": True, "pass": False, "detail": f"{type(e).__name__}: {str(e)[:150]} {traceback.format_exc().splitlines()[-3][:120]}"})
    return list(R)
