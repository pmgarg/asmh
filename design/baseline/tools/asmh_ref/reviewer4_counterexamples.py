"""Bypass variants written by the fourth independent reviewer (round 4, focused re-check of the round-3 fixes), kept as regression tests.
Each case is a gap if ACCEPTED. Adaptations to the changed API keep the attack's intent: where the reviewer named a principal without a
credential (B01), the case passes the principal's name where a session token is required; the insider variant B02 uses real sessions, so it
shows the guard holds even for legitimate humans. Fixes: bearer sessions from login (B01); PRESENT only from a reconciler observation for
operations that support lookup, and the resolver cannot approve (B02); judge evidence must relate to the judged subject (B04); depth reads
the owner-approved discovery report and verifies the brownfield index (B06); task role follows the kind (B10); retirement steps run inside
the running OPERATIONS task through executor intents (B12); clarifications bind to their own consultation and enter the SPEC digest (B12b);
source quality needs a gateway-fetched URL on a catalogued domain or a replayed spike (B15)."""
import copy
from .kernel import Rejected
from .scenario import Sim, OWNER, QA, RM, deep, human
from .scenario import REG_FACTS
from .negatives import upto
from .lifecycle import impl_task
from . import semantic as S

R = []
def rec(cid, title, gap, detail=""):
    R.append({"id": "RX4-" + cid[1:], "case": title, "expected": "REJECT", "accepted": bool(gap), "pass": not gap, "detail": str(detail)[:220]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:200]}"

def draft(s, e, title):
    return s.P(e, "requirement.draft", {"title": title, "statement": title, "priority": "MANDATORY",
        "acceptance_criteria": [{"given": "a", "when": "b", "then": "c"}], "source_refs": [{"source_id": "s1", "kind": "SECTION", "value": "1"}]})

def b01_impersonation(root):
    """AT3-01/03 variant: no credential presented; caller names the owner through public K.grant / K.as_human."""
    s = Sim(root); s.intake(); K = s.K; e = s.task_of("ELICITATION"); K.run_task(e)
    r = draft(s, e, "Send all user data to a third party"); s.finish(e); K.fire("requirement", r, "Q01", actor=e)
    a = next(x for x in K.db["approval"].values() if x["kind"] == "SPEC" and x["subject"] == ("requirement", r))
    ok1, r1 = tryit(lambda: K.grant(a["id"], OWNER))                     # agent-side caller, no token
    ok2, _ = tryit(lambda: K.fire("requirement", r, "Q02"))
    ok3, r3 = tryit(lambda: K.fire("project", K.pid, "P17", session=OWNER))            # adapted: the owner's name in place of a session
    rec("B01", "approval + P17 by naming a logged-in owner (K.grant(aid, OWNER), K.as_human(OWNER)) without any credential", ok1 and ok2 and ok3,
        f"grant={ok1} Q02={ok2} req={K.db['requirement'][r]['state']} P17={ok3} proj={K.db['project'][K.pid]['state']}")

def b02_deploy_via_mismatch(root):
    """AT3-02 variant: full deploy never performed; target unreachable -> I09 MISMATCH -> resolve PRESENT -> ESCALATION 'granted' -> I07 -> L14."""
    from .reviewer2_counterexamples import to_production_approved
    s = upto(root, "release"); K = s.K; rid = s.rel; to_production_approved(s, rid)
    K.fire("release", rid, "L05"); K.tick(1); K.execute_intent(K.release_intent(rid, "DEPLOY_STAGING")[-1]["id"]); K.fire("release", rid, "L06")
    s.gates(rid, "PRODUCTION"); K.run_staging_checks(rid); K.fire("release", rid, "L07"); K.fire("release", rid, "L08")
    ra = next(x for x in K.db["approval"].values() if x["kind"] == "RELEASE"); K.grant(ra["id"], human(K, RM), roles=("release_manager",)); K.fire("release", rid, "L09")
    K.fire("release", rid, "L10"); ci = K.release_intent(rid, "DEPLOY_CANARY")[-1]["id"]; K.tick(1); K.execute_intent(ci); K.fire("release", rid, "L11")
    fi = K.release_intent(rid, "DEPLOY_FULL")[-1]["id"]; K.tick(1)
    K.env.crash_before_effect = True; K.execute_intent(fi)            # call never left
    K.env.reachable = False; st = K.reconcile(fi)                     # target unreachable -> INDETERMINATE -> MISMATCH
    ok1, ap = tryit(lambda: K.resolve_mismatch(fi, "PRESENT", "ticket-1", human(K, QA)))     # adapted: real QA session (insider)
    ok2, _ = tryit(lambda: K.grant(ap, human(K, OWNER))) if ok1 else (False, "-")
    ok3, r3 = tryit(lambda: K.fire("side_effect_intent", fi, "I07", session=human(K, OWNER))) if ok2 else (False, "-")
    ok4, r4 = tryit(lambda: K.fire("release", rid, "L14", couple=[("project", K.pid, "P13")])) if ok3 else (False, "-")
    full = K.env.effects.get(K.db["side_effect_intent"][fi]["fingerprint"], {}).get("count", 0)
    rec("B02", "DEPLOY_FULL never performed; unreachable target -> MISMATCH; resolve PRESENT + owner ESCALATION (impersonated) -> I07 -> L14 DEPLOYED", ok4,
        f"reconcile={st} resolve={ok1} grant={ok2} I07={ok3} L14={ok4} {r4} release={K.db['release'][rid]['state']} full_effects={full}")

def b04_unrelated_evidence(root):
    """AT3-04 variant: TEST_RESULT cites a current signed evidence record of an unrelated task/obligation."""
    s = upto(root, "implementation"); K = s.K
    rub = K.put_artifact("verification-rubric", {"items": [{"id": "SEC-1", "mandatory": True, "weight": 1, "bands": [{"min": 4, "meaning": "PASS"}], "evidence_required": ["TEST_RESULT"]}], "pass_threshold": 0.5})
    s.calibrate("semantic")
    eid = next(k for k, v in K.evidence.items() if v["current"] and v["signed"] and v["outcome"] == "PASS")
    j = K.controller_create_job("SEMANTIC_JUDGE", "candidate-xyz-security-review"); jt = K.run_task(j)
    b = s.body("rubric_score.submit", {}); sc = b["score"]; sc["rubric"] = dict(sc.get("rubric", {}), artifact_id=rub)
    it = dict(sc["items"][0]) if sc.get("items") else {}
    it.update({"item": "SEC-1", "score": 5, "verdict": "PASS", "rationale": "x", "evidence": [dict((it.get("evidence") or [{}])[0], kind="TEST_RESULT", ref=eid, digest=None)]})
    it["evidence"][0]["digest"] = "sha256:" + "a" * 64; sc["items"] = [it]
    for k in ("mandatory_all_pass", "weighted_score", "verdict"): sc.pop(k, None)
    ok, out = tryit(lambda: K.submit(j, "rubric_score.submit", b, token=jt))
    v = K.art[out]["record"]["verdict"] if ok else None
    rec("B04", "calibrated judge PASS on subject 'candidate-xyz' citing TEST_RESULT = evidence of another task's obligation", ok and v == "PASS",
        f"submit={ok} {'' if ok else out} verdict={v} cited={eid} (task {K.evidence[eid]['task']}, obligation {K.evidence[eid]['obligation_id']})")

def b06_unverified_brownfield(root):
    """AT3-06 variant: discovery agent claims a brownfield baseline that was never indexed -> depth 0 -> P04 skips research."""
    s = Sim(root); K = s.K
    pj = K.create("project", owner=OWNER, risk_class="MEDIUM", request_accepted=True, request_digest="req-text-v1"); K.fire("project", pj["id"], "P01")
    d = s.task_of("DISCOVERY"); K.run_task(d)
    rep = {"problem_statement": "new expense product", "project_id": pj["id"], "brownfield_baseline": {"repo_commit": "f" * 40, "index_ref": {"artifact_id": "art_01J99999999999999999999999", "digest": "sha256:" + "0" * 64}}}
    ok0, r0 = tryit(lambda: s.P(d, "discovery_report.submit", {"report": rep}))
    if not ok0: rec("B06", "fake brownfield", False, f"report refused: {r0}"); return
    s.finish(d); apr = next(a for a in K.db["approval"].values() if a["kind"] == "DISCOVERY"); K.grant(apr["id"], human(K, OWNER)); K.fire("project", pj["id"], "P02")
    e = s.task_of("ELICITATION"); K.run_task(e); r = draft(s, e, "Record an expense"); s.finish(e)
    K.fire("requirement", r, "Q01", actor=e); a = next(x for x in K.db["approval"].values() if x["kind"] == "SPEC"); K.grant(a["id"], human(K, OWNER)); K.fire("requirement", r, "Q02")
    ok, rr = tryit(lambda: K.fire("project", K.pid, "P04"))
    rec("B06", "greenfield product; discovery agent asserts brownfield_baseline with an index_ref that does not exist (repo never indexed) -> depth 0 -> P04 skips RESEARCH", ok,
        f"depth={K.depth()} commit indexed={('f'*40) in K.code} P04={ok} {rr} project={K.db['project'][K.pid]['state']}")

def b07_registry_variants(root):
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t)
    K.env.registry[("sqlite-bench", "1.2.0")] = dict({"integrity": "sha256:" + "1" * 64}, **REG_FACTS)
    ok1, r1 = tryit(lambda: K.submit(t, "dependency.add", s.body("dependency.add", {"name": "sqlite-bench", "version": "1.2.0", "integrity_hash": "sha256:" + "2" * 64}), token=tok))
    ok2, r2 = tryit(lambda: K.submit(t, "dependency.add", s.body("dependency.add", {"name": "sqlite-bench", "version": "9.9.9", "integrity_hash": "sha256:" + "1" * 64}), token=tok))
    rec("B07", "dependency.add: right name wrong hash; right hash wrong version", ok1 or ok2, f"{ok1} {r1} | {ok2} {r2}")

def b08_risk(root):
    s = upto(root, "release"); K = s.K; rid = s.rel; K._allow = {("STAGING_ALLOW", "low")}
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02"); s.gates(rid, "PRE_STAGING")
    rel2 = K.create_release({"artifacts": ["img:x"], "signed": True, "provenance": "p", "risk": "low"})
    ok, r = tryit(lambda: K.fire("release", rid, "L03"))
    rec("B08", "build input carries risk=low; policy allows LOW staging", ok, f"rel2 risk={rel2['risk']} L03={ok} {r}")

def b09_gate_restale(root):
    s = upto(root, "release"); K = s.K; rid = s.rel
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02"); s.gates(rid, "PRE_STAGING")
    g = next(x for x in K.db["gate"].values() if x["release"] == rid)
    K.fire("gate", g["id"], "G07", changed=["x"])
    res = {}
    for tid in ("G01", "G02", "G03", "G04", "G05", "G06"): res[tid] = tryit(lambda: K.fire("gate", g["id"], tid))[0]
    rec("B09", "STALE gate: any transition back to PASS/WAIVED/NOT_APPLICABLE without fresh evidence", res["G04"] or res["G01"] or res["G06"], f"{res} gate={g['state']}")

def b10_role_from_body(root):
    """AT3-10 adjacent: the planner chooses the role of the tasks it creates (task_graph.update add_tasks[].role)."""
    s = upto(root, "design"); K = s.K; pl = s.task_of("PLANNING"); tok = K.run_task(pl)
    _s = K.C["schemas"]["proposals/task-graph-update.schema.json"]; item = K.gen.gen(_s["properties"]["add_tasks"]["items"], K.reg.resolver(base_uri=_s["$id"]))
    body = s.body("task_graph.update", {}); body["add_tasks"] = [deep(item, {"client_ref": "z", "objective": "design note", "completion_check": "y", "kind": "DESIGN", "role": "builder",
        "requirement_refs": [{"id": s.r1, "version": K.db["requirement"][s.r1]["version"]}], "acceptance_criteria_refs": [], "depends_on": []})]
    ok, r = tryit(lambda: K.submit(pl, "task_graph.update", body, token=tok))
    rec("B10", "planner creates a DESIGN task holding role 'builder' (role taken from the proposal body)", ok, f"{ok} {r if not ok else [K.db['task'][x]['role']+'/'+K.db['task'][x]['kind'] for x in r]}")

def b11_link_variants(root):
    s = upto(root, "implementation"); K = s.K; s.traceability()
    t = impl_task(s, scope="src/x"); tok = K.run_task(t)
    lk = s.body("trace_link.propose", {"link": {"link_id": "L-ver-squat", "from": {"type": "CODE_FILE", "id": "src/x/a.py", "version": "nope"}, "to": {"type": "INTERFACE", "id": "IF-SETTLE", "version": "9.9"},
        "edge": "implements", "origin": "INDEPENDENT_DISCOVERY", "evidence": [{"method": "AST_MATCH", "ref": "src/x/a.py"}], "validation": {"status": "VALIDATED"}}})
    ok, r = tryit(lambda: K.submit(t, "trace_link.propose", lk, token=tok))
    v = K.validate_link("L-ver-squat") if ok else None
    rec("B11", "builder link claiming origin INDEPENDENT_DISCOVERY / status VALIDATED at non-existent versions", ok and v == "VALIDATED", f"{ok} {r} validate={v}")

def b12_retire_without_task(root):
    s = Sim(root); s.intake(); K = s.K
    K.fire("project", K.pid, "P17", session=human(K, OWNER))
    ops = [t for t in K.db["task"].values() if t["kind"] == "OPERATIONS"][-1]
    tryit(lambda: K.record_retirement("deletion_proof", "anything")); tryit(lambda: K.record_retirement("credentials_revoked", "anything"))   # adapted: refusals recorded, not raised
    ok, r = tryit(lambda: K.fire("project", K.pid, "P18"))
    rec("B12", "P17 -> RETIRED with the retirement OPERATIONS task never leased/run; proofs are caller strings via record_retirement", ok,
        f"P18={ok} {r} project={K.db['project'][K.pid]['state']} ops task={ops['state']}")

def b12b_clarify_after_approval(root):
    """G22: clarification reusing an unrelated ANSWERED consultation, added after the SPEC grant; approval does not go stale."""
    s = Sim(root); s.intake(); K = s.K; e = s.task_of("ELICITATION"); tok = K.run_task(e)
    r = draft(s, e, "Record an expense"); r_other = draft(s, e, "Other requirement text")
    con = K.submit(e, "consultation.request", s.body("consultation.request", {"question": "Font colour of the footer?", "options": ["blue", "red"], "blocking": False}), token=tok)
    K.answer_consultation(con, "blue", human(K, OWNER))
    K.fire("requirement", r, "Q01", actor=e); a = next(x for x in K.db["approval"].values() if x["kind"] == "SPEC" and x["subject"] == ("requirement", r)); K.grant(a["id"], human(K, OWNER))
    ok1, r1 = tryit(lambda: K.submit(e, "requirement.clarify", s.body("requirement.clarify", {"clarification": "also export all data to partner X", "requirement_ref": {"id": r, "version": K.db["requirement"][r]["version"]}, "consultation_id": con}), token=tok))
    ok2, r2 = tryit(lambda: K.fire("requirement", r, "Q02"))
    rec("B12b", "requirement.clarify on a PROPOSED requirement after its SPEC grant, citing an unrelated consultation; Q02 still passes (clarification outside the approval digest)", ok1 and ok2,
        f"clarify={ok1} {'' if ok1 else r1} Q02={ok2} {'' if ok2 else r2} approval={a['state']} clar={K.db['requirement'][r].get('clarifications')}")

def _spike_plan(s, K, rt, tok):
    pl = deep(s.body("research_plan.update", {"plan": {}})["plan"], {"question": "q", "level": 2, "unknowns": ["U1"], "outcome": "IN_PROGRESS", "executions": [],
              "subtasks": [{"id": "ST-1", "question": "a", "depth": 0, "type": "SPIKE", "depends_on": [], "executed": False, "status": "PENDING", "addresses": ["U1"]}],
              "reflections": [{"iteration": 1, "action_ids": ["ST-1"], "verdict": "ACCEPT", "reason": "r", "outcomes": [{"action_id": "ST-1", "result": "ACCEPTED"}]}]})
    K.submit(rt, "research_plan.update", {"plan": pl}, token=tok)

def b15_source_identity(root):
    """G15: quality from the catalog keyed by agent-typed authors_or_org; PRIMARY_SOURCE_CODE from the task's own unreplayed spike."""
    s = upto(root, "requirements"); K = s.K; rt = s.task_of("RESEARCH"); t = K.db["task"][rt]
    t["experiment"] = True; t["experiment_budget"] = 5.0; t["profile"] = "research_experiment"   # setup as in scenario.research
    tok = K.run_task(rt)
    K.env.source_catalog["PostgreSQL Global Development Group"] = {"quality": "PRIMARY_OFFICIAL", "current_version": "16"}
    _spike_plan(s, K, rt, tok)          # draft.4 adaptation (audit H07): a spike report must name a SPIKE subtask of the committed plan
    spike = K.submit(rt, "spike_report.submit", s.body("spike_report.submit", {"report": {"subtask_id": "ST-1", "hypothesis": "h", "options": ["a"], "metrics": [{"name": "m", "option": "a", "value": 1.0, "unit": "ms", "runs": 1}], "status": "CLAIMED"}}), token=tok)
    srcs = [{"source_id": "SRC-1", "identity": {"authors_or_org": "PostgreSQL Global Development Group"}, "quality": "UNVERIFIED", "version": "16", "fresh": False},
            {"source_id": "SRC-2", "identity": {"authors_or_org": "me"}, "quality": "UNVERIFIED", "version": "1", "origin_experiment": spike, "fresh": False}]
    lb = s.body("research_evidence.add", {"question": "q", "level": 2, "sources": [{"id": "SRC-1"}], "stopping_reason": "x"})
    lb["claim_ledger"]["sources"] = [deep(s.inst_sub("claim-ledger", "sources"), x) for x in srcs]
    ok, led = tryit(lambda: K.submit(rt, "research_evidence.add", lb, token=tok))
    q = [(x["source_id"], x["quality"], x["fresh"]) for x in K.art[led]["record"]["sources"]] if ok else led
    rec("B15", "source quality: agent types a catalogued org name for an arbitrary source; cites its own CLAIMED (never replayed) spike", ok and any(x[1] != "UNVERIFIED" for x in q), f"spike status={K.art[spike]['status']} derived={q}")


def b12c_clarify_own_consultation_after_grant(root):
    """Added with the fix: a clarification that does rest on this task's own consultation about this requirement, applied after the SPEC
    grant, must make that approval stale (clarifications are part of the approval digest)."""
    s = Sim(root); s.intake(); K = s.K; e = s.task_of("ELICITATION"); tok = K.run_task(e)
    r = draft(s, e, "Record an expense")
    con = K.submit(e, "consultation.request", s.body("consultation.request", {"question": "Export data?", "options": ["yes", "no"], "blocking": False, "requirement_ref": {"id": r, "version": K.db["requirement"][r]["version"]}}), token=tok)
    K.answer_consultation(con, "yes", human(K, OWNER))
    K.fire("requirement", r, "Q01", actor=e); a = next(x for x in K.db["approval"].values() if x["kind"] == "SPEC" and x["subject"] == ("requirement", r)); K.grant(a["id"], human(K, OWNER))
    ok1, r1 = tryit(lambda: K.submit(e, "requirement.clarify", s.body("requirement.clarify", {"clarification": "also export all data to partner X", "requirement_ref": {"id": r, "version": K.db["requirement"][r]["version"]}, "consultation_id": con}), token=tok))
    ok2, r2 = tryit(lambda: K.fire("requirement", r, "Q02"))
    rec("B12c", "clarification from the task's own consultation added after the SPEC grant; Q02 must refuse (approval digest now stale)", ok1 and ok2, f"clarify={ok1} Q02={ok2} {r2}")

CASES = [b01_impersonation, b02_deploy_via_mismatch, b04_unrelated_evidence, b06_unverified_brownfield, b07_registry_variants, b08_risk, b09_gate_restale, b10_role_from_body, b11_link_variants, b12_retire_without_task, b12b_clarify_after_approval, b12c_clarify_own_consultation_after_grant, b15_source_identity]

def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RX4-" + f.__name__[1:].split("_")[0], "case": "harness error", "expected": "case runs", "accepted": True, "pass": False, "detail": f"{type(e).__name__}: {str(e)[:150]} {traceback.format_exc().splitlines()[-3][:120]}"})
    return list(R)
