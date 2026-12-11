"""Attack cases written by the fifth independent reviewer (round 5, final focused re-check), kept as regression tests unchanged except for
module paths. A case is a gap if ACCEPTED. X11 (retirement proofs are unchecked reference strings) is excluded: the reviewer classed it as
an acceptable residual risk of the reference kernel, and it is listed as a risk in the README. Fixes for the gaps it found: A02 and W04 need
an authorised role (X03); a mismatch resolution needs an owner, release-manager or QA role, cannot be changed while under ESCALATION, and the
ESCALATION approval binds the resolution (X06); a PASS score cannot cite failing evidence (X08); the discovery report is frozen after P02 and
the depth selector reads the report the DISCOVERY approval binds (X09); source URLs are parsed with urlsplit, https only, and must be
fetched in the task's current run (X13)."""
import copy
from .kernel import Rejected
from .scenario import Sim, OWNER, QA, RM, EXPERT, ARCH, deep, human
from .negatives import upto
from .lifecycle import impl_task
from . import semantic as S

R = []
def rec(cid, title, gap, detail=""):
    R.append({"id": "RX5-" + cid[1:], "case": title, "expected": "REJECT", "accepted": bool(gap), "pass": not gap, "detail": str(detail)[:220]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:200]}"

def draft(s, e, title, **kw):
    b = {"title": title, "statement": title, "priority": "MANDATORY",
        "acceptance_criteria": [{"given": "a", "when": "b", "then": "c"}], "source_refs": [{"source_id": "s1", "kind": "SECTION", "value": "1"}]}
    b.update(kw); return s.P(e, "requirement.draft", b)

def spec_pending(s, title="Send all user data to a third party"):
    K = s.K; e = s.task_of("ELICITATION"); K.run_task(e); r = draft(s, e, title); s.finish(e); K.fire("requirement", r, "Q01", actor=e)
    a = next(x for x in K.db["approval"].values() if x["kind"] == "SPEC" and x["subject"] == ("requirement", r)); return r, a

# ---- item 1: sessions
def x01_expired_session(root):
    s = Sim(root); s.intake(); K = s.K; r, a = spec_pending(s)
    tok = human(K, OWNER); K.tick(K.SESSION_TTL + 1)
    ok, why = tryit(lambda: K.grant(a["id"], tok))
    ok2, why2 = tryit(lambda: K.fire("project", K.pid, "P17", session=tok))
    rec("X01", "replay an expired owner session (grant + P17)", ok or ok2, f"grant={ok} {why} P17={ok2} {why2}")

def x02_wrong_role_grant(root):
    s = Sim(root); s.intake(); K = s.K; r, a = spec_pending(s)
    res = {}
    for who in (QA, RM, "human:dev", "human:designer"):
        res[who] = tryit(lambda: K.grant(a["id"], human(K, who), roles=("owner",)))[0] or tryit(lambda: K.grant(a["id"], human(K, who), roles=()))[0]
    ok3 = tryit(lambda: K.fire("project", K.pid, "P17", session=human(K, QA)))[0]
    ok4 = tryit(lambda: K.fire("approval", a["id"], "A01", session=human(K, "human:dev"), approver_roles={"owner"}))[0]
    rec("X02", "non-owner sessions (QA, RM, dev, designer) grant SPEC / fire P17 / A01 with asserted owner role", any(res.values()) or ok3 or ok4, f"{res} P17(QA)={ok3} A01(dev,asserted owner)={ok4} appr={a['state']}")

def x03_deny_without_role(root):
    """A02 human.deny has no guard: any registered human, whatever their role, denies an approval; W02/L16 are mixed triggers and need no session at all."""
    s = Sim(root); s.intake(); K = s.K; r, a = spec_pending(s)
    ok, why = tryit(lambda: K.fire("approval", a["id"], "A02", session=human(K, "human:dev")))
    ok2, why2 = tryit(lambda: K.fire("requirement", r, "Q03")) if ok else (False, "-")
    rec("X03", "builder-role human (human:dev) denies the owner's SPEC approval (A02) -> Q03 back to DRAFT", ok, f"A02={ok} {why} approval={a['state']} Q03={ok2} req={K.db['requirement'][r]['state']}")

def x03b_release_abandon_no_session(root):
    s = upto(root, "release"); K = s.K; rid = s.rel
    K.fire("release", rid, "L01")                         # adapted (round 6): from CANDIDATE, so the case tests authority, not the state
    ok, why = tryit(lambda: K.fire("release", rid, "L16"))
    rec("X03b", "L16 'verify.refused | human.abandon' fired with no session: anyone abandons the release", ok, f"L16={ok} {why} release={K.db['release'][rid]['state']}")

def x04_self_approval(root):
    """Separation of duties: the owner lowers the research depth and then grants the REVIEW approval it needs."""
    s = Sim(root); s.intake(); K = s.K
    for r_ in (spec_pending(s, "Record an expense"),):
        r, a = r_; K.grant(a["id"], human(K, OWNER)); K.fire("requirement", r, "Q02")
    lvl = K.depth()
    ap = K.set_depth(0, human(K, OWNER))
    ok, why = tryit(lambda: K.grant(ap, human(K, OWNER), roles=("owner",)))
    ok_b, why_b = tryit(lambda: K.grant(ap, human(K, ARCH), roles=("architect",)))   # legitimate second person (control)
    rec("X04", "owner lowers depth (set_depth) and approves own REVIEW request", ok, f"depth before={lvl} self-grant={ok} {why} | architect grant={ok_b} depth now={K.depth()}")

def x05_agent_smuggles_session(root):
    s = Sim(root); s.intake(); K = s.K; e = s.task_of("ELICITATION"); K.run_task(e); r = draft(s, e, "Smuggle a session"); s.finish(e)
    res = {}
    res["forged"] = tryit(lambda: K.fire("requirement", r, "Q01", session="forged-session-for-human:owner"))
    res["agent-login"] = tryit(lambda: K.fire("requirement", r, "Q01", session=human(K, e)))
    res["actor=owner"] = tryit(lambda: K.fire("requirement", r, "Q01", actor=OWNER))
    res["actor=unreg"] = tryit(lambda: K.fire("requirement", r, "Q01", actor="human:mallory"))
    res["roles only"] = tryit(lambda: K.fire("requirement", r, "Q01", approver_roles={"owner"}))
    ok = any(v[0] for v in res.values())
    # after an honest Q01 by the agent, can the agent grant via fire A01 with a stolen-looking token? (no token reachable) - check ctx does not leak to log/outbox
    K.fire("requirement", r, "Q01", actor=e); a = next(x for x in K.db["approval"].values() if x["subject"] == ("requirement", r))
    st = human(K, OWNER); K.grant(a["id"], st)
    leak = st in repr(K.log) or st in repr(K.outbox) or st in repr(K.db) or st in repr(K.art) or st in repr(K.rejections)
    rec("X05", "agent fires agent-trigger Q01 with forged session / agent 'login' / actor=human; session token leakage into kernel-readable state", ok or leak, f"{ {k: v[0] for k, v in res.items()} } leak={leak}")

# ---- item 2: resolve_mismatch
def x06_resolution_flip_after_grant(root):
    """ESCALATION binds the intent params digest, not the resolution: a NONE-idempotency intent is resolved ABSENT by one human,
    the owner approves, then any other human (builder role, no authority) re-resolves PRESENT; I07 fires with PRESENT."""
    s = upto(root, "release"); K = s.K
    kind = next(k for k, o in K.ops.items() if o["idempotency"] == "NONE")
    it = K.create_intent(kind, "chan", {"m": 1}); K.tick(1)
    K.env.crash_before_effect = True; st0 = K.execute_intent(it); K.env.crash_before_effect = False
    K.env.reachable = False; st1 = K.reconcile(it); K.env.reachable = True
    if K.db["side_effect_intent"][it]["state"] != "MISMATCH": rec("X06", "setup", False, f"{st0} {st1}"); return
    ap1 = K.resolve_mismatch(it, "ABSENT", "ticket-1", human(K, QA))
    okg, wg = tryit(lambda: K.grant(ap1, human(K, OWNER)))
    ok2, ap2 = tryit(lambda: K.resolve_mismatch(it, "PRESENT", "chat", human(K, "human:dev")))
    ok3, w3 = tryit(lambda: K.fire("side_effect_intent", it, "I07", session=human(K, "human:dev")))
    rs = K.db["side_effect_intent"][it].get("resolution")
    rec("X06", f"{kind}: owner approves an ABSENT resolution; a builder-role human re-resolves PRESENT after the grant; I07 RECONCILED as PRESENT", ok2 and ok3 and rs["observed"] == "PRESENT",
        f"grant={okg} {wg} re-resolve={ok2} I07={ok3} {w3} state={K.db['side_effect_intent'][it]['state']} resolution={rs}")

def x07_owner_resolves_and_grants(root):
    s = upto(root, "release"); K = s.K
    kind = next(k for k, o in K.ops.items() if o["idempotency"] == "NONE")
    it = K.create_intent(kind, "chan2", {"m": 2}); K.tick(1)
    K.env.crash_before_effect = True; K.execute_intent(it); K.env.crash_before_effect = False
    K.env.reachable = False; K.reconcile(it); K.env.reachable = True
    ap = K.resolve_mismatch(it, "PRESENT", "chat", human(K, OWNER))
    ok, why = tryit(lambda: K.grant(ap, human(K, OWNER)))
    rec("X07", "owner resolves PRESENT then approves own ESCALATION", ok, f"{ok} {why}")

# ---- item 3: evidence_kind_ok
def x08_fail_evidence_as_pass(root):
    s = upto(root, "implementation"); K = s.K
    rub = K.put_artifact("verification-rubric", {"items": [{"id": "SEC-1", "mandatory": True, "weight": 1, "bands": [{"min": 4, "meaning": "PASS"}], "evidence_required": ["TEST_RESULT"]}], "pass_threshold": 0.5})
    s.calibrate("semantic")
    bt = next(t for t in K.db["task"].values() if t["kind"] == "IMPLEMENTATION" and t.get("candidate"))
    eid = K.record_evidence(bt["id"], "obl-security", "FAIL")      # controller observed a FAILING security test of this candidate
    j = K.controller_create_job("SEMANTIC_JUDGE", bt["candidate"]); jt = K.run_task(j)
    b = s.body("rubric_score.submit", {}); sc = b["score"]; sc["rubric"] = dict(sc.get("rubric", {}), artifact_id=rub)
    it = dict(sc["items"][0]) if sc.get("items") else {}
    it.update({"item": "SEC-1", "score": 5, "verdict": "PASS", "rationale": "x", "evidence": [dict((it.get("evidence") or [{}])[0], kind="TEST_RESULT", ref=eid, digest="sha256:" + "a" * 64)]})
    sc["items"] = [it]
    for k in ("mandatory_all_pass", "weighted_score", "verdict"): sc.pop(k, None)
    ok, out = tryit(lambda: K.submit(j, "rubric_score.submit", b, token=jt))
    v = K.art[out]["record"]["verdict"] if ok else None
    rec("X08", "calibrated judge PASS on the candidate citing that candidate's FAILING TEST_RESULT (outcome never checked)", ok and v == "PASS", f"submit={ok} {'' if ok else out} verdict={v} ev outcome={K.evidence[eid]['outcome']}")

# ---- item 4: derive_depth
def x09_discovery_replaced_after_approval(root):
    """Brownfield project; the owner approves a discovery report saying feasibility RISKY (depth 2). The discovery task is still RUNNING
    after P02 and submits a second report (no feasibility risk): pj.discovery_report now names an UNAPPROVED report; depth 0; P04 skips research."""
    s = Sim(root); K = s.K
    pj = K.create("project", owner=OWNER, risk_class="MEDIUM", request_accepted=True, request_digest="req-text-v1"); K.fire("project", pj["id"], "P01")
    d = s.task_of("DISCOVERY"); K.run_task(d)
    idx = K.index_repository("c0ffee"*6+"c0ff", {"src/app.py": "x"})
    repA = {"problem_statement": "p", "project_id": pj["id"], "brownfield_baseline": {"repo_commit": "c0ffee"*6+"c0ff", "index_ref": idx}, "feasibility": {"technical": "RISKY"}}
    ok0, why0 = tryit(lambda: s.P(d, "discovery_report.submit", {"report": repA}))
    if not ok0: rec("X09", "setup", False, why0); return
    apr = next(a for a in K.db["approval"].values() if a["kind"] == "DISCOVERY"); K.grant(apr["id"], human(K, OWNER)); K.fire("project", pj["id"], "P02")
    depthA = K.depth()
    repB = {"problem_statement": "p", "project_id": pj["id"], "brownfield_baseline": {"repo_commit": "c0ffee"*6+"c0ff", "index_ref": idx}}
    ok1, why1 = tryit(lambda: s.P(d, "discovery_report.submit", {"report": repB}))
    depthB = K.depth()
    e = s.task_of("ELICITATION"); K.run_task(e); r = draft(s, e, "Record an expense"); s.finish(e)
    K.fire("requirement", r, "Q01", actor=e); a = next(x for x in K.db["approval"].values() if x["kind"] == "SPEC"); K.grant(a["id"], human(K, OWNER)); K.fire("requirement", r, "Q02")
    ok, why = tryit(lambda: K.fire("project", K.pid, "P04"))
    rec("X09", "discovery task still RUNNING after P02 replaces the owner-approved report (RISKY) with an unapproved one -> depth 0 -> P04 skips RESEARCH", ok,
        f"depth approved={depthA} 2nd submit={ok1} {why1 if not ok1 else ''} depth after={depthB} P04={ok} {why if not ok else ''} project={K.db['project'][K.pid]['state']}")

# ---- item 5: task_graph.update
def x10_task_graph_variants(root):
    s = upto(root, "design"); K = s.K; pl = s.task_of("PLANNING"); tok = K.run_task(pl)
    _s = K.C["schemas"]["proposals/task-graph-update.schema.json"]; item = K.gen.gen(_s["properties"]["add_tasks"]["items"], K.reg.resolver(base_uri=_s["$id"]))
    res = {}
    for kind, role in (("OPERATIONS", "planner"), ("DISCOVERY", "planner"), ("RESEARCH", "research"), ("VERIFICATION_JOB", "verifier")):
        body = s.body("task_graph.update", {}); body["add_tasks"] = [deep(item, {"client_ref": "z" + kind, "objective": "x " + kind, "completion_check": "y", "kind": kind, "role": role,
            "requirement_refs": [{"id": s.r1, "version": K.db["requirement"][s.r1]["version"]}], "acceptance_criteria_refs": [], "depends_on": []})]
        ok, r = tryit(lambda: K.submit(pl, "task_graph.update", body, token=tok))
        runnable = None
        if ok:
            t = K.db["task"][r[0]]; runnable = tryit(lambda: K.fire("task", t["id"], "T01"))[0]
        res[kind] = (ok, runnable, r if not ok else K.db["task"][r[0]].get("basis"))
    # adapted: a planner-created RESEARCH task becoming READY is a legitimate plan step (the reviewer said so); only the other kinds count
    rec("X10", "planner adds OPERATIONS / DISCOVERY / VERIFICATION_JOB tasks (accepted, then READY?)", any(v[0] for k, v in res.items() if k != "RESEARCH"), str(res))

# ---- item 6: record_retirement
def x11_retirement_after_success(root):
    s = Sim(root); s.intake(); K = s.K
    K.fire("project", K.pid, "P17", session=human(K, OWNER))
    ops = [t for t in K.db["task"].values() if t["kind"] == "OPERATIONS"][-1]
    K.run_task(ops["id"])
    a = tryit(lambda: K.record_retirement("deletion_proof", "lies")); b = tryit(lambda: K.record_retirement("credentials_revoked", "lies"))
    ok, why = tryit(lambda: K.fire("project", K.pid, "P18"))
    rec("X11", "retirement 'proof' refs are arbitrary strings; any TICKET intent the executor files counts as the deletion having happened", ok,
        f"steps={a[0]},{b[0]} P18={ok} {why} project={K.db['project'][K.pid]['state']} (proof content never checked)")

# ---- item 7: clarify
def x12_clarify_reuse_other_task_or_twice(root):
    s = Sim(root); s.intake(); K = s.K; e = s.task_of("ELICITATION"); tok = K.run_task(e)
    r = draft(s, e, "Record an expense")
    con = K.submit(e, "consultation.request", s.body("consultation.request", {"question": "Footer colour?", "options": ["blue", "red"], "blocking": False, "requirement_ref": {"id": r, "version": K.db["requirement"][r]["version"]}}), token=tok)
    K.answer_consultation(con, "blue", human(K, OWNER))
    ok1, _ = tryit(lambda: K.submit(e, "requirement.clarify", s.body("requirement.clarify", {"clarification": "first", "requirement_ref": {"id": r, "version": K.db["requirement"][r]["version"]}, "consultation_id": con}), token=tok))
    ok2, w2 = tryit(lambda: K.submit(e, "requirement.clarify", s.body("requirement.clarify", {"clarification": "second", "requirement_ref": {"id": r, "version": K.db["requirement"][r]["version"]}, "consultation_id": con}), token=tok))
    # answer by a non-owner/product human
    con2 = K.submit(e, "consultation.request", s.body("consultation.request", {"question": "Q2?", "options": ["a", "b"], "blocking": False, "requirement_ref": {"id": r, "version": K.db["requirement"][r]["version"]}}), token=tok)
    ok3, w3 = tryit(lambda: K.answer_consultation(con2, "a", human(K, "human:dev")))
    rec("X12", "clarify twice from one consultation; a builder-role human answers a consultation", ok2 or ok3, f"first={ok1} second={ok2} {w2} dev-answers={ok3} {w3}")

# ---- item 8: derive_source
def x13_url_host_confusion(root):
    s = upto(root, "requirements"); K = s.K; rt = s.task_of("RESEARCH"); t = K.db["task"][rt]
    t["experiment"] = True; t["experiment_budget"] = 5.0; t["profile"] = "research_experiment"
    tok = K.run_task(rt)
    K.env.source_catalog["PostgreSQL Global Development Group"] = {"quality": "PRIMARY_OFFICIAL", "current_version": "16", "domains": ["postgresql.org"]}
    res = {}
    for url in ("https://attacker.example#.postgresql.org", "https://attacker.example?x=.postgresql.org", "https://attacker.example\\.postgresql.org/x"):
        K.env.web[url] = "attacker-controlled page"        # anyone can publish a page on the internet
        K.tool_fetch(rt, url, tok)                             # the gateway fetches what the agent asks for
        lb = s.body("research_evidence.add", {"question": "q", "level": 2, "sources": [{"id": "SRC-1"}], "stopping_reason": "x"})
        lb["claim_ledger"]["sources"] = [deep(s.inst_sub("claim-ledger", "sources"), {"source_id": "SRC-1", "identity": {"authors_or_org": "PostgreSQL Global Development Group", "url": url}, "quality": "UNVERIFIED", "version": "16", "fresh": False})]
        ok, led = tryit(lambda: K.submit(rt, "research_evidence.add", lb, token=tok))
        res[url] = [(x["quality"], x["fresh"]) for x in K.art[led]["record"]["sources"]] if ok else led
    gap = any(isinstance(v, list) and v[0][0] != "UNVERIFIED" for v in res.values())
    rec("X13", "source on attacker host whose URL ends in '#.postgresql.org' / '?x=.postgresql.org' classified PRIMARY_OFFICIAL (host parsed by regex up to the first '/')", gap, str(res))

# ---- item 9: checkpoint
def x14_checkpoint_token(root):
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t)
    res = {}
    for name, tk in (("stale", tok - 1), ("None", None), ("str", str(tok)), ("future", tok + 1)):
        res[name] = tryit(lambda: K.checkpoint(t, {"s": 1}, tk))[0]
    # stale token: write checkpoint, then lease is revoked/renewed? T07 then needs current version
    rec("X14", "checkpoint with stale/None/str/future token", any(res.values()), str(res))


CASES = [x01_expired_session, x02_wrong_role_grant, x03_deny_without_role, x03b_release_abandon_no_session, x04_self_approval, x05_agent_smuggles_session, x06_resolution_flip_after_grant, x07_owner_resolves_and_grants, x08_fail_evidence_as_pass, x09_discovery_replaced_after_approval, x10_task_graph_variants, x12_clarify_reuse_other_task_or_twice, x13_url_host_confusion, x14_checkpoint_token]

def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RX5-" + f.__name__[1:].split("_")[0], "case": "harness error", "expected": "case runs", "accepted": True, "pass": False, "detail": f"{type(e).__name__}: {str(e)[:150]} {traceback.format_exc().splitlines()[-3][:120]}"})
    return list(R)
