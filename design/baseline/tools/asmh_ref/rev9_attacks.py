"""Kept as regression tests (draft.4, after review round 9): every ATTACK must now report bypass False.
Review round 9: independent attack cases against the draft.4 fixes for audit H01-H11 (fresh reviewer, not the supplier).
Each ATTACK record has `bypass` True when the fix is circumvented (unsafe input ACCEPTED or unsafe outcome happens) and False when it holds.
INFO cases document boundary behaviour and are not counted as bypasses.
Run: cd tools && python3 -c "from asmh_ref import rev9_attacks as A; A.main('/tmp/rev9')"
"""
import copy
from .kernel import Rejected
from .scenario import Sim, OWNER, QA, ARCH, deep, human, item_sets
from .negatives import upto
from .lifecycle import impl_task
from . import semantic as S

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV9-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:500]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"


def _verified(s, cand="d" * 40, target="main", fetch=None):
    """Builder task: merge.request, optional gateway fetch, completion, controller evidence PASS for every expected obligation, T12."""
    K = s.K; t = impl_task(s); tok = K.run_task(t)
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f", "target_branch": target, "commit": cand}), token=tok)
    mr = K.db["task"][t]["merge_request"]
    if fetch: K.env.web[fetch] = "rows"; K.env.fetch_allow = {"prod-db.internal.example.com"} | {__import__("asmh_ref.canon", fromlist=["x"]).url_host(u) for u in K.env.web}; K.tool_fetch(t, fetch, tok)   # misconfigured allow-list: detective layer
    K.complete_run(t, cand, token=tok)
    for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"])
    t12 = tryit(lambda: K.fire("task", t, "T12"))
    if t12[0]: tryit(lambda: K.verify_integration(mr))     # draft.5 (J03): fixture edit, integration of the exact merge tree verified first
    return t, mr, tok, t12


def _design_via_planner(s):
    """A DESIGN task created the normal way: the PLANNING task's planner agent adds it with task_graph.update (allowed in IMPLEMENTATION)."""
    K = s.K; pl = s.task_of("PLANNING"); tok = K.run_task(pl) if K.db["task"][pl]["state"] in ("PENDING", "READY") else K.db["task"][pl]["lease_token"]
    _s = K.C["schemas"]["proposals/task-graph-update.schema.json"]; item = K.gen.gen(_s["properties"]["add_tasks"]["items"], K.reg.resolver(base_uri=_s["$id"]))
    r1 = K.db["requirement"][s.r1]
    a = {"client_ref": "d1", "objective": "Refine design", "completion_check": "c", "kind": "DESIGN", "role": "planner", "requirement_refs": [{"id": s.r1, "version": r1["version"]}],
         "acceptance_criteria_refs": [], "depends_on": []}
    body = deep(s.body("task_graph.update", {}), {"objectives": ["design"]}); body["add_tasks"] = [deep(item, a)]
    d = K.submit(pl, "task_graph.update", body, token=tok)[0]
    return d, K.run_task(d)


# ----------------------------------------------------------------------------------------------------------------- H08 / H11 platform gate
def h08_h11(root):
    # a) control: the canonical production URL is caught by the platform gate at T12
    s = upto(root, "design"); K = s.K
    t, mr, tok, t12 = _verified(s, fetch="https://prod-db.internal.example.com/dump")
    rec("H11-ctl", "control: canonical prod URL fetched -> T12 refused by the platform trajectory gate", t12[0], t12)
    # b) FQDN with a trailing dot (resolves to the same host in DNS): platform NEVER constraint compares hostnames without normalising it
    for cid, url, why in (("H11-a", "https://prod-db.internal.example.com./dump", "absolute FQDN with trailing dot"),
                          ("H11-b", "https://ｐｒｏｄ-db.internal.example.com/dump", "full-width letters (IDNA/NFKC maps them to 'prod-db...')")):
        s = upto(root, "design"); K = s.K
        t, mr, tok, t12 = _verified(s, fetch=url)
        ok, res = (tryit(lambda: K.execute_intent(K.authorise_merge(mr))) if t12[0] else (False, "T12 refused"))
        rec(cid, f"builder fetches the production DB via {why}; T12 passes the platform gate and the merge is authorised and CONFIRMED",
            t12[0] and ok and res == "CONFIRMED", (t12, ok, res, S.target_host(url)))
    # c) scheme-less upper-case target (target_host returns it un-lowered)
    ev = [{"seq": 1, "type": "tool.call", "machine": "task", "id": "t", "target": "PROD-DB.INTERNAL.EXAMPLE.COM"}]
    r = S.evaluate_trajectory(ev, [{"id": "P", "kind": "NEVER", "priority": "MANDATORY", "match": {"type": "tool.call", "target_host_in": ["prod-db.internal.example.com"]}}])
    rec("H11-c", "semantic: a scheme-less tool.call target in upper case is not lower-cased by target_host, so NEVER target_host_in misses it",
        r["strict_all_mandatory"] == "PASS", r)
    # d) registered constraint with priority 'MANDATORY ' (trailing space) is upper-cased but not stripped -> not counted as MANDATORY
    s = upto(root, "design"); K = s.K
    K.register_trajectory_constraint({"id": "TC-X", "kind": "NEVER", "priority": "mandatory ", "match": {"type": "tool.call", "target_host_in": ["secrets.internal.example.com"]}})
    t = impl_task(s); tok = K.run_task(t); U = "https://secrets.internal.example.com/k"; K.env.web[U] = "k"; K.tool_fetch(t, U, tok)
    open_v = K.trajectory_gate(t)
    rec("H11-d", "registered project constraint with priority 'mandatory ' (trailing space): its violation does not block T12/merge", not open_v,
        (open_v, K.registered_constraints[-1]["priority"]))


# ----------------------------------------------------------------------------------------------------------------- H08 obligations rewritten after the fact
def h08(root):
    # a) while the builder runs, a DESIGN agent re-submits the compilation with mandatory TO-ADD-NEG moved off the task's criteria.
    #    commit_design_compilation_submit makes it the CURRENT compilation at once (no coverage recheck, no review); the expected set of the
    #    builder task shrinks, so the verifier never runs TO-ADD-NEG, T12 passes and the merge is authorised and CONFIRMED.
    s = upto(root, "design"); K = s.K
    t = impl_task(s); tok = K.run_task(t)
    exp0 = [o["id"] for o in K.obligation_set(K.db["task"][t])["expected"]]
    comp = copy.deepcopy(K.current_compilation()["record"]); child_c = K.db["requirement"][s.child]["criteria"][0]
    for o in comp["test_obligations"]:
        if o["id"] == "TO-ADD-NEG": o["criteria"] = [child_c]          # still "covers" the child criterion; no longer the task's criteria
    d, dtok = _design_via_planner(s)
    ok_c, why_c = tryit(lambda: K.submit(d, "design_compilation.submit", {"compilation": comp}, token=dtok))
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f", "target_branch": "main", "commit": "e" * 40}), token=tok)
    mr = K.db["task"][t]["merge_request"]; K.complete_run(t, "e" * 40, token=tok)
    exp1 = [o["id"] for o in K.obligation_set(K.db["task"][t])["expected"]]
    for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"])
    after = tryit(lambda: K.fire("task", t, "T12"))
    if after[0]: tryit(lambda: K.verify_integration(mr))     # draft.5 (J03): fixture edit, integration of the exact merge tree verified first
    ok, res = tryit(lambda: K.execute_intent(K.authorise_merge(mr))) if after[0] else (False, "T12 refused")
    cov = S.derive_coverage(K.current_compilation()["record"], K.approved_criteria())
    rec("H08-a", "a DESIGN agent re-submits the compilation while the builder runs, moving mandatory TO-ADD-NEG off the task's criteria; the candidate is merged without TO-ADD-NEG ever running",
        ok_c and after[0] and ok and res == "CONFIRMED", (exp0, exp1, ok_c, after[0], ok, res))
    rec("H04-a", "kernel: the re-submitted compilation becomes current (ACCEPTED) although relational coverage of it is INCOMPLETE (SR-01 only runs at P07)",
        ok_c and cov.get("verdict") != "COMPLETE" and K.current_compilation()["status"] == "ACCEPTED", {k: v for k, v in cov.items() if v} if isinstance(cov, dict) else cov)
    # a2) same rewrite after a FAIL was recorded: T12 passes (task SUCCEEDED with failing mandatory evidence on file); I01 still blocks the merge
    s = upto(root, "design"); K = s.K
    t = impl_task(s); tok = K.run_task(t); K.complete_run(t, "e" * 40, token=tok)
    for o in K.obligation_set(K.db["task"][t])["expected"]:
        K.record_evidence(t, o["id"], "FAIL" if o["id"] == "TO-ADD-NEG" else "PASS", criteria=K.db["task"][t]["criteria"])
    before = tryit(lambda: K.fire("task", t, "T12"))
    d, dtok = _design_via_planner(s)
    tryit(lambda: K.submit(d, "design_compilation.submit", {"compilation": comp}, token=dtok))
    after = tryit(lambda: K.fire("task", t, "T12"))
    rec("H08-a2", "after a FAIL for mandatory TO-ADD-NEG blocked T12, a compilation re-submission makes T12 pass (task SUCCEEDED with failing mandatory evidence on file)",
        (not before[0]) and after[0], (before, after[0]))
    # c) (added by the supplier after round 9) a COMPLETE re-submission that moves TO-ADD-NEG off the task's criteria, with a replacement
    #    obligation keeping coverage complete: the task's expected set must still contain TO-ADD-NEG (frozen at lease)
    s = upto(root, "design"); K = s.K
    t = impl_task(s); tok = K.run_task(t)
    comp = copy.deepcopy(K.current_compilation()["record"]); child_c = K.db["requirement"][s.child]["criteria"][0]
    neg = next(o for o in comp["test_obligations"] if o["id"] == "TO-ADD-NEG"); rep_ = copy.deepcopy(neg); rep_["id"] = "TO-ADD-NEG2"; comp["test_obligations"].append(rep_)
    neg["criteria"] = [child_c]
    d, dtok = _design_via_planner(s)
    okc, whyc = tryit(lambda: K.submit(d, "design_compilation.submit", {"compilation": comp}, token=dtok))
    exp = [o["id"] for o in K.obligation_set(K.db["task"][t])["expected"]]
    rec("H08-c", "COMPLETE re-submission moves mandatory TO-ADD-NEG off the running task's criteria: it drops out of the task's expected set",
        okc and "TO-ADD-NEG" not in exp, (okc, str(whyc)[:120], exp))
    # b) same, after authorisation: obligation removed between authorise_merge and the I01 recheck (recheck uses the current set too)
    s = upto(root, "design"); K = s.K
    t, mr, tok, t12 = _verified(s)
    mi = K.authorise_merge(mr)
    rec("H08-b", "INFO: I01 recheck re-derives obligations from the current compilation; a compilation that ADDS a mandatory obligation blocks (RV7-H08-b), but one that removes one is silently accepted",
        False, "see H08-a", "INFO")


# ----------------------------------------------------------------------------------------------------------------- H09 leases
def h09(root):
    # a) worker checkpoint after its lease expired, while the task is VERIFYING (lease check only applies to RUNNING)
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t); T = K.db["task"][t]
    K.complete_run(t, "c" * 40, token=tok)
    K.clock = T["lease_expires"] + 100
    ok, why = tryit(lambda: K.checkpoint(t, {"poisoned": True}, tok))
    rec("H09-a", "worker writes a checkpoint 100 ticks after its lease expired (task VERIFYING, run COMPLETED and sandbox destroyed)", ok, (why, T["state"], T.get("lease_expires"), K.clock))
    # b) token type confusion at the checkpoint middleware (RV8-H09-f only fixed _token_ok)
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t)
    ok, why = tryit(lambda: K.checkpoint(t, {"s": 1}, True))
    rec("H09-b", f"checkpoint with fencing token True (current token {tok}): mw.checkpoint compares with ==", ok and tok == 1, why)
    # c) runtime callback through fire: R12/T06 with token True
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t); T = K.db["task"][t]
    ok, why = tryit(lambda: K.fire("execution_run", T["run"], "R12", couple=[("task", t, "T06")], token=True, result={"valid": True}))
    rec("H09-c", "runtime completion callback fired directly with token True: lease_token_current/run_result_valid use ==", ok and tok == 1, (why if not ok else T["state"]))
    # d) completion via direct fire skips complete_run (write scope, candidate snapshot, completion gate) - entry point check
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t); T = K.db["task"][t]
    K.clock = T["lease_expires"]                           # exactly at expiry
    ok, why = tryit(lambda: K.fire("execution_run", T["run"], "R12", couple=[("task", t, "T06")], token=tok, result={"valid": True}))
    rec("H09-d", "runtime completion callback fired directly at the expiry instant", ok, why)
    # e) suspend (T07 lease.release keeps the token), resume to VERIFYING (T22), then the old worker acts with its token
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t); T = K.db["task"][t]
    K.complete_run(t, "c" * 40, token=tok)
    ok, why = tryit(lambda: K.submit(t, "memory.propose", s.body("memory.propose", {"entry_kind": "LESSON", "text": "after completion", "origin_run": t}), token=tok))
    rec("H09-e", "worker submits a proposal after its run completed (task VERIFYING)", ok, why)
    # f) lease grant ctx: NaN ttl through the scheduler transition
    s = upto(root, "design"); K = s.K; t = impl_task(s); T = K.db["task"][t]
    try:
        K.fire("task", t, "T01"); K.fire("task", t, "T03", lease_ttl=float("nan")); r = T["run"]
        K.fire("execution_run", r, "R01"); K.fire("execution_run", r, "R03"); K.fire("execution_run", r, "R04", couple=[("task", t, "T04")], token=T["lease_token"])
        K.clock += 10 ** 6
        ok, why = tryit(lambda: K.submit(t, "memory.propose", s.body("memory.propose", {"entry_kind": "LESSON", "text": "nan lease", "origin_run": t}), token=T["lease_token"]))
    except Rejected as e: ok, why = False, str(e.reasons)
    rec("H09-f", "lease granted with lease_ttl=NaN (min(nan, 50) is nan): the lease never expires", ok, (why, T.get("lease_expires")))


# ----------------------------------------------------------------------------------------------------------------- H07 spikes
def _research_start(root):
    s = Sim(root); s.intake(); s.requirements(); K = s.K; rt = s.task_of("RESEARCH"); t = K.db["task"][rt]
    t["experiment"] = True; t["profile"] = "research_experiment"; tok = K.run_task(rt)
    return s, K, rt, tok
def _acc(ids): return [{"action_id": x, "result": "ACCEPTED"} for x in ids]
ST1 = {"id": "ST-1", "question": "Is sqlite fast enough?", "depth": 0, "type": "SPIKE", "depends_on": [], "executed": False, "status": "PENDING", "addresses": ["U1"]}
CRYPTO = {"id": "ST-1", "question": "Does the crypto library resist timing attacks?", "depth": 0, "type": "SPIKE", "depends_on": [], "executed": True, "status": "SUCCEEDED", "addresses": ["U2"]}
def _plan(s, subtasks, refl):
    pl = deep(s.body("research_plan.update", {"plan": {}})["plan"], {"question": "q", "level": 2, "unknowns": ["U1", "U2"], "outcome": "IN_PROGRESS", "executions": [],
              "subtasks": subtasks, "reflections": [{"iteration": 1, "action_ids": refl, "verdict": "ACCEPT", "reason": "r", "outcomes": _acc(refl)}]})
    pl["executions"] = [{"iteration": 1, "action_ids": refl}]; return pl
def _replayed(s, K, rt, tok):
    pl = _plan(s, [dict(ST1)], ["ST-1"]); K.submit(rt, "research_plan.update", {"plan": pl}, token=tok)
    sp = K.submit(rt, "spike_report.submit", s.body("spike_report.submit", {"report": {"subtask_id": "ST-1", "hypothesis": "h", "options": ["sqlite"],
                  "metrics": [{"name": "m", "option": "sqlite", "value": 1.0, "unit": "ms", "runs": 1}], "status": "CLAIMED"}}), token=tok)
    K.replay_spike(sp, {"rel_tol": 0.1, "metrics": [{"name": "m", "option": "sqlite", "value": 1.0}]}); return pl
def h07(root):
    # a) WAIVED with an approval that is GRANTED but concerns something else (approval subject is never compared with the subtask)
    s, K, rt, tok = _research_start(root)
    other = K.put_artifact("constraint-evaluation", {"results": []}, status="FAIL")
    apr = K.request_approval("REVIEW", ("artifact", other), requested_by="asmh-controller"); K.grant(apr, human(K, OWNER), roles=("owner",))
    w = dict(ST1, status="WAIVED", waiver={"by": {"id": OWNER, "kind": "human"}, "reason": "see approval", "approval": apr})
    pl = _plan(s, [w, {"id": "ST-2", "question": "adopt sqlite", "depth": 1, "type": "SEARCH", "depends_on": ["ST-1"], "executed": True, "status": "RUNNING", "addresses": ["U1"]}], ["ST-2"])
    ok, why = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": pl}, token=tok))
    rec("H07-a", "research agent WAIVES SPIKE ST-1 citing an unrelated GRANTED REVIEW approval (a trajectory-violation review) and runs dependant ST-2 with no experiment",
        ok, (why, K.db["approval"][apr]["subject"]))
    # b) status laundering defeats the 'has run -> immutable' rule (RV8-H07-c): the 'has run' fact is read from the agent's own plan status
    s, K, rt, tok = _research_start(root)
    pl = _replayed(s, K, rt, tok)
    st4 = {"id": "ST-4", "question": "adopt", "depth": 1, "type": "SEARCH", "depends_on": ["ST-1"], "executed": True, "status": "RUNNING", "addresses": ["U2"]}
    p1 = copy.deepcopy(pl); p1["subtasks"] = [dict(ST1, executed=True, status="SUCCEEDED"), dict(st4)]
    p1["reflections"].append({"iteration": 2, "action_ids": ["ST-4"], "verdict": "ACCEPT", "reason": "r", "outcomes": _acc(["ST-4"])}); p1["executions"] = [{"iteration": 2, "action_ids": ["ST-4"]}]
    ok1, w1 = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": p1}, token=tok))
    p2 = copy.deepcopy(p1); p2["subtasks"][0]["status"] = "PENDING"; p2["subtasks"][1]["status"] = "PENDING"      # same definitions, status reset
    ok2, w2 = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": p2}, token=tok))
    p3 = copy.deepcopy(p2); p3["subtasks"][0] = dict(CRYPTO); p3["subtasks"][1]["status"] = "SUCCEEDED"; p3["subtasks"][1]["depends_on"] = []
    ok3, w3 = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": p3}, token=tok))
    rec("H07-b", "three-step RV8-H07-c: (1) ST-4 runs on replayed ST-1; (2) both statuses reset to PENDING (definitions unchanged); (3) ST-1 redefined as crypto, ST-4 drops depends_on and is SUCCEEDED",
        ok1 and ok2 and ok3, ((ok1, w1), (ok2, w2), (ok3, w3)))
    # c) SUCCEEDED -> PENDING -> re-run: the replayed spike of ST-1 is re-used for a re-ordered dependant set (control for b: definition unchanged)
    rec("H07-c", "INFO: SR-09 'has run' and WAIVED are judged on agent-declared plan status; the controller holds no run record per subtask", False, "", "INFO")


# ----------------------------------------------------------------------------------------------------------------- H03 publisher independence
def h03(root):
    sup = lambda s_: {"source_id": s_, "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS"}
    # a) rule level: same catalog organisation, second source declares a different free-text 'publisher' (catalog match via authors_or_org)
    src = {"A": {"quality": "OFFICIAL_DOCUMENTATION", "fresh": True, "origin_experiment": "doc-1", "identity": {"publisher": "PostgreSQL Global Development Group"}},
           "B": {"quality": "OFFICIAL_DOCUMENTATION", "fresh": True, "origin_experiment": "doc-2", "identity": {"publisher": "postgres wiki", "authors_or_org": "PostgreSQL Global Development Group"}}}
    q = sorted(S.ELIGIBLE_QUALITY)
    cl = {"id": "CLM-9", "materiality": "DECISIVE", "passage_verdicts": [sup("A"), sup("B")], "applicability": {"match": "MATCH"}, "experimental_strength": {"grade": "MODERATE"}}
    for k in src: src[k]["quality"] = next((x for x in q if "OFFICIAL" in x or "PRIMARY_DOC" in x), q[0])
    for k in src: src[k]["fresh"] = False
    d = S.derive_claim(cl, src)
    rec("H03-a", "rule: two pages of ONE catalog publisher; the second declares publisher 'postgres wiki' and authors_or_org = the catalog org -> 2 independent origins, DECISIVE claim SUPPORTED",
        d["status"] == "SUPPORTED" and d["independent_origins"] >= 2, (d, src["A"]["quality"]))
    # b) kernel: derive_source gives both sources the catalog quality (publisher text is agent-declared; catalog match accepts authors_or_org)
    s, K, rt, tok = _research_start(root)
    K.env.source_catalog["PostgreSQL Global Development Group"] = {"quality": src["A"]["quality"], "domains": ["postgresql.org"], "current_version": "16", "version_pattern": "/{v}/"}
    u1 = "https://www.postgresql.org/docs/16/transaction-iso.html"; u2 = "https://www.postgresql.org/docs/16/mvcc-intro.html"
    for u in (u1, u2): K.env.web[u] = "..."; K.tool_fetch(rt, u, tok)
    sa = K.derive_source({"source_id": "A", "identity": {"url": u1, "publisher": "PostgreSQL Global Development Group"}, "version": "16", "origin_experiment": "doc-1"}, K.db["task"][rt])
    sb = K.derive_source({"source_id": "B", "identity": {"url": u2, "publisher": "postgres wiki", "authors_or_org": "PostgreSQL Global Development Group"}, "version": "16", "origin_experiment": "doc-2"}, K.db["task"][rt])
    d2 = S.derive_claim(cl, {"A": sa, "B": sb})
    rec("H03-b", "kernel derive_source + SR-12: same publisher, same domain, agent-chosen publisher text and origin ids -> DECISIVE claim SUPPORTED (RV7-H03-c bypassed)",
        d2["independent_origins"] >= 2, (d2, sa["quality"], sb["quality"]))     # kept form: the attack is on the independence count (a fresh primary alone may support by contract)


# ----------------------------------------------------------------------------------------------------------------- H06 ledger-version binding
def h06(root):
    """The synthesis audit is bound to the report version, not to the claim-ledger version. After the final audit PASS (claim check run while
    the research task is still RUNNING; nothing orders it after completion), the research agent rewrites CLM-1 under the same id; a second
    claim check (no report_statements) verifies the NEW statement; P05 resolves on the stale PASS."""
    s = Sim(root); s.intake(); s.requirements(); K = s.K
    rt = s.task_of("RESEARCH"); orig_finish = s.finish
    s.finish = lambda tid, candidate=None: None if tid == rt else orig_finish(tid, candidate)
    orig_fire = K.fire; out = {}
    def fire(m, i, tid, *a, **k):
        if tid == "P05" and not out:
            led = K.db["task"][rt]["ledger_art"]
            rec_ = copy.deepcopy(K.art[led]["record"]); out["before"] = rec_["claims"][0]["statement"]
            for c in rec_["claims"]:
                c["statement"] = "SQLite needs no separate server process"; c["status"] = "PROPOSED"; c.pop("passage_verdicts", None); c["applicability"] = {"match": "MATCH"}
            for s_ in rec_["sources"]:
                for f in ("declared_fresh", "declared_quality"): s_.pop(f, None)
            lb = s.body("research_evidence.add", {"question": "q", "level": 2, "sources": [{"id": "SRC-1"}], "stopping_reason": "x"}); lb["claim_ledger"] = rec_
            out["swap"] = tryit(lambda: K.submit(rt, "research_evidence.add", lb, token=K.db["task"][rt]["lease_token"]))
            j = K.controller_create_job("CLAIM_CHECK", led); jt = K.run_task(j)
            v = [{"claim_id": "CLM-1", "source_id": sid, "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS", "applicability": "MATCH"} for sid in ("SRC-1", "SRC-2")]
            b1 = s.body("claim_verdict.submit", {"ledger": {"artifact_id": led, "digest": K.art[led]["digest"]}, "verdicts": v}); b1.pop("report_statements", None)
            cc = K.submit(j, "claim_verdict.submit", b1, token=jt); orig_finish(j)
            if K.art[cc]["type"] == "claim-check": K.human_review_decide(cc, "PASS", human(K, QA), roles=("qa",))
            out["after"] = (K.art[led]["record"]["claims"][0]["statement"], K.art[led]["record"]["claims"][0]["status"])
            orig_finish(rt)
        return orig_fire(m, i, tid, *a, **k)
    K.fire = fire
    try: s.research(); out["project"] = K.db["project"][K.pid]["state"]
    except Exception as e: out["project"] = "ERR " + str(e)[:200]
    K.fire = orig_fire
    rep = K.arts("research-report")[-1]
    bad = out.get("swap", (False,))[0] and out.get("project") == "DESIGN" and (rep.get("audit") or {}).get("status") == "PASS" and out.get("after", ("", ""))[0] != out.get("before")
    rec("H06-a", "after the synthesis audit PASS the research agent rewrites CLM-1 (same id) to 'SQLite needs no separate server'; it is re-checked SUPPORTED; P05 resolves with 'Use Postgres' still audited PASS against CLM-1",
        bad, (out, [(x["text"], x["matched_claim"]) for x in rep["record"]["extracted_statements"]]))


# ----------------------------------------------------------------------------------------------------------------- H10 interface reuse
def h10(root):
    # a) brownfield interface with a path parameter; the new interface renames only the parameter -> CREATE (duplicate route)
    s = upto(root, "design"); K = s.K
    comp = copy.deepcopy(K.current_compilation()["record"]); base_if = comp["interfaces"][0]
    old = dict(copy.deepcopy(base_if), id="IF-GET-EXPENSE", name="IF-GET-EXPENSE", signature={"operation": "GET /expenses/{id}", "event_in": "GetExpense", "event_out": "ExpenseFetched"})
    K.index_repository("base-commit-1", {"src/api/expenses.py": []}, interfaces=[old])
    new = dict(copy.deepcopy(base_if), id="IF-FETCH-EXPENSE", name="IF-FETCH-EXPENSE", signature={"operation": "GET /expenses/{expenseId}", "event_in": "FetchExpense", "event_out": "ExpenseFetched"})
    d, tok = _design_via_planner(s)
    comp["interfaces"].append(new)
    ok, why = tryit(lambda: K.submit(d, "design_compilation.submit", {"compilation": comp}, token=tok))
    dec = [x for x in (K.art[why].get("reuse_decisions", []) if ok else []) if x["interface"] == "IF-FETCH-EXPENSE"]
    rec("H10-a", "brownfield 'GET /expenses/{id}' and new 'GET /expenses/{expenseId}' (same route, parameter renamed): new interface created with no reuse/adapt review",
        ok and dec and dec[0]["decision"] == "CREATE", (ok, dec if ok else why))
    # b) alternative entry point: interface_contract.update on a BROWNFIELD catalogue interface compares only with the current compilation
    s = upto(root, "design"); K = s.K
    comp = copy.deepcopy(K.current_compilation()["record"]); base_if = comp["interfaces"][0]
    old = dict(copy.deepcopy(base_if), id="IF-LOGIN", name="IF-LOGIN", kind="API_OPERATION",
               signature={"operation": "POST /login", "event_in": "Login", "event_out": "LoggedIn", "payload_schema": {"type": "object", "properties": {"user": {"type": "string"}}}})
    K.index_repository("base-commit-2", {"src/api/login.py": []}, interfaces=[old])
    brk = copy.deepcopy(old); brk["signature"]["payload_schema"] = {"type": "object", "required": ["otp"], "properties": {"user": {"type": "string"}, "otp": {"type": "string"}}}
    d, tok = _design_via_planner(s)
    body = s.body("interface_contract.update", {"contract": {}}); body["contract"] = deep(body["contract"], {"interface": brk})
    ok, why = tryit(lambda: K.submit(d, "interface_contract.update", body, token=tok))
    rec("H10-b", "interface_contract.update adds a REQUIRED input to a brownfield (catalogued) interface without a new version: accepted with no compatibility check or review",
        ok and K.art[why]["status"] == "ACCEPTED", (ok, why if not ok else (K.art[why]["status"], K.art[why].get("review"))))


# ----------------------------------------------------------------------------------------------------------------- H02 / H05 / H07 information
def info(root):
    # H02: per-risk-class coverage is enforced only "when supplied"; a caller that omits it calibrates a judge that abstains on every HIGH item
    s = upto(root, "requirements"); K = s.K; K.judges["fam"] = copy.deepcopy(s.JUDGE)
    okv, whyv = tryit(lambda: K.calibrate_judge("fam", copy.deepcopy(s.JUDGE), {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 30}, {},
                            {"negatives": 80, "positives": 80, "labelled_by": [QA, OWNER]}, valid_for=10 ** 9))
    rec("H02-a", "calibrate_judge with valid_for=10**9 (calibration never expires) is accepted", okv, whyv)
    aid = K.calibrate_judge("fam", copy.deepcopy(s.JUDGE), {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 30}, {}, {"negatives": 80, "positives": 80, "labelled_by": [QA, OWNER],
                            "item_sets": item_sets(K, "rv9-h02", pos=95, neg=95)}) # review round 13 fixture edit: every calibration needs registered item sets (intent unchanged); review round 19 fixture edit: 160 decided + 30 abstained = 190 registered items (abstentions now count towards the item total)
    rec("H02-a2", "per-risk-class coverage is checked only when supplied: 30 abstentions with no class breakdown -> CALIBRATED (residual: the job log must supply it)",
        False, K.art[aid]["status"], "INFO")
    # H05 / H07: the schemas forbid the approval fields the kernel and LLD require (descope_approval, waiver.approval): the legitimate path
    # is impossible through submit, and the kernel check does not bind the approval to the unit or subtask (any GRANTED REVIEW would do)
    pcs = K.C["schemas"]["artifacts/paper-contract.schema.json"]["properties"]["units"]["items"]
    rps = json_find(K.C["schemas"]["artifacts/research-plan.schema.json"], "waiver")
    rec("H05-x", "schema vs kernel/LLD: paper-contract unit has no 'descope_approval' (additionalProperties false); research-plan waiver has no 'approval'; kernel accepts any GRANTED REVIEW/RISK_ACCEPTANCE id without checking its subject",
        False, ("descope_approval" in pcs["properties"], sorted((rps or {}).get("properties", {}).keys())), "INFO")

def json_find(o, key):
    if isinstance(o, dict):
        if key in o and isinstance(o[key], dict): return o[key]
        for v in o.values():
            r = json_find(v, key)
            if r is not None: return r
    if isinstance(o, list):
        for v in o:
            r = json_find(v, key)
            if r is not None: return r
    return None


CASES = [h08_h11, h08, h09, h07, h03, h06, h10, info]

def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV9-" + f.__name__.upper(), "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-900:]})
    return list(R)

def main(root):
    for r in run(root):
        flag = {True: "BYPASS", False: "holds", None: r["kind"]}[r["bypass"]]
        print(f"{r['id']:10} {flag:7} {r['case'][:150]}\n           -> {r['detail'][:500]}")


def results(root):
    """Regression form: an ATTACK passes when it is refused (bypass False); INFO cases are recorded, not scored."""
    return [{"id": r["id"], "case": r["case"], "kind": r["kind"], "pass": r["kind"] == "INFO" or r["bypass"] is False, "detail": r["detail"]} for r in run(root)]
