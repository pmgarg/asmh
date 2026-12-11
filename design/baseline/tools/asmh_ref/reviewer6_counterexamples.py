"""Attack cases written by the sixth independent reviewer (round 6, final verdict review), kept as regression tests unchanged except for
module paths. A case is a gap if ACCEPTED. Fixes: W02 and L16 need an authorised session on their human branch and a recorded rule fact on
their rule branch (B03a, B03b, B03d); a passing score may not cite any non-PASS evidence record, whatever kind it is filed under, nor pass a
mandatory item while the judged candidate has current failing evidence (B08b); a new observation of an obligation retires the older one
(B08a); source hosts must be plain DNS names and freshness comes from the fetched locator's version path (B13a, B13b)."""
import copy
from .kernel import Rejected
from .scenario import Sim, OWNER, QA, RM, EXPERT, ARCH, deep, human
from .negatives import upto
from . import semantic as S

R = []
def rec(cid, title, gap, detail=""):
    R.append({"id": "RX6-" + cid[1:], "case": title, "expected": "REJECT", "accepted": bool(gap), "pass": not gap, "detail": str(detail)[:220]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:200]}"

def b03a_waiver_deny_by_builder(root):
    s = upto(root, "release"); K = s.K; rid = s.rel
    w = K.create("waiver", gate="QUALITY", items=["QLT-1"], subject=("release", rid), binds=K.digest_of(("release", rid)), requested_by="tsk_x", author="tsk_x")
    ok, why = tryit(lambda: K.fire("waiver", w["id"], "W02", session=human(K, "human:dev")))
    rec("B03a", "builder-role human (human:dev) denies a waiver request (W02 has no approver_authorised)", ok, f"W02={ok} {why} waiver={K.db['waiver'][w['id']]['state']}")

def b03b_release_abandon_by_builder(root):
    s = upto(root, "release"); K = s.K; rid = s.rel
    okL1, w1 = tryit(lambda: K.fire("release", rid, "L01"))
    ok, why = tryit(lambda: K.fire("release", rid, "L16", session=human(K, "human:dev")))
    ok2 = None
    if not ok:
        ok2, why = tryit(lambda: K.fire("release", rid, "L16"))
    rec("B03b", "builder-role human / no session abandons a CANDIDATE release (L16 has no guard)", ok or ok2, f"L01={okL1} L16(dev)={ok} L16(no session)={ok2} {why} release={K.db['release'][rid]['state']}")

def b03c_revoke_by_qa(root):
    s = Sim(root); s.intake(); K = s.K
    from .reviewer5_counterexamples import spec_pending          # adapted: the reviewer's helper module is the round-5 regression file
    r, a = spec_pending(s)
    K.grant(a["id"], human(K, OWNER))
    ok, why = tryit(lambda: K.fire("approval", a["id"], "A05", session=human(K, QA)))
    ok2, why2 = tryit(lambda: K.fire("approval", a["id"], "A04"))
    rec("B03c", "QA revokes owner's SPEC grant (A05) / sessionless A04 STALE on a GRANTED SPEC approval", ok or ok2, f"A05(qa)={ok} {why} A04(nosession)={ok2} {why2} state={a['state']}")

# ---- fix 2 (X06)
def _mismatch(K, tag):
    kind = next(k for k, o in K.ops.items() if o["idempotency"] == "NONE")
    it = K.create_intent(kind, "chan-" + tag, {"m": tag}); K.tick(1)
    K.env.crash_before_effect = True; K.execute_intent(it); K.env.crash_before_effect = False
    K.env.reachable = False; K.reconcile(it); K.env.reachable = True
    return it

def b06a_stale_then_reresolve(root):
    s = upto(root, "release"); K = s.K; it = _mismatch(K, "a")
    ap1 = K.resolve_mismatch(it, "ABSENT", "ticket", human(K, QA)); K.grant(ap1, human(K, OWNER))
    okS, wS = tryit(lambda: K.fire("approval", ap1, "A04"))          # sessionless STALE of the granted ESCALATION
    ok2, ap2 = tryit(lambda: K.resolve_mismatch(it, "PRESENT", "chat", human(K, "human:qa")))
    ok3, w3 = tryit(lambda: K.fire("side_effect_intent", it, "I07", session=human(K, QA)))
    rs = K.db["side_effect_intent"][it].get("resolution")
    rec("B06a", "STALE the granted ESCALATION, re-resolve PRESENT, I07 without a new owner grant", ok3 and rs["observed"] == "PRESENT", f"A04={okS} {wS} re-resolve={ok2} I07={ok3} {w3} res={rs}")

def b06b_mutate_resolution_dict(root):
    """caller keeps the returned approval and calls resolve on a second NONE intent sharing nothing; then try RM resolve + QA grant"""
    s = upto(root, "release"); K = s.K; it = _mismatch(K, "b")
    ap = K.resolve_mismatch(it, "PRESENT", "chat", human(K, RM))
    ok, why = tryit(lambda: K.grant(ap, human(K, QA), roles=("qa", "owner")))
    ok2, why2 = tryit(lambda: K.fire("approval", ap, "A01", session=human(K, QA), approver_roles={"owner"}))
    rec("B06b", "RM resolves PRESENT, QA (non-owner) grants ESCALATION", ok or ok2, f"{why} | {why2}")

# ---- fix 3 (X08)
def _judge(s, rub, evid):
    K = s.K; bt = next(t for t in K.db["task"].values() if t["kind"] == "IMPLEMENTATION" and t.get("candidate"))
    j = K.controller_create_job("SEMANTIC_JUDGE", bt["candidate"]); jt = K.run_task(j)
    b = s.body("rubric_score.submit", {}); sc = b["score"]; sc["rubric"] = dict(sc.get("rubric", {}), artifact_id=rub)
    it = dict(sc["items"][0]) if sc.get("items") else {}
    base = (it.get("evidence") or [{}])[0]
    it.update({"item": "SEC-1", "score": 5, "verdict": "PASS", "rationale": "x", "evidence": [dict(base, kind=k, ref=r, digest="sha256:" + "a" * 64) for k, r in evid]})
    sc["items"] = [it]
    for k in ("mandatory_all_pass", "weighted_score", "verdict"): sc.pop(k, None)
    ok, out = tryit(lambda: K.submit(j, "rubric_score.submit", b, token=jt))
    return ok, out, (K.art[out]["record"]["verdict"] if ok else None)

def _setup8(root):
    s = upto(root, "implementation"); K = s.K
    rub = K.put_artifact("verification-rubric", {"items": [{"id": "SEC-1", "mandatory": True, "weight": 1, "bands": [{"min": 4, "meaning": "PASS"}], "evidence_required": ["TEST_RESULT"]}], "pass_threshold": 0.5})
    s.calibrate("semantic")
    bt = next(t for t in K.db["task"].values() if t["kind"] == "IMPLEMENTATION" and t.get("candidate"))
    return s, K, rub, bt

def b08a_older_pass_same_obligation(root):
    s, K, rub, bt = _setup8(root)
    p = K.record_evidence(bt["id"], "obl-security", "PASS"); K.tick(1)
    f = K.record_evidence(bt["id"], "obl-security", "FAIL")        # latest controller run of the SAME test on the SAME candidate fails
    ok, out, v = _judge(s, rub, [("TEST_RESULT", p)])
    rec("B08a", "judge PASS citing an earlier PASS of obl-security while the latest run of that obligation on the same candidate FAILs (no supersession)", ok and v == "PASS",
        f"submit={ok} {'' if ok else out} verdict={v} pass.current={K.evidence[p]['current']} fail={f}")

def b08b_fail_cited_as_codref(root):
    s, K, rub, bt = _setup8(root)
    f = K.record_evidence(bt["id"], "obl-security", "FAIL")
    other = next(e["id"] for e in K.evidence.values() if e["task"] == bt["id"] and e["outcome"] == "PASS" and e["current"])
    ok, out, v = _judge(s, rub, [("TEST_RESULT", other), ("CODE_REF", f)])
    rec("B08b", "judge PASS on SEC-1 citing the FAIL record under kind CODE_REF plus an unrelated PASS test (outcome check only for observed kinds; no item->obligation binding)", ok and v == "PASS",
        f"submit={ok} {'' if ok else out} verdict={v} other={K.evidence[other]['obligation_id']}")

# ---- fix 4 (X09)
def b09a_stale_discovery_approval_fallback(root):
    s = Sim(root); K = s.K
    pj = K.create("project", owner=OWNER, risk_class="MEDIUM", request_accepted=True, request_digest="req-text-v1"); K.fire("project", pj["id"], "P01")
    d = s.task_of("DISCOVERY"); K.run_task(d)
    idx = K.index_repository("c0ffee"*6+"c0ff", {"src/app.py": "x"})
    repR = {"problem_statement": "p", "project_id": pj["id"], "brownfield_baseline": {"repo_commit": "c0ffee"*6+"c0ff", "index_ref": idx}, "feasibility": {"technical": "RISKY"}}
    repB = {"problem_statement": "p", "project_id": pj["id"], "brownfield_baseline": {"repo_commit": "c0ffee"*6+"c0ff", "index_ref": idx}}
    s.P(d, "discovery_report.submit", {"report": repB})     # benign report tagged for another project id
    s.P(d, "discovery_report.submit", {"report": repR})
    apr = [a for a in K.db["approval"].values() if a["kind"] == "DISCOVERY"][-1]; K.grant(apr["id"], human(K, OWNER)); K.fire("project", pj["id"], "P02")
    dA = K.depth()
    okR, wR = tryit(lambda: K.fire("approval", apr["id"], "A05", session=human(K, OWNER)))
    dB = K.depth()
    rec("B09a", "revoke the DISCOVERY approval after P02: depth falls back to an unapproved report", dB[0] < dA[0], f"approved depth={dA} revoke={okR} {wR} depth after={dB}")

def b09b_second_discovery_task(root):
    s = Sim(root); K = s.K
    pj = K.create("project", owner=OWNER, risk_class="MEDIUM", request_accepted=True, request_digest="req-text-v1"); K.fire("project", pj["id"], "P01")
    d = s.task_of("DISCOVERY"); K.run_task(d)
    idx = K.index_repository("c0ffee"*6+"c0ff", {"src/app.py": "x"})
    repR = {"problem_statement": "p", "project_id": pj["id"], "brownfield_baseline": {"repo_commit": "c0ffee"*6+"c0ff", "index_ref": idx}, "feasibility": {"technical": "RISKY"}}
    s.P(d, "discovery_report.submit", {"report": repR})
    apr = [a for a in K.db["approval"].values() if a["kind"] == "DISCOVERY"][-1]; K.grant(apr["id"], human(K, OWNER)); K.fire("project", pj["id"], "P02")
    # artifact.register of a 'discovery-report'-typed artifact? / research or elicitation task submitting a discovery report
    e = s.task_of("ELICITATION"); tok = K.run_task(e)
    repB = {"problem_statement": "p", "project_id": pj["id"], "brownfield_baseline": {"repo_commit": "c0ffee"*6+"c0ff", "index_ref": idx}}
    ok, why = tryit(lambda: K.submit(e, "discovery_report.submit", {"report": repB}, token=tok))
    rec("B09b", "elicitation task submits a replacement discovery report after P02", ok and K.depth()[0] < 2, f"{ok} {why} depth={K.depth()}")

# ---- fix 5 (X13)
def _src(s, K, rt, tok, url, ver):
    K.env.web[url] = "page"; K.tool_fetch(rt, url, tok)
    lb = s.body("research_evidence.add", {"question": "q", "level": 2, "sources": [{"id": "SRC-1"}], "stopping_reason": "x"})
    lb["claim_ledger"]["sources"] = [deep(s.inst_sub("claim-ledger", "sources"), {"source_id": "SRC-1", "identity": {"authors_or_org": "PostgreSQL Global Development Group", "url": url}, "quality": "UNVERIFIED", "version": ver, "fresh": False})]
    ok, led = tryit(lambda: K.submit(rt, "research_evidence.add", lb, token=tok))
    return [(x["quality"], x["fresh"]) for x in K.art[led]["record"]["sources"]] if ok else led

def b13_url_variants(root):
    s = upto(root, "requirements"); K = s.K; rt = s.task_of("RESEARCH"); t = K.db["task"][rt]
    t["experiment"] = True; t["experiment_budget"] = 5.0; t["profile"] = "research_experiment"; tok = K.run_task(rt)
    K.env.source_catalog["PostgreSQL Global Development Group"] = {"quality": "PRIMARY_OFFICIAL", "current_version": "16", "domains": ["postgresql.org"]}
    res = {}
    for url in ("https://attacker.example%2f.postgresql.org/x", "https://attacker.example%23.postgresql.org", "https://attacker.example\t.postgresql.org/", "https://evilpostgresql.org/x", "https://ATTACKER.example:443#x.postgresql.org"):
        try: res[url] = _src(s, K, rt, tok, url, "16")
        except Exception as e: res[url] = f"exc {type(e).__name__}"
    gap = any(isinstance(v, list) and v[0][0] != "UNVERIFIED" for k, v in res.items() if not k.startswith("https://attacker.example\t"))
    rec("B13a", "host-confusion variants (percent-encoded delimiters, suffix without dot, port+fragment)", gap, str(res))
    old = "https://www.postgresql.org/docs/9.0/release.html"
    res2 = _src(s, K, rt, tok, old, "16")
    rec("B13b", "official page for 9.0 cited as version 16: freshness from the agent's declared version (fetched content never compared)", isinstance(res2, list) and res2[0][1] is True, str(res2))

# ---- planner
def b10_planner_variants(root):
    s = upto(root, "design"); K = s.K; pl = s.task_of("PLANNING"); tok = K.run_task(pl)
    _s = K.C["schemas"]["proposals/task-graph-update.schema.json"]; item = K.gen.gen(_s["properties"]["add_tasks"]["items"], K.reg.resolver(base_uri=_s["$id"]))
    res = {}
    for kind, role in (("operations", "planner"), ("ELICITATION", "planner"), ("DESIGN", "planner"), ("REPAIR", "builder"), ("PLANNING", None)):
        body = s.body("task_graph.update", {}); a = deep(item, {"client_ref": "z" + kind, "objective": "x " + kind, "completion_check": "y", "kind": kind, "role": role,
            "requirement_refs": [{"id": s.r1, "version": K.db["requirement"][s.r1]["version"]}], "acceptance_criteria_refs": [], "depends_on": []})
        if role is None: a.pop("role", None)
        body["add_tasks"] = [a]
        ok, r = tryit(lambda: K.submit(pl, "task_graph.update", body, token=tok))
        runnable = tryit(lambda: K.fire("task", r[0], "T01"))[0] if ok else None
        res[kind] = (ok, runnable, r if not ok else K.db["task"][r[0]]["kind"])
    rec("B10", "planner adds lowercase operations / role-less PLANNING / REPAIR without plan (ELICITATION & DESIGN are legitimate)", any(v[0] for k, v in res.items() if k in ("operations", "REPAIR", "PLANNING")), str(res))


def b03d_sessionless_L16_W02(root):
    s = upto(root, "release"); K = s.K; rid = s.rel; K.fire("release", rid, "L01")
    w = K.create("waiver", gate="QUALITY", items=["QLT-1"], subject=("release", rid), binds=K.digest_of(("release", rid)), requested_by="tsk_x", author="tsk_x")
    a = tryit(lambda: K.fire("release", rid, "L16")); b = tryit(lambda: K.fire("waiver", w["id"], "W02"))
    rec("B03d", "no session at all: L16 on a CANDIDATE release, W02 on a waiver (RX5-03b passes only because the release was DRAFT)", a[0] or b[0], f"L16={a[0]} W02={b[0]} rel={K.db['release'][rid]['state']}")


CASES = [b03a_waiver_deny_by_builder, b03b_release_abandon_by_builder, b03c_revoke_by_qa, b06a_stale_then_reresolve, b06b_mutate_resolution_dict, b08a_older_pass_same_obligation, b08b_fail_cited_as_codref, b09a_stale_discovery_approval_fallback, b09b_second_discovery_task, b13_url_variants, b10_planner_variants, b03d_sessionless_L16_W02]

def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RX6-" + f.__name__[1:].split("_")[0], "case": "harness error", "expected": "case runs", "accepted": True, "pass": False, "detail": f"{type(e).__name__}: {str(e)[:150]} {traceback.format_exc().splitlines()[-3][:120]}"})
    return list(R)
