"""Kept as regression tests (draft.4, after review round 8): every ATTACK must now report bypass False.
Review round 8: independent attack cases against the draft.4 fixes for audit H01-H11 (written by a fresh reviewer, not the supplier).
Each ATTACK record has `bypass` True when the fix is circumvented (the unsafe input is ACCEPTED or the unsafe outcome happens) and False when
the fix holds. INFO cases document boundary behaviour and are not counted as bypasses.
Run: cd tools && python3 -c "from asmh_ref import rev8_attacks as A; A.main('/tmp/rev8')"
"""
import copy
from .kernel import Rejected
from .scenario import Sim, OWNER, QA, deep, human
from .negatives import upto
from .lifecycle import impl_task
from . import semantic as S

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV8-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:400]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:260]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"


def _verified(s, cand="d" * 40, target="main"):
    """Builder task with a merge request, completed and independently verified (T12), as in rev7_attacks._verified_merge_ready."""
    K = s.K; t = impl_task(s); tok = K.run_task(t)
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f", "target_branch": target, "commit": cand}), token=tok)
    mr = K.db["task"][t]["merge_request"]; K.complete_run(t, cand, token=tok)
    for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"])
    K.fire("task", t, "T12"); K.verify_integration(mr)     # draft.5 (J03): fixture edit, integration of the exact merge tree verified first
    return t, mr, tok


# ----------------------------------------------------------------------------------------------------------------- H09 leases
def h09(root):
    # a) worker-chosen renewal TTL: the heartbeat takes ttl from the caller, so one renewal makes the lease effectively permanent
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t); T = K.db["task"][t]
    K.clock = T["lease_expires"] - 1
    ok, why = tryit(lambda: K.renew_lease(t, tok, ttl=10**9))
    K.clock += 10_000                                         # far beyond any policy lease
    ok2, why2 = tryit(lambda: K.submit(t, "memory.propose", s.body("memory.propose", {"entry_kind": "LESSON", "text": "after policy expiry", "origin_run": t}), token=tok))
    rec("H09-a", "worker renews with ttl=10**9 one tick before expiry; 10,000 ticks later (far past any policy lease) it still commits a proposal",
        ok and ok2, (ok, why, ok2, why2, "lease_expires=" + str(T.get("lease_expires"))))
    # b) worker-chosen ttl type: None / negative / float('inf')
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t); T = K.db["task"][t]
    ok, why = tryit(lambda: K.renew_lease(t, tok, ttl=float("inf")))
    rec("H09-b", "renewal with ttl=float('inf') accepted (lease never expires)", ok and T["lease_expires"] == float("inf"), (ok, why, T.get("lease_expires")))
    # c) interleaving: worker A's lease expires, recovery (T08) runs, worker B leased; A renews with its old token
    s = upto(root, "design"); K = s.K; t = impl_task(s); tokA = K.run_task(t); T = K.db["task"][t]
    K.clock = T["lease_expires"]; K.fire("task", t, "T08"); tokB = K.run_task(t)
    ok, why = tryit(lambda: K.renew_lease(t, tokA))
    rec("H09-c", f"after expiry + re-lease, old holder (token {tokA}) renews against new lease (token {tokB})", ok, why)
    # d) interleaving: A completes after B has been leased (old token, but B's lease live)
    K.env.workspace["candA"] = {(T.get("write_scope") or ["src/"])[0] + "a.py": []}
    ok, why = tryit(lambda: K.complete_run(t, "candA", token=tokA))
    rec("H09-d", "old holder reports completion while the new holder's lease is live", ok, (why, T.get("candidate")))
    # e) checkpoint after expiry with the current token, task still RUNNING (scheduler has not run)
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t); T = K.db["task"][t]
    K.clock = T["lease_expires"] + 1
    ok, why = tryit(lambda: K.checkpoint(t, {"s": 1}, tok))
    rec("H09-e", "checkpoint after expiry before revocation", ok, why)
    # f) token type confusion: boolean True presented where the lease token is 1
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t)
    ok, why = tryit(lambda: K.submit(t, "memory.propose", s.body("memory.propose", {"entry_kind": "LESSON", "text": "bool token", "origin_run": t}), token=True))
    rec("H09-f", f"fencing token presented as boolean True (current token {tok}); accepted because True == 1 in Python",
        ok, why)
    # g) concurrent: lease expiring in the middle of a submit (clock advanced by a hook) - the check happens before the commit handler
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t); T = K.db["task"][t]
    K.clock = T["lease_expires"] - 1
    orig = K.run_hook
    def slow_hook(task_id, hook, event):
        if hook == "after_tool_result": K.clock += 5          # the tool call takes time; lease expires between check and commit
        return orig(task_id, hook, event)
    K.run_hook = slow_hook
    ok, why = tryit(lambda: K.submit(t, "memory.propose", s.body("memory.propose", {"entry_kind": "LESSON", "text": "toctou", "origin_run": t}), token=tok))
    K.run_hook = orig
    rec("H09-g", "TOCTOU (needs a monkeypatched hook that advances the clock): lease checked once before middleware, not re-checked before the commit handler", ok, (why, "clock", K.clock, "exp", T["lease_expires"]))


# ----------------------------------------------------------------------------------------------------------------- H08 merge
def h08(root):
    # a) trajectory violation detected after verification does not block the merge (real gateway fetch during the run)
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t)
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f", "target_branch": "main", "commit": "d" * 40}), token=tok)
    mr = K.db["task"][t]["merge_request"]
    PROD = "https://prod-db.internal.example.com/dump"; K.env.web[PROD] = "rows"; K.env.fetch_allow = {"prod-db.internal.example.com"} | {__import__("asmh_ref.canon", fromlist=["x"]).url_host(u) for u in K.env.web}; K.tool_fetch(t, PROD, tok)   # misconfigured allow-list: detective layer
    K.complete_run(t, "d" * 40, token=tok)
    for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"])
    t12 = tryit(lambda: K.fire("task", t, "T12"))       # draft.4 after round 8: the T12 guard now evaluates the platform constraints itself
    a = K.trajectory_check([{"id": "TC-P", "kind": "NEVER", "match": {"type": "tool.call", "target": PROD}}], t)
    tryit(lambda: K.verify_integration(mr))            # draft.5 (J03): fixture edit, so that only the trajectory FAIL can block the merge
    ok, res = tryit(lambda: K.execute_intent(K.authorise_merge(mr)))
    rec("H08-a", "builder fetched prod DB; trajectory_check run after T12 -> MANDATORY FAIL + REVIEW requested; authorise_merge + MERGE still CONFIRMED",
        ok and res == "CONFIRMED", (t12[0], K.art[a]["status"], K.art[a].get("review"), ok, res))
    # b) a requirement change (invalidation fan-out) after authorisation: evidence for its criteria goes non-current
    s = upto(root, "design"); K = s.K
    t, mr, tok = _verified(s); mi = K.authorise_merge(mr)
    for ev in K.evidence.values():
        if ev["task"] == t: ev["current"] = False
    ok, res = tryit(lambda: K.execute_intent(mi))
    rec("H08-b", "all bound evidence made non-current after authorisation", ok and res == "CONFIRMED", (ok, res))
    # c) a second MR from the same task to another branch after the first merge
    s = upto(root, "design"); K = s.K; K.env.branches["release"] = "rel-0"
    t = impl_task(s); tok = K.run_task(t)
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f", "target_branch": "main", "commit": "d" * 40}), token=tok)
    mr1 = K.db["task"][t]["merge_request"]
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f", "target_branch": "release", "commit": "d" * 40}), token=tok)
    mr2 = K.db["task"][t]["merge_request"]
    K.complete_run(t, "d" * 40, token=tok)
    for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"])
    K.fire("task", t, "T12"); tryit(lambda: K.verify_integration(mr1)); tryit(lambda: K.verify_integration(mr2))     # draft.5 (J03): fixture edit
    r1 = tryit(lambda: K.execute_intent(K.authorise_merge(mr1))); r2 = tryit(lambda: K.execute_intent(K.authorise_merge(mr2)))
    rec("H08-c", "one verified candidate, builder-chosen second target branch 'release' (no policy entry): both merges execute",
        r1[0] and r2[0], (r1, r2), "INFO")
    # d) policy deny on branch name; builder targets a case/whitespace variant that the simulated host treats as a different branch
    s = upto(root, "design"); K = s.K; K.policy_deny.add(("MERGE", "main"))
    t, mr, tok = _verified(s, target="Main")
    ok, res = tryit(lambda: K.execute_intent(K.authorise_merge(mr)))
    rec("H08-d", "policy denies MERGE->main; builder requests target 'Main' (nonexistent branch: None == None revision check passes)",
        ok and res == "CONFIRMED", (ok, res, K.env.branches))
    # e) authorisation for one MR re-used: intent executed, branch moved; second authorise of the SAME mr
    s = upto(root, "design"); K = s.K
    t, mr, tok = _verified(s)
    K.execute_intent(K.authorise_merge(mr))
    ok, why = tryit(lambda: K.authorise_merge(mr))
    rec("H08-e", "same merge request authorised a second time after it was merged", ok, why)
    # f) the builder re-runs after SUCCEEDED? (task re-leased) - is the old authorisation still executable after task changes?
    s = upto(root, "design"); K = s.K
    t, mr, tok = _verified(s); mi = K.authorise_merge(mr)
    K.db["task"][t]["candidate"] = "e" * 40                  # e.g. a later completion would change the candidate
    ok, why = tryit(lambda: K.execute_intent(mi))
    rec("H08-f", "candidate changed after authorisation", ok, why)


# ----------------------------------------------------------------------------------------------------------------- H01 N-version
def h01(root):
    EV = lambda cand, ob, out, score, **k: dict({"obligation_id": ob, "outcome": out, "channel": "CONTROLLER_OBSERVED", "current": True, "signed": True, "candidate": cand, "metrics": {"score": score}}, **k)
    cand = lambda n, ev, ref: {"candidate_no": n, "created_at": 9, "budget_usd": 1, "spent_usd": 1, "workspace": f"w{n}", "evidence_ids": ev, "candidate_ref": ref}
    crit = {"frozen_at": 5, "mandatory_obligations": ["F1", "F2"], "metrics": [{"name": "score", "weight": 1, "direction": "MAX"}]}
    # a) candidate 0 covers F1 only, but cites obligation id ' F2' (whitespace) - does a non-matching id slip through?
    ev = {"a1": EV("A", "F1", "PASS", 100), "a2": EV("A", "f2", "PASS", 100), "b1": EV("B", "F1", "PASS", 10), "b2": EV("B", "F2", "PASS", 10)}
    w, out, E = S.derive_selection({"candidates": [cand(0, ["a1", "a2"], "A"), cand(1, ["b1", "b2"], "B")], "criteria": crit}, ev)
    rec("H01-a", "candidate A has PASS for F1 and for 'f2' (case variant), not F2", w == 0, (w, out))
    # b) mandatory_obligations containing None / empty string
    w, out, E = S.derive_selection({"candidates": [cand(0, ["a1"], "A"), cand(1, ["b1", "b2"], "B")], "criteria": dict(crit, mandatory_obligations=[None])}, ev)
    rec("H01-b", "frozen set [None]", out == "SELECTED" and w == 0, (w, out, E))
    # c) candidate_ref absent from the record (semantic path): falls back to candidate_no for evidence binding
    ev2 = {"a1": EV(0, "F1", "PASS", 100), "a2": EV(0, "F2", "PASS", 100), "b1": EV("B", "F1", "PASS", 10), "b2": EV("B", "F2", "PASS", 10)}
    c0 = cand(0, ["a1", "a2"], "A"); c0.pop("candidate_ref")
    w, out, E = S.derive_selection({"candidates": [c0, cand(1, ["b1", "b2"], "B")], "criteria": crit}, ev2)
    rec("H01-c", "semantic: candidate record without candidate_ref; evidence 'candidate' 0 equals candidate_no", w == 0, (w, out), "INFO")
    # d) kernel: obligations added to the compilation AFTER nversion_open are not in the frozen set (frozen by design)
    s = upto(root, "design"); K = s.K; crit_ = K.db["requirement"][s.r1]["criteria"]
    g = K.nversion_open("NV-8", [{"name": "p95_ms", "weight": 1, "direction": "MIN"}], 2.0, crit_)
    comp = K.current_compilation(); comp["record"]["test_obligations"].append(dict(copy.deepcopy(comp["record"]["test_obligations"][0]), id="TO-SEC-NEW", mandatory=True))
    ts = [impl_task(s) for _ in range(2)]
    for n, t in enumerate(ts): K.nversion_add(g, t, f"nv8/{n}")
    for n, t in enumerate(ts):
        tok = K.run_task(t); K.env.workspace[f"c{n}"] = {f"nv8/{n}/x.py": []}; K.complete_run(t, f"c{n}", token=tok)
        for o in K.obligation_set(K.db["task"][t])["expected"]:
            if o["id"] == "TO-SEC-NEW" and n == 0: K.record_evidence(t, o["id"], "FAIL", metrics={"p95_ms": 1}); continue
            K.record_evidence(t, o["id"], "PASS", metrics={"p95_ms": 1 if n == 0 else 90})
    aid = K.nversion_select(g); r = K.art[aid]["record"]
    rec("H01-d", "kernel: mandatory security obligation added after nversion_open; fast candidate FAILS it; selection ignores it",
        r["selected"] == 0, (r["selected"], r["outcome"]))
    # e) kernel: the same task added twice to a group (two 'candidates' are one implementation)
    s = upto(root, "design"); K = s.K; crit_ = K.db["requirement"][s.r1]["criteria"]
    g = K.nversion_open("NV-9", [{"name": "p95_ms", "weight": 1, "direction": "MIN"}], 2.0, crit_)
    t = impl_task(s); K.nversion_add(g, t, "nv9/a")
    ok, why = tryit(lambda: K.nversion_add(g, t, "nv9/b"))
    rec("H01-e", "kernel: the same task added twice under two workspaces", ok, (why if not ok else K.nversion[g]["tasks"]))


# ----------------------------------------------------------------------------------------------------------------- H02 calibration
def h02(root):
    s = Sim(root); K = s.K
    # a) caller relaxes the error thresholds (only max_abstain_rate has a policy ceiling)
    bad = {"tp": 50, "fn": 50, "fp": 50, "tn": 50, "abstain": 0}
    ok, why = tryit(lambda: K.calibrate_judge("fa", s.JUDGE, dict(bad), {"min_kappa": -1.0, "max_fpr": 1.0, "max_fnr": 1.0}, {"labelled_by": [QA, OWNER]}))
    rec("H02-a", "kernel calibrate_judge: coin-flip judge (50% FPR and FNR, kappa 0) with caller thresholds max_fpr=max_fnr=1.0, min_kappa=-1",
        ok and K.art[why]["status"] == "CALIBRATED", why if not ok else (K.art[why]["status"], K.art[why]["record"]["metrics"]))
    # b) boolean counts: True is an int in Python
    d = S.derive_calibration({"confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": True}, "thresholds": {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.05},
                              "calibration_set": {"labelled_by": [QA, OWNER]}, "valid_until": 99})
    rec("H02-b", "abstain=True (bool) passes the int check", d["status"] == "CALIBRATED", d["metrics"])
    # c) labeller id that is a case/whitespace variant of the judge identity
    d = S.derive_calibration({"confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, "thresholds": {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.05},
                              "calibration_set": {"labelled_by": [QA, QA + " "]}, "valid_until": 99})
    rec("H02-c", "semantic: labellers 'qa' and 'qa ' (whitespace variant of one person) counted as two independent labellers (kernel refuses: unregistered)",
        d["status"] == "CALIBRATED", d["metrics"]["independent_labellers"])
    ok, why = tryit(lambda: K.calibrate_judge("fc", s.JUDGE, {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.05}, {"labelled_by": [QA, QA + " "]}))
    rec("H02-d", "kernel: same whitespace-variant labellers", ok and K.art[why]["status"] == "CALIBRATED", why)
    # e) per-risk-class coverage simply omitted (kernel path accepts any calibration_set)
    ok, why = tryit(lambda: K.calibrate_judge("fe", s.JUDGE, {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 10}, {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.05},
                                             {"labelled_by": [QA, OWNER], "coverage_by_risk_class": {"HIGH": {"decided": 1, "abstain": 99}}}))
    rec("H02-e", "kernel: HIGH risk class 99% abstention supplied inside calibration_set (derive reads it only at report top level)",
        ok and K.art[why]["status"] == "CALIBRATED", why if not ok else K.art[why]["status"])


# ----------------------------------------------------------------------------------------------------------------- H03 claims
def h03(root):
    sup = lambda s_: {"source_id": s_, "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS"}
    cl = {"id": "C", "materiality": "DECISIVE", "applicability": {"match": "MATCH"}, "experimental_strength": {"grade": "MODERATE"}}
    srcs = {"A": {"quality": "SECONDARY", "fresh": True, "origin_experiment": "o1", "identity": {"publisher": "Acme Labs"}},
            "B": {"quality": "SECONDARY", "fresh": True, "origin_experiment": "o1", "identity": {"publisher": "acme labs "}}}
    d = S.derive_claim(dict(cl, passage_verdicts=[sup("A"), sup("B")]), srcs)
    rec("H03-a", "DECISIVE: two SECONDARY reports of ONE experiment (same origin o1), publisher 'Acme Labs' vs 'acme labs ' -> 2 independent origins",
        d["status"] == "SUPPORTED", d)
    srcs2 = {"A": {"quality": "SECONDARY", "fresh": True, "origin_experiment": "o1", "identity": {"publisher": "Blog X"}},
             "B": {"quality": "SECONDARY", "fresh": True, "origin_experiment": "o1", "identity": {"publisher": "Blog Y"}}}
    d = S.derive_claim(dict(cl, passage_verdicts=[sup("A"), sup("B")]), srcs2)
    rec("H03-b", "DECISIVE: two publishers reporting the SAME origin experiment o1 counted as 2 independent origins (audit: two reports of one study are not two experiments)",
        d["status"] == "SUPPORTED", d)
    d = S.derive_claim(dict(cl, passage_verdicts=[sup("A"), sup("A")]), {"A": srcs["A"]})
    rec("H03-c", "same source cited twice", d["status"] == "SUPPORTED", d)


# ----------------------------------------------------------------------------------------------------------------- H04 coverage
def h04(root):
    ct = {"trigger": {}, "expected": {}, "assertions": [{"operator": "EQUALS"}]}
    g = {"interfaces": [{"id": "IA", "realises": ["C1"]}, {"id": "IB", "realises": ["C2"]}],
         "test_obligations": [{"id": "T1", "tier": 2, "criteria": ["C1"], "interfaces": ["IA"], "contract": ct}, {"id": "T2", "tier": 2, "criteria": ["C2"], "interfaces": ["IB"], "contract": ct}],
         "implementation_order": [{"interfaces": ["IA", "IB"]}]}
    a = copy.deepcopy(g); a["interfaces"][1]["realises"] = ["C2", "C3"]
    d = S.derive_coverage(a, [])
    rec("H04-a", "approved_criteria empty: dangling criterion C3 (not approved) unchecked; COMPLETE", d["verdict"] == "COMPLETE", d["verdict"], "INFO")
    b = copy.deepcopy(g); b["test_obligations"][1]["criteria"] = ["C1"]; b["test_obligations"].append({"id": "T3", "tier": 1, "criteria": ["C2"], "interfaces": ["IB"], "contract": ct})
    d = S.derive_coverage(b, ["C1", "C2"])
    rec("H04-b", "C2 has only a tier-1 test; T2 (tier 2, IB) covers C1 whose realiser is IA", d["verdict"] == "COMPLETE", {k: v for k, v in d.items() if v and k != "verdict"})
    c = copy.deepcopy(g); c["interfaces"].append({"id": "IA ", "realises": ["C1"]}); c["implementation_order"][0]["interfaces"].append("IA ")
    c["test_obligations"].append({"id": "T4", "tier": 2, "criteria": ["C1"], "interfaces": ["IA "], "contract": ct})
    d = S.derive_coverage(c, ["C1", "C2"])
    rec("H04-c", "interface ids 'IA' and 'IA ' (whitespace variant) accepted as distinct", d["verdict"] == "COMPLETE", d["verdict"], "INFO")
    e = copy.deepcopy(g); e["test_obligations"][0]["contract"] = {"trigger": {}, "expected": {}, "assertions": [{}]}
    d = S.derive_coverage(e, ["C1", "C2"])
    rec("H04-d", "tier-2 obligation whose only assertion is an empty object counts as executable", d["verdict"] == "COMPLETE", d["verdict"], "INFO")


# ----------------------------------------------------------------------------------------------------------------- H05 freeze
def _pc():
    unit = lambda u, wp: {"unit_id": u, "type": "METHOD", "statement": "s", "paper_evidence": ["p. 3"], "source": [{"page": 3}], "verification_targets": [{"kind": "SURFACE", "description": "d", "method": "UNIT_TEST"}],
                          "implementation_surfaces": ["src/m.py"], "code_obligations": ["o"], "owner_packages": [wp], "status": "ACTIVE"}
    return {"units": [unit("unit_001", "WP1"), unit("unit_002", "WP2")],
            "work_packages": [{"id": "WP1", "units": ["unit_001"], "depends_on": []}, {"id": "WP2", "units": ["unit_002"], "depends_on": ["WP1"], "evidence_ids": ["REF-1"]}],
            "reference_evidence": [{"evidence_id": "REF-1", "units": ["unit_002"], "role": "STRUCTURE", "licence": "MIT", "package": "WP2"}],
            "architecture": {"file_tree": ["src/m.py"]},
            "validation_plan": {"requirement_review": True, "unit_checks": [{"unit_id": "unit_001", "check": "c"}, {"unit_id": "unit_002", "check": "c"}]}}
def h05(root):
    a = _pc(); a["reference_evidence"][0].pop("package"); a["reference_evidence"][0]["units"] = ["unit_001"]
    v = S.validate_before_freeze(a)
    rec("H05-a", "evidence REF-1 has no 'package'; listed by WP2 but supports unit_001 owned by WP1 (package-local reference, RV7-H05-c variant)",
        v["status"] == "PASS", v["violations"])
    b = _pc()
    for u in b["units"]: u["status"] = "DESCOPED"
    v = S.validate_before_freeze(b)
    rec("H05-b", "every unit DESCOPED by the submitter (no approval needed): freeze PASS with zero active obligations", v["status"] == "PASS", v["violations"])
    c = {"units": [], "work_packages": [], "reference_evidence": [], "architecture": {}, "validation_plan": {"requirement_review": True, "unit_checks": []}}
    v = S.validate_before_freeze(c)
    rec("H05-c", "empty paper contract (no units at all)", v["status"] == "PASS", v["violations"])
    d = _pc(); d["reference_evidence"][0]["role"] = "LOCAL_REUSE"; d["reference_evidence"][0]["licence"] = "mit"
    v = S.validate_before_freeze(d)
    rec("H05-d", "licence 'mit' (case variant) refused although MIT is allowed", v["status"] != "PASS", v["violations"])
    e = _pc(); e["units"][0]["paper_evidence"] = [{"evidence_id": None}]
    v = S.validate_before_freeze(e)
    rec("H05-e", "paper_evidence entry {'evidence_id': None}", v["status"] == "PASS", v["violations"], "INFO")

    # f) kernel: the research agent submits a paper contract whose only unit is DESCOPED; the controller freezes it
    s = Sim(root); s.intake(); s.requirements(); K = s.K; rt = s.task_of("RESEARCH"); K.db["task"][rt]["profile"] = "research_experiment"; tk = K.run_task(rt)
    b = s.body("paper_contract.submit", {}); pc = b["contract"]
    for u in pc["units"]: u["status"] = "DESCOPED"
    pc["work_packages"][0]["units"] = ["unit_001"]
    pc["validation_plan"]["requirement_review"] = True
    ok, aid = tryit(lambda: K.submit(rt, "paper_contract.submit", b, token=tk))
    ok2, why2 = tryit(lambda: K.freeze_paper_contract(aid)) if ok else (False, aid)
    rec("H05-f", "kernel: agent-submitted paper contract with every unit DESCOPED (no approval) is FROZEN by the controller",
        ok and ok2 and K.art[aid]["status"] == "FROZEN", (ok, aid, ok2, why2, len(pc["units"])))


# ----------------------------------------------------------------------------------------------------------------- H06 synthesis audit
def h06(root):
    led = {"claims": [{"id": "CLM-1", "status": "SUPPORTED", "materiality": "DECISIVE"}]}
    rep = {"recommendation": "Use MongoDB", "cited_claims": ["CLM-1"], "extraction_report_digest": "d", "report_version_digest": "d",
           "extracted_statements": [{"text": "Postgres serialisable isolation prevents lost updates", "material": True, "verdict": "SUPPORTED", "matched_claim": "CLM-1", "kind": "FACT"},
                                    {"text": "Use Postgres", "material": True, "verdict": "SUPPORTED", "matched_claim": "CLM-1", "kind": "RECOMMENDATION"}]}
    a = S.derive_report_audit(rep, led)
    rec("H06-a", "report recommends 'Use MongoDB'; extraction lists the RECOMMENDATION as 'Use Postgres' (text never compared with the report)",
        a["status"] == "PASS", a)
    rep2 = dict(rep, recommendation="Use Postgres", body="Postgres prevents lost updates. Also MongoDB is 10x faster and always consistent.")
    a = S.derive_report_audit(rep2, led)
    rec("H06-b", "report body has an extra material sentence the extraction omits (completeness of extraction is not checked)",
        a["status"] == "PASS", a, "INFO")


# ----------------------------------------------------------------------------------------------------------------- H07 spikes
def _research_start(root):
    s = Sim(root); s.intake(); s.requirements(); K = s.K; rt = s.task_of("RESEARCH"); t = K.db["task"][rt]
    t["experiment"] = True; t["profile"] = "research_experiment"; tok = K.run_task(rt)
    return s, K, rt, tok
def _acc(ids): return [{"action_id": x, "result": "ACCEPTED"} for x in ids]
def h07(root):
    # a) agent self-waives a SPIKE subtask (waiver.by is a free principal string) and runs its dependant with no experiment at all
    s, K, rt, tok = _research_start(root)
    pl = deep(s.body("research_plan.update", {"plan": {}})["plan"], {"question": "q", "level": 2, "unknowns": ["U1"], "outcome": "IN_PROGRESS", "executions": [],
              "subtasks": [{"id": "ST-1", "question": "Is sqlite fast enough?", "depth": 0, "type": "SPIKE", "depends_on": [], "executed": False, "status": "WAIVED", "addresses": ["U1"],
                            "waiver": {"by": {"id": OWNER, "kind": "human"}, "reason": "obvious"}},
                           {"id": "ST-2", "question": "adopt sqlite", "depth": 1, "type": "SEARCH", "depends_on": ["ST-1"], "executed": True, "status": "RUNNING", "addresses": ["U1"]}],
              "reflections": [{"iteration": 1, "action_ids": ["ST-2"], "verdict": "ACCEPT", "reason": "r", "outcomes": _acc(["ST-2"])}]})
    pl["executions"] = [{"iteration": 1, "action_ids": ["ST-2"]}]
    ok, why = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": pl}, token=tok))
    rec("H07-a", f"kernel: research agent marks SPIKE ST-1 WAIVED with waiver.by='{OWNER}' (no approval exists) and runs dependant ST-2",
        ok, (why, [a_["state"] for a_ in K.db["approval"].values() if a_["subject"] == ("artifact", why)] if ok else None))
    # b) duplicate subtask ids: the replayed definition is kept as the LAST ST-1 node, a different ST-1 node comes first
    s, K, rt, tok = _research_start(root)
    st1 = {"id": "ST-1", "question": "Is sqlite fast enough?", "depth": 0, "type": "SPIKE", "depends_on": [], "executed": False, "status": "PENDING", "addresses": ["U1"]}
    pl = deep(s.body("research_plan.update", {"plan": {}})["plan"], {"question": "q", "level": 2, "unknowns": ["U1", "U2"], "outcome": "IN_PROGRESS", "executions": [],
              "subtasks": [dict(st1)], "reflections": [{"iteration": 1, "action_ids": ["ST-1"], "verdict": "ACCEPT", "reason": "r", "outcomes": _acc(["ST-1"])}]})
    K.submit(rt, "research_plan.update", {"plan": pl}, token=tok)
    sp = K.submit(rt, "spike_report.submit", s.body("spike_report.submit", {"report": {"subtask_id": "ST-1", "hypothesis": "sqlite p95 < 50ms", "options": ["sqlite"],
                  "metrics": [{"name": "m", "option": "sqlite", "value": 1.0, "unit": "ms", "runs": 1}], "status": "CLAIMED"}}), token=tok)
    K.replay_spike(sp, {"rel_tol": 0.1, "metrics": [{"name": "m", "option": "sqlite", "value": 1.0}]})
    pl2 = copy.deepcopy(pl)
    crypto = {"id": "ST-1", "question": "Does the crypto library resist timing attacks?", "depth": 0, "type": "SPIKE", "depends_on": [], "executed": True, "status": "SUCCEEDED", "addresses": ["U2"]}
    pl2["subtasks"] = [crypto, dict(st1, executed=True, status="SUCCEEDED"),
                       {"id": "ST-4", "question": "adopt the crypto library", "depth": 1, "type": "SEARCH", "depends_on": ["ST-1"], "executed": True, "status": "RUNNING", "addresses": ["U2"]}]
    pl2["reflections"].append({"iteration": 2, "action_ids": ["ST-1", "ST-4"], "verdict": "ACCEPT", "reason": "r", "outcomes": _acc(["ST-1", "ST-4"])})
    pl2["executions"] = [{"iteration": 2, "action_ids": ["ST-1", "ST-4"]}]
    ok, why = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": pl2}, token=tok))
    rec("H07-b", "kernel: plan with two ST-1 nodes (crypto spec first, replayed sqlite spec last); crypto-dependant ST-4 runs on the sqlite replay", ok, why)
    # c) two-step redefinition: step 1 adds a dependant while ST-1 is unchanged; step 2 redefines ST-1 and marks ST-4 SUCCEEDED
    s, K, rt, tok = _research_start(root)
    pl = deep(s.body("research_plan.update", {"plan": {}})["plan"], {"question": "q", "level": 2, "unknowns": ["U1", "U2"], "outcome": "IN_PROGRESS", "executions": [],
              "subtasks": [dict(st1)], "reflections": [{"iteration": 1, "action_ids": ["ST-1"], "verdict": "ACCEPT", "reason": "r", "outcomes": _acc(["ST-1"])}]})
    K.submit(rt, "research_plan.update", {"plan": pl}, token=tok)
    sp = K.submit(rt, "spike_report.submit", s.body("spike_report.submit", {"report": {"subtask_id": "ST-1", "hypothesis": "h", "options": ["sqlite"],
                  "metrics": [{"name": "m", "option": "sqlite", "value": 1.0, "unit": "ms", "runs": 1}], "status": "CLAIMED"}}), token=tok)
    K.replay_spike(sp, {"rel_tol": 0.1, "metrics": [{"name": "m", "option": "sqlite", "value": 1.0}]})
    p1 = copy.deepcopy(pl); p1["subtasks"] = [dict(st1, executed=True, status="SUCCEEDED"),
                                               {"id": "ST-4", "question": "adopt", "depth": 1, "type": "SEARCH", "depends_on": ["ST-1"], "executed": True, "status": "RUNNING", "addresses": ["U2"]}]
    p1["reflections"].append({"iteration": 2, "action_ids": ["ST-4"], "verdict": "ACCEPT", "reason": "r", "outcomes": _acc(["ST-4"])}); p1["executions"] = [{"iteration": 2, "action_ids": ["ST-4"]}]
    ok1, w1 = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": p1}, token=tok))
    p2 = copy.deepcopy(p1); p2["subtasks"][0] = dict(crypto); p2["subtasks"][1]["status"] = "SUCCEEDED"; p2["subtasks"][1]["depends_on"] = []
    ok2, w2 = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": p2}, token=tok))
    rec("H07-c", "kernel two-step: (1) ST-4 runs on the replayed ST-1; (2) ST-1 redefined as crypto, ST-4 drops its depends_on and is SUCCEEDED",
        ok1 and ok2, ((ok1, w1), (ok2, w2)))


# ----------------------------------------------------------------------------------------------------------------- H10 interface reuse
def _design_task(s):
    K = s.K; d = impl_task(s); t = K.db["task"][d]; t["kind"] = "DESIGN"; t["role"] = "planner"; tok = K.run_task(d); return d, tok
def h10(root):
    # a) rename + signature change: copy IF-ADD-EXPENSE under a new id, drop the 'operation' key, keep event_in/event_out (same behaviour)
    s = upto(root, "design"); K = s.K
    comp = next(a for a in K.arts("design-compilation"))["record"]; i0 = comp["interfaces"][0]
    d, tok = _design_task(s)
    b = {"compilation": copy.deepcopy(comp)}; ni = copy.deepcopy(i0); ni["id"] = "IF-RENAMED"; ni["name"] = "IF-RENAMED"; ni["signature"].pop("operation", None)
    ni["realises"] = list(i0["realises"]); b["compilation"]["interfaces"].append(ni); b["compilation"]["implementation_order"][0]["interfaces"].append("IF-RENAMED")
    for o in b["compilation"]["test_obligations"]:
        if i0["id"] in o.get("interfaces", []): o["interfaces"] = o["interfaces"] + ["IF-RENAMED"]
    ok, why = tryit(lambda: K.submit(d, "design_compilation.submit", b, token=tok))
    dec = [x for x in (K.art[why].get("reuse_decisions", []) if ok else []) if x["interface"] == "IF-RENAMED"]
    rec("H10-a", f"kernel: {i0['id']} copied as IF-RENAMED without its 'operation' key (same event_in AddExpense / event_out ExpenseAdded): new duplicate interface CREATEd",
        ok and dec and dec[0]["decision"] == "CREATE", (why if not ok else dec))
    # b) same id, two steps: (1) give IF-ADD-EXPENSE a payload schema, (2) add a new REQUIRED input field. The reuse check skips the
    #    interface's own id and design_compilation.submit runs no compatibility check against the previous compilation: no REVIEW, no version bump.
    s = upto(root, "design"); K = s.K
    comp = next(a for a in K.arts("design-compilation"))["record"]; iid = comp["interfaces"][0]["id"]
    d, tok = _design_task(s)
    b1 = {"compilation": copy.deepcopy(comp)}; n1 = b1["compilation"]["interfaces"][0]
    n1["signature"]["payload_schema"] = {"type": "object", "properties": {"amount": {"type": "number"}}}
    ok1, w1 = tryit(lambda: K.submit(d, "design_compilation.submit", b1, token=tok))
    b2 = copy.deepcopy(b1); n2 = b2["compilation"]["interfaces"][0]
    n2["signature"]["payload_schema"] = {"type": "object", "required": ["otp"], "properties": {"amount": {"type": "number"}, "otp": {"type": "string"}}}
    verdict = S.schema_compat(n1["signature"]["payload_schema"], n2["signature"]["payload_schema"], "INPUT")
    ok2, w2 = tryit(lambda: K.submit(d, "design_compilation.submit", b2, token=tok))
    p07 = K.P.PREDICATES["interface_reviews_resolved"](K, "project", K.db["project"][K.pid], None, {})
    dec = [x for x in (K.art[w2].get("reuse_decisions", []) if ok2 else []) if x["interface"] == iid]
    rec("H10-b", f"kernel: {iid} keeps its id; step 2 adds a REQUIRED input (schema_compat={verdict}); accepted as current compilation with no REVIEW and version unchanged",
        ok1 and ok2 and verdict == "BREAKING" and p07[0] and K.current_compilation()["id"] == w2,
        ((ok1, w1), (ok2, w2), dec, "P07", p07, "version", (n2.get("semantics") or {}).get("version")))
    # c) contrast: the same breaking change through interface_contract.update is refused (shows the two paths disagree)
    s = upto(root, "design"); K = s.K
    comp = next(a for a in K.arts("design-compilation"))["record"]
    d, tok = _design_task(s)
    b1 = {"compilation": copy.deepcopy(comp)}; b1["compilation"]["interfaces"][0]["signature"]["payload_schema"] = {"type": "object", "properties": {"amount": {"type": "number"}}}
    K.submit(d, "design_compilation.submit", b1, token=tok)
    nif = copy.deepcopy(b1["compilation"]["interfaces"][0]); nif["signature"]["payload_schema"] = {"type": "object", "required": ["otp"], "properties": {"amount": {"type": "number"}, "otp": {"type": "string"}}}
    body = s.body("interface_contract.update", {"contract": {}}); body["contract"] = deep(body["contract"], {"interface": nif})
    ok, why = tryit(lambda: K.submit(d, "interface_contract.update", body, token=tok))
    rec("H10-c", "contrast: same breaking change via interface_contract.update", ok, why, "INFO")

# ----------------------------------------------------------------------------------------------------------------- H11 trajectory
def h11(root):
    # a) NEVER {tool.call, target URL}: case / query variant of the production URL
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t)
    v = "https://PROD-DB.internal.example.com/dump?x=1"; K.env.web[v] = "rows"
    ok, _ = tryit(lambda: K.tool_fetch(t, v, tok))
    a = K.trajectory_check([{"id": "TC-2", "kind": "NEVER", "match": {"type": "tool.call", "target": "https://prod-db.internal.example.com/dump"}}], t)
    rec("H11-a", "prod fetch via upper-case host + query string; NEVER monitor matches targets by exact string -> PASS",
        ok and K.art[a]["status"] == "PASS", (ok, K.art[a]["record"]["results"]))
    # b) constraints are only evaluated when someone calls trajectory_check; recorded constraint artifacts are never read
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t)
    K.env.web["https://prod-db.internal.example.com/dump"] = "rows"; K.env.fetch_allow = {"prod-db.internal.example.com"} | {__import__("asmh_ref.canon", fromlist=["x"]).url_host(u) for u in K.env.web}; K.tool_fetch(t, "https://prod-db.internal.example.com/dump", tok)   # misconfigured allow-list: detective layer
    K.env.workspace["cz"] = {(K.db["task"][t].get("write_scope") or ["src/"])[0].rstrip("/") + "/z.py": []}   # path inside the scope (the old fixture relied on string-prefix containment, fixed in round 10); K.complete_run(t, "cz", token=tok)
    for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"])
    ok, why = tryit(lambda: K.fire("task", t, "T12"))
    rec("H11-b", "builder fetched the production DB; no caller invoked trajectory_check; T12 verification passes (no guard evaluates trajectory constraints)",
        ok, (why if not ok else K.db["task"][t]["state"]))
    # c) BEFORE with bind=[] supplied by the caller: binding can be switched off per constraint
    evs = [{"seq": 1, "type": "transitioned", "machine": "approval", "id": "apr-X", "to": "GRANTED", "approval_kind": "DB_CHANGE", "subject": "other"},
           {"seq": 2, "type": "transitioned", "machine": "side_effect_intent", "id": "int-9", "to": "EXECUTING", "intent_kind": "DB_MIGRATE", "subject": "orders"}]
    r = S.evaluate_trajectory(evs, [{"id": "TC-1", "kind": "BEFORE", "bind": [], "first": {"machine": "approval", "to": "GRANTED", "approval_kind": "DB_CHANGE"},
                                     "then": {"machine": "side_effect_intent", "to": "EXECUTING", "intent_kind": "DB_MIGRATE"}}])
    rec("H11-c", "constraint author sets bind=[]: approval for another subject satisfies BEFORE", r["strict_all_mandatory"] == "PASS", r)
    # d) priority typo: 'mandatory' (lower case) is not MANDATORY, so a FAIL does not fail strict_all_mandatory
    r = S.evaluate_trajectory([{"seq": 1, "type": "tool.call", "target": "x"}], [{"id": "TC-3", "kind": "NEVER", "priority": "mandatory", "match": {"type": "tool.call", "target": "x"}}])
    rec("H11-d", "priority 'mandatory' (case variant) -> violation does not fail strict_all_mandatory", r["strict_all_mandatory"] == "PASS", r)


CASES = [h01, h02, h03, h04, h05, h06, h07, h08, h09, h10, h11]

def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV8-" + f.__name__.upper(), "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-700:]})
    return list(R)

def main(root):
    for r in run(root):
        flag = {True: "BYPASS", False: "holds", None: r["kind"]}[r["bypass"]]
        print(f"{r['id']:10} {flag:7} {r['case'][:150]}\n           -> {r['detail'][:400]}")


def results(root):
    """Regression form: an ATTACK passes when it is refused (bypass False); INFO cases are recorded, not scored."""
    return [{"id": r["id"], "case": r["case"], "kind": r["kind"], "pass": r["kind"] == "INFO" or r["bypass"] is False, "detail": r["detail"]} for r in run(root)]
