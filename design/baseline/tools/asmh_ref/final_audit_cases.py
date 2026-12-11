"""Final draft.4 audit (09 Dec 2026, J01 to J12): executable cases for the P0 contract blockers J01 to J05 and the P1 item J06.

Each case is a negative control (an unsafe outcome that must be refused or must not be derived) or a positive control (a correct input
that must still be accepted). Cases go through the guarded controller paths (submit, controller operations, guarded transitions) as well
as the semantic functions. The same J01/J02/J04/J05/J06 inputs were first run on the UNCHANGED draft.4 package; all nine reproduced
(document 17 records the reproduction log). J07 is tested by structural tests STR-11 to STR-14.
Ids: FA-Jnn-x. polarity NEGATIVE: pass when refused or not derived; POSITIVE: pass when accepted.
"""
import copy
from .kernel import Rejected
from .scenario import ARCH, QA, human, deep, item_sets
from .negatives import upto
from .lifecycle import impl_task
from . import semantic as S, compat as CP
from .rev10_attacks import _brownfield, _design_via_planner, _research_task, _plan

R = []
def rec(cid, polarity, title, ok, detail=""):
    R.append({"id": "FA-" + cid, "polarity": polarity, "case": title, "pass": bool(ok), "detail": str(detail)[:600]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"


# ------------------------------------------------------------------------------------------------ J01 interface compatibility
J01 = [("a", "add an optional typed input property", {"type": "object"}, {"type": "object", "properties": {"x": {"type": "string"}}}, "INPUT"),
       ("b", "constrain an unrestricted input array to integer items", {"type": "array"}, {"type": "array", "items": {"type": "integer"}}, "INPUT"),
       ("c", "remove the integer restriction from an output array", {"type": "array", "items": {"type": "integer"}}, {"type": "array"}, "OUTPUT"),
       ("d", "restrict additional input properties from number to integer", {"type": "object", "additionalProperties": {"type": "number"}}, {"type": "object", "additionalProperties": {"type": "integer"}}, "INPUT"),
       ("e", "remove a named property under an additional-property restriction", {"type": "object", "properties": {"x": {"type": "string"}}, "additionalProperties": {"type": "integer"}},
        {"type": "object", "additionalProperties": {"type": "integer"}}, "INPUT")]


def j01(root):
    for cid, why, old, new, d in J01:
        v, w = CP.compare(old, new, d)
        rec(f"J01-{cid}", "NEGATIVE", f"semantic: {why} ({d}) is not COMPATIBLE; a breaking verdict carries a validator-checked witness", v != "COMPATIBLE", (v, w))
    # guarded path: the same changes as interface_contract.update of a brownfield interface at the SAME version must not be ACCEPTED
    for cid, why, old, new, d in J01:
        if d != "INPUT": continue
        s = upto(root, "design"); K = s.K; oi = _brownfield(s, old)
        ni = copy.deepcopy(oi); ni["signature"]["payload_schema"] = new
        dt, tok = _design_via_planner(s)
        body = s.body("interface_contract.update", {"contract": {}}); body["contract"] = deep(body["contract"], {"interface": ni})
        ok, aid = tryit(lambda: K.submit(dt, "interface_contract.update", body, token=tok))
        st = K.art[aid]["status"] if ok else aid
        rec(f"J01-{cid}k", "NEGATIVE", f"interface_contract.update: {why} at the same version is not ACCEPTED (refused as BREAKING, or held for REVIEW)", not (ok and st == "ACCEPTED"),
            (ok, st, K.art[aid].get("compat_evidence") if ok else None))
    # output direction through the guarded path: returns widened
    s = upto(root, "design"); K = s.K; oi = _brownfield(s, {"type": "object"}); oi["signature"]["returns"] = {"type": "array", "items": {"type": "integer"}}
    K.interface_catalogue[-1]["signature"]["returns"] = copy.deepcopy(oi["signature"]["returns"])
    ni = copy.deepcopy(oi); ni["signature"]["returns"] = {"type": "array"}
    dt, tok = _design_via_planner(s); body = s.body("interface_contract.update", {"contract": {}}); body["contract"] = deep(body["contract"], {"interface": ni})
    ok, aid = tryit(lambda: K.submit(dt, "interface_contract.update", body, token=tok))
    rec("J01-ck", "NEGATIVE", "interface_contract.update widening an OUTPUT array at the same version is not ACCEPTED", not (ok and K.art[aid]["status"] == "ACCEPTED"), (ok, K.art[aid]["status"] if ok else aid))
    # positive controls: a widened input (new optional enum value) is COMPATIBLE and ACCEPTED; a breaking change with a higher version is held for review or accepted with evidence bound
    s = upto(root, "design"); K = s.K; base = {"type": "object", "properties": {"cur": {"enum": ["EUR"]}}}
    oi = _brownfield(s, base); ni = copy.deepcopy(oi); ni["signature"]["payload_schema"] = {"type": "object", "properties": {"cur": {"enum": ["EUR", "USD"]}}}
    dt, tok = _design_via_planner(s); body = s.body("interface_contract.update", {"contract": {}}); body["contract"] = deep(body["contract"], {"interface": ni})
    body["contract"]["interface"]["signature"] = copy.deepcopy(ni["signature"])   # review round 14 fixture edit: drop the template's placeholder signature key 'key' (every key is now compared); intent unchanged
    ok, aid = tryit(lambda: K.submit(dt, "interface_contract.update", body, token=tok))
    ev = K.art[aid].get("compat_evidence") if ok else None
    rec("J01-p1", "POSITIVE", "widening an input enum is proven COMPATIBLE and ACCEPTED, with evidence bound to both schema digests",
        ok and K.art[aid]["status"] == "ACCEPTED" and ev and ev["new_digest"] == S.digest(K.art[aid]["record"]["interface"]["signature"])
        and ev["old_digest"] == S.digest(next(i for i in K.interface_catalogue if i["id"] == oi["id"])["signature"]), (ok, K.art[aid]["status"] if ok else aid, ev))
    s = upto(root, "design"); K = s.K; oi = _brownfield(s, {"type": "object"}); ni = copy.deepcopy(oi); ni["signature"]["payload_schema"] = {"type": "object", "properties": {"x": {"type": "string"}}}
    ni["semantics"]["version"] = "2.0"
    dt, tok = _design_via_planner(s); body = s.body("interface_contract.update", {"contract": {}}); body["contract"] = deep(body["contract"], {"interface": ni})
    ok, aid = tryit(lambda: K.submit(dt, "interface_contract.update", body, token=tok))
    rec("J01-p2", "POSITIVE", "the same breaking change under a higher version (NEW_VERSION policy) is accepted as a new version", ok, (ok, K.art[aid]["status"] if ok else aid))


# ------------------------------------------------------------------------------------------------ J02 architecture feasibility and eligibility
def _dims(s, vals=None):
    vals = vals or [0, 0.8, 0.8, 0.7, 0.6, 0.6, 0.5, 0.9]
    return [{"dimension": d_, "value": v, "evidence": [s.spike] if d_ == "PERFORMANCE" else [s.adr], "method": "MEASURED" if d_ == "PERFORMANCE" else "ESTIMATED"} for d_, v in zip(S.ARCH_DIMENSIONS, vals)]


def j02(root):
    def setup():
        s = upto(root, "design"); K = s.K
        b = K.freeze_architecture_basis([{"id": "C-ENC", "statement": "data encrypted at rest", "mandatory": True},
                                         {"id": "C-LAT", "statement": "p95 < 50 ms", "mandatory": True, "target": {"metric": "p95_ms", "op": "<", "value": 50, "option": "postgres"}, "established_by": [K.art[s.spike]["record"]["subtask_id"]]}])
        s.enc = K.record_feasibility_check("C-ENC", "PASS", "encryption-at-rest probe", K.current_compilation()["id"])   # round 12 fixture edit: check bound to the compilation
        good = copy.deepcopy(K.current_compilation()["record"])
        return s, K, b, good
    # review round 11 (RV11-J02-b): the earlier positive control cited the LATENCY spike as encryption evidence; each constraint now cites
    # evidence bound to it (an encryption check for C-ENC, the latency spike for C-LAT)
    feas_ok = lambda s: [{"constraint_id": "C-ENC", "verdict": "PASS", "evidence": [s.enc]}, {"constraint_id": "C-LAT", "verdict": "PASS", "evidence": [s.spike]}]
    cases = []
    s, K, b, good = setup(); nt = copy.deepcopy(good); nt["test_obligations"] = []
    cases.append(("a", "alternative with no test obligations", s, K, b, [{"name": "no-tests", "compilation": nt, "dimensions": _dims(s, [0, 1, 1, 1, 1, 1, 1, 1]), "feasibility": feas_ok(s)}]))
    s, K, b, good = setup()
    cases.append(("b", "alternative whose mandatory encryption constraint FAILED", s, K, b, [{"name": "no-enc", "compilation": good, "dimensions": _dims(s), "feasibility": [{"constraint_id": "C-ENC", "verdict": "FAIL", "evidence": []}, feas_ok(s)[1]]}]))
    s, K, b, good = setup()
    cases.append(("c", "mandatory constraint with unknown evidence (not held by the controller)", s, K, b, [{"name": "unk", "compilation": good, "dimensions": _dims(s), "feasibility": [{"constraint_id": "C-ENC", "verdict": "PASS", "evidence": ["vendor-says-so"]}, feas_ok(s)[1]]}]))
    s, K, b, good = setup()
    cases.append(("d", "feasibility records omitted", s, K, b, [{"name": "omitted", "compilation": good, "dimensions": _dims(s)}]))
    for cid, why, s, K, b, alts in cases:
        ok, aid = tryit(lambda: K.compare_architectures(alts, b))
        sel = K.art[aid]["record"]["selected"] if ok else None
        rec(f"J02-{cid}", "NEGATIVE", f"compare_architectures: {why} is never selected", sel is None, (ok, sel, K.art[aid]["status"] if ok else aid))
    # e) a high-scoring ineligible alternative next to a complete eligible one: the eligible one is selected
    s, K, b, good = setup(); nt = copy.deepcopy(good); nt["test_obligations"] = []
    aid = K.compare_architectures([{"name": "shiny-ineligible", "compilation": nt, "dimensions": _dims(s, [0, 1, 1, 1, 1, 1, 1, 1]), "feasibility": feas_ok(s)},
                                   {"name": "plain-eligible", "compilation": K.current_compilation()["id"], "dimensions": _dims(s), "feasibility": feas_ok(s)}], b)
    rec("J02-e", "NEGATIVE", "a high-scoring ineligible alternative never wins over a complete eligible one", K.art[aid]["record"]["selected"] == "plain-eligible", K.art[aid]["record"]["selected"])
    # f) positive control: a complete eligible architecture is selectable and, once reviewed, satisfies P07's architecture check
    s, K, b, good = setup()
    aid = K.compare_architectures([{"name": "complete", "compilation": K.current_compilation()["id"], "dimensions": _dims(s), "feasibility": feas_ok(s)}], b)
    K.grant(K.art[aid]["review"], human(K, ARCH), roles=("architect",))
    from .predicates import architecture_selected
    pj = dict(K.db["project"][K.pid], risk_class="HIGH")
    ok1, why1 = architecture_selected(K, "project", pj, None, {})
    rec("J02-p", "POSITIVE", "a complete eligible architecture is selected and, after review, passes architecture_selected", K.art[aid]["record"]["selected"] == "complete" and ok1, (K.art[aid]["record"]["selected"], why1))
    # g) stale inputs: re-freezing the basis (changed constraints) invalidates the earlier selection
    K.freeze_architecture_basis([{"id": "C-ENC", "statement": "data encrypted at rest with customer keys", "mandatory": True}])
    ok2, why2 = architecture_selected(K, "project", pj, None, {})
    rec("J02-g", "NEGATIVE", "a changed architecture basis invalidates the earlier selection (P07 refuses until compared again)", not ok2, why2)
    # h) weights supplied by the caller instead of the frozen basis are refused
    s, K, b, good = setup()
    ok3, why3 = tryit(lambda: K.compare_architectures([{"name": "w", "compilation": K.current_compilation()["id"], "dimensions": _dims(s), "feasibility": feas_ok(s)}], b, weights={d: 0 for d in S.ARCH_DIMENSIONS}))
    rec("J02-h", "NEGATIVE", "caller-supplied weights that differ from the frozen basis are refused", not ok3, why3)


# ------------------------------------------------------------------------------------------------ J03 integrated merge tree
def _ready(s, cand, scope=None):
    K = s.K; t = impl_task(s, scope=scope); tok = K.run_task(t)
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f-" + cand[:4], "target_branch": "main", "commit": cand}), token=tok)
    mr = K.db["task"][t]["merge_request"]; K.complete_run(t, cand, token=tok)
    for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"])
    K.fire("task", t, "T12"); return t, mr


def j03(root):
    # a) no integration verification of the merge tree: refused
    s = upto(root, "design"); K = s.K; t, mr = _ready(s, "a" * 40)
    ok, why = tryit(lambda: K.authorise_merge(mr))
    rec("J03-a", "NEGATIVE", "a verified branch without integration verification of the exact merge tree is not authorised", not ok, why)
    # b) two individually passing changes that fail together: the second, re-integrated on the new head, fails CI on the merged tree
    s = upto(root, "design"); K = s.K; t1, mr1 = _ready(s, "b" * 40)
    K.verify_integration(mr1); mi = K.authorise_merge(mr1); K.execute_intent(mi)
    t2, mr2 = _ready(s, "c" * 40)                                        # requested against the NEW head
    bad_tree = K.env.prospective_tree(K.env.branches["main"], "c" * 40); K.env.integration_ci[bad_tree] = "FAIL"
    iv = K.verify_integration(mr2); ok, why = tryit(lambda: K.authorise_merge(mr2))
    rec("J03-b", "NEGATIVE", "two changes that pass alone but fail together: integration of the combined tree FAILS and promotion is refused", not ok and K.art[iv]["status"] == "FAIL", (K.art[iv]["status"], why))
    # c) the target moves after integration verification: the evidence no longer applies, authorisation refused
    s = upto(root, "design"); K = s.K; t, mr = _ready(s, "d" * 40); K.verify_integration(mr)
    K.env.branches["main"] = "rev-moved"; K.art[mr]["record"]["target_revision_at_request"] = "rev-moved"     # even a re-requested merge needs a new run
    ok, why = tryit(lambda: K.authorise_merge(mr))
    rec("J03-c", "NEGATIVE", "a changed target revision invalidates the earlier integration evidence", not ok and "integration" in str(why), why)
    # d) authorised, then the target moves before execution: I01 recheck refuses the MERGE call
    s = upto(root, "design"); K = s.K; t, mr = _ready(s, "e" * 40); K.verify_integration(mr); mi = K.authorise_merge(mr)
    K.env.branches["main"] = "rev-moved-2"
    ok, why = tryit(lambda: K.execute_intent(mi))
    rec("J03-d", "NEGATIVE", "target moved between authorisation and execution: the MERGE call is refused", not ok, why)
    # e) merge conflict: no tree, integration FAIL
    s = upto(root, "design"); K = s.K; t, mr = _ready(s, "f" * 40); K.env.merge_conflicts.add((K.env.branches["main"], "f" * 40))
    iv = K.verify_integration(mr); ok, why = tryit(lambda: K.authorise_merge(mr))
    rec("J03-e", "NEGATIVE", "a candidate that does not merge cleanly is never authorised", not ok and K.art[iv]["record"]["outcome"] == "CONFLICT", why)
    # f) the host merges a different tree than the tested one: reconciliation records MISMATCH and an incident
    s = upto(root, "design"); K = s.K; t, mr = _ready(s, "9" * 40); K.verify_integration(mr); mi = K.authorise_merge(mr); K.env.merge_drift = True
    K.execute_intent(mi); rc = K.arts("merge-reconciliation")[-1]
    rec("J03-f", "NEGATIVE", "a merged result that differs from the tested tree is detected at reconciliation (MISMATCH, incident)", rc["status"] == "MISMATCH" and getattr(K, "incidents", []), rc["record"])
    # positive: the exact tested tree is promoted and reconciles
    s = upto(root, "design"); K = s.K; t, mr = _ready(s, "8" * 40); K.verify_integration(mr); mi = K.authorise_merge(mr); r = K.execute_intent(mi)
    rc = K.arts("merge-reconciliation")[-1]
    rec("J03-p", "POSITIVE", "the exact tested merge tree is authorised, merged and reconciles (MATCH)", r == "CONFIRMED" and rc["status"] == "MATCH", (r, rc["status"]))


# ------------------------------------------------------------------------------------------------ J04 judge qualification lifecycle
def j04(root):
    s = upto(root, "design"); K = s.K
    a1 = s.calibrate("j04"); okA = K.judge_calibrated("j04")
    a2 = s.calibrate("j04", fp=20, fn=20)
    rec("J04-a", "NEGATIVE", "a newer failing requalification of the same judge configuration blocks use at once, although the older pass is unexpired",
        okA and not K.judge_calibrated("j04"), (K.art[a1]["status"], K.art[a2]["status"], K.judge_qualification("j04")))
    a3 = s.calibrate("j04", set_id="recal-1")      # round 12 fixture edit: recalibration on fresh, human-registered items (RV12-J04-a)
    rec("J04-p", "POSITIVE", "a valid independent recalibration (fresh labelled items registered after the failure) restores authority", K.judge_calibrated("j04"), K.judge_qualification("j04"))
    K.revoke_judge_calibration(a3, "regression detected in production sampling")
    rec("J04-b", "NEGATIVE", "a revoked calibration blocks use", not K.judge_calibrated("j04"), K.judge_qualification("j04"))
    # fixture edit after review round 11 (RV11-J04-b): recalibration after a revocation must use a NEW calibration set
    s.calibrate("j04", set_id="recal-after-revocation"); K.judges["j04"] = dict(K.judges["j04"], prompt_digest="sha256:" + "9" * 64)
    rec("J04-c", "NEGATIVE", "a prompt change (new judge configuration) has no qualification until calibrated", not K.judge_calibrated("j04"), K.judge_qualification("j04"))
    s.calibrate("j04", set_id="recal-3"); K.clock += 10 ** 6      # fixture edit (RV11-J04-b): new set after revocation
    rec("J04-d", "NEGATIVE", "an expired qualification blocks use", not K.judge_calibrated("j04"), K.judge_qualification("j04"))
    s = upto(root, "design"); K = s.K; s.calibrate("j04")
    job = {"id": "x", "risk_class": "CRITICAL"}
    rec("J04-e", "NEGATIVE", "a CRITICAL-risk job needs the CRITICAL class in the calibration's risk breakdown", not K.judge_calibrated("j04", job), K.judge_qualification("j04", job))
    # review round 11 (RV11-J04-a): the class subset must itself be calibrated (counts, thresholds and sample size)
    JD = copy.deepcopy(s.JUDGE); K.judges["j04f"] = JD; TH = {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.1}
    tryit(lambda: K.calibrate_judge("j04f", copy.deepcopy(JD), {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, dict(TH), {"negatives": 80, "positives": 80, "labelled_by": ["human:qa", "human:owner"], "item_sets": item_sets(K, "fa-j04f"), # review round 13 fixture edit: every calibration needs registered item sets (intent unchanged)
                      "coverage_by_risk_class": {"CRITICAL": {"decided": 1, "abstain": 0, "confusion": {"tp": 1, "fn": 0, "fp": 0, "tn": 0}}}}))  # review round 14 fixture edit: an unbacked breakdown is now refused at calibration (refusal recorded; intent unchanged)
    rec("J04-f", "NEGATIVE", "a CRITICAL subset of one item does not qualify the judge for CRITICAL jobs", not K.judge_calibrated("j04f", job), K.judge_qualification("j04f", job))
    K.judges["j04g"] = copy.deepcopy(JD)
    K.calibrate_judge("j04g", copy.deepcopy(JD), {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, dict(TH), {"negatives": 80, "positives": 80, "labelled_by": ["human:qa", "human:owner"], "item_sets": item_sets(K, "fa-j04g", risk_class="CRITICAL"), # review round 14 fixture edit: the CRITICAL breakdown is backed by CRITICAL-tagged items # review round 13 fixture edit: every calibration needs registered item sets (intent unchanged)
                      "coverage_by_risk_class": {"CRITICAL": {"decided": 160, "abstain": 0, "confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80}}}})
    rec("J04-p2", "POSITIVE", "a CRITICAL subset with enough items meeting the thresholds qualifies the judge for CRITICAL jobs", K.judge_calibrated("j04g", job), K.judge_qualification("j04g", job))


# ------------------------------------------------------------------------------------------------ J05 research question binding
def j05(root):
    plan = {"level": 2, "unknowns": ["U-LAT"], "ephemeral_rubric": [{"id": "E1", "gap_type": "NONE"}],
            "subtasks": [{"id": "ST-1", "question": "Does Postgres meet p95 < 50 ms?", "type": "SEARCH", "status": "PRUNED", "depends_on": [], "addresses": ["U-LAT"]},
                         {"id": "ST-9", "question": "synthesis", "type": "SYNTHESIS", "status": "SUCCEEDED", "depends_on": [], "addresses": []}]}
    led = {"claims": [{"id": "CLM-1", "statement": "The algorithm is implemented in Python", "status": "SUPPORTED", "materiality": "DECISIVE", "subtask_ids": ["ST-1"]}]}
    rec("J05-a", "NEGATIVE", "semantic: a supported but unrelated claim linked to a PRUNED subtask does not make research SUFFICIENT", S.derive_outcome(plan, led, True) != "SUFFICIENT", S.derive_outcome(plan, led, True))
    p2 = copy.deepcopy(plan); p2["subtasks"][0]["status"] = "SUCCEEDED"
    rec("J05-b", "NEGATIVE", "semantic: the same claim on a SUCCEEDED subtask, without an independent relevance verdict, does not resolve the unknown", S.derive_outcome(p2, led, True) != "SUFFICIENT", S.derive_outcome(p2, led, True))
    l3 = copy.deepcopy(led); l3["claims"][0]["answers"] = [{"subtask_id": "ST-1", "subtask_digest": S.subtask_spec_digest(p2["subtasks"][0])}]
    rec("J05-p", "POSITIVE", "semantic: an independently verified relevant claim resolves the mandatory unknown", S.derive_outcome(p2, l3, True) == "SUFFICIENT", S.derive_outcome(p2, l3, True))
    p4 = copy.deepcopy(p2); p4["subtasks"][0]["question"] = "Does Postgres meet p95 < 10 ms?"
    rec("J05-c", "NEGATIVE", "semantic: a changed question invalidates the relevance binding", S.derive_outcome(p4, l3, True) != "SUFFICIENT", S.derive_outcome(p4, l3, True))
    # guarded path: the claim check marks the claim DOES_NOT_ANSWER for ST-1; the SEARCH subtask is not accepted, its dependant cannot run
    s = upto(root, "design"); K = s.K; rt, tok = _research_task(s)
    pl = {"question": "Latency", "level": 2, "unknowns": ["U-LAT"],
          "ephemeral_rubric": [{"id": "E1", "name": "x", "guidance": "x", "kind": "EPHEMERAL", "mandatory": True, "gap_type": "NONE"}],
          "subtasks": [{"id": "ST-1", "question": "Does Postgres meet p95 < 50 ms?", "depth": 0, "type": "SEARCH", "depends_on": [], "executed": False, "status": "PENDING", "addresses": ["U-LAT"]},
                       {"id": "ST-2", "question": "Design storage on Postgres", "depth": 1, "type": "SEARCH", "depends_on": ["ST-1"], "executed": False, "status": "PENDING", "addresses": ["U-LAT"]}],
          "reflections": [{"iteration": 1, "action_ids": ["ST-1", "ST-2"], "verdict": "ACCEPT", "reason": "r", "outcomes": [{"action_id": a, "result": "ACCEPTED"} for a in ("ST-1", "ST-2")]}],
          "executions": [{"iteration": 1, "action_ids": ["ST-1"]}], "outcome": "IN_PROGRESS"}
    bp = _plan(s, pl); bp["subtasks"][0]["status"] = "RUNNING"; K.submit(rt, "research_plan.update", {"plan": copy.deepcopy(bp)}, token=tok)
    bp["subtasks"][0]["status"] = "SUCCEEDED"; K.submit(rt, "research_plan.update", {"plan": copy.deepcopy(bp)}, token=tok)
    PG = "https://www.postgresql.org/docs/16/intro.html"; K.env.source_catalog["PostgreSQL Global Development Group"] = {"quality": "PRIMARY_OFFICIAL", "current_version": "16", "domains": ["postgresql.org"], "version_pattern": "/docs/{v}/"}
    K.env.web[PG] = "x"; K.env.fetch_allow = None; K.tool_fetch(rt, PG, tok)
    ledger = {"claims": [{"id": "CLM-7", "statement": "Postgres is written in C", "materiality": "DECISIVE", "supporting": [], "contradicting": [], "status": "PROPOSED",
                          "applicability": {"match": "MATCH"}, "experimental_strength": {"grade": "MODERATE"}, "subtask_ids": ["ST-1"]}],
              "sources": [{"source_id": "SRC-1", "identity": {"authors_or_org": "PostgreSQL Global Development Group", "url": PG}, "quality": "PRIMARY_OFFICIAL", "version": "16", "origin_experiment": "none", "fresh": True}]}
    lb = s.body("research_evidence.add", {"question": "Latency", "level": 2, "sources": [{"id": "SRC-1"}], "stopping_reason": "x"})
    lb["claim_ledger"] = deep(lb["claim_ledger"], {k: v for k, v in ledger.items() if k != "claims"}); lb["claim_ledger"]["claims"] = [deep(lb["claim_ledger"]["claims"][0], ledger["claims"][0])]
    lb["claim_ledger"]["claims"][0]["answers"] = [{"subtask_id": "ST-1", "subtask_digest": S.subtask_spec_digest(bp["subtasks"][0])}]      # forged by the agent
    lb["claim_ledger"]["sources"] = [deep(s.inst_sub("claim-ledger", "sources"), x) for x in ledger["sources"]]
    okf, led_aid = tryit(lambda: K.submit(rt, "research_evidence.add", copy.deepcopy(lb), token=tok))
    if okf: forged_dropped = not K.art[led_aid]["record"]["claims"][0].get("answers")
    else:                      # refused because the agent set a derived field (SR-00): also safe; submit again without it
        forged_dropped = True; lb["claim_ledger"]["claims"][0].pop("answers", None); led_aid = K.submit(rt, "research_evidence.add", lb, token=tok)
    if "claim_check" not in K.judges: s.calibrate("claim_check")
    j = K.controller_create_job("CLAIM_CHECK", led_aid); jt = K.run_task(j)
    v = [{"claim_id": "CLM-7", "source_id": "SRC-1", "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS", "applicability": "MATCH"}]
    b1 = s.body("claim_verdict.submit", {"ledger": {"artifact_id": led_aid, "digest": K.art[led_aid]["digest"]}, "verdicts": v, "relevance": [{"claim_id": "CLM-7", "subtask_id": "ST-1", "verdict": "DOES_NOT_ANSWER"}]})
    b1.pop("report_statements", None); cc = K.submit(j, "claim_verdict.submit", b1, token=jt)
    if K.art[cc]["type"] == "claim-check": K.human_review_decide(cc, "PASS", human(K, QA), roles=("qa",))
    st = K.art[led_aid]["record"]["claims"][0]["status"]
    nxt = copy.deepcopy(bp); nxt["subtasks"][1]["status"] = "RUNNING"; nxt["executions"].append({"iteration": 2, "action_ids": ["ST-2"]})
    ok, why = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": nxt}, token=tok))
    rec("J05-d", "NEGATIVE", "controller path: an agent-forged 'answers' link is dropped, and a SUPPORTED claim judged DOES_NOT_ANSWER does not unlock the dependant subtask",
        forged_dropped and st == "SUPPORTED" and not ok, (forged_dropped, st, ok, why))


# ------------------------------------------------------------------------------------------------ J06 joint and alternative responsibilities
def j06(root):
    def comp(obls, modes=None):
        c = {"interfaces": [{"id": "IF-A", "realises": ["C1"]}, {"id": "IF-B", "realises": ["C1", "C2"]}],
             "test_obligations": [dict({"tier": 2, "level": "CONTRACT", "contract": {"assertions": ["a"]}}, **o) for o in obls],
             "implementation_order": [{"step": 1, "interfaces": ["IF-A", "IF-B"]}], "events": [], "call_edges": [], "data_flows": []}
        if modes: c["realisation_modes"] = modes
        return c
    base = [{"id": "TO-1", "criteria": ["C1"], "interfaces": ["IF-A"]}, {"id": "TO-2", "criteria": ["C2"], "interfaces": ["IF-B"]}]
    d = S.derive_coverage(comp(base), ["C1", "C2"])
    rec("J06-a", "NEGATIVE", "JOINT (default): C1 realised by A and B, tested only through A, is INCOMPLETE", d["verdict"] == "INCOMPLETE" and d["criterion_responsibility_uncovered"] == ["C1:IF-B"], d["criterion_responsibility_uncovered"])
    d = S.derive_coverage(comp(base + [{"id": "TO-3", "criteria": ["C1"], "interfaces": ["IF-A", "IF-B"], "level": "INTEGRATION"}]), ["C1", "C2"])
    rec("J06-p1", "POSITIVE", "one integration obligation covering C1 across A and B makes it COMPLETE (no isolated test per edge needed)", d["verdict"] == "COMPLETE", d["criterion_responsibility_uncovered"])
    modes = [{"criterion": "C1", "mode": "ALTERNATIVE", "selected": ["IF-A"]}]
    d = S.derive_coverage(comp(base, modes), ["C1", "C2"])
    rec("J06-b", "NEGATIVE", "a declared ALTERNATIVE without an architect-reviewed selection is treated as JOINT (INCOMPLETE)", d["verdict"] == "INCOMPLETE", d["criterion_responsibility_uncovered"])
    d = S.derive_coverage(comp(base, modes), ["C1", "C2"], alternatives_approved=True)
    rec("J06-p2", "POSITIVE", "an approved ALTERNATIVE with the selected path proven is COMPLETE", d["verdict"] == "COMPLETE", d)
    d = S.derive_coverage(comp(base, [{"criterion": "C1", "mode": "ALTERNATIVE", "selected": ["IF-Z"]}]), ["C1", "C2"], alternatives_approved=True)
    rec("J06-c", "NEGATIVE", "an ALTERNATIVE naming an interface that does not realise the criterion falls back to JOINT", d["verdict"] == "INCOMPLETE", d["criterion_responsibility_uncovered"])
    c = comp(base + [{"id": "TO-1", "criteria": ["C1"], "interfaces": ["IF-B"]}])
    d = S.derive_coverage(c, ["C1", "C2"])
    rec("J06-d", "NEGATIVE", "duplicate obligation ids are refused even when they would close the gap", d["verdict"] == "INCOMPLETE" and d["duplicate_ids"], d["duplicate_ids"])
    c = comp(base + [{"id": "TO-4", "criteria": ["C1"], "interfaces": ["IF-GONE"]}])
    d = S.derive_coverage(c, ["C1", "C2"])
    rec("J06-e", "NEGATIVE", "a dangling interface reference is refused", d["verdict"] == "INCOMPLETE" and d["dangling_references"], d["dangling_references"])


CASES = [j01, j02, j03, j04, j05, j06]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "FA-" + f.__name__.upper(), "polarity": "ERROR", "case": "harness error", "pass": False, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-900:]})
    return list(R)


def results(root): return run(root)


def main(root):
    for r in run(root): print(f"{r['id']:10} {r['polarity']:8} {'pass' if r['pass'] else 'FAIL'}  {r['case'][:150]}\n           -> {r['detail'][:400]}")
