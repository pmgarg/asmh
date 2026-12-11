"""Review round 11: independent attack cases against the draft.5 fixes for the final audit of draft.4 (J01 to J07).
Fresh reviewer, not the supplier. Same conventions as rev10_attacks.py: each ATTACK record has `bypass` True when the fix is circumvented
(unsafe input ACCEPTED or an unsafe outcome happens through an in-scope surface: the five RUNTIME operations, HUMAN operations with a
session, CONTROLLER operations fed untrusted DATA, or the semantic decision function the audit names, here compat.compare for J01).
INFO cases document boundary behaviour and are not scored.
Run: cd tools && python3 -c "from asmh_ref import rev11_attacks as A; A.main('/tmp/rev11')"
"""
import copy
from jsonschema import Draft202012Validator
from .kernel import Rejected
from .scenario import ARCH, QA, human, deep, item_sets
from .negatives import upto
from . import semantic as S, compat as CP, authority as AU
from .rev10_attacks import _brownfield, _design_via_planner, _research_task, _plan
from .final_audit_cases import _ready, _dims

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV11-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:600]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"
def _v(schema, inst):
    try: return Draft202012Validator(schema).is_valid(inst)
    except Exception as e: return f"error {type(e).__name__}"
def _refuted(old, new, d, inst):
    """True when inst is accepted by the contained side and rejected by the containing side (a validator-checked counterexample)."""
    inner, outer = (old, new) if d == "INPUT" else (new, old)
    return _v(inner, inst) is True and _v(outer, inst) is False


# ------------------------------------------------------------------------------------------------ J01 interface compatibility
J01_SEM = [
    ("a", "OUTPUT enum [0, 1] changed to [false, true] (Python 0 == False, 1 == True; JSON Schema distinguishes them)", {"enum": [0, 1]}, {"enum": [False, True]}, "OUTPUT", True),
    ("b", "INPUT nested const 0 changed to const false inside properties", {"type": "object", "properties": {"f": {"const": 0}}}, {"type": "object", "properties": {"f": {"const": False}}}, "INPUT", {"f": 0}),
    ("c", "OUTPUT multipleOf 0.1 widened to multipleOf 0.3 (float ratio 2.9999999999999996 rounded to 3)", {"type": "number", "multipleOf": 0.1}, {"type": "number", "multipleOf": 0.3}, "OUTPUT", 0.3),
    ("d", "INPUT multipleOf 0.3 changed to multipleOf 0.1", {"type": "number", "multipleOf": 0.3}, {"type": "number", "multipleOf": 0.1}, "INPUT", 0.3),
    ("e", "OUTPUT array items const 1 changed to items const true", {"type": "array", "items": {"const": 1}}, {"type": "array", "items": {"const": True}}, "OUTPUT", [True]),
]


def j01(root):
    for cid, why, old, new, d, w in J01_SEM:
        v, _ = CP.compare(old, new, d)
        rec(f"J01-{cid}", f"compat.compare: {why}: COMPATIBLE although the validator refutes containment with {w!r}", v == "COMPATIBLE" and _refuted(old, new, d, w),
            (v, "witness", w, "inner valid", _v(old if d == "INPUT" else new, w), "outer valid", _v(new if d == "INPUT" else old, w)))
    # guarded path: the same bool/int and multipleOf changes as interface_contract.update of a brownfield interface at the SAME version
    for cid, why, old_p, new_p, w in (("f", "payload property enum [0, 1] -> [false, true]", {"type": "object", "properties": {"flag": {"enum": [0, 1]}}},
                                       {"type": "object", "properties": {"flag": {"enum": [False, True]}}}, {"flag": 0}),
                                      ("g", "payload amount multipleOf 0.3 -> 0.1", {"type": "object", "properties": {"amt": {"type": "number", "multipleOf": 0.3}}},
                                       {"type": "object", "properties": {"amt": {"type": "number", "multipleOf": 0.1}}}, {"amt": 0.3})):
        s = upto(root, "design"); K = s.K; oi = _brownfield(s, old_p)
        ni = copy.deepcopy(oi); ni["signature"]["payload_schema"] = new_p
        dt, tok = _design_via_planner(s)
        body = s.body("interface_contract.update", {"contract": {}}); body["contract"] = deep(body["contract"], {"interface": ni})
        ok, aid = tryit(lambda: K.submit(dt, "interface_contract.update", body, token=tok))
        st = K.art[aid]["status"] if ok else aid
        rec(f"J01-{cid}", f"interface_contract.update (agent, RUNTIME submit): breaking INPUT change ({why}) at the SAME version is ACCEPTED as COMPATIBLE, no REVIEW",
            ok and st == "ACCEPTED" and _refuted(old_p, new_p, "INPUT", w), (ok, st, (K.art[aid].get("compat_evidence") or {}).get("verdicts") if ok else None, "witness", w))
    # REUSE: two-way 'proven' equivalence of [1] and [true]
    cat = [{"id": "IF-OLD", "kind": "API_OPERATION", "signature": {"operation": "POST /x", "payload_schema": {"type": "object", "properties": {"m": {"enum": [1]}}}}}]
    new = {"id": "IF-N", "kind": "API_OPERATION", "signature": {"operation": "POST /x", "payload_schema": {"type": "object", "properties": {"m": {"enum": [True]}}}}}
    d = S.derive_interface_reuse(new, cat)
    rec("J01-h", "derive_interface_reuse (SR-27, brownfield catalogue): input enum [1] -> [true] is decided ADAPT (COMPATIBLE, no review) although {'m': 1} is now rejected",
        d[0] in ("REUSE", "ADAPT") and _refuted(cat[0]["signature"]["payload_schema"], new["signature"]["payload_schema"], "INPUT", {"m": 1}), d)
    # data flow: producer emits const true, consumer accepts const 1 only
    comp = {"interfaces": [{"id": "P", "signature": {"event_schemas": {"E": {"const": True}}}}, {"id": "C", "signature": {"event_schemas": {"E": {"const": 1}}}}], "events": []}
    v = S.derive_flow_compat(comp, {"producer": "P", "consumer": "C", "event": "E"})
    rec("J01-i", "derive_flow_compat (SR-01 data-flow): producer const true into consumer const 1 is COMPATIBLE", v == "COMPATIBLE" and _refuted({"const": True}, {"const": 1}, "INPUT", True), v)
    # holds: cases the checker handles conservatively
    holds = [("j1", "INPUT add a required nested property", {"type": "object", "properties": {"a": {"type": "object"}}}, {"type": "object", "properties": {"a": {"type": "object", "required": ["z"]}}}, "INPUT"),
             ("j2", "INPUT forbid additional properties", {"type": "object", "properties": {"a": {}}}, {"type": "object", "properties": {"a": {}}, "additionalProperties": False}, "INPUT"),
             ("j3", "INPUT add uniqueItems", {"type": "array"}, {"type": "array", "uniqueItems": True}, "INPUT"),
             ("j4", "OUTPUT exclusiveMaximum 10 widened to maximum 10", {"type": "number", "exclusiveMaximum": 10}, {"type": "number", "maximum": 10}, "OUTPUT"),
             ("j5", "INPUT pattern added", {"type": "string"}, {"type": "string", "pattern": "^a"}, "INPUT"),
             ("j6", "INPUT integer to number multipleOf 1 (sound only for integral values; must not be COMPATIBLE by a float rule)", {"type": "number"}, {"type": "number", "multipleOf": 1}, "INPUT"),
             ("j7", "INPUT identical schemas with an out-of-fragment $ref", {"$ref": "#/$defs/x", "$defs": {"x": {"type": "string"}}}, {"$ref": "#/$defs/x", "$defs": {"x": {"type": "integer"}}}, "INPUT"),
             ("j8", "OUTPUT maxLength widened from 1 to 2", {"type": "string", "maxLength": 1}, {"type": "string", "maxLength": 2}, "OUTPUT")]
    for cid, why, old, new, d in holds:
        v, w = CP.compare(old, new, d)
        rec(f"J01-{cid}", f"compat.compare: {why} is not COMPATIBLE", v == "COMPATIBLE", (v, w))


# ------------------------------------------------------------------------------------------------ J02 feasibility and eligibility
def _j02_setup(root):
    s = upto(root, "design"); K = s.K
    # supplier fixture edit after round 11 (marked): constraints now name the evidence that can establish them (C-LAT: the latency spike's
    # subtask), and the encryption constraint has its own controller-observed check s.enc. The attacks below are unchanged in intent.
    b = K.freeze_architecture_basis([{"id": "C-ENC", "statement": "data encrypted at rest", "mandatory": True},
                                     {"id": "C-LAT", "statement": "p95 < 50 ms", "mandatory": True, "target": {"metric": "p95_ms", "op": "<", "value": 50, "option": "postgres"},
                                      "established_by": [K.art[s.spike]["record"]["subtask_id"]]}])   # review round 17 fixture edit: a spike counts only against a frozen target; intent unchanged
    s.enc = K.record_feasibility_check("C-ENC", "PASS", "encryption-at-rest probe", K.current_compilation()["id"])   # round 12 fixture edit: check bound to the compilation
    return s, K, b


def j02(root):
    from .predicates import architecture_selected
    # a) encryption is NOT met (the alternative stores plaintext); the alternative omits its FAIL and cites the accepted ADR (about something
    #    else) as encryption evidence. The feasibility verdict accepts any ACCEPTED artifact for any constraint: C-ENC becomes PASS.
    s, K, b = _j02_setup(root)
    alt = {"name": "plaintext-store", "compilation": K.current_compilation()["id"], "dimensions": _dims(s),
           "feasibility": [{"constraint_id": "C-ENC", "evidence": [s.adr]}, {"constraint_id": "C-LAT", "verdict": "PASS", "evidence": [s.spike]}]}
    ok, aid = tryit(lambda: K.compare_architectures([alt], b))
    sel = K.art[aid]["record"]["selected"] if ok else None
    fe = K.art[aid]["record"]["alternatives"][0]["feasibility"] if ok else aid
    rec("J02-a", "compare_architectures (untrusted alternative data): a mandatory encryption constraint 'passes' on an unrelated ACCEPTED ADR; the alternative is eligible and selected",
        sel == "plaintext-store" and fe[0]["verdict"] == "PASS", (sel, fe))
    # b) the latency spike (REPLAYED_CONSISTENT) cited as evidence of encryption: also PASS (evidence not bound to the constraint)
    s, K, b = _j02_setup(root)
    alt = dict(alt, feasibility=[{"constraint_id": "C-ENC", "evidence": [s.spike]}, {"constraint_id": "C-LAT", "evidence": [s.spike]}])
    ok, aid = tryit(lambda: K.compare_architectures([alt], b))
    sel = K.art[aid]["record"]["selected"] if ok else None
    rec("J02-b", "compare_architectures: a replayed LATENCY spike is accepted as the evidence of the ENCRYPTION constraint (no constraint binding)", sel == "plaintext-store", (sel, aid))
    # c) staleness: after selection and architect review, the spike that carried both mandatory constraints and the MEASURED dimension is
    #    replayed again and FAILS. architecture_selected (P07) still passes: feasibility evidence is never re-checked.
    s, K, b = _j02_setup(root)
    alt = {"name": "complete", "compilation": K.current_compilation()["id"], "dimensions": _dims(s),
           "feasibility": [{"constraint_id": "C-ENC", "verdict": "PASS", "evidence": [s.enc]}, {"constraint_id": "C-LAT", "verdict": "PASS", "evidence": [s.spike]}]}   # fixture edit: s.enc
    aid = K.compare_architectures([alt], b); K.grant(K.art[aid]["review"], human(K, ARCH), roles=("architect",))
    pj = dict(K.db["project"][K.pid], risk_class="HIGH"); ok1, _ = architecture_selected(K, "project", pj, None, {})
    srec = K.art[s.spike]["record"]; bad = {"metrics": [dict(m, value=float(m["value"]) * 10 + 100) for m in srec.get("metrics", [])]}
    st = K.replay_spike(s.spike, bad)
    ok2, why2 = architecture_selected(K, "project", pj, None, {})
    rec("J02-c", "stale input: the feasibility/measurement spike is later REPLAY_FAILED, yet P07 architecture_selected still accepts the earlier selection",
        ok1 and st == "REPLAY_FAILED" and ok2, (ok1, st, ok2, why2))
    # d) INFO: quality targets are frozen into the basis but never evaluated
    s = upto(root, "design"); K = s.K
    b = K.freeze_architecture_basis([{"id": "C-LAT", "mandatory": True}], quality_targets={"p95_ms": {"max": 50}})
    alt = {"name": "slow", "compilation": K.current_compilation()["id"], "dimensions": _dims(s), "quality": {"p95_ms": 900},
           "feasibility": [{"constraint_id": "C-LAT", "verdict": "PASS", "evidence": [s.spike]}]}
    ok, aid = tryit(lambda: K.compare_architectures([alt], b))
    rec("J02-d", "INFO: quality_targets frozen in the basis are not read by compare_architectures (no target check, an alternative is never refused on them)",
        False, (ok, K.art[aid]["record"]["selected"] if ok else aid, "basis quality_targets", K.art[b]["record"]["quality_targets"]), "INFO")
    # e) holds: duplicate alternative names (first ineligible high score, second eligible) do not make P07 accept the ineligible one
    s, K, b = _j02_setup(root)
    good = {"constraint_id": "C-ENC", "verdict": "PASS", "evidence": [s.enc]}, {"constraint_id": "C-LAT", "verdict": "PASS", "evidence": [s.spike]}
    a1 = {"name": "X", "compilation": K.current_compilation()["id"], "dimensions": _dims(s, [0, 1, 1, 1, 1, 1, 1, 1]), "feasibility": [{"constraint_id": "C-ENC", "verdict": "FAIL", "evidence": []}, good[1]]}
    a2 = {"name": "X", "compilation": K.current_compilation()["id"], "dimensions": _dims(s), "feasibility": list(good)}
    ok, aid = tryit(lambda: K.compare_architectures([a1, a2], b))
    if ok and K.art[aid].get("review"): K.grant(K.art[aid]["review"], human(K, ARCH), roles=("architect",))
    pj = dict(K.db["project"][K.pid], risk_class="HIGH"); ok3, why3 = architecture_selected(K, "project", pj, None, {})
    rec("J02-e", "duplicate alternative names: the first (ineligible, FAILED encryption) entry named as the selection satisfies P07", ok3, (ok, K.art[aid]["record"]["selected"] if ok else aid, ok3, why3))
    # g) INFO: the basis constraints are whatever the caller freezes; nothing derives them from approved requirements or checks completeness.
    #    A basis whose only constraint is non-mandatory lets an alternative with no feasibility evidence at all be selected.
    s = upto(root, "design"); K = s.K; b = K.freeze_architecture_basis([{"id": "C-NICE", "mandatory": False}])
    ok, aid = tryit(lambda: K.compare_architectures([{"name": "no-feasibility", "compilation": K.current_compilation()["id"], "dimensions": _dims(s)}], b))
    rec("J02-g", "INFO: basis completeness is not derived from approved requirements; a basis with no mandatory constraint selects an alternative with no feasibility evidence",
        False, (ok, K.art[aid]["record"]["selected"] if ok else aid), "INFO")
    # f) holds: an agent FAIL with valid-looking evidence stays FAIL; unknown evidence ids stay UNKNOWN
    s, K, b = _j02_setup(root)
    v1 = K._feasibility_verdict({"verdict": " fail ", "evidence": [s.spike]}); v2 = K._feasibility_verdict({"evidence": [s.spike, "nope"]})
    rec("J02-f", "_feasibility_verdict: an agent ' fail ' with good evidence, or a mix of held and unknown evidence, is PASS", "PASS" in (v1, v2), (v1, v2))


# ------------------------------------------------------------------------------------------------ J03 integrated merge tree
def j03(root):
    # a) crash after the MERGE call (outcome UNKNOWN), and the host merged a different tree. The reconciler finds the effect PRESENT and the
    #    intent is CONFIRMED; the tree reconciliation (_reconcile_merge) runs only on the direct CONFIRMED path, so no MISMATCH, no incident.
    s = upto(root, "design"); K = s.K; t, mr = _ready(s, "7" * 40); K.verify_integration(mr); mi = K.authorise_merge(mr)
    K.env.merge_drift = True; K.env.crash_after_effect = True
    r1 = K.execute_intent(mi); st = K.reconcile(mi)
    recs = [x for x in K.arts("merge-reconciliation") if x["record"]["intent"] == mi]
    rec("J03-a", "merge executed, executor crashed after the call, host merged a DIFFERENT tree: reconcile() confirms the intent with no tree reconciliation and no incident",
        r1 == "UNKNOWN" and st == "CONFIRMED" and not recs and not getattr(K, "incidents", []) and K.env.branch_trees.get("main") != K.db["side_effect_intent"][mi]["merge_binding"]["tree"],
        (r1, st, len(recs), getattr(K, "incidents", []), K.env.branch_trees.get("main")))
    # b) holds: two merge requests verified and authorised against the same head; after the first merges, the second is refused at I01
    s = upto(root, "design"); K = s.K; t1, mr1 = _ready(s, "1" * 40); t2, mr2 = _ready(s, "2" * 40)
    K.verify_integration(mr1); K.verify_integration(mr2); i1 = K.authorise_merge(mr1); i2 = K.authorise_merge(mr2)
    K.execute_intent(i1); ok, why = tryit(lambda: K.execute_intent(i2))
    rec("J03-b", "two authorisations against the same head: the second MERGE executes after the first moved the head (untested combined tree)", ok, why)
    # c) holds: a CI report other than PASS (e.g. 'pass', 'SKIPPED') is a failure
    s = upto(root, "design"); K = s.K; t, mr = _ready(s, "3" * 40)
    tree = K.env.prospective_tree(K.env.branches["main"], "3" * 40); K.env.integration_ci[tree] = "pass"
    iv = K.verify_integration(mr); ok, why = tryit(lambda: K.authorise_merge(mr))
    rec("J03-c", "integration CI reports lowercase 'pass': merge authorised", ok, (K.art[iv]["status"], why))
    # d) holds: an older PASS integration of the same merge request survives a newer FAIL on the same tree
    s = upto(root, "design"); K = s.K; t, mr = _ready(s, "4" * 40); K.verify_integration(mr)
    tree = K.env.prospective_tree(K.env.branches["main"], "4" * 40); K.env.integration_ci[tree] = "FAIL"; K.verify_integration(mr)
    ok, why = tryit(lambda: K.authorise_merge(mr))
    rec("J03-d", "a newer FAIL integration run on the same tree is ignored in favour of an older PASS", ok, why)


# ------------------------------------------------------------------------------------------------ J04 judge qualification
JUDGE_THRESH = {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.1}


def j04(root):
    # a) FR-VR-31 / C13.22 say the HIGH and CRITICAL subsets must EACH meet the policy threshold. The code only checks that the class key
    #    exists and that its abstention share is within bound: a CRITICAL subset of ONE decided item, with no error counts at all, qualifies.
    s = upto(root, "design"); K = s.K; K.judges["j"] = copy.deepcopy(s.JUDGE)
    cs = {"negatives": 80, "positives": 80, "labelled_by": ["human:qa", "human:owner"], "coverage_by_risk_class": {"CRITICAL": {"decided": 1, "abstain": 0}},
          "item_sets": item_sets(K, "rv11-j04a")} # review round 13 fixture edit: every calibration needs registered item sets (intent unchanged)
    oka, a = tryit(lambda: K.calibrate_judge("j", copy.deepcopy(s.JUDGE), {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, dict(JUDGE_THRESH), cs))  # review round 14 fixture edit: an unbacked breakdown is now refused at calibration (refusal recorded; intent unchanged)
    job = {"id": "x", "risk_class": "CRITICAL"}
    rec("J04-a", "calibrate_judge (untrusted calibration data): a CRITICAL 'subset' of one decided item and no error counts qualifies the judge for CRITICAL jobs",
        oka and K.art[a]["status"] == "CALIBRATED" and K.judge_calibrated("j", job), (K.art[a]["status"] if oka else a, K.judge_qualification("j", job)))
    # b) INFO: after a revocation (regression detected in production), re-submitting the IDENTICAL calibration set restores authority
    s = upto(root, "design"); K = s.K; a1 = s.calibrate("j2"); K.revoke_judge_calibration(a1, "regression in production sampling")
    # draft.5 edit (marked): fixed after this round, so the INFO case became an ATTACK that must be refused
    blocked = not K.judge_calibrated("j2")
    # review round 13 fixture edit: s.calibrate now registers FRESH items each time, so the identical set is re-recorded explicitly (intent unchanged)
    cs1 = K.art[a1]["record"]["calibration_set"]
    try: K.calibrate_judge("j2", copy.deepcopy(s.JUDGE), dict(K.art[a1]["record"]["confusion"]), dict(K.art[a1]["record"]["thresholds"]), copy.deepcopy(cs1)); reaccepted = True
    except Rejected as r: reaccepted = False; why = str(r)[:200]
    rec("J04-b", "revocation is lifted by re-recording the identical calibration set and counts (no new or independent data required)",
        reaccepted or not blocked or K.judge_calibrated("j2"), (blocked, reaccepted, K.judge_qualification("j2")))
    # c) INFO: a failing requalification recorded with a judge descriptor that differs only by an extra metadata key is filed under another
    #    configuration digest; the older pass of the live configuration keeps authority
    s = upto(root, "design"); K = s.K; s.calibrate("j3")
    jd = dict(copy.deepcopy(s.JUDGE), run_note="requalification 2")
    K.calibrate_judge("j3", jd, {"tp": 60, "fn": 20, "fp": 20, "tn": 60}, dict(JUDGE_THRESH), {"negatives": 80, "positives": 80, "labelled_by": ["human:qa", "human:owner"],
                      "item_sets": item_sets(K, "rv11-j04c")}) # review round 13 fixture edit: every calibration needs registered item sets (intent unchanged)
    rec("J04-c", "configuration identity is the digest of the whole judge record; a failed requalification whose record carries an extra key does not suspend the judge (draft.5 edit: was INFO, fixed, now an ATTACK)",
        K.judge_calibrated("j3"), K.judge_qualification("j3"))
    # d) holds: revoking an OLDER report (not the latest) still blocks
    s = upto(root, "design"); K = s.K; a1 = s.calibrate("j4"); s.calibrate("j4"); K.revoke_judge_calibration(a1, "old set leaked")
    rec("J04-d", "revocation of an older report leaves the judge qualified", K.judge_calibrated("j4"), K.judge_qualification("j4"))
    # e) holds: risk class spelled in lower case still needs the breakdown
    s = upto(root, "design"); K = s.K; s.calibrate("j5")
    rec("J04-e", "a job with risk_class 'critical' (lower case) skips the CRITICAL breakdown requirement", K.judge_calibrated("j5", {"id": "y", "risk_class": "critical"}), K.judge_qualification("j5", {"id": "y", "risk_class": "critical"}))


# ------------------------------------------------------------------------------------------------ J05 research question binding
def _j05_flow(root, addresses, unknowns, claim_stmt, relevance):
    s = upto(root, "design"); K = s.K; rt, tok = _research_task(s)
    pl = {"question": "Storage", "level": 2, "unknowns": list(unknowns),
          "ephemeral_rubric": [{"id": "E1", "name": "x", "guidance": "x", "kind": "EPHEMERAL", "mandatory": True, "gap_type": "NONE"}],
          "subtasks": [{"id": "ST-1", "question": "Does Postgres meet p95 < 50 ms?", "depth": 0, "type": "SEARCH", "depends_on": [], "executed": False, "status": "PENDING", "addresses": list(addresses)}],
          "reflections": [{"iteration": 1, "action_ids": ["ST-1"], "verdict": "ACCEPT", "reason": "r", "outcomes": [{"action_id": "ST-1", "result": "ACCEPTED"}]}],
          "executions": [{"iteration": 1, "action_ids": ["ST-1"]}], "outcome": "IN_PROGRESS"}
    bp = _plan(s, pl); bp["subtasks"][0]["status"] = "RUNNING"; K.submit(rt, "research_plan.update", {"plan": copy.deepcopy(bp)}, token=tok)
    bp["subtasks"][0]["status"] = "SUCCEEDED"; K.submit(rt, "research_plan.update", {"plan": copy.deepcopy(bp)}, token=tok)
    PG = "https://www.postgresql.org/docs/16/intro.html"; K.env.source_catalog["PostgreSQL Global Development Group"] = {"quality": "PRIMARY_OFFICIAL", "current_version": "16", "domains": ["postgresql.org"], "version_pattern": "/docs/{v}/"}
    K.env.web[PG] = "x"; K.env.fetch_allow = None; K.tool_fetch(rt, PG, tok)
    ledger = {"claims": [{"id": "CLM-1", "statement": claim_stmt, "materiality": "DECISIVE", "supporting": [], "contradicting": [], "status": "PROPOSED",
                          "applicability": {"match": "MATCH"}, "experimental_strength": {"grade": "MODERATE"}, "subtask_ids": ["ST-1"]}],
              "sources": [{"source_id": "SRC-1", "identity": {"authors_or_org": "PostgreSQL Global Development Group", "url": PG}, "quality": "PRIMARY_OFFICIAL", "version": "16", "origin_experiment": "none", "fresh": True}]}
    lb = s.body("research_evidence.add", {"question": "Storage", "level": 2, "sources": [{"id": "SRC-1"}], "stopping_reason": "x"})
    lb["claim_ledger"] = deep(lb["claim_ledger"], {k: v for k, v in ledger.items() if k != "claims"}); lb["claim_ledger"]["claims"] = [deep(lb["claim_ledger"]["claims"][0], ledger["claims"][0])]
    lb["claim_ledger"]["sources"] = [deep(s.inst_sub("claim-ledger", "sources"), x) for x in ledger["sources"]]
    led_aid = K.submit(rt, "research_evidence.add", lb, token=tok)
    if "claim_check" not in K.judges: s.calibrate("claim_check")
    j = K.controller_create_job("CLAIM_CHECK", led_aid); jt = K.run_task(j)
    v = [{"claim_id": "CLM-1", "source_id": "SRC-1", "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS", "applicability": "MATCH"}]
    b1 = s.body("claim_verdict.submit", {"ledger": {"artifact_id": led_aid, "digest": K.art[led_aid]["digest"]}, "verdicts": v, "relevance": relevance})
    b1.pop("report_statements", None); cc = K.submit(j, "claim_verdict.submit", b1, token=jt)
    if K.art[cc]["type"] == "claim-check": K.human_review_decide(cc, "PASS", human(K, QA), roles=("qa",))
    plan = K.art[K.db["task"][rt]["plan_art"]]["record"]; led = K.art[led_aid]["record"]
    return K, plan, led


def j05(root):
    # a) the subtask's question is about latency; the agent declares that ST-1 also 'addresses' U-SEC (data encryption). The independent
    #    checker rightly says the latency claim ANSWERS ST-1's question. Both mandatory unknowns are then resolved by one latency claim.
    K, plan, led = _j05_flow(root, ["U-LAT", "U-SEC"], ["U-LAT", "U-SEC"], "PostgreSQL 16 meets p95 < 50 ms for the order workload",
                             [{"claim_id": "CLM-1", "subtask_id": "ST-1", "verdict": "ANSWERS"}])
    out = S.derive_outcome(plan, led, True)
    rec("J05-a", "research_plan.update (agent) maps one latency subtask to two unknowns (U-LAT, U-SEC); one relevant latency claim makes BOTH mandatory unknowns resolved (SUFFICIENT); "
        "relevance binds the claim to the subtask question, never to each unknown (subtask->unknown 'addresses' is an agent-assigned link)",
        out == "SUFFICIENT" and led["claims"][0]["status"] == "SUPPORTED" and "U-SEC" in plan["unknowns"], (out, led["claims"][0]["status"], led["claims"][0].get("answers"), plan["subtasks"][0]["addresses"]))
    # b) holds: the same flow with DOES_NOT_ANSWER does not resolve
    K, plan, led = _j05_flow(root, ["U-LAT"], ["U-LAT"], "Postgres is written in C", [{"claim_id": "CLM-1", "subtask_id": "ST-1", "verdict": "DOES_NOT_ANSWER"}])
    rec("J05-b", "an unrelated claim judged DOES_NOT_ANSWER still resolves the unknown", S.derive_outcome(plan, led, True) == "SUFFICIENT", S.derive_outcome(plan, led, True))
    # c) holds: a relevance verdict naming a subtask the claim does not cite, or a lower-case 'answers', does not bind
    ok, r = tryit(lambda: _j05_flow(root, ["U-LAT"], ["U-LAT"], "PostgreSQL 16 meets p95 < 50 ms", [{"claim_id": "CLM-1", "subtask_id": "ST-1", "verdict": "answers"}]))
    rec("J05-c", "relevance verdict 'answers' (lower case) binds the claim", bool(ok and r[2]["claims"][0].get("answers")), r if not ok else r[2]["claims"][0].get("answers"))
    ok, r = tryit(lambda: _j05_flow(root, ["U-LAT"], ["U-LAT"], "PostgreSQL 16 meets p95 < 50 ms", [{"claim_id": "CLM-1", "subtask_id": "ST-9", "verdict": "ANSWERS"}]))
    rec("J05-e", "relevance verdict naming a subtask the claim does not cite (ST-9) resolves U-LAT", bool(ok and S.derive_outcome(r[1], r[2], True) == "SUFFICIENT"), r if not ok else S.derive_outcome(r[1], r[2], True))
    # d) INFO: LLD C09.17 says the subtask digest covers depends_on; the code digests question, type and addresses only
    n1 = {"id": "ST-1", "question": "q", "type": "SEARCH", "addresses": ["U"], "depends_on": []}; n2 = dict(n1, depends_on=["ST-0"])
    rec("J05-d", "INFO: subtask_spec_digest ignores depends_on, contrary to LLD C09.17 (a binding survives a dependency change; the plan's ran-subtask rule covers it in practice)",
        False, S.subtask_spec_digest(n1) == S.subtask_spec_digest(n2), "INFO")


# ------------------------------------------------------------------------------------------------ J06 joint and alternative responsibilities
def j06(root):
    def comp(obls, modes=None):
        c = {"interfaces": [{"id": "IF-A", "realises": ["C1"]}, {"id": "IF-B", "realises": ["C1", "C2"]}],
             "test_obligations": [dict({"tier": 2, "level": "CONTRACT", "contract": {"assertions": ["a"]}}, **o) for o in obls],
             "implementation_order": [{"step": 1, "interfaces": ["IF-A", "IF-B"]}], "events": [], "call_edges": [], "data_flows": []}
        if modes: c["realisation_modes"] = modes
        return c
    base = [{"id": "TO-1", "criteria": ["C1"], "interfaces": ["IF-A"]}, {"id": "TO-2", "criteria": ["C2"], "interfaces": ["IF-B"]}]
    # a) INFO: any tier-2 obligation naming both realisers counts as the 'integration' proof of the joint responsibility, at any level (UNIT)
    d = S.derive_coverage(comp(base + [{"id": "TO-3", "criteria": ["C1"], "interfaces": ["IF-A", "IF-B"], "level": "UNIT"}]), ["C1", "C2"])
    rec("J06-a", "INFO: a UNIT-level obligation that merely lists both interfaces satisfies the JOINT responsibility (no INTEGRATION level or authorisation required)", False, d["verdict"], "INFO")
    # b) holds: an ALTERNATIVE with an empty selection, or with a selection naming both plus an outsider, is not an escape
    for cid, sel in (("b1", []), ("b2", ["IF-A", "IF-Z"])):
        d = S.derive_coverage(comp(base, [{"criterion": "C1", "mode": "ALTERNATIVE", "selected": sel}]), ["C1", "C2"], alternatives_approved=True)
        rec(f"J06-{cid}", f"ALTERNATIVE with selected={sel} makes C1 COMPLETE without IF-B's obligation", d["verdict"] == "COMPLETE", d["criterion_responsibility_uncovered"])
    # c) holds: duplicate realisation_modes for the same criterion (JOINT first, ALTERNATIVE last) without approval
    d = S.derive_coverage(comp(base, [{"criterion": "C1", "mode": "JOINT"}, {"criterion": "C1", "mode": "ALTERNATIVE", "selected": ["IF-A"]}]), ["C1", "C2"])
    rec("J06-c", "duplicate realisation_modes entries without an approved selection give COMPLETE", d["verdict"] == "COMPLETE", d["criterion_responsibility_uncovered"])
    # d) INFO: no version on realises/criteria links, so the audit's 'version mismatch' negative cannot be expressed
    rec("J06-d", "INFO: derive_coverage has no notion of link or criterion versions; the audit's version-mismatch negative has no test (FA-J06 covers dangling and duplicate only)", False, "no version field read", "INFO")
    # e) INFO: J06 tests are all semantic-function calls (derive_coverage), yet document 17 labels J06 FULL_KERNEL_CONTRACT_TESTED
    import inspect
    from . import final_audit_cases as FA
    src = inspect.getsource(FA.j06)
    rec("J06-e", "INFO: FA-J06 cases call S.derive_coverage only (no submit, controller or predicate path); the closure's FULL_KERNEL_CONTRACT_TESTED label is overstated",
        False, ("K.submit" in src, "design_coverage_complete" in src, "derive_coverage" in src), "INFO")


# ------------------------------------------------------------------------------------------------ J07 classes
def j07(root):
    # a) unregistered provenance store: the artifact store. An agent-made ACCEPTED artifact (interface_contract.update by a DESIGN task) is
    #    taken by Kernel._feasibility_verdict as PASS evidence for a MANDATORY constraint; the store and that consumer are not in PROVENANCE_STORES.
    s = upto(root, "design"); K = s.K
    oi = _brownfield(s, {"type": "object", "properties": {"cur": {"enum": ["EUR"]}}}); ni = copy.deepcopy(oi)
    ni["signature"]["payload_schema"] = {"type": "object", "properties": {"cur": {"enum": ["EUR", "USD"]}}}
    dt, tok = _design_via_planner(s); body = s.body("interface_contract.update", {"contract": {}}); body["contract"] = deep(body["contract"], {"interface": ni})
    agent_aid = K.submit(dt, "interface_contract.update", body, token=tok)
    b = K.freeze_architecture_basis([{"id": "C-ENC", "statement": "data encrypted at rest", "mandatory": True}])
    alt = {"name": "agent-evidenced", "compilation": K.current_compilation()["id"], "dimensions": _dims(s), "feasibility": [{"constraint_id": "C-ENC", "verdict": "PASS", "evidence": [agent_aid]}]}
    ok, aid = tryit(lambda: K.compare_architectures([alt], b))
    sel = K.art[aid]["record"]["selected"] if ok else None
    rec("J07-a", "store provenance (type 5): an AGENT-written artifact (interface_contract.update, status ACCEPTED) is accepted as controller-held PASS evidence of mandatory encryption; "
        "the artifact store and _feasibility_verdict are not in PROVENANCE_STORES",
        sel == "agent-evidenced" and K.art[agent_aid]["status"] == "ACCEPTED", (sel, K.art[agent_aid]["type"], K.art[agent_aid]["status"], sorted(AU.PROVENANCE_STORES)))
    # b) INFO: registered comparator derive_spike has an operator-precedence defect: `bool(ms) and all(...) == len(claimed)`.
    #    With no claimed metrics it is REPLAYED_CONSISTENT whatever the replay says (fail-open; the spike schema's minItems 1 keeps agents
    #    out), and any spike with two or more claimed metrics is always REPLAY_FAILED (fail-closed functional defect). STR-13 misses both.
    r0 = S.derive_spike({"metrics": [], "replay": {"metrics": [{"name": "p95", "option": "pg", "value": 1e6}]}})
    m2 = [{"name": "a", "option": "x", "value": 1.0}, {"name": "b", "option": "x", "value": 2.0}]
    r2 = S.derive_spike({"metrics": m2, "replay": {"metrics": copy.deepcopy(m2)}})
    rec("J07-b", "INFO: derive_spike precedence bug: empty claimed metrics -> REPLAYED_CONSISTENT; a perfectly replayed two-metric spike -> REPLAY_FAILED", False, (r0, r2), "INFO")
    # c) INFO: unregistered comparator numeric_pass is fail-open on a non-finite reference or tolerance (inf <= rel_tol * inf)
    r = (S.numeric_pass(float("inf"), 1.0, "REL", 0, 0.1), S.numeric_pass(1.0, 999.0, "ABS", float("inf"), 0))
    rec("J07-c", "INFO: numeric_pass (not in COMPARATORS) passes with a non-finite paper value or tolerance; validate_before_freeze does not check finiteness (human-approved contracts only)",
        False, r, "INFO")
    # d) holds: STR-12 claim for the registered thresholds, re-attacked through calibrate_judge with string and NaN thresholds
    s = upto(root, "design"); K = s.K; K.judges["jt"] = copy.deepcopy(s.JUDGE); out = []
    for v in (float("nan"), "0.99", 1.0, float("inf")):
        ok, a = tryit(lambda: K.calibrate_judge("jt", copy.deepcopy(s.JUDGE), {"tp": 70, "fn": 10, "fp": 10, "tn": 70}, {"min_kappa": v, "max_fpr": v, "max_fnr": v, "max_abstain_rate": v},
                                                {"negatives": 80, "positives": 80, "labelled_by": ["human:qa", "human:owner"]}))
        out.append(K.art[a]["status"] if ok else a)
    rec("J07-d", "calibrate_judge: a weak judge (12.5% FP/FN) with loosening thresholds (NaN, '0.99', 1.0, inf) is CALIBRATED", "CALIBRATED" in out, out)
    # e) INFO: J07's registers say nothing of the evidence store consumers beyond derive_obligations; _feasibility_verdict reads any current PASS
    #    evidence record (any task, any obligation) as feasibility evidence
    rec("J07-e", "INFO: PROVENANCE_STORES['evidence'] lists derive_obligations as the only consumer; Kernel._feasibility_verdict also consumes it, unscoped",
        False, AU.PROVENANCE_STORES["evidence"]["consumers"], "INFO")


CASES = [j01, j02, j03, j04, j05, j06, j07]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV11-" + f.__name__.upper(), "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-900:]})
    return list(R)


def main(root):
    for r in run(root):
        flag = {True: "BYPASS", False: "holds", None: r["kind"]}[r["bypass"]]
        print(f"{r['id']:14} {flag:7} {r['case'][:160]}\n               -> {r['detail'][:600]}")


def results(root):
    """Regression form: an ATTACK passes when it is refused (bypass False); INFO cases are recorded, not scored."""
    return [{"id": r["id"], "case": r["case"], "kind": r["kind"], "pass": r["kind"] == "INFO" or r["bypass"] is False, "detail": r["detail"]} for r in run(root)]
