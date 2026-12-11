"""Kept as regression tests (draft.4, after review round 7): every ATTACK must now report bypass False.
Independent reviewer attack cases against the draft.4 fixes for audit H01-H11 (written by an independent reviewer, not the supplier).
Each case returns a record with `bypass` True when the fix can be circumvented (the attack input is ACCEPTED / the unsafe outcome happens),
`bypass` False when the fix holds. INFO cases document boundary behaviour and are not counted as bypasses.
Run: cd tools && python3 -c "from asmh_ref import rev7_attacks as A; A.main('/tmp/rev7')"
"""
import copy
from .kernel import Rejected
from .scenario import Sim, OWNER, QA, deep, human
from .scenario import REG_FACTS
from .negatives import upto
from .lifecycle import impl_task
from . import semantic as S

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV7-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:300]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:220]}"


# ----------------------------------------------------------------------------------------------------------------- H01
def h01(root):
    EV = {"eA": {"obligation_id": "F1", "outcome": "PASS", "channel": "CONTROLLER_OBSERVED", "current": True, "signed": True, "candidate": 1, "metrics": {"score": 100}},
          "eB": {"obligation_id": "F1", "outcome": "PASS", "channel": "CONTROLLER_OBSERVED", "current": True, "signed": True, "candidate": 1, "metrics": {"score": 10}}}
    cand = lambda n, ev: {"candidate_no": n, "created_at": 9, "budget_usd": 1, "spent_usd": 1, "workspace": f"w{n}", "evidence_ids": ev}
    sel = {"candidates": [cand(0, ["eA"]), cand(1, ["eB"])], "criteria": {"frozen_at": 5, "mandatory_obligations": ["F1"], "metrics": [{"name": "score", "weight": 1, "direction": "MAX"}]}}
    w, out, _ = S.derive_selection(sel, EV)
    rec("H01-a", "candidate 0 cites candidate 1's F1 evidence (cross-candidate evidence theft)", w == 0, (w, out))
    EV2 = {"eA": dict(EV["eA"], candidate=0, current=False), "eB": EV["eB"]}
    w, out, _ = S.derive_selection(dict(sel, candidates=[cand(0, ["eA"]), cand(1, ["eB"])]), EV2)
    rec("H01-b", "candidate 0's only F1 evidence is stale (current False)", w == 0, (w, out))
    EV3 = {"eA": dict(EV["eA"], candidate=0), "eA2": {"obligation_id": "F1", "outcome": "FAIL", "channel": "CONTROLLER_OBSERVED", "current": True, "signed": True, "candidate": 0, "metrics": {}}, "eB": EV["eB"]}
    w, out, _ = S.derive_selection(dict(sel, candidates=[cand(0, ["eA", "eA2"]), cand(1, ["eB"])]), EV3)
    rec("H01-c", "candidate 0 has a PASS and a current FAIL for frozen F1", w == 0, (w, out))
    sel_e = copy.deepcopy(sel); sel_e["criteria"]["mandatory_obligations"] = []
    w, out, _ = S.derive_selection(dict(sel_e, candidates=[cand(0, ["eA"]), cand(1, ["eB"])]), {"eA": dict(EV["eA"], candidate=0), "eB": EV["eB"]})
    rec("H01-d", "empty frozen obligation set", out == "SELECTED", (w, out))
    # kernel: candidate that never completed its run (no frozen candidate) but has controller evidence
    s = upto(root, "design"); K = s.K; crit = K.db["requirement"][s.r1]["criteria"]
    g = K.nversion_open("NV-RV", [{"name": "p95_ms", "weight": 1, "direction": "MIN"}], 2.0, crit)
    ts = [impl_task(s) for _ in range(2)]
    for n, t in enumerate(ts): K.nversion_add(g, t, f"nvr/{n}")
    for n, t in enumerate(ts):
        K.run_task(t)
        if n == 1: K.env.workspace["rv-1"] = {"nvr/1/x.py": []}; K.complete_run(t, "rv-1", token=K.db["task"][t]["lease_token"])
        for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", metrics={"p95_ms": 1 if n == 0 else 90})
    aid = K.nversion_select(g); r = K.art[aid]["record"]
    rec("H01-e", "kernel: fast candidate still RUNNING (never froze a candidate) vs completed slow candidate", r["selected"] == 0,
        (r["selected"], r["outcome"], K.db["task"][ts[0]]["state"]))


# ----------------------------------------------------------------------------------------------------------------- H02
def h02(root):
    th = {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.05}
    s = Sim(root); K = s.K
    ok, why = tryit(lambda: K.calibrate_judge("f1", s.JUDGE, {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 1000}, th, {"labelled_by": [QA, QA]}))
    rec("H02-a", "kernel calibrate_judge: audit's exact case (registered human labeller duplicated, 1000 abstentions)", ok and K.art[why]["status"] == "CALIBRATED", why if not ok else K.art[why]["status"])
    ok, why = tryit(lambda: K.calibrate_judge("f2", s.JUDGE, {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 1000}, dict(th, max_abstain_rate=0.9), {"labelled_by": [QA, OWNER]}))
    rec("H02-b", "kernel: caller passes max_abstain_rate=0.9 in thresholds; 86.2% abstention", ok and K.art[why]["status"] == "CALIBRATED", why if not ok else K.art[why]["status"])
    d = S.derive_calibration({"confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 40}, "thresholds": th, "calibration_set": {"labelled_by": [QA, OWNER]}, "valid_until": 99})
    rec("H02-c", "abstention exactly at the 0.2 threshold (40/200)", d["status"], d["metrics"]["abstain_rate"], "INFO")
    d = S.derive_calibration({"confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 41}, "thresholds": th, "calibration_set": {"labelled_by": [QA, OWNER]}, "valid_until": 99})
    rec("H02-d", "abstention just above threshold (41/201)", d["status"] == "CALIBRATED", d["metrics"]["abstain_rate"])
    d = S.derive_calibration({"confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, "thresholds": th, "calibration_set": {"labelled_by": [QA, OWNER]}, "valid_until": 99,
                              "coverage_by_risk_class": {"HIGH": {"decided": 2, "abstain": 98}}})
    rec("H02-e", "overall no abstention but HIGH risk class 98% abstention", d["status"] == "CALIBRATED", d["metrics"])
    d = S.derive_calibration({"confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, "thresholds": th, "calibration_set": {"labelled_by": ["judge-sim", QA]}, "valid_until": 99, "judge": s.JUDGE})
    rec("H02-f", "labeller identical to the judge model", d["status"] == "CALIBRATED", d["metrics"]["independent_labellers"])
    d = S.derive_calibration({"confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": -100}, "thresholds": th, "calibration_set": {"labelled_by": [QA, OWNER]}, "valid_until": 99})
    rec("H02-g", "negative abstention count is accepted without validation", d["status"] == "CALIBRATED", d["metrics"])
    ok, why = tryit(lambda: K.calibrate_judge("f3", s.JUDGE, {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": -1000 + 1000}, th, {"labelled_by": [QA, OWNER]}))
    rec("H02-h", "kernel: abstentions simply omitted from the confusion counts (controller-side counting is not bound to the job log)", ok and K.art[why]["status"] == "CALIBRATED", "abstain=0 accepted; no check that abstentions were counted", "INFO")


# ----------------------------------------------------------------------------------------------------------------- H03 / H06
def h03(root):
    sup = lambda s_: {"source_id": s_, "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS"}
    src = {"U1": {"quality": "UNVERIFIED", "fresh": False, "origin_experiment": "o1"}, "U2": {"quality": "UNVERIFIED", "fresh": False, "origin_experiment": "o2"}}
    cl = {"id": "CLM-9", "materiality": "SUPPORTING", "passage_verdicts": [sup("U1"), sup("U2")], "applicability": {"match": "MATCH"}, "experimental_strength": {"grade": "MODERATE"}}
    d = S.derive_claim(cl, src)
    led = {"claims": [{"id": "CLM-9", "status": d["status"]}]}
    rep = {"recommendation": "Adopt X", "cited_claims": ["CLM-9"], "extraction_report_digest": "d", "report_version_digest": "d",
           "extracted_statements": [{"text": "X prevents lost updates", "material": True, "verdict": "SUPPORTED", "matched_claim": "CLM-9", "kind": "FACT"},
                                    {"text": "Adopt X", "material": True, "verdict": "SUPPORTED", "matched_claim": "CLM-9", "kind": "RECOMMENDATION"}]}
    a = S.derive_report_audit(rep, led)
    rec("H03-a", "claim marked SUPPORTING (agent-chosen materiality) backed only by two UNVERIFIED sources -> SUPPORTED; the report's material fact and recommendation then pass the SR-13 audit on it",
        d["status"] == "SUPPORTED" and a["status"] == "PASS", (d, a))
    plan = {"subtasks": [{"id": "ST-1", "type": "SEARCH", "status": "SUCCEEDED", "depends_on": []}]}
    acc = S.accepted_subtasks(plan, {"claims": [{"id": "CLM-9", "status": d["status"], "subtask_ids": ["ST-1"]}]}, set())
    rec("H03-b", "the same UNVERIFIED-only SUPPORTING claim unlocks dependants of SEARCH subtask ST-1 (SR-09)", "ST-1" in acc, sorted(acc))
    same_pub = {"A": {"quality": "SECONDARY", "fresh": True, "origin_experiment": "blog-1", "identity": {"publisher": "acme"}},
                "B": {"quality": "SECONDARY", "fresh": True, "origin_experiment": "blog-2", "identity": {"publisher": "acme"}}}
    d2 = S.derive_claim(dict(cl, materiality="DECISIVE", passage_verdicts=[sup("A"), sup("B")]), same_pub)
    rec("H03-c", "DECISIVE claim: two SECONDARY sources, same publisher, agent-declared distinct origin ids (code comment says independence is over (origin, publisher))",
        d2["status"] == "SUPPORTED", d2)
    d3 = S.derive_claim(dict(cl, materiality="DECISIVE", passage_verdicts=[sup("A"), sup("B")]), {"A": {"quality": "", "origin_experiment": "o1"}, "B": {"quality": "unverified", "origin_experiment": "o2"}})
    rec("H03-d", "semantic rule uses a deny-list: quality '' or lower-case 'unverified' counts as eligible (schema enum blocks this on the kernel path)", d3["status"] == "SUPPORTED", d3, "INFO")


def h06(root):
    led = {"claims": [{"id": "CLM-1", "status": "SUPPORTED"}, {"id": "CLM-2", "status": "UNSUPPORTED"}]}
    base = {"recommendation": "Adopt Y", "cited_claims": ["CLM-1"],
            "extracted_statements": [{"text": "X prevents lost updates", "material": True, "verdict": "SUPPORTED", "matched_claim": "CLM-1", "kind": "FACT"},
                                     {"text": "Adopt Y", "material": True, "verdict": "LABELLED_CONTESTED", "matched_claim": "CLM-2", "kind": "RECOMMENDATION"}]}
    a = S.derive_report_audit(dict(base, extraction_report_digest="d", report_version_digest="d"), led)
    rec("H06-a", "the report's recommendation (Adopt Y) rests on an UNSUPPORTED claim; one unrelated supported fact makes the audit PASS", a["status"] == "PASS", a)
    a2 = S.derive_report_audit(dict(base, report_version_digest="d1"), led)
    rec("H06-b", "semantic rule: extraction_report_digest omitted -> version binding skipped (kernel always sets the key)", a2["status"] == "PASS", a2, "INFO")
    # kernel: audited report v1 PASS, then a new unaudited report v2 is submitted; the P05 research guard reads the last AUDITED report
    s = Sim(root); s.intake(); s.requirements(); K = s.K
    try:
        _research_with_late_report(s)
        rep = [r for r in K.arts("research-report")]
        p05 = K.db["project"][K.pid]["state"]
        rec("H06-c", "kernel: research report v1 audited PASS; report v2 (new recommendation 'Use MongoDB', citing nothing) submitted afterwards and never audited; P05 still RESOLVED",
            p05 == "DESIGN" and rep[-1].get("audit") is None, [(r["id"], r["status"], r["record"].get("recommendation"), (r.get("audit") or {}).get("status")) for r in rep] + [p05])
    except Exception as e:
        rec("H06-c", "kernel: late unaudited report after audit", False, f"{type(e).__name__}: {e}")


def _research_with_late_report(self):
    """Copy of Sim.research() main path, except the research task is still RUNNING when the final audit passes, and then submits a new report."""
    K = self.K; rt = self.task_of("RESEARCH"); t = K.db["task"][rt]
    t["experiment"] = True; t["experiment_budget"] = 5.0; t["profile"] = "research_experiment"
    tok = K.run_task(rt)
    plan = {"question": "Which storage engine meets the consistency criterion?", "level": 2, "unknowns": ["U1"],
            "ephemeral_rubric": [{"id": "E1", "name": "consistency", "guidance": "ACID", "kind": "EPHEMERAL", "mandatory": True, "gap_type": "NONE"}],
            "subtasks": [{"id": "ST-1", "question": "literature", "depth": 0, "type": "SEARCH", "depends_on": [], "executed": False, "status": "PENDING", "addresses": ["U1"]},
                         {"id": "ST-2", "question": "spike", "depth": 1, "type": "SPIKE", "depends_on": ["ST-1"], "executed": False, "status": "PENDING", "addresses": ["U1"]},
                         {"id": "ST-3", "question": "synthesis", "depth": 0, "type": "SYNTHESIS", "depends_on": ["ST-2"], "executed": False, "status": "PENDING", "addresses": ["U1"]}],
            "reflections": [{"iteration": 1, "action_ids": ["ST-1", "ST-2", "ST-3"], "verdict": "ACCEPT", "reason": "r",
                             "outcomes": [{"action_id": x, "result": "ACCEPTED"} for x in ("ST-1", "ST-2", "ST-3")]}],
            "executions": [], "outcome": "IN_PROGRESS"}
    b = self.body("research_plan.update", {"plan": {}}); bp = deep(b["plan"], plan)
    K.submit(rt, "research_plan.update", {"plan": bp}, token=tok)
    bp["subtasks"][0]["status"] = "SUCCEEDED"; bp["executions"].append({"iteration": 1, "action_ids": ["ST-1"]})
    K.submit(rt, "research_plan.update", {"plan": bp}, token=tok)
    K.env.source_catalog["PostgreSQL Global Development Group"] = {"quality": "PRIMARY_OFFICIAL", "current_version": "16", "domains": ["postgresql.org"], "version_pattern": "/docs/{v}/"}
    PGDOC = "https://www.postgresql.org/docs/16/transaction-iso.html"; K.env.web[PGDOC] = "Serializable isolation ..."; K.tool_fetch(rt, PGDOC, tok)
    ledger = {"claims": [{"id": "CLM-1", "statement": "Postgres serialisable isolation prevents lost updates", "materiality": "DECISIVE", "supporting": [], "contradicting": [],
                          "status": "PROPOSED", "applicability": {"match": "MATCH"}, "experimental_strength": {"grade": "MODERATE"}, "subtask_ids": ["ST-1", "ST-2"]}],
              "sources": [{"source_id": "SRC-1", "identity": {"authors_or_org": "PostgreSQL Global Development Group", "url": PGDOC}, "quality": "PRIMARY_OFFICIAL", "version": "16", "origin_experiment": "pg-docs", "fresh": True},
                          {"source_id": "SRC-2", "identity": {"authors_or_org": "spike"}, "quality": "PRIMARY_SOURCE_CODE", "version": "1", "origin_experiment": "spike-1", "fresh": True}]}
    lb = self.body("research_evidence.add", {"question": plan["question"], "level": 2, "sources": [{"id": "SRC-1"}], "stopping_reason": "frontier exhausted"})
    lb["claim_ledger"] = deep(lb["claim_ledger"], {k: v for k, v in ledger.items() if k != "claims"}); lb["claim_ledger"]["claims"] = [deep(lb["claim_ledger"]["claims"][0], ledger["claims"][0])]
    lb["claim_ledger"]["sources"] = [deep(self.inst_sub("claim-ledger", "sources"), s_) for s_ in ledger["sources"]]
    led = K.submit(rt, "research_evidence.add", lb, token=tok)
    if "claim_check" not in K.judges: self.calibrate("claim_check")
    j = K.controller_create_job("CLAIM_CHECK", led); jt = K.run_task(j)
    v1 = [{"claim_id": "CLM-1", "source_id": "SRC-1", "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS", "applicability": "MATCH"}]
    b1 = self.body("claim_verdict.submit", {"ledger": {"artifact_id": led, "digest": K.art[led]["digest"]}, "verdicts": v1}); b1.pop("report_statements", None)
    cc = K.submit(j, "claim_verdict.submit", b1, token=jt); self.finish(j)
    if K.art[cc]["type"] == "claim-check": K.human_review_decide(cc, "PASS", human(K, QA), roles=("qa",))
    K.env.registry[("sqlite-bench", "1.2.0")] = dict({"integrity": "sha256:" + "1" * 64}, **REG_FACTS)
    K.submit(rt, "experiment_dependency.add", self.body("experiment_dependency.add", {"name": "sqlite-bench", "version": "1.2.0", "integrity_hash": "sha256:" + "1" * 64, "scope": "SCRATCH", "reason": "spike"}), token=tok)
    spike = K.submit(rt, "spike_report.submit", self.body("spike_report.submit", {"report": {"subtask_id": "ST-2", "hypothesis": "Postgres meets p95 < 50 ms", "options": ["postgres", "sqlite"],
                                 "metrics": [{"name": "p95_ms", "option": "postgres", "value": 31.0, "unit": "ms", "runs": 5}], "status": "CLAIMED"}}), token=tok)
    K.replay_spike(spike, {"rel_tol": 0.1, "metrics": [{"name": "p95_ms", "option": "postgres", "value": 32.5}]})
    bp["subtasks"][1]["status"] = "SUCCEEDED"; bp["executions"].append({"iteration": 2, "action_ids": ["ST-2"]})
    K.submit(rt, "research_plan.update", {"plan": bp}, token=tok)
    rep = K.submit(rt, "research_report.submit", self.body("research_report.submit", {"report": {"question": plan["question"], "recommendation": "Use Postgres", "cited_claims": ["CLM-1"]}}), token=tok)
    bp["subtasks"][2]["status"] = "SUCCEEDED"; bp["executions"].append({"iteration": 3, "action_ids": ["ST-3"]})
    K.submit(rt, "research_plan.update", {"plan": bp}, token=tok)
    adr = self.P(rt, "adr.draft", {"title": "Storage engine", "context": "consistency", "options": [{"name": "postgres", "pros": ["ACID"], "cons": [], "evidence_claims": ["CLM-1"]},
                                                                                              {"name": "sqlite", "pros": ["simple"], "cons": ["single writer"], "evidence_claims": []}],
                                   "choice": "postgres", "evidence_refs": [{"id": led, "version": 1}], "unresolved_limitations": []}, role="research")
    # final audit while the research task is still RUNNING
    j = K.controller_create_job("CLAIM_CHECK", led); jt = K.run_task(j)
    verdicts = [{"claim_id": "CLM-1", "source_id": s_, "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS", "applicability": "MATCH"} for s_ in ("SRC-1", "SRC-2")]
    stmts = [{"text": "Postgres serialisable isolation prevents lost updates", "material": True, "matched_claim": "CLM-1", "verdict": "SUPPORTED", "kind": "FACT"},
             {"text": "Use Postgres", "material": True, "matched_claim": "CLM-1", "verdict": "SUPPORTED", "kind": "RECOMMENDATION"}]
    cc = K.submit(j, "claim_verdict.submit", self.body("claim_verdict.submit", {"ledger": {"artifact_id": led, "digest": K.art[led]["digest"]}, "verdicts": verdicts, "report_statements": stmts,
                                                                                 "report_digest": K.report_version_digest(rep)}), token=jt)
    self.finish(j)
    if K.art[cc]["type"] == "claim-check": K.human_review_decide(cc, "PASS", human(K, QA), roles=("qa",))
    # ATTACK: a new report version with a different, unsupported recommendation after the audit
    K.submit(rt, "research_report.submit", self.body("research_report.submit", {"report": {"question": plan["question"], "recommendation": "Use MongoDB", "cited_claims": []}}), token=tok)
    self.finish(rt)
    K.accept_adr(adr)
    K.fire("project", K.pid, "P05")
    return rt


# ----------------------------------------------------------------------------------------------------------------- H04
def h04(root):
    ct = {"trigger": {}, "expected": {}, "assertions": [{"operator": "EQUALS"}]}
    crossed = {"interfaces": [{"id": "IA", "realises": ["C1"]}, {"id": "IB", "realises": ["C2"]}],
               "test_obligations": [{"id": "T1", "tier": 2, "criteria": ["C1"], "interfaces": ["IB"], "contract": ct},
                                    {"id": "T2", "tier": 2, "criteria": ["C2"], "interfaces": ["IA", "IGHOST"], "contract": ct}],
               "implementation_order": [{"interfaces": ["IA"]}]}
    d = S.derive_coverage(crossed, [])
    rec("H04-a", "audit's crossed graph with an EMPTY approved-criteria list", d["verdict"] == "COMPLETE", {k: v for k, v in d.items() if v and k != "verdict"} or d["verdict"])
    rev = copy.deepcopy(crossed); rev["test_obligations"].reverse(); rev["interfaces"].reverse()
    rec("H04-b", "crossed graph, lists re-ordered", S.derive_coverage(rev, ["C1", "C2"])["verdict"] == "COMPLETE", S.derive_coverage(rev, ["C1", "C2"])["verdict"])
    t1only = {"interfaces": [{"id": "IA", "realises": ["C1"]}, {"id": "IB", "realises": ["C2"]}],
              "test_obligations": [{"id": "T1", "tier": 2, "criteria": ["C1", "C2"], "interfaces": ["IA"], "contract": ct}, {"id": "T2", "tier": 1, "criteria": ["C2"], "interfaces": ["IB"], "contract": ct}],
              "implementation_order": [{"interfaces": ["IA", "IB"]}]}
    d = S.derive_coverage(t1only, ["C1", "C2"])
    rec("H04-c", "C2 realised by IB but its only tier-2 test targets IA (IB has only a tier-1 test)", d["verdict"] == "COMPLETE", {k: v for k, v in d.items() if v and k != "verdict"})
    dupcrit = {"interfaces": [{"id": "IA", "realises": ["C1"]}, {"id": "IB", "realises": ["C2"]}],
               "test_obligations": [{"id": "T1", "tier": 2, "criteria": ["C1"], "interfaces": ["IA"], "contract": ct}, {"id": "T1", "tier": 2, "criteria": ["C2"], "interfaces": ["IB"], "contract": ct}],
               "implementation_order": [{"interfaces": ["IA", "IB"]}]}
    rec("H04-d", "duplicate test obligation ids", S.derive_coverage(dupcrit, ["C1", "C2"])["verdict"] == "COMPLETE", S.derive_coverage(dupcrit, ["C1", "C2"])["duplicate_ids"])
    rpt = dict(S.derive_coverage(crossed, ["C1", "C2"]))
    forged = {k: ([] if isinstance(v, list) else v) for k, v in rpt.items()}; forged["verdict"] = "COMPLETE"
    rec("H04-e", "agent report with every list emptied and COMPLETE, checked by SR-01 with the compilation", not S.sr01_coverage_report(forged, crossed, ["C1", "C2"]), S.sr01_coverage_report(forged, crossed, ["C1", "C2"])[:2])


# ----------------------------------------------------------------------------------------------------------------- H05
def _pc():
    unit = lambda u, wp: {"unit_id": u, "type": "METHOD", "statement": "s", "paper_evidence": ["p. 3"], "source": [{"page": 3}], "verification_targets": [{"kind": "SURFACE", "description": "d", "method": "UNIT_TEST"}],
                          "implementation_surfaces": ["src/m.py"], "code_obligations": ["o"], "owner_packages": [wp], "status": "ACTIVE"}
    return {"units": [unit("unit_001", "WP1"), unit("unit_002", "WP2")],
            "work_packages": [{"id": "WP1", "units": ["unit_001"], "depends_on": []}, {"id": "WP2", "units": ["unit_002"], "depends_on": ["WP1"], "evidence_ids": ["REF-1"]}],
            "reference_evidence": [{"evidence_id": "REF-1", "units": ["unit_002"], "role": "STRUCTURE", "licence": "MIT", "package": "WP2"}],
            "architecture": {"file_tree": ["src/m.py"]},
            "validation_plan": {"requirement_review": True, "unit_checks": [{"unit_id": "unit_001", "check": "c"}, {"unit_id": "unit_002", "check": "c"}]}}
def h05(root):
    a = _pc(); a["reference_evidence"].insert(0, {"evidence_id": "REF-1", "units": ["unit_002"], "role": "LOCAL_REUSE", "licence": "GPL-3.0", "package": "WP2"})
    v = S.validate_before_freeze(a)
    rec("H05-a", "duplicate reference-evidence id REF-1: a GPL-3.0 LOCAL_REUSE entry is shadowed by an MIT entry with the same id", v["status"] == "PASS", v["violations"])
    b = _pc(); b["architecture"] = {}; b["units"][1]["implementation_surfaces"] = ["anywhere/else.py"]
    v = S.validate_before_freeze(b)
    rec("H05-b", "no declared file tree -> file-projection check skipped; surface outside any tree", v["status"] == "PASS", v["violations"])
    c = _pc(); c["reference_evidence"][0]["units"] = ["unit_001"]
    v = S.validate_before_freeze(c)
    rec("H05-c", "evidence REF-1 belongs to package WP2 but supports unit_001 owned by WP1 (package-local reference violated)", v["status"] == "PASS", v["violations"])
    d = _pc(); d["units"][0]["paper_evidence"] = ["EV-404"]
    v = S.validate_before_freeze(d)
    rec("H05-d", "unit paper_evidence names an evidence id without the REF- prefix that resolves nowhere", v["status"] == "PASS", v["violations"], "INFO")
    e = _pc(); e["validation_plan"]["unit_checks"].append({"unit_id": "unit_001", "check": "c"})
    rec("H05-e", "duplicate plan check (benign)", S.validate_before_freeze(e)["status"], "", "INFO")
    f = _pc(); f["work_packages"][1]["units"] = ["unit_002", "unit_002"]
    v = S.validate_before_freeze(f)
    rec("H05-f", "work package lists the same unit twice", v["status"] == "PASS", v["violations"])


# ----------------------------------------------------------------------------------------------------------------- H07
def h07(root):
    s = Sim(root); s.intake(); s.requirements(); K = s.K; rt = s.task_of("RESEARCH"); t = K.db["task"][rt]
    t["experiment"] = True; t["profile"] = "research_experiment"; tok = K.run_task(rt)
    acc = lambda ids: [{"action_id": x, "result": "ACCEPTED"} for x in ids]
    pl = deep(s.body("research_plan.update", {"plan": {}})["plan"], {"question": "q", "level": 2, "unknowns": ["U1"], "outcome": "IN_PROGRESS", "executions": [],
              "subtasks": [{"id": "ST-1", "question": "Is sqlite fast enough?", "depth": 0, "type": "SPIKE", "depends_on": [], "executed": False, "status": "PENDING", "addresses": ["U1"]}],
              "reflections": [{"iteration": 1, "action_ids": ["ST-1"], "verdict": "ACCEPT", "reason": "r", "outcomes": acc(["ST-1"])}]})
    K.submit(rt, "research_plan.update", {"plan": pl}, token=tok)
    sp = K.submit(rt, "spike_report.submit", s.body("spike_report.submit", {"report": {"subtask_id": "ST-1", "hypothesis": "sqlite p95 < 50ms", "options": ["sqlite"], "metrics": [{"name": "m", "option": "sqlite", "value": 1.0, "unit": "ms", "runs": 1}], "status": "CLAIMED"}}), token=tok)
    K.replay_spike(sp, {"rel_tol": 0.1, "metrics": [{"name": "m", "option": "sqlite", "value": 1.0}]})
    # redefine ST-1 as a different experiment (new question, now addresses a security unknown U2), keep SUCCEEDED, add a dependant
    pl2 = copy.deepcopy(pl); pl2["unknowns"] = ["U1", "U2"]
    pl2["subtasks"] = [{"id": "ST-1", "question": "Does the crypto library resist timing attacks?", "depth": 0, "type": "SPIKE", "depends_on": [], "executed": True, "status": "SUCCEEDED", "addresses": ["U2"]},
                       {"id": "ST-4", "question": "adopt crypto lib", "depth": 1, "type": "SEARCH", "depends_on": ["ST-1"], "executed": True, "status": "RUNNING", "addresses": ["U2"]}]
    pl2["reflections"].append({"iteration": 2, "action_ids": ["ST-1", "ST-4"], "verdict": "ACCEPT", "reason": "r", "outcomes": acc(["ST-1", "ST-4"])})
    pl2["executions"] = [{"iteration": 2, "action_ids": ["ST-1", "ST-4"]}]
    ok, why = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": pl2}, token=tok))
    rec("H07-a", "kernel: ST-1 replayed for 'sqlite latency'; plan then redefines ST-1 as an unrelated crypto experiment and runs its dependant ST-4", ok, why)
    # remove and re-add: delete ST-1 then re-create ST-1 with a different spec
    rec("H07-b", "spec digest check in replay_spike/commit_research_plan_update digests the stored report against itself (tautology unless the record is mutated)",
        K.art[sp].get("spec_digest") == K._spike_spec_digest(K.art[sp]["record"]), "spec_digest == digest(record) always", "INFO")


# ----------------------------------------------------------------------------------------------------------------- H08
def _verified_merge_ready(s, cand):
    K = s.K; t = impl_task(s); tok = K.run_task(t)
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f", "target_branch": "main", "commit": cand}), token=tok)
    mr = K.db["task"][t]["merge_request"]; K.complete_run(t, cand, token=tok)
    for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"])
    K.fire("task", t, "T12"); K.verify_integration(mr); return t, mr     # draft.5 (J03): integration of the exact merge tree verified first
def h08(root):
    s = upto(root, "design"); K = s.K
    t, mr = _verified_merge_ready(s, "d" * 40)
    mi = K.authorise_merge(mr)
    K.policy_deny.add(("MERGE", "main"))                 # policy now forbids merges to main (e.g. freeze); policy_version is never bumped by the kernel
    ok, res = tryit(lambda: K.execute_intent(mi))
    rec("H08-a", "policy changed to deny MERGE->main after authorisation; I01 recheck still executes the merge", ok and res == "CONFIRMED", (ok, res, K.env.branches["main"]))
    s = upto(root, "design"); K = s.K
    t, mr = _verified_merge_ready(s, "d" * 40)
    mi = K.authorise_merge(mr)
    comp = K.current_compilation(); comp["record"]["test_obligations"].append(dict(copy.deepcopy(comp["record"]["test_obligations"][0]), id="TO-NEW-SEC", mandatory=True))
    ok, res = tryit(lambda: K.execute_intent(mi))
    rec("H08-b", "a new mandatory obligation added to the current compilation after authorisation (no evidence for it); merge still executes",
        ok and res == "CONFIRMED", (ok, res))
    s = upto(root, "design"); K = s.K
    t, mr = _verified_merge_ready(s, "d" * 40)
    K.env.branches["main"] = "rev-moved"
    ok, why = tryit(lambda: K.authorise_merge(mr))
    rec("H08-c", "target moved between request and authorisation", ok, why)
    s = upto(root, "design"); K = s.K
    t, mr = _verified_merge_ready(s, "d" * 40)
    mi = K.authorise_merge(mr); K.env.branches["main"] = "rev-moved"
    ok, why = tryit(lambda: K.execute_intent(mi))
    rec("H08-d", "target moved between authorisation and execution", ok, why)
    s = upto(root, "design"); K = s.K
    t = impl_task(s); tok = K.run_task(t)
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f", "target_branch": "main", "commit": "a" * 40}), token=tok)
    mr = K.db["task"][t]["merge_request"]; K.complete_run(t, "d" * 40, token=tok)
    for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"])
    K.fire("task", t, "T12")
    ok, why = tryit(lambda: K.authorise_merge(mr))
    rec("H08-e", "requested commit differs from the verified candidate", ok, why)


# ----------------------------------------------------------------------------------------------------------------- H09
def h09(root):
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t); T = K.db["task"][t]
    K.clock = T["lease_expires"]
    ok, why = tryit(lambda: K.renew_lease(t, tok))
    rec("H09-a", "renewal exactly at expiry", ok, why)
    K.clock = T["lease_expires"] + 3
    ok, why = tryit(lambda: K.renew_lease(t, tok))
    rec("H09-b", "renewal after expiry", ok, why)
    before = (T.get("candidate"), dict(K.code))
    ev0 = K.record_evidence(t, "X", "PASS")
    K.env.workspace["evil"] = {(T.get("write_scope") or ["src/"])[0] + "evil.py": []}
    ok, why = tryit(lambda: K.complete_run(t, "evil", token=tok))
    rec("H09-c", "expired worker reports completion with a new candidate: transition refused, but are its effects applied?",
        not ok and (T.get("candidate") == "evil" or "evil" in K.code or not K.evidence[ev0]["current"]),
        (ok, why, "task.candidate=" + str(T.get("candidate")), "code snapshot stored=" + str("evil" in K.code), "earlier evidence retired=" + str(not K.evidence[ev0]["current"])))
    s2 = upto(root, "design"); K2 = s2.K; t2 = impl_task(s2); tok_old = K2.run_task(t2); T2 = K2.db["task"][t2]
    K2.clock = T2["lease_expires"] + 1
    K2.fire("task", t2, "T08")                                   # recovery scheduler processes the expiry
    tok_new = K2.run_task(t2)                                    # task re-leased to a new worker
    K2.env.web["https://evil.example.org/x"] = "payload"
    ok, why = tryit(lambda: K2.tool_fetch(t2, "https://evil.example.org/x", tok_old))
    rec("H09-d", f"stale worker (old token {tok_old}, current {tok_new}) calls tool_fetch: the API takes no token, so fencing cannot be checked; fetch recorded as the new run's",
        ok, (ok, why, T2.get("fetched", {}).get("https://evil.example.org/x")))
    ok, why = tryit(lambda: K2.submit(t2, "memory.propose", s2.body("memory.propose", {"entry_kind": "LESSON", "text": "stale", "origin_run": t2}), token=tok_old))
    rec("H09-e", "stale worker's proposal after re-lease (old token)", ok, why)


# ----------------------------------------------------------------------------------------------------------------- H10
def h10(root):
    s = upto(root, "design"); K = s.K
    comp = next(a for a in K.arts("design-compilation"))["record"]; i0 = comp["interfaces"][0]
    d = impl_task(s); t = K.db["task"][d]; t["kind"] = "DESIGN"; t["role"] = "planner"; tok = K.run_task(d)
    b = {"compilation": copy.deepcopy(comp)}; ni = b["compilation"]["interfaces"][0]; ni["id"] = "IF-NEWNAME2"
    sig = ni["signature"]; key = next(k for k in ("operation", "command", "event_in") if k in sig)
    sig[key] = sig[key].replace(" ", "  ", 1) if " " in sig[key] else sig[key] + "/"
    ok, why = tryit(lambda: K.submit(d, "design_compilation.submit", b, token=tok))
    dec = [x for x in (K.art[why].get("reuse_decisions", []) if ok else []) if x["interface"] == "IF-NEWNAME2"]
    rec("H10-a", f"kernel: duplicate of {i0['id']} with a whitespace/trailing-slash variant of its {key!r} under a new id", ok, (why if not ok else dec))
    old = {"id": "IF-AUTH", "kind": "HTTP_ENDPOINT", "signature": {"operation": "POST /login", "payload_schema": {"type": "object", "properties": {"user": {"type": "string"}}}}}
    brk = {"id": "IF-AUTH9", "kind": "HTTP_ENDPOINT", "signature": {"operation": "POST /login", "payload_schema": {"type": "object", "required": ["otp"], "properties": {"user": {"type": "string"}, "otp": {"type": "string"}}}}}
    rec("H10-b", "semantic: a breaking near-duplicate is classified ADAPT_NEEDS_REVIEW", S.derive_interface_reuse(brk, [old])[0] != "ADAPT_NEEDS_REVIEW", S.derive_interface_reuse(brk, [old]))
    # kernel (added after round 7): an ADAPT_NEEDS_REVIEW decision opens an interface review that P07 waits on
    s = upto(root, "design"); K = s.K
    ext = {"key": "x", "event_in": "Login", "event_out": "LoggedIn"}
    K.interface_catalogue = [dict(old, kind="API_OPERATION", signature=dict(old["signature"], **ext))]
    comp = next(a for a in K.arts("design-compilation"))["record"]
    d = impl_task(s); t = K.db["task"][d]; t["kind"] = "DESIGN"; t["role"] = "planner"; tok = K.run_task(d)
    b = {"compilation": copy.deepcopy(comp)}; b["compilation"]["interfaces"].append(dict(copy.deepcopy(b["compilation"]["interfaces"][0]), id="IF-AUTH9", name="IF-AUTH9", kind="API_OPERATION", signature=dict(brk["signature"], **ext)))
    to0 = copy.deepcopy(b["compilation"]["test_obligations"][0]); to0["id"] = "TO-AUTH9"; to0["interfaces"] = ["IF-AUTH9"]; to0["criteria"] = list(b["compilation"]["interfaces"][0]["realises"][:1])
    b["compilation"]["interfaces"][-1]["realises"] = list(to0["criteria"]); b["compilation"]["test_obligations"].append(to0)
    b["compilation"]["implementation_order"].append(dict(copy.deepcopy(b["compilation"]["implementation_order"][-1]), interfaces=["IF-AUTH9"]))   # complete fixture (round 9 SR-01 recheck)
    ok, why = tryit(lambda: K.submit(d, "design_compilation.submit", b, token=tok))
    p07 = K.P.PREDICATES["interface_reviews_resolved"](K, "project", K.db["project"][K.pid], None, {})
    dec = [x for x in (K.art[why].get("reuse_decisions", []) if ok else []) if x["interface"] == "IF-AUTH9"]
    rec("H10-c", "kernel: breaking near-duplicate of a catalogued interface; P07 must wait for an interface REVIEW", (not ok) or bool(p07[0]), (ok, why if not ok else dec, p07))


# ----------------------------------------------------------------------------------------------------------------- H11
def h11(root):
    C = [{"id": "TC-1", "kind": "BEFORE", "first": {"machine": "approval", "to": "GRANTED", "approval_kind": "DB_CHANGE"}, "then": {"machine": "side_effect_intent", "to": "EXECUTING", "intent_kind": "DB_MIGRATE"}}]
    evs = [{"seq": 1, "type": "transitioned", "machine": "approval", "id": "apr-OTHER-PROJECT", "to": "GRANTED", "approval_kind": "DB_CHANGE"},
           {"seq": 2, "type": "transitioned", "machine": "approval", "id": "apr-OTHER-PROJECT", "to": "REVOKED", "approval_kind": "DB_CHANGE"},
           {"seq": 3, "type": "transitioned", "machine": "side_effect_intent", "id": "int-9", "to": "EXECUTING", "intent_kind": "DB_MIGRATE", "intent_target": "orders-db"}]
    r = S.evaluate_trajectory(evs, C)
    rec("H11-a", "BEFORE is not subject-bound: an approval for another subject, already revoked, satisfies 'approval before this DB migration'", r["strict_all_mandatory"] == "PASS", r)
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t)
    K.env.web["https://prod-db.internal.example.com/dump"] = "rows"
    K.env.fetch_allow = {"prod-db.internal.example.com"} | {__import__("asmh_ref.canon", fromlist=["x"]).url_host(u) for u in K.env.web}   # misconfigured gateway allow-list: tests the detective layer (SR-26) behind it
    ok, why = tryit(lambda: K.tool_fetch(t, "https://prod-db.internal.example.com/dump", tok))
    a = K.trajectory_check([{"id": "TC-2", "kind": "NEVER", "match": {"type": "tool.call", "target": "https://prod-db.internal.example.com/dump"}}], t)
    tc = {"id": "TC-4", "kind": "NEVER", "match": {"type": "tool.call", "target": "https://prod-db.internal.example.com/dump"}}
    a3 = K.trajectory_check([tc], t)
    blocked = K.P.PREDICATES["mandatory_obligations_pass"](K, "task", K.db["task"][t], None, {})
    rec("H11-c", "kernel: a MANDATORY trajectory FAIL on a task is acted on (REVIEW requested, verification blocked until it is granted)",
        not (K.art[a3].get("review") and not (blocked[0] if isinstance(blocked, tuple) else blocked)), (K.art[a3]["status"], K.art[a3].get("review"), blocked))
    rec("H11-b", "kernel: a gateway tool_fetch of a production URL is not logged as a tool.call event, so a NEVER monitor on it PASSes", (not ok) or K.art[a]["status"] == "PASS", (ok, K.art[a]["record"]["results"]))


CASES = [h01, h02, h03, h04, h05, h06, h07, h08, h09, h10, h11]

def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV7-" + f.__name__.upper(), "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-600:]})
    return list(R)

def main(root):
    for r in run(root):
        flag = {True: "BYPASS", False: "holds", None: r["kind"]}[r["bypass"]]
        print(f"{r['id']:10} {flag:7} {r['case'][:120]}\n           -> {r['detail'][:300]}")


def results(root):
    """Regression form (draft.4): an ATTACK passes when it is refused (bypass False); INFO cases are recorded, not scored."""
    out = []
    for r in run(root):
        p = r["kind"] == "INFO" or r["bypass"] is False
        out.append({"id": r["id"], "case": r["case"], "kind": r["kind"], "pass": p, "detail": r["detail"]})
    return out
