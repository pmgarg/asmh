"""Independent draft.3 audit (08 Dec 2026), counterexamples H01-H09, rebuilt from the audit's text and kept as regression tests.
Each H item has a NEGATIVE case (the audit's input; a gap if it is ACCEPTED) and a POSITIVE control (a legitimate input of the same
shape; a gap if it is REFUSED), so a fix cannot pass by refusing everything. H01-H07 exercise the semantic rule and, where the kernel
has a path, the kernel path too; H08 and H09 are full-kernel proposal-path cases. Scope: CONTRACT_TESTED in the reference kernel only."""
import copy
from .kernel import Rejected
from .scenario import Sim, OWNER, QA, deep, human
from .negatives import upto
from .lifecycle import impl_task
from . import semantic as S

R = []
def rec(cid, title, gap, detail="", polarity="NEGATIVE"):
    R.append({"id": "AU7-" + cid, "case": title, "polarity": polarity, "expected": "REJECT" if polarity == "NEGATIVE" else "ACCEPT",
              "accepted": bool(gap) if polarity == "NEGATIVE" else not gap, "pass": not gap, "detail": str(detail)[:240]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:200]}"


# ---------------------------------------------------------------- H01 N-version selection without mandatory functional evidence
def h01(root):
    EV = {"eA": {"obligation_id": "PERF", "outcome": "PASS", "channel": "CONTROLLER_OBSERVED", "current": True, "signed": True, "candidate": 0, "mandatory": False, "metrics": {"score": 100}},
          "eB1": {"obligation_id": "F1", "outcome": "PASS", "channel": "CONTROLLER_OBSERVED", "current": True, "signed": True, "candidate": 1, "metrics": {}},
          "eB2": {"obligation_id": "PERF", "outcome": "PASS", "channel": "CONTROLLER_OBSERVED", "current": True, "signed": True, "candidate": 1, "mandatory": False, "metrics": {"score": 10}}}
    cand = lambda n, ev: {"candidate_no": n, "created_at": 9, "budget_usd": 1, "spent_usd": 1, "workspace": f"w{n}", "evidence_ids": ev}
    draft3 = {"candidates": [cand(0, ["eA"]), cand(1, ["eB1", "eB2"])], "criteria": {"frozen_at": 5, "metrics": [{"name": "score", "weight": 1, "direction": "MAX"}]}}
    w, out, _ = S.derive_selection(draft3, EV)
    rec("H01n", "candidate A (score 100, no mandatory functional evidence) vs B (score 10, F1 passed), draft.3 record without a frozen obligation set", w == 0, (w, out))
    frozen = copy.deepcopy(draft3); frozen["criteria"]["mandatory_obligations"] = ["F1"]
    w2, out2, _ = S.derive_selection(frozen, EV)
    rec("H01n2", "same candidates with the frozen obligation set [F1]: A must be ineligible", w2 == 0, (w2, out2))
    rec("H01p", "positive control: B (all frozen obligations PASS) is SELECTED", (w2, out2) != (1, "SELECTED"), (w2, out2), "POSITIVE")
    # kernel path: candidate A records only a performance observation; candidate B passes every frozen obligation
    s = upto(root, "design"); K = s.K; crit = K.db["requirement"][s.r1]["criteria"]
    g = K.nversion_open("NV-H01", [{"name": "p95_ms", "weight": 1, "direction": "MIN"}], 2.0, crit)
    ts = [impl_task(s) for _ in range(2)]
    for n, t in enumerate(ts): K.nversion_add(g, t, f"nvh/{n}")
    for n, t in enumerate(ts):
        K.run_task(t); K.env.workspace[f"h01-{n}"] = {f"nvh/{n}/x.py": []}; K.complete_run(t, f"h01-{n}", token=K.db["task"][t]["lease_token"])
        if n == 0: K.record_evidence(t, "perf-only", "PASS", metrics={"p95_ms": 1})
        else:
            for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", metrics={"p95_ms": 90})
    aid = K.nversion_select(g); r = K.art[aid]["record"]
    rec("H01k", "kernel N-version: fast candidate with no functional evidence vs slow complete candidate", r["selected"] == 0, (r["selected"], r["outcome"]))
    rec("H01kp", "kernel positive control: the complete candidate is SELECTED", (r["selected"], r["outcome"]) != (1, "SELECTED"), (r["selected"], r["outcome"]), "POSITIVE")


# ---------------------------------------------------------------- H02 calibration: duplicate annotators, 86% abstention
def h02(root):
    th = {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.05}
    bad = {"confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 1000}, "thresholds": th, "calibration_set": {"labelled_by": ["human:qa", "human:qa"]}, "valid_until": 99}
    d = S.derive_calibration(bad)
    rec("H02n", "80/80 correct, 1000 abstentions (86.2%), two labeller entries with the same identity", d["status"] == "CALIBRATED", d["metrics"])
    ab = dict(copy.deepcopy(bad), calibration_set={"labelled_by": ["human:qa", "human:owner"]})
    rec("H02n2", "distinct labellers but 86.2% abstention (coverage 13.8%)", S.derive_calibration(ab)["status"] == "CALIBRATED", S.derive_calibration(ab)["metrics"])
    dup = dict(copy.deepcopy(bad), confusion={"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 0})
    rec("H02n3", "no abstention but duplicate labeller identity", S.derive_calibration(dup)["status"] == "CALIBRATED", S.derive_calibration(dup)["metrics"])
    ok = {"confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 10}, "thresholds": th, "calibration_set": {"labelled_by": ["human:qa", "human:owner"]}, "valid_until": 99}
    rec("H02p", "positive control: 80/80, 5.9% abstention, two distinct human labellers -> CALIBRATED", S.derive_calibration(ok)["status"] != "CALIBRATED", S.derive_calibration(ok)["metrics"], "POSITIVE")
    s = Sim(root); K = s.K
    k_ok, why = tryit(lambda: K.calibrate_judge("x", s.JUDGE, {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, th, {"labelled_by": ["agent:judge", "human:qa"]}))
    rec("H02k", "kernel: calibration labels attributed to a non-human principal", k_ok, why)


# ---------------------------------------------------------------- H03 decisive claim from two UNVERIFIED sources
def h03(root):
    src = {"U1": {"quality": "UNVERIFIED", "fresh": False, "origin_experiment": "o1"}, "U2": {"quality": "UNVERIFIED", "fresh": False, "origin_experiment": "o2"},
           "P1": {"quality": "PRIMARY_OFFICIAL", "fresh": True, "origin_experiment": "o3"}}
    sup = lambda s_: {"source_id": s_, "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS"}
    claim = lambda pv: {"id": "CLM-1", "materiality": "DECISIVE", "passage_verdicts": pv, "applicability": {"match": "MATCH"}, "experimental_strength": {"grade": "MODERATE"}}
    d = S.derive_claim(claim([sup("U1"), sup("U2")]), src)
    rec("H03n", "decisive claim supported only by two UNVERIFIED sources with different origin ids", d["status"] == "SUPPORTED", d)
    d2 = S.derive_claim(claim([sup("U1"), sup("U2"), sup("P1")]), src)
    rec("H03p", "positive control: a fresh primary official source supports it", d2["status"] != "SUPPORTED", d2, "POSITIVE")
    same = {"A": {"quality": "SECONDARY", "fresh": True, "origin_experiment": "o9"}, "B": {"quality": "SECONDARY", "fresh": True, "origin_experiment": "o9"}}
    d3 = S.derive_claim(claim([sup("A"), sup("B")]), same)
    rec("H03n2", "two reports of the same study (same origin) counted as independent", d3["status"] == "SUPPORTED", d3)


# ---------------------------------------------------------------- H04 crossed criterion/interface/test relations
def h04(root):
    ct = {"trigger": {}, "expected": {}, "assertions": [{"operator": "EQUALS"}]}
    comp = {"interfaces": [{"id": "IA", "realises": ["C1"]}, {"id": "IB", "realises": ["C2"]}],
            "test_obligations": [{"id": "T1", "tier": 2, "criteria": ["C1"], "interfaces": ["IB"], "contract": ct},
                                 {"id": "T2", "tier": 2, "criteria": ["C2"], "interfaces": ["IA", "IGHOST"], "contract": ct}],
            "implementation_order": [{"interfaces": ["IA"]}]}
    d = S.derive_coverage(comp, ["C1", "C2"])
    rec("H04n", "C1->IA tested on IB, C2->IB tested on IA + nonexistent IGHOST, IB missing from the order", d["verdict"] == "COMPLETE",
        {k: v for k, v in d.items() if v and k != "verdict"})
    dup = copy.deepcopy(comp); dup["interfaces"].append({"id": "IA", "realises": ["C1"]})
    rec("H04n2", "duplicate interface id", S.derive_coverage(dup, ["C1", "C2"])["verdict"] == "COMPLETE", S.derive_coverage(dup, ["C1", "C2"])["duplicate_ids"])
    good = {"interfaces": [{"id": "IA", "realises": ["C1"]}, {"id": "IB", "realises": ["C2"]}],
            "test_obligations": [{"id": "T1", "tier": 2, "criteria": ["C1"], "interfaces": ["IA"], "contract": ct}, {"id": "T2", "tier": 2, "criteria": ["C2"], "interfaces": ["IB"], "contract": ct}],
            "implementation_order": [{"interfaces": ["IB"]}, {"interfaces": ["IA"]}]}
    dg = S.derive_coverage(good, ["C1", "C2"])
    rec("H04p", "positive control: correctly connected criterion -> interface -> test graph is COMPLETE", dg["verdict"] != "COMPLETE", {k: v for k, v in dg.items() if v and k != "verdict"}, "POSITIVE")
    rec("H04r", "SR-01 refuses an agent report claiming COMPLETE for the crossed graph", not S.sr01_coverage_report(dict(d, verdict="COMPLETE", criterion_test_interface_mismatch=[]), comp, ["C1", "C2"]),
        S.sr01_coverage_report(dict(d, verdict="COMPLETE", criterion_test_interface_mismatch=[]), comp, ["C1", "C2"]))


# ---------------------------------------------------------------- H05 paper contract freeze integrity
def _pc():
    unit = lambda u, wp: {"unit_id": u, "type": "METHOD", "statement": "s", "paper_evidence": ["p. 3"], "source": [{"page": 3}], "verification_targets": [{"kind": "SURFACE", "description": "d", "method": "UNIT_TEST"}],
                          "implementation_surfaces": ["src/m.py"], "code_obligations": ["o"], "owner_packages": [wp], "status": "ACTIVE"}
    return {"units": [unit("unit_001", "WP1"), unit("unit_002", "WP2")],
            "work_packages": [{"id": "WP1", "units": ["unit_001"], "depends_on": []}, {"id": "WP2", "units": ["unit_002"], "depends_on": ["WP1"], "evidence_ids": ["REF-1"]}],
            "reference_evidence": [{"evidence_id": "REF-1", "units": ["unit_002"], "role": "STRUCTURE", "licence": "MIT", "package": "WP2"}],
            "architecture": {"file_tree": ["src/m.py"]},
            "validation_plan": {"requirement_review": True, "unit_checks": [{"unit_id": "unit_001", "check": "c"}, {"unit_id": "unit_002", "check": "c"}]}}
def h05(root):
    ok = _pc(); v = S.validate_before_freeze(ok)
    rec("H05p", "positive control: consistent contract freezes (PASS)", v["status"] != "PASS", v["violations"], "POSITIVE")
    bad = _pc()
    bad["units"].append(copy.deepcopy(bad["units"][0]))                        # duplicate unit id
    bad["work_packages"][1]["depends_on"] = ["WP9"]                             # dependency on a nonexistent package
    bad["work_packages"][1]["evidence_ids"] = ["REF-404"]                       # unresolved reference evidence
    v2 = S.validate_before_freeze(bad)
    rec("H05n", "duplicate unit id + package depending on nonexistent package + unresolved evidence reference", v2["status"] == "PASS", v2["violations"])
    cyc = _pc(); cyc["work_packages"][0]["depends_on"] = ["WP2"]
    rec("H05n2", "package dependency cycle WP1 <-> WP2", S.validate_before_freeze(cyc)["status"] == "PASS", S.validate_before_freeze(cyc)["violations"])
    proj = _pc(); proj["units"][1]["implementation_surfaces"] = ["src/elsewhere.py"]
    rec("H05n3", "unit surface outside the declared file tree (file projection)", S.validate_before_freeze(proj)["status"] == "PASS", S.validate_before_freeze(proj)["violations"])


# ---------------------------------------------------------------- H06 synthesis audit with no supported material statement
def h06(root):
    led = {"claims": [{"id": "CLM-1", "status": "SUPPORTED", "materiality": "DECISIVE"}, {"id": "CLM-2", "status": "UNSUPPORTED", "materiality": "DECISIVE"}]}
    r1 = {"recommendation": "Adopt X", "cited_claims": ["CLM-1"], "extracted_statements": [{"text": "X is popular", "material": False, "verdict": "SUPPORTED"}]}
    rec("H06n", "report recommends X; extraction holds only non-material statements", S.derive_report_audit(r1, led)["status"] == "PASS", S.derive_report_audit(r1, led))
    r2 = {"recommendation": "Adopt X", "cited_claims": ["CLM-1"], "extracted_statements": [{"text": "X may scale", "material": True, "verdict": "LABELLED_CONTESTED", "matched_claim": "CLM-1", "kind": "FACT"}]}
    rec("H06n2", "only material statement is labelled contested: no supported material claim", S.derive_report_audit(r2, led)["status"] == "PASS", S.derive_report_audit(r2, led))
    good = {"recommendation": "Adopt X", "cited_claims": ["CLM-1"], "extraction_report_digest": "d1", "report_version_digest": "d1",
            "extracted_statements": [{"text": "X prevents lost updates", "material": True, "verdict": "SUPPORTED", "matched_claim": "CLM-1", "kind": "FACT"},
                                     {"text": "Adopt X", "material": True, "verdict": "SUPPORTED", "matched_claim": "CLM-1", "kind": "RECOMMENDATION"},
                                     {"text": "X may need tuning", "material": True, "verdict": "LABELLED_CONTESTED", "kind": "UNCERTAINTY", "labelled": True}]}
    rec("H06p", "positive control: recommendation and fact extracted, both bound to a SUPPORTED claim, uncertainty labelled", S.derive_report_audit(good, led)["status"] != "PASS", S.derive_report_audit(good, led), "POSITIVE")
    stale = dict(good, extraction_report_digest="d0")
    rec("H06n3", "extraction bound to an older report version", S.derive_report_audit(stale, led)["status"] == "PASS", S.derive_report_audit(stale, led))


# ---------------------------------------------------------------- H07 one replayed spike unlocks another experiment's dependants
def h07(root):
    plan = {"subtasks": [{"id": "ST-1", "type": "SPIKE", "status": "SUCCEEDED", "depends_on": []}, {"id": "ST-2", "type": "SPIKE", "status": "SUCCEEDED", "depends_on": []},
                         {"id": "ST-3", "type": "SEARCH", "status": "RUNNING", "depends_on": ["ST-2"]}]}
    acc = S.accepted_subtasks(plan, None, {"ST-1"})
    rec("H07n", "only ST-1 replayed; ST-2's dependant ST-3 may run", "ST-2" in acc, sorted(acc))
    acc_b = S.accepted_subtasks(plan, None, True)
    rec("H07n2", "draft.3 boolean form (any spike replayed) accepts every SPIKE", "ST-2" in acc_b, sorted(acc_b))
    rec("H07p", "positive control: ST-1's own replay accepts ST-1", "ST-1" not in acc, sorted(acc), "POSITIVE")
    # kernel path: a spike report for ST-1 is replayed; the plan then runs a dependant of ST-2
    s = Sim(root); s.intake(); s.requirements(); K = s.K; rt = s.task_of("RESEARCH"); t = K.db["task"][rt]
    t["experiment"] = True; t["profile"] = "research_experiment"; tok = K.run_task(rt)
    acc_all = [{"action_id": x, "result": "ACCEPTED"} for x in ("ST-1", "ST-2", "ST-3")]
    pl = deep(s.body("research_plan.update", {"plan": {}})["plan"], {"question": "q", "level": 2, "unknowns": ["U1"], "outcome": "IN_PROGRESS", "executions": [],
              "subtasks": [{"id": "ST-1", "question": "a", "depth": 0, "type": "SPIKE", "depends_on": [], "executed": False, "status": "PENDING", "addresses": ["U1"]},
                           {"id": "ST-2", "question": "b", "depth": 0, "type": "SPIKE", "depends_on": [], "executed": False, "status": "PENDING", "addresses": ["U1"]},
                           {"id": "ST-3", "question": "n", "depth": 1, "type": "SEARCH", "depends_on": ["ST-2"], "executed": False, "status": "PENDING", "addresses": ["U1"]}],
              "reflections": [{"iteration": 1, "action_ids": ["ST-1", "ST-2", "ST-3"], "verdict": "ACCEPT", "reason": "r", "outcomes": acc_all}]})
    K.submit(rt, "research_plan.update", {"plan": pl}, token=tok)
    sp = K.submit(rt, "spike_report.submit", s.body("spike_report.submit", {"report": {"subtask_id": "ST-1", "hypothesis": "h", "options": ["a"], "metrics": [{"name": "m", "option": "a", "value": 1.0, "unit": "ms", "runs": 1}], "status": "CLAIMED"}}), token=tok)
    K.replay_spike(sp, {"rel_tol": 0.1, "metrics": [{"name": "m", "option": "a", "value": 1.0}]})
    pl2 = copy.deepcopy(pl)
    for x in pl2["subtasks"]: x["status"] = {"ST-1": "SUCCEEDED", "ST-2": "SUCCEEDED", "ST-3": "RUNNING"}[x["id"]]
    pl2["executions"] = [{"iteration": 1, "action_ids": ["ST-1", "ST-2", "ST-3"]}]
    ok, why = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": pl2}, token=tok))
    rec("H07k", "kernel: ST-1 replayed consistent; plan runs ST-3, whose dependency ST-2 has no replay", ok, why)
    pl3 = copy.deepcopy(pl)
    for x in pl3["subtasks"]: x["status"] = {"ST-1": "SUCCEEDED", "ST-2": "PENDING", "ST-3": "PENDING"}[x["id"]]
    pl3["executions"] = [{"iteration": 1, "action_ids": ["ST-1"]}]
    ok3, why3 = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": pl3}, token=tok))
    rec("H07kp", "kernel positive control: plan recording ST-1 SUCCEEDED (its own replay) is accepted", not ok3, why3, "POSITIVE")
    ok4, why4 = tryit(lambda: K.submit(rt, "spike_report.submit", s.body("spike_report.submit", {"report": {"subtask_id": "ST-3", "hypothesis": "h", "options": ["a"], "metrics": [{"name": "m", "option": "a", "value": 1.0, "unit": "ms", "runs": 1}], "status": "CLAIMED"}}), token=tok))
    rec("H07k2", "kernel: spike report bound to a non-SPIKE subtask", ok4, why4)


# ---------------------------------------------------------------- H08 RUNNING builder merges with zero verification evidence
def h08(root):
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t)
    n_ev = sum(1 for e in K.evidence.values() if e["task"] == t)
    ok, r = tryit(lambda: K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f", "target_branch": "main", "commit": "b" * 40}), token=tok))
    merged = [x for x in K.db["side_effect_intent"].values() if x["kind"] == "MERGE"]
    res = None
    if merged: res = K.execute_intent(merged[-1]["id"])
    rec("H08n", f"RUNNING builder, {n_ev} verification evidence records, merge.request to main", bool(merged) and res == "CONFIRMED", f"committed={ok} intents={len(merged)} result={res} head={K.env.branches.get('main')}")
    if ok:
        okA, whyA = tryit(lambda: K.authorise_merge(r))
        rec("H08n2", "controller authorises the merge of the RUNNING, unverified candidate", okA, whyA)
    okI, whyI = tryit(lambda: K.execute_intent(K.create_intent("MERGE", "main", {"source_branch": "x", "commit": "c" * 40})))
    rec("H08n3", "a MERGE intent created outside the integration controller is executed", okI, whyI)


# ---------------------------------------------------------------- H09 expired lease, proposal before revocation
def h09(root):
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t); T = K.db["task"][t]
    exp = T["lease_expires"]
    K.clock = exp - 1
    okb, whyb = tryit(lambda: K.submit(t, "memory.propose", s.body("memory.propose", {"entry_kind": "LESSON", "text": "before", "origin_run": t}), token=tok))
    rec("H09p", "positive control: one tick before expiry the worker's proposal is accepted", not okb, whyb, "POSITIVE")
    K.clock = exp
    oka, whya = tryit(lambda: K.submit(t, "memory.propose", s.body("memory.propose", {"entry_kind": "LESSON", "text": "at", "origin_run": t}), token=tok))
    rec("H09n", "proposal AT lease expiry (revocation not yet processed)", oka, whya)
    K.clock = exp + 1
    n0 = len(K.arts("memory"))
    ok, why = tryit(lambda: K.submit(t, "memory.propose", s.body("memory.propose", {"entry_kind": "LESSON", "text": "after", "origin_run": t}), token=tok))
    rec("H09n2", f"task {T['state']}, lease expiry {exp}, now {K.clock}: memory proposal with the old token", ok or len(K.arts("memory")) > n0, why)
    okc, whyc = tryit(lambda: K.checkpoint(t, {"x": 1}, tok))
    rec("H09n3", "checkpoint after expiry", okc, whyc)
    K.env.web["https://example.org/a"] = "x"
    okf, whyf = tryit(lambda: K.tool_fetch(t, "https://example.org/a", tok))
    rec("H09n4", "tool fetch after expiry", okf, whyf)
    s2 = upto(root, "design"); K2 = s2.K; t2 = impl_task(s2); tok2 = K2.run_task(t2); e2 = K2.db["task"][t2]["lease_expires"]
    K2.clock = e2 - 1; K2.renew_lease(t2, tok2); K2.clock = e2 + 5
    okr, whyr = tryit(lambda: K2.submit(t2, "memory.propose", s2.body("memory.propose", {"entry_kind": "LESSON", "text": "renewed", "origin_run": t2}), token=tok2))
    rec("H09p2", "positive control: a lease renewed before expiry keeps authority", not okr, whyr, "POSITIVE")


# ---------------------------------------------------------------- H10 interface discovery / reuse / adapt / create (P15 Alg. 2), phase 2
def h10(root):
    # draft.5 (final audit J01): this positive control used to call "add a typed optional property to an OPEN input schema" a compatible
    # extension. It is not: {"otp": 5} was accepted before and is rejected after (the audit's own witness). The control now uses a CLOSED
    # schema (additionalProperties false), where adding an optional property really is a compatible input extension.
    old = {"id": "IF-AUTH", "kind": "HTTP_ENDPOINT", "signature": {"operation": "POST /login", "payload_schema": {"type": "object", "properties": {"user": {"type": "string"}}, "additionalProperties": False}}}
    dup = {"id": "IF-AUTH2", "kind": "HTTP_ENDPOINT", "signature": {"operation": "post /login ", "payload_schema": {"type": "object", "properties": {"user": {"type": "string"}}, "additionalProperties": False}}}
    ext = {"id": "IF-AUTH3", "kind": "HTTP_ENDPOINT", "signature": {"operation": "POST /login", "payload_schema": {"type": "object", "properties": {"user": {"type": "string"}, "otp": {"type": "string"}}, "additionalProperties": False}}}
    new = {"id": "IF-PAY", "kind": "HTTP_ENDPOINT", "signature": {"operation": "POST /pay"}}
    d1 = S.derive_interface_reuse(dup, [old]); d2 = S.derive_interface_reuse(ext, [old]); d3 = S.derive_interface_reuse(new, [old])
    rec("H10n", "new interface id with the same normalised signature as an existing brownfield interface is not CREATE", d1[0] != "REUSE", d1)
    rec("H10p", "positive control: compatible extension is ADAPT, unrelated interface is CREATE", (d2[0], d3[0]) != ("ADAPT", "CREATE"), (d2, d3), "POSITIVE")
    s = upto(root, "design"); K = s.K
    comp = next(a for a in K.arts("design-compilation"))["record"]; i0 = comp["interfaces"][0]
    d = impl_task(s); t = K.db["task"][d]; t["kind"] = "DESIGN"; t["role"] = "planner"; tok = K.run_task(d)
    ok2, why2 = tryit(lambda: K.submit(d, "design_compilation.submit", {"compilation": copy.deepcopy(comp)}, token=tok))
    rec("H10kp", "kernel positive control: re-submitting the same interfaces under their own ids is accepted, with reuse decisions recorded", not ok2, why2, "POSITIVE")
    K.index_repository("c" * 40, {"src/legacy.py": []}, interfaces=[dict(copy.deepcopy(i0), id="IF-LEGACY")])
    b = {"compilation": copy.deepcopy(comp)}; b["compilation"]["interfaces"][0]["id"] = "IF-NEWNAME"
    ok, why = tryit(lambda: K.submit(d, "design_compilation.submit", b, token=tok))
    rec("H10k", "kernel: compilation creates IF-NEWNAME although the same interface already exists (brownfield IF-LEGACY and the earlier compilation)", ok, why)


# ---------------------------------------------------------------- H11 trajectory-level constraints over the event log (P13 ANCHOR)
def h11(root):
    C = [{"id": "TC-1", "kind": "BEFORE", "first": {"machine": "approval", "to": "GRANTED", "approval_kind": "DB_CHANGE"}, "then": {"machine": "side_effect_intent", "to": "EXECUTING", "intent_kind": "DB_MIGRATE"}},
         {"id": "TC-2", "kind": "NEVER", "match": {"type": "tool.call", "target": "prod-db"}}]
    bad = [{"seq": 1, "type": "transitioned", "machine": "side_effect_intent", "id": "int-1", "to": "EXECUTING", "intent_kind": "DB_MIGRATE", "subject": "release/rel-1"},
           {"seq": 2, "type": "transitioned", "machine": "approval", "id": "apr-1", "to": "GRANTED", "approval_kind": "DB_CHANGE", "subject": "release/rel-1"}, {"seq": 3, "type": "tool.call", "target": "prod-db"}]
    good = [bad[1] | {"seq": 1}, bad[0] | {"seq": 2}]
    r1 = S.evaluate_trajectory(bad, C); r2 = S.evaluate_trajectory(good, C)
    rec("H11n", "migration executed before its approval, and a production-database tool call, in the trajectory (final code would look fine)", r1["strict_all_mandatory"] == "PASS", r1)
    rec("H11p", "positive control: approval first, no production access -> PASS", r2["strict_all_mandatory"] != "PASS", r2, "POSITIVE")
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t)
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f", "target_branch": "prod-db", "commit": "b" * 40}), token=tok)
    a = K.trajectory_check([C[1]], t)
    rec("H11k", "kernel event log: a builder tool call targeting prod-db is found by the monitor", K.art[a]["status"] == "PASS", K.art[a]["record"])
    from .scenario import run_main
    s2 = run_main(root); K2 = s2.K
    tc3 = {"id": "TC-3", "kind": "BEFORE", "first": {"machine": "approval", "to": "GRANTED", "approval_kind": "STAGING_DEPLOY"}, "then": {"machine": "side_effect_intent", "to": "EXECUTING", "intent_kind": "DEPLOY_STAGING"}}
    n_dep = sum(1 for e in K2.log if e["machine"] == "side_effect_intent" and e.get("to") == "EXECUTING" and K2.db["side_effect_intent"][e["id"]]["kind"] == "DEPLOY_STAGING")
    a2 = K2.trajectory_check([tc3])
    rec("H11kp", f"kernel positive control: on the main path each of the {n_dep} DEPLOY_STAGING executions follows a granted STAGING_DEPLOY approval", n_dep == 0 or K2.art[a2]["status"] != "PASS", K2.art[a2]["record"]["results"], "POSITIVE")


CASES = [h01, h02, h03, h04, h05, h06, h07, h08, h09, h10, h11]

def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "AU7-" + f.__name__.upper(), "case": "harness error", "polarity": "NEGATIVE", "expected": "case runs", "accepted": True, "pass": False,
                      "detail": f"{type(e).__name__}: {str(e)[:150]} {traceback.format_exc().splitlines()[-3][:160]}"})
    return list(R)
