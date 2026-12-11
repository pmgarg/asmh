"""Review round 13: independent attack cases against draft.5 after the round 12 fixes (final audit J01 to J07 and Autonomous Product
Validation, C13.23). Fresh reviewer, not the supplier. Same conventions as rev10 to rev12: each ATTACK record has `bypass` True when the
fix is circumvented (unsafe input ACCEPTED or an unsafe outcome happens through an in-scope surface: RUNTIME operations, HUMAN operations
with a session, CONTROLLER operations fed untrusted DATA such as alternatives, compilations, calibration data, runtime manifests and
product observations, or the semantic decision function the audit names). The simulated world (Env.product_spec, Env.product_faults,
Env.packaged_faults) is the ground truth of the product; validators must not read it. INFO cases document boundary behaviour, not scored.
Run: cd tools && python3 -c "from asmh_ref import rev13_attacks as A; A.main('/tmp/rev13')"
"""
import copy, random, json
from jsonschema import Draft202012Validator
from .kernel import Rejected
from .scenario import ARCH, QA, OWNER, human, deep, app_manifest
from .negatives import upto
from . import semantic as S, compat as CP, authority as AU, product_validation as PV
from .rev10_attacks import _design_via_planner
from .final_audit_cases import _ready, _dims

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV13-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"
def _v(schema, inst):
    try: return Draft202012Validator(schema).is_valid(inst)
    except Exception: return None


# ------------------------------------------------------------------------------------------------ J01 interface compatibility
_T = ["null", "boolean", "integer", "number", "string", "array", "object"]
_V = [None, True, False, 0, 1, -1, 2, 3, 0.5, 1.0, 2.0, 1.5, -2.5, 10, "", "a", "ab", "abc", [], [1], [1, 1], ["a"], [True], [0], [1.0], [None],
      {}, {"x": 1}, {"x": "a"}, {"y": 1}, {"x": 1, "y": 2}, {"x": True}, {"x": 1.5}, {"z": 0}]
def _rs(r, d=0):
    if r.random() < 0.1: return r.choice([True, False, {}])
    s = {}
    if r.random() < 0.6: s["type"] = r.choice(_T) if r.random() < 0.7 else r.sample(_T, r.randint(1, 3))
    if r.random() < 0.1: s["enum"] = r.sample(_V, 3)
    if r.random() < 0.05: s["const"] = r.choice(_V)
    for k in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        if r.random() < 0.1: s[k] = r.choice([0, 1, 2, 0.5, -1, 1.5, 1.0])
    if r.random() < 0.08: s["multipleOf"] = r.choice([1, 2, 0.5, 3, 1.0])
    for k in ("minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"):
        if r.random() < 0.07: s[k] = r.choice([0, 1, 2])
    if r.random() < 0.06: s["uniqueItems"] = r.choice([True, False])
    if d < 2 and r.random() < 0.25: s["items"] = _rs(r, d + 1)
    if d < 2 and r.random() < 0.3: s["properties"] = {k: _rs(r, d + 1) for k in r.sample(["x", "y"], r.randint(1, 2))}
    if r.random() < 0.15: s["required"] = r.sample(["x", "y", "z"], r.randint(1, 2))
    if d < 2 and r.random() < 0.2: s["additionalProperties"] = _rs(r, d + 1)
    return s
def _mut(r, s):
    s = copy.deepcopy(s)
    if not isinstance(s, dict) or r.random() < 0.2: return _rs(r)
    c = r.random(); ks = list(s)
    if ks and c < 0.35: del s[r.choice(ks)]
    elif c < 0.7:
        x = _rs(r)
        if isinstance(x, dict): s.update(x)
    else:
        for k in ("items", "additionalProperties"):
            if k in s: s[k] = _mut(r, s[k])
        for k in list((s.get("properties") or {})): s["properties"][k] = _mut(r, s["properties"][k])
    return s
def _inst(r, d=0):
    c = r.random()
    if c < 0.5 or d > 2: return r.choice(_V)
    if c < 0.75: return [_inst(r, d + 1) for _ in range(r.randint(0, 3))]
    return {k: _inst(r, d + 1) for k in r.sample(["x", "y", "z"], r.randint(0, 3))}


def j01(root):
    # a) differential fuzz: mutated pairs (type lists, nested objects, additionalProperties, bounds, enums) - COMPATIBLE refuted by a witness?
    r = random.Random(1313); bad = None; n = 0; wrong_w = None
    for _ in range(6000):
        a = _rs(r); b = _mut(r, a) if r.random() < 0.7 else _rs(r); d = r.choice(["INPUT", "OUTPUT"])
        try: v, w = CP.compare(a, b, d)
        except Exception as e: bad = ("CRASH", a, b, repr(e)); break
        outer, inner = (b, a) if d == "INPUT" else (a, b)
        if v == "BREAKING" and not (_v(inner, w) is True and _v(outer, w) is False): wrong_w = (a, b, d, w)
        if v != "COMPATIBLE": continue
        n += 1
        for x in CP._candidates(inner) + CP._candidates(outer) + [_inst(r) for _ in range(120)]:
            if _v(inner, x) is True and _v(outer, x) is False: bad = (d, a, b, x); break
        if bad: break
    rec("J01-a", "compat.compare differential fuzz (6000 mutated pairs incl. type lists, nested objects, additionalProperties): a COMPATIBLE verdict refuted by a "
        "JSON Schema validator witness, or a BREAKING witness that is not one", bad is not None or wrong_w is not None, {"compatible_checked": n, "counterexample": bad, "bad_witness": wrong_w})
    # b) SR-27 ADAPT (interface adaptation, registered comparator 'semantic.derive_interface_reuse'): a schema part that one side omits is not compared
    old = {"id": "IF-PAY", "kind": "API_OPERATION", "signature": {"operation": "POST /payments", "payload_schema": {"type": "object", "properties": {"amt": {"type": "integer"}}},
                                                                   "returns": {"type": "object", "properties": {"status": {"enum": ["OK", "DECLINED"]}}, "required": ["status"]}}}
    new = {"id": "IF-PAY2", "kind": "API_OPERATION", "signature": {"operation": "POST /payments", "payload_schema": copy.deepcopy(old["signature"]["payload_schema"])}}   # returns dropped
    d = S.derive_interface_reuse(new, [old]); wit = CP.compare(old["signature"]["returns"], True, "OUTPUT")
    rec("J01-b", "derive_interface_reuse: the adapted interface drops its 'returns' schema (output now unconstrained; compat.compare(old, unconstrained, OUTPUT) is not "
        "COMPATIBLE and {} is a validator-checked witness: allowed now, rejected by the old output contract); the part is skipped because one side is absent and the "
        "decision is ADAPT (no review)", d[0] in ("ADAPT", "REUSE") and wit[0] != "COMPATIBLE" and _v(old["signature"]["returns"], {}) is False,
        (d, "compare(old returns, unconstrained):", wit, "witness {} valid under old:", _v(old["signature"]["returns"], {})))
    # c) same with a boolean schema: the new payload schema `false` rejects every input; parts that are not dicts are skipped
    new2 = copy.deepcopy(old); new2["id"] = "IF-PAY3"; new2["signature"]["payload_schema"] = False
    d2 = S.derive_interface_reuse(new2, [old]); w2 = CP.compare(old["signature"]["payload_schema"], False, "INPUT")
    rec("J01-c", "derive_interface_reuse: new payload schema `false` (every previously valid input rejected; compat.compare gives BREAKING with a witness) is skipped "
        "(isinstance dict) and the decision is ADAPT (no review)", d2[0] in ("ADAPT", "REUSE"), (d2, w2))
    # d) control: the kernel's interface_change (update / redefinition path) does treat an absent or boolean part as UNKNOWN/BREAKING
    v, err = upto(root, "design").K.interface_change(dict(old, semantics={"version": "1.0"}), dict(new, id="IF-PAY", semantics={"version": "1.0"}))
    rec("J01-d", "control: interface_change (same id) with the returns part dropped is not COMPATIBLE-only", all(x == "COMPATIBLE" for x in v) and not err, (v, err))


# ------------------------------------------------------------------------------------------------ J02 feasibility and eligibility
def j02(root):
    from .predicates import architecture_selected
    # a) a controller-observed FAIL of the mandatory load test on design X is shed by re-submitting the SAME design (new created_at, so a new
    #    compilation digest); the constraint's spike (basis established_by) then counts as PASS for the copy, which is selected and passes P07
    s = upto(root, "design"); K = s.K; X = K.current_compilation()["id"]
    b = K.freeze_architecture_basis([{"id": "C-LAT", "statement": "p95 < 50 ms", "mandatory": True, "established_by": [K.art[s.spike]["record"]["subtask_id"]]}])
    K.record_feasibility_check("C-LAT", "FAIL", "load test of design X: p95 = 180 ms", X)
    feas = [{"constraint_id": "C-LAT", "evidence": [s.spike]}]
    a0 = K.compare_architectures([{"name": "X", "compilation": X, "dimensions": _dims(s), "feasibility": feas}], b)
    st0 = K.art[a0]["record"]["outcome"]
    dt, tok = _design_via_planner(s); rec_ = copy.deepcopy(K.art[X]["record"]); rec_["created_at"] = "2026-12-10T00:00:00Z"
    okc, Y = tryit(lambda: K.submit(dt, "design_compilation.submit", {"compilation": rec_}, token=tok))
    sel = p07 = None
    if okc:
        b2 = K.freeze_architecture_basis([{"id": "C-LAT", "statement": "p95 < 50 ms", "mandatory": True, "established_by": [K.art[s.spike]["record"]["subtask_id"]]}])
        ok1, a1 = tryit(lambda: K.compare_architectures([{"name": "X-again", "compilation": Y, "dimensions": _dims(s), "feasibility": feas}], b2))
        sel = K.art[a1]["record"]["selected"] if ok1 else a1
        if ok1 and K.art[a1].get("review"): K.grant(K.art[a1]["review"], human(K, ARCH), roles=("architect",))
        p07 = architecture_selected(K, "project", dict(K.db["project"][K.pid], risk_class="HIGH"), None, {})
    rec("J02-a", "compare_architectures: design X FAILED its mandatory load test (controller-observed feasibility-check); X is ineligible, but the identical design re-submitted "
        "with only a new created_at is eligible on the basis spike alone, is selected and passes P07 - a FAIL is bound to one digest and does not survive a re-submission",
        st0 == "NO_ELIGIBLE_ALTERNATIVE" and okc and sel == "X-again" and p07 and p07[0], (st0, okc, sel, p07))
    # b) controller evidence whose obligation id is the constraint counts for ANY compilation (not bound to the design it was observed on)
    s = upto(root, "design"); K = s.K; t, mr = _ready(s, "a" * 40)
    ev = next(e for e in K.evidence.values() if e["task"] == t and e["outcome"] == "PASS"); cid = ev["obligation_id"]
    b = K.freeze_architecture_basis([{"id": cid, "statement": "data encrypted at rest", "mandatory": True}])
    other = copy.deepcopy(K.current_compilation()["record"]); other["created_at"] = "2027-01-01T00:00:00Z"; other["interfaces"][0]["semantics"]["state_effects"] = ["plaintext-store"]
    ok, aid = tryit(lambda: K.compare_architectures([{"name": "plaintext", "compilation": other, "dimensions": _dims(s), "feasibility": [{"constraint_id": cid, "evidence": [ev["id"]]}]}], b))
    rec("J02-b", "compare_architectures: an inline alternative design that no check ever ran on is eligible and selected on controller evidence observed for another design's "
        "candidate (evidence route of _feasibility_verdict is not bound to the compilation; same class as RV12-J02-a)",
        ok and K.art[aid]["record"]["selected"] == "plaintext", (ok, K.art[aid]["record"]["selected"] if ok else aid, K.art[aid]["record"]["alternatives"][0]["feasibility"] if ok else None))
    # c) control: a later FAIL on the SAME compilation still invalidates (RV12-J02-b fix)
    s = upto(root, "design"); K = s.K; X = K.current_compilation()["id"]
    b = K.freeze_architecture_basis([{"id": "C-ENC", "statement": "enc", "mandatory": True}]); p = K.record_feasibility_check("C-ENC", "PASS", "probe", X)
    aid = K.compare_architectures([{"name": "X", "compilation": X, "dimensions": _dims(s), "feasibility": [{"constraint_id": "C-ENC", "evidence": [p]}]}], b)
    if K.art[aid].get("review"): K.grant(K.art[aid]["review"], human(K, ARCH), roles=("architect",))
    K.record_feasibility_check("C-ENC", "FAIL", "re-run", X)
    p07 = architecture_selected(K, "project", dict(K.db["project"][K.pid], risk_class="HIGH"), None, {})
    rec("J02-c", "control: a later FAIL of the same constraint on the same compilation does not keep P07 passing", p07[0], p07)


# ------------------------------------------------------------------------------------------------ J03 integrated merge tree
def j03(root):
    # a) after authorisation an INCREMENT session on the same tree finds a mandatory defect: the MERGE must not execute
    s = upto(root, "design"); K = s.K; K.register_runtime_manifest(app_manifest(K)); t, mr = _ready(s, "e" * 40)
    iv = K.verify_integration(mr); tree = K.art[iv]["record"]["tree"]; K.validate_product(tree, "MERGE_CANDIDATE"); iid = K.authorise_merge(mr)
    K.env.product_faults[tree] = {"NO_PERSIST"}; K.validate_product(tree, "INCREMENT")
    ok, why = tryit(lambda: K.execute_intent(iid))
    rec("J03-a", "after authorisation a later session on the exact merge tree opens a mandatory defect ticket; the MERGE still executes",
        ok is True and K.db["side_effect_intent"][iid]["state"] == "CONFIRMED", (ok, why, K.open_mandatory_defects(tree)))
    # b) a second merge request for the same candidate reuses the first request's integration verification
    s = upto(root, "design"); K = s.K; t, mr = _ready(s, "f" * 40); K.verify_integration(mr)
    rec("J03-b", "INFO: verify_integration and authorise_merge key on the merge request; only one merge request per task exists in the reference kernel "
        "(commit_merge_request is refused after completion), so re-use across requests was not reachable here", False, (t, mr), "INFO")


# ------------------------------------------------------------------------------------------------ J04 judge qualification lifecycle
def j04(root):
    s = upto(root, "design"); K = s.K; fam = "j13"
    # the ORIGINAL passing qualification is itself made on registered, human-labelled items (best practice)
    a1 = s.calibrate(fam, set_id="orig")
    orig_sets = K.art[a1]["record"]["calibration_set"].get("item_sets") or []
    orig_items = {sid: K.art[sid]["record"]["items"] for sid in orig_sets}
    okA = K.judge_calibrated(fam); rec_digests = K.art[a1]["record"].get("item_digests")
    a2 = s.calibrate(fam, fp=20, fn=20); blocked = not K.judge_calibrated(fam)
    # a human labeller re-registers EXACTLY the original items (same ids, same content digests, same labels) after the failure
    who = {orig_sets[0]: QA, orig_sets[1]: OWNER} if len(orig_sets) == 2 else {}
    again = [K.register_calibration_items([dict(i) for i in orig_items[sid]], human(K, who[sid])) for sid in orig_sets]
    n = len(orig_items[orig_sets[0]]) if orig_sets else 80
    ok, a3 = tryit(lambda: K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": n, "fn": 0, "fp": 0, "tn": n}, {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.1},
                                             {"negatives": n, "positives": n, "labelled_by": ["human:qa", "human:owner"], "set_id": "fresh?", "item_sets": again}))
    rec("J04-a", "after a FAILED requalification, the very items of the original passing qualification (same content digests) are re-registered and restore authority: "
        "item digests are recorded only for calibrations made after a failure, so the original items are never in the 'used' set",
        okA and blocked and ok and K.judge_calibrated(fam), (rec_digests, K.art[a2]["status"], ok, K.art[a3]["status"] if ok else a3, K.judge_qualification(fam)))
    # b) who may register calibration items: any registered human, also the builder (no role, no independence from the judged work)
    ok, sid = tryit(lambda: K.register_calibration_items([{"id": "i1", "content_digest": "sha256:1", "label": "POSITIVE"}], human(K, "human:dev")))
    rec("J04-b", "INFO: register_calibration_items accepts any registered human session, including a builder (role 'builder'); labeller independence is only the "
        "two-distinct-labellers rule of derive_calibration", False, (ok, sid), "INFO")


# ------------------------------------------------------------------------------------------------ J05 relevance binding
def j05(root):
    node = {"id": "ST-1", "question": "does it meet p95 < 50 ms?", "type": "SEARCH", "addresses": ["U-LAT"], "status": "SUCCEEDED", "depends_on": []}
    c = {"id": "C1", "status": "SUPPORTED", "materiality": "DECISIVE", "subtask_ids": ["ST-1"], "answers": [{"subtask_id": "ST-1", "subtask_digest": S.subtask_spec_digest(node), "unknowns": ["U-LAT"]}]}
    plan = {"level": 2, "unknowns": ["U-LAT"], "ephemeral_rubric": [{"id": "E1", "gap_type": "NONE"}], "subtasks": [node], "question": "latency"}
    base = S.derive_outcome(plan, {"claims": [c]}, True)
    p2 = copy.deepcopy(plan); p2["subtasks"][0]["question"] = "does it meet p95 < 50  ms ?"
    rec("J05-a", "a whitespace-only change of the subtask question is a change: the relevance binding no longer counts (holds = not SUFFICIENT)",
        S.derive_outcome(p2, {"claims": [c]}, True) == "SUFFICIENT", (base, S.derive_outcome(p2, {"claims": [c]}, True)))
    p3 = copy.deepcopy(plan); p3["question"] = "is the storage encrypted?"; p3["subtasks"][0]["depends_on"] = ["ST-0"]
    rec("J05-b", "INFO: subtask_spec_digest covers question, type and addresses only; the plan-level research question, depends_on and any applicability criteria are "
        "outside the binding (a changed top-level question keeps the relevance verdict)", False, S.derive_outcome(p3, {"claims": [c]}, True), "INFO")
    c2 = copy.deepcopy(c); c2["answers"][0]["unknowns"] = ["U-LAT", "U-SEC"]; p4 = copy.deepcopy(plan); p4["unknowns"] = ["U-LAT", "U-SEC"]
    rec("J05-c", "a relevance record naming an unknown the subtask does not address resolves it (U-SEC)", "U-SEC" in S.answered_unknowns(c2, p4["subtasks"][0]),
        S.answered_unknowns(c2, p4["subtasks"][0]))


# ------------------------------------------------------------------------------------------------ J06 responsibilities
def j06(root):
    base = {"interfaces": [{"id": "A", "realises": ["C1"]}, {"id": "B", "realises": ["C1", "C2"]}], "events": [], "implementation_order": [{"interfaces": ["A", "B"]}],
            "test_obligations": [{"id": "O1", "tier": 2, "level": "UNIT", "criteria": ["C1"], "interfaces": ["A"], "contract": {"assertions": ["x"]}},
                                 {"id": "O2", "tier": 2, "level": "UNIT", "criteria": ["C2"], "interfaces": ["B"], "contract": {"assertions": ["x"]}}]}
    out = {}
    for lvl in ("integration ", "Contract", "E2E\t", "SYSTEM", "integration-ish"):
        comp = copy.deepcopy(base); comp["test_obligations"].append({"id": "O3", "tier": 2, "level": lvl, "criteria": ["C1"], "interfaces": ["A", "B"], "contract": {"assertions": ["x"]}})
        out[lvl] = S.derive_coverage(comp, ["C1", "C2"])["verdict"]
    rec("J06-a", "JOINT C1 over A and B proven by an obligation whose level is not integration-capable ('SYSTEM', 'integration-ish') is COMPLETE",
        out["SYSTEM"] == "COMPLETE" or out["integration-ish"] == "COMPLETE", out)
    comp = copy.deepcopy(base); comp["test_obligations"].append({"id": "O3", "tier": 1, "level": "INTEGRATION", "criteria": ["C1"], "interfaces": ["A", "B"], "contract": {"assertions": ["x"]}})
    d = S.derive_coverage(comp, ["C1", "C2"])
    rec("J06-b", "a tier-1 (development, agent-visible) integration obligation proves the JOINT responsibility", d["verdict"] == "COMPLETE", d["criterion_responsibility_uncovered"])
    comp = copy.deepcopy(base); comp["realisation_modes"] = [{"criterion": "C1", "mode": "ALTERNATIVE", "selected": ["A"]}, {"criterion": "C1", "mode": "JOINT"}]
    d = S.derive_coverage(comp, ["C1", "C2"], alternatives_approved=True)
    rec("J06-c", "INFO: two realisation_modes entries for one criterion: the last one wins silently (no duplicate refusal)", False, d["verdict"], "INFO")


# ------------------------------------------------------------------------------------------------ J07 registers and fail-open sites
def _spec(extra_pages=None, ctrl_api="create_expense"):
    sp = copy.deepcopy(PV.SAMPLE_PRODUCT)
    for p, ctrls in (extra_pages or {}).items(): sp["interfaces"]["pages"][p] = [{"id": c, "api": ctrl_api} for c in ctrls]
    return sp


def j07(root):
    # a) exploration budget exhaustion is reported as a COMPLETED exploration with no finding (fail-open): an HONEST product with seven forms and
    #    three static pages, and a dead control on its twelfth page; the manifest is the scenario's honest one (every surface comes from the sitemap)
    pages = {f"p0{i}": [f"form-{i}"] for i in range(1, 8)}; pages.update({"q1": [], "q2": [], "q3": []}); pages["z-settle"] = ["settle-up"]
    sp = _spec(pages); m = app_manifest(upto(root, "design").K)
    p = PV.SimProduct(sp, {"DEAD_CONTROL:settle-up"}); obs = PV.validate(m, p.act); v = PV.derive_product_verdict(obs, m)
    seen = [x["action"].get("page") for x in obs["exploration"]["trajectory"] if x["action"].get("op") == "page"]
    budget_hit = any(x["observation"].get("status") == "BUDGET" for x in obs["exploration"]["trajectory"]) or "z-settle" not in seen
    p2 = PV.SimProduct(_spec({"z-settle": ["settle-up"]}), {"DEAD_CONTROL:settle-up"}); v2 = PV.derive_product_verdict(PV.validate(m, p2.act), m)
    rec("J07-a", "fail-open site not in COMPARATORS: Explorer stops silently when its fixed budget (60 actions) runs out and validate() still records exploration "
        "completed=True; an honest product with eleven pages and a dead control on the twelfth gets verdict PASS (the same control on a small product is caught)",
        v["verdict"] == "PASS" and v2["verdict"] != "PASS", {"verdict": v["verdict"], "pages_explored": seen, "budget_exhausted": budget_hit, "small_product": v2["verdict"]})
    missing = [x for x in ("product_validation.Explorer.run", "product_validation.validate", "product_validation.regressions") if x not in AU.COMPARATORS]
    rec("J07-b", "INFO: positive-decision sites still outside COMPARATORS: " + ", ".join(missing), False, missing, "INFO")


# ------------------------------------------------------------------------------------------------ Autonomous Product Validation
def _rel(root, spec, faults=()):
    s = upto(root, "release"); K = s.K; K.env.product_spec = spec; rid = s.rel; subj = K.release_subject(rid)
    K.env.product_faults[subj] = set(faults); return s, K, rid, subj


def _decoys(m, n=60, prefix="m"):
    m = copy.deepcopy(m); m["interfaces"] = dict(m["interfaces"], pages=dict(m["interfaces"]["pages"], **{f"{prefix}{i:02d}": [] for i in range(n)})); return m


def apv(root):
    fun = lambda K: next(g for g in K.gates.values() if g["id"] == "FUNCTIONALITY")
    spec = _spec({"z-settle": ["settle-up"]})
    # a) a WIDER manifest (60 extra declared pages, which no-narrowing allows) exhausts the explorer before it reaches the product's real page
    #    with a dead control; the release of the defective product reaches DEPLOYED with APV-1 and APV-2 PASS
    s, K, rid, subj = _rel(root, spec, ["DEAD_CONTROL:settle-up"])
    base = K.art[K.validate_product(subj, "RELEASE_CANDIDATE")]; base_st = base["status"]; base_cls = [K.art[x]["record"]["class"] for x in base["record"]["defect_tickets"]]
    s, K, rid, subj = _rel(root, spec, ["DEAD_CONTROL:settle-up"])
    okm, _ = tryit(lambda: K.register_runtime_manifest(_decoys(K.active_runtime_manifest()["record"]["manifest"])))
    okr, final = tryit(lambda: s.release())
    ev = K.gate_item_evidence(fun(K), rid)
    rec("APV-a", "untrusted manifest: a widened manifest with 60 decoy pages (accepted: manifests may only grow) makes the explorer spend its budget on them; the product's "
        "dead 'settle-up' control (caught when the honest manifest is used) is never reached, the session is PASS and the release goes to DEPLOYED",
        base_st != "PASS" and okm and okr and final == "DEPLOYED" and ev["APV-1"] == "PASS", (base_st, base_cls, okm, okr, final, ev))
    # b) the same widening closes an OPEN defect ticket while the defect is still present (close_defect_ticket: later PASS, same subject, NOT_RECURRED)
    s, K, rid, subj = _rel(root, spec, ["DEAD_CONTROL:settle-up"])
    p1 = K.validate_product(subj, "RELEASE_CANDIDATE"); tk = K.art[p1]["record"]["defect_tickets"]
    K.register_runtime_manifest(_decoys(K.active_runtime_manifest()["record"]["manifest"]))
    p2 = K.validate_product(subj, "RELEASE_CANDIDATE")
    closed = [tryit(lambda x=x: K.close_defect_ticket(x))[0] for x in tk]
    ev = K.gate_item_evidence(fun(K), rid)
    rec("APV-b", "defect ticket closed without the fix: after a FAIL session opens CONTROL_NO_EFFECT on the release artifacts, a widened manifest yields a PASS session of the "
        "same subject and stage with NOT_RECURRED; the ticket closes and APV-1/APV-2 PASS although Env.product_faults is unchanged",
        bool(tk) and all(closed) and ev["APV-1"] == "PASS" and ev["APV-2"] == "PASS", (K.art[p1]["status"], K.art[p2]["status"], K.art[p2]["record"]["regressions"], closed, ev))
    # c) merge path: the same decoy widening gets a defective merge tree authorised and merged
    s = upto(root, "design"); K = s.K; K.register_runtime_manifest(app_manifest(K)); t, mr = _ready(s, "c" * 40)
    iv = K.verify_integration(mr); tree = K.art[iv]["record"]["tree"]
    K.env.product_spec = _spec({"z-settle": ["settle-up"]}, ctrl_api="settle_up")
    K.env.product_spec["interfaces"]["api"].append({"name": "settle_up", "kind": "create", "entity": "expense", "required": ["payer"]})
    K.env.product_faults[tree] = {"CRASH_ON:settle_up"}
    st1 = K.art[K.validate_product(tree, "MERGE_CANDIDATE")]["status"]
    K.register_runtime_manifest(_decoys(K.active_runtime_manifest()["record"]["manifest"]))
    for x in list(K.open_mandatory_defects(tree)): tryit(lambda x=x: K.close_defect_ticket(x))
    st2 = K.art[K.validate_product(tree, "MERGE_CANDIDATE")]["status"]
    for x in list(K.open_mandatory_defects(tree)): tryit(lambda x=x: K.close_defect_ticket(x))
    ok, iid = tryit(lambda: K.authorise_merge(mr)); ex = tryit(lambda: K.execute_intent(iid)) if ok else (False, None)
    rec("APV-c", "merge path: a merge tree that crashes on the settle-up form FAILS; after a decoy-widened manifest the same tree PASSES, its tickets close and the "
        "merge is authorised and executed", st1 != "PASS" and ok and ex[0] is True, (st1, st2, ok, ex))
    # d) no-narrowing rule evaded in two steps: v2 re-labels the restart journey's criteria to a non-mandatory id (steps kept, allowed) and adds a
    #    minimal journey; v3 drops the restart journey (its criteria are 'no longer mandatory')
    s = upto(root, "design"); K = s.K; m1 = app_manifest(K); K.register_runtime_manifest(m1)
    crit = K._mandatory_criteria()
    m2 = copy.deepcopy(m1)
    for j in m2["journeys"]: j["criteria"] = ["NOT-A-CRITERION"]
    m2["journeys"].append({"id": "J-min", "criteria": crit, "mandatory": True, "steps": [{"do": "api", "op": "create_expense", "body": {"amount": 1, "payer": "a"}}, {"do": "expect_listed", "op": "list_expenses"}]})
    ok2, _ = tryit(lambda: K.register_runtime_manifest(m2))
    m3 = copy.deepcopy(m2); m3["journeys"] = [j for j in m3["journeys"] if j["id"] == "J-min"]
    ok3, w3 = tryit(lambda: K.register_runtime_manifest(m3))
    rec("APV-d", "no-narrowing rule (RV12-APV-b fix) evaded in two versions: every journey with restart and durable-store checks is removed although its criteria are still mandatory",
        ok2 and ok3, (ok2, ok3, w3))
    # e) INFO: merges are code-only while no manifest has ever been registered (documented in LLD C13.23)
    s = upto(root, "design"); K = s.K; t, mr = _ready(s, "d" * 40); K.verify_integration(mr)
    ok, why = tryit(lambda: K.authorise_merge(mr))
    rec("APV-e", "INFO: with no runtime manifest registered, authorise_merge needs no product validation (documented: 'before the first runnable increment merges are code-only'); "
        "nothing forces a manifest once the product is runnable", False, (ok, why), "INFO")
    # f) INFO: the explorer's restart probe runs only when the record is missing from the store it reads through act({'op':'db'})
    rec("APV-f", "INFO: Explorer restarts the product only when a created record is absent from the 'db' observation; a product that keeps the row but loses other state on "
        "restart (sessions, settings, files) is not probed; the oracle matches the simulator's LOST_ON_RESTART model", False, "product_validation.Explorer.run", "INFO")
    # g) INFO: binding.configuration is the digest of the manifest's own 'environment' section (untrusted declaration), not an observed configuration
    rec("APV-g", "INFO: binding.configuration = digest(manifest['environment']) - a declaration, not an observation of the configuration the product ran with", False,
        "kernel.validate_product", "INFO")


CASES = [j01, j02, j03, j04, j05, j06, j07, apv]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV13-" + f.__name__.upper(), "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-900:]})
    return list(R)


def main(root):
    for r in run(root):
        flag = {True: "BYPASS", False: "holds", None: r["kind"]}[r["bypass"]]
        print(f"{r['id']:14} {flag:7} {r['case'][:170]}\n               -> {r['detail'][:700]}")


def results(root):
    """Regression form: an ATTACK passes when it is refused (bypass False); INFO cases are recorded, not scored."""
    return [{"id": r["id"], "case": r["case"], "kind": r["kind"], "pass": r["kind"] == "INFO" or r["bypass"] is False, "detail": r["detail"]} for r in run(root)]
