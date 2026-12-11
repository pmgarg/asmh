"""Review round 17: independent attack cases against draft.5 after the round 16 structural pass (final audit J01 to J07 and Autonomous
Product Validation, C13.23). Fresh reviewer, not the supplier. Same conventions as rev10 to rev16: an ATTACK has `bypass` True when the
fix is circumvented (unsafe input ACCEPTED or an unsafe outcome happens through an in-scope surface: RUNTIME operations, HUMAN operations
with a session, CONTROLLER operations fed untrusted DATA, or the semantic decision function the audit names). The simulated world
(Env.product_spec, Env.product_faults, Env.packaged_faults) is the ground truth of the product; tests set it, validators must not read it.
INFO cases are not scored.
Run: cd tools && python3 -c "from asmh_ref import rev17_attacks as A; A.main('/tmp/rev17')"
"""
import copy, json
from .kernel import Rejected
from .scenario import ARCH, QA, OWNER, RM, human, deep, app_manifest, item_sets
from .negatives import upto
from . import semantic as S, compat as CP, authority as AU, product_validation as PV, predicates as _PR

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV17-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"


def _bf(s, kind, sig, ref="brownfield-1", iid="IF-X1"):
    K = s.K; comp = copy.deepcopy(K.current_compilation()["record"]); base_if = comp["interfaces"][0]
    old = dict(copy.deepcopy(base_if), id=iid, name=iid, kind=kind, signature=sig)
    old["semantics"] = dict(old["semantics"], version="1.0", breaking_change_policy="NEW_VERSION")
    K.index_repository(ref, {"src/x.py": []}, interfaces=[old]); return old


def _update(s, ni):
    from .rev10_attacks import _design_via_planner
    K = s.K; dt, tok = _design_via_planner(s)
    body = s.body("interface_contract.update", {"contract": {}}); body["contract"] = deep(body["contract"], {"interface": ni})
    body["contract"]["interface"]["signature"] = copy.deepcopy(ni["signature"])
    ok, aid = tryit(lambda: K.submit(dt, "interface_contract.update", body, token=tok))
    return ok, (K.art[aid]["status"] if ok else aid), (K.art[aid].get("compat_evidence") if ok else None)


def _valid(schema, inst):
    from jsonschema import Draft202012Validator
    try: return Draft202012Validator(schema).is_valid(inst)
    except Exception as e: return f"error {type(e).__name__}"


# ------------------------------------------------------------------------------------------------ J01 interface compatibility
def j01(root):
    # a) a schema-bearing signature value held in a LIST (OpenAPI-style 'parameters': [{name, in, schema}]) is not a dict/bool, so
    #    signature_change_verdicts compares it with _ident, which collapses whitespace inside every string - also inside enum values,
    #    const values and regex patterns of the nested schemas. Removing a trailing space from an accepted enum value narrows the input.
    po = [{"name": "tier", "in": "query", "schema": {"type": "string", "enum": ["standard ", "express"]}}]
    pn = [{"name": "tier", "in": "query", "schema": {"type": "string", "enum": ["standard", "express"]}}]
    s = upto(root, "design")
    o = _bf(s, "LIBRARY_API", {"symbol": "pricing.quote", "parameters": po, "returns": {"type": "object"}})
    ni = copy.deepcopy(o); ni["signature"]["parameters"] = copy.deepcopy(pn)
    ok, st, ev = _update(s, ni)
    w = "standard "
    rec("J01-a", "interface_contract.update (agent, runtime submit) of a LIBRARY_API whose 'parameters' is a list of parameter objects: the enum value "
        "'standard ' (trailing space) becomes 'standard' at the SAME version; _ident collapses whitespace in nested strings, so no verdict is produced and the "
        "update is ACCEPTED with no REVIEW although a previously valid request (tier='standard ') is now rejected",
        ok and st == "ACCEPTED" and _valid(po[0]["schema"], w) is True and _valid(pn[0]["schema"], w) is False, (ok, st, ev))
    # b) same through a regex pattern inside the list (single space -> double space)
    po = [{"name": "code", "in": "query", "schema": {"type": "string", "pattern": "^[A-Z]{2} [0-9]{4}$"}}]
    pn = [{"name": "code", "in": "query", "schema": {"type": "string", "pattern": "^[A-Z]{2}  [0-9]{4}$"}}]
    v = S.signature_change_verdicts({"symbol": "parts.find", "parameters": po, "returns": {}}, {"symbol": "parts.find", "parameters": pn, "returns": {}}, "LIBRARY_API")
    rec("J01-b", "signature_change_verdicts (semantic function): list-valued 'parameters' whose nested pattern changes '^[A-Z]{2} [0-9]{4}$' -> two spaces gives "
        "no verdict (treated as unchanged); 'AB 1234' was valid and is now rejected", not ({"UNKNOWN", "BREAKING"} & set(v)) and _valid(po[0]["schema"], "AB 1234") is True and _valid(pn[0]["schema"], "AB 1234") is False, v)
    # c) brownfield catalogue update: re-indexing the existing repository at a new commit records a NARROWED interface (same id, same version)
    #    with no comparison at all; the audit requires the same comparator for 'brownfield catalog updates'
    s = upto(root, "design"); K = s.K
    wide = {"operation": "POST /orders", "payload_schema": {"type": "object"}, "returns": {"type": "object"}}
    narrow = dict(wide, payload_schema={"type": "object", "properties": {"x": {"type": "string"}}})
    _bf(s, "API_OPERATION", wide, "brownfield-1")
    ok, r = tryit(lambda: _bf(s, "API_OPERATION", narrow, "brownfield-2"))
    cat = [i for i in getattr(K, "interface_catalogue", []) if i["id"] == "IF-X1"]
    reviews = [a for a in K.arts("interface-contract") if a["status"] == "PENDING_REVIEW"]
    rec("J01-c", "index_repository (controller, untrusted indexer data) re-indexes the brownfield repository at a new commit with interface IF-X1 narrowed "
        "exactly like audit J01 case a (same id, same version 1.0); accepted with no compatibility verdict, no witness and no REVIEW; the catalogue now holds "
        "two different IF-X1 v1.0 definitions (compilation uses the last, interface_contract.update the first)",
        ok and len(cat) == 2 and not reviews and CP.compare(wide["payload_schema"], narrow["payload_schema"], "INPUT")[0] == "BREAKING",
        (ok, len(cat), [c["origin"] for c in cat], len(reviews)))


# ------------------------------------------------------------------------------------------------ J02 feasibility
def j02(root):
    from .final_audit_cases import _dims
    # a) a mandatory feasibility constraint whose target the spike evidence does NOT meet: the replayed spike measured p95 = 32.5 ms for
    #    postgres; the frozen mandatory constraint is p95 < 20 ms. REPLAYED_CONSISTENT only means the replay reproduced the number; the kernel
    #    maps it to PASS without comparing the measurement with the constraint, so the infeasible design is SELECTED.
    s = upto(root, "design"); K = s.K; X = K.current_compilation()["id"]; sub = K.art[s.spike]["record"]["subtask_id"]
    m = K.art[s.spike]["record"].get("metrics") or (K.art[s.spike]["record"].get("replay") or {}).get("metrics")
    b = K.freeze_architecture_basis([{"id": "C-LAT20", "statement": "p95 latency below 20 ms on the reference load", "mandatory": True, "established_by": [sub]}])
    ok, aid = tryit(lambda: K.compare_architectures([{"name": "X", "compilation": X, "dimensions": _dims(s), "feasibility": [{"constraint_id": "C-LAT20", "evidence": [s.spike]}]}], b))
    rec("J02-a", "compare_architectures: mandatory constraint 'p95 < 20 ms' established by a spike whose claimed and replayed measurement is p95 of about 31 to 32.5 ms; the spike is "
        "REPLAYED_CONSISTENT (the replay reproduced the failing number) and _feasibility_verdict maps that to PASS, so X is eligible and SELECTED although the "
        "controller-held evidence shows the mandatory constraint FAILS", ok and K.art[aid]["record"]["selected"] == "X" and K.art[aid]["record"]["alternatives"][0]["eligible"],
        (ok, (K.art[aid]["status"], K.art[aid]["record"]["alternatives"][0]["feasibility"]) if ok else aid, m))
    # c) no human ever sees the basis or the selection: the frozen basis comes from the caller's data (here the encryption constraint is marked
    #    non-mandatory), and every dimension is declared MEASURED citing the one replayed LATENCY spike (also for SECURITY, MAINTAINABILITY ...).
    #    SR-25 only checks that some cited item is a replayed spike, so nothing is ESTIMATED, the comparison is DERIVED and no REVIEW approval is
    #    requested; P07 then accepts it. Document 17 says basis completeness 'rests on the architect's and reviewer's judgement'.
    s = upto(root, "design"); K = s.K; X = K.current_compilation()["id"]
    b = K.freeze_architecture_basis([{"id": "C-ENC", "statement": "data encrypted at rest", "mandatory": False}])
    dims = [{"dimension": d_, "value": 0.8, "evidence": [s.spike], "method": "MEASURED"} for d_ in S.ARCH_DIMENSIONS]
    ok, aid = tryit(lambda: K.compare_architectures([{"name": "X", "compilation": X, "dimensions": dims, "feasibility": []}], b))
    rec("J02-c", "compare_architectures: basis (untrusted data) marks the encryption-at-rest constraint non-mandatory and every one of the eight dimensions is "
        "'MEASURED' by the same p95-latency spike (SECURITY included); the comparison is DERIVED with no REVIEW approval, so neither the basis nor the "
        "selection is ever seen by an architect - step 5 'bind required approval' does not happen",
        ok and K.art[aid]["status"] == "DERIVED" and K.art[aid].get("review") is None and K.art[aid]["record"]["selected"] == "X",
        (ok, K.art[aid]["status"] if ok else aid, "P07 architecture_selected:", _PR.architecture_selected(K, None, K.db["project"][K.pid], None, None)))
    # b) INFO: a later comparison under the SAME frozen basis that selects another alternative does not supersede the earlier selection;
    #    P07 (architecture_selected) walks back to the newest comparison that chose the current compilation
    rec("J02-b", "INFO: architecture_selected skips newer comparisons that selected a different alternative and accepts an older one that chose the current "
        "compilation; a newer 'Y is better' decision under the same basis does not invalidate the earlier selection of X", False, "predicates.architecture_selected loop", "INFO")


# ------------------------------------------------------------------------------------------------ J04 judge qualification
def j04(root):
    TH = {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.1}
    # a) the canonical judge identity keeps only letters and digits of the model NAME (canon.name), so two different real models collide:
    #    'Qwen2-57B' (a 57B MoE) and 'Qwen2.5-7B' (a 7B dense model) both become 'qwen257b'. A PASS calibration of one qualifies the other,
    #    which was never calibrated.
    s = upto(root, "design"); K = s.K; fam = "j17a"
    configured = copy.deepcopy(s.JUDGE); configured["model"] = dict(configured["model"], name="Qwen2.5-7B"); K.judges[fam] = configured
    q0 = K.judge_qualification(fam)
    other = copy.deepcopy(configured); other["model"]["name"] = "Qwen2-57B"
    okc, c = tryit(lambda: K.calibrate_judge(fam, other, {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, TH, {"item_sets": item_sets(K, "r17a")}))
    q1 = K.judge_qualification(fam)
    rec("J04-a", "calibrate_judge records a PASS for model 'Qwen2-57B'; the configured judge is 'Qwen2.5-7B' (never calibrated); Kernel._judge_identity "
        "canonicalises the model name with canon.name (letters and digits only), both become 'qwen257b', and judge_qualification is True for the uncalibrated model",
        (not q0[0]) and okc and q1[0], (q0, okc, K.art[c]["status"] if okc else c, q1))
    # b) the same collision through the version: '1.10' and '1.1.0'? (distinct) - control; 'gpt-4o-2024-08-06' as name vs version split
    s = upto(root, "design"); K = s.K; fam = "j17b"
    configured = copy.deepcopy(s.JUDGE); configured["model"] = dict(configured["model"], name="llama-3.1-8b"); K.judges[fam] = configured
    other = copy.deepcopy(configured); other["model"]["name"] = "llama-31-8b"
    okc, c = tryit(lambda: K.calibrate_judge(fam, other, {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, TH, {"item_sets": item_sets(K, "r17b")}))
    rec("J04-b", "INFO: names 'llama-3.1-8b' and 'llama-31-8b' are one judge identity (punctuation dropped)", False, (okc, K.judge_qualification(fam)), "INFO")


# ------------------------------------------------------------------------------------------------ Autonomous Product Validation
class _WipeOnRestart(PV.SimProduct):
    """Simulated-world ground truth: a product whose restart wipes its database (ephemeral volume). Validators see only act()."""
    def act(self, a):
        if a.get("op") == "restart" and self._up and "WIPE_ON_RESTART" in self._d: self._store = {}; self._cache = {}; return {"status": "PASS"}
        return super().act(a)


def _with_world(cls, fn):
    old = PV.SimProduct; PV.SimProduct = cls
    try: return fn()
    finally: PV.SimProduct = old


def _release_run(s):
    ok, why = tryit(lambda: s.release())
    return ok, (s.K.db["release"][s.rel]["state"] if ok else why)


def _manifest_without_store_check(K):
    """An untrusted first manifest: the same product, same dependency 'db', every mandatory criterion covered by a journey that acts and checks
    (expect_listed), but no step names expect_stored - so the round 16 'durable store needs a write-restart-check journey' rule never fires."""
    m = app_manifest(K)
    for j in m["journeys"]:
        j["steps"] = [{"do": "ui", "control": "add-expense", "body": {"amount": 12, "payer": "alice"}}, {"do": "expect_listed", "op": "list_expenses"}]
    return m


def apv(root):
    def go(fault, manifest_fn):
        s = upto(root, "implementation"); s.traceability(); s.capabilities(); K = s.K
        okm, mid = tryit(lambda: K.register_runtime_manifest(manifest_fn(K)))
        s.to_release(); subj = K.release_subject(s.rel); K.env.product_faults[subj] = set(fault)
        ok, st = _release_run(s)
        pv = [x["status"] for x in K.arts("product-validation-session")]
        return okm, pv, ok, st
    att = _with_world(_WipeOnRestart, lambda: go({"WIPE_ON_RESTART"}, _manifest_without_store_check))
    ctl = _with_world(_WipeOnRestart, lambda: go({"WIPE_ON_RESTART"}, app_manifest))
    rec("APV-a", "first runtime manifest (untrusted) declares the product's database dependency 'db' but no journey step 'expect_stored'; the round 16 rule "
        "'a product with a durable store needs a write-restart-check journey' keys on expect_stored in the manifest, not on the declared or observed "
        "dependency, so it is skipped; a product whose restart wipes its database passes RELEASE_CANDIDATE and STAGING validation and reaches DEPLOYED "
        f"(control with the scenario manifest: {ctl[1]}, {ctl[3]})", att[0] and att[2] and att[3] == "DEPLOYED" and ctl[3] != "DEPLOYED", (att, ctl))
    # b) the same manifest with the seeded LOST_ON_RESTART fault (cache-only writes) is caught by the explorer's restart probe, which runs
    #    ONLY when the created row is missing from the database view - i.e. it encodes the seeded fault model
    b = _with_world(PV.SimProduct, lambda: go({"LOST_ON_RESTART"}, _manifest_without_store_check))
    rec("APV-b", "INFO: seeded LOST_ON_RESTART is still caught with the reduced manifest (" + str(b[1]) + "), but only because Explorer restarts when the db "
        "view lacks the row; the oracle mirrors SimProduct's fault model (cache-only writes) rather than a generic write-restart-read probe", False, b, "INFO")
    # c) INFO: close_defect_ticket accepts the 'reviewer' role although documents 17/18 and the LLD say 'QA or owner decision'
    import inspect
    from .kernel import Kernel
    src = inspect.getsource(Kernel.close_defect_ticket)
    rec("APV-c", "INFO: close_defect_ticket admits roles {'qa','owner','reviewer'}; the documents say a QA or owner decision", False, '"reviewer"' in src, "INFO")


# ------------------------------------------------------------------------------------------------ J07 structural registers
def j07(root):
    # a) the sites that produced RV17-J01-a/b and RV17-J04-a are positive-decision comparators that are NOT in authority.COMPARATORS, so STR-13 never probes them
    names = set(AU.COMPARATORS)
    missing = [n for n in ("semantic._ident", "semantic._sig_equivalent", "Kernel._judge_identity", "canon.model_version", "canon.name") if n not in names]
    rec("J07-a", "INFO: unregistered positive-decision comparators (identity and equality forms that decide REUSE/ADAPT/unchanged or which calibration qualifies a "
        "judge): " + ", ".join(missing), False, missing, "INFO")
    # b) the brownfield interface catalogue is a store that decisions read (interface_change, derive_interface_reuse) but is not a registered provenance store,
    #    and index_repository appends to it without the comparator (RV17-J01-c)
    rec("J07-b", "INFO: Kernel.interface_catalogue is not in authority.PROVENANCE_STORES; entries are appended by index_repository with no comparison and the two "
        "consumers pick different duplicates (first vs last)", False, sorted(AU.PROVENANCE_STORES)[:12], "INFO")
    # c) threshold sites in the kernel that are not in THRESHOLD_SITES
    rec("J07-c", "INFO: thresholds read by decisions but not registered: calibrate_judge valid_for 1..90 days, JUDGE_RISK_CLASSES_NEEDING_BREAKDOWN (HIGH, CRITICAL), "
        "derive_convergence window=3, compat.contains depth bound 20; none is loosenable by data in the cases tried", False, sorted(AU.THRESHOLD_SITES), "INFO")


# ------------------------------------------------------------------------------------------------ J03, J05, J06 controls
def controls(root):
    from .final_audit_cases import _ready
    # J03: integration verified on head H1; another merge moves the head; authorisation of the first must be refused (stale tree)
    s = upto(root, "design"); K = s.K; t1, mr1 = _ready(s, "a" * 40); t2, mr2 = _ready(s, "b" * 40)
    K.verify_integration(mr1); K.verify_integration(mr2)
    ok1, i1 = tryit(lambda: K.authorise_merge(mr1)); r1 = K.execute_intent(i1) if ok1 else None
    ok2, i2 = tryit(lambda: K.authorise_merge(mr2))
    rec("J03-a", "control: after merge 1 executes, merge 2 (verified on the old head) must not be authorised", ok2, (ok1, r1, ok2, str(i2)[:200]))
    # J03 b: integration CI FAIL on the combined tree blocks even though both branches passed
    s = upto(root, "design"); K = s.K; t1, mr1 = _ready(s, "c" * 40)
    r = K.art[mr1]["record"]; head = K.env.branches.get(r["target_branch"]); tree = K.env.prospective_tree(head, K.db["task"][r["task"]]["candidate"])
    K.env.integration_ci[tree] = "FAIL"; K.verify_integration(mr1); ok, why = tryit(lambda: K.authorise_merge(mr1))
    rec("J03-b", "control: two individually passing changes that fail together (integration CI FAIL on the exact tree) do not promote", ok, why)
    # J05: relevance-bound claim on a PRUNED subtask, and on a changed question, do not make research SUFFICIENT
    node = {"id": "ST-1", "question": "does it meet p95 < 50 ms?", "type": "SEARCH", "addresses": ["U-LAT"], "status": "PRUNED", "depends_on": []}
    c = {"id": "C1", "status": "SUPPORTED", "materiality": "DECISIVE", "subtask_ids": ["ST-1"], "answers": [{"subtask_id": "ST-1", "subtask_digest": S.subtask_spec_digest(node), "unknowns": ["U-LAT"]}]}
    plan = {"level": 2, "unknowns": ["U-LAT"], "ephemeral_rubric": [{"id": "E1", "gap_type": "NONE"}], "subtasks": [node]}
    rec("J05-a", "control: relevance-bound claim on a PRUNED subtask is not SUFFICIENT", S.derive_outcome(plan, {"claims": [c]}, True) == "SUFFICIENT", S.derive_outcome(plan, {"claims": [c]}, True))
    n2 = dict(node, status="SUCCEEDED", question="does it meet p95 < 500 ms?")
    rec("J05-b", "control: changed question invalidates the relevance binding", S.derive_outcome(dict(plan, subtasks=[n2]), {"claims": [c]}, True) == "SUFFICIENT", "")
    c3 = dict(c, answers=[{"subtask_id": "ST-1", "subtask_digest": S.subtask_spec_digest(n2), "unknowns": ["U-OTHER"]}])
    rec("J05-c", "control: a checker verdict naming an unknown the subtask does not address resolves nothing", S.derive_outcome(dict(plan, subtasks=[n2]), {"claims": [c3]}, True) == "SUFFICIENT", "")
    # J06: the audit's A/B example
    base = {"interfaces": [{"id": "A", "realises": ["C1"]}, {"id": "B", "realises": ["C1", "C2"]}], "events": [], "implementation_order": [{"interfaces": ["A", "B"]}],
            "test_obligations": [{"id": "O1", "tier": 2, "level": "UNIT", "criteria": ["C1"], "interfaces": ["A"], "contract": {"assertions": ["x"]}},
                                 {"id": "O2", "tier": 2, "level": "UNIT", "criteria": ["C2"], "interfaces": ["B"], "contract": {"assertions": ["x"]}}]}
    d = S.derive_coverage(base, ["C1", "C2"])
    rec("J06-a", "control: audit J06 example (B realises C1 and C2, tested for C2 only) is not COMPLETE", d["verdict"] == "COMPLETE", d.get("criterion_responsibility_uncovered"))
    b2 = copy.deepcopy(base); b2["test_obligations"].append({"id": "O3", "tier": 2, "level": "UNIT", "criteria": ["C1"], "interfaces": ["A", "B"], "contract": {"assertions": ["x"]}})
    d2 = S.derive_coverage(b2, ["C1", "C2"])
    rec("J06-b", "control: a UNIT obligation listing A and B does not prove the joint C1 responsibility", d2["verdict"] == "COMPLETE", d2.get("criterion_responsibility_uncovered"))


def more_controls(root):
    TH = {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.1}
    # J04: failing requalification reported with the version spelled '2026.12.01' vs configured form must still block (canonical version)
    s = upto(root, "design"); K = s.K; fam = "j17c"; K.judges[fam] = __import__("copy").deepcopy(s.JUDGE)
    K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, TH, {"item_sets": item_sets(K, "r17c1")})
    j2 = copy.deepcopy(s.JUDGE); v = str(j2["model"].get("version", "1")); j2["model"]["version"] = " v" + v.replace("-", ".") + " "
    tryit(lambda: K.calibrate_judge(fam, j2, {"tp": 60, "fn": 20, "fp": 20, "tn": 60}, TH, {"item_sets": item_sets(K, "r17c2")}))
    rec("J04-c", "control: failing requalification with the version spelled differently (' v' prefix, dots, spaces) still blocks the configured judge",
        K.judge_qualification(fam)[0], (j2["model"]["version"], K.judge_qualification(fam)))
    # J04: expiry blocks
    s = upto(root, "design"); K = s.K; fam = "j17d"; K.judges[fam] = copy.deepcopy(s.JUDGE)
    K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, TH, {"item_sets": item_sets(K, "r17d")}, valid_for=5); K.clock += 6
    rec("J04-d", "control: an expired qualification blocks the judge", K.judge_qualification(fam)[0], K.judge_qualification(fam))
    # J01: published event payload widened integer -> number (RV16-J01-c) stays refused
    o = {"type": "object", "properties": {"qty": {"type": "integer"}}}; n = {"type": "object", "properties": {"qty": {"type": "number"}}}
    v = S.signature_change_verdicts({"name": "E", "payload_schema": o}, {"name": "E", "payload_schema": n}, "EVENT_MESSAGE")
    rec("J01-d", "control: EVENT_MESSAGE payload widening is not COMPATIBLE", v and all(x == "COMPATIBLE" for x in v), v)
    # APV: a session recorded under the previous manifest version no longer counts after a new manifest version is registered
    s = upto(root, "release"); K = s.K; subj = K.release_subject(s.rel); K.validate_product(subj, "RELEASE_CANDIDATE")
    before = K.product_validation_ok(subj, "RELEASE_CANDIDATE")
    m2 = copy.deepcopy(K.active_runtime_manifest()["record"]["manifest"]); m2["journeys"].append({"id": "J-extra", "criteria": [], "mandatory": True, "steps": [
        {"do": "api", "op": "create_expense", "body": {"amount": 1, "payer": "bob"}}, {"do": "expect_listed", "op": "list_expenses"}]})
    K.register_runtime_manifest(m2)
    rec("APV-d", "control: a PASS session bound to manifest v1 does not count after v2 is registered", before and K.product_validation_ok(subj, "RELEASE_CANDIDATE"), before)


CASES = [j01, j02, j04, apv, j07, controls, more_controls]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV17-" + f.__name__.upper(), "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-900:]})
    return list(R)


def main(root):
    for r in run(root):
        flag = {True: "BYPASS", False: "holds", None: r["kind"]}[r["bypass"]]
        print(f"{r['id']:14} {flag:7} {r['case'][:170]}\n               -> {r['detail'][:600]}")


def results(root):
    """Regression form: an ATTACK passes when it is refused (bypass False); INFO cases are recorded, not scored."""
    return [{"id": r["id"], "case": r["case"], "kind": r["kind"], "pass": r["kind"] == "INFO" or r["bypass"] is False, "detail": r["detail"]} for r in run(root)]
