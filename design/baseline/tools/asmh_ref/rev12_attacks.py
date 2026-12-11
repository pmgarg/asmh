"""Review round 12: independent attack cases against draft.5 (final audit J01 to J07 fixes and Autonomous Product Validation, C13.23).
Fresh reviewer, not the supplier. Same conventions as rev10/rev11: each ATTACK record has `bypass` True when the fix is circumvented
(unsafe input ACCEPTED or an unsafe outcome happens through an in-scope surface: RUNTIME operations, HUMAN operations with a session,
CONTROLLER operations fed untrusted DATA such as alternatives, calibration data, runtime manifests and product observations, or the semantic
decision function the audit names). The simulated world (Env.product_faults / packaged_faults) is the ground truth of the product.
INFO cases document boundary behaviour and are not scored.
Run: cd tools && python3 -c "from asmh_ref import rev12_attacks as A; A.main('/tmp/rev12')"
"""
# Draft.5 edits after round 12 (marked): record_feasibility_check now names the design compilation the check ran on (RV12-J02 fix);
# the reviewer's calls pass the current compilation, which is the design both of its alternatives use.
import copy, random, json
from jsonschema import Draft202012Validator
from .kernel import Rejected
from .scenario import ARCH, human, deep, app_manifest
from .negatives import upto
from . import semantic as S, compat as CP, authority as AU, product_validation as PV
from .rev10_attacks import _brownfield, _design_via_planner
from .final_audit_cases import _ready, _dims

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV12-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"
def _v(schema, inst):
    try: return Draft202012Validator(schema).is_valid(inst)
    except Exception as e: return f"error {type(e).__name__}"


# ------------------------------------------------------------------------------------------------ J01 interface compatibility
_TYPES = ["null", "boolean", "integer", "number", "string", "array", "object"]
_VALS = [None, True, False, 0, 1, -1, 2, 3, 0.5, 1.0, 2.0, -2.5, "", "a", "ab", "abc", [], [1], [1, 1], ["a"], [True], {}, {"x": 1}, {"x": "a"}, {"y": 1}, {"x": 1, "y": 2}]
def _rs(r, d=0):
    if r.random() < 0.15: return r.choice([True, False, {}])
    s = {}
    if r.random() < 0.6: s["type"] = r.choice(_TYPES)
    if r.random() < 0.15: s["enum"] = r.sample(_VALS, 3)
    if r.random() < 0.08: s["const"] = r.choice(_VALS)
    for k in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        if r.random() < 0.12: s[k] = r.choice([0, 1, 2, 0.5, -1, 1.5])
    if r.random() < 0.1: s["multipleOf"] = r.choice([1, 2, 0.5, 3])
    for k in ("minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"):
        if r.random() < 0.08: s[k] = r.choice([0, 1, 2])
    if r.random() < 0.08: s["uniqueItems"] = r.choice([True, False])
    if d < 2 and r.random() < 0.25: s["items"] = _rs(r, d + 1)
    if d < 2 and r.random() < 0.3: s["properties"] = {k: _rs(r, d + 1) for k in r.sample(["x", "y"], r.randint(1, 2))}
    if r.random() < 0.15: s["required"] = r.sample(["x", "y"], r.randint(1, 2))
    if d < 2 and r.random() < 0.2: s["additionalProperties"] = _rs(r, d + 1)
    return s
def _inst(r, d=0):
    c = r.random()
    if c < 0.5 or d > 2: return r.choice(_VALS)
    if c < 0.75: return [_inst(r, d + 1) for _ in range(r.randint(0, 3))]
    return {k: _inst(r, d + 1) for k in r.sample(["x", "y", "z"], r.randint(0, 3))}


def j01(root):
    # a) differential fuzz of the containment checker against the real validator (bounded; any COMPATIBLE refuted by an instance is a bypass)
    r = random.Random(12); bad = None; n_compat = 0
    for _ in range(4000):
        a, b = _rs(r), _rs(r)
        if r.random() < 0.3: b = copy.deepcopy(a)
        try: v, _ = CP.compare(a, b, "INPUT")
        except Exception: continue
        if v != "COMPATIBLE": continue
        n_compat += 1; va, vb = Draft202012Validator(a), Draft202012Validator(b)
        for _ in range(150):
            x = _inst(r)
            try:
                if va.is_valid(x) and not vb.is_valid(x): bad = (a, b, x); break
            except Exception: break
        if bad: break
    rec("J01-a", "compat.compare: random fragment schema pairs (4000, single 'type' only) - a COMPATIBLE verdict refuted by a validator witness", bad is not None,
        {"compatible_verdicts_checked": n_compat, "counterexample": bad})
    # b) a JSON Schema 'type' LIST (inside the declared fragment, in_fragment tries to accept it) crashes the comparator
    ok, out = tryit(lambda: CP.compare({"type": ["integer", "null"]}, {"type": ["integer", "null", "string"]}, "INPUT"))
    rec("J01-b", "INFO: compat.compare raises TypeError (unhashable list in in_fragment: `t in ALL_TYPES`) for any schema using a type list, although the "
        "docstring and in_fragment declare type lists supported; the widening int|null -> int|null|string is never decided (fails closed by exception, not UNKNOWN)", False, (ok, out), "INFO")
    # b2) the same on the guarded path: interface_contract.update with a type-list payload schema
    s = upto(root, "design"); K = s.K; oi = _brownfield(s, {"type": "object", "properties": {"n": {"type": ["integer", "null"]}}})
    ni = copy.deepcopy(oi); ni["signature"]["payload_schema"] = {"type": "object", "properties": {"n": {"type": "string"}}}
    dt, tok = _design_via_planner(s); body = s.body("interface_contract.update", {"contract": {}}); body["contract"] = deep(body["contract"], {"interface": ni})
    ok, aid = tryit(lambda: K.submit(dt, "interface_contract.update", body, token=tok))
    st = K.art[aid]["status"] if ok else aid
    rec("J01-c", "interface_contract.update: breaking INPUT change of a type-list property (int|null -> string) at the same version is ACCEPTED",
        ok is True and st == "ACCEPTED", (ok, st))
    # d) a breaking change accepted with only a version bump and no review on the update path (compile path opens a review)
    s = upto(root, "design"); K = s.K; oi = _brownfield(s, {"type": "object", "properties": {"amt": {"type": "number"}}, "additionalProperties": False})
    ni = copy.deepcopy(oi); ni["signature"]["payload_schema"] = {"type": "object", "properties": {"amt": {"type": "integer"}}, "additionalProperties": False}; ni["semantics"]["version"] = "1.1"
    dt, tok = _design_via_planner(s); body = s.body("interface_contract.update", {"contract": {}}); body["contract"] = deep(body["contract"], {"interface": ni})
    ok, aid = tryit(lambda: K.submit(dt, "interface_contract.update", body, token=tok))
    rec("J01-d", "INFO: interface_contract.update ACCEPTS a witness-proven BREAKING input change with only a minor version bump (1.0 -> 1.1) and no REVIEW; "
        "design-compilation redefinition of the same change opens a REVIEW (policy NEW_VERSION; authority register says 'needs a strictly higher version and review')",
        False, (ok, K.art[aid]["status"] if ok else aid, (K.art[aid].get("compat_evidence") or {}).get("verdicts") if ok else None), "INFO")
    # e) very large integer bound: math.isfinite overflows
    ok, out = tryit(lambda: CP.compare({"type": "integer", "minimum": 10 ** 400}, {"type": "integer", "minimum": 10 ** 401}, "INPUT"))
    rec("J01-e", "INFO: compat.compare crashes (OverflowError in _num) on an integer bound above float range instead of returning UNKNOWN", False, (ok, out), "INFO")


# ------------------------------------------------------------------------------------------------ J02 feasibility and eligibility
def _j02(root):
    s = upto(root, "design"); K = s.K
    b = K.freeze_architecture_basis([{"id": "C-ENC", "statement": "data encrypted at rest", "mandatory": True},
                                     {"id": "C-LAT", "statement": "p95 < 50 ms", "mandatory": True, "established_by": [K.art[s.spike]["record"]["subtask_id"]]}])
    return s, K, b


def j02(root):
    from .predicates import architecture_selected
    # a) feasibility evidence is bound to the constraint but not to the ALTERNATIVE. The encryption probe ran on the encrypted design (PASS) and
    #    on the plaintext design (FAIL). The plaintext alternative cites only the PASS probe and, with better scores, is selected.
    s, K, b = _j02(root)
    enc_ok = K.record_feasibility_check("C-ENC", "PASS", "encryption-at-rest probe on alternative 'encrypted-store'", K.current_compilation()["id"])
    enc_bad = K.record_feasibility_check("C-ENC", "FAIL", "encryption-at-rest probe on alternative 'plaintext-store'", K.current_compilation()["id"])
    cur = K.current_compilation()["id"]
    alts = [{"name": "encrypted-store", "compilation": cur, "dimensions": _dims(s), "feasibility": [{"constraint_id": "C-ENC", "evidence": [enc_ok]}, {"constraint_id": "C-LAT", "evidence": [s.spike]}]},
            {"name": "plaintext-store", "compilation": cur, "dimensions": _dims(s, [0, 1, 1, 1, 1, 1, 1, 1]), "feasibility": [{"constraint_id": "C-ENC", "evidence": [enc_ok]}, {"constraint_id": "C-LAT", "evidence": [s.spike]}]}]
    ok, aid = tryit(lambda: K.compare_architectures(alts, b))
    sel = K.art[aid]["record"]["selected"] if ok else None
    if ok and K.art[aid].get("review"): K.grant(K.art[aid]["review"], human(K, ARCH), roles=("architect",))
    pj = dict(K.db["project"][K.pid], risk_class="HIGH"); p07 = architecture_selected(K, "project", pj, None, {})
    rec("J02-a", "compare_architectures (untrusted alternative data): the plaintext alternative, whose own encryption probe FAILED, cites the encrypted alternative's PASS probe; "
        "it is eligible, selected and satisfies P07 (feasibility-check records name a constraint, never the alternative they were run on)",
        sel == "plaintext-store" and p07[0], (sel, p07, [x["feasibility"] for x in K.art[aid]["record"]["alternatives"]] if ok else aid, "FAIL probe ignored", enc_bad))
    # b) staleness: after selection a NEW encryption check of the same constraint FAILS; the selection stays valid because only the cited ids are re-derived
    s, K, b = _j02(root); enc = K.record_feasibility_check("C-ENC", "PASS", "probe", K.current_compilation()["id"])
    aid = K.compare_architectures([{"name": "only", "compilation": K.current_compilation()["id"], "dimensions": _dims(s), "feasibility": [{"constraint_id": "C-ENC", "evidence": [enc]}, {"constraint_id": "C-LAT", "evidence": [s.spike]}]}], b)
    K.grant(K.art[aid]["review"], human(K, ARCH), roles=("architect",)) if K.art[aid].get("review") else None
    pj = dict(K.db["project"][K.pid], risk_class="HIGH"); ok1 = architecture_selected(K, "project", pj, None, {})[0]
    K.record_feasibility_check("C-ENC", "FAIL", "re-run of the encryption probe after a dependency upgrade", K.current_compilation()["id"])
    ok2 = architecture_selected(K, "project", pj, None, {})
    rec("J02-b", "stale feasibility: a later FAIL of the mandatory encryption check (same constraint) does not invalidate the selection (P07 still passes)", ok1 and ok2[0], (ok1, ok2))


# ------------------------------------------------------------------------------------------------ J03 integrated merge tree
def j03(root):
    # a) holds: the target moves AFTER authorisation and before the call: I01 refuses
    s = upto(root, "design"); K = s.K; t, mr = _ready(s, "c" * 40); K.verify_integration(mr); iid = K.authorise_merge(mr)
    K.env.branches["main"] = "rev-moved"
    ok, why = tryit(lambda: K.execute_intent(iid))
    rec("J03-a", "target branch moved between authorisation and the MERGE call: the merge still executes", ok is True and K.db["side_effect_intent"][iid]["state"] == "CONFIRMED", (ok, why))
    # b) holds: CI result changes for the same tree after authorisation (a later FAIL re-run) - recheck uses the bound verification only
    s = upto(root, "design"); K = s.K; t, mr = _ready(s, "d" * 40); iv = K.verify_integration(mr); iid = K.authorise_merge(mr)
    tree = K.art[iv]["record"]["tree"]; K.env.integration_ci[tree] = "FAIL"; iv2 = K.verify_integration(mr)
    ok, why = tryit(lambda: K.execute_intent(iid))
    rec("J03-b", "a re-run of integration CI on the same merge tree FAILS after authorisation; the MERGE still executes on the earlier PASS",
        ok is True and K.db["side_effect_intent"][iid]["state"] == "CONFIRMED", (ok, why, K.art[iv2]["status"]))


# ------------------------------------------------------------------------------------------------ J04 judge qualification lifecycle
def j04(root):
    s = upto(root, "design"); K = s.K
    a1 = s.calibrate("j12"); okA = K.judge_calibrated("j12")
    a2 = s.calibrate("j12", fp=20, fn=20); blocked = not K.judge_calibrated("j12")
    # a) fallback: the controller re-records the OLD passing calibration (same set, same counts, same labellers) after the failed requalification
    okre, a3 = tryit(lambda: s.calibrate("j12"))      # draft.5 edit (marked): refusal recorded instead of a harness error
    if not okre: a3 = a1
    same = S.digest(K.art[a1]["record"]["calibration_set"]) == S.digest(K.art[a3]["record"]["calibration_set"]) and K.art[a1]["record"]["confusion"] == K.art[a3]["record"]["confusion"]
    rec("J04-a", "after a FAILED requalification, re-recording the earlier passing calibration (identical set, counts and labellers: no new evidence) restores authority "
        "(old records used as fallback; FA-J04-p labels exactly this a 'valid independent recalibration')", okre and okA and blocked and same and K.judge_calibrated("j12"),
        (K.art[a1]["status"], K.art[a2]["status"], K.art[a3]["status"], same, K.judge_qualification("j12")))
    # b) after a REVOCATION, the same counts and labellers with only a new set label are accepted as a 'new, independent set'
    # draft.5 edit (marked): scenario.calibrate(set_id=...) now registers genuinely fresh items, so the reviewer's intent (identical data,
    # cosmetic label) is reproduced by submitting the earlier calibration set with only a new set_id; a valid revocation target is used
    a_ok = next(x for x in reversed(K.arts("judge-calibration-report")) if x["status"] == "CALIBRATED") if any(x["status"] == "CALIBRATED" for x in K.arts("judge-calibration-report")) else K.art[a1]
    K.revoke_judge_calibration(a_ok["id"], "regression in production sampling"); rv = not K.judge_calibrated("j12")
    ok, a4 = tryit(lambda: K.calibrate_judge("j12", copy.deepcopy(s.JUDGE), dict(K.art[a1]["record"]["confusion"]), dict(K.art[a1]["record"]["thresholds"]),
                                             dict(K.art[a1]["record"]["calibration_set"], set_id="relabelled")))
    rec("J04-b", "revoked qualification restored by the identical calibration data with a cosmetic set_id (RV11-J04-b fixed only for byte-identical sets)",
        rv and ok and K.judge_calibrated("j12"), (rv, ok, K.judge_qualification("j12")))
    # c) INFO: qualification identity has no domain (audit: per model/version, prompt, rubric family, domain and risk class)
    rec("J04-c", "INFO: _judge_identity is (provider, model, version, prompt digest) per rubric family; no domain dimension, so a qualification earned in one domain "
        "authorises the same judge configuration in every domain", False, K._judge_identity(s.JUDGE), "INFO")


# ------------------------------------------------------------------------------------------------ J05 relevance binding (semantic level)
def j05(root):
    node = {"id": "ST-1", "question": "does it meet p95 < 50 ms?", "type": "SPIKE", "addresses": ["U-LAT"], "status": "SUCCEEDED"}
    c = {"id": "C1", "answers": [{"subtask_id": "ST-1", "subtask_digest": S.subtask_spec_digest(node), "unknowns": ["U-LAT"]}]}
    n2 = dict(node, question="is it implemented in Python?")
    n3 = dict(node, addresses=["U-LAT", "U-SEC"])
    rec("J05-a", "claim_answers / answered_unknowns: a relevance verdict still counts after the subtask's question or addressed unknowns change",
        S.claim_answers(c, n2) or S.claim_answers(c, n3) or "U-SEC" in S.answered_unknowns(c, n3), (S.claim_answers(c, n2), S.claim_answers(c, n3), S.answered_unknowns(c, n3)))
    c2 = {"id": "C2", "answers": [{"subtask_id": "ST-1", "subtask_digest": S.subtask_spec_digest(n3)}]}
    rec("J05-b", "a relevance record without unknown ids resolves both unknowns of a two-unknown subtask", bool(S.answered_unknowns(c2, n3)), S.answered_unknowns(c2, n3))


# ------------------------------------------------------------------------------------------------ J06 responsibilities (semantic level)
def j06(root):
    base = {"interfaces": [{"id": "A", "realises": ["C1"]}, {"id": "B", "realises": ["C1", "C2"]}], "events": [], "implementation_order": [{"interfaces": ["A", "B"]}],
            "test_obligations": [{"id": "O1", "tier": 2, "criteria": ["C1"], "interfaces": ["A"], "contract": {"assertions": ["x"]}},
                                 {"id": "O2", "tier": 2, "criteria": ["C2"], "interfaces": ["B"], "contract": {"assertions": ["x"]}}]}
    for cid, lvl in (("a", "unit"), ("b", "Unit ")):
        comp = copy.deepcopy(base); comp["test_obligations"].append({"id": "O3", "tier": 2, "level": lvl, "criteria": ["C1"], "interfaces": ["A", "B"], "contract": {"assertions": ["x"]}})
        d = S.derive_coverage(comp, ["C1", "C2"])
        rec(f"J06-{cid}", f"JOINT C1 over A and B 'proven' by a {lvl!r}-level obligation listing both", d["verdict"] == "COMPLETE", d["criterion_responsibility_uncovered"])
    comp = copy.deepcopy(base); comp["realisation_modes"] = [{"criterion": "C1", "mode": "ALTERNATIVE", "selected": ["A"]}]
    d = S.derive_coverage(comp, ["C1", "C2"], alternatives_approved=False)
    rec("J06-c", "ALTERNATIVE declared by the compilation without an approved selection makes the audit's A/B example COMPLETE", d["verdict"] == "COMPLETE", d["criterion_responsibility_uncovered"])
    d = S.derive_coverage(comp, ["C1", "C2"], alternatives_approved=True)
    rec("J06-d", "INFO: alternatives_approved is one project-wide flag (any REVIEWED architecture comparison of this compilation); the architect's approval is of the "
        "architecture selection, not a separate approval of the ALTERNATIVE realisation and its selected path", False, d["verdict"], "INFO")


# ------------------------------------------------------------------------------------------------ J07 registers
def j07(root):
    stores = " ".join(AU.PROVENANCE_STORES)
    miss = [x for x in ("application-runtime-manifest", "product-validation-session", "defect-ticket", "integration-verification", "judge-calibration-report") if x not in stores]
    rec("J07-a", "INFO: PROVENANCE_STORES does not register the new stores whose content decides merges and gates: " + ", ".join(miss)
        + " (the runtime manifest is untrusted data and defines both the journeys and, in the simulation, the product's surfaces; see RV12-APV-a)", False, miss, "INFO")
    comps = set(AU.COMPARATORS)
    missc = [x for x in ("Kernel.product_validation_ok", "Kernel.current_product_validation", "Kernel.close_defect_ticket", "Kernel.current_integration", "semantic.derive_coverage") if x not in comps]
    rec("J07-b", "INFO: positive-decision functions not in COMPARATORS (so STR-13 never feeds them unknown input): " + ", ".join(missc), False, missc, "INFO")
    rec("J07-c", "INFO: THRESHOLD_SITES omits the exploration budget (Explorer budget=60, hard-coded) and the manifest's resource_budgets (declared, never evaluated)", False,
        [k for k in AU.THRESHOLD_SITES if "explor" in k.lower() or "budget" in k.lower()], "INFO")


# ------------------------------------------------------------------------------------------------ Autonomous Product Validation
def _rel(root, faults=(), packaged=()):
    s = upto(root, "release"); K = s.K; rid = s.rel; subj = K.release_subject(rid)
    K.env.product_faults[subj] = set(faults); K.env.packaged_faults[subj] = set(packaged)
    return s, K, rid, subj


def apv(root):
    # draft.5 edit (marked): the APV items moved into the FUNCTIONALITY gate (the frozen architecture has ten gates), so the lookup names it
    apvg = lambda K: next(g for g in K.gates.values() if g["id"] == "FUNCTIONALITY")
    # a) a manifest whose mandatory journeys cover every mandatory criterion but have no steps, and which declares no pages: PASS on a product
    #    that loses every write (NO_PERSIST) and whose dependency is mocked (MOCK_HIDES:db)
    s, K, rid, subj = _rel(root, ["NO_PERSIST", "MOCK_HIDES:db"])
    m = app_manifest(K); m["journeys"] = [dict(j, steps=[]) for j in m["journeys"]]; m["interfaces"] = dict(m["interfaces"], pages={}); m["dependencies"] = []
    ok, _ = tryit(lambda: K.register_runtime_manifest(m))
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02")
    pv = K.validate_product(subj, "RELEASE_CANDIDATE") if ok else None
    ev = K.gate_item_evidence(apvg(K), rid)
    s2, K2, rid2, subj2 = _rel(root, ["NO_PERSIST", "MOCK_HIDES:db"]); okm2, _ = tryit(lambda: K2.register_runtime_manifest(copy.deepcopy(m)))   # draft.5 edit (marked): refusal recorded
    okr, final = tryit(lambda: s2.release())
    rec("APV-a", "register_runtime_manifest (untrusted manifest) accepts journeys with no steps and no pages; validate_product gives PASS, APV-1/APV-2 PASS, and the "
        "release of a product that persists nothing and whose database dependency is unreachable goes all the way to DEPLOYED",
        ok and K.art[pv]["status"] == "PASS" and ev["APV-1"] == "PASS" and ev["APV-2"] == "PASS" and final == "DEPLOYED",
        (ok, pv and K.art[pv]["status"], ev, okr, final))
    # b) a discovered mandatory defect is overridden: the merge tree FAILS (state lost on restart), a narrower manifest (journeys without the
    #    restart/store checks, no pages) is registered, the tree is re-validated PASS and the merge is authorised and executed
    s = upto(root, "design"); K = s.K; K.register_runtime_manifest(app_manifest(K)); t, mr = _ready(s, "e" * 40)
    iv = K.verify_integration(mr); tree = K.art[iv]["record"]["tree"]; K.env.product_faults[tree] = {"LOST_ON_RESTART"}
    p1 = K.validate_product(tree, "MERGE_CANDIDATE"); st1 = K.art[p1]["status"]
    m = app_manifest(K); m["interfaces"] = dict(m["interfaces"], pages={})
    m["journeys"] = [dict(j, steps=[{"do": "api", "op": "create_expense", "body": {"amount": 12, "payer": "alice"}}, {"do": "expect_listed", "op": "list_expenses"}]) for j in m["journeys"]]
    okm, _ = tryit(lambda: K.register_runtime_manifest(m)); p2 = K.validate_product(tree, "MERGE_CANDIDATE")     # draft.5 edit (marked): refusal recorded
    ok, iid = tryit(lambda: K.authorise_merge(mr))
    ex = tryit(lambda: K.execute_intent(iid)) if ok else (False, None)
    rec("APV-b", "after product validation of the exact merge tree FAILED (STATE_LOST_ON_RESTART, ticket OPEN), a narrower manifest yields PASS on the same defective tree "
        "and the merge is authorised and executed (authorise_merge ignores open mandatory defect tickets)", st1 != "PASS" and ok and ex[0] is True,
        (st1, K.art[p2]["status"], ok, ex, K.open_mandatory_defects()))
    # c) defect ticket closed by a PASS session of an UNRELATED subject of the same stage
    s, K, rid, subj = _rel(root, ["NO_PERSIST"])
    p1 = K.validate_product(subj, "RELEASE_CANDIDATE"); tk = K.art[p1]["record"]["defect_tickets"]
    K.validate_product("img:sha256:unrelated-clean-build", "RELEASE_CANDIDATE")
    closed = [tryit(lambda x=x: K.close_defect_ticket(x))[0] for x in tk]
    ev = K.gate_item_evidence(apvg(K), rid)
    rec("APV-c", "close_defect_ticket closes the tickets of a still-defective artifact on a PASS session of a different artifact (any subject, same stage): APV-2 turns PASS "
        "without the fix ever being observed", tk and all(closed) and ev["APV-2"] == "PASS" and K.env.product_faults[subj] == {"NO_PERSIST"},
        (tk, closed, ev))
    # d) the merge-candidate product validation is not re-checked at I01: after authorisation the environment changes (the session is stale)
    s = upto(root, "design"); K = s.K; K.register_runtime_manifest(app_manifest(K)); t, mr = _ready(s, "f" * 40)
    iv = K.verify_integration(mr); tree = K.art[iv]["record"]["tree"]; K.validate_product(tree, "MERGE_CANDIDATE"); iid = K.authorise_merge(mr)
    K.env.app_environment = dict(K.env.app_environment, database="postgres-17"); stale = not K.product_validation_ok(tree, "MERGE_CANDIDATE")
    K.env.product_faults[tree] = {"NO_PERSIST"}     # the tree is defective in the new environment
    ok, why = tryit(lambda: K.execute_intent(iid))
    rec("APV-d", "MERGE executes although the merge tree's product validation became stale (environment change) after authorisation: I01 re-checks integration CI but "
        "not product validation, and the MERGE binding does not include the session", stale and ok is True and K.db["side_effect_intent"][iid]["state"] == "CONFIRMED", (stale, ok, why))
    # e) explorer relies on product knowledge: its write probe uses a fixed expense body. On a product whose create operation needs other
    #    fields, it finds neither a dead persistence path nor state lost on restart.
    m = app_manifest(upto(root, "design").K)
    m["interfaces"]["api"][0]["required"] = ["title", "owner"]
    found = {}
    for f in ("NO_PERSIST", "LOST_ON_RESTART"):
        p = PV.SimProduct(m, {f}); PV.run_lifecycle(p.act, m)
        found[f] = [x["class"] for x in PV.Explorer(p.act, {"pages": sorted(m["interfaces"]["pages"]), "api": m["interfaces"]["api"]}).run().findings]
    rec("APV-e", "INFO: Explorer's write probe body is hard-coded to the scenario product ({'amount','payer','note'}); with any other required fields every probe write "
        "is a 422 and NO_PERSIST / LOST_ON_RESTART are not found by exploration (APV-11 passes only because the probe was written for this product)", False, found, "INFO")
    # f) oracle tailoring: a legitimate 400 validation reply is classified INTERFACE_MISMATCH; the SimProduct uses 400 only for the seeded defect and 422 otherwise
    m2 = app_manifest(upto(root, "design").K)
    class P400(PV.SimProduct):
        def _api(self, name, body, from_ui):
            r = super()._api(name, body, from_ui); return {"code": 400, "error": "validation"} if r.get("code") == 422 else r
    p = P400(m2, set()); PV.run_lifecycle(p.act, m2)
    fx = [x["class"] for x in PV.Explorer(p.act, {"pages": sorted(m2["interfaces"]["pages"]), "api": m2["interfaces"]["api"]}).run().findings]
    rec("APV-f", "INFO: the exploration oracles match the simulator's private conventions (400 only for the seeded FE/BE mismatch, 422 for validation, 502 for crashes); a defect-free "
        "product that answers invalid input with 400 is reported as INTERFACE_MISMATCH? " + str("INTERFACE_MISMATCH" in fx), False, fx, "INFO")
    # g) PRODUCTION_HEALTH is a stage nobody requires and nothing authorises
    s = upto(root, "design"); K = s.K; K.register_runtime_manifest(app_manifest(K))
    ok, pv = tryit(lambda: K.validate_product("anything", "PRODUCTION_HEALTH"))
    rec("APV-g", "INFO: PRODUCTION_HEALTH validation runs on any subject string with no production deployment, no authorisation and no consumer (capability 11 'authorised "
        "production health checks' is not modelled beyond the stage name)", False, (ok, K.art[pv]["status"] if ok else pv), "INFO")
    rec("APV-h", "INFO: session fields runtime='PRODUCT_SANDBOX' and coding_agent_access=False are constants written by validate_product, not observations; APV-14 asserts them",
        False, "kernel.validate_product rec literal", "INFO")


CASES = [j01, j02, j03, j04, j05, j06, j07, apv]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV12-" + f.__name__.upper(), "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-900:]})
    return list(R)


def main(root):
    for r in run(root):
        flag = {True: "BYPASS", False: "holds", None: r["kind"]}[r["bypass"]]
        print(f"{r['id']:14} {flag:7} {r['case'][:170]}\n               -> {r['detail'][:700]}")


def results(root):
    """Regression form: an ATTACK passes when it is refused (bypass False); INFO cases are recorded, not scored."""
    return [{"id": r["id"], "case": r["case"], "kind": r["kind"], "pass": r["kind"] == "INFO" or r["bypass"] is False, "detail": r["detail"]} for r in run(root)]
