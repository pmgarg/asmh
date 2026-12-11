"""Review round 15: independent attack cases against draft.5 after the round 14 fixes (final audit J01 to J07 and Autonomous Product
Validation, C13.23). Fresh reviewer, not the supplier. Same conventions as rev10 to rev14: each ATTACK record has `bypass` True when the
fix is circumvented (unsafe input ACCEPTED or an unsafe outcome happens through an in-scope surface: RUNTIME operations, HUMAN operations
with a session, CONTROLLER operations fed untrusted DATA, or the semantic decision function the audit names). The simulated world
(Env.product_spec, Env.product_faults, Env.packaged_faults) is the ground truth of the product; tests set it, validators must not read it.
INFO cases are not scored.
Run: cd tools && python3 -c "from asmh_ref import rev15_attacks as A; A.main('/tmp/rev15')"
"""
import copy, json
from .kernel import Rejected
from .scenario import ARCH, QA, OWNER, RM, human, deep, app_manifest
from .negatives import upto
from . import semantic as S, compat as CP, authority as AU, product_validation as PV
from .rev14_attacks import _bf, _fire
from .rev10_attacks import _design_via_planner


def _update(s, ni):
    """interface_contract.update submitted by a DESIGN agent; the signature is exactly ni's (no template key merged in)."""
    K = s.K; dt, tok = _design_via_planner(s)
    body = s.body("interface_contract.update", {"contract": {}}); body["contract"] = deep(body["contract"], {"interface": ni})
    body["contract"]["interface"]["signature"] = copy.deepcopy(ni["signature"])
    ok, aid = tryit(lambda: K.submit(dt, "interface_contract.update", body, token=tok))
    return ok, (K.art[aid]["status"] if ok else aid), (K.art[aid].get("compat_evidence") if ok else None)

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV15-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"


# ------------------------------------------------------------------------------------------------ J01 interface compatibility (guarded path)
def j01(root):
    PAY = {"type": "object", "properties": {"id": {"type": "string"}}}
    cases = (("a", "EVENT_MESSAGE", {"name": "OrderCreated", "payload_schema": PAY}, "name", "OrderCancelled",
              "the event NAME (an SR-08 signature key) changes OrderCreated -> OrderCancelled; normalise_signature drops every key called 'name', so "
              "signature_change_verdicts sees no change"),
             ("b", "API_OPERATION", {"event_in": "http", "operation": "POST /v1/expenses:import", "event_out": "201"}, "operation", "POST /v1/expenses:purge",
              "the operation changes from the custom method ':import' to ':purge' (AIP-136 style); canon.route rewrites ':import' and ':purge' to '{}'"),
             ("c", "NUMERIC_ROUTINE", {"inputs": {"type": "number"}, "outputs": {"type": "number"}, "units": "mV", "tolerance": 0.1}, "units", "MV",
              "the output units change from millivolt to megavolt; casefold makes 'mV' == 'MV'"),
             ("d", "HARDWARE_INTERFACE", {"bus": "spi:mode0", "registers": [{"name": "CTRL", "addr": 0}], "timing": "t_setup:10"}, "bus", "spi:mode3",
              "the SPI bus mode changes mode0 -> mode3 (incompatible clock polarity/phase); canon.route maps both to 'spi{}'"),
             ("e", "PROTOCOL_MESSAGE", {"message": "Frame", "fields": [{"name": "len", "type": "u16"}, {"name": "crc", "type": "u16"}], "encoding": "binary"}, "fields",
              [{"name": "crc", "type": "u16"}, {"name": "len", "type": "u16"}],
              "the binary frame's field ORDER is swapped (len,crc -> crc,len); lists are sorted and field names dropped, so the wire change is invisible"))
    for cid, kind, sig, key, val, why in cases:
        s = upto(root, "design"); old = _bf(s, kind, copy.deepcopy(sig)); ni = copy.deepcopy(old); ni["signature"][key] = copy.deepcopy(val)
        v = S.signature_change_verdicts(old["signature"], ni["signature"])
        ok, st, ev = _update(s, ni)
        rec(f"J01-{cid}", f"interface_contract.update (agent, runtime submit) of a brownfield {kind} at the SAME version: {why}; verdicts {v} -> ACCEPTED with no REVIEW",
            ok and st == "ACCEPTED", (ok, st, v, ev))
    # f) REUSE through the semantic function: a new EVENT_MESSAGE 'OrderCancelled' is REUSE of the existing 'OrderCreated' (same payload)
    old = {"id": "IF-EV1", "kind": "EVENT_MESSAGE", "signature": {"name": "OrderCreated", "payload_schema": PAY}}
    new = {"id": "IF-EV2", "kind": "EVENT_MESSAGE", "signature": {"name": "OrderCancelled", "payload_schema": PAY}}
    d = S.derive_interface_reuse(new, [old])
    rec("J01-f", "derive_interface_reuse: a NEW event OrderCancelled is decided REUSE of the existing event OrderCreated (different event, same payload); "
        "_sig_equivalent and normalise_signature both ignore the 'name' key", d[0] == "REUSE", d)
    # g) control: the sound comparator itself on the audit's five pairs (expected BREAKING)
    five = [({"type": "object"}, {"type": "object", "properties": {"x": {"type": "string"}}}, "INPUT"),
            ({"type": "array"}, {"type": "array", "items": {"type": "integer"}}, "INPUT"),
            ({"type": "array", "items": {"type": "integer"}}, {"type": "array"}, "OUTPUT"),
            ({"type": "object", "additionalProperties": {"type": "number"}}, {"type": "object", "additionalProperties": {"type": "integer"}}, "INPUT"),
            ({"type": "object", "properties": {"a": {"type": "string"}}, "additionalProperties": {"type": "integer"}}, {"type": "object", "additionalProperties": {"type": "integer"}}, "INPUT")]
    out = [CP.compare(o, n, d)[0] for o, n, d in five]
    rec("J01-g", "control: compat.compare on the audit's five J01 pairs is not COMPATIBLE", any(x == "COMPATIBLE" for x in out), out)


# ------------------------------------------------------------------------------------------------ J02 feasibility identifiers
def j02(root):
    from .final_audit_cases import _dims
    # a) the frozen basis accepts a non-text constraint id (7); the controller records the tool's FAIL for that constraint (record_feasibility_check
    #    only takes text, so it is filed as "7"); _feasibility_verdict compares "7" == 7, finds no check, and the design-agnostic spike decides PASS
    s = upto(root, "design"); K = s.K; X = K.current_compilation()["id"]; sub = K.art[s.spike]["record"]["subtask_id"]
    # review round 15 fixture edit: a non-text constraint id is now refused at freeze; the refusal is recorded (intent unchanged)
    okb, b = tryit(lambda: K.freeze_architecture_basis([{"id": 7, "statement": "p95 < 50 ms", "mandatory": True, "established_by": [sub]}]))
    okc, chk = tryit(lambda: K.record_feasibility_check(str(K.art[b]["record"]["constraints"][0]["id"]), "FAIL", "load test of design X: p95 = 900 ms", X)) if okb else (False, b)
    ok, aid = tryit(lambda: K.compare_architectures([{"name": "X", "compilation": X, "dimensions": _dims(s), "feasibility": [{"constraint_id": 7, "evidence": [s.spike]}]}], b)) if okb else (False, b)
    rec("J02-a", "compare_architectures: mandatory constraint frozen with id 7 (freeze_architecture_basis checks only truthiness); the controller's load test FAILS on "
        "design X and is recorded (as '7', the only form record_feasibility_check accepts); the FAIL is never matched (\"7\" != 7) and the spike makes the "
        "constraint PASS: X is eligible and SELECTED for review although its mandatory check failed (identifier canonicalisation, J07 type)",
        okc and ok and K.art[aid]["record"]["selected"] == "X", (okc, ok, K.art[aid]["status"] if ok else aid, K.art[aid]["record"]["alternatives"][0]["feasibility"] if ok else None))
    # b) control: the same flow with a text id is refused (NO_ELIGIBLE_ALTERNATIVE)
    s = upto(root, "design"); K = s.K; X = K.current_compilation()["id"]; sub = K.art[s.spike]["record"]["subtask_id"]
    b = K.freeze_architecture_basis([{"id": "C7", "statement": "p95 < 50 ms", "mandatory": True, "established_by": [sub]}])
    K.record_feasibility_check("C7", "FAIL", "load test", X)
    ok, aid = tryit(lambda: K.compare_architectures([{"name": "X", "compilation": X, "dimensions": _dims(s), "feasibility": [{"constraint_id": "C7", "evidence": [s.spike]}]}], b))
    rec("J02-b", "control: same flow with a text constraint id - the FAIL check decides (not eligible)", ok and K.art[aid]["record"]["selected"] == "X", (ok, K.art[aid]["status"] if ok else aid))


# ------------------------------------------------------------------------------------------------ Autonomous Product Validation
def _spec_plus(extra):
    sp = copy.deepcopy(PV.SAMPLE_PRODUCT); sp["interfaces"]["api"] += copy.deepcopy(extra); return sp


def _full_release(root, spec, faults, manifest_api=()):
    s = upto(root, "release"); K = s.K; rid = s.rel; subj = K.release_subject(rid)
    K.env.product_spec = spec; K.env.product_faults[subj] = set(faults)
    if manifest_api:
        m2 = copy.deepcopy(K.active_runtime_manifest()["record"]["manifest"]); m2["interfaces"]["api"] += copy.deepcopy(list(manifest_api)); K.register_runtime_manifest(m2)
    pv = K.validate_product(subj, "RELEASE_CANDIDATE")
    ok, why = tryit(lambda: s.release())
    st = [(x["record"]["stage"], x["status"]) for x in K.arts("product-validation-session") if x["record"]["binding"]["artifact"] == subj]
    return K, subj, pv, ok, why, st


def apv(root):
    # a) an API operation the manifest DECLARES and the running product serves (sitemap) returns 500 on every call; no UI control uses it and the
    #    mandatory journeys cover the mandatory criteria through the UI; exploration never calls a non-list API operation -> PASS -> DEPLOYED
    IMP = [{"name": "import_expenses", "kind": "create", "entity": "expense", "required": ["csv"], "needs": "db"}]
    K, subj, pv, ok, why, st = _full_release(root, _spec_plus(IMP), {"BROKEN_OP:import_expenses"}, manifest_api=IMP)
    rec("APV-a", "product with a declared, served API operation (import_expenses) that answers 500 to every request: the RELEASE_CANDIDATE and STAGING sessions are PASS "
        "(the explorer works through API interfaces only via list operations and UI controls; RV14-APV-d left this as INFO) and the release reaches DEPLOYED",
        K.art[pv]["status"] == "PASS" and ok and why == "DEPLOYED", (K.art[pv]["status"], st, ok, why))
    # b) a LIST operation that the explorer itself calls dozens of times answers 500 every time; the 5xx observations are discarded
    #    ('.get("items") or []'), no finding is raised, and the release is DEPLOYED
    AUD = [{"name": "list_audit", "kind": "list", "entity": "audit"}]
    K, subj, pv, ok, why, st = _full_release(root, _spec_plus(AUD), {"BROKEN_OP:list_audit"}, manifest_api=AUD)
    x = K.art[pv]["record"]
    rec("APV-b", "product whose list_audit operation returns 500 on every call: the explorer calls it before and after every control (it saw the 5xx responses) but "
        "has no oracle on list responses; session PASS, release DEPLOYED (generic '5xx' oracle applied only to clicks)",
        K.art[pv]["status"] == "PASS" and ok and why == "DEPLOYED", (K.art[pv]["status"], x["exploration"]["actions"], st, ok, why))


def apv_more(root):
    # c) INFO: the restart probe runs only when the created row is NOT already in the store; a product whose restart wipes its (ephemeral)
    #    database volume is not detected by exploration (the mandatory journey with a restart step still catches it here)
    class Ephemeral(PV.SimProduct):
        def act(self, a):
            if a.get("op") == "restart" and self._up: self._store = {}; self._cache = {}; return {"status": "PASS"}
            return super().act(a)
    m = app_manifest(upto(root, "design").K); m0 = dict(m, journeys=[])
    p = Ephemeral(PV.SAMPLE_PRODUCT, set()); PV.run_lifecycle(p.act, m0)
    ex = PV.Explorer(p.act, {"pages": sorted(m0["interfaces"]["pages"]), "api": m0["interfaces"]["api"]}).run()
    obs_full = PV.validate(m, Ephemeral(PV.SAMPLE_PRODUCT, set()).act)
    rec("APV-c", "INFO: exploration alone does not find 'state lost on restart' when the restart wipes the database itself (the restart re-check is conditional on a "
        "store miss, which matches the seeded LOST_ON_RESTART fault); findings " + str([x["class"] for x in ex.findings]) + "; with the manifest journey: "
        + PV.derive_product_verdict(obs_full, m)["verdict"], False, ex.findings, "INFO")
    # d) INFO: PRODUCTION_HEALTH failures after DEPLOYED trigger nothing (no rollback, incident or ticket consumer beyond the record)
    rec("APV-d", "INFO: a FAIL PRODUCTION_HEALTH session after L14 opens tickets but no guard, rollback trigger or incident path reads it (LLD C13.23 says so)",
        False, "predicates.product_evidence_current runs only at L08..L14", "INFO")
    # e) control: the round-14 guard product_evidence_current - a FAIL STAGING session after L07 still stops L08
    s = upto(root, "release"); K = s.K; rid = s.rel; subj = K.release_subject(rid)
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02"); s.gates(rid, "PRE_STAGING")
    a = K.request_approval("STAGING_DEPLOY", ("release", rid), requested_by="asmh-control-plane"); K.grant(a, human(K, RM), roles=("release_manager",))
    K.fire("release", rid, "L03"); K.fire("release", rid, "L05")
    it = K.release_intent(rid, "DEPLOY_STAGING")[-1]["id"]; K.tick(1); K.execute_intent(it); K.fire("release", rid, "L06")
    s.gates(rid, "PRODUCTION"); K.run_staging_checks(rid); K.fire("release", rid, "L07")
    K.env.product_faults[subj] = {"NO_PERSIST"}; K.validate_product(subj, "INCREMENT")
    rec("APV-e", "control: after L07 a FAILED session of ANY stage (INCREMENT) on the release artifacts must stop L08 (product_evidence_current)",
        _fire(K, rid, "L08") == "ok", K.db["release"][rid]["state"])


def j_misc(root):
    # J03 INFO: MISMATCH reconciliation still unconsumed (RV14-J03-a unchanged)
    from . import predicates as _P
    import inspect as _i
    consumers = [n for n, f in _P.PREDICATES.items() if "incidents" in _i.getsource(f) or "merge-reconciliation" in _i.getsource(f)]
    rec("J03-a", "INFO: MERGE_TREE_MISMATCH incidents are still read by no guard or gate (RV14-J03-a unchanged); consumers: " + str(consumers), False, consumers, "INFO")
    # J04 INFO: calibration item identity is a caller-declared content_digest string (not canonicalised, content never seen)
    s = upto(root, "design"); K = s.K
    a1 = K.register_calibration_items([{"id": "i1", "content_digest": "sha256:ab", "label": "POSITIVE"}], human(K, QA))
    a2 = K.register_calibration_items([{"id": "i1", "content_digest": "SHA256:AB", "label": "POSITIVE"}], human(K, QA))
    rec("J04-a", "INFO: item 'no reuse' compares declared content_digest strings verbatim: the same item re-registered as 'SHA256:AB' is a new item; "
        "the property rests on the human labeller, not on the controller", False, (K.art[a1]["record"]["items"], K.art[a2]["record"]["items"]), "INFO")
    # J07 INFO: the comparators behind RV15-J01-a..f are not registered and STR-13 has no probe with non-schema signature values
    rec("J07-a", "INFO: semantic.normalise_signature and semantic._sig_equivalent (equality comparators that decide REUSE and 'no change') and "
        "Kernel.interface_change are not in authority.COMPARATORS; STR-13's signature_change_verdicts probe varies only schema-valued keys, so the "
        "'name'-dropping and casefold/':word' canonicalisation of non-schema values (RV15-J01-a..f) is untested",
        False, {k: (k in AU.COMPARATORS) for k in ("semantic.normalise_signature", "semantic._sig_equivalent", "Kernel.interface_change")}, "INFO")
    # J07 INFO: freeze_architecture_basis does not type-check constraint ids while record_feasibility_check accepts only text (root cause RV15-J02-a)
    rec("J07-b", "INFO: freeze_architecture_basis accepts any truthy constraint id; record_feasibility_check accepts only text; _feasibility_verdict compares with == "
        "(no canonical identifier form across the three sites)", False, "kernel.freeze_architecture_basis / record_feasibility_check / _feasibility_verdict", "INFO")


def controls(root):
    from .scenario import item_sets
    # J04 control: a newer failing calibration blocks the judge although the older pass is unexpired; a breakdown key with odd spelling does not qualify
    s = upto(root, "design"); K = s.K; fam = "j15"; K.judges[fam] = copy.deepcopy(s.JUDGE); TH = {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.1}
    K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, TH, {"item_sets": item_sets(K, "r15a")})
    ok1 = K.judge_qualification(fam)[0]
    K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 60, "fn": 20, "fp": 20, "tn": 60}, TH, {"item_sets": item_sets(K, "r15b")})
    rec("J04-b", "control: CALIBRATED then a failing requalification of the same configuration; the judge must be blocked", K.judge_qualification(fam)[0], (ok1, K.judge_qualification(fam)))
    # J06 control: the audit's A/B example (JOINT by default) is not COMPLETE; a UNIT obligation listing A and B does not prove the joint responsibility
    base = {"interfaces": [{"id": "A", "realises": ["C1"]}, {"id": "B", "realises": ["C1", "C2"]}], "events": [], "implementation_order": [{"interfaces": ["A", "B"]}],
            "test_obligations": [{"id": "O1", "tier": 2, "level": "UNIT", "criteria": ["C1"], "interfaces": ["A"], "contract": {"assertions": ["x"]}},
                                 {"id": "O2", "tier": 2, "level": "UNIT", "criteria": ["C2"], "interfaces": ["B"], "contract": {"assertions": ["x"]}},
                                 {"id": "O3", "tier": 2, "level": " unit ", "criteria": ["C1"], "interfaces": ["B", "A"], "contract": {"assertions": ["x"]}}]}
    d = S.derive_coverage(base, ["C1", "C2"])
    rec("J06-a", "control: audit A/B example plus a ' unit ' obligation listing B and A - C1 on B must stay uncovered", d["verdict"] == "COMPLETE", d.get("criterion_responsibility_uncovered"))
    # J05 control: a SUPPORTED claim whose relevance record is bound to a different question digest does not resolve the unknown
    node = {"id": "ST-1", "question": "does it meet p95 < 50 ms?", "type": "SEARCH", "addresses": ["U-LAT"], "status": "SUCCEEDED", "depends_on": []}
    other = dict(node, question="is it implemented in Python?")
    c = {"id": "C1", "status": "SUPPORTED", "materiality": "DECISIVE", "subtask_ids": ["ST-1"], "answers": [{"subtask_id": "ST-1", "subtask_digest": S.subtask_spec_digest(other), "unknowns": ["U-LAT"]}]}
    plan = {"level": 2, "unknowns": ["U-LAT"], "ephemeral_rubric": [{"id": "E1", "gap_type": "NONE"}], "subtasks": [node], "question": "latency"}
    rec("J05-a", "control: relevance bound to another question's digest must not make research SUFFICIENT", S.derive_outcome(plan, {"claims": [c]}, True) == "SUFFICIENT",
        S.derive_outcome(plan, {"claims": [c]}, True))


CASES = [j01, j02, apv, apv_more, j_misc, controls]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV15-" + f.__name__.upper(), "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-900:]})
    return list(R)


def main(root):
    for r in run(root):
        flag = {True: "BYPASS", False: "holds", None: r["kind"]}[r["bypass"]]
        print(f"{r['id']:14} {flag:7} {r['case'][:170]}\n               -> {r['detail'][:500]}")


def results(root):
    """Regression form: an ATTACK passes when it is refused (bypass False); INFO cases are recorded, not scored."""
    return [{"id": r["id"], "case": r["case"], "kind": r["kind"], "pass": r["kind"] == "INFO" or r["bypass"] is False, "detail": r["detail"]} for r in run(root)]
