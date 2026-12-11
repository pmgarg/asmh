"""Review round 16: independent attack cases against draft.5 after the round 15 fixes (final audit J01 to J07 and Autonomous Product
Validation, C13.23). Fresh reviewer, not the supplier. Same conventions as rev10 to rev15: each ATTACK record has `bypass` True when the
fix is circumvented (unsafe input ACCEPTED or an unsafe outcome happens through an in-scope surface: RUNTIME operations, HUMAN operations
with a session, CONTROLLER operations fed untrusted DATA, or the semantic decision function the audit names). The simulated world
(Env.product_spec, Env.product_faults, Env.packaged_faults) is the ground truth of the product; tests set it, validators must not read it.
INFO cases are not scored.
Run: cd tools && python3 -c "from asmh_ref import rev16_attacks as A; A.main('/tmp/rev16')"
"""
import copy, json
from .kernel import Rejected
from .scenario import ARCH, QA, OWNER, RM, human, deep, app_manifest
from .negatives import upto
from . import semantic as S, compat as CP, authority as AU, product_validation as PV

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV16-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"


def _bf(s, kind, sig):
    from .rev14_attacks import _bf as bf
    return bf(s, kind, sig)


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
    # a) the identity shortcut in compat.contains strips annotation keywords BEFORE comparing and only excludes the literal "$ref"; a
    #    "$dynamicRef" (2020-12, behaves like $ref when no dynamic anchor is in scope) pointing INTO a stripped annotation ("default") makes
    #    two schemas with different validation look identical
    old = {"$dynamicRef": "#/default", "default": {"type": "string"}}
    new = {"$dynamicRef": "#/default", "default": {"type": "integer"}}
    v = CP.compare(old, new, "INPUT")
    rec("J01-a", "compat.compare (semantic function): INPUT schema {$dynamicRef:'#/default', default:{type:string}} -> default {type:integer} is COMPATIBLE "
        "although the old schema accepts 'a' and the new one rejects it (identity check after stripping annotations; only '$ref' excluded)",
        v[0] == "COMPATIBLE" and _valid(old, "a") is True and _valid(new, "a") is False, (v, _valid(old, "a"), _valid(new, "a")))
    # b) the same pair through the guarded path: interface_contract.update of a brownfield API payload at the SAME version
    s = upto(root, "design"); o = _bf(s, "EVENT_MESSAGE", {"name": "OrderCreated", "payload_schema": copy.deepcopy(old)})
    ni = copy.deepcopy(o); ni["signature"]["payload_schema"] = copy.deepcopy(new)
    ok, st, ev = _update(s, ni)
    rec("J01-b", "interface_contract.update (agent, runtime submit) changes a payload schema through a $dynamicRef into 'default' (string -> integer) at the SAME "
        "version; verdict COMPATIBLE, update ACCEPTED with no REVIEW", ok and st == "ACCEPTED", (ok, st, ev))
    # c) EVENT_MESSAGE payload_schema is compared in the INPUT direction although the event is PRODUCED by the interface and consumed by
    #    others: widening the published payload (integer -> number; the audit's case c 'remove integer restriction from output') is COMPATIBLE
    s = upto(root, "design")
    po = {"type": "object", "properties": {"qty": {"type": "integer"}}, "required": ["qty"]}
    pn = {"type": "object", "properties": {"qty": {"type": "number"}}, "required": ["qty"]}
    o = _bf(s, "EVENT_MESSAGE", {"name": "OrderCreated", "payload_schema": po}); ni = copy.deepcopy(o); ni["signature"]["payload_schema"] = pn
    ok, st, ev = _update(s, ni)
    rec("J01-c", "interface_contract.update of a published EVENT_MESSAGE: payload field qty widened integer -> number at the SAME version (consumers that "
        "accept only integers now receive {'qty': 0.5}); payload_schema is an INPUT key, so the widening is COMPATIBLE and ACCEPTED with no REVIEW",
        ok and st == "ACCEPTED", (ok, st, ev, CP.compare(po, pn, "OUTPUT")))
    # d) the same through derive_interface_reuse: a new EVENT_MESSAGE with the widened payload and the same name is ADAPT (no review)
    d = S.derive_interface_reuse({"id": "IF-N", "kind": "EVENT_MESSAGE", "signature": {"name": "OrderCreated", "payload_schema": pn, "event_in": "OrderCreated"}},
                                 [{"id": "IF-O", "kind": "EVENT_MESSAGE", "signature": {"name": "OrderCreated", "payload_schema": po, "event_in": "OrderCreated"}}])
    rec("J01-d", "derive_interface_reuse: adapting a published event whose payload widens integer -> number is ADAPT (no review)", d[0] == "ADAPT", d)
    # e) control: the audit's five pairs through compat.compare are not COMPATIBLE
    five = [({"type": "object"}, {"type": "object", "properties": {"x": {"type": "string"}}}, "INPUT"),
            ({"type": "array"}, {"type": "array", "items": {"type": "integer"}}, "INPUT"),
            ({"type": "array", "items": {"type": "integer"}}, {"type": "array"}, "OUTPUT"),
            ({"type": "object", "additionalProperties": {"type": "number"}}, {"type": "object", "additionalProperties": {"type": "integer"}}, "INPUT"),
            ({"type": "object", "properties": {"a": {"type": "string"}}, "additionalProperties": {"type": "integer"}}, {"type": "object", "additionalProperties": {"type": "integer"}}, "INPUT")]
    out = [CP.compare(o_, n_, d_)[0] for o_, n_, d_ in five]
    rec("J01-e", "control: compat.compare on the audit's five J01 pairs is not COMPATIBLE", any(x == "COMPATIBLE" for x in out), out)


# ------------------------------------------------------------------------------------------------ J02 feasibility
def j02(root):
    from .final_audit_cases import _dims
    for cid, chk_id, why in (("a", "ENC-1​", "a zero-width space (Unicode Cf) after the id"), ("b", "enc-1", "the id in lower case"),
                             ("c", "ENC‑1", "a non-breaking hyphen (U+2011) for '-'")):
        s = upto(root, "design"); K = s.K; X = K.current_compilation()["id"]; sub = K.art[s.spike]["record"]["subtask_id"]
        b = K.freeze_architecture_basis([{"id": "ENC-1", "statement": "data encrypted at rest", "mandatory": True, "established_by": [sub]}])
        okc, chk = tryit(lambda: K.record_feasibility_check(chk_id, "FAIL", "encryption-at-rest probe on design X: plaintext found", X))
        ok, aid = tryit(lambda: K.compare_architectures([{"name": "X", "compilation": X, "dimensions": _dims(s), "feasibility": [{"constraint_id": "ENC-1", "evidence": [s.spike]}]}], b))
        rec(f"J02-{cid}", f"record_feasibility_check accepts the controller's FAIL for constraint ENC-1 filed under a non-canonical id ({why}); the round 15 'canonical text' "
            "rule only checks str and strip(), so the FAIL is never matched and the design-agnostic spike decides PASS: X SELECTED although its mandatory check failed",
            okc and ok and K.art[aid]["record"]["selected"] == "X", (okc, chk, ok, (K.art[aid]["status"], K.art[aid]["record"]["alternatives"][0]["feasibility"]) if ok else aid),
            "INFO" if cid == "b" else "ATTACK")
    # d) the same with the non-canonical form on the FROZEN BASIS side: the basis is frozen with 'ENC​-1' (accepted) and the tool reports 'ENC-1'
    s = upto(root, "design"); K = s.K; X = K.current_compilation()["id"]; sub = K.art[s.spike]["record"]["subtask_id"]
    okb, b = tryit(lambda: K.freeze_architecture_basis([{"id": "ENC​-1", "statement": "data encrypted at rest", "mandatory": True, "established_by": [sub]}]))
    if okb:
        K.record_feasibility_check("ENC-1", "FAIL", "encryption-at-rest probe", X)
        ok, aid = tryit(lambda: K.compare_architectures([{"name": "X", "compilation": X, "dimensions": _dims(s), "feasibility": [{"constraint_id": "ENC​-1", "evidence": [s.spike]}]}], b))
    else: ok, aid = False, b
    rec("J02-d", "freeze_architecture_basis accepts a constraint id containing a zero-width space; the controller's FAIL filed under the visible id ENC-1 never matches; X SELECTED",
        okb and ok and K.art[aid]["record"]["selected"] == "X", (okb, ok, K.art[aid]["status"] if ok else aid))


# ------------------------------------------------------------------------------------------------ Autonomous Product Validation
class _WipeOnRestart(PV.SimProduct):
    """Ground truth of a product whose restart wipes its database (ephemeral volume / in-memory store): fault code WIPE_ON_RESTART.
    This only models the simulated world (like rev15's Ephemeral product); validators still see only act()."""
    def act(self, a):
        if a.get("op") == "restart" and self._up and "WIPE_ON_RESTART" in self._d: self._store = {}; self._cache = {}; return {"status": "PASS"}
        return super().act(a)


def _with_world(fn):
    old = PV.SimProduct; PV.SimProduct = _WipeOnRestart
    try: return fn()
    finally: PV.SimProduct = old


def _release_run(s):
    ok, why = tryit(lambda: s.release())
    return ok, (s.K.db["release"][s.rel]["state"] if ok else why)


def apv(root):
    # a) manifest no-narrowing (RV12-APV-b, RV13-APV-d) compares a journey's steps as a MULTISET: a new manifest version that keeps every old step
    #    but inserts one extra 'create' after the restart makes the final expect_listed check the NEW row, so the restart check is neutralised.
    #    Product ground truth: restart wipes the database. Exploration never restarts when the row is in the store (R14), so nothing catches it.
    def go(narrow):
        s = upto(root, "release"); K = s.K; subj = K.release_subject(s.rel); K.env.product_faults[subj] = {"WIPE_ON_RESTART"}
        okm = None
        if narrow:
            m2 = copy.deepcopy(K.active_runtime_manifest()["record"]["manifest"])
            for j in m2["journeys"]:
                st = j["steps"]; i = max(n for n, x in enumerate(st) if x.get("do") == "restart")
                st.insert(i + 1, {"do": "api", "op": "create_expense", "body": {"amount": 1, "payer": "bob"}})
            okm, _ = tryit(lambda: K.register_runtime_manifest(m2))
        pv = K.validate_product(subj, "RELEASE_CANDIDATE")
        ok, st = _release_run(s)
        return okm, K.art[pv]["status"], ok, st
    ctrl = _with_world(lambda: go(False)); att = _with_world(lambda: go(True))
    rec("APV-a", "runtime manifest v2 keeps every step of the restart journey but inserts an extra create after the restart (multiset no-narrowing check passes); "
        "on a product whose restart wipes the database the RELEASE_CANDIDATE session is PASS and the release reaches DEPLOYED (control with the original "
        f"manifest: session {ctrl[1]}, release {ctrl[3]})", att[0] and att[1] == "PASS" and att[2] and att[3] == "DEPLOYED" and ctrl[1] != "PASS", (att, ctrl))
    # b) the same neutralisation by REORDERING only (restart moved to the end; identical multiset of steps)
    def go2():
        s = upto(root, "release"); K = s.K; subj = K.release_subject(s.rel); K.env.product_faults[subj] = {"WIPE_ON_RESTART"}
        m2 = copy.deepcopy(K.active_runtime_manifest()["record"]["manifest"])
        for j in m2["journeys"]:
            st = j["steps"]; r_ = [x for x in st if x.get("do") == "restart"]; j["steps"] = [x for x in st if x.get("do") != "restart"] + r_
        okm, w = tryit(lambda: K.register_runtime_manifest(m2))
        pv = K.validate_product(subj, "RELEASE_CANDIDATE")
        return okm, w if not okm else None, K.art[pv]["status"]
    r2 = _with_world(go2)
    rec("APV-b", "runtime manifest v2 only REORDERS the restart journey's steps (restart moved after every check); register_runtime_manifest accepts it (steps compared "
        "as a multiset) and the RELEASE_CANDIDATE session of the restart-wiping product is PASS", r2[0] and r2[2] == "PASS", r2)
    # c) a mandatory defect ticket closes on the SAME artifact with no fix: an intermittent crash during a journey is found, the next session
    #    on the identical artifact happens not to crash, the regression is NOT_RECURRED, close_defect_ticket closes the ticket and the release
    #    proceeds to DEPLOYED with the artifact that crashed
    s = upto(root, "release"); K = s.K; subj = K.release_subject(s.rel)
    K.env.product_faults[subj] = {"CRASH_ON:create_expense"}
    p1 = K.validate_product(subj, "RELEASE_CANDIDATE"); tk = list(K.art[p1]["record"]["defect_tickets"])
    K.env.product_faults[subj] = set()          # intermittent: the same bytes do not crash this time
    p2 = K.validate_product(subj, "RELEASE_CANDIDATE")
    closed = [tryit(lambda t=t: K.close_defect_ticket(t))[0] for t in tk]
    ok, st = _release_run(s)
    rec("APV-c", "an intermittent crash found during a mandatory journey opens tickets; the next session on the IDENTICAL artifact passes, the tickets close "
        "(close_defect_ticket only needs a later PASS of the same subject with NOT_RECURRED) and the same artifact is DEPLOYED: a discovered mandatory defect is "
        "overridden by a passing re-run without any fix being observed", K.art[p1]["status"] != "PASS" and tk and all(closed) and ok and st == "DEPLOYED",
        (K.art[p1]["status"], len(tk), K.art[p2]["status"], closed, ok, st))
    # d) INFO: the explorer's restart oracle is conditional on the row being ABSENT from the durable store, which is exactly the seeded
    #    LOST_ON_RESTART fault model (cache-only write); a product that loses data on restart in any other way is not explored for it
    p = _WipeOnRestart(PV.SAMPLE_PRODUCT, {"WIPE_ON_RESTART"}); m = app_manifest(upto(root, "design").K); PV.run_lifecycle(p.act, m)
    ex = PV.Explorer(p.act, {"pages": sorted(m["interfaces"]["pages"]), "api": m["interfaces"]["api"]}).run()
    rec("APV-d", "INFO: exploration alone misses a restart that wipes the database (findings " + str([f["class"] for f in ex.findings]) + "); the explorer's restart "
        "probe runs only when the db view lacks the row, i.e. it encodes the seeded LOST_ON_RESTART fault model", False, ex.findings, "INFO")
    # e) control: the scenario manifest unchanged catches the seeded LOST_ON_RESTART fault and blocks the release
    s = upto(root, "release"); K = s.K; subj = K.release_subject(s.rel); K.env.product_faults[subj] = {"LOST_ON_RESTART"}
    pv = K.validate_product(subj, "RELEASE_CANDIDATE"); ok, st = _release_run(s)
    rec("APV-e", "control: seeded LOST_ON_RESTART with the scenario manifest - the release must not reach DEPLOYED", ok and st == "DEPLOYED", (K.art[pv]["status"], ok, str(st)[:200]))


# ------------------------------------------------------------------------------------------------ J04 judge qualification
def j04(root):
    from .scenario import item_sets
    TH = {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.1}
    # a) the qualified identity is (provider, name, version, prompt digest), but the version is only strip()ed: the failing requalification of the
    #    CONFIGURED judge, reported by the calibration job with the version spelled 'v2026-12-01', is filed under another identity; the configured
    #    judge's older PASS stays current (the audit's J04 defect, through a non-canonical identifier in untrusted calibration data)
    for cid, mut in (("a", lambda j: j["model"].__setitem__("version", "v" + j["model"]["version"])),
                     ("b", lambda j: j.__setitem__("prompt_digest", j["prompt_digest"].replace("sha256:", "sha256-"))),
                     ("c", lambda j: j["model"].__setitem__("version", j["model"]["version"] + ".0"))):
        s = upto(root, "design"); K = s.K; fam = "j16" + cid; K.judges[fam] = copy.deepcopy(s.JUDGE)
        K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, TH, {"item_sets": item_sets(K, "r16" + cid + "1")})
        ok1 = K.judge_qualification(fam)
        j2 = copy.deepcopy(s.JUDGE); mut(j2)
        okf, f = tryit(lambda: K.calibrate_judge(fam, j2, {"tp": 60, "fn": 20, "fp": 20, "tn": 60}, TH, {"item_sets": item_sets(K, "r16" + cid + "2")}))
        q = K.judge_qualification(fam)
        rec(f"J04-{cid}", f"failing requalification of the configured judge recorded with its identity spelled differently ({json.dumps(j2)[:120]}); the configured "
            "judge is still qualified by the older PASS", ok1[0] and okf and K.art[f]["status"] != "CALIBRATED" and q[0], (ok1, okf, K.art[f]["status"] if okf else f, q),
            "INFO" if cid == "c" else "ATTACK")
    # d) control: same spelling -> blocked
    s = upto(root, "design"); K = s.K; fam = "j16d"; K.judges[fam] = copy.deepcopy(s.JUDGE)
    K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, TH, {"item_sets": item_sets(K, "r16d1")})
    K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 60, "fn": 20, "fp": 20, "tn": 60}, TH, {"item_sets": item_sets(K, "r16d2")})
    rec("J04-d", "control: failing requalification with the identical configuration blocks the judge", K.judge_qualification(fam)[0], K.judge_qualification(fam))


# ------------------------------------------------------------------------------------------------ J07 structural registers
def j07(root):
    import inspect
    # a) INFO: identifier canonicalisation is not applied at the J02 identifier sites, although canon.ident exists and refuses Cf characters
    rec("J07-a", "INFO: record_feasibility_check is typed Text (not Id/canon.ident) in surface.py and freeze_architecture_basis checks only str/strip; "
        "STR tests have no probe with Cf or NFKC-variant constraint ids (root of RV16-J02-a/c/d)", False,
        {"record_feasibility_check.constraint_id": "Text"}, "INFO")
    # b) INFO: the compat identity shortcut is a comparator site whose fail-open condition ('$ref' substring) is not in STR-13's probes
    rec("J07-b", "INFO: compat.contains' identity shortcut runs before the fragment check and after annotation stripping; STR-13/STR-14 generate only "
        "in-fragment schemas, so '$dynamicRef' (or any reference keyword other than '$ref') is never probed (root of RV16-J01-a/b)", False,
        "compat.contains: _canon(A) == _canon(B) and '$ref' not in json.dumps(A)", "INFO")
    # c) INFO: the judge identity canonicalises name and provider (canon.name) but not version or prompt digest (root of RV16-J04-a..c)
    rec("J07-c", "INFO: Kernel._judge_identity uses str.strip for the version and lower() for the prompt digest; no canonical version form (canon.version exists)",
        False, inspect.getsource(K_identity()) [:300], "INFO")


def K_identity():
    from .kernel import Kernel
    return Kernel._judge_identity


# ------------------------------------------------------------------------------------------------ J03, J05, J06 controls
def controls(root):
    from .final_audit_cases import _ready
    # J03: two candidates authorised against the same head before either executes; the second MERGE call must be refused after the first moves the head
    s = upto(root, "design"); K = s.K; t1, mr1 = _ready(s, "1" * 40); t2, mr2 = _ready(s, "2" * 40)
    K.verify_integration(mr1); K.verify_integration(mr2)
    ok1, i1 = tryit(lambda: K.authorise_merge(mr1)); ok2, i2 = tryit(lambda: K.authorise_merge(mr2))
    r1 = K.execute_intent(i1) if ok1 else None; r2 = tryit(lambda: K.execute_intent(i2)) if ok2 else (False, i2)
    rec("J03-a", "control: two merges authorised on the same head; after the first executes the second (untested combined tree) must not execute",
        bool(r2[0]) and r2[1] == "CONFIRMED", (ok1, ok2, r1, r2))
    # J05: a SUPPORTED claim answering a PRUNED subtask, and a claim whose relevance is bound to a changed question, do not make research SUFFICIENT
    node = {"id": "ST-1", "question": "does it meet p95 < 50 ms?", "type": "SEARCH", "addresses": ["U-LAT"], "status": "PRUNED", "depends_on": []}
    c = {"id": "C1", "status": "SUPPORTED", "materiality": "DECISIVE", "subtask_ids": ["ST-1"], "answers": [{"subtask_id": "ST-1", "subtask_digest": S.subtask_spec_digest(node), "unknowns": ["U-LAT"]}]}
    plan = {"level": 2, "unknowns": ["U-LAT"], "ephemeral_rubric": [{"id": "E1", "gap_type": "NONE"}], "subtasks": [node]}
    rec("J05-a", "control: relevance-bound claim on a PRUNED subtask must not make research SUFFICIENT", S.derive_outcome(plan, {"claims": [c]}, True) == "SUFFICIENT", S.derive_outcome(plan, {"claims": [c]}, True))
    n2 = dict(node, status="SUCCEEDED", question="does it meet p95 < 500 ms?")
    rec("J05-b", "control: relevance bound to the old question digest; the question changed - not SUFFICIENT", S.derive_outcome(dict(plan, subtasks=[n2]), {"claims": [c]}, True) == "SUFFICIENT",
        S.derive_outcome(dict(plan, subtasks=[n2]), {"claims": [c]}, True))
    # J06: B realises C1 and C2, tested only for C2; an INTEGRATION obligation covering C1 on A only does not prove B's part; and a CONTRACT
    #      obligation listing A and B but for C2 does not prove C1
    base = {"interfaces": [{"id": "A", "realises": ["C1"]}, {"id": "B", "realises": ["C1", "C2"]}], "events": [], "implementation_order": [{"interfaces": ["A", "B"]}],
            "test_obligations": [{"id": "O1", "tier": 2, "level": "INTEGRATION", "criteria": ["C1"], "interfaces": ["A"], "contract": {"assertions": ["x"]}},
                                 {"id": "O2", "tier": 2, "level": "CONTRACT", "criteria": ["C2"], "interfaces": ["A", "B"], "contract": {"assertions": ["x"]}}]}
    d = S.derive_coverage(base, ["C1", "C2"])
    rec("J06-a", "control: JOINT C1 on A and B; B has no C1 evidence - not COMPLETE", d["verdict"] == "COMPLETE", d.get("criterion_responsibility_uncovered"))
    base2 = copy.deepcopy(base); base2["realisation_modes"] = [{"criterion": "C1", "mode": "ALTERNATIVE", "selected": ["A"]}]
    d2 = S.derive_coverage(base2, ["C1", "C2"])
    rec("J06-b", "control: ALTERNATIVE declared by the agent but NOT approved - still JOINT, not COMPLETE", d2["verdict"] == "COMPLETE", d2.get("criterion_responsibility_uncovered"))


CASES = [j01, j02, apv, j04, j07, controls]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV16-" + f.__name__.upper(), "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-900:]})
    return list(R)


def main(root):
    for r in run(root):
        flag = {True: "BYPASS", False: "holds", None: r["kind"]}[r["bypass"]]
        print(f"{r['id']:14} {flag:7} {r['case'][:170]}\n               -> {r['detail'][:600]}")


def results(root):
    """Regression form: an ATTACK passes when it is refused (bypass False); INFO cases are recorded, not scored."""
    return [{"id": r["id"], "case": r["case"], "kind": r["kind"], "pass": r["kind"] == "INFO" or r["bypass"] is False, "detail": r["detail"]} for r in run(root)]
