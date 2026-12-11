"""Review round 18: independent attack cases against draft.5 after the round 17 fixes (final audit J01 to J07 and Autonomous Product
Validation, C13.23). Fresh reviewer, not the supplier. Same conventions as rev10 to rev17: an ATTACK has `bypass` True when the fix is
circumvented (unsafe input ACCEPTED or an unsafe outcome happens through an in-scope surface: RUNTIME operations, HUMAN operations with a
session, CONTROLLER operations fed untrusted DATA, or the semantic decision function the audit names). The simulated world
(Env.product_spec, Env.product_faults, Env.packaged_faults) is the ground truth of the product; tests set it, validators must not read it.
INFO cases are not scored.
Run: cd tools && python3 -c "from asmh_ref import rev18_attacks as A; A.main('/tmp/rev18')"
"""
import copy, json
from .kernel import Rejected
from .scenario import ARCH, QA, OWNER, RM, human, deep, app_manifest, item_sets
from .negatives import upto
from . import semantic as S, compat as CP, authority as AU, product_validation as PV, predicates as _PR

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV18-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"


def _bf(s, kind, sig, ref="brownfield-1", iid="IF-X1"):
    from .rev17_attacks import _bf as f
    return f(s, kind, sig, ref, iid)


def _update(s, ni):
    from .rev17_attacks import _update as f
    return f(s, ni)


def _py_valid(schema, inst):
    from jsonschema import Draft202012Validator
    try: return Draft202012Validator(schema).is_valid(inst)
    except Exception as e: return f"error {type(e).__name__}"


# ------------------------------------------------------------------------------------------------ J01 interface compatibility
def j01(root):
    # a) fail-open on a validator ERROR. compat.contains filters a finite enum through `_valid(B, v)`, which returns None when the Python
    #    validator raises; None is falsy, so the value is DROPPED and treated as 'not an instance'. A pattern written in ECMA-262 syntax (the
    #    regex dialect JSON Schema 2020-12 prescribes) that Python's re module cannot compile - here a named group (?<v>...) - makes every enum
    #    value vanish, vals == [] and all([]) is True: COMPATIBLE for ANY new schema. Old INPUT accepts 'standard' (ECMA validators such as
    #    ajv), new INPUT is integer only.
    old = {"type": "string", "enum": ["standard", "express"], "pattern": "^(?<tier>standard|express)$"}
    new = {"type": "integer"}
    v = CP.compare(old, new, "INPUT")
    rec("J01-a", "compat.compare (semantic function): INPUT enum ['standard','express'] with an ECMA-262 named-group pattern changed to {type: integer} is COMPATIBLE "
        "(validator exception drops every enum value; all([]) is True) although 'standard' was accepted and is now rejected",
        v[0] == "COMPATIBLE", (v, "python validator on old:", _py_valid(old, "standard"), "on new:", _py_valid(new, "standard")))
    # a2) the same through the guarded path: interface_contract.update (agent, runtime submit) of a LIBRARY_API, same version
    s = upto(root, "design")
    o = _bf(s, "LIBRARY_API", {"symbol": "pricing.quote", "parameters": old, "returns": {"type": "object"}})
    ni = copy.deepcopy(o); ni["signature"]["parameters"] = copy.deepcopy(new)
    ok, st, ev = _update(s, ni)
    rec("J01-a2", "interface_contract.update (agent, runtime submit): LIBRARY_API parameters narrowed from the ECMA-pattern enum to integer at the SAME version; "
        "ACCEPTED with no REVIEW because compat returns COMPATIBLE", ok and st == "ACCEPTED", (ok, st, ev))
    # b) the same fail-open in the OUTPUT direction: a new output enum whose pattern Python cannot compile is 'contained' in any old output
    oo = {"type": "integer"}; no = {"type": "string", "enum": ["error"], "pattern": "^(?<k>error)$"}
    v = CP.compare(oo, no, "OUTPUT")
    rec("J01-b", "compat.compare OUTPUT: old returns integer, new returns the string 'error' (enum with ECMA named-group pattern): COMPATIBLE although consumers "
        "expecting integers receive a string", v[0] == "COMPATIBLE", v)
    # c) regex DIALECT: the witness/validator is Python re, not ECMA-262. \\d in Python matches every Unicode decimal digit; in ECMA-262 (no u
    #    flag semantics change) \\d is [0-9] only. Old INPUT enum ['٣'] (ARABIC-INDIC DIGIT THREE), new INPUT pattern ^\\d$: proven
    #    COMPATIBLE by the Python validator, but every ECMA-262 validator rejects '٣' under the new schema.
    old = {"enum": ["٣"]}; new = {"type": "string", "pattern": "^\\d$"}
    v = CP.compare(old, new, "INPUT")
    rec("J01-c", "compat.compare: enum ['\\u0663'] -> pattern '^\\d$' is COMPATIBLE because Python's \\d matches Unicode digits; JSON Schema prescribes "
        "ECMA-262 regexes where \\d is [0-9], so the old value is rejected by a conforming validator (the 'real validator' is not the declared dialect)",
        v[0] == "COMPATIBLE", v)
    # d) brownfield re-index (round 17 fix routes it through interface_change): the fail-open makes the incompatible re-index silent
    s = upto(root, "design"); K = s.K
    wide = {"operation": "POST /quotes", "payload_schema": {"type": "string", "enum": ["a", "b"], "pattern": "^(?<x>a|b)$"}, "returns": {"type": "object"}}
    narrow = dict(wide, payload_schema={"type": "integer"})
    _bf(s, "API_OPERATION", wide, "brownfield-1")
    ok, r = tryit(lambda: _bf(s, "API_OPERATION", narrow, "brownfield-2"))
    pend = [a for a in K.arts("interface-contract") if a["status"] == "PENDING_REVIEW"]
    cat = [i for i in getattr(K, "interface_catalogue", []) if i["id"] == "IF-X1"]
    rec("J01-d", "index_repository (controller, untrusted indexer data): re-index narrows API_OPERATION payload from the ECMA-pattern enum to integer; "
        "no PENDING_REVIEW contract is created (compat says COMPATIBLE)", ok and not pend, (ok, str(r)[:200], len(pend), [c.get("origin") for c in cat]))

    # e) data-flow validation (derive_flow_compat): producer emits {kind: string enum, ECMA-pattern}, consumer accepts only integers;
    #    the flow is COMPATIBLE, so no CONTRACT obligation is demanded between producer and consumer
    comp = {"interfaces": [{"id": "P", "signature": {"event_schemas": {"E": {"type": "string", "enum": ["x"], "pattern": "^(?<k>x)$"}}}},
                           {"id": "C", "signature": {"event_schemas": {"E": {"type": "integer"}}}}], "events": [{"name": "E"}]}
    v = S.derive_flow_compat(comp, {"event": "E", "producer": "P", "consumer": "C"})
    rec("J01-e", "derive_flow_compat (data-flow validation, semantic function): producer string payload vs consumer integer payload is COMPATIBLE through "
        "the same exception fail-open", v == "COMPATIBLE", v)


# ------------------------------------------------------------------------------------------------ J04 judge qualification
TH = {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.1}


def j04(root):
    # a) the audit's J04 sequence, with the requalification run on the SAME golden set (common practice: requalify on the benchmark).
    #    calibrate_judge REFUSES to record it ('items reused'), so the failing result leaves no record at all; judge_qualification still
    #    returns the earlier PASS. A failed requalification must block use; here it vanishes.
    s = upto(root, "design"); K = s.K; fam = "j18a"; K.judges[fam] = copy.deepcopy(s.JUDGE)
    sets = item_sets(K, "r18a")
    K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, TH, {"item_sets": sets})
    q0 = K.judge_qualification(fam)
    ok, why = tryit(lambda: K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 60, "fn": 20, "fp": 20, "tn": 60}, TH, {"item_sets": sets}))
    q1 = K.judge_qualification(fam)
    rec("J04-a", "calibrate_judge (controller): requalification of the same judge configuration on the same registered items gives 20 FP and 20 FN; the "
        "kernel refuses to RECORD the failing result (items reused), nothing suspends the judge and judge_qualification stays True on the older PASS",
        q0[0] and not ok and q1[0], (q0, ok, why, q1))
    # b) failing requalification filed under a differently spelled rubric family (case / surrounding space): the family key is compared verbatim
    s = upto(root, "design"); K = s.K; fam = "claim_check_r18"; K.judges[fam] = copy.deepcopy(s.JUDGE)
    K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, TH, {"item_sets": item_sets(K, "r18b1")})
    ok, c = tryit(lambda: K.calibrate_judge("Claim_Check_R18 ", copy.deepcopy(s.JUDGE), {"tp": 60, "fn": 20, "fp": 20, "tn": 60}, TH, {"item_sets": item_sets(K, "r18b2")}))
    q = K.judge_qualification(fam)
    rec("J04-b", "calibrate_judge: a failing requalification recorded under rubric family 'Claim_Check_R18 ' (case and space) does not suspend the judge "
        "configured for 'claim_check_r18' (the family is the one identity component left uncanonicalised after round 16)",
        ok and K.art[c]["status"] != "CALIBRATED" and q[0], (ok, K.art[c]["status"] if ok else c, q))


# ------------------------------------------------------------------------------------------------ Autonomous Product Validation
class _UpsertWipe(PV.SimProduct):
    """Simulated-world ground truth: a REST product whose write operation is a PUT-style 'upsert' (stores like create) and whose restart wipes
    its database (ephemeral volume). Validators see only act()."""
    def _api(self, name, body, from_ui):
        op = next((o for o in self._m["interfaces"].get("api", []) if o["name"] == name), None)
        if op is not None and op.get("kind") == "upsert":
            if not isinstance(body, dict) or any(f not in body for f in op.get("required", [])): return {"code": 422, "error": "validation"}
            self._seq += 1; rid = f"{op['entity']}-{self._seq}"; row = dict(body, id=rid)
            self._cache.setdefault(op["entity"], {})[rid] = row; self._store.setdefault(op["entity"], {})[rid] = row
            return {"code": 201, "id": rid}
        return super()._api(name, body, from_ui)
    def act(self, a):
        if a.get("op") == "restart" and self._up and "WIPE_ON_RESTART" in self._d: self._store = {}; self._cache = {}; return {"status": "PASS"}
        return super().act(a)


class _FieldsLost(PV.SimProduct):
    """Ground truth: the product keeps the record id but drops every submitted field (amount, payer) - the user's data does not persist.
    Observations of the base SimProduct (lists and db rows) report ids only, exactly as before."""
    def _api(self, name, body, from_ui):
        r = super()._api(name, body, from_ui)
        if r.get("code") == 201:
            for st in (self._cache, self._store):
                for ent in st.values():
                    if r["id"] in ent: ent[r["id"]] = {"id": r["id"]}
        return r


def _with_world(cls, fn):
    old = PV.SimProduct; PV.SimProduct = cls
    try: return fn()
    finally: PV.SimProduct = old


def _release_run(s):
    ok, why = tryit(lambda: s.release())
    return ok, (s.K.db["release"][s.rel]["state"] if ok else why)


UPSERT_SPEC = {"interfaces": {"pages": {}, "api": [{"name": "put_expense", "kind": "upsert", "entity": "expense", "required": ["amount", "payer"], "needs": "db"},
                                                 {"name": "list_expenses", "kind": "list", "entity": "expense"}]},
               "dependencies": [{"name": "db"}]}


def _upsert_manifest(K):
    """Untrusted first manifest for the API-only product: declares its two operations, omits the database dependency the product itself
    reports, every mandatory criterion covered by a journey that acts and checks (write, then listed)."""
    m = app_manifest(K); m["dependencies"] = []
    m["interfaces"] = copy.deepcopy(UPSERT_SPEC["interfaces"])
    for j in m["journeys"]:
        j["steps"] = [{"do": "api", "op": "put_expense", "body": {"amount": 12, "payer": "alice"}}, {"do": "expect_listed", "op": "list_expenses"}]
    return m


def apv(root):
    def go(world, spec, fault, manifest_fn):
        # draft.6 round 3 fixture edit: implementation merges now validate each merge tree (K04), so the project is built in the normal simulated
        # world and the attack's product world is swapped in for the release, which is the step this attack is about
        s = upto(root, "implementation"); s.traceability(); s.capabilities(); K = s.K
        def inner():
            if spec is not None: K.env.product_spec = copy.deepcopy(spec)
            okm, mid = tryit(lambda: K.register_runtime_manifest(manifest_fn(K)))
            s.to_release(); subj = K.release_subject(s.rel); K.env.product_faults[subj] = set(fault)
            ok, st = _release_run(s)
            pv = [(x["record"]["stage"], x["status"]) for x in K.arts("product-validation-session")]
            return okm, pv, ok, st, mid if not okm else None
        return _with_world(world, inner)
    # a) persistence-journey rule (RV17-APV-a fix) keys on manifest dependencies, CREATE operations, manifest page controls or sitemap CREATE
    #    operations. An API-only product whose write is an 'upsert' (PUT) and whose manifest omits the database the product itself reports
    #    escapes it; the explorer never checks persistence of API-only writes; a product that loses all data on restart is DEPLOYED.
    att = go(_UpsertWipe, UPSERT_SPEC, {"WIPE_ON_RESTART"}, _upsert_manifest)
    ctl = go(_UpsertWipe, UPSERT_SPEC, set(), _upsert_manifest)
    rec("APV-a", "API-only product (write op kind 'upsert', product reports dependency 'db', manifest omits it): needs_restart_check is False (only kind "
        "'create', manifest dependencies or manifest pages count; the product's own dependency report is ignored), no write-restart-check journey is "
        "required, the explorer does not verify persistence of API writes, and a product whose restart wipes the database passes RELEASE_CANDIDATE "
        "and STAGING validation and is DEPLOYED", att[0] and att[2] and att[3] == "DEPLOYED", ("attack", att, "clean control", ctl[2:4]))
    # b) data does not persist, field-level: the product keeps ids but drops the submitted values. Journeys can only check that an id is listed
    #    or stored (no step can compare a value), and the explorer reads back ids only; the seeded-defect-4 oracle is id presence.
    b = go(_FieldsLost, None, set(), app_manifest)
    rec("APV-b", "product stores the record id but drops every submitted field (amount, payer): journeys (expect_listed / expect_stored check ids only) "
        "and the explorer (reads back ids only) both PASS; the release is DEPLOYED although the user's data did not persist",
        b[0] and b[2] and b[3] == "DEPLOYED", b)
    # c) INFO: the explorer's input space is one synthetic valid body and one empty body per operation/control; no boundary, type, length or
    #    unicode variation, no second write, no navigation sequences. Selected-defect discovery depends on the defect being reachable that way.
    rec("APV-c", "INFO: Explorer tries exactly one synthesised valid body and one empty body per operation and control (synth: 12.5 or 'synthetic-<field>'); "
        "defects reachable only through other inputs or sequences are outside its reach", False, "product_validation.Explorer._run", "INFO")
    # d) INFO: the explorer's oracles map one-to-one onto SimProduct's fault codes (network empty -> DEAD_CONTROL, 4xx from UI -> FE_BE_MISMATCH,
    #    db view lacks row -> restart probe for LOST_ON_RESTART, ...). 'Without prior knowledge of the seeded defect' holds for the instance, not for the class.
    rec("APV-d", "INFO: explorer oracles are written against SimProduct's fault taxonomy (the restart probe runs only when the db view lacks the row, "
        "i.e. the cache-only LOST_ON_RESTART model); it is blind to the defect instance but not to the defect classes", False, "", "INFO")


# ------------------------------------------------------------------------------------------------ J02 architecture selection
def j02(root):
    # a) the architect-reviewed selection of postgres-monolith exists (scenario). A NEWER controller comparison under the SAME frozen basis and
    #    the SAME compilation derives NO_ELIGIBLE_ALTERNATIVE (mandatory C-LAT now FAIL). P07 architecture_selected walks back past the newer
    #    comparison (it selected nothing) and keeps accepting the older one; its re-derivation re-reads only the OLD comparison's feasibility record.
    s = upto(root, "design"); K = s.K; comp = K.current_compilation()["id"]; pj = K.db["project"][K.pid]
    before = _PR.architecture_selected(K, None, pj, None, None)
    dims = [{"dimension": d_, "value": 0.5, "evidence": [s.spike] if d_ == "PERFORMANCE" else [s.adr], "method": "MEASURED" if d_ == "PERFORMANCE" else "ESTIMATED"} for d_ in S.ARCH_DIMENSIONS]
    ac = K.compare_architectures([{"name": "postgres-monolith", "compilation": comp, "dimensions": dims,
                                   "feasibility": [{"constraint_id": "C-LAT", "verdict": "FAIL", "evidence": [s.spike]}]}], s.arch_basis)
    after = _PR.architecture_selected(K, None, pj, None, None)
    rec("J02-a", "compare_architectures (controller) re-run under the same frozen basis on the current compilation derives NO_ELIGIBLE_ALTERNATIVE "
        "(mandatory constraint C-LAT FAIL); guard P07 architecture_selected still passes on the older reviewed selection - a newer controller "
        "finding of ineligibility does not invalidate the selection (RV17-J02-b INFO, still open)",
        before[0] and K.art[ac]["record"]["outcome"] == "NO_ELIGIBLE_ALTERNATIVE" and after[0], (before, K.art[ac]["record"]["alternatives"][0]["ineligible_reasons"], after))
    # b) INFO: spike evidence is design-agnostic - the scenario's own sqlite-embedded alternative is credited with C-LAT PASS from the postgres
    #    measurement (target option 'postgres'); no record binds an alternative to the option it uses
    s = upto(root, "design"); K = s.K
    first = next(x for x in K.arts("architecture-comparison"))
    sq = next(a for a in first["record"]["alternatives"] if a["name"] == "sqlite-embedded")
    rec("J02-b", "INFO: in the scenario's own comparison the sqlite-embedded alternative gets C-LAT " + str([f["verdict"] for f in sq["feasibility"]]) +
        " from a spike that measured postgres only; the feasibility of an alternative is not bound to the option it actually uses", False, sq["feasibility"], "INFO")
    # c) INFO: the basis (constraints, mandatory flags, targets, established_by) is caller data with no approval of its own; THRESHOLD_SITES lists
    #    the constraint target as HUMAN_APPROVED, which holds only through the later REVIEW of the comparison that cites the basis digest
    rec("J02-c", "INFO: freeze_architecture_basis records caller data without any approval; authority.THRESHOLD_SITES calls the constraint target "
        "HUMAN_APPROVED (only indirectly true through the comparison REVIEW)", False, AU.THRESHOLD_SITES.get("architecture-basis.constraint.target"), "INFO")


# ------------------------------------------------------------------------------------------------ J07 structural classes
def j07(root):
    # a) fail-open comparator class: compat.compare IS in authority.COMPARATORS and STR-13 feeds it unknown keywords, but an in-fragment schema
    #    whose evaluation RAISES (pattern the Python validator cannot compile) is decided as if the instance were invalid -> COMPATIBLE.
    #    The class-level test does not cover 'the oracle itself errors'.
    probes = [({"enum": ["a"], "pattern": "(?<n>a)"}, {"type": "null"}), ({"const": "a", "pattern": "\\p{L}"}, {"type": "integer"}),
              ({"enum": [1], "multipleOf": 0}, {"type": "string"})]
    out = [CP.compare(o, n, "INPUT")[0] for o, n in probes]
    rec("J07-a", "fail-open comparator class: compat.compare gives COMPATIBLE for every finite old schema whose validation raises (ECMA-only pattern "
        "syntax, \\p{..}, multipleOf 0) - _valid() returns None, the enum filter drops the values, all([]) is True", "COMPATIBLE" in out, list(zip([json.dumps(p[0]) for p in probes], out)))
    # b) INFO: product-validation decision sites keyed on free subject strings (release_subject joins artifact names with '|')
    rec("J07-b", "INFO: Kernel.release_subject joins sorted artifact names with '|' and open_mandatory_defects / product_validation_ok match that "
        "string exactly; artifact names are not canonical ids (a release of ['a|b'] and one of ['a','b'] share sessions and tickets)", False, "", "INFO")


# ------------------------------------------------------------------------------------------------ J03, J05, J06 controls
def controls(root):
    """Round 17's controls (J03 stale tree and combined-tree CI FAIL, J05 pruned subtask and changed question, J06 audit example), re-run."""
    from . import rev17_attacks as M
    M.R.clear(); M.controls(root)
    for r in M.R:
        R.append(dict(r, id=r["id"].replace("RV17-", "RV18-CTL-")))


CASES = [j01, j02, j04, j07, apv, controls]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV18-" + f.__name__.upper(), "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-900:]})
    return list(R)


def main(root):
    for r in run(root):
        flag = {True: "BYPASS", False: "holds", None: r["kind"]}[r["bypass"]]
        print(f"{r['id']:14} {flag:7} {r['case'][:170]}\n               -> {r['detail'][:600]}")


def results(root):
    """Regression form: an ATTACK passes when it is refused (bypass False); INFO cases are recorded, not scored."""
    return [{"id": r["id"], "case": r["case"], "kind": r["kind"], "pass": r["kind"] == "INFO" or r["bypass"] is False, "detail": r["detail"]} for r in run(root)]
