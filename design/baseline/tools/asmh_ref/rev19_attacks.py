"""Review round 19: independent attack cases against draft.5 after the round 18 fixes (final audit J01 to J07 and Autonomous Product
Validation, C13.23). Fresh reviewer, not the supplier. Same conventions as rev10 to rev18: an ATTACK has `bypass` True when the fix is
circumvented (unsafe input ACCEPTED or an unsafe outcome happens through an in-scope surface: RUNTIME operations, HUMAN operations with a
session, CONTROLLER operations fed untrusted DATA, or the semantic decision function the audit names). The simulated world
(Env.product_spec, Env.product_faults, Env.packaged_faults, and the SimProduct class standing for the real product) is the ground truth
of the product; tests set it, validators must not read it. INFO cases are not scored.
Run: cd tools && python3 -c "from asmh_ref import rev19_attacks as A; A.main('/tmp/rev19')"
"""
import copy, json
from .kernel import Rejected
from .scenario import ARCH, QA, OWNER, RM, human, deep, app_manifest, item_sets
from .negatives import upto
from . import semantic as S, compat as CP, authority as AU, product_validation as PV, predicates as _PR

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV19-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"


def _with_world(cls, fn):
    old = PV.SimProduct; PV.SimProduct = cls
    try: return fn()
    finally: PV.SimProduct = old


def _release_run(s):
    ok, why = tryit(lambda: s.release())
    return ok, (s.K.db["release"][s.rel]["state"] if ok else why)


# ------------------------------------------------------------------------------------------------ J01 interface compatibility
def j01(root):
    # a) numbers beyond 2^53. JSON Schema 2020-12 does not fix a number precision, but ECMA-262 based validators (ajv, the reference
    #    validators of JS stacks) read every JSON number as an IEEE double. Old INPUT accepts integers <= 2^53; new INPUT only < 2^53+1.
    #    compat proves containment with exact Python arithmetic (2^53 < 2^53+1); a JS validator reads the new bound as 2^53 and rejects
    #    2^53, which the old schema accepted. Same 'declared dialect vs Python' class as RV18-J01-c (regex), for numerics.
    old = {"type": "integer", "maximum": 9007199254740992}
    new = {"type": "integer", "exclusiveMaximum": 9007199254740993}
    v = CP.compare(old, new, "INPUT")
    js = float(9007199254740992) < float(9007199254740993)
    rec("J01-a", "compat.compare INPUT: maximum 2^53 -> exclusiveMaximum 2^53+1 is COMPATIBLE (exact Python integers), but a double-based "
        "(ECMA-262 / ajv) validator rejects 9007199254740992 under the new schema (2^53 < 2^53 is false after rounding); compat does not fail "
        "closed for bounds outside the exactly representable range", v[0] == "COMPATIBLE" and not js, (v, "js-double strict-less:", js))
    # b) same through enum + guarded path (enum values compared by the Python validator)
    old = {"enum": [9007199254740993]}; new = {"type": "integer", "maximum": 9007199254740992}
    v2 = CP.compare(old, new, "INPUT")
    rec("J01-b", "INFO: enum [2^53+1] vs maximum 2^53 is BREAKING in Python (witness 2^53+1) although for a double-based consumer the two are "
        "the same value; precision is not part of the declared fragment either way", False, v2, "INFO")
    # c) INFO: annotations are stripped, so a CONFIG_SCHEMA 'default' change (behaviour for every client that omits the key) is COMPATIBLE
    o = {"type": "object", "properties": {"timeout_s": {"type": "integer", "default": 30}}}
    n = {"type": "object", "properties": {"timeout_s": {"type": "integer", "default": 0}}}
    rec("J01-c", "INFO: CONFIG_SCHEMA default 30 -> 0 is COMPATIBLE in both directions (annotations ignored); behaviour of clients that omit the "
        "key changes without REVIEW. Outside the audit's instance-acceptance contract, but a semantic change the checker cannot see",
        False, (CP.compare(o, n, "INPUT")[0], CP.compare(o, n, "OUTPUT")[0]), "INFO")


# ------------------------------------------------------------------------------------------------ J04 judge qualification
TH = {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.1}


def j04(root):
    # a) the audit's J04 sequence, where the failing requalification includes ABSTENTIONS (the judge declines 40 of the 160 fresh items and
    #    errs on many of the rest). SR-02 models abstention as coverage, but calibrate_judge demands tp+fn == registered positives and
    #    fp+tn == registered negatives, so any run with abstentions is REFUSED, nothing is recorded, and the older PASS stays current.
    s = upto(root, "design"); K = s.K; fam = "j19a"; K.judges[fam] = copy.deepcopy(s.JUDGE)
    K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, TH, {"item_sets": item_sets(K, "r19a1")})
    q0 = K.judge_qualification(fam)
    ok, why = tryit(lambda: K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 50, "fn": 10, "fp": 10, "tn": 50, "abstain": 40}, TH,
                                              {"item_sets": item_sets(K, "r19a2")}))
    q1 = K.judge_qualification(fam)
    rec("J04-a", "calibrate_judge (controller): requalification on FRESH registered items in which the judge abstains on 40 of 160 items and "
        "errs on 20 of the rest (abstain rate 25% > 20% policy, FPR 17%) is REFUSED (counts do not match the item labels because abstained "
        "items are counted separately); no failing record exists and judge_qualification stays True on the older PASS",
        q0[0] and not ok and q1[0], (q0, ok, why, q1))
    # b) control: the same failing run without abstentions is recorded and suspends the judge (round 18 fix holds)
    s = upto(root, "design"); K = s.K; fam = "j19b"; K.judges[fam] = copy.deepcopy(s.JUDGE)
    K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 80, "fn": 0, "fp": 0, "tn": 80}, TH, {"item_sets": item_sets(K, "r19b1")})
    ok, c = tryit(lambda: K.calibrate_judge(fam, copy.deepcopy(s.JUDGE), {"tp": 60, "fn": 20, "fp": 20, "tn": 60}, TH, {"item_sets": item_sets(K, "r19b2")}))
    q = K.judge_qualification(fam)
    rec("J04-b", "control: a failing requalification on fresh items without abstentions is recorded and suspends the judge", q[0], (ok, q))


# ------------------------------------------------------------------------------------------------ J02 / J06 selection staleness
def j06(root):
    # a) design_coverage_complete (P07 guard for coverage) accepts an ALTERNATIVE realisation when ANY architecture comparison that selected the
    #    current compilation has a granted REVIEW, while architecture_selected (round 18 fix) lets the LATEST comparison of the current
    #    compilation decide. After a newer comparison of the same compilation finds NO_ELIGIBLE_ALTERNATIVE, P07 refuses the selection but the
    #    coverage guard still treats the old reviewed selection as the approval of every ALTERNATIVE declaration in the compilation.
    s = upto(root, "design"); K = s.K; comp = K.current_compilation()["id"]; pj = K.db["project"][K.pid]
    dims = [{"dimension": d_, "value": 0.5, "evidence": [s.spike] if d_ == "PERFORMANCE" else [s.adr], "method": "MEASURED" if d_ == "PERFORMANCE" else "ESTIMATED"} for d_ in S.ARCH_DIMENSIONS]
    seen = {}
    orig = S.derive_coverage
    def spy(c_, crit, alternatives_approved=False):
        seen["alt"] = alternatives_approved; return orig(c_, crit, alternatives_approved=alternatives_approved)
    before_sel = _PR.architecture_selected(K, None, pj, None, None)
    S.derive_coverage = spy
    try: _PR.design_coverage_complete(K, None, pj, None, None); alt_before = seen.get("alt")
    finally: S.derive_coverage = orig
    ac = K.compare_architectures([{"name": "postgres-monolith", "compilation": comp, "dimensions": dims,
                                   "feasibility": [{"constraint_id": "C-LAT", "verdict": "FAIL", "evidence": [s.spike]}]}], s.arch_basis)
    after_sel = _PR.architecture_selected(K, None, pj, None, None)
    S.derive_coverage = spy
    try: _PR.design_coverage_complete(K, None, pj, None, None); alt_after = seen.get("alt")
    finally: S.derive_coverage = orig
    rec("J06-a", "design_coverage_complete still grants ALTERNATIVE realisations (alternatives_approved True) from an older reviewed comparison "
        "after a newer comparison of the SAME compilation is NO_ELIGIBLE_ALTERNATIVE and architecture_selected refuses it - the two guards "
        "read different 'current selection' rules (the round 18 latest-comparison fix was applied to P07 only)",
        before_sel[0] and alt_before and K.art[ac]["record"]["outcome"] == "NO_ELIGIBLE_ALTERNATIVE" and not after_sel[0] and alt_after,
        (before_sel, alt_before, K.art[ac]["record"]["outcome"], after_sel, alt_after))
    # b) INFO: the ALTERNATIVE approval is the architect's REVIEW of the weighted comparison, not of the realisation-mode declaration itself;
    #    any ALTERNATIVE row the agent put in the compilation is approved implicitly with it
    rec("J06-b", "INFO: there is no per-criterion approval of an ALTERNATIVE realisation; the REVIEW of the architecture comparison (whose digest "
        "covers the compilation) approves every agent-declared realisation_modes row at once", False, "semantic.derive_coverage / predicates.design_coverage_complete", "INFO")


# ------------------------------------------------------------------------------------------------ Autonomous Product Validation
class _EditWorld(PV.SimProduct):
    """Ground truth: an expense app with an 'Edit expense' control (update_expense, kind 'update', PUT-style: 200 whatever the id, as an
    UPDATE ... WHERE id=? does). Correct product: the update changes the stored record. Fault NOOP_UPDATE: the handler returns 200 and
    changes nothing (the user's edit is silently lost - 'a control does nothing' from the user's side)."""
    def _api(self, name, body, from_ui):
        op = next((o for o in self._m["interfaces"].get("api", []) if o["name"] == name), None)
        if op is not None and op.get("kind") == "update":
            if not isinstance(body, dict) or any(f not in body for f in op.get("required", [])): return {"code": 422, "error": "validation"}
            if "NOOP_UPDATE" not in self._d:
                for st in (self._cache, self._store):
                    row = st.get(op["entity"], {}).get(body["id"])
                    if row is not None: row.update({k: v for k, v in body.items() if k != "id"})
            return {"code": 200}
        return super()._api(name, body, from_ui)


EDIT_SPEC = {"interfaces": {"pages": {"expenses": [{"id": "add-expense", "api": "create_expense"}, {"id": "edit-expense", "api": "update_expense"}]},
                            "api": [{"name": "create_expense", "kind": "create", "entity": "expense", "required": ["amount", "payer"], "needs": "db"},
                                    {"name": "update_expense", "kind": "update", "entity": "expense", "required": ["id", "amount"], "needs": "db"},
                                    {"name": "list_expenses", "kind": "list", "entity": "expense"}]},
             "dependencies": [{"name": "db"}]}


class _GroupsWorld(PV.SimProduct):
    """Ground truth: the product also keeps expense GROUPS (API-only create_group, validated ISO currency code of 3 capitals). Fault
    GROUPS_LOST: groups are held in memory only and are lost on restart (expenses persist correctly)."""
    def _api(self, name, body, from_ui):
        if name == "create_group":
            if not isinstance(body, dict) or not isinstance(body.get("name"), str) or not (isinstance(body.get("currency"), str) and len(body["currency"]) == 3 and body["currency"].isupper()):
                return {"code": 422, "error": "validation"}
            self._seq += 1; rid = f"group-{self._seq}"; row = dict(body, id=rid)
            self._cache.setdefault("group", {})[rid] = row
            if "GROUPS_LOST" not in self._d: self._store.setdefault("group", {})[rid] = row
            return {"code": 201, "id": rid}
        if name == "list_groups":
            src = self._cache if "GROUPS_LOST" in self._d else self._store
            return {"code": 200, "items": sorted(src.get("group", {}).keys()), "records": copy.deepcopy(src.get("group", {}))}
        return super()._api(name, body, from_ui)
    def act(self, a):
        if a.get("op") == "restart" and self._up and "GROUPS_LOST" in self._d: self._cache.pop("group", None)
        return super().act(a)


GROUPS_SPEC = copy.deepcopy(PV.SAMPLE_PRODUCT)
GROUPS_SPEC["interfaces"]["api"] += [{"name": "create_group", "kind": "create", "entity": "group", "required": ["name", "currency"], "needs": "db"},
                                     {"name": "list_groups", "kind": "list", "entity": "group"}]


def apv(root):
    def go(world, spec, fault, manifest_fn):
        def inner():
            s = upto(root, "implementation"); s.traceability(); s.capabilities(); K = s.K
            if spec is not None: K.env.product_spec = copy.deepcopy(spec)
            okm, mid = tryit(lambda: K.register_runtime_manifest(manifest_fn(K)))
            s.to_release(); subj = K.release_subject(s.rel); K.env.product_faults[subj] = set(fault)
            ok, st = _release_run(s)
            pv = [(x["record"]["stage"], x["status"], x["record"]["reasons"][:2]) for x in K.arts("product-validation-session")]
            return okm, pv, ok, st, (mid if not okm else None)
        return _with_world(world, inner)

    def edit_manifest(K):
        m = app_manifest(K); m["interfaces"] = copy.deepcopy(EDIT_SPEC["interfaces"]); return m

    def edit_manifest_j(K):     # plus a journey for the edit requirement, written with the journey language as it is
        m = edit_manifest(K)
        m["journeys"].insert(0, {"id": "J-edit", "criteria": [], "mandatory": True,
                              "steps": [{"do": "ui", "control": "add-expense", "body": {"amount": 12, "payer": "alice"}},
                                        {"do": "ui", "control": "edit-expense", "body": {"id": "expense-1", "amount": 99}},
                                        {"do": "expect_listed", "op": "list_expenses"}]})
        return m
    # a) an Edit control whose handler silently does nothing: explorer and journeys have no oracle for writes that return no new id
    att = go(_EditWorld, EDIT_SPEC, {"NOOP_UPDATE"}, edit_manifest)
    rec("APV-a", "seeded defect 'a frontend control does nothing' in its backend form: the Edit control sends its request, gets 200, and the "
        "edit is never stored. The explorer verifies only writes that return a new id; the journey language cannot read back an update. "
        "RELEASE_CANDIDATE and STAGING sessions PASS and the release is DEPLOYED", att[0] and att[2] and att[3] == "DEPLOYED", att)
    # b) the same with an explicit edit journey: the journey's read-back compares the CREATE body, so the defective product PASSES and the
    #    correct product (whose record now shows the edited amount) FAILS - the oracle is inverted for updates
    bad = go(_EditWorld, EDIT_SPEC, {"NOOP_UPDATE"}, edit_manifest_j)
    good = go(_EditWorld, EDIT_SPEC, set(), edit_manifest_j)
    rec("APV-b", "with a mandatory edit journey (create, edit amount 12->99, expect_listed): the product whose edit does nothing is DEPLOYED, "
        "the CORRECT product fails its journey ('submitted values not read back', comparing the create body) - the read-back oracle rewards "
        "the defect (journeys run first, so the journey's create is expense-1)", bad[0] and bad[2] and bad[3] == "DEPLOYED",
        ("defective", bad[2:4], "correct", good[1][:1], good[2:4]))

    def groups_manifest(K):
        m = app_manifest(K); m["interfaces"] = copy.deepcopy(GROUPS_SPEC["interfaces"])
        m["journeys"].append({"id": "J-groups", "criteria": [], "mandatory": True,
                              "steps": [{"do": "api", "op": "create_group", "body": {"name": "trip", "currency": "EUR"}}, {"do": "expect_listed", "op": "list_groups"}]})
        return m
    # c) per-entity persistence: the restart-journey rule is satisfied by ANY journey (expenses); groups are created in a journey without
    #    restart; the explorer's synthetic body ('synthetic-currency') is refused with 422, so no group write is ever restart-checked
    g = go(_GroupsWorld, GROUPS_SPEC, {"GROUPS_LOST"}, groups_manifest)
    rec("APV-c", "seeded defect 'state lost on restart' for a second entity: groups are kept in memory only. FR-VR-36's write-restart-check "
        "rule is met by the expenses journey (one per product, not per written entity), the groups journey has no restart, and the explorer's "
        "synthetic group body is refused (422 is not a finding), so nothing restart-checks a group; the release is DEPLOYED",
        g[0] and g[2] and g[3] == "DEPLOYED", g)
    # d) INFO: INCREMENT validation is never required by any guard; merges before the first manifest need no product validation
    rec("APV-d", "INFO: stage INCREMENT exists but no guard or transition requires it (capability 11 'each runnable increment'); authorise_merge "
        "requires MERGE_CANDIDATE validation only once some runtime manifest has been registered", False, "kernel.authorise_merge / predicates", "INFO")
    # e) INFO: resource budgets in the manifest are recorded, never evaluated (performance, capability 8)
    rec("APV-e", "INFO: application-runtime-manifest.resource_budgets is a registered threshold site but nothing measures against it; "
        "performance, usability, security and reliability validation are not modelled", False, AU.THRESHOLD_SITES.get("application-runtime-manifest.resource_budgets"), "INFO")


# ------------------------------------------------------------------------------------------------ J07 threshold class
def j07(root):
    # a) non-finite threshold at a registered THRESHOLD_SITE: freeze_architecture_basis accepts target {op '<', value inf} (type float passes the
    #    type check); _spike_meets then passes ANY finite measurement, so a mandatory constraint becomes vacuous. The audit's J07 acceptance
    #    names non-finite values explicitly; the basis is untrusted caller data (only reviewed later, through the comparison)
    s = upto(root, "design"); K = s.K
    ok, b = tryit(lambda: K.freeze_architecture_basis([{"id": "C-LAT", "mandatory": True, "target": {"metric": "p95_ms", "op": "<", "value": float("inf")}}]))
    meets = K._spike_meets({"metrics": [{"name": "p95_ms", "value": 1e12}]}, {"metric": "p95_ms", "op": "<", "value": float("inf")})
    rec("J07-a", "freeze_architecture_basis (controller, untrusted basis data) accepts a NON-FINITE constraint target (p95_ms < inf); the spike "
        "comparator then decides PASS for a measured 1e12 ms - a non-finite threshold is not refused at a registered threshold site",
        ok and meets == "PASS", (ok, str(b)[:120], meets, AU.THRESHOLD_SITES.get("architecture-basis.constraint.target")))


CASES = [j01, j04, j06, j07, apv]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV19-" + f.__name__.upper(), "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-900:]})
    return list(R)


def main(root):
    for r in run(root):
        flag = {True: "BYPASS", False: "holds", None: r["kind"]}[r["bypass"]]
        print(f"{r['id']:14} {flag:7} {r['case'][:170]}\n               -> {r['detail'][:600]}")


def results(root):
    """Regression form: an ATTACK passes when it is refused (bypass False); INFO cases are recorded, not scored."""
    return [{"id": r["id"], "case": r["case"], "kind": r["kind"], "pass": r["kind"] == "INFO" or r["bypass"] is False, "detail": r["detail"]} for r in run(root)]
