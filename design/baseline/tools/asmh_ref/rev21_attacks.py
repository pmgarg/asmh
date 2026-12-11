"""Review round 21: independent attack cases against draft.5 after the round 20 STRUCTURAL REDESIGN (shared expected-state model,
one current-evidence resolver, differential schema test). Fresh reviewer, not the supplier. Same conventions as rev10 to rev20: an
ATTACK has `bypass` True when the fix is circumvented (unsafe input ACCEPTED or an unsafe outcome happens through an in-scope surface:
RUNTIME operations, HUMAN operations with a session, CONTROLLER operations fed untrusted DATA, or the semantic decision function the
audit names). The simulated world (Env.product_spec, Env.product_faults, Env.packaged_faults, and SimProduct subclasses standing for the
real product) is the ground truth of the product; tests set it, validators must not read it. INFO cases are not scored.
Run: cd tools && python3 -c "from asmh_ref import rev21_attacks as A; A.main('/tmp/rev21')"
"""
import copy, json
from .kernel import Rejected
from .scenario import app_manifest, human, QA, OWNER, ARCH
from .negatives import upto
from . import semantic as S, compat as CP, product_validation as PV

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV21-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})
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


def _go(root, world, fault, manifest_fn, spec=None):
    """Full scenario to release with product ground truth `spec`, product class `world` and faults `fault` on the release artifacts."""
    def inner():
        s = upto(root, "implementation"); s.traceability(); s.capabilities(); K = s.K
        if spec is not None: K.env.product_spec = copy.deepcopy(spec)
        okm, mid = tryit(lambda: K.register_runtime_manifest(manifest_fn(K)))
        s.to_release(); subj = K.release_subject(s.rel); K.env.product_faults[subj] = set(fault)
        ok, st = _release_run(s)
        pv = [(x["record"]["stage"], x["status"], x["record"]["reasons"][:2]) for x in K.arts("product-validation-session")]
        return okm, pv, ok, st, (mid if not okm else None)
    return _with_world(world, inner)


# ------------------------------------------------------------------------------------------------ Autonomous Product Validation
SEARCH_SPEC = {"interfaces": {"pages": {"expenses": [{"id": "add-expense", "api": "create_expense"}]},
                              "api": [{"name": "create_expense", "kind": "create", "entity": "expense", "required": ["amount", "payer"], "needs": "db"},
                                      {"name": "search_expenses", "kind": "search", "entity": "expense"}]},
               "dependencies": [{"name": "db"}]}


class _SearchIndexWorld(PV.SimProduct):
    """Ground truth: an expense app whose ONLY user-visible listing is a search endpoint (kind 'search', a READ kind) backed by an
    in-memory index. Correct product: the index holds every stored expense. Fault SEARCH_EMPTY: the index is never filled, so users never
    see any expense although each one is stored in the database ('data does not persist' as users see it / 'a control does nothing')."""
    def _api(self, name, body, from_ui):
        op = next((o for o in self._m["interfaces"].get("api", []) if o["name"] == name), None)
        if op is not None and op.get("kind") == "search":
            rows = {} if "SEARCH_EMPTY" in self._d else copy.deepcopy(self._store.get(op.get("entity"), {}))
            return {"code": 200, "items": sorted(rows), "records": rows}
        return super()._api(name, body, from_ui)


class _PageRowsWorld(PV.SimProduct):
    """Ground truth: the sample expense app whose 'expenses' page also renders a table of the expenses (what the user sees). Correct
    product: the table shows every listed expense. Fault PAGE_EMPTY: the frontend reads a field the backend does not send, so the
    table is always empty while the API and the database are correct."""
    def act(self, a):
        o = super().act(a)
        if a.get("op") == "page" and o.get("status") == "PASS":
            rows = [] if "PAGE_EMPTY" in self._d else sorted(self._cache.get("expense", {}))
            o = dict(o, rows=rows)
        return o


def _search_manifest(K):
    m = app_manifest(K)
    m["interfaces"] = copy.deepcopy(SEARCH_SPEC["interfaces"])
    steps = [{"do": "ui", "control": "add-expense", "body": {"amount": 12, "payer": "alice"}}, {"do": "expect_listed", "op": "search_expenses"},
             {"do": "expect_stored", "entity": "expense"}, {"do": "restart"}, {"do": "expect_listed", "op": "search_expenses"},
             {"do": "expect_stored", "entity": "expense"}]
    for j in m["journeys"]: j["steps"] = copy.deepcopy(steps)
    return m


GET_SPEC = {"interfaces": {"pages": {"expenses": [{"id": "add-expense", "api": "create_expense"}]},
                           "api": [{"name": "create_expense", "kind": "create", "entity": "expense", "required": ["amount", "payer"], "needs": "db"},
                                   {"name": "list_expenses", "kind": "list", "entity": "expense"},
                                   {"name": "get_expense", "kind": "get", "entity": "expense", "required": ["id"]}]},
            "dependencies": [{"name": "db"}]}


class _GetWorld(PV.SimProduct):
    """Ground truth: the expense app with a detail view get_expense(id) (kind 'get'). Correct product: returns the stored record.
    Fault GET_STALE: the detail view returns the record with amount 0 (wrong value shown on the expense's own page)."""
    def _api(self, name, body, from_ui):
        op = next((o for o in self._m["interfaces"].get("api", []) if o["name"] == name), None)
        if op is not None and op.get("kind") == "get":
            row = self._store.get(op.get("entity"), {}).get((body or {}).get("id")) if isinstance(body, dict) else None
            if row is None: return {"code": 404}
            row = dict(row)
            if "GET_STALE" in self._d: row["amount"] = 0
            return {"code": 200, "record": row}
        return super()._api(name, body, from_ui)


def _get_manifest(K):
    m = app_manifest(K); m["interfaces"] = copy.deepcopy(GET_SPEC["interfaces"]); return m


def apv(root):
    # a) the expected-state model compares only views of kind 'list' (ShadowModel.lists_of); a 'search' view is a READ kind that is never
    #    compared, and an expect_listed step naming it compares nothing (diff() never produces that view name). Product whose only listing
    #    is search and shows nothing: every session PASSES and the release is DEPLOYED.
    good = _go(root, _SearchIndexWorld, set(), _search_manifest, SEARCH_SPEC)
    bad = _go(root, _SearchIndexWorld, {"SEARCH_EMPTY"}, _search_manifest, SEARCH_SPEC)
    rec("APV-a", "defective product: its only user-visible listing (search_expenses, kind 'search') never shows any expense; journeys "
        "'expect_listed search_expenses' and the explorer compare nothing for a non-'list' view, so RELEASE_CANDIDATE and STAGING sessions "
        "PASS and the release is DEPLOYED (LLD/README: 'compares every view with the whole model')",
        bad[0] and bad[2] and bad[3] == "DEPLOYED", ("defective", bad[1], bad[2:4], "correct", good[2:4], bad[4]))
    # b) a detail view (kind 'get') returning a wrong value: reads are called with a synthetic id and never compared with the model
    good = _go(root, _GetWorld, set(), _get_manifest, GET_SPEC)
    bad = _go(root, _GetWorld, {"GET_STALE"}, _get_manifest, GET_SPEC)
    rec("APV-b", "defective product: the expense detail view (get_expense, kind 'get') shows amount 0 for every expense; the explorer calls it "
        "with a synthetic id (404) and never compares a get view with the expected-state model; sessions PASS and the release is DEPLOYED",
        bad[0] and bad[2] and bad[3] == "DEPLOYED", ("defective", bad[1], bad[2:4], "correct", good[2:4], bad[4]))

    # c) the rendered page is a user-visible view too. Product whose expenses page renders its table from a field the backend does not send
    #    (frontend/backend incompatible): the page shows no rows although the API list and the store are right. The explorer reads only the
    #    page's controls; neither journeys nor the expected-state model ever look at what the page displays.
    good = _go(root, _PageRowsWorld, set(), app_manifest)
    bad = _go(root, _PageRowsWorld, {"PAGE_EMPTY"}, app_manifest)
    rec("APV-c", "defective product: the expenses page renders an empty table (frontend reads 'rows', backend sends 'records'); the API list "
        "and the store are correct, so journeys and the explorer (which reads only page controls) PASS and the release is DEPLOYED",
        bad[0] and bad[2] and bad[3] == "DEPLOYED", ("defective", bad[1], bad[2:4], "correct", good[2:4], bad[4]))
    # d) merge without product validation when no runtime manifest has been registered yet (authorise_merge checks APV only 'once a project
    #    has registered a runtime manifest'); FR-VR-37 says validation runs 'at each runnable increment, before a merge candidate is promoted'
    from .final_audit_cases import _ready
    def inner():
        s = upto(root, "design"); K = s.K; t, mr = _ready(s, "3" * 40); K.verify_integration(mr)
        tree = K.art[K.integration_for if False else K.current_integration(mr)["id"]]["record"]["tree"] if K.current_integration(mr) else None
        K.env.product_faults[str(tree)] = {"NO_START"}
        return tryit(lambda: K.authorise_merge(mr))
    ok, why = _with_world(PV.SimProduct, inner)
    rec("APV-d", "INFO: a merge tree whose product cannot start is merged (MERGE intent authorised) because no runtime manifest is registered "
        "yet; the LLD states the 'once a manifest exists' condition, the SRS FR-VR-37 does not, and nothing forces a manifest before the "
        "first merge of a runnable increment (release creation does, P12)", False, (ok, why), "INFO")


# ------------------------------------------------------------------------------------------------ J01 interface compatibility
def _update_exact(s, ni):
    """interface_contract.update through submit (runtime) with the interface given exactly."""
    from .rev14_attacks import _design_via_planner
    K = s.K; dt, tok = _design_via_planner(s)
    body = s.body("interface_contract.update", {"contract": {}}); body["contract"]["interface"] = copy.deepcopy(ni)
    ok, aid = tryit(lambda: K.submit(dt, "interface_contract.update", body, token=tok))
    return ok, (K.art[aid]["status"] if ok else aid), (K.art[aid].get("compat_evidence") if ok else None)


def j01(root):
    from .rev14_attacks import _bf
    # a) interface_change compares ONLY the signature (plus kind and version). The behavioural contract in `semantics` (preconditions,
    #    postconditions, error codes, state effects, idempotency) and the event lists (consumes, produces) are never compared, so a breaking
    #    change there at the SAME version is ACCEPTED as compatible, with no REVIEW. Fail-open comparator: an unexamined part counts as unchanged.
    sig = {"operation": "POST /payments", "payload_schema": {"type": "object", "properties": {"amount": {"type": "number"}}, "required": ["amount"]},
           "returns": {"type": "object"}}
    variants = {
        "a": ("idempotent true -> false (clients that retry now double-charge)", lambda ni: ni["semantics"].update(idempotent=False), {"idempotent": True}),
        "b": ("a new precondition 'caller holds an admin token' (previously valid calls refused)", lambda ni: ni["semantics"].update(preconditions=["member of group", "caller holds an admin token"]), {}),
        "c": ("error code E_INVALID removed and E_LIMIT added (consumers' error handling breaks)", lambda ni: ni["semantics"].update(errors=[{"code": "E_LIMIT", "condition": "over limit"}]), {}),
        "d": ("produces ExpenseAdded -> PaymentDeleted (downstream consumers' event changes)", lambda ni: ni.update(produces=["PaymentDeleted"]), {}),
    }
    for cid, (what, mut, extra) in variants.items():
        s = upto(root, "design"); K = s.K
        base_if = copy.deepcopy(K.current_compilation()["record"]["interfaces"][0])
        old = dict(base_if, id="IF-X1", name="IF-X1", kind="API_OPERATION", signature=dict(copy.deepcopy(sig), event_in="Pay", event_out="Paid"))
        old["semantics"] = dict(old["semantics"], version="1.0", breaking_change_policy="NEW_VERSION", **extra)
        K.index_repository("brownfield-1", {"src/x.py": []}, interfaces=[old])
        ni = copy.deepcopy(old); mut(ni)
        v, err = K.interface_change(old, ni)
        ok, st, ev = _update_exact(s, ni)
        rec(f"J01-{cid}", f"interface_contract.update (runtime submit) of a brownfield API_OPERATION at the SAME version 1.0: {what}; "
            "interface_change compares only the signature, so the change is ACCEPTED as compatible without architect REVIEW",
            ok and st == "ACCEPTED", (ok, st, "verdicts", v, err, "semantics", ni.get("semantics"), "produces", ni.get("produces")))


# ------------------------------------------------------------------------------------------------ J04 judge qualification lifecycle
def j04(root):
    from .scenario import Sim
    # a..c) current.py rule 4 says 'writers record negative results unconditionally; only positive results have preconditions'. calibrate_judge
    #    applies its whole precondition list (E) BEFORE deriving the status, so a requalification run in which the judge clearly FAILED (40 false
    #    positives and 40 false negatives of 160) is REFUSED, not recorded, whenever its data has a bookkeeping defect, and the older PASS stays
    #    the current qualification: judge_qualification() is still True after the failed requalification (the audit's J04 outcome).
    def fresh(s, fam, tag, n=80):
        K = s.K; mk = lambda who, lab: K.register_calibration_items([{"id": f"{fam}-{tag}-{lab[0]}{i}", "content_digest": S.digest([fam, tag, lab, i, K.clock, len(K.art)]), "label": lab} for i in range(n)], human(K, who))
        return [mk(QA, "POSITIVE"), mk(OWNER, "NEGATIVE")]
    cases = {
        "a": ("one verdict lost by the harness (159 decided + 0 abstain for 160 items)", lambda sets: ({"tp": 40, "fn": 40, "fp": 40, "tn": 39}, {"item_sets": sets}, 90)),
        "b": ("abstentions miscounted (abstain 2 reported, 160 decided)", lambda sets: ({"tp": 40, "fn": 40, "fp": 40, "tn": 40, "abstain": 2}, {"item_sets": sets}, 90)),
        "c_info": ("validity period outside policy (valid_for 120)", lambda sets: ({"tp": 40, "fn": 40, "fp": 40, "tn": 40}, {"item_sets": sets}, 120)),
    }
    for cid, (what, mk) in cases.items():
        s = upto(root, "research"); K = s.K; s.calibrate("semantic"); q0 = K.judge_qualification("semantic")
        conf, cs, vf = mk(fresh(s, "semantic", "re" + cid))
        cs = dict(cs, labelled_by=["human:qa", "human:owner"])
        ok, why = tryit(lambda: K.calibrate_judge("semantic", copy.deepcopy(Sim.JUDGE), conf, {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.1}, cs, valid_for=vf))
        q1 = K.judge_qualification("semantic")
        rec(f"J04-{cid}", f"calibrate_judge (controller, untrusted data): a requalification in which the judge FAILED (fp 40/80, fn 40/80) with {what} "
            "is refused instead of recorded; the older PASS stays current and judge_qualification() is still True (contradicts current.py rule 4 "
            "'negative results recorded unconditionally')", q0[0] and (not ok) and q1[0], (q0, ok, why, q1), "INFO" if cid.endswith("_info") else "ATTACK")


# ------------------------------------------------------------------------------------------------ J02 architecture basis
def j02(root):
    from .final_audit_cases import _dims
    from . import predicates as PR
    # a) compare_architectures accepts ANY frozen basis id (it checks only that the basis was frozen for the current criteria), not the
    #    current one (current.basis). B1 has no encryption constraint; B2 (later) makes C-ENC mandatory. Comparing under B1 selects the
    #    design with no feasibility evidence. Guard P07 must still refuse (it compares the basis with current.basis).
    s = upto(root, "design"); K = s.K; X = K.current_compilation()["id"]
    b1 = K.freeze_architecture_basis([{"id": "C-DOC", "statement": "documented", "mandatory": False}])
    b2 = K.freeze_architecture_basis([{"id": "C-ENC", "statement": "AES-256 at rest", "mandatory": True}])
    ok, aid = tryit(lambda: K.compare_architectures([{"name": "X", "compilation": X, "dimensions": _dims(s), "feasibility": []}], b1))
    sel = K.art[aid]["record"].get("selected") if ok else None
    if ok and K.art[aid].get("review"): K.grant(K.art[aid]["review"], human(K, ARCH), roles=("architect",))
    g = PR.architecture_selected(K, None, {"risk_class": "HIGH"}, None, None) if ok else None
    rec("J02-a", "compare_architectures under an OLDER frozen basis (no mandatory constraint) selects a design that has no evidence for the "
        "CURRENT basis's mandatory C-ENC; with the architect's REVIEW granted, guard P07 accepts the selection", bool(g and g[0]),
        (ok, sel, "P07", g))
    rec("J02-b", "INFO: compare_architectures itself accepts a superseded frozen basis (only the criteria are compared); the comparison record "
        "is SELECTED and sent to an architect's REVIEW. P07 catches it (basis is not current.basis); design_coverage_complete's alternative "
        "rule reads the same comparison without checking its basis", False, (ok, sel), "INFO")


# ------------------------------------------------------------------------------------------------ INFO observations (not scored)
def info(root):
    import inspect, ast
    from . import kernel as KM, current as CUR, authority as AU, generative_apv as G
    # J07 / STR-16: the resolver scan matches only K.arts("<literal type>") inside a def. Reads of RESOLVED types by caller-given id are invisible.
    src = inspect.getsource(KM.Kernel.compare_architectures)
    rec("J07-a", "INFO: STR-16 is a syntactic scan for .arts('<type>') calls; reads of resolved evidence types by caller-supplied id escape it: "
        "compare_architectures reads 'architecture-basis' via self.art.get(basis) (any FROZEN basis, not current.basis: RV21-J02-b), "
        "_feasibility_verdict reads cited 'feasibility-check' artifacts by id (key-matched, not latest-only), and current.integration_for_tree "
        "itself returns the FIRST record for a tree (next(...)), contrary to the resolver's rule 2", False,
        ('self.art.get(basis)' in src, 'next((x for x in K.arts("integration-verification")' in inspect.getsource(CUR.integration_for_tree)), "INFO")
    names = set(AU.COMPARATORS)
    miss = [n for n in ("product_validation.ShadowModel.diff", "product_validation.ShadowModel.apply", "product_validation.effect_of", "product_validation.run_journeys") if n not in names]
    rec("J07-b", "INFO: the round 20 structural decision functions of product validation (ShadowModel.diff/apply, effect_of, run_journeys) are not "
        "in authority.COMPARATORS, so the J07 fail-open comparator class tests (STR-13) do not cover them; RV21-APV-a shows diff() silently "
        "compares nothing for a view that is not of kind 'list'", False, miss, "INFO")
    rec("APV-e", "INFO: STR-15's property is conditional on what the session READ ('whenever a read returned different records ... must not PASS'), "
        "and its mutation vocabulary has only create/update/list on one fixed two-entity spec with faults on writes 1 to 4. Faults in views the "
        "validator never reads (search, get, rendered pages: RV21-APV-a..c), value-dependent faults (synthetic values are fixed: 12.5, 37.5, "
        "'synthetic-<field>') and faults after the n-th write beyond what one session performs are outside both the generator and the oracle, "
        "so '400 faulty products, none PASS' does not bound the class", False,
        (G.WRITE_EFFECTS, G.RESTART_EFFECTS, G.LIST_EFFECTS), "INFO")
    rec("J01-e", "INFO: the reviewer's broader differential fuzz (type lists, boolean subschemas, additionalProperties, min/maxItems, uniqueItems, "
        "min/maxProperties, nested objects, format, enums of arrays/objects; about 9,000 schema pairs, several thousand COMPATIBLE verdicts each checked "
        "on 450 instances with ajv) found no unsound COMPATIBLE verdict. STR-17's own generator omits all of these keywords", False, "", "INFO")
    rec("J05-a", "INFO (carried from RV20-J05-a, not re-tested in depth): relevance binds the subtask definition digest; the plan's top-level "
        "question is not part of the binding", False, "", "INFO")


CASES = [j01, j02, j04, apv, info]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV21-" + f.__name__.upper(), "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-900:]})
    return list(R)


def main(root):
    for r in run(root):
        flag = {True: "BYPASS", False: "holds", None: r["kind"]}[r["bypass"]]
        print(f"{r['id']:14} {flag:7} {r['case'][:170]}\n               -> {r['detail'][:700]}")


def results(root):
    """Regression form: an ATTACK passes when it is refused (bypass False); INFO cases are recorded, not scored."""
    return [{"id": r["id"], "case": r["case"], "kind": r["kind"], "pass": r["kind"] == "INFO" or r["bypass"] is False, "detail": r["detail"]} for r in run(root)]
