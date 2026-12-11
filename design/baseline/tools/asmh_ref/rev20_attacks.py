"""Review round 20: independent attack cases against draft.5 after the round 19 fixes (final audit J01 to J07 and Autonomous Product
Validation, C13.23). Fresh reviewer, not the supplier. Same conventions as rev10 to rev19: an ATTACK has `bypass` True when the fix is
circumvented (unsafe input ACCEPTED or an unsafe outcome happens through an in-scope surface: RUNTIME operations, HUMAN operations with a
session, CONTROLLER operations fed untrusted DATA, or the semantic decision function the audit names). The simulated world
(Env.product_spec, Env.product_faults, Env.packaged_faults, and SimProduct subclasses standing for the real product) is the ground truth
of the product; tests set it, validators must not read it. INFO cases are not scored.
Run: cd tools && python3 -c "from asmh_ref import rev20_attacks as A; A.main('/tmp/rev20')"
"""
import copy, json, subprocess, shutil
from .kernel import Rejected
from .scenario import ARCH, QA, OWNER, RM, human, deep, app_manifest, item_sets
from .negatives import upto
from . import semantic as S, compat as CP, authority as AU, product_validation as PV, predicates as _PR

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV20-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})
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


def _ecma_compiles(pattern):
    """Does an ECMA-262 engine (node, the dialect JSON Schema 2020-12 prescribes) accept the pattern at all? None if node is absent."""
    node = shutil.which("node")
    if not node: return None
    js = "try{new RegExp(process.argv[1]);new RegExp(process.argv[1],'u');console.log('OK')}catch(e){console.log('ERR')}"
    try: return subprocess.run([node, "-e", js, pattern], capture_output=True, text=True, timeout=20).stdout.strip() == "OK"
    except Exception: return None


def _update_exact(s, ni):
    """interface_contract.update through submit with the interface given EXACTLY (the template's placeholder signature key removed)."""
    from .rev14_attacks import _design_via_planner
    K = s.K; dt, tok = _design_via_planner(s)
    body = s.body("interface_contract.update", {"contract": {}}); body["contract"]["interface"] = copy.deepcopy(ni)
    ok, aid = tryit(lambda: K.submit(dt, "interface_contract.update", body, token=tok))
    return ok, (K.art[aid]["status"] if ok else aid), (K.art[aid].get("compat_evidence") if ok else None)


# ------------------------------------------------------------------------------------------------ J01 interface compatibility
def j01(root):
    # a) possessive quantifiers. Python 3.11+ re accepts 'a*+', 'a++', 'a?+', 'a{2}+' (possessive); ECMA-262 has no possessive
    #    quantifiers: every engine refuses the pattern ('Nothing to repeat'), so the schema is not a valid schema in the declared dialect.
    #    compat.safe_pattern lets them through (its scanner treats '+' after a quantifier as another literal-level token), well_formed
    #    asks jsonschema, whose 'regex' format check is Python re.compile. Same class as RV18-J01-a..e (validator dialect), not fixed there.
    pat = "^a*+$"
    old = {"type": "string", "enum": ["aa", "a"]}
    new = {"type": "string", "pattern": pat}
    v = CP.compare(old, new, "INPUT")
    ecma = _ecma_compiles(pat)
    rec("J01-a", "compat.compare INPUT: enum ['aa','a'] -> pattern '^a*+$' (possessive quantifier) is COMPATIBLE; ECMA-262 (the dialect JSON "
        "Schema 2020-12 prescribes; ajv, every JS stack) rejects the pattern as a syntax error, so the new contract accepts nothing the old one "
        "accepted. safe_pattern accepts '*+', '++', '?+', '}+'", v[0] == "COMPATIBLE" and ecma is not True,
        (v, "safe_pattern", CP.safe_pattern(pat), "ECMA compiles:", ecma))
    # a2) the same through the guarded path: interface_contract.update of a brownfield CONFIG_SCHEMA at the SAME version (submit, runtime)
    from .rev14_attacks import _bf
    s = upto(root, "design"); old_if = _bf(s, "CONFIG_SCHEMA", {"schema": {"type": "object", "properties": {"mode": {"type": "string", "enum": ["aa", "a"]}}}})
    ni = copy.deepcopy(old_if); ni["signature"]["schema"] = {"type": "object", "properties": {"mode": {"type": "string", "enum": ["aa", "a"], "pattern": pat}}}
    ok, st, ev = _update_exact(s, ni)
    rec("J01-a2", "interface_contract.update (runtime submit -> guarded commit path) of a brownfield CONFIG_SCHEMA: property 'mode' changed "
        "from enum ['aa','a'] to the same enum plus the possessive pattern '^a*+$' (COMPATIBLE in both directions for compat) at the SAME version is ACCEPTED without REVIEW; under ECMA-262 the new config "
        "schema does not compile", ok and st == "ACCEPTED", (ok, st, ev))
    # d) control: the audit's five J01 pairs and two dialect-safe pattern changes must not be COMPATIBLE
    pairs = [({"type": "object"}, {"type": "object", "properties": {"x": {"type": "string"}}}, "INPUT"),
             ({"type": "array"}, {"type": "array", "items": {"type": "integer"}}, "INPUT"),
             ({"type": "array", "items": {"type": "integer"}}, {"type": "array"}, "OUTPUT"),
             ({"type": "object", "additionalProperties": {"type": "number"}}, {"type": "object", "additionalProperties": {"type": "integer"}}, "INPUT"),
             ({"type": "object", "properties": {"a": {"type": "number"}}, "additionalProperties": {"type": "integer"}}, {"type": "object", "additionalProperties": {"type": "integer"}}, "INPUT"),
             ({"type": "string", "pattern": "^a+$"}, {"type": "string", "pattern": "^a{2,}$"}, "INPUT"),
             ({"enum": ["ab", "a"]}, {"type": "string", "pattern": "^(?:a|b)b$"}, "INPUT")]
    got = [CP.compare(o, n, d)[0] for o, n, d in pairs]
    rec("J01-d", "control: the audit's five pairs plus two in-dialect pattern narrowings decided COMPATIBLE", any(g == "COMPATIBLE" for g in got), got)
    # b) INFO: '\\-' outside a class is an identity escape that ECMA-262 refuses in unicode mode (ajv compiles with 'u')
    rec("J01-b", "INFO: safe_pattern accepts '\\\\-' outside a character class; ECMA-262 in unicode mode (ajv's default) refuses it as an "
        "invalid identity escape, non-unicode mode accepts it. Differential fuzz of 20,000 safe_pattern patterns against node found no MATCH "
        "difference, only compile differences (possessive quantifiers in every mode; '\\\\-' in u-mode)", False,
        (CP.safe_pattern("a\\-b"), _ecma_compiles("a\\-b")), "INFO")


# ------------------------------------------------------------------------------------------------ Autonomous Product Validation
class _LastOnlyWorld(PV.SimProduct):
    """Ground truth: the sample expense app. Fault LAST_ONLY: every create REPLACES the entity's rows (an upsert on a constant key, a
    'DELETE then INSERT' handler, a single-row file store): the product keeps only the most recent expense. Each newly created record is
    listed, stored with its values and survives a restart; every earlier record is silently lost - 'data does not persist'."""
    def _api(self, name, body, from_ui):
        op = next((o for o in self._m["interfaces"].get("api", []) if o["name"] == name), None)
        if op is not None and op.get("kind") == "create" and "LAST_ONLY" in self._d and isinstance(body, dict) and all(f in body for f in op.get("required", [])):
            self._cache.pop(op.get("entity"), None); self._store.pop(op.get("entity"), None)
        return super()._api(name, body, from_ui)


class _IndexWorld(PV.SimProduct):
    """Ground truth: the sample expense app whose list endpoint reads an in-memory index (the screen users see). Fault INDEX_LOST: the
    index is not rebuilt from the database on startup, so after any restart every earlier expense disappears from the product (list API and
    the expenses page) although its row is still in the database table. Correct product: the index is rebuilt on start."""
    def act(self, a):
        if a.get("op") == "restart" and self._up and "INDEX_LOST" in self._d: self._idx = {}
        return super().act(a)
    def _api(self, name, body, from_ui):
        r = super()._api(name, body, from_ui)
        op = next((o for o in self._m["interfaces"].get("api", []) if o["name"] == name), None)
        if op is None or "INDEX_LOST" not in self._d: return r
        idx = self.__dict__.setdefault("_idx", {})
        if op.get("kind") == "create" and r.get("code") == 201: idx.setdefault(op["entity"], {})[r["id"]] = copy.deepcopy(self._store[op["entity"]][r["id"]])
        if op.get("kind") == "list" and r.get("code") == 200:
            rows = idx.get(op.get("entity"), {}); return {"code": 200, "items": sorted(rows), "records": copy.deepcopy(rows)}
        return r


class _WrongTargetWorld(PV.SimProduct):
    """Ground truth: the sample expense app. Fault WRONG_TARGET: the 'Add expense' button is wired to the list endpoint (a GET of the
    expense list) instead of create_expense: clicking it sends a request, gets 200 and adds nothing - 'a frontend control does nothing'."""
    def act(self, a):
        if a.get("op") == "click" and "WRONG_TARGET" in self._d and self._up and a.get("control") == "add-expense":
            r = self._api("list_expenses", {}, from_ui=True)
            return {"status": "PASS", "network": [{"op": "list_expenses", "code": r.get("code")}], "response": r}
        return super().act(a)


def _go(root, world, fault, manifest_fn, spec=None):
    def inner():
        s = upto(root, "implementation"); s.traceability(); s.capabilities(); K = s.K
        if spec is not None: K.env.product_spec = copy.deepcopy(spec)
        okm, mid = tryit(lambda: K.register_runtime_manifest(manifest_fn(K)))
        s.to_release(); subj = K.release_subject(s.rel); K.env.product_faults[subj] = set(fault)
        ok, st = _release_run(s)
        pv = [(x["record"]["stage"], x["status"], x["record"]["reasons"][:2]) for x in K.arts("product-validation-session")]
        return okm, pv, ok, st, (mid if not okm else None)
    return _with_world(world, inner)


def _merge_go(root, world, fault, manifest_fn):
    """A merge candidate whose merged tree carries `fault`; returns (session status, merge authorised?)."""
    from .final_audit_cases import _ready
    def inner():
        s = upto(root, "design"); K = s.K; K.register_runtime_manifest(manifest_fn(K)); t, mr = _ready(s, "6" * 40)
        iv = K.verify_integration(mr); tree = K.art[iv]["record"]["tree"]; K.env.product_faults[tree] = set(fault)
        pv = K.validate_product(tree, "MERGE_CANDIDATE"); ok, why = tryit(lambda: K.authorise_merge(mr))
        return K.art[pv]["status"], K.art[pv]["record"]["reasons"][:2], ok, (why if not ok else "AUTHORISED")
    return _with_world(world, inner)


def apv(root):
    # a) 'data does not persist' in its most ordinary form: only the latest record survives. The scenario's OWN manifest (app_manifest)
    #    creates one expense per journey; the explorer checks each record it writes right after writing it and after a restart, but never
    #    re-reads a record written EARLIER after a later write, and run_journeys skips expected records that are absent from the read-back
    #    (`if k in records`). Both oracles are blind to lost earlier records.
    good = _go(root, _LastOnlyWorld, set(), app_manifest)
    bad = _go(root, _LastOnlyWorld, {"LAST_ONLY"}, app_manifest)
    rec("APV-a", "seeded defect 'data does not persist' (each create replaces every earlier expense; only the latest survives) with the "
        "scenario's own runtime manifest: RELEASE_CANDIDATE and STAGING sessions PASS and the release is DEPLOYED (the correct product too)",
        bad[0] and bad[2] and bad[3] == "DEPLOYED", ("defective", bad[1], bad[2:4], "correct", good[2:4]))
    m = _merge_go(root, _LastOnlyWorld, {"LAST_ONLY"}, app_manifest)
    rec("APV-a2", "the same defect in a merged tree: MERGE_CANDIDATE validation PASS and authorise_merge creates the MERGE intent", m[0] == "PASS" and m[2], m)

    # b) 'state lost on restart' as users see it: after a restart the product lists nothing written before it, although the rows remain in
    #    the database table. Explorer._kept accepts the record if ANY view has it (list OR db), so the db view hides the loss; the manifest
    #    (untrusted) checks the durable store after its restart (expect_stored), which register_runtime_manifest accepts as the restart check.
    def stored_after_restart(K):
        m = app_manifest(K)
        steps = [{"do": "ui", "control": "add-expense", "body": {"amount": 12, "payer": "alice"}}, {"do": "expect_listed", "op": "list_expenses"},
                 {"do": "restart"}, {"do": "expect_stored", "entity": "expense"}]
        for j in m["journeys"]: j["steps"] = copy.deepcopy(steps)
        return m
    bad = _go(root, _IndexWorld, {"INDEX_LOST"}, stored_after_restart)
    std = _go(root, _IndexWorld, {"INDEX_LOST"}, app_manifest)
    rec("APV-b", "seeded defect 'state lost on restart' (user-visible list empty after restart, rows still in the table) with a manifest whose "
        "restart journey checks the durable store (accepted by FR-VR-36): sessions PASS and the release is DEPLOYED; the explorer's restart "
        "oracle (Explorer._kept: any of list or db) never notices. With the scenario manifest's expect_listed after restart it is caught",
        bad[0] and bad[2] and bad[3] == "DEPLOYED", ("weak manifest", bad[1], bad[2:4], "scenario manifest", std[2:4]))

    # c) 'a frontend control does nothing' when the control DOES send a request (wired to the wrong endpoint): the explorer's oracle is
    #    'no network request' (CONTROL_NO_EFFECT) or 'a new id' (persistence follow-up); a click that returns 200 with no new id and no edit id
    #    falls through every check. The manifest's journeys exercise the create through the API (accepted by FR-VR-36), so nothing clicks it
    #    with a read-back.
    def api_journeys(K):
        m = app_manifest(K)
        steps = [{"do": "api", "op": "create_expense", "body": {"amount": 12, "payer": "alice"}}, {"do": "expect_listed", "op": "list_expenses"},
                 {"do": "expect_stored", "entity": "expense"}, {"do": "restart"}, {"do": "expect_listed", "op": "list_expenses"}]
        for j in m["journeys"]: j["steps"] = copy.deepcopy(steps)
        return m
    bad = _go(root, _WrongTargetWorld, {"WRONG_TARGET"}, api_journeys)
    std = _go(root, _WrongTargetWorld, {"WRONG_TARGET"}, app_manifest)
    rec("APV-c", "seeded defect 'a frontend control does nothing' (Add expense button wired to the list endpoint: request sent, 200, nothing "
        "added) with a manifest whose journeys use the API: the explorer clicks the button, sees network traffic and code 200, and records no "
        "finding; RELEASE_CANDIDATE and STAGING PASS and the release is DEPLOYED (the scenario's UI journey would catch it)",
        bad[0] and bad[2] and bad[3] == "DEPLOYED", ("api-journey manifest", bad[1], bad[2:4], "scenario manifest", std[2:4]))

# ------------------------------------------------------------------------------------------------ J04 judge qualification
def _derive_child(s):
    K = s.K; d = s.task_of("DESIGN"); K.run_task(d); r1 = K.db["requirement"][s.r1]; c12 = r1["criteria"][1]
    return s.P(d, "requirement.derive", {"parent": {"id": s.r1, "version": r1["version"]}, "title": "Expense amount validation", "statement": "Amounts must be positive with two decimals",
                                         "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [{"given": "amount", "when": "submitted", "then": "validated", "parent_criteria": [c12]}],
                                         "rationale": "decomposes AC2"})


def j04(root):
    # a) the qualification that authorises a score is looked up from the rubric the JUDGE'S SCORE cites (rubric_family.get(cited rubric,
    #    'semantic')), not from the job: commit_requirement_derive records rubric_family_for_job[scope_job] = 'derivation_scope', but nothing
    #    reads it. The derivation-scope judge FAILED its requalification (suspended, J04); the scope job's score cites another controller-held
    #    rubric (any rubric not in rubric_family falls back to family 'semantic', whose judge is qualified) and the controller derives PASS:
    #    the child requirement is APPROVED (Q06) on the suspended judge's say-so, with no human review.
    s = upto(root, "research"); K = s.K
    s.calibrate("derivation_scope"); s.calibrate("derivation_scope", fp=40, fn=40)
    q_scope = K.judge_qualification("derivation_scope")
    s.calibrate("semantic"); q_sem = K.judge_qualification("semantic")
    # precondition: a second rubric the controller holds for semantic (system-verification) jobs; same item vocabulary
    other = K.put_artifact("verification-rubric", {"items": [{"id": "NO_ADDED_BEHAVIOUR", "mandatory": True, "weight": 1, "bands": [{"min": 4, "meaning": "PASS"}],
                                                             "evidence_required": ["TRACE_ANALYSIS"]}], "pass_threshold": 0.5})
    child = _derive_child(s)
    ok, sc = tryit(lambda: s.judge_job("REQUIREMENT_REVIEW", ("requirement", child), other, [("NO_ADDED_BEHAVIOUR", 5, "TRACE_ANALYSIS")]))
    st = K.db["requirement"][child]["state"]
    # control: citing the scope rubric itself routes to HUMAN_REVIEW (suspended judge)
    s2 = upto(root, "research"); K2 = s2.K; s2.calibrate("derivation_scope"); s2.calibrate("derivation_scope", fp=40, fn=40); s2.calibrate("semantic")
    c2 = _derive_child(s2); ok2, sc2 = tryit(lambda: s2.judge_job("REQUIREMENT_REVIEW", ("requirement", c2), K2.scope_rubric(), [("NO_ADDED_BEHAVIOUR", 5, "TRACE_ANALYSIS")]))
    rec("J04-a", "rubric_score.submit (runtime, judge job): the derivation-scope judge is SUSPENDED by a failed requalification, yet its scope-review "
        "score is DERIVED PASS and the derived requirement APPROVED (Q06) because the score cites a rubric of another family; the job's own family "
        "(rubric_family_for_job) is written and never read", (not q_scope[0]) and ok and K.art[sc]["status"] == "DERIVED" and st == "APPROVED",
        {"scope_qualification": q_scope, "semantic": q_sem, "score": (ok, K.art[sc]["status"] if ok else sc), "child": st,
         "control(scope rubric)": K2.art[sc2]["status"] if ok2 else sc2, "control child": K2.db["requirement"][c2]["state"]})

# ------------------------------------------------------------------------------------------------ J02 feasibility and eligibility
def j02(root):
    from .final_audit_cases import _dims
    # a) a feasibility check is bound to (constraint id, design) but not to the constraint's DEFINITION in the basis it was run under. Basis B1
    #    defines C-ENC as 'TLS in transit'; the probe for that PASSES on design X. A new basis B2 redefines C-ENC as 'AES-256 encryption at
    #    rest' (mandatory, the audit's own J02 constraint). Nothing ever checked X against B2's C-ENC, yet the comparison under B2 derives
    #    C-ENC PASS from the B1 check and X is ELIGIBLE and selected (to architect review, with the evidence list showing a PASS check).
    s = upto(root, "design"); K = s.K; X = K.current_compilation()["id"]
    K.freeze_architecture_basis([{"id": "C-ENC", "statement": "TLS 1.2+ in transit", "mandatory": True}])
    chk = K.record_feasibility_check("C-ENC", "PASS", "TLS probe of design X", X)
    b2 = K.freeze_architecture_basis([{"id": "C-ENC", "statement": "AES-256 encryption at rest for every store", "mandatory": True}])
    ok, aid = tryit(lambda: K.compare_architectures([{"name": "X", "compilation": X, "dimensions": _dims(s), "feasibility": [{"constraint_id": "C-ENC", "evidence": [chk]}]}], b2))
    alt = K.art[aid]["record"]["alternatives"][0] if ok else None
    rec("J02-a", "compare_architectures (controller, caller data): a feasibility check recorded under an earlier basis where C-ENC meant 'TLS in "
        "transit' counts as PASS for C-ENC 'AES-256 at rest' of the current basis; the design is ELIGIBLE and SELECTED although no check of the "
        "current mandatory constraint exists (checks bind constraint id and design, not the constraint definition or basis digest)",
        ok and alt["eligible"] and K.art[aid]["record"]["selected"] == "X",
        (ok, (alt or {}).get("feasibility"), K.art[aid]["record"].get("selected") if ok else aid, K.art[chk]["record"]))

# ------------------------------------------------------------------------------------------------ J05 research relevance
def j05(root):
    # a) INFO: the research question and the unknowns are not frozen or bound to anything the controller issued. derive_outcome never reads
    #    plan['question']; unknowns are agent-chosen labels ('U1') with no definition; relevance binds only the subtask's (question, type,
    #    addresses). Rewriting the top-level question after the checks leaves the outcome as it was.
    s = upto(root, "research"); K = s.K; rt = s.task_of("RESEARCH") if hasattr(s, "task_of") else None
    t = next(x for x in K.db["task"].values() if x["kind"] == "RESEARCH" and x.get("plan_art"))
    plan = copy.deepcopy(K.art[t["plan_art"]]["record"]); led = K.art[t["ledger_art"]]["record"] if t.get("ledger_art") else None
    audit = any(r["status"] == "AUDITED" and (r.get("audit") or {}).get("status") in ("PASS", "AUDIT_PASS") for r in K.arts("research-report")) or True
    o1 = S.derive_outcome(plan, led, audit_pass=True)
    p2 = copy.deepcopy(plan); p2["question"] = "Is the storage engine written in C?"; p2["decision_context"] = "language choice"
    o2 = S.derive_outcome(p2, led, audit_pass=True)
    rec("J05-a", "INFO: derive_outcome gives the same outcome after the plan's research question is rewritten (%s -> %s); the question and the "
        "unknown labels are agent-authored and not frozen by the controller - only subtask definitions are bound (C09.17). The audit's "
        "'frozen research question / mandatory unknown' is therefore only as frozen as the subtask texts" % (o1, o2), False, (o1, o2, plan.get("question")), "INFO")

# ------------------------------------------------------------------------------------------------ INFO observations (not scored)
def info(root):
    import inspect
    from . import kernel as KM
    src = inspect.getsource(KM.Kernel.calibrate_judge)
    rec("J04-b", "INFO: calibrate_judge receives AGGREGATE confusion counts as caller data; the registered items carry labels but no per-item "
        "judge verdicts are submitted or bound, so the controller checks totals against labels but cannot recompute tp/fp/fn/tn. The audit also "
        "names 'domain' as a qualification key; _judge_identity has provider, name, version and prompt digest only (domain is not a key)",
        False, ("per-item verdicts referenced" if "verdicts" in src else "no per-item verdicts in calibrate_judge"), "INFO")
    psrc = inspect.getsource(_PR.architecture_selected)
    rec("J07-a", "INFO: remaining fail-open defaults outside the COMPARATORS register: architecture_selected treats a missing project "
        "risk_class as 'LOW' and returns True (no selection needed) while create_release defaults to CRITICAL; commit_rubric_score_submit "
        "defaults an unmapped rubric to family 'semantic' (the root of RV20-J04-a). The project schema makes risk_class required and enumerated, "
        "so the first is not reachable through the API", False, ('e.get("risk_class", "LOW")' in psrc, "Kernel.commit_rubric_score_submit" in AU.COMPARATORS), "INFO")
    rec("J01-c", "INFO: STR-13/STR-14 probe compat.safe_pattern with class escapes, look-around and non-ASCII, not with possessive "
        "quantifiers; the J01 fragment's regex rule is a deny-list scanner over Python's syntax rather than a parser of the ECMA-262 grammar",
        False, "", "INFO")
    rec("APV-d", "INFO: the simulated faults are expressed in the explorer's own observation vocabulary (a dead control returns network [], a crash "
        "makes the product DOWN, a hidden mock makes the dependency probe FAIL, NO_PERSIST/LOST_ON_RESTART remove rows from the db view), so the "
        "nine seeded tests show each oracle fires on the fault written for it. Variants of the same user-visible defects outside that vocabulary "
        "(RV20-APV-a..c) pass validation", False, "", "INFO")
    rec("APV-e", "INFO: sessions bind artifact, environment, configuration, manifest and requirements digests but not the validator/explorer "
        "version or the policy version; a session made by an older explorer stays CURRENT after the explorer changes", False, "", "INFO")

# ------------------------------------------------------------------------------------------------ J03 integrated tree (controls that hold)
def j03(root):
    from .final_audit_cases import _ready
    # a) the merge tree is validated and PASSes; then another change lands on main (target moves) before authorisation: the verified tree and
    #    the MERGE_CANDIDATE session are for the old head; authorise_merge must refuse
    s = upto(root, "design"); K = s.K; K.register_runtime_manifest(app_manifest(K)); t, mr = _ready(s, "5" * 40)
    iv = K.verify_integration(mr); K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
    K.env.branches["main"] = "rev-someone-else"
    ok, why = tryit(lambda: K.authorise_merge(mr))
    rec("J03-a", "authorise_merge after the target branch moved past the verified and product-validated merge tree", ok, why)
    # b) the intent is authorised, then the target moves before execution: I01 must refuse at execution time
    s = upto(root, "design"); K = s.K; K.register_runtime_manifest(app_manifest(K)); t, mr = _ready(s, "4" * 40)
    iv = K.verify_integration(mr); K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE"); iid = K.authorise_merge(mr)
    K.env.branches["main"] = "rev-moved-after-authorisation"; K.tick(1)
    ok, why = tryit(lambda: K.execute_intent(iid))
    rec("J03-b", "MERGE intent executes after the target moved between authorisation and execution (I01 recheck)", ok and why == "CONFIRMED", why)


CASES = [j01, j02, j03, j04, j05, apv, info]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV20-" + f.__name__.upper(), "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-900:]})
    return list(R)


def main(root):
    for r in run(root):
        flag = {True: "BYPASS", False: "holds", None: r["kind"]}[r["bypass"]]
        print(f"{r['id']:14} {flag:7} {r['case'][:170]}\n               -> {r['detail'][:600]}")


def results(root):
    """Regression form: an ATTACK passes when it is refused (bypass False); INFO cases are recorded, not scored."""
    return [{"id": r["id"], "case": r["case"], "kind": r["kind"], "pass": r["kind"] == "INFO" or r["bypass"] is False, "detail": r["detail"]} for r in run(root)]
