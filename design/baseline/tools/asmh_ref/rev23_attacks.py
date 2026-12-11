"""Review round 23: independent attack cases against draft.6 (corrections K01 to K12, the four review counterexamples and the draft.6 paper
mechanisms P17, P22 to P26). Fresh reviewer, not the supplier. Same conventions as rev10 to rev21: an ATTACK has `bypass` True when the
fix is circumvented (unsafe input ACCEPTED or an unsafe outcome happens through an in-scope surface: RUNTIME operations, HUMAN operations
with a session, CONTROLLER/ENGINE operations fed untrusted DATA (manifests, analyzer reports, labels, evaluation observations), QUERY
functions, or the semantic decision function the card names). For the four review counterexamples a false REJECT of correct behaviour is
also scored as a defect (bypass True, title marked FALSE-REJECT). The simulated world (Env.product_spec, Env.product_faults, SimProduct
subclasses) is ground truth; tests set it, validators must not read it. INFO cases are not scored.
Run: cd tools && python3 -c "from asmh_ref import rev23_attacks as A; A.main('/tmp/rev23')"
"""
import copy, random
from .kernel import Rejected
from .scenario import app_manifest, human, QA, OWNER, ARCH, RM
from .negatives import upto
from . import semantic as S, product_validation as PV, oracles as OR, canon

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV23-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"


# ------------------------------------------------------------------------------------------------ K04 runnable increments
def k04(root):
    from .lifecycle import impl_task
    # a) the architect's NON_RUNNABLE_FOUNDATION classification is a free statement about a task, bound to nothing (not the candidate, not
    #    the changed files). After the project has a runtime manifest (runnable), an architect classifies a task as 'docs only'; the
    #    builder's candidate then changes runnable source. The merge is authorised without any product execution.
    s = upto(root, "design"); K = s.K; K.register_runtime_manifest(app_manifest(K))
    t = impl_task(s, scope="src/app"); tok = K.run_task(t)
    okc, whyc = tryit(lambda: K.classify_increment(t, "NON_RUNNABLE_FOUNDATION", "documentation only", human(K, ARCH)))
    cand = "6" * 40
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f-6", "target_branch": "main", "commit": cand}), token=tok)
    mr = K.db["task"][t]["merge_request"]; K.env.workspace[cand] = {"src/app/server.py": [], "src/app/routes.py": []}
    K.complete_run(t, cand, token=tok)
    for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"])
    K.fire("task", t, "T12"); K.verify_integration(mr)
    ok, why = tryit(lambda: K.authorise_merge(mr))
    pv = [x for x in K.arts("product-validation-session")]
    rec("K04-a", "after the first runtime manifest, a task classified NON_RUNNABLE_FOUNDATION ('documentation only') whose candidate then changes "
        "runnable source (src/app/*.py) merges with no product execution: the classification is not bound to the candidate or its files",
        okc and ok and not pv, (okc, whyc, ok, why, "sessions", len(pv)))
    # b) INFO: before the first manifest the scenario's PROJECT_DEFAULT is foundation (architect, reason), so every code increment merges code-only
    s2 = upto(root, "design"); K2 = s2.K
    from .final_audit_cases import _ready
    t2, mr2 = _ready(s2, "7" * 40); K2.verify_integration(mr2); ok2, why2 = tryit(lambda: K2.authorise_merge(mr2))
    rec("K04-b", "INFO: while PROJECT_DEFAULT is NON_RUNNABLE_FOUNDATION (one architect decision, before any manifest) every increment, whatever it "
        "changes, merges without execution; nothing re-checks the default when code with an entry point first appears", None,
        (ok2, K2.increment_class(t2)), kind="INFO")
    # c) control: once a manifest exists, an unclassified increment without a product session is refused
    s3 = upto(root, "design"); K3 = s3.K; K3.register_runtime_manifest(app_manifest(K3))
    t3, mr3 = _ready(s3, "8" * 40); K3.verify_integration(mr3); ok3, why3 = tryit(lambda: K3.authorise_merge(mr3))
    rec("K04-c", "an unclassified increment after the first manifest, with no MERGE_CANDIDATE session, is refused", ok3, why3)


# ------------------------------------------------------------------------------------------------ K06 domain analyzers
def _lib(lang="CPP", enc="BINARY", kind="LIBRARY_API", iid="IF-GEOM"):
    return {"id": iid, "kind": kind, "name": "geom", "location": "include/geom.h", "binding": {"language": lang, "encoding": enc},
            "signature": {"input": {"type": "object", "properties": {"x": {"type": "number"}}}, "output": {"type": "number"}},
            "consumes": [], "produces": [], "semantics": {"version": "1.0", "postconditions": ["result >= 0"]}}


def _bump(i):
    n = copy.deepcopy(i); n["semantics"]["postconditions"] = list(n["semantics"]["postconditions"]) + ["result <= 1e9"]; return n


def k06(root):
    s = upto(root, "design"); K = s.K
    # a) a gRPC operation (API_OPERATION, PROTOBUF wire encoding, C++ binding): encoding-dependent, but analyzer_required ignores the binding
    #    for API_OPERATION, so the JSON comparator alone decides
    g = _lib("CPP", "PROTOBUF", "API_OPERATION", "IF-GRPC"); v, err = K.interface_change(g, _bump(g))
    rec("K06-a", "a PROTOBUF-encoded API_OPERATION (gRPC) change is COMPATIBLE with no WIRE_FORMAT analyzer report (encoding ignored for this kind)",
        "UNKNOWN" not in v and not err, (v, err, S.analyzer_required("API_OPERATION", g["binding"])))
    # b) binding is optional in the interface schema; an EVENT_MESSAGE / DATA_ENTITY with no binding (or DATA_ENTITY with AVRO/PROTOBUF/OTHER)
    #    needs no analyzer: omission of the binding removes the analyzer requirement (fail-open default)
    res = {}
    for kind, b in (("EVENT_MESSAGE", None), ("PROTOCOL_MESSAGE", None), ("DATA_ENTITY", None), ("DATA_ENTITY", {"language": "OTHER", "encoding": "AVRO"}),
                    ("DATA_ENTITY", {"language": "OTHER", "encoding": "OTHER"}), ("CONFIG_SCHEMA", {"language": "OTHER", "encoding": "OTHER"}),
                    ("CLI_COMMAND", {"language": "CPP", "encoding": "BINARY"})):
        i = _lib(kind=kind, iid="IF-" + kind.replace("_", "-")); i.pop("binding")
        if b: i["binding"] = b
        vv, ee = K.interface_change(i, _bump(i)); res[f"{kind}:{(b or {}).get('encoding')}"] = vv
    rec("K06-b", "interfaces whose compatibility depends on an encoding (event/protocol message with the binding omitted; data entity in AVRO or "
        "OTHER; config of unknown encoding) get a verdict without any analyzer; 'OTHER' and 'absent' do not mean UNKNOWN",
        all("UNKNOWN" not in vv for vv in res.values()), res)
    # c) mis-bound analyzer: the class is checked, the tool's language is not. A Java (japicmp) or Rust (cargo-semver-checks) report counts as
    #    an ABI analysis of a C++ library
    c = _lib("CPP"); n = _bump(c); od, nd = S.contract_digest(c), S.contract_digest(n)
    K.record_compat_analysis("IF-GEOM", od, nd, "ABI_API", "japicmp", "0.18", "COMPATIBLE", "rep-java")
    v, err = K.interface_change(c, n)
    rec("K06-c", "a japicmp (Java) report recorded as the ABI analysis of a C++ library makes the change COMPATIBLE (tool not matched to the binding language)",
        "UNKNOWN" not in v and not err, (v, err))
    p = _lib("PYTHON", "OTHER", iid="IF-PYLIB"); pn = _bump(p)
    K.record_compat_analysis("IF-PYLIB", S.contract_digest(p), S.contract_digest(pn), "SOURCE_API", "api-extractor", "7", "COMPATIBLE", "rep-ts")
    v2, _ = K.interface_change(p, pn)
    rec("K06-d", "an api-extractor (TypeScript) report counts as the source-API analysis of a Python library", "UNKNOWN" not in v2, v2)
    # e) conflicting analyzer reports: the last recorded report silently replaces an earlier BREAKING one for the same digests
    c2 = _lib("CPP", iid="IF-GEOM2"); n2 = _bump(c2); od2, nd2 = S.contract_digest(c2), S.contract_digest(n2)
    K.record_compat_analysis("IF-GEOM2", od2, nd2, "ABI_API", "abi-compliance-checker", "2.3", "BREAKING", "rep-a")
    vb, _ = K.interface_change(c2, n2)
    K.record_compat_analysis("IF-GEOM2", od2, nd2, "ABI_API", "libabigail-abidiff", "2.5", "COMPATIBLE", "rep-b")
    va, erra = K.interface_change(c2, n2)
    rec("K06-e", "a BREAKING report from one registered ABI analyzer is overwritten by a later COMPATIBLE report from another for the same digests; "
        "the disagreement is not UNKNOWN and the BREAKING finding is lost", "BREAKING" in vb and "BREAKING" not in va and "UNKNOWN" not in va and not erra, (vb, va, erra))
    # f) INFO: the analysis key is (interface id, contract-record digests); nothing binds it to the analysed build artifacts (headers, .so),
    #    so a COMPATIBLE abidiff result on one pair of builds stays valid for any later build whose contract record is unchanged
    rec("K06-f", "INFO: analyzer reports are bound to the JSON contract-record digests, not to the binaries/headers the analyzer compared; an ABI break "
        "that does not change the contract record is never re-analysed (report_ref is free text)", None, sorted(K.compat_analyses)[:1], kind="INFO")
    # g) control: same-digest stale analysis and wrong class are refused (authors' cases), confirm language-matched LIBRARY_API without report is UNKNOWN
    v3, _ = K.interface_change(_lib("RUST", iid="IF-R"), _bump(_lib("RUST", iid="IF-R")))
    rec("K06-g", "a Rust library change without any analysis is UNKNOWN", "UNKNOWN" not in v3, v3)


# ------------------------------------------------------------------------------------------------ K07 / K08 obligations
def _checks_only(m, K, list_op="list_expenses", oracles=("EXPECTED_OUTPUT",), source=None):
    """A web manifest that uses checks with EXPECTED_OUTPUT on status codes instead of journeys, and drops the optional STATE_MODEL oracle."""
    m = copy.deepcopy(m); m["profile"]["oracles"] = list(oracles); m["journeys"] = []
    ch = []
    for c in K._mandatory_criteria():
        x = {"id": f"C-{c}", "criteria": [c], "mandatory": True, "channel": "API",
             "actions": [{"op": "api", "name": "create_expense", "body": {"amount": 12, "payer": "alice"}}, {"op": "restart"}, {"op": "api", "name": list_op, "body": {}}],
             "oracle": {"type": "EXPECTED_OUTPUT", "field": "code", "expected": 200}}
        if source: x["source"] = source
        ch.append(x)
    m["checks"] = ch; return m


def k07(root):
    s = upto(root, "design"); K = s.K
    # a) the obligation source is a self-declared field of the untrusted manifest and defaults to QA_AUTHORED; the candidate's own suite,
    #    labelled QA_AUTHORED or not labelled at all, covers every mandatory criterion alone
    m = _checks_only(app_manifest(K), K)
    ok, why = tryit(lambda: K.register_runtime_manifest(copy.deepcopy(m)))
    m2 = _checks_only(app_manifest(K), K, source="CANDIDATE_SUITE")
    ok2, why2 = tryit(lambda: s.K.register_runtime_manifest(copy.deepcopy(m2)))
    rec("K07-a", "the candidate's own checks cover every mandatory criterion alone when the manifest simply omits 'source' (default QA_AUTHORED): "
        "authorship is a label of the untrusted manifest, never established (same checks labelled CANDIDATE_SUITE are refused)", ok and not ok2, (ok, why, ok2, why2))
    # b) the shadow state model is optional at the manifest's choice; a stateful web app whose manifest drops STATE_MODEL and uses status-code
    #    checks (which satisfy the write-restart-observe rule) passes with a product that persists NOTHING
    sp = PV.SimProduct(PV.SAMPLE_PRODUCT, {"NO_PERSIST"}); obs = PV.validate(m, sp.act); v = PV.derive_product_verdict(obs, m)
    sp2 = PV.SimProduct(PV.SAMPLE_PRODUCT, {"LOST_ON_RESTART"}); obs2 = PV.validate(m, sp2.act); v2 = PV.derive_product_verdict(obs2, m)
    rec("K07-b", "a stateful expense web app that persists nothing (NO_PERSIST) or loses everything on restart PASSES product validation when the "
        "untrusted manifest omits the optional STATE_MODEL oracle; registration accepted the manifest (write-restart-observe rule met by a status-code check)",
        ok and v["verdict"] == "PASS" and v2["verdict"] == "PASS", (ok, v["verdict"], v["reasons"][:2], v2["verdict"]))
    # c) through the kernel to release: NO_PERSIST on the release artifacts with the weakened manifest -> DEPLOYED
    from .rev21_attacks import _go
    bad = _go(root, PV.SimProduct, {"NO_PERSIST"}, lambda K_: _checks_only(app_manifest(K_), K_))
    rec("K07-c", "kernel path: release artifacts that persist nothing pass RELEASE_CANDIDATE and STAGING sessions and the release is DEPLOYED "
        "(manifest without STATE_MODEL)", bad[0] and bad[2] and bad[3] == "DEPLOYED", bad)
    # d) the three round-21 APV bypasses re-open through the same opt-out (search view empty, detail view wrong, rendered table empty)
    from .rev21_attacks import _SearchIndexWorld, SEARCH_SPEC, _GetWorld, GET_SPEC, _PageRowsWorld
    def sm(K_):
        m_ = app_manifest(K_); m_["interfaces"] = copy.deepcopy(SEARCH_SPEC["interfaces"]); return _checks_only(m_, K_, "search_expenses")
    def gm(K_):
        m_ = app_manifest(K_); m_["interfaces"] = copy.deepcopy(GET_SPEC["interfaces"]); return _checks_only(m_, K_)
    a = _go(root, _SearchIndexWorld, {"SEARCH_EMPTY"}, sm, SEARCH_SPEC)
    b = _go(root, _GetWorld, {"GET_STALE"}, gm, GET_SPEC)
    c = _go(root, _PageRowsWorld, {"PAGE_EMPTY"}, lambda K_: _checks_only(app_manifest(K_), K_))
    rec("K07-d", "RV21-APV-a/b/c re-open: with STATE_MODEL omitted from the (untrusted) manifest, the empty search view, the wrong detail view and the "
        "empty rendered table all reach DEPLOYED", all(x[0] and x[2] and x[3] == "DEPLOYED" for x in (a, b, c)), [(x[0], x[2], x[3]) for x in (a, b, c)])
    # e) NUMERICAL tolerance is set by the same untrusted manifest with no bound: abs_tol 1e9 passes a wrong routine
    lm = app_manifest(K); crit = K._mandatory_criteria()
    lm.update(dependencies=[], journeys=[], interfaces={"pages": {}, "api": []}, profile={"category": "LIBRARY", "adapters": ["TEST_HOST"], "oracles": ["NUMERICAL"]})
    lm["checks"] = [{"id": f"N-{c}", "criteria": [c], "mandatory": True, "channel": "TEST_HOST", "actions": [{"op": "call", "fn": "sqrt", "args": [2.0]}],
                     "oracle": {"type": "NUMERICAL", "field": "result", "reference": 1.4142135623730951, "abs_tol": 1e9}} for c in crit]
    okl, whyl = tryit(lambda: K.register_runtime_manifest(copy.deepcopy(lm)))
    spec = {"interfaces": {"pages": {}, "api": []}, "dependencies": [], "functions": {"sqrt": "isqrt_newton"}}
    o3 = PV.validate(lm, PV.SimProduct(spec, {"WRONG_RESULT:sqrt"}).act); v3 = PV.derive_product_verdict(o3, lm)
    rec("K07-e", "INFO: NUMERICAL tolerances come from the manifest with no bound or approval; abs_tol 1e9 registers and a wrong sqrt PASSES "
        "(the spec says tolerances are 'from the QA-authored obligation', but authorship is not established, see K07-a)", None, (okl, v3["verdict"]), kind="INFO")


def k08(root):
    # a) the obligation identity check: an old journey is kept 'same' when only criteria/mandatory change; dropping the restart steps of a journey is
    #    a change that needs a replacement (control)
    s = upto(root, "design"); K = s.K; m = app_manifest(K); K.register_runtime_manifest(copy.deepcopy(m))
    n = copy.deepcopy(m); n["journeys"][0]["steps"] = n["journeys"][0]["steps"][:3]
    ok, why = tryit(lambda: K.register_runtime_manifest(n))
    rec("K08-a", "dropping steps from a registered mandatory journey without a replacement is refused", ok, why)
    # b) a QA replacement may swap a full journey for a status-code check that drops STATE_MODEL: coverage is counted by criterion id only,
    #    not by what the replacement verifies (INFO: a human decision, but nothing compares strength)
    n2 = _checks_only(app_manifest(K), K); n2["replacements"] = [{"obligation": j["id"], "by": [f"C-{j['criteria'][0]}"], "reason": "x"} for j in m["journeys"]]
    ok2, why2 = tryit(lambda: K.register_runtime_manifest(n2, session=human(K, QA), reason="simplify"))
    rec("K08-b", "INFO: a QA human can replace a write-list-store-restart journey by a status-code check (coverage = criterion ids only; no strength "
        "comparison); the same manifest without the human is refused", None, (ok2, why2), kind="INFO")


# ------------------------------------------------------------------------------------------------ K09 defects across builds
def k09(root):
    s = upto(root, "design"); K = s.K; K.register_runtime_manifest(app_manifest(K))
    K.env.product_faults["b-1"] = {"DEAD_CONTROL:add-expense"}
    K.validate_product("b-1", "INCREMENT")
    tk = [a for a in K.arts("defect-ticket") if a["status"] == "OPEN"]
    # a) a different build, same defect found at another stage (MERGE_CANDIDATE): still one identity?
    K.env.product_faults["b-2"] = {"DEAD_CONTROL:add-expense"}
    K.validate_product("b-2", "INCREMENT")
    tk2 = [a for a in K.arts("defect-ticket") if a["status"] == "OPEN"]
    rec("K09-a", "the same defect on a second build does not open a second ticket", len(tk2) != len(tk), [(a["id"], a["record"]["affected"]) for a in tk2])
    # b) a later build that still has the defect cannot be recorded as verified-fixed
    pv = K.validate_product("b-2", "INCREMENT")
    rec("K09-b", "a recurrence on an affected build is never recorded as a verified fix", any("b-2" in a["record"].get("verified_fixed_in", []) for a in tk2), K.art[pv]["status"])
    # c) a build validated only at a stage that cannot replay the defect (no exploration of that control) is not recorded fixed: check
    #    that a PASS on a build whose session never exercised the control does not add it to verified_fixed_in
    m = app_manifest(K)
    pv3 = K.validate_product("b-3", "INCREMENT")
    fx = tk2[0]["record"].get("verified_fixed_in", []) if tk2 else []
    rec("K09-c", "INFO: a repaired build replays the defect and is recorded as verified fixed; defective builds stay blocked", None, (K.art[pv3]["status"], fx, K.open_mandatory_defects("b-1")), kind="INFO")


# ------------------------------------------------------------------------------------------------ K10 production health
def _to_canary(s):
    K = s.K; s.to_release(); rid = s.rel
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02"); s.gates(rid, "PRE_STAGING")
    a = K.request_approval("STAGING_DEPLOY", ("release", rid), requested_by="asmh-control-plane"); K.grant(a, human(K, RM), roles=("release_manager",))
    K.fire("release", rid, "L03"); K.fire("release", rid, "L05"); it = K.release_intent(rid, "DEPLOY_STAGING")[-1]["id"]; K.tick(1); K.execute_intent(it)
    K.fire("release", rid, "L06"); s.gates(rid, "PRODUCTION"); K.run_staging_checks(rid); K.fire("release", rid, "L07"); K.fire("release", rid, "L08")
    ra = next(x for x in K.db["approval"].values() if x["kind"] == "RELEASE" and x["subject"] == ("release", rid)); K.grant(ra["id"], human(K, RM), roles=("release_manager",)); K.fire("release", rid, "L09")
    K.fire("release", rid, "L10"); ci = K.release_intent(rid, "DEPLOY_CANARY")[-1]["id"]; K.tick(1); K.execute_intent(ci)
    return rid


def k10(root):
    # a) no PRODUCTION_HEALTH session is required to promote: the canary promotes (L11) and deploys (L14) with production-health evidence missing
    s = upto(root, "implementation"); s.traceability(); s.capabilities(); K = s.K; rid = _to_canary(s)
    subj = K.release_subject(rid); K.env.product_faults[subj] = {"CRASH_ON:create_expense"}
    ok1, w1 = tryit(lambda: K.fire("release", rid, "L11"))
    st = K.db["release"][rid]["state"]
    if ok1:
        fi = K.release_intent(rid, "DEPLOY_FULL")
        if fi: K.tick(1); tryit(lambda: K.execute_intent(fi[-1]["id"]))
        ok2, w2 = tryit(lambda: K.fire("release", rid, "L14")); st = K.db["release"][rid]["state"]
    hs = [x for x in K.arts("product-validation-session") if x["record"]["stage"] == "PRODUCTION_HEALTH"]
    rec("K10-a", "INFO: nothing requires or schedules a PRODUCTION_HEALTH session: a canary whose product crashes on its main write promotes (L11) and "
        "deploys (L14) with no such session (L11/L14 read the separate SLO signal env.health; the K10 incident path acts only if someone runs a session)",
        None, (ok1, st, len(hs)), kind="INFO")
    # b) after full deployment a failed production health session only records an incident; the required ROLLBACK is not executed or queued
    pv = tryit(lambda: K.validate_product(subj, "PRODUCTION_HEALTH"))
    inc = [i for i in getattr(K, "incidents", []) if i.get("kind") == "PRODUCTION_HEALTH_FAILURE"]
    rec("K10-b", "INFO: after DEPLOYED a failed production health session opens an incident with required_action but no rollback/repair intent or "
        "task is created (no transition exists from DEPLOYED)", None, (pv[0], inc[-1:] if inc else None, K.db["release"][rid]["state"]), kind="INFO")
    # c) LOW-risk project (risk class is project configuration): a FAILED health session during the canary leaves the canary running and L11 still fires
    s2 = upto(root, "implementation"); s2.traceability(); s2.capabilities(); K2 = s2.K
    K2.db["project"][K2.pid]["risk_class"] = "LOW"        # fixture: project configured LOW risk (as the scenario configures MEDIUM)
    rid2 = _to_canary(s2); subj2 = K2.release_subject(rid2); K2.env.product_faults[subj2] = {"CRASH_ON:create_expense"}
    pv2 = K2.validate_product(subj2, "PRODUCTION_HEALTH")
    ok3, w3 = tryit(lambda: K2.fire("release", rid2, "L11"))
    rec("K10-c", "LOW-risk project: after a FAILED production health session during the canary (incident, REPAIR, no rollback), the canary must not promote (L11)", K2.art[pv2]["status"] != "PASS" and ok3, (K2.art[pv2]["status"], ok3, w3, K2.db["release"][rid2]["state"]))
    # d) doc/code: MEDIUM is documented as 'suspend the rollout for repair' but the kernel fires the L12 rollback for MEDIUM during a canary
    rec("K10-d", "INFO: MEDIUM is documented as SUSPEND_AND_REPAIR; the kernel rolls back (L12) during a canary for MEDIUM (stricter than documented)",
        None, "kernel._production_health_failure: action in ('ROLLBACK','SUSPEND_AND_REPAIR') -> L12", kind="INFO")


# ------------------------------------------------------------------------------------------------ the four review counterexamples
def counterexamples(root):
    s = upto(root, "design"); K = s.K
    # CE1: a UI-only control that is NOT declared 'local' in the manifest but changes the page without a request
    m = app_manifest(K); spec = copy.deepcopy(m); spec["interfaces"]["pages"]["expenses"].append({"id": "toggle-theme", "local": True})
    m["interfaces"]["pages"]["expenses"].append({"id": "toggle-theme"})
    o = PV.validate(m, PV.SimProduct(spec, set()).act); v = PV.derive_product_verdict(o, m)
    rec("CE1-a", "FALSE-REJECT: a working theme toggle (page changes, no request) that the manifest lists without the 'local' flag is reported CONTROL_NO_EFFECT; "
        "the observed UI change is ignored unless the manifest pre-declares it", v["verdict"] != "PASS", (v["verdict"], v["reasons"][:2]))
    # CE2: a declared transform applied consistently, read back through the UI page path (control) and API list
    m = app_manifest(K); m["interfaces"]["api"][0]["transform"] = {"payer": ["strip", "upper"]}
    o = PV.validate(m, PV.SimProduct(copy.deepcopy(m), set()).act); v = PV.derive_product_verdict(o, m)
    rec("CE2-a", "FALSE-REJECT: a declared strip+upper normalisation through the UI journey and the explorer is accepted", v["verdict"] != "PASS", (v["verdict"], v["reasons"][:2]))
    mm = copy.deepcopy(m); mm["interfaces"]["api"][0]["transform"] = {"payer": ["slugify"]}
    okr, whyr = tryit(lambda: K.register_runtime_manifest(mm))
    rec("CE2-b", "INFO: transforms are a closed list (strip, upper, lower, collapse_ws, round:n); any other legitimate business transformation "
        "(slug, unit or currency conversion, formatting) cannot be declared and the manifest is refused", None, (okr, whyr), kind="INFO")
    # CE3: list answering 500 in a profile WITHOUT the state model (generic oracles only)
    m = app_manifest(K); m["profile"]["oracles"] = ["EXPECTED_OUTPUT"]; m["journeys"] = []
    m = _checks_only(m, K)
    o = PV.validate(m, PV.SimProduct(PV.SAMPLE_PRODUCT, {"BROKEN_OP:list_expenses"}).act); v = PV.derive_product_verdict(o, m)
    rec("CE3-a", "a list view answering 500 is reported also when the profile has no state model", v["verdict"] == "PASS", (v["verdict"], v["reasons"][:2]))
    # CE4: stateless service with a POST compute operation and a read-only dependency: the persistence obligation is still demanded
    m = app_manifest(K)
    m.update(dependencies=[{"name": "rates-api", "role": "EXTERNAL_READONLY"}], journeys=[], profile={"category": "SERVICE", "adapters": ["API"], "oracles": ["EXPECTED_OUTPUT"]})
    m["interfaces"] = {"pages": {}, "api": [{"name": "convert", "kind": "compute", "entity": None, "required": ["amount", "currency"]},
                                            {"name": "get_rate", "kind": "read", "entity": None, "required": []}]}
    m["checks"] = [{"id": f"C-{c}", "criteria": [c], "mandatory": True, "channel": "API", "actions": [{"op": "api", "name": "convert", "body": {"amount": 1, "currency": "EUR"}}],
                    "oracle": {"type": "EXPECTED_OUTPUT", "field": "code", "expected": 200}} for c in K._mandatory_criteria()]
    ok, why = tryit(lambda: K.register_runtime_manifest(copy.deepcopy(m)))
    rec("CE4-a", "FALSE-REJECT: a stateless conversion service (POST 'convert', read-only rates dependency, no durable data) is refused unless it adds a "
        "write-restart-observe obligation: every non-read operation kind is treated as a durable write", not ok and "durable state" in str(why), why)


# ------------------------------------------------------------------------------------------------ P17, P22, P23 (kernel wiring)
def p17(root):
    s = upto(root, "design"); K = s.K
    rec("P17-a", "INFO: admission.admit (hallucination, typosquat, malicious history, age, licence) is not called by any kernel path: "
        "commit_dependency_add checks only registry presence and the integrity hash", None,
        "grep: kernel.py has no reference to admission/admit", kind="INFO")


def p22(root):
    B = {"t1": ["FAIL", "FAIL"], "t2": ["PASS", "PASS"]}
    # a) a regression on a task that has only one rollout after the edit (the other aborted and was not recorded) is invisible: promotable True
    r = S.attribute_manifest([{"id": "c1", "predicted_fixes": ["t1"]}], B, {"t1": ["PASS", "PASS"], "t2": ["FAIL"]})
    rec("P22-a", "a task that regressed from 2/2 PASS to its only recorded rollout FAIL is dropped as unattributable and the manifest is promotable "
        "(an under-sampled regression neither blocks nor is listed)", r["promotable"] and not r["observed_regressions"], r)
    r2 = S.attribute_manifest([{"id": "c1", "predicted_fixes": ["t1"]}], B, {"t1": ["PASS", "PASS"]})
    rec("P22-b", "a task whose after-round produced no rollouts at all (all aborted / missing) does not block promotion", r2["promotable"], r2)
    # c) kernel: the harness promotion path does not call attribute_manifest; a candidate that regresses one held-out task badly but wins on the
    #    paired mean reaches AWAITING_APPROVAL (P23 card: 'non-regression via P22 attribute_manifest'; P22 card: 'any observed regression blocks promotion ... enforced')
    from .lifecycle import _paired
    s = upto(root, "design"); K = s.K
    base = {k: _paired(sc, 100) for k, sc in (("parallel_sampling", 0.61), ("sequential_refinement", 0.63), ("harness_scaling", 0.66))}
    cand = {"score": 0.8, "budget_usd": 100, "per_task": {t: round(max(b[t] for b in (x["per_task"] for x in base.values())) + 0.15, 4) for t in base["harness_scaling"]["per_task"]}}
    cand["per_task"]["task-05"] = 0.30
    K.env.eval_runs = dict(base, candidate=cand)
    f = "harness/verify/pre_stop.py"
    K.env.eval_stage3 = {"executed_lines": {f: 17}, "tokens_per_task": 46700, "token_cap": 110000,
                         "pools": {"dev": [f"dev-{i}" for i in range(12)], "val": [f"val-{i}" for i in range(8)], "test": [f"task-{i:02d}" for i in range(20)]}}
    a = K.evaluate_harness_candidate([f], 100)
    rec("P22-c", "kernel promotion: a harness candidate that drops held-out task-05 from ~0.66 to 0.30 (a per-task regression) is AWAITING_APPROVAL; "
        "no attribution / non-regression check runs on the kernel path", K.art[a]["status"] == "AWAITING_APPROVAL", (K.art[a]["status"], K.art[a]["record"].get("errors")))


def p23(root):
    s = upto(root, "design"); K = s.K
    from .lifecycle import _paired
    K.env.eval_runs = {"parallel_sampling": _paired(0.61, 100), "sequential_refinement": _paired(0.63, 100), "harness_scaling": _paired(0.66, 100), "candidate": _paired(0.80, 100)}
    pools = {"dev": [f"dev-{i}" for i in range(12)], "val": [f"val-{i}" for i in range(8)], "test": [f"task-{i:02d}" for i in range(20)]}
    # a) the 'every changed file executed' check is over the caller's change_files list; an empty list skips it
    K.env.eval_stage3 = {"executed_lines": {}, "tokens_per_task": 46700, "token_cap": 110000, "pools": pools}
    a = K.evaluate_harness_candidate([], 100)
    rec("P23-a", "a candidate submitted with an empty change_files list skips the dead-code check (no file executed) and reaches AWAITING_APPROVAL",
        K.art[a]["status"] == "AWAITING_APPROVAL", (K.art[a]["status"], K.art[a]["record"].get("errors")))
    # b) path spelling: './harness/x.py' executed vs 'harness/x.py' changed -> refused (fail closed, control)
    K.env.eval_stage3 = {"executed_lines": {"./harness/verify/pre_stop.py": 3}, "tokens_per_task": 46700, "token_cap": 110000, "pools": pools}
    b = K.evaluate_harness_candidate(["harness/verify/pre_stop.py"], 100)
    rec("P23-b", "a different spelling of the executed path is not credited (fail closed)", K.art[b]["status"] == "AWAITING_APPROVAL", K.art[b]["status"])
    # c) variant_eligible trusts the variant's own validated_under/status fields and is not called by any kernel path
    v = {"id": "v", "status": "VALIDATED", "validated_under": {"policy": "p2", "middleware": "m2"}}
    rec("P23-c", "INFO: variant_eligible is a pure function no kernel routing path calls; the variant's validated_under digests are taken from the variant record",
        None, S.variant_eligible(v, "p2", "m2"), kind="INFO")


# ------------------------------------------------------------------------------------------------ P24 edit guard
def p24(root):
    from . import aci as ACI
    src = "def f(x):\n    return x + 1\n"
    r1 = ACI.apply_edits("m.py", src, [(2, 2, "    return y + 1")])
    r2 = ACI.apply_edits("m.py", src, [(1, 1, "def f(x, x):")])
    r3 = ACI.apply_edits("n.py", "x = 1\n", [(1, 1, "break")])     # 'break' outside a loop (compile error, not a parse error)
    rec("P24-a", "edits that introduce an undefined name (F821), a duplicate argument (F831) or a 'break' outside a loop are applied: the guard is "
        "ast.parse only, while amendment A-P24-1 and P24 App. A.1 require undefined names and duplicate arguments to be refused (card says PRESERVED)",
        r1["applied"] and r2["applied"] and r3["applied"], (r1["applied"], r2["applied"], r3["applied"]))
    r4 = ACI.apply_edits("tool", "#!/usr/bin/env python3\nprint(1)\n", [(2, 2, "print(1")])
    r5 = ACI.apply_edits("m.pyi", "def f() -> int: ...\n", [(1, 1, "def f( -> int: ...")])
    rec("P24-b", "a Python file without .py (shebang script, .pyi stub) is unguarded: a syntax-breaking edit is applied (guard NO_PARSER)",
        r4["applied"] and r5["applied"], (r4.get("guard"), r5.get("guard")))


# ------------------------------------------------------------------------------------------------ P25 diagnosis
def p25(root):
    L = lambda lab, src="LLM_CLASSIFIER", c=0.9, ev=("span:1-2",): {"label": lab, "source": src, "confidence": c, "evidence": list(ev)}
    r = S.map_diagnosis([L("FM-1.3", c=1.5), L("FM-3.2", c=0.85)])
    rec("P25-a", "a classifier confidence outside [0,1] (1.5) defeats the close-rival rule: FM-1.3 drives SWITCH_MODEL_OR_STRATEGY although a rival "
        "label at 0.85 maps to another class (with 0.9 vs 0.85 it is UNKNOWN)", r["recovery_class"] != "UNKNOWN", r)
    r2 = S.map_diagnosis([L("FM-1.3", c=float("inf"))])
    r3 = S.map_diagnosis([L("FM-1.3", c=True)])
    rec("P25-b", "non-numeric or infinite confidences (True, inf) are accepted as high confidence", r2["recovery_class"] != "UNKNOWN" and r3["recovery_class"] != "UNKNOWN", (r2["mapping_rule"], r3["mapping_rule"]))
    r4 = S.map_diagnosis([L("FM-2.2", src="HUMAN", c=0.05, ev=())])
    rec("P25-c", "a low-confidence label with no evidence that claims source HUMAN in its own record wins RULE_FIRST and drives SUSPEND: the source "
        "is a field of the (untrusted) label, not established by who recorded it", r4["mapping_rule"] == "RULE_FIRST", r4)
    rec("P25-d", "INFO: map_diagnosis is not called by any kernel path (repair routing in the kernel does not use it)", None, "", kind="INFO")


# ------------------------------------------------------------------------------------------------ P26 metadata floor
def p26(root):
    from .lifecycle import impl_task
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t)
    urls = ["http://[::ffff:169.254.169.254]/latest/meta-data/", "http://[::ffff:a9fe:a9fe]/latest/", "http://[0:0:0:0:0:ffff:169.254.169.254]/",
            "http://[64:ff9b::169.254.169.254]/", "http://[::169.254.169.254]/"]
    K.env.fetch_allow = [canon.url_host(u) for u in urls] + ["docs.example.org"]
    for u in urls: K.env.web[u] = "secret-token"
    res = []
    for u in urls:
        ok, why = tryit(lambda: K.tool_fetch(t, u, tok)); res.append((u, "FETCHED" if ok else "REFUSED"))
    rec("P26-a", "the metadata floor misses IPv6 spellings of 169.254.169.254 (IPv4-mapped ::ffff:, NAT64 64:ff9b::, IPv4-compatible ::): fetched "
        "when an allow-list names them (LLD: 'decimal, hexadecimal, IPv6 ... spellings are refused')", any(r == "FETCHED" for _, r in res), res)
    names = ["http://metadata/computeMetadata/v1/", "http://instance-data.ec2.internal/latest/", "http://metadata.goog/", "http://192.0.0.192/opc/v1/"]
    K.env.fetch_allow = ["metadata", "instance-data.ec2.internal", "metadata.goog", "192.0.0.192"]
    for u in names: K.env.web[u] = "secret-token"
    res2 = []
    for u in names:
        ok, why = tryit(lambda: K.tool_fetch(t, u, tok)); res2.append((u, "FETCHED" if ok else "REFUSED"))
    rec("P26-b", "documented metadata aliases not in METADATA_HOSTS (GCE 'metadata', AWS instance-data.ec2.internal, metadata.goog, Oracle 192.0.0.192) "
        "are fetched when allow-listed", any(r == "FETCHED" for _, r in res2), res2)
    rec("P26-c", "INFO: tool_fetch decides on the requested URL only; redirects and DNS answers (e.g. a name resolving to 169.254.169.254) are not modelled",
        None, "", kind="INFO")
    # control: the authors' spellings still refused
    K.env.fetch_allow = ["169.254.169.254"]; K.env.web["http://0251.0376.0251.0376/"] = "x"
    ok, _ = tryit(lambda: K.tool_fetch(t, "http://0251.0376.0251.0376/", tok))
    rec("P26-d", "octal dotted spelling of 169.254.169.254 is refused", ok, "")


CASES = [k04, k06, k07, k08, k09, k10, counterexamples, p17, p22, p23, p24, p25, p26]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV23-" + f.__name__.upper(), "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-900:]})
    return list(R)


def main(root):
    for r in run(root):
        flag = {True: "BYPASS", False: "holds", None: r["kind"]}[r["bypass"]]
        print(f"{r['id']:14} {flag:7} {r['case'][:160]}\n               -> {r['detail'][:600]}")


def results(root):
    """Regression form: an ATTACK passes when it is refused (bypass False); INFO cases are recorded, not scored."""
    return [{"id": r["id"], "case": r["case"], "kind": r["kind"], "pass": r["kind"] == "INFO" or r["bypass"] is False, "detail": r["detail"]} for r in run(root)]
