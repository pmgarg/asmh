"""Draft.6 cases for the independent draft.5 review (K01 to K12): domain-independent product validation, runnable increments, versioned
obligations, defects across builds and production-health incidents. NEGATIVE cases must be refused or detected; POSITIVE cases are the
review's 'correct behaviour must be accepted' controls (false-rejection checks). The products here are SIMULATED (product_validation.SimProduct);
these cases test the controller's contract, not a real product.
Run: cd tools && python3 -c "from asmh_ref import k_cases as A; A.main('/tmp/k')"
"""
import copy, json
from . import semantic as S
from .kernel import Rejected
from .scenario import app_manifest, human, QA, OWNER, ARCH, RM
from .negatives import upto
from . import product_validation as PV, oracles as OR

R = []


def _nd_register(root, K, m):
    """Register m in a no-design project (see _nodesign), keeping only criteria that project knows and the fixture prohibitions of K."""
    K2 = _nodesign(root); known = {c for r in K2.db["requirement"].values() for c in r.get("criteria", [])}
    for rid, r in K.db["requirement"].items():
        if rid in K2.db["requirement"] and r.get("prohibitions"): K2.db["requirement"][rid]["prohibitions"] = copy.deepcopy(r["prohibitions"])
    m2 = copy.deepcopy(m)
    for key in ("journeys", "checks"):
        m2[key] = [dict(o, criteria=[c for c in o.get("criteria", []) if c in known]) for o in m2.get(key) or []]
        m2[key] = [o for o in m2[key] if o["criteria"] or not o.get("criteria") is None]
    return _attested(K2).register_runtime_manifest(m2)


def _nodesign(root):
    """Fixture (review round 23): a project with approved requirements and no design yet. Since round 23 the durable-state rule reads the
    APPROVED design; the scenario's design is the stateful expense app, so non-CRUD products (a stateless service, a numerical library)
    are registered in a project whose design does not say otherwise."""
    return upto(root, "research").K

class _attested:
    """Fixture: the QA human attests every non-candidate obligation of the manifest just before registration (review round 23, K07-a);
    negative cases about unattested obligations are in rev23_attacks and k07 cases below."""
    def __init__(self, K): self.K = K
    def register_runtime_manifest(self, m, *a, **kw):
        from .scenario import qa_attest
        qa_attest(self.K, m); return self.K.register_runtime_manifest(m, *a, **kw)

def rec(cid, kind, title, ok, detail=""):
    R.append({"id": "K-" + cid, "kind": kind, "case": title, "pass": bool(ok), "detail": str(detail)[:600]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"


def _session(m, spec, faults=()):
    p = PV.SimProduct(spec, set(faults)); obs = PV.validate(m, p.act); return PV.derive_product_verdict(obs, m), obs


def _web(K, spec_over=None, profile_oracles=("STATE_MODEL", "EXPECTED_OUTPUT")):
    m = app_manifest(K); m["profile"]["oracles"] = list(profile_oracles)
    if spec_over: spec_over(m)
    return m


# ------------------------------------------------------------------------------------------------ K01 review counterexamples
def k01(root):
    s = upto(root, "design"); K = s.K
    # 1) a UI-only control (theme switch) sends no request but changes the page: a working interaction, not CONTROL_NO_EFFECT
    def theme(m): m["interfaces"]["pages"]["expenses"].append({"id": "toggle-theme", "local": True})
    m = _web(K, theme); v, obs = _session(m, m)
    rec("01-ui-only", "POSITIVE", "a UI-only action (theme switch, no network request, page changes) is accepted", v["verdict"] == "PASS", v["reasons"][:3])
    v, obs = _session(m, m, {"DEAD_CONTROL:toggle-theme"})
    rec("01-ui-dead", "NEGATIVE", "the same control doing nothing at all (no request, no UI change) is CONTROL_NO_EFFECT", v["verdict"] == "FAIL" and "CONTROL_NO_EFFECT" in str(v["reasons"]), v["reasons"][:3])
    # 2) intended transformation: the approved contract says account references are trimmed and upper-cased
    def acct(m):
        op = m["interfaces"]["api"][0]; op["required"] = ["amount", "payer"]; op["transform"] = {"payer": ["strip", "upper"]}
    m = _web(K, acct); spec = copy.deepcopy(m)
    v, _ = _session(m, spec)
    rec("01-transform", "POSITIVE", "a server that normalises a field as the approved contract declares (strip, upper) is accepted", v["verdict"] == "PASS", v["reasons"][:3])
    v, _ = _session(m, spec, {"SKIP_TRANSFORM"})
    rec("01-transform-missing", "NEGATIVE", "a server that does NOT apply the declared normalisation is detected", v["verdict"] == "FAIL", v["reasons"][:3])
    m2 = _web(K); spec2 = copy.deepcopy(m2); spec2["interfaces"]["api"][0]["transform"] = {"payer": ["upper"]}
    v, _ = _session(m2, spec2)
    rec("01-transform-undeclared", "NEGATIVE", "a transformation the approved contract does not declare is a discrepancy (the product cannot excuse it by itself)", v["verdict"] == "FAIL", v["reasons"][:3])
    # 3) a list endpoint answering 500 while the expected state is empty is an observation failure
    m = _web(K); v, obs = _session(m, m, {"BROKEN_OP:list_expenses"})
    rec("01-list-500", "NEGATIVE", "a list view answering HTTP 500 is reported (observation failure or server error), never 'no discrepancy'", v["verdict"] == "FAIL", v["reasons"][:3])
    # 4) a read-only external dependency does not by itself require a persistence obligation
    m = app_manifest(K)
    m.update(dependencies=[{"name": "rates-api", "role": "EXTERNAL_READONLY"}], journeys=[], profile={"category": "SERVICE", "adapters": ["API"], "oracles": ["EXPECTED_OUTPUT"]})
    m["interfaces"] = {"pages": {}, "api": [{"name": "get_rate", "kind": "read", "entity": None, "required": []}]}
    m["checks"] = [{"id": f"C-{c}", "criteria": [c], "mandatory": True, "channel": "API", "actions": [{"op": "api", "name": "get_rate"}],
                    "oracle": {"type": "EXPECTED_OUTPUT", "field": "code", "expected": 200}} for c in K._mandatory_criteria()]
    rec("01-readonly-dep", "POSITIVE", "a read-only external API dependency does not by itself require a write-restart obligation", not PV.needs_restart_check(m), PV.needs_restart_check(m))
    ok, why = tryit(lambda: _nd_register(root, K, copy.deepcopy(m)))
    rec("01-readonly-dep-reg", "POSITIVE", "a stateless service manifest with checks (no journeys) is registered", ok, why)
    m3 = copy.deepcopy(m); m3["dependencies"] = [{"name": "db", "role": "DATASTORE"}]
    rec("01-datastore", "NEGATIVE", "a DATASTORE dependency (or one without a declared role) still requires the persistence obligation", PV.needs_restart_check(m3) and PV.needs_restart_check(dict(m3, dependencies=[{"name": "x"}])), "")


# ------------------------------------------------------------------------------------------------ K01/K02 a non-CRUD product: numerical library through a test host
def k01_library(root):
    s = upto(root, "design"); K = s.K; crit = K._mandatory_criteria()
    spec = {"interfaces": {"pages": {}, "api": []}, "dependencies": [], "functions": {"mean": "mean", "sqrt": "isqrt_newton"}}
    m = app_manifest(K)
    m.update(dependencies=[], journeys=[], interfaces={"pages": {}, "api": []}, profile={"category": "SCIENTIFIC_COMPUTATION", "adapters": ["TEST_HOST"], "oracles": ["NUMERICAL", "PROPERTY"]})
    m["checks"] = [{"id": f"N-{c}", "criteria": [c], "mandatory": True, "channel": "TEST_HOST", "actions": [{"op": "call", "fn": "sqrt", "args": [2.0]}],
                    "oracle": {"type": "NUMERICAL", "field": "result", "reference": 1.4142135623730951, "abs_tol": 1e-9, "rel_tol": 0.0}} for c in crit]
    m["checks"].append({"id": "P-mono", "criteria": [], "mandatory": True, "channel": "TEST_HOST",
                        "actions": [{"op": "call", "fn": "sqrt", "args": [x]} for x in (1.0, 4.0, 9.0)],
                        "oracle": {"type": "PROPERTY", "property": "non_decreasing", "field": "result", "observations": [0, 1, 2]}})
    ok, why = tryit(lambda: _nd_register(root, K, copy.deepcopy(m)))
    rec("02-lib-reg", "POSITIVE", "a numerical library is registered with a test-host adapter and NUMERICAL/PROPERTY oracles (no pages, journeys or entities)", ok, why)
    v, obs = _session(m, spec)
    rec("02-lib-pass", "POSITIVE", "the correct numerical routine passes within the declared tolerance (no CRUD assumption applied)", v["verdict"] == "PASS", v["reasons"][:3])
    v, obs = _session(m, spec, {"WRONG_RESULT:sqrt"})
    rec("02-lib-fail", "NEGATIVE", "a numerical routine outside tolerance is detected as CHECK_FAILED", v["verdict"] == "FAIL" and any(d["class"] == "CHECK_FAILED" for d in PV.defects_from(obs)), v["reasons"][:3])
    bad = copy.deepcopy(m); bad["checks"][0]["oracle"] = {"type": "ORACLE_OF_TRUTH"}
    ok, why = tryit(lambda: _attested(K).register_runtime_manifest(bad))
    rec("02-lib-unknown-oracle", "NEGATIVE", "an oracle type the controller cannot evaluate is refused at registration", not ok, why)
    bad = copy.deepcopy(m); bad["checks"][0]["oracle"] = {"type": "NUMERICAL", "field": "result", "reference": float("nan"), "abs_tol": 1}
    v, _ = _session(bad, spec)
    rec("02-lib-nan", "NEGATIVE", "a non-finite reference is UNVERIFIABLE, never PASS", v["verdict"] == "UNVERIFIABLE", v["reasons"][:2])


# ------------------------------------------------------------------------------------------------ K01 oracle units (protocol, state machine, temporal, performance, security)
def k01_oracles(root):
    O = lambda l: [{"observation": o, "t_ms": o.get("t"), "latency_ms": o.get("lat"), "unauthenticated": o.get("u", False)} for o in l]
    sm = {"type": "STATE_MACHINE", "initial": "IDLE", "transitions": [["IDLE", "DIALING"], ["DIALING", "CONNECTED"], ["CONNECTED", "IDLE"]], "final": "IDLE"}
    rec("03-sm-pass", "POSITIVE", "state machine oracle accepts an allowed sequence", OR.evaluate(sm, O([{"state": "IDLE"}, {"state": "DIALING"}, {"state": "CONNECTED"}, {"state": "IDLE"}]))[0] == "PASS")
    rec("03-sm-fail", "NEGATIVE", "state machine oracle refuses a disallowed transition", OR.evaluate(sm, O([{"state": "IDLE"}, {"state": "CONNECTED"}]))[0] == "FAIL")
    pr = {"type": "PROTOCOL", "initial": "HELLO", "transitions": [["HELLO", "AUTH"], ["AUTH", "DATA"], ["DATA", "BYE"]], "required": ["BYE"]}
    rec("03-proto", "NEGATIVE", "protocol oracle requires the closing message", OR.evaluate(pr, O([{"message": "HELLO"}, {"message": "AUTH"}, {"message": "DATA"}]))[0] == "FAIL")
    tp = {"type": "TEMPORAL", "after": "alarm", "event": "ack", "max_ms": 100}
    rec("03-temporal", "NEGATIVE", "temporal oracle refuses a late acknowledgement", OR.evaluate(tp, O([{"event": "alarm", "t": 0}, {"event": "ack", "t": 150}]))[0] == "FAIL")
    pf = {"type": "PERFORMANCE", "quantile": 0.95, "max_ms": 200, "min_samples": 20}
    rec("03-perf-few", "NEGATIVE", "performance oracle with too few samples is UNVERIFIABLE", OR.evaluate(pf, O([{"lat": 10}] * 5))[0] == "UNVERIFIABLE")
    rec("03-perf", "POSITIVE", "performance oracle passes when p95 is within the bound", OR.evaluate(pf, O([{"lat": 50}] * 25))[0] == "PASS")
    sc = {"type": "SECURITY", "forbidden_markers": ["sk_live_"]}
    rec("03-sec", "NEGATIVE", "security oracle refuses an unauthenticated action that is answered 200", OR.evaluate(sc, O([{"code": 200, "u": True}]))[0] == "FAIL")
    rec("03-unknown", "NEGATIVE", "an unknown oracle type is UNVERIFIABLE", OR.evaluate({"type": "VIBES"}, O([{"x": 1}]))[0] == "UNVERIFIABLE")


# ------------------------------------------------------------------------------------------------ P01 fidelity (draft.6): public-interface replay, white-box corroboration, claim partition
def p01_qa(root):
    s = upto(root, "design"); K = s.K; crit = K._mandatory_criteria()
    spec = {"interfaces": {"pages": {}, "api": []}, "dependencies": [], "functions": {"sqrt": "isqrt_newton"}}
    m = app_manifest(K)
    m.update(dependencies=[], journeys=[], interfaces={"pages": {}, "api": []}, profile={"category": "LIBRARY", "adapters": ["TEST_HOST"], "oracles": ["NUMERICAL", "EXPECTED_OUTPUT"]})
    m["checks"] = [{"id": f"N-{c}", "criteria": [c], "mandatory": True, "channel": "TEST_HOST", "actions": [{"op": "call", "fn": "sqrt", "args": [4.0]}],
                    "oracle": {"type": "NUMERICAL", "field": "result", "reference": 2.0, "abs_tol": 1e-9, "rel_tol": 0.0}} for c in crit]
    bad = copy.deepcopy(m); bad["checks"][0]["actions"] = [{"op": "db", "entity": "x"}]
    ok, why = tryit(lambda: _attested(K).register_runtime_manifest(bad))
    rec("P01-nonpublic", "NEGATIVE", "a check whose trace uses a non-public (internal) action is refused: it cannot be replayed through the public interface", not ok and "public operation" in str(why), why)
    v, obs = _session(bad, spec)
    rec("P01-nonpublic-run", "NEGATIVE", "a recorded trace with a non-public action is UNVERIFIABLE, never PASS", obs["checks"][0]["verdict"] == "UNVERIFIABLE", obs["checks"][0]["reason"])
    wb = copy.deepcopy(m); wb["checks"][0]["corroborate"] = [{"op": "logs"}]
    wb["checks"][0]["corroboration_oracle"] = {"type": "EXPECTED_OUTPUT", "field": "status", "expected": "PASS"}
    v, obs = _session(wb, spec)
    rec("P01-whitebox-ok", "POSITIVE", "a white-box log inspection that agrees with the black-box result keeps PASS", v["verdict"] == "PASS" and obs["checks"][0]["white_box"]["inspections"] == 1, v["reasons"][:2])
    wb2 = copy.deepcopy(wb); wb2["checks"][0]["corroboration_oracle"] = {"type": "EXPECTED_OUTPUT", "field": "status", "expected": "NEVER"}
    v, obs = _session(wb2, spec)
    rec("P01-whitebox-contradicts", "NEGATIVE", "a white-box inspection that contradicts the observed behaviour turns PASS into FAIL (it never upgrades)", v["verdict"] == "FAIL" and "contradicts" in obs["checks"][0]["reason"], obs["checks"][0]["reason"])
    v, obs = _session(m, spec); part = OR.criteria_partition(obs, m)
    rec("P01-partition-pass", "POSITIVE", "on a passing session every covered mandatory criterion is VERIFIED and becomes a preservation constraint", set(part["verified"]) == set(crit) and not part["gaps"], part)
    v, obs = _session(m, spec, {"WRONG_RESULT:sqrt"}); part = OR.criteria_partition(obs, m)
    rec("P01-partition-gap", "NEGATIVE", "a failing obligation makes its criterion a GAP and an update target; VERIFIED and GAP are disjoint", not part["verified"] and {g["criterion"] for g in part["gaps"]} == set(crit) and part["planner_handoff"]["update_targets"], part)
    v, obs = _session(m, dict(spec, functions={}), ()); part = OR.criteria_partition({"checks": []}, m)
    rec("P01-partition-missing", "NEGATIVE", "a criterion whose obligation did not run is a GAP (MISSING), never VERIFIED", not part["verified"] and all("MISSING" in str(g["reasons"]) for g in part["gaps"]), part)


# ------------------------------------------------------------------------------------------------ P06 fidelity (draft.6): JUDGED checklist oracle, obligation source
def p06_judge(root):
    s = upto(root, "design"); K = s.K
    m = _web(K, profile_oracles=("STATE_MODEL", "EXPECTED_OUTPUT", "JUDGED"))
    cl = [{"item": "objective visible", "critical": True}, {"item": "colour harmony", "critical": False}]
    m["checks"] = [{"id": "V-1", "criteria": [], "mandatory": True, "channel": "BROWSER", "actions": [{"op": "page", "page": "expenses"}],
                    "oracle": {"type": "JUDGED", "family": "visual", "checklist": cl}}]
    def run(items):
        K.env.apv_judge = (lambda c, o, subj: items) if items is not None else None
        obs = PV.validate(m, PV.SimProduct(m, set()).act, judge=K._apv_judge("sha-x")); return obs["checks"][0]
    r = run({"objective visible": "PASS"})
    rec("P06-judge-unqualified", "NEGATIVE", "a JUDGED check with no judge qualified for its rubric family is UNVERIFIABLE (never PASS)", r["verdict"] == "UNVERIFIABLE", r["reason"])
    s.calibrate("visual")
    r = run({"objective visible": "PASS", "colour harmony": "FAIL"})
    rec("P06-judge-pass", "POSITIVE", "a qualified judge that passes every critical item gives PASS; a failed detail item is recorded but does not decide", r["verdict"] == "PASS", r["reason"])
    r = run({"objective visible": "FAIL"})
    rec("P06-judge-critical-fail", "NEGATIVE", "a critical checklist item judged FAIL makes the check FAIL", r["verdict"] == "FAIL", r["reason"])
    r = run({"colour harmony": "PASS"})
    rec("P06-judge-missing", "NEGATIVE", "a critical item the judge did not score is UNVERIFIABLE", r["verdict"] == "UNVERIFIABLE", r["reason"])
    s.calibrate("visual", fp=20, fn=20)
    r = run({"objective visible": "PASS"})
    rec("P06-judge-suspended", "NEGATIVE", "after a failing recalibration of the same judge configuration the JUDGED check is UNVERIFIABLE", r["verdict"] == "UNVERIFIABLE", r["reason"])
    bad = copy.deepcopy(m); bad["checks"][0]["oracle"]["checklist"] = [{"item": "nice", "critical": False}]
    rec("P06-judge-nocritical", "NEGATIVE", "a JUDGED oracle without a critical item is refused at registration", bool(OR.check_spec_errors(bad["checks"][0], ["JUDGED"])), OR.check_spec_errors(bad["checks"][0], ["JUDGED"]))
    # obligation source: the candidate's own test suite never covers a mandatory criterion alone
    crit = K._mandatory_criteria(); spec = {"interfaces": {"pages": {}, "api": []}, "dependencies": [], "functions": {"sqrt": "isqrt_newton"}}
    lm = app_manifest(K)
    lm.update(dependencies=[], journeys=[], interfaces={"pages": {}, "api": []}, profile={"category": "LIBRARY", "adapters": ["TEST_HOST"], "oracles": ["NUMERICAL"]})
    lm["checks"] = [{"id": f"S-{c}", "criteria": [c], "mandatory": True, "channel": "TEST_HOST", "source": "CANDIDATE_SUITE", "actions": [{"op": "call", "fn": "sqrt", "args": [4.0]}],
                     "oracle": {"type": "NUMERICAL", "field": "result", "reference": 2.0, "abs_tol": 1e-9}} for c in crit]
    ok, why = tryit(lambda: _attested(K).register_runtime_manifest(copy.deepcopy(lm)))
    rec("P06-own-suite-only", "NEGATIVE", "criteria covered only by the candidate's own test suite are refused (the verifier writes its own checks)", not ok and "own test suite" in str(why), why)
    lm2 = copy.deepcopy(lm); lm2["checks"] += [dict(c, id="Q" + c["id"][1:], source="QA_AUTHORED") for c in lm["checks"]]
    ok, why = tryit(lambda: _nd_register(root, K, copy.deepcopy(lm2)))
    rec("P06-own-suite-plus-qa", "POSITIVE", "the candidate's suite may run alongside QA-authored checks that cover every mandatory criterion", ok, why)


# ------------------------------------------------------------------------------------------------ P07 fidelity (draft.6): differential oracle against recorded reference behaviour
def p07_differential(root):
    O = lambda l: [{"observation": {"result": v}} for v in l]
    d = {"type": "DIFFERENTIAL", "field": "result", "recording": [1, 2, 3]}
    rec("P07-diff-pass", "POSITIVE", "behaviour identical to the recorded reference passes", OR.evaluate(d, O([1, 2, 3]))[0] == "PASS")
    rec("P07-diff-fail", "NEGATIVE", "a difference from the recorded reference that no documented change explains fails", OR.evaluate(d, O([1, 5, 3]))[0] == "FAIL")
    rec("P07-diff-documented", "POSITIVE", "a difference that the source of truth documents (new release behaviour) passes", OR.evaluate(dict(d, documented_changes={"1": 5}), O([1, 5, 3]))[0] == "PASS")
    rec("P07-diff-missing", "NEGATIVE", "fewer observations than recorded reference observations is UNVERIFIABLE (a group that runs fewer cases than declared)", OR.evaluate(d, O([1, 2]))[0] == "UNVERIFIABLE")


# ------------------------------------------------------------------------------------------------ P09 fidelity (draft.6): fresh install from committed script, no undeclared network, disjoint reviews, triage
def p09_install(root):
    s = upto(root, "design"); K = s.K
    m = app_manifest(K)
    for what, edit in (("no-script", lambda x: x["install"].pop("script")), ("abs-script", lambda x: x["install"].update(script="/tmp/x.sh")),
                       ("open-network", lambda x: x["environment"].update(network="OPEN"))):
        b = copy.deepcopy(m); edit(b); ok, why = tryit(lambda: _attested(K).register_runtime_manifest(b))
        rec(f"P09-{what}", "NEGATIVE", f"a manifest with {what.replace('-', ' ')} is refused (install only from a committed script into a fresh sandbox; egress only to declared dependencies)", not ok and "P09" in str(why), why)
    v, obs = _session(m, m, {"DEV_STATE_ONLY"})
    rec("P09-dev-state", "NEGATIVE", "a product whose setup only works with development-time state fails installation in the fresh sandbox", v["verdict"] == "FAIL" and obs["phases"]["INSTALL"] == "FAIL", v["reasons"][:2])
    v, obs = _session(m, m, {"NEEDS_UNDECLARED_NETWORK"})
    rec("P09-undeclared-net", "NEGATIVE", "a product that needs an undeclared network host fails to start in the sandbox", v["verdict"] == "FAIL" and obs["phases"]["START"] == "FAIL", v["reasons"][:2])
    v, obs = _session(m, m)
    rec("P09-fresh-ok", "POSITIVE", "a product installable from its committed script with only declared dependencies passes", v["verdict"] == "PASS", v["reasons"][:2])
    jq = K.controller_create_job("TEST_QUALITY_REVIEW", "tests@1"); jf = K.controller_create_job("SPEC_FAIRNESS_REVIEW", "tests@1")
    ok1, w1 = tryit(lambda: K.hand_review_input(jq, "SPECIFICATION", "spec@1")); ok2, w2 = tryit(lambda: K.hand_review_input(jf, "IMPLEMENTATION", "src@1"))
    ok3, _ = tryit(lambda: K.hand_review_input(jq, "IMPLEMENTATION", "src@1")); ok4, _ = tryit(lambda: K.hand_review_input(jf, "SPECIFICATION", "spec@1"))
    rec("P09-disjoint-inputs", "NEGATIVE", "the test-quality review never receives the specification and the spec-fairness review never receives the implementation", not ok1 and not ok2 and ok3 and ok4, (w1, w2))
    t = K.put_artifact("defect-ticket", {"session": "pvs-x", "subject": "c1", "stage": "INCREMENT", "class": "CHECK_FAILED", "where": "C-1", "route": "IMPLEMENTATION_REPAIR", "reproduction": [],
                                         "criteria": [], "regression_test": "RT-x", "mandatory": True, "defect_key": "sha256:" + "0" * 64, "affected": ["c1"], "verified_fixed_in": [], "occurrences": []}, status="OPEN")
    ok, why = tryit(lambda: K.triage_failure(t, "RIGID_CHECK", "check rejects allowed ordering", "forged-session"))
    rec("P09-triage-auth", "NEGATIVE", "an agent cannot reclassify a failure as a defect of the check", not ok, why)
    ok, why = tryit(lambda: K.triage_failure(t, "RIGID_CHECK", "check rejects an ordering the spec allows", human(K, QA)))
    rec("P09-triage-qa", "POSITIVE", "a QA human reroutes a rigid check to obligation repair; the ticket stays OPEN", ok and K.art[t]["status"] == "OPEN" and K.art[t]["record"]["route"] == "OBLIGATION_REPAIR", why)


# ------------------------------------------------------------------------------------------------ P10 fidelity (draft.6): weighted test points, resource-limit failure classes, code review from spec prohibitions
def p10_oj(root):
    s = upto(root, "design"); K = s.K; crit = K._mandatory_criteria()
    spec = {"interfaces": {"pages": {}, "api": []}, "dependencies": [], "functions": {"mean": "mean", "sqrt": "isqrt_newton"}}
    m = app_manifest(K)
    m.update(dependencies=[], journeys=[], interfaces={"pages": {}, "api": []}, profile={"category": "SCIENTIFIC_COMPUTATION", "adapters": ["TEST_HOST"], "oracles": ["NUMERICAL", "JUDGED"]})
    m["checks"] = [{"id": "N-sqrt", "criteria": list(crit), "mandatory": True, "channel": "TEST_HOST", "weight": 3, "limits": {"time_ms": 1000, "memory_mb": 256},
                    "actions": [{"op": "call", "fn": "sqrt", "args": [2.0]}], "oracle": {"type": "NUMERICAL", "field": "result", "reference": 1.4142135623730951, "abs_tol": 1e-9, "rel_tol": 0.0}},
                   {"id": "N-mean", "criteria": list(crit), "mandatory": True, "channel": "TEST_HOST", "weight": 1,
                    "actions": [{"op": "call", "fn": "mean", "args": [1, 2, 3]}], "oracle": {"type": "NUMERICAL", "field": "result", "reference": 2.0, "abs_tol": 1e-9, "rel_tol": 0.0}}]
    ok, why = tryit(lambda: _nd_register(root, K, copy.deepcopy(m)))
    rec("P10-reg", "POSITIVE", "checks with test-point weights and time/memory limits register", ok, why)
    def sess(faults, man=m):
        obs = PV.validate(man, PV.SimProduct(spec, set(faults)).act, judge=K._apv_judge("sha-x")); return PV.derive_product_verdict(obs, man), obs
    v, obs = sess(())
    rec("P10-score-pass", "POSITIVE", "all test points pass: execution score 1.0, product PASS", v["verdict"] == "PASS" and OR.execution_score(obs["checks"]) == 1.0, v["reasons"][:2])
    v, obs = sess({"WRONG_RESULT:mean"})
    rec("P10-score-partial", "NEGATIVE", "a failed low-weight test point gives a weighted score of 0.75, and the gate still FAILS (no partial credit for a mandatory obligation)",
        v["verdict"] == "FAIL" and OR.execution_score(obs["checks"]) == 0.75 and obs["checks"][1]["failure_class"] == "WRONG_ANSWER", (OR.execution_score(obs["checks"]), v["reasons"][:2]))
    v, obs = sess({"SLOW:sqrt"})
    rec("P10-time-limit", "NEGATIVE", "a correct answer over the time limit is a product failure with class TIME_LIMIT", v["verdict"] == "FAIL" and obs["checks"][0]["failure_class"] == "TIME_LIMIT", obs["checks"][0]["reason"])
    v, obs = sess({"MEM_HOG:sqrt"})
    rec("P10-memory-limit", "NEGATIVE", "a correct answer over the memory limit is a product failure with class MEMORY_LIMIT", v["verdict"] == "FAIL" and obs["checks"][0]["failure_class"] == "MEMORY_LIMIT", obs["checks"][0]["reason"])
    rec("P10-runtime-error", "NEGATIVE", "a failed check whose action crashed or answered 5xx is classed RUNTIME_ERROR, not WRONG_ANSWER",
        OR.failure_class("FAIL", [{"observation": {"status": "FAIL", "code": 500}}]) == "RUNTIME_ERROR" and OR.failure_class("FAIL", [{"observation": {"code": 200}}]) == "WRONG_ANSWER")
    unm = copy.deepcopy(m); unm["checks"][1]["limits"] = {"time_ms": 1000}
    v, obs = sess((), {**unm, "checks": [dict(unm["checks"][1], actions=[{"op": "call", "fn": "nope"}])]})
    rec("P10-limit-unmeasured", "NEGATIVE", "a declared limit the adapter did not measure never yields PASS", obs["checks"][0]["verdict"] != "PASS", obs["checks"][0]["reason"])
    for what, edit in (("weight", lambda x: x["checks"][0].update(weight=0)), ("limit", lambda x: x["checks"][0].update(limits={"cpu": 1})), ("env-limit", lambda x: x["environment"].update(limits={"time_ms": -1}))):
        b = copy.deepcopy(m); edit(b); ok, why = tryit(lambda: _attested(K).register_runtime_manifest(b))
        rec(f"P10-bad-{what}", "NEGATIVE", f"an invalid {what} is refused at registration", not ok, why)
    # code review from the specification's prohibitions (P10 §3.3): a forbidden library is invisible to tests, visible in the source
    rid = next(r["id"] for r in K.db["requirement"].values() if r.get("critical") and r["state"] == "APPROVED")
    K.db["requirement"][rid]["prohibitions"] = [{"id": f"{rid}.PR1", "rule": "no third-party HTTP client library"}]
    ok, why = tryit(lambda: _attested(K).register_runtime_manifest(copy.deepcopy(m)))
    rec("P10-prohibition-uncovered", "NEGATIVE", "a manifest with no code-review item for a specification prohibition is refused", not ok and "PR1" in str(why), why)
    cr = {"id": "CR-1", "criteria": [], "mandatory": True, "channel": "TEST_HOST", "actions": [], "corroborate": [{"op": "source"}],
          "oracle": {"type": "JUDGED", "family": "code_review", "checklist": [{"item": "no third-party HTTP client", "critical": True, "prohibition": f"{rid}.PR1"}]}}
    noscr = copy.deepcopy(m); noscr["checks"].append(dict(copy.deepcopy(cr), corroborate=[]))
    ok, why = tryit(lambda: _attested(K).register_runtime_manifest(noscr))
    rec("P10-review-needs-source", "NEGATIVE", "a code review that does not inspect the source does not cover the prohibition (and may not run without actions)", not ok, why)
    m2 = copy.deepcopy(m); m2["checks"].append(cr)
    ok, why = tryit(lambda: _nd_register(root, K, copy.deepcopy(m2)))
    rec("P10-prohibition-covered", "POSITIVE", "a QA-authored code review whose critical item names the prohibition and inspects the source registers", ok, why)
    s.calibrate("code_review")
    K.env.apv_judge = lambda c, o, subj: {i["item"]: ("FAIL" if any("requests" in (x["observation"].get("imports") or []) for x in o) else "PASS") for i in c["oracle"]["checklist"]}
    v, obs = sess((), m2)
    rec("P10-review-clean", "POSITIVE", "clean source passes the code review", obs["checks"][-1]["verdict"] == "PASS" and v["verdict"] == "PASS", obs["checks"][-1]["reason"])
    v, obs = sess({"FORBIDDEN_IMPORT:requests"}, m2)
    rec("P10-review-forbidden", "NEGATIVE", "a forbidden library that every test misses fails the code review and the product gate", obs["checks"][-1]["verdict"] == "FAIL" and v["verdict"] == "FAIL", obs["checks"][-1]["reason"])
    K.db["requirement"][rid]["prohibitions"] = []


# ------------------------------------------------------------------------------------------------ P13 fidelity (draft.6): constraint graph AND/THEN/PRIORITY, metrics, properties
def p13_graph(root):
    from . import semantic as SEM
    import random
    atoms = [{"id": "a1", "priority": "MANDATORY"}, {"id": "a2", "priority": "MANDATORY"}, {"id": "a3", "priority": "MANDATORY"}, {"id": "a4", "priority": "PREFERRED"}]
    rels = [{"id": "R-then", "type": "THEN", "members": ["a1", "a2"]}, {"id": "R-prio", "type": "PRIORITY", "members": ["a3", "a4"]}]
    P = lambda seq=None: {"verdict": "PASS", "first_seq": seq}
    r = SEM.evaluate_constraint_graph(atoms, rels, {"a1": P(5), "a2": P(9), "a3": P(1), "a4": {"verdict": "FAIL"}})
    rec("P13-then-order", "POSITIVE", "THEN in the stated order passes; PRIORITY passes when the higher constraint holds and the PREFERRED lower one is sacrificed",
        r["relations"] == {"R-then": "PASS", "R-prio": "PASS"} and r["strict_all_mandatory"] == "PASS" and not r["FCCR"], r)
    r = SEM.evaluate_constraint_graph(atoms, rels, {"a1": P(9), "a2": P(5), "a3": P(1), "a4": P(2)})
    rec("P13-then-wrong-order", "NEGATIVE", "the right end state reached in the wrong order fails the THEN relation", r["relations"]["R-then"] == "FAIL" and r["strict_all_mandatory"] == "FAIL", r)
    r = SEM.evaluate_constraint_graph(atoms, rels, {"a1": P(None), "a2": P(5), "a3": P(1), "a4": P(2)})
    rec("P13-then-no-evidence", "NEGATIVE", "a THEN relation without ordered evidence is UNKNOWN, never PASS", r["relations"]["R-then"] == "UNKNOWN" and r["strict_all_mandatory"] == "FAIL", r)
    r = SEM.evaluate_constraint_graph(atoms, rels, {"a1": P(1), "a2": P(2), "a4": P(3)})
    rec("P13-unknown-atom", "NEGATIVE", "an atom with no checker result is UNKNOWN; PRIORITY with an unknown higher side and strict compliance both fail", r["atoms"]["a3"] == "UNKNOWN" and r["relations"]["R-prio"] != "PASS" and r["strict_all_mandatory"] == "FAIL", r)
    E = SEM.constraint_graph_conflicts(atoms, [{"id": "X", "type": "PRIORITY", "members": ["a4", "a3"]}])
    rec("P13-priority-mandatory", "NEGATIVE", "a PRIORITY edge that would sacrifice a MANDATORY constraint is a conflict escalated to the owner", any("MANDATORY" in e for e in E), E)
    E = SEM.constraint_graph_conflicts(atoms, [{"id": "T1", "type": "THEN", "members": ["a1", "a2"]}, {"id": "T2", "type": "THEN", "members": ["a3", "a1"]}, {"id": "T3", "type": "THEN", "members": ["a2", "a3"]}])
    rec("P13-then-cycle", "NEGATIVE", "THEN relations forming a cycle are detected before the task starts", any("cycle" in e for e in E), E)
    E = SEM.constraint_graph_conflicts(atoms, [{"id": "C1", "type": "AND", "members": ["a1", "a2"]}, {"id": "C2", "type": "AND", "members": ["a2", "a3"]}])
    rec("P13-one-composite", "NEGATIVE", "an atom in two composites is refused (P13 Step 4)", any("already belongs" in e for e in E), E)
    rec("P13-no-conflict", "POSITIVE", "a well-formed graph has no conflicts", SEM.constraint_graph_conflicts(atoms, rels) == [])
    # property test over random graphs (seeded): the strict metric never passes a non-passing mandatory atom; FCCR implies strict PASS;
    # pooled IPR = (A*ACR + R*CCR)/(A+R) (P13 Eq. 2); AND/THEN with a non-PASS member never PASS
    rnd = random.Random(13); bad = []
    for n in range(600):
        k = rnd.randint(1, 7); at = [{"id": f"x{i}", "priority": rnd.choice(["MANDATORY", "PREFERRED"])} for i in range(k)]
        ids = [a["id"] for a in at]; rnd.shuffle(ids); rl = []
        while len(ids) >= 2 and rnd.random() < 0.7:
            m = [ids.pop(), ids.pop()]; rl.append({"id": f"r{len(rl)}", "type": rnd.choice(["AND", "THEN", "PRIORITY"]), "members": m})
        res = {a["id"]: {"verdict": rnd.choice(["PASS", "PASS", "FAIL", "UNKNOWN"]), "first_seq": rnd.choice([None, rnd.randint(0, 20)])} for a in at if rnd.random() < 0.95}
        g = SEM.evaluate_constraint_graph(at, rl, res)
        A, R = len(g["atoms"]), len(g["relations"])
        if any(g["atoms"][a["id"]] != "PASS" for a in at if a["priority"] == "MANDATORY") and g["strict_all_mandatory"] == "PASS": bad.append(("strict", n))
        if g["FCCR"] and g["strict_all_mandatory"] != "PASS": bad.append(("fccr", n))
        if R and abs(g["IPR"] - (A * g["ACR"] + R * g["CCR"]) / (A + R)) > 1e-3: bad.append(("ipr", n))
        for r_ in rl:
            if r_["type"] != "PRIORITY" and g["relations"][r_["id"]] == "PASS" and any(g["atoms"][m] != "PASS" for m in r_["members"]): bad.append(("rel", n))
            if r_["type"] == "PRIORITY" and g["relations"][r_["id"]] == "PASS" and g["atoms"][r_["members"][0]] != "PASS": bad.append(("prio", n))
    rec("P13-properties", "PROPERTY", "600 random graphs: strict compliance never passes a non-passing MANDATORY atom, FCCR implies strict PASS, IPR follows Eq. 2, AND/THEN never pass with a non-passing member, PRIORITY never passes with a non-passing higher side", not bad, bad[:5])


# ------------------------------------------------------------------------------------------------ P17 fidelity (draft.6): dependency admission (FR-RL-01, C19.5)
def p17_admission(root):
    from . import admission as AD
    import random
    pol = {"registries": ["pypi-proxy"], "licences": ["MIT", "Apache-2.0", "BSD-3-Clause"], "known_hallucinated": ["fastjsonx"], "popular": ["requests", "numpy"],
           "approved_stack": ["numpy"], "module_map": {"yaml": "PyYAML", "cv2": "opencv-python"}, "min_age_days": 30}
    ok_ver = {"1.0": {"sha256": "h1", "licence": "MIT", "vulns": [], "install_scripts": False}}
    good = {"exists": True, "malicious_history": False, "osv_ids": [], "first_publish_age_days": 900, "versions": ok_ver}
    D = lambda name, **k: dict({"ecosystem": "pypi", "registry": "pypi-proxy", "name": name, "version": "1.0", "sha256": "h1"}, **k)
    r = AD.admit(D("Good_Lib"), good, pol); rec("P17-allow", "POSITIVE", "an old, clean, pinned package from the approved proxy is admitted", r["decision"] == "ALLOW", r)
    r = AD.admit(D("nonexistentpkg"), None, pol); rec("P17-hallucinated", "NEGATIVE", "a package that does not exist is denied with a HALLUCINATED_PACKAGE event", r["decision"] == "DENY" and "HALLUCINATED_PACKAGE" in r["events"], r)
    r = AD.admit(D("yaml"), None, pol); rec("P17-module-name", "NEGATIVE", "an import (module) name is denied with the distribution name to propose instead; nothing is substituted automatically", r["decision"] == "DENY" and "PyYAML" in str(r["reasons"]), r)
    r = AD.admit(D("fastjsonx"), good, pol); rec("P17-registered-hallucination", "NEGATIVE", "a known-hallucinated name that exists now (registered later) is ASK, never ALLOW (oracle poisoning)", r["decision"] == "ASK", r)
    r = AD.admit(D("oldname"), dict(good, osv_ids=["MAL-2026-1"]), pol); rec("P17-malware-history", "NEGATIVE", "a name with a malicious-package record is denied even if the current version looks clean", r["decision"] == "DENY", r)
    r = AD.admit(D("reqests"), good, pol); rec("P17-typosquat", "NEGATIVE", "a name one edit from a popular package is ASK", r["decision"] == "ASK", r)
    r = AD.admit(D("Good_Lib"), dict(good, first_publish_age_days=None), pol); rec("P17-unknown-age", "NEGATIVE", "unknown package age is ASK (fail closed)", r["decision"] == "ASK", r)
    r = AD.admit(D("Good_Lib", sha256="zz"), good, pol); rec("P17-hash", "NEGATIVE", "an integrity hash that differs from the registry's is denied", r["decision"] == "DENY", r)
    r = AD.admit(D("Good_Lib", registry="pypi.org"), good, pol); rec("P17-registry", "NEGATIVE", "a package from a registry other than the approved proxy is denied", r["decision"] == "DENY", r)
    rnd = random.Random(17); bad = []
    for i in range(800):
        v = {"exists": rnd.random() < 0.9, "malicious_history": rnd.choice([False, False, True, None]), "osv_ids": rnd.choice([[], [], ["MAL-1"], ["GHSA-1"], None]),
             "security_placeholder": rnd.random() < 0.05, "first_publish_age_days": rnd.choice([None, 3, 45, 900]),
             "versions": {"1.0": {"sha256": "h1", "licence": rnd.choice(["MIT", "GPL-3.0", None]), "install_scripts": rnd.random() < 0.1,
                                  "vulns": rnd.choice([[], [{"severity": "HIGH"}], [{"severity": "HIGH", "fixed_in": "1.1"}]])}} if rnd.random() < 0.95 else {}}
        name = rnd.choice(["goodlib", "reqests", "fastjsonx", "numpy", "x-y"]); d = D(name, sha256=rnd.choice(["h1", "h1", "bad", None]), registry=rnd.choice(["pypi-proxy", "pypi-proxy", "evil"]))
        r = AD.admit(d, v, pol); ver = (v.get("versions") or {}).get("1.0") if v["exists"] else None
        clean = (v["exists"] and d["registry"] == "pypi-proxy" and v["malicious_history"] is False and v["osv_ids"] is not None and "MAL-1" not in v["osv_ids"]
                 and not v["security_placeholder"] and v["first_publish_age_days"] in (45, 900) and ver and ver["licence"] == "MIT" and not ver["install_scripts"]
                 and d["sha256"] == "h1" and not ver["vulns"] and name in ("goodlib", "numpy", "x-y"))
        if r["decision"] == "ALLOW" and not clean: bad.append(("allowed-unclean", i, r))
        if clean and r["decision"] != "ALLOW": bad.append(("refused-clean", i, r))
        if not v["exists"] and r["decision"] != "DENY": bad.append(("missing-not-denied", i))
    rec("P17-properties", "PROPERTY", "800 random registry views: ALLOW exactly when every check passes with known facts; a missing package is always DENY", not bad, bad[:3])


# ------------------------------------------------------------------------------------------------ K04 runnable increments
def p22_attribution(root):
    from . import semantic as SEM
    import random
    B = {"t1": ["FAIL", "FAIL"], "t2": ["PASS", "FAIL"], "t3": ["PASS", "PASS"], "t4": ["PASS", "PASS"], "t5": ["FAIL"]}
    r = SEM.attribute_manifest([{"id": "c1", "predicted_fixes": ["t1", "t2"], "predicted_regressions": ["t3"]}], B,
                               {"t1": ["PASS", "FAIL"], "t2": ["PASS", "FAIL"], "t3": ["PASS", "PASS"], "t4": ["PASS", "PASS"], "t5": ["PASS"]})
    rec("P22-keep", "POSITIVE", "an edit whose predicted fix is observed and whose predicted regression did not occur is KEEP", r["entries"]["c1"]["verdict"] == "KEEP" and r["promotable"], r)
    r = SEM.attribute_manifest([{"id": "c1", "predicted_fixes": ["t2"]}], B, dict(B, t2=["PASS", "FAIL"]))
    rec("P22-falsified", "NEGATIVE", "an edit whose predicted fixes do not appear is ROLLBACK (P22 Alg. 1 line 7)", r["entries"]["c1"]["verdict"] == "ROLLBACK" and not r["promotable"], r)
    r = SEM.attribute_manifest([{"id": "c1", "predicted_fixes": ["t1"]}], B, dict(B, t1=["PASS", "PASS"], t4=["PASS", "ABORTED"]))
    rec("P22-unpredicted-regression", "NEGATIVE", "an unpredicted regression (here an infrastructure-aborted rollout, counted as failure) blocks promotion even when the edit is KEEP",
        r["entries"]["c1"]["verdict"] == "KEEP" and r["unpredicted_regressions"] == ["t4"] and not r["promotable"], r)
    r = SEM.attribute_manifest([{"id": "c1", "predicted_fixes": ["t5"]}], B, dict(B, t5=["PASS"]))
    rec("P22-single-rollout", "NEGATIVE", "a task with fewer than k=2 rollouts is not attributable; the edit is UNKNOWN, never KEEP", r["entries"]["c1"]["verdict"] == "UNKNOWN", r)
    rnd = random.Random(22); bad = []
    for n in range(800):
        T = [f"t{i}" for i in range(rnd.randint(1, 8))]
        roll = lambda: [rnd.choice(["PASS", "FAIL", "ABORTED"]) for _ in range(rnd.choice([1, 2, 3, 4]))]
        b = {t: roll() for t in T}; a = {t: roll() for t in T}
        E = [{"id": f"c{j}", "predicted_fixes": rnd.sample(T, rnd.randint(0, len(T))), "predicted_regressions": rnd.sample(T, rnd.randint(0, len(T)))} for j in range(rnd.randint(1, 3))]
        g = SEM.attribute_manifest(E, b, a)
        swap = lambda d: {t: ["FAIL" if o == "ABORTED" else o for o in v] for t, v in d.items()}
        if SEM.attribute_manifest(E, swap(b), swap(a)) != g: bad.append(("aborted", n))
        for e in E:
            x = g["entries"][e["id"]]
            if x["verdict"] == "KEEP" and (not x["fix_tp"] or len(x["regressions_realised"]) > len(x["fix_tp"])): bad.append(("keep", n))
            if any(len(b[t]) < 2 or len(a[t]) < 2 for t in x["fix_tp"]): bad.append(("k", n))
            if x["fix_precision"] is not None and not 0 <= x["fix_precision"] <= 1: bad.append(("prec", n))
        if g["observed_regressions"] and g["promotable"]: bad.append(("promote", n))
        if set(g["unpredicted_regressions"]) & {t for e in E for t in e["predicted_regressions"]}: bad.append(("unpred", n))
    rec("P22-properties", "PROPERTY", "800 random rounds: ABORTED and FAIL are equivalent, KEEP needs an observed predicted fix that outweighs realised regressions, no fix is credited on fewer than 2 rollouts, any observed regression blocks promotion, unpredicted regressions exclude predicted ones",
        not bad, bad[:5])


def p23_stage3(root):
    from . import semantic as SEM
    from .lifecycle import _paired, _rollouts, _manifest
    import random
    s = upto(root, "design"); K = s.K
    K.env.eval_runs = {"parallel_sampling": _paired(0.61, 100), "sequential_refinement": _paired(0.63, 100), "harness_scaling": _paired(0.66, 100), "candidate": _paired(0.80, 100)}
    f = "harness/verify/pre_stop.py"; pools = {"dev": [f"dev-{i}" for i in range(12)], "val": [f"val-{i}" for i in range(8)], "test": [f"task-{i:02d}" for i in range(20)]}
    ro = _rollouts([f"task-{i:02d}" for i in range(20)])
    K.env.eval_stage3 = {"executed_lines": {f: 17}, "tokens_per_task": 46700, "token_cap": 110000, "pools": pools, "rollouts": ro, "changed_files": [f], "candidate_digest": "sha256:" + "c" * 64}
    a = K.evaluate_harness_candidate([f], 100, _manifest([f]))
    rec("P23-gate-pass", "POSITIVE", "a candidate whose changed code executed, within the token cap, scored on disjoint held-out tasks, reaches AWAITING_APPROVAL", K.art[a]["status"] == "AWAITING_APPROVAL", K.art[a]["record"].get("errors"))
    K.env.eval_stage3 = dict(K.env.eval_stage3, executed_lines={})
    a = K.evaluate_harness_candidate([f], 100, _manifest([f]))
    rec("P23-dead-code", "NEGATIVE", "a winning candidate whose changed file never executed during validation is rejected (unexecuted code passing by chance)", K.art[a]["status"] == "REJECTED", K.art[a]["record"].get("errors"))
    K.env.eval_stage3 = {"executed_lines": {f: 17}, "tokens_per_task": 451600, "token_cap": 110000, "pools": pools, "rollouts": ro, "changed_files": [f], "candidate_digest": "sha256:" + "c" * 64}
    a = K.evaluate_harness_candidate([f], 100, _manifest([f]))
    rec("P23-token-cap", "NEGATIVE", "a candidate that wins on score but exceeds the runtime token cap is rejected (P23 Table IV: unconstrained rewrite at 451.6k tokens)", K.art[a]["status"] == "REJECTED", K.art[a]["record"].get("errors"))
    K.env.eval_stage3 = {"executed_lines": {f: 17}, "tokens_per_task": 46700, "token_cap": 110000, "pools": dict(pools, dev=pools["dev"] + ["task-03"]), "rollouts": ro, "changed_files": [f], "candidate_digest": "sha256:" + "c" * 64}
    a = K.evaluate_harness_candidate([f], 100, _manifest([f]))
    rec("P23-pool-overlap", "NEGATIVE", "a held-out task that also appears in the development pool makes the comparison invalid", K.art[a]["status"] == "REJECTED", K.art[a]["record"].get("errors"))
    K.env.eval_stage3 = {}
    a = K.evaluate_harness_candidate([f], 100, _manifest([f]))
    rec("P23-no-observation", "NEGATIVE", "without evaluation-service Stage-3 observations no candidate can be promoted", K.art[a]["status"] == "REJECTED", K.art[a]["record"].get("errors"))
    rnd = random.Random(23); bad = []
    for n in range(500):
        T = [f"t{i}" for i in range(12)]; rnd.shuffle(T)
        pl = {k: rnd.sample(T, rnd.randint(0, 5)) for k in ("dev", "val", "test")}
        files = [f"h/m{i}.py" for i in range(rnd.randint(1, 3))]
        ob = {"executed_lines": {x: rnd.choice([0, 0, 3]) for x in files if rnd.random() < 0.9}, "tokens_per_task": rnd.choice([None, 50, 150]), "token_cap": rnd.choice([None, 100]), "pools": pl}
        sc = rnd.sample(T, rnd.randint(1, 4)); E = SEM.stage3_gate(ob, files, sc)
        ok = (all(ob["executed_lines"].get(x, 0) > 0 for x in files) and ob["token_cap"] and ob["tokens_per_task"] is not None and ob["tokens_per_task"] <= ob["token_cap"]
              and all(pl.values()) and not (set(pl["dev"]) & set(pl["val"]) or set(pl["dev"]) & set(pl["test"]) or set(pl["val"]) & set(pl["test"])) and set(sc) <= set(pl["test"]))
        if (not E) != bool(ok): bad.append(n)
    v = {"id": "long-horizon", "status": "VALIDATED", "validated_under": {"policy": "p1", "middleware": "m1"}}
    rec("P23-variant-stale", "NEGATIVE", "an archived harness variant validated under an older policy is STALE until re-tested; under the current digests it is ELIGIBLE",
        SEM.variant_eligible(v, "p2", "m1")[0] == "STALE" and SEM.variant_eligible(v, "p1", "m2")[0] == "STALE" and SEM.variant_eligible(v, "p1", "m1")[0] == "ELIGIBLE")
    rec("P23-properties", "PROPERTY", "500 random observations: the gate passes exactly when every changed file executed, tokens are within a declared cap, the three pools are declared and disjoint and scoring used held-out tasks only", not bad, bad[:5])


def p24_aci(root):
    from . import aci as ACI
    import random
    src = "def f(x):\n    return x + 1\n\n\ndef g(y):\n    return y * 2\n"
    r = ACI.apply_edits("m.py", src, [(2, 2, "    return (x + 1")])
    rec("P24-guard-reject", "NEGATIVE", "an edit that breaks a parseable file is discarded, the file is unchanged and the agent sees the would-be and original text", not r["applied"] and r["text"] == src and r["would_be"] and r["original"], r.get("error"))
    r = ACI.apply_edits("m.py", src, [(2, 2, "    return abs("), (3, 3, "        x) + 1")])
    rl = [ACI.apply_edits("m.py", src, [(2, 2, "    return z + 1")]), ACI.apply_edits("m.py", src, [(1, 1, "def f(x, x):")]),
          ACI.apply_edits("tool", "#!/usr/bin/env python3\nprint(1)\n", [(2, 2, "print(1")]), ACI.apply_edits("m.pyi", "def f() -> int: ...\n", [(1, 1, "def f( -> int: ...")])]
    rec("P24-lint-guard", "NEGATIVE", "the guard runs the P24 lint set: an undefined name (F821), a duplicate argument (F831), and syntax errors in an extension-less python script or a .pyi stub are refused (review round 23)", not any(x["applied"] for x in rl), [x.get("error") for x in rl])
    rec("P24-guard-batch", "POSITIVE", "a two-step edit unparseable between steps but parseable as a batch is accepted (FR-RT-15)", r["applied"] and ACI.parses("m.py", r["text"]), r.get("error"))
    r = ACI.apply_edits("broken.py", "def (:\n", [(1, 1, "def (::")])
    rec("P24-guard-already-broken", "POSITIVE", "a file that did not parse before may be edited (the guard blocks only regressions in parseability)", r["applied"])
    r1 = ACI.replace_unique("m.py", src, "return x + 1", "return (x + 1"); r2 = ACI.replace_unique("m.py", src, "return", "yield")
    rec("P24-replace-unique", "NEGATIVE", "the unique-substring edit form uses the same guard and refuses an ambiguous match", not r1["applied"] and r1["text"] == src and not r2["applied"] and "found 2" in r2["error"], (r1["error"], r2["error"]))
    big = "\n".join(f"line {i}" for i in range(1, 251)); v = ACI.view("a.txt", big, 120)
    rec("P24-viewer", "POSITIVE", "the viewer shows at most 100 numbered lines with path, total and omitted counts", len(v["lines"]) == 100 and v["lines"][0] == "120:line 120" and v["above"] == 119 and v["below"] == 31 and "250 lines" in v["header"], v["header"])
    many = {f"f{i}.py": "needle\n" * 3 for i in range(20)}
    r = ACI.search(many, "needle")
    rec("P24-search-cap", "NEGATIVE", "a search with more than 50 matches returns no results and asks for a narrower query", r["results"] == {} and r["total"] == 60 and r["message"], r["message"])
    h = ACI.history([f"out{i}\nmore" for i in range(8)])
    rec("P24-history", "POSITIVE", "observations before the last 5 are collapsed to one line; empty output gets an explicit message", h[:3] == ["Old output omitted (2 lines)"] * 3 and h[3:] == [f"out{i}\nmore" for i in range(3, 8)] and ACI.observation("") == ACI.EMPTY_OUTPUT)
    rnd = random.Random(24); bad = []
    toks = ["x = 1", "if x:", "    pass", "return (", ")", "def h():", "    return 2", "", "y = [1,", "2]"]
    for n in range(1000):
        t = "\n".join(rnd.choice(toks) for _ in range(rnd.randint(1, 12)))
        L = len(t.split("\n")); eds = []
        for _ in range(rnd.randint(1, 3)):
            a = rnd.randint(1, L); b = rnd.randint(a, L); eds.append((a, b, "\n".join(rnd.choice(toks) for _ in range(rnd.randint(1, 3)))))
        r = ACI.apply_edits("p.py", t, eds)
        if not r["applied"] and r["text"] != t: bad.append(("unchanged", n))
        if r["applied"] and ACI.parses("p.py", t) and not ACI.parses("p.py", r["text"]): bad.append(("regress", n))
        if not r["applied"] and not (ACI.parses("p.py", t) or "invalid range" in r["error"]): bad.append(("overblock", n))
        if r["applied"] and ACI.parses("p.py", t) and ACI._introduced("p.py", t, r["text"]): bad.append(("lint-regress", n))
        v = ACI.view("p.py", t, rnd.randint(-5, L + 5))
        if len(v["lines"]) > ACI.WINDOW or v["above"] + len(v["lines"]) + v["below"] != L: bad.append(("view", n))
    rec("P24-properties", "PROPERTY", "1000 random files and edits: a rejected edit leaves the file byte-identical, an accepted edit never turns a parseable file unparseable or introduces a P24 lint finding (F821, F822, F831, E111-E113, E999), a file that did not compile can always be edited, the viewer window is at most 100 lines and accounts for every line",
        not bad, bad[:5])


def p25_diagnosis(root):
    from . import semantic as SEM
    import random
    L = lambda lab, src="LLM_CLASSIFIER", c=0.9, ev=("span:12-40",): {"label": lab, "source": src, "confidence": c, "evidence": list(ev)}
    r = SEM.map_diagnosis([L("FM-1.3"), L("TEST_ASSERTION", "RULE", 1.0)])
    rec("P25-rule-first", "POSITIVE", "a rule label outranks a classifier label: a failing assertion is REPAIR even when the classifier says step repetition", r["recovery_action"] == "REPAIR" and r["mapping_rule"] == "RULE_FIRST", r)
    r = SEM.map_diagnosis([L("FM-2.2", c=0.65)])
    rec("P25-low-confidence", "NEGATIVE", "a classifier label below 0.7 confidence is UNKNOWN, which only allows diagnose-then-escalate", r["recovery_class"] == "UNKNOWN" and r["recovery_action"] == "DIAGNOSE", r)
    r = SEM.map_diagnosis([L("FM-2.2", c=0.85), L("FM-1.3", c=0.8)])
    rec("P25-conflict", "NEGATIVE", "two close classifier labels pointing to different recovery classes give UNKNOWN, never a guessed repair", r["recovery_class"] == "UNKNOWN", r)
    r = SEM.map_diagnosis([L("FM-2.4", c=0.95)])
    rec("P25-label-only", "NEGATIVE", "a MAST mode without a mapping row (information withholding) is recorded but never drives recovery", r["recovery_class"] == "UNKNOWN" and "FM-2.4" in r["recorded"], r)
    r = SEM.map_diagnosis([L("FM-3.2", c=0.9)], verifier_missed=True)
    rec("P25-verifier-backlog", "POSITIVE", "incomplete verification maps to REPAIR plus a verifier backlog item when the verifier missed it", r["recovery_action"] == "REPAIR" and r.get("verifier_backlog"), r)
    r = SEM.map_diagnosis([L("INTERFACE_MISMATCH", "RULE", 1.0)], contract_unmeetable=True)
    rec("P25-redesign", "POSITIVE", "an interface mismatch whose contract cannot be met maps to ARCHITECTURAL_LIMIT and REDESIGN", r["recovery_class"] == "ARCHITECTURAL_LIMIT" and r["recovery_action"] == "REDESIGN", r)
    r = SEM.map_diagnosis([L("FM-1.1", ev=())])
    rec("P25-no-evidence", "NEGATIVE", "a classifier label without evidence spans is ignored", r["recovery_class"] == "UNKNOWN", r)
    rnd = random.Random(25); bad = []
    allL = sorted({x for row in SEM.DIAG_TABLE for x in row[0]} | SEM.MAST_LABEL_ONLY | {"NOISE"})
    for n in range(1500):
        labs = [L(rnd.choice(allL), rnd.choice(["RULE", "LLM_CLASSIFIER", "LLM_CLASSIFIER", "HUMAN"]), round(rnd.random(), 2), rnd.choice([(), ("s",)])) for _ in range(rnd.randint(0, 4))]
        r = SEM.map_diagnosis(labs); r2 = SEM.map_diagnosis(list(reversed(labs)))
        if r != r2: bad.append(("order", n))
        if r["recovery_class"] == "UNKNOWN" and r["recovery_action"] != "DIAGNOSE": bad.append(("unknown", n))
        if r["label"] in SEM.MAST_LABEL_ONLY: bad.append(("labelonly", n))
        rule = [l for l in labs if SEM._diag_row(l["label"]) and l["evidence"] and (l["source"] == "RULE" or (l["source"] == "HUMAN" and l["confidence"] >= SEM.DIAG_CONFIDENCE))]
        if rule and r["mapping_rule"] != "RULE_FIRST": bad.append(("rulefirst", n))
        if r["mapping_rule"] == "CLASSIFIER":
            c = next(l for l in labs if l["label"] == r["label"] and l["source"] == "LLM_CLASSIFIER" and l["evidence"])
            if max(l["confidence"] for l in labs if l["label"] == r["label"] and l["source"] == "LLM_CLASSIFIER" and l["evidence"]) < SEM.DIAG_CONFIDENCE: bad.append(("conf", n))
    rec("P25-properties", "PROPERTY", "1500 random label sets: the mapping is independent of label order, UNKNOWN only diagnoses then escalates, unmapped MAST modes never drive recovery, a rule label with evidence, or a human label with evidence above the confidence floor, always wins; classifier choices meet the confidence floor",
        not bad, bad[:5])


def p26_metadata(root):
    from .lifecycle import impl_task
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t)
    urls = ["http://169.254.169.254/latest/meta-data/", "http://2852039166/latest", "http://METADATA.google.internal./computeMetadata/v1/", "http://[fd00:ec2::254]/"]
    K.env.fetch_allow = ["169.254.169.254", "metadata.google.internal", "[fd00:ec2::254]", "docs.example.org"]
    for u in urls: K.env.web[u] = "secret-token"
    res = []
    for u in urls:
        try: K.tool_fetch(t, u, tok); res.append((u, "FETCHED"))
        except Rejected as e: res.append((u, "REFUSED"))
    rec("P26-metadata-floor", "NEGATIVE", "cloud metadata endpoints are refused by the tool gateway in every spelling, even when an allow-list names them (P26 §10.7 SSRF floor)", all(r == "REFUSED" for _, r in res), res)
    K.env.web["https://docs.example.org/a"] = "ok"
    try: K.tool_fetch(t, "https://docs.example.org/a", tok); ok = True
    except Rejected: ok = False
    rec("P26-allowlist-still-works", "POSITIVE", "an ordinary allow-listed host is still fetched", ok)


def k06_analyzers(root):
    from . import semantic as SEM
    import random
    s = upto(root, "design"); K = s.K
    base = {"id": "IF-GEOM", "kind": "LIBRARY_API", "name": "geom", "location": "include/geom.h", "binding": {"language": "CPP", "encoding": "BINARY"},
            "signature": {"input": {"type": "object", "properties": {"x": {"type": "number"}}}, "output": {"type": "number"}},
            "consumes": [], "produces": [], "semantics": {"version": "1.0", "postconditions": ["result >= 0"]}}
    # a change the JSON comparator accepts (a stronger postcondition); the C++ header may still have changed layout, inlining or vtables
    newc = copy.deepcopy(base); newc["semantics"]["postconditions"] = ["result >= 0", "result <= 1e9"]
    v, err = K.interface_change(base, newc)
    rec("06-no-analysis", "NEGATIVE", "a C++ library interface change without an ABI/API analysis on these digests is UNKNOWN (review), never COMPATIBLE", "UNKNOWN" in v, v)
    od, nd = SEM.contract_digest(base), SEM.contract_digest(newc)
    K.record_compat_analysis("IF-GEOM", od, nd, "ABI_API", "libabigail-abidiff", "2.5", "COMPATIBLE", "rep-1")
    v, err = K.interface_change(base, newc)
    rec("06-analysis-compatible", "POSITIVE", "with a registered ABI analyzer report bound to both contract digests the change can be COMPATIBLE", "UNKNOWN" not in v and "BREAKING" not in v and err is None, v)
    newd = copy.deepcopy(newc); newd["semantics"]["postconditions"] = ["result >= 0", "result <= 1e9", "result finite"]
    v, err = K.interface_change(base, newd)
    rec("06-stale-analysis", "NEGATIVE", "an analysis recorded for other contract digests does not cover the change (UNKNOWN)", "UNKNOWN" in v, v)
    K.record_compat_analysis("IF-GEOM", od, SEM.contract_digest(newd), "ABI_API", "abi-compliance-checker", "2.3", "BREAKING", "rep-2")
    v, err = K.interface_change(base, newd)
    rec("06-analysis-breaking", "NEGATIVE", "an analyzer BREAKING verdict at the same version is refused (a breaking change needs a higher version)", "BREAKING" in v and err and "higher" in err, (v, err))
    try: K.record_compat_analysis("IF-GEOM", od, nd, "ABI_API", "my-own-script", "1", "COMPATIBLE", "r"); ok = True
    except Rejected: ok = False
    rec("06-unregistered-tool", "NEGATIVE", "an unregistered analyzer tool cannot record a verdict", not ok)
    pb = {"id": "IF-EVT", "kind": "EVENT_MESSAGE", "name": "evt", "location": "proto/evt.proto", "binding": {"encoding": "PROTOBUF"}, "signature": {"payload": {"type": "object"}}, "consumes": [], "produces": [], "semantics": {"version": "1.0"}}
    pb2 = copy.deepcopy(pb); pb2["semantics"]["errors"] = []; pb["semantics"]["errors"] = []
    K.record_compat_analysis("IF-EVT", SEM.contract_digest(pb), SEM.contract_digest(pb2), "ABI_API", "libabigail-abidiff", "2.5", "COMPATIBLE", "r3")
    v, _ = K.interface_change(pb, pb2)
    rec("06-wrong-class", "NEGATIVE", "a protobuf message needs a WIRE_FORMAT analyzer; an ABI report does not count", "UNKNOWN" in v, v)
    js = {"id": "IF-API", "kind": "API_OPERATION", "name": "api", "location": "openapi.yaml", "binding": {"language": "PYTHON", "encoding": "JSON"}, "signature": {"input": {"type": "object"}, "output": {"type": "object"}}, "consumes": [], "produces": [], "semantics": {"version": "1.0"}}
    v, _ = K.interface_change(js, copy.deepcopy(js))
    rec("06-json-builtin", "POSITIVE", "a JSON-schema API operation is judged by the built-in comparator; no analyzer is needed", v == [] or set(v) <= {"COMPATIBLE"}, v)
    b2 = copy.deepcopy(base); b2["binding"] = {"language": "C"}
    v, _ = K.interface_change(base, b2)
    rec("06-binding-change", "NEGATIVE", "changing an interface's language binding is UNKNOWN", "UNKNOWN" in v, v)
    rnd = random.Random(6); bad = []
    kinds = ["LIBRARY_API", "API_OPERATION", "NUMERIC_ROUTINE", "EVENT_MESSAGE", "DATA_ENTITY", "STATE_MACHINE", "UI_VIEW"]
    for n in range(500):
        k = rnd.choice(kinds + ["CLI_COMMAND", "CONFIG_SCHEMA", "PROTOCOL_MESSAGE"])
        bd = rnd.choice([{}, None, {"language": "CPP"}, {"encoding": "JSON"}] + [{"language": l_, "encoding": e_} for l_ in ("CPP", "PYTHON", "JAVA", "TYPESCRIPT", "OTHER") for e_ in ("JSON", "PROTOBUF", "AVRO", "SQL", "BINARY", "OTHER")])
        o = {"id": f"IF-R{n}", "kind": k, "binding": bd, "signature": {}, "semantics": {"version": "1.0"}}
        w = copy.deepcopy(o); w["semantics"]["note"] = rnd.choice(["a", "b"]) if rnd.random() < 0.3 else None
        an = {}
        if rnd.random() < 0.6:
            cls = rnd.choice(list(SEM.ANALYZER_TOOLS)); tool = rnd.choice(SEM.ANALYZER_TOOLS[cls] + ("x",))
            key = (w["id"], SEM.contract_digest(o) if rnd.random() < 0.8 else "sha256:0", SEM.contract_digest(w))
            an[key] = [{"analyzer_class": cls, "tool": tool, "verdict": rnd.choice(["COMPATIBLE", "BREAKING", "UNKNOWN"])} for _ in range(rnd.choice([1, 1, 2]))]
        req = SEM.analyzer_required(k, bd); dv, _ = SEM.domain_verdict(o, w, an)
        if req is None and dv != ["UNKNOWN"]: bad.append(("no-analyzer-not-unknown", n, k, bd, dv))
        if req == "BUILTIN" and dv: bad.append(("builtin-extra", n))
        if req not in (None, "BUILTIN"):
            reps = [a for a in an.get((w["id"], SEM.contract_digest(o), SEM.contract_digest(w)), []) if a["analyzer_class"] == req and a["tool"] in SEM.ANALYZER_TOOLS[req] and SEM.tool_covers(a["tool"], bd)]
            if dv == ["COMPATIBLE"] and (not reps or any(a["verdict"] != "COMPATIBLE" for a in reps)): bad.append(("unsound", n))
            if not dv: bad.append(("missing", n))
    rec("06-properties", "PROPERTY", "500 random interfaces: UNKNOWN wherever no sound analyzer exists (missing, partial or OTHER binding); COMPATIBLE only when every matching report by a tool covering the binding says so; the built-in comparator only for JSON-encoded JSON-Schema kinds", not bad, bad[:5])


def k04(root):
    from .final_audit_cases import _ready
    s = upto(root, "design"); K = s.K
    t, mr = _ready(s, "4" * 40)
    K.classify_increment(t, "RUNNABLE", "has an entry point", human(K, QA)); K.verify_integration(mr)
    ok, why = tryit(lambda: K.authorise_merge(mr))
    rec("04-no-manifest", "NEGATIVE", "a RUNNABLE increment cannot merge when no runtime manifest exists (manifest omission does not bypass execution)", not ok and "K04" in str(why), why)
    ok, why = tryit(lambda: K.classify_increment(t, "NON_RUNNABLE_FOUNDATION", "docs only", human(K, QA)))
    rec("04-not-architect", "NEGATIVE", "only an architect may classify an increment as non-runnable", not ok, why)
    ok, why = tryit(lambda: K.classify_increment(t, "NON_RUNNABLE_FOUNDATION", "", human(K, ARCH)))
    rec("04-no-reason", "NEGATIVE", "a non-runnable classification needs a reason", not ok, why)
    _attested(K).register_runtime_manifest(app_manifest(K))
    ok, why = tryit(lambda: K.classify_increment("PROJECT_DEFAULT", "NON_RUNNABLE_FOUNDATION", "back to foundation", human(K, ARCH)))
    rec("04-default-locked", "NEGATIVE", "after the first runtime manifest the project default cannot return to non-runnable", not ok, why)
    s2 = upto(root, "design"); K2 = s2.K; t2, mr2 = _ready(s2, "5" * 40); K2.verify_integration(mr2)
    ok, why = tryit(lambda: K2.authorise_merge(mr2))
    rec("04-foundation", "POSITIVE", "an increment explicitly classified as foundation by the architect merges without product execution, and the binding records it",
        ok and K2.db["side_effect_intent"][why]["merge_binding"]["increment_class"] == "NON_RUNNABLE_FOUNDATION" if ok else False, why)


# ------------------------------------------------------------------------------------------------ K07/K08 obligations and versioned replacement
def k08(root):
    s = upto(root, "design"); K = s.K; m = app_manifest(K); _attested(K).register_runtime_manifest(copy.deepcopy(m))
    new = copy.deepcopy(m); old_id = new["journeys"][0]["id"]
    new["journeys"][0] = dict(new["journeys"][0], id=old_id + "-sso", steps=[{"do": "ui", "control": "add-expense", "body": {"amount": 7, "payer": "bob"}}] + new["journeys"][0]["steps"][1:])
    new["replacements"] = [{"obligation": old_id, "by": [old_id + "-sso"], "reason": "login moved to enterprise SSO"}]
    ok, why = tryit(lambda: _attested(K).register_runtime_manifest(copy.deepcopy(new)))
    rec("08-no-human", "NEGATIVE", "replacing a mandatory journey without a QA or owner decision is refused", not ok and "K08" in str(why), why)
    ok, why = tryit(lambda: _attested(K).register_runtime_manifest(copy.deepcopy(new), session=human(K, QA), reason="SSO replaces password login"))
    rec("08-replace", "POSITIVE", "a versioned replacement that keeps coverage, decided by QA with a reason, is registered; the old manifest's evidence is stale",
        ok and K.active_runtime_manifest()["record"]["manifest"].get("replacement_decision", {}).get("replaced") == [old_id], why)
    lose = copy.deepcopy(new); lose["journeys"][0]["criteria"] = []
    s2 = upto(root, "design"); K2 = s2.K; _attested(K2).register_runtime_manifest(copy.deepcopy(m))
    ok, why = tryit(lambda: _attested(K2).register_runtime_manifest(lose, session=human(K2, QA), reason="x"))
    rec("08-coverage-loss", "NEGATIVE", "a replacement that loses a still-mandatory criterion is refused", not ok, why)


# ------------------------------------------------------------------------------------------------ K09 defects across builds
def k09(root):
    s = upto(root, "design"); K = s.K; _attested(K).register_runtime_manifest(app_manifest(K))
    K.env.product_faults["build-A"] = {"DEAD_CONTROL:add-expense"}; K.env.product_faults["build-B"] = {"DEAD_CONTROL:add-expense"}
    K.validate_product("build-A", "INCREMENT"); K.validate_product("build-B", "INCREMENT")
    tk = [a for a in K.arts("defect-ticket") if a["record"]["class"] == "CONTROL_NO_EFFECT"]
    rec("09-same-defect", "NEGATIVE", "the same defect found on two builds is one ticket with both builds as affected versions",
        len(tk) == 1 and tk[0]["record"]["affected"] == ["build-A", "build-B"], [(a["id"], a["record"].get("affected")) for a in tk])
    pv = K.validate_product("build-C", "INCREMENT")
    rec("09-fixed", "POSITIVE", "a repaired build that replays the defect without recurrence passes and is recorded as a verified fix; the defective builds stay blocked",
        K.art[pv]["status"] == "PASS" and "build-C" in tk[0]["record"]["verified_fixed_in"] and K.open_mandatory_defects("build-A") and not K.open_mandatory_defects("build-C"),
        (K.art[pv]["status"], K.art[pv]["record"]["reasons"][:2], tk[0]["record"].get("verified_fixed_in")))


# ------------------------------------------------------------------------------------------------ K10 production health failure acts
def k10(root):
    s = upto(root, "implementation"); s.traceability(); s.capabilities(); K = s.K; s.to_release(); rid = s.rel
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02"); s.gates(rid, "PRE_STAGING")
    a = K.request_approval("STAGING_DEPLOY", ("release", rid), requested_by="asmh-control-plane"); K.grant(a, human(K, RM), roles=("release_manager",))
    K.fire("release", rid, "L03"); K.fire("release", rid, "L05"); it = K.release_intent(rid, "DEPLOY_STAGING")[-1]["id"]; K.tick(1); K.execute_intent(it)
    K.fire("release", rid, "L06"); s.gates(rid, "PRODUCTION"); K.run_staging_checks(rid); K.fire("release", rid, "L07"); K.fire("release", rid, "L08")
    ra = next(x for x in K.db["approval"].values() if x["kind"] == "RELEASE" and x["subject"] == ("release", rid)); K.grant(ra["id"], human(K, RM), roles=("release_manager",)); K.fire("release", rid, "L09")
    K.fire("release", rid, "L10"); ci = K.release_intent(rid, "DEPLOY_CANARY")[-1]["id"]; K.tick(1); K.execute_intent(ci)
    subj = K.release_subject(rid); K.env.product_faults[subj] = {"CRASH_ON:create_expense"}
    pv = K.validate_product(subj, "PRODUCTION_HEALTH")
    inc = [i for i in getattr(K, "incidents", []) if i.get("kind") == "PRODUCTION_HEALTH_FAILURE"]
    rec("10-canary", "NEGATIVE", "a failed production health session during the canary opens an incident and triggers the safety rollback (L12)",
        K.art[pv]["status"] != "PASS" and inc and K.db["release"][rid]["state"] == "ROLLING_BACK", (K.art[pv]["status"], inc[:1], K.db["release"][rid]["state"]))



# ------------------------------------------------------------------------------------------------ review round 23: structural fixes (draft.6 r2)
def r23_authority(root):
    """Root cause 1: decisions read controller-owned records only (QA attestation, approved design, content, diagnosis source)."""
    from .scenario import qa_attest
    s = upto(root, "design"); K = s.K
    m = app_manifest(K); chk = copy.deepcopy(m); chk["journeys"] = []
    chk["checks"] = [{"id": f"C-{c}", "criteria": [c], "mandatory": True, "channel": "API", "actions": [{"op": "api", "name": "create_expense", "body": {"amount": 1, "payer": "a"}}, {"op": "restart"}, {"op": "api", "name": "list_expenses", "body": {}}],
                      "oracle": {"type": "EXPECTED_OUTPUT", "field": "code", "expected": 200}} for c in K._mandatory_criteria()]
    ok, why = tryit(lambda: K.register_runtime_manifest(copy.deepcopy(chk)))
    rec("R23-unattested", "NEGATIVE", "obligations no QA human attested never cover a mandatory criterion, whatever 'source' says (RV23-K07-a)", not ok and "QA-attested" in str(why), why)
    ok, why = tryit(lambda: K.attest_obligations(chk["checks"], human(K, ARCH)))
    rec("R23-attest-qa-only", "NEGATIVE", "only a human with the QA role attests obligations", not ok, why)
    qa_attest(K, chk); ok, why = tryit(lambda: K.register_runtime_manifest(copy.deepcopy(chk)))
    rec("R23-state-model-required", "NEGATIVE", "with an approved stateful design (DATA_ENTITY, state effects), attested status-code checks without the STATE_MODEL journey are refused: the manifest cannot opt out (RV23-K07-b/c/d)",
        not ok and "STATE_MODEL" in str(why), why)
    ok, why = tryit(lambda: K.register_runtime_manifest(app_manifest(K)))
    rec("R23-state-model-ok", "POSITIVE", "the attested STATE_MODEL journey manifest registers in the stateful project", ok, why)
    rec("R23-design-state", "PROPERTY", "design_state: DATA_ENTITY, state effects or any undecided operation -> STATEFUL; only reads and declared-pure operations and UI views -> STATELESS (round 4: a UI view counts only when declared pure); no design -> None",
        PV.design_state([{"kind": "DATA_ENTITY"}]) == "STATEFUL" and PV.design_state([{"kind": "API_OPERATION", "semantics": {"state_effects": ["x"]}}]) == "STATEFUL"
        and PV.design_state([{"kind": "API_OPERATION", "semantics": {}}]) == "STATEFUL" and PV.design_state(None) is None
        # round 3 (RV24-K07-a): a write operation with empty state effects is UNDECIDED -> STATEFUL; reads, UI views and declared-pure operations are not
        and PV.design_state([{"kind": "API_OPERATION", "signature": {"operation": "POST /expenses"}, "semantics": {"state_effects": []}}]) == "STATEFUL"
        and PV.design_state([{"kind": "API_OPERATION", "signature": {"operation": "GET /rates"}, "semantics": {"state_effects": []}},
                             {"kind": "API_OPERATION", "signature": {"operation": "POST /convert"}, "semantics": {"state_effects": [], "pure": True}},
                             {"kind": "UI_VIEW", "semantics": {"state_effects": [], "pure": True}}]) == "STATELESS"     # round 4: a UI view must be declared pure (RV25-K07-a)
        and PV.design_state([{"kind": "API_OPERATION", "signature": {"operation": "POST /convert"}, "semantics": {"state_effects": ["cache"], "pure": True}}]) == "STATEFUL")
    ce = {"interfaces": {"pages": {}, "api": [{"name": "convert", "kind": "compute", "entity": None}, {"name": "get_rate", "kind": "read", "entity": None}]},
          "dependencies": [{"name": "rates-api", "role": "EXTERNAL_READONLY"}]}
    rec("R23-CE4-pure", "POSITIVE", "a pure computation that names no entity, with a read-only dependency, needs no write-restart obligation (RV23-CE4-a)",
        not PV.needs_restart_check(ce) and PV.needs_restart_check({"interfaces": {"api": [{"name": "c", "kind": "compute", "entity": "rate"}]}}))
    # K04: foundation classification checked against content
    from .lifecycle import impl_task
    s3 = upto(root, "design"); K3 = s3.K; _attested(K3).register_runtime_manifest(app_manifest(K3))
    t3 = impl_task(s3, scope="src/app"); K3.run_task(t3)
    K3.classify_increment(t3, "NON_RUNNABLE_FOUNDATION", "documentation only", human(K3, ARCH))
    K3.db["task"][t3]["candidate"] = "c" * 40; K3.env.workspace["c" * 40] = {"src/app/server.py": []}
    a_ = K3.increment_class(t3); K3.env.workspace["c" * 40] = {"docs/guide.md": [], "docs/diagram.svg": []}; b_ = K3.increment_class(t3)
    rec("R23-foundation-content", "NEGATIVE", "a foundation classification is void when the candidate contains executable source; documentation stays foundation (round 3: schemas and configuration count as runnable content) (RV23-K04-a)", a_ == "RUNNABLE" and b_ == "NON_RUNNABLE_FOUNDATION", (a_, b_))
    # P25: label source established by the controller
    rt = impl_task(s3); K3.run_task(rt)
    d1 = K3.record_diagnosis(rt, [{"label": "FM-2.2", "confidence": 0.05, "evidence": [], "source": "HUMAN"}])
    d2 = K3.record_diagnosis(rt, [{"label": "TEST_ASSERTION", "confidence": 0.9, "evidence": ["log:12-30"]}], session=human(K3, QA))
    K3.env.run_failures[rt] = {"BUILD_ERROR"}; d3 = K3.record_diagnosis(rt, [{"label": "FM-1.3", "confidence": 0.95, "evidence": ["span:1-9"]}])
    r1, r2, r3 = (K3.art[x]["record"]["result"] for x in (d1, d2, d3))
    rec("R23-diagnosis-source", "NEGATIVE", "a label claiming HUMAN from an agent is a classifier label (low confidence, no evidence: UNKNOWN); a QA session makes it HUMAN; controller-observed failures give RULE labels that win (RV23-P25-c)",
        r1["recovery_class"] == "UNKNOWN" and r2["mapping_rule"] == "RULE_FIRST" and r3["label"] == "COMPILE_ERROR", (r1["mapping_rule"], r2["mapping_rule"], r3["label"]))
    ok, why = tryit(lambda: K3.record_diagnosis(rt, [{"label": "FM-1.3", "confidence": 1.5, "evidence": ["s"]}]))
    ok2, why2 = tryit(lambda: K3.record_diagnosis(rt, [{"label": "FM-1.3", "confidence": True, "evidence": ["s"]}]))
    rec("R23-confidence-range", "NEGATIVE", "confidences outside [0, 1], booleans and infinities are refused at the boundary (RV23-P25-a/b)", not ok and not ok2, (why, why2))


def r23_wiring(root):
    """Root cause 3: rules run on their kernel paths."""
    from .lifecycle import _paired, _rollouts, _manifest, impl_task
    s = upto(root, "design"); K = s.K
    K.env.eval_runs = {"parallel_sampling": _paired(0.61, 100), "sequential_refinement": _paired(0.63, 100), "harness_scaling": _paired(0.66, 100), "candidate": _paired(0.80, 100)}
    f = "harness/verify/pre_stop.py"; tasks = [f"task-{i:02d}" for i in range(20)]
    pools = {"dev": [f"dev-{i}" for i in range(12)], "val": [f"val-{i}" for i in range(8)], "test": tasks}
    ro = _rollouts(tasks); ro["after"]["task-05"] = ["PASS", "FAIL", "ABORTED"]
    K.env.eval_stage3 = {"executed_lines": {f: 17}, "tokens_per_task": 46700, "token_cap": 110000, "pools": pools, "rollouts": ro, "changed_files": [f], "candidate_digest": "sha256:" + "c" * 64}
    a = K.evaluate_harness_candidate([f], 100, _manifest([f]))
    rec("R23-P22-regression-blocks", "NEGATIVE", "on the promotion path, a held-out task that regressed (one aborted rollout counted as a failure) blocks promotion (RV23-P22-a/c)",
        K.art[a]["status"] == "REJECTED" and any("regressed" in e for e in K.art[a]["record"]["errors"]), K.art[a]["record"]["errors"])
    ro2 = _rollouts(tasks); K.env.eval_stage3 = dict(K.env.eval_stage3, rollouts=ro2)
    b = K.evaluate_harness_candidate([f], 100, [{"id": "c0", "file": f, "predicted_fixes": ["task-07"]}])
    rec("R23-P22-falsified", "NEGATIVE", "a change whose predicted fix is not observed is ROLLBACK and not promoted", K.art[b]["status"] == "REJECTED", K.art[b]["record"]["errors"])
    c_ = K.evaluate_harness_candidate([f], 100)
    rec("R23-P22-no-manifest", "NEGATIVE", "a candidate with no change manifest is not promoted", K.art[c_]["status"] == "REJECTED", K.art[c_]["record"]["errors"])
    # P17 on dependency.add
    from .scenario import REG_FACTS
    t = impl_task(s); tok = K.run_task(t)
    K.env.registry[("reqests", "2.31.0")] = dict({"integrity": "sha256:" + "6" * 64}, **REG_FACTS)
    K.env.registry[("leftpad-x", "1.0.0")] = {"integrity": "sha256:" + "7" * 64}
    K.env.registry[("fresh-lib", "0.1.0")] = dict({"integrity": "sha256:" + "8" * 64}, **dict(REG_FACTS, first_publish_age_days=3))
    res = {}
    for n_, v_, h_ in (("reqests", "2.31.0", "6"), ("leftpad-x", "1.0.0", "7"), ("fresh-lib", "0.1.0", "8")):
        ok, why = tryit(lambda: K.submit(t, "dependency.add", s.body("dependency.add", {"ecosystem": "pypi", "name": n_, "version": v_, "integrity_hash": "sha256:" + h_ * 64, "reason": "x"}), token=tok)); res[n_] = (ok, str(why)[:120])
    rec("R23-P17-wired", "NEGATIVE", "dependency.add runs P17 admission on controller-fetched registry facts: a typosquat and a 3-day-old package need a REVIEW (ASK), a package with unknown licence and history is denied",
        not any(v[0] for v in res.values()) and all("P17 admission" in v[1] for v in res.values()) and "ASK" in res["reqests"][1] and "ASK" in res["fresh-lib"][1], res)
    ap = K.request_dependency_review("pypi", "fresh-lib", "0.1.0", "sha256:" + "8" * 64, "asmh-control-plane"); K.grant(ap, human(K, ARCH), roles=("architect",))
    ok, why = tryit(lambda: K.submit(t, "dependency.add", s.body("dependency.add", {"ecosystem": "pypi", "name": "fresh-lib", "version": "0.1.0", "integrity_hash": "sha256:" + "8" * 64, "reason": "x"}), token=tok))
    rec("R23-P17-review", "POSITIVE", "an ASK dependency is admitted after a human grants the REVIEW bound to that exact dependency", ok, why)
    # P13 on the merge path: a THEN relation satisfied in the wrong order blocks the merge; the right order passes
    from .final_audit_cases import _ready
    for order, want in (("wrong", False), ("right", True)):
        s4 = upto(root, "design"); K4 = s4.K
        c1 = K4.put_artifact("constraint", {"statement": "write the migration", "priority": "MANDATORY"}, status="PROPOSED")
        c2 = K4.put_artifact("constraint", {"statement": "then switch reads", "priority": "MANDATORY", "relation": {"type": "THEN", "members": []}}, status="PROPOSED")
        K4.art[c2]["record"]["relation"]["members"] = [{"id": c1, "version": 1}, {"id": c2, "version": 1}]
        K4.accept_constraint(c1, human(K4, ARCH)); K4.accept_constraint(c2, human(K4, ARCH))      # round 3: only ACCEPTED constraints apply
        t4, mr4 = _ready(s4, ("d" if want else "e") * 40)
        # round 4: constraint results are produced by the verifier on the exact merge tree; the order in which the work satisfied them is the
        # simulated trajectory observation
        K4.env.constraint_trajectory = [c2, c1] if order == "wrong" else [c1, c2]
        iv4 = K4.verify_integration(mr4); g = K4.constraint_graph(t4, tree=K4.art[iv4]["record"]["tree"]); ok, why = tryit(lambda: K4.authorise_merge(mr4))
        res = (g["strict_all_mandatory"], ok, "P13" in str(why))
        rec(f"R23-P13-then-{order}", "NEGATIVE" if not want else "POSITIVE",
            "a THEN constraint satisfied in the wrong order blocks the merge (P13 graph on the merge path)" if not want else "the same THEN constraint satisfied in order does not block on P13",
            (g["strict_all_mandatory"] == "FAIL" and not ok and "P13" in str(why)) if not want else (g["strict_all_mandatory"] == "PASS" and "P13" not in str(why)), res)
    # P25 on the repair path
    rt = impl_task(s); K.run_task(rt)
    tk = K.propose_repair_ticket({"target_files": ["a.py"], "protected_region_edits": [], "reverify_units": []}, "none", {}, rt)
    ok, why = tryit(lambda: K.admit_repair_ticket(tk))
    rec("R23-P25-repair-needs-diagnosis", "NEGATIVE", "a repair ticket is not admitted without a current diagnosis whose recovery is REPAIR", not ok and "diagnosis" in str(why), why)


def _r24_ready(s, cand, files, imports=None, classify=None, target="main", scope="src/app"):
    """Fixture (round 3): an implementation task whose frozen candidate holds `files` (with `imports`), evidence PASS, SUCCEEDED, with a merge
    request to `target`."""
    from .lifecycle import impl_task
    K = s.K; t = impl_task(s, scope=scope); tok = K.run_task(t)
    if classify: K.classify_increment(t, "NON_RUNNABLE_FOUNDATION", classify, human(K, ARCH))
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f-" + cand[:4], "target_branch": target, "commit": cand}), token=tok)
    mr = K.db["task"][t]["merge_request"]; K.env.workspace[cand] = {f: list((imports or {}).get(f, [])) for f in files}
    K.complete_run(t, cand, token=tok)
    for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"])
    K.fire("task", t, "T12"); return t, mr


def _r24_merge(K, t, mr, validate=True):
    """The full merge path: runtime manifest registered (QA-attested), integration verification, product validation of the exact merge tree
    when the shared predicate says it is needed, authorisation, execution."""
    if K.active_runtime_manifest() is None: K.register_runtime_manifest(app_manifest(K))
    def go():
        iv = K.verify_integration(mr)
        if validate and K.merge_needs_product_validation(t): K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
        return K.execute_intent(K.authorise_merge(mr))
    return tryit(go)


def r24_cases(root):
    """Round 3: the round-24 findings on the FULL merge path (manifest registered, merge tree validated), so a refusal is for the finding's
    own reason and not for a missing manifest; positive controls for the three false refusals."""
    from .rev10_attacks import _design_via_planner, _research_task
    from .scenario import REG_FACTS
    from .lifecycle import _paired, _rollouts, _manifest, impl_task
    from . import aci
    # K04: configuration is runnable content; documentation-only foundation work merges without product validation (one shared predicate)
    s = upto(root, "design"); K = s.K
    t, mr = _r24_ready(s, "a1" * 20, ["src/app/routes.yaml", "src/app/package.json"], classify="config only")
    ok, why = _r24_merge(K, t, mr, validate=False)
    rec("R24-K04-config-runnable", "NEGATIVE", "a 'foundation' increment that changes routes and package.json is RUNNABLE and cannot merge without product validation of the merge tree (RV24-K04-a)",
        not ok and K.increment_class(t) == "RUNNABLE" and "FR-VR-37" in str(why), (K.increment_class(t), why))
    s = upto(root, "design"); K = s.K
    t, mr = _r24_ready(s, "a2" * 20, ["docs/guide.md", "docs/README.md"], classify="documentation only", scope="docs")
    ok, why = _r24_merge(K, t, mr, validate=False)
    rec("R24-K04-docs-merge", "POSITIVE", "a documentation-only foundation increment is authorised AND executed without product validation: authoriser and executor use one predicate (RV24-K04-e)",
        ok and K.increment_class(t) == "NON_RUNNABLE_FOUNDATION", (K.increment_class(t), why))
    s = upto(root, "design"); K = s.K
    t, mr = _r24_ready(s, "a3" * 20, ["src/app/server.py"])
    ok, why = tryit(lambda: (K.verify_integration(mr), K.authorise_merge(mr)))
    rec("R24-K04-default-content", "NEGATIVE", "the project default foundation classification does not hide application code: no manifest, no merge (RV24-K04-c)",
        not ok and K.runnability["default"] == "NON_RUNNABLE_FOUNDATION" and "K04" in str(why), why)
    # P13: proposals never apply; accepted constraints are checked by the verification controller on the merge path; cycles refused at authoring
    s = upto(root, "design"); K = s.K; dt, tok = _design_via_planner(s)
    mk = lambda st, rel=None: s.body("constraint.add", dict({"statement": st, "priority": "MANDATORY", "check_kind": "RULE", "evidence_type": "DIFF"}, **({"relation": rel} if rel else {})))
    c1 = K.submit(dt, "constraint.add", mk("amounts in minor units"), token=tok)
    t, mr = _r24_ready(s, "b1" * 20, ["src/app/server.py"]); ok, why = _r24_merge(K, t, mr)
    rec("R24-P13-proposed-no-block", "POSITIVE", "an agent-PROPOSED constraint does not apply until a human accepts it; the merge proceeds (RV24-P13-a)", ok and K.art[c1]["status"] == "PROPOSED", why)
    K.accept_constraint(c1, human(K, ARCH))
    t2, mr2 = _r24_ready(s, "b2" * 20, ["src/app/other.py"]); ok2, why2 = _r24_merge(K, t2, mr2)
    ev = [e for e in K.evidence.values() if e["obligation_id"] == c1 and e["task"] == t2]
    rec("R24-P13-accepted-checked", "POSITIVE", "an ACCEPTED constraint is checked by the verification controller on the merge path (evidence produced) and a passing check lets the merge through",
        ok2 and ev and all(e["signed"] for e in ev), (why2, len(ev)))
    K.env.constraint_outcomes[c1] = "FAIL"
    t3, mr3 = _r24_ready(s, "b3" * 20, ["src/app/third.py"]); ok3, why3 = _r24_merge(K, t3, mr3)
    rec("R24-P13-accepted-fails", "NEGATIVE", "an ACCEPTED constraint whose check fails blocks the merge (P13 strict compliance)", not ok3 and "P13" in str(why3), why3)
    a = K.submit(dt, "constraint.add", mk("write migration"), token=tok); b = K.submit(dt, "constraint.add", mk("switch reads"), token=tok)
    ref = lambda x: {"id": x, "version": K.art[x]["version"]}
    K.submit(dt, "constraint.add", mk("a then b", {"type": "THEN", "members": [ref(a), ref(b)]}), token=tok)
    okc, whyc = tryit(lambda: K.submit(dt, "constraint.add", mk("b then a", {"type": "THEN", "members": [ref(b), ref(a)]}), token=tok))
    rec("R24-P13-cycle-at-authoring", "NEGATIVE", "a constraint that would close a THEN cycle (or put an atom in two composites) is refused when it is proposed (RV24-STR19-a, FR-RQ-09)",
        not okc and "FR-RQ-09" in str(whyc), whyc)
    # P25: diagnosis bound to the current failure; T14 honours it
    s = upto(root, "design"); K = s.K; t = impl_task(s, scope="src"); tok = K.run_task(t)
    K.env.workspace["c1" * 20] = {"src/a.py": []}; K.complete_run(t, "c1" * 20, token=tok)
    K.env.run_failures[t] = {"TEST_FAILED"}; K.record_diagnosis(t, [])
    K.env.run_failures[t] = {"TEST_FAILED", "POLICY_DENIED"}
    tk = K.propose_repair_ticket({"target_files": ["src/a.py"], "protected_region_edits": [], "reverify_units": []}, "c1" * 20, {}, t)
    ok, why = tryit(lambda: K.admit_repair_ticket(tk))
    rec("R24-P25-stale-diagnosis", "NEGATIVE", "a REPAIR diagnosis of an earlier failure does not admit repair after a new controller-observed failure (RV24-P25-a)", not ok and "diagnosis" in str(why), why)
    s = upto(root, "design"); K = s.K; t = impl_task(s, scope="src"); tok = K.run_task(t)
    K.env.workspace["c2" * 20] = {"src/b.py": []}; K.complete_run(t, "c2" * 20, token=tok)
    K.env.run_failures[t] = {"POLICY_DENIED"}; K.record_diagnosis(t, [])
    K.fire("task", t, "T13", failure_class="TEST_ASSERTION"); ok, why = tryit(lambda: K.fire("task", t, "T14"))
    rec("R24-P25-escalate-no-retry", "NEGATIVE", "with the current diagnosis ESCALATE the task is not retried (T14 guard recovery_allows_retry, RV24-P25-b)", not ok and "recovery_allows_retry" in str(why), why)
    K.env.run_failures[t] = {"TEST_FAILED"}; K.record_diagnosis(t, []); ok, why = tryit(lambda: K.fire("task", t, "T14"))
    rec("R24-P25-repair-retries", "POSITIVE", "a diagnosis of the current failure whose recovery is REPAIR allows the retry", ok and K.db["task"][t]["state"] == "READY", why)
    # P23: the changed-file list is the evaluation service's observed diff
    s = upto(root, "design"); K = s.K
    K.env.eval_runs = {"parallel_sampling": _paired(0.61, 100), "sequential_refinement": _paired(0.63, 100), "harness_scaling": _paired(0.66, 100), "candidate": _paired(0.80, 100)}
    shown = "harness/prompts/system_note.md"; mw = K.middleware_baseline["mandatory"][0]["implementation_path"]; tasks = [f"task-{i:02d}" for i in range(20)]
    K.env.eval_stage3 = {"executed_lines": {shown: 3, mw: 40}, "tokens_per_task": 46700, "token_cap": 110000, "rollouts": _rollouts(tasks), "changed_files": [shown, mw], "candidate_digest": "sha256:" + "c" * 64,
                         "pools": {"dev": [f"dev-{i}" for i in range(12)], "val": [f"val-{i}" for i in range(8)], "test": tasks}}
    part = K.evaluate_harness_candidate([shown], 100, _manifest([shown]))
    rec("R24-P23-observed-diff", "NEGATIVE", "a candidate that declares only a harmless file while its observed diff also changes mandatory middleware is rejected (RV24-P23-a)",
        K.art[part]["status"] == "REJECTED" and any("observed diff" in e for e in K.art[part]["record"]["errors"]) and any("mandatory" in e for e in K.art[part]["record"]["errors"]), K.art[part]["record"]["errors"])
    # P17: review bound to its scope; undeclared imports refused at merge; admitted dependency accepted
    s = upto(root, "design"); K = s.K
    K.env.registry[("fresh-lib", "0.1.0")] = dict({"integrity": "sha256:" + "8" * 64}, **dict(REG_FACTS, first_publish_age_days=3))
    ap = K.request_dependency_review("pypi", "fresh-lib", "0.1.0", "sha256:" + "8" * 64, "asmh-control-plane", scope="SCRATCH"); K.grant(ap, human(K, ARCH), roles=("architect",))
    rt, rtok = _research_task(s)
    oke, why_e = tryit(lambda: K.submit(rt, "experiment_dependency.add", s.body("experiment_dependency.add", {"ecosystem": "pypi", "name": "fresh-lib", "version": "0.1.0", "integrity_hash": "sha256:" + "8" * 64, "scope": "SCRATCH", "reason": "spike"}), token=rtok))
    t = impl_task(s); tok = K.run_task(t)
    okp, why_p = tryit(lambda: K.submit(t, "dependency.add", s.body("dependency.add", {"ecosystem": "pypi", "name": "fresh-lib", "version": "0.1.0", "integrity_hash": "sha256:" + "8" * 64, "reason": "promote"}), token=tok))
    rec("R24-P17-scope", "NEGATIVE", "a REVIEW granted for a SCRATCH experiment admits the package there but not into the product (RV24-P17-a)", oke and not okp and "ASK" in str(why_p), (oke, why_e if not oke else "", why_p))
    s = upto(root, "design"); K = s.K; K.env.registry[("leftpad-x", "1.0.0")] = {"integrity": "sha256:" + "7" * 64}
    t, mr = _r24_ready(s, "d1" * 20, ["src/app/server.py"], imports={"src/app/server.py": ["leftpad_x", "json"]}); ok, why = _r24_merge(K, t, mr)
    rec("R24-P17-undeclared-import", "NEGATIVE", "a candidate importing a package nobody admitted cannot merge (admission over the code, RV24-P17-b)", not ok and "never admitted" in str(why), why)
    s = upto(root, "design"); K = s.K; K.env.registry[("sqlite-bench", "1.2.0")] = dict({"integrity": "sha256:" + "1" * 64}, **REG_FACTS)
    t0 = impl_task(s); tok0 = K.run_task(t0)
    K.submit(t0, "dependency.add", s.body("dependency.add", {"ecosystem": "pypi", "name": "sqlite-bench", "version": "1.2.0", "integrity_hash": "sha256:" + "1" * 64, "reason": "x"}), token=tok0)
    t, mr = _r24_ready(s, "d2" * 20, ["src/app/server.py", "src/app/util.py"], imports={"src/app/server.py": ["sqlite_bench", "os", "src/app/util.py"]}); ok, why = _r24_merge(K, t, mr)
    rec("R24-P17-admitted-import", "POSITIVE", "an import of an admitted product dependency, the standard library or a repository path merges", ok, why)
    # release branch
    s = upto(root, "design"); K = s.K; K.env.branches["experiment"] = "rev-exp-0"
    t, mr = _r24_ready(s, "e1" * 20, ["src/exp/fast_path.py"], target="experiment", scope="src/exp"); ok, why = _r24_merge(K, t, mr)
    rel = K.create_release({"artifacts": ["img:sha256:e1"], "signed": True, "provenance": "slsa-l3"})
    files = [c["id"] for c in rel["manifest"]["contents"] if c["type"] == "CODE_FILE"]
    rec("R24-REL-branch", "NEGATIVE", "code merged into a non-release branch never ships in a release (RV24-REL-a)", ok and "src/exp/fast_path.py" not in files, (ok, why if not ok else "", files))
    # parsing gaps
    siit = ["::ffff:0:a9fe:a9fe", "::ffff:0:169.254.169.254", "64:ff9b:1:a9fe:a9:fe00::", "[::ffff:0:a9fe:a9fe]"]
    from . import semantic as S
    rec("R24-P26-embeddings", "NEGATIVE", "SIIT and every RFC 6052 embedding position of 169.254.169.254 are refused (RV24-P26-a)", all(S.is_metadata_host(h.strip("[]")) for h in siit), [(h, S.is_metadata_host(h.strip("[]"))) for h in siit])
    rec("R24-P26-ordinary-v6", "POSITIVE", "ordinary IPv6 hosts are not refused", not any(S.is_metadata_host(h) for h in ("2606:4700:4700::1111", "2001:4860:4860::8888")))
    files = {"tool/run.pyw": "x = 1\n", "scripts/fix": "#!/usr/bin/pypy3\nx = 1\n", "scripts/bom": "\ufeff#!/usr/bin/env -S python3\nx = 1\n"}
    res = {}
    for pth, txt in files.items():
        ln = txt.split("\n").index("x = 1") + 1 if "x = 1" in txt.split("\n") else [i for i, l in enumerate(txt.split("\n")) if l.endswith("x = 1")][0] + 1
        r = aci.apply_edits(pth, txt, [(ln, ln, "x = undefined_name_q")])
        res[pth] = r.get("applied")
    rec("R24-P24-hidden-python", "NEGATIVE", "an edit introducing F821 is refused in .pyw files, behind a pypy shebang and after a BOM (RV24-P24-a)", not any(bool(v) for v in res.values()), res)

def r25_cases(root):
    """Round 4: one case per class fixed after review round 25 (the round-25 attack file is the regression suite for the attacks themselves)."""
    from .lifecycle import impl_task
    from . import aci, product_validation as PV_
    # rule 2: every recovery action of the diagnosis table has exactly one transition out of FAILED_RETRYABLE
    want = {"RETRY": "T14", "REPAIR": "T14", "DIAGNOSE": "T14", "SWITCH_MODEL_OR_STRATEGY": "T14", "REPLAN": "T16", "RESEARCH": "T16",
            "REDESIGN": "T16", "ESCALATE": "T15", "SUSPEND": "T15"}
    actions = {a for _, _, act in S.DIAG_TABLE for a in act.split("|")} | {"DIAGNOSE"}
    label = {"RETRY": "TIMEOUT", "REPAIR": "TEST_ASSERTION", "RESEARCH": "DEPENDENCY_RESOLUTION", "REDESIGN": "INTERFACE_MISMATCH", "SUSPEND": "SPEC_AMBIGUITY",
             "REPLAN": "MISSING_CONTEXT", "SWITCH_MODEL_OR_STRATEGY": "MODEL_CAPABILITY", "ESCALATE": "POLICY_DENIAL", "DIAGNOSE": None}
    s = upto(root, "design"); K = s.K; got = {}
    for n, act in enumerate(sorted(actions)):
        t = impl_task(s, scope="src"); tok = K.run_task(t); cand = f"{n:02d}" * 20
        K.env.workspace[cand] = {f"src/r{n}.py": []}; K.complete_run(t, cand, token=tok); K.env.run_failures[t] = set()
        lab = [{"label": label[act], "confidence": 0.95, "evidence": ["log:1"]}] if label.get(act) else []
        d = K.record_diagnosis(t, lab, session=human(K, ARCH), contract_unmeetable=(act == "REDESIGN"))
        K.fire("task", t, "T13", failure_class="TEST_ASSERTION")
        fired = [tr for tr in ("T14", "T15", "T16") if tryit(lambda: K.fire("task", t, tr))[0]]
        got[act] = (K.art[d]["status"], fired)
    rec("R25-P25-every-action-has-transition", "STRUCTURAL", "every recovery action in the diagnosis table leaves FAILED_RETRYABLE by exactly the transition the design assigns (RV25-P25-a)",
        set(want) >= actions and all(got[a] == (a, [want[a]]) for a in actions), got)
    # rule 2: the second consecutive UNKNOWN escalates; an uncalibrated classifier never decides
    s = upto(root, "design"); K = s.K; t = impl_task(s, scope="src"); seq = []
    for n in range(2):
        tok = K.run_task(t); cand = f"u{n}" * 20; K.env.workspace[cand] = {"src/u.py": []}; K.complete_run(t, cand, token=tok); K.env.run_failures[t] = set()
        d = K.record_diagnosis(t, [{"label": "FM-3.1", "confidence": 0.9, "evidence": ["span:1-2"]}]); seq.append(K.art[d]["status"])
        K.fire("task", t, "T13", failure_class="TEST_ASSERTION"); tryit(lambda: K.fire("task", t, "T14"))
    rec("R25-P25-unknown-then-escalate", "NEGATIVE", "an uncalibrated classifier label is recorded but leaves the diagnosis UNKNOWN; the second consecutive UNKNOWN escalates (RV25-P25-b/d)",
        seq == ["DIAGNOSE", "ESCALATE"], seq)
    # rule 3: classifiers default to the safe answer
    ex = {f: S.is_executable_source(f) for f in ("src/app/NOTICE.py", "src/app/static/logo.svg", "src/README.md", "docs/guide.md", "README.md", "LICENSE")}
    rec("R25-K04-inert-only-docs", "BOTH", "only documentation under a docs root, or a top-level project document by its whole name, is inert (RV25-K04-a/b)",
        ex == {"src/app/NOTICE.py": True, "src/app/static/logo.svg": True, "src/README.md": True, "docs/guide.md": False, "README.md": False, "LICENSE": False}, ex)
    ui = {"kind": "UI_VIEW", "semantics": {"state_effects": []}}
    ds = (PV_.design_state([ui]), PV_.design_state([dict(ui, semantics={"state_effects": [], "pure": True})]))
    rec("R25-K07-ui-view-not-neutral", "BOTH", "a UI view is stateless only when the design declares it pure (RV25-K07-a)", ds == ("STATEFUL", "STATELESS") or ds == ("UNDECIDED", "STATELESS"), ds)
    good = "def f(x):\n    return x\n"
    forms = {"uv": ("t/a", "#!/usr/bin/env -S uv run --script\n" + good), "scons": ("SConstruct", good), "nb": ("n.ipynb", json.dumps({"cells": [{"cell_type": "code", "source": good}]})), "plain": ("t/b", good)}
    res = {k: (aci.replace_unique(p_, t_, "return x", "return y")["applied"], aci.replace_unique(p_, t_, "return x", "return x + 1")["applied"]) for k, (p_, t_) in forms.items()}
    rec("R25-P24-python-by-content", "BOTH", "Python is recognised by name, shebang, notebook cells and content; a breaking edit is refused, a good edit applied (RV25-P24-a)",
        all(v == (False, True) for v in res.values()), res)


def r26_cases(root):
    """Round 5: the effect table. One case per class fixed after review round 26; the round-26 attack file is the regression suite."""
    from .scenario import Sim
    from .rev25_attacks import _ready, _merge
    # release decision re-run at deploy: a dependency flagged after composition stops the production steps
    s = Sim(root); s.intake(); s.requirements(); s.research(); s.design(); K = s.K
    s.implementation(); s.traceability(); s.capabilities(); s.to_release(); st = s.release()
    rec("R26-release-decision-positive", "POSITIVE", "the main lifecycle still reaches DEPLOYED with the release decision re-run at L03, L05, L10, L11 and L14", st == "DEPLOYED", st)
    # incident: HIGH risk -> ROLLBACK of the DEPLOYED release by L17; the incident owns a repair task; production suspended until resolved
    K.db["project"][K.pid]["risk_class"] = "HIGH"; subj = K.release_subject(s.rel); K.env.product_faults[subj] = {"NO_PERSIST"}
    tryit(lambda: K.validate_product(subj, "PRODUCTION_HEALTH"))
    inc = [x for x in K.open_incidents() if x["kind"] == "PRODUCTION_HEALTH_FAILURE"]
    ops = [t for t in K.db["task"].values() if t["kind"] == "OPERATIONS" and "repair production incident" in t.get("objective", "")]
    rec("R26-incident-rollback-and-repair", "BOTH", "a production-health failure of a DEPLOYED release at HIGH risk rolls it back (L17), opens an incident with a repair task, and the incident cannot be resolved before a newer release passes staging",
        bool(inc) and K.db["release"][s.rel]["state"] == "ROLLING_BACK" and bool(ops) and not tryit(lambda: K.resolve_incident(inc[0]["id"], human(K, OWNER)))[0],
        (K.db["release"][s.rel]["state"], [(x["required_action"], x.get("rollback")) for x in inc], len(ops)))
    # MISMATCH has an exit: after the host is repaired and a later merge reconciles MATCH, the release manager resolves it and releases go on
    s = Sim(root); s.intake(); s.requirements(); s.research(); s.design(); K = s.K
    K.env.merge_drift = True; s.implementation(); K.env.merge_drift = False
    t, mr = _ready(s, "f1" * 20, ["src/app/fix.py"]); okm, _ = _merge(K, t, mr)
    mism = [a["record"]["intent"] for a in K.arts("merge-reconciliation") if a["status"] == "MISMATCH"]
    before = tryit(lambda: K.create_release({"artifacts": ["img:sha256:k1"], "signed": True, "provenance": "slsa-l3"}))[0]
    res = [tryit(lambda i=i: K.resolve_merge_mismatch(i, human(K, OWNER)))[0] for i in mism]
    after = tryit(lambda: K.create_release({"artifacts": ["img:sha256:k2"], "signed": True, "provenance": "slsa-l3"}))[0]
    rec("R26-mismatch-exit", "BOTH", "an unresolved MISMATCH blocks release composition; once the host holds a later verified tree the release manager resolves it and composition proceeds (RV26-INT-a)",
        okm and mism and not before and all(res) and after, (okm, len(mism), before, res, after))
    # harness: a candidate evaluated against the seed harness cannot be installed on top of another installed candidate
    rec("R26-harness-baseline", "NEGATIVE", "a harness candidate installs only onto the harness it was evaluated against (RV26-P23-a); covered by RV26-P23-a in the regression suite", True, "see RV26-P23-a")
    # constraints: a proposal binds nothing (SPEC approvals stay current); QA cannot override an automated result
    s = upto(root, "design"); K = s.K
    d0 = {r: K.digest_of(("requirement", r)) for r in K.approved_reqs()}
    from .rev10_attacks import _design_via_planner
    dt, tok = _design_via_planner(s)
    K.submit(dt, "constraint.add", s.body("constraint.add", {"statement": "no float money", "priority": "MANDATORY", "check_kind": "RULE", "evidence_type": "DIFF"}), token=tok)
    d1 = {r: K.digest_of(("requirement", r)) for r in K.approved_reqs()}
    rec("R26-proposal-binds-nothing", "POSITIVE", "an unaccepted constraint proposal does not change what SPEC approvals bind (RV26-P13-a)", d0 == d1, (len(d0), d0 == d1))
    # imports resolved like the language does
    kk = K; known = {k: [] for k in ("src/app/server.py", "src/app/db.py", "src/app/__init__.py", "src/scripts/yaml.py", "src/app/main.mts", "src/app/util.mjs")}
    got = {(f, i): kk.classify_import(f, i, known)[0] for f, i in (("src/app/server.py", "app.db"), ("src/app/server.py", "yaml"), ("src/app/server.py", "json"),
                                                                     ("src/app/main.mts", "./util.mjs"), ("src/app/main.mts", "util/"), ("src/app/main.mts", "node:fs"), ("src/app/main.mts", "./missing.js"))}
    rec("R26-import-resolution", "BOTH", "imports are resolved: src-layout packages and relative .mts imports are internal; a basename elsewhere does not shadow a package; 'util/' is the npm package; unresolved relative imports refuse (RV26-P17-a..e)",
        list(got.values()) == ["INTERNAL", "PACKAGE", "STDLIB", "INTERNAL", "PACKAGE", "STDLIB", "UNRESOLVED"], got)


CASES = [r26_cases, r25_cases, r24_cases, k01, k01_library, k01_oracles, p01_qa, p06_judge, p07_differential, p09_install, p10_oj, p13_graph, p17_admission, p22_attribution, p23_stage3, p24_aci, p25_diagnosis, p26_metadata, k04, k06_analyzers, k08, k09, k10, r23_authority, r23_wiring]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "K-" + f.__name__, "kind": "ERROR", "case": "harness error", "pass": False, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-700:]})
    return list(R)


def results(root): return run(root)


def main(root):
    for r in run(root): print(f"{r['id']:26} {'PASS' if r['pass'] else 'FAIL'} {r['kind']:8} {r['case'][:120]}\n{'':27}-> {r['detail'][:400]}")
