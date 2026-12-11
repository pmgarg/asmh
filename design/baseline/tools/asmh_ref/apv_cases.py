"""Draft.5: Autonomous Product Validation (C13.23 to C13.27, FR-VR-32 to FR-VR-38), executable acceptance cases.

Prateek's nine seeded-defect acceptance tests, run against the SIMULATED product of the reference kernel (product_validation.SimProduct),
plus the controls that make the evidence binding and the gates fail closed. In every seeded case the unit and contract tests of the
scenario still PASS (FUN-1 is computed PASS), and the product validation still blocks the gate.

Scope: this tests the CONTRACT (lifecycle, journeys, exploration oracles, binding, gates, routing) on a simulated product. It is not
evidence that ASMH can launch or explore a real product. The same nine tests on a real product are acceptance obligations of phase 1
(S1.18.1 to S1.18.4) and phase 2 (S2.8.1 to S2.8.4); until they pass there, APV is never RUNTIME_VERIFIED.
Ids: APV-nn. polarity NEGATIVE: pass when the defect is caught / the unsafe step refused; POSITIVE: pass when correct input is accepted.
"""
import inspect
from .kernel import Rejected
from .negatives import upto
from .scenario import app_manifest, human, QA
from . import product_validation as PV
from .final_audit_cases import _ready

R = []
def rec(cid, polarity, title, ok, detail=""):
    R.append({"id": "APV-" + cid, "polarity": polarity, "case": title, "pass": bool(ok), "detail": str(detail)[:600]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"


def _release_with(root, faults=(), packaged=()):
    """Scenario up to a release candidate (all unit/contract tests PASS, system verification PASS), with seeded product faults."""
    s = upto(root, "release"); K = s.K; rid = s.rel; subj = K.release_subject(rid)
    K.env.product_faults[subj] = set(faults); K.env.packaged_faults[subj] = set(packaged)
    return s, K, rid, subj


def _seeded(root, cid, title, faults=(), packaged=(), expect=None):
    s, K, rid, subj = _release_with(root, faults, packaged)
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02")
    pv = K.validate_product(subj, "RELEASE_CANDIDATE"); a = K.art[pv]
    fun = next(g for g in K.gates.values() if g["id"] == "FUNCTIONALITY"); apv = next(g for g in K.gates.values() if g["id"] == "FUNCTIONALITY")
    fe = K.gate_item_evidence(fun, rid); ae = K.gate_item_evidence(apv, rid)
    classes = [K.art[t]["record"]["class"] for t in a["record"]["defect_tickets"]]
    ok_l03, why = tryit(lambda: s.release())
    caught = a["status"] != "PASS" and ae["APV-1"] == "FAIL" and fe["FUN-1"] == "PASS" and not ok_l03 and (expect is None or expect in classes)
    rec(cid, "NEGATIVE", title + " (unit/contract tests PASS; product validation FAILS; release refused at the gate)", caught,
        {"session": a["status"], "reasons": a["record"]["reasons"][:3], "defects": classes, "FUN-1": fe["FUN-1"], "APV-1": ae["APV-1"], "release": why})


def seeded(root):
    _seeded(root, "01", "seeded defect 1: the application cannot start", ["NO_START"], expect="START_FAILURE")
    _seeded(root, "02", "seeded defect 2: a frontend control does nothing", ["DEAD_CONTROL:add-expense"], expect="CONTROL_NO_EFFECT")
    _seeded(root, "03", "seeded defect 3: frontend and backend are incompatible", ["FE_BE_MISMATCH:create_expense"], expect="INTERFACE_MISMATCH")
    _seeded(root, "04", "seeded defect 4: data does not persist", ["NO_PERSIST"], expect="NOT_PERSISTED")
    _seeded(root, "05", "seeded defect 5: state is lost after restart", ["LOST_ON_RESTART"], expect="STATE_LOST_ON_RESTART")
    _seeded(root, "06", "seeded defect 6: the application crashes during a user journey", ["CRASH_ON:create_expense"], expect="CRASH")
    _seeded(root, "07", "seeded defect 7: a mock hid an integration failure (the real dependency is unreachable)", ["MOCK_HIDES:db"], expect="DEPENDENCY_UNREACHABLE")
    _seeded(root, "08", "seeded defect 8: the packaged release behaves differently from the development build", packaged=["PACKAGED_DIFFERS"], expect="PACKAGING_DIFFERENCE")
    # 9: a regression appears only after integration: the candidate alone passes, the merged tree does not; merge promotion refused
    s = upto(root, "design"); K = s.K; K.register_runtime_manifest(app_manifest(K)); t, mr = _ready(s, "9" * 40)
    iv = K.verify_integration(mr); tree = K.art[iv]["record"]["tree"]; K.env.product_faults[tree] = {"BROKEN_OP:create_expense"}
    pv = K.validate_product(tree, "MERGE_CANDIDATE"); a = K.art[pv]; classes = [K.art[x]["record"]["class"] for x in a["record"]["defect_tickets"]]
    ok, why = tryit(lambda: K.authorise_merge(mr))
    rec("09", "NEGATIVE", "seeded defect 9: a regression appears only after integration (candidate alone PASS, merged tree FAIL); merge refused",
        a["status"] == "FAIL" and "REGRESSION_AFTER_INTEGRATION" in classes and a["record"]["comparisons"]["candidate_alone"]["verdict"] == "PASS" and not ok, (a["status"], classes, why))
    # positive control for 9: a clean merged tree validates and the merge is authorised
    s = upto(root, "design"); K = s.K; K.register_runtime_manifest(app_manifest(K)); t, mr = _ready(s, "8" * 40)
    iv = K.verify_integration(mr); pv = K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE"); ok, why = tryit(lambda: K.authorise_merge(mr))
    rec("09p", "POSITIVE", "a clean merged tree passes product validation and the merge is authorised", K.art[pv]["status"] == "PASS" and ok, why)
    s = upto(root, "design"); K = s.K; K.register_runtime_manifest(app_manifest(K)); t, mr = _ready(s, "7" * 40); K.verify_integration(mr)
    ok, why = tryit(lambda: K.authorise_merge(mr))
    rec("09n", "NEGATIVE", "once a runtime manifest exists, a merge without product validation of the merge tree is refused", not ok and "FR-VR-37" in str(why), why)


def blind(root):
    """The exploratory agent finds defects that no journey exercises, without being told what is wrong."""
    sig = list(inspect.signature(PV.Explorer.__init__).parameters)
    rec("10", "NEGATIVE", "the exploratory agent's inputs are only act() and the declared surfaces (no defect list, no product internals)", sig == ["self", "act", "surfaces", "budget"], sig)
    s = upto(root, "design"); K = s.K; m = app_manifest(K)
    m = dict(m, journeys=[{"id": "J-list-only", "criteria": [], "mandatory": True, "steps": [{"do": "expect_listed", "op": "list_expenses"}]}])
    found = {}
    for f, want in (("DEAD_CONTROL:add-expense", "CONTROL_NO_EFFECT"), ("FE_BE_MISMATCH:create_expense", "INTERFACE_MISMATCH"), ("NO_PERSIST", "NOT_PERSISTED"),
                    ("LOST_ON_RESTART", "STATE_LOST_ON_RESTART"), ("CRASH_ON:create_expense", "CRASH")):
        # draft.6 fixture edit (K01): the expected-state model is an optional oracle; this stateful sample declares it, so it is passed explicitly
        p = PV.SimProduct(m, {f}); PV.run_lifecycle(p.act, m); ex = PV.Explorer(p.act, {"pages": sorted(m["interfaces"]["pages"]), "api": m["interfaces"]["api"], "state": PV.ShadowModel(m["interfaces"]["api"])}).run()
        found[f] = [x["class"] for x in ex.findings]
        found[f + "?"] = want in found[f] and all(x.get("reproduction") for x in ex.findings)
    pc = PV.SimProduct(m, set()); PV.run_lifecycle(pc.act, m)
    clean = PV.Explorer(pc.act, {"pages": sorted(m["interfaces"]["pages"]), "api": m["interfaces"]["api"], "state": PV.ShadowModel(m["interfaces"]["api"])}).run().findings
    rec("11", "NEGATIVE", "exploration alone (the only journey lists items) finds a dead control, an FE/BE mismatch, missing persistence, state lost on restart and a crash, each with reproduction steps",
        all(v for k, v in found.items() if k.endswith("?")), found)
    rec("11p", "POSITIVE", "exploration of the defect-free product reports no finding (no false alarm)", clean == [], clean)


def binding(root):
    s, K, rid, subj = _release_with(root); K.fire("release", rid, "L01"); K.fire("release", rid, "L02")
    K.validate_product("img:sha256:other", "RELEASE_CANDIDATE")
    apv = next(g for g in K.gates.values() if g["id"] == "FUNCTIONALITY")
    rec("12", "NEGATIVE", "a PASS session for a different artifact does not satisfy APV-1 for this release", K.gate_item_evidence(apv, rid)["APV-1"] == "FAIL")
    K.validate_product(subj, "RELEASE_CANDIDATE"); okb = K.gate_item_evidence(apv, rid)["APV-1"] == "PASS"
    K.env.app_environment = dict(K.env.app_environment, database="postgres-17")
    rec("13", "NEGATIVE", "a changed product environment makes the earlier session stale (APV-1 FAIL until re-validated)", okb and K.gate_item_evidence(apv, rid)["APV-1"] == "FAIL")
    pv = K.validate_product(subj, "RELEASE_CANDIDATE"); b = K.art[pv]["record"]["binding"]
    rec("14", "POSITIVE", "a session binds artifact, environment, configuration, manifest (id, digest, version), requirements digest and session id; product runtime is separate from the coding-agent runtime",
        all(b.get(k) for k in ("artifact", "environment", "configuration", "manifest", "requirements_digest", "session")) and K.art[pv]["record"]["runtime"] == "PRODUCT_SANDBOX"
        and K.art[pv]["record"]["coding_agent_access"] is False, b)
    ok, why = tryit(lambda: K.validate_product(subj, "STAGING"))
    rec("15", "NEGATIVE", "STAGING validation before a CONFIRMED staging deployment of these artifacts is refused", not ok, why)


def manifests_and_closure(root):
    s = upto(root, "design"); K = s.K
    ok, why = tryit(lambda: K.validate_product("tree-x", "INCREMENT"))
    rec("16", "NEGATIVE", "product validation without an application runtime manifest is refused (no evidence, no PASS)", not ok, why)
    m = app_manifest(K); m["journeys"] = m["journeys"][1:]
    ok, why = tryit(lambda: K.register_runtime_manifest(m))
    rec("17", "NEGATIVE", "a manifest that leaves a mandatory criterion without a mandatory journey is refused", not ok and "no mandatory QA-attested verification obligation" in str(why), why)      # draft.6 r2 wording: obligations must be QA-attested; draft.6 fixture edit (K07): obligations, not only journeys
    m = app_manifest(K); m.pop("cleanup")
    ok, why = tryit(lambda: K.register_runtime_manifest(m))
    rec("18", "NEGATIVE", "a manifest without a required section (cleanup) is refused", not ok, why)
    obs = {"phases": {p: "PASS" for p in PV.PHASES}, "journeys": [], "exploration": {"completed": True, "findings": []}}
    v = PV.derive_product_verdict(obs, app_manifest(K))
    rec("19", "NEGATIVE", "missing journey evidence is UNVERIFIABLE (counts as FAIL), never PASS", v["verdict"] == "UNVERIFIABLE", v)
    obs = {"phases": {p: "PASS" for p in PV.PHASES}, "journeys": [{"id": j["id"], "verdict": "PASS"} for j in app_manifest(K)["journeys"]], "exploration": None}
    v = PV.derive_product_verdict(obs, app_manifest(K))
    rec("20", "NEGATIVE", "a session without exploration is not PASS", v["verdict"] != "PASS", v)
    # defect ticket closure: only by a later PASS session of the same stage
    s, K, rid, subj = _release_with(root, ["NO_PERSIST"])
    pv = K.validate_product(subj, "RELEASE_CANDIDATE"); tk = K.art[pv]["record"]["defect_tickets"]
    ok, why = tryit(lambda: K.close_defect_ticket(tk[0]))
    routed = {K.art[x]["record"]["class"]: K.art[x]["record"]["route"] for x in tk}
    rec("21", "NEGATIVE", "a defect ticket cannot be closed by a passing test suite; it needs a later PASS product validation session", not ok and tk, why)
    rec("22", "POSITIVE", "each defect becomes a ticket with a regression test id and a root-cause route", tk and all(K.art[x]["record"]["regression_test"] and K.art[x]["record"]["route"] in
        ("IMPLEMENTATION_REPAIR", "ARCHITECTURE_REDESIGN", "RESEARCH", "REQUIREMENT_CLARIFICATION") for x in tk), routed)
    K.env.product_faults[subj] = set(); K.validate_product(subj, "RELEASE_CANDIDATE")
    # review round 16 fixture edit (RV16-APV-c): the same artifact cannot be fixed, so a later PASS alone does not close; with a QA decision
    # and a reason (here: the fault was environmental, modelled by clearing it) the tickets close and the release proceeds
    ok1 = any(tryit(lambda x=x: K.close_defect_ticket(x))[0] for x in tk)
    ok2 = all(tryit(lambda x=x: K.close_defect_ticket(x, human(K, QA), "fault confirmed environmental (storage mount), not in the artifact"))[0] for x in tk)
    rec("23", "POSITIVE", "same artifact: a later PASS session in which every check re-ran is not enough on its own; with a QA decision and a reason the tickets close and the release proceeds",
        not ok1 and ok2 and s.release() == "DEPLOYED", (ok1, ok2))
    # stale manifest after a requirement change
    s = upto(root, "release"); K = s.K
    rq = next(r for r in K.db["requirement"].values() if r.get("critical")); old = K.active_runtime_manifest()
    rq["version"] = rq["version"] + 1 if isinstance(rq["version"], int) else str(rq["version"]) + ".1"
    rec("24", "NEGATIVE", "a requirement change makes the runtime manifest STALE (no active manifest until it is re-registered)", old is not None and K.active_runtime_manifest() is None)


def run(root):
    del R[:]
    for f in (seeded, blind, binding, manifests_and_closure):
        try: f(root)
        except Exception as e:
            import traceback; rec(f.__name__ + "-harness", "NEGATIVE", "harness error", False, traceback.format_exc()[-500:])
    return list(R)


def results(root): return run(root)


def main(root):
    for r in run(root): print(f"{r['id']:10} {r['polarity']:8} {'pass' if r['pass'] else 'FAIL'}  {r['case'][:150]}\n           -> {r['detail'][:400]}")


if __name__ == "__main__":
    import sys; main(sys.argv[1] if len(sys.argv) > 1 else ".")
