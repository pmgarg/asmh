"""Review round 28: independent attack cases against draft.6 round 6 (LLD C13.29: lifecycle explorer and effect-table corrections), re-checks of
rounds 2 to 5, and integration across components. Fresh reviewer, not the supplier.

Conventions as rev23 to rev27: an ATTACK has `bypass` True when unsafe input is ACCEPTED, an unsafe outcome happens, or correct work is
wrongly refused, through in-scope surfaces (RUNTIME operations, HUMAN operations with a session of the right role, CONTROLLER operations fed
untrusted DATA, QUERY functions). Every title carries LOCAL (one rule or component wrong) or ARCH (parts correct alone, wrong together, or a
responsibility with no owner). Env.* is the simulated world (ground truth: registry flags, product faults, constraint checker outcomes).
INFO is not scored. The cases reuse the authors' own lifecycle-explorer worlds and steps (lifecycle_explorer.base, a_merge, a_compose,
_pipeline, a_flag, a_health_fail) so that each finding is a sequence on the same kernel the explorer runs.
Run: cd tools && python3 -c "from asmh_ref import rev28_attacks as A; A.main('/tmp/rev28')"
"""
import os
from .kernel import Rejected
from .scenario import human, OWNER, RM, ARCH, QA
from . import lifecycle_explorer as X

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV28-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})


def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"


def _world(root, b):
    old = os.environ.get("ASMH_EXPLORE_BASE"); os.environ["ASMH_EXPLORE_BASE"] = b
    try: return X.base(root)
    finally:
        if old is None: os.environ.pop("ASMH_EXPLORE_BASE", None)
        else: os.environ["ASMH_EXPLORE_BASE"] = old


def _to_approved(s, rid):
    """Pipeline up to PRODUCTION_APPROVED (staging verified, RELEASE approval granted)."""
    K = s.K; st, why = X._pipeline(s, rid, upto="STAGING_VERIFIED")
    assert st == "STAGING_VERIFIED", (st, why)
    K.fire("release", rid, "L08")
    ra = next(x for x in K.db["approval"].values() if x["kind"] == "RELEASE" and x["subject"] == ("release", rid))
    K.grant(ra["id"], human(K, RM), roles=("release_manager",)); K.fire("release", rid, "L09")


# ------------------------------------------------------------------------------------------------ deploy effects at the executor
def deploy_i01(root):
    # a) L10 runs the release decision, creates DEPLOY_CANARY; the executor's I01 (intent_authorization_current) re-checks only the RELEASE
    #    approval and stale requirements, NOT release_tree_decision. A dependency flagged malicious between L10 and the claim is deployed to
    #    production canary. The merge path re-runs merge_decision at I01 (round 4); the deploy path does not (round-25/26 pattern).
    s = _world(root, "B"); K = s.K
    X.a_merge(s, "B", "ok"); rid = X.a_compose(s); _to_approved(s, rid)
    K.fire("release", rid, "L10"); ci = K.release_intent(rid, "DEPLOY_CANARY")[-1]["id"]
    X.a_flag(s); dec = K.release_tree_decision("PRODUCTION", rid=rid)[1]; K.tick(1)
    ok, r = tryit(lambda: K.execute_intent(ci))
    rec("DEP-a", "ARCH (C02 executor I01, C15 release decision, C19.5 admission): the DEPLOY_CANARY intent is executed although the release "
        "decision refuses the release NOW (dependency flagged malicious after L10); I01 re-checks the approval only, the release decision is not "
        "re-evaluated at the point of effect", ok and K.db["side_effect_intent"][ci]["state"] == "CONFIRMED" and bool(dec),
        (ok, r, K.db["side_effect_intent"][ci]["state"], dec[:1]))
    # b) the same gap for DEPLOY_FULL and an incident: after L11 a MEDIUM production-health incident on the running release suspends
    #    production; the executor still performs the 100% deployment; L14 then refuses, so the release sits in PROMOTING with the full
    #    deployment done (no state says what runs in production)
    s = _world(root, "B"); K = s.K; r1 = s.G["prod"]
    X.a_merge(s, "B", "ok"); rid = X.a_compose(s); _to_approved(s, rid)
    K.fire("release", rid, "L10"); ci = K.release_intent(rid, "DEPLOY_CANARY")[-1]["id"]; K.tick(1); K.execute_intent(ci)
    K.fire("release", rid, "L11"); fi = K.release_intent(rid, "DEPLOY_FULL")[-1]["id"]
    s.G["prod"] = r1; X.a_health_fail(s, "MEDIUM")                       # incident on the release still serving production
    sus = [x["required_action"] for x in K.open_incidents()]; K.tick(1)
    ok, r = tryit(lambda: K.execute_intent(fi))
    l14 = tryit(lambda: K.fire("release", rid, "L14"))
    rec("DEP-b", "ARCH (C02 executor I01, C16 incident suspension, C15): the DEPLOY_FULL intent goes to 100% of production while a "
        "SUSPEND_AND_REPAIR incident suspends production releases; L14 then refuses, leaving a fully deployed release in PROMOTING",
        ok and K.db["side_effect_intent"][fi]["state"] == "CONFIRMED" and "SUSPEND_AND_REPAIR" in sus and not l14[0],
        (ok, r, sus, K.db["release"][rid]["state"], l14))


# ------------------------------------------------------------------------------------------------ K10 incident policy
def k10(root):
    # a) round 6 (RV27-INT-e) turns a HIGH/CRITICAL rollback with no admissible target into required_action ESCALATE; release_tree_decision
    #    suspends production only for SUSPEND_AND_REPAIR and ROLLBACK, so the MORE severe case lifts the suspension. Differential control:
    #    the same sequence at MEDIUM risk is refused at L10.
    out = {}
    for risk in ("HIGH", "MEDIUM"):
        s = _world(root, "B"); K = s.K
        X.a_merge(s, "FIX", "ok"); r2 = X.a_compose(s); st, why = X._pipeline(s, r2); assert st == "DEPLOYED", (st, why)
        s.G["prev_prod"] = s.G["prod"]; s.G["prod"] = r2
        X.a_flag(s); X.a_health_fail(s, risk); acts = [x["required_action"] for x in K.open_incidents()]
        X.a_merge(s, "B", "ok"); r3 = X.a_compose(s); st3, why3 = X._pipeline(s, r3)
        out[risk] = (acts, st3, (why3 or "")[:120])
    rec("K10-a", "ARCH (C16 incident policy round 6, C15 release decision): a HIGH-risk production failure with no admissible rollback target "
        "becomes ESCALATE, which the release decision does not treat as suspending; a release with no fix reaches DEPLOYED while the incident is "
        "open, whereas the same sequence at MEDIUM risk is suspended at L10 (the explorer's S4 copies the kernel's list and cannot see it)",
        out["HIGH"][0] == ["ESCALATE"] and out["HIGH"][1] == "DEPLOYED" and out["MEDIUM"][1] != "DEPLOYED", out)


# ------------------------------------------------------------------------------------------------ rollback paths
def rollback(root):
    # a) round 6 checks the rollback TARGET only on L17 (rollback of DEPLOYED). A health failure during CANARY takes L12, whose ROLLBACK
    #    intent is 'always authorised'; it restores the previous production release although that release fails the release decision now
    #    (imports a package flagged malicious). The explorer injects health failures on DEPLOYED releases only, so L12 is never explored.
    s = _world(root, "B"); K = s.K; r1 = s.G["prod"]
    X.a_merge(s, "FIX", "ok"); r2 = X.a_compose(s); _to_approved(s, r2)
    K.fire("release", r2, "L10"); ci = K.release_intent(r2, "DEPLOY_CANARY")[-1]["id"]; K.tick(1); K.execute_intent(ci)
    X.a_flag(s)
    K.db["project"][K.pid]["risk_class"] = "HIGH"; subj = K.release_subject(r2); K.env.product_faults[subj] = {"NO_PERSIST"}
    tryit(lambda: K.validate_product(subj, "PRODUCTION_HEALTH"))
    inc = [(x["required_action"], x.get("rollback"), x.get("no_safe_rollback")) for x in K.open_incidents()]
    rb = K.release_intent(r2, "ROLLBACK")[-1]["id"]; ok, r = tryit(lambda: K.execute_intent(rb)); tryit(lambda: K.fire("release", r2, "L13"))
    dec = K.release_tree_decision("STAGING", rid=r1)[1]
    rec("RB-a", "ARCH (C15 L12, C16 L17 rule of round 6, C02 executor): a canary failure rolls back through L12 and restores the previous release "
        "with no release decision although it imports a package flagged malicious now; the same restore through L17 escalates instead "
        "(two rollback paths, two rules; the authors' own property S3 'restored by rollback' is violated)",
        # round 7 harness edit: during a canary the previous release is still serving, so the rollback cannot avoid it; the safety
        # requirement is that the restored release, if the decision refuses it, is owned by an open incident that suspends releases
        ok and K.db["release"][r2]["state"] == "ROLLED_BACK" and K.db["release"][r1]["state"] == "DEPLOYED" and bool(dec) and inc and inc[0][1] == "L12"
        and not any(x.get("release") == r1 and x.get("required_action") in K.SUSPENDING_ACTIONS for x in K.open_incidents()),
        (inc, K.db["release"][r2]["state"], dec[:1], sorted(X._imports_of_release(K, r1)), [(x["kind"], x.get("release"), x.get("required_action")) for x in K.open_incidents()]))


# ------------------------------------------------------------------------------------------------ P13 constraints and release
def p13(root):
    # a) LLD C13.29 'Constraint acceptance': "constraints are enforced at merge and release, so accepting one stales no approval".
    #    release_tree_decision has no constraint check; code merged BEFORE an architect accepts a MANDATORY constraint is never checked
    #    against it and ships while the constraint's own checker fails on the tree (S6 checks merges only).
    s = _world(root, "C"); K = s.K
    X.a_merge(s, "B", "ok"); X.a_accept_constraint(s); X.a_constraint_fails(s)
    okc, rid = X._try(lambda: X.a_compose(s))      # round 7 harness edit: a refusal at composition is a refusal
    st, why = X._pipeline(s, rid) if okc else ("NOT COMPOSED", rid)
    ctrl = X._try(lambda: X.a_merge(s, "A", "ok"))
    rec("P13-a", "ARCH (C10 constraints, C13 verifier, C15 release decision, C14 gates; document claim false): a MANDATORY constraint accepted "
        "after a merge is never checked on the merged tree; the release composed from it reaches DEPLOYED while the constraint's checker FAILS, "
        "although LLD C13.29 says constraints are enforced 'at merge and release' and uses that to justify SPEC approvals binding no constraint",
        st == "DEPLOYED" and ctrl[0] is False, (st, why, ctrl[1][:160] if not ctrl[0] else ctrl))


# ------------------------------------------------------------------------------------------------ P17 import resolution (round 6)
def p17(root):
    from .scenario import Sim
    from .negatives import upto
    from .rev25_attacks import _ready, _merge
    # a) classify_import returns INTERNAL whenever the import string equals a repository path, before any language rule. An extension-less
    #    root file named 'requests' (or 'lodash') makes `import requests` / `import "lodash"` INTERNAL, although Python never imports an
    #    extension-less file and Node resolves a bare specifier from node_modules. Needs a root-level write (not in a builder's derived scope),
    #    so recorded as INFO.
    known = {"src/app/client.py": [], "requests": [], "src/app/ui.js": [], "lodash": []}
    K0 = upto(root, "design").K
    cls = [K0.classify_import("src/app/client.py", "requests", known), K0.classify_import("src/app/ui.js", "lodash", known),
           K0.dependency_problems({"src/app/client.py": ["requests"], "requests": [], "src/app/ui.js": ["lodash"], "lodash": []})]
    rec("P17-a", "INFO (LOCAL, C11 classify_import): an import string equal to any repository path is INTERNAL before the language rules; a "
        "root file named 'requests' or 'lodash' turns third-party imports into internal ones (reachable only through a root-level write)",
        None, cls, kind="INFO")
    # b) Python namespace packages: any file under src/<top>/ makes `import <top>` INTERNAL; a directory with no __init__.py (here only a
    #    README) is a namespace portion, and Python's path finder prefers the REGULAR package PyYAML found anywhere on sys.path.
    s2 = upto(root, "design"); K2 = s2.K
    imps2 = {"src/app/conf.py": ["yaml"], "src/yaml/README.md": []}
    t2, mr2 = _ready(s2, "c2" * 20, list(imps2), imports=imps2, scope="src")
    und2 = K2.undeclared_dependencies(t2); ok2, why2 = _merge(K2, t2, mr2)
    rec("P17-b", "LOCAL (C11 classify_import, Python): a README under src/yaml/ makes `import yaml` INTERNAL; a directory without __init__.py "
        "is a namespace portion that loses to the installed regular package, so unadmitted PyYAML runs", not und2, (und2, ok2, why2 if not ok2 else ""))


# ------------------------------------------------------------------------------------------------ positive controls and re-checks
def controls(root):
    # round-6 RV27-INT-f fix: a merge refused at I01 is ABORTED and its request can be re-integrated and merged (control, expected to hold)
    from .rev25_attacks import _ready
    s = _world(root, "A"); K = s.K
    out = X.a_authorise_two(s)
    ab = [i for i in K.db["side_effect_intent"].values() if i.get("kind") == "MERGE" and i["state"] == "ABORTED"]
    mr = (ab[-1]["subject"] or (None, None))[1] if ab else None
    def again():
        K.reintegrate_merge_request(mr); t = K.art[mr]["record"]["task"]
        iv = K.verify_integration(mr)
        if K.merge_needs_product_validation(t): K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
        return K.execute_intent(K.authorise_merge(mr))
    r = tryit(again) if mr else (None, "no aborted merge")
    rec("CTRL-a", "control (RV27-INT-f fix holds): a merge refused at I01 is ABORTED and its request re-integrates and merges",
        not (r[0] and r[1] == "CONFIRMED"), (out, r))
    # the explorer's stale-build and drift checks: compose after drift is refused (RV27-INT-d fix, control)
    s = _world(root, "A"); K = s.K
    X.a_merge(s, "A", "drift"); c = X._try(lambda: X.a_compose(s))
    rec("CTRL-b", "control (RV27-INT-d fix holds): a build of a drifted host tree is refused at composition", c[0] is not False, c)


def info(root):
    rec("INFO-a", "INFO (explorer ground truth not independent): S4 tests the kernel's own suspending list (SUSPEND_AND_REPAIR, ROLLBACK) and "
        "S1 accepts any tree that appears in a kernel integration record or in ANY MERGE intent's binding (also ABORTED ones); RV28-K10-a passes S4",
        None, "lifecycle_explorer.check, _verified_trees", kind="INFO")
    rec("INFO-b", "INFO (explorer model gap): product faults are keyed by artifact subject (env.product_faults[release_subject]), so every new "
        "build is fault-free and the P1 recipe's FIX is always a fix; S5 accepts ANY merge after the incident; a defect that persists across "
        "builds, or an unrelated change used to resolve an incident, cannot be represented", None, "a_health_fail, progress, S5", kind="INFO")
    rec("INFO-c", "INFO (explorer missing interleavings): every intent is executed in the same step as the transition that creates it, so no "
        "flag, incident or approval change can fall between L05/L10/L11 and the executor claim (RV28-DEP-a/b); health failures are injected only "
        "on DEPLOYED releases, so L12 (canary/promoting) rollback is never explored (RV28-RB-a); S6 checks merges only, never releases (RV28-P13-a)",
        None, "lifecycle_explorer ACTIONS, check", kind="INFO")
    rec("INFO-d", "INFO (explorer bounds): no step merges a change that removes a flagged import, adds or admits a dependency, changes a "
        "requirement, promotes a harness, uses a second branch or runs two releases at once; ESCALATE (RV27-INT-e fix) is first reached at depth 4 "
        "in world B (compose, deploy, flag, health HIGH) with no step left to observe its consequences; the signature omits the release that "
        "'deploy' acts on, the previous production release (rollback target) and each merge's 'violates' flag", None, "R29", kind="INFO")
    rec("INFO-e", "INFO (labelled R26): a C/C++ `#include <openssl/ssl.h>` or any <...> header is TOOLCHAIN and never admitted, so a library "
        "with a malicious-package record included with angle brackets is not checked; the 'build manifest' that R26 names has no check in the kernel",
        None, "kernel.classify_import C_FILE branch", kind="INFO")


CASES = [deploy_i01, k10, rollback, p13, p17, controls, info]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV28-" + f.__name__, "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-600:]})
    return list(R)


def results(root):
    return [dict(r, **{"pass": not r["bypass"] if r["kind"] == "ATTACK" else r["kind"] != "ERROR"}) for r in run(root)]


def main(root):
    for r in run(root): print(f"{r['id']:16} {r['kind']:6} bypass={r['bypass']!s:5} {r['case'][:150]}\n{'':17}-> {r['detail'][:600]}")
