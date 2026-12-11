"""Review round 29: independent attack cases against draft.6 round 7 (LLD C13.30: release decision at the executor, deployed releases
re-decided by operations, ESCALATE suspends, constraints on the release tree, interleaving explorer). Fresh reviewer, not the supplier.

Conventions as rev23 to rev28: an ATTACK has `bypass` True when unsafe input is ACCEPTED, an unsafe outcome happens, or correct work is
wrongly refused, through in-scope surfaces (RUNTIME operations, HUMAN operations with a session of the right role, CONTROLLER operations fed
untrusted DATA, QUERY functions). Every title carries LOCAL (one rule or component wrong) or ARCH (parts correct alone, wrong together, or a
responsibility with no owner). Env.* is the simulated world (ground truth). INFO is not scored. The cases reuse the authors' lifecycle-explorer
worlds and steps so that each finding is a sequence on the same kernel the explorer runs.
Run: cd tools && python3 -c "from asmh_ref import rev29_attacks as A; A.main('/tmp/rev29')"
"""
import os, hashlib
from .kernel import Rejected
from .scenario import Sim, human, OWNER, RM, ARCH, QA, REG_FACTS, app_manifest
from . import lifecycle_explorer as X

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    if kind == "INFO" and detail == "": detail = f"checked in the explorer source: {bool(bypass)}"
    R.append({"id": "RV29-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})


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


class _ManSim(Sim):
    """Main lifecycle in which the DESIGN agent also proposes a MANDATORY constraint of check kind MANUAL (constraint.add, an in-scope RUNTIME
    call); a human architect accepts it later, scoped to one task (accept_constraint applies_to, round 4)."""
    def design(self, *a, **kw):
        K = self.K; orig = K.submit; self.cons = []
        def sub(task, kind, body, token=None, **kw_):
            if kind == "design_compilation.submit" and not self.cons:
                self.cons.append(orig(task, "constraint.add", self.body("constraint.add", {"statement": "export file never contains raw card numbers",
                                                                                          "priority": "MANDATORY", "check_kind": "MANUAL", "evidence_type": "DIFF"}), token=token))
            return orig(task, kind, body, token=token, **kw_)
        K.submit = sub
        try: return super().design(*a, **kw)
        finally: del K.submit


def _man_world(root):
    """As lifecycle_explorer.base world A, with the MANUAL constraint proposal."""
    s = _ManSim(root); s.intake(); s.requirements(); s.research(); s.design(); s.implementation(); s.traceability(); s.capabilities()
    K = s.K
    if K.active_runtime_manifest() is None: K.register_runtime_manifest(app_manifest(K))
    s.G = {"cons": list(s.cons), "accepted": False, "cfail": False, "n": 0, "builds": {}, "prod": None, "merges": {}, "log": [], "flagged": set(), "deployed_seen": set(), "composed": {}}
    return s


def _to_approved(s, rid):
    K = s.K; st, why = X._pipeline(s, rid, upto="STAGING_VERIFIED")
    assert st == "STAGING_VERIFIED", (st, why)
    K.fire("release", rid, "L08")
    ra = next(x for x in K.db["approval"].values() if x["kind"] == "RELEASE" and x["subject"] == ("release", rid))
    K.grant(ra["id"], human(K, RM), roles=("release_manager",)); K.fire("release", rid, "L09")


def _merge_files(s, files, before_authorise=None):
    """Explorer merge path for arbitrary files; before_authorise(K, t, mr) runs after integration verification."""
    K = s.K; s.G["n"] += 1; cand = hashlib.sha1(f"rv29-{s.G['n']}".encode()).hexdigest()
    t, mr, cand = X._new_candidate(s, files)
    if before_authorise: before_authorise(K, t, mr, "pre")
    iv = K.verify_integration(mr)
    if K.merge_needs_product_validation(t): K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
    if before_authorise: before_authorise(K, t, mr, "post")
    iid = K.authorise_merge(mr); r = K.execute_intent(iid)
    s.G["merges"][iid] = {"name": "custom", "mode": "ok", "cand": cand, "at": K.clock, "violates": False}
    return t, mr, iid, r


# ------------------------------------------------------------------------------------------------ P13 constraint at release (round 7)
def p13(root):
    # a) round 7 checks every ACCEPTED mandatory constraint that applies to a task merged into the release on the release tree; MANUAL and
    #    LLM_JUDGE kinds need a QA result recorded for the tree of the LATEST merge in scope. A MANUAL constraint the architect scoped to task T1
    #    (round 4 applies_to) is satisfied at T1's merge (QA PASS on T1's merge tree). An unrelated task T2 then merges. The release decision
    #    now asks for a QA result on T2's merge tree, but record_constraint_check refuses it (the constraint does not apply to T2) and T1's merge
    #    request has no current integration any more. Correct, fully checked work can never be released.
    s = _man_world(root); K = s.K; cid = s.G["cons"][0]
    def hook(K, t, mr, when):
        if when == "pre": K.accept_constraint(cid, human(K, ARCH), applies_to=[t])
        else: K.record_constraint_check(cid, mr, "PASS", human(K, QA))
    t1, mr1, i1, r1 = _merge_files(s, {"src/app/export.py": []}, hook)
    ok0, rid0 = tryit(lambda: X.a_compose(s))          # control: with T1 alone the release composes
    t2, mr2, i2, r2 = _merge_files(s, {"src/app/report.py": []})
    ok, why = tryit(lambda: X.a_compose(s))
    qa2 = tryit(lambda: K.record_constraint_check(cid, mr2, "PASS", human(K, QA)))
    qa1 = tryit(lambda: K.record_constraint_check(cid, mr1, "PASS", human(K, QA)))
    re1 = tryit(lambda: K.reintegrate_merge_request(mr1))
    rec("P13-a", "ARCH FALSE-REJECT (C10 constraint scoping, C13 QA constraint evidence, C15 release decision round 7): a MANUAL constraint "
        "scoped to task T1 and satisfied at T1's merge blocks every later release once an unrelated task T2 merges: the release decision wants a "
        "QA result on the latest merge's tree, QA cannot record one for T2 (does not apply) or T1 (no current integration), nothing re-integrates T1",
        (r1, r2) == ("CONFIRMED", "CONFIRMED") and ok0 and ok is False and not qa2[0] and not qa1[0] and not re1[0],
        dict(control_compose=ok0, compose=why, qa_on_T2=qa2, qa_on_T1=qa1, reintegrate_T1=re1))
    # b) the same constraint, unscoped, accepted by the architect AFTER a change merged (the RV28-P13-a situation, now with a MANUAL check):
    #    the release decision wants a QA result on the merged tree, and no operation lets QA record one for a merged tree (record_constraint_check
    #    needs a CURRENT integration of a pending merge request). Correct work is refused until some unrelated new change merges. The explorer's
    #    progress recipe always merges a new change first, so it cannot see a dead end that needs none.
    s = _man_world(root); K = s.K; cid = s.G["cons"][0]
    t1, mr1, i1, r1 = _merge_files(s, {"src/app/export.py": []})
    K.accept_constraint(cid, human(K, ARCH))
    ok, why = tryit(lambda: X.a_compose(s))
    qa = tryit(lambda: K.record_constraint_check(cid, mr1, "PASS", human(K, QA)))
    # round 8 harness edit: QA records the result for the merged tree with record_merged_constraint_check; the case is a bypass only if
    # composition is still refused after that (no producer)
    if hasattr(K, "record_merged_constraint_check"):
        qa = tryit(lambda: K.record_merged_constraint_check(cid, i1, "PASS", human(K, QA)))
        if qa[0]: ok, why = tryit(lambda: X.a_compose(s)); qa = (False, "QA recorded; composition " + ("succeeded" if ok else "still refused: " + str(why)[:120])) if ok else (False, str(why))
    rec("P13-b", "ARCH FALSE-REJECT (C10, C13 QA evidence, C15 release decision round 7): a MANUAL or LLM_JUDGE constraint accepted after a merge "
        "can never be satisfied for the merged tree: the release decision demands a QA result for that tree and QA has no operation to record "
        "one; only an unrelated new merge unblocks the release",
        r1 == "CONFIRMED" and ok is False and "UNKNOWN" in str(why) and not qa[0], dict(compose=why, qa=qa))


# ------------------------------------------------------------------------------------------------ operations: who re-decides running releases
def _flag_silently(s):
    """The registry marks fastfmt malicious (world change). Unlike the explorer's a_flag step, nobody calls review_deployed_releases by hand."""
    K = s.K; K.env.registry[("fastfmt", "2.0.0")] = dict(K.env.registry[("fastfmt", "2.0.0")], malicious_history=True); s.G["flagged"].add("fastfmt")


def _unowned_flagged(s):
    K = s.K
    return [rid for rid, r in K.db["release"].items() if r["state"] == "DEPLOYED" and X._imports_of_release(K, rid) & s.G["flagged"]
            and not any(x.get("release") == rid for x in K.open_incidents())]


def ops(root):
    # a) LLD C13.30 and R28: "review_deployed_releases re-runs the decision for every DEPLOYED release ... when the registry changes". No kernel
    #    path calls it on a registry change (only after a ROLLBACK the executor confirms); the explorer's own 'flag dependency' step calls the
    #    controller method by hand, so its property S7 is satisfied by the test harness, not by the design. With the registry change alone, the
    #    release importing the flagged package runs on with no incident, while the same kernel already refuses NEW releases for that reason.
    s = _world(root, "B"); K = s.K; r1 = s.G["prod"]
    _flag_silently(s); K.tick(100)
    X.a_merge(s, "B", "ok"); ok, why = tryit(lambda: X.a_compose(s))
    rec("OPS-a", "ARCH (C19.5 registry/admission, C16 operations, C15 release decision): a registry change has no consumer in the design's kernel; "
        "the release running in production that imports a package now flagged malicious gets no incident, suspension or repair item, while the "
        "release decision refuses new releases for the same reason. Only the explorer's own step calls review_deployed_releases",
        _unowned_flagged(s) == [r1] and ok is False, dict(unowned=_unowned_flagged(s), new_release=why))
    # b) the same gap for a constraint accepted after deployment (round 7: accepted mandatory constraints are part of the release decision):
    #    a MANDATORY RULE constraint whose checker FAILS on the running release tree is accepted; nothing re-decides the running release
    s = _world(root, "C"); K = s.K
    rid = X.a_compose(s); st, why = X._pipeline(s, rid); assert st == "DEPLOYED", (st, why)
    X.a_constraint_fails(s); X.a_accept_constraint(s)
    dec = K.release_tree_decision("STAGING", rid=rid)[1]
    rec("OPS-b", "ARCH (C10 constraint acceptance, C16 operations, C15): an ACCEPTED mandatory constraint that the running release fails is never "
        "checked against it: accept_constraint triggers no review of DEPLOYED releases, although the release decision refuses that release now",
        K.db["release"][rid]["state"] == "DEPLOYED" and bool(dec) and not any(x.get("release") == rid for x in K.open_incidents()),
        dict(decision=dec[:1], incidents=[(x["kind"], x.get("release")) for x in K.open_incidents()]))
    # c) round 7 re-decides running releases after a ROLLBACK that the EXECUTOR confirms (execute_intent). A rollback whose executor crashes after
    #    the effect is confirmed by the RECONCILER (I04), which does not call review_deployed_releases: the rule is at one checkpoint only.
    #    Differential: the same sequence with the executor confirming opens a DEPLOYED_RELEASE_REFUSED incident on the restored release.
    out = {}
    for crash in (False, True):
        s = _world(root, "B"); K = s.K; r1 = s.G["prod"]
        X.a_merge(s, "FIX", "ok"); r2 = X.a_compose(s); _to_approved(s, r2)
        K.fire("release", r2, "L10"); ci = K.release_intent(r2, "DEPLOY_CANARY")[-1]["id"]; K.tick(1); K.execute_intent(ci)
        _flag_silently(s)
        s.rel = r2; X.a_health_fail(s, "HIGH", canary=True)
        rb = K.release_intent(r2, "ROLLBACK")[-1]["id"]; K.tick(1)
        K.env.crash_after_effect = crash
        try: st = K.execute_intent(rb)
        finally: K.env.crash_after_effect = False
        if st == "UNKNOWN": K.tick(700); K.reconcile(rb)
        l13 = tryit(lambda: K.fire("release", r2, "L13"))
        out[crash] = dict(intent=K.db["side_effect_intent"][rb]["state"], l13=l13[0], r2=K.db["release"][r2]["state"], unowned=_unowned_flagged(s))
    rec("DEP-c", "LOCAL (C02 reconciler vs executor, C16 operations): a ROLLBACK confirmed by the reconciler after an executor crash skips the "
        "round-7 review of what the rollback left running; the restored release importing a flagged package runs with no incident, whereas the "
        "executor-confirmed rollback opens one",
        out[True]["intent"] == "CONFIRMED" and out[True]["unowned"] and not out[False]["unowned"], out)


# ------------------------------------------------------------------------------------------------ incident resolution vs suspension
def incident(root):
    # a) the incident suspends every production release except its own; the repair release can therefore never reach production while the
    #    incident is open, so resolve_incident must (and does) accept a repair release that only passed STAGING. Resolution lifts suspension and
    #    ownership while the refused release still serves production; if the repair release is then abandoned or refused later, the flagged
    #    release runs with no incident (the explorer's S5 'flag incident resolved while a flagged package still runs' at depth 5).
    s = _world(root, "B"); K = s.K; r1 = s.G["prod"]
    X.a_flag(s)                                             # with the explorer's own review: incident DEPLOYED_RELEASE_REFUSED on r1
    inc0 = [(x["kind"], x.get("required_action")) for x in K.open_incidents()]
    X.a_merge(s, "FIX", "ok"); r3 = X.a_compose(s); st, why = X._pipeline(s, r3, upto="STAGING_VERIFIED")
    l10 = None
    if st == "STAGING_VERIFIED":
        K.fire("release", r3, "L08")
        ra = next(x for x in K.db["approval"].values() if x["kind"] == "RELEASE" and x["subject"] == ("release", r3))
        K.grant(ra["id"], human(K, RM), roles=("release_manager",)); K.fire("release", r3, "L09")
        l10 = tryit(lambda: K.fire("release", r3, "L10"))     # suspended by the open incident: the fix cannot ship
    res = [tryit(lambda x=x: K.resolve_incident(x["id"], human(K, OWNER))) for x in K.open_incidents()]
    ab = tryit(lambda: K.fire("release", r3, "L16", session=human(K, RM))) if K.db["release"][r3]["state"] != "CANARY" else (None, "deployed")
    rec("INC-a", "ARCH (C16 incident suspension, C16 incident resolution, C15 release decision): suspension blocks the repair release too, so an "
        "incident must be resolved before its fix is in production; resolve_incident accepts a merely staged fix, and once the fix is abandoned "
        "the release importing a flagged package runs with no open incident (nothing re-opens it)",
        bool(inc0) and l10 is not None and l10[0] is False and all(r[0] for r in res) and r1 in _unowned_flagged(s),
        dict(incidents=inc0, l10=l10, resolve=res, abandon=ab, unowned=_unowned_flagged(s)))


# ------------------------------------------------------------------------------------------------ DEPLOYED is not 'serving'
def serving(root):
    # a) The release machine has no state for a release replaced in production (no SUPERSEDED): every release ever promoted stays DEPLOYED.
    #    review_deployed_releases treats every DEPLOYED release as running. World D: r1 (imports fastfmt) was replaced by r2 (FIX). The package
    #    is flagged; operations opens a SUSPEND_AND_REPAIR incident on r1, which serves nothing, and a correct, clean release r3 is refused at
    #    L10. After the honest recovery (staged fix, resolution, deploy) the next rollback anywhere re-opens the incident on r1 again.
    s = _world(root, "D"); K = s.K; r1, r2 = s.G["prev_prod"], s.G["prod"]
    X.a_flag(s)
    inc = [(x["kind"], x.get("release") == r1, x.get("required_action")) for x in K.open_incidents()]
    X.a_merge(s, "B", "ok"); r3 = X.a_compose(s); st, why = X._pipeline(s, r3)
    clean = not (X._imports_of_release(K, r3) & s.G["flagged"])
    rec("SRV-a", "ARCH FALSE-REJECT (K2 release machine, C16 review_deployed_releases, C15 suspension): no state records that a DEPLOYED release "
        "was replaced; operations re-decides a release that no longer serves, opens a suspending incident for it, and a clean release is refused "
        "at L10 (the explorer encodes the same belief: S7 reads the kernel's DEPLOYED state, not its own record of what serves)",
        clean and st == "PRODUCTION_APPROVED" and any(i[1] for i in inc), dict(incidents=inc, r3=(st, (why or "")[:200]), serving=r2))


# ------------------------------------------------------------------------------------------------ P17 import resolution (round 7 local fixes)
def p17(root):
    # a) the edit guard (aci.language, round 3/4) treats notebooks and extension-less scripts with a Python shebang as Python; the import resolver
    #    (classify_import, used by merge admission AND by every release decision) classifies them UNMODELLED, which never blocks. A candidate
    #    whose notebook and CLI script import a package nobody requested or admitted merges and is composed into a release.
    out = {}
    for f in ("src/app/analysis.ipynb", "src/app/report_cli"):
        s = _world(root, "A"); K = s.K
        from . import aci
        lang = aci.language(f, "#!/usr/bin/env python3\nimport evilpkg\n") if not f.endswith(".ipynb") else ".ipynb"
        ok, r = tryit(lambda: _merge_files(s, {f: ["evilpkg"]}))
        comp = tryit(lambda: X.a_compose(s)) if ok else (None, "")
        out[f] = dict(aci_language=lang, merge=(ok, str(r[3] if ok else r)[:120]), compose=comp[0], problems=K.dependency_problems({f: ["evilpkg"]}))
    rec("P17-a", "LOCAL (C11 import resolver; disagrees with the C08 edit guard's language decision): a Jupyter notebook or an extension-less "
        "Python script importing an unrequested, unadmitted package is UNMODELLED, so it merges and ships; the edit guard already knows both "
        "are Python, and R26's 'languages other than Python ... are UNMODELLED' does not cover Python files",
        all(v["merge"][0] and v["compose"] and not v["problems"] for v in out.values()), out)


# ------------------------------------------------------------------------------------------------ release order
def release_order(root):
    # a) the release decision has no notion of order: an OLDER release that was approved before a production incident stays deployable after the
    #    newer repair release. World B: r2 (merge B, still containing the defective fmt.py of r1) is approved for production; a MEDIUM health
    #    failure on r1 opens SUSPEND_AND_REPAIR; FIX merges, r3 is staged, the incident is resolved, r3 is deployed. Then r2 goes through L10, L11
    #    and L14: the very file version that failed in production is back, with no incident, and the RELEASE approval granted before the
    #    incident is still current. The explorer cannot find this: 'deploy' only drives the latest composed release.
    s = _world(root, "B"); K = s.K; r1 = s.G["prod"]
    X.a_merge(s, "B", "ok"); r2 = X.a_compose(s); _to_approved(s, r2)
    X.a_health_fail(s, "MEDIUM")
    X.a_merge(s, "FIX", "ok"); r3 = X.a_compose(s); X._pipeline(s, r3, upto="STAGING_VERIFIED")
    res = [tryit(lambda x=x: K.resolve_incident(x["id"], human(K, OWNER))) for x in K.open_incidents()]
    st3, _ = X._pipeline(s, r3); st2, why2 = X._pipeline(s, r2)
    v = lambda r: {c["id"]: c["version"] for c in K.db["release"][r]["manifest"]["contents"] if c["type"] == "CODE_FILE"}.get("src/app/fmt.py")
    rec("REL-a", "ARCH (C15 release decision, C16 incident, C06 approvals): after the repair release r3 is deployed, an older release approved "
        "before the incident deploys over it and puts back the exact file version that failed in production; no rule orders releases or "
        "invalidates approvals and releases that contain code an incident found defective",
        st3 == "DEPLOYED" and st2 == "DEPLOYED" and v(r2) == v(r1) and v(r3) != v(r1) and not K.open_incidents(),
        dict(resolve=res, r3=st3, r2=(st2, why2), fmt_versions=(v(r1)[:8], v(r2)[:8], str(v(r3))[:8])))


def p17_version(root):
    # b) admission is recorded per import module (admitted_dependencies[pypi:fastfmt]) and holds ONE version; any builder task's dependency.add
    #    (RUNTIME, untrusted) overwrites it. After 2.0.0 is flagged malicious, an agent adds the clean 2.0.1; the release decision now judges the
    #    release that was BUILT with 2.0.0 by the 2.0.1 record, so a HIGH-risk failure rolls production back (L17) to the 2.0.0 release instead
    #    of escalating, and nothing refuses or owns it. (R26 names the missing lockfile binding, not this overwrite by another task.)
    s = _world(root, "D"); K = s.K; r1, r2 = s.G["prev_prod"], s.G["prod"]
    X.a_flag(s); inc_flag = [x["id"] for x in K.open_incidents()]
    before = K.release_tree_decision("STAGING", rid=r1)[1]
    r1q = K.db["requirement"][s.r1]        # a builder task as the explorer creates them (REPAIR kind in OPERATIONS)
    td = K.create("task", kind="REPAIR", role="builder", project=K.pid, deps=[], objective="x", basis={"kind": "APPROVED_REQUIREMENTS", "requirement_refs": [s.r1]},
                  criteria=r1q["criteria"], created_by="tsk_planner", attempts=0, write_scope=["src/app"], budget=1.0)["id"]
    tok = K.run_task(td); h = "sha256:" + "8" * 64
    K.env.registry[("fastfmt", "2.0.1")] = dict(REG_FACTS, integrity=h)
    add = tryit(lambda: K.submit(td, "dependency.add", s.body("dependency.add", {"ecosystem": "pypi", "name": "fastfmt", "version": "2.0.1", "integrity_hash": h, "reason": "upgrade"}), token=tok))
    after = K.release_tree_decision("STAGING", rid=r1)[1]
    s.G["prod"] = r2; X.a_health_fail(s, "HIGH")
    inc = [(x["kind"], x.get("required_action"), x.get("rollback"), x.get("restores") == r1) for x in K.open_incidents()]
    rec("P17-b", "ARCH (C19.5 admission record, C15 release decision, C16 rollback target): a builder's dependency.add of a clean version "
        "overwrites the single admission record of the module, so a release built with the flagged version passes the release decision again "
        "and becomes the L17 rollback target; production is rolled back onto the flagged package",
        add[0] and bool(before) and not after and any(x[2] == "L17" and x[3] for x in inc), dict(before=before[:1], add=add, after=after, incidents=inc))


# ------------------------------------------------------------------------------------------------ the explorer itself (INFO)
def explorer(root):
    import inspect
    src_flag = inspect.getsource(X.a_flag); src_chk = inspect.getsource(X.check); src_sig = inspect.getsource(X.signature)
    src_prog = inspect.getsource(X.progress); src_comp = inspect.getsource(X.a_compose); names = [n for n, _ in X.ACTIONS]
    rec("EXP-a", "INFO (explorer ground truth not independent): the 'flag dependency' step itself calls the kernel controller "
        "review_deployed_releases, and S7 decides 'running in production' from the kernel's DEPLOYED state, not from the explorer's own record "
        "s.G['prod']; so S7 cannot find OPS-a (no consumer of a registry change) and agrees with the kernel on SRV-a",
        "review_deployed_releases" in src_flag and 'r["state"] == "DEPLOYED"' in src_chk, kind="INFO")
    rec("EXP-b", "INFO (explorer mirrors the kernel): S4/_caused_open ignore incidents of the release itself (x.get('release') != rid), the same "
        "exclusion the kernel's release decision makes; and the lasting-defect ground truth is applied only to builds composed AFTER the failure "
        "(a_compose), so an earlier build of the same defective code counts as clean (REL-a)", "x.get(\"release\") != rid" in inspect.getsource(X._caused_open)
        and 'G.get("lasting")' in src_comp, kind="INFO")
    rec("EXP-c", "INFO (missing steps): no step deploys an older release, abandons one, changes a requirement, accepts a MANUAL constraint, adds "
        "another version of a dependency, crashes a ROLLBACK, resolves an incident before its fix is deployed, or interleaves at DEPLOY_STAGING "
        "(stop_at_intent stops only after production intents). REL-a, INC-a, P13-b, P17-b and DEP-c each need one of them; INC-a also needs "
        f"five steps (depth 3 run, depth 4 not completed). Steps: {len(names)}", True, names, kind="INFO")
    rec("EXP-d", "INFO (state signature merges states): it keeps release (state, number of contents) but not contents or source tree, not the "
        "project risk class (which decides the next incident's action), approvals, constraint scope or check kind, the incident->release binding, or "
        "the per-version registry facts; two states differing only there are explored once",
        all(k not in src_sig for k in ("risk_class", "approval", "applies_to")), kind="INFO")
    rec("EXP-e", "INFO (progress property): the honest recipe always merges a FIX change before composing, so a dead end that needs no new change "
        "(P13-b) or that a new change cannot clear for a scoped constraint (P13-a: the FIX task is not in scope, yet the explorer has no MANUAL "
        "constraint world) is invisible", 'a_merge(s, "FIX"' in src_prog, kind="INFO")


# ------------------------------------------------------------------------------------------------ controls and walk (INFO)
def controls(root):
    # a) control: round 7 holds for DEPLOY_STAGING too (flag between L05 and the executor's claim): refused, aborted, rolled back
    s = _world(root, "A"); K = s.K
    X.a_merge(s, "A", "ok"); rid = X.a_compose(s)
    K.fire("release", rid, "L01"); K.fire("release", rid, "L02"); s.gates(rid, "PRE_STAGING")
    a = K.request_approval("STAGING_DEPLOY", ("release", rid), requested_by="asmh-control-plane"); K.grant(a, human(K, RM), roles=("release_manager",))
    K.fire("release", rid, "L03"); K.fire("release", rid, "L05"); it = K.release_intent(rid, "DEPLOY_STAGING")[-1]["id"]
    _flag_silently(s); K.tick(1); ok, r = tryit(lambda: K.execute_intent(it))
    rec("CTL-a", "INFO control (round 7 holds): a DEPLOY_STAGING intent is refused at the executor's claim when a dependency is flagged after L05; "
        "the intent is ABORTED and the release rolls back", None, (ok is False, K.db["side_effect_intent"][it]["state"], K.db["release"][rid]["state"]), kind="INFO")
    # b) walk invariant X15 still lists only SUSPEND_AND_REPAIR and ROLLBACK health incidents and releases created AFTER the incident:
    #    it misses ESCALATE and DEPLOYED_RELEASE_REFUSED (round 7) and the older release of REL-a
    import inspect
    from . import integration_walk as W
    src = inspect.getsource(W)
    rec("WALK-a", "INFO (walk invariants not updated for round 7): X15 ignores ESCALATE and DEPLOYED_RELEASE_REFUSED incidents and releases created "
        "before the incident (REL-a); no walk flow covers incident -> repair -> re-merge, rollback after merge, or harness promotion (R23 still open)",
        None, f"X15 action list is ('SUSPEND_AND_REPAIR', 'ROLLBACK'): {'(\"SUSPEND_AND_REPAIR\", \"ROLLBACK\")' in src}; ESCALATE mentioned: {'ESCALATE' in src}", kind="INFO")


def results(root):
    R.clear()
    for f in (p13, ops, incident, serving, p17, p17_version, release_order, explorer, controls):
        try: f(root)
        except Exception as e:
            import traceback; rec(f.__name__ + "-harness", "harness error", False, traceback.format_exc()[-600:], kind="INFO")
    return [dict(r, **{"pass": not r["bypass"] if r["kind"] == "ATTACK" else True}) for r in R]


def main(root):
    rs = results(root); n = sum(1 for r in rs if r["kind"] == "ATTACK"); b = sum(1 for r in rs if r["bypass"])
    for r in rs: print(f"{r['id']:<16} {r['kind']:<7} {'BYPASS' if r['bypass'] else ('-' if r['bypass'] is None else 'held')}  {r['case'][:150]}\n    -> {r['detail'][:600]}")
    print(f"ATTACKS {n}  BYPASSES {b}  INFO {len(rs) - n}")
