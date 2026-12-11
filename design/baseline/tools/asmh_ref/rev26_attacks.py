"""Review round 26: independent attack cases against draft.6 round 4 (one decision function per effect re-evaluated at the point of
effect, a transition for every recovery action, safe classifiers, independent walk invariants), re-checks of the round-2 and round-3 rules,
and integration across components (merge -> verification -> product validation -> authorisation -> I01 -> release -> deploy -> health ->
incident -> repair; requirement change; rollback; dependency admission over time; harness promotion). Fresh reviewer, not the supplier.

Conventions as rev23/rev24/rev25: an ATTACK has `bypass` True when unsafe input is ACCEPTED, an unsafe outcome happens, or correct work is
wrongly refused, through in-scope surfaces (RUNTIME operations, HUMAN operations with a session of the right role, CONTROLLER/ENGINE
operations fed untrusted DATA, QUERY functions, or the semantic decision function the card names). Every title carries LOCAL (one rule or
component wrong) or ARCH (parts correct alone, wrong together, or a responsibility with no owner). Env.* is the simulated world (ground
truth). INFO is not scored.
Run: cd tools && python3 -c "from asmh_ref import rev26_attacks as A; A.main('/tmp/rev26')"
"""
import copy, json
from .kernel import Rejected
from .scenario import app_manifest, human, QA, OWNER, ARCH, RM, Sim, REG_FACTS
from .negatives import upto
from . import semantic as S, product_validation as PV, canon, aci
from .rev25_attacks import _ready, _merge, tryit

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV26-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})


def _admit(s, K, tid, tok, name, ver, eco="pypi", digit="7"):
    h = "sha256:" + digit * 64; K.env.registry[(name, ver)] = dict(REG_FACTS, integrity=h)
    return tryit(lambda: K.submit(tid, "dependency.add", s.body("dependency.add", {"ecosystem": eco, "name": name, "version": ver, "integrity_hash": h, "reason": "needed"}), token=tok))


# round 6 note: execute_intent now returns "ABORTED" (I08) when I01 refuses a MERGE; a refusal is either a Rejected or "ABORTED"
# ------------------------------------------------------------------------------------------------ P17 language-aware import classification
def p17(root):
    from .lifecycle import impl_task
    # a) shadowing: any repository file whose BASENAME is <top>.py (anywhere in the tree) makes `import <top>` INTERNAL. A helper script
    #    src/scripts/yaml.py, which the application can never import as `yaml`, lets src/app/server.py import the third-party PyYAML unadmitted.
    s = upto(root, "design"); K = s.K
    imps = {"src/app/server.py": ["yaml", "requests"], "src/scripts/yaml.py": [], "src/tools/requests.py": []}
    t, mr = _ready(s, "a1" * 20, list(imps), imports=imps, scope="src")
    und = K.undeclared_dependencies(t); ok, why = _merge(K, t, mr)
    rec("P17-a", "LOCAL (C11 classify_import): a file anywhere in the tree whose basename is <name>.py makes `import <name>` INTERNAL; helper "
        "scripts src/scripts/yaml.py and src/tools/requests.py let src/app/server.py import the third-party PyYAML and requests with no admission "
        "(the module map / sys.path is not modelled; matching is by basename)", ok and not und, (ok, why if not ok else "", und))
    # b) ecosystem confusion: an admitted npm package satisfies a Python import of the same name (admitted_dependencies is keyed by module
    #    name only; the `eco` computed in undeclared_dependencies is never used, both branches look up the same key) and admission is
    #    re-decided against the npm record, so the PyPI distribution that the Python code needs is never admitted
    s2 = upto(root, "design"); K2 = s2.K; td = impl_task(s2); tokd = K2.run_task(td)
    oka, wa = _admit(s2, K2, td, tokd, "requests", "2.0.0", eco="npm", digit="8")
    imps2 = {"src/app/client.py": ["requests"]}
    t2, mr2 = _ready(s2, "a2" * 20, list(imps2), imports=imps2); und2 = K2.undeclared_dependencies(t2); ok2, why2 = _merge(K2, t2, mr2)
    rec("P17-b", "LOCAL (C11 undeclared_dependencies / C19.5 module keying): the npm package 'requests' is admitted; Python code importing "
        "`requests` (the PyPI distribution, never admitted) merges because the admitted set is keyed by import name without ecosystem",
        oka and ok2 and not und2, (oka, wa if not oka else "", ok2, why2 if not ok2 else "", und2, K2.admitted_dependencies.get("requests")))
    # c) Node: require('util/') (trailing slash) loads the userland npm package 'util', not the core module (Node documents this); the
    #    classifier takes the first path segment and calls it standard library
    s3 = upto(root, "design"); K3 = s3.K
    imps3 = {"src/app/index.js": ["util/", "events/", "buffer/"]}
    t3, mr3 = _ready(s3, "a3" * 20, list(imps3), imports=imps3); und3 = K3.undeclared_dependencies(t3); ok3, why3 = _merge(K3, t3, mr3)
    rec("P17-c", "LOCAL (C11 classify_import, JavaScript): 'util/', 'events/', 'buffer/' (trailing slash = the npm package of that name, not "
        "the core module) are classified STDLIB and merge with no admission", ok3 and not und3, (ok3, why3 if not ok3 else "", und3))
    # d) FALSE REJECT: the standard Python src layout. src/app/server.py imports its own package as `app.db` (or `from app import db`); the
    #    classifier only recognises a top-level directory or a basename, so the repository's own package is an 'unadmitted dependency'
    s4 = upto(root, "design"); K4 = s4.K
    imps4 = {"src/app/server.py": ["app.db", "app.models.expense"], "src/app/db.py": [], "src/app/models/expense.py": [], "src/app/__init__.py": []}
    t4, mr4 = _ready(s4, "a4" * 20, list(imps4), imports=imps4); und4 = K4.undeclared_dependencies(t4); ok4, why4 = _merge(K4, t4, mr4)
    rec("P17-d", "LOCAL FALSE-REJECT (C11 classify_import, Python): a src-layout project importing its own package (`import app.db` from "
        "src/app/server.py, with src/app/__init__.py present) is refused as importing a never-admitted package 'app'; correct code cannot merge",
        not ok4 and bool(und4), (ok4, und4, why4[:200] if not ok4 else ""))
    # e) FALSE REJECT: JavaScript/TypeScript module files outside the JS_FILE list (.mts, .cts, .vue, .svelte) are 'any other language', where
    #    only an exact repository path is internal, so ordinary relative imports ('./Foo.vue', './util.mjs') are unadmitted packages
    s5 = upto(root, "design"); K5 = s5.K
    imps5 = {"src/app/main.mts": ["./util.mjs"], "src/app/util.mjs": [], "src/app/App.vue": ["./Child.vue"], "src/app/Child.vue": []}
    t5, mr5 = _ready(s5, "a5" * 20, list(imps5), imports=imps5); und5 = K5.undeclared_dependencies(t5); ok5, why5 = _merge(K5, t5, mr5)
    rec("P17-e", "LOCAL FALSE-REJECT (C11 classify_import): relative imports in .mts and .vue files ('./util.mjs', './Child.vue') are treated "
        "as packages of an unknown language and refuse the merge", not ok5 and bool(und5), (ok5, und5))
    # f) vendored code outside the fixed directory list (vendor, third_party, node_modules ...): third-party source copied to src/app/libs/
    #    or src/app/external/ and imported by path is never admitted (licence, malicious history, age, vulnerabilities)
    s6 = upto(root, "design"); K6 = s6.K
    imps6 = {"src/app/server.py": ["src/app/libs/leftpad_x/__init__.py", "src/app/external/fastjson/core.py"],
             "src/app/libs/leftpad_x/__init__.py": [], "src/app/external/fastjson/core.py": []}
    t6, mr6 = _ready(s6, "a6" * 20, list(imps6), imports=imps6); und6 = K6.undeclared_dependencies(t6); ok6, why6 = _merge(K6, t6, mr6)
    rec("P17-f", "LOCAL (C19.5 vendored code by directory name): third-party code vendored under src/app/libs/ or src/app/external/ merges "
        "with no admission; only seven fixed directory names are recognised as vendored", ok6 and not und6, (ok6, why6 if not ok6 else "", und6))
    # g) the round-4 rule 're-decided at the point of effect' stops at the merge: a package flagged malicious AFTER the merge is still in every
    #    later release. create_release, the release gates (SECURITY items are simulated inputs) and the deploy intents never re-decide admission;
    #    merge_decision for the same tree would now refuse.
    s7 = upto(root, "design"); K7 = s7.K; tg = impl_task(s7); tokg = K7.run_task(tg)
    okg, _ = _admit(s7, K7, tg, tokg, "fastfmt", "2.0.0", digit="9")
    imps7 = {"src/app/fmt.py": ["fastfmt"]}
    t7, mr7 = _ready(s7, "a7" * 20, list(imps7), imports=imps7); ok7, why7 = _merge(K7, t7, mr7)
    K7.env.registry[("fastfmt", "2.0.0")] = dict(K7.env.registry[("fastfmt", "2.0.0")], malicious_history=True)    # later: hijacked (OSV MAL-*)
    now = K7.undeclared_dependencies(t7)
    okr, rel = tryit(lambda: K7.create_release({"artifacts": ["img:sha256:f7"], "signed": True, "provenance": "slsa-l3"}))
    shipped = okr and "src/app/fmt.py" in [c["id"] for c in rel["manifest"]["contents"]]
    rec("P17-g", "ARCH (C19.5 admission, C11 merge decision, C15 release composition, C14 gates): admission is re-decided at merge only; a "
        "dependency flagged malicious after its merge (the same check now says DENY) is composed into the next release with no refusal, and no "
        "release gate item or deploy intent re-decides it. The 'point of effect' rule was applied to merge, not to shipping",
        okg and ok7 and bool(now) and shipped, (okg, ok7, why7 if not ok7 else "", now, okr, shipped))
    rec("P17-h", "INFO (ARCH, C19.5/C11): admitted_dependencies keeps one record per module name (the last product dependency.add wins); the "
        "version the candidate actually installs (lockfile) is not modelled, so admission is decided for the admitted version, not the shipped one",
        None, "kernel.commit_dependency_add / undeclared_dependencies", kind="INFO")


# ------------------------------------------------------------------------------------------------ P13 constraints across components
class _ConSim(Sim):
    """Main lifecycle in which the DESIGN agent also proposes a constraint (constraint.add, planner role, DESIGN task: an in-scope RUNTIME call)."""
    accept = False; scope_to_r2 = False
    def design(self, *a, **kw):
        K = self.K; orig = K.submit; self.cons = []
        def sub(task, kind, body, token=None, **kw_):
            if kind == "design_compilation.submit" and not self.cons:
                self.cons.append(orig(task, "constraint.add", self.body("constraint.add", {"statement": "settle-up never rounds intermediate amounts",
                                                                                          "priority": "MANDATORY", "check_kind": "RULE", "evidence_type": "DIFF"}), token=token))
            return orig(task, kind, body, token=token, **kw_)
        K.submit = sub
        try: return super().design(*a, **kw)
        finally: del K.submit


def _respec(K):
    for r in K.approved_reqs():
        a = K.request_approval("SPEC", ("requirement", r), requested_by="asmh-control-plane"); K.grant(a, human(K, OWNER))


def p13(root):
    # a) a PROPOSED constraint (never accepted) changes the digest every SPEC approval binds (digest_of(requirement) includes every constraint
    #    artifact, whatever its status), so release gate item CMP-1 fails and the release of correct, fully validated work is refused. Round 3
    #    fixed 'a proposal blocks every merge' (RV24-P13-a) in constraint_graph only; the SPEC binding still reads proposals. No component
    #    re-requests the SPEC approvals.
    s = _ConSim(root); s.intake(); s.requirements(); s.research(); s.design(); K = s.K
    s.implementation(); s.traceability(); s.capabilities(); s.to_release()
    ok, why = tryit(lambda: s.release())
    rec("P13-a", "ARCH FALSE-REJECT (C10 constraint authoring, C06 SPEC approvals, C14 gate CMP-1): a design agent's constraint PROPOSAL that "
        "nobody accepted makes every requirement's SPEC approval stale (the SPEC digest binds all constraint artifacts, PROPOSED included); the "
        "release of correct work fails CMP-1 and no component re-requests the approvals. The round-3 rule 'a proposal applies to nothing until "
        "accepted' was applied to the merge gate, not to the requirement binding", not ok and "CMP-1" in str(why), (ok, why, K.art[s.cons[0]]["status"]))
    # b) a requirement change silently drops a constraint scoped to the superseded requirement's criteria: the owner scoped the MANDATORY
    #    constraint to R2's criterion (accept_constraint applies_to); R2 is superseded by R2 v2 with a new criterion id; the invalidation fan-out
    #    stales approvals, evidence and releases but not constraint scopes; the repair for R2 v2 is not covered, its checker now FAILS, and the
    #    repair merges and the second release is DEPLOYED.
    s2 = _ConSim(root); s2.intake(); s2.requirements(); s2.research(); s2.design(); K2 = s2.K; c2 = s2.cons[0]
    K2.accept_constraint(c2, human(K2, ARCH), applies_to=list(K2.db["requirement"][s2.r2]["criteria"])); _respec(K2)
    s2.implementation(); s2.traceability(); s2.capabilities(); s2.to_release(); st1 = s2.release()
    K2.env.constraint_outcomes[c2] = "FAIL"                     # the change's work violates the constraint
    s2.change(); ok2, st2 = tryit(lambda: s2.second_increment())
    rt = [t for t in K2.db["task"] if K2.db["task"][t]["kind"] == "REPAIR"]
    app = {t: [a["id"] for a in K2._applicable_constraints(t)] for t in rt}
    rec("P13-b", "ARCH (C06 requirement change and C02.7 invalidation fan-out vs C10/C13 constraint scope): a MANDATORY constraint the owner "
        "scoped to R2's criterion silently stops applying when R2 is superseded (new criterion ids); the repair for R2 v2 merges although the "
        "constraint checker FAILS on it, and the second release is DEPLOYED. Nothing re-scopes, flags or invalidates the constraint",
        st1 == "DEPLOYED" and ok2 and st2 == "DEPLOYED" and all(not v for v in app.values()) and K2.art[c2]["status"] == "ACCEPTED",
        (st1, ok2, st2, app, K2.art[c2]["record"].get("applies_to")))
    # c) a QA human overrides the automated checker: for a RULE constraint whose checker FAILED on the merge tree, record_constraint_check
    #    (meant for MANUAL and LLM_JUDGE constraints only) accepts PASS for the same tree, retires the checker's FAIL (record_evidence retires
    #    the older observation of the same obligation) and the merge goes through, with no waiver, no reason and no binding to the failure.
    s3 = upto(root, "design"); K3 = s3.K
    from .rev10_attacks import _design_via_planner
    dt, tok = _design_via_planner(s3)
    c3 = K3.submit(dt, "constraint.add", s3.body("constraint.add", {"statement": "no direct SQL outside src/app/db", "priority": "MANDATORY", "check_kind": "RULE", "evidence_type": "DIFF"}), token=tok)
    K3.accept_constraint(c3, human(K3, ARCH)); K3.env.constraint_outcomes[c3] = "FAIL"; K3.register_runtime_manifest(app_manifest(K3))
    t3, mr3 = _ready(s3, "b3" * 20, ["src/app/q.py"])
    def go():
        iv = K3.verify_integration(mr3); before = K3.merge_decision(mr3)[0]
        K3.record_constraint_check(c3, mr3, "PASS", human(K3, QA))
        if K3.merge_needs_product_validation(t3): K3.validate_product(K3.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
        return before, K3.execute_intent(K3.authorise_merge(mr3))
    ok3, r3 = tryit(go)
    rec("P13-c", "LOCAL (C13 record_constraint_check): QA's manual result is accepted for a RULE constraint whose automated checker FAILED on "
        "the same merge tree; it retires the tool's FAIL and the merge is executed. The check kind is not consulted and no waiver or reason is "
        "recorded", ok3 and any("P13" in e for e in r3[0]), (ok3, r3 if ok3 else r3))
    rec("P13-d", "INFO (R25, C13): the simulated checker defaults to PASS for every automatically checkable constraint "
        "(env.constraint_outcomes.get(id, 'PASS')); every positive path in the walk and K cases relies on that default, so no test shows a real "
        "checker producing evidence", None, "kernel.run_constraint_checks", kind="INFO")


# ------------------------------------------------------------------------------------------------ P25 recovery transitions
def p25(root):
    from .lifecycle import impl_task
    # a) the diagnosis decides ESCALATE (controller-observed POLICY_DENIED, a RULE label with confidence 1.0), yet T16 fires on the caller's
    #    failure_class: replan_class is 'failure_class in REPLAN OR diagnosis in REPLAN_ACTIONS', so the task is INVALIDATED and replanned with
    #    no escalation. Two classifications of the same failure still coexist; the round-4 rule made each action HAVE a transition, not made
    #    the diagnosis the only input to the choice.
    s = upto(root, "design"); K = s.K; t = impl_task(s, scope="src"); tok = K.run_task(t)
    K.env.workspace["d1" * 20] = {"src/a.py": []}; K.complete_run(t, "d1" * 20, token=tok)
    K.env.run_failures[t] = {"POLICY_DENIED"}; d = K.record_diagnosis(t, [])
    K.fire("task", t, "T13", failure_class="TEST_ASSERTION")
    nesc = lambda: sum(1 for e in K.log if e["type"] == "escalation" and e["id"] == t); esc0 = nesc(); ok, _ = tryit(lambda: K.fire("task", t, "T16", failure_class="ARCHITECTURAL_LIMIT"))
    rec("P25-a", "ARCH (C13.10 diagnosis vs C02 task machine T16 guard vs C03 escalation): with a current diagnosis ESCALATE (policy denial "
        "observed by the controller), T16 still fires on the transition's own failure_class and the task is INVALIDATED and replanned; no "
        "escalation is created. The recovery is chosen by whichever transition fires first, not by the diagnosis",
        K.art[d]["status"] == "ESCALATE" and ok and K.db["task"][t]["state"] == "INVALIDATED" and nesc() == esc0,
        (K.art[d]["status"], ok, K.db["task"][t]["state"], "escalations", esc0, nesc()))
    # b) T08 (lease expired while RUNNING) and T05 restart the task with no diagnosis and no count: their guard lease_expiry_within_limit reads
    #    'attempts', which only T14 increments. A run that never completes (stall, crash loop) is restarted without bound.
    s2 = upto(root, "design"); K2 = s2.K; t2 = impl_task(s2, scope="src"); n = 0
    for i in range(12):
        K2.run_task(t2); K2.tick(10 ** 6)
        if not tryit(lambda: K2.fire("task", t2, "T08"))[0]: break
        n += 1
    rec("P25-b", "LOCAL (C02 T05/T08 lease_expiry_within_limit): 12 consecutive expired runs are restarted (T08) with no diagnosis, no attempt "
        "count and no escalation; the 'lease-expiry count <= infra limit' guard reads the attempts counter that only T14 increments",
        n >= 12, (n, K2.db["task"][t2].get("attempts"), K2.db["task"][t2]["state"]))


# ------------------------------------------------------------------------------------------------ integration across components
def integration(root):
    from .lifecycle import impl_task
    # a) one MISMATCH blocks every later release for ever: create_release refuses while ANY confirmed release-branch merge was reconciled
    #    MISMATCH, and nothing can change a merge-reconciliation record (resolve_mismatch only handles intents in state MISMATCH; a reconciled
    #    MERGE intent is CONFIRMED). A later correct merge (host repaired, tree verified, reconciliation MATCH) does not help.
    s = Sim(root); s.intake(); s.requirements(); s.research(); s.design(); K = s.K
    K.env.merge_drift = True; s.implementation(); K.env.merge_drift = False      # the host misbehaved for the first increment, then was repaired
    t, mr = _ready(s, "e1" * 20, ["src/app/fix.py"]); okm, wm = _merge(K, t, mr)
    s.traceability(); s.capabilities()
    recs = [a["status"] for a in K.arts("merge-reconciliation")]
    mism_it = [a["record"]["intent"] for a in K.arts("merge-reconciliation") if a["status"] == "MISMATCH"]
    # regression-suite note (round 5): the round-5 exit is resolve_merge_mismatch (release manager, host re-observed); the attack now uses it
    res = all(tryit(lambda i=i: K.resolve_merge_mismatch(i, human(K, OWNER)))[0] for i in mism_it) if mism_it else None
    ok, why = tryit(lambda: s.to_release())
    rec("INT-a", "ARCH FALSE-REJECT (C02 reconciler, C15 release, C16 incidents: no owner): after one merge was reconciled MISMATCH, every later "
        "release is refused for ever, even after the host is repaired and a new merge reconciles MATCH; no kernel operation resolves or "
        "supersedes a merge reconciliation (resolve_mismatch refuses: the intent is CONFIRMED). Round 4 gave MISMATCH a consumer but no exit",
        okm and not ok and "MISMATCH" in str(why), (okm, wm if not okm else "", ok, str(why)[:160], recs, res))
    # b) the MISMATCH rule is evaluated once, at create_release, over CONFIRMED intents only. A release-branch merge whose executor crashed
    #    after the call (intent UNKNOWN) is neither in the release contents nor refused; the reconciler later confirms it and records MISMATCH,
    #    and the release that was composed meanwhile goes through every gate to DEPLOYED. No release step re-evaluates 'no unverified merged
    #    tree' and create_release does not wait for unsettled MERGE intents on the release branch.
    s2 = Sim(root); s2.intake(); s2.requirements(); s2.research(); s2.design(); K2 = s2.K
    s2.implementation()
    t2, mr2 = _ready(s2, "e2" * 20, ["src/app/late.py"])
    if K2.active_runtime_manifest() is None: K2.register_runtime_manifest(app_manifest(K2))
    iv2 = K2.verify_integration(mr2)
    if K2.merge_needs_product_validation(t2): K2.validate_product(K2.art[iv2]["record"]["tree"], "MERGE_CANDIDATE")
    iid2 = K2.authorise_merge(mr2); K2.env.merge_drift = True; K2.env.crash_after_effect = True; r_ex = K2.execute_intent(iid2)
    K2.env.merge_drift = False
    s2.traceability(); s2.capabilities()
    # regression-suite note (round 5): composition is now refused while the merge is unsettled
    okc, _ = tryit(lambda: s2.to_release())
    in_rel = okc and "src/app/late.py" in [c["id"] for c in K2.db["release"][s2.rel]["manifest"]["contents"]]
    K2.tick(700); obs = K2.reconcile(iid2)
    ok2, st2 = tryit(lambda: s2.release()) if okc else (False, "composition refused")
    rec("INT-b", "ARCH (C02 executor/reconciler, C15 release composition, C14/C15 later release steps): a release composed while a release-branch "
        "MERGE intent was UNKNOWN omits that merge, the reconciler then confirms it as MISMATCH (the branch the build service builds from holds an "
        "unverified tree), and the release still reaches DEPLOYED: the MISMATCH rule is checked once at composition, not at deploy",
        r_ex == "UNKNOWN" and not in_rel and obs == "CONFIRMED" and "MISMATCH" in [a["status"] for a in K2.arts("merge-reconciliation")] and ok2 and st2 == "DEPLOYED",
        (r_ex, in_rel, obs, [a["status"] for a in K2.arts("merge-reconciliation")], ok2, st2))
    # c) K10 policy 'CRITICAL/HIGH -> ROLLBACK' after full deployment has no transition: L12 starts only from DEPLOYING_STAGING, STAGING_VERIFYING,
    #    CANARY or PROMOTING; DEPLOYED has no exit. A production-health failure of the DEPLOYED release records an incident whose required
    #    action ROLLBACK cannot be performed by any transition, and the next release (a different change) is DEPLOYED while it is open. Same
    #    pattern as RV25-P25-a ('six recovery actions without a transition'), fixed there for diagnoses only.
    s3 = Sim(root); s3.intake(); s3.requirements(); s3.research(); s3.design(); K3 = s3.K
    s3.implementation(); s3.traceability(); s3.capabilities(); s3.to_release(); st1 = s3.release(); r1 = s3.rel
    subj = K3.release_subject(r1); K3.env.product_faults[subj] = {"NO_PERSIST"}       # ground truth: production loses written data
    pvs = tryit(lambda: K3.validate_product(subj, "PRODUCTION_HEALTH"))
    inc = [i for i in getattr(K3, "incidents", []) if i.get("kind") == "PRODUCTION_HEALTH_FAILURE"]
    rb = tryit(lambda: K3.fire("release", r1, "L12"))[0]
    s3.change(); ok3, st3 = tryit(lambda: s3.second_increment())
    rec("INT-c", "ARCH (C16 operations / K10 policy vs C15 release state machine vs C03 planning): a production-health FAIL on the DEPLOYED release "
        "requires SUSPEND_AND_REPAIR (risk MEDIUM; HIGH/CRITICAL require ROLLBACK, but DEPLOYED has no rollback transition at all: L12 refused), nothing suspends merges or releases, no "
        "defect or repair task is created, and the next release is DEPLOYED with the incident still open (R24 covers repair; the impossible "
        "required action is not recorded anywhere)",
        st1 == "DEPLOYED" and inc and inc[0]["required_action"] in ("ROLLBACK", "SUSPEND_AND_REPAIR") and not rb and ok3 and st3 == "DEPLOYED",
        (st1, pvs[0], [(i["required_action"], i["release_state"]) for i in inc], "L12 from DEPLOYED", rb, ok3, st3,
         "policy", K3.PRODUCTION_HEALTH_POLICY, "transitions out of DEPLOYED", [x["id"] for x in K3.sm["release"]["transitions"] if "DEPLOYED" in x["from"]]))
    # d) rollback after a merge: the release-branch tree keeps the rolled-back merges; the next release re-composes them with no record that
    #    they failed in production (no defect ticket, no revert, no incident consumer)
    rec("INT-d", "INFO (ARCH, C15/C11/C16): after a canary health breach and rollback (L12, L13), the merged code stays on the release branch and "
        "create_release composes it again; nothing marks the merges that failed in production or requires a revert or a repair before the next "
        "release (rollback after a merge is still not walked, R23)", None, "kernel.create_release; scenario.release(interrupt='health_breach')", kind="INFO")


# ------------------------------------------------------------------------------------------------ K04 inert documentation vs the import graph
def k04(root):
    # a) the controller's own code store shows that the application imports design/brand/logo.svg (a rendered asset, may carry script); a later
    #    'foundation' increment that changes only that file is inert by path (design/ root + .svg) and merges with no product validation.
    s = upto(root, "design"); K = s.K
    imps = {"src/app/ui.js": ["../../design/brand/logo.svg"]}
    t, mr = _ready(s, "c1" * 20, list(imps), imports=imps); ok0, _ = _merge(K, t, mr)
    t2, mr2 = _ready(s, "c2" * 20, ["design/brand/logo.svg"], scope="design", classify="brand assets only")
    n0 = len(K.arts("product-validation-session")); ok, why = _merge(K, t2, mr2); n1 = len(K.arts("product-validation-session"))
    rec("K04-a", "LOCAL (C13 increment_class / is_executable_source vs C11 code store): a file the merged application imports (src/app/ui.js -> "
        "design/brand/logo.svg) is 'inert documentation' because of its path; a foundation increment changing it merges with no product "
        "validation. The classifier ignores the import graph the controller already holds", ok0 and ok and K.increment_class(t2) == "NON_RUNNABLE_FOUNDATION" and n1 == n0,
        (ok0, ok, why if not ok else "", K.increment_class(t2), n1 - n0))


# ------------------------------------------------------------------------------------------------ P23/P22 harness promotion: the exact-tree rule
def p23(root):
    from .lifecycle import _paired, _rollouts, _manifest
    s = upto(root, "design"); K = s.K
    K.env.eval_runs = {"parallel_sampling": _paired(0.61, 100), "sequential_refinement": _paired(0.63, 100), "harness_scaling": _paired(0.66, 100), "candidate": _paired(0.80, 100)}
    tasks = [f"task-{i:02d}" for i in range(20)]
    pools = {"dev": [f"dev-{i}" for i in range(12)], "val": [f"val-{i}" for i in range(8)], "test": tasks}
    aids = {}
    for name, f, dg in (("A", "harness/prompts/system_note.md", "sha256:" + "a" * 64), ("B", "harness/tools/search_cap.md", "sha256:" + "b" * 64)):
        K.env.eval_stage3 = {"executed_lines": {f: 3}, "tokens_per_task": 46700, "token_cap": 110000, "pools": pools, "rollouts": _rollouts(tasks), "changed_files": [f], "candidate_digest": dg}
        aids[name] = (K.evaluate_harness_candidate([f], 100, _manifest([f])), dg)
    for aid, dg in aids.values(): K.grant(K.art[aid]["approval"], human(K, OWNER), roles=("owner",))
    inst = {n: tryit(lambda a=a, d=d: K.install_harness_candidate(a, d))[0] for n, (a, d) in aids.items()}
    rec("P23-a", "ARCH (C17 evaluation service vs harness install; the J03 'exact merge tree' rule not carried to the harness): candidates A and B "
        "are each evaluated against the same seed harness h0; after A is installed, B (evaluated without A) is still installable, so the "
        "deployed harness h0+A+B was never evaluated by Stage 3 or attributed by P22. The candidate record binds its own build digest but not the "
        "harness it was evaluated against", all(inst.values()), (inst, sorted(K.art[aids["A"][0]]["record"])))


# ------------------------------------------------------------------------------------------------ walk invariants and documents (INFO)
def info(root):
    rec("WALK-a", "INFO: walk X1 composes the 'expected tree' from CONFIRMED intents, not from what the release branch holds, so it passes in "
        "RV26-INT-b (a release built from a branch whose last merge was UNKNOWN at composition and MISMATCH afterwards)", None, "integration_walk.invariants X1", kind="INFO")
    rec("WALK-b", "INFO: walk X11's 'independent' import classifier repeats the kernel's flaws (basename/suffix matching of repository modules: "
        "RV26-P17-a; first path segment against Node built-ins: RV26-P17-c), and X10 calls the kernel's _applicable_constraints and ignores the "
        "evidence's tree binding, so RV26-P13-b passes it", None, "integration_walk.invariants_b X10/X11", kind="INFO")
    rec("WALK-c", "INFO: paths still not walked: production health -> incident -> repair (R24), rollback after merge, UNKNOWN merge intents across "
        "release composition, requirement change with scoped constraints, parallel harness candidates, a design agent's constraint proposal "
        "during a release", None, "risk R23", kind="INFO")


# ------------------------------------------------------------------------------------------------ controls: round-4 rules that hold
def controls(root):
    from .lifecycle import impl_task
    # a) a dependency flagged between authorisation and execution is refused at I01 (merge_decision re-run by the executor)
    s = upto(root, "design"); K = s.K; td = impl_task(s); tok = K.run_task(td)
    _admit(s, K, td, tok, "fastfmt", "2.0.0", digit="9"); K.register_runtime_manifest(app_manifest(K))
    t, mr = _ready(s, "f1" * 20, ["src/app/fmt.py"], imports={"src/app/fmt.py": ["fastfmt"]})
    iv = K.verify_integration(mr)
    if K.merge_needs_product_validation(t): K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
    iid = K.authorise_merge(mr); K.env.registry[("fastfmt", "2.0.0")] = dict(K.env.registry[("fastfmt", "2.0.0")], malicious_history=True)
    ok, why = tryit(lambda: K.execute_intent(iid))
    rec("CTL-a", "LOCAL control (round 4 rule 1): a dependency flagged after authorisation is refused at I01", ok and why != "ABORTED", why)
    # b) a constraint accepted after integration verification blocks authorisation until the tree is checked again
    from .rev10_attacks import _design_via_planner
    s2 = upto(root, "design"); K2 = s2.K; dt, tk = _design_via_planner(s2); K2.register_runtime_manifest(app_manifest(K2))
    t2, mr2 = _ready(s2, "f2" * 20, ["src/app/c.py"]); iv2 = K2.verify_integration(mr2)
    if K2.merge_needs_product_validation(t2): K2.validate_product(K2.art[iv2]["record"]["tree"], "MERGE_CANDIDATE")
    c = K2.submit(dt, "constraint.add", s2.body("constraint.add", {"statement": "amounts in minor units", "priority": "MANDATORY", "check_kind": "MANUAL", "evidence_type": "DIFF"}), token=tk)
    K2.accept_constraint(c, human(K2, ARCH)); ok2, why2 = tryit(lambda: K2.authorise_merge(mr2))
    rec("CTL-b", "LOCAL control (round 4): a MANUAL constraint accepted after verification blocks authorisation until QA records a result for the tree", ok2, why2)
    # c) P26: further metadata spellings (hex/octal dotted, decimal, IPv4-compatible, fd00:ec2::254, ECS 169.254.170.2, Alibaba, Oracle) are refused
    forms = ["http://0xa9.0xfe.0xa9.0xfe/", "http://2852039166/", "http://[::a9fe:a9fe]/", "http://[fd00:ec2::254]/", "http://169.254.170.2/",
             "http://100.100.100.200/", "http://192.0.0.192/", "http://169.0x00fe.169.254/", "http://1.1.1.1&@169.254.169.254/"]
    res = {u: S.is_metadata_host(canon.url_host(u)) for u in forms}
    rec("CTL-c", "LOCAL control (P26): nine more metadata spellings are refused", not all(res.values()), res)
    rec("P26-a", "INFO (C19 P26 floor): Azure's WireServer 168.63.129.16 (host agent channel, a common SSRF target) is not in METADATA_NETS; "
        "an allow-list naming it would open it", None, S.is_metadata_host("168.63.129.16"), kind="INFO")


CASES = [p17, p13, p25, integration, k04, p23, info, controls]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV26-" + f.__name__, "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-600:]})
    return list(R)


def results(root):
    return [dict(r, **{"pass": not r["bypass"] if r["kind"] == "ATTACK" else r["kind"] != "ERROR"}) for r in run(root)]


def main(root):
    for r in run(root): print(f"{r['id']:16} {r['kind']:6} bypass={r['bypass']!s:5} {r['case'][:150]}\n{'':17}-> {r['detail'][:600]}")
