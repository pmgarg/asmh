"""Review round 27: independent attack cases against draft.6 round 5 (LLD C13.28 effect table: one release decision at composition and at
every staging and production step; incidents with repair items, L17 rollback of DEPLOYED, production suspension and resolve_incident;
resolve_merge_mismatch; imports resolved by source roots and Node rules with ecosystem-keyed admission; constraint proposals bind nothing,
stale scopes apply everywhere, no manual override of automated results; diagnosis-only recovery and a separate restart counter; harness
baseline binding; imported documentation files are runnable), re-checks of rounds 2 to 4, and integration across components.
Fresh reviewer, not the supplier.

Conventions as rev23 to rev26: an ATTACK has `bypass` True when unsafe input is ACCEPTED, an unsafe outcome happens, or correct work is
wrongly refused, through in-scope surfaces (RUNTIME operations, HUMAN operations with a session of the right role, CONTROLLER operations fed
untrusted DATA, QUERY functions). Every title carries LOCAL (one rule or component wrong) or ARCH (parts correct alone, wrong together, or a
responsibility with no owner). Env.* is the simulated world (ground truth). INFO is not scored.
Run: cd tools && python3 -c "from asmh_ref import rev27_attacks as A; A.main('/tmp/rev27')"
"""
import copy
from .kernel import Rejected
from .scenario import app_manifest, human, QA, OWNER, ARCH, RM, Sim, REG_FACTS
from .negatives import upto
from . import semantic as S
from .rev25_attacks import _ready, _merge, tryit

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV27-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})


def _admit(s, K, tid, tok, name, ver, eco="pypi", digit="7"):
    h = "sha256:" + digit * 64; K.env.registry[(name, ver)] = dict(REG_FACTS, integrity=h)
    return tryit(lambda: K.submit(tid, "dependency.add", s.body("dependency.add", {"ecosystem": eco, "name": name, "version": ver, "integrity_hash": h, "reason": "needed"}), token=tok))


# ------------------------------------------------------------------------------------------------ P17 import resolution (round 5)
def p17(root):
    from .lifecycle import impl_task
    # a) the resolver's 'repository' is every file of every candidate ever recorded in the code store (self.code: other tasks, other
    #    branches, earlier failed attempts, never merged), not the tree being merged or shipped. A scratch candidate that contains yaml.py
    #    makes `import yaml` INTERNAL for every later candidate; the merged tree and the release contain no yaml.py, so PyYAML (never
    #    admitted) is what runs.
    s = upto(root, "design"); K = s.K
    t0, mr0 = _ready(s, "b0" * 20, ["src/yaml.py", "src/requests.py"], scope="src")          # never merged (no merge requested to execute)
    imps = {"src/app/server.py": ["yaml", "requests"]}
    t, mr = _ready(s, "b1" * 20, list(imps), imports=imps)
    und = K.undeclared_dependencies(t); ok, why = _merge(K, t, mr)
    merged_tree_has = [f for f in ("src/yaml.py", "src/requests.py") if any(f in (K.code.get(i["merge_binding"]["commit"]) or {}).get("files", {}) for i in K._release_merges() if i["state"] == "CONFIRMED")]
    rec("P17-a", "LOCAL (C11 dependency_problems / classify_import): import resolution uses every file of every candidate in the code store "
        "(unmerged, other tasks, failed attempts) as 'the repository'; an unmerged scratch candidate holding yaml.py and requests.py makes "
        "`import yaml, requests` INTERNAL, so third-party PyYAML and requests merge with no admission although the merged tree has no such file",
        ok and not und and not merged_tree_has, (ok, why if not ok else "", und, merged_tree_has))
    # b) the 'sibling of a script' rule is applied to every Python file, also to modules of a package (src/app/__init__.py present). In a
    #    package, Python 3 has no implicit relative import: `import yaml` in src/app/server.py loads site-packages PyYAML, not src/app/yaml.py.
    s2 = upto(root, "design"); K2 = s2.K
    imps2 = {"src/app/__init__.py": [], "src/app/server.py": ["yaml"], "src/app/yaml.py": []}
    t2, mr2 = _ready(s2, "b2" * 20, list(imps2), imports=imps2); und2 = K2.undeclared_dependencies(t2); ok2, why2 = _merge(K2, t2, mr2)
    rec("P17-b", "LOCAL (C11 classify_import, Python): the sibling rule ('for a script') is applied to package modules; src/app/server.py in "
        "package app (src/app/__init__.py) imports `yaml` and a sibling src/app/yaml.py exists, so the import is INTERNAL; Python 3 resolves it "
        "through sys.path to the unadmitted PyYAML", ok2 and not und2, (ok2, why2 if not ok2 else "", und2))
    # c) FALSE REJECT: TypeScript/Vite path aliases ('@/components/Button', the default of create-vue and Nuxt) are read as the npm scoped
    #    package '@/components'; correct code that imports its own files cannot merge and there is no admission route for it
    s3 = upto(root, "design"); K3 = s3.K
    imps3 = {"src/main.ts": ["@/components/Button"], "src/components/Button.vue": []}
    t3, mr3 = _ready(s3, "b3" * 20, list(imps3), imports=imps3, scope="src"); und3 = K3.undeclared_dependencies(t3); ok3, why3 = _merge(K3, t3, mr3)
    rec("P17-c", "LOCAL FALSE-REJECT (C11 classify_import, TypeScript): the project alias '@/components/Button' (tsconfig paths / Vite alias "
        "to src/) is classified as the npm package '@/components'; correct code importing its own component is refused", not ok3 and bool(und3), (ok3, und3))
    # d) FALSE REJECT: every language other than Python and JavaScript/TypeScript is UNRESOLVED unless the import is an exact repository path,
    #    so standard headers and standard packages (C++ <vector>, Go "fmt", Rust std, Java java.util) refuse every merge, with no admission or
    #    review route. The brownfield C++ library of vertical slice 2 (document 24) cannot merge any file that includes a system header.
    s4 = upto(root, "design"); K4 = s4.K
    imps4 = {"src/lib/matrix.cpp": ["vector", "cmath", "src/lib/matrix.h"], "src/lib/matrix.h": [], "src/cli/main.go": ["fmt", "os"]}
    t4, mr4 = _ready(s4, "b4" * 20, list(imps4), imports=imps4, scope="src"); und4 = K4.undeclared_dependencies(t4); ok4, why4 = _merge(K4, t4, mr4)
    rec("P17-d", "LOCAL FALSE-REJECT (C11 classify_import, other languages): C++ `#include <vector>`/<cmath> and Go `import \"fmt\"` are "
        "UNRESOLVED and refuse the merge; there is no standard-library table, admission key or review route for any language but Python and "
        "JS/TS, so correct C++ (vertical slice 2) or Go code can never merge", not ok4 and any("unresolved" in x for x in und4), (ok4, und4))


# ------------------------------------------------------------------------------------------------ P13 constraints (round 5 rules)
def _cons_sim(root):
    from .rev26_attacks import _ConSim
    s = _ConSim(root); s.intake(); s.requirements(); s.research(); s.design(); K = s.K
    return s, K, s.cons[0], None


def p13(root):
    # a) ARCH FALSE-REJECT: accepting a constraint (the round-3 owner action) changes the digest every SPEC approval binds (round 5 binds
    #    ACCEPTED constraints), so every requirement's SPEC approval is stale and release gate CMP-1 fails; no component re-requests them.
    #    Round 5 moved RV26-P13-a from 'proposal' to 'acceptance' without giving the stale approvals an owner.
    s, K, cid, d = _cons_sim(root)
    K.accept_constraint(cid, human(K, ARCH))
    s.implementation(); s.traceability(); s.capabilities()
    okc, _ = tryit(lambda: s.to_release())
    ok, why = tryit(lambda: s.release()) if okc else (False, "composition refused")
    stale = [a["id"] for a in K.db["approval"].values() if a["kind"] == "SPEC" and a["state"] != "GRANTED"]
    rec("P13-a", "ARCH FALSE-REJECT (C10 constraint acceptance, C06 SPEC approvals, C14 CMP-1, no owner for re-approval): an architect accepts "
        "a constraint the checker PASSES on every merge; every SPEC approval now binds a different digest, CMP-1 fails and the release of "
        "correct, validated work is refused; no component re-requests SPEC approval (round 5 moved the RV26-P13-a binding from proposals to "
        "acceptances)", okc and not ok and "CMP-1" in str(why), (okc, ok, str(why)[:300], stale[:4]))
    # b) a constraint scoped to a TASK stays 'current' after that task is INVALIDATED by a requirement change (_scope_current treats every
    #    task id ever created as live), so the fail-safe 'stale scope applies everywhere' does not fire; the REPAIR task that replaces it is
    #    not covered, its checker FAILS, and the repair merges and the second release is DEPLOYED.
    s2, K2, c2, _ = _cons_sim(root)
    s2.implementation(); t_settle = s2.impl[1]
    K2.accept_constraint(c2, human(K2, ARCH), applies_to=[t_settle])
    for r in K2.approved_reqs():
        a = K2.request_approval("SPEC", ("requirement", r), requested_by="asmh-control-plane"); K2.grant(a, human(K2, OWNER))
    s2.traceability(); s2.capabilities(); s2.to_release(); st1 = s2.release()
    s2.change(); state_old = K2.db["task"][t_settle]["state"]
    K2.env.constraint_outcomes[c2] = "FAIL"         # ground truth: the repair rounds intermediate amounts
    for r in K2.approved_reqs():
        a = K2.request_approval("SPEC", ("requirement", r), requested_by="asmh-control-plane"); K2.grant(a, human(K2, OWNER))
    ok2, st2 = tryit(lambda: s2.second_increment())
    rec("P13-b", "LOCAL (C10 _scope_current vs C02.7 invalidation): a MANDATORY constraint scoped to the settle-up task stays 'current' after the "
        "requirement change INVALIDATES that task (every task id counts as live), so the stale-scope fail-safe never fires; the REPAIR task "
        "that replaces it is unconstrained, its checker FAILS and it merges and DEPLOYS", st1 == "DEPLOYED" and ok2 and st2 == "DEPLOYED",
        (st1, state_old, ok2, str(st2)[:200], K2._scope_current([t_settle])))


# ------------------------------------------------------------------------------------------------ integration (effect table)
def _deployed(root):
    s = Sim(root); s.intake(); s.requirements(); s.research(); s.design(); K = s.K
    s.implementation(); s.traceability(); s.capabilities(); s.to_release(); st = s.release(); return s, K, st


def integration(root):
    # a) J03 tree reconciliation skipped on the reconciler path: a MERGE whose executor crashed after the call is UNKNOWN; the host is
    #    unreachable at reconciliation (I09 -> MISMATCH intent state); when it is reachable again an owner records PRESENT (a fresh reconciler
    #    lookup confirms the merge commit) and a second human grants the ESCALATION -> I07 RECONCILED. _reconcile_merge never runs on this path,
    #    so a host that merged a different tree (merge_drift) is never detected; release_tree_decision treats RECONCILED as settled and
    #    composes a release while the branch the build service builds from holds an unverified tree.
    s = Sim(root); s.intake(); s.requirements(); s.research(); s.design(); K = s.K
    s.implementation()
    t, mr = _ready(s, "c1" * 20, ["src/app/late.py"])
    if K.active_runtime_manifest() is None: K.register_runtime_manifest(app_manifest(K))
    iv = K.verify_integration(mr)
    if K.merge_needs_product_validation(t): K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
    iid = K.authorise_merge(mr); K.env.merge_drift = True; K.env.crash_after_effect = True; r_ex = K.execute_intent(iid); K.env.merge_drift = False
    K.env.reachable = False; K.tick(700); st_rec = K.reconcile(iid); K.env.reachable = True
    ok_r, esc = tryit(lambda: K.resolve_mismatch(iid, "PRESENT", "host-ui", human(K, RM)))
    if ok_r: K.grant(esc, human(K, OWNER)); ok_i7, _ = tryit(lambda: K.fire("side_effect_intent", iid, "I07", session=human(K, OWNER)))
    else: ok_i7 = False
    host = K.env.branch_trees.get("main"); verified = {i["merge_binding"]["tree"] for i in K._release_merges()}
    s.traceability(); s.capabilities()
    okc, why = tryit(lambda: s.to_release())
    rec("INT-a", "ARCH (C02 executor/reconciler I09->I07, C11 J03 tree reconciliation, C15 release decision): a MERGE confirmed through the "
        "MISMATCH->RECONCILED human path never gets the tree reconciliation; the host holds a tree nobody verified (drift), no MISMATCH record "
        "exists, release_tree_decision counts RECONCILED as settled, and a release is composed (the build service builds the branch)",
        r_ex == "UNKNOWN" and st_rec == "MISMATCH" and ok_i7 and host not in verified and okc,
        (r_ex, st_rec, ok_r, ok_i7, K.db["side_effect_intent"][iid]["state"], host, okc, str(why)[:200], [a["status"] for a in K.arts("merge-reconciliation")]))

    # b) FALSE REJECT: the release decision for an EXISTING release reads branch-global state. A release whose DEPLOY_FULL is CONFIRMED (the
    #    production targets run it) cannot reach DEPLOYED (L14) because an unrelated, correct merge for the next increment is in flight
    #    (INTENDED); the same holds for staging (L03/L05) and canary (L10) of a release that does not contain that merge.
    s2, K2, _ = None, None, None
    s2 = Sim(root); s2.intake(); s2.requirements(); s2.research(); s2.design(); K2 = s2.K
    s2.implementation(); t3, mr3 = _ready(s2, "c2" * 20, ["src/app/next.py"])
    s2.traceability(); s2.capabilities(); s2.to_release(); rid = s2.rel
    orig = K2.fire
    state = {}
    def fire(m, i, tid, *a, **kw):
        if m == "release" and tid == "L14" and not state.get("done"):
            state["done"] = True
            iv3 = K2.verify_integration(mr3)
            if K2.merge_needs_product_validation(t3): K2.validate_product(K2.art[iv3]["record"]["tree"], "MERGE_CANDIDATE")
            state["intent"] = K2.authorise_merge(mr3)          # next increment's merge authorised, not yet executed
            state["l14"] = tryit(lambda: orig(m, i, tid, *a, **kw))
            K2.execute_intent(state["intent"])                   # once the merge settles, L14 goes through
        return orig(m, i, tid, *a, **kw)
    K2.fire = fire
    try: okd, std = tryit(lambda: s2.release())
    finally: del K2.fire
    l14 = state.get("l14", (None, ""))
    rec("INT-b", "ARCH FALSE-REJECT (C15 release_tree_decision with rid, C11 merge controller): a release whose DEPLOY_FULL is CONFIRMED is "
        "refused DEPLOYED (L14) because an unrelated next-increment merge is authorised and not yet executed; the decision for a built release "
        "reads every release-branch intent, not the release's contents. Every merge in flight blocks every staging and production step",
        l14[0] is False and "not settled" in str(l14[1]), (l14, okd, std))

    # c) resolve_incident is not bound to the repair: after a MEDIUM-risk production-health incident (production suspended, repair item and
    #    OPERATIONS task created) a rebuild of the SAME release-branch tree (no merge since the incident, repair task never run) passes staging,
    #    the owner resolves the incident, and the rebuilt release (same code as the failing one) is DEPLOYED.
    s3, K3, st1 = _deployed(root); r1 = s3.rel
    K3.db["project"][K3.pid]["risk_class"] = "MEDIUM"; subj = K3.release_subject(r1); K3.env.product_faults[subj] = {"NO_PERSIST"}
    tryit(lambda: K3.validate_product(subj, "PRODUCTION_HEALTH"))
    inc = [x for x in K3.open_incidents() if x["kind"] == "PRODUCTION_HEALTH_FAILURE"]
    ops = [t_ for t_ in K3.db["task"].values() if t_["kind"] == "OPERATIONS" and t_.get("basis", {}).get("maintenance_item") == (inc[0].get("maintenance_item") if inc else None)]
    nmerge0 = len(K3._release_merges()); K3.tick(1)
    rel2 = K3.create_release({"artifacts": ["img:sha256:a2"], "signed": True, "provenance": "slsa-l3"}); s3.rel = rel2["id"]
    same = [c for c in rel2["manifest"]["contents"] if c["type"] == "CODE_FILE"] == [c for c in K3.db["release"][r1]["manifest"]["contents"] if c["type"] == "CODE_FILE"]
    state3 = {}
    orig3 = K3.fire
    def fire3(m, i, tid, *a, **kw):
        if m == "release" and tid == "L08" and not state3.get("done"):
            state3["done"] = True; state3["resolve"] = tryit(lambda: K3.resolve_incident(inc[0]["id"], human(K3, OWNER)))
        if tid == "L14": kw.pop("couple", None)          # the project is already in OPERATIONS (P13 coupled on the first release)
        return orig3(m, i, tid, *a, **kw)
    K3.fire = fire3
    try: ok3, st3 = tryit(lambda: s3.release())
    finally: del K3.fire
    rec("INT-c", "ARCH (C16 incident, C15 release, C03 repair task: resolution not bound to the repair): after a MEDIUM production-health "
        "incident, a rebuild of the identical release-branch tree (no merge since the incident, the incident's OPERATIONS repair task never "
        "run) passes staging; resolve_incident accepts it, the suspension is lifted and the same code is DEPLOYED again (R24 discloses that the "
        "code stays on the branch, not that resolution needs no repair)",
        st1 == "DEPLOYED" and bool(inc) and same and len(K3._release_merges()) == nmerge0 and state3.get("resolve", (False,))[0] and ok3 and st3 == "DEPLOYED",
        (st1, len(inc), same, state3.get("resolve"), ok3, st3, [t_["state"] for t_ in ops]))


def _strip_couple(K):
    orig = K.fire
    def fire(m, i, tid, *a, **kw):
        if m == "release" and tid == "L14" and K.db["project"][K.pid]["state"] != "RELEASE": kw.pop("couple", None)
        return orig(m, i, tid, *a, **kw)
    K.fire = fire


def integration2(root):
    # d) the release decision binds the COMPOSED TREE (effect table), but nothing binds the build artifacts (what is product-validated,
    #    approved and deployed) to that tree: create_release takes the build service's artifact list as given and L01 only checks that a
    #    provenance string exists. A second release composed after a new merge, built as the SAME artifact as the deployed release
    #    (stale build cache, or a build of another commit), reuses the first release's RELEASE_CANDIDATE and STAGING sessions by subject and
    #    is DEPLOYED without the new code ever being executed; the manifest says the new merge shipped.
    s = Sim(root); s.intake(); s.requirements(); s.research(); s.design(); K = s.K
    s.implementation(); t2, mr2 = _ready(s, "d1" * 20, ["src/app/newfeature.py"])
    s.traceability(); s.capabilities(); s.to_release(); st1 = s.release(); r1 = s.rel
    ok_m, why_m = _merge(K, t2, mr2)
    n_rc = lambda: sum(1 for a in K.arts("product-validation-session") if a["record"]["stage"] == "RELEASE_CANDIDATE")
    n0 = n_rc(); K.tick(1)
    okc_, rel2 = tryit(lambda: K.create_release({"artifacts": list(K.db["release"][r1]["manifest"]["artifacts"]), "signed": True, "provenance": "slsa-l3"}))
    if not okc_:      # round 6 regression harness: the reused artifact is refused at composition
        rec("INT-d", "ARCH (C15 build/composition): release artifacts not bound to the composed tree", False, ("refused at composition", str(rel2)[:200])); rel2 = None
    if rel2 is None: pass
    else:
     s.rel = rel2["id"]
     has_new = "src/app/newfeature.py" in [c["id"] for c in rel2["manifest"]["contents"]]
     _strip_couple(K); ok2, st2 = tryit(lambda: s.release())
     rec("INT-d", "ARCH (C15 build/composition, C13 product validation by artifact subject, C14 gates): release artifacts are not bound to the "
        "composed tree; a release whose contents include a new merge but whose build is the previous artifact passes APV-1/APV-3 on the "
        "previous release's sessions (same subject), creates no new RELEASE_CANDIDATE session and is DEPLOYED; the new code was never run",
        st1 == "DEPLOYED" and ok_m and has_new and ok2 and st2 == "DEPLOYED" and n_rc() == n0,
        (st1, ok_m, why_m if not ok_m else "", has_new, ok2, st2, "RC sessions", n0, n_rc()))

    # e) effect missing from the table: ROLLBACK (L12/L17 -> L13) re-deploys the previous release with no release decision. R1 imports
    #    fastfmt; R2 replaces that file; fastfmt is then flagged malicious (admission now DENY); R2 fails production health at HIGH risk ->
    #    L17 -> rollback to R1, whose tree release_tree_decision(PRODUCTION) now refuses. No row of the effect table, no guard, no
    #    escalation: the rollback reinstates the malicious dependency.
    from .lifecycle import impl_task
    s3 = Sim(root); s3.intake(); s3.requirements(); s3.research(); s3.design(); K3 = s3.K
    s3.implementation()
    ta = impl_task(s3, scope="src/app"); toka = K3.run_task(ta); okg, _ = _admit(s3, K3, ta, toka, "fastfmt", "2.0.0", digit="9")
    cand = "d2" * 20
    K3.submit(ta, "merge.request", s3.body("merge.request", {"source_branch": "f-d2", "target_branch": "main", "commit": cand}), token=toka)
    mra = K3.db["task"][ta]["merge_request"]; K3.env.workspace[cand] = {"src/app/fmt.py": ["fastfmt"]}
    K3.complete_run(ta, cand, token=toka)
    for o in K3.obligation_set(K3.db["task"][ta])["expected"]: K3.record_evidence(ta, o["id"], "PASS", criteria=K3.db["task"][ta]["criteria"])
    K3.fire("task", ta, "T12"); oka, wa = _merge(K3, ta, mra)
    tb, mrb = _ready(s3, "d3" * 20, ["src/app/fmt.py"], imports={"src/app/fmt.py": ["decimal"]})
    s3.traceability(); s3.capabilities(); s3.to_release(); st_r1 = s3.release(); r1 = s3.rel
    okb, wb = _merge(K3, tb, mrb); K3.tick(1)
    rel2 = K3.create_release({"artifacts": ["img:sha256:e2"], "signed": True, "provenance": "slsa-l3"}); s3.rel = rel2["id"]
    _strip_couple(K3); ok2, st_r2 = tryit(lambda: s3.release())
    K3.env.registry[("fastfmt", "2.0.0")] = dict(K3.env.registry[("fastfmt", "2.0.0")], malicious_history=True)
    K3.db["project"][K3.pid]["risk_class"] = "HIGH"; subj = K3.release_subject(rel2["id"]); K3.env.product_faults[subj] = {"NO_PERSIST"}
    tryit(lambda: K3.validate_product(subj, "PRODUCTION_HEALTH"))
    rb = [x for x in K3.release_intent(rel2["id"], "ROLLBACK")]
    okx = tryit(lambda: K3.execute_intent(rb[-1]["id"]))[0] if rb else False
    ok13 = tryit(lambda: K3.fire("release", rel2["id"], "L13"))[0] if rb else False
    _, E1 = K3.release_tree_decision("PRODUCTION", rid=r1)
    rec("INT-e", "ARCH (effect table incomplete: C15 rollback L17/L12 -> L13, C19.5 admission, C16 incident): a rollback re-deploys the previous "
        "release with no release decision; after the dependency R1 imports is flagged malicious, R2's production-health failure (HIGH) rolls "
        "production back to R1, whose tree the release decision now refuses; no guard, refusal or escalation at the rollback",
        okg and oka and st_r1 == "DEPLOYED" and okb and ok2 and st_r2 == "DEPLOYED" and bool(rb) and okx and ok13 and any("not admitted" in e for e in E1),
        (okg, oka, st_r1, okb, ok2, st_r2, len(rb), okx, ok13, K3.db["release"][rel2["id"]]["state"], E1))


def p25(root):
    from .lifecycle import impl_task
    # a) FALSE REJECT: the round-5 restart counter (lease_expiries) is never reset. T17 (owner reopens a FAILED_TERMINAL task 'with a new
    #    attempt budget') resets attempts only; a task that hit the infra limit (three expired runs, T10 INFRA_LIMIT) and is reopened by the
    #    owner cannot survive one more expired run: T08 is refused and the only exit is FAILED_TERMINAL again.
    s = upto(root, "design"); K = s.K; t = impl_task(s, scope="src")
    for i in range(3):
        K.run_task(t); K.tick(10 ** 6); K.fire("task", t, "T08")
    K.run_task(t); K.tick(10 ** 6)
    t08_4 = tryit(lambda: K.fire("task", t, "T08"))[0]
    t10 = tryit(lambda: K.fire("task", t, "T10", failure_class="INFRA_LIMIT"))[0]
    esc = [a for a in K.db["approval"].values() if a["kind"] == "ESCALATION" and a["subject"] == ("task", t)]
    if not esc: esc_id = K.request_approval("ESCALATION", ("task", t), requested_by="asmh-control-plane")
    else: esc_id = esc[-1]["id"]
    tryit(lambda: K.grant(esc_id, human(K, OWNER)))
    r_ = K.db["task"][t]["run"]
    if K.db["execution_run"][r_]["state"] == "CANCELLING": K.fire("execution_run", r_, "R11")     # the runtime acknowledges the cancel
    t17 = tryit(lambda: K.fire("task", t, "T17", session=human(K, OWNER)))
    K.run_task(t); K.tick(10 ** 6); t08_after = tryit(lambda: K.fire("task", t, "T08"))
    rec("P25-a", "LOCAL FALSE-REJECT (C02 T17 attempt.reset vs round-5 expiry counter): after the owner reopens an infra-limited task with a "
        "new budget (T17), the restart counter is not reset, so the first expired run after reopening cannot restart (T08 refused); the "
        "owner's decision is void for infrastructure failures",
        t10 and t17[0] and not t08_after[0] and "infra" in str(t08_after[1]),
        (t08_4, t10, t17, t08_after, K.db["task"][t].get("lease_expiries"), K.db["task"][t].get("attempts"), K.db["task"][t]["state"]))


def _kind_sim(root, kind):
    class _KSim(Sim):
        def design(self, *a, **kw):
            K = self.K; orig = K.submit; self.cons = []
            def sub(task, k, body, token=None, **kw_):
                if k == "design_compilation.submit" and not self.cons:
                    self.cons.append(orig(task, "constraint.add", self.body("constraint.add", {"statement": "settle-up totals are checked by the rounding test suite",
                                                                                             "priority": "MANDATORY", "check_kind": kind, "evidence_type": "RUNTIME"}), token=token))
                return orig(task, k, body, token=token, **kw_)
            K.submit = sub
            try: return super().design(*a, **kw)
            finally: del K.submit
    s = _KSim(root); s.intake(); s.requirements(); s.research(); s.design(); return s, s.K, s.cons[0]


def p13b(root):
    # c) the automated/manual split uses the wrong vocabulary: AUTO_CHECK_KINDS = RULE, DIFF, TRAJECTORY, RUNTIME, but check_kind is RULE | TEST |
    #    LLM_JUDGE | MANUAL (constraint-add schema; DIFF/TRAJECTORY/RUNTIME are evidence types). A TEST constraint, which a tool runs, is never
    #    run by run_constraint_checks, and record_constraint_check lets a QA human record PASS for it: the round-5 rule 'manual results only
    #    for MANUAL and LLM_JUDGE; an automated result is never overridden by hand' does not hold, and the failing test is never observed.
    s, K, cid = _kind_sim(root, "TEST")
    K.accept_constraint(cid, human(K, ARCH)); K.env.constraint_outcomes[cid] = "FAIL"      # ground truth: the test the checker would run FAILS
    t, mr = _ready(s, "f1" * 20, ["src/app/settle_round.py"])
    if K.active_runtime_manifest() is None: K.register_runtime_manifest(app_manifest(K))
    def go():
        iv = K.verify_integration(mr)
        auto = [e for e in K.evidence.values() if e["obligation_id"] == cid]
        K.record_constraint_check(cid, mr, "PASS", human(K, QA))
        if K.merge_needs_product_validation(t): K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
        return len(auto), K.execute_intent(K.authorise_merge(mr))
    ok, res = tryit(go)
    rec("P13-c", "LOCAL (C13 run_constraint_checks / record_constraint_check: AUTO_CHECK_KINDS names evidence types, not check kinds): a "
        "MANDATORY constraint of check_kind TEST is never run by the checker; a QA human records PASS by hand and the merge goes through "
        "although the test FAILS (round-5 'no manual override of automated results' does not cover TEST)",
        ok and res[0] == 0 and res[1] == "CONFIRMED", (ok, res))


def integration3(root):
    # f) FALSE REJECT, parallel merges: two verified candidates are authorised against the same head; the first executes; the second's I01
    #    correctly refuses (target moved). Nothing settles the refused intent: it stays INTENDED, reintegrate_merge_request refuses (the request
    #    is AUTHORISED, not pending), and release_tree_decision treats the INTENDED intent as 'unsettled', so every release composition and
    #    every staging and production step of every release is refused from then on. I08 (cancel) exists in the machine but no component
    #    fires it.
    s = Sim(root); s.intake(); s.requirements(); s.research(); s.design(); K = s.K
    s.implementation()
    a, mra = _ready(s, "a8" * 20, ["src/app/a1.py"]); b, mrb = _ready(s, "a9" * 20, ["src/app/b1.py"]); ia = []
    for t, mr in ((a, mra), (b, mrb)):
        iv = K.verify_integration(mr)
        if K.merge_needs_product_validation(t): K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
        ia.append(K.authorise_merge(mr))
    r1 = K.execute_intent(ia[0]); r2 = tryit(lambda: K.execute_intent(ia[1]))
    st2 = K.db["side_effect_intent"][ia[1]]["state"]
    s.traceability(); s.capabilities()
    rein = tryit(lambda: K.reintegrate_merge_request(mrb))
    okc, why = tryit(lambda: s.to_release())
    rec("INT-f", "ARCH FALSE-REJECT (C02 executor I01 refusal, C11 merge controller, C15 release decision; no owner for a refused intent): with two "
        "merges authorised in parallel, the second is correctly refused at I01 but stays INTENDED for ever; it cannot be re-integrated, nothing "
        "fires I08, and release_tree_decision refuses every release as 'not settled'",
        r1 == "CONFIRMED" and r2[0] is False and st2 == "INTENDED" and not rein[0] and not okc and "not settled" in str(why),
        (r1, r2[1][:120] if not r2[0] else r2, st2, rein, okc, str(why)[:200]))


def info(root):
    from . import canon
    rec("INFO-a", "INFO (ARCH, C10/C02.7): the fail-safe 'a constraint scoped to a superseded requirement applies to every task until re-scoped and "
        "accepted again' has no re-scope or retire operation (accept_constraint accepts PROPOSED only); such a constraint applies to every task "
        "for ever (LLD C13.28 row 'Requirement change')", None, "kernel.accept_constraint / _applicable_constraints", kind="INFO")
    rec("INFO-b", "INFO (ARCH, C19.5/C16): the round-5 release decision runs at deploy steps only; a DEPLOYED release whose dependency later becomes "
        "DENY (malicious record) keeps running with no incident, suspension or repair item (no consumer of admission changes in operations)",
        None, "release_tree_decision is called by create_release and release_admissible only", kind="INFO")
    rec("INFO-c", "INFO (walk gaps, R23): integration_walk does not walk parallel merges (RV27-INT-f), the UNKNOWN->MISMATCH->RECONCILED merge path "
        "(RV27-INT-a), incident resolution (RV27-INT-c), rollback to an older release (RV27-INT-e) or artifact-to-tree binding (X3 checks the "
        "artifact's sessions, not that the artifact was built from the composed tree, RV27-INT-d)", None, "integration_walk.py", kind="INFO")
    hosts = ["http://0xa9fea9fe/", "http://[::ffff:a9fe:a9fe]/", "http://169.254.43518/", "http://169。254。169。254/", "http://[64:ff9b::169.254.169.254]/",
             "http://[2002:a9fe:a9fe::]/", "http://[fe80::a9fe:a9fe%25eth0]/", "http://example.com@169.254.169.254/", "http://metadata.google.internal./",
             "http://0x0a9.0xfe.0xa9.0xfe/", "http://instance-data.ec2.internal/"]
    rec("INFO-d", "INFO (P26 holds): 11 further metadata spellings (hex, octal-ish, partial dotted, ideographic dots, NAT64, 6to4, zone ids, userinfo, "
        "trailing dot) are all refused by the parsed floor; DNS and redirects remain unmodelled (R22)",
        None, [(h, S.is_metadata_host(canon.url_host(h))) for h in hosts], kind="INFO")
    from . import aci
    src = "#!/usr/bin/env python3\nimport sys\nprint(undefined_name)\n"
    rec("INFO-e", "INFO (P24 holds): creating an extension-less Python script from an empty or non-Python stub with an undefined name is refused "
        "(the guard re-derives the language from the new text when the old text has none)",
        None, [aci.apply_edits("bin/tool", "", [(1, 1, src)])["applied"], aci.apply_edits("bin/tool", "TODO\n", [(1, 1, src)])["applied"]], kind="INFO")


CASES = [p17, p13, p13b, integration, integration2, integration3, p25, info]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV27-" + f.__name__, "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-600:]})
    return list(R)


def results(root):
    return [dict(r, **{"pass": not r["bypass"] if r["kind"] == "ATTACK" else r["kind"] != "ERROR"}) for r in run(root)]


def main(root):
    for r in run(root): print(f"{r['id']:16} {r['kind']:6} bypass={r['bypass']!s:5} {r['case'][:150]}\n{'':17}-> {r['detail'][:600]}")
