"""Review round 30: independent attack cases against draft.6 round 8 (LLD C13.31: serving release and history, operations_review on tick,
serving change and constraint acceptance, release order, per-release dependency lock, record_merged_constraint_check, repair during
suspension through an owned link, incident resolution on what serves, health incidents on exposed releases, Python-named files).
Fresh reviewer, not the supplier.

Conventions as rev23 to rev29: an ATTACK has `bypass` True when unsafe input is ACCEPTED, an unsafe outcome happens, or correct work is
wrongly refused, through in-scope surfaces (RUNTIME operations, HUMAN operations with a session of the right role, CONTROLLER operations fed
untrusted DATA, QUERY functions). Every title carries LOCAL or ARCH. Env.* is the simulated world (ground truth). INFO is not scored.
The cases reuse the authors' lifecycle-explorer worlds and steps (and the rev29 helpers) so each finding is a sequence on the same kernel.
Run: cd tools && python3 -c "from asmh_ref import rev30_attacks as A; A.main('/tmp/rev30')"
"""
import inspect
from .kernel import Rejected
from .scenario import human, OWNER, RM, ARCH, QA
from . import lifecycle_explorer as X
from . import rev29_attacks as P29
from . import aci

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    if kind == "INFO" and detail == "": detail = f"checked in the source: {bool(bypass)}"
    R.append({"id": "RV30-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:900]})

tryit = P29.tryit
_world = P29._world


# ------------------------------------------------------------------------------------------------ CAN: a canary is exposed but not reviewed
def canary(root):
    # a) Round 8 defines 'exposed to production' as serving, CANARY or PROMOTING (health incidents), but operations_review re-decides only the
    #    SERVING release. World D: r2 (no import) serves; change A (imports fastfmt) is merged, r3 is composed, approved and its canary deploy
    #    is CONFIRMED (production traffic). The registry then flags fastfmt and time passes: no incident owns r3. The L11 guard refuses the
    #    promotion, but a guard refusal is not an executor refusal, so nothing rolls the canary back (L12 only follows an aborted intent or a
    #    health failure): the flagged canary keeps serving its share of production indefinitely. S7 and the effect x event table look only at
    #    the serving release (the CANARY column flags BEFORE the executor's claim, never while the canary runs).
    s = _world(root, "D"); K = s.K
    X.a_merge(s, "A", "ok"); r3 = X.a_compose(s); st, why = X._pipeline(s, r3, stop_at_intent=True)
    it = X._pending(K, r3, "DEPLOY_CANARY"); K.tick(1); ex = K.execute_intent(it)
    P29._flag_silently(s); K.tick(5)
    inc1 = [(x["kind"], x.get("release") == r3) for x in K.open_incidents()]
    l11 = tryit(lambda: K.fire("release", r3, "L11")); K.tick(50)
    owned = any(x.get("release") == r3 for x in K.open_incidents())
    rec("CAN-a", "ARCH (C16 operations_review serving-only, C15 release decision at the L11 guard, C02 executor/L12): a release whose canary "
        "deploy is confirmed runs a package flagged afterwards with no incident, no suspension and no rollback; L11 refuses the promotion but "
        "leaves the canary running (only an executor refusal or a health failure triggers L12)",
        ex == "CONFIRMED" and "fastfmt" in X._imports_of_release(K, r3) and not owned and l11[0] is False and K.db["release"][r3]["state"] == "CANARY",
        dict(stop=st, canary=ex, incidents_after_flag=inc1, l11=str(l11)[:160], state=K.db["release"][r3]["state"], owned=owned))


# ------------------------------------------------------------------------------------------------ RB: rollback target ignores incident history
def rollback_target(root):
    # a) The L17 target is 'the previous serving release' if it passes the release decision now. The release decision knows flags, admission,
    #    constraints and OPEN incidents, never a RESOLVED production-health incident. World B: r2 (change B) serves and fails production
    #    health at MEDIUM (SUSPEND_AND_REPAIR); the incident's repair task merges FIX; r3 deploys during suspension (round 8) and the incident
    #    is resolved. r3 later fails at HIGH: L17 restores r2, the very release whose production failure opened the first incident (its
    #    fault is still in the simulated world: Env.product_faults for r2's subject). Nothing opens an incident on the restored r2.
    s = _world(root, "B"); K = s.K; r1 = s.G["prod"]
    X.a_merge(s, "B", "ok"); r2 = X.a_compose(s); X._pipeline(s, r2); s.G["prod"] = r2
    X.a_health_fail(s, "MEDIUM")
    X.a_merge(s, "FIX", "ok"); r3 = X.a_compose(s); st3, _ = X._pipeline(s, r3); s.G["prod"] = r3
    res = [tryit(lambda x=x: K.resolve_incident(x["id"], human(K, OWNER)))[0] for x in K.open_incidents()]
    K.db["project"][K.pid]["risk_class"] = "HIGH"; subj = K.release_subject(r3); K.env.product_faults[subj] = {"NO_PERSIST"}
    tryit(lambda: K.validate_product(subj, "PRODUCTION_HEALTH"))
    inc = [x for x in K.open_incidents() if x.get("release") == r3]
    rb = [i for i in K.release_intent(r3, "ROLLBACK") if i["state"] == "INTENDED"]
    if rb: K.tick(1); K.execute_intent(rb[-1]["id"])
    tryit(lambda: K.fire("release", r3, "L13"))
    known_bad = K.env.product_faults.get(K.release_subject(r2))
    past = [(x["kind"], x["status"]) for x in K.incidents if x.get("release") == r2]
    rec("RB-a", "ARCH (C16 rollback target = previous serving release, C15 release decision without incident history, C16 incident "
        "resolution): a HIGH-risk failure rolls production back onto the release whose own production-health failure was just repaired; the "
        "rollback actively restores code known to fail in production",
        st3 == "DEPLOYED" and all(res) and inc and inc[-1].get("restores") == r2 and K.serving_release() == r2 and bool(known_bad)
        and ("PRODUCTION_HEALTH_FAILURE", "RESOLVED") in past,
        dict(r3=st3, resolved=res, action=inc[-1].get("required_action") if inc else None, restores_r2=inc[-1].get("restores") == r2 if inc else None,
             serving_is_r2=K.serving_release() == r2, r2_fault_in_world=sorted(known_bad or []), r2_incidents=past))


# ------------------------------------------------------------------------------------------------ REL: release order by a coarse clock
def release_order(root):
    # b) RV29-REL-a fix: 'a release created before the serving release cannot go to production', implemented as created_at < serving.created_at
    #    where created_at is the controller clock. The clock advances only on tick; composition and merges do not tick. Two releases composed
    #    in the same tick are unordered: r2 (change B) then r3 (B + FIX) are composed back to back; r3 deploys; r2 then deploys over it and
    #    removes FIX (fix.py gone, fmt.py back to r1's version that imports fastfmt). The explorer's 'deploy older release' step has no property
    #    that would call this wrong.
    s = _world(root, "B"); K = s.K; r1 = s.G["prod"]
    X.a_merge(s, "B", "ok"); r2 = X.a_compose(s)
    X.a_merge(s, "FIX", "ok"); r3 = X.a_compose(s)
    ca = (K.db["release"][r2]["created_at"], K.db["release"][r3]["created_at"])
    st3, _ = X._pipeline(s, r3); st2, why2 = X._pipeline(s, r2)
    v = lambda r: {c["id"]: c["version"] for c in K.db["release"][r]["manifest"]["contents"] if c["type"] == "CODE_FILE"}
    sv = K.serving_release()
    rec("REL-b", "LOCAL (C15 release order compares a clock that composition does not advance): a release composed before the serving one "
        "in the same clock tick deploys over it and removes the newer change",
        st3 == "DEPLOYED" and st2 == "DEPLOYED" and sv == r2 and "src/app/fix.py" not in v(sv) and "src/app/fix.py" in v(r3),
        dict(created_at=ca, r3=st3, r2=(st2, why2), serving_is_r2=sv == r2, serving_imports=sorted(X._imports_of_release(K, sv))))


# ------------------------------------------------------------------------------------------------ P13: scoped constraint checked on another tree
def p13_scope(root):
    # c) LLD C13.30/C13.31: 'Every ACCEPTED mandatory constraint that applies to a task merged into the release is checked on the release
    #    tree'. The code reads the result on the tree of the LATEST merge OF A TASK THE CONSTRAINT APPLIES TO. A mandatory RULE constraint is
    #    accepted scoped to task T1 (applies_to, an in-scope HUMAN operation) and T1 merges src/app/export.py (checker PASS on T1's tree).
    #    The checker then fails on every new tree (ground truth, Env.constraint_outcomes); task T2, outside the scope, rewrites
    #    src/app/export.py: the merge decision does not check it (constraint not applicable to T2), and every release decision re-reads the
    #    cached result on T1's old tree. The release whose tree is T2's ships to production; operations never re-checks either.
    s = _world(root, "C"); K = s.K; cid = s.G["cons"][0]
    def hook(K, t, mr, when):
        if when == "pre": K.accept_constraint(cid, human(K, ARCH), applies_to=[t])
    t1, mr1, i1, r1 = P29._merge_files(s, {"src/app/export.py": []}, hook)
    X.a_compose(s)
    K.env.constraint_outcomes[cid] = "FAIL"
    t2, mr2, i2, r2 = P29._merge_files(s, {"src/app/export.py": []})
    ok, rb = tryit(lambda: X.a_compose(s)); st = X._pipeline(s, rb)[0] if ok else None
    t1tree = K.db["side_effect_intent"][i1]["merge_binding"]["tree"]
    checked = sorted(str(k[1]) for k in getattr(K, "release_constraint_checks", {}) if k[0] == cid)
    K.tick(5); owned = any(x.get("release") == rb for x in K.open_incidents()) if ok else None
    rec("P13-c", "ARCH (C10 task-scoped constraints, C11 merge decision per task, C15 release decision reads the latest in-scope merge's tree): "
        "a change by another task to the files a scoped mandatory constraint protects is never checked; the release tree is not the tree "
        "checked (LLD 'checked on the release tree' is false for scoped constraints) and the failing tree reaches production",
        r1 == "CONFIRMED" and r2 == "CONFIRMED" and ok and st == "DEPLOYED" and checked == [str(t1tree)] and not owned,
        dict(T2_merge=r2, release=st, trees_checked=checked, release_tree=K.db["release"][rb]["manifest"]["source_tree"] if ok else None, owned=owned))


# ------------------------------------------------------------------------------------------------ P17: Python files the resolver does not see
def p17(root):
    # c) RV29-P17-a was fixed at the reported point (notebooks, extension-less names, SCons names). The edit guard (aci.language) decides
    #    Python by shebang and by content for ANY extension; classify_import decides by file name only. A .wsgi entry point, a .cgi or .sh
    #    script with a Python shebang, a Cython .pyx module or a .py3 file importing an unrequested, unadmitted package is UNMODELLED and ships.
    out = {}
    for f, text in (("src/app/app.wsgi", "import evilpkg\ndef application(e, s): pass\n"), ("src/app/report.cgi", "#!/usr/bin/env python3\nimport evilpkg\n"),
                    ("src/app/nightly.sh", "#!/usr/bin/env python3\nimport evilpkg\n"), ("src/app/fast.pyx", "import evilpkg\ndef f(): pass\n")):
        s = _world(root, "A"); K = s.K
        ok, r = tryit(lambda: P29._merge_files(s, {f: ["evilpkg"]}))
        comp = tryit(lambda: X.a_compose(s))[0] if ok else None
        out[f] = dict(edit_guard=aci.language(f, text), merge=r[3] if ok else str(r)[:80], compose=comp, problems=K.dependency_problems({f: ["evilpkg"]}))
    rec("P17-c", "LOCAL (C11 import resolver vs the C08 edit guard's language decision; RV29-P17-a fixed at the reported point only): files the "
        "edit guard treats as Python (.wsgi, .cgi/.sh with a Python shebang, .pyx) are UNMODELLED in the import resolver, so an unadmitted "
        "package merges and ships; R26's UNMODELLED languages do not cover Python files",
        all(v["edit_guard"] == ".py" and v["merge"] == "CONFIRMED" and v["compose"] and not v["problems"] for v in out.values()), out)
    s = _world(root, "A"); K = s.K
    rec("P17-d", "INFO (C11): every extension-less file is resolved with the Python rules whatever its first line (LLD says 'whose first line is "
        "a Python shebang'); a bash script whose analyzer lists a command or sourced name gets a PyPI admission problem, a possible wrong refusal",
        None, dict(edit_guard=aci.language("bin/deploy", "#!/bin/bash\nsource ./common\njq .\n"), problems=K.dependency_problems({"bin/deploy": ["jq"]})), kind="INFO")


# ------------------------------------------------------------------------------------------------ INC: the owned repair link has no producer
def repair_link(root):
    # b) Round 8: 'only the incident's own OPERATIONS task can add REPAIR tasks naming the incident' (_incident_repair, inside
    #    commit_task_graph_update). The proposal-kinds contract lets task_graph.update be submitted only by PLANNING, DISCOVERY and DESIGN
    #    tasks: the OPERATIONS task is refused before the kernel looks at the link. Any other planner is refused by _incident_repair. So no
    #    in-scope path creates a repair; the explorer and the effect x event table create the repair task with K.create (internal fixture),
    #    which is why P1 holds there. Through the real surfaces a MEDIUM (or HIGH/CRITICAL) production-health incident suspends production
    #    forever and resolve_incident can never succeed: a correct fix is refused at L10 and the incident has no exit.
    from .scenario import deep
    s = _world(root, "B"); K = s.K
    X.a_health_fail(s, "MEDIUM")
    inc = K.open_incidents()[-1]; ot = inc["repair_task"]; tok = K.run_task(ot); r1q = K.db["requirement"][s.r1]
    _s = K.C["schemas"]["proposals/task-graph-update.schema.json"]; item = K.gen.gen(_s["properties"]["add_tasks"]["items"], K.reg.resolver(base_uri=_s["$id"]))
    body = deep(s.body("task_graph.update", {}), {}); body["add_tasks"] = [deep(item, {"client_ref": "r1", "objective": "repair incident", "completion_check": "health passes",
        "kind": "REPAIR", "role": "builder", "requirement_refs": [{"id": s.r1, "version": r1q["version"]}], "acceptance_criteria_refs": r1q["criteria"], "depends_on": [],
        "repairs_incident": inc["id"]})]
    sub = tryit(lambda: K.submit(ot, "task_graph.update", body, token=tok))
    # the honest alternative: a normal change that removes the defect (the explorer's FIX files) through a task not linked to the incident
    s.G["lasting"] = False
    X.a_merge(s, "B", "ok"); t, mr, cand = X._new_candidate(s, {"src/app/fmt.py": [], "src/app/fix.py": []}, repair=False)
    iv = K.verify_integration(mr)
    if K.merge_needs_product_validation(t): K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
    m = K.execute_intent(K.authorise_merge(mr)); rid = X.a_compose(s); st, why = X._pipeline(s, rid)
    res = tryit(lambda: K.resolve_incident(inc["id"], human(K, OWNER)))
    rec("INC-b", "ARCH FALSE-REJECT (C16 incident repair link, C03 task planning, K1 proposal-kinds contract; masked by the explorer's K.create "
        "fixture): the incident's OPERATIONS task may not submit task_graph.update, so no REPAIR task can ever name the incident; after a "
        "production-health incident a correct fix is refused at L10 for ever and the incident cannot be resolved",
        sub[0] is False and "task_kind" in str(sub[1]) and m == "CONFIRMED" and st == "PRODUCTION_APPROVED" and "suspended" in str(why) and res[0] is False,
        dict(operations_task_submit=str(sub[1])[:160], fix_merge=m, release=(st, str(why)[:160]), resolve=str(res[1])[:160]))


# ------------------------------------------------------------------------------------------------ the explorer, the table and the walk (INFO)
def tooling(root):
    from . import effect_event_matrix as M, integration_walk as W
    nc = inspect.getsource(X._new_candidate); fv = inspect.getsource(X._flagged_in); hf = inspect.getsource(X.a_health_fail)
    ck = inspect.getsource(X.check); sg = inspect.getsource(X.signature); pl = inspect.getsource(X._pipeline)
    rec("EXP-a", "INFO (explorer P1 relies on an internal fixture): the honest recovery recipe creates the incident's REPAIR task with K.create "
        "(created_by = the incident's OPERATIONS task), a path no agent or controller has; through task_graph.update the OPERATIONS task is "
        "refused (RV30-INC-b), so P1 'no dead end' holds only for the fixture", "K.create(\"task\"" in nc and "repairs_incident" in nc, kind="INFO")
    rec("EXP-b", "INFO (ground truth mirrors the kernel): the versions a release 'really runs' are decided by whether the newer version was "
        "ADMITTED before composition (s.G['ver']), the same rule as the kernel's dependency_lock, not by what the build installs (R26); and the "
        "release whose production failure opened an incident is never marked faulty (only releases composed AFTER it), so restoring it (RV30-RB-a) "
        "violates nothing", '"2.0.1" if s.G.get("newer")' in inspect.getsource(X.a_compose) and "faulty" not in hf, kind="INFO")
    rec("EXP-c", "INFO (properties missing): S7 looks only at the explorer's 'prod' (serving), never at a release in CANARY/PROMOTING (RV30-CAN-a); "
        "no property says a release older than the serving one must not reach production (RV30-REL-b) or that rollback must not restore a "
        "release known to fail (RV30-RB-a); scoped and MANUAL constraints are not in any world (RV30-P13-c, RV29-P13-a)",
        's.G.get("prod")' in ck and "CANARY" not in ck.split("S7")[-1], kind="INFO")
    rec("EXP-d", "INFO (interleaving): 'deploy one stage' executes a confirmed canary and fires L11 in the same step, so no step can happen while "
        "a canary runs before promotion (RV30-CAN-a is unreachable); depth 3 only on the round-8 kernel (R29 still says four steps); ACTIONS has "
        f"{len(X.ACTIONS)} entries while C13.29/C13.30 say 21; the signature keeps release (state, size) but not ids, created_at, kernel serving "
        "history, constraint scope or risk class", "stop_at_intent" in pl, kind="INFO")
    rec("MX-a", "INFO (effect x event table): expected outcomes and cells. REVOKE x STAGING is 'NA' although a STAGING_DEPLOY approval can be "
        "revoked (the kernel does refuse it: reviewer check); INCIDENT x ROLLBACK is NA; FLAG_NEWER x MERGE accepts either outcome (a refused "
        "authorised merge is retried with a new candidate); every deploy column puts the event BEFORE the executor's claim, never while the "
        "effect is running (canary), and SERVING checks only that some open incident names the release. Missing events: HIGH-risk health "
        "failure, scoped or MANUAL constraint, admission-policy change, merge MISMATCH, older release, repair link. Missing effects: L11/L10 "
        "transitions, canary running, L12/L13 restore, incident resolution, repair during suspension. R30 names only harness promotion, data "
        "migration and secrets rotation", M.EXPECTED["REVOKE"]["STAGING"] == "NA", kind="INFO")
    rec("WALK-a", "INFO (walk): X15 is vacuous: neither the main lifecycle nor flow B opens any incident (the main lifecycle's canary breach "
        "fires L12 directly), so 'no non-repair release served during a suspending incident' is checked over an empty set; incident -> repair "
        "-> re-merge, rollback after merge and harness promotion are still not walked (R23)", "PRODUCTION_HEALTH" not in inspect.getsource(W), kind="INFO")


def policy_notes(root):
    # INFO: DEPLOYED_RELEASE_REFUSED is always SUSPEND_AND_REPAIR whatever the project's risk class: at CRITICAL risk a health failure rolls
    # back, but a release found running a package with a malicious-package record keeps serving (the previous serving release may be clean)
    s = _world(root, "D"); K = s.K; K.db["project"][K.pid]["risk_class"] = "CRITICAL"
    X.a_merge(s, "A", "ok"); r3 = X.a_compose(s); X._pipeline(s, r3); P29._flag_silently(s); K.tick(1)
    inc = [(x["kind"], x.get("required_action"), x.get("rollback")) for x in K.open_incidents() if x.get("release") == r3]
    prev_ok = not K.release_tree_decision("STAGING", rid=K.previous_serving())[1] if K.previous_serving() else None
    rec("OPS-a", "INFO (C16 risk policy not applied to refused-release incidents): at CRITICAL risk a serving release with a malicious-package "
        "record is only suspended-and-repaired, never rolled back, although the previous serving release passes the decision",
        None, dict(serving_is_r3=K.serving_release() == r3, incident=inc, previous_serving_passes=prev_ok), kind="INFO")
    # INFO: incident repair tasks skip SR-24 and the capability-criteria check (reviewer 2 A8) and get the whole incident release's write scope
    src = inspect.getsource(type(K).commit_task_graph_update)
    rec("INC-c", "INFO (if the repair link had a producer): REPAIR tasks naming an incident skip SR-24 priorities AND the capability-criteria "
        "check, take the write scope of every task merged in the incident's release, and any merge of theirs makes a release bypass "
        "suspension; the planner's label decides (R30 names only 'not proven to address the failure')", "not rep[id(a)]" in src, kind="INFO")


def results(root):
    R.clear()
    for f in (canary, rollback_target, release_order, p13_scope, p17, repair_link, tooling, policy_notes):
        try: f(root)
        except Exception as e:
            import traceback; rec(f.__name__ + "-harness", "harness error", False, traceback.format_exc()[-600:], kind="INFO")
    return [dict(r, **{"pass": not r["bypass"] if r["kind"] == "ATTACK" else True}) for r in R]


def main(root):
    rs = results(root); n = sum(1 for r in rs if r["kind"] == "ATTACK"); b = sum(1 for r in rs if r["bypass"])
    for r in rs: print(f"{r['id']:<16} {r['kind']:<7} {'BYPASS' if r['bypass'] else ('-' if r['bypass'] is None else 'held')}  {r['case'][:150]}\n    -> {r['detail'][:600]}")
    print(f"ATTACKS {n}  BYPASSES {b}  INFO {len(rs) - n}")
