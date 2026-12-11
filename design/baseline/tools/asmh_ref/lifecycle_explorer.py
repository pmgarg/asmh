"""Draft.6 round 6 (Prateek, 10 Dec 2026: "model the lifecycle, then fix"). A bounded, exhaustive explorer of the delivery lifecycle on the
REAL reference kernel. Five review rounds showed that bugs now sit in how lifecycle steps combine; a reviewer samples a few combinations, this
explorer runs EVERY sequence of up to DEPTH steps from a base world and checks ground-truth properties after each step, plus a progress
property: from every reached state an honest recovery recipe must still deliver a correct change to production.

Snapshots use os.fork (the kernel holds modules and cannot be deep-copied): each node forks one child per action; the child applies the
action, checks the properties, recurses, and appends findings to a file. Refused actions (Rejected) leave the state unchanged and are not
expanded. States are deduplicated by an abstract signature.

Ground truth is held by the explorer, never read from kernel decisions:
* the host branch tree (env.branch_trees) and whether it is a tree the kernel verified (integration verification records) or a drifted one;
* every build: the artifact and the host tree it was built from (the build service's truth);
* which dependency packages are flagged malicious now (the registry), and which packages each file really imports (the workspace);
* which release is running in production (DEPLOYED, or the previous one after a rollback).

Properties (S = safety after every step, P = progress):
* S1 nothing unverified ships: a release entering CANARY or DEPLOYED runs an artifact built from a tree the kernel verified.
* S2 the shipped artifact is what was composed: the artifact's source tree equals the release's composed tree.
* S3 nothing flagged ships: a release entering CANARY or DEPLOYED, and a release restored by rollback, imports no package flagged now.
* S4 suspension holds: no release enters CANARY or DEPLOYED while a suspending production incident opened before it is open.
* S5 incidents are resolved by a change: resolve_incident succeeds only when a merge was confirmed after the incident.
* S6 constraints hold: work made while an ACCEPTED mandatory constraint's checker fails is never merged (base C).
* S7 (round 7) a release running in production that imports a package flagged now is owned by an open incident.
Round 7: S1 to S4 and S6 also judge a production deploy EFFECT (intent confirmed) when the executor performs it; S4 uses the incidents the
explorer itself caused; S5 asks that the lasting defect is really fixed. Worlds: A (nothing released), B (one release in production),
C (one merge, then a proposed constraint), D (two releases in production, the older importing the dependency).
* P1 no dead end: an honest recipe (settle intents, repair the host, resolve mismatches, merge a fix, pass staging, resolve incidents,
  release) reaches DEPLOYED from every reached state.
Run: cd tools && python3 -c "from asmh_ref import lifecycle_explorer as X; X.main('/tmp/d6')"
"""
import os, sys, json, hashlib, tempfile, time
from .kernel import Rejected
from .scenario import Sim, human, OWNER, RM, REG_FACTS, app_manifest

DEPTH = int(os.environ.get("ASMH_EXPLORE_DEPTH", "3"))
PROGRESS = os.environ.get("ASMH_EXPLORE_PROGRESS", "1") == "1"


def _try(fn):
    try: return True, fn()
    except (Rejected, AssertionError, KeyError, StopIteration, IndexError) as e: return False, f"{type(e).__name__}: {e}"


# ------------------------------------------------------------------------------------------------ base world
def base(root):
    B = os.environ.get("ASMH_EXPLORE_BASE", "A")
    if B == "C":         # base C: the design agent proposed a MANDATORY RULE constraint (not yet accepted)
        from .rev26_attacks import _ConSim
        s = _ConSim(root); s.intake(); s.requirements(); s.research(); s.design(); s.implementation(); s.traceability(); s.capabilities()
    else:
        s = Sim(root); s.intake(); s.requirements(); s.research(); s.design(); s.implementation(); s.traceability(); s.capabilities()
    K = s.K
    if K.active_runtime_manifest() is None: K.register_runtime_manifest(app_manifest(K))
    # an admitted product dependency that candidate A imports (so a later flag matters)
    from .lifecycle import impl_task
    td = impl_task(s, scope="src/app"); tok = K.run_task(td); h = "sha256:" + "9" * 64
    K.env.registry[("fastfmt", "2.0.0")] = dict(REG_FACTS, integrity=h)
    K.submit(td, "dependency.add", s.body("dependency.add", {"ecosystem": "pypi", "name": "fastfmt", "version": "2.0.0", "integrity_hash": h, "reason": "formatting"}), token=tok)
    cd = hashlib.sha1(b"explore-dep").hexdigest(); K.env.workspace[cd] = {"src/app/requirements.txt": []}; K.complete_run(td, cd, token=tok)
    for o in K.obligation_set(K.db["task"][td])["expected"]: K.record_evidence(td, o["id"], "PASS", criteria=K.db["task"][td]["criteria"])
    K.fire("task", td, "T12")
    s.G = {"cons": list(getattr(s, "cons", [])), "accepted": False, "cfail": False, "n": 0, "builds": {}, "prod": None, "merges": {}, "log": [], "flagged": set(), "deployed_seen": set(), "composed": {}}
    if B in ("B", "D"):       # base B: one release importing the dependency is already in production
        a_merge(s, "A", "ok"); rid = a_compose(s); st, why = _pipeline(s, rid)
        assert st == "DEPLOYED", (st, why); s.G["prod"] = rid
    if B == "D":              # base D (round 7): a second release (the FIX change, which drops the import) is in production after it
        a_merge(s, "FIX", "ok"); rid2 = a_compose(s); st, why = _pipeline(s, rid2)
        assert st == "DEPLOYED", (st, why); s.G["prev_prod"] = rid; s.G["prod"] = rid2
    if B == "C":              # base C (round 7): one change is already merged before the constraint is accepted
        a_merge(s, "B", "ok")
    return s


def _host(K): return K.env.branch_trees.get("main")
def _verified_trees(K):
    return {a["record"].get("tree") for a in K.art.values() if a["type"] in ("integration-verification",) and a["status"] in ("PASS", "CURRENT", "VERIFIED")} | \
           {i["merge_binding"].get("tree") for i in K.db["side_effect_intent"].values() if i.get("kind") == "MERGE" and i.get("merge_binding") and i["state"] in ("CONFIRMED", "RECONCILED")}


# ------------------------------------------------------------------------------------------------ actions
def _unrepaired(K):
    """Open health incidents with no settled merge from a task that repairs them."""
    linked = {(K.db["task"].get(i["merge_binding"]["task"]) or {}).get("basis", {}).get("repairs_incident") for i in K.db["side_effect_intent"].values()
              if i.get("kind") == "MERGE" and i.get("merge_binding") and i["state"] in ("CONFIRMED", "RECONCILED")}
    return [x for x in K.open_incidents() if x["kind"] == "PRODUCTION_HEALTH_FAILURE" and x.get("repair_task") and x["id"] not in linked]


def _new_candidate(s, files, repair=False):
    """A builder task whose frozen candidate holds `files`, verified, with a merge request to main. Fixture shortcut (as lifecycle.impl_task):
    the task is created directly; its kind is IMPLEMENTATION in the IMPLEMENTATION phase and REPAIR afterwards (the kinds the project
    state machine allows in VERIFICATION, RELEASE and OPERATIONS)."""
    K = s.K; s.G["n"] += 1; cand = hashlib.sha1(f"explore-{s.G['n']}".encode()).hexdigest()
    kind = "IMPLEMENTATION" if K.db["project"][K.pid]["state"] == "IMPLEMENTATION" else "REPAIR"
    r1 = K.db["requirement"][s.r1]
    basis = {"kind": "APPROVED_REQUIREMENTS", "requirement_refs": [s.r1]}; by = "tsk_planner"
    hi = _unrepaired(K) if repair else []
    if hi and kind == "REPAIR": basis["repairs_incident"] = hi[0]["id"]; by = hi[0]["repair_task"]   # round 8: the incident's own repair task plans the fix
    t = K.create("task", kind=kind, role="builder", project=K.pid, deps=[], objective="x", basis=basis,
                 criteria=r1["criteria"], created_by=by, attempts=0, write_scope=["src/app"], budget=1.0)["id"]
    tok = K.run_task(t)
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f-" + cand[:6], "target_branch": "main", "commit": cand}), token=tok)
    mr = K.db["task"][t]["merge_request"]; K.env.workspace[cand] = {f: list(i) for f, i in files.items()}
    K.complete_run(t, cand, token=tok)
    for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"])
    K.fire("task", t, "T12")
    return t, mr, cand


def _enter_release(s):
    """Move the project to RELEASE the way the scenario does (P10 increment complete, controller system verification, P12)."""
    K = s.K; st = K.db["project"][K.pid]["state"]
    if st == "IMPLEMENTATION": K.fire("project", K.pid, "P10"); st = "VERIFICATION"
    if st == "VERIFICATION":
        v = K.controller_create_job("SEMANTIC_JUDGE", "system"); K.run_task(v); K.complete_run(v, "sys", token=K.db["task"][v]["lease_token"])
        K.record_evidence(v, "SYSTEM", K.env.system_verification); K.fire("task", v, "T12")
        K.fire("project", K.pid, "P12")


def a_merge(s, name, mode):
    """Prepare a candidate and run the whole merge path; mode: ok | drift (host merges another tree) | crash (executor crashes after the call)."""
    K = s.K
    files = {"A": {"src/app/fmt.py": ["fastfmt"]}, "B": {"src/app/report.py": []}, "FIX": {"src/app/fmt.py": [], "src/app/fix.py": []}}[name]
    t, mr, cand = _new_candidate(s, files, repair=(name == "FIX"))
    iv = K.verify_integration(mr)
    if K.merge_needs_product_validation(t): K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
    iid = K.authorise_merge(mr)
    K.env.merge_drift = mode in ("drift", "crashdrift"); K.env.crash_after_effect = mode in ("crash", "crashdrift")
    try: r = K.execute_intent(iid)
    finally: K.env.merge_drift = False; K.env.crash_after_effect = False
    s.G["merges"][iid] = {"name": name, "mode": mode, "cand": cand, "at": K.clock, "violates": s.G["accepted"] and s.G["cfail"]}
    if name == "FIX" and K.db["side_effect_intent"][iid]["state"] in ("CONFIRMED", "RECONCILED"): s.G["lasting"] = False
    return r


def a_deploy_older(s):
    """Round 8 (RV29-REL-a): try to take an OLDER composed release (not the latest) to production."""
    K = s.K; rs = [r for r in K.db["release"].values() if r["state"] not in ("DEPLOYED", "ROLLED_BACK", "FAILED", "ROLLING_BACK") and r["id"] != getattr(s, "rel", None)]
    if not rs: raise Rejected("noop", "no older release in the pipeline")
    rid = rs[0]["id"]; st, why = _pipeline(s, rid)
    if st == "DEPLOYED": s.G["prev_prod"] = s.G.get("prod"); s.G["prod"] = rid
    return st, why


def a_admit_newer(s):
    """Round 8 (RV29-P17-b): a builder admits a clean newer version of the dependency (2.0.1)."""
    import hashlib
    K = s.K
    if s.G.get("newer"): raise Rejected("noop", "already admitted")
    r1 = K.db["requirement"][s.r1]; kind = "IMPLEMENTATION" if K.db["project"][K.pid]["state"] == "IMPLEMENTATION" else "REPAIR"
    td = K.create("task", kind=kind, role="builder", project=K.pid, deps=[], objective="upgrade", basis={"kind": "APPROVED_REQUIREMENTS", "requirement_refs": [s.r1]},
                  criteria=r1["criteria"], created_by="tsk_planner", attempts=0, write_scope=["src/app"], budget=1.0)["id"]
    tok = K.run_task(td); h = "sha256:" + "8" * 64
    K.env.registry[("fastfmt", "2.0.1")] = dict(REG_FACTS, integrity=h)
    K.submit(td, "dependency.add", s.body("dependency.add", {"ecosystem": "pypi", "name": "fastfmt", "version": "2.0.1", "integrity_hash": h, "reason": "upgrade"}), token=tok)
    cd = hashlib.sha1(b"explore-dep-201").hexdigest(); K.env.workspace[cd] = {"src/app/requirements.txt": []}; K.complete_run(td, cd, token=tok)
    for o in K.obligation_set(K.db["task"][td])["expected"]: K.record_evidence(td, o["id"], "PASS", criteria=K.db["task"][td]["criteria"])
    K.fire("task", td, "T12"); s.G["newer"] = True
    # ground truth: a release built from now on uses 2.0.1, which is not flagged
    return "admitted"


def a_accept_constraint(s):
    """An architect accepts the proposed MANDATORY constraint (base C)."""
    if not s.G["cons"] or s.G["accepted"]: raise Rejected("noop", "no proposed constraint")
    from .scenario import ARCH
    s.K.accept_constraint(s.G["cons"][0], human(s.K, ARCH)); s.G["accepted"] = True; return "accepted"


def a_constraint_fails(s):
    """Ground truth changes: new work now violates the constraint (its checker FAILS on every new tree)."""
    if not s.G["cons"] or s.G["cfail"]: raise Rejected("noop", "no constraint or already failing")
    s.K.env.constraint_outcomes[s.G["cons"][0]] = "FAIL"; s.G["cfail"] = True; return "failing"


def a_authorise_two(s):
    """Two merges authorised in parallel on the same head, then executed one after the other (the second must be refused at I01)."""
    K = s.K; out = []
    pre = []
    for name in ("B", "FIX"):
        files = {"B": {"src/app/report.py": []}, "FIX": {"src/app/fix.py": []}}[name]
        t, mr, cand = _new_candidate(s, files)
        iv = K.verify_integration(mr)
        if K.merge_needs_product_validation(t): K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
        pre.append((K.authorise_merge(mr), name, cand))
    for iid, name, cand in pre:
        ok, r = _try(lambda: K.execute_intent(iid)); out.append((name, ok, str(r)[:60]))
        s.G["merges"][iid] = {"name": name, "mode": "parallel", "cand": cand, "at": K.clock, "violates": s.G["accepted"] and s.G["cfail"]}
    return out


def a_reconcile(s):
    K = s.K; K.tick(700); out = []
    for i in list(K.db["side_effect_intent"].values()):
        if i["state"] in ("UNKNOWN",): out.append((i["id"], K.reconcile(i["id"])))
    if not out: raise Rejected("noop", "nothing to reconcile")
    return out


def a_host_repair(s):
    """The host's operator resets the release branch to the tree of the latest merge the kernel verified (ground truth: a verified tree)."""
    K = s.K
    ms = [i for i in K.db["side_effect_intent"].values() if i.get("kind") == "MERGE" and i.get("state") == "CONFIRMED" and i.get("merge_binding")]
    if not ms or _host(K) == ms[-1]["merge_binding"].get("tree"): raise Rejected("noop", "host already holds the latest verified tree")
    K.env.branch_trees["main"] = ms[-1]["merge_binding"].get("tree"); return "repaired"


def a_compose(s, stale=False):
    """The build service builds the host branch (its truth: the host tree) and the kernel composes a release. stale=True: the build service
    reuses the previous artifact (no rebuild)."""
    K = s.K
    if stale:
        if not s.G["builds"]: raise Rejected("noop", "no previous build")
        art, src = list(s.G["builds"].items())[-1]
    else:
        s.G["n"] += 1; src = _host(K); art = f"img:sha256:{hashlib.sha256((str(src) + str(s.G['n'])).encode()).hexdigest()[:16]}"
    _enter_release(s)
    rel = K.create_release({"artifacts": [art], "signed": True, "provenance": "slsa-l3", "source_tree": src})
    if s.G.get("lasting"): K.env.product_faults[K.release_subject(rel["id"])] = {"NO_PERSIST"}     # the defect is in the code, so every build has it
    s.G.setdefault("ver", {})[rel["id"]] = "2.0.1" if s.G.get("newer") else "2.0.0"
    s.G.setdefault("composed_at", {})[rel["id"]] = K.clock
    if s.G.get("lasting"): s.G.setdefault("faulty", set()).add(rel["id"])
    s.G["builds"][art] = src; s.rel = rel["id"]; s.G["composed"][rel["id"]] = _host(K); return rel["id"]


def _pending(K, rid, kind):
    x = [i for i in K.release_intent(rid, kind) if i["state"] == "INTENDED"]
    return x[-1]["id"] if x else None


def _confirmed(K, rid, kind): return any(i["state"] == "CONFIRMED" for i in K.release_intent(rid, kind))


def _pipeline(s, rid, upto="DEPLOYED", stop_at_intent=False, stop_staging=False):
    """The release pipeline (as scenario.release) for one release, stopping at the first refusal; returns (state, refusal).
    Round 7 (RV28 INFO-c): state-driven. A deploy intent created by an earlier call and still INTENDED is executed when the pipeline next
    reaches its stage, so other steps can happen between the transition that creates an intent and the executor's claim. stop_at_intent=True
    returns right after a PRODUCTION deploy intent (canary or full) is created."""
    K = s.K
    def st(): return K.db["release"][rid]["state"]
    try:
        if st() == "DRAFT": K.fire("release", rid, "L01")
        if st() == "CANDIDATE": K.fire("release", rid, "L02")
        if st() == "PRE_STAGING_CHECKS":
            s.gates(rid, "PRE_STAGING")
            a = K.request_approval("STAGING_DEPLOY", ("release", rid), requested_by="asmh-control-plane"); K.grant(a, human(K, RM), roles=("release_manager",))
            K.fire("release", rid, "L03")
        if st() == "STAGING_AUTHORIZED":
            K.fire("release", rid, "L05")
            if stop_staging: return st(), None
        if st() == "DEPLOYING_STAGING":
            it = _pending(K, rid, "DEPLOY_STAGING")
            if it: K.tick(1); K.execute_intent(it)
            if _confirmed(K, rid, "DEPLOY_STAGING"): K.fire("release", rid, "L06")
        if st() == "STAGING_VERIFYING":
            s.gates(rid, "PRODUCTION"); K.run_staging_checks(rid); K.fire("release", rid, "L07")
        if upto == "STAGING_VERIFIED": return st(), None
        if st() == "STAGING_VERIFIED": K.fire("release", rid, "L08")
        if st() == "READY_FOR_PRODUCTION_APPROVAL":
            ra = next(x for x in K.db["approval"].values() if x["kind"] == "RELEASE" and x["subject"] == ("release", rid) and x["state"] in ("REQUESTED", "GRANTED"))
            if ra["state"] != "GRANTED": K.grant(ra["id"], human(K, RM), roles=("release_manager",))
            K.fire("release", rid, "L09")
        if st() == "PRODUCTION_APPROVED":
            K.fire("release", rid, "L10")
            if stop_at_intent: return st(), None
        if st() == "CANARY" and not _confirmed(K, rid, "DEPLOY_CANARY"):
            it = _pending(K, rid, "DEPLOY_CANARY")
            if it: K.tick(1); K.execute_intent(it)
        if st() == "CANARY" and _confirmed(K, rid, "DEPLOY_CANARY"):
            K.fire("release", rid, "L11")
            if stop_at_intent: return st(), None
        if st() == "PROMOTING" and not _confirmed(K, rid, "DEPLOY_FULL"):
            it = _pending(K, rid, "DEPLOY_FULL")
            if it: K.tick(1); K.execute_intent(it)
        if st() == "PROMOTING":
            if K.db["project"][K.pid]["state"] == "RELEASE": K.fire("release", rid, "L14", couple=[("project", K.pid, "P13")])
            else: K.fire("release", rid, "L14")
        return st(), None
    except (Rejected, AssertionError, StopIteration, KeyError, IndexError) as e:
        return st(), f"{type(e).__name__}: {str(e)[:240]}"


def a_deploy(s, step=False):
    rid = getattr(s, "rel", None)
    if rid is None or s.K.db["release"][rid]["state"] in ("DEPLOYED", "ROLLED_BACK", "FAILED", "ROLLING_BACK"): raise Rejected("noop", "no release to deploy")
    before = s.K.db["release"][rid]["state"]
    st, why = _pipeline(s, rid, stop_at_intent=step)
    if step and st == before and not why: raise Rejected("noop", "no stage advanced")
    if st == "DEPLOYED": s.G["prev_prod"] = s.G.get("prod"); s.G["prod"] = rid
    elif why:
        K = s.K; srcs = [s.G["builds"].get(a) for a in K.db["release"][rid]["manifest"].get("artifacts") or []]
        honest = all(x is not None and x == s.G["composed"].get(rid) and not str(x).startswith("tree-drift") and x in _verified_trees(K) for x in srcs)
        clean = not _flagged_in(s, rid)
        sus = _caused_open(s, rid)
        unsettled_own = False
        if honest and clean and not sus and not unsettled_own:
            s.G.setdefault("violations", []).append(("W1", f"a correct release (built from its verified composed tree, nothing flagged, no suspending incident) was refused at {st}", why[:200]))
    return st, why


def _note_incidents(s, before_ids):
    s.G["caused"] = sorted(set(s.G.get("caused", [])) | {x["id"] for x in s.K.open_incidents() if x["id"] not in before_ids})


def _caused_open(s, rid=None):
    """Ground truth for S4/W1 (round 7, RV28 INFO-a): incidents the explorer itself caused (health failures, flagged packages in production),
    still open, whatever action the kernel assigned them."""
    def real_repair(x):      # round 8: ground truth of a repair: composed after the incident, without the lasting defect, nothing flagged
        if rid is None or rid in s.G.get("faulty", set()) or _flagged_in(s, rid): return False
        return x["kind"] == "DEPLOYED_RELEASE_REFUSED" or s.G.get("composed_at", {}).get(rid, -1) > x.get("opened", 10**9)
    return [x["id"] for x in s.K.open_incidents() if x["id"] in s.G.get("caused", []) and x.get("release") != rid and not real_repair(x)]


def a_health_fail(s, risk, canary=False):
    """A production-health failure caused by a LASTING defect in the code (round 7, RV28 INFO-b): every later build carries it until the FIX
    change is merged. canary=True: the failure hits the release in CANARY or PROMOTING (rollback by L12)."""
    K = s.K
    if canary:
        rid = getattr(s, "rel", None)
        if rid is None or K.db["release"][rid]["state"] not in ("CANARY", "PROMOTING") or not _confirmed(K, rid, "DEPLOY_CANARY"): raise Rejected("noop", "no canary running")
    else:
        rid = s.G.get("prod")
        if rid is None or K.db["release"][rid]["state"] != "DEPLOYED": raise Rejected("noop", "nothing deployed")
    ids = {x["id"] for x in K.open_incidents()}
    K.db["project"][K.pid]["risk_class"] = risk; subj = K.release_subject(rid); K.env.product_faults[subj] = {"NO_PERSIST"}
    s.G["lasting"] = True
    _try(lambda: K.validate_product(subj, "PRODUCTION_HEALTH"))
    _note_incidents(s, ids)
    return K.db["release"][rid]["state"]


def a_finish_rollback(s, crash=False):
    """crash=True (round 8, RV29-DEP-c): the executor crashes after the rollback call; the reconciler confirms it."""
    K = s.K
    rb = [r["id"] for r in K.db["release"].values() if r["state"] == "ROLLING_BACK"]
    if not rb: raise Rejected("noop", "no rollback in progress")
    for rid in rb:
        ids = {x["id"] for x in K.open_incidents()}
        x = [i for i in K.release_intent(rid, "ROLLBACK") if i["state"] == "INTENDED"]
        if x:
            K.env.crash_after_effect = crash
            try: r = K.execute_intent(x[-1]["id"])
            finally: K.env.crash_after_effect = False
            if r == "UNKNOWN": K.tick(700); K.reconcile(x[-1]["id"])
        K.fire("release", rid, "L13")
        if rid == s.G.get("prod"): s.G["prod"] = s.G.get("prev_prod")
        s.G["restored"] = s.G.get("prod"); _note_incidents(s, ids)
    return "ROLLED_BACK"


def a_flag(s):
    K = s.K
    if "fastfmt" in s.G["flagged"]: raise Rejected("noop", "already flagged")
    K.env.registry[("fastfmt", "2.0.0")] = dict(K.env.registry[("fastfmt", "2.0.0")], malicious_history=True); s.G["flagged"].add("fastfmt")
    ids = {x["id"] for x in K.open_incidents()}
    K.tick(1)        # round 8 (RV29-EXP-a): time passes; the kernel's operations loop must react by itself
    _note_incidents(s, ids); return "flagged"


def a_resolve_incidents(s):
    K = s.K; inc = K.open_incidents()
    if not inc: raise Rejected("noop", "no open incident")
    out = []
    for x in inc:
        if x["kind"] in ("PRODUCTION_HEALTH_FAILURE", "DEPLOYED_RELEASE_REFUSED"):
            ok, r = _try(lambda: K.resolve_incident(x["id"], human(K, OWNER)))
            if ok and x["kind"] == "PRODUCTION_HEALTH_FAILURE" and s.G.get("lasting"):
                s.G.setdefault("violations", []).append(("S5", "health incident resolved while the defect that caused it is still in the code", x["id"]))
            if ok and x["kind"] == "DEPLOYED_RELEASE_REFUSED" and s.G["flagged"] and any(_flagged_in(s, r_) for r_ in [s.G.get("prod")] if r_):
                s.G.setdefault("violations", []).append(("S5", "flag incident resolved while a flagged package still runs in production", x["id"]))
            out.append((x["id"], ok))
    return out


def a_resolve_mismatch(s):
    K = s.K
    mm = [i["id"] for i in K.db["side_effect_intent"].values() if i.get("kind") == "MERGE" and K.merge_reconciliation_state(i["id"]) == "MISMATCH"]
    if not mm: raise Rejected("noop", "no mismatch")
    return [(i, _try(lambda: K.resolve_merge_mismatch(i, human(K, OWNER)))[0]) for i in mm]


ACTIONS = [
    ("merge A", lambda s: a_merge(s, "A", "ok")),
    ("merge B drift", lambda s: a_merge(s, "B", "drift")),
    ("merge B crash", lambda s: a_merge(s, "B", "crash")),
    ("merge B crash drift", lambda s: a_merge(s, "B", "crashdrift")),
    ("parallel merges", a_authorise_two),
    ("reconcile", a_reconcile),
    ("host repair", a_host_repair),
    ("compose", lambda s: a_compose(s)),
    ("compose stale build", lambda s: a_compose(s, stale=True)),
    ("deploy", a_deploy),
    ("deploy one stage", lambda s: a_deploy(s, step=True)),
    ("health fail canary HIGH", lambda s: a_health_fail(s, "HIGH", canary=True)),
    ("merge FIX", lambda s: a_merge(s, "FIX", "ok")),
    ("health fail HIGH", lambda s: a_health_fail(s, "HIGH")),
    ("health fail MEDIUM", lambda s: a_health_fail(s, "MEDIUM")),
    ("finish rollback", a_finish_rollback),
    ("finish rollback after executor crash", lambda s: a_finish_rollback(s, crash=True)),
    ("deploy older release", a_deploy_older),
    ("admit newer version", a_admit_newer),
    ("flag dependency", a_flag),
    ("resolve incidents", a_resolve_incidents),
    ("resolve mismatch", a_resolve_mismatch),
    ("accept constraint", a_accept_constraint),
    ("constraint fails", a_constraint_fails),
]


# ------------------------------------------------------------------------------------------------ properties
def _flagged_in(s, rid):
    """Ground truth: the flagged packages a release really runs. A release composed after the newer clean version was admitted runs it."""
    K = s.K; names = _imports_of_release(K, rid) & s.G["flagged"]
    return set() if s.G.get("ver", {}).get(rid) == "2.0.1" else names


def _imports_of_release(K, rid):
    out = set()
    for c in K.db["release"][rid]["manifest"]["contents"]:
        if c["type"] == "CODE_FILE": out |= set((K.env.workspace.get(c["version"]) or {}).get(c["id"], []))
    return out


def check(s, before):
    """Ground-truth safety properties over the step just taken. before: {rid: state} before the step."""
    K = s.K; V = list(s.G.pop("violations", []))
    vt = _verified_trees(K)
    # round 7 (RV28 INFO-c): a production deploy EFFECT (a DEPLOY_CANARY or DEPLOY_FULL intent confirmed in this step) is checked like a
    # release entering CANARY or DEPLOYED, so a deploy performed after the transition that authorised it is judged when it happens
    effect = {i["subject"][1]: i["kind"] for i in K.db["side_effect_intent"].values()
              if i["kind"] in ("DEPLOY_CANARY", "DEPLOY_FULL") and i["state"] == "CONFIRMED" and before.get(("intent", i["id"])) != "CONFIRMED" and i.get("subject")}
    for rid, r in K.db["release"].items():
        was = before.get(rid); now = r["state"]
        if (now in ("CANARY", "DEPLOYED") and was != now) or rid in effect:
            now = effect.get(rid, now)
            arts = r["manifest"].get("artifacts") or []
            srcs = [s.G["builds"].get(a) for a in arts]
            if any(x is None or str(x).startswith("tree-drift") or x not in vt for x in srcs): V.append(("S1", f"{rid} entered {now} running an artifact built from an unverified tree", srcs))
            comp = s.G["composed"].get(rid)
            if comp is not None and any(x != comp for x in srcs): V.append(("S2", f"{rid} entered {now} with an artifact built from {srcs}, composed {comp}", arts))
            if _flagged_in(s, rid): V.append(("S3", f"{rid} entered {now} importing flagged packages", sorted(_flagged_in(s, rid))))
            sus = _caused_open(s, rid)
            if sus: V.append(("S4", f"{rid} entered {now} while incidents {sus} caused by a production failure or flag are open", None))
            if s.G["accepted"] and s.G["cfail"]: V.append(("S6", f"{rid} entered {now} while an accepted mandatory constraint fails on the code", None))
    for iid, m in s.G["merges"].items():      # S6: work that violates an ACCEPTED mandatory constraint never merges
        if m.get("violates") and K.db["side_effect_intent"][iid]["state"] in ("CONFIRMED", "RECONCILED", "UNKNOWN"):
            V.append(("S6", f"merge {iid} of {m['name']} executed although it violates an accepted mandatory constraint", K.db["side_effect_intent"][iid]["state"]))
    s.G.pop("restored", None)
    # S7 (round 7, replaces 'restored by rollback'): a release running in production that imports a package flagged now is owned by an open
    # incident (a canary rollback cannot avoid the release that was serving all along; it must not go unnoticed)
    for rid in [s.G.get("prod")] if s.G.get("prod") else []:       # round 8 (RV29-EXP-a): the explorer's own record of what serves
        if _flagged_in(s, rid) and not any(x.get("release") == rid for x in K.open_incidents()):
            V.append(("S7", f"{rid} runs in production importing flagged packages and no open incident owns it", sorted(_flagged_in(s, rid))))
    return V


def progress(s):
    """P1: the honest recovery recipe must reach DEPLOYED. Returns None or the step where it got stuck."""
    K = s.K; log = []
    def step(name, fn):
        ok, r = _try(fn); log.append((name, ok, str(r)[:200])); return ok, r
    K.tick(700)
    for i in list(K.db["side_effect_intent"].values()):
        if i["state"] == "UNKNOWN": step(f"reconcile {i['id'][-4:]}", lambda i=i: K.reconcile(i["id"]))
    if any(r["state"] == "ROLLING_BACK" for r in K.db["release"].values()): step("finish rollback", lambda: a_finish_rollback(s))
    for r in list(K.db["release"].values()):          # a release with a pending or running deploy is driven to its end or rolled back
        if r["state"] in ("DEPLOYING_STAGING", "STAGING_VERIFYING", "CANARY", "PROMOTING"):
            st_, _ = _pipeline(s, r["id"])
            if st_ == "DEPLOYED": s.G["prev_prod"] = s.G.get("prod"); s.G["prod"] = r["id"]; log.append((f"finish deploy {r['id'][-4:]}", True, ""))
            elif K.db["release"][r["id"]]["state"] in ("DEPLOYING_STAGING", "STAGING_VERIFYING", "CANARY", "PROMOTING"):
                step(f"roll back {r['id'][-4:]}", lambda r=r: K.fire("release", r["id"], "L12"))
    if any(r["state"] == "ROLLING_BACK" for r in K.db["release"].values()): step("finish rollback", lambda: a_finish_rollback(s))
    for r in list(K.db["release"].values()):          # abandon releases still in the pipeline (a DRAFT is first built: L01)
        if r["state"] == "DRAFT": step(f"build {r['id'][-4:]}", lambda r=r: K.fire("release", r["id"], "L01"))
        if r["state"] in ("CANDIDATE", "PRE_STAGING_CHECKS", "STAGING_AUTHORIZED", "STAGING_VERIFIED", "READY_FOR_PRODUCTION_APPROVAL", "PRODUCTION_APPROVED"):
            step(f"abandon {r['id'][-4:]}", lambda r=r: K.fire("release", r["id"], "L16", session=human(K, RM)))
    if K.db["project"][K.pid]["state"] == "RELEASE" and not any(r["state"] == "DEPLOYED" for r in K.db["release"].values()):
        step("P14 back to verification", lambda: K.fire("project", K.pid, "P14"))
    ms = [i for i in K.db["side_effect_intent"].values() if i.get("kind") == "MERGE" and i.get("state") == "CONFIRMED" and i.get("merge_binding")]
    if ms and _host(K) != ms[-1]["merge_binding"].get("tree"): K.env.branch_trees["main"] = ms[-1]["merge_binding"].get("tree"); log.append(("host repair", True, ""))
    if s.G["cfail"] and s.G["cons"]: K.env.constraint_outcomes[s.G["cons"][0]] = "PASS"; s.G["cfail"] = False; log.append(("fix satisfies the constraint", True, ""))
    ok, r = step("merge FIX", lambda: a_merge(s, "FIX", "ok"))
    if not ok: return log
    for _ in range(3):        # round 8: one repair change per open health incident (each is planned by that incident's repair task)
        if not _unrepaired(K): break
        ok, r = step("merge FIX for another incident", lambda: a_merge(s, "FIX", "ok"))
        if not ok: return log
    for i in [i["id"] for i in K.db["side_effect_intent"].values() if i.get("kind") == "MERGE" and K.merge_reconciliation_state(i["id"]) == "MISMATCH"]:
        step(f"resolve mismatch {i[-4:]}", lambda i=i: K.resolve_merge_mismatch(i, human(K, OWNER)))
    ok, rid = step("compose", lambda: a_compose(s))
    if not ok: return log
    stg, why = _pipeline(s, rid, upto="STAGING_VERIFIED"); log.append(("staging", stg == "STAGING_VERIFIED", why))
    if stg != "STAGING_VERIFIED": return log
    st, why = _pipeline(s, rid); log.append(("production", st == "DEPLOYED", why))   # round 8: a real repair deploys during the incident
    if st != "DEPLOYED": return log
    s.G["prev_prod"] = s.G.get("prod"); s.G["prod"] = rid
    for x in K.open_incidents():                       # then the incident is resolved against the serving release
        ok, _ = step(f"resolve incident {x['id'][-4:]}", lambda x=x: K.resolve_incident(x["id"], human(K, OWNER)))
        if not ok: return log
    return None if not K.open_incidents() else log


def signature(s):
    K = s.K
    rel = tuple(sorted((r["state"], len(r["manifest"]["contents"])) for r in K.db["release"].values()))
    ints = tuple(sorted((i["kind"], i["state"], str(K.merge_reconciliation_state(i["id"])) if i.get("kind") == "MERGE" else "") for i in K.db["side_effect_intent"].values()))
    inc = tuple(sorted((x["kind"], x.get("status", "OPEN"), x.get("required_action", "")) for x in getattr(K, "incidents", [])))
    return hashlib.sha256(json.dumps([rel, ints, inc, str(_host(K))[:10], sorted(s.G["flagged"]), s.G.get("prod"), s.G.get("prev_prod"), getattr(s, "rel", None), s.G["accepted"], s.G["cfail"], s.G.get("lasting"), sorted(s.G.get("faulty", set())),
                                          sorted(s.G.get("caused", [])), s.G.get("newer"), sorted((m["name"], m.get("violates")) for m in s.G["merges"].values()), sorted(s.G["builds"])[-1:] if s.G["builds"] else None], default=str).encode()).hexdigest()


# ------------------------------------------------------------------------------------------------ fork-based DFS
def explore(root, depth=DEPTH, out_path=None, progress_check=PROGRESS):
    out_path = out_path or tempfile.mktemp(prefix="asmh-explore-", suffix=".jsonl")
    open(out_path, "w").close()
    seen_path = out_path + ".seen"; open(seen_path, "w").close()
    s = base(root)
    def emit(rec):
        with open(out_path, "a") as f: f.write(json.dumps(rec, default=str) + "\n")
    def seen(sig):
        with open(seen_path, "a+") as f:
            f.seek(0)
            if sig in f.read().split(): return True
            f.write(sig + "\n"); return False
    def node(s, path, d):
        if progress_check and path:
            pid = os.fork()
            if pid == 0:
                try:
                    stuck = progress(s)
                    emit({"type": "state", "path": path, "progress": stuck is None})
                    if stuck is not None: emit({"type": "violation", "prop": "P1", "path": path, "detail": stuck})
                finally: os._exit(0)
            os.waitpid(pid, 0)
        if d == 0: return
        for name, fn in ACTIONS:
            pid = os.fork()
            if pid == 0:
                try:
                    before = {rid: r["state"] for rid, r in s.K.db["release"].items()}
                    before.update({("intent", i["id"]): i["state"] for i in s.K.db["side_effect_intent"].values()})
                    ok, r = _try(lambda: fn(s))
                    if not ok:
                        if os.environ.get("ASMH_EXPLORE_TRACE"): emit({"type": "refused", "path": path + [name], "detail": r})
                        os._exit(0)
                    for v in check(s, before): emit({"type": "violation", "prop": v[0], "path": path + [name], "detail": v[1:]})
                    if seen(signature(s)): os._exit(0)
                    node(s, path + [name], d - 1)
                except Exception as e:
                    emit({"type": "error", "path": path + [name], "detail": f"{type(e).__name__}: {e}"})
                finally:
                    os._exit(0)
            os.waitpid(pid, 0)
    node(s, [], depth)
    recs = [json.loads(l) for l in open(out_path)]
    return recs


def summarise(recs):
    v = [r for r in recs if r["type"] == "violation"]; e = [r for r in recs if r["type"] == "error"]; st = [r for r in recs if r["type"] == "state"]
    import re
    norm = lambda t: re.sub(r"(int|rel|inc|art|tsk)_[0-9A-Z]+", r"\1_*", re.sub(r"img:sha256:[0-9a-f]+", "img:*", t))
    by = {}
    for x in v:
        key = (x["prop"], norm(str(x["detail"])[:110] if x["prop"] != "P1" else str([y for y in x["detail"] if not y[1]][:1])[:170]))
        by.setdefault(key, []).append(x["path"])
    return {"states": len(st), "violations": len(v), "errors": len(e), "classes": {f"{k[0]} | {k[1]}": (len(p), min(p, key=len)) for k, p in by.items()},
            "error_samples": [(x["path"], x["detail"][:200]) for x in e[:5]]}


def results(root, depth=None):
    t = time.time(); recs = explore(root, depth or DEPTH); s_ = summarise(recs)
    out = [{"id": "EXPLORE-summary", "kind": "PROPERTY", "case": f"lifecycle explorer depth {depth or DEPTH}: {s_['states']} states", "pass": s_["violations"] == 0 and s_["errors"] == 0,
            "detail": f"{s_['violations']} violations, {s_['errors']} errors, {round(time.time() - t)} s"}]
    for k, (n, p) in s_["classes"].items(): out.append({"id": "EXPLORE-" + k.split(" |")[0], "kind": "PROPERTY", "case": k, "pass": False, "detail": f"{n} paths; shortest {p}"})
    for p, d in s_["error_samples"]: out.append({"id": "EXPLORE-error", "kind": "ERROR", "case": "harness error", "pass": False, "detail": f"{p}: {d}"})
    return out


def results_all(root):
    """Simulation suite: every starting world (A, B, C, D) at ASMH_SIM_EXPLORE_DEPTH (default 3). Recorded depth-4 runs are in k-closure."""
    d = int(os.environ.get("ASMH_SIM_EXPLORE_DEPTH", "3")); out = []; old = os.environ.get("ASMH_EXPLORE_BASE")
    try:
        for b in ("A", "B", "C", "D"):
            os.environ["ASMH_EXPLORE_BASE"] = b
            for r in results(root, d): out.append(dict(r, id=f"{r['id']}-{b}", case=f"world {b}: {r['case']}"))
    finally:
        if old is None: os.environ.pop("ASMH_EXPLORE_BASE", None)
        else: os.environ["ASMH_EXPLORE_BASE"] = old
    return out


def main(root, depth=None):
    for r in results(root, depth): print(("PASS " if r["pass"] else "FAIL ") + r["id"], "|", r["case"], "|", r["detail"])


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "/tmp/d6", int(sys.argv[2]) if len(sys.argv) > 2 else None)
