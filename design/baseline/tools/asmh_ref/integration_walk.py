"""Draft.6 r2: end-to-end integration walk-through (Prateek, 10 Dec 2026: "we took lots of things, but working them together we need to
ensure properly"). One request goes through the main lifecycle (intake to two DEPLOYED releases with a requirement change and a repair).
Then two kinds of checks run over the FINAL kernel state:

1. Component participation: which of the 20 frozen components left controller-owned records on this path; components the reference
   kernel does not model are listed as NOT_MODELLED (never counted as exercised).
2. Cross-component invariants: properties that no single component can check alone, because they join records written by different
   components (merge controller vs release pipeline, verifier vs digital thread, requirements vs product validation, and so on). A failure
   here is an ARCHITECTURE BUG: each part may be correct alone and still the parts do not fit together.

The first run of this walk-through found one: the release pipeline (C15) composed a release from every SUCCEEDED candidate, not from what
the integration controller (C03/C11) merged, so a verified-but-refused or never-merged candidate shipped (INV-X1). Fixed in create_release.
"""
import json
from .scenario import run_main
from . import semantic as S, product_validation as PV

COMPONENTS = {
    "C01": ("Integrations", lambda K: any(i.get("kind") == "MERGE" and i.get("state") == "CONFIRMED" for i in K.db["side_effect_intent"].values())),
    "C02": ("Durable workflow engine", lambda K: len(K.log) > 0 and len(K.db["task"]) > 0),
    "C03": ("Task graph and scheduler", lambda K: bool(getattr(K, "planning", None)) and any(t["kind"] == "IMPLEMENTATION" for t in K.db["task"].values())),
    "C04": ("Policy engine", lambda K: any((i.get("merge_binding") or {}).get("policy_version") for i in K.db["side_effect_intent"].values())),
    "C05": ("Model router", None),
    "C06": ("Requirements", lambda K: any(r["state"] == "APPROVED" for r in K.db["requirement"].values())),
    "C07": ("Product discovery", lambda K: bool(K.arts("discovery-report"))),
    "C08": ("Repository understanding", lambda K: bool(K.arts("repository-index"))),
    "C09": ("Risk-based research", lambda K: bool(K.arts("research-plan")) and bool(K.arts("claim-ledger"))),
    "C10": ("Architecture and contracts", lambda K: bool(K.arts("design-compilation")) and bool(K.arts("adr"))),
    "C11": ("Coding workers and runtime adapters", lambda K: any(t.get("candidate") for t in K.db["task"].values() if t["kind"] in ("IMPLEMENTATION", "REPAIR"))),
    "C12": ("Context manager", None),
    "C13": ("Independent verifier", lambda K: any(e["signed"] for e in K.evidence.values()) and bool(K.arts("product-validation-session"))),
    "C14": ("Release gate", lambda K: any(g["state"] == "PASS" for g in K.db["gate"].values())),
    "C15": ("Release pipeline", lambda K: any(r["state"] == "DEPLOYED" for r in K.db["release"].values())),
    "C16": ("Operations loop", lambda K: any(r["state"] == "DEPLOYED" for r in K.db["release"].values()) and K.db["project"][K.pid]["state"] in ("OPERATIONS", "IMPLEMENTATION", "RELEASE")),
    "C17": ("Evals and telemetry", lambda K: sum(K.rules_applied.values()) > 0),
    "C18": ("Digital thread", lambda K: bool(K.links) and bool(K.arts("trace-validation-report"))),
    "C19": ("Security foundation", lambda K: bool(K.arts("middleware-manifest"))),
    "C20": ("Organisational knowledge", None),
}


def invariants(K):
    """Cross-component invariants over the final state. Returns [(id, title, ok, detail)]."""
    out = []
    merges = [i for i in K.db["side_effect_intent"].values() if i.get("kind") == "MERGE" and i.get("state") == "CONFIRMED"]
    merged_commits = {i["merge_binding"]["commit"] for i in merges if i["merge_binding"].get("target_branch") == K.release_branch}   # round 3: release branch only
    # X1: release contents are exactly the merged tree (C03/C11 merge controller -> C15 release pipeline).
    # Round 4 (RV25-INT-c: X1 recomputed the composition exactly as create_release does): this oracle is computed independently. It reads the
    # RAW workspace the builder produced (env.workspace, not the controller's code store), the intents in confirmation order, and the merge
    # reconciliation records (a merge whose host tree was reconciled as MISMATCH must never ship).
    mism = {a["record"].get("intent") for a in K.art.values() if a.get("type") == "merge-reconciliation" and a.get("status") == "MISMATCH"}
    good = [i for i in merges if i["merge_binding"].get("target_branch") == "main" and i["id"] not in mism]
    good_commits = {i["merge_binding"]["commit"] for i in good}
    bad = []
    rels = list(K.db["release"].values())
    for r in rels:
        for c in r["manifest"]["contents"]:
            if c["type"] != "CODE_FILE": continue
            if c["version"] not in good_commits: bad.append((r["id"], c["id"], c["version"][:8], "not a confirmed, reconciled release-branch merge"))
            elif c["id"] not in (K.env.workspace.get(c["version"]) or {}): bad.append((r["id"], c["id"], "file not in the merged candidate's workspace"))
        files = [c["id"] for c in r["manifest"]["contents"] if c["type"] == "CODE_FILE"]
        if len(files) != len(set(files)): bad.append((r["id"], "duplicate file versions"))
    if rels and good:
        exp = {}
        for i in good:
            for f in (K.env.workspace.get(i["merge_binding"]["commit"]) or {}): exp[f] = i["merge_binding"]["commit"]
        last = rels[-1]; got = {c["id"]: c["version"] for c in last["manifest"]["contents"] if c["type"] == "CODE_FILE"}
        if got != exp: bad.append((last["id"], "latest release differs from the independently composed tree", sorted(set(exp.items()) ^ set(got.items()))[:4]))
    # round 5 (RV26-WALK-a): what the HOST holds. The release branch on the host must hold the tree bound by its latest confirmed merge
    # unless a later reconciliation recorded the drift (an unrecorded difference is an unverified tree the next build would ship)
    lastm = [i for i in merges if i["merge_binding"].get("target_branch") == "main"]
    if lastm and K.env.branch_trees.get("main") != lastm[-1]["merge_binding"].get("tree") and not any(
            a.get("type") == "merge-reconciliation" and a["record"].get("intent") == lastm[-1]["id"] and a["status"] == "MISMATCH" for a in K.art.values()):
        bad.append(("host", "the release branch holds a tree no merge verified and no reconciliation recorded"))
    out.append(("X1", "every code file in a release comes from a CONFIRMED release-branch MERGE not reconciled as MISMATCH, and the latest release equals the tree composed independently from the raw workspaces (merge controller -> reconciler -> release pipeline)", not bad, bad[:4]))
    # X2: every merge binding refers to evidence that exists, is signed, controller-observed and of the merged candidate (verifier -> merge)
    bad = []
    for i in merges:
        b = i["merge_binding"]
        for e in b["evidence"]:
            ev = K.evidence.get(e)
            if not ev or not ev["signed"] or ev["candidate"] != b["commit"] or ev["task"] != b["task"]: bad.append((i["id"], e))
        if not b.get("integration"): bad.append((i["id"], "no integration verification"))
    out.append(("X2", "every merge is bound to signed controller evidence of the merged candidate and to an integration verification of the merge tree", not bad, bad[:4]))
    # X3: every DEPLOYED release had a PASS RELEASE_CANDIDATE product validation of its exact artifacts (verifier -> release gate)
    bad = []
    # observed AT the moment of deploy (L14), because a later requirement change correctly makes an earlier release's evidence stale
    seen = getattr(K, "_walk_deploy_obs", {})
    for r in K.db["release"].values():
        if r["state"] != "DEPLOYED": continue
        o = seen.get(r["id"])
        if not o or not all(o.values()): bad.append((r["id"], o))
    out.append(("X3", "every DEPLOYED release had a PASS RELEASE_CANDIDATE product validation of its exact artifacts (verifier -> gate -> pipeline)", not bad, bad))
    # X4: the active runtime manifest covers every mandatory criterion of the CURRENT approved requirements with QA-attested obligations
    m = K.active_runtime_manifest(); bad = []
    if m is None: bad.append("no active manifest bound to the current requirements")
    else:
        man = m["record"]["manifest"]
        obl = list(man.get("journeys") or []) + list(man.get("checks") or [])
        cov = {c for o in obl if o.get("mandatory", True) and K.obligation_digest(o) in K.qa_obligations for c in o.get("criteria", [])}
        bad = sorted(set(K._mandatory_criteria()) - cov)
    out.append(("X4", "the active runtime manifest covers every mandatory criterion of the current requirements with QA-attested obligations (requirements -> verifier)", not bad, bad))
    # X5: the approved design and the manifest agree on durable state (architecture -> verifier). Round 4 (RV25-INT-c): an independent
    # oracle besides design_state: any interface that is a data entity, has state effects, uses a writing HTTP verb or whose semantics speak of
    # persisting, storing, saving, updating or deleting counts as durable state.
    ds = PV.design_state(K._approved_interfaces())
    def _writes(i):
        sem = i.get("semantics") or {}; sig = i.get("signature") or {}; txt = json.dumps(sem, sort_keys=True).lower()
        return (i.get("kind") == "DATA_ENTITY" or bool(sem.get("state_effects")) or str(sig.get("operation", "")).split(" ")[0].upper() in ("POST", "PUT", "PATCH", "DELETE")
                or any(w in txt for w in ("persist", "store", "save", "update", "delet", "insert", "write")))
    indep = any(_writes(i) for i in (K._approved_interfaces() or []))
    ok5 = m is not None and ((ds != "STATEFUL" and not indep) or PV.has_state_model_restart(m["record"]["manifest"]))
    out.append(("X5", "the approved design's durable state (design_state, or the independent write oracle) is verified by a STATE_MODEL restart journey in the active manifest (architecture -> verifier)", ok5, (ds, indep)))
    # X6: every interface of the current compilation declares a binding that has a sound compatibility analyzer or an explicit UNKNOWN route
    comp = K.current_compilation(); bad = []
    for i in (comp["record"]["interfaces"] if comp else []):
        if not isinstance(i.get("binding"), dict): bad.append((i["id"], "no binding"))
    out.append(("X6", "every interface of the approved design declares its binding, so compatibility is decided by a sound analyzer or is UNKNOWN (architecture -> integration)", not bad, bad))
    # X7: every capability the release claims VERIFIED is backed by current signed PASS evidence of every criterion (verifier -> digital thread)
    caps = K.capability_status(); crit = {a["record"]["name"]: a["record"]["criteria"] for a in K.arts("capability-register")}
    bad = []
    for name, st in caps.items():
        if st != "VERIFIED": continue
        for c in crit.get(name, []):
            if not any(e["current"] and e["signed"] and e["outcome"] == "PASS" and c in e["criteria"] for e in K.evidence.values()): bad.append((name, c))
    out.append(("X7", "every VERIFIED capability is backed by current signed PASS evidence for each of its criteria (verifier -> digital thread)", not bad, bad[:4]))
    # X8: every task that SUCCEEDED and was not merged is visible as not shipped (no silent loss): listed, never in a release
    unmerged = [t["id"] for t in K.db["task"].values() if t["kind"] in ("IMPLEMENTATION", "REPAIR") and t["state"] == "SUCCEEDED" and t.get("candidate") not in merged_commits]
    shipped = {c["version"] for r in K.db["release"].values() for c in r["manifest"]["contents"] if c["type"] == "CODE_FILE"}
    leaked = [t for t in unmerged if K.db["task"][t].get("candidate") in shipped]
    out.append(("X8", "a SUCCEEDED but unmerged candidate never ships (merge refusals are not bypassed by the release pipeline)", not leaked, {"unmerged": unmerged, "shipped_anyway": leaked}))
    # X9: release interfaces equal the current compilation's interfaces (architecture -> release)
    bad = []
    if comp:
        want = sorted((i["id"], str(i["semantics"].get("version", "1.0"))) for i in comp["record"]["interfaces"])
        last = list(K.db["release"].values())[-1] if K.db["release"] else None
        if last:
            got = sorted((c["id"], c["version"]) for c in last["manifest"]["contents"] if c["type"] == "INTERFACE")
            if got != want: bad.append((got[:3], want[:3]))
    out.append(("X9", "the last release carries exactly the interfaces of the current approved design (architecture -> release)", not bad, bad))
    return out


def _observe_deploys():
    """Read-only observation: wrap Kernel.fire so that, just before a release takes L14 (DEPLOYED), the walk records what the gate's own
    resolvers say about that exact release. Nothing is changed in the kernel's behaviour."""
    from .kernel import Kernel
    orig = Kernel.fire
    def fire(self, entity, eid, tid, *a, **kw):
        if entity == "release" and tid == "L14":
            subj = self.release_subject(eid)
            obs = getattr(self, "_walk_deploy_obs", None)
            if obs is None: obs = self._walk_deploy_obs = {}
            obs[eid] = {"RELEASE_CANDIDATE": self.product_validation_ok(subj, "RELEASE_CANDIDATE"), "STAGING": self.product_validation_ok(subj, "STAGING"),
                        "no_open_defect": not self.open_mandatory_defects(subj)}
        return orig(self, entity, eid, tid, *a, **kw)
    Kernel.fire = fire
    return lambda: setattr(Kernel, "fire", orig)


def flow_b(root):
    """Round 3 (review round 24: the walk covered only the main lifecycle). A second end-to-end flow through the parts the main lifecycle does
    not touch: an ACCEPTED constraint checked on every merge, a product dependency admitted and then imported, a merge into a non-release
    branch, a documentation-only foundation merge, a failed attempt that is diagnosed and retried, then a release. Returns the kernel."""
    from .negatives import upto
    from .rev10_attacks import _design_via_planner
    from .k_cases import _r24_ready, _r24_merge
    from .lifecycle import impl_task
    from .scenario import REG_FACTS, human, ARCH
    s = upto(root, "design"); K = s.K; dt, tok = _design_via_planner(s)
    c = K.submit(dt, "constraint.add", s.body("constraint.add", {"statement": "amounts in minor units", "priority": "MANDATORY", "check_kind": "RULE", "evidence_type": "DIFF"}), token=tok)
    K.accept_constraint(c, human(K, ARCH))
    K.env.registry[("sqlite-bench", "1.2.0")] = dict({"integrity": "sha256:" + "1" * 64}, **REG_FACTS)
    t0 = impl_task(s); tk0 = K.run_task(t0)
    K.submit(t0, "dependency.add", s.body("dependency.add", {"ecosystem": "pypi", "name": "sqlite-bench", "version": "1.2.0", "integrity_hash": "sha256:" + "1" * 64, "reason": "storage"}), token=tk0)
    t1, mr1 = _r24_ready(s, "f1" * 20, ["src/app/store.py"], imports={"src/app/store.py": ["sqlite_bench", "json"]}); ok1 = _r24_merge(K, t1, mr1)
    K.env.branches["experiment"] = "rev-exp-0"
    t2, mr2 = _r24_ready(s, "f2" * 20, ["src/exp/fast.py"], target="experiment", scope="src/exp"); ok2 = _r24_merge(K, t2, mr2)
    t3, mr3 = _r24_ready(s, "f3" * 20, ["docs/ops.md"], classify="runbook only", scope="docs"); ok3 = _r24_merge(K, t3, mr3)
    t4 = impl_task(s, scope="src/app"); tk4 = K.run_task(t4)       # failed attempt, diagnosed, retried, then merged
    K.submit(t4, "merge.request", s.body("merge.request", {"source_branch": "f-f4", "target_branch": "main", "commit": "f5" * 20}), token=tk4)
    K.env.workspace["f4" * 20] = {"src/app/report.py": []}; K.complete_run(t4, "f4" * 20, token=tk4)
    for o in K.obligation_set(K.db["task"][t4])["expected"]: K.record_evidence(t4, o["id"], "FAIL", criteria=K.db["task"][t4]["criteria"])
    K.fire("task", t4, "T13", failure_class="TEST_ASSERTION"); K.env.run_failures[t4] = {"TEST_FAILED"}; K.record_diagnosis(t4, []); K.fire("task", t4, "T14")
    tk4 = K.run_task(t4); K.env.workspace["f5" * 20] = {"src/app/report.py": []}; K.complete_run(t4, "f5" * 20, token=tk4)
    for o in K.obligation_set(K.db["task"][t4])["expected"]: K.record_evidence(t4, o["id"], "PASS", criteria=K.db["task"][t4]["criteria"])
    K.fire("task", t4, "T12"); ok4 = _r24_merge(K, t4, K.db["task"][t4]["merge_request"])
    rel = K.create_release({"artifacts": ["img:sha256:fb"], "signed": True, "provenance": "slsa-l3"})
    K._walk_b = {"merges": {"store": ok1, "experiment": ok2, "docs": ok3, "retried": ok4}, "constraint": c, "release": rel["id"], "tasks": [t1, t2, t3, t4]}
    return K


def invariants_b(K):
    out = []
    w = K._walk_b
    out.append(("B0", "every merge of flow B went through (constraint checked, dependency admitted, non-release branch, docs-only foundation, diagnosed retry)",
                all(v[0] for v in w["merges"].values()), {k: (v[0], str(v[1])[:120] if not v[0] else "") for k, v in w["merges"].items()}))
    merges = [i for i in K.db["side_effect_intent"].values() if i.get("kind") == "MERGE" and i.get("state") == "CONFIRMED"]
    # round 5 (RV26-WALK-b): applicability computed here, not by the kernel's _applicable_constraints: unscoped, naming the task or one of
    # its criteria, or naming anything that is no longer a live task or approved requirement or criterion
    live = set(K.db["task"]) | {r for r, x in K.db["requirement"].items() if x["state"] == "APPROVED"} | {c for x in K.db["requirement"].values() if x["state"] == "APPROVED" for c in x["criteria"]}
    def _appl(t):
        cr = set(K.db["task"][t].get("criteria") or [])
        return [a for a in K.art.values() if a.get("type") == "constraint" and a.get("status") == "ACCEPTED" and
                (not a["record"].get("applies_to") or t in a["record"]["applies_to"] or cr & set(a["record"]["applies_to"]) or not set(a["record"]["applies_to"]) <= live)]
    bad = [i["merge_binding"]["task"] for i in merges if any(a["id"] for a in _appl(i["merge_binding"]["task"]))
           and not all(any(e["obligation_id"] == a["id"] and e["task"] == i["merge_binding"]["task"] and e["signed"] and e["candidate"] == i["merge_binding"]["commit"] and e["outcome"] == "PASS"
                           for e in K.evidence.values()) for a in _appl(i["merge_binding"]["task"]))]
    out.append(("X10", "every merge with an ACCEPTED applicable constraint has signed controller PASS evidence for it, produced on the merge path (constraints -> verifier -> merge)", not bad, bad))
    # round 4 (RV25-INT-c): X11 classifies imports itself (Python stdlib list of the interpreter, Node built-ins, relative and repository
    # imports) instead of calling undeclared_dependencies, and compares against the admitted dependency names
    import sys as _sys
    node_builtin = {"fs", "path", "http", "https", "url", "crypto", "os", "util", "events", "stream", "child_process", "net", "assert", "buffer", "zlib"}
    def _pkgs(cand):
        # round 5 (RV26-WALK-b): resolution by source roots, not by basename or suffix; written separately from kernel.classify_import
        ws = K.env.workspace.get(cand) or {}
        allf = set(ws) | {f for c in K.code.values() for f in (c.get("files") or [])}
        tops = set()
        for f in allf:
            for root in ("", "src/"):
                if f.startswith(root):
                    head = f[len(root):].split("/")[0]
                    tops.add(head[:-3] if head.endswith(".py") else head)
        out_ = set()
        for f, imps in ws.items():
            js = f.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts", ".vue", ".svelte"))
            for i in imps or []:
                i = str(i)
                if i in allf or i.startswith("."): continue
                if js:
                    if i.startswith("node:") or (i in node_builtin): continue
                    out_.add("/".join(i.rstrip("/").split("/")[:2]) if i.startswith("@") else i.rstrip("/").split("/")[0])
                else:
                    top = i.split(".")[0]
                    if top in _sys.stdlib_module_names or top in tops: continue
                    out_.add(top)
        return out_
    adm = {str(k).split(":", 1)[-1] for k in K.admitted_dependencies}
    bad = [(i["merge_binding"]["task"], sorted(_pkgs(i["merge_binding"]["commit"]) - adm)) for i in merges if _pkgs(i["merge_binding"]["commit"]) - adm]
    out.append(("X11", "no merged candidate imports a package that was not admitted as a product dependency (admission -> merge -> release)", not bad, bad))
    rel = K.db["release"][w["release"]]; files = {c["id"] for c in rel["manifest"]["contents"] if c["type"] == "CODE_FILE"}
    out.append(("X12", "code merged into a non-release branch is not in the release; release-branch merges are (merge controller -> release pipeline)",
                "src/exp/fast.py" not in files and "src/app/store.py" in files and "src/app/report.py" in files, sorted(files)))
    bad = [t["id"] for t in K.db["task"].values() if t.get("attempts", 0) > 0 and not any(a["type"] == "diagnosis" and a["record"]["task"] == t["id"]
           and a["record"]["result"]["recovery_action"] in ("RETRY", "REPAIR", "DIAGNOSE", "SWITCH_MODEL_OR_STRATEGY") for a in K.art.values())]
    out.append(("X13", "every retried task had a diagnosis whose recovery action allowed the retry (diagnosis -> task state machine)", not bad, bad))
    # X15 (round 5, RV26-INT-c; round 8, RV29-WALK-a): no release that is not a repair of an open suspending incident is SERVING while the
    # incident is open (every incident kind and every suspending action, older releases included); computed here from incidents and merges
    sus = [x for x in getattr(K, "incidents", []) if x.get("required_action") in ("SUSPEND_AND_REPAIR", "ROLLBACK", "ESCALATE") and x.get("status", "OPEN") == "OPEN"]
    sv = K.db["project"][K.pid].get("serving_release")
    def _repair(rid, x):
        # round 8: a refused-release incident is repaired by any other release that passes the release decision (checked at every stage);
        # a health incident only by a release holding a change from a task created to repair THAT incident (not any later change)
        if x["kind"] == "DEPLOYED_RELEASE_REFUSED": return rid != x.get("release")
        # from the event log, not the kernel's records: the repair merge settled before the release was created
        made = next((e["seq"] for e in K.log if e["type"] == "created" and e["machine"] == "release" and e["id"] == rid), None)
        settled = {e["id"]: e["seq"] for e in reversed(K.log) if e["type"] == "transitioned" and e["machine"] == "side_effect_intent" and e.get("to") in ("CONFIRMED", "RECONCILED")}
        reps = [i for i in K.db["side_effect_intent"].values() if i.get("kind") == "MERGE" and i.get("merge_binding") and i["id"] not in x.get("merges_before", [])
                and K.db["task"].get(i["merge_binding"]["task"], {}).get("basis", {}).get("repairs_incident") == x["id"]]
        return rid not in x.get("releases_before", []) and made is not None and any(settled.get(i["id"], 10**12) < made for i in reps)
    bad = [(sv, x["id"]) for x in sus if sv and sv != x.get("release") and K.db["release"][sv].get("since", -1) > x.get("opened", 0) and not _repair(sv, x)]
    out.append(("X15", "no release other than a repair reached production while a production incident that suspends releases was open (operations -> release pipeline)", not bad, bad))
    out.append(("X14", "a documentation-only foundation merge needed no product validation, and every RUNNABLE merge had one bound (authoriser and executor agree)",
                all(bool(i["merge_binding"].get("product_validation")) == K.merge_needs_product_validation(i["merge_binding"]["task"]) for i in merges),
                [(i["merge_binding"]["task"], i["merge_binding"].get("increment_class"), bool(i["merge_binding"].get("product_validation"))) for i in merges]))
    return out


def run(root):
    restore = _observe_deploys()
    try: s = run_main(root)
    finally: restore()
    K = s.K
    res = []
    for cid, (name, pred) in COMPONENTS.items():
        if pred is None: res.append({"id": f"WALK-{cid}", "case": f"{cid} {name}: NOT_MODELLED in the reference kernel (no record to check)", "kind": "INFO", "pass": True, "detail": "not counted as exercised"})
        else:
            try: ok = bool(pred(K)); d = ""
            except Exception as e: ok = False; d = f"{type(e).__name__}: {e}"
            res.append({"id": f"WALK-{cid}", "case": f"{cid} {name} left controller-owned records on the end-to-end path", "kind": "PARTICIPATION", "pass": ok, "detail": d})
    for iid, title, ok, detail in invariants(K):
        res.append({"id": f"WALK-{iid}", "case": title, "kind": "INVARIANT", "pass": bool(ok), "detail": str(detail)[:500]})
    try:
        KB = flow_b(root)
        for iid, title, ok, detail in invariants_b(KB) + [(f"B-{i}", f"flow B: {t}", o, d) for i, t, o, d in invariants(KB) if i in ("X1", "X2", "X6")]:
            res.append({"id": f"WALK-{iid}", "case": title, "kind": "INVARIANT", "pass": bool(ok), "detail": str(detail)[:500]})
    except Exception as e:
        import traceback
        res.append({"id": "WALK-B", "case": "flow B ran", "kind": "INVARIANT", "pass": False, "detail": f"{type(e).__name__}: {e} {traceback.format_exc()[-400:]}"})
    return res


def results(root): return run(root)


def main(root):
    for r in run(root): print(f"{r['id']:10} {'PASS' if r['pass'] else 'FAIL'} {r['kind']:13} {r['case'][:150]}\n           -> {r['detail'][:300]}")
