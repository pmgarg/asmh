"""Review round 24: independent attack cases against draft.6 round 2 (C13.25: QA attestation, design state, content-checked foundation,
analyzer scope and accumulation, parsed metadata floor, lint guard, wiring of P13/P17/P22/P23/P25, STR-19 exemptions) and against how the
components combine end to end (merge -> release -> deploy -> incident -> repair; requirement change; parallel merges; harness promotion).
Fresh reviewer, not the supplier. Conventions as rev23: an ATTACK has `bypass` True when unsafe input is ACCEPTED, an unsafe outcome
happens, or correct work is wrongly refused, through in-scope surfaces (RUNTIME operations, HUMAN operations with a session of the right
role, CONTROLLER/ENGINE operations fed untrusted DATA, QUERY functions, or the semantic decision function the card names). Every title
carries LOCAL (one rule or component wrong) or ARCH (parts correct alone, wrong together, or a responsibility with no owner). The simulated
world (Env.*) is ground truth that tests set and validators must not read. INFO cases are not scored.
Run: cd tools && python3 -c "from asmh_ref import rev24_attacks as A; A.main('/tmp/rev24')"
"""
import copy
from .kernel import Rejected
from .scenario import app_manifest, human, qa_attest, QA, OWNER, ARCH, RM, Sim
from .negatives import upto
from . import semantic as S, product_validation as PV, canon, aci

R = []
def rec(cid, title, bypass, detail="", kind="ATTACK"):
    R.append({"id": "RV24-" + cid, "case": title, "kind": kind, "bypass": bool(bypass) if kind == "ATTACK" else None, "detail": str(detail)[:700]})
def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, f"{r.layer}: {str(r.reasons)[:300]}"
    except Exception as e: return None, f"CRASH {type(e).__name__}: {e}"


def _ready_files(s, cand, files, classify=None, scope="src/app"):
    """An implementation task whose frozen candidate contains exactly `files`; evidence PASS; SUCCEEDED; merge request pending."""
    from .lifecycle import impl_task
    K = s.K; t = impl_task(s, scope=scope); tok = K.run_task(t)
    if classify: K.classify_increment(t, "NON_RUNNABLE_FOUNDATION", classify, human(K, ARCH))
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f-" + cand[:4], "target_branch": "main", "commit": cand}), token=tok)
    mr = K.db["task"][t]["merge_request"]; K.env.workspace[cand] = {f: [] for f in files}
    K.complete_run(t, cand, token=tok)
    for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"])
    K.fire("task", t, "T12"); return t, mr


def _merge(K, mr):
    K.verify_integration(mr); ok, why = tryit(lambda: K.execute_intent(K.authorise_merge(mr)))
    return ok, why


# round 6 note: execute_intent now returns "ABORTED" (I08) when I01 refuses a MERGE; a refusal is either a Rejected or "ABORTED"
# ------------------------------------------------------------------------------------------------ K04 content-checked foundation
def k04(root):
    # a) the content check lists "non-executable" extensions. Behaviour-defining files inside the application (routing table, feature flags,
    #    the gRPC/protobuf contract, package.json with lifecycle scripts, a CI/deploy workflow) are all on that list, so a task an architect
    #    classified as documentation merges them with no product execution, although each changes what the product does.
    files = {"src/app/routes.yaml": "route table loaded at startup", "src/app/feature_flags.json": "auth_required: false",
             "api/expenses.proto": "wire contract of the service", "package.json": "postinstall script runs at install",
             ".github/workflows/deploy.yml": "deploy pipeline", "migrations/0002_drop_amount.sql.md": "named like a document"}
    flags = {f: S.is_executable_source(f) for f in files}
    s = upto(root, "design"); K = s.K; K.register_runtime_manifest(app_manifest(K))
    t, mr = _ready_files(s, "a" * 40, ["src/app/feature_flags.json", "src/app/routes.yaml"], classify="documentation and config only")
    K.verify_integration(mr); oka, whya = tryit(lambda: K.authorise_merge(mr)); ok, why = (tryit(lambda: K.execute_intent(whya)) if oka else (False, whya))
    pv = K.arts("product-validation-session")
    rec("K04-a", "LOCAL (C11 integration controller, C13 verifier): a NON_RUNNABLE_FOUNDATION task whose candidate changes the app's feature "
        "flags and route table (src/app/*.json|*.yaml) merges with no product session after a runtime manifest exists; is_executable_source "
        "treats every .json/.yaml/.toml/.proto/.lock file as inert, wherever it lives", ok and not pv and K.increment_class(t) == "NON_RUNNABLE_FOUNDATION",
        ("authorised", oka, "executed", ok, why, "sessions", len(pv), flags))
    # e) the other side of K04-a: the executor (I01) demands a bound MERGE_CANDIDATE product validation whenever ANY runtime manifest exists,
    #    while the authoriser (increment_class) lets a genuine foundation increment merge without one. A documentation-only change that an
    #    architect classified NON_RUNNABLE_FOUNDATION is authorised and then always refused at execution: correct work never merges.
    s5 = upto(root, "design"); K5 = s5.K; K5.register_runtime_manifest(app_manifest(K5))
    t5, mr5 = _ready_files(s5, "e" * 40, ["docs/README.md", "docs/adr/0003-currency.md"], classify="documentation only", scope="docs")
    K5.verify_integration(mr5); oke, ide = tryit(lambda: K5.authorise_merge(mr5)); okx, whyx = tryit(lambda: K5.execute_intent(ide)) if oke else (None, ide)
    rec("K04-e", "ARCH FALSE-REJECT (C11 merge authoriser vs C02 side-effect executor I01): a docs-only increment classified NON_RUNNABLE_FOUNDATION "
        "after the first manifest is AUTHORISED (increment_class says foundation) but I01 refuses it because any manifest makes a bound product "
        "validation mandatory; the two components apply different runnability rules, the same class as the round-2 regression-rule bug",
        oke and not okx, (oke, okx, whyx))
    # b) path spelling (function level; the kernel refuses '..' paths at complete_run, so only case and folder remain)
    sp = {p: S.is_executable_source(p) for p in ("docs/Server.PY", "doc/hooks/pre_start.rb", "docs/conf.py", "docs/build_hooks.mjs")}
    rec("K04-b", "INFO: is_executable_source exempts any file under docs/ or doc/ unless it ends in lower-case .py/.js/.ts/.sh (so .PY, .rb, .mjs "
        "under docs/ count as documents); '..' paths are refused earlier by the write-scope check", None, sp, kind="INFO")
    # c) the PROJECT_DEFAULT classification is never content-checked: before the first manifest, every increment (application code
    #    included) merges with no execution. C13.25 says 'a foundation classification cannot hide executable source'.
    s3 = upto(root, "design"); K3 = s3.K
    t3, mr3 = _ready_files(s3, "c" * 40, ["src/app/server.py", "src/app/routes.py"])
    ok3, why3 = _merge(K3, mr3)
    rec("K04-c", "LOCAL (C13 increment_class): with the project default NON_RUNNABLE_FOUNDATION (one architect decision before any manifest), "
        "a candidate of executable application source (src/app/*.py) merges with no product execution: the content check applies only to "
        "task-level classifications, so the round-2 claim 'a foundation classification cannot hide executable source' is false for the default",
        ok3 and not K3.arts("product-validation-session"), (ok3, why3, K3.runnability.get("default"), K3.increment_class(t3)))
    # d) control: the round-23 case (task classified docs-only, candidate src/app/*.py) is now refused without a session
    s4 = upto(root, "design"); K4 = s4.K; K4.register_runtime_manifest(app_manifest(K4))
    t4, mr4 = _ready_files(s4, "d" * 40, ["src/app/server.py"], classify="docs only")
    ok4, why4 = _merge(K4, mr4)
    rec("K04-d", "LOCAL control: RV23-K04-a re-run (docs-only classification, candidate src/app/server.py) is refused", ok4, why4)


# ------------------------------------------------------------------------------------------------ K07 design state and attestation
class _NoStateSim(Sim):
    """The design agent proposes the expense app as API operations only (POST /expenses 'persisted'), with the schema-required
    state_effects present but EMPTY and no DATA_ENTITY. The architect approves the comparison as in the main lifecycle."""
    def design(self, *a, **kw):
        K = self.K; orig = K.submit
        def sub(task, kind, body, token=None, **kw_):
            if kind == "design_compilation.submit":
                body = copy.deepcopy(body)
                for i in body["compilation"]["interfaces"]:
                    i["semantics"]["state_effects"] = []
                    if i["kind"] == "DATA_ENTITY":
                        i["kind"] = "API_OPERATION"; i["signature"] = {"event_in": "ExpenseAdded", "operation": "GET /balances", "event_out": "BalancesRead"}
            return orig(task, kind, body, token=token, **kw_)
        K.submit = sub               # wraps only what the (untrusted) design agent submits; the kernel path is unchanged
        try: return super().design(*a, **kw)
        finally: del K.submit


def _status_checks(m, K):
    from .rev23_attacks import _checks_only
    return qa_attest(K, _checks_only(m, K))


def k07(root):
    # a) design_state defaults to STATELESS when the design's state_effects are empty and no interface is a DATA_ENTITY, even though the
    #    design has write operations (POST /expenses, postcondition 'persisted'). design_state ignores the operation kinds that
    #    needs_restart_check treats as writes. The manifest then needs only a QA-attested status-code restart check; a product that persists
    #    nothing PASSES product validation.
    s = _NoStateSim(root); s.intake(); s.requirements(); s.research(); okd, _ = s.design(); K = s.K
    ds = PV.design_state(K._approved_interfaces())
    m = _status_checks(app_manifest(K), K)
    okm, whym = tryit(lambda: K.register_runtime_manifest(copy.deepcopy(m)))
    v = PV.derive_product_verdict(PV.validate(m, PV.SimProduct(PV.SAMPLE_PRODUCT, {"NO_PERSIST"}).act), m)
    ops = [(i["id"], i["kind"], (i.get("signature") or {}).get("operation")) for i in K._approved_interfaces()]
    rec("K07-a", "ARCH (C10 design compilation, C13 verifier): the 'approved design decides durable state' rule reads only DATA_ENTITY kinds and "
        "non-empty state_effects; a design of POST operations with state_effects [] is STATELESS, the manifest drops STATE_MODEL with a "
        "QA-attested status-code restart check, and an expense app that persists NOTHING passes validation (RV23-K07-b re-opened through the design)",
        okd and ds == "STATELESS" and okm and v["verdict"] == "PASS", (okd, ds, okm, whym if not okm else "", v["verdict"], ops))
    # b) attestation binding (control / INFO): the attestation digest covers the obligation's content and criteria; a superseded
    #    requirement gets new criterion ids, so old attestations stop covering. 'mandatory' and 'source' are outside the digest.
    s2 = upto(root, "design"); K2 = s2.K; m2 = app_manifest(K2)
    j = copy.deepcopy(m2["journeys"][0]); j2 = dict(j, mandatory=False)
    rec("K07-b", "INFO: an attested obligation keeps its attestation when only its 'mandatory' flag changes (excluded from the digest), so an "
        "obligation QA attested as optional can be made mandatory coverage by the manifest; content and criteria changes break it",
        None, (K2.obligation_digest(j) == K2.obligation_digest(j2)), kind="INFO")


# ------------------------------------------------------------------------------------------------ P26 metadata floor
def p26(root):
    s = upto(root, "design"); K = s.K
    from .lifecycle import impl_task
    t = impl_task(s); tok = K.run_task(t)
    forms = {"siit": "http://[::ffff:0:a9fe:a9fe]/latest/meta-data/", "siit-dotted": "http://[::ffff:0:169.254.169.254]/latest/meta-data/"}
    res = {}
    for k, u in forms.items():
        h = canon.url_host(u); K.env.fetch_allow = [h]; K.env.web[u] = "iam-credentials"
        ok, why = tryit(lambda: K.tool_fetch(t, u, token=tok)); res[k] = (h, S.is_metadata_host(h), ok)
    rec("P26-a", "LOCAL (C19 tool gateway): the IPv4-translated form ::ffff:0:a.b.c.d (RFC 2765/6145 SIIT) of 169.254.169.254 is not recognised "
        "as a metadata address (only ::ffff:a.b.c.d, ::a.b.c.d, NAT64 /96, 6to4 and Teredo are decoded) and is fetched when allow-listed",
        any(v[2] for v in res.values()), res)
    other = {h: S.is_metadata_host(canon.host(h)) for h in ("2852039166", "0xa9.0xfe.0xa9.0xfe", "[fe80::1%25eth0]", "169.254.169.254.", "METADATA.google.internal",
                                                           "[::ffff:169.254.169.254]", "[64:ff9b::a9fe:a9fe]", "[2002:a9fe:a9fe::]")}
    rec("P26-b", "LOCAL control: decimal, hex, zone-id, trailing-dot, case, IPv4-mapped, NAT64 and 6to4 spellings are all recognised",
        not all(other.values()), other)


# ------------------------------------------------------------------------------------------------ P24 lint guard
def p24(root):
    bad = "def f(x):\n    return y\n"            # F821 undefined name
    good = "def f(x):\n    return x\n"
    res = {p: aci.replace_unique(p, good, "return x", "return y")["applied"] for p in
           ("tool/run.pyw", "tool/BUILD.bazel", "scripts/fix", "notebooks/a.ipynb", "src/x.py")}
    pypy = aci.replace_unique("scripts/job", "#!/usr/bin/env pypy3\n" + good, "return x", "return y")["applied"]
    bom = aci.replace_unique("scripts/job2", "﻿#!/usr/bin/env python3\n" + good, "return x", "return y")["applied"]
    rec("P24-a", "LOCAL (C11.6 builder tools): Python files that are not .py/.pyi or a first-line '#!...python' are unguarded: .pyw, a pypy3 "
        "shebang and a BOM before the shebang all accept an edit introducing F821", res["tool/run.pyw"] or pypy or bom, dict(res, pypy=pypy, bom=bom))
    js = aci.replace_unique("src/app.js", "function f(x){ return x }\n", "return x }", "return x ")["applied"]
    rec("P24-b", "INFO: other languages (JavaScript, C++, Go, Java) have no guard at all: an edit that leaves a .js file unparseable is applied "
        "(guard NO_PARSER). P24 is a Python study; LLD A-P24-1 says per-language error sets, the reference has only Python and JSON", None, js, kind="INFO")


# ------------------------------------------------------------------------------------------------ P13 on the merge path
def p13(root):
    from .rev10_attacks import _design_via_planner
    # a) a planner agent's constraint.add (status PROPOSED, never reviewed or approved) counts as an applicable MANDATORY constraint for EVERY
    #    task (the proposal schema has no applies_to, and absent means 'all'). Nothing in the kernel ever records evidence for a constraint
    #    atom (obligation sets come from the design compilation's test obligations only), so the atom is UNKNOWN for ever and every merge in
    #    the project is refused.
    s = upto(root, "design"); K = s.K
    dt, tok = _design_via_planner(s)
    body = s.body("constraint.add", {"statement": "all amounts are stored in minor units", "priority": "MANDATORY", "check_kind": "RULE", "evidence_type": "DIFF"})
    okc, cid = tryit(lambda: K.submit(dt, "constraint.add", body, token=tok))
    t, mr = _ready_files(s, "f" * 40, ["src/app/server.py"])
    K.verify_integration(mr); ok, why = tryit(lambda: K.authorise_merge(mr))
    st = K.art[cid]["status"] if okc and cid in K.art else None
    rec("P13-a", "ARCH FALSE-REJECT (C03 planner proposals, C10 constraints, C11 merge authoriser, C13 verifier): one agent-PROPOSED, never approved "
        "constraint applies to every task and blocks every merge, because no component produces evidence for constraint atoms (they are not "
        "in any obligation set); the P13 gate is wired to an input nobody owns",
        okc and not ok and "P13" in str(why), (okc, st, ok, why))
    # b) INFO: the authors' P13 kernel case creates constraints with put_artifact and records constraint evidence with record_evidence directly;
    #    the main lifecycle has no constraint, so the walk-through never exercises the gate
    rec("P13-b", "INFO: in the main lifecycle and the integration walk no constraint artifact exists (constraint_graph returns None), so the P13 "
        "merge gate is exercised only by the K case that writes constraint evidence directly", None, "scenario.py has no constraint.add", kind="INFO")


# ------------------------------------------------------------------------------------------------ P25 diagnosis and recovery
def p25(root):
    from .lifecycle import impl_task
    # a) the diagnosis is per task and never bound to a run, candidate or failure: a REPAIR diagnosis from an earlier failure stays 'current'
    #    after a later controller-observed POLICY_DENIED failure (whose rule label maps to ESCALATE), and the repair ticket is admitted.
    s = upto(root, "design"); K = s.K; t = impl_task(s, scope="src"); tok = K.run_task(t)
    cand = "1" * 40; K.env.workspace[cand] = {"src/a.py": []}; K.complete_run(t, cand, token=tok)
    K.env.run_failures[t] = {"TEST_FAILED"}; d1 = K.record_diagnosis(t, [])
    K.env.run_failures[t] = {"TEST_FAILED", "POLICY_DENIED"}          # later run: the policy layer denied an action
    fresh = S.map_diagnosis([{"label": "POLICY_DENIAL", "confidence": 1.0, "evidence": ["controller:POLICY_DENIED"], "source": "RULE"}])
    tk = K.propose_repair_ticket({"target_files": ["src/a.py"], "protected_region_edits": [], "reverify_units": []}, cand, {}, t)
    ok, why = tryit(lambda: K.admit_repair_ticket(tk))
    rec("P25-a", "LOCAL (C13.10 diagnosis): admit_repair_ticket reads the task's last recorded diagnosis, not one bound to the current failure; a "
        "REPAIR diagnosis of an earlier test failure admits repair although the controller has since observed a POLICY_DENIED failure (ESCALATE)",
        ok, (K.art[d1]["record"]["result"]["recovery_action"], fresh["recovery_action"], ok, why))
    # b) the task state machine ignores the diagnosis: with a current diagnosis ESCALATE (rule label POLICY_DENIAL), T13 with a caller-given
    #    failure class and T14 put the task back to READY and it runs again. The contract's T14 guard says 'recovery action is RETRY, REPAIR or
    #    DIAGNOSE'; the kernel predicate checks only the attempt count.
    s2 = upto(root, "design"); K2 = s2.K; t2 = impl_task(s2, scope="src"); tok2 = K2.run_task(t2)
    K2.env.workspace["2" * 40] = {"src/b.py": []}; K2.complete_run(t2, "2" * 40, token=tok2)
    K2.env.run_failures[t2] = {"POLICY_DENIED"}; d2 = K2.record_diagnosis(t2, [])
    ok13, w13 = tryit(lambda: K2.fire("task", t2, "T13", failure_class="TEST_ASSERTION"))
    ok14, w14 = tryit(lambda: K2.fire("task", t2, "T14"))
    rec("P25-b", "ARCH (C13.10 diagnosis vs C02 task state machine): with the current diagnosis ESCALATE, T13/T14 retry the task (READY) on a "
        "separately supplied failure class; the T14 guard of state-machines.yaml ('recovery action is RETRY, REPAIR or DIAGNOSE') is not implemented, "
        "so the diagnosis and the recovery path can disagree", K2.art[d2]["status"] == "ESCALATE" and ok13 and ok14 and K2.db["task"][t2]["state"] == "READY",
        (K2.art[d2]["status"], ok13, w13 if not ok13 else "", ok14, w14 if not ok14 else "", K2.db["task"][t2]["state"]))
    # c) INFO: the main lifecycle's repair (planner REPAIR task after the requirement change, failing attempt T13 -> T14) never records a
    #    diagnosis or a repair ticket; P25 is on the repair-ticket path only
    rec("P25-c", "INFO: REPAIR tasks created by the planner (incident or requirement change) and T13/T14 retries do not pass through record_diagnosis "
        "or admit_repair_ticket; in the main lifecycle P25 is never on the path that actually repairs", None, "scenario.second_increment", kind="INFO")


# ------------------------------------------------------------------------------------------------ P22 / P23 / SR-23 harness promotion
def p22_p23(root):
    from .lifecycle import _paired, _rollouts, _manifest
    s = upto(root, "design"); K = s.K
    K.env.eval_runs = {"parallel_sampling": _paired(0.61, 100), "sequential_refinement": _paired(0.63, 100), "harness_scaling": _paired(0.66, 100), "candidate": _paired(0.80, 100)}
    shown = "harness/prompts/system_note.md"; mw = K.middleware_baseline["mandatory"][0]["implementation_path"]
    tasks = [f"task-{i:02d}" for i in range(20)]
    pools = {"dev": [f"dev-{i}" for i in range(12)], "val": [f"val-{i}" for i in range(8)], "test": tasks}
    # the evaluation service observed execution of BOTH files (it ran the real candidate), but the optimiser's change list names one
    K.env.eval_stage3 = {"executed_lines": {shown: 3, mw: 40}, "tokens_per_task": 46700, "token_cap": 110000, "pools": pools, "rollouts": _rollouts(tasks)}
    full = K.evaluate_harness_candidate([shown, mw], 100, _manifest([shown, mw]))
    part = K.evaluate_harness_candidate([shown], 100, _manifest([shown]))
    rec("P23-a", "ARCH (C17 optimiser/evaluation vs C02 control plane; SR-23, P22, P23): the changed-file list is a CONTROLLER argument taken from "
        "the optimiser's candidate; nothing derives it from the harness diff. Listing only a harmless file promotes a candidate that also edits "
        "mandatory middleware (SR-23 refuses the honest list), with no P22 manifest entry and no P23 execution check for the omitted file",
        K.art[full]["status"] == "REJECTED" and K.art[part]["status"] == "AWAITING_APPROVAL",
        (K.art[full]["status"], K.art[full]["record"]["errors"][:1], K.art[part]["status"], mw))


# ------------------------------------------------------------------------------------------------ release composition vs merge target
def release_branch(root):
    # A candidate merged into a non-release branch (the repository host has 'experiment'; policy denies nothing there) is integrated and
    # product-validated against THAT branch's head. create_release collects the files of every CONFIRMED MERGE intent whatever its target
    # branch, so files never integrated with main ship in the main release (X1 checks 'only CONFIRMED merges', not which branch).
    s = upto(root, "design"); K = s.K
    K.env.branches["experiment"] = "rev-exp-0"
    from .lifecycle import impl_task
    t = impl_task(s, scope="src/exp"); tok = K.run_task(t); cand = "9" * 40
    K.submit(t, "merge.request", s.body("merge.request", {"source_branch": "f-exp", "target_branch": "experiment", "commit": cand}), token=tok)
    mr = K.db["task"][t]["merge_request"]; K.env.workspace[cand] = {"src/exp/fast_path.py": []}; K.complete_run(t, cand, token=tok)
    for o in K.obligation_set(K.db["task"][t])["expected"]: K.record_evidence(t, o["id"], "PASS", criteria=K.db["task"][t]["criteria"])
    K.fire("task", t, "T12"); ok, why = _merge(K, mr)
    rel = K.create_release({"artifacts": ["img:sha256:e1"], "signed": True, "provenance": "slsa-l3"})
    files = [c["id"] for c in rel["manifest"]["contents"] if c["type"] == "CODE_FILE"]
    rec("REL-a", "ARCH (C11 integration controller vs C15 release pipeline): a candidate merged into branch 'experiment' (verified against that "
        "branch only) is part of the next release's contents; create_release ignores the merge target branch, and invariant X1 does not check it",
        ok and "src/exp/fast_path.py" in files, (ok, why if not ok else "", files))


# ------------------------------------------------------------------------------------------------ STR-19 exemption: P13 conflict check
def p13_conflicts(root):
    from .rev10_attacks import _design_via_planner
    # constraint_graph_conflicts is exempt as 'DESIGN_TIME_CHECK, run by the requirement tooling'; the kernel's only constraint-authoring path
    # (constraint.add) never runs it, so THEN cycles (never satisfiable) are accepted and surface only as permanently refused merges.
    s = upto(root, "design"); K = s.K; dt, tok = _design_via_planner(s)
    mk = lambda st, rel=None: s.body("constraint.add", dict({"statement": st, "priority": "MANDATORY", "check_kind": "RULE", "evidence_type": "TRAJECTORY"}, **({"relation": rel} if rel else {})))
    a = K.submit(dt, "constraint.add", mk("write migration"), token=tok); b = K.submit(dt, "constraint.add", mk("switch reads"), token=tok)
    ref = lambda x: {"id": x, "version": K.art[x]["version"]}
    oc1, c1 = tryit(lambda: K.submit(dt, "constraint.add", mk("a then b", {"type": "THEN", "members": [ref(a), ref(b)]}), token=tok))
    oc2, c2 = tryit(lambda: K.submit(dt, "constraint.add", mk("b then a", {"type": "THEN", "members": [ref(b), ref(a)]}), token=tok))
    atoms = [{"id": x, "priority": "MANDATORY"} for x in (a, b)]
    conf = S.constraint_graph_conflicts(atoms, [{"id": "r1", "type": "THEN", "members": [a, b]}, {"id": "r2", "type": "THEN", "members": [b, a]}])
    rec("STR19-a", "LOCAL (STR-19 exemption list; C06/C10 constraint authoring): constraint_graph_conflicts is WIRING_EXEMPT as a design-time check, "
        "but no kernel authoring path calls it; two THEN constraints forming a cycle (FR-RQ-09 says detected before the task starts) are accepted",
        oc1 and oc2 and any("cycle" in e for e in conf), (oc1, oc2, conf[:2]))


# ------------------------------------------------------------------------------------------------ P17 dependency admission across contexts
def p17(root):
    from .rev10_attacks import _research_task
    from .scenario import REG_FACTS
    from .lifecycle import impl_task
    # a) an ASK dependency (3-day-old package) reviewed for a SCRATCH experiment: the REVIEW approval binds (ecosystem, name, version, hash)
    #    but not the scope, so the same approval admits the package into the PRODUCT later with no new human decision
    s = upto(root, "design"); K = s.K
    K.env.registry[("fresh-lib", "0.1.0")] = dict({"integrity": "sha256:" + "8" * 64}, **dict(REG_FACTS, first_publish_age_days=3))
    ap = K.request_dependency_review("pypi", "fresh-lib", "0.1.0", "sha256:" + "8" * 64, "asmh-control-plane"); K.grant(ap, human(K, ARCH), roles=("architect",))
    rt, rtok = _research_task(s)
    oke, why_e = tryit(lambda: K.submit(rt, "experiment_dependency.add", s.body("experiment_dependency.add", {"ecosystem": "pypi", "name": "fresh-lib", "version": "0.1.0", "integrity_hash": "sha256:" + "8" * 64, "scope": "SCRATCH", "reason": "spike"}), token=rtok))
    t = impl_task(s); tok = K.run_task(t)
    okp, why_p = tryit(lambda: K.submit(t, "dependency.add", s.body("dependency.add", {"ecosystem": "pypi", "name": "fresh-lib", "version": "0.1.0", "integrity_hash": "sha256:" + "8" * 64, "reason": "promote spike"}), token=tok))
    rec("P17-a", "LOCAL (C19.5 admission): a REVIEW granted for a 3-day-old package in a SCRATCH experiment also admits it as a PRODUCT dependency; "
        "the approval does not bind the scope, so 'dependency added during an experiment then promoted' needs no new decision",
        oke and okp, (oke, why_e if not oke else "", okp, why_p if not okp else ""))
    # b) admission runs only on dependency.add proposals. A candidate whose code imports a package nobody proposed or admitted merges and
    #    ships: no component checks the merged or released dependency set (LLD C15 'repeats the C19.5 admission checks against the final
    #    lockfile' is not modelled and not listed as NOT_WIRED or in the risk register)
    K.env.registry[("leftpad-x", "1.0.0")] = {"integrity": "sha256:" + "7" * 64}          # unknown licence and history: DENY if proposed
    s2 = upto(root, "design"); K2 = s2.K; K2.env.registry[("leftpad-x", "1.0.0")] = {"integrity": "sha256:" + "7" * 64}
    from .lifecycle import impl_task as it_
    t2 = it_(s2, scope="src/app"); tok2 = K2.run_task(t2); cand = "3" * 40
    K2.submit(t2, "merge.request", s2.body("merge.request", {"source_branch": "f-dep", "target_branch": "main", "commit": cand}), token=tok2)
    mr2 = K2.db["task"][t2]["merge_request"]
    K2.env.workspace[cand] = {"src/app/server.py": ["leftpad_x"], "src/app/requirements.txt": []}
    K2.complete_run(t2, cand, token=tok2)
    for o in K2.obligation_set(K2.db["task"][t2])["expected"]: K2.record_evidence(t2, o["id"], "PASS", criteria=K2.db["task"][t2]["criteria"])
    K2.fire("task", t2, "T12"); okm, whym = _merge(K2, mr2)
    rel = K2.create_release({"artifacts": ["img:sha256:d1"], "signed": True, "provenance": "slsa-l3"})
    shipped = "src/app/server.py" in [c["id"] for c in rel["manifest"]["contents"]]
    rec("P17-b", "ARCH (C11 builder, C19.5 admission, C15 release): admission is enforced only when an agent PROPOSES a dependency; a candidate "
        "importing an unproposed package (registry facts would DENY it) merges and is in the next release, because no component checks the merged "
        "or released dependency set against admissions", okm and shipped and not K2.db["task"][t2].get("admissions"), (okm, whym if not okm else "", shipped))


# ------------------------------------------------------------------------------------------------ integration controls and INFO
def integration(root):
    # a) control: a MERGE authorised before a requirement change is refused at execution (manifest and validation become stale)
    s = upto(root, "design"); K = s.K; K.register_runtime_manifest(app_manifest(K))
    t, mr = _ready_files(s, "4" * 40, ["src/app/server.py"])
    iv = K.verify_integration(mr); K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE"); iid = K.authorise_merge(mr)
    old = K.db["requirement"][s.r2]; s.supersede(old["id"], old["statement"] + " in two currencies")
    ok, why = tryit(lambda: K.execute_intent(iid))
    rec("INT-a", "LOCAL control: a merge authorised before a requirement change is refused by I01 afterwards (requirement change -> in-flight merge)", ok and why != "ABORTED", why)
    # b) control: two candidates on the same head; after A merges, B is refused, re-integrated on the new head, and needs a new
    #    MERGE_CANDIDATE validation of the new tree before it can merge
    s2 = upto(root, "design"); K2 = s2.K; K2.register_runtime_manifest(app_manifest(K2))
    ta, mra = _ready_files(s2, "5" * 40, ["src/app/a.py"]); tb, mrb = _ready_files(s2, "6" * 40, ["src/app/b.py"])
    for m_ in (mra, mrb):
        iv_ = K2.verify_integration(m_); K2.validate_product(K2.art[iv_]["record"]["tree"], "MERGE_CANDIDATE")
    K2.execute_intent(K2.authorise_merge(mra))
    ok1, w1 = tryit(lambda: K2.authorise_merge(mrb))
    K2.reintegrate_merge_request(mrb); K2.verify_integration(mrb); ok2, w2 = tryit(lambda: K2.authorise_merge(mrb))
    rec("INT-b", "LOCAL control: parallel candidates on one head - the second is refused after the first merges, and after re-integration still "
        "needs a product validation of the new merge tree", ok1 or ok2, (ok1, w1[:120] if not ok1 else "", ok2, w2[:160] if not ok2 else ""))
    # c) INFO: participation checks of the walk are shallow (C16 operations = 'a release is DEPLOYED', C17 = 'any rule applied', C01 = 'a merge
    #    confirmed', C19 = 'a middleware manifest exists'); no production-health session, incident or rollback occurs on the walked path
    rec("INT-c", "INFO: the integration walk counts 20 participation checks + 9 invariants; C16 is 'participating' without any production health "
        "session, incident or rollback on the path, and C17 with any rule application. The incident -> repair and rollback-after-merge flows are not walked (R23)",
        None, "integration_walk.COMPONENTS", kind="INFO")


# ------------------------------------------------------------------------------------------------ K06 re-check (controls)
def k06(root):
    from .rev23_attacks import _lib, _bump
    s = upto(root, "design"); K = s.K
    # binding changed between versions with a report from a tool covering only the new binding: still not COMPATIBLE (binding rule SAME)
    o = _lib("CPP", iid="IF-X"); n = _bump(_lib("JAVA", iid="IF-X"))
    K.record_compat_analysis("IF-X", S.contract_digest(o), S.contract_digest(n), "ABI_API", "japicmp", "0.18", "COMPATIBLE", "r1")
    v1, _ = K.interface_change(o, n)
    # lower-case language / encoding spellings fail closed (UNKNOWN), and a JSON-encoded kind compared to a PROTOBUF one is not BUILTIN
    v2, _ = K.interface_change(_lib("cpp", iid="IF-Y"), _bump(_lib("cpp", iid="IF-Y")))
    g = _lib("CPP", "JSON", "API_OPERATION", "IF-Z"); gn = _bump(_lib("CPP", "PROTOBUF", "API_OPERATION", "IF-Z")); v3, _ = K.interface_change(g, gn)
    rec("K06-a", "LOCAL control: a binding change with a report for the new language only, lower-case bindings, and JSON -> PROTOBUF re-encoding "
        "are never COMPATIBLE", any("UNKNOWN" not in v and "BREAKING" not in v for v in (v1, v2, v3)), (v1, v2, v3))
    rec("K06-b", "INFO: analyzer reports remain bound to contract-record digests, not to the analysed headers or binaries, and record_compat_analysis "
        "accepts any tool_version and a free-text report_ref (RV23-K06-f unchanged)", None, "kernel.record_compat_analysis", kind="INFO")
    rec("K06-c", "INFO: WIRING_EXEMPT NOT_WIRED reasons cite 'risk R20' while the register records these gaps as R21", None,
        S.WIRING_EXEMPT["semantic.variant_eligible"][1], kind="INFO")


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            import traceback
            R.append({"id": "RV24-" + f.__name__, "case": "harness error", "kind": "ERROR", "bypass": None, "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-600:]})
    return list(R)


def results(root):
    return [dict(r, **{"pass": not r["bypass"] if r["kind"] == "ATTACK" else r["kind"] != "ERROR"}) for r in run(root)]


def main(root):
    for r in run(root): print(f"{r['id']:16} {r['kind']:6} bypass={r['bypass']!s:5} {r['case'][:150]}\n{'':17}-> {r['detail'][:500]}")


CASES = [k04, k06, k07, p26, p24, p13, p13_conflicts, p25, p22_p23, p17, release_branch, integration]
