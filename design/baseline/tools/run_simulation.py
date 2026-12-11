#!/usr/bin/env python3
"""Run the executable contract simulation (tools/asmh_ref) and write 13-simulation-report.{json,md}.

Usage: python3 tools/run_simulation.py [--root <package root>] [--walks N] [--steps N]

Everything this script reports is a CONTRACT_TESTED result: a reference kernel executes the normative contracts with scripted
agents and a simulated external world. Nothing here is a RUNTIME_VERIFIED result (no real model, runtime, sandbox or deployment
target is involved). Exit status 0 only if every check passes."""
import argparse, json, os, sys, time, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


_JOBS = []


def _summary(kernels):
    """What the coverage section needs from the kernels a suite ran (picklable)."""
    sm = {"fired": collections.Counter(), "accepted": collections.Counter(), "pred": collections.Counter(), "arts": collections.Counter(), "profiles": set(),
          "obl_all": set(), "obl_seen": set(), "roles": set(), "gates": {}}
    for K in kernels:
        sm["fired"].update(K.fired); sm["accepted"].update(K.accepted); sm["pred"].update(K.pred_eval)
        for a in K.art.values(): sm["arts"][a["type"]] += 1
        for t in K.db["task"].values():
            if t.get("negotiated_profile"): sm["profiles"].add(t["negotiated_profile"])
            if t["state"] in ("SUCCEEDED", "VERIFYING", "RUNNING"): sm["roles"].add(t["role"])
        comp = K.current_compilation()
        if comp:
            for o in comp["record"]["test_obligations"]: sm["obl_all"].add(o["id"])
            for e in K.evidence.values(): sm["obl_seen"].add(e["obligation_id"])
        sm["gates"].update(K.gate_sources)
    return sm


def _job(i):
    from asmh_ref import kernel
    key, fn = _JOBS[i]; kernel.ALL_KERNELS.clear(); t = time.time()
    res = fn()
    return key, res, _summary(kernel.ALL_KERNELS), round(time.time() - t)


def run(root, walks=40, steps=200):
    from asmh_ref import kernel, scenario, negatives, lifecycle, counterexamples, properties, semantic_tests, reviewer_counterexamples, reviewer2_counterexamples, reviewer3_counterexamples, reviewer4_counterexamples, reviewer5_counterexamples, reviewer6_counterexamples, audit7_counterexamples, rev7_attacks, rev8_attacks, rev9_attacks, rev10_attacks, final_audit_cases, apv_cases, rev11_attacks, rev12_attacks, rev13_attacks, rev14_attacks, rev15_attacks, rev16_attacks, rev17_attacks, rev18_attacks, rev19_attacks, rev20_attacks, rev21_attacks, rev23_attacks, rev24_attacks, rev25_attacks, rev26_attacks, rev27_attacks, rev28_attacks, rev29_attacks, effect_event_matrix, lifecycle_explorer, k_cases, integration_walk
    kernel.ALL_KERNELS.clear(); t0 = time.time(); R = {"kind": "CONTRACT_SIMULATION", "root": root}
    from asmh_ref import structural_tests
    K0 = kernel.Kernel(root)

    def main_():
        try:
            s = scenario.run_main(root); return {"pass": True, "steps": s.steps}
        except Exception as e:
            return {"pass": False, "error": f"{type(e).__name__}: {e}"[:600]}

    def variants_():
        return [{"variant": c.variant, "pass": c.passed, "checks": c.checks} for c in negatives.run_all(root) + lifecycle.run_all(root)]
    # Every suite is independent (each builds its own kernels from the package root), so the suites run in parallel worker processes
    # (ASMH_SIM_WORKERS, default the CPU count); each worker returns its results and a summary of the kernels it ran, which the
    # coverage section below merges. Results are identical to a sequential run; only the wall-clock time changes.
    JOBS = [("main", main_), ("variants", variants_), ("counterexamples", lambda: counterexamples.run(kernel.Kernel(root))), ("rule_tests", semantic_tests.run),
            ("reviewer_counterexamples", lambda: reviewer_counterexamples.run(root) + reviewer2_counterexamples.run(root) + reviewer3_counterexamples.run(root) + reviewer4_counterexamples.run(root) + reviewer5_counterexamples.run(root) + reviewer6_counterexamples.run(root)),
            ("audit7_counterexamples", lambda: audit7_counterexamples.run(root))]
    for key, mod in (("review7_attacks", rev7_attacks), ("review8_attacks", rev8_attacks), ("review9_attacks", rev9_attacks), ("review10_attacks", rev10_attacks),
                     ("final_audit_cases", final_audit_cases), ("apv_cases", apv_cases), ("review11_attacks", rev11_attacks), ("review12_attacks", rev12_attacks),
                     ("review13_attacks", rev13_attacks), ("review14_attacks", rev14_attacks), ("review15_attacks", rev15_attacks), ("review16_attacks", rev16_attacks),
                     ("review17_attacks", rev17_attacks), ("review18_attacks", rev18_attacks), ("review19_attacks", rev19_attacks), ("review20_attacks", rev20_attacks), ("review21_attacks", rev21_attacks), ("review23_attacks", rev23_attacks), ("review24_attacks", rev24_attacks), ("review25_attacks", rev25_attacks), ("review26_attacks", rev26_attacks), ("review27_attacks", rev27_attacks), ("review28_attacks", rev28_attacks), ("review29_attacks", rev29_attacks), ("effect_event_matrix", effect_event_matrix), ("k_cases", k_cases), ("integration_walk", integration_walk), ("structural", structural_tests)):
        JOBS.append((key, (lambda m: lambda: m.results(root))(mod)))
    JOBS.append(("lifecycle_explorer", lambda: lifecycle_explorer.results_all(root)))
    JOBS.append(("properties", lambda: properties.run(root, kernel.Kernel(root), walks=walks, steps=steps)))
    global _JOBS; _JOBS = JOBS
    nw = int(os.environ.get("ASMH_SIM_WORKERS", os.cpu_count() or 1))
    summaries = []
    if nw > 1:
        import multiprocessing as mp
        with mp.get_context("fork").Pool(nw, maxtasksperchild=1) as pool:
            out = pool.map(_job, range(len(JOBS)), chunksize=1)
    else:
        out = [_job(i) for i in range(len(JOBS))]
    for key, res, summ, secs in out:
        if key != "properties" or True: R[key] = res
        if key != "properties": summaries.append(summ)
        print(f"[{round(time.time() - t0):5} s] {key}: {secs} s", flush=True)
    # draft.5, final audit J08: independent bounded models (they do not import the kernel) and the model-to-kernel conformance map
    import importlib.util as _iu
    def _load(n):
        sp = _iu.spec_from_file_location("asmh_formal_" + n, os.path.join(os.path.dirname(os.path.abspath(__file__)), "formal", n + ".py")); m = _iu.module_from_spec(sp); sp.loader.exec_module(m); return m
    R["formal"] = _load("check").run()
    R["conformance"] = _load("conformance").check(R)
    fired = collections.Counter(); acc = collections.Counter(); prof = set(); arts = collections.Counter(); pred = collections.Counter()
    obligations_seen = set(); obligations_all = set(); used_roles = set(); gates = {}
    for sm in summaries:
        fired.update(sm["fired"]); acc.update(sm["accepted"]); pred.update(sm["pred"]); arts.update(sm["arts"]); prof |= sm["profiles"]
        obligations_all |= sm["obl_all"]; obligations_seen |= sm["obl_seen"]; used_roles |= sm["roles"]; gates.update(sm["gates"])
    allt = [(m, t) for m in K0.MACHINES for t in K0.T[m]]
    roles_listed = sorted({r for k in K0.pk.values() for r in k["roles"]})
    roles_used = sorted(used_roles)
    agent_profiles = [p["id"] for p in K0.C["trust-zones"]["profiles"] if p.get("identity") == "run-workload" and p["id"] not in ("candidate_build", "candidate_blackbox", "candidate_in_process")]
    art_schemas = sorted(k.split("/")[1].replace(".schema.json", "") for k in K0.C["schemas"] if k.startswith("artifacts/"))
    R["coverage"] = {
        "transitions": {"reached": len(set(fired)), "total": len(allt), "unreached": sorted(f"{m}.{t}" for m, t in set(allt) - set(fired))},
        "proposal_kinds": {"accepted": len(set(acc) & set(K0.pk)), "total": len(K0.pk), "unreached": sorted(set(K0.pk) - set(acc))},
        "guard_predicates": {"evaluated": len(set(pred)), "total": len(K0.PRED), "unevaluated": sorted(set(K0.PRED) - set(pred))},
        "roles": {"used": roles_used, "listed": roles_listed},
        "agent_profiles": {"negotiated": sorted(prof), "listed": agent_profiles, "missing": sorted(set(agent_profiles) - prof)},
        "obligations": {"with_evidence": sorted(obligations_seen & obligations_all), "all": sorted(obligations_all)},
        "artifact_types": {"produced": sorted(arts), "schemas": art_schemas, "not_produced_by_simulation": sorted(set(art_schemas) - set(arts))},
        "gate_items": dict(sorted(K0.gate_sources.items())) or gates,
    }
    R["seconds"] = round(time.time() - t0, 1)
    ok = (R["main"]["pass"] and all(v["pass"] for v in R["variants"]) and all(c["closed"] for c in R["counterexamples"]) and all(t["pass"] for t in R["rule_tests"]) and all(x["pass"] for x in R["reviewer_counterexamples"]) and all(x["pass"] for x in R["audit7_counterexamples"]) and all(x["pass"] for x in R["review7_attacks"]) and all(x["pass"] for x in R["review8_attacks"]) and all(x["pass"] for x in R["structural"]) and all(x["pass"] for x in R["review9_attacks"]) and all(x["pass"] for x in R["review10_attacks"]) and all(x["pass"] for x in R["final_audit_cases"]) and all(x["pass"] for x in R["apv_cases"]) and all(x["pass"] for x in R["review11_attacks"]) and all(x["pass"] for x in R["review12_attacks"]) and all(x["pass"] for x in R["review13_attacks"]) and all(x["pass"] for x in R["review14_attacks"]) and all(x["pass"] for x in R["review15_attacks"]) and all(x["pass"] for x in R["review16_attacks"]) and all(x["pass"] for x in R["review17_attacks"]) and all(x["pass"] for x in R["review18_attacks"]) and all(x["pass"] for x in R["review19_attacks"]) and all(x["pass"] for x in R["review20_attacks"]) and all(x["pass"] for x in R["review21_attacks"]) and all(x["pass"] for x in R["review23_attacks"]) and all(x["pass"] for x in R["review24_attacks"]) and all(x["pass"] for x in R["review25_attacks"]) and all(x["pass"] for x in R["review26_attacks"]) and all(x["pass"] for x in R["review27_attacks"]) and all(x["pass"] for x in R["review28_attacks"]) and all(x["pass"] for x in R["review29_attacks"]) and all(x["pass"] for x in R["effect_event_matrix"]) and all(x["pass"] for x in R["lifecycle_explorer"]) and all(x["pass"] for x in R["k_cases"]) and all(x["pass"] for x in R["integration_walk"]) and all(x["pass"] for x in R["formal"]) and not any(c["status"] == "BROKEN" for c in R["conformance"])
          and not R["coverage"]["transitions"]["unreached"] and not R["coverage"]["proposal_kinds"]["unreached"] and not R["coverage"]["guard_predicates"]["unevaluated"]
          and not R["coverage"]["agent_profiles"]["missing"] and all(p["pass"] for p in R["properties"]))
    R["pass"] = ok
    return R


def md(R):
    L = ["# 13 Executable contract simulation report", "",
         "> **Result class: CONTRACT_TESTED (simulation).** A reference kernel (`tools/asmh_ref`) executes the normative contracts with scripted agents and a simulated external world. "
         "It shows the contracts are consistent, guarded and reachable. It does **not** show that a real runtime, model, sandbox or deployment target behaves this way: those results are RUNTIME_VERIFIED only by the phase acceptance tests, and none exist yet.", "",
         f"Overall: **{'PASS' if R['pass'] else 'FAIL'}** in {R['seconds']} s.", "", "## Main scenario (greenfield increment and requirement change)", ""]
    if R["main"]["pass"]: L += [f"{n + 1}. {s}" for n, s in enumerate(R["main"]["steps"])]
    else: L.append(f"FAILED: {R['main']['error']}")
    L += ["", "## Negative variants and lifecycle excursions", "", "| Variant | Result | Checks |", "|---|---|---|"]
    for v in R["variants"]: L.append(f"| {v['variant']} | {'PASS' if v['pass'] else 'FAIL'} | {sum(c['pass'] for c in v['checks'])}/{len(v['checks'])} |")
    for v in R["variants"]:
        L += ["", f"### {v['variant']}", "", "| Check | Expected | Observed | Pass |", "|---|---|---|---|"]
        for c in v["checks"]: L.append(f"| {c['check']} | {c['expected']} | {c['observed'].replace('|', '/')[:160]} | {'yes' if c['pass'] else '**NO**'} |")
    L += ["", "## The auditor's nine counterexamples", "", "Draft.2 accepted all nine. A case is closed only if the semantic layer rejects it and a positive control for the same rule is accepted.", "",
          "| ID | Counterexample | Rejected by | Semantic reason | Positive control | Closed |", "|---|---|---|---|---|---|"]
    for c in R["counterexamples"]: L.append(f"| {c['id']} | {c['counterexample']} | {', '.join(c['draft3_rejected_by']) or 'none'} | {(c['semantic_reason'] or '')[:110]} | {'accepted' if c['positive_control_accepted'] else 'REJECTED'} | {'yes' if c['closed'] else '**NO**'} |")
    L += ["", "## Per-rule tests (reject and accept case per rule)", "", "| Rule | Case | Pass |", "|---|---|---|"]
    for t in R["rule_tests"]: L.append(f"| {t['rule']} | {t['case']} | {'yes' if t['pass'] else '**NO**'} |")
    L += ["", "## Independent reviewer's counterexamples (CX-1 to CX-10)", "", "Written by the independent reviewer against the first draft.3 kernel, which wrongly accepted 11 of these 12 cases. They are kept as regression tests; each must now be rejected or routed to a human.", "",
          "| ID | Case | Expected | Observed | Pass |", "|---|---|---|---|---|"]
    for x in R["reviewer_counterexamples"]: L.append(f"| {x['id']} | {x['case'].replace('|', '/')} | {x['expected']} | {x['detail'].replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    cv = R["coverage"]
    a7 = R.get("audit7_counterexamples", [])
    L += ["", "## Independent draft.3 audit cases H01-H11 (draft.4)", "", "The published draft.3 accepted all nine audit inputs (reproduced before any change). Each H item now has negative cases (must be REJECTED) and positive controls (must be ACCEPTED), several through the full kernel path. CONTRACT_TESTED in the reference kernel only.", "",
          f"Result: {sum(x['pass'] for x in a7)}/{len(a7)} pass.", "", "| Id | Polarity | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in a7: L.append(f"| {x['id']} | {x['polarity']} | {x['case'].replace('|', '/')} | {x['detail'].replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r7 = R.get("review7_attacks", [])
    L += ["", "## Independent reviewer round 7 attack cases (kept as regression tests)", "", "Written by the independent reviewer against the first draft.4 fixes; 16 of them bypassed those fixes. After the round 7 fixes every ATTACK must be refused. INFO cases record boundary behaviour and are not scored.", "",
          f"Result: {sum(x['pass'] for x in r7)}/{len(r7)} pass ({sum(1 for x in r7 if x['kind'] == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r7: L.append(f"| {x['id']} | {x['kind']} | {x['case'].replace('|', '/')[:140]} | {x['detail'].replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r8 = R.get("review8_attacks", [])
    L += ["", "## Independent reviewer round 8 attack cases (kept as regression tests)", "", "Written by a second fresh reviewer against the draft.4 fixes after round 7; 17 of them bypassed those fixes. After the round 8 fixes every ATTACK must be refused. INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r8)}/{len(r8)} pass ({sum(1 for x in r8 if x['kind'] == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r8: L.append(f"| {x['id']} | {x['kind']} | {x['case'].replace('|', '/')[:140]} | {x['detail'].replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r9 = R.get("review9_attacks", [])
    L += ["", "## Independent reviewer round 9 attack cases (kept as regression tests)", "", "Written by a third fresh reviewer against the draft.4 fixes after round 8; 14 of them bypassed those fixes. After the round 9 fixes every ATTACK must be refused. INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r9)}/{len(r9)} pass ({sum(1 for x in r9 if x['kind'] == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r9: L.append(f"| {x['id']} | {x['kind']} | {x['case'].replace('|', '/')[:140]} | {x['detail'].replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r10 = R.get("review10_attacks", [])
    L += ["", "## Independent reviewer round 10 attack cases (kept as regression tests)", "", "Written by a fourth fresh reviewer against the structural fix; 17 of them bypassed it (verdict REJECT). After the round 10 fixes every ATTACK must be refused. "
          "We edited the reviewer's fixtures in three places so that a refusal is recorded instead of a harness error (H07-a, H01-a) and so that the H07-b/c fixtures use their own experiment; the edits are marked in the file.", "",
          f"Result: {sum(x['pass'] for x in r10)}/{len(r10)} pass ({sum(1 for x in r10 if x['kind'] == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r10: L.append(f"| {x['id']} | {x['kind']} | {x['case'].replace('|', '/')[:140]} | {x['detail'].replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    fa = R.get("final_audit_cases", [])
    L += ["", "## Final draft.4 audit cases J01 to J06 (draft.5)", "", "Negative and positive controls for the final audit's P0 blockers J01 to J05 and P1 item J06, through the guarded controller paths and the semantic functions. "
          "The same J01, J02, J04, J05 and J06 inputs were first run on the unchanged draft.4 package, where all nine reproduced (document 17).", "",
          f"Result: {sum(x['pass'] for x in fa)}/{len(fa)} pass.", "", "| Id | Polarity | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in fa: L.append(f"| {x['id']} | {x['polarity']} | {x['case'].replace('|', '/')[:150]} | {x['detail'].replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r11 = R.get("review11_attacks", [])
    L += ["", "## Independent reviewer round 11 attack cases (draft.5, kept as regression tests)", "", "Written by a fresh reviewer against the J01 to J07 fixes. The round was interrupted by an environment restart before the reviewer wrote a verdict; "
          "its partial attack file found 16 bypasses, all fixed afterwards. We edited its fixtures where marked in the file. Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r11)}/{len(r11)} pass ({sum(1 for x in r11 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r11: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {x['detail'].replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r12 = R.get("review12_attacks", [])
    L += ["", "## Independent reviewer round 12 attack cases (draft.5, kept as regression tests)", "", "Written by a fresh reviewer against draft.5 (J01 to J07 and Autonomous Product Validation); verdict REJECT with 10 bypasses, all fixed afterwards. "
          "We edited its fixtures where marked in the file (record_feasibility_check names the design compilation; refusals recorded instead of harness errors; the relabelled-set case reproduced with the earlier data). Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r12)}/{len(r12)} pass ({sum(1 for x in r12 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r12: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {x['detail'].replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r13 = R.get("review13_attacks", [])
    L += ["", "## Independent reviewer round 13 attack cases (draft.5, kept as regression tests)", "", "Written by a fresh reviewer against draft.5 after the round 12 fixes. The round was interrupted by an environment restart before the reviewer wrote a verdict; "
          "its partial attack file found 10 bypasses (reuse ADAPT skipping absent or boolean schema parts, feasibility shed by re-submitting a design, evidence not bound to a design, reused calibration items, "
          "explorer budget exhaustion recorded as complete, decoy-widened manifests, two-step manifest narrowing), all fixed afterwards. We edited fixtures where marked in other suites (every calibration now needs "
          "registered item sets). Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r13)}/{len(r13)} pass ({sum(1 for x in r13 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r13: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r14 = R.get("review14_attacks", [])
    L += ["", "## Independent reviewer round 14 attack cases (draft.5, kept as regression tests)", "", "Written by a fresh reviewer against draft.5 after the round 13 fixes; verdict REJECT with 6 bypasses (interface updates of config, data-entity and numeric-routine kinds not compared; "
          "a declared risk-class breakdown; release steps after L07 passing on gate snapshots after a later STAGING failure; a defect ticket closed after its journey was dropped), all fixed afterwards. "
          "We edited its fixture where marked (an unbacked breakdown is now refused at calibration, so the refusal is recorded). Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r14)}/{len(r14)} pass ({sum(1 for x in r14 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r14: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r15 = R.get("review15_attacks", [])
    L += ["", "## Independent reviewer round 15 attack cases (draft.5, kept as regression tests)", "", "Written by a fresh reviewer against draft.5 after the round 14 fixes; verdict REJECT with 9 bypasses (lossy identifier comparison in interface changes and reuse; "
          "a non-text constraint id; API-only operations and list responses not explored), all fixed afterwards. We edited its fixture where marked (a non-text constraint id is now refused at freeze), and one round 14 fixture "
          "(the fault is injected after L07 because the explorer now catches it earlier). Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r15)}/{len(r15)} pass ({sum(1 for x in r15 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r15: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r16 = R.get("review16_attacks", [])
    L += ["", "## Independent reviewer round 16 attack cases (draft.5, kept as regression tests)", "", "Written by a fresh reviewer against draft.5 after the round 15 fixes; verdict REJECT with 12 bypasses (confusable identifiers, respelled judge identity, reordered or extended journeys, "
          "same-artifact ticket closure, $dynamicRef through stripped annotations, event payloads compared by direction). Fixed by a structural pass on those causes; no fixture of this file was edited. "
          "Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r16)}/{len(r16)} pass ({sum(1 for x in r16 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r16: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r17 = R.get("review17_attacks", [])
    L += ["", "## Independent reviewer round 17 attack cases (draft.5, kept as regression tests)", "", "Written by a fresh reviewer after the round 16 structural pass. The round was interrupted by an environment restart; its interim report gave a provisional REJECT with 7 bypasses "
          "(list-valued signature keys, brownfield re-indexing without comparison, a spike passing a constraint its own measurement misses, selections without architect review, judge-name collisions, "
          "a persistence-journey rule a manifest could escape), all fixed afterwards at Prateek's request; no fixture of this file was edited. Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r17)}/{len(r17)} pass ({sum(1 for x in r17 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r17: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r18 = R.get("review18_attacks", [])
    L += ["", "## Independent reviewer round 18 attack cases (draft.5, kept as regression tests)", "", "Written by a fresh reviewer after the round 17 fixes; verdict REJECT with 12 of 19 attacks getting through "
          "(schema checker failing open on validator errors and the regex dialect, a newer NO_ELIGIBLE comparison ignored, a failing requalification on reused items refused instead of recorded, "
          "rubric family spelling, write kinds other than create and product-reported dependencies escaping the persistence rule, values not compared on read-back). All fixed afterwards at Prateek's request; "
          "no fixture of this file was edited. Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r18)}/{len(r18)} pass ({sum(1 for x in r18 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r18: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r19 = R.get("review19_attacks", [])
    L += ["", "## Independent reviewer round 19 attack cases (draft.5, kept as regression tests)", "", "Written by a fresh reviewer after the round 18 fixes; verdict REJECT with 7 of 8 attacks getting through "
          "(edits that store nothing, an edit journey checked against the create values, one restart journey for every entity, a failing requalification with abstentions refused, "
          "the coverage guard reading an older approval, a non-finite constraint target, numbers beyond 2^53). All fixed afterwards; no fixture of this file was edited. "
          "Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r19)}/{len(r19)} pass ({sum(1 for x in r19 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r19: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r20 = R.get("review20_attacks", [])
    L += ["", "## Independent reviewer round 20 attack cases (draft.5, kept as regression tests)", "", "Written by a fresh reviewer after the round 19 fixes; verdict REJECT with 8 of 11 attacks getting through "
          "(possessive regex quantifiers, a feasibility check surviving a redefined constraint, a suspended judge's score counted through another rubric, a product keeping only its latest record, "
          "a list that loses data on restart while the table keeps it, an Add button wired to the list call). Prateek then asked why issues kept recurring; the answer was a structural pass on the three "
          "underlying flaws (expected-state model for product validation, one current-evidence resolver, a differential test of the schema checker against ajv), which closes these cases. "
          "No fixture of this file was edited. Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r20)}/{len(r20)} pass ({sum(1 for x in r20 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r20: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r21 = R.get("review21_attacks", [])
    L += ["", "## Independent reviewer round 21 attack cases (draft.5, kept as regression tests)", "", "Written by a fresh reviewer after the structural redesign of round 20; verdict REJECT with 9 bypasses "
          "(interface changes outside the signature accepted at the same version, a failed requalification with bad counts refused instead of recorded, search, detail and rendered-page views never "
          "compared with the expected-state model). Root cause: each checker compared only the parts named in a hand-written list and treated every other part as fine, and the generative tests shared "
          "those lists. Structural fix: every checker is total (STR-18): every interface part has a rule, every refusal of an evidence writer is classified and refused attempts are recorded, every view kind "
          "is projected or UNVERIFIABLE. No fixture of this file was edited. Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r21)}/{len(r21)} pass ({sum(1 for x in r21 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r21: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r23 = R.get("review23_attacks", [])
    L += ["", "## Independent reviewer round 23 attack cases (draft.6, kept as regression tests)", "", "Written by a fresh reviewer of draft.6; verdict REJECT with 22 bypasses of 33 attacks. "
          "Root causes: authority taken from untrusted manifest data; fixed tables that passed unlisted cases; rules written but not called on kernel paths; incomplete deny lists and a syntax-only edit guard. "
          "Structural fixes: QA attestation, approved design decides durable state, content-checked foundation classification, controller-set diagnosis source (cause 1); UNKNOWN by default for analyzers (cause 2); "
          "P13, P17, P22 and P25 on their kernel paths plus STR-19 (cause 3); parsed-address metadata floor and lint-level edit guard (cause 4). No fixture of this file was edited; "
          "note that RV23-CE4-a and RV23-K07-b/c/d are now refused partly because their checks are not QA-attested; the design-state rule is tested on its own in K-R23-*. Every ATTACK must be refused.", "",
          f"Result: {sum(x['pass'] for x in r23)}/{len(r23)} pass ({sum(1 for x in r23 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r23: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r24 = R.get("review24_attacks", [])
    L += ["", "## Independent reviewer round 24 attack cases (draft.6 round 2, kept as regression tests)", "", "Written by a fresh reviewer of round 2; verdict REJECT with 13 bypasses of 19 attacks "
          "(6 LOCAL, 7 ARCH, including three wrong refusals). Root causes: gate inputs with no controller-owned producer (constraint evidence, changed files, imported packages, diagnosis "
          "of the current failure); two components deciding one question by different rules (foundation merges, retry after diagnosis, release branch); permissive defaults "
          "(design state, project default, 'non-executable' file list); parsing gaps (SIIT, hidden Python). Fixed in round 3 by rule (LLD C13.26). No fixture of this file was edited; "
          "several attacks are now refused before the step they target because a manifest is required first, so the K-R24-* cases repeat each finding on the full merge path. "
          "Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r24)}/{len(r24)} pass ({sum(1 for x in r24 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r24: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r25 = R.get("review25_attacks", [])
    L += ["", "## Independent reviewer round 25 attack cases (draft.6 round 3, kept as regression tests)", "", "Written by a fresh reviewer of round 3; verdict REJECT with 17 bypasses of 19 attacks "
          "(10 LOCAL, 7 ARCH). Pattern: a rule added at one checkpoint was not carried to the components acting later. Fixed in round 4 by four rules (LLD C13.27). One harness edit: "
          "RV25-INT-a now accepts a refusal already at release composition (create_release refuses MISMATCH merges). Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r25)}/{len(r25)} pass ({sum(1 for x in r25 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r25: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r26 = R.get("review26_attacks", [])
    L += ["", "## Independent reviewer round 26 attack cases (draft.6 round 4, kept as regression tests)", "", "Written by a fresh reviewer of round 4; verdict REJECT with 17 bypasses of 20 attacks "
          "(9 LOCAL, 8 ARCH). Pattern: the point-of-effect rule was applied to merges only, not to release, deploy, production health, requirement change or the harness baseline. "
          "Fixed in round 5 with one effect table (LLD C13.28). Harness edits: RV26-INT-a now uses the round-5 exit resolve_merge_mismatch; RV26-INT-b accepts a refusal at composition. "
          "Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r26)}/{len(r26)} pass ({sum(1 for x in r26 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r26: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r27 = R.get("review27_attacks", [])
    L += ["", "## Independent reviewer round 27 attack cases (draft.6 round 5, kept as regression tests)", "", "Written by a fresh reviewer of round 5; verdict REJECT with 14 bypasses of 14 attacks "
          "(7 LOCAL, 7 ARCH, six of them wrong refusals of correct work). Fixed in round 6 after the lifecycle explorer (LLD C13.29). Harness edit: RV27-INT-d accepts a refusal at "
          "composition (a reused artifact identity is refused). Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r27)}/{len(r27)} pass ({sum(1 for x in r27 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r27: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r28 = R.get("review28_attacks", [])
    L += ["", "## Independent reviewer round 28 attack cases (draft.6 round 6, kept as regression tests)", "", "Written by a fresh reviewer of round 6; verdict REJECT with 6 bypasses of 8 attacks "
          "(5 ARCH, 1 LOCAL). Fixed in round 7 (LLD C13.30). Harness edits: RV28-P13-a accepts a refusal at composition; RV28-RB-a requires that the restored release is owned by "
          "a suspending incident (a canary rollback cannot avoid the release that was serving). Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r28)}/{len(r28)} pass ({sum(1 for x in r28 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r28: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    r29 = R.get("review29_attacks", [])
    L += ["", "## Independent reviewer round 29 attack cases (draft.6 round 7, kept as regression tests)", "", "Written by a fresh reviewer of round 7; verdict REJECT with 10 bypasses of 10 attacks "
          "(8 ARCH, 2 LOCAL). Fixed in round 8 (LLD C13.31: serving release, release order, per-version admission lock, operations review on every clock tick, manual constraint checks at release). "
          "Harness edit: RV29-P13-b lets QA record the manual check with record_merged_constraint_check and counts a bypass only if composition is still refused. Every ATTACK must be refused; INFO cases are recorded, not scored.", "",
          f"Result: {sum(x['pass'] for x in r29)}/{len(r29)} pass ({sum(1 for x in r29 if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in r29: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    mx = R.get("effect_event_matrix", [])
    L += ["", "## Effect x event table (draft.6 round 8)", "", "Every side effect (merge, compose, staging, canary, full deploy, serving, rollback) after every event that can change its safety "
          "(none, package flagged, newer version admitted, constraint accepted, requirement changed, incident opened, approval revoked). The expected outcome of each cell is written from the safety rules, "
          "not from the kernel, and each cell runs on the real kernel in a fork (LLD C13.31).", "",
          f"Result: {sum(x['pass'] for x in mx)}/{len(mx)} cells pass.", "", "| Id | Cell | Observed | Pass |", "|---|---|---|---|"]
    for x in mx: L.append(f"| {x['id']} | {x['case'].replace('|', '/')[:160]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    lx = R.get("lifecycle_explorer", [])
    L += ["", "## Lifecycle explorer (draft.6 round 6)", "", "Every sequence of up to ASMH_SIM_EXPLORE_DEPTH (default 3) lifecycle steps on the real kernel from four starting worlds, with ground-truth "
          "safety properties S1 to S7 and the no-dead-end property P1 (LLD C13.29, C13.30). A violation row names the property and the shortest path that breaks it.", "",
          f"Result: {sum(x['pass'] for x in lx)}/{len(lx)} pass.", "", "| Id | Case | Observed | Pass |", "|---|---|---|---|"]
    for x in lx: L.append(f"| {x['id']} | {x['case'].replace('|', '/')[:160]} | {str(x['detail']).replace('|', '/')[:200]} | {'yes' if x['pass'] else '**NO**'} |")
    iw = R.get("integration_walk", [])
    L += ["", "## End-to-end integration walk-through (draft.6 round 2)", "", "One request through the main lifecycle (two DEPLOYED releases, a requirement change and a repair), and since round 3 a second flow (flow B: an accepted constraint, an admitted dependency, a merge into a non-release branch, a documentation-only merge and a diagnosed retry). "
          "PARTICIPATION rows show which of the 20 frozen components left controller-owned records on this path; NOT_MODELLED components are INFO and are not counted as exercised. "
          "INVARIANT rows join records written by different components; a failure there is an architecture bug (each part may be correct alone and still not fit). "
          "The first run found one: releases were composed from verified candidates, not from what the merge controller merged (fixed: a release is the merged target-branch tree).", "",
          f"Result: {sum(x['pass'] for x in iw)}/{len(iw)} pass ({sum(1 for x in iw if x.get('kind') == 'INFO')} INFO).", "", "| Id | Kind | Check | Observed | Pass |", "|---|---|---|---|---|"]
    for x in iw: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:160]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    kc = R.get("k_cases", [])
    L += ["", "## Draft.6 cases for the independent draft.5 review (K01 to K12)", "", "Domain-independent product validation (requirement-derived oracles, product profiles, the expected-state model as an optional oracle), "
          "the review's four counterexamples as positive controls, a numerical library through a test host, runnable increments, versioned obligation replacement, defects tracked across builds "
          "and production-health incidents. NEGATIVE cases must be refused or detected; POSITIVE cases are false-rejection controls. Simulated products only.", "",
          f"Result: {sum(x['pass'] for x in kc)}/{len(kc)} pass.", "", "| Id | Kind | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in kc: L.append(f"| {x['id']} | {x.get('kind', '')} | {x['case'].replace('|', '/')[:140]} | {str(x['detail']).replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    av = R.get("apv_cases", [])
    L += ["", "## Autonomous Product Validation cases (draft.5, C13.23 to C13.27)", "", "Prateek's nine seeded-defect acceptance tests and the binding and gate controls, run against the SIMULATED product of the reference kernel. "
          "In every seeded case the unit and contract tests still PASS (FUN-1 PASS) and product validation blocks the release or merge. This is contract-level evidence on a simulated product; "
          "the same tests on a real product are phase 1 and phase 2 acceptance obligations (S1.18.x, S2.8.x), so the capability is not RUNTIME_VERIFIED.", "",
          f"Result: {sum(x['pass'] for x in av)}/{len(av)} pass.", "", "| Id | Polarity | Case | Observed | Pass |", "|---|---|---|---|---|"]
    for x in av: L.append(f"| {x['id']} | {x['polarity']} | {x['case'].replace('|', '/')[:170]} | {x['detail'].replace('|', '/')[:150]} | {'yes' if x['pass'] else '**NO**'} |")
    fm_ = R.get("formal", []); cf_ = R.get("conformance", [])
    L += ["", "## Independent formal models (final audit J08)", "", "Six bounded explicit-state models written from the requirements; tools/formal/check.py does not import the kernel. Every reachable state within the bounds is checked; "
          "each model also has seeded faults, and the checker must find a counterexample for each. Review round 12 found that in M1, M2, M5 and M6 the invariant largely restates the guard, so a caught fault shows only that the checker notices a changed guard; M3 and M4 have small real dynamics. The conformance map below is a hand-written list of kernel tests per fault, not counterexample replay. This is bounded model checking of abstract models, not a proof for unbounded systems and not evidence about the runtime. "
          "TLA+ text for M1 and M4 is in tools/formal; TLC was not run in this build.", "",
          f"Result: {sum(x['pass'] for x in fm_)}/{len(fm_)} models pass.", "", "| Model | Invariants hold | States | Transitions | Depth | Seeded faults caught |", "|---|---|---|---|---|---|"]
    for x in fm_: L.append(f"| {x['id']} {x['title']} | {'yes' if x['holds'] else '**NO**'} | {x['stats']['states']} | {x['stats']['transitions']} | {x['stats']['max_depth']} | {sum(b['counterexample_found'] for b in x['seeded_bugs'])}/{len(x['seeded_bugs'])} ({', '.join(b['bug'] for b in x['seeded_bugs'])}) |")
    L += ["", "Model-to-kernel conformance: each seeded fault must be rejected by named kernel regression tests in this same run. GAP means the kernel has no counterpart; those stay open obligations.", "",
          "| Model | Fault | Status | Kernel tests | Note |", "|---|---|---|---|---|"]
    for c in cf_: L.append(f"| {c['model']} | {c['fault']} | {c['status']} | {', '.join(t['id'] + ('' if t['present'] and t['pass'] else ' (missing or failing)') for t in c['tests']) or '-'} | {c['note']} |")
    st_ = R.get("structural", [])
    L += ["", "## Structural tests (root-cause types 1 to 4)", "", "Review rounds 7 to 9 found 47 bypasses of four types, and round 10 and the final audit three more (J07). These tests check each type over every operation or every value of a class, not one example: "
          "STR-01 to STR-05 the trust boundary (classification, typed parameters, single runtime gate, read-only queries, human sessions; type 1), STR-06 canonical forms "
          "with generated spelling variants (type 2), STR-07 the register of agent-writable status fields (type 3), STR-08 and STR-09 digest-bound approvals and grow-only "
          "sets (type 4), STR-10 generated attack sequences (Hypothesis stateful testing, derandomised) with invariants checked after every step, STR-11 store provenance (type 5), STR-12 threshold authority (type 6), STR-13 fail-open comparators (type 7) and STR-14 witness-based soundness of schema compatibility (J01).", "",
          f"Result: {sum(x['pass'] for x in st_)}/{len(st_)} pass.", "", "| Id | Test | Observed | Pass |", "|---|---|---|---|"]
    for x in st_: L.append(f"| {x['id']} | {x['case'].replace('|', '/')[:200]} | {x['detail'].replace('|', '/')[:160]} | {'yes' if x['pass'] else '**NO**'} |")
    L += ["", "## Reachability and coverage", "",
          f"* Transitions reached through real guards: **{cv['transitions']['reached']}/{cv['transitions']['total']}**{' (unreached: ' + ', '.join(cv['transitions']['unreached']) + ')' if cv['transitions']['unreached'] else ''}.",
          f"* Proposal kinds committed: **{cv['proposal_kinds']['accepted']}/{cv['proposal_kinds']['total']}**.",
          f"* Guard predicates evaluated: **{cv['guard_predicates']['evaluated']}/{cv['guard_predicates']['total']}**.",
          f"* Agent roles that completed work: {', '.join(cv['roles']['used'])} (listed in proposal-kinds: {', '.join(cv['roles']['listed'])}).",
          f"* Agent execution profiles negotiated: {', '.join(cv['agent_profiles']['negotiated'])}; missing: {', '.join(cv['agent_profiles']['missing']) or 'none'}.",
          f"* Test obligations with controller evidence: {', '.join(cv['obligations']['with_evidence'])} of {', '.join(cv['obligations']['all'])}.",
          f"* Artifact types produced: {len(cv['artifact_types']['produced'])}. Schema artifact types the request-to-release simulation does not produce (evaluation, harness and paper-reproduction records; their rules are covered by the per-rule tests where a rule exists): {', '.join(cv['artifact_types']['not_produced_by_simulation'])}.",
          "* Gate items: " + ", ".join(f"{k} {v}" for k, v in cv["gate_items"].items()) + ". COMPUTED items are derived by the kernel from its own state; SIMULATED_INPUT items stand for scanners and measurements outside the control plane.", ""]
    L += ["## Property-based tests", "", "| Property | Seeds | Result | Statement |", "|---|---|---|---|"]
    for p in R["properties"]:
        extra = f" ({p.get('accepted_transitions')} committed transitions, {p.get('distinct_transitions_fired')} distinct, {p.get('rejected_attempts')} refused attempts)" if "accepted_transitions" in p else ""
        L.append(f"| {p['property']} | {p.get('seeds', '')} | {'PASS' if p['pass'] else 'FAIL: ' + str(p.get('counterexample') or p.get('violations'))[:120]} | {p.get('statement', '')}{extra} |")
    L += ["", "Defect found by the random walks during draft.3 and fixed: T08 (run.expired) could leave a READY task with a CANCELLING run. Fix: INV-17 and the coupling rule in state-machines.yaml (C02.2).", ""]
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--walks", type=int, default=40); ap.add_argument("--steps", type=int, default=200)
    a = ap.parse_args(); R = run(a.root, a.walks, a.steps)
    json.dump(R, open(os.path.join(a.root, "13-simulation-report.json"), "w"), indent=1, default=str)
    open(os.path.join(a.root, "13-simulation-report.md"), "w").write(md(R))
    print(f"simulation {'PASS' if R['pass'] else 'FAIL'}: transitions {R['coverage']['transitions']['reached']}/{R['coverage']['transitions']['total']}, "
          f"proposals {R['coverage']['proposal_kinds']['accepted']}/{R['coverage']['proposal_kinds']['total']}, variants {sum(v['pass'] for v in R['variants'])}/{len(R['variants'])}, "
          f"counterexamples {sum(c['closed'] for c in R['counterexamples'])}/9, reviewer cases {sum(x['pass'] for x in R['reviewer_counterexamples'])}/{len(R['reviewer_counterexamples'])}, audit H01-H11 cases {sum(x['pass'] for x in R.get('audit7_counterexamples', []))}/{len(R.get('audit7_counterexamples', []))}, review-7 attacks {sum(x['pass'] for x in R.get('review7_attacks', []))}/{len(R.get('review7_attacks', []))}, review-8 attacks {sum(x['pass'] for x in R.get('review8_attacks', []))}/{len(R.get('review8_attacks', []))}, review-9 attacks {sum(x['pass'] for x in R.get('review9_attacks', []))}/{len(R.get('review9_attacks', []))}, rule tests {sum(t['pass'] for t in R['rule_tests'])}/{len(R['rule_tests'])}, "
          f"review-10 attacks {sum(x['pass'] for x in R.get('review10_attacks', []))}/{len(R.get('review10_attacks', []))}, final-audit cases {sum(x['pass'] for x in R.get('final_audit_cases', []))}/{len(R.get('final_audit_cases', []))}, product-validation cases {sum(x['pass'] for x in R.get('apv_cases', []))}/{len(R.get('apv_cases', []))}, review-11 attacks {sum(x['pass'] for x in R.get('review11_attacks', []))}/{len(R.get('review11_attacks', []))}, review-12 attacks {sum(x['pass'] for x in R.get('review12_attacks', []))}/{len(R.get('review12_attacks', []))}, review-13 attacks {sum(x['pass'] for x in R.get('review13_attacks', []))}/{len(R.get('review13_attacks', []))}, review-14 attacks {sum(x['pass'] for x in R.get('review14_attacks', []))}/{len(R.get('review14_attacks', []))}, review-15 attacks {sum(x['pass'] for x in R.get('review15_attacks', []))}/{len(R.get('review15_attacks', []))}, review-16 attacks {sum(x['pass'] for x in R.get('review16_attacks', []))}/{len(R.get('review16_attacks', []))}, review-17 attacks {sum(x['pass'] for x in R.get('review17_attacks', []))}/{len(R.get('review17_attacks', []))}, review-18 attacks {sum(x['pass'] for x in R.get('review18_attacks', []))}/{len(R.get('review18_attacks', []))}, review-19 attacks {sum(x['pass'] for x in R.get('review19_attacks', []))}/{len(R.get('review19_attacks', []))}, review-20 attacks {sum(x['pass'] for x in R.get('review20_attacks', []))}/{len(R.get('review20_attacks', []))}, review-21 attacks {sum(x['pass'] for x in R.get('review21_attacks', []))}/{len(R.get('review21_attacks', []))}, review-23 attacks {sum(x['pass'] for x in R.get('review23_attacks', []))}/{len(R.get('review23_attacks', []))}, review-24 attacks {sum(x['pass'] for x in R.get('review24_attacks', []))}/{len(R.get('review24_attacks', []))}, review-25 attacks {sum(x['pass'] for x in R.get('review25_attacks', []))}/{len(R.get('review25_attacks', []))}, review-26 attacks {sum(x['pass'] for x in R.get('review26_attacks', []))}/{len(R.get('review26_attacks', []))}, review-27 attacks {sum(x['pass'] for x in R.get('review27_attacks', []))}/{len(R.get('review27_attacks', []))}, review-28 attacks {sum(x['pass'] for x in R.get('review28_attacks', []))}/{len(R.get('review28_attacks', []))}, review-29 attacks {sum(x['pass'] for x in R.get('review29_attacks', []))}/{len(R.get('review29_attacks', []))}, effect x event table {sum(x['pass'] for x in R.get('effect_event_matrix', []))}/{len(R.get('effect_event_matrix', []))}, lifecycle explorer {sum(x['pass'] for x in R.get('lifecycle_explorer', []))}/{len(R.get('lifecycle_explorer', []))}, draft.6 K cases {sum(x['pass'] for x in R.get('k_cases', []))}/{len(R.get('k_cases', []))}, integration walk {sum(x['pass'] for x in R.get('integration_walk', []))}/{len(R.get('integration_walk', []))}, structural {sum(x['pass'] for x in R.get('structural', []))}/{len(R.get('structural', []))}, formal models {sum(x['pass'] for x in R.get('formal', []))}/{len(R.get('formal', []))}, conformance gaps {sum(c['status'] == 'GAP' for c in R.get('conformance', []))} broken {sum(c['status'] == 'BROKEN' for c in R.get('conformance', []))}, properties {sum(p['pass'] for p in R['properties'])}/{len(R['properties'])}, {R['seconds']} s")
    sys.exit(0 if R["pass"] else 1)
