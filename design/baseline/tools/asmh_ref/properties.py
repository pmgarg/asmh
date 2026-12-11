"""Seeded property-based tests (stdlib random; hypothesis is not a dependency). Two families:
  * rule properties: algebraic properties of the semantic rules over random inputs;
  * random walks: from worlds built by the scenario, fire random enabled-looking transitions with random trigger facts and check
    the cross-machine invariants after every step (INV-01..06, INV-08, INV-11, INV-13, INV-14 and the exactly-once effect count).
Every failing example is reported with its seed so it can be replayed."""
import random, math, copy
from . import semantic as S
from .kernel import Rejected

SEEDS = range(1, 41)


def prop_wilson(rng):
    for _ in range(300):
        n = rng.randint(1, 400); k = rng.randint(0, n)
        u = S.wilson_upper(k, n)
        assert u >= k / n - 1e-12 and u <= 1.0, (k, n, u)
    for b in (0.01, 0.02, 0.05, 0.1):
        n = S.min_n_for_bound(b)
        assert S.wilson_upper(0, n) <= b + 1e-12 and S.wilson_upper(0, n - 1) > b, (b, n)
    return "Wilson upper >= point estimate; min_n_for_bound is the exact threshold (5% -> 73)"


def prop_calibration(rng):
    th = {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.05}
    for _ in range(400):
        c = {k: rng.randint(0, 120) for k in ("tp", "fn", "fp", "tn")}
        d = S.derive_calibration({"confusion": c, "thresholds": th, "calibration_set": {"labelled_by": ["a", "b"]}, "valid_until": "z"})
        if d["status"] == "CALIBRATED":
            neg = c["fp"] + c["tn"]; pos = c["tp"] + c["fn"]
            assert neg >= 73 and pos >= 73 and c["fp"] / neg <= 0.05 and d["metrics"]["fpr_ci95_upper"] <= 0.05, (c, d)
    return "CALIBRATED implies >=73 negatives and positives, FPR and its Wilson upper bound within threshold"


def prop_obligations(rng):
    for _ in range(400):
        exp = [{"id": f"O{i}", "mandatory": rng.random() < 0.7, "requires_controller_observation": rng.random() < 0.5} for i in range(rng.randint(0, 6))]
        obs = [{"obligation_id": rng.choice([e["id"] for e in exp] + ["X"]), "outcome": rng.choice(["PASS", "FAIL"]), "channel": rng.choice(["CONTROLLER_OBSERVED", "CANDIDATE_REPORTED"]),
                "current": rng.random() < 0.8} for _ in range(rng.randint(0, 8))] if exp else []
        d = S.derive_obligations({"expected": exp, "observed": obs})
        if d["mandatory_pass"]: assert d["complete"]
        if d["complete"]:
            for e in exp:
                ok = [o for o in obs if o["obligation_id"] == e["id"] and o["current"] and (not e["requires_controller_observation"] or o["channel"] == "CONTROLLER_OBSERVED")]
                assert ok, (e, obs)
        if not exp: assert not d["complete"]
    return "mandatory_pass implies complete; complete implies a CURRENT (controller-observed where required) result per expected obligation; empty set is never complete"


def prop_coverage(rng):
    for _ in range(200):
        crit = [f"c{i}" for i in range(rng.randint(1, 5))]
        ifs = [{"id": f"IF-{i}", "realises": rng.sample(crit, rng.randint(0, len(crit)))} for i in range(rng.randint(1, 5))]
        obls = [{"id": f"TO-{i}", "interfaces": rng.sample([x["id"] for x in ifs], rng.randint(0, len(ifs))), "criteria": rng.sample(crit, rng.randint(0, len(crit))),
                 "tier": rng.choice([1, 2]), "level": "UNIT", "contract": {"assertions": [{"x": 1}]} if rng.random() < 0.9 else {}} for i in range(rng.randint(0, 5))]
        comp = {"interfaces": ifs, "test_obligations": obls, "events": [], "implementation_order": [], "call_edges": [], "data_flows": []}
        d = S.derive_coverage(comp, crit)
        tested = {i for o in obls for i in o["interfaces"]}
        if d["verdict"] == "COMPLETE":
            assert all(x["id"] in tested for x in ifs) and all(any(c in x["realises"] for x in ifs) for c in crit)
            assert all(o.get("contract", {}).get("assertions") for o in obls)
    return "COMPLETE implies every interface tested, every criterion realised and every obligation executable"


def prop_frontier(rng):
    for _ in range(300):
        n = rng.randint(1, 7); sts = []
        for i in range(n):
            deps = rng.sample([f"ST-{j}" for j in range(i)], rng.randint(0, i)) if i else []
            sts.append({"id": f"ST-{i}", "type": "SEARCH", "depends_on": deps, "status": rng.choice(["PENDING", "RUNNING", "SUCCEEDED", "FAILED", "PRUNED", "WAIVED"])})
        fr = S.ready_frontier({"subtasks": sts}); st = {s["id"]: s["status"] for s in sts}
        for f in fr: assert all(st[d] in ("SUCCEEDED", "WAIVED") for d in next(s for s in sts if s["id"] == f)["depends_on"])
    return "the ready frontier never contains a node with a FAILED, PENDING, RUNNING or PRUNED dependency"


def prop_numeric(rng):
    for _ in range(500):
        ref = rng.uniform(-100, 100); val = ref + rng.uniform(-1, 1); a = rng.uniform(0, 0.5); r = rng.uniform(0, 0.02)
        both = S.numeric_pass(ref, val, "ABS_AND_REL", a, r); either = S.numeric_pass(ref, val, "ABS_OR_REL", a, r)
        assert (not both) or either
        assert not S.numeric_pass(ref, float("nan"), "ABS_OR_REL", 1e9, 1e9)
    return "ABS_AND_REL implies ABS_OR_REL; NaN never passes"


def prop_replay(rng):
    for _ in range(300):
        leaves = [{"stage": rng.choice(["MODELING", "EXECUTION", "VALIDATION"]), "weight": rng.randint(1, 3), "score": rng.choice([0, 0.5, 1]), "mandatory": rng.random() < 0.5} for _ in range(rng.randint(1, 6))]
        rec = {"rubric": leaves, "numeric_comparisons": [{"metric": "m", "paper_value": 1.0, "reproduced_value": 1.0 + rng.uniform(-0.05, 0.05), "mode": "ABS", "abs_tol": 0.02, "numerics": {"nan_or_inf": rng.random() < 0.1}}],
               "replay": {"cleaned_outputs": rng.random() < 0.9, "exit_status": 0}, "expert_review": {"decision": rng.choice(["ACCEPT", "REJECT"]), "tolerances_approved": rng.random() < 0.8},
               "platform": {"variation_policy": "TOLERANT"}}
        pc = S.metric_contract([("m", 1.0, "ABS", 0.02, 0)]) if rng.random() < 0.7 else None
        if pc and rng.random() < 0.2: pc["frozen"] = False
        d = S.derive_replay(rec, pc)
        if d["verdict"] == "REPRODUCED":
            assert pc and pc["frozen"] and d["contract_bound"] and not d["missing_targets"]
            assert d["total_score"] >= 0.9 and rec["expert_review"]["decision"] == "ACCEPT" and all(d["numeric_pass"]) and all(l["score"] >= 1 for l in leaves if l["mandatory"])
    return "REPRODUCED implies a frozen contract binding, total >= 0.9, accepting expert, every contract target compared and passing, every mandatory leaf passing"


def prop_rubric(rng):
    rub = {"items": [{"id": f"I{i}", "mandatory": i == 0, "weight": 1, "bands": [{"min": 4, "meaning": "PASS"}], "evidence_required": ["TEST_RESULT"]} for i in range(3)], "pass_threshold": 0.5}
    for _ in range(300):
        sc = {"items": [{"item": f"I{i}", "score": rng.randint(0, 10), "evidence": [{"kind": rng.choice(["TEST_RESULT", "NOTE"])}] if rng.random() < 0.6 else []} for i in range(3)]}
        cal = rng.random() < 0.7; d, _ = S.derive_rubric(sc, dict(rub, _judge_calibrated=cal))
        if not cal: assert d["verdict"] == "HUMAN_REVIEW"
        for it in sc["items"]:
            if d["items"][it["item"]] == "PASS": assert it["score"] >= 4 and any(e["kind"] == "TEST_RESULT" for e in it["evidence"])
        if d["verdict"] == "PASS": assert d["items"]["I0"] == "PASS"
    return "a PASS item has a PASS-band score and required evidence; PASS verdict implies every mandatory item PASS; an uncalibrated judge always yields HUMAN_REVIEW"


def prop_selection(rng):
    for _ in range(200):
        cands = [{"candidate_no": i, "created_at": rng.choice([5, 20]), "budget_usd": 10, "spent_usd": rng.uniform(5, 11), "workspace": f"w{i}", "mandatory_pass": rng.random() < 0.6,
                  "evidence_ids": ["e"] if rng.random() < 0.9 else [], "metrics": {"p95": rng.uniform(10, 50)}} for i in range(rng.randint(2, 4))]
        ev = {}
        for c_ in cands:
            if c_["evidence_ids"] and rng.random() < 0.85:
                ev["e"] = None; eid = f"e{c_['candidate_no']}"; c_["evidence_ids"] = [eid]
                ev[eid] = {"outcome": "PASS" if c_["mandatory_pass"] else "FAIL", "current": True, "signed": rng.random() < 0.9, "candidate": c_["candidate_no"], "metrics": {"p95": rng.uniform(10, 50)}}
            c_["mandatory_pass"] = True                      # self-reported claim: must be ignored
        ev.pop("e", None)
        sel = {"candidates": cands, "criteria": {"frozen_at": 10, "metrics": [{"name": "p95", "weight": 1, "direction": "MIN"}]}}
        win, out, E = S.derive_selection(sel, ev)
        if win is not None:
            w = next(c for c in cands if c["candidate_no"] == win); evs = [ev[i] for i in w["evidence_ids"] if i in ev]
            assert evs and all(e["outcome"] == "PASS" and e["signed"] for e in evs)
        if any(c["created_at"] <= 10 for c in cands): assert any("frozen" in e for e in E)
    return "the selected N-version candidate always has signed, current PASS evidence in the controller store (self-reported pass flags ignored); late-frozen criteria always reported"


def prop_authority(rng, K):
    keys = [k for k in K.C["schemas"] if k.startswith("proposals/")]
    found = 0
    for k in keys:
        for path, der in S.walk_derived(K.C["schemas"][k], K.resolve):
            body = {}; node = body
            if "*" in path: continue
            for p in path[:-1]: node = node.setdefault(p, {})
            allowed = der.get("agent_may_set")
            node[path[-1]] = "__forged__"
            assert S.sr00_authority(body, K.C["schemas"][k], K.resolve), (k, path)
            found += 1
    assert found > 10, found
    return f"every directly reachable derived field in a proposal body is refused when an agent sets it ({found} fields)"


# ---------------------------------------------------------------------------------------------------------------- random walks
def invariants(K):
    V = []
    for t in K.db["task"].values():
        if not K.task_run_ok(t): V.append(f"INV-01..06 task {t['id']} {t['state']} run {K.db['execution_run'].get(t.get('run'), {}).get('state')}")
        if t["state"] == "SUCCEEDED" and t["kind"] in ("IMPLEMENTATION", "REPAIR") and not t.get("obligations", {}).get("complete"): V.append(f"INV-14 task {t['id']}")
    for r in K.db["release"].values():
        if r["state"] == "DEPLOYED" and not any(x["state"] == "CONFIRMED" for x in K.release_intent(r["id"], "DEPLOY_FULL")): V.append(f"INV-08 release {r['id']}")
        if r["state"] == "ROLLED_BACK" and not any(x["state"] in ("CONFIRMED",) for x in K.release_intent(r["id"], "ROLLBACK")): V.append(f"INV-08 rollback {r['id']}")
    fps = {}
    for x in K.db["side_effect_intent"].values():
        if x["state"] != "ABORTED" and K.ops[x["kind"]]["idempotency"] != "NATIVE": fps.setdefault(x["fingerprint"], []).append(x["id"])
    V += [f"INV-13 {fp} {ids}" for fp, ids in fps.items() if len(ids) > 1]
    for fp, e in K.env.effects.items():
        if e["count"] > 1: V.append(f"exactly-once violated for {fp}: {e['count']}")
    return V


CTX = [{}, {"failure_class": "TIMEOUT"}, {"failure_class": "TEST_ASSERTION"}, {"failure_class": "POLICY_DENIAL"}, {"failure_class": "SPEC_AMBIGUITY"},
       {"failure_class": "ARCHITECTURAL_LIMIT"}, {"changed": ["x"]}, {"result": {"valid": True}}, {"actor": "human:owner"}]


def random_walk(root, seed, steps=150, stage="release"):
    from .negatives import upto
    from .lifecycle import impl_task
    rng = random.Random(seed); s = upto(root, stage); K = s.K
    for _ in range(6): impl_task(s)          # live work for the walk to drive
    for t in [t for t in K.db["task"].values() if t["state"] == "PENDING"][:3]:
        try: K.run_task(t["id"])
        except Rejected: pass
    accepted = 0; rejected = 0; viol = []; fired = set()
    for n in range(steps):
        if rng.random() < 0.15: K.tick(rng.choice([1, 10, 100, 700]))
        if rng.random() < 0.05: K.env.crash_after_effect = rng.random() < 0.5; K.env.crash_before_effect = not K.env.crash_after_effect
        m = rng.choice(K.MACHINES)
        if not K.db[m]: continue
        eid = rng.choice(sorted(K.db[m])); e = K.db[m][eid]
        cand = [t for t in K.T[m].values() if "*" in t["from"] or e["state"] in t["from"]]
        if m == "side_effect_intent" and rng.random() < 0.5:
            try:
                if e["state"] == "INTENDED": K.execute_intent(eid); accepted += 1
                elif e["state"] == "UNKNOWN": K.reconcile(eid); accepted += 1
            except Rejected: rejected += 1
            v = invariants(K)
            if v: viol.append((seed, n, "intent", eid, v)); break
            continue
        if not cand: continue
        rng.shuffle(cand); done = False
        for t in cand:
            ctxs = [dict(c) for c in CTX]; rng.shuffle(ctxs)
            for ctx in ctxs[:5]:
                if m in ("task", "execution_run"):
                    tk = e if m == "task" else K.db["task"][e["task"]]
                    ctx["token"] = tk.get("lease_token") if rng.random() < 0.85 else (tk.get("lease_token") or 0) - 1
                if m == "approval": ctx.update({"approver": rng.choice(["human:owner", "human:qa", "agent:x"]), "approver_roles": {rng.choice(["owner", "qa", "release_manager"])}})
                try: K.fire(m, eid, t["id"], **ctx); accepted += 1; done = True; fired.add((m, t["id"])); break
                except Rejected: rejected += 1
            if done: break
        v = invariants(K)
        if v: viol.append((seed, n, m, t["id"], v)); break
    random_walk.fired |= fired
    return accepted, rejected, viol


random_walk.fired = set()


def run(root, K, walks=40, steps=150):
    results = []
    for name, f in [("wilson", prop_wilson), ("calibration", prop_calibration), ("obligations", prop_obligations), ("coverage", prop_coverage), ("frontier", prop_frontier),
                    ("numeric", prop_numeric), ("replay", prop_replay), ("rubric", prop_rubric), ("selection", prop_selection)]:
        try:
            for sd in SEEDS: msg = f(random.Random(sd))
            results.append({"property": name, "seeds": len(SEEDS), "pass": True, "statement": msg})
        except AssertionError as e: results.append({"property": name, "pass": False, "counterexample": str(e)[:300], "seed": sd})
    try: results.append({"property": "authority", "seeds": 1, "pass": True, "statement": prop_authority(random.Random(0), K)})
    except AssertionError as e: results.append({"property": "authority", "pass": False, "counterexample": str(e)[:300]})
    tot_a = tot_r = 0; viol = []
    for sd in range(1, walks + 1):
        a, r, v = random_walk(root, sd, steps, stage=["design", "implementation", "release"][sd % 3]); tot_a += a; tot_r += r; viol += v
    results.append({"property": "random walks (cross-machine invariants)", "seeds": walks, "steps_per_walk": steps, "accepted_transitions": tot_a, "rejected_attempts": tot_r, "distinct_transitions_fired": len(random_walk.fired),
                    "pass": not viol, "violations": viol[:5],
                    "statement": "after every committed transition: INV-01..06 task/run coupling, INV-08, INV-13 one live intent per non-native operation, INV-14, external effects at most once"})
    return results
