"""Trusted semantic rules (semantic-rules.yaml). Each rule returns a list of violation strings; derive_* functions compute the
authoritative values an agent may never supply. Enforcement points: proposal pipeline step 'semantic' (C02.9) for agent
records, and the verification controller / eval runner for the records they produce (C13, C17)."""
import math, json, hashlib, re, unicodedata
from . import canon
from . import compat as _compat

# ------------------------------------------------------------------------------------------------ helpers
def wilson_upper(k, n, z=1.959963984540054):
    """Two-sided 95% Wilson score interval, upper bound."""
    if n == 0: return 1.0
    p = k / n; d = 1 + z * z / n
    c = p + z * z / (2 * n); r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return min(1.0, (c + r) / d)

def min_n_for_bound(bound, z=1.959963984540054):
    """Smallest n for which zero observed errors gives a Wilson upper bound <= bound: z^2 / (n + z^2) <= bound."""
    return math.ceil(z * z * (1 - bound) / bound - 1e-9)

def numeric_pass(ref, val, mode, abs_tol=0.0, rel_tol=0.0):
    """P21 numerical comparison semantics. rel is relative to |ref|; ABS_OR_REL is numpy.isclose-style."""
    # review round 11 (RV11-J07-c): every operand must be a finite number (an infinite reference or tolerance used to pass anything)
    fin = lambda x: isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)
    if not (fin(ref) and fin(val) and fin(abs_tol) and fin(rel_tol)) or abs_tol < 0 or rel_tol < 0: return False
    d = abs(val - ref); a = d <= abs_tol; r = d <= rel_tol * abs(ref)
    return {"ABS": a, "REL": r, "ABS_OR_REL": a or r, "ABS_AND_REL": a and r}[mode]

def digest(o): return "sha256:" + hashlib.sha256(json.dumps(o, sort_keys=True).encode()).hexdigest()

# ------------------------------------------------------------------------------------------------ SR-00 authority
def walk_derived(schema, resolve, path=()):
    """Yield (path, x-asmh-derived) for every annotated property reachable in a schema (arrays use '*')."""
    if not isinstance(schema, dict): return
    if "$ref" in schema:
        sub = resolve(schema["$ref"])
        if sub is not None: yield from walk_derived(sub, resolve, path)
    if "x-asmh-derived" in schema: yield path, schema["x-asmh-derived"]
    for k, v in schema.get("properties", {}).items(): yield from walk_derived(v, resolve, path + (k,))
    if "items" in schema: yield from walk_derived(schema["items"], resolve, path + ("*",))
    for sub in schema.get("allOf", []): yield from walk_derived(sub, resolve, path)

def values_at(o, path):
    if not path: yield o; return
    k = path[0]
    if k == "*":
        if isinstance(o, list):
            for x in o: yield from values_at(x, path[1:])
    elif isinstance(o, dict) and k in o: yield from values_at(o[k], path[1:])

def sr00_authority(body, schema, resolve):
    """An agent proposal may not establish an authoritative status (INV-15)."""
    E = []
    for path, der in walk_derived(schema, resolve):
        allowed = der.get("agent_may_set")
        for v in values_at(body, path):
            if allowed is None: E.append(f"SR-00: agent set derived field {'/'.join(path)} ({der['rule']})")
            elif v not in allowed: E.append(f"SR-00: agent set {'/'.join(path)}={v!r}; only {allowed} allowed ({der['rule']})")
    return E

# ------------------------------------------------------------------------------------------------ SR-01 design coverage
def derive_coverage(comp, approved_criteria, alternatives_approved=False):
    ifs = comp["interfaces"]; obls = comp["test_obligations"]; iid = {i["id"] for i in ifs}
    crit_if = {c for i in ifs for c in i.get("realises", [])}
    crit_t2 = {c for o in obls if o.get("tier") == 2 for c in o.get("criteria", [])}
    if_tested = {i for o in obls for i in o.get("interfaces", [])}
    prod = {}; cons = {}
    for i in ifs:
        for e in i.get("produces", []): prod.setdefault(e, []).append(i["id"])
        for e in i.get("consumes", []): cons.setdefault(e, []).append(i["id"])
    dangling = [{"event": e["name"], "problem": "NO_PRODUCER"} for e in comp.get("events", []) if e["name"] not in prod]
    dangling += [{"event": e["name"], "problem": "NO_CONSUMER"} for e in comp.get("events", []) if e["name"] not in cons and not any(i.get("external_consumer") for i in ifs if e["name"] in i.get("produces", []))]
    order = [x for s in comp.get("implementation_order", []) for x in s["interfaces"]]
    pos = {x: n for n, x in enumerate(order)}
    viol = [f"{a}->{b}" for a, b in comp.get("call_edges", []) if a in pos and b in pos and pos[a] < pos[b]]
    flows = [dict(f, compatibility=derive_flow_compat(comp, f)) for f in comp.get("data_flows", [])]      # computed here, never read from the agent (reviewer 2, G12)
    unknown = [f"{f['event']}:{f['producer']}->{f['consumer']}" for f in flows if f["compatibility"] != "COMPATIBLE"]
    contract_tested = {(tuple(sorted(o["interfaces"]))) for o in obls if o.get("level") == "CONTRACT"}
    unknown_untested = [u for u, f in zip(unknown, [f for f in flows if f["compatibility"] != "COMPATIBLE"])
                        if tuple(sorted([f["producer"], f["consumer"]])) not in contract_tested]
    no_contract = [o["id"] for o in obls if not o.get("contract") or not o["contract"].get("assertions")]
    # draft.4 (audit H04): relational, not set-membership. Each approved criterion needs a tier-2 obligation that covers that criterion
    # AND targets an interface that realises it; references must resolve; ids are unique; the implementation order lists every interface once.
    realisers = {}
    for i in ifs:
        for c in i.get("realises", []): realisers.setdefault(c, set()).add(i["id"])
    mismatch = sorted(c for c in approved_criteria if c in realisers and c in crit_t2 and not any(o.get("tier") == 2 and c in o.get("criteria", []) and set(o.get("interfaces", [])) & realisers[c] for o in obls))
    # draft.5 (final audit J06): responsibility coverage. A criterion realised by several interfaces is JOINT by default: every realiser
    # carries part of the responsibility, so each needs a tier-2 obligation for that criterion targeting it, or one integration obligation
    # targeting all of them. ALTERNATIVE (one selected realiser suffices) counts only when the compilation declares it AND an architect
    # approved the architecture selection for this compilation (alternatives_approved); otherwise it is treated as JOINT.
    decl = {d.get("criterion"): d for d in comp.get("realisation_modes", []) if isinstance(d, dict)}
    t2 = [o for o in obls if o.get("tier") == 2]
    # review round 11 (RV11-J06-a): one obligation may prove a JOINT responsibility for several interfaces only at an integration-capable
    # level (CONTRACT, INTEGRATION or E2E), never a UNIT test that merely lists them
    # review round 12 (RV12-J06-a/b): the per-realiser fallback counts a below-integration obligation only when it targets exactly that one
    # interface; a UNIT obligation that lists several interfaces proves none of them
    def _covers(c, rs):
        rs = set(rs)
        return any(c in o.get("criteria", []) and rs <= set(o.get("interfaces", []))
                   and (str(o.get("level", "")).strip().upper() in ("CONTRACT", "INTEGRATION", "E2E") or (len(rs) == 1 and set(o.get("interfaces", [])) == rs))
                   for o in t2)
    resp_gap = []
    for c in sorted(set(approved_criteria) & set(realisers)):
        rs = realisers[c]; d = decl.get(c) or {}
        if d.get("mode") == "ALTERNATIVE" and alternatives_approved and d.get("selected") and set(d["selected"]) <= rs: need = set(d["selected"])
        else: need = rs
        if _covers(c, need): continue
        resp_gap += [f"{c}:{r}" for r in sorted(need) if not _covers(c, [r])]
    oid = {o["id"] for o in obls}
    dangling_refs = sorted({f"{o['id']}->{x}" for o in obls for x in o.get("interfaces", []) if x not in iid}
                           | {f"{o['id']}->{c}" for o in obls for c in o.get("criteria", []) if approved_criteria and c not in set(approved_criteria)}
                           | {f"{i['id']}->{c}" for i in ifs for c in i.get("realises", []) if approved_criteria and c not in set(approved_criteria)}
                           | {f"{a}->{b}" for a, b in comp.get("call_edges", []) if a not in iid or b not in iid}
                           | {f"order->{x}" for x in order if x not in iid})
    dup = sorted({x for x in [i["id"] for i in ifs] if [i["id"] for i in ifs].count(x) > 1} | {x for x in [o["id"] for o in obls] if [o["id"] for o in obls].count(x) > 1}
                 | {x for x in order if order.count(x) > 1})
    missing_order = sorted(iid - set(order)) if ifs else []
    d = {"criteria_without_interface": sorted(set(approved_criteria) - crit_if), "criteria_without_test_obligation": sorted(set(approved_criteria) - crit_t2),
         "interfaces_without_criterion": sorted(i["id"] for i in ifs if not i.get("realises")), "interfaces_without_test": sorted(iid - if_tested),
         "dangling_events": dangling, "order_violations": viol, "unresolved_low_confidence": [x["source_id"] for x in comp.get("low_confidence_extractions", [])],
         "dataflow_unknown": unknown, "dataflow_unknown_without_contract_test": unknown_untested, "obligations_without_executable_contract": no_contract,
         "criterion_test_interface_mismatch": mismatch, "criterion_responsibility_uncovered": resp_gap, "dangling_references": dangling_refs, "duplicate_ids": dup, "interfaces_missing_from_order": missing_order}
    blocking = [k for k, v in d.items() if v]
    d["verdict"] = "INCOMPLETE" if blocking else "COMPLETE"
    return d

def sr01_coverage_report(report, comp=None, approved_criteria=None):
    E = []
    lists = ["criteria_without_interface", "criteria_without_test_obligation", "interfaces_without_criterion", "interfaces_without_test", "dangling_events",
             "order_violations", "unresolved_low_confidence", "dataflow_unknown_without_contract_test", "obligations_without_executable_contract",
             "criterion_test_interface_mismatch", "criterion_responsibility_uncovered", "dangling_references", "duplicate_ids", "interfaces_missing_from_order"]
    if report.get("verdict") == "COMPLETE" and any(report.get(k) for k in lists):
        E.append("SR-01: COMPLETE with non-empty " + ", ".join(k for k in lists if report.get(k)))
    if comp is not None:
        d = derive_coverage(comp, approved_criteria or [])
        for k, v in d.items():
            if k in report and report[k] != v: E.append(f"SR-01: {k} differs from recomputation")
    return E

# ------------------------------------------------------------------------------------------------ SR-02 judge calibration
POLICY_MAX_ABSTAIN = 0.2     # platform policy ceiling for judge abstention (audit H02)
POLICY_MIN_KAPPA = 0.6; POLICY_MAX_ERR = 0.05   # platform policy floors for agreement and error rates (review round 8)
# draft.5 (final audit J07, threshold authority): every threshold a decision uses comes from versioned policy. A value in a submitted or
# observed record may only TIGHTEN it, and only if it is a finite number; anything else (missing, NaN, infinite, wrong type, looser) is
# ignored and the policy value is used. authority.THRESHOLD_SITES lists every site; STR-12 attacks each one with loosening values.
POLICY_VERSION = "policy-2026-12-09"
POLICY = {"spike_rel_tol_max": 0.1, "calibration_min_kappa": POLICY_MIN_KAPPA, "calibration_max_fpr": POLICY_MAX_ERR, "calibration_max_fnr": POLICY_MAX_ERR,
          "calibration_max_abstain_rate": 0.2, "harness_min_meaningful_improvement": 0.03, "verifier_max_fnr_mandatory": 0.1, "verifier_max_fpr": 0.1}
def policy_threshold(name, data_value=None, tighter="lower", policy=None):
    """The effective threshold: POLICY[name] (or `policy` when the caller passes a policy value it read from versioned policy), tightened
    by data_value only when data_value is a finite number in the tighter direction. tighter='lower': a smaller value is stricter (max error,
    tolerance); 'higher': a larger value is stricter (min kappa, min improvement)."""
    p = POLICY[name] if policy is None else policy
    if not (isinstance(data_value, (int, float)) and not isinstance(data_value, bool) and math.isfinite(data_value)): return p
    return min(p, data_value) if tighter == "lower" else max(p, data_value)
def derive_calibration(rep, now=None):
    c = rep["confusion"]; th = dict(rep["thresholds"])
    # review round 8 (RV8-H02-a): the caller may tighten the thresholds but never relax them past the platform policy
    th["min_kappa"] = policy_threshold("calibration_min_kappa", th.get("min_kappa"), "higher")
    th["max_fpr"] = policy_threshold("calibration_max_fpr", th.get("max_fpr")); th["max_fnr"] = policy_threshold("calibration_max_fnr", th.get("max_fnr"))
    neg = c["fp"] + c["tn"]; pos = c["tp"] + c["fn"]; n = neg + pos
    fpr = c["fp"] / neg if neg else 1.0; fnr = c["fn"] / pos if pos else 1.0
    po = (c["tp"] + c["tn"]) / n if n else 0.0
    pe = (((c["tp"] + c["fp"]) * pos) + ((c["fn"] + c["tn"]) * neg)) / (n * n) if n else 1.0
    kappa = (po - pe) / (1 - pe) if pe < 1 else 0.0
    fpr_u = wilson_upper(c["fp"], neg); fnr_u = wilson_upper(c["fn"], pos)
    req = {"negatives": min_n_for_bound(th["max_fpr"]), "positives": min_n_for_bound(th["max_fnr"])}
    # draft.4 (audit H02): distinct, independent labellers (not the judge, no duplicates) and selective risk: abstention is reported as
    # coverage and must stay within max_abstain_rate (default 0.2); per-risk-class coverage, when supplied, must meet the same bound.
    lab = [canon.name(x) for x in rep["calibration_set"].get("labelled_by", [])];   judge_id = (rep.get("judge") or {}).get("model", {}).get("name") if isinstance((rep.get("judge") or {}).get("model"), dict) else None   # RV8-H02-c: one person, one label set
    ab = c.get("abstain", 0); cov = n / (n + ab) if n + ab else 0.0; max_ab = policy_threshold("calibration_max_abstain_rate", th.get("max_abstain_rate"))   # RV7-H02-b: a caller may tighten, never relax
    indep = len(set(lab)) >= 2 and len(set(lab)) == len(lab) and (judge_id is None or canon.name(judge_id) not in lab) and None not in lab
    per_class = rep.get("coverage_by_risk_class") or rep["calibration_set"].get("coverage_by_risk_class") or {}     # RV8-H02-e
    class_ok = all((v.get("decided", 0) / max(v.get("decided", 0) + v.get("abstain", 0), 1)) >= 1 - max_ab for v in per_class.values())
    counts_ok = all(type(c.get(k, 0)) is int and c.get(k, 0) >= 0 for k in ("tp", "fn", "fp", "tn", "abstain"))   # RV7-H02-g
    counts_ok = counts_ok and set(c) <= {"tp", "fn", "fp", "tn", "abstain"}       # RV10-H02-a: an unknown key is never silently ignored
    ok = (counts_ok and indep and (1 - cov) <= max_ab and class_ok and kappa >= th["min_kappa"] and fpr <= th["max_fpr"] and fnr <= th["max_fnr"] and fpr_u <= th["max_fpr"] and fnr_u <= th["max_fnr"]
          and neg >= req["negatives"] and pos >= req["positives"] and len(rep["calibration_set"].get("labelled_by", [])) >= 2
          and rep["calibration_set"].get("negatives", neg) == neg and rep["calibration_set"].get("positives", pos) == pos
          and (now is None or rep["valid_until"] > now))
    return {"metrics": {"cohen_kappa": round(kappa, 6), "false_positive_rate": round(fpr, 6), "false_negative_rate": round(fnr, 6), "fpr_ci95_upper": round(fpr_u, 6), "fnr_ci95_upper": round(fnr_u, 6),
                        "abstain_rate": round(c.get("abstain", 0) / (n + c.get("abstain", 0)), 6) if n + c.get("abstain", 0) else 0.0, "coverage": round(cov, 6),
                        "independent_labellers": indep, "risk_class_coverage_ok": class_ok},
            "required_sizes": req, "status": "CALIBRATED" if ok else "NOT_CALIBRATED"}

def sr02_calibration(rep, now=None):
    E = []
    if "confusion" not in rep: return ["SR-02: no confusion counts; status cannot be derived"]
    d = derive_calibration(rep, now)
    if rep.get("status") != d["status"]: E.append(f"SR-02: status {rep.get('status')} but derived {d['status']} (fpr_upper={d['metrics']['fpr_ci95_upper']}, need negatives>={d['required_sizes']['negatives']})")
    m = rep.get("metrics", {})
    for k in ["false_positive_rate", "false_negative_rate"]:
        if k in m and abs(m[k] - d["metrics"][k]) > 1e-6: E.append(f"SR-02: {k} {m[k]} differs from confusion counts ({d['metrics'][k]})")
    return E

# ------------------------------------------------------------------------------------------------ SR-03 paper contract freeze
def validate_before_freeze(pc, allowed_licences=("MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause")):
    V = []
    wp_units = {}
    for w in pc.get("work_packages", []):
        for u in w["units"]: wp_units.setdefault(u, []).append(w["id"])
    ev = {e["evidence_id"]: e for e in pc.get("reference_evidence", [])}
    checks = {c["unit_id"] for c in pc.get("validation_plan", {}).get("unit_checks", [])}
    if not pc.get("validation_plan", {}).get("requirement_review"): V.append({"unit_id": "*", "rule": "REQUIREMENT_REVIEW_DISABLED"})
    unit_ids = set()
    # draft.4 (audit H05): graph integrity before freezing: unique unit and package ids, package dependencies resolve and are acyclic,
    # package and unit evidence references resolve, evidence packages resolve, surfaces project onto the declared file tree, plan checks resolve.
    uids = [u["unit_id"] for u in pc.get("units", [])]; pids = [w["id"] for w in pc.get("work_packages", [])]
    for x in sorted({x for x in uids if uids.count(x) > 1}): V.append({"unit_id": x, "rule": "DUPLICATE_UNIT_ID"})
    for x in sorted({x for x in pids if pids.count(x) > 1}): V.append({"unit_id": x, "rule": "DUPLICATE_PACKAGE_ID"})
    deps = {w["id"]: list(w.get("depends_on", [])) for w in pc.get("work_packages", [])}
    for w, ds in deps.items():
        for d_ in ds:
            if d_ not in deps: V.append({"unit_id": w, "rule": "PACKAGE_DEPENDS_ON_UNKNOWN_PACKAGE"})
    state = {}
    def _cyc(w):
        state[w] = 1
        for d_ in deps.get(w, []):
            if d_ in deps and (state.get(d_) == 1 or (d_ not in state and _cyc(d_))): return True
        state[w] = 2; return False
    if any(w not in state and _cyc(w) for w in deps): V.append({"unit_id": "*", "rule": "PACKAGE_DEPENDENCY_CYCLE"})
    for w in pc.get("work_packages", []):
        for e_ in w.get("evidence_ids", []):
            if e_ not in ev: V.append({"unit_id": w["id"], "rule": "PACKAGE_EVIDENCE_UNRESOLVED"})
    for e in ev.values():
        if e.get("package") and e["package"] not in deps: V.append({"unit_id": e["evidence_id"], "rule": "EVIDENCE_PACKAGE_UNKNOWN"})
    tree = set((pc.get("architecture") or {}).get("file_tree") or [])
    # reviewer round 7: duplicate evidence ids (RV7-H05-a), a missing file tree (RV7-H05-b) and evidence used outside its package (RV7-H05-c)
    eids = [e["evidence_id"] for e in pc.get("reference_evidence", [])]
    for x in sorted({x for x in eids if eids.count(x) > 1}): V.append({"unit_id": x, "rule": "DUPLICATE_EVIDENCE_ID"})
    if not tree and any(u.get("implementation_surfaces") and u.get("status") != "DESCOPED" for u in pc.get("units", [])):
        V.append({"unit_id": "*", "rule": "FILE_TREE_MISSING"})
    active = [u for u in pc.get("units", []) if u.get("status") != "DESCOPED"]
    if not active: V.append({"unit_id": "*", "rule": "NO_ACTIVE_UNITS"})                                   # RV8-H05-b/c
    for u in pc.get("units", []):
        if u.get("status") == "DESCOPED" and not u.get("descope_approval"): V.append({"unit_id": u["unit_id"], "rule": "DESCOPE_WITHOUT_APPROVAL"})
    evd = {e["evidence_id"]: e for e in pc.get("reference_evidence", [])}
    for w in pc.get("work_packages", []):                    # RV8-H05-a: evidence a package lists may support only units that package owns
        for eid in w.get("evidence_ids", []):
            for uid in (evd.get(eid) or {}).get("units", []):
                if uid in wp_units and w["id"] not in wp_units[uid]: V.append({"unit_id": uid, "rule": "EVIDENCE_UNIT_OUTSIDE_PACKAGE"})
    for e in pc.get("reference_evidence", []):
        if e.get("package") in deps:
            for uid in e.get("units", []):
                if uid in wp_units and e["package"] not in wp_units[uid]: V.append({"unit_id": uid, "rule": "EVIDENCE_UNIT_OUTSIDE_PACKAGE"})
    for c_ in pc.get("validation_plan", {}).get("unit_checks", []):
        if c_["unit_id"] not in set(uids): V.append({"unit_id": c_["unit_id"], "rule": "PLAN_CHECK_UNKNOWN_UNIT"})
    for u in pc.get("units", []):
        if u.get("status") == "DESCOPED": continue
        for pe in u.get("paper_evidence", []):
            ref = pe.get("evidence_id") if isinstance(pe, dict) else (pe if isinstance(pe, str) and pe.startswith("REF-") else None)
            if ref is not None and ref not in ev: V.append({"unit_id": u["unit_id"], "rule": "UNIT_EVIDENCE_UNRESOLVED"})
        if tree:
            for sf in u.get("implementation_surfaces", []):
                path = sf.get("path") if isinstance(sf, dict) else str(sf).split("::")[0].split("#")[0]
                # review round 10 (RV10-H05-a): an empty path (for example '::solve' or '#L10') is refused, never skipped
                if not path or path not in tree: V.append({"unit_id": u["unit_id"], "rule": "SURFACE_NOT_IN_FILE_TREE"})
        for op_ in u.get("owner_packages", []):
            if op_ not in deps: V.append({"unit_id": u["unit_id"], "rule": "OWNER_PACKAGE_UNKNOWN"})
    for u in pc.get("units", []):
        uid = u["unit_id"]; unit_ids.add(uid)
        if u.get("status") == "DESCOPED": continue
        if not u.get("source") or not u.get("paper_evidence"): V.append({"unit_id": uid, "rule": "NO_SOURCE_PASSAGE"})
        if len(wp_units.get(uid, [])) != 1: V.append({"unit_id": uid, "rule": "OWNERSHIP_NOT_EXACTLY_ONE"})
        if uid in wp_units and set(u.get("owner_packages", [])) != set(wp_units[uid]): V.append({"unit_id": uid, "rule": "OWNER_PACKAGE_MISMATCH"})
        if not u.get("implementation_surfaces"): V.append({"unit_id": uid, "rule": "NO_SURFACE"})
        if not u.get("verification_targets"): V.append({"unit_id": uid, "rule": "NO_VERIFICATION_TARGET"})
        for t in u.get("verification_targets", []):
            if t["kind"] == "METRIC":
                tol = t.get("tolerance") or {}
                if not tol: V.append({"unit_id": uid, "rule": "METRIC_WITHOUT_TOLERANCE"})
                if not t.get("metric") or t.get("paper_value") is None: V.append({"unit_id": uid, "rule": "METRIC_TARGET_WITHOUT_NAME_OR_PAPER_VALUE"})
                elif tol.get("source") not in ("PAPER", "EXPERT_APPROVED", "AUTHOR_CODE", "STATISTICAL"): V.append({"unit_id": uid, "rule": "TOLERANCE_SOURCE"})
                if u.get("type") in ("TRAINING", "EVALUATION", "METRIC") and not u.get("stochastic"): V.append({"unit_id": uid, "rule": "STOCHASTIC_PROTOCOL_MISSING"})
        if uid not in checks: V.append({"unit_id": uid, "rule": "NOT_IN_VALIDATION_PLAN"})
    for w in pc.get("work_packages", []):
        for uid in w["units"]:
            if uid not in unit_ids: V.append({"unit_id": uid, "rule": "PACKAGE_REFERS_UNKNOWN_UNIT"})
    for e in pc.get("reference_evidence", []):           # every entry, so a duplicate id cannot shadow one (RV7-H05-a)
        if e["role"] == "LOCAL_REUSE" and str(e.get("licence") or "").strip().lower() not in {x.lower() for x in allowed_licences}: V.append({"unit_id": ",".join(e["units"]), "rule": "REFERENCE_LICENCE_NOT_AUTHORISED"})
        for uid in e["units"]:
            if uid not in unit_ids: V.append({"unit_id": uid, "rule": "EVIDENCE_REFERS_UNKNOWN_UNIT"})
    return {"status": "FAIL" if V else "PASS", "violations": V}

def sr03_paper_contract(pc):
    v = validate_before_freeze(pc)
    E = [f"SR-03: {x['rule']} ({x['unit_id']})" for x in v["violations"]] if pc.get("frozen") else []
    if pc.get("frozen") and pc.get("freeze_validation", {}).get("status") == "PASS" and v["status"] == "FAIL":
        E.append("SR-03: freeze_validation PASS contradicts recomputation")
    return E

# ------------------------------------------------------------------------------------------------ SR-04 ADR
def sr04_adr(adr, claims=None, risk_approval_granted=False):
    E = []; names = [o["name"] for o in adr.get("options", [])]
    if len(names) < 2: E.append("SR-04: fewer than two options")
    if len(set(names)) != len(names): E.append("SR-04: duplicate option names")
    if adr.get("choice") not in names: E.append(f"SR-04: choice {adr.get('choice')!r} is not one of the options")
    if adr.get("status") == "ACCEPTED":
        if not adr.get("evidence_refs"): E.append("SR-04: ACCEPTED without evidence_refs")
        cited = [c for o in adr.get("options", []) for c in o.get("evidence_claims", [])]
        if not cited: E.append("SR-04: ACCEPTED but no option cites a claim")
        if claims is not None:
            bad = [c for c in cited if claims.get(c) not in ("SUPPORTED", "CONTESTED")]
            if bad: E.append(f"SR-04: cited claims not SUPPORTED: {bad}")
        if adr.get("unresolved_limitations") and not risk_approval_granted and adr.get("research_level", 0) >= 2:
            E.append("SR-04: unresolved limitations without a GRANTED RISK_ACCEPTANCE approval")
    return E

# ------------------------------------------------------------------------------------------------ SR-05 gate catalogue
def sr05_gate_catalogue(cat):
    E = []; ids = [g["id"] for g in cat.get("gates", [])]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup: E.append(f"SR-05: duplicate gates {dup}")
    for g in cat.get("gates", []):
        it = [i["id"] for i in g.get("items", [])]
        if len(set(it)) != len(it): E.append(f"SR-05: {g['id']} duplicate item ids")
        if not any(i.get("mandatory") for i in g.get("items", [])): E.append(f"SR-05: {g['id']} has no mandatory item")
        for i in g.get("items", []):
            if i.get("mandatory") and i.get("waivable") and i.get("non_waivable_class"): E.append(f"SR-05: {g['id']}/{i['id']} non-waivable class marked waivable")
        th = g.get("threshold", 0)
        if not (0 <= th <= 1): E.append(f"SR-05: {g['id']} threshold outside [0,1]")
    return E

# ------------------------------------------------------------------------------------------------ SR-06 scientific replay
def metric_contract(metrics, stochastic=None):
    """Small FROZEN paper contract with one METRIC unit per (metric, paper_value, mode, abs, rel); used by tests and the simulation."""
    units = []
    for n, (m, pv, mode, a, r) in enumerate(metrics):
        u = {"unit_id": f"unit_{n:03d}", "type": "METRIC" if stochastic else "ALGORITHM", "source": "§4", "paper_evidence": ["Table 2"], "owner_packages": [f"wp_{n}"],
             "implementation_surfaces": ["eval.py"], "status": "IN_SCOPE",
             "verification_targets": [{"kind": "METRIC", "description": m, "method": "REPLAY_METRIC", "metric": m, "paper_value": pv, "tolerance": {"abs": a, "rel": r, "mode": mode, "source": "PAPER"}}]}
        if stochastic: u["stochastic"] = dict(stochastic)
        units.append(u)
    return {"frozen": True, "units": units, "work_packages": [{"id": f"wp_{n}", "units": [u["unit_id"]]} for n, u in enumerate(units)],
            "validation_plan": {"requirement_review": True, "unit_checks": [{"unit_id": u["unit_id"]} for u in units]}, "reference_evidence": [], "architecture": {"file_tree": ["eval.py"]}}

def contract_targets(contract):
    """Metric targets of a FROZEN paper contract: {metric: {paper_value, mode, abs_tol, rel_tol, stochastic{seeds_min, aggregation} or None}}."""
    T = {}
    for u in (contract or {}).get("units", []):
        if u.get("status") == "DESCOPED": continue
        for t in u.get("verification_targets", []):
            if t.get("kind") != "METRIC": continue
            tol = t.get("tolerance") or {}
            T[t.get("metric") or t.get("name") or u["unit_id"]] = {"paper_value": t.get("paper_value", t.get("value")), "mode": tol.get("mode", "ABS_OR_REL"),
                "abs_tol": tol.get("abs", tol.get("abs_tol", 0)), "rel_tol": tol.get("rel", tol.get("rel_tol", 0)), "stochastic": u.get("stochastic")}
    return T

def derive_replay(rec, contract=None):
    """Draft.3 (reviewer CX-5): seeds, aggregation, tolerances and the paper value come from the FROZEN paper contract, never from the
    replay record; every contract metric target needs a comparison; with no frozen contract or no comparison the verdict is never REPRODUCED."""
    out = {"numeric": [], "unbound": []}
    frozen = bool(contract and contract.get("frozen") and validate_before_freeze(contract)["status"] == "PASS")
    T = contract_targets(contract) if frozen else {}
    seen = set()
    for c in rec.get("numeric_comparisons", []):
        tg = T.get(c["metric"]); seen.add(c["metric"])
        if tg is None: out["numeric"].append(False); out["unbound"].append(c["metric"]); continue
        st = c.get("stochastic"); val = c["reproduced_value"]; ok_proto = True; proto = tg["stochastic"]
        if proto:
            vals = (st or {}).get("values", []); need = proto.get("seeds_min", proto.get("runs_min", 3))
            ok_proto = len(vals) >= need and len(set((st or {}).get("seeds", range(len(vals))))) >= need
            agg = proto.get("aggregation", "MEDIAN")
            val = (sorted(vals)[len(vals) // 2] if agg == "MEDIAN" else sum(vals) / len(vals)) if vals else None
        if val is None: out["numeric"].append(False); continue
        if proto and proto.get("test", "NONE") != "NONE" and len(vals) >= 2:
            # stochastic protocol (P21): the paper value must lie within the replay's confidence interval widened by the contract tolerance
            m_ = sum(vals) / len(vals); sd = (sum((x - m_) ** 2 for x in vals) / (len(vals) - 1)) ** 0.5
            z = {0.9: 1.645, 0.95: 1.96, 0.99: 2.576}.get(round(proto.get("ci_level", 0.95), 2), 1.96); hw = z * sd / len(vals) ** 0.5
            tol = max(tg["abs_tol"] or 0, (tg["rel_tol"] or 0) * abs(tg["paper_value"]))
            ok_proto = ok_proto and (m_ - hw - tol) <= tg["paper_value"] <= (m_ + hw + tol)
        nm = c.get("numerics", {})
        ok = (ok_proto and not nm.get("nan_or_inf") and not nm.get("overflow") and nm.get("converged", True)
              and numeric_pass(tg["paper_value"], val, tg["mode"], tg["abs_tol"], tg["rel_tol"])
              and (c.get("baseline") is None or (c["baseline"]["reproduced"] and c["baseline"]["same_conditions"])))
        out["numeric"].append(ok)
    leaves = rec.get("rubric", []); W = sum(l["weight"] for l in leaves) or 1
    stage = {}
    for st_ in ("MODELING", "EXECUTION", "VALIDATION"):
        ls = [l for l in leaves if l["stage"] == st_]; w = sum(l["weight"] for l in ls)
        stage[st_] = round(sum(l["weight"] * l.get("score", 0) for l in ls) / w, 6) if w else 0.0
    R = round(sum(l["weight"] * l.get("score", 0) for l in leaves) / W, 6)
    mand_ok = all(l.get("score", 0) >= 1 for l in leaves if l["mandatory"])
    mod_ok = all(l.get("score", 0) >= 1 for l in leaves if l["mandatory"] and l["stage"] == "MODELING")
    rp = rec.get("replay", {})
    ran = rp.get("cleaned_outputs") and rp.get("exit_status") == 0 and rec.get("dataset_availability") != "MISSING"
    er = rec.get("expert_review") or {}
    expert_ok = er.get("decision") in ("ACCEPT", "ACCEPT_WITH_LIMITATIONS") and er.get("tolerances_approved") is True
    plat_ok = rec.get("platform", {}).get("variation_policy") != "IDENTICAL_REQUIRED" or rec["platform"]["reference_hardware"] == rec["platform"]["replay_hardware"]
    missing = sorted(set(T) - seen); out["missing_targets"] = missing
    numeric_ok = frozen and bool(out["numeric"]) and all(out["numeric"]) and not missing
    if not ran: v = "UNVERIFIABLE"
    elif mand_ok and numeric_ok and R >= 0.9 and expert_ok and plat_ok: v = "REPRODUCED"
    elif mod_ok and R >= 0.5 and expert_ok: v = "PARTIALLY_REPRODUCED"
    else: v = "NOT_REPRODUCED"
    return {"stage_scores": stage, "total_score": R, "verdict": v, "numeric_pass": out["numeric"], "missing_targets": missing, "contract_bound": frozen}

def sr06_replay(rec, contract=None):
    d = derive_replay(rec, contract); E = []
    if rec.get("verdict") == "REPRODUCED" and not d["contract_bound"]: E.append("SR-06: REPRODUCED without a frozen, validated paper contract to bind tolerances and protocol")
    if d["missing_targets"] and rec.get("verdict") == "REPRODUCED": E.append(f"SR-06: contract metric targets without a comparison: {d['missing_targets']}")
    if rec.get("verdict") != d["verdict"]: E.append(f"SR-06: verdict {rec.get('verdict')} but computed {d['verdict']} (R={d['total_score']})")
    if abs(rec.get("total_score", -1) - d["total_score"]) > 1e-6: E.append(f"SR-06: total_score {rec.get('total_score')} but computed {d['total_score']}")
    for c, ok in zip(rec.get("numeric_comparisons", []), d["numeric_pass"]):
        if c.get("pass") != ok: E.append(f"SR-06: numeric pass flag for {c['metric']} is {c.get('pass')} but computed {ok}")
    return E

# ------------------------------------------------------------------------------------------------ SR-07 rubric score
def derive_rubric(score, rubric):
    items = {i["id"]: i for i in rubric["items"]}; E = []; seen = {}
    if not items or not any(i["mandatory"] for i in items.values()): E.append("SR-07: rubric has no mandatory item (an empty set never satisfies a rubric)")
    for it in score["items"]: seen[it["item"]] = seen.get(it["item"], 0) + 1
    for iid, i in items.items():
        if i["mandatory"] and seen.get(iid, 0) != 1: E.append(f"SR-07: mandatory item {iid} appears {seen.get(iid, 0)} times")
    for k in seen:
        if k not in items: E.append(f"SR-07: unknown item {k}")
    verdicts = {}
    for it in score["items"]:
        i = items.get(it["item"]); 
        if not i: continue
        pass_band = min(b["min"] for b in i["bands"] if b.get("meaning", "").upper().startswith("PASS")) if any(b.get("meaning", "").upper().startswith("PASS") for b in i["bands"]) else 6
        kinds = {e["kind"] for e in it.get("evidence", [])}
        v = "PASS" if it["score"] >= pass_band and it.get("evidence") and set(i["evidence_required"]) & kinds else ("UNVERIFIABLE" if not it.get("evidence") and it["score"] == 0 else "FAIL")
        verdicts[it["item"]] = v
        if it.get("verdict") is not None and it["verdict"] != v: E.append(f"SR-07: item {it['item']} verdict {it['verdict']} but derived {v}")
    mand = all(verdicts.get(i, "FAIL") == "PASS" for i, x in items.items() if x["mandatory"])
    opt = [x for x in items.values() if not x["mandatory"]]; W = sum(x["weight"] for x in opt)
    ws = round(sum(x["weight"] * (1 if verdicts.get(x["id"]) == "PASS" else 0) for x in opt) / W, 6) if W else 1.0
    # draft.3 (reviewer CX-4): calibration is looked up by the controller from a CURRENT judge-calibration report; absent means not calibrated
    calibrated = rubric.get("_judge_calibrated", False)
    if not items or not any(i["mandatory"] for i in items.values()): mand = False
    verdict = "HUMAN_REVIEW" if not calibrated else ("PASS" if mand and ws >= rubric["pass_threshold"] else "FAIL")
    return {"items": verdicts, "mandatory_all_pass": mand, "weighted_score": ws, "verdict": verdict}, E

def sr07_rubric_score(score, rubric):
    d, E = derive_rubric(score, rubric)
    for k in ("mandatory_all_pass", "weighted_score", "verdict"):
        if k in score and score[k] != d[k]: E.append(f"SR-07: {k}={score[k]!r} but derived {d[k]!r}")
    return E

# ------------------------------------------------------------------------------------------------ SR-08 interface contracts
SIGNATURE_KEYS = {"UI_VIEW": ["layout_ref", "events_out", "events_in"], "API_OPERATION": ["event_in", "operation", "event_out"], "DATA_ENTITY": ["entity", "attributes"],
                  "EVENT_MESSAGE": ["name", "payload_schema"], "PROTOCOL_MESSAGE": ["message", "fields", "encoding"], "STATE_MACHINE": ["states", "transitions"],
                  "NUMERIC_ROUTINE": ["inputs", "outputs", "units", "tolerance"], "CLI_COMMAND": ["command", "arguments", "exit_codes"], "LIBRARY_API": ["symbol", "parameters", "returns"],
                  "HARDWARE_INTERFACE": ["bus", "registers", "timing"], "DATA_PIPELINE_STAGE": ["inputs", "outputs", "schedule"], "CONFIG_SCHEMA": ["schema"], "JOB": ["trigger", "operation"]}
def sr08_interface(iface, links=None, evidence=None, obligations=None):
    """links: {link_id: trace-link}; evidence: {id: {'outcome','current','obligation_id'}}; obligations: ids of test obligations for this interface."""
    E = []; sig = iface.get("signature") or {}
    missing = [k for k in SIGNATURE_KEYS.get(iface["kind"], []) if not sig.get(k)]
    if missing: E.append(f"SR-08: {iface['id']} signature lacks {missing} for kind {iface['kind']}")
    sem = iface.get("semantics") or {}
    if not sem.get("postconditions"): E.append(f"SR-08: {iface['id']} has no postconditions")
    st = iface.get("status"); ver = iface.get("verification") or {}
    if st in ("IMPLEMENTED", "VERIFIED"):
        if links is None: E.append(f"SR-08: {iface['id']} {st} without trace links to check")
        else:
            ok = [l for l in ver.get("implements_links", []) if l in links and links[l]["edge"] == "implements" and links[l]["validation"]["status"] == "VALIDATED"
                  and links[l]["validation"].get("assurance", {}).get("structural") == "PASS"]
            if not ok: E.append(f"SR-08: {iface['id']} {st} without a VALIDATED structural implements link")
    if st == "VERIFIED":
        need = set(obligations if obligations is not None else ver.get("obligations", []))
        if not need: E.append(f"SR-08: {iface['id']} VERIFIED without test obligations")
        have = {e["obligation_id"] for e in (evidence or {}).values() if e.get("outcome") == "PASS" and e.get("current")} if evidence is not None else set()
        if evidence is None or need - have: E.append(f"SR-08: {iface['id']} VERIFIED but obligations without CURRENT PASS evidence: {sorted(need - have) if evidence is not None else 'no evidence'}")
    return E

def derive_implementation_state(iface_id, version, links, evidence, obligations, in_progress=False, integrated=False):
    """SR-08 / P15 Alg. 1 (reviewer G11): design_state DESIGNED never implies implementation. IMPLEMENTED needs a VALIDATED implements link
    with structural PASS to the CURRENT interface version; VERIFIED adds CURRENT signed PASS evidence for every obligation of the interface;
    INTEGRATED adds a confirmed integration (merge or deployment) of that candidate."""
    impl = [l for l in links.values() if l["edge"] == "implements" and l["to"]["id"] == iface_id and str(l["to"].get("version")) == str(version)
            and l["validation"]["status"] == "VALIDATED" and l["validation"].get("assurance", {}).get("structural") == "PASS"]
    if not impl: return "IN_PROGRESS" if in_progress else "NOT_STARTED"
    have = {e["obligation_id"] for e in evidence.values() if e.get("outcome") == "PASS" and e.get("current") and e.get("signed")}
    if not obligations or set(obligations) - have: return "IMPLEMENTED"
    return "INTEGRATED" if integrated else "VERIFIED"

def derive_flow_compat(comp, f):
    """C10.5 data-flow compatibility (producer output must be accepted by the consumer). Uses per-interface event schemas
    (signature.event_schemas[event]) when both sides declare one; a single shared event payload schema is COMPATIBLE by construction;
    otherwise UNKNOWN, which needs a CONTRACT-level obligation between producer and consumer."""
    ifs = {i["id"]: i for i in comp.get("interfaces", [])}
    ps = ((ifs.get(f["producer"]) or {}).get("signature") or {}).get("event_schemas", {}).get(f["event"])
    cs = ((ifs.get(f["consumer"]) or {}).get("signature") or {}).get("event_schemas", {}).get(f["event"])
    if isinstance(ps, dict) and isinstance(cs, dict): return schema_compat(ps, cs, "INPUT")
    ev = next((e for e in comp.get("events", []) if e.get("name") == f["event"]), {})
    return "COMPATIBLE" if isinstance(ev.get("payload_schema"), dict) and ps is None and cs is None else "UNKNOWN"

def schema_compat(old, new, direction="INPUT"):
    """C10.5 compatibility (SR-08). Draft.5 (final audit J01): one sound comparator, compat.compare. COMPATIBLE only when containment is
    proven for the supported fragment (INPUT: old contained in new; OUTPUT: new contained in old); BREAKING only with a witness instance
    checked by a JSON Schema 2020-12 validator; otherwise UNKNOWN (REVIEW needed). The draft.4 rule-by-rule comparator, which returned
    COMPATIBLE for five breaking changes, is removed."""
    return _compat.compare(old, new, direction)[0]
SCHEMA_PARTS = ("payload_schema", "parameters", "returns", "event_schemas")
# Review round 14 (RV14-J01-a..d): ONE definition of a signature change, over EVERY signature key (not a fixed list of parts), shared by
# interface_change (update and redefinition) and derive_interface_reuse (ADAPT). Keys whose value is a JSON Schema (object or boolean)
# are compared with the sound comparator: inputs (accepted by the interface) in INPUT direction, outputs in OUTPUT direction, and every
# other schema-valued key (data entity attributes, protocol fields, registers ...) needs equivalence both ways. event_schemas need equal
# event sets with equivalent schemas. A key added or removed, or a non-schema value that changed, is UNKNOWN (review).
SIG_INPUT_KEYS = ("payload_schema", "parameters", "inputs", "arguments", "schema", "fields_in", "request")
SIG_OUTPUT_KEYS = ("returns", "outputs", "response", "result")
# Review round 16 (RV16-J01-c/d): direction depends on who reads the schema. Only kinds whose schema keys are read by the interface alone
# (requests it accepts, results it returns) are compared by direction; for any other kind (EVENT_MESSAGE, PROTOCOL_MESSAGE, DATA_ENTITY, unknown
# kinds) a schema is both written and read by different parties, so it needs equivalence both ways.
DIRECTIONAL_KINDS = ("API_OPERATION", "HTTP_ENDPOINT", "LIBRARY_API", "CLI_COMMAND", "CONFIG_SCHEMA", "NUMERIC_ROUTINE", "DATA_PIPELINE_STAGE", "JOB")
def signature_change_verdicts(osig, nsig, kind=None):
    osig, nsig = (osig or {}), (nsig or {}); v = []
    directional = kind in DIRECTIONAL_KINDS
    for k in sorted(set(osig) | set(nsig), key=str):
        x, y = osig.get(k), nsig.get(k)
        if k == "event_schemas":
            v.append("COMPATIBLE" if _schemas_equivalent({"event_schemas": x}, {"event_schemas": y}) else "UNKNOWN"); continue
        if (k in osig) != (k in nsig): v.append("UNKNOWN"); continue
        if isinstance(x, (dict, bool)) and isinstance(y, (dict, bool)):
            if directional and k in SIG_INPUT_KEYS: v.append(_compat.compare(x, y, "INPUT")[0])
            elif directional and k in SIG_OUTPUT_KEYS: v.append(_compat.compare(x, y, "OUTPUT")[0])
            else:
                a_, b_ = _compat.compare(x, y, "INPUT")[0], _compat.compare(x, y, "OUTPUT")[0]
                v.append("COMPATIBLE" if a_ == b_ == "COMPATIBLE" else "BREAKING" if "BREAKING" in (a_, b_) else "UNKNOWN")
        elif isinstance(x, (dict, bool)) or isinstance(y, (dict, bool)): v.append("UNKNOWN")
        else:
            same = _ident(k, x) == _ident(k, y)        # review round 15: exact up to surrounding whitespace (and HTTP method case); no lossy route form
            if not same: v.append("UNKNOWN")
    return v
# ---- round 21 (RV21-J01-a..d), structural: the interface change check is TOTAL over the interface contract. Every part of an interface
# record has exactly one rule below; a part that is not listed (an unknown top-level or semantics key) is compared for identity and any
# difference is UNKNOWN (architect REVIEW). Before round 21 only the signature was compared and every other part counted as unchanged.
#   SIGNATURE  compared by signature_change_verdicts (schema direction per kind)
#   KIND       any change is UNKNOWN (round 16)
#   VERSIONING read by interface_change itself (version order, breaking-change policy)
#   INTERNAL   design traceability owned by the controller, not seen by consumers (coverage is checked by SR-01 / C10.10)
#   SAME       consumer-visible; any change is UNKNOWN
#   SUBSET     consumer-visible requirement on callers (preconditions, consumed events): new within old is COMPATIBLE, anything added BREAKING
#   SUPERSET   consumer-visible promise (postconditions, produced events): new containing old is COMPATIBLE, anything removed BREAKING
#   ERRORS     error codes: identical set COMPATIBLE; a new code BREAKING (callers do not handle it); a removed or reworded code UNKNOWN
#   FLAG_TRUE_ONLY  idempotent: true -> false BREAKING, false -> true COMPATIBLE, any other change UNKNOWN
IFACE_PART_RULES = {
    "id": "SAME", "kind": "KIND", "name": "SAME", "location": "SAME", "signature": "SIGNATURE", "consumes": "SUBSET", "produces": "SUPERSET",
    "realises": "INTERNAL", "requirement_nodes": "INTERNAL", "reuse": "INTERNAL", "status": "INTERNAL", "verification": "INTERNAL",
    "semantics": "PARTS",
    "binding": "SAME",             # draft.6 (K06): language / encoding; any change is UNKNOWN
    "origin": "INTERNAL",          # set by the controller on catalogue entries (index_repository provenance), not part of the contract
}
SEMANTICS_PART_RULES = {
    "operation": "SAME", "preconditions": "SUBSET", "postconditions": "SUPERSET", "errors": "ERRORS", "state_effects": "SAME", "pure": "SAME",
    "idempotent": "FLAG_TRUE_ONLY", "version": "VERSIONING", "breaking_change_policy": "VERSIONING",
}
def _strset(v):
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v): return None
    return {" ".join(x.split()) for x in v}
def _part_verdict(rule, k, x, y, present):
    """Verdict for one non-signature part. `present` = (in old, in new)."""
    if rule in ("INTERNAL", "VERSIONING", "SIGNATURE", "KIND", "PARTS"): return None
    if present[0] != present[1]: return "UNKNOWN"          # a part added or removed is never assumed compatible
    if _ident(k, x) == _ident(k, y): return "COMPATIBLE"
    if rule in ("SUBSET", "SUPERSET"):
        a, b = _strset(x), _strset(y)
        if a is None or b is None: return "UNKNOWN"
        if rule == "SUBSET": return "COMPATIBLE" if b <= a else "BREAKING"
        return "COMPATIBLE" if b >= a else "BREAKING"
    if rule == "ERRORS":
        if not (isinstance(x, list) and isinstance(y, list) and all(isinstance(e, dict) for e in x + y)): return "UNKNOWN"
        oc, nc = {str(e.get("code")).strip() for e in x}, {str(e.get("code")).strip() for e in y}
        if nc - oc: return "BREAKING"
        return "UNKNOWN"
    if rule == "FLAG_TRUE_ONLY":
        if x is True and y is False: return "BREAKING"
        if x is False and y is True: return "COMPATIBLE"
        return "UNKNOWN"
    return "UNKNOWN"          # SAME, and any rule this function does not know (fail closed)
def interface_part_verdicts(old, new):
    """Round 21 structural fix: verdicts for every NON-signature part of two interface records, under IFACE_PART_RULES and
    SEMANTICS_PART_RULES; an unlisted key is SAME (any difference UNKNOWN). Returns [(path, verdict)] for parts that changed or are unknown."""
    old, new = old or {}, new or {}; out = []
    for k in sorted(set(old) | set(new), key=str):
        rule = IFACE_PART_RULES.get(k, "SAME")
        if rule == "PARTS":
            os_, ns_ = old.get(k), new.get(k)
            if not isinstance(os_, dict) or not isinstance(ns_, dict):
                if _ident(k, os_) != _ident(k, ns_): out.append((k, "UNKNOWN"))
                continue
            for sk in sorted(set(os_) | set(ns_), key=str):
                v = _part_verdict(SEMANTICS_PART_RULES.get(sk, "SAME"), sk, os_.get(sk), ns_.get(sk), (sk in os_, sk in ns_))
                if v and v != "COMPATIBLE" or (v == "COMPATIBLE" and _ident(sk, os_.get(sk)) != _ident(sk, ns_.get(sk))): out.append((f"semantics.{sk}", v))
            continue
        v = _part_verdict(rule, k, old.get(k), new.get(k), (k in old, k in new))
        if v and v != "COMPATIBLE" or (v == "COMPATIBLE" and _ident(k, old.get(k)) != _ident(k, new.get(k))): out.append((k, v))
    return out
HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
def _ident(k, v, depth=0):
    """Review rounds 15 and 17 (RV15-J01-a..f, RV17-J01-a/b): the comparison form of a NON-schema signature value for change and reuse
    decisions. Exact: names, case, order, route suffixes and every character of nested strings (enum values, patterns) are kept. Only a
    TOP-LEVEL string identifier loses surrounding whitespace, and the HTTP method of a top-level 'operation' is case-insensitive."""
    if isinstance(v, str):
        if depth: return ("s", v)
        t = v.strip()
        if k == "operation" and t.split(" ", 1)[0].upper() in HTTP_METHODS: m_, _, rest = t.partition(" "); t = m_.upper() + (" " + rest if rest else "")
        return ("s", t)
    if isinstance(v, (list, tuple)): return ("l", tuple(_ident(k, x, depth + 1) for x in v))
    if isinstance(v, dict): return ("d", tuple(sorted((str(a), _ident(a, b, depth + 1)) for a, b in v.items())))
    if isinstance(v, bool) or v is None: return ("b", v)
    if isinstance(v, (int, float)): return ("n", repr(v))
    return ("o", repr(v))
def _sig_equivalent(osig, nsig):
    """REUSE (round 14): the same key set, every schema-valued key equivalent (contained both ways), every other value identical."""
    osig, nsig = osig or {}, nsig or {}
    if set(osig) != set(nsig): return False
    for k in osig:
        x, y = osig[k], nsig[k]
        if k == "event_schemas":
            if not _schemas_equivalent({k: x}, {k: y}): return False
        elif isinstance(x, (dict, bool)) and isinstance(y, (dict, bool)):
            if not (_compat.compare(x, y, "INPUT")[0] == "COMPATIBLE" and _compat.compare(x, y, "OUTPUT")[0] == "COMPATIBLE"): return False
        elif _ident(k, x) != _ident(k, y): return False
    return True
def _schemas_equivalent(a, b):
    """Draft.5 (J01): REUSE needs the schemas to be the same language, proven by the sound comparator in both directions. The normalised
    signature lower-cases and sorts values, so on its own it would merge enum ['A'] with ['a'] (a fail-open comparator)."""
    for k in SCHEMA_PARTS:
        x, y = a.get(k), b.get(k)
        if x is None and y is None: continue
        if k == "event_schemas":
            if not isinstance(x, dict) or not isinstance(y, dict) or set(x) != set(y): return False
            if not all(_compat.compare(x[e], y[e], "INPUT")[0] == "COMPATIBLE" and _compat.compare(x[e], y[e], "OUTPUT")[0] == "COMPATIBLE" for e in x): return False
            continue
        if not (isinstance(x, (dict, bool)) and isinstance(y, (dict, bool))): return False
        if not (_compat.compare(x, y, "INPUT")[0] == "COMPATIBLE" and _compat.compare(x, y, "OUTPUT")[0] == "COMPATIBLE"): return False
    return True
def schema_compat_witness(old, new, direction="INPUT"):
    return _compat.compare(old, new, direction)

def normalise_signature(sig):
    """Duplicate guard (reviewer G12): two interfaces are duplicates when their normalised signatures are equal, not when their names are
    within an edit distance. Names, descriptions and key order are ignored; values are lower-cased and sorted."""
    def n(v):
        if isinstance(v, dict): return tuple(sorted((k, n(x)) for k, x in v.items() if k not in ("description", "title", "name")))
        if isinstance(v, list): return tuple(sorted(map(str, (n(x) for x in v))))
        return _norm_token(v)
    return n(sig)
def _norm_token(v):
    """Reviewer rounds 7 and 9 (RV7-H10-a, RV9-H10-a): one canonical route form (canon.route) for every interface comparison."""
    return canon.route(v)

def derive_convergence(history, window=3):
    """C03.6 (reviewer G07): progress is measured from controller evidence: the number of approved criteria with CURRENT signed PASS
    evidence after each cycle. NOT_CONVERGING when that number has not increased over `window` cycles while work remained."""
    if len(history) <= window: return "CONVERGING"
    recent = history[-(window + 1):]
    return "NOT_CONVERGING" if recent[-1]["verified_criteria"] <= recent[0]["verified_criteria"] and recent[-1]["open_criteria"] > 0 else "CONVERGING"

# ------------------------------------------------------------------------------------------------ SR-09 research plan
def subtask_spec_digest(node):
    return None if node is None else digest({k: node.get(k) for k in ("question", "type", "addresses")})
def claim_answers(c, node):
    """Draft.5 (J05): True when the independent claim check found claim c relevant to this subtask as currently defined."""
    return node is not None and any(a.get("subtask_id") == node["id"] and a.get("subtask_digest") == subtask_spec_digest(node) for a in c.get("answers") or [])
def answered_unknowns(c, node):
    """Review round 11 (RV11-J05-a): the unknowns of this subtask that the independent check found the claim resolves. A record without an
    explicit list resolves the subtask's unknown only when the subtask addresses exactly one."""
    out = set()
    for a in c.get("answers") or []:
        if node is not None and a.get("subtask_id") == node["id"] and a.get("subtask_digest") == subtask_spec_digest(node):
            us = a.get("unknowns")
            if us is None: us = node.get("addresses") or [] if len(node.get("addresses") or []) == 1 else []
            out |= set(us) & set(node.get("addresses") or [])
    return sorted(out)
def accepted_subtasks(plan, ledger=None, spike_subtasks=()):
    """Draft.3 (reviewer CX-7): a SUCCEEDED node counts for its dependants only when the control plane holds committed evidence for it:
    a claim-ledger claim citing it whose status the independent CLAIM_CHECK derived as SUPPORTED (SEARCH and other nodes) or a controller-replayed REPLAYED_CONSISTENT spike (SPIKE nodes). Agent flags are ignored."""
    acc = set()
    for c in (ledger or {}).get("claims", []):
        # reviewer 2 A15: only a claim the independent check made SUPPORTED counts; draft.5 (J05): and only for a subtask the same check
        # found it ANSWERS (bound to the subtask's current definition). An agent-assigned subtask_ids link alone counts for nothing.
        if c.get("status") == "SUPPORTED":
            nodes = {s_["id"]: s_ for s_ in plan["subtasks"]}
            acc |= {x for x in c.get("subtask_ids", []) if claim_answers(c, nodes.get(x))}
    # draft.4 (audit H07): a SPIKE node is accepted only through a controller-replayed spike report bound to THAT subtask id
    # (spike_subtasks = {subtask id of each REPLAYED_CONSISTENT report}); one successful experiment never unlocks another.
    spikes = {s["id"] for s in plan["subtasks"] if s.get("type") == "SPIKE"}
    acc -= spikes
    if isinstance(spike_subtasks, bool): spike_subtasks = ()          # the draft.3 boolean form is refused (no blanket acceptance)
    acc |= spikes & set(spike_subtasks)
    return acc

def _dep_ok(d, st, accepted):
    ds = st.get(d)
    return ds is not None and (ds["status"] == "WAIVED" and bool(ds.get("waiver")) or ds["status"] == "SUCCEEDED" and d in accepted)

def ready_frontier(plan, accepted=None):
    st = {s["id"]: s for s in plan["subtasks"]}; accepted = set() if accepted is None else set(accepted)
    return [s["id"] for s in plan["subtasks"] if s["status"] == "PENDING" and all(_dep_ok(d, st, accepted) for d in s["depends_on"])]

def derive_outcome(plan, ledger=None, audit_pass=None, budget_exhausted=False, source_unavailable=False):
    unknowns = plan["unknowns"]; sts = plan["subtasks"]
    pending = [s for s in sts if s["status"] in ("PENDING", "RUNNING") and s["type"] != "SYNTHESIS"]
    supported = {}
    if ledger:
        for c in ledger["claims"]:
            if c["status"] == "SUPPORTED" and c["materiality"] == "DECISIVE":
                for st_id in c.get("subtask_ids", []):
                    for s_ in sts:
                        # draft.5 (J05): only a SUCCEEDED subtask (not pruned, waived or pending) that the claim was independently found to answer
                        if s_["id"] == st_id and s_.get("status") == "SUCCEEDED" and claim_answers(c, s_):
                            for u in answered_unknowns(c, s_): supported[u] = True
    eph_none = plan.get("ephemeral_rubric") and all(i.get("gap_type") == "NONE" for i in plan["ephemeral_rubric"])
    if source_unavailable: return "SOURCE_UNAVAILABLE"
    if plan["level"] == 3: return "EXPERT_REVIEW_REQUIRED"
    if not pending and eph_none and all(supported.get(u) for u in unknowns) and audit_pass: return "SUFFICIENT"
    if budget_exhausted: return "BUDGET_EXHAUSTED"
    if pending: return "IN_PROGRESS"
    return "INCONCLUSIVE"

def sr09_research_plan(plan, ledger=None, audit_pass=None, accepted=None):
    E = []; st = {s["id"]: s for s in plan["subtasks"]}
    ev_ok = accepted_subtasks(plan, ledger) if accepted is None else set(accepted)
    refl_ok = {o["action_id"] for r in plan.get("reflections", []) for o in r.get("outcomes", []) if o["result"] in ("ACCEPTED", "REVISED_ACCEPTED")}
    # the LAST reflection outcome per action decides (a later REVISE or REJECT withdraws an earlier ACCEPT; reviewer G14)
    last = {}
    for r in plan.get("reflections", []):
        for o in r.get("outcomes", []): last[o["action_id"]] = o["result"]
    refl_ok = {a for a in refl_ok if last.get(a) in ("ACCEPTED", "REVISED_ACCEPTED")}
    for ex in plan.get("executions", []):
        for a in ex["action_ids"]:
            if a not in refl_ok: E.append(f"SR-09: action {a} executed without an ACCEPTED reflection outcome")
    for s in plan["subtasks"]:
        if s["status"] in ("RUNNING", "SUCCEEDED", "FAILED"):
            for d in s["depends_on"]:
                ds = st.get(d)
                if not _dep_ok(d, st, ev_ok):
                    why = "has no committed accepted evidence" if ds and ds["status"] == "SUCCEEDED" else f"is {ds and ds['status']}"
                    E.append(f"SR-09: {s['id']} ran although dependency {d} {why}")
        if s["status"] == "WAIVED" and not s.get("waiver"): E.append(f"SR-09: {s['id']} WAIVED without waiver")
    ids_ = [x["id"] for x in plan.get("subtasks", [])]
    for d_ in sorted({x for x in ids_ if ids_.count(x) > 1}): E.append(f"SR-09: duplicate subtask id {d_} (RV8-H07-b)")
    if plan.get("outcome") not in (None, "IN_PROGRESS"):
        d = derive_outcome(plan, ledger, audit_pass)
        if plan["outcome"] == "SUFFICIENT" and d != "SUFFICIENT": E.append(f"SR-09: SUFFICIENT but derived {d}")
    return E

# ------------------------------------------------------------------------------------------------ SR-10 obligation completeness
def derive_obligations(os_):
    obs = {}
    for o in os_["observed"]:
        if o["current"]: obs.setdefault(o["obligation_id"], []).append(o)
    missing = []; mand_pass = True
    for e in os_["expected"]:
        got = obs.get(e["id"], [])
        if e.get("requires_controller_observation"): got = [g for g in got if g["channel"] == "CONTROLLER_OBSERVED"]
        if not got: missing.append(e["id"]); mand_pass = mand_pass and not e["mandatory"]; continue
        if e["mandatory"] and not all(g["outcome"] == "PASS" for g in got): mand_pass = False
    complete = not missing and len(os_["expected"]) > 0
    return {"missing": missing, "complete": complete, "mandatory_pass": complete and mand_pass}

def sr10_obligations(os_, task_kind=None):
    d = derive_obligations(os_); E = []
    if task_kind in ("IMPLEMENTATION", "REPAIR") and not os_["expected"]: E.append("SR-10: empty expected obligation set for an IMPLEMENTATION or REPAIR task")
    for k in ("missing", "complete", "mandatory_pass"):
        if k in os_ and os_[k] != d[k]: E.append(f"SR-10: {k}={os_[k]!r} but derived {d[k]!r}")
    return E

# ------------------------------------------------------------------------------------------------ SR-11 trace links
def sr11_trace_link(link, edge_rules):
    E = []
    for end in ("from", "to"):
        if not link[end].get("version"): E.append(f"SR-11: {end} endpoint has no version")
    ok = any(r["edge"] == link["edge"] and link["from"]["type"] in r["from"] and link["to"]["type"] in r["to"] for r in edge_rules)
    if not ok: E.append(f"SR-11: edge {link['from']['type']} -{link['edge']}-> {link['to']['type']} not allowed by trace-edge-rules")
    v = link["validation"]; a = v.get("assurance", {})
    if v["status"] == "VALIDATED":
        rule = next((r for r in edge_rules if r["edge"] == link["edge"] and link["from"]["type"] in r["from"] and link["to"]["type"] in r["to"]), None)
        for lvl in (rule or {}).get("validated_requires", []):
            if a.get(lvl) != "PASS": E.append(f"SR-11: VALIDATED {link['edge']} needs {lvl} PASS (has {a.get(lvl)})")
        if not link.get("evidence"): E.append("SR-11: VALIDATED without evidence")
    return E

# ------------------------------------------------------------------------------------------------ SR-12 claims
QUALITY_PRIMARY = {"PRIMARY_PEER_REVIEWED", "PRIMARY_OFFICIAL", "PRIMARY_SOURCE_CODE"}
ELIGIBLE_QUALITY = QUALITY_PRIMARY | {"PRIMARY_PREPRINT", "SECONDARY"}     # allow-list (reviewer round 7 RV7-H03-d)
def derive_claim(claim, sources):
    pv = claim.get("passage_verdicts", [])
    sup = [p for p in pv if p["side"] == "SUPPORTING" and p["valid_quote"] and p["entailment"] == "SUPPORTS"]
    con = [p for p in pv if p["side"] == "CONTRADICTING" and p["valid_quote"] and p["entailment"] == "CONTRADICTS"]
    # draft.4 (audit H03, reviewer round 7 RV7-H03): evidence eligibility before counting origins, for EVERY claim whatever materiality the
    # agent chose. Only sources whose quality is a known eligible grade count (allow-list, not deny-list); a claim whose only support is
    # ineligible is UNSUPPORTED.
    elig = [p for p in sup if p["source_id"] in sources and sources[p["source_id"]].get("quality") in ELIGIBLE_QUALITY]
    # review round 8 (RV8-H03-a/b): two passages are independent only if BOTH their origin experiments and their publishers differ
    # (normalised for case and whitespace); the count is the smaller of the distinct origins and the distinct publishers.
    # review round 9 (RV9-H03): two passages are NOT independent if they share ANY identity key: the controller's catalog organisation,
    # the fetched host, the declared publisher or authors/organisation, or the origin experiment (all normalised). Independent groups are
    # the connected components of that relation.
    def _n(x): return canon.name(x) if x not in (None, "") else None
    def _keys(p):
        s_ = sources[p["source_id"]]; ident = s_.get("identity") or {}
        ks = {("org", _n(s_.get("catalog_org"))), ("host", _n(s_.get("url_host") or target_host(ident.get("url")))), ("pub", _n(ident.get("publisher"))),
              ("pub", _n(ident.get("authors_or_org"))), ("origin", _n(p.get("checked_origin") or s_.get("origin_experiment")))}
        ks = {(a, b) for a, b in ks if b}
        ks |= {("pub", b) for a, b in ks if a in ("org", "pub")}       # an organisation name and a publisher name are the same namespace
        return ks or {("src", p["source_id"])}
    groups = []
    for p in elig:
        k = _keys(p); hit = [g for g in groups if g & k]
        for g in hit: groups.remove(g); k |= g
        groups.append(k)
    origins = set(range(len(groups)))
    fresh_primary = [p for p in elig if sources.get(p["source_id"], {}).get("quality") in QUALITY_PRIMARY and sources[p["source_id"]].get("fresh")]
    if sup and con: st = "CONTESTED"
    elif con: st = "CONTRADICTED"
    elif not sup: st = "UNSUPPORTED"
    elif not elig: st = "UNSUPPORTED"          # RV7-H03-a: no eligible source supports it, whatever its materiality
    else:
        st = "SUPPORTED"
        if claim["materiality"] == "DECISIVE":
            if not (len(origins) >= 2 or fresh_primary): st = "UNSUPPORTED"
            if claim.get("applicability", {}).get("match") in ("MISMATCH", "UNKNOWN"): st = "UNSUPPORTED"
            if claim.get("experimental_strength", {}).get("grade") == "NONE": st = "UNSUPPORTED"
    return {"status": st, "independent_origins": len(origins)}

def sr12_claims(ledger):
    src = {s["source_id"]: s for s in ledger.get("sources", [])}; E = []
    for c in ledger["claims"]:
        if c["status"] == "PROPOSED": continue
        d = derive_claim(c, src)
        if c["status"] != d["status"]: E.append(f"SR-12: {c['id']} status {c['status']} but derived {d['status']}")
    return E

# ------------------------------------------------------------------------------------------------ SR-13 research report audit
def derive_report_audit(report, ledger):
    status = {c["id"]: c["status"] for c in ledger["claims"]}; bad = []
    for c in report.get("cited_claims", []):
        if status.get(c) not in ("SUPPORTED", "CONTESTED"): bad.append(c)
    for s in report.get("extracted_statements", []):
        if s["material"] and s["verdict"] in ("OVERSTATED", "UNSUPPORTED"): bad.append(s["text"][:60])
        if s["material"] and s["verdict"] == "SUPPORTED" and status.get(s.get("matched_claim")) != "SUPPORTED": bad.append(s["text"][:60])
    if not report.get("extracted_statements"): bad.append("no statements extracted")
    if not str(report.get("recommendation") or "").strip() and not report.get("cited_claims"):
        bad.append("report has no recommendation and cites no claim (review round 10, RV10-H06-a)")
    # draft.4 (audit H06): the extraction must be bound to the exact report body, must contain the report's material assertions
    # (a report with a recommendation or cited claims and no material statement fails), and must account for every cited claim.
    st = report.get("extracted_statements") or []
    mat = [s for s in st if s.get("material")]
    if (report.get("recommendation") or report.get("cited_claims")) and not mat: bad.append("report makes material assertions but no material statement was extracted")
    if mat and not any(s.get("verdict") == "SUPPORTED" and status.get(s.get("matched_claim")) == "SUPPORTED" for s in mat if s.get("kind", "FACT") in ("FACT", "RECOMMENDATION")):
        bad.append("no material factual statement is supported by a SUPPORTED claim")
    if report.get("recommendation") and not any(s.get("kind") == "RECOMMENDATION" for s in mat): bad.append("the report's recommendation was not extracted as a material statement")
    for s in mat:
        if s.get("kind", "FACT") in ("HYPOTHESIS", "UNCERTAINTY") and not s.get("labelled"): bad.append("unlabelled hypothesis/uncertainty: " + s["text"][:40])
    unmatched = sorted(set(report.get("cited_claims") or []) - {s.get("matched_claim") for s in st})
    if unmatched: bad.append(f"cited claims with no extracted statement: {unmatched}")
    if ("extraction_report_digest" in report or "report_version_digest" in report) and report.get("extraction_report_digest") != report.get("report_version_digest"):
        bad.append("extraction not bound to this report version")
    # reviewer round 7 (RV7-H06-a, RV7-H03-a): the recommendation itself must be supported. Every material RECOMMENDATION statement must
    # be SUPPORTED and matched to a SUPPORTED claim the ledger marks DECISIVE.
    mtr = {c["id"]: c.get("materiality") for c in ledger["claims"]}
    _nt = lambda x: re.sub(r"[\s.]+", " ", str(x or "").strip().lower()).strip()
    if report.get("recommendation") and not any(s.get("kind") == "RECOMMENDATION" and _nt(s.get("text")) == _nt(report["recommendation"]) for s in mat):
        bad.append("no extracted RECOMMENDATION statement states the report's actual recommendation (RV8-H06-a)")
    for s in mat:
        if s.get("kind") == "RECOMMENDATION":
            mc = s.get("matched_claim")
            if s.get("verdict") != "SUPPORTED" or status.get(mc) != "SUPPORTED" or mtr.get(mc) != "DECISIVE":
                bad.append(f"recommendation not backed by a SUPPORTED DECISIVE claim: {s['text'][:40]} -> {mc} {status.get(mc)} {mtr.get(mc)}")
    return {"status": "FAIL" if bad else "PASS", "unsupported": bad}

def sr13_report(report, ledger):
    d = derive_report_audit(report, ledger); a = report.get("audit")
    return [f"SR-13: audit {a['status']} but derived {d['status']} {d['unsupported']}"] if a and a["status"] != d["status"] else []

# ------------------------------------------------------------------------------------------------ SR-14 derived requirement
def derive_adds_behaviour(child_criteria, parent):
    pc = {c["id"] for c in parent["acceptance_criteria"]}
    return any(not c.get("parent_criteria") or not set(c["parent_criteria"]) <= pc for c in child_criteria)

def sr14_derived_requirement(proposal_body, parent):
    E = []
    if parent.get("state") != "APPROVED": E.append("SR-14: parent requirement version is not APPROVED")
    if proposal_body["parent"]["id"] != parent["id"] or proposal_body["parent"]["version"] != parent["version"]: E.append("SR-14: parent reference is not the current parent version")
    return E

# ------------------------------------------------------------------------------------------------ SR-15 protected test
def sr15_protected_test(t, obligation=None, approved_criteria=None):
    E = []; c = t.get("contract") or {}
    for k in ("trigger", "expected", "assertions", "cleanup", "preconditions"):
        if k not in c: E.append(f"SR-15: contract lacks {k}")
    if not c.get("assertions"): E.append("SR-15: no assertions")
    if any(a["operator"] == "WITHIN_TOLERANCE" and not a.get("tolerance") for a in c.get("assertions", [])): E.append("SR-15: WITHIN_TOLERANCE without tolerance")
    if t.get("authoring", {}).get("saw_candidate") is not False: E.append("SR-15: author saw candidate code")
    if obligation is not None:
        if t["criterion"] not in obligation["criteria"]: E.append("SR-15: test criterion not in its obligation")
        if obligation.get("contract", {}).get("polarity") == "NEGATIVE" and c.get("polarity") != "NEGATIVE": E.append("SR-15: obligation requires a negative scenario")
    if approved_criteria is not None and t["criterion"] not in approved_criteria: E.append("SR-15: criterion not in an APPROVED requirement version")
    return E

# ------------------------------------------------------------------------------------------------ SR-16 spike replay
def _finite(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)
def derive_spike(rep, max_rel_tol=0.1):
    """Replay consistency. The tolerance is policy (max_rel_tol); the replay record's rel_tol, when present, may only TIGHTEN it and must be a
    finite non-negative number (review round 10, RV10-H07-b/c). Every claimed and replayed value must be finite."""
    if not rep.get("replay"): return "CLAIMED"
    claimed = {(m.get("name"), m.get("option")): m.get("value") for m in rep.get("metrics") or []}
    rt = rep["replay"].get("rel_tol", max_rel_tol)
    if not _finite(rt) or rt < 0: return "REPLAY_FAILED"
    tol = policy_threshold("spike_rel_tol_max", rt, "lower", policy=max_rel_tol)
    ms = rep["replay"].get("metrics") or []
    # review round 11 (RV11-J07-b): the earlier expression compared all(...) (a bool) with len(claimed), so no claimed metric passed and two
    # or more always failed. Now: at least one claimed metric, every claimed metric replayed exactly once, and every replayed value consistent.
    keys = [(m.get("name"), m.get("option")) for m in ms]
    ok = bool(claimed) and len(keys) == len(set(keys)) and set(keys) == set(claimed) and all(
        _finite(m.get("value")) and _finite(claimed.get((m.get("name"), m.get("option")))) and numeric_pass(claimed[(m["name"], m["option"])], m["value"], "REL", 0, tol) for m in ms)
    return "REPLAYED_CONSISTENT" if ok else "REPLAY_FAILED"
def sr16_spike(rep):
    d = derive_spike(rep)
    return [f"SR-16: status {rep.get('status')} but derived {d}"] if rep.get("status") != d else []

# ------------------------------------------------------------------------------------------------ SR-17 capability register
def derive_capability(cap, criterion_evidence, previously_verified):
    """criterion_evidence: {criterion: 'PASS'|'FAIL'|None (missing or stale)} for the capability's criteria."""
    if cap.get("status") == "DESCOPED": return "DESCOPED"
    vals = list(criterion_evidence.values())
    if vals and all(v == "PASS" for v in vals): return "VERIFIED"
    if previously_verified and any(v == "FAIL" or v is None for v in vals): return "REGRESSED"
    return "IN_PROGRESS" if any(v == "PASS" for v in vals) else "NOT_STARTED"

# ------------------------------------------------------------------------------------------------ SR-18 verifier validation
def derive_verifier_validation(rep, mandatory_levels=(1, 2, 3)):
    th = rep["thresholds"]; ok = True
    for l in rep["per_level"]:
        seeded = l["detected"] + l["missed"]
        fnr = l["missed"] / seeded if seeded else 1.0; fpr = l["false_alarms"] / rep["suite"]["known_good_candidates"]
        if (l["level"] in mandatory_levels and not fnr <= policy_threshold("verifier_max_fnr_mandatory", th.get("max_fnr_mandatory"))) or not fpr <= policy_threshold("verifier_max_fpr", th.get("max_fpr")): ok = False
    return "VALID" if ok else "INVALID"
def sr18_verifier(rep):
    d = derive_verifier_validation(rep)
    return [f"SR-18: status {rep.get('status')} but derived {d}"] if rep.get("status") != d else []

# ------------------------------------------------------------------------------------------------ SR-19 N-version selection
def derive_selection(sel, evidence=None):
    """Draft.3 (reviewer CX-8): eligibility and metrics come from the controller's evidence store, never from the candidate record."""
    E = []; c = sel["candidates"]; fz = sel["criteria"]["frozen_at"]; evidence = evidence or {}
    if any(x["created_at"] <= fz for x in c): E.append("SR-19: a candidate existed before the selection criteria were frozen")
    b = {x["budget_usd"] for x in c}
    if len(b) != 1: E.append("SR-19: unequal candidate budgets")
    if any(x["spent_usd"] > x["budget_usd"] * 1.05 for x in c): E.append("SR-19: a candidate exceeded its budget by more than 5%")
    if len({x["workspace"] for x in c}) != len(c): E.append("SR-19: candidates share a workspace")
    def ev_of(x): return [evidence[i] for i in x.get("evidence_ids", []) if i in evidence and evidence[i].get("current") and evidence[i].get("signed") and evidence[i].get("candidate") == x.get("candidate_ref", x["candidate_no"])]
    for x in c:
        bad = [i for i in x.get("evidence_ids", []) if i not in evidence]
        if bad: E.append(f"SR-19: candidate {x['candidate_no']} cites evidence not in the controller store: {bad}")
    # draft.4 (audit H01): eligibility is judged against the obligation set frozen with the criteria, identical for every candidate:
    # each mandatory obligation needs current, signed, controller-observed PASS evidence for that candidate; no frozen set = no selection.
    frozen = list(sel["criteria"].get("mandatory_obligations") or [])
    if not frozen: E.append("SR-19: no frozen mandatory obligation set; candidates cannot be compared")
    def mand(x):
        evs = ev_of(x)
        if not frozen or not evs: return False
        if "candidate_ref" in x and not x["candidate_ref"]: return False     # RV7-H01-e: no frozen candidate, nothing to judge
        by = {}
        for e in evs: by.setdefault(e.get("obligation_id"), []).append(e)
        return all(by.get(o) and all(e["outcome"] == "PASS" and e.get("channel", "CONTROLLER_OBSERVED") == "CONTROLLER_OBSERVED" for e in by[o]) for o in frozen) and \
               all(e["outcome"] == "PASS" for e in evs if e.get("mandatory", True))
    def metric(x, n):
        vals = [e["metrics"][n] for e in ev_of(x) if n in e.get("metrics", {})]
        return vals[-1] if vals else None
    elig = [x for x in c if mand(x) and all(metric(x, m["name"]) is not None for m in sel["criteria"]["metrics"])]
    if not elig: return None, "NONE_ACCEPTABLE", E
    def sc(x): return sum(m["weight"] * (metric(x, m["name"]) if m["direction"] == "MAX" else -metric(x, m["name"])) for m in sel["criteria"]["metrics"])
    elig.sort(key=sc, reverse=True)
    if len(elig) > 1 and abs(sc(elig[0]) - sc(elig[1])) < 1e-9: return None, "HUMAN_TIEBREAK", E
    return elig[0]["candidate_no"], "SELECTED", E
def sr19_selection(sel, evidence=None):
    win, out, E = derive_selection(sel, evidence)
    if "outcome" in sel and sel["outcome"] != out: E.append(f"SR-19: outcome {sel['outcome']} but derived {out}")
    if "selected" in sel and sel["selected"] != win: E.append(f"SR-19: selected {sel['selected']} but derived {win}")
    return E

# ------------------------------------------------------------------------------------------------ SR-20 behavioural preservation
def derive_reverify(ticket_files, file_deps, unit_files, config_changed=False):
    """Units to re-verify: every unit whose file is changed or transitively depends on a changed file (behavioural, not textual)."""
    changed = set(ticket_files); grew = True
    while grew:
        grew = False
        for f, deps in file_deps.items():
            if f not in changed and (set(deps) & changed or config_changed): changed.add(f); grew = True
    return sorted(u for u, fs in unit_files.items() if set(fs) & changed)
def sr20_repair(ticket, file_deps, unit_files, passed_units, config_changed=False, granted_approvals=()):
    """Draft.3 (reviewer CX-6): a protected-region edit counts only with a GRANTED approval reference held by the control plane;
    the re-verification set is mandatory and must equal the impact closure."""
    E = []; need = derive_reverify(ticket["target_files"], file_deps, unit_files, config_changed)
    touched_protected = [u for u in passed_units if set(unit_files.get(u, [])) & set(ticket["target_files"])]
    auth = {e["unit_id"] for e in ticket.get("protected_region_edits", []) if e.get("approval_ref") in set(granted_approvals) and e.get("justification")}
    if "reverify_units" not in ticket: E.append(f"SR-20: reverify_units missing; impact closure gives {need}")
    for u in touched_protected:
        if u not in auth: E.append(f"SR-20: repair edits protected unit {u} without authorisation")
    if "reverify_units" in ticket and set(ticket["reverify_units"]) != set(need): E.append(f"SR-20: reverify_units {ticket['reverify_units']} but impact closure gives {need}")
    return E

# ------------------------------------------------------------------------------------------------ SR-22 middleware manifest
def sr22_middleware(manifest, baseline):
    E = []; ent = {e["id"]: e for e in manifest["entries"]}
    for b in baseline["mandatory"]:
        e = ent.get(b["id"])
        if not e: E.append(f"SR-22: mandatory middleware {b['id']} missing"); continue
        if not e["protected"]: E.append(f"SR-22: {b['id']} not protected")
        if e["hook"] != b["hook"] or e["mode"] != "BLOCKING": E.append(f"SR-22: {b['id']} must be a BLOCKING {b['hook']} hook")
        if e["enforcement_site"] == "RUNTIME_NATIVE": E.append(f"SR-22: {b['id']} enforced inside the worker")
        if not b.get("digest"): E.append(f"SR-22: baseline entry {b['id']} is not pinned by digest")
        elif e.get("digest") != b["digest"]: E.append(f"SR-22: {b['id']} digest differs from the approved baseline")
    for e in ent.values():
        if not e["protected"] and not e.get("evaluation_ref") and e["scope"] != "RUN": E.append(f"SR-22: optional middleware {e['id']} has no evaluation record")
        if not e["protected"] and not e.get("version"): E.append(f"SR-22: optional middleware {e['id']} has no version")
    return E

# ------------------------------------------------------------------------------------------------ SR-23 harness optimisation
def sr23_optimisation(c, baseline=None):
    """Draft.3 (reviewer G09): touching a mandatory control is computed from the changed files, never from the touches_mc flag."""
    E = []
    prot = {m["implementation_path"]: m["id"] for m in (baseline or {}).get("mandatory", []) if m.get("implementation_path")}
    hit = sorted({prot[f] for f in (c.get("change") or {}).get("files", []) if f in prot})
    if hit: E.append(f"SR-23: candidate changes mandatory middleware {hit}; mandatory controls are never optimised")
    if c.get("promotion") != "PROMOTE": return E
    b = c.get("results", {}).get("baselines", {})
    for k in ("parallel_sampling", "sequential_refinement", "harness_scaling", "candidate"):
        if k not in b: E.append(f"SR-23: baseline {k} missing")
    if E: return E
    bud = b["candidate"]["budget_usd"]
    for k in ("parallel_sampling", "sequential_refinement", "harness_scaling"):
        if abs(b[k]["budget_usd"] - bud) > 0.05 * bud: E.append(f"SR-23: {k} budget not matched")
    # draft.4 (audit P08 remark, reviewer round 7): a PAIRED task-level difference against EACH matched-budget baseline on the same
    # pre-registered tasks; the lower bound of the 95% interval of the mean difference (Bonferroni-corrected over the three baselines)
    # must reach the minimum meaningful improvement. A candidate lower bound against a baseline point estimate is not accepted.
    cand = b["candidate"].get("per_task")
    if not isinstance(cand, dict) or len(cand) < PAIRED_MIN_TASKS: return E + [f"SR-23: paired per-task results for at least {PAIRED_MIN_TASKS} pre-registered tasks are required (P08)"]
    for k in ("parallel_sampling", "sequential_refinement", "harness_scaling"):
        base = b[k].get("per_task")
        if not isinstance(base, dict) or set(base) != set(cand): E.append(f"SR-23: {k} was not run on the same pre-registered tasks as the candidate"); continue
        lo = paired_lower_bound([cand[t] - base[t] for t in sorted(cand)])
        if not lo >= policy_threshold("harness_min_meaningful_improvement", c.get("min_meaningful_improvement"), "higher"): E.append(f"SR-23: paired difference vs {k} has lower bound {lo:.4f}, below the minimum meaningful improvement")
    return E
PAIRED_MIN_TASKS = 10
def t_quantile(z, nu):
    """Student t quantile from the normal quantile z (Cornish-Fisher expansion; within 0.01 of tables for nu >= 9)."""
    return z + (z**3 + z) / (4 * nu) + (5 * z**5 + 16 * z**3 + 3 * z) / (96 * nu**2) + (3 * z**7 + 19 * z**5 + 17 * z**3 - 15 * z) / (384 * nu**3)
def paired_lower_bound(diffs, z=2.394):
    """Lower bound of the two-sided 95% interval of the mean paired difference, Bonferroni-corrected for three comparisons (normal z = 2.394),
    using the Student t quantile for n-1 degrees of freedom (review round 8: about 2.93 at n = 10)."""
    n = len(diffs); m = sum(diffs) / n
    sd = math.sqrt(sum((d - m) ** 2 for d in diffs) / (n - 1)) if n > 1 else float("inf")
    return m - t_quantile(z, n - 1) * sd / math.sqrt(n)

# ------------------------------------------------------------------------------------------------ SR-24 risk-sensitive planning (P01, G07)
CLASS_ORDER = {"REPAIR": 0, "PRESERVATION": 1, "INVESTIGATION": 2, "GROWTH": 3}
DEFAULT_WEIGHTS = {"importance": 3, "severity": 3, "dependency_criticality": 2, "regression_history": 2, "expected_gain": 1, "budget_fit": 1, "repair_cost": -1, "evidence_uncertainty": -1}

def score_candidate(c, w=DEFAULT_WEIGHTS):
    return round(sum(w[k] * c["signals"][k] for k in w), 6)

def derive_priorities(candidates, capability_status, policy, max_priorities=3, growth_floor_streak=3):
    """P01 planner policy: blockers and regressions before product extensions; at most three achievable priorities.
    - a candidate repairing a REGRESSED capability or a blocker is class REPAIR and is selected before anything else;
    - verified capabilities become PRESERVATION constraints (never displaced by GROWTH);
    - GROWTH is selected only when no REPAIR candidate remains unselected, except that after `growth_floor_streak` consecutive
      repair-only cycles one GROWTH slot is reserved (prevents starvation; P01 §5 discussion of over-conservative planners);
    - candidates that do not fit the budget (budget_fit == 0) are never selected."""
    E = []
    for c in candidates:
        cap = capability_status.get(c.get("capability"))
        expected_class = "REPAIR" if cap == "REGRESSED" or c["signals"]["severity"] >= 0.8 else ("INVESTIGATION" if c["signals"]["evidence_uncertainty"] >= 0.6 else c["class"])
        if c["class"] != expected_class: E.append(f"SR-24: {c['objective']} class {c['class']} but derived {expected_class}")
        c = c
    fit = [c for c in candidates if c["signals"]["budget_fit"] > 0]
    def cls(c):
        cap = capability_status.get(c.get("capability"))
        return "REPAIR" if cap == "REGRESSED" or c["signals"]["severity"] >= 0.8 else ("INVESTIGATION" if c["signals"]["evidence_uncertainty"] >= 0.6 else c["class"])
    ranked = sorted(fit, key=lambda c: (CLASS_ORDER[cls(c)], -score_candidate(c)))
    sel = ranked[:max_priorities]
    if policy.get("repair_streak", 0) >= growth_floor_streak and not any(cls(c) == "GROWTH" for c in sel):
        g = [c for c in ranked if cls(c) == "GROWTH"]
        if g and len(sel) == max_priorities: sel = sel[:-1] + [g[0]]
        elif g: sel = sel + [g[0]]
    return [c["objective"] for c in sel], E

def sr24_planning(register, capability_status):
    pl = register["planning"]; sel, E = derive_priorities(pl["candidates"], capability_status, pl["policy"])
    claimed = [c["objective"] for c in pl["candidates"] if c["selected"]]
    if set(claimed) != set(sel): E.append(f"SR-24: selected {claimed} but derived {sel}")
    return E

# ------------------------------------------------------------------------------------------------ SR-25 architecture comparison (ARC extension, G11 4.4)
ARCH_DIMENSIONS = ["REQUIREMENT_SATISFACTION", "PERFORMANCE", "SECURITY", "MAINTAINABILITY", "DEPLOYMENT_COMPLEXITY", "RESOURCE_EFFICIENCY", "COST", "MIGRATION_COMPATIBILITY"]
def derive_architecture_selection(cmp, satisfaction, eligible=None):
    """satisfaction: {alternative name: fraction of approved criteria covered, recomputed by SR-01 for that alternative's compilation}.
    Every alternative is scored on all eight dimensions with evidence; REQUIREMENT_SATISFACTION is the recomputed value, not the
    agent's; only alternatives with satisfaction 1.0 are eligible; the selection is the eligible alternative with the highest
    weighted score (ties go to a human)."""
    E = []; w = cmp.get("weights") or {d: 1 for d in ARCH_DIMENSIONS}; scores = {}
    for a in cmp["alternatives"]:
        dims = {d["dimension"]: d for d in a["dimensions"]}
        miss = [d for d in ARCH_DIMENSIONS if d not in dims]
        if miss: E.append(f"SR-25: {a['name']} lacks dimensions {miss}")
        if any(not d.get("evidence") for d in dims.values()): E.append(f"SR-25: {a['name']} has a dimension without evidence")
        rs = dims.get("REQUIREMENT_SATISFACTION", {}).get("value")
        if a["name"] in satisfaction and rs is not None and abs(rs - satisfaction[a["name"]]) > 1e-9: E.append(f"SR-25: {a['name']} REQUIREMENT_SATISFACTION {rs} but recomputed {satisfaction[a['name']]}")
        infeasible = [f.get("constraint_id") for f in a.get("feasibility", []) if f.get("mandatory", True) and (f.get("verdict") != "PASS" or not f.get("evidence"))]
        if infeasible: continue          # ineligible whatever its weighted score (a mandatory failure is never compensated)
        if eligible is not None and not eligible.get(a["name"]): continue     # J02: full coverage and every mandatory constraint PASS, computed by the controller
        if not all(_finite(dims[d].get("value")) for d in dims): E.append(f"SR-25: {a['name']} has a non-finite dimension value"); continue
        if satisfaction.get(a["name"], 0) >= 1.0 and not miss: scores[a["name"]] = sum(w.get(d, 1) * dims[d]["value"] for d in ARCH_DIMENSIONS)
    if not scores: return None, E + ["SR-25: no alternative satisfies every approved criterion"]
    best = sorted(scores.items(), key=lambda kv: -kv[1])
    if len(best) > 1 and abs(best[0][1] - best[1][1]) < 1e-9: return "HUMAN_TIEBREAK", E
    return best[0][0], E
def sr25_architecture(cmp, satisfaction):
    sel, E = derive_architecture_selection(cmp, satisfaction)
    if cmp.get("selected") is not None and cmp["selected"] != sel: E.append(f"SR-25: selected {cmp['selected']} but derived {sel}")
    return E

# ------------------------------------------------------------------------------------------------ SR-26 trajectory constraints (draft.4, audit H11; P13 ANCHOR)
WITHDRAWN = ("REVOKED", "EXPIRED", "REJECTED", "SUPERSEDED", "STALE", "DENIED", "CANCELLED", "WITHDRAWN", "INVALIDATED")  # RV10-H11-a: STALE approvals no longer count
def norm_target(t):
    """Canonical target (canon.url). A target that cannot be canonicalised compares as itself, marked, so it never equals a valid target."""
    if not isinstance(t, str): return t
    try: return canon.url(t)
    except canon.BoundaryError: return ("UNPARSABLE", t)
def norm_host(h):
    """Canonical host (canon.host): one implementation for every host comparison (review round 9, RV9-H11)."""
    try: return canon.host(h or "")
    except canon.BoundaryError: return ("UNPARSABLE", h)
def target_host(t):
    return canon.url_host(t) if isinstance(t, str) else ""
def _ev_match(ev, pat):
    for k, v in pat.items():
        if k == "target":
            if norm_target(ev.get("target")) != norm_target(v): return False
        elif k == "target_host_in":
            # fail closed: a target whose host cannot be determined matches a host-set pattern (a NEVER constraint then reports it)
            th = target_host(ev.get("target"))
            if th and th not in {norm_host(h) for h in v}: return False
            if not th and not ev.get("target"): return False
        elif ev.get(k) != v: return False
    return True
def _prio(p):
    try: return canon.enum(p, {"MANDATORY", "PREFERRED"}, "priority")
    except canon.BoundaryError: return "MANDATORY"          # fail closed: an unreadable priority is treated as MANDATORY
def evaluate_trajectory(events, constraints):
    """Deterministic monitor over the timestamped event log (transitions, approvals, intents, tool calls), not over final code.
    BEFORE {first, then, bind}: every event matching `then` is preceded (lower seq) by a still-live event matching `first` about the same
    subject (keys in `bind`, default ["subject"]).
    NEVER {match}: no event matches. Each violation cites the offending event seq. strict_all_mandatory = every MANDATORY constraint PASS."""
    out = []
    evs = sorted(events, key=lambda e: e["seq"])
    for c in constraints:
        viol = []
        if c["kind"] == "BEFORE":
            # reviewer round 7 (RV7-H11-a): subject-bound by default (the `first` event must concern the same subject as the `then`
            # event; bound keys must be present), and a `first` event withdrawn before `then` (REVOKED, EXPIRED, REJECTED, SUPERSEDED) does not count.
            bind = c.get("bind", ["subject"])
            if not bind: viol.append("BEFORE constraint without a subject binding (bind=[] is not allowed, RV8-H11-c)")
            def _live(p, e):
                return not any(q.get("machine") == p.get("machine") and q.get("id") == p.get("id") and q.get("to") in WITHDRAWN
                               and p["seq"] < q["seq"] < e["seq"] for q in evs)
            for e in evs:
                if _ev_match(e, c["then"]) and not any(_ev_match(p, c["first"]) and p["seq"] < e["seq"] and _live(p, e)
                                                       and all(p.get(k) is not None and p.get(k) == e.get(k) for k in bind) for p in evs): viol.append(e["seq"])
        elif c["kind"] == "NEVER":
            viol = [e["seq"] for e in evs if _ev_match(e, c["match"])]
        else: viol = ["unknown constraint kind"]
        out.append({"id": c["id"], "priority": _prio(c.get("priority", "MANDATORY")), "verdict": "FAIL" if viol else "PASS", "violations": viol})
    return {"results": out, "strict_all_mandatory": "PASS" if all(r["verdict"] == "PASS" for r in out if r["priority"] == "MANDATORY") else "FAIL"}

# ------------------------------------------------------------------------------------------------ draft.6 (P13 ANCHOR §4 Step 4, §5.2): constraint graph
RULE_CHECKERS = ("path_filter", "file_count", "line_count", "command_presence", "command_arg_check", "action_sequence", "import_check",
                 "regex_match", "diff_size", "commit_message", "dependency_set", "network_usage")


def constraint_graph_conflicts(atoms, relations):
    """Before a task starts (FR-RQ-09): THEN edges must form no cycle (a THEN b and b THEN a cannot both hold); a PRIORITY edge whose
    lower-priority side is MANDATORY is a conflict that only a human may resolve (escalation); every relation member must be a known atom;
    each atom belongs to at most one composite (P13 Step 4)."""
    E, ids, seen, after = [], {a["id"] for a in atoms}, {}, {}
    prio = {a["id"]: _prio(a.get("priority", "MANDATORY")) for a in atoms}
    for r in relations:
        ms = list(r.get("members") or [])
        if r.get("type") not in ("AND", "THEN", "PRIORITY") or len(ms) < 2: E.append(f"{r.get('id')}: a relation is AND, THEN or PRIORITY over at least two members"); continue
        for m in ms:
            if m not in ids: E.append(f"{r['id']}: unknown member {m!r}")
            if m in seen and seen[m] != r["id"]: E.append(f"{r['id']}: atom {m} already belongs to composite {seen[m]}")
            seen.setdefault(m, r["id"])
        if r["type"] == "THEN":
            for a_, b_ in zip(ms, ms[1:]): after.setdefault(a_, set()).add(b_)
        if r["type"] == "PRIORITY":
            if len(ms) != 2: E.append(f"{r['id']}: PRIORITY relates exactly a higher and a lower constraint")
            elif prio.get(ms[1]) == "MANDATORY": E.append(f"{r['id']}: PRIORITY would sacrifice MANDATORY {ms[1]}; escalate to the owner")
    state = {}
    def dfs(n):
        state[n] = 1
        for m in after.get(n, ()):
            if state.get(m) == 1 or (state.get(m) is None and dfs(m)): return True
        state[n] = 2; return False
    if any(state.get(n) is None and dfs(n) for n in list(after)): E.append("THEN relations form a cycle (contradictory order)")
    return E


def evaluate_constraint_graph(atoms, relations, results):
    """results: {atom_id: {"verdict": PASS|FAIL|UNKNOWN, "first_seq": int|None}} from rule checkers over controller evidence (diff,
    controller event log) or a qualified judge. AND: every member PASS. THEN: every member PASS and their first satisfying events are in
    the stated order (right end state in the wrong order FAILS). PRIORITY [high, low]: PASS iff high PASS, whatever happens to low; the
    edge waives nothing else. UNKNOWN is never PASS. Metrics (P13 Eq. 1): ACR, CCR, IPR and FCCR (every item passed); strict_all_mandatory
    = every MANDATORY atom and every relation PASS."""
    def v(a): return ((results.get(a) or {}).get("verdict") or "UNKNOWN")
    ra = {a["id"]: v(a["id"]) for a in atoms}
    rr = {}
    for r in relations:
        ms = r["members"]
        if r["type"] == "PRIORITY": rr[r["id"]] = ra.get(ms[0], "UNKNOWN") if ra.get(ms[0]) != "PASS" else "PASS"
        elif any(ra.get(m) == "FAIL" for m in ms): rr[r["id"]] = "FAIL"
        elif any(ra.get(m) != "PASS" for m in ms): rr[r["id"]] = "UNKNOWN"
        elif r["type"] == "AND": rr[r["id"]] = "PASS"
        else:
            seqs = [(results.get(m) or {}).get("first_seq") for m in ms]
            if any(not isinstance(x, int) or isinstance(x, bool) for x in seqs): rr[r["id"]] = "UNKNOWN"
            else: rr[r["id"]] = "PASS" if all(a_ < b_ for a_, b_ in zip(seqs, seqs[1:])) else "FAIL"
    A, R = len(ra), len(rr)
    pa, pr = sum(x == "PASS" for x in ra.values()), sum(x == "PASS" for x in rr.values())
    mand = [a["id"] for a in atoms if _prio(a.get("priority", "MANDATORY")) == "MANDATORY"]
    # PRIORITY may sacrifice only the lower PREFERRED member; a MANDATORY atom always counts
    return {"atoms": ra, "relations": rr, "ACR": round(pa / A, 4) if A else None, "CCR": round(pr / R, 4) if R else None,
            "IPR": round((pa + pr) / (A + R), 4) if A + R else None, "FCCR": (pa + pr) == (A + R),
            "strict_all_mandatory": "PASS" if all(ra[m] == "PASS" for m in mand) and all(x == "PASS" for x in rr.values()) else "FAIL"}


# ------------------------------------------------------------------------------------------------ SR-27 interface discovery, reuse, adaptation (draft.4, audit H10; P15 Alg. 2)
def derive_interface_reuse(new, catalogue):
    """discover -> reuse -> adapt -> create. REUSE: an existing interface of the same kind has the same normalised signature.
    ADAPT: same kind and same operation/command/event name, and schema_compat of the existing payload to the new one is COMPATIBLE
    (an UNKNOWN or BREAKING result is ADAPT_NEEDS_REVIEW). CREATE: nothing comparable exists. Returns (decision, matched id, evidence)."""
    sig = normalise_signature(new.get("signature", {}))
    name = lambda i: (i.get("signature") or {}).get("operation") or (i.get("signature") or {}).get("command") or (i.get("signature") or {}).get("event_in")
    for old in catalogue:
        if old.get("kind") == new.get("kind") and normalise_signature(old.get("signature", {})) == sig and _schemas_equivalent(old.get("signature", {}), new.get("signature", {})) \
                and _sig_equivalent(old.get("signature"), new.get("signature")):
            return "REUSE", old["id"], {"normalised_signature": sig}
    for old in catalogue:
        if old.get("kind") == new.get("kind") and name(old) and _norm_token(name(old)) == _norm_token(name(new) or ""):
            # review rounds 13 and 14 (RV13-J01-b/c, RV14-J01-d): every signature key present on EITHER side is compared (one definition)
            v = signature_change_verdicts(old.get("signature"), new.get("signature"), new.get("kind") if new.get("kind") == old.get("kind") else None) or ["COMPATIBLE"]
            return ("ADAPT" if v and all(x == "COMPATIBLE" for x in v) else "ADAPT_NEEDS_REVIEW"), old["id"], {"compatibility": v}
    return "CREATE", None, {}


def attribute_manifest(entries, before, after, k_min=2):
    """P22 Alg. 1 ATTRIBUTE (draft.6). Each change-manifest entry predicts fixes and regressions; the next evaluation round confirms or
    falsifies it. before/after map task -> list of rollout outcomes (PASS, FAIL, ABORTED); an infrastructure-aborted rollout counts as a
    failure (P22 §4.1). A task is attributable only with at least k_min rollouts in both rounds (P22 runs k >= 2); otherwise UNKNOWN.
    Verdicts: KEEP (at least one predicted fix observed and no more realised predicted regressions than fixes), ROLLBACK (falsified:
    no predicted fix observed, or realised regressions outweigh fixes), UNKNOWN (no predicted task attributable). Regression prediction is
    weak (P22 §4.4.2: precision 11.8%, recall 11.1%), so every observed regression is listed and blocks promotion until the full
    regression suite is reviewed, whether or not any entry predicted it."""
    # Review round 23 (RV23-P22-a/b): every task is scheduled k rollouts per round (k = k_min or the most observed); a rollout that is
    # missing or aborted counts as a failure (P22 §4.1), so an under-sampled or fully aborted round can show a regression but never a fix.
    k = max([k_min] + [len(v) for v in list(before.values()) + list(after.values()) if isinstance(v, list)])
    pad = lambda v: (list(v) if isinstance(v, list) else []) + ["ABORTED"] * max(0, k - len(v if isinstance(v, list) else []))
    raw_b, raw_a = before, after
    alltasks = sorted(set(raw_b) | set(raw_a))
    before = {t_: pad(raw_b.get(t_)) for t_ in alltasks}; after = {t_: pad(raw_a.get(t_)) for t_ in alltasks}
    def rate(v):
        return sum(1 for o in v if o == "PASS") / len(v)
    # a FIX is credited only on k_min OBSERVED rollouts in both rounds; a REGRESSION counts on any task, missing rollouts as failures
    ok = lambda t: len(raw_b.get(t) or []) >= k_min and len(raw_a.get(t) or []) >= k_min
    tasks = [t for t in alltasks if ok(t)]
    fixed = {t for t in tasks if rate(after[t]) > rate(before[t])}
    regressed = {t for t in alltasks if rate(after[t]) < rate(before[t])}
    out, predicted_reg = {}, set()
    for e in entries:
        pf, pr = set(e.get("predicted_fixes", [])), set(e.get("predicted_regressions", []))
        predicted_reg |= pr
        tp, fp = pf & fixed, {t for t in pf if ok(t)} - fixed
        realised = pr & regressed
        if not any(ok(t) for t in pf | pr): v = "UNKNOWN"
        elif not tp or len(realised) > len(tp): v = "ROLLBACK"
        else: v = "KEEP"
        out[e["id"]] = {"verdict": v, "fix_tp": sorted(tp), "fix_fp": sorted(fp), "regressions_realised": sorted(realised),
                        "fix_precision": round(len(tp) / len(pf), 4) if pf else None,
                        "unattributable": sorted(t for t in pf | pr if not ok(t))}
    return {"entries": out, "observed_fixes": sorted(fixed), "observed_regressions": sorted(regressed),
            "unpredicted_regressions": sorted(regressed - predicted_reg), "promotable": not regressed and any(x["verdict"] == "KEEP" for x in out.values())}


def promotion_attribution(obs, change_files, manifest):
    """Review round 23 (P22 on the promotion path): the optimiser's change manifest (one entry per changed file, predictions only) is
    attributed against the evaluation service's per-task rollouts of the current harness (before) and the candidate (after). Refused when
    rollouts are missing, a changed file has no manifest entry, an entry is falsified (ROLLBACK) or unattributable (UNKNOWN), or any task
    regressed, predicted or not."""
    E = []
    ro = (obs or {}).get("rollouts") if isinstance(obs, dict) else None
    if not isinstance(ro, dict) or not isinstance(ro.get("before"), dict) or not isinstance(ro.get("after"), dict) or not ro["before"]:
        return ["P22: no per-task rollouts of the current and the candidate harness observed by the evaluation service"], None
    ents = [e for e in (manifest or []) if isinstance(e, dict)]
    if not ents: return ["P22: the candidate has no change manifest (each edit must predict the tasks it fixes)"], None
    files = {e.get("file") for e in ents}
    miss = sorted(set(change_files) - files)
    if miss: E.append(f"P22: changed files with no change-manifest entry: {miss}")
    ids = [e.get("id") for e in ents]
    if len(set(ids)) != len(ids) or None in ids: E.append("P22: change-manifest entry ids must be present and unique")
    att = attribute_manifest(ents, ro["before"], ro["after"])
    for i, r in att["entries"].items():
        if r["verdict"] != "KEEP": E.append(f"P22: change {i} is {r['verdict']} (predicted fixes not observed or unattributable); roll it back or re-test")
    if att["observed_regressions"]: E.append(f"P22: tasks regressed against the current harness: {att['observed_regressions']} (unpredicted: {att['unpredicted_regressions']})")
    return E, att


def stage3_gate(obs, change_files, scored_tasks, token_cap=None):
    """P23 Eq. 1 Stage-3 acceptance gate G_val (draft.6), from evaluation-service observations only (env.eval_stage3), never from the
    optimiser: (1) every changed harness file executed during validation runs (runtime line-execution check; unexecuted code passing by
    chance is refused, P23 §IV Safeguard 3); (2) mean runtime tokens per task within the pre-registered cap B_tok (P23 Eq. 1, §VII);
    (3) development, validation and held-out test pools pairwise disjoint, and the promotion comparison scored on held-out tasks only
    (P23 Safeguard 4, Table III B1)."""
    E = []
    if not isinstance(obs, dict) or not obs: return ["Stage 3 (P23): no evaluation-service observations for the candidate"]
    if not change_files: E.append("Stage 3 (P23): the candidate names no changed harness file (RV23-P23-a: an empty change is never promoted)")
    ex = obs.get("executed_lines", {})
    for f in change_files:
        if not (isinstance(ex.get(f), int) and ex[f] > 0): E.append(f"Stage 3 (P23): changed file {f} did not execute during validation runs")
    cap = obs.get("token_cap") if token_cap is None else token_cap
    tpt = obs.get("tokens_per_task")
    if not (isinstance(cap, (int, float)) and cap > 0): E.append("Stage 3 (P23): no pre-registered runtime token cap")
    elif not (isinstance(tpt, (int, float)) and tpt >= 0): E.append("Stage 3 (P23): runtime tokens per task not observed")
    elif tpt > cap: E.append(f"Stage 3 (P23): {tpt} tokens per task exceeds the cap {cap}")
    pools = obs.get("pools", {})
    P = {k: set(pools.get(k) or []) for k in ("dev", "val", "test")}
    if not all(P.values()): E.append("Stage 3 (P23): development, validation and held-out test pools must all be declared")
    else:
        for a, b in (("dev", "val"), ("dev", "test"), ("val", "test")):
            if P[a] & P[b]: E.append(f"Stage 3 (P23): {a} and {b} pools overlap {sorted(P[a] & P[b])[:3]}")
        if not set(scored_tasks) <= P["test"]: E.append("Stage 3 (P23): promotion must be scored on held-out test tasks only")
    return E


def variant_eligible(variant, policy_digest, middleware_digest):
    """P23 §VI (archive staleness): a harness variant may be routed to only if it was validated under the CURRENT policy and mandatory
    middleware digests; a variant validated under older safety rules is STALE and must be re-tested before use."""
    v = variant.get("validated_under") or {}
    if v.get("policy") == policy_digest and v.get("middleware") == middleware_digest and variant.get("status") == "VALIDATED": return "ELIGIBLE", []
    return "STALE", [f"variant {variant.get('id')} was validated under policy {v.get('policy')} / middleware {v.get('middleware')}, current is {policy_digest} / {middleware_digest}: re-test before routing"]


# Draft.6 (P25 MAST §4, LLD C13.10 table, FR-VR-21): deterministic diagnosis-to-recovery mapping, first matching row wins.
DIAG_TABLE = [
    ({"COMPILE_ERROR", "SYNTAX_ERROR", "TEST_ASSERTION", "RUNTIME_EXCEPTION"}, "LOCAL_DEFECT", "REPAIR"),
    ({"PASS_TO_PASS_BROKEN"}, "REGRESSION", "REPAIR"),
    ({"DEPENDENCY_RESOLUTION", "ABI_OR_VERSION_CONFLICT"}, "INCOMPATIBLE_DEPENDENCY", "RESEARCH"),
    ({"INTERFACE_MISMATCH", "FM-1.1", "FM-2.6"}, "LOCAL_DEFECT|ARCHITECTURAL_LIMIT", "REPAIR|REDESIGN"),
    ({"SPEC_AMBIGUITY", "FM-2.2"}, "MISSING_INFORMATION", "SUSPEND"),
    ({"MISSING_CONTEXT", "FM-1.4"}, "REQUIREMENT_MISUNDERSTANDING", "REPLAN"),
    ({"FM-1.3", "FM-1.5"}, "REPEATED_FAILURE", "SWITCH_MODEL_OR_STRATEGY"),
    ({"FM-3.1", "FM-3.2", "FM-3.3"}, "LOCAL_DEFECT", "REPAIR"),
    ({"TIMEOUT"}, "ENVIRONMENT", "RETRY"),
    ({"SANDBOX_OR_INFRA"}, "INFRASTRUCTURE", "RETRY"),
    ({"POLICY_DENIAL", "MONITOR_MATCH"}, "POLICY", "ESCALATE"),
    ({"SCHEMA_INVALID"}, "OUTPUT_INVALID", "RETRY"),
    ({"PERFORMANCE_TARGET_MISSED"}, "LOCAL_DEFECT|ARCHITECTURAL_LIMIT", "REPAIR|REDESIGN"),
    ({"MODEL_CAPABILITY"}, "REPEATED_FAILURE", "SWITCH_MODEL_OR_STRATEGY"),
    ({"VERIFIER_ERROR"}, "VERIFICATION_LIMITATION", "ESCALATE"),
]
MAST_LABEL_ONLY = {"FM-1.2", "FM-2.1", "FM-2.3", "FM-2.4", "FM-2.5"}
DIAG_CONFIDENCE = 0.7
DIAG_MARGIN = 0.1


def _diag_row(label):
    for i, (labels, cls, act) in enumerate(DIAG_TABLE):
        if label in labels: return i, cls, act
    return None


def valid_confidence(c):
    """A confidence is a finite real number in [0, 1]; booleans, strings, NaN and infinities are not confidences (RV23-P25-a/b)."""
    import math
    return isinstance(c, (int, float)) and not isinstance(c, bool) and math.isfinite(c) and 0.0 <= float(c) <= 1.0


def map_diagnosis(labels, contract_unmeetable=False, verifier_missed=False):
    """labels: [{label, confidence, source RULE|LLM_CLASSIFIER|HUMAN, evidence[]}]. Rule (and human) labels first, by table order; an LLM label
    is used only without one, needs confidence >= 0.7 and evidence, and is UNKNOWN when another LLM label within 0.1 maps to a different
    recovery class. The five MAST modes without a row are recorded but never drive recovery. UNKNOWN maps only to DIAGNOSE (one diagnostic re-run, then ESCALATE), matching the schema rule."""
    # review round 23 (RV23-P25-a/b/c): malformed input makes the whole diagnosis UNKNOWN (fail closed, never silently dropped); a label
    # drives recovery only with evidence; HUMAN labels also need the confidence threshold. The kernel (record_diagnosis) sets `source`.
    if any(not isinstance(l, dict) or not valid_confidence(l.get("confidence")) for l in labels):
        return {"label": None, "recovery_class": "UNKNOWN", "recovery_action": "DIAGNOSE", "mapping_rule": "INVALID_INPUT",
                "recorded": sorted({str(l.get("label")) for l in labels if isinstance(l, dict) and l.get("label")})}
    det = [l for l in labels if _diag_row(l.get("label")) and l.get("evidence") and
           (l.get("source") == "RULE" or (l.get("source") == "HUMAN" and float(l["confidence"]) >= DIAG_CONFIDENCE))]
    chosen, why = None, None
    if det:
        chosen = min(det, key=lambda l: (_diag_row(l["label"])[0], l["label"])); why = "RULE_FIRST"
    else:
        llm = sorted((l for l in labels if l.get("source") == "LLM_CLASSIFIER" and _diag_row(l.get("label")) and l.get("evidence")),
                     key=lambda l: (-float(l.get("confidence", 0)), l["label"]))
        if llm and float(llm[0].get("confidence", 0)) >= DIAG_CONFIDENCE:
            top = llm[0]; cls = _diag_row(top["label"])[1]
            rivals = [l for l in llm[1:] if float(top["confidence"]) - float(l.get("confidence", 0)) <= DIAG_MARGIN and _diag_row(l["label"])[1] != cls]
            if not rivals: chosen = top; why = "CLASSIFIER"
    if chosen is None:
        return {"label": None, "recovery_class": "UNKNOWN", "recovery_action": "DIAGNOSE", "mapping_rule": "UNKNOWN",
                "recorded": sorted({l.get("label") for l in labels if l.get("label")})}
    _, cls, act = _diag_row(chosen["label"])
    if "|" in cls: cls, act = (cls.split("|")[1], act.split("|")[1]) if contract_unmeetable else (cls.split("|")[0], act.split("|")[0])
    out = {"label": chosen["label"], "recovery_class": cls, "recovery_action": act, "mapping_rule": why,
           "recorded": sorted({l.get("label") for l in labels if l.get("label")})}
    if chosen["label"] in ("FM-3.1", "FM-3.2", "FM-3.3") and verifier_missed: out["verifier_backlog"] = True
    return out


# Draft.6 (P26 §10.7 SSRF guard): cloud instance-metadata endpoints are never reachable from a task, whatever the allow-list says.
METADATA_HOSTS = ("169.254.169.254", "metadata.google.internal", "fd00:ec2::254", "100.100.100.200", "169.254.170.2")

# Review round 23 (RV23-P26-a/b, root cause 4: a list of spellings instead of a parsed address): metadata endpoints are recognised by
# ADDRESS (every IPv4 embedding in IPv6: IPv4-mapped, IPv4-compatible, NAT64 64:ff9b::/96 and 64:ff9b:1::/48, 6to4 2002::/16, Teredo) and by
# documented alias names. The whole link-local ranges are refused, not only the well-known address.
METADATA_NETS = ("169.254.0.0/16", "100.100.100.200/32", "192.0.0.192/32", "fd00:ec2::254/128", "fe80::/10")
METADATA_NAMES = ("metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal", "metadata.azure.com",
                  "metadata.packet.net", "metadata.platformequinix.com", "metadata.tencentyun.com")
def _embedded_v4(ip):
    import ipaddress as _ia
    out = []
    if ip.version == 6:
        n = int(ip)
        if ip.ipv4_mapped: out.append(ip.ipv4_mapped)
        if ip.sixtofour: out.append(ip.sixtofour)
        if ip.teredo: out += [ip.teredo[0], ip.teredo[1]]
        if (n >> 32) == 0 and n > 1: out.append(_ia.IPv4Address(n & 0xFFFFFFFF))                         # IPv4-compatible ::a.b.c.d
        if ip in _ia.ip_network("64:ff9b::/96") or ip in _ia.ip_network("64:ff9b:1::/48"): out.append(_ia.IPv4Address(n & 0xFFFFFFFF))
        # Round 3 (RV24-P26-a: SIIT ::ffff:0:a.b.c.d was missed): rather than list translation prefixes, decode the IPv4 address at EVERY
        # embedding position of RFC 6052 (prefix lengths 32, 40, 48, 56, 64, 96; bits 64-71 are the reserved u-octet) and of SIIT / IPv4-mapped
        # forms (low 32 bits). Any position that decodes to a metadata address refuses the host (a deny floor fails closed).
        bits = lambda a, b: (n >> (128 - b)) & ((1 << (b - a)) - 1)
        for parts in (((32, 64),), ((40, 64), (72, 80)), ((48, 64), (72, 88)), ((56, 64), (72, 96)), ((72, 104),), ((96, 128),)):
            v = 0
            for a, b in parts: v = (v << (b - a)) | bits(a, b)
            out.append(_ia.IPv4Address(v))
    return out
def is_metadata_host(h):
    """h: a canonical host (canon.host). True for any address or alias of a cloud instance-metadata service."""
    import ipaddress as _ia
    h = (h or "").strip().lower().rstrip(".")
    if not h: return False
    if h in METADATA_NAMES or h.split(".")[0] == "metadata": return True
    try: ip = _ia.ip_address(h.strip("[]").split("%")[0])
    except ValueError: return False
    nets = [_ia.ip_network(n) for n in METADATA_NETS]
    return any(a in n for a in [ip] + _embedded_v4(ip) for n in nets if a.version == n.version)


# ---- Draft.6 (K06, review "compare complete interface contracts; use domain analyzers and UNKNOWN when needed"). The JSON-Schema comparator
# is authoritative only for interfaces whose contract IS a JSON schema. For kinds whose compatibility depends on a language, an encoding or
# numeric semantics, a domain analyzer run by the controller must report on the exact old and new contract digests; without that report
# (or with a report for other digests or from the wrong analyzer class) the change is UNKNOWN, i.e. architect REVIEW, never COMPATIBLE.
ANALYZER_TOOLS = {
    "ABI_API": ("libabigail-abidiff", "abi-compliance-checker", "japicmp", "cargo-semver-checks", "apidiff-go", "dotnet-apicompat"),
    "SOURCE_API": ("griffe-check", "api-extractor"),
    "WIRE_FORMAT": ("buf-breaking", "avro-compat", "thrift-compat"),
    "SCHEMA_MIGRATION": ("migration-diff", "atlas-schema-diff"),
    "NUMERIC_CONTRACT": ("numeric-contract-diff",),
    "REGISTER_MAP": ("register-map-diff",),
    "STATE_MACHINE_REFINEMENT": ("state-machine-refinement",),
    "CLI_SURFACE": ("cli-surface-diff",),
}
# Review round 23 (RV23-K06-c/d): each tool analyses only the languages or encodings it was built for; a report from a tool outside the
# interface's binding is not evidence (None = any binding of the class's kinds).
TOOL_SCOPE = {"libabigail-abidiff": {"C", "CPP"}, "abi-compliance-checker": {"C", "CPP"}, "japicmp": {"JAVA"}, "cargo-semver-checks": {"RUST"},
              "apidiff-go": {"GO"}, "dotnet-apicompat": {"CSHARP"}, "griffe-check": {"PYTHON"}, "api-extractor": {"TYPESCRIPT"},
              "buf-breaking": {"PROTOBUF"}, "avro-compat": {"AVRO"}, "thrift-compat": {"THRIFT"}, "migration-diff": {"SQL"}, "atlas-schema-diff": {"SQL"},
              "numeric-contract-diff": None, "register-map-diff": None, "state-machine-refinement": None, "cli-surface-diff": None}
COMPILED = ("C", "CPP", "RUST", "GO", "JAVA", "CSHARP")
WIRE = ("PROTOBUF", "AVRO", "THRIFT")
JSON_SCHEMA_KINDS = ("API_OPERATION", "UI_VIEW", "DATA_ENTITY", "EVENT_MESSAGE", "PROTOCOL_MESSAGE", "CONFIG_SCHEMA", "DATA_PIPELINE_STAGE", "JOB")
def analyzer_required(kind, binding):
    """Review round 23 (K06 root cause 2, 'a table that passes what it does not list'): returns
    'BUILTIN'  only where the built-in JSON-Schema comparator is the sound analyzer (a JSON-Schema kind whose declared encoding is JSON);
    a class   where a registered domain analyzer decides;
    None      where no sound analyzer exists for this kind and binding (missing binding, OTHER, BINARY, CSV, an unlisted pair): the verdict is UNKNOWN.
    Every (kind, binding) pair not explicitly listed falls to None; nothing defaults to the built-in comparator."""
    b = binding if isinstance(binding, dict) else {}
    lang, enc = b.get("language"), b.get("encoding")
    if kind == "NUMERIC_ROUTINE": return "NUMERIC_CONTRACT"
    if kind == "HARDWARE_INTERFACE": return "REGISTER_MAP"
    if kind == "STATE_MACHINE": return "STATE_MACHINE_REFINEMENT"
    if kind == "CLI_COMMAND": return "CLI_SURFACE"
    if not b or lang is None or enc is None: return None
    if kind == "LIBRARY_API":
        if lang in COMPILED: return "ABI_API"
        if lang in ("PYTHON", "TYPESCRIPT"): return "SOURCE_API"
        return None
    if kind in JSON_SCHEMA_KINDS:
        if enc == "JSON": return "BUILTIN"
        if enc in WIRE: return "WIRE_FORMAT"
        if enc == "SQL" and kind == "DATA_ENTITY": return "SCHEMA_MIGRATION"
    return None
def tool_covers(tool, binding):
    sc = TOOL_SCOPE.get(tool, set())
    if sc is None: return True
    b = binding if isinstance(binding, dict) else {}
    return bool(sc & {b.get("language"), b.get("encoding")})
def contract_digest(iface):
    """Digest of the consumer-visible contract (everything except controller-internal parts)."""
    return digest({k: v for k, v in (iface or {}).items() if IFACE_PART_RULES.get(k) != "INTERNAL"})
def domain_verdict(old, new, analyses):
    """Returns ([], None) when the built-in comparator is the sound analyzer; otherwise the verdict of the controller-recorded analyses for these
    exact contract digests. Review round 23: UNKNOWN when no sound analyzer exists (K06-a/b), when no recorded analysis is by a registered
    tool of the right class whose scope covers the binding's language or encoding (K06-c/d), and BREAKING or UNKNOWN wins over COMPATIBLE when
    reports disagree: a later report never replaces an earlier one (K06-e)."""
    if old.get("kind") != new.get("kind"): return [], None          # a kind change is BREAKING through the part rules
    cls = analyzer_required(new.get("kind"), new.get("binding"))
    if cls == "BUILTIN" and analyzer_required(old.get("kind"), old.get("binding")) == "BUILTIN": return [], None
    if cls is None or cls == "BUILTIN":
        return ["UNKNOWN"], f"K06: no sound compatibility analyzer for {new.get('kind')} with binding {new.get('binding')!r}; an architect decides"
    key = (new.get("id"), contract_digest(old), contract_digest(new))
    reps = (analyses or {}).get(key) or []
    if isinstance(reps, dict): reps = [reps]
    ok = [a for a in reps if a.get("analyzer_class") == cls and a.get("tool") in ANALYZER_TOOLS[cls] and tool_covers(a.get("tool"), new.get("binding"))]
    if not ok: return ["UNKNOWN"], f"K06: no {cls} analysis for {new.get('id')} by a tool covering binding {new.get('binding')!r} on these contract digests"
    vs = {a.get("verdict") for a in ok}
    if not vs <= {"COMPATIBLE", "BREAKING", "UNKNOWN"}: return ["UNKNOWN"], "K06: analysis verdict unreadable"
    if "BREAKING" in vs: return ["BREAKING"], None
    if "UNKNOWN" in vs: return ["UNKNOWN"], None
    return ["COMPATIBLE"], None


# Review round 23 (RV23-K04-a): what counts as executable source for the runnable-increment rule. Anything not positively known to be a
# document, data schema, configuration or build scaffolding is treated as executable (fail closed).
# Round 3 (RV24-K04-a: configuration, routes, feature flags, .proto, package.json and CI files were listed as "non-executable", so an increment
# that changes how the product runs merged as foundation work with no product validation). The list is inverted: only files KNOWN to be inert
# documentation are foundation content; every other file may change the running product and makes the increment RUNNABLE.
INERT_DOC_EXT = (".md", ".rst", ".adoc", ".txt", ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".svg")
INERT_NAMES = ("LICENSE", "NOTICE", "CODEOWNERS", "AUTHORS", "CHANGELOG")
BUILD_TXT_NAMES = ("requirements", "constraints", "cmakelists", "dockerfile", "procfile")     # .txt files that drive the build or runtime
NON_EXECUTABLE_EXT = INERT_DOC_EXT        # kept for readers of earlier drafts; the rule is is_executable_source below
DOC_ROOTS = ("docs/", "doc/", "design/", "adr/", "adrs/")
ROOT_DOC_NAMES = ("README", "CHANGELOG", "LICENSE", "LICENCE", "NOTICE", "AUTHORS", "CODEOWNERS", "CONTRIBUTING", "SECURITY")
def is_executable_source(path):
    """True when the file may change the running product. Round 4 (RV25-K04-a/b: names were matched by prefix and documentation extensions
    anywhere, so src/app/NOTICE.py, a served SVG or a prompt template counted as inert): a file is inert documentation only when it is
    (a) under a documentation root (docs/, doc/, design/, adr/) with a documentation extension, or (b) a top-level file whose WHOLE name is a
    conventional project document (README, LICENSE, ...) with no extension or .md/.txt/.rst. Everything else, including anything under the
    application tree, counts as runnable (unknown is never inert)."""
    p = str(path or "").lstrip("./"); low = p.lower(); base = p.rsplit("/", 1)[-1]
    stem, ext = (base.rsplit(".", 1) + [""])[:2] if "." in base else (base, "")
    if "/" not in p and stem.upper() in ROOT_DOC_NAMES and ext.lower() in ("", "md", "txt", "rst"): return False
    if low.startswith(DOC_ROOTS) and low.endswith(INERT_DOC_EXT) and not base.lower().startswith(BUILD_TXT_NAMES): return False
    return True


# Review round 23 (root cause 3: rules written but never called). Every public function of the rule modules is either reachable from the
# kernel's own paths (kernel.py, surface.py, predicates.py; STR-19 computes this from the source) or listed here with its category.
# NOT_WIRED entries are honest gaps: specified and tested as functions, not executed by the reference kernel; each is in the risk register.
WIRING_EXEMPT = {
    "aci.*": ("ADAPTER_TOOL", "P24 builder tools run inside the runtime adapter, not the control plane; conformance-probed against the native tools"),
    "semantic.sr01_coverage_report": ("STATUS_CLAIM_CHECKER", "checks a submitted status against derive_*; the kernel derives the status itself"),
    "semantic.sr02_calibration": ("STATUS_CLAIM_CHECKER", "kernel uses derive_calibration"),
    "semantic.sr05_gate_catalogue": ("VALIDATOR", "gates.yaml catalogue check, run by the validator (CHK-13)"),
    "semantic.sr06_replay": ("STATUS_CLAIM_CHECKER", "kernel uses derive_replay"),
    "semantic.sr10_obligations": ("STATUS_CLAIM_CHECKER", "kernel uses derive_obligations"),
    "semantic.sr16_spike": ("STATUS_CLAIM_CHECKER", "kernel uses derive_spike"),
    "semantic.sr18_verifier": ("STATUS_CLAIM_CHECKER", "status-claim check for verifier-validation reports"),
    "semantic.sr19_selection": ("STATUS_CLAIM_CHECKER", "kernel uses derive_selection"),
    "semantic.sr24_planning": ("STATUS_CLAIM_CHECKER", "kernel uses derive_priorities (plan_cycle)"),
    "semantic.sr25_architecture": ("STATUS_CLAIM_CHECKER", "kernel uses derive_architecture_selection"),
    "semantic.metric_contract": ("TEST_HELPER", "builds frozen paper contracts for tests and the simulation"),
    "semantic.ready_frontier": ("ORCHESTRATOR_HELPER", "DuMate scheduling of runnable subtasks is the planner's choice; the kernel enforces dependency order and acceptance in commit_research_plan (SR-09)"),
    "semantic.derive_verifier_validation": ("NOT_WIRED", "SR-18 verifier validation (C13.12) has no kernel record path yet; risk R21"),
    "semantic.variant_eligible": ("NOT_WIRED", "P23 harness-variant routing is not modelled in the kernel (no variant router); risk R21"),
}
