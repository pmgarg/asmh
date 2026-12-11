"""Requirement-derived behavioural oracles for product validation (draft.6, K01/K02; LLD C13.23).

The product-validation controller does not assume one kind of product. Each acceptance criterion of an approved requirement is covered
by one or more VERIFICATION OBLIGATIONS in the runtime manifest: a user journey, or a check = (adapter channel, actions, oracle). The
oracle states the expected behaviour derived from the requirement or the approved contract; it is evaluated DETERMINISTICALLY on the
trusted observations the controller recorded (never on what the product or an agent says about itself).

Oracle types (ORACLE_TYPES). Every type returns PASS, FAIL or UNVERIFIABLE with a reason. A spec the oracle does not understand, a
missing observation or too few samples is UNVERIFIABLE, never PASS:
  EXPECTED_OUTPUT  a field of an observation equals the expected value, after the normalisations the approved contract declares
  NUMERICAL        |observed - reference| <= abs_tol + rel_tol * |reference|, finite numbers only
  PROPERTY         a named relation over several observations (PROPERTIES); unknown names are UNVERIFIABLE
  STATE_MACHINE    every consecutive pair of observed states is an allowed transition, starting in the initial state
  PROTOCOL         same rule over observed message types, plus required message types
  TEMPORAL         event B is observed after event A within max_ms (order and deadline)
  PERFORMANCE      the q-quantile of observed latencies is within the bound, with at least min_samples samples
  VISUAL           the rendered observation shows the expected elements (structural check of the rendered tree; a pixel or perceptual
                   comparison against an approved baseline is the runtime adapter's job, recorded as an observation)
  SECURITY         an action without credentials is refused (401/403) and no answer contains a forbidden marker
  STATE_MODEL      the optional expected-state model of a stateful record-keeping product (product_validation.ShadowModel), used by
                   journeys and the exploratory session only when the product profile declares it

Domain adapters (browser, desktop, mobile, API, CLI, library test host, simulator, approved hardware) produce observations; oracles never
call the product. The reference kernel exercises these rules on simulated products; it is not evidence about a real product.
"""
import json, math

ORACLE_TYPES = ("EXPECTED_OUTPUT", "NUMERICAL", "PROPERTY", "STATE_MACHINE", "PROTOCOL", "TEMPORAL", "PERFORMANCE", "VISUAL", "SECURITY", "STATE_MODEL", "JUDGED", "DIFFERENTIAL")
# Draft.6 (P07 §2.4, §3.3): a DIFFERENTIAL oracle compares each observation with the behaviour RECORDED from a reference (the original
# codebase before a migration, a reference implementation, the previous release), adjusted only at the documented changes. Passing runs in
# P07 checked against an independent oracle or a differential comparison, failing runs against the agent's own expectations.
# Draft.6 (P06 §3.2, §5): a JUDGED oracle is a per-task checklist (critical and detail items) that a calibrated judge model scores on the
# recorded interaction trace (frames, DOM, console) plus source references. The controller decides deterministically from the judge's item
# verdicts: no judge qualified for the family -> UNVERIFIABLE; a critical item FAIL -> FAIL; a critical item not PASS -> UNVERIFIABLE; detail
# items are recorded and never decide. Used where no executable oracle can state the behaviour (visual quality, semantic UX).
# Obligation source (P06 §5.3 'role confusion'): QA_AUTHORED obligations are written by the verifier; CANDIDATE_SUITE checks run the
# candidate's own tests. A mandatory criterion needs at least one QA_AUTHORED obligation; the candidate's own suite never covers it alone.
SOURCES = ("QA_AUTHORED", "CANDIDATE_SUITE")
CHANNELS = ("BROWSER", "DESKTOP", "MOBILE", "API", "CLI", "TEST_HOST", "SIMULATOR", "HARDWARE")
# draft.6 (P01 §3.4.3, App. A.2 "reject traces that cannot be reproduced through the public ... interface"): the actions a check may
# take through each adapter channel. A check whose actions are not all public operations of its channel cannot register, and a recorded
# trace with a non-public action is UNVERIFIABLE. Lifecycle actions (restart) are public on every channel that runs a process.
PUBLIC_OPS = {"BROWSER": ("page", "click", "restart"), "DESKTOP": ("page", "click", "restart"), "MOBILE": ("page", "click", "restart"),
              "API": ("api", "restart"), "CLI": ("cli", "restart"), "TEST_HOST": ("call",), "SIMULATOR": ("sim", "restart"), "HARDWARE": ("device",)}
# White-box inspection (P01 §3.4.3: source, configuration, runtime state and logs) is read-only and only CORROBORATES or DIAGNOSES: its
# observations are recorded with the check and can turn a PASS into FAIL (a contradiction) but never make a criterion verified.
WHITE_BOX_OPS = ("logs", "db", "probe", "sitemap", "config", "source")
NORMALISERS = {"strip": lambda v: v.strip() if isinstance(v, str) else v, "upper": lambda v: v.upper() if isinstance(v, str) else v,
               "lower": lambda v: v.lower() if isinstance(v, str) else v, "collapse_ws": lambda v: " ".join(v.split()) if isinstance(v, str) else v}


class Unverifiable(Exception):
    pass


def normalise(value, ops):
    """Apply the declared normalisations (approved data contract) in order; an unknown normaliser is UNVERIFIABLE."""
    for op in ops or []:
        if isinstance(op, str) and op.startswith("round:") and op[6:].isdigit():
            if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value): value = round(value, int(op[6:]))
            continue
        if op not in NORMALISERS: raise Unverifiable(f"unknown normaliser {op!r}")
        value = NORMALISERS[op](value)
    return value


def _get(obs, path):
    cur = obs
    for p in str(path).split(".") if path else []:
        if isinstance(cur, dict) and p in cur: cur = cur[p]
        elif isinstance(cur, list) and p.isdigit() and int(p) < len(cur): cur = cur[int(p)]
        else: raise Unverifiable(f"observation has no {path!r}")
    return cur


def _num(x, what):
    if isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(x): raise Unverifiable(f"{what} is not a finite number: {x!r}")
    return float(x)


def _pick(observations, spec, key="observe"):
    i = spec.get(key, -1)
    if not isinstance(i, int) or not observations or not (-len(observations) <= i < len(observations)): raise Unverifiable(f"no observation {i!r}")
    return observations[i]["observation"]


def _expected_output(obs, spec):
    o = _pick(obs, spec); got = normalise(_get(o, spec.get("field")), spec.get("normalise")); exp = normalise(spec.get("expected"), spec.get("normalise"))
    same = json.dumps(got, sort_keys=True) == json.dumps(exp, sort_keys=True)
    return ("PASS", "") if same else ("FAIL", f"{spec.get('field')}: expected {exp!r}, observed {got!r}")


def _numerical(obs, spec):
    o = _pick(obs, spec); got = _num(_get(o, spec.get("field")), "observed value"); ref = _num(spec.get("reference"), "reference")
    at, rt = _num(spec.get("abs_tol", 0.0), "abs_tol"), _num(spec.get("rel_tol", 0.0), "rel_tol")
    if at < 0 or rt < 0: raise Unverifiable("negative tolerance")
    ok = abs(got - ref) <= at + rt * abs(ref)
    return ("PASS", "") if ok else ("FAIL", f"{spec.get('field')}: {got} differs from {ref} beyond tolerance (abs {at}, rel {rt})")


def _vals(obs, spec):
    f = spec.get("field"); idx = spec.get("observations")
    if not isinstance(idx, list) or len(idx) < 2: raise Unverifiable("a property needs at least two observation indexes")
    return [_get(_pick(obs, {"observe": i}), f) for i in idx]


PROPERTIES = {
    "equal": lambda v: all(json.dumps(x, sort_keys=True) == json.dumps(v[0], sort_keys=True) for x in v),          # e.g. idempotent call, permutation invariance
    "non_decreasing": lambda v: all(_num(a, "value") <= _num(b, "value") for a, b in zip(v, v[1:])),
    "strictly_increasing": lambda v: all(_num(a, "value") < _num(b, "value") for a, b in zip(v, v[1:])),
    "all_distinct": lambda v: len({json.dumps(x, sort_keys=True) for x in v}) == len(v),
}


def _property(obs, spec):
    name = spec.get("property")
    if name not in PROPERTIES: raise Unverifiable(f"unknown property {name!r}")
    ok = PROPERTIES[name](_vals(obs, spec))
    return ("PASS", "") if ok else ("FAIL", f"property {name} does not hold for {spec.get('field')}")


def _sequence(obs, spec, field):
    seq = []
    for o in obs:
        v = o["observation"].get(field)
        if isinstance(v, list): seq += v
        elif v is not None: seq.append(v)
    return seq


def _state_machine(obs, spec, field="state"):
    allowed = {tuple(t) for t in spec.get("transitions") or [] if isinstance(t, (list, tuple)) and len(t) == 2}
    if not allowed or "initial" not in spec: raise Unverifiable("state machine oracle needs transitions and an initial state")
    seq = _sequence(obs, spec, spec.get("field", field))
    if not seq: raise Unverifiable("no observed states")
    if seq[0] != spec["initial"]: return "FAIL", f"started in {seq[0]!r}, expected {spec['initial']!r}"
    bad = [(a, b) for a, b in zip(seq, seq[1:]) if a != b and (a, b) not in allowed]
    if bad: return "FAIL", f"disallowed transitions {bad[:3]}"
    if spec.get("final") is not None and seq[-1] not in (spec["final"] if isinstance(spec["final"], list) else [spec["final"]]): return "FAIL", f"ended in {seq[-1]!r}"
    return "PASS", ""


def _protocol(obs, spec):
    v, why = _state_machine(obs, dict(spec, field=spec.get("field", "message")), "message")
    if v != "PASS": return v, why
    seq = _sequence(obs, spec, spec.get("field", "message")); miss = [m for m in spec.get("required") or [] if m not in seq]
    return ("FAIL", f"required messages not observed: {miss}") if miss else ("PASS", "")


def _temporal(obs, spec):
    a, b, mx = spec.get("after"), spec.get("event"), _num(spec.get("max_ms"), "max_ms")
    ts = [(o["observation"].get("event"), o.get("t_ms")) for o in obs]
    ta = next((t for e, t in ts if e == a and t is not None), None); tb = next((t for e, t in ts if e == b and t is not None and ta is not None and t >= ta), None)
    if ta is None: raise Unverifiable(f"event {a!r} not observed")
    if tb is None: return "FAIL", f"{b!r} not observed after {a!r}"
    return ("PASS", "") if tb - ta <= mx else ("FAIL", f"{b!r} after {tb - ta} ms > {mx} ms")


def _performance(obs, spec):
    lat = [o.get("latency_ms") for o in obs if isinstance(o.get("latency_ms"), (int, float))]
    n = int(spec.get("min_samples", 20)); q = _num(spec.get("quantile", 0.95), "quantile"); bound = _num(spec.get("max_ms"), "max_ms")
    if len(lat) < n: raise Unverifiable(f"{len(lat)} latency samples < {n}")
    lat = sorted(lat); k = min(len(lat) - 1, max(0, math.ceil(q * len(lat)) - 1))
    return ("PASS", "") if lat[k] <= bound else ("FAIL", f"p{int(q * 100)} {lat[k]} ms > {bound} ms")


def _visual(obs, spec):
    o = _pick(obs, spec); shown = _get(o, spec.get("field", "rendered"))
    exp = spec.get("expected_elements")
    if not isinstance(exp, list) or not exp: raise Unverifiable("visual oracle needs expected_elements")
    text = json.dumps(shown, sort_keys=True)
    miss = [e for e in exp if json.dumps(e)[1:-1] not in text]
    return ("FAIL", f"not rendered: {miss[:3]}") if miss else ("PASS", "")


def _security(obs, spec):
    codes = [o["observation"].get("code") for o in obs if o.get("unauthenticated")]
    if not codes: raise Unverifiable("no unauthenticated action observed")
    if any(c not in (401, 403) for c in codes): return "FAIL", f"unauthenticated action answered {codes}"
    leak = [m for m in spec.get("forbidden_markers") or [] for o in obs if m in json.dumps(o["observation"])]
    return ("FAIL", f"forbidden marker in an answer: {leak[:2]}") if leak else ("PASS", "")


def _differential(obs, spec):
    rec_ = spec.get("recording"); field = spec.get("field"); changes = spec.get("documented_changes") or {}
    if not isinstance(rec_, list) or not rec_: raise Unverifiable("differential oracle needs a recorded reference")
    if len(obs) != len(rec_): raise Unverifiable(f"{len(obs)} observations for {len(rec_)} recorded reference observations")
    if not isinstance(changes, dict): raise Unverifiable("documented_changes must map an observation index to its documented new value")
    diff = []
    for i, (o, r) in enumerate(zip(obs, rec_)):
        exp = changes.get(str(i), r)
        got = normalise(_get(o["observation"], field), spec.get("normalise")); exp = normalise(exp, spec.get("normalise"))
        if json.dumps(got, sort_keys=True) != json.dumps(exp, sort_keys=True): diff.append((i, exp, got))
    return ("FAIL", f"differs from the recorded reference at {[(i, e, g) for i, e, g in diff[:3]]}") if diff else ("PASS", "")


EVALUATORS = {"DIFFERENTIAL": _differential, "EXPECTED_OUTPUT": _expected_output, "NUMERICAL": _numerical, "PROPERTY": _property, "STATE_MACHINE": _state_machine,
              "PROTOCOL": _protocol, "TEMPORAL": _temporal, "PERFORMANCE": _performance, "VISUAL": _visual, "SECURITY": _security}


def evaluate(oracle, observations):
    """(verdict, reason). Fail closed: an unknown type, a malformed spec or a missing observation is UNVERIFIABLE."""
    if not isinstance(oracle, dict) or oracle.get("type") not in EVALUATORS: return "UNVERIFIABLE", f"oracle type {(oracle or {}).get('type') if isinstance(oracle, dict) else oracle!r} cannot be evaluated here"
    try: return EVALUATORS[oracle["type"]](observations, oracle)
    except Unverifiable as e: return "UNVERIFIABLE", str(e)
    except (TypeError, ValueError, KeyError, AttributeError) as e: return "UNVERIFIABLE", f"oracle could not be evaluated: {type(e).__name__}"


def check_spec_errors(check, profile_oracles):
    """Registration-time checks of one non-journey obligation (FR-VR-33)."""
    E = []
    if not isinstance(check, dict): return ["a check must be an object"]
    o = check.get("oracle") or {}
    if check.get("source", "QA_AUTHORED") not in SOURCES: E.append(f"check {check.get('id')}: unknown obligation source {check.get('source')!r}")
    if o.get("type") == "JUDGED":
        cl = o.get("checklist")
        if not o.get("family") or not isinstance(cl, list) or not cl or not all(isinstance(i, dict) and i.get("item") for i in cl) or not any(i.get("critical") for i in cl):
            E.append(f"check {check.get('id')}: a JUDGED oracle names a rubric family and a checklist with at least one critical item")
    if o.get("type") not in ORACLE_TYPES or o.get("type") == "STATE_MODEL": E.append(f"check {check.get('id')}: oracle type {o.get('type')!r} is not a check oracle")
    elif o.get("type") not in (profile_oracles or ()): E.append(f"check {check.get('id')}: oracle {o.get('type')} is not declared in the product profile")
    if check.get("channel") not in CHANNELS: E.append(f"check {check.get('id')}: unknown adapter channel {check.get('channel')!r}")
    code_review = o.get("type") == "JUDGED" and any(isinstance(a, dict) and a.get("op") == "source" for a in check.get("corroborate") or [])
    if not isinstance(check.get("actions"), list) or (not check["actions"] and not code_review):
        E.append(f"check {check.get('id')}: no action on the product (only a JUDGED code review that inspects the source may have none)")
    # draft.6 (P10 §3.3): weighted test points and per-check resource limits
    w = check.get("weight", 1)
    if isinstance(w, bool) or not isinstance(w, (int, float)) or not 0 < w <= 100: E.append(f"check {check.get('id')}: weight {w!r} must be a number in (0, 100]")
    E += limit_errors(check.get("limits"), f"check {check.get('id')}")
    pub = PUBLIC_OPS.get(check.get("channel"), ())
    for a in check.get("actions") or []:
        if not isinstance(a, dict) or a.get("op") not in pub:
            E.append(f"check {check.get('id')}: action {(a or {}).get('op') if isinstance(a, dict) else a!r} is not a public operation of channel {check.get('channel')} (trace would not be reproducible through the public interface)")
    for a in check.get("corroborate") or []:
        if not isinstance(a, dict) or a.get("op") not in WHITE_BOX_OPS: E.append(f"check {check.get('id')}: corroboration {a!r} is not a read-only white-box inspection {WHITE_BOX_OPS}")
    co = check.get("corroboration_oracle")
    if co is not None and (not isinstance(co, dict) or co.get("type") not in EVALUATORS): E.append(f"check {check.get('id')}: corroboration oracle {co!r} cannot be evaluated")
    for op in (o.get("normalise") or []):
        if op not in NORMALISERS and not (isinstance(op, str) and op.startswith("round:") and op[6:].isdigit()): E.append(f"check {check.get('id')}: unknown normaliser {op!r}")
    return E


def judged_verdict(oracle, result):
    """Deterministic decision over a judge's item verdicts (P06 §3.2). result = {"qualified": bool, "reason": str, "items": {item: PASS|FAIL|UNVERIFIABLE}}."""
    if not isinstance(result, dict) or not result.get("qualified"): return "UNVERIFIABLE", f"no judge qualified for rubric family {oracle.get('family')!r}: {(result or {}).get('reason', 'none') if isinstance(result, dict) else 'none'}"
    got = result.get("items") if isinstance(result.get("items"), dict) else {}
    crit = [i["item"] for i in oracle.get("checklist") or [] if i.get("critical")]
    fail = [c for c in crit if got.get(c) == "FAIL"]
    if fail: return "FAIL", f"critical checklist items failed: {fail[:5]}"
    unv = [c for c in crit if got.get(c) != "PASS"]
    if unv: return "UNVERIFIABLE", f"critical checklist items not verified: {unv[:5]}"
    return "PASS", ""


LIMIT_KEYS = {"time_ms": "TIME_LIMIT", "memory_mb": "MEMORY_LIMIT"}
FAILURE_CLASSES = ("WRONG_ANSWER", "RUNTIME_ERROR", "TIME_LIMIT", "MEMORY_LIMIT", "BUILD_ERROR", "NOT_RUN")


def limit_errors(limits, where):
    if limits is None: return []
    if not isinstance(limits, dict) or not limits or any(k not in LIMIT_KEYS for k in limits): return [f"{where}: limits {limits!r} may name only {sorted(LIMIT_KEYS)}"]
    return [f"{where}: limit {k}={v!r} must be a positive number" for k, v in limits.items() if isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0]


def _measure(o, key):
    return {"time_ms": o.get("cost_ms"), "memory_mb": o.get("mem_mb")}[key]


def resource_verdict(limits, observations):
    """P10 §3.3, Table 3: time and memory limits are product failures, never infrastructure noise. A declared limit that the adapter did
    not measure is UNVERIFIABLE (never assumed to hold)."""
    for key, cls in LIMIT_KEYS.items():
        if key not in (limits or {}): continue
        vals = [_measure(x["observation"], key) for x in observations]
        if not vals or any(not isinstance(v, (int, float)) or isinstance(v, bool) for v in vals): return "UNVERIFIABLE", None, f"{key} limit declared but not measured on every action"
        if max(vals) > limits[key]: return "FAIL", cls, f"{cls}: {key} {max(vals)} > {limits[key]}"
    return None, None, ""


def failure_class(verdict, observations):
    if verdict != "FAIL": return None
    for x in observations:
        o = x["observation"]
        if o.get("status") == "DOWN" or o.get("crash") or (o.get("code") or 0) >= 500 or ((o.get("response") or {}).get("code") or 0) >= 500: return "RUNTIME_ERROR"
    return "WRONG_ANSWER"


def run_checks(act, manifest, judge=None):
    """Execute every check of the manifest through the adapter (act) and evaluate its oracle on the recorded observations. The verdict is
    decided by black-box observations through public operations only; white-box corroboration can only turn PASS into FAIL. The one
    exception is a JUDGED code review (P10 §3.3): its judge reads the source inspection, because rule violations that tests cannot see
    (forbidden libraries, data kept only in memory, hard-coded answers) are only visible there. Each result carries a failure class
    (P10 Table 3) and the check's weight; resource limits declared on the check or in environment.limits turn PASS into FAIL."""
    out = []
    env_limits = ((manifest.get("environment") or {}).get("limits") if isinstance(manifest.get("environment"), dict) else None) or {}
    for c in manifest.get("checks") or []:
        observations, pub, nonpublic = [], PUBLIC_OPS.get(c.get("channel"), ()), []
        for i, a in enumerate(c.get("actions") or []):
            a = dict(a) if isinstance(a, dict) else {"op": "invalid"}
            if a.get("op") not in pub: nonpublic.append(a.get("op")); continue
            o = act(a); observations.append({"action": a, "observation": o, "t_ms": o.get("t_ms"), "latency_ms": o.get("latency_ms"), "unauthenticated": bool(a.get("unauthenticated"))})
        wb = []
        for a in c.get("corroborate") or []:
            if isinstance(a, dict) and a.get("op") in WHITE_BOX_OPS:
                o = act(dict(a)); wb.append({"action": dict(a), "observation": o, "t_ms": None, "latency_ms": None, "unauthenticated": False})
        cls = None
        if nonpublic: v, why = "UNVERIFIABLE", f"trace has non-public actions {nonpublic} and is not reproducible through the public interface"
        elif (c.get("oracle") or {}).get("type") == "JUDGED":
            v, why = judged_verdict(c["oracle"], judge(c, observations + wb) if judge is not None else None)
        else: v, why = evaluate(c.get("oracle"), observations)
        lim = dict(env_limits, **(c.get("limits") or {})) if isinstance(c.get("limits") or {}, dict) else env_limits
        if v in ("PASS", "FAIL") and lim and observations:
            rv, rcls, rwhy = resource_verdict(lim, observations)
            if rv == "FAIL": v, why, cls = "FAIL", rwhy, rcls
            elif rv == "UNVERIFIABLE" and v == "PASS": v, why = "UNVERIFIABLE", rwhy
        wv = None
        if c.get("corroboration_oracle") is not None and wb:
            wv, wwhy = evaluate(c["corroboration_oracle"], wb)
            if v == "PASS" and wv == "FAIL": v, why = "FAIL", f"white-box inspection contradicts the observed behaviour: {wwhy}"
        cls = cls or failure_class(v, observations)
        out.append({"id": c.get("id"), "criteria": list(c.get("criteria") or []), "mandatory": c.get("mandatory", True), "oracle": (c.get("oracle") or {}).get("type"),
                    "verdict": v, "reason": why, "white_box": {"inspections": len(wb), "verdict": wv}, "source": c.get("source", "QA_AUTHORED"),
                    "weight": c.get("weight", 1), "failure_class": cls,
                    "trace": [{"action": x["action"], "code": x["observation"].get("code"), "status": x["observation"].get("status")} for x in observations]})
    return out


def execution_score(checks):
    """P10 §3.3: weighted sum of passed test points over all executed checks, in [0, 1]. Diagnostic only: the product gate still needs
    EVERY mandatory obligation to pass (P09's all-or-nothing rule is the stricter of the two)."""
    tot = sum(float(c.get("weight", 1)) for c in checks or [])
    return round(sum(float(c.get("weight", 1)) for c in checks or [] if c.get("verdict") == "PASS") / tot, 4) if tot else None


def criteria_partition(obs, manifest):
    """P01 §3.4.3 / App. A.4 Eq. 5-6: the evidence bundle is a disjoint partition of the claims (mandatory criteria covered by the
    manifest) into VERIFIED and GAP. A criterion is VERIFIED only when every obligation that covers it ran in this session and PASSED on
    candidate-bound records; a failure, a missing run or insufficient evidence is a GAP with its reasons. The planner hand-off lists the
    verified criteria as preservation constraints and the gaps as update targets (FR-TG-10)."""
    res = {}
    for kind, items in (("journey", (obs or {}).get("journeys") or []), ("check", (obs or {}).get("checks") or [])):
        for r in items:
            if isinstance(r, dict): res[r.get("id")] = r
    claims = {}
    for kind, items in (("journey", manifest.get("journeys") or []), ("check", manifest.get("checks") or [])):
        for j in items:
            if not isinstance(j, dict) or not j.get("mandatory", True): continue
            for c in j.get("criteria") or []: claims.setdefault(c, []).append(j.get("id"))
    ver, gaps = [], []
    for c, ids in sorted(claims.items()):
        why = [f"{i}: {(res.get(i) or {}).get('verdict', 'MISSING')}" for i in ids if (res.get(i) or {}).get("verdict") != "PASS"]
        (gaps.append({"criterion": c, "reasons": why}) if why else ver.append(c))
    return {"verified": ver, "gaps": gaps, "planner_handoff": {"preservation_constraints": ver, "update_targets": [g["criterion"] for g in gaps]}}
