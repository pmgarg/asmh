#!/usr/bin/env python3
"""ASMH cross-contract validator (draft.3).

Usage:
  python3 tools/validate_contracts.py [--root <package root>] [--json <out.json>] [--md <out.md>]

Checks the authoritative sources (tools/source-data/contracts/*.yaml, 05-contracts/schemas, 05-contracts/openapi.yaml,
tools/source-data/reqs*.yaml, backlog.yaml, research-coverage.yaml, findings.yaml, docs/lld.md, docs/K6.md) against each other:

  CHK-00 schemas      metaschema, $ref resolution, required properties declared, a generated valid instance per schema
  CHK-01 enums        state-machine and catalogue enums equal the schema enums (states, kinds, gates, actions, failure classes)
  CHK-02 coupling     product state space of task x execution_run under the couplings; invariants INV-01..07, INV-12;
                      project bootstrap (pre-specification kinds)
  CHK-03 api          x-asmh-permission, principal/auth match, Idempotency-Key, request bodies, path params, roles, SoD,
                      B2 = K1 shim operations = OpenAPI run endpoints
  CHK-04 conditional  conditional schema rules: positive and negative instances
  CHK-05 proposals    proposal kinds = body schemas = proposal event discriminator; role and task-kind rules
  CHK-06 phases       requirement phase = earliest story phase; story prerequisites; three exit checks per phase
  CHK-07 acceptance   every requirement has AT-<id> with acceptance text and verification method
  CHK-08 mc           mandatory-control coverage; optimisable keys disjoint from mandatory keys
  CHK-09 trace        anchors, components, contracts, LLD section references, schema files, stories, research coverage
  CHK-10 effects      every effect registered once with one owner; external effects only via intent.execute; single sites
  CHK-11 release      release reachability, non-circular gate evidence, intent prerequisites, DEPLOYED needs DEPLOY_FULL
  CHK-12 isolation    ISO-1..ISO-5 over trust-zones.yaml profiles, stores and services
  CHK-13 semantic     semantic-rules.yaml: every rule implemented; schema x-asmh-derived and proposal `semantic` names resolve; trace-edge
                      and middleware-hook enums equal their contracts; required semantic fields present; the auditor's nine
                      counterexamples rejected with positive controls; per-rule reject/accept tests
  CHK-14 authority    every authoritative status (verification, calibration, reproduction, completion, selection) is x-asmh-derived
                      and an agent proposal that sets any derived field is refused (SR-00)
  CHK-15 guards       every `pre` predicate defined in guard-predicates.yaml and implemented by the reference kernel; TOCTOU rule
  CHK-16 phases-cap   capability-availability.yaml: every use before availability has a fallback; stories exist in the stated phase
  CHK-17 lifecycle    executable simulation (tools/asmh_ref): main scenario, negative variants, excursions; 100% transitions,
                      proposal kinds, guard predicates and agent profiles reached through real guards
  CHK-18 properties   seeded property tests and random walks over cross-machine invariants; a coupling mutant must be caught
  CHK-19 structural   structural tests STR-01..STR-10 (draft.4 root-cause fix): trust-boundary classification and single runtime gate,
                      typed and atomic entry points, canonical forms with generated variants, agent-claim register, digest-bound
                      approvals and grow-only sets, generated attack sequences (Hypothesis stateful)

After the checks pass on the real model, every negative test (NT-*) mutates a copy of the model and must be detected by the
named check. Exit status 0 only if all checks pass and every negative test is detected.
"""
import argparse, copy, glob, json, os, re, sys, collections
import yaml
from referencing import Registry, Resource
from jsonschema import Draft202012Validator

# ----------------------------------------------------------------------------------------------------------------- loading
def load_model(root):
    src = os.path.join(root, "tools", "source-data")
    con = os.path.join(src, "contracts")
    M = {"root": root}
    y = lambda p: yaml.safe_load(open(p))
    M["sm"] = y(os.path.join(con, "state-machines.yaml"))
    M["gates"] = y(os.path.join(con, "gates.yaml"))
    M["tz"] = y(os.path.join(con, "trust-zones.yaml"))
    M["pk"] = y(os.path.join(con, "proposal-kinds.yaml"))
    M["k1"] = y(os.path.join(con, "k1-operations.yaml"))
    M["opt"] = y(os.path.join(con, "optimisable-capabilities.yaml"))
    for n in ("semantic-rules", "guard-predicates", "external-operations", "capability-availability", "trace-edge-rules", "middleware-baseline"):
        M[n] = y(os.path.join(con, n + ".yaml"))
    M["openapi"] = y(os.path.join(root, "05-contracts", "openapi.yaml"))
    sroot = os.path.join(root, "05-contracts", "schemas")
    M["schemas"] = {os.path.relpath(f, sroot): json.load(open(f)) for f in glob.glob(os.path.join(sroot, "**", "*.json"), recursive=True)}
    R = []
    for f in sorted(glob.glob(os.path.join(src, "reqs*.yaml"))): R += y(f)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import amendments as _AM; M["amendments_missing"] = _AM.apply(R, src)   # draft.6
    M["reqs"] = R
    M["anchors"] = y(os.path.join(src, "anchors.yaml"))
    M["components"] = y(os.path.join(src, "components.yaml"))
    M["backlog"] = y(os.path.join(src, "backlog.yaml"))
    M["coverage"] = y(os.path.join(src, "research-coverage.yaml"))
    M["fidelity"] = {os.path.basename(f)[:-5]: y(f) for f in sorted(glob.glob(os.path.join(src, "fidelity", "P*.yaml")))}   # draft.6 per-mechanism cards
    fp = os.path.join(src, "findings.yaml")
    M["findings"] = y(fp) if os.path.exists(fp) else {"findings": []}
    M["findings_g"] = y(os.path.join(src, "findings-g.yaml"))
    M["findings_h"] = y(os.path.join(src, "findings-h.yaml"))
    M["findings_j"] = y(os.path.join(src, "findings-j.yaml"))
    M["lld"] = open(os.path.join(src, "docs", "lld.md")).read()
    M["k6"] = open(os.path.join(src, "docs", "K6.md")).read()
    M["security"] = open(os.path.join(src, "docs", "security.md")).read()
    return M

def registry(schemas):
    return Registry().with_resources([(s["$id"], Resource.from_contents(s)) for s in schemas.values() if "$id" in s])

# ------------------------------------------------------------------------------------------------- instance generation
PAT = {"^(sha256|sha384|sha512)[-:].+": "sha256-abc", "^ASM-[0-9]+$": "ASM-1", "^CAP-[0-9]+$": "CAP-1", "^CLM-[0-9]+$": "CLM-1",
       "^C[0-2][0-9]$": "C09", "^IF-[A-Z0-9_-]+$": "IF-LOGIN", "^RB-[A-Z0-9_-]+$": "RB-1", "^RN-[0-9]+$": "RN-1", "^ST-[0-9]+$": "ST-1",
       "^TO-[A-Z0-9_-]+$": "TO-1", "^[0-9]+-[0-9]+$": "1-10", "^[0-9a-f]{40}$": "a" * 40, "^[PTRGAWQIL][0-9]{2}$": "T01",
       "^[a-z]{3}_[0-9A-HJKMNP-TV-Z]{26}$": "tsk_01J00000000000000000000000",
       "^req_[0-9A-HJKMNP-TV-Z]{26}\\.AC[0-9]+$": "req_01J00000000000000000000000.AC1",
       "^sha256:[0-9a-f]{64}$": "sha256:" + "0" * 64, "^t_[0-9a-f]{12}$": "t_0123456789ab", "^unit_[0-9]{3,}$": "unit_001", "^wp_[a-z0-9_]+$": "wp_core", "^[0-9]+\\.[0-9]+$": "1.0"}

class Gen:
    def __init__(self, reg): self.reg = reg
    def gen(self, sch, res, d=0):
        if d > 40: return None
        if "$ref" in sch:
            r = res.lookup(sch["$ref"]); base = self.gen(r.contents, r.resolver, d + 1)
            rest = {k: v for k, v in sch.items() if k != "$ref"}
            if rest and isinstance(base, dict):
                ex = self.gen(rest, res, d + 1)
                if isinstance(ex, dict): base.update(ex)
            return base
        if "const" in sch: return copy.deepcopy(sch["const"])
        if "enum" in sch: return copy.deepcopy(sch["enum"][0])
        sch = dict(sch)
        for sub in sch.get("allOf", []):
            if "if" in sub: continue
            if "properties" in sub: sch["properties"] = {**sch.get("properties", {}), **sub["properties"]}
            if "required" in sub: sch["required"] = list(sch.get("required", [])) + sub["required"]
            if "$ref" in sub and "type" not in sch:
                r = res.lookup(sub["$ref"]); return self.gen(r.contents, r.resolver, d + 1)
        t = sch.get("type")
        if isinstance(t, list): t = t[0]
        if t is None and "properties" in sch: t = "object"
        if t == "object":
            o = {k: self.gen(sch.get("properties", {}).get(k, {}), res, d + 1) for k in sch.get("required", [])}
            if len(o) < sch.get("minProperties", 0): o["key"] = "x"
            return o
        if t == "array":
            return [self.gen(sch.get("items", {}), res, d + 1) for _ in range(sch.get("minItems", 0))]
        if t == "string":
            if "pattern" in sch: return PAT.get(sch["pattern"], "x")
            f = sch.get("format")
            if f == "date-time": return "2026-12-08T00:00:00.000Z"
            if f == "uri": return "https://example.invalid/x"
            return "x" * max(1, sch.get("minLength", 1))
        if t == "integer":
            if "exclusiveMinimum" in sch: return int(sch["exclusiveMinimum"]) + 1
            return max(sch.get("minimum", 1), 0)
        if t == "number":
            if "exclusiveMinimum" in sch: return sch["exclusiveMinimum"] + 1
            return sch.get("minimum", 0)
        if t == "boolean": return False
        return {}
    def instance(self, s): return self.gen(s, self.reg.resolver(base_uri=s.get("$id", "")))

DEL = "__DEL__"
def merge(a, b):
    a = copy.deepcopy(a)
    for k, v in b.items():
        if v == DEL: a.pop(k, None)
        elif isinstance(v, dict) and isinstance(a.get(k), dict): a[k] = merge(a[k], v)
        else: a[k] = copy.deepcopy(v)
    return a

ID = "tsk_01J00000000000000000000000"; DG = "sha256:" + "0" * 64; TS = "2026-12-08T00:00:00.000Z"
REF = {"artifact_id": "art_01J00000000000000000000000", "digest": DG}
# Overrides that turn the generated minimal instance into a valid example where a conditional rule needs more than the minimum.
FIXUPS = {
    "artifacts/harness-optimization-candidate.schema.json": {"decision": "ABSTAIN", "abstain_route": "HUMAN", "promotion": "REJECT"},
    "artifacts/impact-analysis-report.schema.json": {"completeness": "APPROXIMATE", "verification_scope": "FULL_SUITE"},
    "artifacts/repro-validation-report.schema.json": {"report_type": "RUNTIME_VALIDATION", "runtime_checks": [{"check": "INSTALL", "outcome": "PASS", "log_digest": DG}]},
    "artifacts/rubric-score.schema.json": {"verdict": "FAIL"},
    "artifacts/judge-calibration-report.schema.json": {"status": "INVALID_RUN", "invalid_reasons": ["calibration set below the required size"], "submitted": {}},
    "artifacts/scientific-replay-record.schema.json": {"verdict": "NOT_REPRODUCED"},
    "entities/approval.schema.json": {"record_type": "APPROVAL", "state": "REQUESTED"},
    "entities/constraint.schema.json": {"check_kind": "MANUAL"},
    "entities/task.schema.json": {"kind": "DISCOVERY", "role": "planner", "authorization_basis": {"kind": "PROJECT_REQUEST", "request_ref": REF}},
    "entities/verification-evidence.schema.json": {"scope": "CONSTRAINTS"},
    "events/event.schema.json": {"transition_id": "T01"},
    "events/proposal.schema.json": {"kind": "memory.propose", "body": {"entry_kind": "LESSON", "text": "x", "origin_run": ID, "data_class": "SPEC"}},
    "policy/decision-input.schema.json": {"subject": {"kind": "human"}},
    "proposals/requirement-draft.schema.json": {"source_refs": [{"source_id": "s1", "kind": "SECTION", "value": "1"}]},
    "proposals/rubric-score-submit.schema.json": {"score": {"verdict": "FAIL"}},
    "runtime/heartbeat-ack.schema.json": {"expires_at": TS},
    "runtime/proposal-ack.schema.json": {"committed": {"entity": "Task", "id": ID, "version": 1}},
    "runtime/run-result.schema.json": {"commit": "a" * 40},
}

def walk(o, fn, path=""):
    fn(o, path)
    if isinstance(o, dict):
        for k, v in o.items(): walk(v, fn, path + "/" + k)
    elif isinstance(o, list):
        for i, v in enumerate(o): walk(v, fn, path + f"/{i}")

def examples(M):
    reg = registry(M["schemas"]); G = Gen(reg); ex = {}
    for k, s in M["schemas"].items():
        inst = G.instance(s)
        if k in FIXUPS:
            fx = FIXUPS[k]
            inst = merge(inst, fx) if isinstance(inst, dict) else inst
        ex[k] = inst
    # draft.3: enum-first choices that a conditional forbids in a minimal instance
    for k, path in (("artifacts/rubric-score.schema.json", ("items",)), ("proposals/rubric-score-submit.schema.json", ("score", "items"))):
        o = ex.get(k)
        for p in path: o = o.get(p) if isinstance(o, dict) else None
        for it in o or []:
            if isinstance(it, dict) and "verdict" in it: it["verdict"] = "FAIL"
    if "proposals/trace-link-discover.schema.json" in ex: ex["proposals/trace-link-discover.schema.json"]["link"]["origin"] = "INDEPENDENT_DISCOVERY"
    return ex, reg

# ------------------------------------------------------------------------------------------------------------- checks
def chk00(M):
    E = []; reg = registry(M["schemas"])
    for k, s in sorted(M["schemas"].items()):
        try: Draft202012Validator.check_schema(s)
        except Exception as e: E.append(f"{k}: metaschema: {str(e)[:120]}"); continue
        def f(o, p):
            if isinstance(o, dict) and o.get("additionalProperties") is False and "properties" in o:
                miss = [r for r in o.get("required", []) if r not in o["properties"]]
                if miss: E.append(f"{k}{p}: required but not declared with additionalProperties false: {miss}")
            if isinstance(o, dict) and "$ref" in o:
                try: reg.resolver(base_uri=s.get("$id", "")).lookup(o["$ref"])
                except Exception: E.append(f"{k}{p}: unresolvable $ref {o['$ref']}")
        walk(s, f)
    ex, reg = examples(M)
    for k, s in sorted(M["schemas"].items()):
        errs = list(Draft202012Validator(s, registry=reg).iter_errors(ex[k]))
        if errs: E.append(f"{k}: generated example invalid: {errs[0].message[:120]}")
    return E

def enum_sets(schemas):
    out = []
    def f(o, p):
        if isinstance(o, dict) and isinstance(o.get("enum"), list): out.append((p, tuple(o["enum"])))
    for k, s in schemas.items(): walk(s, lambda o, p: f(o, k + p))
    return out

def chk01(M):
    E = []; sm = M["sm"]; S = M["schemas"]; ens = enum_sets(S)
    allsets = [set(e) for _, e in ens]
    for mach in ["task", "execution_run", "gate", "requirement", "side_effect_intent", "release", "project"]:
        st = set(sm[mach]["states"])
        if st not in allsets: E.append(f"machine {mach}: no schema enum equals its states {sorted(st)}")
    for mach in ["approval", "waiver"]:
        st = set(sm[mach]["states"])
        if st not in allsets: E.append(f"machine {mach}: no schema enum equals its states")
    com = S["common.schema.json"]["$defs"]
    kinds = set().union(*[set(v) for v in sm["task"]["kinds"].values()])
    if kinds != set(com["taskKind"]["enum"]): E.append(f"task kinds {sorted(kinds)} != common taskKind")
    if set(sm["project"]["states"]) != set(com["projectState"]["enum"]): E.append("project states != common projectState")
    for k, v in M["pk"]["kinds"].items():
        bad = set(v["task_kinds"]) - kinds
        if bad: E.append(f"proposal kind {k}: unknown task kinds {bad}")
    gids = [g["id"] for g in M["gates"]["gates"]]
    ve = S["entities/verification-evidence.schema.json"]["properties"]["subject"]["properties"]["gate_item"]["properties"]["gate"]["enum"]
    if set(gids) != set(ve) or len(gids) != 10: E.append(f"gate ids {gids} != evidence gate enum {ve}")
    ak = set(sm["approval"].get("kinds", []))
    dk = set(S["policy/decision.schema.json"]["properties"]["ask"]["properties"]["approval_kind"]["enum"])
    if ak != dk: E.append(f"approval kinds {sorted(ak)} != decision ask.approval_kind {sorted(dk)}")
    acts = set(S["policy/decision-input.schema.json"]["properties"]["action"]["properties"]["type"]["enum"])
    k6acts = set(re.findall(r"^\| `([a-z]+\.[a-z_]+|deploy)` \|", M["k6"], re.M))
    if acts != k6acts: E.append(f"K6 action table {sorted(k6acts ^ acts)} differs from decision-input action enum")
    fc = set(com["failureClass"]["enum"])
    sec = M["lld"][M["lld"].index("### C03.5"):M["lld"].index("### C03.6")]
    rows = set(re.findall(r"^\| ([A-Z_]+)(?: \(| \|)", sec, re.M)) - {"Recovery"}
    if rows != fc: E.append(f"LLD C03.5 recovery rows differ from failureClass enum: {sorted(rows ^ fc)}")
    return E

LIVE = {"REQUESTED", "NEGOTIATING", "STARTING", "RUNNING", "RESUMING", "CANCELLING"}
def product(M):
    sm = M["sm"]; T = sm["task"]["transitions"]; R = sm["execution_run"]["transitions"]
    rterm = set(sm["execution_run"]["terminal"]); Rid = {r["id"]: r for r in R}; Tid = {t["id"]: t for t in T}
    def sfguard(t):
        m = re.search(r"suspended_from is (RUNNING|VERIFYING)", t.get("guard", ""))
        return m.group(1) if m else None
    def t_en(t, ts, sf):
        g = sfguard(t)
        return ts in t["from"] and (g is None or g == sf)
    def r_en(r, rs): return rs in r["from"]
    def after(task_t, run_to, ts_to, sf, ts_from):
        run = run_to
        effs = (task_t["effects"] if task_t else [])
        if task_t and "run.create_or_resume" in effs and (run is None or run in rterm): run = "REQUESTED"
        nsf = (ts_from if ts_to == "SUSPENDED" and ts_from != "SUSPENDED" else (sf if ts_to == "SUSPENDED" else None))
        return (ts_to, run, nsf)
    def succ(state):
        ts, rs, sf = state; out = []
        for t in T:
            if not t_en(t, ts, sf): continue
            partners = [Rid[c] for c in t.get("couples", []) if c in Rid and rs is not None and r_en(Rid[c], rs) and t["id"] in Rid[c].get("couples", [])]
            if partners:
                for r in partners:
                    nr = r["to"]
                    if "run.create_restart" in r["effects"] or (r["id"] == "R08"): nr = "REQUESTED"
                    out.append((f"{t['id']}+{r['id']}", after(t, nr, t["to"], sf, ts)))
            elif rs is None or rs not in LIVE:
                out.append((t["id"], after(t, rs, t["to"], sf, ts)))
        if rs is not None:
            for r in R:
                if not r_en(r, rs): continue
                tparts = [Tid[c] for c in r.get("couples", []) if c in Tid and t_en(Tid[c], ts, sf) and r["id"] in Tid[c].get("couples", [])]
                mode = r.get("alone", "always" if r.get("alone_ok") else ("never" if r.get("couples") else "always"))
                if "alone_partners" in r: tparts = [t for t in tparts if t["id"] in r["alone_partners"]]
                if mode == "always" or (mode == "if_no_partner" and not tparts):
                    nr = "REQUESTED" if "run.create_restart" in r["effects"] else r["to"]
                    out.append((r["id"], (ts, nr, sf)))
        return out
    init = (sm["task"]["initial"], None, None)
    seen = {init: None}; q = collections.deque([init]); G = {}
    while q:
        s = q.popleft(); G[s] = succ(s)
        for lab, n in G[s]:
            if n not in seen: seen[n] = (s, lab); q.append(n)
    return G, seen

def inv_violations(s):
    ts, rs, sf = s; v = []
    if ts == "LEASED" and rs not in {"REQUESTED", "NEGOTIATING", "STARTING", "RESUMING", "CANCELLING"}: v.append("INV-01")
    if ts == "RUNNING" and rs not in {"RUNNING", "CANCELLING"}: v.append("INV-02")
    if ts == "VERIFYING" and rs != "COMPLETED": v.append("INV-03")
    if ts == "SUSPENDED" and not ((rs == "SUSPENDED" and sf == "RUNNING") or (rs == "COMPLETED" and sf == "VERIFYING")): v.append("INV-04")
    if ts in {"PENDING", "BLOCKED", "READY", "SUCCEEDED", "FAILED_RETRYABLE"} and rs in LIVE: v.append("INV-05")
    if ts == "FAILED_TERMINAL" and rs in LIVE - {"CANCELLING"}: v.append("INV-05")
    if ts in {"CANCELLED", "INVALIDATED"} and rs in LIVE - {"CANCELLING"}: v.append("INV-06")
    return v

def chk02(M):
    E = []; sm = M["sm"]
    # symmetric couplings
    T = {t["id"]: t for t in sm["task"]["transitions"]}; R = {r["id"]: r for r in sm["execution_run"]["transitions"]}
    for a, b in [(T, R), (R, T)]:
        for x in a.values():
            for c in x.get("couples", []):
                if c in b and x["id"] not in b[c].get("couples", []): E.append(f"coupling {x['id']}->{c} not mirrored")
    # INV-07: no transition leaves EXPIRED, FAILED or SUPERSEDED
    for r in R.values():
        if set(r["from"]) & {"EXPIRED", "FAILED", "SUPERSEDED"}: E.append(f"INV-07: {r['id']} leaves a dead run state")
    G, seen = product(M)
    for s in G:
        for v in inv_violations(s):
            path = []; c = s
            while seen[c]: path.append(seen[c][1]); c = seen[c][0]
            E.append(f"{v} violated in reachable state task={s[0]} run={s[1]} via {' > '.join(reversed(path))}")
    term = set(sm["task"]["terminal"])
    rev = collections.defaultdict(set)
    for s, outs in G.items():
        for _, n in outs: rev[n].add(s)
    def can_reach(pred):
        goal = {s for s in G if pred(s)}; acc = set(goal); q = collections.deque(goal)
        while q:
            n = q.popleft()
            for p in rev[n]:
                if p not in acc: acc.add(p); q.append(p)
        return acc
    rc = can_reach(lambda s: s[0] == "CANCELLED"); ri = can_reach(lambda s: s[0] == "INVALIDATED")
    for s in G:
        if s[0] in term: continue
        if s not in rc and s[0] != "SUCCEEDED": E.append(f"INV-12: CANCELLED unreachable from task={s[0]} run={s[1]}")
        if s not in ri: E.append(f"INV-12: INVALIDATED unreachable from task={s[0]} run={s[1]}")
        if not G[s]: E.append(f"deadlock at task={s[0]} run={s[1]}")
    # INV-12 (second part): a run that has not started is cancelled in one step, without starting the runtime
    for s in G:
        if s[1] in ("REQUESTED", "NEGOTIATING") and s[0] not in term:
            if not any(n[0] == "CANCELLED" for _, n in G[s]):
                E.append(f"INV-12: task={s[0]} with run {s[1]} has no direct cancel (the runtime would have to start first)")
    if not any(s[0] == "SUCCEEDED" for s in G): E.append("SUCCEEDED unreachable")
    # bootstrap: the first project states must allow pre-specification kinds that can produce the P01/P02 outputs
    pre = set(sm["task"]["kinds"]["pre_specification"]); allowed = sm["project"]["allowed_task_kinds"]
    for st, need in [("INTAKE", "DISCOVERY"), ("DISCOVERY", "ELICITATION"), ("REQUIREMENTS", "ELICITATION")]:
        if need not in allowed.get(st, []): E.append(f"bootstrap: project state {st} does not allow {need} tasks")
        if not set(allowed.get(st, [])) & pre: E.append(f"bootstrap: project state {st} allows no pre-specification kind")
    for kind, need in [("discovery_report.submit", "DISCOVERY"), ("elicitation_report.submit", "ELICITATION"), ("requirement.draft", "ELICITATION")]:
        if need not in M["pk"]["kinds"].get(kind, {}).get("task_kinds", []): E.append(f"bootstrap: {kind} not allowed for {need} tasks")
    ex, reg = examples(M)
    task = merge(ex["entities/task.schema.json"], {"kind": "DISCOVERY", "role": "planner", "authorization_basis": {"kind": "PROJECT_REQUEST", "request_ref": REF}})
    if list(Draft202012Validator(M["schemas"]["entities/task.schema.json"], registry=reg).iter_errors(task)):
        E.append("bootstrap: a DISCOVERY task authorised by the project request is rejected by the task schema")
    return E

HTTP = ("get", "post", "put", "patch", "delete")
def chk03(M):
    E = []; oa = M["openapi"]; roles = set(oa.get("x-asmh-roles", [])); comps = oa["components"]
    run_paths = set()
    for p, ops in oa["paths"].items():
        params_in_path = set(re.findall(r"{(\w+)}", p))
        for m, o in ops.items():
            if m not in HTTP: continue
            op = f"{m.upper()} {p}"; perm = o.get("x-asmh-permission")
            if not perm: E.append(f"{op}: no x-asmh-permission"); continue
            sec = list((o.get("security") or [{}])[0].keys())
            want = "runAuth" if perm["principal"] == "run" else "humanAuth"
            if sec != [want]: E.append(f"{op}: principal {perm['principal']} but security {sec}")
            if perm["principal"] == "run":
                if not p.startswith("/v1/runs/"): E.append(f"{op}: run principal outside /v1/runs")
                if perm.get("scope") != "run_self" or not perm.get("fencing"): E.append(f"{op}: run endpoint without run_self scope and fencing")
                run_paths.add(p.rsplit("/", 1)[-1])
            elif p.startswith("/v1/runs/"): E.append(f"{op}: human principal on a run endpoint")
            pnames = set()
            for prm in o.get("parameters", []):
                if "$ref" in prm: pnames.add(comps["parameters"][prm["$ref"].split("/")[-1]]["name"])
                else: pnames.add(prm["name"])
            if params_in_path - pnames: E.append(f"{op}: path parameters not declared: {params_in_path - pnames}")
            if perm.get("mutating"):
                if "Idempotency-Key" not in pnames: E.append(f"{op}: mutating without Idempotency-Key")
                rb = (o.get("requestBody") or {}).get("content", {}).get("application/json", {}).get("schema", {})
                ref = rb.get("$ref", "")
                if not ref: E.append(f"{op}: mutating without a request body schema")
                elif ref.startswith("schemas/entities/"): E.append(f"{op}: entity schema used as request body ({ref})")
                else:
                    sch = M["schemas"].get(ref.replace("schemas/", "", 1))
                    if sch is None: E.append(f"{op}: request schema {ref} missing")
                    elif perm["principal"] == "human":
                        srv = {"id", "version", "created_at", "created_by", "digest", "state"} & set(sch.get("required", []))
                        if srv: E.append(f"{op}: request body requires server-set fields {srv}")
            if perm["principal"] == "human":
                rr = set(perm.get("roles", []))
                if rr - roles: E.append(f"{op}: unknown roles {rr - roles}")
                if not rr and not perm.get("role_from_record"): E.append(f"{op}: no roles and no role_from_record")
            if re.search(r":grant$|:deploy$", p) and not perm.get("separation_of_duties"): E.append(f"{op}: decision endpoint without separation_of_duties")
    b2 = set(M["tz"]["boundaries"]["B2"]["run_endpoints"])
    k1 = {o["endpoint"] for o in M["k1"]["operations"] if o["direction"] == "shim_to_cp"}
    if not (b2 == k1 == run_paths): E.append(f"B2 {sorted(b2)} / K1 shim ops {sorted(k1)} / OpenAPI run endpoints {sorted(run_paths)} differ")
    for o in M["k1"]["operations"]:
        for side in ("request", "response"):
            if o[side] and (o[side] + ".schema.json") not in M["schemas"]: E.append(f"K1 {o['op']}: {side} schema {o[side]} missing")
        if o["direction"] == "shim_to_cp":
            req = M["schemas"].get(o["request"] + ".schema.json", {})
            shim = {"run_id", "lease_id", "fencing_token", "idempotency_key"}
            if o["request"] == "events/proposal":
                missing = shim - set(req.get("required", []))
                if missing - {"lease_id"}: E.append(f"K1 {o['op']}: request lacks shim header {missing}")
            elif shim - set(req.get("required", [])): E.append(f"K1 {o['op']}: request lacks shim header {shim - set(req.get('required', []))}")
    return E

def cases(ex):
    """(id, schema, instance, expect_valid). Negative ids N.. reproduce the audit's schema defects and the draft.2 rules."""
    e = lambda k: copy.deepcopy(ex[k])
    D = "policy/decision.schema.json"; DI = "policy/decision-input.schema.json"
    P = [("P-decision-allow", D, e(D), True),
         ("P-decision-ask", D, merge(e(D), {"decision": "ASK", "ask": {"approval_kind": "ASK", "required_role": "owner", "expires_in_s": 60}}), True),
         ("P-task-discovery", "entities/task.schema.json", e("entities/task.schema.json"), True),
         ("P-cancel-result", "runtime/cancel-result.schema.json", e("runtime/cancel-result.schema.json"), True),
         ("P-run-result-completed", "runtime/run-result.schema.json", e("runtime/run-result.schema.json"), True),
         ("P-impact-complete", "artifacts/impact-analysis-report.schema.json", merge(e("artifacts/impact-analysis-report.schema.json"), {"completeness": "COMPLETE", "verification_scope": "SELECTED", "index_fresh": True}), True)]
    N = [("N01-allow-with-ask", D, merge(e(D), {"ask": {"approval_kind": "ASK", "required_role": "owner", "expires_in_s": 60}})),
         ("N02-modify-without-action", D, merge(e(D), {"decision": "MODIFY"})),
         ("N03-ask-with-defer", D, merge(e(D), {"decision": "ASK", "ask": {"approval_kind": "ASK", "required_role": "owner", "expires_in_s": 60}, "defer": {"until_condition": "x", "recheck_after_s": 5}})),
         ("N04-decision-without-params-digest", D, merge(e(D), {"params_digest": DEL})),
         ("N05-agent-subject-without-fencing", DI, merge(e(DI), {"subject": {"kind": "agent_role", "run_id": ID, "task_id": ID, "task_kind": "IMPLEMENTATION"}})),
         ("N06-cancel-result-forced-string", "runtime/cancel-result.schema.json", merge(e("runtime/cancel-result.schema.json"), {"terminated": "forced"})),
         ("N07-run-result-failed-without-failure", "runtime/run-result.schema.json", merge(e("runtime/run-result.schema.json"), {"status": "FAILED", "failure": DEL})),
         ("N08-run-result-completed-without-commit", "runtime/run-result.schema.json", merge(e("runtime/run-result.schema.json"), {"commit": DEL})),
         ("N09-heartbeat-without-lease", "runtime/heartbeat.schema.json", merge(e("runtime/heartbeat.schema.json"), {"lease_id": DEL})),
         ("N10-heartbeat-ack-ok-without-expiry", "runtime/heartbeat-ack.schema.json", merge(e("runtime/heartbeat-ack.schema.json"), {"expires_at": DEL})),
         ("N11-claim-supported-without-checker", "artifacts/claim-ledger.schema.json", merge(e("artifacts/claim-ledger.schema.json"), {"claims": [{"id": "CLM-1", "statement": "s", "materiality": "DECISIVE", "supporting": [], "contradicting": [], "applicability": {"match": "MATCH"}, "status": "SUPPORTED"}]})),
         ("N12-approximate-impact-selected-scope", "artifacts/impact-analysis-report.schema.json", merge(e("artifacts/impact-analysis-report.schema.json"), {"verification_scope": "SELECTED"})),
         ("N13-trace-link-validated-by-agent", "artifacts/trace-link.schema.json", merge(e("artifacts/trace-link.schema.json"), {"validation": {"status": "VALIDATED", "by": {"kind": "agent_role", "id": "builder"}}})),
         ("N14-optimiser-proceeds-on-model-capability", "artifacts/harness-optimization-candidate.schema.json", merge(e("artifacts/harness-optimization-candidate.schema.json"), {"root_cause": "MODEL_CAPABILITY", "decision": "PROCEED"})),
         ("N15-unknown-diagnosis-repairs", "artifacts/diagnosis.schema.json", merge(e("artifacts/diagnosis.schema.json"), {"recovery_class": "UNKNOWN", "recovery_action": "REPAIR"})),
         ("N16-pre-spec-task-rw-workspace", "runtime/start-request.schema.json", merge(e("runtime/start-request.schema.json"), {"task_kind": "DISCOVERY", "workspace": {"mode": "rw"}})),
         ("N17-rubric-score-without-evidence", "artifacts/rubric-score.schema.json", merge(e("artifacts/rubric-score.schema.json"), {"items": [{"item": "RB-1", "score": 7, "verdict": "PASS", "evidence": [], "rationale": "r"}]})),
         ("N18-complete-coverage-with-gaps", "artifacts/design-coverage-report.schema.json", merge(e("artifacts/design-coverage-report.schema.json"), {"verdict": "COMPLETE", "criteria_without_interface": ["req_01J00000000000000000000000.AC1"]})),
         ("N19-reproduced-without-expert", "artifacts/scientific-replay-record.schema.json", merge(e("artifacts/scientific-replay-record.schema.json"), {"verdict": "REPRODUCED", "expert_review": DEL})),
         ("N20-implementation-on-project-request", "entities/task.schema.json", merge(e("entities/task.schema.json"), {"kind": "IMPLEMENTATION", "role": "builder", "acceptance_criteria_refs": ["req_01J00000000000000000000000.AC1"], "requirement_refs": [{"id": ID, "version": 1}]})),
         ("N21-approval-with-waiver-state", "entities/approval.schema.json", merge(e("entities/approval.schema.json"), {"state": "ACTIVE", "approver": {"id": "u1", "kind": "human"}, "decided_at": TS})),
         ("N22-criterion-evidence-without-criterion", "entities/verification-evidence.schema.json", merge(e("entities/verification-evidence.schema.json"), {"scope": "CRITERION", "subject": {"requirement": {"id": ID, "version": 1}}})),
         ("N23-restart-without-restart-of", "entities/execution-run.schema.json", merge(e("entities/execution-run.schema.json"), {"mode": "RESTART", "restart_of": DEL})),
         ("N24-trace-complete-with-blocking", "artifacts/trace-validation-report.schema.json", merge(e("artifacts/trace-validation-report.schema.json"), {"verdict": "COMPLETE", "blocking_findings": 1})),
         ("N25-proposal-body-of-other-kind", "events/proposal.schema.json", merge(e("events/proposal.schema.json"), {"kind": "merge.request"})),
         ("N26-research-outcome-without-reason", "artifacts/research-plan.schema.json", merge(e("artifacts/research-plan.schema.json"), {"outcome": "SUFFICIENT", "stopping_reason": DEL})),
         ("N27-requirement-draft-unsourced", "proposals/requirement-draft.schema.json", merge(e("proposals/requirement-draft.schema.json"), {"source_refs": [], "assumption_ids": []})),
         ("N29-usage-without-cache-split", "artifacts/usage-record.schema.json", merge(e("artifacts/usage-record.schema.json"), {"tokens": {"input_cache_read": DEL}})),
         ("N30-eval-scoring-without-cumulative", "artifacts/eval-manifest.schema.json", merge(e("artifacts/eval-manifest.schema.json"), {"scoring": {"cumulative_regression": DEL}})),
         ("N28-promotion-with-failed-security-suite", "artifacts/harness-optimization-candidate.schema.json", merge(e("artifacts/harness-optimization-candidate.schema.json"), {"decision": "PROCEED", "root_cause": "HARNESS_DEFECT", "change": {}, "predicted_fixes": [], "predicted_regressions": [], "promotion": "PROMOTE", "approval_id": ID, "model_specific": False, "min_meaningful_improvement": 0.03, "results": {"security_regression_suite": "FAIL"}}))]
    return P, N

def chk04(M):
    E = []; ex, reg = examples(M); P, N = cases(ex)
    for cid, sk, inst, _ in P:
        errs = list(Draft202012Validator(M["schemas"][sk], registry=reg).iter_errors(inst))
        if errs: E.append(f"{cid}: valid instance rejected: {errs[0].message[:100]}")
    for cid, sk, inst in N:
        if sk not in M["schemas"]: E.append(f"{cid}: schema {sk} missing"); continue
        if not list(Draft202012Validator(M["schemas"][sk], registry=reg).iter_errors(inst)):
            E.append(f"{cid}: invalid instance accepted by {sk}")
    return E

def kind_file(k): return "proposals/" + k.replace(".", "-").replace("_", "-") + ".schema.json"
def chk05(M):
    E = []; pk = M["pk"]["kinds"]; S = M["schemas"]
    files = {k for k in S if k.startswith("proposals/")}
    want = {kind_file(k) for k in pk}
    if files != want: E.append(f"proposal body schemas {sorted(files ^ want)} differ from proposal-kinds.yaml")
    ev = S["events/proposal.schema.json"]; kinds_enum = set(ev["properties"]["kind"]["enum"])
    if kinds_enum != set(pk): E.append(f"proposal event kind enum differs: {sorted(kinds_enum ^ set(pk))}")
    disc = {a["if"]["properties"]["kind"]["const"]: a["then"]["properties"]["body"]["$ref"] for a in ev.get("allOf", []) if "if" in a}
    for k in pk:
        if k not in disc: E.append(f"proposal kind {k} has no body discriminator")
        elif not disc[k].endswith(kind_file(k).split("/")[1]): E.append(f"proposal kind {k} discriminates to {disc[k]}")
    pre = set(M["sm"]["task"]["kinds"]["pre_specification"])
    for k in ("merge.request", "dependency.add"):
        if set(pk[k]["task_kinds"]) & pre: E.append(f"{k} allowed for pre-specification kinds")
    roles = {"planner", "builder", "research", "verifier"}
    for k, v in pk.items():
        if set(v["roles"]) - roles: E.append(f"{k}: unknown roles")
    if pk["rubric_score.submit"]["roles"] != ["verifier"]: E.append("rubric_score.submit must be verifier-only")
    return E

def chk06(M):
    E = []; ph_of = {}
    stories = {}
    for ph in M["backlog"]["phases"]:
        n = ph["phase"]
        for key in ("mandatory_acceptance", "optimisation_target", "functional_acceptance"):
            if not ph.get(key): E.append(f"phase {n}: missing {key}")
        for e in ph["epics"]:
            for s in e["stories"]:
                stories[s["id"]] = (n, s)
                for r in s["reqs"]: ph_of[r] = min(ph_of.get(r, 99), n)
    for r in M["reqs"]:
        if r["id"] not in ph_of: E.append(f"{r['id']}: no story"); continue
        if ph_of[r["id"]] != r["ph"]: E.append(f"{r['id']}: phase {r['ph']} but earliest story in phase {ph_of[r['id']]}")
    rph = {r["id"]: r["ph"] for r in M["reqs"]}
    for sid, (n, s) in stories.items():
        for pre in s.get("prereqs", []):
            if pre in stories and stories[pre][0] > n: E.append(f"{sid}: prerequisite story {pre} is in a later phase")
            elif pre in rph and rph[pre] > n: E.append(f"{sid}: prerequisite requirement {pre} delivered in phase {rph[pre]}")
            elif pre not in stories and pre not in rph: E.append(f"{sid}: unknown prerequisite {pre}")
    return E

def chk07(M):
    E = []
    for r in M["reqs"]:
        if not r.get("ac") or len(str(r["ac"])) < 15: E.append(f"AT-{r['id']}: no usable acceptance criterion")
        if r.get("vm") not in ("T", "I", "A", "D"): E.append(f"AT-{r['id']}: no verification method")
    return E

def chk08(M):
    E = []
    opt = {k for v in M["opt"]["optimisable"].values() for k in v}; mc = set(M["opt"]["mandatory_config_keys"])
    if opt & mc: E.append(f"optimisable and mandatory keys overlap: {sorted(opt & mc)}")
    mcr = [r for r in M["reqs"] if r.get("mc")]
    for r in mcr:
        if r.get("vm") != "T": E.append(f"{r['id']}: mandatory-control requirement not verified by test")
    anchors_mc = {a["id"] for a in M["anchors"] if a.get("mc") or a["id"].startswith("A-GOV-1")}
    covered = {a for r in mcr for a in r["tr"]}
    for a in anchors_mc - covered: E.append(f"mandatory anchor {a} has no MC requirement")
    return E

def lld_sections(lld):
    secs = set(re.findall(r"^### (C\d\d\.\d+)\b", lld, re.M)) | set(re.findall(r"^### (LLD-0\.\d)\b", lld, re.M))
    comps = set(re.findall(r"^## LLD-(C\d\d)\b", lld, re.M))
    return secs, comps

COVERAGE_STATUSES = ("SPECIFIED", "CONTRACT_TESTED", "IMPLEMENTED", "RUNTIME_VERIFIED", "DEFERRED", "CITED_ONLY")

def _ref_src(M, name):
    return open(os.path.join(M["root"], "tools", "asmh_ref", name + ".py")).read()

def _test_exists(M, t):
    """Resolve a coverage `tests` entry to an executable check that CHK-13, CHK-17 or CHK-18 runs (draft.3)."""
    if re.fullmatch(r"SR-\d\d", t):
        fn = "sr" + t[3:]; srcs = _ref_src(M, "semantic_tests") + _ref_src(M, "counterexamples") + _ref_src(M, "properties")
        return any(r["id"] == t for r in M["semantic-rules"]["rules"]) and (f'"{t}"' in srcs or f"S.{fn}_" in srcs or f"{fn}_" in srcs)
    if re.fullmatch(r"CE-\d+", t): return f'"{t}"' in _ref_src(M, "counterexamples")
    if t.startswith("variant:"): return re.search(rf"^VARIANTS = \[.*\b{t[8:]}\b", _ref_src(M, "negatives"), re.M) is not None
    if t.startswith("excursion:"): return re.search(rf"^EXCURSIONS = \[.*\b{t[10:]}\b", _ref_src(M, "lifecycle"), re.M) is not None
    if t.startswith("property:"): return f"def prop_{t[9:]}(" in _ref_src(M, "properties")
    if t.startswith("scenario:"): return re.search(rf"^    def {t[9:]}\(self", _ref_src(M, "scenario"), re.M) is not None
    if re.fullmatch(r"CX-\d+[a-z]?", t): return f'rec("{t}"' in _ref_src(M, "reviewer_counterexamples")
    if re.fullmatch(r"RX2-A\d+[a-z]?", t): return f'rec("{t}"' in _ref_src(M, "reviewer2_counterexamples")
    if re.fullmatch(r"RX3-\d+[a-z]?", t): return f'rec("AT3-{t[4:]}"' in _ref_src(M, "reviewer3_counterexamples")
    if re.fullmatch(r"RX4-\d+[a-z]?", t): return f'rec("B{t[4:]}"' in _ref_src(M, "reviewer4_counterexamples")
    if re.fullmatch(r"RX5-\d+[a-z]?", t): return f'rec("X{t[4:]}"' in _ref_src(M, "reviewer5_counterexamples")
    if re.fullmatch(r"RX6-\d+[a-z]?", t): return f'rec("B{t[4:]}"' in _ref_src(M, "reviewer6_counterexamples")
    if re.fullmatch(r"AU7-H\d\d[a-z0-9]*", t): return f'rec("{t[4:]}"' in _ref_src(M, "audit7_counterexamples")
    if re.fullmatch(r"RV7-H\d\d-[a-z]", t): return f'rec("{t[4:]}"' in _ref_src(M, "rev7_attacks")
    if re.fullmatch(r"RV8-H\d\d-[a-z]", t): return f'rec("{t[4:]}"' in _ref_src(M, "rev8_attacks")
    if re.fullmatch(r"RV9-H\d\d-[a-z][0-9]?", t): src = _ref_src(M, "rev9_attacks"); return f'rec("{t[4:]}"' in src or f'("{t[4:]}", ' in src     # ids may be set in a loop
    if re.fullmatch(r"FA-J\d\d-[a-z][a-z0-9]?", t):
        src = _ref_src(M, "final_audit_cases"); j, cid = t[4:6], t[7:]
        if f'rec("{t[3:]}"' in src: return True
        # ids generated in a loop: the case letter must be in the case list and the loop must record that id form
        base, kern = (cid[:-1], True) if len(cid) == 2 and cid.endswith("k") else (cid, False)
        listed = (f'("{base}", ' in src.split(f"J{j} = [")[1].split("]\n")[0]) if f"J{j} = [" in src else f'cases.append(("{base}", ' in src
        return listed and (f'rec(f"J{j}-{{cid}}k"' in src if kern else f'rec(f"J{j}-{{cid}}"' in src)
    if re.fullmatch(r"RV10-(H\d\d|T\d)-[a-z][0-9]?", t): src = _ref_src(M, "rev10_attacks"); return f'rec("{t[5:]}"' in src or f'("{t[5:]}", ' in src
    if re.fullmatch(r"STR-\d\d(-[a-z])?", t): return f'rec("{t[4:]}"' in _ref_src(M, "structural_tests")
    if t.startswith("NT-"): return f'add("{t}"' in open(os.path.abspath(__file__)).read()
    if re.fullmatch(r"APV-\d\d[a-z]?", t): src = _ref_src(M, "apv_cases"); return f'rec("{t[4:]}"' in src or f'_seeded(root, "{t[4:]}"' in src     # seeded cases record their id through _seeded
    if re.fullmatch(r"K-[A-Za-z0-9-]+", t):       # draft.6 K cases (asmh_ref/k_cases.py); ids built in a loop: rec(f"PREFIX{x}") with ("x", ...) listed
        src = _ref_src(M, "k_cases"); cid = t[2:]
        if f'rec("{cid}"' in src: return True
        return any(cid.startswith(pre) and f'("{cid[len(pre):]}", ' in src for pre in re.findall(r'rec\(f"([A-Za-z0-9-]*)\{', src))
    if re.fullmatch(r"formal:M\d", t): return f'("{t[7:]}", ' in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "formal", "check.py")).read()
    return False

FID_VERDICTS = ("PRESERVED", "IMPROVED", "ADAPTED", "EXTENSION", "WEAKENED", "REMOVED", "NOT_RATED")
FID_ORDER = ["REMOVED", "WEAKENED", "ADAPTED", "EXTENSION", "PRESERVED", "IMPROVED"]
CARD_FIELDS = ("m", "prior", "sec", "algorithm", "motivation", "original", "d4", "d5", "final", "verdict", "deviation", "links")
def _fidelity_cards(M, R, secs, comps):
    """Draft.6 (Prateek 10 Dec 2026): one card per mechanism for each of the 26 papers. Every prior mechanism is covered; WEAKENED and REMOVED
    need an approved change proposal; ADAPTED and EXTENSION state their deviation; every link resolves (requirement, LLD section, contract or
    schema, executable test); the coverage rating equals the worst covering verdict."""
    E = []; cov = M["coverage"]["papers"]; F = M.get("fidelity") or {}
    for pid in cov:
        if pid not in F: E.append(f"{pid}: no fidelity card file fidelity/{pid}.yaml"); continue
        d = F[pid]; n = len(cov[pid]["mechanisms"]); covered = collections.defaultdict(list)
        if d.get("paper") != pid: E.append(f"{pid}: card file names paper {d.get('paper')!r}")
        for k in ("title", "read_scope", "experimental_basis"):
            if not d.get(k): E.append(f"{pid}: card file without {k}")
        for c in d.get("cards") or []:
            tag = f"{pid} card '{str(c.get('m'))[:40]}'"
            for k in CARD_FIELDS:
                if k not in c: E.append(f"{tag}: missing {k}")
            v = c.get("verdict")
            if v not in FID_VERDICTS[:-1]: E.append(f"{tag}: bad verdict {v!r}"); continue
            if v in ("WEAKENED", "REMOVED"):
                cp = c.get("change_proposal") or {}
                if not (cp.get("id") and cp.get("approved_by") and cp.get("decision_ref")): E.append(f"{tag}: {v} without an approved change proposal (id, approved_by, decision_ref)")
            if v in ("ADAPTED", "EXTENSION") and not c.get("deviation"): E.append(f"{tag}: {v} must state its deviation")
            for i in c.get("prior") or []:
                if not (isinstance(i, int) and 0 <= i < n): E.append(f"{tag}: prior index {i!r} is not a mechanism of {pid}")
                else: covered[i].append(v)
            L = c.get("links") or {}
            for q in L.get("srs") or []:
                if q not in R: E.append(f"{tag}: unknown requirement {q}")
            for l in L.get("lld") or []:
                if l not in secs and l not in comps: E.append(f"{tag}: unknown LLD section {l}")
            for k in L.get("contract") or []:
                if str(k).startswith("schema:"):
                    if k[7:] not in M["schemas"]: E.append(f"{tag}: unknown schema {k[7:]}")
                elif not re.fullmatch(r"K[1-6]", str(k)): E.append(f"{tag}: bad contract {k}")
            for t in L.get("test") or []:
                if not _test_exists(M, str(t)): E.append(f"{tag}: test {t} does not exist")
            if not (L.get("srs") and L.get("lld")): E.append(f"{tag}: card without requirement and LLD links")
        for i in range(n):
            if i not in covered: E.append(f"{pid} '{cov[pid]['mechanisms'][i]['m'][:40]}': prior mechanism has no fidelity card")
            else:
                w = min(covered[i], key=FID_ORDER.index)
                if cov[pid]["mechanisms"][i].get("fidelity") != w: E.append(f"{pid} '{cov[pid]['mechanisms'][i]['m'][:40]}': coverage says {cov[pid]['mechanisms'][i].get('fidelity')}, cards say {w}")
        for x in d.get("excluded") or []:
            if not (x.get("reason") or x.get("why")): E.append(f"{pid}: excluded item without reason")
        for a in d.get("spec_amendments") or []:
            if a.get("req") not in R: E.append(f"{pid}: amendment {a.get('id')} names unknown requirement {a.get('req')}")
    for pid in F:
        if pid not in cov: E.append(f"fidelity card file {pid} has no paper in research coverage")
    return E

def chk09(M):
    E = []; A = {a["id"] for a in M["anchors"]}; C = {c["id"] for c in M["components"]}
    secs, comps = lld_sections(M["lld"])
    R = {r["id"]: r for r in M["reqs"]}
    _seen = set()
    for r in M["reqs"]:      # review round 10: FR-SM-14 had been defined twice (reqs7 and reqs8); a dict silently kept the last one
        if r["id"] in _seen: E.append(f"duplicate requirement id {r['id']}")
        _seen.add(r["id"])
    stories = {s["id"] for ph in M["backlog"]["phases"] for e in ph["epics"] for s in e["stories"]}
    for r in M["reqs"]:
        for a in r["tr"]:
            if a not in A: E.append(f"{r['id']}: unknown anchor {a}")
        for c in r["c"]:
            if c not in C: E.append(f"{r['id']}: unknown component {c}")
            if c not in comps: E.append(f"{r['id']}: component {c} has no LLD section")
        for k in r.get("k", []):
            if not re.fullmatch(r"K[1-6]", k): E.append(f"{r['id']}: bad contract {k}")
    for ref in set(re.findall(r"\b(C\d\d\.\d+)\b", M["lld"])):
        if ref not in secs: E.append(f"LLD references missing section {ref}")
    for ph in M["backlog"]["phases"]:
        for e in ph["epics"]:
            for s in e["stories"]:
                for r in s["reqs"]:
                    if r not in R: E.append(f"{s['id']}: unknown requirement {r}")
    story_of = collections.defaultdict(list)
    for ph in M["backlog"]["phases"]:
        for e in ph["epics"]:
            for s in e["stories"]:
                for r in s["reqs"]: story_of[r].append(s["id"])
    cov = M["coverage"]["papers"]
    if len(cov) != 26: E.append(f"research coverage lists {len(cov)} papers, expected 26")
    for pid, p in cov.items():
        if not p.get("contribution"): E.append(f"{pid}: no contribution")
        if "excluded" not in p: E.append(f"{pid}: excluded list missing")
        for x in p.get("excluded", []):
            if not x.get("why"): E.append(f"{pid}: excluded technique without justification")
        spec = 0
        for m in p["mechanisms"]:
            tag = f"{pid} '{m['m'][:40]}'"
            if m["status"] not in COVERAGE_STATUSES: E.append(f"{tag}: bad status")
            if m["status"] == "CONTRACT_TESTED":
                if not m.get("tests"): E.append(f"{tag}: CONTRACT_TESTED without executable tests")
                for t in m.get("tests", []):
                    if not _test_exists(M, t): E.append(f"{tag}: test {t} does not exist in the reference kernel or validator")
            # draft.5 (paper-context fidelity): every mechanism is rated; WEAKENED says what was dropped; a re-read paper has no unrated mechanism
            fid = m.get("fidelity")
            # draft.6: the rating is the worst verdict of the fidelity cards (fidelity/Pnn.yaml) that cover this mechanism; recomputed here
            if fid not in FID_VERDICTS: E.append(f"{tag}: missing or bad fidelity rating {fid!r}")
            if fid == "NOT_RATED" and pid in (M["coverage"].get("fidelity_reviewed") or []): E.append(f"{tag}: paper {pid} is listed as re-read but the mechanism is NOT_RATED")
            if m["status"] == "IMPLEMENTED" and not m.get("code"): E.append(f"{tag}: IMPLEMENTED without a code reference")
            if m["status"] == "RUNTIME_VERIFIED" and not m.get("runtime_evidence"): E.append(f"{tag}: RUNTIME_VERIFIED without runtime evidence")
            if m["status"] == "DEFERRED" and not (m.get("why") and m.get("phase") is not None): E.append(f"{tag}: DEFERRED without reason and phase")
            for q in m["srs"]:
                if q not in R: E.append(f"{tag}: unknown requirement {q}")
            for l in m["lld"]:
                if l not in secs and l not in comps: E.append(f"{tag}: unknown LLD section {l}")
            for k in m["k"]:
                if k.startswith("schema:"):
                    if k[7:] not in M["schemas"]: E.append(f"{tag}: unknown schema {k[7:]}")
                elif not re.fullmatch(r"K[1-6]", k): E.append(f"{tag}: bad contract {k}")
            if m["status"] in ("SPECIFIED", "CONTRACT_TESTED", "IMPLEMENTED", "RUNTIME_VERIFIED"):
                if not (m["srs"] and m["lld"] and m["k"]): E.append(f"{tag}: SPECIFIED without requirement, LLD and contract")
                elif not any(story_of.get(q) for q in m["srs"]): E.append(f"{tag}: SPECIFIED but no story implements its requirements")
                else: spec += 1
        if spec == 0: E.append(f"{pid}: no SPECIFIED mechanism (cited-only papers do not count as implemented)")
    E += _fidelity_cards(M, R, secs, comps)
    for b in M["tz"]["boundaries"]:
        if not re.search(r"^\| " + b + r"\b", M["security"], re.M): E.append(f"threat model has no STRIDE row for boundary {b}")
    gids = {f"G{i:02d}" for i in range(1, 23)}; seen = set()
    nts = re.findall(r'add\("(NT-G\d\d[a-z]?)", "(G\d\d)"', open(os.path.abspath(__file__)).read())
    for f in M["findings_g"].get("findings", []):
        seen.add(f["id"])
        if f.get("verdict") not in ("VALID", "PARTLY_VALID", "NOT_VALID"): E.append(f"{f['id']}: no verdict")
        if f.get("status") not in ("CLOSED_CONTRACT_TESTED", "CLOSED_RUNTIME_VERIFIED", "CLOSED_WITH_DEFERRAL", "OPEN"): E.append(f"{f['id']}: bad status")
        if f.get("status", "").startswith("CLOSED") and not f.get("tests"): E.append(f"{f['id']}: closed without executable tests (document-only closure)")
        for t in f.get("tests", []):
            if not _test_exists(M, t): E.append(f"{f['id']}: test {t} does not exist")
        if not any(g == f["id"] for _, g in nts): E.append(f"{f['id']}: no validator negative test")
        for q in f.get("reqs", []):
            if q not in R: E.append(f"{f['id']}: unknown requirement {q}")
        for l in f.get("lld", []):
            if l not in secs and l not in comps: E.append(f"{f['id']}: unknown LLD section {l}")
    if seen != gids: E.append(f"second audit register incomplete: missing {sorted(gids - seen)}")
    FH = M.get("findings_h") or {}
    hids = {f"H{i:02d}" for i in range(1, 25)}; hseen = set()
    for f in FH.get("findings", []):
        hseen.add(f["id"])
        if f.get("verdict") not in ("VALID", "PARTLY_VALID", "NOT_VALID"): E.append(f"{f['id']}: no verdict")
        if f.get("status") not in ("CLOSED_KERNEL_TESTED", "CLOSED_SEMANTIC_TESTED", "SPECIFIED", "OPEN_PLANNED"): E.append(f"{f['id']}: bad status")
        # review round 7: the status must match the test scope, and a kernel-tested closure names kernel-path negative tests
        if f.get("status") == "CLOSED_KERNEL_TESTED" and (f.get("test_scope") != "FULL_KERNEL_CONTRACT_TESTED" or not f.get("kernel_negatives")): E.append(f"{f['id']}: CLOSED_KERNEL_TESTED without kernel-path negative tests")
        if f.get("status") == "CLOSED_SEMANTIC_TESTED" and f.get("test_scope") != "SEMANTIC_TESTED": E.append(f"{f['id']}: status and test scope disagree")
        for t in f.get("kernel_negatives", []):
            if t not in f.get("tests", []) or not _test_exists(M, t): E.append(f"{f['id']}: kernel negative {t} not among its existing tests")
        if f.get("test_scope") not in ("SPECIFIED", "SEMANTIC_TESTED", "FULL_KERNEL_CONTRACT_TESTED", "IMPLEMENTED", "RUNTIME_VERIFIED"): E.append(f"{f['id']}: bad test scope")
        if str(f.get("status")).startswith("CLOSED_"):
            if not f.get("tests"): E.append(f"{f['id']}: closed without executable tests")
            if not any((t.startswith("AU7-") and t[4:].startswith(f["id"]) and re.search(r"p\d*$", t)) or t.startswith(("excursion:", "scenario:")) for t in f["tests"]): E.append(f"{f['id']}: closed without a positive control")
            if not any(t.startswith("AU7-") and t[4:].startswith(f["id"]) and re.search(r"(n|k|r)\d*$", t) for t in f["tests"]): E.append(f"{f['id']}: closed without a negative case")
        if f.get("status") == "SPECIFIED" and f.get("test_scope") != "SPECIFIED": E.append(f"{f['id']}: SPECIFIED item claims test scope {f.get('test_scope')}")
        for t in f.get("tests", []):
            if not _test_exists(M, t): E.append(f"{f['id']}: test {t} does not exist")
        for q in f.get("reqs", []):
            if q not in R: E.append(f"{f['id']}: unknown requirement {q}")
        for l in f.get("lld", []):
            if l not in secs and l not in comps: E.append(f"{f['id']}: unknown LLD section {l}")
        for st in f.get("stories", []):
            if st not in stories: E.append(f"{f['id']}: unknown story {st}")
    if FH and hseen != hids: E.append(f"draft.3 audit register incomplete: missing {sorted(hids - hseen)}")
    # draft.5, final audit J01-J12: every item has a verdict and a status that matches its evidence; J08, J11 and J12 can never be runtime-complete
    FJ = M.get("findings_j") or {}
    for n_ in FJ.get("new_requirements", []):      # draft.5: Autonomous Product Validation is never runtime-verified on a simulated product
        if n_.get("runtime_status") != "NOT_RUNTIME_VERIFIED" or n_.get("test_scope") in ("IMPLEMENTED", "RUNTIME_VERIFIED") or "RUNTIME" in str(n_.get("status")).replace("NOT_RUNTIME", ""):
            E.append(f"{n_['id']}: claimed runtime-verified without a real product run")
        for t in n_.get("tests", []):
            if not _test_exists(M, t): E.append(f"{n_['id']}: test {t} does not exist")
        if len(n_.get("seeded_defect_tests", [])) != 9 or not set(n_.get("seeded_defect_tests", [])) <= set(n_.get("tests", [])): E.append(f"{n_['id']}: the nine seeded-defect tests are not all listed")
        for q in n_.get("reqs", []):
            if q not in R: E.append(f"{n_['id']}: unknown requirement {q}")
        for l in n_.get("lld", []):
            if l not in secs and l not in comps: E.append(f"{n_['id']}: unknown LLD section {l}")
        for st in n_.get("stories", []):
            if st not in stories: E.append(f"{n_['id']}: unknown story {st}")
    jids = {f"J{i:02d}" for i in range(1, 13)}; jseen = set()
    for f in FJ.get("findings", []):
        jseen.add(f["id"])
        if f.get("verdict") not in ("VALID", "PARTLY_VALID", "NOT_VALID"): E.append(f"{f['id']}: no verdict")
        if f.get("status") not in ("CLOSED_KERNEL_TESTED", "FIXED_KERNEL_TESTED_NOT_ACCEPTED", "CLOSED_SEMANTIC_TESTED", "FIXED_SEMANTIC_TESTED_NOT_ACCEPTED", "PARTLY_CLOSED_MODEL_CHECKED", "SPECIFIED", "OPEN_PLANNED"): E.append(f"{f['id']}: bad status")
        if f.get("status") in ("CLOSED_SEMANTIC_TESTED", "FIXED_SEMANTIC_TESTED_NOT_ACCEPTED") and f.get("test_scope") != "SEMANTIC_TESTED": E.append(f"{f['id']}: status and test scope disagree")
        if f.get("test_scope") not in ("SPECIFIED", "SEMANTIC_TESTED", "FULL_KERNEL_CONTRACT_TESTED"): E.append(f"{f['id']}: bad or runtime test scope {f.get('test_scope')} (nothing is IMPLEMENTED or RUNTIME_VERIFIED)")
        if f["id"] in ("J08", "J11", "J12") and (str(f.get("status")).startswith("CLOSED") or f.get("test_scope") == "FULL_KERNEL_CONTRACT_TESTED"): E.append(f"{f['id']}: must not be marked closed or kernel-complete (audit directive)")
        if f.get("status") in ("CLOSED_KERNEL_TESTED", "FIXED_KERNEL_TESTED_NOT_ACCEPTED"):     # review round 16: items reviewers still rejected
            if f.get("test_scope") != "FULL_KERNEL_CONTRACT_TESTED": E.append(f"{f['id']}: status and test scope disagree")
            ts = f.get("tests", [])
            if not any(re.search(r"-p\d*$", t) for t in ts) and not all(t.startswith("STR-") for t in ts): E.append(f"{f['id']}: closed without a positive control")
            if not ts: E.append(f"{f['id']}: closed without executable tests")
        if f.get("status") in ("SPECIFIED", "OPEN_PLANNED") and f.get("tests"): E.append(f"{f['id']}: specified item lists tests")
        for t in f.get("tests", []):
            if not _test_exists(M, t): E.append(f"{f['id']}: test {t} does not exist")
        for q in f.get("reqs", []):
            if q not in R: E.append(f"{f['id']}: unknown requirement {q}")
        for l in f.get("lld", []):
            if l not in secs and l not in comps: E.append(f"{f['id']}: unknown LLD section {l}")
        for st in f.get("stories", []):
            if st not in stories: E.append(f"{f['id']}: unknown story {st}")
    if FJ and jseen != jids: E.append(f"final audit register incomplete: missing {sorted(jids - jseen)}")
    for f in M["findings"].get("findings", []):
        for l in f.get("lld", []):
            if l not in secs and l not in comps: E.append(f"{f['id']}: unknown LLD section {l}")
        for q in f.get("reqs", []):
            if q not in R: E.append(f"{f['id']}: unknown requirement {q}")
    return E

def chk10(M):
    E = []; reg = M["sm"]["effect_registry"]
    used = set()
    for name, m in M["sm"].items():
        if not isinstance(m, dict) or "transitions" not in m: continue
        for t in m["transitions"]:
            for e in t.get("effects", []):
                base = e.split("(")[0]; used.add(base)
                if base not in reg: E.append(f"{t['id']}: effect {base} not in effect_registry")
                elif reg[base].get("external"): E.append(f"{t['id']}: external effect {base} named directly in a transition (must be intent.create)")
    owners = collections.defaultdict(list)
    for k, v in reg.items():
        if not v.get("owner"): E.append(f"effect {k}: no owner")
        if v.get("timing") not in ("in_txn", "outbox"): E.append(f"effect {k}: bad timing")
        if v.get("external") and v.get("idempotency") != "INTENT": E.append(f"effect {k}: external effect not intent-based")
        if v.get("external") and k != "intent.execute": E.append(f"effect {k}: external effect other than intent.execute")
    for k in ("runtime.start", "runtime.resume", "intent.execute"):
        if not reg.get(k, {}).get("single_site"): E.append(f"effect {k}: not single_site")
    for k in ("runtime.negotiate", "runtime.start", "runtime.resume", "runtime.cancel"):
        if reg.get(k, {}).get("owner") != "C11.adapter_manager": E.append(f"effect {k}: owner is not the adapter manager")
    starters = [t["id"] for m in ("task", "execution_run") for t in M["sm"][m]["transitions"] if "runtime.start" in t.get("effects", [])]
    if len(starters) != 1: E.append(f"runtime.start recorded by {starters} (must be exactly one transition)")
    for k in reg:
        if k.split(".")[0] in ("adapter", "external", "deploy", "merge"): E.append(f"effect {k}: direct external call pattern")
    return E

def chk11(M):
    E = []; rel = M["sm"]["release"]; T = rel["transitions"]
    adj = collections.defaultdict(set)
    for t in T:
        for f in t["from"]: adj[f].add(t["to"])
    def reach(src):
        seen = {src}; q = [src]
        while q:
            n = q.pop()
            for m in adj[n]:
                if m not in seen: seen.add(m); q.append(m)
        return seen
    allr = reach(rel["initial"])
    for st in rel["states"]:
        if st not in allr: E.append(f"release state {st} unreachable")
    for st in set(rel["states"]) - set(rel.get("terminal", [])):
        if not (reach(st) & set(rel.get("terminal", []))): E.append(f"release state {st} cannot reach a terminal state")
    stage_of = {g["id"]: g for g in M["gates"]["gates"]}
    intent_by_state = {}
    for t in T:
        for e in t.get("effects", []):
            m = re.match(r"intent\.create\((\w+)\)", e)
            if m: intent_by_state.setdefault(m.group(1), set()).add(t["to"])
    # predecessor sets: states that can occur strictly before a transition's from-state
    radj = collections.defaultdict(set)
    for t in T:
        for f in t["from"]: radj[t["to"]].add(f)
    def before(st):
        seen = set(); q = [st]
        while q:
            n = q.pop()
            for p in radj[n]:
                if p not in seen: seen.add(p); q.append(p)
        return seen | {st}
    for t in T:
        req = t.get("requires") or {}
        pre = set().union(*[before(f) for f in t["from"]])
        g = req.get("gates")
        if g:
            stages = {"PRE_STAGING"} if g == "PRE_STAGING" else {"PRE_STAGING", "PRODUCTION"}
            for gid, gate in stage_of.items():
                if gate["stage"] in stages and not set(gate["evidence_states"]) & pre:
                    E.append(f"{t['id']}: gate {gid} required but its evidence states {gate['evidence_states']} are not reachable before {t['from']} (circular)")
        for k in req.get("intents_confirmed", []):
            if not intent_by_state.get(k): E.append(f"{t['id']}: needs CONFIRMED {k} but no transition creates it")
            elif not (intent_by_state[k] & pre): E.append(f"{t['id']}: needs CONFIRMED {k} created only after {t['from']}")
    dep = [t for t in T if t["to"] == "DEPLOYED"]
    if not dep or any("DEPLOY_FULL" not in (t.get("requires") or {}).get("intents_confirmed", []) for t in dep): E.append("INV-08: DEPLOYED reachable without a CONFIRMED DEPLOY_FULL intent")
    rb = [t for t in T if t["to"] == "ROLLED_BACK"]
    if any("ROLLBACK" not in (t.get("requires") or {}).get("intents_confirmed", []) for t in rb): E.append("INV-08: ROLLED_BACK without a CONFIRMED ROLLBACK intent")
    prod = [t for t in T if t["to"] == "PRODUCTION_APPROVED"]
    if not prod or any("RELEASE" not in (t.get("requires") or {}).get("approvals", []) for t in prod): E.append("PRODUCTION_APPROVED without RELEASE approval")
    stg = [t for t in T if t["to"] == "STAGING_AUTHORIZED"]
    if not stg or any((t.get("requires") or {}).get("gates") != "PRE_STAGING" for t in stg): E.append("staging authorisation must require exactly the PRE_STAGING gates")
    for g in M["gates"]["gates"]:
        if g["stage"] == "PRODUCTION" and set(g["evidence_states"]) & {"CANDIDATE", "PRE_STAGING_CHECKS"}: E.append(f"gate {g['id']}: production gate with pre-staging evidence states")
        if not any(i["mandatory"] for i in g["items"]): E.append(f"gate {g['id']}: no mandatory item")
    return E

def chk12(M):
    E = []; tz = M["tz"]; stores = tz["stores"]; services = tz["services"]
    signer = services["signer"]; allowed = {"asmh-verification-controller", "asmh-build-service", "asmh-lifecycle-manager"}
    if set(signer["accepts_identities"]) != allowed: E.append(f"ISO-3: signer accepts {signer['accepts_identities']}")
    for p in tz["profiles"]:
        untrusted = p.get("executes_untrusted_code")
        if untrusted:
            if p.get("identity") in allowed: E.append(f"ISO-1: {p['id']} runs untrusted code with signing identity {p['identity']}")
            if set(p.get("routes", [])) & {"signer", "kms"}: E.append(f"ISO-1: {p['id']} runs untrusted code with a route to the signer")
            prot = [m["store"] for m in p.get("mounts", []) if "protected" in stores[m["store"]]["tags"]]
            if prot:
                ok = (p["id"] == "candidate_in_process" and prot == ["test_subset_per_criterion"] and p.get("network") == "none"
                      and p.get("persistence") == "none" and p.get("output_channel") == "one_way_structured" and p.get("lifetime") == "per_criterion")
                if not ok: E.append(f"ISO-2: {p['id']} runs untrusted code and mounts protected stores {prot}")
            if any(m["mode"] == "rw" for m in p.get("mounts", []) if "untrusted_writable" not in stores[m["store"]]["tags"]): E.append(f"{p['id']}: untrusted profile writes a non-workspace store")
            if p["id"] == "test_author" and any(m["store"] in ("workspace", "scratch_workspace", "product_snapshot") for m in p.get("mounts", [])): E.append("ISO-5: test_author can read candidate or product code (G02: tests must be written without seeing the candidate)")
        if p["id"] == "verification_controller" and untrusted is not False: E.append("ISO-4: verification controller may execute untrusted code")
        if p["zone"] == "Z3" and untrusted: E.append(f"ISO-4: {p['id']} in Z3 executes untrusted code")
    for name, sv in services.items():
        if "signing" in sv["tags"]:
            for p in tz["profiles"]:
                if p.get("executes_untrusted_code") and name in p.get("routes", []): E.append(f"ISO-1: {p['id']} routes to {name}")
    return E


# ------------------------------------------------------------------------------------------------- draft.3 executable checks
def _asmh(M):
    """Point the reference kernel at the (possibly mutated) model so negative tests exercise the mutation."""
    from asmh_ref import kernel
    C = {"state-machines": M["sm"], "proposal-kinds": M["pk"], "trust-zones": M["tz"], "gates": M["gates"], "k1-operations": M["k1"], "optimisable-capabilities": M["opt"],
         "semantic-rules": M["semantic-rules"], "guard-predicates": M["guard-predicates"], "external-operations": M["external-operations"],
         "capability-availability": M["capability-availability"], "trace-edge-rules": M["trace-edge-rules"], "middleware-baseline": M["middleware-baseline"], "schemas": M["schemas"]}
    kernel.CONTRACT_OVERRIDE = C; kernel.ALL_KERNELS.clear()
    return kernel

AUTHORITATIVE = [  # (schema, path, values an agent may never set) -- the statuses the audit named (G05) plus selections
    ("artifacts/design-coverage-report.schema.json", ["verdict"], ["COMPLETE"]), ("artifacts/judge-calibration-report.schema.json", ["status"], ["CALIBRATED"]),
    ("artifacts/scientific-replay-record.schema.json", ["verdict"], ["REPRODUCED"]), ("artifacts/rubric-score.schema.json", ["verdict"], ["PASS"]),
    ("artifacts/interface-contract.schema.json", ["interface", "status"], ["IMPLEMENTED", "VERIFIED"]), ("artifacts/research-plan.schema.json", ["outcome"], ["SUFFICIENT"]),
    ("artifacts/claim-ledger.schema.json", ["claims", "*", "status"], ["SUPPORTED"]), ("artifacts/spike-report.schema.json", ["status"], ["REPLAYED_CONSISTENT"]),
    ("artifacts/capability-register.schema.json", ["capabilities", "*", "status"], ["VERIFIED"]), ("artifacts/obligation-set.schema.json", ["complete"], [True]),
    ("artifacts/obligation-set.schema.json", ["mandatory_pass"], [True]), ("artifacts/verifier-validation-report.schema.json", ["status"], ["VALID"]),
    ("artifacts/nversion-selection.schema.json", ["selected"], [0]), ("artifacts/harness-optimization-candidate.schema.json", ["promotion"], ["PROMOTE"]),
    ("artifacts/paper-contract.schema.json", ["frozen"], [True]), ("artifacts/trace-link.schema.json", ["validation", "status"], ["VALIDATED"]),
    ("artifacts/architecture-comparison.schema.json", ["selected"], ["x"]), ("artifacts/design-compilation.schema.json", ["nodes", "*", "implementation_state"], ["VERIFIED"]),
    ("artifacts/protected-test.schema.json", ["status"], ["ACCEPTED"]), ("artifacts/trace-validation-report.schema.json", ["verdict"], ["COMPLETE"]),
]
SEMANTIC_REQUIRED = [  # (schema, path to object, required property) -- fields the semantic rules need; dropping one reopens a G finding
    ("artifacts/design-compilation.schema.json", ["test_obligations", "*"], "contract", "G12"), ("artifacts/research-plan.schema.json", [], "executions", "G14"),
    ("artifacts/claim-ledger.schema.json", [], "sources", "G15"), ("artifacts/claim-ledger.schema.json", ["claims", "*"], "applicability", "G15"),
    ("artifacts/scientific-replay-record.schema.json", ["numeric_comparisons", "*"], "numerics", "G18"), ("artifacts/judge-calibration-report.schema.json", [], "confusion", "G19"),
    ("artifacts/trace-link.schema.json", ["from"], "version", "G13"), ("artifacts/trace-link.schema.json", ["to"], "version", "G13"),
    ("artifacts/protected-test.schema.json", ["authoring"], "saw_candidate", "G02"), ("artifacts/interface-contract.schema.json", ["interface"], "semantics", "G12"),
    ("artifacts/research-plan.schema.json", ["subtasks", "*"], "addresses", "G14"), ("entities/verification-evidence.schema.json", [], "observation", "G04"),
]

def _sub(schema, path, reg):
    node = schema
    for p in path:
        if "$ref" in node: node = reg.resolver(base_uri=schema.get("$id", "")).lookup(node["$ref"]).contents
        node = node["items"] if p == "*" else node["properties"][p]
    if "$ref" in node: node = reg.resolver(base_uri=schema.get("$id", "")).lookup(node["$ref"]).contents
    return node

def chk13(M):
    E = []; kernel = _asmh(M)
    from asmh_ref import semantic as S, predicates as P, counterexamples, semantic_tests
    rules = {r["id"]: r for r in M["semantic-rules"]["rules"]}
    for r in rules.values():
        fns = [f.strip().split(".")[-1].split(" ")[0] for f in r["implementation"].split("/")]
        for f in fns:
            if r["id"] == "SR-21": continue
            if not hasattr(S, f): E.append(f"{r['id']}: implementation {f} missing in asmh_ref.semantic")
    reg = registry(M["schemas"])
    def f(o, p):
        if isinstance(o, dict) and "x-asmh-derived" in o and o["x-asmh-derived"]["rule"] not in rules: E.append(f"{p}: x-asmh-derived names unknown rule {o['x-asmh-derived']['rule']}")
    for k, sch in M["schemas"].items(): walk(sch, f, k)
    for k, v in M["pk"]["kinds"].items():
        for r in v.get("semantic", []):
            if r not in rules: E.append(f"proposal kind {k}: unknown semantic rule {r}")
    tl = M["schemas"]["artifacts/trace-link.schema.json"]["properties"]
    ter = M["trace-edge-rules"]["rules"]
    if set(tl["edge"]["enum"]) != {r["edge"] for r in ter}: E.append("trace-link edge enum differs from trace-edge-rules.yaml")
    if set(tl["from"]["properties"]["type"]["enum"]) != {t for r in ter for t in r["from"] + r["to"]}: E.append("trace-link node types differ from trace-edge-rules.yaml")
    hooks = M["schemas"]["artifacts/middleware-manifest.schema.json"]["properties"]["entries"]["items"]["properties"]["hook"]["enum"]
    if set(hooks) != set(M["middleware-baseline"]["hooks"]) or set(hooks) != set(M["semantic-rules"].get("middleware_hooks", [])): E.append("middleware hook enum differs from middleware-baseline.yaml / semantic-rules.yaml")
    if set(M["semantic-rules"]["signature_keys"]) != set(M["schemas"]["artifacts/interface-contract.schema.json"]["properties"]["interface"]["properties"]["kind"]["enum"]): E.append("SR-08 signature_keys do not cover every interface kind")
    for sk, path, prop, g in SEMANTIC_REQUIRED:
        try:
            node = _sub(M["schemas"][sk], path, reg)
            # draft.6: a property may be required only on the branch that needs it (e.g. G19 confusion counts are required whenever a
            # calibration status is CALIBRATED or NOT_CALIBRATED; INVALID_RUN records keep the refused attempt instead).
            cond = [a["then"].get("required", []) for a in node.get("allOf", []) if isinstance(a, dict) and "then" in a
                    and "CALIBRATED" in (a.get("if", {}).get("properties", {}).get("status", {}).get("enum", []) or [a.get("if", {}).get("properties", {}).get("status", {}).get("const")])]
            if prop not in node.get("required", []) and not any(prop in c for c in cond): E.append(f"{g}: {sk} {'/'.join(path)} does not require {prop}")
        except Exception as e: E.append(f"{g}: {sk} {'/'.join(path)} unresolvable ({e})")
    E += [f"SR-05 on gates.yaml: {x}" for x in S.sr05_gate_catalogue(M["gates"])]
    K = kernel.Kernel(M["root"])
    for c in counterexamples.run(K):
        if not c["closed"]: E.append(f"{c['id']} not closed: rejected_by={c['draft3_rejected_by']} positive_control={c['positive_control_accepted']}")
    for t in semantic_tests.run():
        if not t["pass"]: E.append(f"rule test {t['rule']} '{t['case']}' failed")
    return E

def chk14(M):
    E = []; kernel = _asmh(M); reg = registry(M["schemas"])
    from asmh_ref import semantic as S
    for sk, path, forbidden in AUTHORITATIVE:
        try:
            node = _sub(M["schemas"][sk], path, reg)
            d = node.get("x-asmh-derived")
            if not d: E.append(f"{sk} {'/'.join(path)} is authoritative but not x-asmh-derived"); continue
            bad = [v for v in forbidden if v in (d.get("agent_may_set") or [])]
            if bad: E.append(f"{sk} {'/'.join(path)}: agents may set authoritative values {bad}")
        except Exception as e: E.append(f"{sk} {'/'.join(path)}: {e}")
    K = kernel.Kernel(M["root"]); n = 0
    for k in [k for k in M["schemas"] if k.startswith("proposals/")]:
        for path, der in S.walk_derived(M["schemas"][k], K.resolve):
            if "*" in path: continue
            body = {}; node = body
            for p in path[:-1]: node = node.setdefault(p, {})
            node[path[-1]] = "__forged__"; n += 1
            if not S.sr00_authority(body, M["schemas"][k], K.resolve): E.append(f"SR-00 accepts forged {k}:{'/'.join(path)}")
    if n < 10: E.append(f"only {n} derived fields reachable from proposal bodies")
    return E

def chk15(M):
    E = []; _asmh(M)
    from asmh_ref import predicates as P
    defined = {p["name"]: p for p in M["guard-predicates"]["predicates"]}
    used = set()
    for mach, v in M["sm"].items():
        if not (isinstance(v, dict) and "transitions" in v): continue
        for t in v["transitions"]:
            for p in t.get("pre") or []:
                n = p.split("(")[0]; used.add(n)
                if n not in defined: E.append(f"{t['id']}: predicate {n} not in guard-predicates.yaml")
                if n not in P.PREDICATES: E.append(f"{t['id']}: predicate {n} not implemented by the reference kernel")
    for n in set(defined) - used: E.append(f"guard-predicates.yaml defines unused predicate {n}")
    NEG_TARGETS = {"DENIED", "REVOKED", "WITHDRAWN", "ABANDONED", "CANCELLED", "EXPIRED", "FAILED", "FAILED_TERMINAL", "REJECTED"}
    for mach, v in M["sm"].items():          # draft.3 reviewer 2: a human decision that advances state is never a prose-only guard
        if not (isinstance(v, dict) and "transitions" in v): continue
        for t in v["transitions"]:
            if "human." in str(t.get("trigger", "")) and t["to"] not in NEG_TARGETS and not t.get("pre"):
                E.append(f"{t['id']}: human-triggered transition to {t['to']} has no named guard predicate (prose-only guard)")
            trig = [x.strip() for x in str(t.get("trigger", "")).split("|")]
            if all(x.startswith("human.") for x in trig) and t["to"] not in ("DENIED", "REVOKED") and not t.get("pre"):     # reviewer 3, AT3-03
                E.append(f"{t['id']}: human-only transition to {t['to']} has no named guard predicate (who may take it is prose)")
            if (t["to"] in ("CONFIRMED", "RECONCILED", "DEPLOYED") or (t["to"] == "SUPERSEDED" and mach == "requirement")) and not t.get("pre"):   # a run SUPERSEDED by its restart is not an approved fact                          # reviewer 3, AT3-02
                E.append(f"{t['id']}: transition to {t['to']} asserts an external or approved fact but names no guard predicate")
    tr = M["guard-predicates"]["toctou_rule"]
    for mach, v in M["sm"].items():
        if not (isinstance(v, dict) and "transitions" in v): continue
        for t in v["transitions"]:
            pre = set(t.get("pre") or []); effs = {e.split("(")[0] for e in t.get("effects") or []}
            if tr["grants_lease"]["effect"] in effs:
                miss = [x for x in tr["grants_lease"]["must_include"] if x not in pre]
                if miss: E.append(f"TOCTOU {t['id']} grants a lease without re-checking {miss}")
            if tr["creates_intent"]["effect"] in effs and t["id"] not in tr["creates_intent"]["exempt"]:
                if not pre & set(tr["creates_intent"]["must_include_one_of"]): E.append(f"TOCTOU {t['id']} creates an intent without a current authorisation predicate")
            if t["id"] == tr["claims_intent"]["transition"]:
                miss = [x for x in tr["claims_intent"]["must_include"] if x not in pre]
                if miss: E.append(f"TOCTOU {t['id']} claims an intent without {miss}")
    return E

def chk16(M):
    E = []; stories = {}
    for p in M["backlog"]["phases"]:
        for e in p["epics"]:
            for s in e["stories"]: stories[s["id"]] = p["phase"]
    for c in M["capability-availability"]["capabilities"]:
        if c["story"] not in stories: E.append(f"{c['capability']}: story {c['story']} not in backlog")
        elif stories[c["story"]] != c["available_from_phase"] and c["fallback"] != "NONE_NEEDED": E.append(f"{c['capability']}: story {c['story']} is in phase {stories[c['story']]}, contract says {c['available_from_phase']}")
        for u in c["used_by"]:
            if u["use_phase"] < c["available_from_phase"] and c["fallback"] == "NONE_NEEDED": E.append(f"{c['capability']} used in phase {u['use_phase']} ({u['use']}) before phase {c['available_from_phase']} with no fallback")
    T_ = {t["id"]: t for t in M["sm"]["project"]["transitions"]}
    if "capability_available(design_compiler)" not in (T_["P07"].get("pre") or []): E.append("P07 does not check design compiler availability")
    if "capability_available(task_kind)" not in (next(t for t in M["sm"]["task"]["transitions"] if t["id"] == "T01").get("pre") or []): E.append("T01 does not check capability availability for the task kind")
    return E

def chk17(M):
    E = []; kernel = _asmh(M)
    from asmh_ref import scenario, negatives, lifecycle
    fast = M.get("_nt")
    try: scenario.run_main(M["root"])
    except Exception as e:
        E.append(f"main scenario: {type(e).__name__}: {str(e)[:200]}")
        if fast: return E
    for f in negatives.VARIANTS + lifecycle.EXCURSIONS:
        try: c = f(M["root"])
        except Exception as e: E.append(f"{f.__name__}: {type(e).__name__}: {str(e)[:200]}"); continue
        E += [f"{c.variant}: {x['check']}: expected {x['expected']}, observed {x['observed'][:120]}" for x in c.checks if not x["pass"]]
        if fast and E: return E
    K0 = kernel.ALL_KERNELS[0]
    fired = set(); acc = set(); pred = set(); prof = set()
    for K in kernel.ALL_KERNELS:
        fired |= set(K.fired); acc |= set(K.accepted); pred |= set(K.pred_eval)
        prof |= {t.get("negotiated_profile") for t in K.db["task"].values()} - {None}
    allt = {(m, t) for m in K0.MACHINES for t in K0.T[m]}
    E += [f"transition {m}.{t} not reachable through its guards" for m, t in sorted(allt - fired)]
    E += [f"proposal kind {k} never committed" for k in sorted(set(K0.pk) - acc)]
    E += [f"guard predicate {p} never evaluated" for p in sorted(set(K0.PRED) - pred)]
    applied = set()
    for K in kernel.ALL_KERNELS: applied |= set(K.rules_applied)
    for kind, k in M["pk"]["kinds"].items():
        for r in k.get("semantic", []):
            if (kind, r) not in applied: E.append(f"proposal kind {kind} names {r} but no commit handler applied it during the simulation (reviewer G05)")
    for kind, r in sorted(applied):
        if kind in M["pk"]["kinds"] and r not in M["pk"]["kinds"][kind].get("semantic", []): E.append(f"commit handler for {kind} applies {r} but proposal-kinds.yaml does not declare it (contract and kernel diverge)")
    from asmh_ref import reviewer_counterexamples as RX
    if not fast or not E:
        from asmh_ref import reviewer2_counterexamples as RX2, reviewer3_counterexamples as RX3, reviewer4_counterexamples as RX4, reviewer5_counterexamples as RX5, reviewer6_counterexamples as RX6
        E += [f"reviewer counterexample {x['id']} wrongly accepted: {x['detail'][:120]}" for x in RX.run(M["root"]) + RX2.run(M["root"]) + RX3.run(M["root"]) + RX4.run(M["root"]) + RX5.run(M["root"]) + RX6.run(M["root"]) if not x["pass"]]
        from asmh_ref import audit7_counterexamples as AU7
        E += [f"draft.3 audit case {x['id']} ({x['polarity']}) failed: {x['detail'][:120]}" for x in AU7.run(M["root"]) if not x["pass"]]
        from asmh_ref import rev7_attacks as RV7
        E += [f"review round 7 attack {x['id']} not refused: {x['detail'][:120]}" for x in RV7.results(M["root"]) if not x["pass"]]
        from asmh_ref import rev8_attacks as RV8
        E += [f"review round 8 attack {x['id']} not refused: {x['detail'][:120]}" for x in RV8.results(M["root"]) if not x["pass"]]
        from asmh_ref import rev9_attacks as RV9
        E += [f"review round 9 attack {x['id']} not refused: {x['detail'][:120]}" for x in RV9.results(M["root"]) if not x["pass"]]
        from asmh_ref import rev10_attacks as RV10
        E += [f"review round 10 attack {x['id']} not refused: {x['detail'][:120]}" for x in RV10.results(M["root"]) if not x["pass"]]
        from asmh_ref import final_audit_cases as FA
        E += [f"final audit case {x['id']} ({x['polarity']}) failed: {x['detail'][:120]}" for x in FA.results(M["root"]) if not x["pass"]]
    agents = {p["id"] for p in M["tz"]["profiles"] if p.get("identity") == "run-workload" and not p["id"].startswith("candidate_")}
    E += [f"agent profile {p} never negotiated" for p in sorted(agents - prof)]
    return E

def chk18(M):
    E = []; kernel = _asmh(M)
    from asmh_ref import properties
    K = kernel.Kernel(M["root"])
    walks = 6 if M.get("_nt") else 12
    for r in properties.run(M["root"], K, walks=walks, steps=150):
        if not r["pass"]: E.append(f"property {r['property']}: {str(r.get('counterexample') or r.get('violations'))[:200]}")
    if not M.get("_nt"):
        orig = kernel.Kernel._partner
        try:
            kernel.Kernel._partner = lambda self, m, e, pm: None
            v = []
            for sd in range(1, 13): v += properties.random_walk(M["root"], sd, 150, ["design", "implementation", "release"][sd % 3])[2]
            if not v: E.append("mutation check: random walks did not catch a kernel without coupling enforcement")
        finally: kernel.Kernel._partner = orig
    return E

def chk19(M):
    _asmh(M)
    from asmh_ref import structural_tests as ST
    ST.SCALE = 0.25 if M.get("_nt") else 1.0
    try: return [f"structural test {x['id']} failed: {x['case'][:80]}: {x['detail'][:160]}" for x in ST.results(M["root"]) if not x["pass"]]
    finally: ST.SCALE = 1.0

CHECKS = [("CHK-00", "schemas", chk00), ("CHK-01", "enums", chk01), ("CHK-02", "state coupling and bootstrap", chk02), ("CHK-03", "API, authorization and B2 parity", chk03),
          ("CHK-04", "conditional payloads", chk04), ("CHK-05", "proposal kinds", chk05), ("CHK-06", "phases and prerequisites", chk06),
          ("CHK-07", "acceptance tests", chk07), ("CHK-08", "mandatory controls", chk08), ("CHK-09", "traceability and research coverage", chk09),
          ("CHK-10", "effect ownership", chk10), ("CHK-11", "release lifecycle", chk11), ("CHK-12", "isolation", chk12),
          ("CHK-13", "semantic rules and counterexamples", chk13), ("CHK-14", "derived-status authority", chk14), ("CHK-15", "guard predicates and TOCTOU", chk15),
          ("CHK-16", "cross-phase capability availability", chk16), ("CHK-17", "lifecycle simulation and reachability", chk17), ("CHK-18", "properties and random walks", chk18),
          ("CHK-19", "structural tests (root-cause types 1 to 4)", chk19)]
CHK = {c[0]: c[2] for c in CHECKS}

# ------------------------------------------------------------------------------------------------------- negative tests
def T(M, mach, tid): return next(t for t in M["sm"][mach]["transitions"] if t["id"] == tid)
def nt_schema(M, sk, fn):
    fn(M["schemas"][sk])
def NEG():
    L = []
    def add(i, finding, chk, desc, mut): L.append((i, finding, chk, desc, mut))
    # F01 bootstrap
    add("NT-F01a", "F01", "CHK-02", "INTAKE allows only IMPLEMENTATION tasks (draft.1: every task needed an approved spec)", lambda M: M["sm"]["project"]["allowed_task_kinds"].__setitem__("INTAKE", ["IMPLEMENTATION"]))
    add("NT-F01b", "F01", "CHK-02", "discovery report can only be submitted by IMPLEMENTATION tasks", lambda M: M["pk"]["kinds"]["discovery_report.submit"].__setitem__("task_kinds", ["IMPLEMENTATION"]))
    add("NT-F01c", "F01", "CHK-02", "task schema refuses PROJECT_REQUEST authorisation", lambda M: M["schemas"]["entities/task.schema.json"]["properties"]["authorization_basis"]["properties"]["kind"].__setitem__("enum", ["APPROVED_REQUIREMENTS", "INCIDENT", "MAINTENANCE"]))
    add("NT-F01d", "F01", "CHK-05", "merge.request allowed for DISCOVERY tasks", lambda M: M["pk"]["kinds"]["merge.request"]["task_kinds"].append("DISCOVERY"))
    # F02 release
    add("NT-F02a", "F02", "CHK-11", "staging authorisation requires ALL gates (draft.1 circular staging/production dependency)", lambda M: T(M, "release", "L03")["requires"].__setitem__("gates", "ALL"))
    add("NT-F02b", "F02", "CHK-11", "DEPLOYED without a confirmed DEPLOY_FULL intent", lambda M: T(M, "release", "L14")["requires"].__setitem__("intents_confirmed", []))
    add("NT-F02c", "F02", "CHK-11", "DATA gate evidence produced only after production approval", lambda M: next(g for g in M["gates"]["gates"] if g["id"] == "DATA").__setitem__("evidence_states", ["CANARY"]))
    add("NT-F02d", "F02", "CHK-11", "production approval without RELEASE approval", lambda M: T(M, "release", "L09")["requires"].__setitem__("approvals", []))
    # F03 isolation
    add("NT-F03a", "F03", "CHK-12", "verifier sandbox that runs candidate code holds the controller identity (draft.1 Z3 design)", lambda M: next(p for p in M["tz"]["profiles"] if p["id"] == "candidate_blackbox").__setitem__("identity", "asmh-verification-controller"))
    add("NT-F03b", "F03", "CHK-12", "candidate runner mounts the full protected test store", lambda M: next(p for p in M["tz"]["profiles"] if p["id"] == "candidate_blackbox")["mounts"].append({"store": "protected_test_store", "mode": "ro"}))
    add("NT-F03c", "F03", "CHK-12", "builder has a route to the signer", lambda M: next(p for p in M["tz"]["profiles"] if p["id"] == "builder")["routes"].append("signer"))
    add("NT-F03d", "F03", "CHK-12", "signer accepts the run-workload identity", lambda M: M["tz"]["services"]["signer"]["accepts_identities"].append("run-workload"))
    add("NT-F03e", "F03", "CHK-12", "in-process runner gets network access", lambda M: next(p for p in M["tz"]["profiles"] if p["id"] == "candidate_in_process").__setitem__("network", "proxy_only"))
    add("NT-F03f", "F03", "CHK-12", "verification controller marked as executing candidate code", lambda M: next(p for p in M["tz"]["profiles"] if p["id"] == "verification_controller").__setitem__("executes_untrusted_code", True))
    # F04 ownership
    add("NT-F04a", "F04", "CHK-10", "scheduler transition starts the adapter directly (draft.1 adapter.start in T03)", lambda M: (T(M, "task", "T03")["effects"].append("adapter.start"), M["sm"]["effect_registry"].__setitem__("adapter.start", {"timing": "outbox", "owner": "C03.scheduler", "idempotency": "KEYED", "external": False})))
    add("NT-F04b", "F04", "CHK-10", "release transition performs the external deploy directly (draft.1 external.perform)", lambda M: (T(M, "release", "L05")["effects"].append("external.perform"), M["sm"]["effect_registry"].__setitem__("external.perform", {"timing": "outbox", "owner": "C15.deployer", "idempotency": "KEYED", "external": True})))
    add("NT-F04c", "F04", "CHK-10", "runtime.start owned by the scheduler", lambda M: M["sm"]["effect_registry"]["runtime.start"].__setitem__("owner", "C03.scheduler"))
    add("NT-F04d", "F04", "CHK-10", "runtime.start recorded by two transitions", lambda M: T(M, "task", "T04")["effects"].append("runtime.start"))
    add("NT-F04e", "F04", "CHK-10", "effect missing from the registry", lambda M: T(M, "task", "T12")["effects"].append("notify.slack"))
    # F05 schemas and API
    add("NT-F05a", "F05", "CHK-03", "B2 lists only heartbeat, events, result (draft.1)", lambda M: M["tz"]["boundaries"]["B2"].__setitem__("run_endpoints", ["heartbeat", "events", "result"]))
    add("NT-F05b", "F05", "CHK-03", "approval grant without separation of duties", lambda M: M["openapi"]["paths"]["/v1/projects/{projectId}/approvals/{id}:grant"]["post"]["x-asmh-permission"].pop("separation_of_duties"))
    add("NT-F05c", "F05", "CHK-03", "mutating endpoint without Idempotency-Key", lambda M: M["openapi"]["paths"]["/v1/projects"]["post"].__setitem__("parameters", []))
    add("NT-F05d", "F05", "CHK-03", "entity schema used as request body (draft.1 approval body)", lambda M: M["openapi"]["paths"]["/v1/projects/{projectId}/approvals/{id}:grant"]["post"]["requestBody"]["content"]["application/json"].__setitem__("schema", {"$ref": "schemas/entities/approval.schema.json"}))
    add("NT-F05e", "F05", "CHK-03", "human principal on a run endpoint", lambda M: M["openapi"]["paths"]["/v1/runs/{runId}/result"]["post"]["x-asmh-permission"].__setitem__("principal", "human"))
    add("NT-F05f", "F05", "CHK-03", "operation without x-asmh-permission", lambda M: M["openapi"]["paths"]["/v1/projects/{projectId}/releases"]["post"].pop("x-asmh-permission"))
    add("NT-F05g", "F05", "CHK-03", "heartbeat request schema without the shim header", lambda M: M["schemas"]["runtime/heartbeat.schema.json"]["required"].remove("fencing_token"))
    add("NT-F05h", "F05", "CHK-04", "decision schema loses its MODIFY/ASK/DEFER conditionals (draft.1)", lambda M: M["schemas"]["policy/decision.schema.json"].pop("allOf"))
    add("NT-F05i", "F05", "CHK-04", "cancel-result terminated accepts strings (draft.1 'forced')", lambda M: M["schemas"]["runtime/cancel-result.schema.json"]["properties"].__setitem__("terminated", {"type": ["boolean", "string"]}))
    add("NT-F05j", "F05", "CHK-04", "approval states not conditional on record type (draft.1 single enum)", lambda M: M["schemas"]["entities/approval.schema.json"].__setitem__("allOf", M["schemas"]["entities/approval.schema.json"]["allOf"][1:]))
    add("NT-F05k", "F05", "CHK-05", "proposal event without per-kind body discrimination", lambda M: M["schemas"]["events/proposal.schema.json"].__setitem__("allOf", []))
    add("NT-F05l", "F05", "CHK-00", "schema requires a property it does not declare (generator merge bug found in draft.2)", lambda M: M["schemas"]["artifacts/claim-ledger.schema.json"]["required"].append("checker_notes"))
    # F06-F10 engineering intelligence
    add("NT-F06a", "F06", "CHK-04", "claim ledger accepts SUPPORTED without checker", lambda M: M["schemas"]["artifacts/claim-ledger.schema.json"]["properties"]["claims"]["items"].pop("allOf"))
    add("NT-F06b", "F06", "CHK-04", "research outcome without stopping reason", lambda M: M["schemas"]["artifacts/research-plan.schema.json"].pop("allOf"))
    add("NT-F07a", "F07", "CHK-04", "COMPLETE design coverage with gaps accepted", lambda M: M["schemas"]["artifacts/design-coverage-report.schema.json"].pop("allOf"))
    add("NT-F07b", "F07", "CHK-09", "C10 independent coverage section removed from the LLD", lambda M: M.__setitem__("lld", M["lld"].replace("### C10.10 ", "### C10.x ")))
    add("NT-F08a", "F08", "CHK-04", "trace link VALIDATED by an agent accepted", lambda M: M["schemas"]["artifacts/trace-link.schema.json"].pop("allOf"))
    add("NT-F08b", "F08", "CHK-04", "trace validation COMPLETE with blocking findings", lambda M: M["schemas"]["artifacts/trace-validation-report.schema.json"].pop("allOf"))
    add("NT-F09a", "F09", "CHK-04", "REPRODUCED without expert review", lambda M: M["schemas"]["artifacts/scientific-replay-record.schema.json"].pop("allOf"))
    add("NT-F09b", "F09", "CHK-09", "ReproAgent mechanism marked SPECIFIED without an LLD algorithm", lambda M: M["coverage"]["papers"]["P20"]["mechanisms"][0].__setitem__("lld", []))
    add("NT-F10a", "F10", "CHK-04", "rubric score above zero without evidence", lambda M: M["schemas"]["artifacts/rubric-score.schema.json"]["properties"]["items"]["items"].pop("allOf"))
    add("NT-F10b", "F10", "CHK-11", "gate without any mandatory item (averaging only)", lambda M: [i.__setitem__("mandatory", False) for i in next(g for g in M["gates"]["gates"] if g["id"] == "FUNCTIONALITY")["items"]])
    # F11 coupling
    add("NT-F11a", "F11", "CHK-02", "R09 no longer couples T10 (task terminal while run keeps running)", lambda M: T(M, "execution_run", "R09")["couples"].remove("T10"))
    add("NT-F11b", "F11", "CHK-02", "EXPIRED run can be resumed (draft.1)", lambda M: T(M, "execution_run", "R06")["from"].append("EXPIRED"))
    add("NT-F11c", "F11", "CHK-02", "cancel of a REQUESTED run impossible (draft.1 gap)", lambda M: M["sm"]["execution_run"].__setitem__("transitions", [t for t in M["sm"]["execution_run"]["transitions"] if t["id"] != "R16"]))
    add("NT-F11d", "F11", "CHK-02", "T06 completes the task without coupling R12", lambda M: (T(M, "task", "T06").pop("couples"), T(M, "execution_run", "R12")["couples"].remove("T06")))
    # F12-F25
    add("NT-F12", "F12", "CHK-06", "dependency admission requirement moved to phase 4 while its story stays in phase 1", lambda M: next(r for r in M["reqs"] if r["id"] == "FR-RL-01").__setitem__("ph", 4))
    add("NT-F13", "F13", "CHK-01", "project lifecycle state removed from the schema enum", lambda M: M["schemas"]["common.schema.json"]["$defs"]["projectState"]["enum"].remove("RETIRING"))
    add("NT-F14", "F14", "CHK-04", "requirement draft with neither source nor assumption accepted", lambda M: M["schemas"]["proposals/requirement-draft.schema.json"].pop("anyOf"))
    add("NT-F15a", "F15", "CHK-06", "phase without a functional acceptance check", lambda M: M["backlog"]["phases"][1].pop("functional_acceptance"))
    add("NT-F15b", "F15", "CHK-06", "phase 0 story depends on a phase 1 requirement", lambda M: M["backlog"]["phases"][0]["epics"][0]["stories"][0].setdefault("prereqs", []).append("FR-VR-16"))
    add("NT-F16", "F16", "CHK-09", "requirement assigned to C07 but no C07 LLD section", lambda M: M.__setitem__("lld", M["lld"].replace("## LLD-C07 ", "## LLD-C7x ")))
    add("NT-F17", "F17", "CHK-04", "APPROXIMATE impact analysis with SELECTED scope accepted", lambda M: M["schemas"]["artifacts/impact-analysis-report.schema.json"].pop("allOf"))
    add("NT-F18", "F18", "CHK-09", "research coverage references a missing LLD section", lambda M: M["coverage"]["papers"]["P04"]["mechanisms"][4].__setitem__("lld", ["C12.9"]))
    add("NT-F19", "F19", "CHK-09", "parallel integration protocol (C03.7) removed from the LLD", lambda M: M.__setitem__("lld", M["lld"].replace("### C03.7 ", "### C03.x ")))
    add("NT-F20a", "F20", "CHK-07", "matched-budget baseline requirement without acceptance criterion", lambda M: next(r for r in M["reqs"] if r["id"] == "FR-EV-13").__setitem__("ac", ""))
    add("NT-F20b", "F20", "CHK-06", "phase 0 story for matched-budget baselines removed", lambda M: [e.__setitem__("stories", [x for x in e["stories"] if "FR-EV-13" not in x["reqs"]]) for e in M["backlog"]["phases"][0]["epics"]] and None)
    add("NT-F20c", "F20", "CHK-04", "multi-step eval manifest without per-step scoring", lambda M: M["schemas"]["artifacts/eval-manifest.schema.json"]["properties"]["scoring"]["required"].remove("cumulative_regression"))
    add("NT-F21a", "F21", "CHK-08", "optimiser key overlaps a mandatory key", lambda M: M["opt"]["optimisable"]["tool_set"].append("policy.deny_floor"))
    add("NT-F21b", "F21", "CHK-04", "optimiser proceeds on MODEL_CAPABILITY", lambda M: M["schemas"]["artifacts/harness-optimization-candidate.schema.json"].pop("allOf"))
    add("NT-F22", "F22", "CHK-04", "UNKNOWN diagnosis allowed to REPAIR", lambda M: M["schemas"]["artifacts/diagnosis.schema.json"].pop("allOf"))
    add("NT-F22b", "F22", "CHK-01", "failure class added to schema without recovery routing row", lambda M: M["schemas"]["common.schema.json"]["$defs"]["failureClass"]["enum"].append("FLAKY_TEST"))
    add("NT-F23b", "F23", "CHK-04", "usage record without cache-read split", lambda M: M["schemas"]["artifacts/usage-record.schema.json"]["properties"]["tokens"]["required"].remove("input_cache_read"))
    add("NT-F23", "F23", "CHK-09", "paper with only cited mechanisms counted as implemented", lambda M: [m.__setitem__("status", "CITED_ONLY") for m in M["coverage"]["papers"]["P02"]["mechanisms"]] and None)
    add("NT-F24", "F24", "CHK-09", "operations requirement points to a removed C16 section", lambda M: M.__setitem__("lld", M["lld"].replace("## LLD-C16 ", "## LLD-C1x ")))
    add("NT-F25", "F25", "CHK-09", "threat model loses the B4 (controller to candidate) rows", lambda M: M.__setitem__("security", re.sub(r"^\| B4.*$", "", M["security"], flags=re.M)))
    add("NT-MC", "F15", "CHK-08", "mandatory-control requirement verified only by inspection", lambda M: next(r for r in M["reqs"] if r["id"] == "NFR-SE-08").__setitem__("vm", "I"))
    add("NT-K6", "F05", "CHK-01", "K6 action table and decision-input enum diverge", lambda M: M["schemas"]["policy/decision-input.schema.json"]["properties"]["action"]["properties"]["type"]["enum"].remove("api.call"))
    # ---- draft.3: second audit register G01-G22 (each mutation reopens the finding and must be caught)
    def pre_rm(M, mach, tid, pred): T(M, mach, tid)["pre"].remove(pred)
    def sch(M, k): return M["schemas"][k]
    add("NT-G01", "G01", "CHK-17", "requirement.derive limited to ELICITATION again (draft.2 contradiction with C10.1)", lambda M: M["pk"]["kinds"]["requirement.derive"].__setitem__("task_kinds", ["ELICITATION"]))
    add("NT-G02a", "G02", "CHK-17", "VERIFICATION_JOB not allowed in DESIGN (protected tests cannot be authored before implementation)", lambda M: M["sm"]["project"]["allowed_task_kinds"]["DESIGN"].remove("VERIFICATION_JOB"))
    add("NT-G02b", "G02", "CHK-12", "test_author profile mounts the candidate workspace", lambda M: next(p for p in M["tz"]["profiles"] if p["id"] == "test_author")["mounts"].append({"store": "workspace", "mode": "ro"}))
    add("NT-G03", "G03", "CHK-17", "experiment_dependency.add removed for RESEARCH (spikes cannot install anything; draft.2 AUTH-1 conflict)", lambda M: M["pk"]["kinds"]["experiment_dependency.add"].__setitem__("task_kinds", ["IMPLEMENTATION"]))
    add("NT-G04", "G04", "CHK-17", "T12 no longer requires a complete obligation set", lambda M: pre_rm(M, "task", "T12", "obligations_complete"))
    add("NT-G05a", "G05", "CHK-14", "judge calibration status no longer derived (agent may write CALIBRATED)", lambda M: sch(M, "artifacts/judge-calibration-report.schema.json")["properties"]["status"].pop("x-asmh-derived"))
    add("NT-G05b", "G05", "CHK-14", "agents may set design coverage COMPLETE", lambda M: sch(M, "artifacts/design-coverage-report.schema.json")["properties"]["verdict"]["x-asmh-derived"].__setitem__("agent_may_set", ["COMPLETE"]))
    add("NT-G05c", "G05", "CHK-13", "proposal kind names a semantic rule that does not exist", lambda M: M["pk"]["kinds"]["adr.draft"].__setitem__("semantic", ["SR-99"]))
    add("NT-G06a", "G06", "CHK-15", "T03 grants a lease without re-checking authorisation (draft.2 TOCTOU)", lambda M: pre_rm(M, "task", "T03", "task_authorized"))
    add("NT-G06b", "G06", "CHK-15", "executor claim I01 without intent_authorization_current", lambda M: pre_rm(M, "side_effect_intent", "I01", "intent_authorization_current"))
    add("NT-G06c", "G06", "CHK-17", "L05 deploys to staging without re-checking the staging authorisation", lambda M: pre_rm(M, "release", "L05", "staging_authorization_current"))
    add("NT-G07", "G07", "CHK-13", "planning rule SR-24 removed from semantic-rules.yaml", lambda M: M["semantic-rules"].__setitem__("rules", [r for r in M["semantic-rules"]["rules"] if r["id"] != "SR-24"]) or sch(M, "artifacts/capability-register.schema.json")["properties"].__setitem__("selected_by", {"x-asmh-derived": {"rule": "SR-24"}}))
    add("NT-G08", "G08", "CHK-14", "N-version winner chosen by an agent", lambda M: sch(M, "artifacts/nversion-selection.schema.json")["properties"]["selected"].pop("x-asmh-derived"))
    add("NT-G09", "G09", "CHK-13", "middleware manifest hook list diverges from the baseline", lambda M: M["middleware-baseline"]["hooks"].remove("after_verification"))
    add("NT-G10", "G10", "CHK-14", "harness promotion decided by the optimiser without derived matched-budget baselines", lambda M: sch(M, "artifacts/harness-optimization-candidate.schema.json")["properties"]["promotion"].pop("x-asmh-derived"))
    add("NT-G11", "G11", "CHK-14", "implementation state of a design node set by the planner", lambda M: _sub(sch(M, "artifacts/design-compilation.schema.json"), ["nodes", "*"], registry(M["schemas"]))["properties"]["implementation_state"].pop("x-asmh-derived"))
    add("NT-G12", "G12", "CHK-13", "test obligation without an executable test contract", lambda M: _sub(sch(M, "artifacts/design-compilation.schema.json"), ["test_obligations", "*"], registry(M["schemas"]))["required"].remove("contract"))
    add("NT-G13a", "G13", "CHK-13", "trace-link endpoint version optional again", lambda M: sch(M, "artifacts/trace-link.schema.json")["properties"]["from"]["required"].remove("version"))
    add("NT-G13b", "G13", "CHK-13", "trace-edge-rules.yaml loses the produced_by edge used for commit-task-requirement chains", lambda M: M["trace-edge-rules"].__setitem__("rules", [r for r in M["trace-edge-rules"]["rules"] if r["edge"] != "produced_by"]))
    add("NT-G14", "G14", "CHK-13", "research plan without recorded executions (reflection gate unverifiable)", lambda M: sch(M, "artifacts/research-plan.schema.json")["required"].remove("executions"))
    add("NT-G15", "G15", "CHK-13", "claim ledger without source identity and quality", lambda M: sch(M, "artifacts/claim-ledger.schema.json")["required"].remove("sources"))
    add("NT-G16", "G16", "CHK-17", "P05 no longer requires research to be resolved", lambda M: pre_rm(M, "project", "P05", "research_resolved"))
    add("NT-G17", "G17", "CHK-14", "paper contract frozen flag set by the agent", lambda M: sch(M, "artifacts/paper-contract.schema.json")["properties"]["frozen"].pop("x-asmh-derived"))
    add("NT-G18", "G18", "CHK-13", "numeric comparison without numerical-health fields", lambda M: _sub(sch(M, "artifacts/scientific-replay-record.schema.json"), ["numeric_comparisons", "*"], registry(M["schemas"]))["required"].remove("numerics"))
    add("NT-G19", "G19", "CHK-13", "judge calibration report without confusion counts (Wilson bound not computable)", lambda M: [a["then"]["required"].remove("confusion") for a in sch(M, "artifacts/judge-calibration-report.schema.json")["allOf"] if "confusion" in a.get("then", {}).get("required", [])])
    add("NT-G20a", "G20", "CHK-17", "I05 aborts an UNKNOWN intent without confirmed absence", lambda M: pre_rm(M, "side_effect_intent", "I05", "confirmed_absent"))
    add("NT-G20b", "G20", "CHK-17", "MESSAGE declared KEY_LOOKUP although delivery cannot be queried", lambda M: next(o for o in M["external-operations"]["operations"] if o["intent_kind"] == "MESSAGE").__setitem__("idempotency", "KEY_LOOKUP"))
    add("NT-G21", "G21", "CHK-16", "design compiler used in phase 1 with no fallback (draft.2 phase dependency)", lambda M: next(c for c in M["capability-availability"]["capabilities"] if c["capability"] == "design_compiler").__setitem__("fallback", "NONE_NEEDED"))
    add("NT-G22", "G22", "CHK-17", "a transition that no path can reach", lambda M: M["sm"]["release"]["transitions"].append({"id": "L17", "from": ["DEPLOYED"], "to": "CANDIDATE", "trigger": "x", "guard": "x", "pre": ["owner_action"], "effects": []}))
    add("NT-G22c", "G22", "CHK-09", "coverage mechanism marked CONTRACT_TESTED citing a test that does not exist", lambda M: next(m for m in M["coverage"]["papers"]["P01"]["mechanisms"] if m["status"] == "CONTRACT_TESTED")["tests"].append("property:does_not_exist"))
    add("NT-G22d", "G22", "CHK-09", "coverage mechanism promoted to RUNTIME_VERIFIED on a document claim only", lambda M: M["coverage"]["papers"]["P19"]["mechanisms"][0].__setitem__("status", "RUNTIME_VERIFIED"))
    add("NT-G22e", "G22", "CHK-09", "a G finding closed by a document change with no executable test", lambda M: M["findings_g"]["findings"][6].__setitem__("tests", []))
    add("NT-G05d", "G05", "CHK-17", "a proposal kind names a semantic rule its commit handler never applies (paper-only rule binding)", lambda M: M["pk"]["kinds"]["memory.propose"].__setitem__("semantic", ["SR-04"]))
    add("NT-G06d", "G06", "CHK-17", "requirement supersession no longer fans out (reviewer CX-3: canary deploys a release built for a superseded requirement)", lambda M: next(t for t in M["sm"]["requirement"]["transitions"] if t["id"] == "Q04").__setitem__("effects", []))
    add("NT-G03b", "G03", "CHK-17", "experiment_dependency.add no longer bound to the research_experiment profile (reviewer CX-10)", lambda M: M["pk"]["kinds"]["experiment_dependency.add"].pop("profiles"))
    add("NT-G08b", "G08", "CHK-17", "task_graph.update no longer declares SR-24 (priority and INVESTIGATION derivation unbound from the contract)", lambda M: M["pk"]["kinds"]["task_graph.update"].__setitem__("semantic", []))
    add("NT-G09b", "G09", "CHK-17", "a mandatory middleware entry loses its pinned digest (hook implementation no longer verifiable)", lambda M: M["middleware-baseline"]["mandatory"][0].pop("digest"))
    add("NT-G20c", "G20", "CHK-15", "I07 MISMATCH->RECONCILED back to a prose-only guard (reviewer 2, A2)", lambda M: T(M, "side_effect_intent", "I07").__setitem__("pre", []))
    add("NT-G06f", "G06", "CHK-17", "L03 no longer freezes the release digest (reviewer 2, A6: manifest swapped after policy-authorised staging)", lambda M: T(M, "release", "L03").__setitem__("effects", []))
    add("NT-G20d", "G20", "CHK-15", "I02 CONFIRMED without the executor's receipt (reviewer 3, AT3-02)", lambda M: T(M, "side_effect_intent", "I02").__setitem__("pre", []))
    add("NT-G20e", "G20", "CHK-15", "I04 CONFIRMED without the reconciler observing PRESENT (reviewer 3, AT3-02)", lambda M: T(M, "side_effect_intent", "I04").__setitem__("pre", []))
    add("NT-G06g", "G06", "CHK-15", "Q05 withdraw of an APPROVED requirement with no owner check (reviewer 3, AT3-03)", lambda M: T(M, "requirement", "Q05").__setitem__("pre", []))
    add("NT-G06i", "G06", "CHK-15", "Q04 SUPERSEDED although no new version is APPROVED (reviewer 3, AT3-03)", lambda M: T(M, "requirement", "Q04").__setitem__("pre", []))
    add("NT-G06h", "G06", "CHK-17", "a STALE gate keeps its evidence and re-PASSes on it (reviewer 3, AT3-09)", lambda M: T(M, "gate", "G07").__setitem__("effects", []))
    add("NT-G09c", "G09", "CHK-17", "T07 suspends without a checkpoint written through mw.checkpoint (reviewer 3, G09)", lambda M: pre_rm(M, "task", "T07", "checkpoint_current"))
    add("NT-G06j", "G06", "CHK-17", "A02 deny without an authorised role (round 5, X03)", lambda M: T(M, "approval", "A02").__setitem__("pre", []))
    add("NT-G06k", "G06", "CHK-17", "L16 abandon without an authorised session or a recorded refusal (round 6, B03b)", lambda M: T(M, "release", "L16").__setitem__("pre", []))
    add("NT-G11b", "G11", "CHK-17", "P07 no longer requires the controller's architecture selection (SR-25 only in test code)", lambda M: pre_rm(M, "project", "P07", "architecture_selected"))
    # draft.4: H register (independent draft.3 audit). Kernel mutations put back the draft.3 behaviour and are undone after the check.
    def patch(modname, attr, fn):
        import importlib; mod = importlib.import_module("asmh_ref." + modname) if modname != "Kernel" else importlib.import_module("asmh_ref.kernel").Kernel
        old = getattr(mod, attr); setattr(mod, attr, fn(old)); return lambda: setattr(mod, attr, old)
    def _d3_merge(old):
        def f(self, t, b): return self.create_intent("MERGE", b["target_branch"], b)
        return f
    add("NT-H08a", "H08", "CHK-17", "draft.3 merge.request: a RUNNING builder's request creates the MERGE intent directly", lambda M: patch("Kernel", "commit_merge_request", _d3_merge))
    add("NT-H08b", "H08", "CHK-17", "I01 no longer rechecks the merge binding", lambda M: patch("predicates", "_merge_authorisation_current", lambda old: (lambda K, e: __import__("asmh_ref.predicates", fromlist=["R"]).R(True))))
    add("NT-H09", "H09", "CHK-17", "lease expiry no longer ends worker authority (draft.3)", lambda M: patch("Kernel", "_lease_live", lambda old: (lambda self, t: None)))
    add("NT-H01", "H01", "CHK-17", "N-version selection without a frozen mandatory obligation set check (draft.3: evidence present is enough)",
        lambda M: patch("semantic", "derive_selection", lambda old: (lambda sel, ev=None: _d3_sel(old, sel, ev))))
    add("NT-H07", "H07", "CHK-17", "one replayed spike accepts every SPIKE node (draft.3 boolean)", lambda M: patch("semantic", "accepted_subtasks", lambda old: (lambda plan, ledger=None, spike_subtasks=(): old(plan, ledger, {s_["id"] for s_ in plan["subtasks"] if s_.get("type") == "SPIKE"} if spike_subtasks else ()))))
    add("NT-H03", "H03", "CHK-17", "UNVERIFIED sources count as independent origins again", lambda M: patch("semantic", "derive_claim", lambda old: (lambda claim, sources: old(claim, {k: dict(v, quality=("SECONDARY" if v.get("quality") == "UNVERIFIED" else v.get("quality"))) for k, v in sources.items()}))))
    add("NT-H04", "H04", "CHK-17", "coverage back to set membership (relational lists dropped)", lambda M: patch("semantic", "derive_coverage", lambda old: (lambda comp, crit: (lambda d: dict(d, criterion_test_interface_mismatch=[], dangling_references=[], duplicate_ids=[], interfaces_missing_from_order=[], verdict="COMPLETE" if not any(v for k, v in d.items() if k not in ("verdict", "criterion_test_interface_mismatch", "dangling_references", "duplicate_ids", "interfaces_missing_from_order")) else d["verdict"]))(old(comp, crit)))))
    add("NT-H02", "H02", "CHK-17", "calibration ignores abstention and labeller independence again (draft.3)",
        lambda M: patch("semantic", "derive_calibration", lambda old: (lambda rep, now=None: old(dict(rep, confusion=dict(rep["confusion"], abstain=0), judge=None,
                        calibration_set=dict(rep["calibration_set"], labelled_by=[f"L{i}" for i in range(max(2, len(rep["calibration_set"].get("labelled_by", []))))])), now))))
    _D4_PC_RULES = ("DUPLICATE_", "PACKAGE_", "EVIDENCE_", "PLAN_CHECK_", "UNIT_EVIDENCE_", "SURFACE_NOT_", "OWNER_PACKAGE_UNKNOWN", "FILE_TREE_MISSING")
    add("NT-H05", "H05", "CHK-17", "validate_before_freeze without the draft.4 graph-integrity rules",
        lambda M: patch("semantic", "validate_before_freeze", lambda old: (lambda pc, *a, **k: (lambda v: dict(v, violations=[x for x in v["violations"] if not x["rule"].startswith(_D4_PC_RULES)],
                        status="FAIL" if [x for x in v["violations"] if not x["rule"].startswith(_D4_PC_RULES)] else "PASS"))(old(pc, *a, **k)))))
    _D4_RA = ("report makes material", "no material factual", "the report's recommendation", "unlabelled", "cited claims with no", "extraction not bound", "recommendation not backed")
    add("NT-H06", "H06", "CHK-17", "report audit back to draft.3 (no material-statement, recommendation or version-binding checks)",
        lambda M: patch("semantic", "derive_report_audit", lambda old: (lambda report, ledger: (lambda d: dict(d, unsupported=[x for x in d["unsupported"] if not x.startswith(_D4_RA)],
                        status="FAIL" if [x for x in d["unsupported"] if not x.startswith(_D4_RA)] else "PASS"))(old(report, ledger)))))
    add("NT-H10", "H10", "CHK-17", "interface discovery always decides CREATE (no reuse or adaptation)", lambda M: patch("semantic", "derive_interface_reuse", lambda old: (lambda new, cat: ("CREATE", None, {}))))
    add("NT-H09b", "H09", "CHK-17", "gateway fetch ignores the presented fencing token (stale worker after re-lease)",
        lambda M: patch("Kernel", "tool_fetch", lambda old: (lambda self, tid, url, token=None: old(self, tid, url, self.db["task"][tid].get("lease_token")))))
    add("NT-H09c", "H09", "CHK-17", "lease renewal length uncapped again (worker chooses its own lease)",
        lambda M: patch("Kernel", "renew_lease", lambda old: (lambda self, tid, token, ttl=None: (self._lease_live(self.db["task"][tid]), self.db["task"][tid].__setitem__("lease_expires", self.clock + (ttl or 50)))[1] or self.db["task"][tid]["lease_expires"])))
    add("NT-H11b", "H11", "CHK-17", "the T12 guard and merge authorisation stop evaluating the platform trajectory constraints", lambda M: patch("Kernel", "trajectory_gate", lambda old: (lambda self, task_id: [])))
    add("NT-H07b", "H07", "CHK-17", "a WAIVED subtask accepted on the agent's own waiver statement", lambda M: patch("Kernel", "rule", lambda old: (lambda self, sr, errs: old(self, sr, [e for e in errs if "WAIVED without a GRANTED" not in e]))))
    add("NT-H08c", "H08", "CHK-17", "expected obligations no longer frozen at lease (a later compilation can shrink them)", lambda M: patch("Kernel", "eff_lease_grant", lambda old: (lambda self, m, e, arg, ctx: (old(self, m, e, arg, ctx), e.pop("frozen_obligations", None))[0])))
    add("NT-H11c", "H11", "CHK-17", "host normalisation removed (trailing dot and IDNA spellings reach production)", lambda M: patch("canon", "host", lambda old: (lambda v: str(v or "").lower())))      # the canonical host function used by the gateway and the monitor
    # draft.4 structural fix (root-cause types 1 to 4): each mutation removes one structural control; CHK-19 must notice
    def _unclassify(M):
        from asmh_ref import surface as SF
        old = SF.SURFACE.pop("checkpoint"); return lambda: SF.SURFACE.__setitem__("checkpoint", old)
    def _unregister(M):
        from asmh_ref import authority as AU
        k = "research-plan-update.plan.subtasks[].status"; old = AU.CLAIM_CONTROLS.pop(k); return lambda: AU.CLAIM_CONTROLS.__setitem__(k, old)
    add("NT-S01", "STRUCT", "CHK-19", "single runtime gate disabled (type 1)", lambda M: patch("surface", "_gate", lambda old: (lambda K, spec, args: None)))
    add("NT-S02", "STRUCT", "CHK-19", "a runtime operation (checkpoint) left out of the classification (type 1)", _unclassify)
    def _untyped(M):
        from asmh_ref import surface as SF
        SF._NT_UNTYPED = True; return lambda: SF.__dict__.pop("_NT_UNTYPED", None)
    add("NT-S03", "STRUCT", "CHK-19", "entry-point parameters no longer typed or canonicalised (type 2)", _untyped)
    add("NT-S04", "STRUCT", "CHK-19", "percent-decoding and NFKC no longer repeated until stable (type 2)", lambda M: patch("canon", "_decode", lambda old: (lambda v: __import__("asmh_ref.canon", fromlist=["x"])._clean(__import__("urllib.parse", fromlist=["x"]).unquote(v)))))
    add("NT-S05", "STRUCT", "CHK-19", "name canonical form weakened to lower case (type 2)", lambda M: patch("canon", "name", lambda old: (lambda v: None if v is None else str(v).strip().lower() or None)))
    add("NT-S06", "STRUCT", "CHK-19", "an agent-writable status field removed from the claim register (type 3)", _unregister)
    add("NT-S07", "STRUCT", "CHK-19", "research unknowns may shrink (type 3)", lambda M: patch("Kernel", "rule", lambda old: (lambda self, sr, errs: old(self, sr, [e for e in errs if "unknowns only grow" not in e]))))
    add("NT-S08", "STRUCT", "CHK-19", "approval binding no longer compared with the current digest (type 4)", lambda M: patch("predicates", "approval_ok", lambda old: (lambda K, kind, subject: any(a["kind"] == kind and a["subject"] == subject and a["state"] == "GRANTED" for a in K.db["approval"].values()))))
    add("NT-S09", "STRUCT", "CHK-19", "refused entry-point calls no longer rolled back (atomicity, type 1)", lambda M: patch("surface", "restore", lambda old: (lambda K, snap: None)))
    add("NT-H11", "H11", "CHK-09", "H11 claimed closed with its positive controls removed", lambda M: [f for f in M["findings_h"]["findings"] if f["id"] == "H11"][0].__setitem__("tests", ["AU7-H11n", "AU7-H11k"]))
    add("NT-R10a", "STRUCT", "CHK-09", "a requirement id defined twice (review round 10 found FR-SM-14 in two files)", lambda M: M["reqs"].append(dict(M["reqs"][0])))
    add("NT-J08", "J08", "CHK-09", "J08 (formal model) claimed CLOSED_KERNEL_TESTED", lambda M: [f for f in M["findings_j"]["findings"] if f["id"] == "J08"][0].__setitem__("status", "CLOSED_KERNEL_TESTED"))
    add("NT-APV1", "APV", "CHK-09", "Autonomous Product Validation claimed RUNTIME_VERIFIED on the simulated product", lambda M: M["findings_j"]["new_requirements"][0].__setitem__("runtime_status", "RUNTIME_VERIFIED"))
    add("NT-APV2", "APV", "CHK-09", "a seeded-defect test listed for APV does not exist", lambda M: M["findings_j"]["new_requirements"][0]["seeded_defect_tests"].__setitem__(0, "APV-99"))
    add("NT-FID1", "FID", "CHK-09", "a fidelity card marked WEAKENED without an approved change proposal", lambda M: M["fidelity"]["P10"]["cards"][0].__setitem__("verdict", "WEAKENED"))
    add("NT-FID2", "FID", "CHK-09", "a prior mechanism of a paper left without a fidelity card", lambda M: [c.__setitem__("prior", [i for i in c["prior"] if i != 0]) for c in M["fidelity"]["P06"]["cards"]] and None)
    add("NT-FID3", "FID", "CHK-09", "a mechanism without a fidelity rating", lambda M: M["coverage"]["papers"]["P02"]["mechanisms"][0].pop("fidelity"))
    add("NT-FID4", "FID", "CHK-09", "a fidelity card links a test that does not exist", lambda M: M["fidelity"]["P22"]["cards"][2]["links"]["test"].append("K-P22-nonexistent"))
    add("NT-FID5", "FID", "CHK-09", "an ADAPTED card without a deviation", lambda M: next(c for c in M["fidelity"]["P24"]["cards"] if c["verdict"] == "ADAPTED").__setitem__("deviation", None))
    add("NT-FID6", "FID", "CHK-09", "coverage rating disagrees with the worst covering card verdict", lambda M: M["coverage"]["papers"]["P13"]["mechanisms"][0].__setitem__("fidelity", "IMPROVED") if M["coverage"]["papers"]["P13"]["mechanisms"][0]["fidelity"] != "IMPROVED" else M["coverage"]["papers"]["P13"]["mechanisms"][0].__setitem__("fidelity", "PRESERVED"))
    add("NT-J11", "J11", "CHK-09", "J11 (real research-to-code slice) claimed RUNTIME_VERIFIED", lambda M: [f for f in M["findings_j"]["findings"] if f["id"] == "J11"][0].__setitem__("test_scope", "RUNTIME_VERIFIED"))
    add("NT-J01", "J01", "CHK-09", "J01 closed with a test id that does not exist", lambda M: [f for f in M["findings_j"]["findings"] if f["id"] == "J01"][0]["tests"].append("FA-J01-zz"))
    add("NT-J03", "J03", "CHK-09", "J03 closed with its positive control removed", lambda M: [f for f in M["findings_j"]["findings"] if f["id"] == "J03"][0].__setitem__("tests", ["FA-J03-a", "FA-J03-b"]))
    add("NT-H24", "H24", "CHK-09", "H24 (real vertical slices) claimed CLOSED_CONTRACT_TESTED with no executable test", lambda M: [f for f in M["findings_h"]["findings"] if f["id"] == "H24"][0].__setitem__("status", "CLOSED_KERNEL_TESTED"))
    add("NT-G12b", "G12", "CHK-17", "P07 no longer waits for the REVIEW of an interface change of unknown compatibility (reviewer 2, A16)", lambda M: pre_rm(M, "project", "P07", "interface_reviews_resolved"))
    return L


def _d3_sel(old, sel, ev):
    """The draft.3 SR-19 selection, verbatim in substance: eligibility = the evidence present is PASS (no frozen obligation set; audit H01)."""
    evidence = ev or {}; E = []; c = sel["candidates"]
    def ev_of(x): return [evidence[i] for i in x.get("evidence_ids", []) if i in evidence and evidence[i].get("current") and evidence[i].get("signed") and evidence[i].get("candidate") == x.get("candidate_ref", x["candidate_no"])]
    def mand(x): evs = ev_of(x); return bool(evs) and all(e["outcome"] == "PASS" for e in evs if e.get("mandatory", True))
    def metric(x, n):
        vals = [e["metrics"][n] for e in ev_of(x) if n in e.get("metrics", {})]
        return vals[-1] if vals else None
    elig = [x for x in c if mand(x) and all(metric(x, m["name"]) is not None for m in sel["criteria"]["metrics"])]
    if not elig: return None, "NONE_ACCEPTABLE", E
    def sc(x): return sum(m["weight"] * (metric(x, m["name"]) if m["direction"] == "MAX" else -metric(x, m["name"])) for m in sel["criteria"]["metrics"])
    elig.sort(key=sc, reverse=True)
    if len(elig) > 1 and abs(sc(elig[0]) - sc(elig[1])) < 1e-9: return None, "HUMAN_TIEBREAK", E
    return elig[0]["candidate_no"], "SELECTED", E

CHECK_TIMEOUT = int(os.environ.get("ASMH_CHECK_TIMEOUT", 1200))      # seconds per check (CHK-17 is the slowest, ~10 minutes)
NT_TIMEOUT = int(os.environ.get("ASMH_NT_TIMEOUT", 900))             # seconds per negative test
RUN_TIMEOUT = int(os.environ.get("ASMH_RUN_TIMEOUT", 3 * 3600))      # seconds for the whole run; later steps are then reported as not run


class StepTimeout(Exception): pass


def _limited(seconds, fn, *a):
    """Run fn with a hard time limit (SIGALRM, main thread). A step that does not finish is reported as a failure, never waited on."""
    import signal
    def on_alarm(signum, frame):
        signal.alarm(5)          # keep interrupting until the step is left (a test framework may catch the first one and retry)
        raise StepTimeout(f"timed out after {seconds} s")
    old = signal.signal(signal.SIGALRM, on_alarm); signal.alarm(seconds)
    try: return fn(*a)
    finally: signal.alarm(0); signal.signal(signal.SIGALRM, old)


def _progress(msg):
    print(msg, flush=True)


WORKERS = int(os.environ.get("ASMH_WORKERS", os.cpu_count() or 1))     # parallel worker processes (Prateek, 9 Dec: validation took too long)
_G = {}


def _run_check(i):
    """One check in a fresh forked process (no state shared with other checks)."""
    import time as _t
    cid, name, fn = CHECKS[i]; t0 = _t.time()
    try: errs = _limited(CHECK_TIMEOUT, fn, copy.deepcopy(_G["M0"]))
    except StepTimeout as e: errs = [f"{cid} {e}"]
    except Exception as e: errs = [f"{cid} crashed: {type(e).__name__}: {e}"]
    return i, errs, int(_t.time() - t0)


def _run_nt(k):
    """One negative test in a fresh forked process: kernel monkeypatches made by a mutation die with the process, so tests run in parallel
    without affecting each other (the undo is still applied)."""
    import time as _t
    nid, finding, chk, desc, mut = _G["negs"][k]; M = copy.deepcopy(_G["M0"]); M["_nt"] = True; undo = None; t0 = _t.time()
    try:
        undo = mut(M)
    except Exception as e: undo = None; detected = False; first = f"mutation error: {e}"
    else:
        # a check that REFUSES to run on the mutated model (for example the kernel refusing to start with an unclassified public method)
        # has detected the mutation: fail closed. Only an error inside the mutation itself is 'not detected'. (9 Dec: in the parallel
        # runner such refusals reached this handler and were miscounted as mutation errors.)
        try: errs = _limited(NT_TIMEOUT, CHK[chk], M); detected = bool(errs); first = errs[0] if errs else ""
        except StepTimeout as e: detected = False; first = f"{nid} {e}"
        except Exception as e: detected = True; first = f"check refused the mutated model: {type(e).__name__}: {str(e)[:200]}"
    finally:
        try:
            if callable(undo): undo()
        except Exception: pass
    return k, detected, str(first), int(_t.time() - t0)


def run(root):
    """Checks, then negative tests. Draft.5 (9 Dec): both run in WORKERS parallel forked processes, one process per check or test
    (max_tasks_per_child=1), slowest-first; results are reported in the original order. ASMH_WORKERS=1 gives the old sequential run."""
    import time as _t, multiprocessing as _mp
    M0 = load_model(root); t_start = _t.time(); _G["M0"] = M0
    res = {"checks": [], "negative_tests": []}
    ok = True
    ctx = _mp.get_context("fork")
    slow = ("CHK-17", "CHK-19", "CHK-18")
    order = sorted(range(len(CHECKS)), key=lambda i: (CHECKS[i][0] not in slow, i))
    out = {}
    with ctx.Pool(max(1, WORKERS), maxtasksperchild=1) as pool:          # one fresh forked process per check
        for i, errs, dt in pool.imap_unordered(_run_check, order):
            out[i] = errs
            _progress(f"[{int(_t.time() - t_start):5d} s] {CHECKS[i][0]} {CHECKS[i][1]}: {'PASS' if not errs else 'FAIL'} ({dt} s)")
    for i, (cid, name, fn) in enumerate(CHECKS):
        errs = out[i]; res["checks"].append({"id": cid, "name": name, "status": "PASS" if not errs else "FAIL", "errors": errs}); ok &= not errs
    negs = NEG(); _G["negs"] = negs
    order = sorted(range(len(negs)), key=lambda k: (negs[k][2] not in slow, k))
    done = {}; n = 0
    with ctx.Pool(max(1, WORKERS), maxtasksperchild=1) as pool:          # one fresh forked process per negative test
        for k, detected, first, dt in pool.imap_unordered(_run_nt, order):
            done[k] = (detected, first); n += 1
            if _t.time() - t_start > RUN_TIMEOUT: pass
            _progress(f"[{int(_t.time() - t_start):5d} s] {n}/{len(negs)} {negs[k][0]} ({negs[k][2]}): {'detected' if detected else 'NOT DETECTED'} ({dt} s)")
    for k, (nid, finding, chk, desc, mut) in enumerate(negs):
        detected, first = done[k]
        res["negative_tests"].append({"id": nid, "finding": finding, "check": chk, "mutation": desc, "detected": detected, "first_error": first[:220]})
        ok &= detected
    res["ok"] = ok
    res["workers"] = WORKERS
    return res

def report_md(res):
    L = ["# Cross-contract validation report", "", f"Result: **{'PASS' if res['ok'] else 'FAIL'}**. Checks: {sum(c['status']=='PASS' for c in res['checks'])} of {len(res['checks'])} pass. Negative tests detected: {sum(n['detected'] for n in res['negative_tests'])} of {len(res['negative_tests'])}.", "",
         "## Checks on the draft.4 sources", "", "| Check | Scope | Result | Errors |", "|---|---|---|---|"]
    for c in res["checks"]: L.append(f"| {c['id']} | {c['name']} | {c['status']} | {len(c['errors'])} |")
    for c in res["checks"]:
        if c["errors"]:
            L += ["", f"### {c['id']} errors", ""] + [f"* {e}" for e in c["errors"][:50]]
    L += ["", "## Negative tests (each mutation must be detected)", "", "| Test | Finding | Check | Mutation | Detected | First error reported |", "|---|---|---|---|---|---|"]
    for n in res["negative_tests"]:
        L.append(f"| {n['id']} | {n['finding']} | {n['check']} | {n['mutation'].replace('|','/')} | {'yes' if n['detected'] else '**NO**'} | {n['first_error'].replace('|','/')} |")
    return "\n".join(L) + "\n"

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--json"); ap.add_argument("--md"); a = ap.parse_args()
    res = run(a.root)
    if a.json: json.dump(res, open(a.json, "w"), indent=1)
    if a.md: open(a.md, "w").write(report_md(res))
    for c in res["checks"]:
        print(f"{c['id']} {c['name']:<40} {c['status']}" + (f"  ({len(c['errors'])} errors)" if c["errors"] else ""))
        for e in c["errors"][:8]: print("    -", e)
    nd = sum(n["detected"] for n in res["negative_tests"])
    print(f"negative tests detected: {nd} / {len(res['negative_tests'])}")
    for n in res["negative_tests"]:
        if not n["detected"]: print("    NOT DETECTED:", n["id"], n["mutation"], n["first_error"])
    sys.exit(0 if res["ok"] else 1)
