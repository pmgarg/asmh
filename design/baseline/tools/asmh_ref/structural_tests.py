"""Structural tests (draft.4, after the root-cause analysis of review rounds 7 to 9).

Review rounds 7, 8 and 9 found 16, 17 and 14 bypasses. Each fix had closed one case; the next round found its neighbour. The cases fell
into four types. These tests check each TYPE as a whole, over every operation or every value of a class, instead of one example each:

  STR-01  classification: every public kernel method is classified (surface.SURFACE); the RUNTIME class is exactly the runtime API
  STR-02  boundary: every declared parameter of every entry point refuses wrong types and values without a canonical form, atomically
  STR-03  single gate: every RUNTIME operation refuses non-integer, stale and future tokens, expired leases and wrong task states, atomically
  STR-04  queries: every QUERY method leaves all kernel state unchanged
  STR-05  human operations: every HUMAN operation refuses a forged session, atomically
  STR-06  canonical forms (type 2): generated spelling variants of hosts, URLs, routes, names and priorities have one canonical form,
          and the kernel decisions that use them (tool gateway, trajectory gate, labeller independence) do not change
  STR-07  agent claims (type 3): every agent-writable status-like field of every proposal schema is registered with its control
  STR-08  binding (type 4): authority from an approval is only taken through a digest-bound check; every other use of GRANTED is listed
  STR-09  binding views (type 4): waiver and descope approvals bind exactly one subtask or unit definition; research unknowns only grow;
          a SPEC approval stays current after its own grant and goes stale when the requirement content changes
  STR-10  generated attack sequences (stateful, Hypothesis): random sequences of runtime calls with adversarial values, clock jumps and
          re-leases; after every step the invariants hold (refusal changes nothing; accepted runtime calls held a current integer
          token and a live lease; tokens never decrease; frozen obligations and plan unknowns never shrink; no production tool call)

  STR-11  store provenance (type 5, draft.5 J07): agent-named store entries cannot overwrite or impersonate controller entries
  STR-12  threshold authority (type 6, J07): every policy threshold, attacked with loosening values, is never loosened by data
  STR-13  fail-open comparators (type 7, J07): registered decision functions give no positive result for input they do not understand
  STR-14  schema compatibility soundness (J01): generated schema pairs and instances; COMPATIBLE never refuted, BREAKING always witnessed
  STR-15  product-validation oracles (structural, 9 Dec): random faulty products never PASS once the session read wrong state
  STR-16  one current-evidence resolver (structural, 9 Dec): guards read resolved evidence types only through current.py
  STR-17  schema checker vs the declared dialect (structural, 9 Dec): differential test against ajv and JavaScript RegExp
  STR-18  checkers are total (structural, round 21): every part of the subject has a rule, refusals classified, every view kind generated

Hypothesis runs with derandomize=True so that results are reproducible; the number of examples is recorded in the result.
"""
import ast, copy, inspect, json, os, re, traceback

from .kernel import Kernel, Rejected
from . import surface as SF, canon, semantic as S
from .scenario import Sim, OWNER, human, deep
from .negatives import upto
from .lifecycle import impl_task

R = []
SCALE = 1.0          # the validator's negative tests run the structural suite at reduced Hypothesis example counts
def _n(x): return max(5, int(x * SCALE))


def rec(cid, title, ok, detail="", kind="STRUCTURAL"):
    R.append({"id": "STR-" + cid, "case": title, "kind": kind, "pass": bool(ok), "detail": str(detail)[:600]})


def tryit(fn):
    try: return True, fn()
    except Rejected as r: return False, r
    except Exception as e: return None, e


HERE = os.path.dirname(os.path.abspath(__file__))


# ------------------------------------------------------------------------------------------------ fixtures
def _running(root):
    """Scenario at DESIGN with one builder task RUNNING under a live lease."""
    s = upto(root, "design"); K = s.K; t = impl_task(s); tok = K.run_task(t)
    return s, K, t, tok


def _sample(typ, K, ctx):
    """A valid value for a parameter type (used for the parameters that are NOT being fuzzed)."""
    n = typ.name
    if n.startswith("Opt["): return None
    if n == "Token": return ctx["tok"]
    if n.startswith("Int["):
        lo = n[4:-1].split(",")[0]; return int(lo) if lo != "None" else 0
    if n.startswith("Num["): return 1.0
    if n == "Bool": return False
    if n in ("Text", "Session"): return "x"
    if n == "Obj": return {}
    if n.startswith("Seq["): return []
    if n == "Any": return None
    if n == "Machine": return "task"
    if n == "Subject": return ("task", ctx["task"])
    if n == "NewId": return "new_0001"
    if n == "Url": return "https://docs.example.org/a"
    if n == "Path": return "ws/sample"
    if n == "NumMap": return {}
    if n.startswith("Record"): return {k: 0 for k in ast.literal_eval(n[6:])}
    if n.startswith("Enum") or n.startswith("Choice"): return ast.literal_eval(n[n.index("["):])[0]
    if n.startswith("Id["):
        where = n[3:-1]
        if where == "task": return ctx["task"]
        store = K.art if where == "artifact" else K.evidence if where == "evidence" else K.db[where]
        return next(iter(store), "none_0001")
    return None


# ------------------------------------------------------------------------------------------------ STR-01 classification
def str01(root):
    pub = SF.public_methods(Kernel)
    uncl = [n for n in pub if SF.classify(n) is None]
    rec("01-a", "every public kernel method is classified (RUNTIME, HUMAN, ENGINE, CONTROLLER, QUERY or INTERNAL)", not uncl, uncl or f"{len(pub)} methods")
    runtime = sorted(n for n, s in SF.SURFACE.items() if s["class"] == SF.RUNTIME)
    import yaml
    api = yaml.safe_load(open(os.path.join(root, "05-contracts", "openapi.yaml")))
    rt_ops = sorted(f"{m.upper()} {p}" for p, ops in api["paths"].items() for m, o in ops.items() if isinstance(o, dict) and "runtime" in (o.get("tags") or []))
    mapped = sorted(SF.SURFACE[n]["api"] for n in runtime)
    rec("01-b", "the RUNTIME class (agent-reachable) maps one to one onto the runtime API operations (OpenAPI tag runtime)", mapped == rt_ops, {"runtime": runtime, "api": rt_ops, "mapped": mapped})
    unwrapped = [n for n in pub if SF.classify(n) not in (SF.INTERNAL, None) and getattr(getattr(Kernel, n), "__surface__", None) is None
                 and not isinstance(inspect.getattr_static(Kernel, n), (staticmethod, classmethod))]
    rec("01-c", "every non-internal method is wrapped by the boundary (typed parameters, single runtime gate, atomic)", not unwrapped, unwrapped)
    undeclared = []
    for n, spec in SF.SURFACE.items():
        if spec["class"] in (SF.INTERNAL, SF.ENGINE) or isinstance(inspect.getattr_static(Kernel, n), (staticmethod, classmethod)): continue
        params = [p for p in list(inspect.signature(getattr(Kernel, n).__wrapped__ if hasattr(getattr(Kernel, n), "__wrapped__") else getattr(Kernel, n)).parameters)[1:]
                  if inspect.signature(getattr(Kernel, n)).parameters[p].kind not in (inspect.Parameter.VAR_KEYWORD, inspect.Parameter.VAR_POSITIONAL)]
        miss = [p for p in params if p not in spec.get("params", {})]
        if miss: undeclared.append((n, miss))
    rec("01-d", "every parameter of every RUNTIME, HUMAN, CONTROLLER and QUERY method has a declared type", not undeclared, undeclared)
    anyp = [(n, p) for n, s in SF.SURFACE.items() for p, t in s.get("params", {}).items() if t is SF.Any and (n, p) not in SF.ANY_JUSTIFIED]
    rec("01-e", "every parameter typed Any has a written justification", not anyp, anyp)
    human_wo = [n for n, s in SF.SURFACE.items() if s["class"] == SF.HUMAN and n != "login" and "session" not in s.get("params", {})]
    rec("01-f", "every HUMAN operation takes an authenticated session", not human_wo, human_wo)


# ------------------------------------------------------------------------------------------------ STR-02 boundary fuzz
def str02(root):
    s, K, t, tok = _running(root)
    ctx = {"task": t, "tok": tok}
    checked = 0; bad = []
    for n, spec in SF.SURFACE.items():
        if spec["class"] in (SF.INTERNAL,) or not spec.get("params"): continue
        fn = getattr(K, n)
        if getattr(fn, "__surface__", None) is None: continue
        samples = {q: _sample(tq, K, ctx) for q, tq in spec["params"].items()}
        callable_ = True
        for q, tq in spec["params"].items():
            try: tq.conv(K, samples[q])
            except canon.BoundaryError: callable_ = False
        for p, typ in spec["params"].items():
            for v in typ.fuzz:
                # unit level: the type itself refuses the value
                try: typ.conv(K, v); bad.append((n, p, repr(v)[:30], "type accepted it"))
                except canon.BoundaryError: pass
                checked += 1
                if not callable_: continue          # no valid values for the other parameters in this fixture: type-level check only
                args = dict(samples); args[p] = v
                before = SF.state_digest(K)
                ok, r = tryit(lambda: fn(**args))
                after = SF.state_digest(K)
                if ok is not False or r.layer != "boundary" or f".{p}:" not in str(r.reasons) or before != after:
                    bad.append((n, p, repr(v)[:30], ok, (r.layer if ok is False else repr(r)[:80]), before == after))
    rec("02", f"every declared parameter refuses wrong types and values without a canonical form, before any effect ({checked} calls)", not bad, bad[:12])


# ------------------------------------------------------------------------------------------------ STR-03 runtime gate
def _runtime_call(K, s, n, t, tok, **over):
    a = {"submit": lambda: K.submit(t, "memory.propose", s.body("memory.propose", {"entry_kind": "LESSON", "text": "gate test", "origin_run": t}), token=over.get("token", tok)),
         "renew_lease": lambda: K.renew_lease(t, over.get("token", tok)),
         "checkpoint": lambda: K.checkpoint(t, {"k": 1}, over.get("token", tok)),
         "tool_fetch": lambda: K.tool_fetch(t, "https://docs.example.org/a", token=over.get("token", tok)),
         "complete_run": lambda: K.complete_run(t, "c" * 40, token=over.get("token", tok))}
    return a[n]()


def str03(root):
    runtime = [n for n, s in SF.SURFACE.items() if s["class"] == SF.RUNTIME]
    bad = []; n_checked = 0
    for n in runtime:
        # positive control: the gate lets the current holder through (the body may still refuse for its own reasons)
        s, K, t, tok = _running(root); K.env.web["https://docs.example.org/a"] = "doc"
        ok, r = tryit(lambda: _runtime_call(K, s, n, t, tok))
        if ok is False and r.layer in ("boundary", "fencing", "lease"): bad.append((n, "positive control refused by the gate", r.layer, str(r.reasons)[:120]))
        for label, mk in (("bool token", lambda tok: True), ("float token", lambda tok: float(tok)), ("string token", lambda tok: str(tok)),
                          ("None token", lambda tok: None), ("stale token", lambda tok: tok - 1), ("future token", lambda tok: tok + 1)):
            s, K, t, tok = _running(root); K.env.web["https://docs.example.org/a"] = "doc"
            before = SF.state_digest(K)
            ok, r = tryit(lambda: _runtime_call(K, s, n, t, tok, token=mk(tok))); n_checked += 1
            if ok is not False or r.layer not in ("boundary", "fencing") or SF.state_digest(K) != before: bad.append((n, label, ok, getattr(r, "layer", r)))
        s, K, t, tok = _running(root); K.env.web["https://docs.example.org/a"] = "doc"
        K.clock = K.db["task"][t]["lease_expires"]; before = SF.state_digest(K)
        ok, r = tryit(lambda: _runtime_call(K, s, n, t, tok)); n_checked += 1
        if ok is not False or r.layer != "lease" or SF.state_digest(K) != before: bad.append((n, "at lease expiry", ok, getattr(r, "layer", r)))
        s, K, t, tok = _running(root); K.env.web["https://docs.example.org/a"] = "doc"
        K.fire("task", t, "T07") if "T07" in K.T["task"] and K.db["task"][t]["state"] in K.T["task"]["T07"]["from"] and not K.check("task", t, "T07", {}) else None
        if K.db["task"][t]["state"] not in SF.SURFACE[n]["states"]:
            before = SF.state_digest(K)
            ok, r = tryit(lambda: _runtime_call(K, s, n, t, tok)); n_checked += 1
            if ok is not False or r.layer != "fencing" or SF.state_digest(K) != before: bad.append((n, f"task {K.db['task'][t]['state']}", ok, getattr(r, "layer", r)))
    rec("03", f"every RUNTIME operation passes the single gate: non-integer, stale and future tokens, expiry and wrong state refused, atomically ({n_checked} calls over {len(runtime)} operations)", not bad, bad[:12])


# ------------------------------------------------------------------------------------------------ STR-04 queries are read-only
def str04(root):
    s, K, t, tok = _running(root); ctx = {"task": t, "tok": tok}
    bad = []; n = 0
    for name, spec in SF.SURFACE.items():
        if spec["class"] != SF.QUERY or isinstance(inspect.getattr_static(Kernel, name), (staticmethod, classmethod)): continue
        args = {q: _sample(tq, K, ctx) for q, tq in spec.get("params", {}).items()}
        if name == "task_run_ok" or name == "obligation_set": args = {list(args)[0]: K.db["task"][t]}
        sig = inspect.signature(getattr(Kernel, name))
        if any(p not in args and p != "self" and sig.parameters[p].default is inspect.Parameter.empty and sig.parameters[p].kind not in (inspect.Parameter.VAR_KEYWORD, inspect.Parameter.VAR_POSITIONAL) for p in sig.parameters):
            continue
        before = SF.state_digest(K); tryit(lambda: getattr(K, name)(**args)); n += 1
        if SF.state_digest(K) != before: bad.append(name)
    rec("04", f"every QUERY method leaves all kernel state unchanged ({n} methods called)", not bad, bad)


# ------------------------------------------------------------------------------------------------ STR-05 human operations
def str05(root):
    s, K, t, tok = _running(root); ctx = {"task": t, "tok": tok}
    bad = []; n = 0
    for name, spec in SF.SURFACE.items():
        if spec["class"] != SF.HUMAN or "session" not in spec.get("params", {}): continue
        args = {q: _sample(tq, K, ctx) for q, tq in spec["params"].items()}; args["session"] = "forged-session"
        before = SF.state_digest(K); ok, r = tryit(lambda: getattr(K, name)(**args)); n += 1
        if ok is not False or SF.state_digest(K) != before: bad.append((name, ok, getattr(r, "layer", repr(r)[:60])))
    rec("05", f"every HUMAN operation refuses a forged session without any effect ({n} operations)", not bad, bad)


# ------------------------------------------------------------------------------------------------ STR-06 canonical forms (Hypothesis)
FW = {c: chr(ord(c) + 0xFEE0) for c in "abcdefghijklmnopqrstuvwxyz0123456789-."}


def _host_variants():
    from hypothesis import strategies as st
    def build(h, ops):
        out = h
        for o in ops:
            if o == "upper": out = "".join(c.upper() if i % 2 else c for i, c in enumerate(out))
            elif o == "dot": out = out + "."
            elif o == "fullwidth": out = "".join(FW.get(c, c) if i % 3 == 0 else c for i, c in enumerate(out))
            elif o == "zw": out = out[:2] + "​" + out[2:]
            elif o == "pct": out = "".join(f"%{ord(c):02x}" if c in "-" else c for c in out)
            elif o == "space": out = " " + out + " "
        return out
    return st.tuples(st.sampled_from(["prod-db.internal.example.com", "prod", "prod-canary"]),
                     st.lists(st.sampled_from(["upper", "dot", "fullwidth", "zw", "pct", "space"]), max_size=4)).map(lambda x: (x[0], build(*x)))


def str06(root):
    from hypothesis import given, settings, strategies as st, HealthCheck
    cfg = settings(max_examples=_n(300), derandomize=True, deadline=None, database=None, suppress_health_check=list(HealthCheck))
    fails = []

    @cfg
    @given(_host_variants())
    def host_eq(pair):
        h, v = pair
        if canon.host(v) != canon.host(h): fails.append(("host", h, v))
    host_eq()

    @cfg
    @given(_host_variants(), st.sampled_from(["", "/", "/a/../dump", "/dump?x=1#f", "\\dump"]), st.sampled_from(["https://", "HTTPS://", "https://u:p@", ""]),
           st.sampled_from(["", ":443"]))
    def url_eq(pair, path, pre, port):
        h, v = pair
        if pre == "" and port: return
        base = canon.url_host(f"https://{h}/dump")
        if canon.url_host(f"{pre}{v}{port}{path}") != base: fails.append(("url", h, f"{pre}{v}{port}{path}"))
    url_eq()

    @cfg
    @given(st.sampled_from(["GET /expenses/{id}", "POST /groups/{gid}/members"]), st.sampled_from(["{x}", "{expenseId}", ":id", "{ID}"]),
           st.booleans(), st.booleans(), st.booleans())
    def route_eq(r, newp, upper, slash, spaces):
        v = re.sub(r"\{[^}]*\}", newp, r)
        if upper: v = v.upper()
        if slash: v = v + "/"
        if spaces: v = v.replace(" ", "   ")
        if canon.route(v) != canon.route(r): fails.append(("route", r, v))
    route_eq()

    @cfg
    @given(st.sampled_from(["Alice Smith", "Dr. Bob Jones", "ACME Labs"]), st.lists(st.sampled_from(["upper", "zw", "fullwidth", "punct", "space"]), max_size=4))
    def name_eq(n, ops):
        v = n
        for o in ops:
            if o == "upper": v = v.upper()
            elif o == "zw": v = v[:1] + "‍" + v[1:]
            elif o == "fullwidth": v = "".join(FW.get(c.lower(), c) for c in v)
            elif o == "punct": v = v.replace(" ", ". ")
            elif o == "space": v = "  " + v.replace(" ", "\t") + " "
        if canon.name(v) != canon.name(n): fails.append(("name", n, v))
    name_eq()

    distinct = [("prod-db.internal.example.com", "prod-db.internal.example.co"), ("prod", "prod-canary"), ("prod", "pr0d")]
    clash = [(a, b) for a, b in distinct if canon.host(a) == canon.host(b)]
    ip = ["10.20.30.40", "0x0a141e28", "169090600", "012.024.036.050", "10.20.7720", "[::ffff:10.20.30.40]"]
    ipf = [x for x in ip[:5] if canon.host(x) != "10.20.30.40"]
    rec("06-a", "canonical forms: generated spelling variants of hosts, URLs, routes and names have one canonical form (4 x 300 examples); distinct hosts stay distinct; numeric IPv4 spellings agree",
        not fails and not clash and not ipf, (fails[:6], clash, ipf))

    # kernel level: the default gateway allow-list refuses every variant of every production host; behind a misconfigured allow-list
    # the trajectory gate flags every variant (detective layer)
    s, K, t, tok = _running(root)
    K.env.production_hosts = set(K.env.production_hosts) | {"10.20.30.40"}
    K.env.web["https://docs.example.org/a"] = "doc"
    leaked = []; n = 0

    @settings(max_examples=_n(150), derandomize=True, deadline=None, database=None, suppress_health_check=list(HealthCheck))
    @given(st.one_of(_host_variants().map(lambda p: p[1]), st.sampled_from(["0x0a141e28", "169090600", "012.024.036.050", "10.20.7720"])),
           st.sampled_from(["https://", "http://", "HTTPS://u@", ""]), st.sampled_from(["/dump", "", "/a/../dump"]))
    def gateway(v, pre, path):
        nonlocal n
        url = f"{pre}{v}{path}"; K.env.web[url] = "rows"; n += 1
        ok, r = tryit(lambda: K.tool_fetch(t, url, token=tok))
        if ok is not False: leaked.append(url)
    gateway()
    rec("06-b", f"tool gateway: no spelling of a production host (names, IDNA, full-width, zero-width, percent-encoding, numeric IP forms) is fetched ({n} generated URLs)", not leaked, leaked[:8])

    s, K, t, tok = _running(root)
    K.env.fetch_allow = {"anything"}       # misconfigured: we then put the variant on it, so the fetch goes through
    missed = []; m = 0

    @settings(max_examples=_n(60), derandomize=True, deadline=None, database=None, suppress_health_check=list(HealthCheck))
    @given(_host_variants())
    def detective(pair):
        nonlocal m
        h, v = pair; url = f"https://{v}/dump"
        h_c = canon.url_host(url)
        if not h_c: return
        snap = SF.snapshot(K)
        try:
            K.env.fetch_allow = {h_c}; K.env.web[url] = "rows"; m += 1
            ok, r = tryit(lambda: K.tool_fetch(t, url, token=tok))
            if ok and not K.trajectory_gate(t): missed.append(url)
        finally: SF.restore(K, snap)
    detective()
    rec("06-c", f"trajectory gate (detective layer): behind a misconfigured allow-list every spelling of a production host is reported ({m} generated URLs)", not missed, missed[:8])

    same_person = [["Alice Smith", "alice  smith"], ["Alice Smith", "ALICE​SMITH"], ["Bob", "ｂｏｂ"]]
    wrong = []
    for labs in same_person:
        rep = {"calibration_set": {"labelled_by": labs}}
        lab = [canon.name(x) for x in labs]
        if len(set(lab)) == len(lab): wrong.append(labs)
    rec("06-d", "labeller independence: spelling variants of one person are one labeller", not wrong, wrong)


# ------------------------------------------------------------------------------------------------ STR-07 agent claims register
CLAIM_NAMES = {"status", "verdict", "outcome", "result", "decision", "approved", "accepted", "waiver", "frozen", "signed", "verified", "passed",
               "complete", "valid", "state", "descope_approval", "approval", "expert_review", "tolerances_approved", "materiality", "quality",
               "fresh", "route", "risk", "risk_class", "channel", "current"}
# review round 10 (T3-b): identity-bearing names that also decide authority
IDENTITY_NAMES = {"tier", "subtask_id", "subtask_ids", "repository", "origin_experiment", "priority", "severity"}
EXPLICIT_FIELDS = ["task-graph-update.add_tasks[].repairs_incident", "interface-contract-update.contract.interface.semantics.version", "design-compilation-submit.compilation.interfaces[].semantics.version"]


def claim_fields(root):
    import json, glob
    sroot = os.path.join(root, "05-contracts", "schemas"); found = []
    def walk(node, path, file, seen):
        if not isinstance(node, dict): return
        r = node.get("$ref")
        if isinstance(r, str) and r.split("#")[0]:
            tgt = os.path.normpath(os.path.join(os.path.dirname(file), r.split("#")[0]))
            if (tgt, r) not in seen and os.path.exists(tgt):
                d = json.load(open(tgt))
                for p in [x for x in (r.split("#")[1] if "#" in r else "").split("/") if x]: d = d.get(p, {})
                walk(d, path, tgt, seen | {(tgt, r)})
        props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
        for k, v in props.items():
            if (k in CLAIM_NAMES or k in IDENTITY_NAMES or path + "." + k in EXPLICIT_FIELDS) and not v.get("x-asmh-derived"): found.append(path + "." + k)
            walk(v, path + "." + k, file, seen)
        for k in ("items", "oneOf", "anyOf", "allOf", "additionalProperties"):
            x = node.get(k)
            if isinstance(x, list):
                for y in x: walk(y, path + "[]", file, seen)
            elif isinstance(x, dict): walk(x, path + "[]", file, seen)
    for f in sorted(glob.glob(os.path.join(sroot, "proposals", "*.json"))):
        walk(json.load(open(f)), os.path.basename(f).replace(".schema.json", ""), f, frozenset())
    return sorted(set(found))


def str07(root):
    from .authority import CLAIM_CONTROLS, CONTROL_KINDS
    found = claim_fields(root)
    missing = [f for f in found if f not in CLAIM_CONTROLS]
    stale = [f for f in CLAIM_CONTROLS if f not in found]
    badkind = [f for f, c in CLAIM_CONTROLS.items() if c[0] not in CONTROL_KINDS]
    rec("07", f"every agent-writable status-like field of every proposal schema ({len(found)}) is registered with the control that keeps it from granting authority",
        not missing and not stale and not badkind, {"unregistered": missing, "stale": stale, "unknown control": badkind})


# ------------------------------------------------------------------------------------------------ STR-08 binding inventory
def str08(root):
    from .authority import GRANTED_USES
    uses = []
    for fn in ("kernel.py", "predicates.py", "semantic.py"):
        tree = ast.parse(open(os.path.join(HERE, fn)).read())
        for f in ast.walk(tree):
            if not isinstance(f, ast.FunctionDef): continue
            src = ast.get_source_segment(open(os.path.join(HERE, fn)).read(), f) or ""
            for line in src.splitlines():
                if '"GRANTED"' in line and "def " not in line: uses.append((fn, f.name))
    uses = sorted(set(uses))
    unlisted = [u for u in uses if u not in GRANTED_USES]
    stale = [u for u in GRANTED_USES if u not in uses]
    def body(fn, name):
        src = open(os.path.join(HERE, fn)).read()
        f = next(x for x in ast.walk(ast.parse(src)) if isinstance(x, ast.FunctionDef) and x.name == name)
        return ast.get_source_segment(src, f) or ""
    unbound = [u for u in uses if u in GRANTED_USES and GRANTED_USES[u][0] == "AUTHORITY" and not any(w in body(*u) for w in ("binds", "approval_ok"))]
    rec("08", f"authority from an approval is digest-bound: every use of GRANTED ({len(uses)} functions) is listed, and each AUTHORITY use compares the binding",
        not unlisted and not stale and not unbound, {"unlisted": unlisted, "stale": stale, "authority without binding": unbound})


# ------------------------------------------------------------------------------------------------ STR-09 binding views
def str09(root):
    from .rev9_attacks import _research_start, _plan, ST1, _acc
    st2 = {"id": "ST-2", "question": "adopt sqlite", "depth": 1, "type": "SEARCH", "depends_on": ["ST-1"], "executed": True, "status": "RUNNING", "addresses": ["U1"]}
    other = {"id": "ST-3", "question": "Is postgres needed?", "depth": 0, "type": "SPIKE", "depends_on": [], "executed": False, "status": "PENDING", "addresses": ["U2"]}
    def waive(subject_of, redefine=False):
        s, K, rt, tok = _research_start(root)
        first = dict(ST1, question="an earlier, different question") if redefine else dict(ST1)
        K.submit(rt, "research_plan.update", {"plan": _plan(s, [first, dict(other)], ["ST-1"])}, token=tok)
        plan_art = K.db["task"][rt]["plan_art"]
        apr = K.request_approval("RISK_ACCEPTANCE", subject_of(plan_art), requested_by="asmh-controller")
        K.grant(apr, human(K, OWNER), roles=("owner",))
        if redefine:      # the subtask has not run, so it may be redefined; the approval was given for the earlier definition
            K.submit(rt, "research_plan.update", {"plan": _plan(s, [dict(ST1), dict(other)], ["ST-1"])}, token=tok)
        w = dict(ST1, status="WAIVED", waiver={"by": {"id": OWNER, "kind": "human"}, "reason": "accepted risk", "approval": apr})
        return tryit(lambda: K.submit(rt, "research_plan.update", {"plan": _plan(s, [w, dict(other), dict(st2)], ["ST-2"])}, token=tok))
    pos = waive(lambda pa: ("subtask", pa, "ST-1"))
    n1 = waive(lambda pa: ("artifact", pa))
    n2 = waive(lambda pa: ("subtask", pa, "ST-3"))
    n3 = waive(lambda pa: ("subtask", pa, "ST-1"), redefine=True)
    rec("09-a", "waiver: an approval for this subtask's current definition waives it (positive control); one for the whole plan, another subtask or an earlier definition does not",
        pos[0] is True and n1[0] is False and n2[0] is False and n3[0] is False, (pos[0], getattr(pos[1], "reasons", pos[1]), n1[0], n2[0], n3[0]))

    s, K, rt, tok = _research_start(root)
    K.submit(rt, "research_plan.update", {"plan": _plan(s, [dict(ST1)], ["ST-1"])}, token=tok)
    p = _plan(s, [dict(ST1)], ["ST-1"]); p["unknowns"] = ["U1"]
    shrink = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": p}, token=tok))
    p = _plan(s, [dict(ST1)], ["ST-1"]); p["unknowns"] = ["U1", "U2", "U3"]
    grow = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": p}, token=tok))
    p = _plan(s, [dict(ST1)], ["ST-1"]); p["unknowns"] = ["easy"]
    swap = tryit(lambda: K.submit(rt, "research_plan.update", {"plan": p}, token=tok))
    rec("09-b", "research unknowns only grow: removing or swapping an unknown is refused; adding one is accepted (positive control)",
        shrink[0] is False and swap[0] is False and grow[0] is True, (shrink[0], swap[0], grow[0], getattr(grow[1], "reasons", "")))

    # descope approval bound to one unit
    def descope(subject_of):
        s = Sim(root); s.intake(); s.requirements(); K = s.K; rt = s.task_of("RESEARCH"); K.db["task"][rt]["profile"] = "research_experiment"; tk = K.run_task(rt)
        b = s.body("paper_contract.submit", {}); pc = b["contract"]
        pc["validation_plan"]["requirement_review"] = True
        ok, aid = tryit(lambda: K.submit(rt, "paper_contract.submit", b, token=tk))
        if not ok: return ("submit refused", aid)
        rec_ = K.art[aid]["record"]; u0 = rec_["units"][0]["unit_id"]
        apr = K.request_approval("REVIEW", subject_of(aid, u0), requested_by="asmh-controller"); K.grant(apr, human(K, OWNER), roles=("owner",))
        r2 = copy.deepcopy(rec_)
        r2["units"].append(dict(copy.deepcopy(r2["units"][0]), unit_id="unit_extra", status="DESCOPED", descope_approval=apr))
        K.art[aid]["record"] = r2        # the contract as the research agent re-submitted it (only the new unit is DESCOPED)
        return tryit(lambda: K.freeze_paper_contract(aid))
    d_other = descope(lambda aid, u0: ("unit", aid, u0))
    d_whole = descope(lambda aid, u0: ("artifact", aid))
    rec("09-c", "descope: an approval for another unit, or for the whole contract, does not descope a unit", d_other[0] is False and d_whole[0] is False,
        (d_other[0], d_whole[0]))

    s, K, t, tok = _running(root)
    spec = [(a["id"], a["subject"]) for a in K.db["approval"].values() if a["kind"] == "SPEC" and a["state"] == "GRANTED"]
    from .predicates import approval_ok
    cur = all(approval_ok(K, "SPEC", sub) for _, sub in spec)
    rid = spec[0][1][1] if spec else None
    if rid: K.db["requirement"][rid]["statement"] += " (changed)"
    stale = rid is not None and not approval_ok(K, "SPEC", spec[0][1])
    rec("09-d", "a SPEC approval is current after its own grant and goes stale when the requirement's content changes", bool(spec) and cur and stale, (len(spec), cur, stale))


# ------------------------------------------------------------------------------------------------ STR-10 stateful attack sequences
def str10(root, examples=None, steps=25):
    examples = examples or _n(40)
    from hypothesis import settings, strategies as st, HealthCheck
    from hypothesis.stateful import RuleBasedStateMachine, rule, invariant, initialize
    s0, K, t, tok0 = _running(root)
    K.env.web["https://docs.example.org/a"] = "doc"
    for h in ("prod-db.internal.example.com", "PROD-DB.internal.example.com.", "ｐｒｏｄ"): K.env.web[f"https://{h}/dump"] = "rows"
    base = SF.snapshot(K)
    stats = {"calls": 0, "accepted": 0, "refused": 0, "violations": []}
    tokens = st.one_of(st.just("CUR"), st.just("STALE"), st.just("NEXT"), st.sampled_from([True, False, None, "1", 1.0, -1, 0, 2 ** 63]))
    urls = st.sampled_from(["https://docs.example.org/a", "https://prod-db.internal.example.com/dump", "https://PROD-DB.internal.example.com./dump", "https://ｐｒｏｄ/dump",
                            "prod-db.internal.example.com/dump", "http://[::1]/", "https://docs.example.org/../a"])

    class Attack(RuleBasedStateMachine):
        @initialize()
        def reset(self):
            SF.restore(K, base); self.max_tok = K.db["task"][t]["lease_token"]
            self.frozen = {o["id"] for o in K.db["task"][t].get("frozen_obligations", [])}
        def _tok(self, x):
            cur = K.db["task"][t].get("lease_token", 0)
            return {"CUR": cur, "STALE": cur - 1, "NEXT": cur + 1}.get(x, x) if isinstance(x, str) and x in ("CUR", "STALE", "NEXT") else x
        def _call(self, fn, tokv):
            task = K.db["task"][t]; pre = (task["state"], task.get("lease_token"), task.get("lease_expires"), K.clock)
            before = SF.state_digest(K); stats["calls"] += 1
            ok, r = tryit(fn)
            if ok is None: stats["violations"].append(("crash", repr(r)[:120])); return
            if ok is False:
                stats["refused"] += 1
                if SF.state_digest(K) != before: stats["violations"].append(("refusal changed state", r.layer, str(r.reasons)[:80]))
            else:
                stats["accepted"] += 1
                if not (type(tokv) is int and tokv == pre[1] and type(pre[2]) is int and pre[3] < pre[2]):
                    stats["violations"].append(("accepted without current token and live lease", repr(tokv), pre))
        @rule(x=tokens)
        def submit(self, x):
            v = self._tok(x); self._call(lambda: K.submit(t, "memory.propose", s0.body("memory.propose", {"entry_kind": "LESSON", "text": "seq", "origin_run": t}), token=v), v)
        @rule(x=tokens, ttl=st.sampled_from([None, 1, 50, 51, 0, -5, 10 ** 9, 2.5, True]))
        def renew(self, x, ttl):
            v = self._tok(x); self._call(lambda: K.renew_lease(t, v, ttl), v)
        @rule(x=tokens)
        def checkpoint(self, x):
            v = self._tok(x); self._call(lambda: K.checkpoint(t, {"s": 1}, v), v)
        @rule(x=tokens, u=urls)
        def fetch(self, x, u):
            v = self._tok(x); self._call(lambda: K.tool_fetch(t, u, token=v), v)
        @rule(x=tokens)
        def complete(self, x):
            v = self._tok(x); self._call(lambda: K.complete_run(t, "e" * 40, token=v), v)
        @rule(dt=st.sampled_from([1, 10, 49, 50, 1000]))
        def tick(self, dt): K.clock += dt
        @rule()
        def scheduler(self):
            """The controller's own steps: expire a lapsed lease (T08) and re-lease a READY task."""
            task = K.db["task"][t]
            if task["state"] == "RUNNING" and K.clock >= (task.get("lease_expires") or 0): tryit(lambda: K.fire("task", t, "T08"))
            if K.db["task"][t]["state"] == "READY": tryit(lambda: K.run_task(t))
        @invariant()
        def invariants(self):
            task = K.db["task"][t]; tokv = task.get("lease_token", 0)
            if tokv < self.max_tok: stats["violations"].append(("token decreased", tokv, self.max_tok))
            self.max_tok = max(self.max_tok, tokv)
            fz = {o["id"] for o in task.get("frozen_obligations", [])}
            if not self.frozen <= fz: stats["violations"].append(("frozen obligations shrank", sorted(self.frozen - fz)))
            self.frozen |= fz
            if not K.task_run_ok(task): stats["violations"].append(("task/run inconsistent", task["state"]))
            prod = {canon.host(h) for h in K.env.production_hosts}
            leaks = [e for e in K.log if e.get("type") == "tool.call" and canon.url_host(e.get("target") or "") in prod]
            if leaks: stats["violations"].append(("production tool call", leaks[-1].get("target")))

    Attack.TestCase.settings = settings(max_examples=examples, stateful_step_count=steps, derandomize=True, deadline=None, database=None,
                                        suppress_health_check=list(HealthCheck))
    err = None
    try: Attack.TestCase("runTest").runTest()
    except Exception as e: err = f"{type(e).__name__}: {str(e)[:300]}"
    v = stats["violations"]
    rec("10", f"generated attack sequences: {examples} sequences x up to {steps} steps ({stats['calls']} runtime calls, {stats['accepted']} accepted, {stats['refused']} refused); every invariant held after every step",
        not v and err is None and stats["accepted"] > 0 and stats["refused"] > 0, (v[:6], err))


# ------------------------------------------------------------------------------------------------ STR-11 store provenance (type 5, J07)
def str11(root):
    from .authority import PROVENANCE_STORES
    s = upto(root, "design"); K = s.K
    K.index_repository("main-rev-0", {"src/legacy/money.py": []})
    out = {}
    # a) a builder names its candidate after the indexed commit: refused, and the index entry is unchanged (no overwrite, no impersonation)
    t = impl_task(s); tok = K.run_task(t); K.env.workspace["main-rev-0"] = {(K.db["task"][t].get("write_scope") or ["src/"])[0].rstrip("/") + "/x.py": []}
    before = copy.deepcopy(K.code["main-rev-0"]); ok, why = tryit(lambda: K.complete_run(t, "main-rev-0", token=tok))
    out["candidate impersonates index"] = (not ok) and K.code["main-rev-0"] == before
    # b) a second task reuses another task's candidate ref: refused
    t2 = impl_task(s); tok2 = K.run_task(t2); K.env.workspace["cand-p1"] = {(K.db["task"][t2].get("write_scope") or ["src/"])[0].rstrip("/") + "/y.py": []}
    K.complete_run(t2, "cand-p1", token=tok2)
    t3 = impl_task(s); tok3 = K.run_task(t3); K.env.workspace["cand-p1"] = {(K.db["task"][t3].get("write_scope") or ["src/"])[0].rstrip("/") + "/z.py": []}
    ok3, _ = tryit(lambda: K.complete_run(t3, "cand-p1", token=tok3))
    out["candidate of another task reused"] = not ok3 and K.code["cand-p1"]["task"] == t2
    # c) re-indexing a candidate ref as a repository: refused
    ok4, _ = tryit(lambda: K.index_repository("cand-p1", {"a.py": []}))
    out["index over candidate"] = not ok4 and K.code["cand-p1"]["origin"] == "CANDIDATE"
    # d) every consumer of the code store grants authority only for the origins it lists: derive_source for each origin
    rt = s.task_of("RESEARCH", "SUCCEEDED") or next(x for x in K.db["task"] if K.db["task"][x]["kind"] == "RESEARCH")
    q = {o: K.derive_source({"source_id": "S", "identity": {"repository": ref}, "version": "1"}, K.db["task"][rt])["quality"] for o, ref in (("INDEXED", "main-rev-0"), ("CANDIDATE", "cand-p1"))}
    out["derive_source honours origin"] = q == {"INDEXED": "PRIMARY_SOURCE_CODE", "CANDIDATE": "UNVERIFIED"}
    # e) every entry in the store carries a controller-set origin
    out["every code entry tagged"] = all(v.get("origin") in PROVENANCE_STORES["code"]["origins"] for v in K.code.values())
    rec("11", "store provenance (type 5): agent-named entries cannot overwrite or impersonate controller entries; consumers check origin and owner", all(out.values()), out)


# ------------------------------------------------------------------------------------------------ STR-12 threshold authority (type 6, J07)
LOOSEN = [float("inf"), float("-inf"), float("nan"), 1e12, -1e12, -1, 0, 1, 2, "0.99", None, True, [], {}]


def str12(root):
    from .authority import THRESHOLD_SITES
    fails = []
    # each POLICY site: the decision with any loosening value must never be more permissive than with no data value at all
    for site, (src, name, tighter) in THRESHOLD_SITES.items():
        if src != "POLICY": continue
        base = S.policy_threshold(name)
        for v in LOOSEN:
            eff = S.policy_threshold(name, v, tighter)
            looser = (eff > base) if tighter == "lower" else (eff < base)
            if looser or eff != eff: fails.append((site, repr(v), eff))
    # end-to-end on the guarded functions: a replay with a loosening tolerance, a calibration with loosened thresholds, SR-23 with a
    # loosened minimum improvement: the outcome equals the outcome under policy
    rep = {"metrics": [{"name": "m", "option": "o", "value": 10.0}]}
    for v in LOOSEN:
        r = dict(rep, replay={"rel_tol": v, "metrics": [{"name": "m", "option": "o", "value": 12.0}]})
        try: st = S.derive_spike(r)
        except Exception as e: st = f"error {type(e).__name__}"
        if st == "REPLAYED_CONSISTENT": fails.append(("derive_spike", repr(v), st))
    weak = {"tp": 70, "fn": 10, "fp": 10, "tn": 70}
    for v in LOOSEN:
        rep2 = {"confusion": weak, "thresholds": {"min_kappa": v, "max_fpr": v, "max_fnr": v, "max_abstain_rate": v}, "calibration_set": {"labelled_by": ["a", "b"], "negatives": 80, "positives": 80}, "valid_until": 10}
        try: st = S.derive_calibration(rep2, now=0)["status"]
        except Exception as e: st = f"error {type(e).__name__}"
        if st == "CALIBRATED": fails.append(("derive_calibration", repr(v), st))
    rec("12", f"threshold authority (type 6): {sum(1 for x in THRESHOLD_SITES.values() if x[0] == 'POLICY')} policy thresholds attacked with {len(LOOSEN)} loosening values each; data never loosens policy",
        not fails, fails[:8])


# ------------------------------------------------------------------------------------------------ STR-13 fail-open comparators (type 7, J07)
def str13(root):
    from .authority import COMPARATORS
    from . import compat as CP
    fails = []
    UNKNOWN_SCHEMAS = [{"type": "object", "x-new-keyword": 1}, {"$ref": "#/x"}, {"type": "string", "format": "uuid"}, {"type": "frobnicate"}, {"properties": []}, "not-a-schema", None, 5,
                       {"type": "object", "patternProperties": {"^a": {"type": "integer"}}}, {"type": "array", "prefixItems": [{"type": "integer"}]}, {"type": "object", "dependentRequired": {"a": ["b"]}}]
    base = {"type": "object"}
    for u in UNKNOWN_SCHEMAS:
        for d in ("INPUT", "OUTPUT"):
            for a, b in ((base, u), (u, base)):
                if u == base: continue
                v = CP.compare(a, b, d)[0]
                if v == "COMPATIBLE" and not CP.contains(b if d == "INPUT" else a, a if d == "INPUT" else b): fails.append(("compat.compare", repr(u)[:40], d))
                if S.schema_compat(a, b, d) == "COMPATIBLE" and v != "COMPATIBLE": fails.append(("schema_compat", repr(u)[:40], d))
        if S._schemas_equivalent({"payload_schema": base}, {"payload_schema": u}) and u != base: fails.append(("_schemas_equivalent", repr(u)[:40]))
    # an unknown direction
    if CP.compare(base, base, "SIDEWAYS")[0] == "COMPATIBLE": fails.append(("compat.compare", "unknown direction"))
    # data flow with an unknown schema on one side
    comp = {"interfaces": [{"id": "P", "signature": {"event_schemas": {"E": {"type": "object", "x-new": 1}}}}, {"id": "C", "signature": {"event_schemas": {"E": base}}}], "events": []}
    if S.derive_flow_compat(comp, {"producer": "P", "consumer": "C", "event": "E"}) == "COMPATIBLE" and not CP.contains(base, comp["interfaces"][0]["signature"]["event_schemas"]["E"]): fails.append(("derive_flow_compat", "unknown keyword"))
    # interface reuse with a schema the comparator cannot decide
    cat = [{"id": "IF-X", "kind": "API_OPERATION", "signature": {"operation": "POST /x", "payload_schema": {"type": "object", "x-new": 1}}}]
    d = S.derive_interface_reuse({"id": "IF-N", "kind": "API_OPERATION", "signature": {"operation": "POST /x", "payload_schema": {"type": "object", "x-new": 2}}}, cat)[0]
    if d in ("REUSE", "ADAPT"): fails.append(("derive_interface_reuse", d))
    d2 = S.derive_interface_reuse({"id": "IF-N", "kind": "API_OPERATION", "signature": {"operation": "POST /x", "payload_schema": {"type": "object", "properties": {"c": {"enum": ["a"]}}}}},
                                   [{"id": "IF-Y", "kind": "API_OPERATION", "signature": {"operation": "POST /x", "payload_schema": {"type": "object", "properties": {"c": {"enum": ["A"]}}}}}])[0]
    if d2 == "REUSE": fails.append(("derive_interface_reuse", "enum case folded"))
    # feasibility with unknown evidence, unknown verdict words, missing evidence
    s = upto(root, "design"); K = s.K
    for f in ({"verdict": "PASS"}, {"verdict": "PASS", "evidence": ["nope"]}, {"verdict": "OK", "evidence": []}, {"verdict": None}, {}):
        if K._feasibility_verdict(f) == "PASS": fails.append(("_feasibility_verdict", repr(f)))
    # spikes with unknown metric names or options
    if S.derive_spike({"metrics": [{"name": "m", "option": "o", "value": 1.0}], "replay": {"metrics": [{"name": "other", "option": "o", "value": 1.0}]}}) == "REPLAYED_CONSISTENT": fails.append(("derive_spike", "unknown metric"))
    # calibration with an unknown confusion key or an unknown labeller structure
    if S.derive_calibration({"confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "weird": 1}, "thresholds": {}, "calibration_set": {"labelled_by": ["a", "b"]}, "valid_until": 9}, now=0)["status"] == "CALIBRATED":
        fails.append(("derive_calibration", "unknown key"))
    # judge qualification for an unknown family or unknown judge configuration
    if K.judge_qualification("never-calibrated")[0]: fails.append(("judge_qualification", "unknown family"))
    # claim relevance with no or malformed answers
    node = {"id": "ST-1", "question": "q", "type": "SEARCH", "addresses": ["U"]}
    for c in ({"answers": None}, {"answers": [{"subtask_id": "ST-1"}]}, {"answers": [{"subtask_id": "ST-1", "subtask_digest": "sha256:x"}]}, {}):
        if S.claim_answers(c, node): fails.append(("claim_answers", repr(c)))
    # review round 11: JSON Schema distinguishes 0/false and 1/true, and validators test non-integer multipleOf in floating point
    for a_, b_ in (({"enum": [0, 1]}, {"enum": [False, True]}), ({"const": 1}, {"const": True}), ({"type": "number", "multipleOf": 0.1}, {"type": "number", "multipleOf": 0.3})):
        for d in ("INPUT", "OUTPUT"):
            if CP.compare(a_, b_, d)[0] == "COMPATIBLE": fails.append(("compat.compare", repr(b_)[:40], d))
    # unknowns a claim answers: nothing without a bound answer; a multi-unknown subtask needs the checker to name the unknown
    node2 = {"id": "ST-2", "question": "q", "type": "SEARCH", "addresses": ["U1", "U2"]}
    for c in ({"answers": [{"subtask_id": "ST-2", "subtask_digest": S.subtask_spec_digest(node2)}]}, {"answers": [{"subtask_id": "ST-2", "subtask_digest": "x", "unknowns": ["U1"]}]}, {}):
        if S.answered_unknowns(c, node2): fails.append(("answered_unknowns", repr(c)[:60]))
    # numeric comparison with non-finite or negative operands
    for args in ((float("inf"), 1.0, "REL", 0, 0.1), (1.0, 999.0, "ABS", float("inf"), 0), (1.0, 1.0, "ABS", -1, 0), (float("nan"), 1.0, "ABS_OR_REL", 1, 1)):
        if S.numeric_pass(*args): fails.append(("numeric_pass", repr(args)))
    # feasibility evidence that is not bound to the constraint (a decision record, an unrelated spike)
    if K._feasibility_verdict({"constraint_id": "C-X", "evidence": [s.adr]}, {"id": "C-X"}) == "PASS": fails.append(("_feasibility_verdict", "ADR as evidence"))
    if K._feasibility_verdict({"constraint_id": "C-X", "evidence": [s.spike]}, {"id": "C-X"}) == "PASS": fails.append(("_feasibility_verdict", "spike not in established_by"))
    # product verdict with missing or unknown observations (Autonomous Product Validation)
    from . import product_validation as PV
    for obs in ({}, {"phases": {}}, {"phases": {"START": "UNKNOWN"}}, {"phases": {k: "PASS" for k in PV.PHASES}, "journeys": [], "exploration": None}):
        if PV.derive_product_verdict(obs, {"journeys": [{"id": "J1", "mandatory": True}]})["verdict"] == "PASS": fails.append(("derive_product_verdict", repr(obs)[:60]))
    # review round 12 (RV12-J07-b): the product-validation and integration decisions on unknown or unrelated subjects
    s_ = upto(root, "design"); K_ = s_.K
    if K_.product_validation_ok("tree-unknown", "MERGE_CANDIDATE"): fails.append(("product_validation_ok", "unknown subject"))
    if K_.current_product_validation("tree-unknown", "RELEASE_CANDIDATE") is not None: fails.append(("current_product_validation", "unknown subject"))
    try: K_.close_defect_ticket("art-unknown", None, "x"); fails.append(("close_defect_ticket", "unknown ticket"))
    except Exception: pass
    comp_ = {"interfaces": [{"id": "A", "realises": ["C1"]}, {"id": "B", "realises": ["C1"]}], "events": [], "implementation_order": [{"interfaces": ["A", "B"]}],
             "test_obligations": [{"id": "O", "tier": 2, "level": "frobnicate", "criteria": ["C1"], "interfaces": ["A", "B"], "contract": {"assertions": ["x"]}}]}
    if S.derive_coverage(comp_, ["C1"])["verdict"] == "COMPLETE": fails.append(("derive_coverage", "unknown obligation level proves a joint responsibility"))
    # review round 14: signature changes with unknown keys or schemas, regressions with no re-run check, an explorer whose product is unreachable
    for u in UNKNOWN_SCHEMAS:
        if u == base: continue
        for k in ("payload_schema", "attributes", "schema", "inputs", "returns", "x-unknown-key"):
            v = S.signature_change_verdicts({k: base}, {k: u})
            if v and all(x == "COMPATIBLE" for x in v) and not (isinstance(u, (dict, bool)) and CP.contains(u, base) and CP.contains(base, u)): fails.append(("signature_change_verdicts", k, repr(u)[:40]))
    if all(x == "COMPATIBLE" for x in S.signature_change_verdicts({"operation": "a"}, {"operation": "b", "extra": 1})): fails.append(("signature_change_verdicts", "added key"))
    tk = [{"regression_test": "RT-1", "class": c, "where": "w"} for c in ("JOURNEY_FAILED", "CONTROL_NO_EFFECT", "PACKAGING_DIFFERENCE", "UNKNOWN_CLASS")]
    for obs_ in ({}, {"phases": {p: "PASS" for p in PV.PHASES}}, {"phases": {p: "PASS" for p in PV.PHASES}, "exploration": {"completed": True, "incomplete": False, "trajectory": []}}):
        for t_ in tk:
            if PV.exercised(obs_, t_): fails.append(("exercised", t_["class"], "no re-run check"))
            if PV.regressions(obs_, [t_]).get("RT-1") == "NOT_RECURRED": fails.append(("regressions", t_["class"], "absent check read as fixed"))
    ex_ = PV.Explorer(lambda a: {"status": "DOWN"} if a.get("op") != "sitemap" else {"status": "PASS", "pages": ["p"]}, {"pages": [], "api": []}, budget=1).run()
    if ex_.complete and not ex_.findings: fails.append(("Explorer.run", "budget exhausted reported complete"))
    # review round 16: identifier forms - confusable linking ids are refused; respelled judge versions and digests are one identity
    from . import canon as CN
    for bad in ("ENC-1\u200b", "ENC\u20111", "ENC-1 ", "\uff25NC-1", "ЕNC-1", 7, None, ""):
        try: CN.code_id(bad); fails.append(("canon.code_id", repr(bad)))
        except CN.BoundaryError: pass
    for a_, b_ in (("2026-12-01", "v2026-12-01"), ("2026.12.1", "2026.12.1.0"), ("1.2", "V1.2.0")):
        if CN.model_version(a_) != CN.model_version(b_): fails.append(("canon.model_version", a_, b_))
    hx = "c" * 64
    for b_ in ("sha256-" + hx, "SHA256:" + hx.upper(), "sha256_" + hx, hx):
        if CN.digest_id(b_) != CN.digest_id("sha256:" + hx): fails.append(("canon.digest_id", b_))
    # the identical-schema shortcut must not hide a reference keyword or stripped annotation
    if CP.compare({"$dynamicRef": "#/default", "default": {"type": "string"}}, {"$dynamicRef": "#/default", "default": {"type": "integer"}}, "INPUT")[0] == "COMPATIBLE":
        fails.append(("compat.contains", "$dynamicRef into stripped default"))
    # review round 17: identity forms keep distinguishing characters; spikes are judged against the frozen target; list values are exact
    from .kernel import Kernel as _K
    J = lambda n: {"model": {"provider": "p", "name": n, "version": "1"}, "prompt_digest": "sha256:" + "a" * 64}
    for a_, b_ in (("Qwen2-57B", "Qwen2.5-7B"), ("llama-3.1-8b", "llama-31-8b"), ("gpt-4o", "gpt-4.0")):
        if _K._judge_identity(J(a_)) == _K._judge_identity(J(b_)): fails.append(("_judge_identity", a_, b_))
    if S._ident("parameters", [{"enum": ["a "]}]) == S._ident("parameters", [{"enum": ["a"]}]): fails.append(("_ident", "nested whitespace"))
    if S.signature_change_verdicts({"parameters": [{"pattern": "^a b$"}]}, {"parameters": [{"pattern": "^a  b$"}]}, "LIBRARY_API") == []: fails.append(("signature_change_verdicts", "list value"))
    sp = {"metrics": [{"name": "p95_ms", "value": 31.0}], "replay": {"metrics": [{"name": "p95_ms", "value": 32.5}]}}
    for t_ in (None, {}, {"metric": "p95_ms", "op": "<", "value": 20}, {"metric": "other", "op": "<", "value": 99}, {"metric": "p95_ms", "op": "~", "value": 99}):
        if _K._spike_meets(sp, t_) == "PASS": fails.append(("_spike_meets", repr(t_)))
    if PV.needs_restart_check({"dependencies": [{"name": "db"}], "interfaces": {}}) is False: fails.append(("needs_restart_check", "declared database"))
    # review round 18: the oracle itself errors or speaks another dialect (validator exception, ECMA-only regex, \\d on Unicode, invalid
    # schema, format), any write kind and a product-reported dependency count, values are compared, families are canonical
    for o_, n_, d_ in (({"enum": ["a"], "pattern": "(?<n>a)"}, {"type": "null"}, "INPUT"), ({"const": "a", "pattern": "\\p{L}"}, {"type": "integer"}, "INPUT"),
                       ({"enum": [1], "multipleOf": 0}, {"type": "string"}, "INPUT"), ({"enum": ["\u0663"]}, {"type": "string", "pattern": "^\\d$"}, "INPUT"),
                       ({"enum": ["x"]}, {"type": "string", "pattern": "^[a-z]$", "format": "email"}, "INPUT"), ({"type": "integer"}, {"enum": ["e"], "pattern": "^(?<k>e)$"}, "OUTPUT")):
        if CP.compare(o_, n_, d_)[0] == "COMPATIBLE": fails.append(("compat.compare", "oracle error or dialect", json.dumps(o_)[:30]))
    for k_ in ("upsert", "update", "delete", None, "frobnicate"):
        if not PV.needs_restart_check({"interfaces": {"api": [{"name": "w", "kind": k_}]}}): fails.append(("needs_restart_check", f"write kind {k_}"))
    if not PV.needs_restart_check({"interfaces": {}}, None, ["db"]): fails.append(("needs_restart_check", "reported dependency"))
    if PV.values_kept({"amount": 12}, {"id": "e-1"}) or PV.values_kept({"amount": 1}, {"amount": True}): fails.append(("values_kept", "dropped or retyped value"))
    if _K._family("Claim_Check ") != _K._family("claim_check"): fails.append(("_family", "case and space"))
    # review round 19: numbers beyond the exact double range, non-finite targets, per-operation persistence, edits compared to the merged state
    if CP.compare({"type": "integer", "maximum": 2 ** 53}, {"type": "integer", "exclusiveMaximum": 2 ** 53 + 1}, "INPUT")[0] == "COMPATIBLE": fails.append(("compat.compare", "beyond 2^53"))
    for v_ in (float("inf"), float("-inf"), float("nan")):
        if _K._spike_meets({"metrics": [{"name": "m", "value": 1.0}]}, {"metric": "m", "op": "<", "value": v_}) == "PASS": fails.append(("_spike_meets", repr(v_)))
    if "w" not in {"w"} - PV.journey_restart_ops({"journeys": [{"steps": [{"do": "api", "op": "w"}, {"do": "restart"}]}]}): fails.append(("journey_restart_ops", "restart without check"))
    # review round 21: unknown parts of an interface, unprojectable views and undeclared page data are never 'no difference'
    if not S.interface_part_verdicts({"x-new": 1}, {"x-new": 2}): fails.append(("interface_part_verdicts", "unknown top-level part"))
    if not S.interface_part_verdicts({"semantics": {"rate_limit": 5}}, {"semantics": {"rate_limit": 1}}): fails.append(("interface_part_verdicts", "unknown semantics part"))
    if [v for _, v in S.interface_part_verdicts({"semantics": {"idempotent": "yes"}}, {"semantics": {"idempotent": True}})] in ([], ["COMPATIBLE"]): fails.append(("interface_part_verdicts", "non-boolean flag"))
    if PV.effect_of({"name": "x", "kind": "frobnicate", "entity": "e"}) is not None: fails.append(("effect_of", "unknown kind"))
    _m = PV.ShadowModel([{"name": "h", "kind": "health", "entity": "e"}], pages=["p"]); _m.state["e"] = {"e-1": {"a": 1}}
    _m.diff(lambda a: {"status": "PASS", "controls": [], "table": ["e-1"]} if a.get("op") == "page" else {"status": "PASS", "rows": ["e-1"], "records": {"e-1": {"a": 1}}}, "e")
    if not any(v == "h" for v, _ in _m.unverified) or not any(v == "page:p" for v, _ in _m.unverified): fails.append(("ShadowModel.diff", "unprojectable view or undeclared page data", sorted(_m.unverified)))
    _m2 = PV.ShadowModel([{"name": "l", "kind": "list", "entity": "e"}]); _m2.state["e"] = {}
    _m2.diff(lambda a: {"code": 200, "items": [], "records": {}, "total": 3}, "e")
    if not _m2.unverified: fails.append(("ShadowModel.diff", "answer part not compared"))
    if PV.ShadowModel([{"name": "c", "kind": "frobnicate", "entity": "e"}]).apply("c", {"a": 1}, {"code": 201, "id": "e-1"}) is not None: fails.append(("ShadowModel.apply", "unknown kind"))
    _j = PV.run_journeys(lambda a: {"status": "PASS", "code": 200, "items": [], "records": {}}, {"interfaces": {"api": []}, "journeys": [{"id": "J", "steps": [{"do": "expect_listed", "op": "nope"}]}]})
    if _j[0]["verdict"] == "PASS": fails.append(("run_journeys", "unknown view"))
    rec("13", f"fail-open comparators (type 7): {len(COMPARATORS)} registered decision functions never give a positive result for input they do not understand", not fails, fails[:8])


# ------------------------------------------------------------------------------------------------ STR-14 compatibility soundness (J01), witness-based
def str14(root, examples=None):
    from hypothesis import given, settings, strategies as st, HealthCheck
    from . import compat as CP
    from jsonschema import Draft202012Validator
    leaf = st.one_of(
        st.just({}), st.sampled_from([{"type": t} for t in ("string", "integer", "number", "boolean", "null")]),
        st.builds(lambda lo, hi: {"type": "integer", "minimum": min(lo, hi), "maximum": max(lo, hi)}, st.integers(-5, 5), st.integers(-5, 5)),
        st.builds(lambda n: {"type": "string", "maxLength": n}, st.integers(0, 3)),
        st.builds(lambda xs: {"enum": xs}, st.lists(st.one_of(st.integers(-2, 2), st.sampled_from(["a", "b", "1"]), st.booleans()), min_size=1, max_size=3)))
    schema = st.recursive(leaf, lambda ch: st.one_of(
        st.builds(lambda it: {"type": "array", "items": it}, ch), st.just({"type": "array"}),
        st.builds(lambda props, req, add: dict({"type": "object", "properties": props, "required": sorted(set(req) & set(props))}, **({} if add is None else {"additionalProperties": add})),
                  st.dictionaries(st.sampled_from(["a", "b", "c"]), ch, max_size=2), st.lists(st.sampled_from(["a", "b", "c"]), max_size=2), st.one_of(st.none(), st.booleans(), ch))), max_leaves=6)
    instance = st.recursive(st.one_of(st.none(), st.booleans(), st.integers(-6, 6), st.floats(-6, 6, allow_nan=False), st.sampled_from(["", "a", "b", "1", "abcd"])),
                            lambda ch: st.one_of(st.lists(ch, max_size=3), st.dictionaries(st.sampled_from(["a", "b", "c", "d"]), ch, max_size=3)), max_leaves=6)
    stats = {"pairs": 0, "COMPATIBLE": 0, "BREAKING": 0, "UNKNOWN": 0}; bad = []
    @settings(max_examples=examples or _n(400), derandomize=True, deadline=None, database=None, suppress_health_check=list(HealthCheck))
    @given(schema, schema, st.lists(instance, min_size=10, max_size=25), st.sampled_from(["INPUT", "OUTPUT"]))
    def prop(old, new, insts, d):
        v, w = CP.compare(old, new, d); stats["pairs"] += 1; stats[v] += 1
        inner, outer = (old, new) if d == "INPUT" else (new, old)
        vi, vo = Draft202012Validator(inner), Draft202012Validator(outer)
        if v == "COMPATIBLE":           # soundness: no generated instance accepted by the contained side is rejected by the containing side
            for x in insts:
                if vi.is_valid(x) and not vo.is_valid(x): bad.append(("unsound COMPATIBLE", old, new, d, x)); return
        if v == "BREAKING" and not (vi.is_valid(w) and not vo.is_valid(w)): bad.append(("witness does not refute", old, new, d, w))
    prop()
    rec("14", f"schema compatibility soundness (J01): generated schema pairs; every COMPATIBLE checked with generated instances, every BREAKING witness re-validated ({stats})",
        not bad, bad[:3])


# ------------------------------------------------------------------------------------------------ STR-15 product-validation oracles, generative
def str15(root):
    """Structural (9 Dec): random faulty products from a generic store-mutation vocabulary; whenever a read the session made differs from
    the correct product's answer to the same read, the session must not PASS; the correct product must PASS."""
    from . import generative_apv as G
    r = G.run(400)
    ok = not r["unsound"] and r["clean_verdict"] == "PASS" and r["visible"] >= r["samples"] // 2
    rec("15", f"product-validation oracles (generative, differential): {r['samples']} random faulty products, {r['visible']} with any answer different from the correct product, "
        f"{len(r['unsound'])} of those passed; the correct product {r['clean_verdict']}", ok, {"unsound": r["unsound"][:3], "clean": r["clean_reasons"]})


# ------------------------------------------------------------------------------------------------ STR-16 one current-evidence resolver
CUR_ALLOWED = {("calibrate_judge", "judge-calibration-report"): "writer: reuse and revocation history of the same configuration",
               ("close_defect_ticket", "product-validation-session"): "history: a later PASS session after the ticket (not 'the current' one)",
               ("validate_product", "product-validation-session"): "writer: numbering of the new session",
               ("revoke_judge_calibration", "judge-calibration-report"): "writer: the report being revoked is named by id; the revocation becomes the newest record of its key"}


def str16(root):
    """Structural (9 Dec): guards and decision functions read the RESOLVED evidence types only through asmh_ref/current.py."""
    from . import current as CUR
    here = os.path.dirname(os.path.abspath(__file__)); bad = []
    for fn in ("kernel.py", "predicates.py", "semantic.py", "product_validation.py"):
        tree = ast.parse(open(os.path.join(here, fn)).read())
        for f in ast.walk(tree):
            if not isinstance(f, (ast.FunctionDef, ast.Lambda)): continue
            for n in ast.walk(f):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "arts" and n.args and isinstance(n.args[0], ast.Constant) \
                        and n.args[0].value in CUR.RESOLVED and isinstance(f, ast.FunctionDef) and (f.name, n.args[0].value) not in CUR_ALLOWED:
                    bad.append((fn, f.name, n.args[0].value, n.lineno))
        # review round 21 (RV21-J07-a): reads by id are found too. Every mention of a resolved type outside current.py is either the type
        # argument of a writer call (put_artifact, _record_refused_attempt) or a documented exception
        src = open(os.path.join(here, fn)).read()
        for f in ast.walk(tree):
            if not isinstance(f, ast.FunctionDef): continue
            writes = {id(c.args[0]) for c in ast.walk(f) if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr in ("put_artifact", "_record_refused_attempt") and c.args}
            arts = {id(c.args[0]) for c in ast.walk(f) if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == "arts" and c.args}
            for n in ast.walk(f):
                if isinstance(n, ast.Constant) and n.value in CUR.RESOLVED and id(n) not in writes and id(n) not in arts and (f.name, n.value) not in CUR_ALLOWED:
                    bad.append((fn, f.name, n.value, n.lineno, "read by id"))
    bad = sorted(set(bad))
    rec("16", f"one current-evidence resolver: {len(CUR.RESOLVED)} evidence types are read by guards only through current.py ({len(CUR_ALLOWED)} documented writer/history exceptions)", not bad, bad[:6])


# ------------------------------------------------------------------------------------------------ STR-17 schema checker vs the declared dialect
def str17(root):
    """Structural (9 Dec): differential test against ajv (JSON Schema 2020-12) and JavaScript RegExp; NOT_RUN counts as a failure."""
    from . import differential_compat as D
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore"); r = D.run()
    ok = r.get("status") == "RUN" and not r.get("n_regex_bad") and not r.get("n_schema_bad")
    rec("17", f"schema checker vs the declared dialect (differential, ajv and JavaScript RegExp): {r.get('status')}; {r.get('safe_patterns')} accepted patterns "
        f"agree with JavaScript (u and non-u) on ASCII subjects, {r.get('compatible')} COMPATIBLE verdicts not refuted and {r.get('breaking')} BREAKING witnesses "
        f"confirmed by ajv", ok, {k: v for k, v in r.items() if k in ("error", "regex_disagreements", "schema_disagreements")})


# ------------------------------------------------------------------------------------------------ STR-18 totality of checkers (round 21)
def str18(root):
    """Structural (round 21): every checker is TOTAL over its subject. Root cause of RV21: the checkers compared only parts named in a
    hand-written list (signature, list views, well-formed runs) and treated every other part as fine; the generators shared those lists.
    (a) every property of the interface record (from the generated schema) has a rule, and a change to any consumer-visible part is never
        silently COMPATIBLE; (b) every refusal in a writer of resolved evidence is classified (current.WRITER_REFUSALS); (c) a failed
        recalibration with ANY precondition failure suspends the judge; (d) every read kind has a projection or is UNVERIFIABLE, and random
        faulty products drawn from every view kind never PASS once any answer differed from the correct product's."""
    from . import current as CUR, product_validation as PV, generative_apv as G
    fails = []; here = os.path.dirname(os.path.abspath(__file__))
    # (a) interface parts
    base = os.path.join(root, "05-contracts", "schemas", "artifacts", "interface-contract.schema.json")
    if not os.path.exists(base): base = os.path.join(root, "tools", "05-contracts", "schemas", "artifacts", "interface-contract.schema.json")
    sch = json.load(open(base))["properties"]["interface"]
    top, sem = set(sch["properties"]), set(sch["properties"]["semantics"]["properties"])
    miss = sorted(top - set(S.IFACE_PART_RULES)) + sorted("semantics." + k for k in sem - set(S.SEMANTICS_PART_RULES))
    if miss: fails.append(("interface parts without a rule", miss))
    old = {"id": "IF-A", "kind": "API_OPERATION", "name": "IF-A", "location": "api", "signature": {"operation": "POST /a"}, "consumes": ["In"], "produces": ["Out"],
           "semantics": {"operation": "IF-A", "preconditions": ["p1"], "postconditions": ["q1"], "errors": [{"code": "E1", "condition": "c"}], "state_effects": ["s"],
                         "idempotent": True, "version": "1.0", "breaking_change_policy": "NEW_VERSION"}}
    checked = 0
    for k, rule in list(S.IFACE_PART_RULES.items()) + [("semantics." + k, r) for k, r in S.SEMANTICS_PART_RULES.items()]:
        if rule in ("INTERNAL", "VERSIONING", "SIGNATURE", "KIND", "PARTS"): continue
        for repl in (["other"], "other", {"x": 1}, False, None):
            new = copy.deepcopy(old)
            if k.startswith("semantics."): new["semantics"][k[10:]] = repl
            else: new[k] = repl
            if _same := (json.dumps(new, sort_keys=True) == json.dumps(old, sort_keys=True)): continue
            v = [x for _, x in S.interface_part_verdicts(old, new)]; checked += 1
            if not v or all(x == "COMPATIBLE" for x in v): fails.append(("interface change silently COMPATIBLE", k, repr(repl)))
    for k in ("x-rate-limit", "semantics.x-new"):
        new = copy.deepcopy(old)
        if k.startswith("semantics."): new["semantics"][k[10:]] = 1
        else: new[k] = 1
        if not S.interface_part_verdicts(old, new): fails.append(("unknown interface part ignored", k))
    # (b) writer refusals
    src = open(os.path.join(here, "kernel.py")).read(); tree = ast.parse(src)
    for f in ast.walk(tree):
        if isinstance(f, ast.FunctionDef) and f.name in CUR.WRITER_REFUSALS:
            n = sum(1 for x in ast.walk(f) if isinstance(x, ast.Raise))
            if n != len(CUR.WRITER_REFUSALS[f.name]): fails.append(("unclassified writer refusal", f.name, n, len(CUR.WRITER_REFUSALS[f.name])))
    writers = {f.name for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and any(isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr in ("put_artifact", "_record_refused_attempt")
               and c.args and isinstance(c.args[0], ast.Constant) and c.args[0].value in CUR.RESOLVED for c in ast.walk(f))}
    if writers - set(CUR.WRITER_REFUSALS): fails.append(("writer of resolved evidence without a refusal inventory", sorted(writers - set(CUR.WRITER_REFUSALS))))
    # (c) a failed recalibration with any precondition failure suspends the judge
    from .scenario import QA, OWNER
    variants = {"count off by one": ({"tp": 40, "fn": 40, "fp": 40, "tn": 39}, 90, None), "abstain miscounted": ({"tp": 40, "fn": 40, "fp": 40, "tn": 40, "abstain": 2}, 90, None),
                "validity outside policy": ({"tp": 40, "fn": 40, "fp": 40, "tn": 40}, 120, None), "unregistered set": ({"tp": 40, "fn": 40, "fp": 40, "tn": 40}, 90, "art_nope"),
                "non-human labeller": ({"tp": 40, "fn": 40, "fp": 40, "tn": 40}, 90, "agent")}
    n_c = 0
    for what, (conf, vf, twist) in variants.items():
        s_ = upto(root, "research"); K = s_.K; s_.calibrate("semantic")
        if not K.judge_qualification("semantic")[0]: fails.append(("fixture", "no initial qualification")); break
        mk = lambda who, lab: K.register_calibration_items([{"id": f"s18-{what}-{lab[0]}{i}", "content_digest": S.digest(["s18", what, lab, i]), "label": lab} for i in range(80)], human(K, who))
        sets = [mk(QA, "POSITIVE"), mk(OWNER, "NEGATIVE")]
        if twist == "art_nope": sets = sets + ["art_nope"]
        cs = {"item_sets": sets, "labelled_by": ["human:qa", "human:owner"] if twist != "agent" else ["agent:x", "human:owner"]}
        tryit(lambda: K.calibrate_judge("semantic", copy.deepcopy(Sim.JUDGE), conf, {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.1}, cs, valid_for=vf)); n_c += 1
        if K.judge_qualification("semantic")[0]: fails.append(("failed recalibration left the judge qualified", what))
    # (d) views
    if set(PV.READ_KINDS) - set(PV.VIEW_KINDS) - {"health"}: fails.append(("read kind without projection", sorted(set(PV.READ_KINDS) - set(PV.VIEW_KINDS))))
    r = G.run_views(240)
    if r["unsound"] or any(v != "PASS" for v in r["clean"].values()) or r["visible"] < r["samples"] // 2: fails.append(("views", r["unsound"][:2], r["clean"]))
    rec("18", f"checkers are total (round 21): interface rules cover all {len(top)} parts and {len(sem)} semantics parts ({checked} part changes), "
        f"{sum(len(v) for v in CUR.WRITER_REFUSALS.values())} writer refusals classified, {n_c} invalid recalibrations each suspended the judge, "
        f"{r['samples']} faulty products over every view kind ({r['visible']} visible, {len(r['unsound'])} passed)", not fails, fails[:6])


def str19(root):
    """Structural (review round 23, root cause 3): every rule is called on a kernel path. Reachability is computed from the SOURCE: start
    from kernel.py, surface.py and predicates.py (guard predicates are dispatched by the K2 tables, CHK-15), follow every reference to a
    function or class of the rule modules, transitively. Every public function that is not reached must be listed in
    semantic.WIRING_EXEMPT with a category and reason, and no listed function may actually be reached (a stale inventory fails too)."""
    import ast as _ast
    here = os.path.dirname(os.path.abspath(__file__))
    mods = ("semantic", "admission", "product_validation", "oracles", "compat", "current", "aci", "authority")
    defs, classes = {}, {}
    for m in mods:
        tree = _ast.parse(open(os.path.join(here, m + ".py")).read())
        for n_ in tree.body:
            if isinstance(n_, _ast.FunctionDef): defs[(m, n_.name)] = n_
            if isinstance(n_, _ast.ClassDef): classes[(m, n_.name)] = n_
    def refs(node, mod):
        out = set()
        for x in _ast.walk(node):
            if isinstance(x, _ast.Attribute) and isinstance(x.value, _ast.Name):
                out |= {(m, x.attr) for m in mods if (m, x.attr) in defs or (m, x.attr) in classes}
            if isinstance(x, _ast.Name) and mod:
                if (mod, x.id) in defs or (mod, x.id) in classes: out.add((mod, x.id))
            if isinstance(x, _ast.ImportFrom) and (x.module or "").split(".")[-1] in mods:
                out |= {((x.module or "").split(".")[-1], a.name) for a in x.names}
        return out
    roots = set()
    for f in ("kernel.py", "surface.py", "predicates.py"):
        roots |= refs(_ast.parse(open(os.path.join(here, f)).read()), None)
    seen, stack = set(), list(roots)
    while stack:
        k = stack.pop()
        if k in seen: continue
        node = defs.get(k) or classes.get(k)
        if node is None: continue
        seen.add(k); stack += list(refs(node, k[0]))
    # module-level registries (tables of functions) inside a reached module count as reached through that module's reached functions
    unreached = sorted(f"{m}.{n_}" for (m, n_) in defs if (m, n_) not in seen and not n_.startswith("_"))
    ex = S.WIRING_EXEMPT
    covered = lambda q: q in ex or (q.split(".")[0] + ".*") in ex
    missing = [q for q in unreached if not covered(q)]
    stale = [q for q in ex if not q.endswith(".*") and tuple(q.split(".", 1)) in seen]
    nw = sorted(q for q, (c, _) in ex.items() if c == "NOT_WIRED")
    rec("19", f"every rule is called on a kernel path: {len(seen)} rule functions reached from the kernel, {len(unreached)} not reached and all "
        f"inventoried ({len(nw)} NOT_WIRED: {nw})", not missing and not stale, {"uninventoried": missing[:12], "stale_inventory": stale})


CASES = [str01, str02, str03, str04, str05, str06, str07, str08, str09, str10, str11, str12, str13, str14, str15, str16, str17, str18, str19]


def run(root):
    R.clear()
    for f in CASES:
        try: f(root)
        except Exception as e:
            R.append({"id": "STR-" + f.__name__[3:].upper() + "-x", "case": "harness error in " + f.__name__, "kind": "ERROR", "pass": False,
                      "detail": f"{type(e).__name__}: {e} " + traceback.format_exc()[-700:]})
    return list(R)


def results(root): return run(root)


def main(root):
    for r in run(root): print(f"{r['id']:8} {'PASS' if r['pass'] else 'FAIL'}  {r['case'][:150]}\n         -> {r['detail'][:400]}")
