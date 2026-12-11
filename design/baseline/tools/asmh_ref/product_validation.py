"""Autonomous Product Validation (C13.23 to C13.27; FR-VR-32 to FR-VR-38), reference model.

Draft.5 adds Prateek's requirement: passing predefined tests never establishes product correctness on its own. The independent verifier
(C13) builds and installs the exact artifact, provisions an isolated environment, launches it, checks readiness, health and dependencies,
runs user journeys derived from the requirements, and runs an exploratory validation agent that chooses its next action from what it
observes. This module holds:

* SimProduct: a SIMULATED running product (a small record-keeping web application) with fault injection. It stands in for the real build,
  container, browser and API. It exposes ONE interface, act(action) -> observation. Nothing else in this module reads its internals.
* run_journeys: executes the manifest's user journeys through act() and checks their expectations.
* Explorer: a deterministic stand-in for the model-driven exploratory agent. It knows only the manifest's declared interaction surfaces
  (pages and API operations) and what act() returns; it discovers controls at run time, chooses follow-up actions from observations
  (verify a write by reading it back and in the store, restart and re-read, probe error handling) and applies generic oracles (crash, 5xx,
  a control with no effect, data not persisted, state lost after restart). It has no access to the injected defect list.
* derive_product_verdict: PASS only when every lifecycle phase, every mandatory journey and the exploration all passed; anything missing
  or unknown is UNVERIFIABLE, which counts as FAIL (fail closed).
* route_defect: maps a defect class to a repair route (implementation repair, architecture redesign, research, requirement clarification).

What this is: a contract-level model of the lifecycle, the evidence binding and the blocking gates, exercised by the reference kernel.
What it is not: evidence that ASMH can launch, operate or validate a real product. That needs the phase 1 and phase 2 stories
(S1.18.x, S2.8.x); until then the capability is SPECIFIED / FULL_KERNEL_CONTRACT_TESTED, never RUNTIME_VERIFIED.
"""
import copy, hashlib, json
from . import oracles as OR

PHASES = ("BUILD", "INSTALL", "START", "READY", "HEALTH", "DEPENDENCIES")
STAGES = ("INCREMENT", "MERGE_CANDIDATE", "RELEASE_CANDIDATE", "STAGING", "PRODUCTION_HEALTH")
MANIFEST_KEYS = ("build", "install", "startup", "dependencies", "readiness", "interfaces", "journeys", "resource_budgets", "monitoring", "cleanup", "environment", "profile")
# draft.6 (K01/K02): the product profile names the product category, the interaction adapters and the oracles that apply. STATE_MODEL (the
# expected-state model of a record-keeping product) is ONE optional oracle, not the universal verification mechanism.
PRODUCT_CATEGORIES = ("WEB_APPLICATION", "SERVICE", "DESKTOP_APPLICATION", "MOBILE_APPLICATION", "CLI_TOOL", "LIBRARY", "SCIENTIFIC_COMPUTATION",
                      "EMBEDDED_OR_PROTOCOL", "DATA_PIPELINE", "ROBOTICS_OR_SIMULATION", "OTHER")
# a dependency's role decides whether it implies durable state; a dependency without a declared role is treated as possibly stateful
DEPENDENCY_ROLES = ("DATASTORE", "CACHE", "MESSAGE_BUS", "EXTERNAL_READWRITE", "EXTERNAL_READONLY", "STATELESS_SERVICE")
STATELESS_ROLES = ("EXTERNAL_READONLY", "STATELESS_SERVICE", "CACHE")

DEFECT_ROUTES = {
    "START_FAILURE": "IMPLEMENTATION_REPAIR", "CRASH": "IMPLEMENTATION_REPAIR", "CHECK_FAILED": "IMPLEMENTATION_REPAIR", "OBSERVATION_FAILED": "IMPLEMENTATION_REPAIR", "SERVER_ERROR": "IMPLEMENTATION_REPAIR", "UNEXPECTED_STATE": "IMPLEMENTATION_REPAIR", "VIEW_MISMATCH": "IMPLEMENTATION_REPAIR",
    "CONTROL_NO_EFFECT": "IMPLEMENTATION_REPAIR", "NOT_PERSISTED": "IMPLEMENTATION_REPAIR", "STATE_LOST_ON_RESTART": "ARCHITECTURE_REDESIGN",
    "INTERFACE_MISMATCH": "ARCHITECTURE_REDESIGN", "DEPENDENCY_UNREACHABLE": "ARCHITECTURE_REDESIGN", "PACKAGING_DIFFERENCE": "IMPLEMENTATION_REPAIR",
    "JOURNEY_FAILED": "IMPLEMENTATION_REPAIR", "REGRESSION_AFTER_INTEGRATION": "IMPLEMENTATION_REPAIR", "EXPECTATION_UNCLEAR": "REQUIREMENT_CLARIFICATION", "UNKNOWN_TECHNOLOGY_BEHAVIOUR": "RESEARCH",
}


SAMPLE_PRODUCT = {   # ground truth of the simulated sample product (an expense-sharing web app) unless a test sets Env.product_spec
    "interfaces": {"pages": {"expenses": [{"id": "add-expense", "api": "create_expense"}]},
                   "api": [{"name": "create_expense", "kind": "create", "entity": "expense", "required": ["amount", "payer"], "needs": "db"},
                           {"name": "list_expenses", "kind": "list", "entity": "expense"}]},
    "dependencies": [{"name": "db"}]}


def digest(o): return "sha256:" + hashlib.sha256(json.dumps(o, sort_keys=True, default=str).encode()).hexdigest()


class SimProduct:
    """Simulated product under test. defects: set of injected fault codes (the test harness sets them; validators never see them):
    NO_START, PACKAGED_DIFFERS, DEAD_CONTROL:<control>, FE_BE_MISMATCH:<op>, NO_PERSIST, LOST_ON_RESTART, CRASH_ON:<op>,
    MOCK_HIDES:<dependency>, BROKEN_OP:<op> (used for a regression that appears only in the merged tree)."""

    def __init__(self, spec, defects=(), packaged=False):
        # spec is the GROUND TRUTH of the built product (its real pages, operations and configured dependencies), held by the simulated
        # world; since review round 12 (RV12-APV-a) it is not the runtime manifest, so a manifest cannot hide a surface or a dependency
        self._m = spec; self._d = set(defects); self._packaged = packaged
        self._up = False; self._cache = {}; self._store = {}; self._log = []; self._seq = 0; self._crashed = False

    def _down(self, why): self._up = False; self._crashed = True; self._log.append(f"FATAL {why}"); return {"status": "DOWN", "crash": why}

    def act(self, a):
        k = a.get("op"); self._log.append(f"act {json.dumps(a, sort_keys=True)}")
        if k == "build": return {"status": "PASS", "artifact": "packaged" if self._packaged else "dev"}
        if k == "install":      # draft.6 (P09): a fresh sandbox has no development-time state; an install that relied on it fails here
            return {"status": "FAIL", "error": "setup script depends on development-time state"} if "DEV_STATE_ONLY" in self._d else {"status": "PASS"}
        if k == "start":
            if "NEEDS_UNDECLARED_NETWORK" in self._d: self._log.append("FATAL startup: egress to an undeclared host refused"); return {"status": "FAIL", "exit": 1}
            if "NO_START" in self._d or (self._packaged and "PACKAGED_DIFFERS" in self._d): self._log.append("FATAL startup: missing module"); return {"status": "FAIL", "exit": 1}
            self._up = True; self._crashed = False; return {"status": "PASS", "pid": 4242}
        if k == "probe":
            if not self._up: return {"status": "FAIL"}
            if a.get("what") == "dependencies": return {"status": "PASS", "dependencies": sorted(d["name"] for d in self._m.get("dependencies", []))}
            if a.get("what") == "dependency":
                return {"status": "FAIL", "error": "connection refused"} if f"MOCK_HIDES:{a.get('name')}" in self._d else {"status": "PASS"}
            return {"status": "PASS"}
        if k == "logs": return {"status": "PASS", "lines": list(self._log[-50:])}
        if not self._up: return {"status": "DOWN"}
        if k == "restart":
            self._up = True; self._cache = {} if "LOST_ON_RESTART" in self._d else self._cache; return {"status": "PASS"}
        if k == "sitemap":      # what a crawler / route table / API description of the running product shows
            return {"status": "PASS", "pages": sorted(self._m["interfaces"].get("pages", {})),
                    "api": [{"name": o["name"], "kind": o.get("kind"), "entity": o.get("entity"), "required": list(o.get("required", []))} for o in self._m["interfaces"].get("api", [])]}
        if k == "page":
            ctrls = [dict(c) for c in self._m["interfaces"].get("pages", {}).get(a.get("page"), [])]
            ops = {o["name"]: o for o in self._m["interfaces"].get("api", [])}
            return {"status": "PASS", "controls": [{"id": c["id"], "kind": c.get("kind", "button"), "op": c.get("api"), "fields": list(ops.get(c.get("api"), {}).get("required", []))} for c in ctrls]}
        if k == "click":
            c = next((c for p in self._m["interfaces"].get("pages", {}).values() for c in p if c["id"] == a.get("control")), None)
            if c is None: return {"status": "PASS", "network": [], "error": "no such control"}
            if f"DEAD_CONTROL:{c['id']}" in self._d: return {"status": "PASS", "network": []}
            if c.get("local"):          # draft.6 (K01): a UI-only action (theme, sort, expand) changes the page and sends no request
                return {"status": "PASS", "network": [], "ui": {"changed": c["id"]}}
            r = self._api(c["api"], a.get("body") or {}, from_ui=True)
            return {"status": "PASS" if r.get("code", 500) < 400 else "FAIL", "network": [{"op": c["api"], "code": r.get("code")}], "response": r}
        if k == "api": return self._api(a.get("name"), a.get("body") or {}, from_ui=False)
        if k == "call":         # draft.6 (K01): a library or numerical routine exercised through a test host adapter
            fn = (self._m.get("functions") or {}).get(a.get("fn"))
            if fn is None: return {"status": "FAIL", "code": 404, "error": "no such function"}
            try: val = LIBRARY_FUNCTIONS[fn](*(a.get("args") or []))
            except Exception as e: return {"status": "FAIL", "code": 500, "error": type(e).__name__}
            if f"WRONG_RESULT:{a.get('fn')}" in self._d: val = val + 0.5 if isinstance(val, (int, float)) else val
            # draft.6 (P10 Table 3): the test host measures CPU time and peak memory of every call
            return {"status": "PASS", "code": 200, "result": val, "cost_ms": 5000 if f"SLOW:{a.get('fn')}" in self._d else 3,
                    "mem_mb": 4096 if f"MEM_HOG:{a.get('fn')}" in self._d else 12}
        if k == "source":       # draft.6 (P10 §3.3): read-only view of the frozen source for a code review (imports, storage use)
            return {"status": "PASS", "imports": sorted({"json", "sqlite3"} | {d.split(":", 1)[1] for d in self._d if d.startswith("FORBIDDEN_IMPORT:")}),
                    "storage": "memory_only" if "MEMORY_ONLY_SOURCE" in self._d else "durable"}
        if k == "db":           # review round 18 (RV18-APV-b): the durable-store view shows stored values, not only ids
            st = self._store.get(a.get("entity"), {})
            return {"status": "PASS", "rows": sorted(st.keys()), "records": copy.deepcopy(st)}
        return {"status": "FAIL", "error": "unknown action"}

    def _api(self, name, body, from_ui):
        op = next((o for o in self._m["interfaces"].get("api", []) if o["name"] == name), None)
        if op is None: return {"code": 404}
        if f"CRASH_ON:{name}" in self._d and from_ui: self._down(f"unhandled exception in {name}"); return {"code": 502}
        if f"BROKEN_OP:{name}" in self._d: return {"code": 500}
        if f"MOCK_HIDES:{op.get('needs')}" in self._d and op.get("needs"): return {"code": 502, "error": "dependency unreachable"}
        if from_ui and f"FE_BE_MISMATCH:{name}" in self._d: return {"code": 400, "error": "unexpected field 'amount_cents'"}
        ent = op.get("entity")
        if op.get("kind") == "create":
            if not isinstance(body, dict) or any(f not in body for f in op.get("required", [])): return {"code": 422, "error": "validation"}
            self._seq += 1; rid = f"{ent}-{self._seq}"; row = dict(body, id=rid)
            for f_, ops_ in (op.get("transform") or {}).items():       # draft.6 (K01): intended business normalisation (approved contract)
                if f_ in row and "SKIP_TRANSFORM" not in self._d: row[f_] = OR.normalise(row[f_], ops_)
            if "NO_PERSIST" not in self._d: self._cache.setdefault(ent, {})[rid] = row
            if "NO_PERSIST" not in self._d and "LOST_ON_RESTART" not in self._d: self._store.setdefault(ent, {})[rid] = row
            return {"code": 201, "id": rid}
        if op.get("kind") == "list":
            src = self._cache if "LOST_ON_RESTART" in self._d else self._store
            return {"code": 200, "items": sorted(src.get(ent, {}).keys()), "records": copy.deepcopy(src.get(ent, {}))}
        return {"code": 200}


LIBRARY_FUNCTIONS = {"mean": lambda *x: sum(x) / len(x), "isqrt_newton": lambda n: _newton_sqrt(n), "normalise_ref": lambda v: " ".join(str(v).split()).upper()}


def _newton_sqrt(n, it=30):
    x = float(n) if n > 1 else 1.0
    for _ in range(it): x = 0.5 * (x + n / x)
    return x


READ_KINDS = ("list", "get", "read", "search", "health")


# Review round 23 (RV23-CE4-a): an operation is a durable write unless it is a read kind, or a pure computation that names no entity.
PURE_KINDS = ("compute", "convert", "validate", "render", "transform", "calculate")
def is_write_op(o):
    if o.get("kind") in READ_KINDS: return False
    if o.get("kind") in PURE_KINDS and not o.get("entity"): return False
    return True


READ_VERBS = ("GET", "HEAD", "OPTIONS")
NEUTRAL_INTERFACE_KINDS = ("UI_VIEW", "CONFIG_SCHEMA")      # presentation and configuration: the operations they trigger are judged on their own


def interface_state(i):
    """Draft.6 round 3 (review round 24, RV24-K07-a: an empty state_effects list made a POST design STATELESS). Per interface of the
    APPROVED design: STATEFUL when it is a DATA_ENTITY or declares state effects; READ when it is an API operation with a read verb;
    NEUTRAL only for UI views and configuration schemas the design declares pure (round 4); PURE only when the approved design explicitly declares semantics.pure = true with no
    state effects (an architect decision recorded in the design, not a manifest field); every other case is UNDECIDED, which counts as
    STATEFUL (UNKNOWN never defaults to the permissive answer)."""
    if not isinstance(i, dict): return "UNDECIDED"
    sem = i.get("semantics") if isinstance(i.get("semantics"), dict) else {}
    if i.get("kind") == "DATA_ENTITY" or sem.get("state_effects"): return "STATEFUL"
    if sem.get("pure") is True and sem.get("state_effects") == []: return "PURE"
    # round 4 (RV25-K07-a: UI views were always NEUTRAL, so a design whose writes all go through UI views was STATELESS): a UI view or a
    # configuration schema is decided like any other interface; it is stateless only when the design declares it pure
    if i.get("kind") in NEUTRAL_INTERFACE_KINDS and sem.get("operation") in (None, "", "render", "view") and not sem.get("actions") and sem.get("pure") is True: return "NEUTRAL"
    op = str((i.get("signature") or {}).get("operation") or sem.get("operation") or "").split()
    if i.get("kind") == "API_OPERATION" and op and op[0].upper() in READ_VERBS: return "READ"
    return "UNDECIDED"


def design_state(interfaces):
    """Review round 23 (RV23-K07-b/c/d, root cause 1): whether the product keeps durable state is read from the APPROVED design (the
    controller's design compilation and interface catalogue), not from the manifest's profile. Round 3: STATELESS only when every
    interface is READ, NEUTRAL or explicitly PURE (interface_state); any STATEFUL or UNDECIDED interface makes the design STATEFUL; None
    when there is no design yet (the manifest-based rule then applies, see register_runtime_manifest)."""
    if interfaces is None: return None
    return "STATELESS" if all(interface_state(i) in ("READ", "NEUTRAL", "PURE") for i in interfaces) else "STATEFUL"


def has_state_model_restart(manifest):
    """A mandatory journey that writes, restarts and then compares a view with the expected state (shadow model: expect_listed or
    expect_stored), and the STATE_MODEL oracle in the profile. Status-code checks never satisfy it."""
    if "STATE_MODEL" not in (((manifest or {}).get("profile") or {}).get("oracles") or []): return False
    ACT = ("ui", "api", "cli", "device")
    for j in (manifest or {}).get("journeys") or []:
        if not isinstance(j, dict) or not j.get("mandatory", True): continue
        k = [x.get("do") for x in j.get("steps") or [] if isinstance(x, dict)]
        for i, x in enumerate(k):
            if x == "restart" and any(y in ACT for y in k[:i]) and any(y in ("expect_listed", "expect_stored") for y in k[i + 1:]): return True
    return False


def needs_restart_check(manifest, sitemap=None, reported_dependencies=None):
    """Does the product keep durable state, so that a write-restart-check obligation applies? Draft.6 (review counterexample 4): a
    dependency implies durable state only when its role can hold state (DEPENDENCY_ROLES minus STATELESS_ROLES) or its role is not
    declared (conservative); a read-only external API does not. A page implies state only when one of its controls calls a write
    operation. Any operation whose kind is not a read kind is a write (review round 18); the running product's sitemap and reported
    dependencies count as much as the manifest's (round 17)."""
    itf = (manifest or {}).get("interfaces") or {}
    ops = list(itf.get("api") or []) + list((sitemap or {}).get("api") or [])
    writes = {o.get("name") for o in ops if isinstance(o, dict) and is_write_op(o)}
    if any(not isinstance(o, dict) for o in ops) or writes: return True
    roles = {d.get("name"): d.get("role") for d in (manifest or {}).get("dependencies") or [] if isinstance(d, dict)}
    for d in list((manifest or {}).get("dependencies") or []) + list(reported_dependencies or []):
        name, role = (d.get("name"), d.get("role") or roles.get(d.get("name"))) if isinstance(d, dict) else (d, roles.get(d))
        if role not in STATELESS_ROLES: return True
    return any(isinstance(c, dict) and c.get("api") in writes for p_ in (itf.get("pages") or {}).values() for c in (p_ or []))


def state_model_applies(manifest):
    return "STATE_MODEL" in (((manifest or {}).get("profile") or {}).get("oracles") or [])


def values_kept(body, record):
    """Review round 18 (RV18-APV-b): every field the user submitted is read back with the same value (JSON equality, so 1 and true differ)."""
    if not isinstance(record, dict): return False
    return all(k in record and json.dumps(record[k], sort_keys=True) == json.dumps(v, sort_keys=True) for k, v in (body or {}).items())


def has_restart_check(manifest):
    """A mandatory journey (write, restart, then an outcome check with no write in between) or, since draft.6, a mandatory check whose
    actions write, restart and then observe, evaluated by its oracle."""
    for c in (manifest or {}).get("checks") or []:
        if not isinstance(c, dict) or not c.get("mandatory", True): continue
        ops = [a.get("op") for a in c.get("actions") or [] if isinstance(a, dict)]
        if "restart" in ops:
            i = ops.index("restart")
            if any(o in ("api", "click", "call") for o in ops[:i]) and any(o in ("api", "click", "call", "page", "db") for o in ops[i + 1:]): return True
    ACT, CHK = ("ui", "api", "cli", "device"), ("expect_listed", "expect_stored", "check")
    for j in (manifest or {}).get("journeys") or []:
        if not j.get("mandatory", True): continue
        k = [x.get("do") for x in j.get("steps") or [] if isinstance(x, dict)]
        for i, x in enumerate(k):
            if x == "restart" and any(y in ACT for y in k[:i]):
                after = k[i + 1:]; w = next((n for n, y in enumerate(after) if y in ACT), len(after))
                if any(y in CHK for y in after[:w]): return True
    return False


def run_lifecycle(act, manifest):
    """Build, install, start, readiness, health and every declared dependency, through act() only."""
    ph = {}
    ph["BUILD"] = act({"op": "build"}).get("status", "UNKNOWN")
    ph["INSTALL"] = act({"op": "install"}).get("status", "UNKNOWN") if ph["BUILD"] == "PASS" else "NOT_RUN"
    ph["START"] = act({"op": "start"}).get("status", "UNKNOWN") if ph["INSTALL"] == "PASS" else "NOT_RUN"
    ph["READY"] = act({"op": "probe", "what": "ready"}).get("status", "UNKNOWN") if ph["START"] == "PASS" else "NOT_RUN"
    ph["HEALTH"] = act({"op": "probe", "what": "health"}).get("status", "UNKNOWN") if ph["READY"] == "PASS" else "NOT_RUN"
    # review round 12 (RV12-APV-a): the dependencies checked are those the manifest declares PLUS those the running product reports it is
    # configured with; a manifest that omits a dependency does not skip its check
    if ph["HEALTH"] == "PASS":
        names = sorted({d["name"] for d in manifest.get("dependencies", [])} | set(act({"op": "probe", "what": "dependencies"}).get("dependencies") or []))
        deps = [act({"op": "probe", "what": "dependency", "name": n}).get("status", "UNKNOWN") for n in names]
        ph["DEPENDENCIES"] = "FAIL" if "FAIL" in deps else ("PASS" if all(x == "PASS" for x in deps) else "UNKNOWN")
    else: ph["DEPENDENCIES"] = "NOT_RUN"
    return ph


# ------------------------------------------------------------------------------------------------ expected-state model (structural, 9 Dec)
# Root cause of review rounds 17 to 20 (RV17-APV-a, RV18-APV-a/b, RV19-APV-a to c, RV20-APV-a to c): each oracle checked one symptom (an
# id, then values, then edits, then one entity, then the latest record). The structural replacement: the validator keeps a SHADOW model
# of what the product should contain, updated by every write it makes, and after every write and every restart compares EVERY view
# (each list operation of the entity, and the durable store after a restart) with the WHOLE model of that entity: missing records, extra
# records and changed values are all discrepancies. An operation whose effect cannot be classified makes the session UNVERIFIABLE.
EFFECTS = {"create": "create", "update": "merge", "patch": "merge", "put": "merge", "edit": "merge", "upsert": "upsert", "delete": "delete", "remove": "delete"}


def effect_of(op):
    """READ, CREATE, MERGE, UPSERT, DELETE, or None (unclassified: never verified, needs a journey route and makes the write unverified)."""
    if not isinstance(op, dict): return None
    k = op.get("kind")
    if k in READ_KINDS: return "read"
    e = EFFECTS.get(k)
    return e if e and op.get("entity") else None


# Review round 21 (RV21-APV-a..c), structural: the expected-state model is TOTAL over what the product shows. Every view of an entity has a
# projection of the model it is compared with; a view the model cannot project, or a part of a view's answer it does not interpret, is
# recorded as an UNVERIFIED VIEW and makes the session UNVERIFIABLE. Before round 21 only views of kind 'list' were compared and every
# other view (search, detail, rendered pages) counted as correct without being read.
#   list    (no input)          -> every record, with values
#   search  (no required field) -> every record (an empty query);  with required fields -> a query built from each expected record must
#                                  return that record (inclusion only: other matching rules of a real search are not modelled)
#   get / read (id)             -> for EVERY expected record, the record with the same values; 404 means missing
#   page    (rendered)          -> any displayed data (answer keys other than PAGE_PROTOCOL_KEYS) is compared with the records of the
#                                  page's entity (declared in interfaces.page_views, else the single entity its controls act on)
VIEW_KINDS = ("list", "search", "get", "read")
LIST_ANSWER_KEYS = ("code", "items", "records", "error")
RECORD_ANSWER_KEYS = ("code", "record", "error", "id")
PAGE_PROTOCOL_KEYS = ("status", "controls", "error")


class ShadowModel:
    def __init__(self, ops, pages=(), page_views=None, transforms=None):
        self.ops = {o["name"]: o for o in ops if isinstance(o, dict) and o.get("name")}
        # draft.6 (review counterexample 2): intended normalisation of stored values comes from the APPROVED manifest's operations only;
        # what the running product reports about itself never changes the expectation
        self.transforms = {n: dict(o.get("transform") or {}) for n, o in self.ops.items()} if transforms is None else dict(transforms)
        self.pages = sorted(set(pages or ())); self.page_views = dict(page_views or {})
        self.state = {}            # entity -> {id: expected values}
        self.dirty_since_restart = set()
        self.unverified = set()    # (view, reason): a view or a part of an answer the model could not compare
        self.failed_reads = set()  # views whose read failed (error answer): an observation failure

    def lists_of(self, ent): return sorted(n for n, o in self.ops.items() if o.get("kind") == "list" and o.get("entity") == ent)

    def views_of(self, ent):
        """Every read operation of `ent`, whatever its kind; a read kind without a projection is recorded as unverified."""
        out = []
        for n, o in sorted(self.ops.items()):
            if o.get("entity") != ent or o.get("kind") not in READ_KINDS: continue
            if o.get("kind") in VIEW_KINDS: out.append(n)
            else: self.unverified.add((n, f"read kind {o.get('kind')!r} has no projection of the expected state"))
        return out

    def _full_views(self, ent):
        """Views that show the whole entity (list, and a search with no required field)."""
        return [n for n in self.views_of(ent) if self.ops[n].get("kind") == "list" or (self.ops[n].get("kind") == "search" and not self.ops[n].get("required"))]

    def entities(self): return sorted({o.get("entity") for o in self.ops.values() if o.get("entity")})

    def _ans(self, view, o, allowed):
        extra = sorted(k for k in o if k not in allowed) if isinstance(o, dict) else ["<not an object>"]
        if extra: self.unverified.add((view, f"answer part(s) {extra} not compared with the expected state"))

    def read_view(self, do, view, ent):
        o = do({"op": "api", "name": view}) if view != "db" else do({"op": "db", "entity": ent})
        # draft.6 (review counterexample 3): a view that answers an error is an OBSERVATION FAILURE, never 'no discrepancy'
        if not isinstance(o, dict) or o.get("status") in ("DOWN", "FAIL") or (o.get("code") or 200) >= 400:
            self.failed_reads.add(view); return {}
        if view != "db": self._ans(view, o, LIST_ANSWER_KEYS)
        rec = o.get("records")
        if not isinstance(rec, dict):     # a view that shows ids only: values cannot be compared, ids can
            rec = {i: None for i in (o.get("items") if view != "db" else o.get("rows")) or []}
        return rec

    def baseline(self, do):
        """What the product already holds before the session writes anything (pre-seeded data is not a discrepancy)."""
        for ent in self.entities():
            if ent in self.state: continue
            views = self._full_views(ent) or ["db"]
            self.state[ent] = {k: (copy.deepcopy(v) if isinstance(v, dict) else {}) for k, v in self.read_view(do, views[0], ent).items()}
            for k, v in self.state[ent].items(): v.pop("id", None)

    def apply(self, name, body, resp):
        """Record the expected effect of a successful (2xx) call. Returns the id it touched, 'NO_ID' for a create that returned no id, or None."""
        op = self.ops.get(name); eff = effect_of(op)
        if eff in (None, "read"): return None
        ent = op["entity"]; st = self.state.setdefault(ent, {}); b = {k: v for k, v in (body or {}).items() if k != "id"} if isinstance(body, dict) else {}
        for f_, ops_ in (self.transforms.get(name) or {}).items():
            if f_ in b:
                try: b[f_] = OR.normalise(b[f_], ops_)
                except OR.Unverifiable: self.unverified.add((name, f"unknown normaliser for {f_}"))
        rid = (resp or {}).get("id") or ((body or {}).get("id") if isinstance(body, dict) else None)
        if eff == "create" or (eff == "upsert" and rid not in st):
            if not (resp or {}).get("id") and eff == "create": return "NO_ID"
            st[rid] = dict(b)
        elif eff in ("merge", "upsert"):
            if rid in st: st[rid].update(b)
        elif eff == "delete": st.pop(rid, None)
        self.dirty_since_restart.add(ent)
        return rid

    def page_entity(self, page, controls):
        if page in self.page_views: return self.page_views[page]
        ents = {(self.ops.get(c.get("op")) or {}).get("entity") for c in controls or [] if isinstance(c, dict)} - {None}
        return next(iter(ents)) if len(ents) == 1 else None

    def _cmp_set(self, v, exp, got, out, exact=True):
        for rid, vals in exp.items():
            if rid not in got: out.append((v, rid, "missing"))
            elif got[rid] is not None and not values_kept(vals, got[rid]): out.append((v, rid, "values differ"))
            elif got[rid] is None and vals and v != "db" and not v.startswith("page:"): out.append((v, rid, "values not observable"))
        if exact:
            for rid in got:
                if rid not in exp: out.append((v, rid, "unexpected record"))

    def diff(self, do, ent, durable=False):
        """Discrepancies between the model of `ent` and EVERY view of it: each read operation of the entity (list, search, get/read), each
        rendered page that displays it, and the durable store when `durable` or when no view shows the whole entity."""
        out = []; exp = self.state.get(ent, {})
        full = self._full_views(ent)
        for v in self.views_of(ent):
            k = self.ops[v].get("kind")
            if v in full:
                self._cmp_set(v, exp, self.read_view(do, v, ent), out)
            elif k == "search":         # required fields: a query from each expected record must return that record
                for rid, vals in sorted(exp.items()):
                    q = {f: vals.get(f) for f in self.ops[v].get("required") or []}
                    if any(x is None for x in q.values()): self.unverified.add((v, f"no query values for record {rid}")); continue
                    o = do({"op": "api", "name": v, "body": q}); self._ans(v, o, LIST_ANSWER_KEYS)
                    got = o.get("records") if isinstance(o.get("records"), dict) else {i: None for i in o.get("items") or []}
                    self._cmp_set(v, {rid: vals}, got, out, exact=False)
            else:                       # get / read: every expected record by its id
                for rid, vals in sorted(exp.items()):
                    o = do({"op": "api", "name": v, "body": {"id": rid}}); self._ans(v, o, RECORD_ANSWER_KEYS)
                    if (o.get("code") or 0) == 404: out.append((v, rid, "missing")); continue
                    r = o.get("record")
                    if not isinstance(r, dict): out.append((v, rid, "missing")) if (o.get("code") or 0) >= 400 else self.unverified.add((v, "detail answer without a record")); continue
                    if r.get("id", rid) != rid: out.append((v, rid, "values differ"))
                    elif not values_kept(vals, r): out.append((v, rid, "values differ"))
        for p in self.pages:
            o = do({"op": "page", "page": p})
            shown = {k_: x for k_, x in o.items() if k_ not in PAGE_PROTOCOL_KEYS} if isinstance(o, dict) else {}
            if not shown: continue
            pe = self.page_entity(p, o.get("controls"))
            if pe is None: self.unverified.add((f"page:{p}", f"page displays {sorted(shown)} and its entity is not known (declare interfaces.page_views)")); continue
            if pe != ent: continue
            for k_, x in shown.items():
                if isinstance(x, list) and all(isinstance(i, str) for i in x): self._cmp_set(f"page:{p}", exp, {i: None for i in x}, out)
                elif isinstance(x, dict) and all(isinstance(r, dict) for r in x.values()): self._cmp_set(f"page:{p}", exp, x, out)
                else: self.unverified.add((f"page:{p}", f"displayed part {k_!r} is not a list of record ids or a map of records"))
        if durable or not full:
            self._cmp_set("db", exp, self.read_view(do, "db", ent), out)
        out += [(v, None, "observation failed") for v in sorted(self.failed_reads)]; self.failed_reads = set()
        return out


def run_journeys(act, manifest, model=None):
    """User journeys written for the requirements' criteria (manifest journeys). Steps: ui (click a control with a body), api, restart,
    expect_listed (compare the list operation's view of its entity with the expected-state model), expect_stored (compare the durable
    store). The model is SESSION-wide: records written by earlier journeys must still be there (structural, 9 Dec)."""
    itf = (manifest or {}).get("interfaces") or {}
    ctl_op = {c.get("id"): c.get("api") for p_ in (itf.get("pages") or {}).values() for c in (p_ or []) if isinstance(c, dict)}
    if model is not None: model.baseline(act)
    out = []
    for j in manifest.get("journeys", []):
        trace = []; ok = True; why = ""; obs_j = []; unv = False
        for st in j.get("steps", []):
            if st["do"] == "ui": o = act({"op": "click", "control": st["control"], "body": st.get("body")}); trace.append(("click", st["control"], o.get("status")))
            elif st["do"] == "api": o = act({"op": "api", "name": st["op"], "body": st.get("body")}); trace.append(("api", st["op"], o.get("code")))
            elif st["do"] == "restart": o = act({"op": "restart"}); trace.append(("restart", o.get("status")))
            elif st["do"] in ("expect_listed", "expect_stored", "check"): o = {}
            elif st["do"] == "observe": o = act(dict(st.get("action") or {})); trace.append(("observe", (st.get("action") or {}).get("op"), o.get("code") or o.get("status")))
            else: o = {"status": "FAIL"}
            resp = o.get("response") or o
            if st["do"] in ("ui", "api"):
                if o.get("status") == "DOWN" or (resp.get("code") or 0) >= 400 or (st["do"] == "ui" and not o.get("network") and not o.get("ui")):
                    ok = False; why = f"step {st['do']} {st.get('control') or st.get('op')}: {resp.get('code') or o.get('status')} network={o.get('network')}"; break
                name = st.get("op") if st["do"] == "api" else ctl_op.get(st.get("control"))
                obs_j.append({"action": {"op": st["do"], "name": name}, "observation": resp, "t_ms": o.get("t_ms"), "latency_ms": o.get("latency_ms"), "unauthenticated": False})
                if model is not None and model.apply(name, st.get("body"), resp) == "NO_ID": ok = False; why = f"step {st['do']} {name}: a create returned no id"; break
            elif st["do"] == "restart":
                if o.get("status") != "PASS": ok = False; why = "restart failed"; break
            elif st["do"] == "expect_listed":
                if model is None: ok = False; why = "expect_listed needs the STATE_MODEL oracle (product profile)"; unv = True; break
                ent = (model.ops.get(st.get("op")) or {}).get("entity")
                if not ent: ok = False; why = f"expect_listed {st.get('op')}: not a list operation of a known entity"; break
                d = [x for x in model.diff(act, ent) if x[0] == st["op"]]; trace.append(("list", st["op"], len(d)))
                if d: ok = False; why = f"view {st['op']} differs from the expected state: {d[:3]}"; break
            elif st["do"] == "observe":
                obs_j.append({"action": st.get("action"), "observation": o, "t_ms": o.get("t_ms"), "latency_ms": o.get("latency_ms"), "unauthenticated": bool((st.get("action") or {}).get("unauthenticated"))})
            elif st["do"] == "check":           # draft.6 (K01): any requirement-derived oracle over this journey's observations
                v_, w_ = OR.evaluate(st.get("oracle"), obs_j); trace.append(("check", (st.get("oracle") or {}).get("type"), v_))
                if v_ != "PASS": ok = False; why = f"check {(st.get('oracle') or {}).get('type')}: {v_} {w_}"; unv = unv or v_ == "UNVERIFIABLE"; break
            elif st["do"] == "expect_stored":
                if model is None: ok = False; why = "expect_stored needs the STATE_MODEL oracle (product profile)"; unv = True; break
                d = [x for x in model.diff(act, st.get("entity"), durable=True) if x[0] == "db"]; trace.append(("db", st.get("entity"), len(d)))
                if d: ok = False; why = f"durable store differs from the expected state: {d[:3]}"; break
            else: ok = False; why = f"unknown step {st.get('do')}"; break
        out.append({"id": j["id"], "mandatory": j.get("mandatory", True), "criteria": list(j.get("criteria", [])), "verdict": "PASS" if ok else ("UNVERIFIABLE" if unv else "FAIL"), "reason": why, "trace": trace})
    return out


def synth_alt(field):
    """A second synthetic value, different from synth(field), used to edit a record so that an edit that changes nothing is visible."""
    f = str(field).lower()
    return 37.5 if any(k in f for k in ("amount", "price", "qty", "quantity", "total", "count")) else f"synthetic-{f}-edited"


def journey_examples(manifest):
    """Example request bodies per operation, taken from the manifest's journeys (ui steps mapped to the operation their control calls).
    The explorer retries a write whose synthetic body is refused with these (review round 19, RV19-APV-c). Untrusted data: examples
    only add inputs, they never count as evidence."""
    ctl = {c.get("id"): c.get("api") for p_ in ((manifest or {}).get("interfaces") or {}).get("pages", {}).values() for c in (p_ or []) if isinstance(c, dict)}
    out = {}
    for j in (manifest or {}).get("journeys") or []:
        for st in j.get("steps") or []:
            if not isinstance(st, dict) or not isinstance(st.get("body"), dict): continue
            op = st.get("op") if st.get("do") == "api" else ctl.get(st.get("control")) if st.get("do") == "ui" else None
            if op and "id" not in st["body"]: out.setdefault(op, []).append(copy.deepcopy(st["body"]))
    return out


def journey_restart_ops(manifest):
    """Operations a mandatory journey exercises before a restart that is followed by a check (the journey route of the per-operation
    persistence rule, review round 19)."""
    ctl = {c.get("id"): c.get("api") for p_ in ((manifest or {}).get("interfaces") or {}).get("pages", {}).values() for c in (p_ or []) if isinstance(c, dict)}
    out = set()
    for j in (manifest or {}).get("journeys") or []:
        if not j.get("mandatory", True): continue
        st = [x for x in j.get("steps") or [] if isinstance(x, dict)]
        for i, x in enumerate(st):
            if x.get("do") != "restart": continue
            if not any(y.get("do") in ("expect_listed", "expect_stored") for y in st[i + 1:]): continue
            for y in st[:i]:
                op = y.get("op") if y.get("do") == "api" else ctl.get(y.get("control")) if y.get("do") == "ui" else None
                if op: out.add(op)
    return out


def synth(field):
    """Synthetic, valid-looking test data for a form field (the product runtime holds only synthetic data)."""
    f = str(field).lower()
    return 12.5 if any(k in f for k in ("amount", "price", "qty", "quantity", "total", "count")) else f"synthetic-{f}"


class _Exhausted(Exception):
    pass


EXPLORE_ACTIONS_PER_SURFACE = 12      # threshold site (authority.THRESHOLD_SITES): action allowance per discovered page or control
EXPLORE_MAX_ACTIONS = 5000            # hard cap; exhausting it makes the exploration INCOMPLETE (UNVERIFIABLE), never PASS


class Explorer:
    """Deterministic stand-in for the exploratory validation agent. Inputs: the declared interaction surfaces (pages, API operations, the
    journeys' example bodies, the session's expected-state model) and act(). Generic oracles only; it is never told what is wrong.
    Review round 13: product-served pages first, budget grows with surfaces (capped), an exhausted budget is INCOMPLETE (UNVERIFIABLE).
    Structural model (9 Dec, replacing the per-symptom oracles of rounds 15 to 20): every operation is exercised (reads, creates, then
    edits and deletes on a real record); every successful write updates the expected-state model and is followed by a comparison of every
    view of its entity with the whole model; after the API pass and again at the end the product is restarted and every entity is compared,
    durable store included. Discrepancy classes: NOT_PERSISTED (a write is not reflected, or an earlier record changed or vanished),
    CONTROL_NO_EFFECT (a UI control whose request left every view unchanged), STATE_LOST_ON_RESTART (a discrepancy that appears only after a
    restart), UNEXPECTED_STATE (a record nobody wrote). `where` is always the operation name or the control id."""

    def __init__(self, act, surfaces, budget=None):
        self.act = act; self.surfaces = surfaces; self.budget = budget; self.trajectory = []; self.findings = []; self.complete = False
        self.exhausted = False; self.used = 0; self.write_ops = set(); self.verified_writes = set(); self.unclassified = set()

    def _do(self, a):
        if self.budget is not None and self.used >= self.budget: self.exhausted = True; raise _Exhausted()
        self.used += 1; o = self.act(a); self.trajectory.append({"action": a, "observation": {k: v for k, v in o.items() if k != "lines"}}); return o

    def _find(self, cls, where, repro, detail=""):
        if any(f["class"] == cls and f["where"] == where for f in self.findings): return
        self.findings.append({"class": cls, "where": where, "reproduction": copy.deepcopy(repro), "mandatory": True, "detail": str(detail)[:300]})

    def run(self):
        try:
            self._run(); self.complete = not self.exhausted
        except _Exhausted:
            self.complete = False
        return self

    def _check(self, ent, where, cls_missing="NOT_PERSISTED", durable=False):
        d = self.M.diff(self._do, ent, durable=durable)
        if not d: return True
        failed = [x for x in d if x[2] == "observation failed"]
        if failed: self._find("OBSERVATION_FAILED", where, self.trajectory[-4:], failed[:3])   # draft.6: an error answer is never 'no discrepancy'
        d = [x for x in d if x[2] != "observation failed"]
        if not d: return False
        # round 21: a discrepancy only in a partial view (detail, query search, rendered page) while the store and the whole-entity
        # views agree with the model is a VIEW_MISMATCH (the data is kept, the user is shown something else)
        base = set(self.M._full_views(ent)) | {"db"}
        core = [x for x in d if x[0] in base]
        extra = [x for x in core if x[2] == "unexpected record"]
        miss = [x for x in core if x[2] != "unexpected record"]
        if miss: self._find(cls_missing, where, self.trajectory[-4:], miss[:3])
        if extra: self._find("UNEXPECTED_STATE", where, self.trajectory[-4:], extra[:3])
        if not core: self._find("VIEW_MISMATCH", where, self.trajectory[-4:], d[:3])
        # the model follows the product's store and whole-entity views from here on, so that one defect is reported once
        for v, rid, why in core:
            if why == "unexpected record": self.M.state.setdefault(ent, {})[rid] = {}
            elif v != "db": self.M.state.get(ent, {}).pop(rid, None)
        return False

    def _restart_check(self, wrote_by):
        self._do({"op": "restart"})
        for ent in self.M.entities():
            if not self._check(ent, wrote_by.get(ent, "restart"), "STATE_LOST_ON_RESTART", durable=True):
                self.verified_writes -= {n for n, e in self._wents.items() if e == ent}

    def _run(self):
        sm = self._do({"op": "sitemap"})          # discovered from the running product (review round 12): declared surfaces are a floor, not a limit
        apis = {o["name"]: o for o in list(self.surfaces.get("api", [])) + list(sm.get("api") or [])}
        # draft.6 (K01): the expected-state model is used only when the product profile declares the STATE_MODEL oracle; otherwise the
        # explorer applies the generic oracles (crash, server error, failed observation, a control with no observable effect) and the
        # requirement-derived checks decide behaviour
        self.stateful = isinstance(self.surfaces.get("state"), ShadowModel)
        self.M = self.surfaces.get("state") if self.stateful else ShadowModel(list(apis.values()))
        self.M.ops.update(apis)
        self.M.pages = sorted(set(self.M.pages) | set(sm.get("pages") or []) | set(self.surfaces.get("pages") or []))   # round 21: pages are views too
        lists = sorted(n for n, o in apis.items() if o.get("kind") == "list")
        served = sorted(set(sm.get("pages") or [])); declared_only = sorted(set(self.surfaces.get("pages", [])) - set(served))
        if self.budget is None:                  # allowance per surface found, capped; the cap is a threshold site
            n_ops = len(apis)
            self.budget = min(EXPLORE_ACTIONS_PER_SURFACE * (len(served) + len(declared_only) + n_ops + 1) * (len(lists) + 3) + 80, EXPLORE_MAX_ACTIONS)
        if self.stateful:
            self.M.baseline(self._do)
            # whatever the session wrote before (journeys) must still be there, as seen now
            for ent in self.M.entities(): self._check(ent, "restart", "STATE_LOST_ON_RESTART", durable=True)
        ex_bodies = self.surfaces.get("examples") or {}
        self._wents = {}; wrote_by = {}
        order = {"read": 0, "create": 1, "upsert": 1, "merge": 2, "delete": 3, None: 4}
        for name in sorted(apis, key=lambda n: (order[effect_of(apis[n])], n)):
            o = apis[name]; req = list(o.get("required") or []); eff = effect_of(o); ent = o.get("entity")
            if eff != "read" and self.stateful: self.write_ops.add(name)
            if eff is None and self.stateful: self.unclassified.add(name)
            if eff in ("merge", "delete") or (eff is None and "id" in req):
                ids = sorted(self.M.state.get(ent, {})) if ent else []
                cands = [dict({f: synth_alt(f) for f in req if f != "id"}, id=ids[-1])] if ids else []
            else:
                cands = [{f: synth(f) for f in req}] + [b for b in ex_bodies.get(name, []) if isinstance(b, dict)]
            if not cands: cands = [{f: synth(f) for f in req}]
            r, body, bad = {}, None, False
            for b in cands:
                r = self._do({"op": "api", "name": name, "body": b}); body = b
                if r.get("status") == "DOWN" or (r.get("code") or 0) >= 500:
                    self._find("SERVER_ERROR", name, self.trajectory[-1:])
                    if r.get("status") == "DOWN": self._do({"op": "start"})
                    bad = True; break
                if (r.get("code") or 0) < 400: break
            if not bad and eff == "read" and (r.get("code") or 0) >= 400 and not (o.get("required")):
                self._find("OBSERVATION_FAILED", name, self.trajectory[-1:], f"read answered {r.get('code')}")
            if self.stateful and not bad and eff not in (None, "read") and (r.get("code") or 0) < 300:
                t = self.M.apply(name, body, r)
                if t == "NO_ID": self._find("NOT_PERSISTED", name, self.trajectory[-1:], "create returned no id")
                elif t is not None:
                    self._wents[name] = ent; wrote_by[ent] = name
                    if self._check(ent, name): self.verified_writes.add(name)
            if eff != "read" and not bad:
                e = self._do({"op": "api", "name": name, "body": {}})
                if e.get("status") == "DOWN" or (e.get("code") or 0) >= 500:
                    self._find("SERVER_ERROR", name + " (invalid input)", self.trajectory[-1:])
                    if e.get("status") == "DOWN": self._do({"op": "start"})
                elif self.stateful and (e.get("code") or 0) < 300 and eff not in (None, "read"):
                    if self.M.apply(name, {}, e) not in (None, "NO_ID"): self._check(ent, name)
        if self.stateful and self._wents: self._restart_check(wrote_by)
        for page in served + declared_only:      # product-served pages first: declared decoys cannot crowd them out
            o = self._do({"op": "page", "page": page})
            if o.get("status") == "DOWN": self._find("CRASH", page, self.trajectory[-3:]); return
            for c in o.get("controls", []):                          # controls discovered at run time from the rendered page
                op = apis.get(c.get("op")) or {}; eff = effect_of(op); ent = op.get("entity")
                fields = list(c.get("fields", []))
                body = {f: synth(f) for f in fields}                     # fill the form the page shows (review round 12, RV12-APV-e)
                if "id" in fields and ent and self.M.state.get(ent):     # an edit form edits a real record with changed values
                    body = dict({f: synth_alt(f) for f in fields if f != "id"}, id=sorted(self.M.state[ent])[-1])
                snap = {l: sorted(self.M.read_view(self._do, l, None)) for l in lists} if self.stateful else {}
                r = self._do({"op": "click", "control": c["id"], "body": body})
                if r.get("status") == "DOWN" or (r.get("response") or {}).get("code") == 502 and "crash" in json.dumps(self._do({"op": "probe", "what": "health"})).lower():
                    self._find("CRASH", c["id"], self.trajectory[-4:]); self._do({"op": "start"}); continue
                if self._do({"op": "probe", "what": "health"}).get("status") != "PASS": self._find("CRASH", c["id"], self.trajectory[-4:]); self._do({"op": "start"}); continue
                if not r.get("network"):
                    # draft.6 (review counterexample 1): a UI-only action changes the page without a request; only a control with no
                    # observable effect at all (no request, no UI change) is CONTROL_NO_EFFECT
                    if not r.get("ui"): self._find("CONTROL_NO_EFFECT", c["id"], self.trajectory[-2:], "no request and no UI change")
                    continue
                code = (r.get("response") or {}).get("code") or 0
                if 400 <= code < 500: self._find("INTERFACE_MISMATCH", c["id"], self.trajectory[-2:]); continue    # a request the UI built from its own form was refused
                if code >= 500: self._find("SERVER_ERROR", c["id"], self.trajectory[-2:]); continue
                if eff in (None, "read") or not self.stateful:
                    if fields and eff is None and self.stateful: self.unclassified.add(c.get("op") or c["id"])
                    continue
                t = self.M.apply(c.get("op"), body, r.get("response") or {})
                if t == "NO_ID" or not self._check(ent, c["id"]):
                    after = {l: sorted(self.M.read_view(self._do, l, None)) for l in lists}
                    if t == "NO_ID" or after == snap: self._find("CONTROL_NO_EFFECT", c["id"], self.trajectory[-3:], "request had no visible effect")
                    else: self._find("NOT_PERSISTED", c["id"], self.trajectory[-3:], "views differ from the expected state")
                    continue
                self._wents[c["id"]] = ent; wrote_by[ent] = c["id"]
                # error handling: the same control with an invalid body must be rejected cleanly, not crash
                e = self._do({"op": "click", "control": c["id"], "body": {}})
                if e.get("status") == "DOWN" or ((e.get("response") or {}).get("code") or 0) >= 500: self._find("SERVER_ERROR", c["id"] + " (invalid input)", self.trajectory[-1:])
                elif ((e.get("response") or {}).get("code") or 0) < 300 and self.M.apply(c.get("op"), {}, e.get("response") or {}) not in (None, "NO_ID"): self._check(ent, c["id"])
        if self.stateful and any(k not in apis for k in self._wents): self._restart_check(wrote_by)


def derive_product_verdict(obs, manifest):
    """PASS only when every lifecycle phase PASSED, every mandatory journey of the manifest ran and PASSED, the exploration ran and has no
    open mandatory finding, and no journey is missing. A missing or unknown part is UNVERIFIABLE (counts as FAIL)."""
    reasons = []
    ph = (obs or {}).get("phases") or {}
    for p in PHASES:
        if ph.get(p) != "PASS": reasons.append(f"phase {p}: {ph.get(p, 'MISSING')}")
    js = {j.get("id"): j for j in (obs or {}).get("journeys") or [] if isinstance(j, dict)}
    for j in manifest.get("journeys", []):
        if j.get("mandatory", True):
            r = js.get(j["id"])
            if r is None: reasons.append(f"journey {j['id']}: MISSING")
            elif r.get("verdict") != "PASS": reasons.append(f"journey {j['id']}: {'NOT_RUN (UNVERIFIABLE)' if r.get('verdict') == 'UNVERIFIABLE' else r.get('verdict')} {r.get('reason', '')}")
    for c in (obs or {}).get("checks") or []:
        if c.get("mandatory", True) and c.get("verdict") != "PASS":
            reasons.append(f"check {c.get('id')}: {'NOT_RUN (UNVERIFIABLE)' if c.get('verdict') == 'UNVERIFIABLE' else c.get('verdict')} {c.get('reason', '')}")
    cj = {c.get("id") for c in (obs or {}).get("checks") or []}
    for c in manifest.get("checks") or []:
        if c.get("mandatory", True) and c.get("id") not in cj and (obs or {}).get("phases", {}).get("START") == "PASS": reasons.append(f"check {c.get('id')}: MISSING")
    if (obs or {}).get("unverified_writes"): reasons.append(f"write verification: NOT_RUN for operation(s) {obs['unverified_writes']} (effect unclassified, or neither the explorer nor a journey restart-checked them)")
    if (obs or {}).get("unverified_views"): reasons.append(f"view verification: NOT_RUN for {obs['unverified_views'][:5]} (a view the expected-state model cannot compare)")
    if (obs or {}).get("persistence_check_declared") is False: reasons.append("persistence across restart: NOT_RUN (the running product stores data and no journey checks it)")
    ex = (obs or {}).get("exploration")
    if not isinstance(ex, dict) or not ex.get("completed"): reasons.append("exploration: MISSING")
    elif ex.get("incomplete") and not ex.get("findings"): reasons.append("exploration: NOT_RUN to completion (action budget exhausted)")
    else:
        for f in ex.get("findings") or []:
            if f.get("mandatory", True): reasons.append(f"exploration finding {f.get('class')} at {f.get('where')}")
    definite = [r for r in reasons if not any(t in r for t in ("MISSING", "UNKNOWN", "NOT_RUN"))]
    verdict = "PASS" if not reasons else ("FAIL" if definite else "UNVERIFIABLE")
    return {"verdict": verdict, "reasons": reasons}


def exercised(obs, ticket, comparisons=()):
    """Review round 14 (RV14-APV-b): did this session actually re-run the check that found the ticket's defect? A journey failure needs the
    same journey to have run; an exploration finding needs a complete exploration that acted on the same control or page; a lifecycle
    failure needs the lifecycle; a packaging or integration difference needs that comparison. The absence of a check is never 'fixed'."""
    cls, where = ticket.get("class"), str(ticket.get("where") or "")
    ph = obs.get("phases") or {}; ex = obs.get("exploration") or {}
    life = all(ph.get(p) == "PASS" for p in PHASES)
    if cls == "JOURNEY_FAILED": return life and any(j.get("id") == where for j in obs.get("journeys") or [])
    if cls == "CHECK_FAILED": return life and any(c.get("id") == where and c.get("verdict") in ("PASS", "FAIL") for c in obs.get("checks") or [])
    if cls in ("START_FAILURE", "DEPENDENCY_UNREACHABLE"): return all(p in ph for p in PHASES)
    if cls in ("PACKAGING_DIFFERENCE", "REGRESSION_AFTER_INTEGRATION"): return life and where in set(comparisons)
    target = where.replace(" (invalid input)", "")
    if target == "restart":         # a discrepancy found by the restart comparison (structural model): re-run when this session restarted
        return life and bool(ex.get("completed")) and not ex.get("incomplete") and any(t["action"].get("op") == "restart" for t in ex.get("trajectory") or [])
    acted = any(target in (t["action"].get("control"), t["action"].get("page"), t["action"].get("name") if t["action"].get("op") == "api" else None) for t in ex.get("trajectory") or [])
    return life and bool(ex.get("completed")) and not ex.get("incomplete") and acted


def regressions(obs, tickets, comparisons=()):
    """Regression check of earlier defect tickets in this session: RECURRED when this session found the same class at the same place;
    NOT_RECURRED only when this session re-ran the check that found it (exercised) and it passed; otherwise NOT_CHECKED."""
    found = {(d["class"], d.get("where")) for d in defects_from(obs)}
    return {t["regression_test"]: ("RECURRED" if (t["class"], t.get("where")) in found else "NOT_RECURRED" if exercised(obs, t, comparisons) else "NOT_CHECKED")
            for t in tickets}


def defects_from(obs):
    """Defects with reproduction steps from a session's observations (lifecycle, journeys, exploration)."""
    out = []
    ph = obs.get("phases") or {}
    if ph.get("START") == "FAIL": out.append({"class": "START_FAILURE", "where": "startup", "reproduction": [{"op": "build"}, {"op": "install"}, {"op": "start"}]})
    if ph.get("DEPENDENCIES") == "FAIL": out.append({"class": "DEPENDENCY_UNREACHABLE", "where": "dependencies", "reproduction": [{"op": "probe", "what": "dependency"}]})
    for j in obs.get("journeys") or []:
        if j["verdict"] != "PASS": out.append({"class": "JOURNEY_FAILED", "where": j["id"], "reproduction": j["trace"], "criteria": j.get("criteria", [])})
    for c in obs.get("checks") or []:
        if c["verdict"] == "FAIL": out.append({"class": "CHECK_FAILED", "where": c["id"], "reproduction": c["trace"], "criteria": c.get("criteria", []), "mandatory": c.get("mandatory", True)})
    for f in (obs.get("exploration") or {}).get("findings") or []: out.append(dict(f))
    for d in out: d["route"] = route_defect(d["class"])
    return out


def route_defect(cls): return DEFECT_ROUTES.get(cls, "REQUIREMENT_CLARIFICATION" if cls is None else "IMPLEMENTATION_REPAIR")


def validate(manifest, act, judge=None):
    """One validation session over act(): lifecycle, journeys, exploration, sharing ONE expected-state model (journeys' writes must still be
    there when the explorer starts, after a restart). Journeys and exploration run only on a started product."""
    ph = run_lifecycle(act, manifest)
    obs = {"phases": ph, "journeys": [], "exploration": None}
    if ph.get("START") == "PASS":
        sm = act({"op": "sitemap"})
        approved = list(manifest["interfaces"].get("api", []))
        model = ShadowModel(approved + list(sm.get("api") or []), pages=set(manifest["interfaces"].get("pages", {})) | set(sm.get("pages") or []),
                            page_views=manifest["interfaces"].get("page_views"),
                            transforms={o["name"]: dict(o.get("transform") or {}) for o in approved if isinstance(o, dict) and o.get("name")}) if state_model_applies(manifest) else None
        obs["journeys"] = run_journeys(act, manifest, model)
        obs["checks"] = OR.run_checks(act, manifest, judge)          # draft.6 (K01/K07): requirement-derived obligations with their own oracles
        act({"op": "restart"}) if ph.get("HEALTH") == "PASS" else None
        ex = Explorer(act, {"pages": sorted(manifest["interfaces"].get("pages", {})), "api": manifest["interfaces"].get("api", []),
                            "examples": journey_examples(manifest), "state": model}).run()
        obs["state_model"] = model is not None
        rep_deps = act({"op": "probe", "what": "dependencies"}).get("dependencies") or []
        obs["persistence_check_declared"] = has_restart_check(manifest) or not needs_restart_check(manifest, sm, rep_deps)
        # every write operation is restart-checked by the explorer (model comparison) or by a mandatory journey; an operation whose effect
        # cannot be classified is never verified (structural model, 9 Dec)
        obs["unverified_writes"] = sorted((set(ex.write_ops) - set(ex.verified_writes) - journey_restart_ops(manifest)) | set(ex.unclassified))
        # review round 21 (RV21-APV-a..c): a view, or a part of a view's answer, that the model could not compare makes the session UNVERIFIABLE
        obs["unverified_views"] = sorted(f"{v}: {why}" for v, why in model.unverified) if model is not None else []
        obs["exploration"] = {"completed": ex.complete or bool(ex.findings), "incomplete": not ex.complete, "budget": ex.budget, "actions": ex.used,
                              "trajectory": ex.trajectory, "findings": ex.findings}
    obs["logs"] = act({"op": "logs"}).get("lines", [])
    return obs


def compare_sessions(baseline, candidate, kind):
    """Differential check across two sessions of the same manifest: kind PACKAGING (development build vs packaged release) or
    INTEGRATION (each branch alone vs the merged tree). Anything that passed in the baseline and does not pass in the candidate is a
    mandatory defect (PACKAGING_DIFFERENCE or REGRESSION_AFTER_INTEGRATION) with both sessions' reasons as reproduction."""
    b, c = baseline["verdict"], candidate["verdict"]
    if b == "PASS" and c != "PASS":
        return [{"class": "PACKAGING_DIFFERENCE" if kind == "PACKAGING" else "REGRESSION_AFTER_INTEGRATION", "where": kind.lower(),
                 "reproduction": {"baseline": baseline["reasons"], "candidate": candidate["reasons"]}, "mandatory": True,
                 "route": "IMPLEMENTATION_REPAIR"}]
    return []
