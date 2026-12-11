"""Reference control-plane kernel for the ASMH contracts (draft.3). Executable contract model, NOT the product runtime.

It loads the normative contracts (state-machines.yaml, proposal-kinds.yaml, guard-predicates.yaml, external-operations.yaml,
capability-availability.yaml, trace-edge-rules.yaml, the K5 schemas) and executes them:
  * fire():    a transition commits only if the entity is in a `from` state and every `pre` predicate holds when evaluated in the
               same transaction (G06). Coupled transitions commit in the same transaction. Effects are recorded in the outbox and
               dispatched by named handlers (effect_registry). A failure rolls the whole transaction back.
  * submit():  the proposal pipeline (C02.9): kind -> role -> task kind -> assurance type -> fencing -> schema -> authority (SR-00)
               -> semantic rules -> commit.
  * intents:   executor and reconciler over a simulated external environment with crash injection (G20).
Nothing in here trusts a status written by an agent: derived values are recomputed with asmh_ref.semantic.
"""
import math
import copy, hashlib, secrets, urllib.parse, json, os, re, sys, collections, unicodedata
import yaml
from jsonschema import Draft202012Validator
from . import semantic as S
from . import aci as _aci
from . import current as CUR
from . import canon

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
if TOOLS not in sys.path: sys.path.insert(0, TOOLS)


class Rejected(Exception):
    def __init__(self, layer, reasons):
        self.layer = layer; self.reasons = reasons if isinstance(reasons, list) else [reasons]
        super().__init__(f"{layer}: {'; '.join(self.reasons)[:400]}")


CONTRACT_OVERRIDE = None    # set by the validator so that negative tests exercise mutated contracts


def load_contracts(root):
    if CONTRACT_OVERRIDE is not None: return copy.deepcopy(CONTRACT_OVERRIDE)
    con = os.path.join(root, "tools", "source-data", "contracts")
    y = lambda n: yaml.safe_load(open(os.path.join(con, n)))
    C = {n.split(".")[0]: y(n) for n in os.listdir(con) if n.endswith(".yaml")}
    import glob
    sroot = os.path.join(root, "05-contracts", "schemas")
    C["schemas"] = {os.path.relpath(f, sroot): json.load(open(f)) for f in glob.glob(os.path.join(sroot, "**", "*.json"), recursive=True)}
    return C


def approval_ok_(K, kind, subject):
    from .predicates import approval_ok
    return approval_ok(K, kind, subject)

from . import product_validation as PV
from . import oracles as OR

class Env:
    """Simulated external world: deployment targets, trackers, chat, runtimes, health. The kernel only observes it."""
    def __init__(self):
        self.regression = {}
        self.workspace = {}          # candidate ref -> {path: [imported paths]}: the tree an agent wrote in its sandbox (observed by the controller at completion)
        self.eval_stage3 = {}               # draft.6 (P23 Stage 3): {executed_lines: {file: n}, tokens_per_task, token_cap, pools: {dev, val, test}, rollouts, changed_files (round 3: the diff the evaluation service observed)}
        self.eval_runs = {}                 # evaluation service observations: {parallel_sampling|sequential_refinement|harness_scaling|candidate: {score, budget_usd, ci95}}
        self.system_verification = "PASS"     # outcome the system-level verification run observes
        self.staging_checks = {"smoke": "PASS", "recovery": "PASS", "rollback_rehearsal": "PASS"}   # what the staging environment reports
        self.web = {}                # url -> content: what the (simulated) web returns to the tool gateway
        self.spike_rel_tol_max = 0.1     # policy: largest relative tolerance a spike replay may use (RV10-H07-b); replay data may only tighten it
        self.fetch_allow = None       # canonical hosts the tool gateway may fetch from; None = every non-production host of the simulated web
        self.production_hosts = {"prod-db.internal.example.com", "prod", "prod-canary"}   # environment registry: hosts of the production environment (simulated)
        self.source_catalog = {}     # publisher/org -> {"quality": class, "current_version": v}: the curated source catalog (C09.14), maintained by humans
        self.registry = {}           # (name, version) -> {"integrity": hash}: packages the registry proxy serves
        self.constraint_outcomes = {}       # round 3 (P13): constraint id -> outcome the constraint checker observes (default PASS)
        self.constraint_trajectory = []     # round 3 (P13): constraint ids in the order the work satisfied them (default: authoring order)
        self.run_failures = {}       # review round 23 (P25): task -> failure classes the controller observed (build, test, crash, timeout ...)
        self.effects = {}            # key -> {"kind","target","digest","count"}
        self.reachable = True
        self.health = True
        self.runtimes = [{"id": "pi", "profiles": {"planner", "builder", "research", "research_experiment", "test_author", "trace_discovery", "semantic_judge"}, "accepts_middleware": True}]
        self.crash_after_effect = False   # executor crashes after the effect happened but before it was recorded
        self.crash_before_effect = False  # executor crashes before the call left the process
        self.calls = collections.Counter()
        self.branches = {"main": "rev-0"}  # target branch heads the source host reports (draft.4, H08)
        # draft.5 (final audit J03): the source host builds the exact prospective merge tree of (target revision, candidate); CI runs the
        # integration and regression suite on THAT tree. integration_ci maps tree id -> outcome the CI reports (simulated world; a tree
        # not listed reports integration_ci_default). merge_conflicts lists (target revision, candidate) pairs that do not merge cleanly.
        self.integration_ci = {}; self.integration_ci_default = "PASS"; self.merge_conflicts = set()
        self.branch_trees = {}             # branch -> tree id of its head as the host reports it after a merge
        self.merge_drift = False           # the host merges something other than the tested tree (fault injection)
        # draft.5 (Autonomous Product Validation, C13.23): the PRODUCT runtime, separate from the coding-agent runtime. product_faults maps a
        # subject (commit, merge tree or release artifact digest) to the defects the simulated product has when it is built from that subject;
        # packaged_faults adds defects that appear only in the packaged release build. The kernel never reads them: it drives the product
        # through product_validation.SimProduct.act() only. app_environment describes the isolated environment (services, database, data).
        self.product_faults = {}; self.packaged_faults = {}
        self.product_spec = None          # ground truth of what the built product contains (pages, operations, dependencies); None = PV.SAMPLE_PRODUCT
        self.app_environment = {"id": "env-isolated-1", "services": ["app", "db"], "database": "postgres-16", "data": "synthetic-v1", "network": "isolated"}

    def prospective_tree(self, target_rev, candidate):
        if (target_rev, candidate) in self.merge_conflicts: return None
        return "tree-" + hashlib.sha256(f"{target_rev}|{candidate}".encode()).hexdigest()[:16]

    def perform(self, op, intent):
        """Perform an external call. NATIVE targets deduplicate by intent id (the idempotency key)."""
        key = intent["fingerprint"] if op["idempotency"] != "NATIVE" else intent["fingerprint"] + "|" + intent["id"]
        if self.crash_before_effect:
            self.crash_before_effect = False; raise TimeoutError("executor crashed before the call")
        self.calls[intent["fingerprint"]] += 1
        e = self.effects.setdefault(intent["fingerprint"], {"kind": intent["kind"], "target": intent["target"], "digest": intent["params_digest"], "count": 0, "keys": set()})
        if op["idempotency"] == "NATIVE" and key in e["keys"]: pass
        else: e["count"] += 1; e["keys"].add(key)
        if intent["kind"] == "MERGE" and e["count"] == 1:
            self.branches[intent["target"]] = "rev-" + intent["params_digest"][7:19]   # merged: the head moves
            tree = (intent.get("merge_binding") or {}).get("tree")
            self.branch_trees[intent["target"]] = ("tree-drift-" + str(tree)) if self.merge_drift else tree
        if self.crash_after_effect:
            self.crash_after_effect = False; raise TimeoutError("executor crashed after the call")
        return "ok"

    def lookup(self, op, intent):
        if not self.reachable or op["idempotency"] == "NONE": return "INDETERMINATE"
        e = self.effects.get(intent["fingerprint"])
        if not e or e["count"] == 0: return "ABSENT"
        return "PRESENT" if e["digest"] == intent["params_digest"] else "DIFFERENT"


def _inplace(cur, snap):
    for i in list(cur):
        if i not in snap: del cur[i]
    for i, v in snap.items():
        if i in cur and isinstance(cur[i], dict): cur[i].clear(); cur[i].update(v)
        else: cur[i] = v


ALL_KERNELS = []     # every kernel built in this process (coverage is the union over the scenario and its variants)


class Kernel:
    MACHINES = ["project", "task", "execution_run", "gate", "approval", "waiver", "requirement", "side_effect_intent", "release"]

    def __init__(self, root, deployed_phase=8):
        ALL_KERNELS.append(self); self.root = root; self.C = load_contracts(root)
        self.runnability = {"default": "RUNNABLE", "tasks": {}}      # draft.6 (K04): fail closed, every increment is runnable unless classified
        self.sm = self.C["state-machines"]; self.pk = self.C["proposal-kinds"]["kinds"]
        self.T = {m: {t["id"]: t for t in self.sm[m]["transitions"]} for m in self.MACHINES}
        self.ops = {o["intent_kind"]: o for o in self.C["external-operations"]["operations"]}
        self.caps = {c["capability"]: c for c in self.C["capability-availability"]["capabilities"]}
        self.edge_rules = self.C["trace-edge-rules"]["rules"]
        self.gates = {g["id"]: g for g in self.C["gates"]["gates"]}
        import validate_contracts as V
        self.V = V; self.reg = V.registry(self.C["schemas"]); self.gen = V.Gen(self.reg)
        self.deployed_phase = deployed_phase
        self.db = {m: {} for m in self.MACHINES}
        self.art = {}            # artifact id -> {"type","record","version","digest","status"}
        self.evidence = {}       # evidence id -> {"task","obligation_id","outcome","channel","candidate","current","signed"}
        self.links = {}          # trace links (validated by the kernel only)
        self.outbox = []; self.log = []; self.fired = collections.Counter(); self.accepted = collections.Counter()
        self.rejections = []; self.pred_eval = collections.Counter(); self.env = Env(); self.clock = 0; self.seq = 0
        self.gate_sources = {}; self.current_diagnosis = {}; self.qa_obligations = {}; self.admitted_dependencies = {}; self.installed_harness = "harness:seed"; self.release_branch = "main"; self.policy_deny = set(); self.policy_version = "policy-v1"; self.budget = 1000.0; self.owner = "human:owner"; self.ids = collections.Counter()
        self.middleware_baseline = self.C["middleware-baseline"]
        self._ops_ready = True
        self.rules_applied = collections.Counter()   # (proposal kind, SR-xx) actually applied by a commit handler (CHK-17 checks against proposal-kinds.yaml)
        self.rubric_family = {}; self.judges = {}    # rubric artifact -> family; family -> current judge {model, prompt_digest}
        self._kind = None
        self._receipts = set()  # digests of executor/reconciler receipts (I02/I04)
        self._sessions = {}     # principal -> session issued by login(); human-triggered transitions take the actor from here, never from the caller
        self.principals = {}    # principal id -> {"type": "human" | "service", "roles": set}; roles come from here (OIDC + project membership), never from the caller (reviewer 2, A5)
        self.code = {}          # code store (C08 index): commit or candidate ref -> {"files": set, "task": id}; written only by the controller from the frozen candidate (reviewer 2, A1)
        from . import predicates as P
        self.PRED = P.PREDICATES; self.P = P

    # ------------------------------------------------------------------------------------------------ basics
    PFX = {"project": "prj", "task": "tsk", "execution_run": "run", "gate": "gat", "approval": "apr", "waiver": "wvr", "requirement": "req", "side_effect_intent": "int", "release": "rel"}
    def nid(self, p):
        """IDs follow the K5 id pattern ^[a-z]{3}_[0-9A-HJKMNP-TV-Z]{26}$ so that records built from kernel state validate."""
        p = self.PFX.get(p, p.rstrip("_")[:3]); self.ids[p] += 1; return f"{p}_01J{self.ids[p]:023d}"
    def tick(self, n=1):
        self.clock += n
        # round 8 (RV29-OPS-a, DEP-c): the operations loop (C16) runs on the controller clock: the serving release is re-decided
        # whatever changed (registry facts, constraints, admissions, a rollback confirmed by the executor or the reconciler)
        if getattr(self, "_ops_ready", False): self.operations_review()
    def get(self, m, i): return self.db[m][i]
    @property
    def pid(self): return next(iter(self.db["project"]))
    def create(self, m, i=None, **attrs):
        i = i or self.nid(m); e = {"id": i, "state": self.sm[m]["initial"], "version": 1, **attrs}
        self.db[m][i] = e; self.emit("created", m, i); return e
    def emit(self, typ, m, i, **kw): self.seq += 1; self.log.append({"seq": self.seq, "t": self.clock, "type": typ, "machine": m, "id": i, **kw})

    # Reliance views (structural fix, type 4): an approval binds the digest of exactly what it authorises. Besides whole records,
    # two finer views exist so that an approval for one subtask or one paper unit cannot be reused for another, and stays valid while
    # unrelated parts of the plan or contract change.
    SUBTASK_SPEC_KEYS = ("question", "type", "addresses", "depends_on")
    @staticmethod
    def subtask_spec(node): return None if node is None else {k: node.get(k) for k in Kernel.SUBTASK_SPEC_KEYS}
    @staticmethod
    def unit_spec(u): return None if u is None else {k: v for k, v in u.items() if k not in ("status", "descope_approval")}
    def digest_of(self, subject):
        if len(subject) == 3:
            typ, i, sub = subject
            if typ == "subtask":
                node = next((x for x in self.art[i]["record"].get("subtasks", []) if x.get("id") == sub), None)
                if node is None: raise KeyError(subject)
                return S.digest(self.subtask_spec(node))
            if typ == "dependency":                     # review round 23 (P17 ASK): the exact dependency record under review
                return S.digest(self.dependency_reviews[(i, sub)])
            if typ == "unit":
                u = next((x for x in self.art[i]["record"].get("units", []) if x.get("unit_id") == sub), None)
                if u is None: raise KeyError(subject)
                return S.digest(self.unit_spec(u))
            raise KeyError(typ)
        typ, i = subject
        if typ == "artifact": return self.art[i]["digest"]
        if typ == "requirement":       # clarifications and the project's constraints are part of what a SPEC approval binds (round 4, B12b)
            # round 6 (RV27-P13-a, architecture bug: binding constraints here made every SPEC approval stale whenever a constraint was accepted,
            # and nothing re-requested them): a constraint is approved by its own acceptance (owner or architect, bound to the constraint), so
            # a SPEC approval binds the requirement and its clarifications only
            r = self.db["requirement"][i]; cons = []
            # structural fix (type 4): bind the requirement's CONTENT. r["version"] is the entity's transition counter, which the approval's
            # own Q02 transition increments, so binding it made every SPEC approval stale at the moment it was granted (found by the
            # CMP-1 change, which now requires current bindings; the release gate had been counting stale approvals).
            return S.digest({"id": r["id"], "c": r["criteria"], "s": r["statement"], "cl": r.get("clarifications", []), "k": cons})
        if typ == "release": r = self.db["release"][i]; return S.digest(r["manifest"])
        if typ == "project": return S.digest(self.db["project"][i].get("request_digest"))
        if typ == "task": return S.digest(self.db["task"][i]["objective"])
        if typ == "intent":           # the ESCALATION approval binds the recorded resolution too (round 5, N5)
            x = self.db["side_effect_intent"][i]; return S.digest({"p": x["params_digest"], "r": x.get("resolution")})
        raise KeyError(typ)

    def put_artifact(self, typ, record, aid=None, status=None):
        aid = aid or self.nid("art")
        prev = self.art.get(aid)
        self.art[aid] = {"id": aid, "type": typ, "record": record, "version": (prev["version"] + 1) if prev else 1, "digest": S.digest(record), "status": status}
        if prev and typ == "capability-register" and prev.get("was_verified"): self.art[aid]["was_verified"] = True     # history is controller-held (SR-17)
        if prev and prev.get("task") and prev["type"] == typ: self.art[aid]["task"] = prev["task"]          # owning task survives new versions (J05)
        self.emit("artifact.versioned", "artifact", aid, type=typ); return aid

    def _record_refused_attempt(self, typ, record, status):
        """Review round 21 (RV21-J04-a/b), structural: a writer of resolved evidence (current.RESOLVED) that refuses an attempt AFTER the
        evidence key is known records the attempt first; the record survives the refusal's rollback (surface._wrap), so a newer negative
        result can never be lost behind an older positive one. Not for any other type."""
        if typ not in CUR.RESOLVED: raise RuntimeError(f"_record_refused_attempt: {typ} is not a resolved evidence type")
        aid = self.put_artifact(typ, record, status=status)
        self.__dict__.setdefault("_refused_evidence", []).append(self.art[aid]); return aid
    def arts(self, typ): return [a for a in self.art.values() if a["type"] == typ]

    # ------------------------------------------------------------------------------------------------ transitions
    def check(self, m, i, tid, ctx):
        t = self.T[m][tid]; e = self.db[m][i]
        if "*" not in t["from"] and e["state"] not in t["from"]:
            return [f"{m} {i} is {e['state']}, {tid} needs {t['from']}"]
        bad = []
        for p in t.get("pre", []) or []:
            name, arg = (p[:-1].split("(") + [None])[:2] if "(" in p else (p, None)
            self.pred_eval[name] += 1
            ok, why = self.PRED[name](self, m, e, arg, ctx)
            if not ok: bad.append(f"{p}: {why}")
        return bad

    TASK_RUN = {"LEASED": {"REQUESTED", "NEGOTIATING", "STARTING", "RESUMING", "CANCELLING"}, "RUNNING": {"RUNNING", "CANCELLING"}, "VERIFYING": {"COMPLETED"},
                "SUSPENDED": {"SUSPENDED", "COMPLETED"}}
    RUN_TERMINAL = {"REJECTED", "CANCELLED", "COMPLETED", "FAILED", "EXPIRED", "SUPERSEDED"}

    def task_run_ok(self, t):
        """INV-01..INV-06 for one task and its current run."""
        r = self.db["execution_run"].get(t.get("run")); rs = r["state"] if r else None; ts = t["state"]
        if ts in self.TASK_RUN: return rs in self.TASK_RUN[ts]
        idle = rs is None or rs in self.RUN_TERMINAL or rs == "SUSPENDED"
        if ts in ("PENDING", "BLOCKED", "READY", "SUCCEEDED", "FAILED_RETRYABLE"): return idle
        if ts == "FAILED_TERMINAL": return idle or rs == "CANCELLING"
        if ts in ("CANCELLED", "INVALIDATED"): return rs is None or rs in self.RUN_TERMINAL or rs == "CANCELLING"
        return True

    def pair_consistent(self, m, e, pm, pe):
        if {m, pm} == {"task", "execution_run"}:
            t = e if m == "task" else pe; return self.task_run_ok(t)
        return True

    def machine_of(self, tid):
        return next(m for m in self.MACHINES if tid in self.T[m])

    def _partner(self, m, e, pm):
        if m == "task" and pm == "execution_run": return e.get("run") if e.get("run") in self.db["execution_run"] else None
        if m == "execution_run" and pm == "task": return e["task"]
        if m == "release" and pm == "project": return self.pid
        if m == "project" and pm == "release": return next((r["id"] for r in self.db["release"].values() if r["state"] == "PROMOTING"), None)
        return None

    def _authenticate(self, m, tid, ctx):
        """Reviewer 3 (AT3-01/03): a human-only trigger, or any context that claims an approver or approver roles, needs an authenticated
        session; actor, approver and roles are then taken from the session and the registry, never from the caller. An `actor` claim without
        a session may only name an agent (a task id), never a human principal."""
        t = self.T[m][tid]; trig = [x.strip() for x in str(t.get("trigger", "")).split("|")]
        human_only = all(x.startswith("human.") for x in trig)
        claims = any(k in ctx for k in ("approver", "approver_roles", "session"))
        if not (human_only or claims):
            if "actor" in ctx and (ctx["actor"] in self.principals or not str(ctx["actor"]).startswith("tsk_")):
                raise Rejected("authentication", f"{tid}: actor {ctx['actor']} is not an agent task and presented no authenticated session")
            return ctx
        if not ctx.get("session"): raise Rejected("authentication", f"{tid}: human action without an authenticated session (actor and roles are never taken from the caller)")
        pid = self.principal_of(ctx["session"])
        return dict(ctx, actor=pid, approver=pid, approver_roles=self.roles_of(pid, ctx.get("approver_roles") or ()))
    def fire(self, m, i, tid, couple=(), **ctx):
        """Commit transition tid and its coupled transitions in ONE transaction, or raise Rejected and change nothing.
        Coupling is enforced, not optional: after each transition, for every coupled machine whose entity is in a `from` state of a
        coupled transition, the first such transition whose guard holds is applied too; if none holds, the transaction aborts (C02.2)."""
        ctx = self._authenticate(m, tid, ctx)
        snap = self._snapshot()
        try:
            explicit = {(mm, ii): tt for (mm, ii, tt) in couple}
            for (mm, ii, tt) in couple:
                if tt not in (self.T[m][tid].get("couples") or []) and tid not in (self.T[mm][tt].get("couples") or []):
                    raise Rejected("coupling", f"{tt} is not coupled with {tid}")
            queue = [(m, i, tid)] + list(couple); touched = {(m, i)} | set(explicit)
            while queue:
                mm, ii, tt = queue.pop(0)
                bad = self.check(mm, ii, tt, ctx)
                if bad: raise Rejected("guard", [f"{tt}: {b}" for b in bad])
                e = self.db[mm][ii]; t = self.T[mm][tt]
                byp = {}
                for c in t.get("couples") or []:
                    byp.setdefault(self.machine_of(c), []).append(c)
                partners = {pm: self._partner(mm, e, pm) for pm in byp}          # partner as it was BEFORE this transition's effects
                frm = e["state"]; e["state"] = t["to"]; e["version"] += 1; e["since"] = self.clock
                if mm == "task" and tt == "T07": e["suspended_from"] = frm
                self.fired[(mm, tt)] += 1; self.emit("transitioned", mm, ii, transition=tt, frm=frm, to=t["to"])
                if mm == "release" and tt in ("L14", "L13"): self._serving_update(ii, tt)
                for eff in t.get("effects", []) or []:
                    self.effect(eff, mm, e, ctx)
                for pm, cands in byp.items():
                    pid_ = partners[pm]
                    if pid_ is None or (pm, pid_) in touched: continue
                    pe = self.db[pm][pid_]
                    match = [c for c in cands if "*" in self.T[pm][c]["from"] or pe["state"] in self.T[pm][c]["from"]]
                    if not match:
                        if self.pair_consistent(mm, e, pm, pe): continue
                        raise Rejected("coupling", f"{tt} leaves {pm} {pid_} in {pe['state']}, which violates INV-01..06, and no coupled transition applies")
                    ok = [c for c in match if not self.check(pm, pid_, c, ctx)]
                    if not ok:
                        if self.pair_consistent(mm, e, pm, pe): continue      # the partner is already consistent: no coupled step needed
                        raise Rejected("coupling", f"{tt} requires one of {match} on {pm} {pid_} ({pe['state']}) and none of their guards hold")
                    queue.append((pm, pid_, ok[0])); touched.add((pm, pid_))
            self._record_derived(m, i, tid)
            return self.db[m][i]
        except Rejected as r:
            self._restore(snap); self.rejections.append((m, i, tid, r.reasons)); raise
        except Exception:
            self._restore(snap); raise

    def _record_derived(self, m, i, tid):
        """Persist the derived records a guard computed, as the typed artifacts the schemas define (controller-produced)."""
        if tid == "P07":
            comp = self.current_compilation(); self.put_artifact("design-coverage-report", dict(comp.get("coverage", {}), compilation=comp["id"]), status="DERIVED")
        elif tid == "P10" and getattr(self, "last_trace", None): self.put_artifact("trace-validation-report", self.last_trace, status="DERIVED")
        elif tid == "T12" and m == "task" and self.db["task"][i].get("obligations"): self.put_artifact("obligation-set", self.db["task"][i]["obligations"], status="DERIVED")
        elif tid == "T03" and m == "task": self.put_artifact("middleware-manifest", self.db["task"][i].get("middleware_manifest") or self.default_manifest(), status="NEGOTIATED")

    def try_fire(self, *a, **k):
        try: self.fire(*a, **k); return True, None
        except Rejected as r: return False, r

    def _snapshot(self):
        keep = (self.db, self.art, self.evidence, self.links, self.outbox, self.budget, self.ids, self.seq, self.log, self.fired)
        return copy.deepcopy((self.db, self.art, self.evidence, self.links, self.outbox, self.budget, self.ids)) + (len(self.log), copy.deepcopy(self.fired))
    def _restore(self, s):
        """Roll back IN PLACE so that references held by callers stay valid."""
        db, art, ev, links, outbox, self.budget, ids, n, fired = s
        for m in self.db: _inplace(self.db[m], db[m])
        _inplace(self.art, art); _inplace(self.evidence, ev); _inplace(self.links, links)
        self.outbox[:] = outbox; self.ids.clear(); self.ids.update(ids); self.fired.clear(); self.fired.update(fired); del self.log[n:]

    # ------------------------------------------------------------------------------------------------ effects (registry handlers)
    def effect(self, eff, m, e, ctx):
        name, arg = (eff[:-1].split("(") + [None])[:2] if "(" in eff else (eff, None)
        if name not in self.sm["effect_registry"]: raise Rejected("effect", f"unregistered effect {name}")
        self.outbox.append({"effect": name, "arg": arg, "machine": m, "id": e["id"], "t": self.clock})
        h = getattr(self, "eff_" + name.replace(".", "_"), None)
        if h: h(m, e, arg, ctx)

    def eff_planning_task_create(self, m, e, kind, ctx):
        pj = self.db["project"][e["id"]] if m == "project" else self.db["project"][e.get("project") or self.pid]
        basis = {"kind": "PROJECT_REQUEST"} if kind in self.sm["task"]["kinds"]["pre_specification"] else {"kind": "APPROVED_REQUIREMENTS", "requirement_refs": self.approved_reqs()}
        if kind == "OPERATIONS":                                 # reviewer 3 AT3-12: retirement work is a maintenance item (AUTH-3)
            mi = self.put_artifact("maintenance-item", {"item_id": self.nid("mi"), "kind": "RETIREMENT_STEP", "source": f"{m}:{e['id']}", "affected_components": [pj["id"]], "severity": "MEDIUM", "state": "OPEN"}, status="OPEN")
            basis = {"kind": "MAINTENANCE", "maintenance_item": mi}
        role = {"RESEARCH": "research", "OPERATIONS": "planner"}.get(kind, "planner")
        self.create("task", kind=kind, role=role, project=pj["id"], basis=basis, deps=[], objective=f"{kind} for {pj['id']}", created_by="asmh-control-plane", attempts=0)

    def eff_approval_request(self, m, e, kind, ctx):
        subj = ("requirement", e["id"]) if m == "requirement" else ("release", e["id"])
        self.request_approval(kind, subj, requested_by=ctx.get("actor", "asmh-control-plane"), author=e.get("author"))

    def eff_lease_grant(self, m, e, arg, ctx):
        e["lease_token"] = e.get("lease_token", 0) + 1; ttl_ = ctx.get("lease_ttl", self.LEASE_TTL); ttl_ = ttl_ if type(ttl_) is int and 0 < ttl_ <= self.LEASE_TTL else self.LEASE_TTL   # RV9-H09-f (NaN, oversize)
        e["lease_expires"] = self.clock + ttl_
        if m == "task":     # review round 9 (RV9-H08-a): the expected obligation set is frozen when the work is leased; a later compilation can add, never remove
            fz = {o["id"]: o for o in e.get("frozen_obligations", [])}
            for o in self.obligation_set(e)["expected"]: fz.setdefault(o["id"], o)
            e["frozen_obligations"] = list(fz.values())
        cost = e.get("budget", 1.0); self.budget -= cost; e["reserved"] = cost
    def eff_lease_revoke(self, m, e, arg, ctx): e["lease_token"] = e.get("lease_token", 0) + 1; e.pop("lease_expires", None)
    def eff_lease_release(self, m, e, arg, ctx): e.pop("lease_expires", None)
    def eff_run_create_or_resume(self, m, e, arg, ctx):
        r = self.db["execution_run"].get(e.get("run"))
        if not r or r["state"] in self.sm["execution_run"]["terminal"] or (r["state"] == "SUSPENDED" and not r.get("resumable", True)):
            r = self.create("execution_run", task=e["id"], token=e["lease_token"]); e["run"] = r["id"]
        else: r["token"] = e["lease_token"]
    def eff_evidence_mark_stale(self, m, e, arg, ctx):
        for ev in self.evidence.values():
            if ev["task"] == e["id"]: ev["current"] = False
    def eff_release_freeze_digest(self, m, e, arg, ctx): e["frozen_digest"] = S.digest(e["manifest"])
    def eff_gate_invalidate_evidence(self, m, e, arg, ctx):
        """Reviewer 3 AT3-09: a STALE gate loses its evidence; G04 needs evidence collected again against the new dependency versions."""
        self.db["release"][e["release"]].setdefault("gate_evidence", {}).pop(e["gate"], None)
    def resolve_mismatch(self, intent_id, observed, observation_ref, session):
        """K4 POST /intents/{id}:resolve (draft.3, reviewer 2 A2): an owner records what the target really shows, through an ESCALATION
        approval bound to the intent; I07 fires only with both. ABSENT never counts as a deployment."""
        it = self.db["side_effect_intent"][intent_id]
        if it["state"] != "MISMATCH": raise Rejected("state", "intent is not in MISMATCH")
        by = self.principal_of(session)
        if not {"owner", "release_manager", "qa"} & self.roles_of(by): raise Rejected("authority", f"{by} may not resolve a deployment mismatch")   # round 5, N5
        if any(a["subject"] == ("intent", intent_id) and a["kind"] == "ESCALATION" and a["state"] in ("REQUESTED", "GRANTED") for a in self.db["approval"].values()):
            raise Rejected("state", "a resolution is already under or past ESCALATION; it is changed only after that approval is denied or revoked")
        if observed == "PRESENT" and self.ops[it["kind"]]["idempotency"] != "NONE":
            # round 4 (B02): for an operation the reconciler can look up (every deploy kind), PRESENT must be a fresh reconciler observation;
            # an unreachable target means "wait", never "PRESENT". Only NONE operations (messages) rest on a human attestation.
            obs = self.env.lookup(self.ops[it["kind"]], it)
            if obs != "PRESENT": raise Rejected("observation", f"the reconciler observes {obs} at the target: the resolution cannot say PRESENT")
            observation_ref = self._receipt(intent_id, "reconciler", obs)["digest"]
        it["resolution"] = {"observed": observed, "observation_ref": observation_ref, "by": by}
        return self.request_approval("ESCALATION", ("intent", intent_id), requested_by="asmh-reconciler", author=by)   # the resolver cannot also approve
    def eff_invalidation_fan_out(self, m, e, arg, ctx):
        """Requirement change: every approval bound to it goes STALE, dependent tasks INVALIDATED, release evidence stale (C02.7)."""
        rid = e["id"] if m == "requirement" else ctx.get("changed_requirement")
        self.pending_invalidation = getattr(self, "pending_invalidation", []) + [rid]
        crit = set(self.db["requirement"][rid]["criteria"]) if rid in self.db["requirement"] else set()
        # draft.3 (reviewer CX-3): the fan-out is executed, not only recorded.
        for a in list(self.db["approval"].values()):                       # approvals bound to the requirement go STALE (A04)
            if a["subject"] == ("requirement", rid) and a["state"] in ("GRANTED", "REQUESTED"): self.fire("approval", a["id"], "A04", changed=[rid])
        for ev in self.evidence.values():                                   # evidence for its criteria is no longer CURRENT
            if set(ev.get("criteria", [])) & crit: ev["current"] = False
        for rel in self.db["release"].values():                             # releases in flight lose their authorisation
            if rel["state"] not in self.sm["release"].get("terminal", []) and rel["state"] != "DEPLOYED":
                rel.setdefault("stale_requirements", []).append(rid)
                for a in list(self.db["approval"].values()):
                    if a["subject"] == ("release", rel["id"]) and a["state"] in ("GRANTED", "REQUESTED"): self.fire("approval", a["id"], "A04", changed=[rid])
    def eff_escalation_create(self, m, e, arg, ctx): self.create_escalation(m, e["id"], ctx.get("reason", "escalation"))
    def eff_incident_create(self, m, e, arg, ctx): self.emit("incident", m, e["id"])
    def eff_capability_register_update(self, m, e, arg, ctx): self.capability_status()
    def eff_attempt_increment(self, m, e, arg, ctx): e["attempts"] = e.get("attempts", 0) + 1
    def eff_expiry_increment(self, m, e, arg, ctx): e["lease_expiries"] = e.get("lease_expiries", 0) + 1     # round 5 (RV26-P25-b)
    def eff_attempt_reset(self, m, e, arg, ctx): e["attempts"] = 0; e["lease_expiries"] = 0     # round 6 (RV27-P25-a): a reopened task gets a fresh restart budget too
    def eff_verification_enqueue(self, m, e, arg, ctx): self.emit("verification.enqueued", m, e["id"], arg=arg)
    def eff_intent_create(self, m, e, kind, ctx):
        rel = e
        target = ctx.get("target", {"DEPLOY_STAGING": "staging", "DEPLOY_CANARY": "prod-canary", "DEPLOY_FULL": "prod", "ROLLBACK": "prod" if rel["state"] != "ROLLING_BACK" or rel.get("env") != "staging" else "staging"}.get(kind, "x"))
        self.create_intent(kind, target, rel["manifest"], subject=("release", rel["id"]))

    def create_escalation(self, m, i, reason):
        self.emit("escalation", m, i, reason=reason)

    # ------------------------------------------------------------------------------------------------ approvals
    def request_approval(self, kind, subject, requested_by, author=None, approver_role=None):
        a = self.create("approval", kind=kind, subject=subject, binds=self.digest_of(subject), requested_by=requested_by, author=author)
        return a["id"]

    SESSION_TTL = 3600
    def register_principal(self, pid, roles, typ="human"):
        """Project membership (OIDC identity + roles). Returns the credential that only the human (the identity provider) holds; the kernel
        stores only its digest, so nothing reachable from the kernel can recover it (round 4, B01)."""
        tok = secrets.token_hex(16)
        self.principals[pid] = {"type": typ, "roles": set(roles), "cred": S.digest(tok)}; return tok
    def login(self, pid, credential):
        """K4 human authentication: presenting the credential opens a short-lived bearer session. The session token is the only thing a
        human action carries; the principal, roles and approver identity are derived from it, never taken from the caller."""
        p = self.principals.get(pid)
        if not p or p["type"] != "human" or p["cred"] != S.digest(credential): raise Rejected("authentication", f"{pid} is not an authenticated human principal")
        st = secrets.token_hex(16); self._sessions[S.digest(st)] = {"principal": pid, "expires": self.clock + self.SESSION_TTL}; return st
    def principal_of(self, session):
        """Resolve a bearer session token to its principal, or refuse (unknown, forged or expired)."""
        rec = self._sessions.get(S.digest(session)) if isinstance(session, str) else None
        if not rec or self.clock >= rec["expires"]: raise Rejected("authentication", "no valid authenticated session (actor and roles are never taken from the caller)")
        return rec["principal"]
    def roles_of(self, pid, asserted=()):
        """The roles a principal really holds: the registered roles, intersected with the roles it acts under. Unregistered principals and
        agents (task ids, agent:*) hold none."""
        p = self.principals.get(pid)
        if not p or p["type"] != "human": return set()
        return p["roles"] & set(asserted) if asserted else set(p["roles"])
    def grant(self, aid, session, roles=("owner",)):
        """A01 by the human behind `session` (bearer token from login); the approver is derived from the session."""
        a = self.db["approval"][aid]; approver = self.principal_of(session)
        roles_ = self.roles_of(approver, roles)
        r = self.fire("approval", aid, "A01", approver_roles=roles_, session=session)
        a["approved_by"] = approver; a["approver_roles"] = sorted(roles_); return r

    def accept_change_request(self, summary, session):
        """P15: the owner accepts a change request for a new increment (authenticated owner session; round 4)."""
        pid = self.principal_of(session)
        if "owner" not in self.roles_of(pid, ("owner",)): raise Rejected("authority", f"{pid} does not hold the owner role")
        aid = self.put_artifact("change-request", {"summary": summary, "accepted_by": pid}, status="ACCEPTED")
        self.db["project"][self.pid]["change_request"] = aid; return aid
    def propose_requirement_version(self, old_id, statement, author, n_criteria=1):
        """C06 requirement change (P15): a new DRAFT version that supersedes `old_id`; it needs Q01 and a SPEC approval like any requirement,
        and only once it is APPROVED may the old version take Q04 (reviewer 3)."""
        old = self.db["requirement"][old_id]
        if old["state"] != "APPROVED": raise Rejected("state", f"{old_id} is {old['state']}; only an APPROVED version can be superseded")
        new = self.create("requirement", project=old.get("project", self.pid), title=old["title"], statement=statement, author=author, criteria=[], supersedes=old_id,
                          priority=old.get("priority"), critical=old.get("critical"), source_refs=old.get("source_refs", []))
        new["criteria"] = [f"{new['id']}.AC{k+1}" for k in range(n_criteria)]; return new["id"]
    def approved_reqs(self): return sorted(r["id"] for r in self.db["requirement"].values() if r["state"] == "APPROVED")

    # ------------------------------------------------------------------------------------------------ intents (G20)
    def create_intent(self, kind, target, params, subject=None):
        fp = S.digest({"k": kind, "t": target, "p": params})[:23]
        live = [x for x in self.db["side_effect_intent"].values() if x["fingerprint"] == fp and x["state"] != "ABORTED"]
        if live and self.ops[kind]["idempotency"] != "NATIVE":
            raise Rejected("INV-13", f"operation {kind}->{target} already has non-ABORTED intent {live[0]['id']} ({live[0]['state']})")
        if live and self.ops[kind]["idempotency"] == "NATIVE" and any(x["state"] in ("EXECUTING", "UNKNOWN", "INTENDED") for x in live):
            raise Rejected("INV-13", f"operation {kind}->{target} has an unsettled intent {live[0]['id']}")
        it = self.create("side_effect_intent", kind=kind, target=target, params_digest=S.digest(params), fingerprint=fp, subject=subject, created=self.clock)
        self.outbox.append({"effect": "intent.execute", "id": it["id"], "t": self.clock})
        return it["id"]

    def execute_intent(self, iid):
        """Side-effect executor: I01 claim (authorisation rechecked in the same transaction), call, I02 or I03."""
        it = self.db["side_effect_intent"][iid]
        try: self.fire("side_effect_intent", iid, "I01")
        except Rejected as refusal:
            # round 6 (RV27-INT-f, architecture bug: a merge refused at I01 stayed INTENDED for ever and blocked every release as unsettled):
            # the refused intent is ABORTED (I08) and its merge request returns to AWAITING_VERIFICATION, so it can be re-integrated
            if it["kind"] == "MERGE" and it["state"] == "INTENDED":
                reasons = list(getattr(refusal, "reasons", [str(refusal)]))[:5]
                def settle(K=self, iid=iid, reasons=reasons):
                    x = K.db["side_effect_intent"][iid]
                    if x["state"] != "INTENDED": return
                    K.fire("side_effect_intent", iid, "I08")
                    mr = (x.get("subject") or (None, None))[1]
                    if mr in K.art and K.art[mr]["type"] == "merge-request": K.art[mr]["status"] = "AWAITING_VERIFICATION"
                    K.emit("intent.aborted_at_claim", "side_effect_intent", iid, reasons=reasons)
                settle()
                # the refusal still raises (callers see a refusal); the settlement survives the surface rollback (surface._wrap re-applies it)
                self.__dict__.setdefault("_refusal_settlements", []).append(settle)
            elif it["kind"] in ("DEPLOY_STAGING", "DEPLOY_CANARY", "DEPLOY_FULL") and it["state"] == "INTENDED":
                # round 7 (RV28-DEP-a/b): a deploy refused at the claim is aborted and its release rolls back by L12 (authorization.revoked);
                # the ROLLBACK intent of L12 removes whatever an earlier stage of this release placed on the targets
                rid_ = (it.get("subject") or (None, None))[1]
                def settle_d(K=self, iid=iid, rid_=rid_):
                    x = K.db["side_effect_intent"][iid]
                    if x["state"] != "INTENDED": return
                    K.fire("side_effect_intent", iid, "I08")
                    if rid_ in K.db["release"] and K.db["release"][rid_]["state"] in ("DEPLOYING_STAGING", "CANARY", "PROMOTING"):
                        K.fire("release", rid_, "L12")
                    K.emit("intent.aborted_at_claim", "side_effect_intent", iid)
                settle_d(); self.__dict__.setdefault("_refusal_settlements", []).append(settle_d)
            raise
        op = self.ops[it["kind"]]
        try:
            resp = self.env.perform(op, it)
            it["receipt"] = self._receipt(iid, "executor", resp); self.fire("side_effect_intent", iid, "I02")
            if it["kind"] == "MERGE" and it.get("merge_binding"): self._reconcile_merge(it)
            if it["kind"] == "ROLLBACK": self.operations_review()      # round 7 (RV28-RB-a): what the rollback left running is re-decided
            return "CONFIRMED"
        except TimeoutError:
            self.fire("side_effect_intent", iid, "I03"); return "UNKNOWN"

    def _reconcile_merge(self, it):
        """J03: after the merge, the tree the host reports for the branch head must be the tree that was verified; otherwise an incident."""
        b = it["merge_binding"]; actual = self.env.branch_trees.get(b["target_branch"])
        rec = {"intent": it["id"], "expected_tree": b.get("tree"), "actual_tree": actual, "target_branch": b["target_branch"], "head": self.env.branches.get(b["target_branch"])}
        aid = self.put_artifact("merge-reconciliation", rec, status="MATCH" if actual == b.get("tree") else "MISMATCH")
        if actual != b.get("tree"): self._open_incident({"kind": "MERGE_TREE_MISMATCH", "reconciliation": aid})
        return aid
    def _receipt(self, iid, who, value):
        """Reviewer 3 (AT3-02): I02 and I04 require a receipt the executor or reconciler recorded for this intent; a caller cannot mint one."""
        r = {"by": who, "value": value, "t": self.clock, "intent": iid}; r["digest"] = S.digest(r); self._receipts.add(r["digest"]); return r
    def reconcile(self, iid):
        it = self.db["side_effect_intent"][iid]; op = self.ops[it["kind"]]
        obs = self.env.lookup(op, it); it["observation"] = obs; it["observed_at"] = self.clock
        it["receipt"] = self._receipt(iid, "reconciler", obs)
        if obs == "PRESENT":
            self.fire("side_effect_intent", iid, "I04")
            if self.db["side_effect_intent"][iid]["kind"] == "ROLLBACK": self.operations_review()      # round 8 (RV29-DEP-c): reconciler path too
            # review round 11 (RV11-J03-a): a MERGE confirmed by the reconciler (after an executor crash) gets the same tree reconciliation
            # as one confirmed directly; a different merged tree is a MISMATCH with an incident
            if it.get("merge_binding") and self.db["side_effect_intent"][iid]["state"] == "CONFIRMED": self._reconcile_merge(it)
        elif obs == "ABSENT":
            ok, r = self.try_fire("side_effect_intent", iid, "I05")
            if not ok: return "WAIT_SETTLE"
        elif obs == "DIFFERENT":
            self.fire("side_effect_intent", iid, "I06")
            if it.get("merge_binding"): self._reconcile_merge(it)        # round 6 (RV27-INT-a): the host tree is recorded for every settled merge
        else: self.fire("side_effect_intent", iid, "I09")
        return self.db["side_effect_intent"][iid]["state"]

    def release_intent(self, rid, kind):
        return [x for x in self.db["side_effect_intent"].values() if x.get("subject") == ("release", rid) and x["kind"] == kind]

    # ------------------------------------------------------------------------------------------------ verification-derived views
    def obligation_set(self, task):
        """Expected obligations for a task: every test obligation of the compilation that covers one of its criteria (C13.2)."""
        comp = self.current_compilation()
        crit = set(task.get("criteria", []))
        exp = [{"id": o["id"], "mandatory": o.get("mandatory", True), "requires_controller_observation": o.get("tier") == 2}
               for o in (comp["record"]["test_obligations"] if comp else []) if set(o.get("criteria", [])) & crit]
        have = {o["id"] for o in exp}
        exp += [dict(o) for o in task.get("frozen_obligations", []) if o["id"] not in have]     # RV9-H08-a: frozen at lease, never removed
        cand = task.get("candidate")
        obs = [{"obligation_id": ev["obligation_id"], "outcome": ev["outcome"], "channel": ev["channel"], "current": ev["current"] and ev["candidate"] == cand}
               for ev in self.evidence.values() if ev["task"] == task["id"]]
        return {"expected": exp, "observed": obs}

    def current_compilation(self):
        c = [a for a in self.arts("design-compilation") if a.get("status") == "ACCEPTED"]
        return c[-1] if c else None

    def approved_criteria(self):
        return sorted(c for r in self.db["requirement"].values() if r["state"] == "APPROVED" for c in r["criteria"])

    def capability_status(self):
        out = {}
        for cap in self.arts("capability-register"):
            crit = cap["record"]["criteria"]; ce = {}
            for c in crit:
                ev = [e for e in self.evidence.values() if c in e.get("criteria", []) and e["current"]]
                ce[c] = "PASS" if ev and all(e["outcome"] == "PASS" for e in ev) else ("FAIL" if ev else None)
            st = S.derive_capability(cap["record"], ce, cap.get("was_verified", False))
            if st == "VERIFIED": cap["was_verified"] = True
            cap["status"] = st; out[cap["record"]["name"]] = st
        return out

    def trace_report(self):
        """Independent trace validation (C18.4): every approved criterion needs a realises link (structural+semantic PASS) from an
        interface that has a VALIDATED implements link, and a verifies link with behavioural PASS."""
        crit = self.approved_criteria()
        L = [l for l in self.links.values() if l["validation"]["status"] == "VALIDATED" and l["validation"]["assurance"].get("structural") == "PASS"
             and self._endpoint_current(l["from"]) and self._endpoint_current(l["to"])]                       # stale versions never count (G13)
        structural_only = self.deployed_phase < self.caps["independent_trace_discovery"]["available_from_phase"]     # G21 fallback
        need = lambda e: [a for a in next((r["validated_requires"] for r in self.edge_rules if r["edge"] == e), []) if not (structural_only and a == "semantic")]
        L = [l for l in L if all(l["validation"]["assurance"].get(a) == "PASS" for a in need(l["edge"]))]
        realised = {l["to"]["id"] for l in L if l["edge"] == "realises"}
        implemented = {l["to"]["id"] for l in L if l["edge"] == "implements"}
        behavioural = {l["to"]["id"] for l in L if l["edge"] == "verifies" and l["validation"]["assurance"].get("behavioural") == "PASS"}
        ifs_for = collections.defaultdict(set)
        for l in L:
            if l["edge"] == "realises": ifs_for[l["to"]["id"]].add(l["from"]["id"])
        unreal = [c for c in crit if c not in realised]
        unimpl = sorted({i for c in crit for i in ifs_for[c] if i not in implemented})
        nobeh = [c for c in crit if c not in behavioural]
        proposed = {(x["from"]["id"], x["edge"], x["to"]["id"]) for x in self.links.values() if x["origin"] != "INDEPENDENT_DISCOVERY"}
        disc_only = sorted(f"{x['from']['id']} -{x['edge']}-> {x['to']['id']}" for x in self.links.values() if x["origin"] == "INDEPENDENT_DISCOVERY" and (x["from"]["id"], x["edge"], x["to"]["id"]) not in proposed)
        return {"unrealised_criteria": unreal, "unimplemented_interfaces": unimpl, "criteria_without_behavioural_evidence": nobeh, "discovered_not_proposed": disc_only,
                "semantic_assurance": "NOT_RUN (structural-only fallback before phase 2)" if structural_only else "REQUIRED",
                "verdict": "COMPLETE" if not (unreal or unimpl or nobeh) else "INCOMPLETE"}

    # ------------------------------------------------------------------------------------------------ proposal pipeline (C02.9)
    def schema_errors(self, key, inst):
        s = self.C["schemas"][key]
        return [f"{'/'.join(map(str, e.absolute_path))}: {e.message[:140]}" for e in Draft202012Validator(s, registry=self.reg).iter_errors(inst)]

    def resolve(self, ref):
        try: return self.reg.resolver(base_uri="https://schemas.asmh.local/v1/proposals/x.schema.json").lookup(ref).contents
        except Exception:
            try: return self.reg.resolver(base_uri="https://schemas.asmh.local/v1/artifacts/x.schema.json").lookup(ref).contents
            except Exception: return None

    def submit(self, task_id, kind, body, token=None, role=None):
        """Returns the commit result or raises Rejected(layer)."""
        try:
            k = self.pk.get(kind)
            if not k: raise Rejected("kind", f"unknown proposal kind {kind}")
            t = self.db["task"][task_id]
            if role is not None and role != t["role"]: raise Rejected("role", f"the caller asserted role {role}, but task {task_id} holds role {t['role']} (reviewer 3 AT3-10: the role comes from the task)")
            role = t["role"]
            if role not in k["roles"]: raise Rejected("role", f"role {role} may not submit {kind}")
            if t["kind"] not in k["task_kinds"]: raise Rejected("task_kind", f"{t['kind']} task may not submit {kind}")
            if t["kind"] == "VERIFICATION_JOB" and t.get("assurance_type") not in k.get("assurance_types", []):
                raise Rejected("assurance_type", f"{t.get('assurance_type')} job may not submit {kind}")
            # token, state and lease were checked by the runtime gate (surface._gate) before this body runs
            for hook, ev in (("before_tool_call", {"tool": kind, "target": body.get("target_branch") or body.get("name")}), ("before_model_call", {"estimated_cost": 0})):
                d_, why = self.run_hook(task_id, hook, ev)          # the proposal endpoint is a tool call through the shim: mandatory middleware runs here (reviewer 2, A7)
                if d_ == "BLOCK": raise Rejected("middleware", f"{why} blocked {kind} at {hook}")
            d_, red = self.run_hook(task_id, "after_tool_result", {"body": body})
            if d_ == "MODIFY": body = red["body"]                     # mw.secret_scan redacts before anything is stored
            prof = t.get("negotiated_profile") or t.get("profile")
            if k.get("profiles") and prof not in k["profiles"]: raise Rejected("profile", f"{kind} needs execution profile {k['profiles']}, task runs under {prof} (G03)")
            key = "proposals/" + kind.replace(".", "-").replace("_", "-") + ".schema.json"
            errs = self.schema_errors(key, body)
            if errs: raise Rejected("schema", errs[:3])
            errs = S.sr00_authority(body, self.C["schemas"][key], self.resolve)
            if errs: raise Rejected("authority", errs)
            h = getattr(self, "commit_" + kind.replace(".", "_"))
            self._kind = kind
            # review round 8 (RV8-H09-g): token and lease are rechecked after the middleware, immediately before the commit handler
            if t["state"] != "RUNNING" or not self._token_ok(token, t.get("lease_token")): raise Rejected("fencing", "token no longer current at commit")
            self._lease_live(t)
            res = h(t, body)
            self.accepted[kind] += 1; self.emit("proposal.committed", "task", task_id, kind=kind)
            return res
        except Rejected as r:
            self.rejections.append(("proposal", task_id, kind, r.reasons)); raise

    def _lease_live(self, t):
        """Draft.4 (audit H09): a worker's authority ends AT lease expiry, whether or not the recovery scheduler has processed the expiry
        (T08/R14). Every worker action (proposal, tool fetch, checkpoint, hook with a token) checks the expiry atomically with the token."""
        exp = t.get("lease_expires")
        if exp is None or self.clock >= exp: raise Rejected("lease", f"lease of {t['id']} expired at {exp} (now {self.clock}); no worker action is accepted after expiry")
    LEASE_TTL = 50          # policy lease length; a renewal can never extend a lease beyond clock + LEASE_TTL (review round 8, RV8-H09-a/b)
    @staticmethod
    def _token_ok(token, current):
        return type(token) is int and token == current     # RV8-H09-f: a boolean or other type is never a fencing token
    def renew_lease(self, tid, token, ttl=None):
        """Heartbeat (C02 lease renewal): only the current token holder, only before expiry; the token is unchanged. The worker may ask for
        a shorter lease but never a longer one than the policy LEASE_TTL, so authority always ends a bounded time after the last renewal."""
        t = self.db["task"][tid]       # token, state and lease: runtime gate (surface._gate)
        if ttl is None: ttl = self.LEASE_TTL
        if type(ttl) is not int or not (0 < ttl <= self.LEASE_TTL): raise Rejected("lease", [f"renewal length {ttl!r} outside 1..{self.LEASE_TTL} (policy lease length)"])
        t["lease_expires"] = self.clock + ttl; return t["lease_expires"]
    def platform_constraints(self):
        """Review round 8 (RV8-H11-b): the constraint set the controller ALWAYS evaluates, without any caller: the platform policy (no tool
        call from a task to a host of the production environment) plus every constraint registered for the project."""
        base = [{"id": "PLAT-NO-PROD-ACCESS", "kind": "NEVER", "priority": "MANDATORY", "match": {"type": "tool.call", "target_host_in": sorted(self.env.production_hosts)}}]
        return base + list(getattr(self, "registered_constraints", []))
    def register_trajectory_constraint(self, c):
        """Controller operation (project policy, human-approved): add a constraint to the always-evaluated set. BEFORE needs a subject binding."""
        if c.get("kind") == "BEFORE" and not c.get("bind", ["subject"]): raise Rejected("semantic", ["SR-26: BEFORE constraint without a subject binding"])
        if c.get("kind") not in ("BEFORE", "NEVER"): raise Rejected("semantic", ["SR-26: unknown constraint kind"])
        self.registered_constraints = list(getattr(self, "registered_constraints", [])) + [dict(c, priority=S._prio(c.get("priority", "MANDATORY")))]
    def trajectory_gate(self, task_id):
        """Evaluated by the T12 verification guard and by merge authorisation and its I01 recheck (review round 8, RV8-H11-b, RV8-H08-a).
        A MANDATORY FAIL is recorded once (constraint-evaluation + REVIEW request) and blocks until that REVIEW is GRANTED."""
        res = S.evaluate_trajectory(self._traj_events(task_id), self.platform_constraints())
        t = self.db["task"][task_id]
        if res["strict_all_mandatory"] == "FAIL":
            dg = S.digest(res["results"])
            if not any(self.art[a]["digest_results"] == dg for a in t.get("trajectory_violations", []) if "digest_results" in self.art[a]):
                aid = self.put_artifact("constraint-evaluation", dict(res, constraints=[c["id"] for c in self.platform_constraints()]), status="FAIL")
                self.art[aid]["digest_results"] = dg; self.art[aid]["review"] = self.request_approval("REVIEW", ("artifact", aid), requested_by="asmh-controller")
                t.setdefault("trajectory_violations", []).append(aid)
        return [v for v in t.get("trajectory_violations", []) if not approval_ok_(self, "REVIEW", ("artifact", v))]
    def _traj_events(self, task_id=None):
        evs = []
        for e in self.log:
            x = dict(e)
            if e["machine"] == "approval" and e["id"] in self.db["approval"]:
                x["approval_kind"] = self.db["approval"][e["id"]]["kind"]; x["subject"] = "/".join(map(str, self.db["approval"][e["id"]]["subject"]))
            if e["machine"] == "side_effect_intent" and e["id"] in self.db["side_effect_intent"]:
                it = self.db["side_effect_intent"][e["id"]]; x["intent_kind"] = it["kind"]; x["intent_target"] = it["target"]
                if it.get("subject"): x["subject"] = "/".join(map(str, it["subject"]))
            if task_id is None or e.get("id") == task_id or e["machine"] != "task": evs.append(x)
        return evs
    def trajectory_check(self, constraints, task_id=None):
        """Draft.4 (audit H11, P13): evaluate temporal constraints over the controller's own event log (never over agent reports). Events are
        enriched with the approval kind and intent kind they concern; the result is a constraint-evaluation record (SR-26)."""
        evs = self._traj_events(task_id)
        res = S.evaluate_trajectory(evs, constraints); self.rules_applied[("trajectory", "SR-26")] += 1
        aid = self.put_artifact("constraint-evaluation", dict(res, constraints=[c["id"] for c in constraints]), status=res["strict_all_mandatory"])
        # reviewer round 7 (H11): a MANDATORY FAIL is acted on, not only recorded. It opens a REVIEW approval on the evaluation, and for a
        # task-scoped check the task cannot pass verification (mandatory_obligations_pass) until that REVIEW is GRANTED.
        if res["strict_all_mandatory"] == "FAIL":
            self.art[aid]["review"] = self.request_approval("REVIEW", ("artifact", aid), requested_by="asmh-controller")
            if task_id is not None and task_id in self.db["task"]: self.db["task"][task_id].setdefault("trajectory_violations", []).append(aid)
        return aid
    def semantic(self, errs):
        if errs: raise Rejected("semantic", errs)
    def rule(self, sr, errs):
        """Apply a semantic rule inside a commit handler; records that the handler really applies it (validator CHK-17)."""
        self.rules_applied[(self._kind, sr)] += 1; self.semantic(errs)

    # ---- commit handlers: each applies the semantic rules named in proposal-kinds.yaml before committing
    def commit_discovery_report_submit(self, t, b):
        pj = self.db["project"][t["project"]]
        if pj["state"] not in ("INTAKE", "DISCOVERY"): raise Rejected("state", f"project is {pj['state']}: the discovery report was approved at P02 and is frozen (round 5, N2)")
        aid = self.put_artifact("discovery-report", b["report"]); pj["discovery_report"] = aid
        self.request_approval("DISCOVERY", ("artifact", aid), requested_by=t["id"], author=t["id"]); return aid
    def commit_elicitation_report_submit(self, t, b): return self.put_artifact("elicitation-report", b["report"])
    def commit_requirement_draft(self, t, b):
        r = self.create("requirement", project=t["project"], title=b["title"], statement=b["statement"], author=t["id"],
                        criteria=[f"AC{n+1}" for n in range(len(b["acceptance_criteria"]))], critical=b.get("priority") == "MANDATORY")
        r["criteria"] = [f"{r['id']}.{c}" for c in r["criteria"]]
        # draft.6 (P10 §3.3): explicit prohibitions of the specification (forbidden libraries, data that must not live only in memory,
        # no hard-coded answers) that tests cannot capture; each must be a critical item of a code-review obligation
        r["prohibitions"] = [{"id": f"{r['id']}.PR{n+1}", "rule": str(x)} for n, x in enumerate(b.get("prohibitions") or [])]
        return r["id"]
    def commit_requirement_derive(self, t, b):
        parent = self.db["requirement"][b["parent"]["id"]]
        pv = {"id": parent["id"], "state": parent["state"], "version": parent["version"], "acceptance_criteria": [{"id": c} for c in parent["criteria"]]}
        self.rule("SR-14", S.sr14_derived_requirement(b, pv))
        adds = S.derive_adds_behaviour(b["acceptance_criteria"], pv)
        r = self.create("requirement", project=t["project"], title=b["title"], statement=b["statement"], author=t["id"], criteria=[],
                        derived_from={"parent": parent["id"], "parent_version": parent["version"], "adds_behaviour": adds}, critical=parent.get("critical", False))
        r["criteria"] = [f"{r['id']}.AC{n+1}" for n in range(len(b["acceptance_criteria"]))]
        r["criterion_trace"] = {c: ac["parent_criteria"] for c, ac in zip(r["criteria"], b["acceptance_criteria"])}
        if not adds:
            # draft.3 (reviewer CX-1): the agent's own parent_criteria are not trusted; an independent REQUIREMENT_REVIEW job must confirm
            # that the child adds no behaviour before Q06 can fire. Until then the child stays DRAFT.
            r["derived_from"]["scope_review"] = None
            r["scope_job"] = self.controller_create_job("REQUIREMENT_REVIEW", ("requirement", r["id"]))
            self.rubric_family_for_job = getattr(self, "rubric_family_for_job", {}); self.rubric_family_for_job[r["scope_job"]] = "derivation_scope"
        else: r["needs_spec_approval"] = True
        return r["id"]
    def commit_research_plan_update(self, t, b):
        plan = b["plan"]; ledger = self.art[t["ledger_art"]]["record"] if t.get("ledger_art") else None
        # audit H07, reviewer round 7 (RV7-H07-a): a replayed spike unlocks only its own subtask, and only while that subtask's definition in
        # the plan being committed (question, type, unknowns addressed) is the one the spike was submitted against.
        nodes = {x["id"]: x for x in plan.get("subtasks", [])}
        # review round 8 (RV8-H07-c): a subtask that has run (RUNNING or SUCCEEDED in the committed plan) is immutable: its question, type,
        # unknowns and dependencies cannot be changed afterwards; a changed experiment is a new subtask with a new id.
        keyf = lambda x: S.digest({k: x.get(k) for k in ("question", "type", "addresses", "depends_on")})
        ran = t.setdefault("ran_subtasks", {})     # controller history (RV9-H07-b): once a subtask has run, resetting its status does not make it editable
        self.rule("SR-09", [f"SR-09: subtask {i} has run and cannot be redefined or removed; add a new subtask instead" for i, k in ran.items()
                            if i not in nodes or keyf(nodes[i]) != k])
        for x in plan.get("subtasks", []):
            if x.get("status") in ("RUNNING", "SUCCEEDED") and x["id"] not in ran: ran[x["id"]] = keyf(x)
        # structural fix (types 3 and 4): the unknowns a plan must resolve only grow. Sufficiency is judged against every unknown the plan
        # ever listed (controller history), so swapping the real unknowns for an easy one cannot make the research SUFFICIENT.
        known = t.setdefault("plan_unknowns", [])
        gone = [u for u in known if u not in plan.get("unknowns", [])]
        self.rule("SR-09", [f"SR-09: unknown {u!r} was removed from the plan; unknowns only grow (resolve it with evidence instead)" for u in gone])
        for u in plan.get("unknowns", []):
            if u not in known: known.append(u)
        # review round 8 (RV8-H07-a): a WAIVED subtask needs a GRANTED RISK_ACCEPTANCE or REVIEW approval named in its waiver; the agent's
        # own statement of who waived it is never enough.
        # structural fix (type 4): the approval must name THIS subtask (subject ("subtask", plan, id)) and bind the digest of its
        # definition as committed now; an approval of the whole plan, of another subtask or of an earlier definition does not count.
        def _waiver_ok(x):
            ap = self.db["approval"].get(str((x.get("waiver") or {}).get("approval") or ""))
            return bool(ap and ap["state"] == "GRANTED" and ap["kind"] in ("RISK_ACCEPTANCE", "REVIEW") and t.get("plan_art")
                        and ap["subject"] == ("subtask", t["plan_art"], x["id"]) and ap["binds"] == S.digest(self.subtask_spec(x)))
        bad_w = [x["id"] for x in plan.get("subtasks", []) if x.get("status") == "WAIVED" and not _waiver_ok(x)]
        self.rule("SR-09", [f"SR-09: subtask {i} WAIVED without a GRANTED approval" for i in bad_w])
        spike_sts = {self.art[a]["record"].get("subtask_id") for a in t.get("spikes", []) if self.art[a]["status"] == "REPLAYED_CONSISTENT"
                     and self.art[a].get("subtask_spec_digest") == self._subtask_spec_digest(nodes.get(self.art[a]["record"].get("subtask_id")))}
        self.rule("SR-09", S.sr09_research_plan(plan, ledger, accepted=S.accepted_subtasks(plan, ledger, spike_sts)))
        aid = t.get("plan_art"); aid = self.put_artifact("research-plan", plan, aid); t["plan_art"] = aid; return aid
    def tool_fetch(self, tid, url, token=None):
        """Tool gateway fetch (C19): the gateway, not the agent, records each URL a task's run fetched and the digest of what it got.
        Reviewer round 7: the caller presents its fencing token (RV7-H09-d), and every fetch is logged as a tool.call event so trajectory
        constraints observe gateway fetches too (RV7-H11-b)."""
        t = self.db["task"][tid]       # token, state and lease: runtime gate (surface._gate)
        # structural fix (type 2): the gateway decides on the CANONICAL host against an allow-list (deny by default). Production hosts are
        # never on it, in any spelling (case, trailing dot, full-width, percent-encoding, IDNA, numeric IP forms).
        h = canon.url_host(url); prod = {canon.host(x) for x in self.env.production_hosts}
        allow = {canon.host(x) for x in self.env.fetch_allow} if self.env.fetch_allow is not None else {canon.url_host(u) for u in self.env.web} - prod
        allow -= {canon.host(x) for x in S.METADATA_HOSTS}    # draft.6 (P26 §10.7): cloud metadata endpoints are a floor no allow-list can open
        if S.is_metadata_host(h):                             # review round 23 (RV23-P26-a/b): by parsed address and alias, any spelling
            self.rejections.append(("gateway", tid, url, "cloud metadata endpoint"))
            raise Rejected("policy", [f"tool gateway: {h!r} is a cloud instance-metadata endpoint; no allow-list can open it (P26)"])
        if not h or h not in allow:        # the detective layer (PLAT-NO-PROD-ACCESS, SR-26) still catches a misconfigured allow-list
            self.rejections.append(("gateway", tid, url, "host not on the fetch allow-list"))
            raise Rejected("policy", [f"tool gateway: host {h or url!r} is not on the fetch allow-list (production hosts never are)"])
        self.emit("tool.call", "task", tid, tool="gateway.fetch", target=url)
        if url not in self.env.web: raise Rejected("observation", f"{url} not reachable")
        t.setdefault("fetched", {})[url] = {"digest": S.digest(self.env.web[url]), "run": t.get("run")}; return t["fetched"][url]["digest"]
    def derive_source(self, src, task):
        """Reviewer 3 (G15): quality class and freshness are derived by the controller, never taken from the research agent.
        Quality: the curated source catalog entry for the publisher (or authors/org); PRIMARY_SOURCE_CODE only for a spike report of this task
        or a repository indexed in the code store; otherwise UNVERIFIED. Fresh: the cited version equals the catalog's current version."""
        idt = src.get("identity") or {}; url = idt.get("url") or ""
        try: u = urllib.parse.urlsplit(url); host = (u.hostname or "").lower() if u.scheme == "https" and "\\" not in url and "@" not in u.netloc else ""
        except ValueError: host = ""                                     # round 5 (N3): parsed hostname, https only, no userinfo or backslash tricks
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", host): host = ""   # round 6: plain DNS names only (no %, tab or other escapes)
        fetched = (task.get("fetched") or {}).get(url, {}).get("run") == task.get("run")     # fetched by the gateway in this task's current run
        ent = next((e for org, e in self.env.source_catalog.items() if org in (idt.get("publisher"), idt.get("authors_or_org"))
                    and any(host == d or host.endswith("." + d) for d in e.get("domains", []))), None)
        replayed = {a for a in task.get("spikes", []) if self.art[a]["status"] == "REPLAYED_CONSISTENT"}
        if ent and fetched:      # round 6: freshness from the fetched locator (catalog version pattern), not from the version the agent declares
            q = ent["quality"]; pat = ent.get("version_pattern", "/{v}/").format(v=ent.get("current_version"))
            fresh = pat in (u.path + "/") and str(src.get("version")) == str(ent.get("current_version"))
        elif src.get("origin_experiment") in replayed or (self.code.get(idt.get("repository")) or {}).get("origin") == "INDEXED":
            q, fresh = "PRIMARY_SOURCE_CODE", True     # RV10-H03-a: only controller-indexed repositories; builder candidates are agent-written
        else: q, fresh = "UNVERIFIED", False
        org = next((o for o, e in self.env.source_catalog.items() if e is ent), None) if ent else None
        return dict(src, quality=q, fresh=fresh, declared_quality=src.get("quality"), declared_fresh=src.get("fresh"), catalog_org=org, url_host=host or None)
    def commit_research_evidence_add(self, t, b):
        b = copy.deepcopy(b); b["claim_ledger"]["sources"] = [self.derive_source(s_, t) for s_ in b["claim_ledger"].get("sources", [])]
        for c_ in b["claim_ledger"].get("claims", []):          # round 6: applicability is set only by the independent claim check (SR-12)
            c_["applicability"] = dict(c_.get("applicability") or {}, match="UNKNOWN", declared_match=(c_.get("applicability") or {}).get("match"))
        for c_ in b["claim_ledger"].get("claims", []): c_.pop("answers", None)     # J05: which subtasks a claim answers is set only by the claim check
        t["ledger_art"] = self.put_artifact("claim-ledger", b["claim_ledger"], t.get("ledger_art") or None); self.art[t["ledger_art"]]["task"] = t["id"]; return t["ledger_art"]
    def commit_spike_report_submit(self, t, b):
        rep = b["report"]
        self.rule("SR-16", [] if rep.get("status") == "CLAIMED" else ["SR-16: agent may only submit CLAIMED; replay status is derived by the controller"])
        plan = self.art[t["plan_art"]]["record"] if t.get("plan_art") else {"subtasks": []}
        node = next((x for x in plan["subtasks"] if x["id"] == rep.get("subtask_id")), None)
        self.rule("SR-16", [] if node and node.get("type") == "SPIKE" else [f"SR-16: spike report names {rep.get('subtask_id')!r}, which is not a SPIKE subtask of this task's committed plan (audit H07)"])
        if any(self.art[a]["record"].get("subtask_id") == rep["subtask_id"] and self.art[a]["status"] != "REPLAY_FAILED" for a in t.get("spikes", [])):
            self.rule("SR-16", [f"SR-16: subtask {rep['subtask_id']} already has a live spike report"])
        # RV10-H07-a: one experiment answers one subtask. A live report (in any task) whose experiment specification (everything but the
        # subtask id and the claimed metrics) equals this one's, filed for a different (task, subtask), is evidence reused for a question it
        # was not designed for; the plan should cite the existing report instead.
        exp = self._experiment_digest(rep)
        if any(a_.get("experiment_digest") == exp and (a_.get("task"), a_["record"].get("subtask_id")) != (t["id"], rep.get("subtask_id")) and a_["status"] != "REPLAY_FAILED"
               for a_ in self.arts("spike-report")):
            self.rule("SR-16", ["SR-16: this experiment already backs another SPIKE subtask; one experiment cannot answer two subtasks (review round 10, RV10-H07-a)"])
        aid = self.put_artifact("spike-report", rep, status="CLAIMED"); t.setdefault("spikes", []).append(aid)
        self.art[aid]["spec_digest"] = self._spike_spec_digest(rep); self.art[aid]["subtask_spec_digest"] = self._subtask_spec_digest(node)
        self.art[aid]["task"] = t["id"]; self.art[aid]["experiment_digest"] = exp; return aid
    @staticmethod
    def _experiment_digest(rep):
        return S.digest({k: rep.get(k) for k in ("hypothesis", "options", "setup", "environment_digest", "commands", "seeds")})
    @staticmethod
    def _subtask_spec_digest(node):
        """The plan's definition of the SPIKE subtask a spike report answers (reviewer round 7, RV7-H07): question, type and unknowns addressed."""
        return None if node is None else S.digest({k: node.get(k) for k in ("question", "type", "addresses")})
    @staticmethod
    def _spike_spec_digest(rep):
        """Experiment specification binding (H07): subtask, hypothesis, options, setup, environment, commands and seeds."""
        return S.digest({k: rep.get(k) for k in ("subtask_id", "hypothesis", "options", "setup", "environment_digest", "commands", "seeds")})
    def commit_research_report_submit(self, t, b): return self.put_artifact("research-report", b["report"], status="SUBMITTED")
    def commit_adr_draft(self, t, b):
        claims = {c["id"]: c["status"] for a in self.arts("claim-ledger") for c in a["record"].get("claims", [])}
        self.rule("SR-04", S.sr04_adr(b, claims))
        unknown = [c for o in b.get("options", []) for c in o.get("evidence_claims", []) if c not in claims]
        self.rule("SR-04", [f"SR-04: option cites unknown claim {unknown}"] if unknown else [])
        aid = self.put_artifact("adr", b, status="PROPOSED"); return aid
    def commit_design_compilation_submit(self, t, b):
        comp = b["compilation"]
        errs = []
        for i in comp["interfaces"]: errs += [e for e in S.sr08_interface(i) if "IMPLEMENTED" not in e and "VERIFIED" not in e]
        seen = {}
        for i in comp["interfaces"]:                                  # duplicate guard by normalised signature (G12)
            k = (i["kind"], S.normalise_signature(i["signature"]))
            if k in seen: errs.append(f"SR-08: {i['id']} duplicates {seen[k]} (same normalised signature)")
            seen[k] = i["id"]
        self.rule("SR-08", errs)
        # draft.4 (audit H10, P15 Alg. 2): discover -> reuse -> adapt -> create against every interface already known (earlier compilations
        # and the brownfield repository's interface catalogue). A new id for an interface that already exists is refused (REUSE it).
        known = {i["id"]: i for a in self.arts("design-compilation") for i in a["record"]["interfaces"]}
        known.update({i["id"]: i for i in getattr(self, "interface_catalogue", [])})
        # review round 8 (RV8-H10-b): an interface that keeps its id but changes its payload gets the same compatibility check as
        # interface_contract.update: BREAKING needs a new version (policy NEW_VERSION) and is never allowed under FORBIDDEN; BREAKING with a
        # new version, or UNKNOWN, opens an interface review that P07 waits on.
        redef = []
        for i in comp["interfaces"]:
            old = known.get(i["id"])
            if old is None: continue
            v, verr = self.interface_change(old, i)
            if verr: errs.append(verr)
            elif "BREAKING" in v or "UNKNOWN" in v: redef.append((i, old, v))
        self.rule("SR-08", errs)
        decisions = []
        for i in comp["interfaces"]:
            cat = [x for k, x in known.items() if k != i["id"]]
            d, match, ev = S.derive_interface_reuse(i, cat)
            decisions.append({"interface": i["id"], "decision": d, "existing": match, "evidence": ev})
        self.rule("SR-27", [f"SR-27: {x['interface']} duplicates existing interface {x['existing']}: reuse it instead of creating a new one" for x in decisions if x["decision"] == "REUSE"])
        # review round 9 (RV9-H04-a): once the project is past DESIGN, a re-submitted compilation becomes current only if its relational
        # coverage (SR-01 derive_coverage) against the approved criteria is COMPLETE.
        if self.db["project"][self.pid]["state"] not in ("INTAKE", "DISCOVERY", "REQUIREMENTS", "RESEARCH", "DESIGN"):
            cov = S.derive_coverage(comp, sorted(self.approved_criteria()))
            if cov["verdict"] != "COMPLETE": self.rule("SR-01", [f"SR-01: re-submitted compilation is {cov['verdict']}: " + str({k: v for k, v in cov.items() if v and k != 'verdict'})[:200]])
        aid = self.put_artifact("design-compilation", comp, status="ACCEPTED")
        self.art[aid]["reuse_decisions"] = decisions
        # reviewer round 7 (RV7-H10-b): an ADAPT_NEEDS_REVIEW decision is not only recorded: it opens an interface review that P07
        # (interface_reviews_resolved) waits on until a GRANTED REVIEW approval binds it.
        for i, old, v in redef:
            ra = self.put_artifact("interface-contract", {"interface": i, "adapts": old["id"], "compatibility": v, "source": "SR-08 redefinition"}, status="PENDING_REVIEW")
            self.art[ra]["review"] = self.request_approval("REVIEW", ("artifact", ra), requested_by=t["id"], author=t["id"])
            decisions.append({"interface": i["id"], "decision": "REDEFINED_NEEDS_REVIEW", "existing": old["id"], "evidence": {"compatibility": v}, "review_artifact": ra})
        for x in decisions:
            if x["decision"] == "ADAPT_NEEDS_REVIEW":
                iv = next(i for i in comp["interfaces"] if i["id"] == x["interface"])
                ra = self.put_artifact("interface-contract", {"interface": iv, "adapts": x["existing"], "compatibility": x["evidence"].get("compatibility"), "source": "SR-27"}, status="PENDING_REVIEW")
                self.art[ra]["review"] = self.request_approval("REVIEW", ("artifact", ra), requested_by=t["id"], author=t["id"]); x["review_artifact"] = ra
        self.art[aid]["architecture_checks"] = list(self.ARCH_CHECKS)        # the compiler registers the architecture fitness checks with C13 (C10.8)
        return aid
    ARCH_CHECKS = ("no-cycles", "layering")
    def interface_change(self, old, new):
        """One definition of an interface change (used by design compilation and interface_contract.update, review round 10): per-part
        schema compatibility (a part added or removed is UNKNOWN), the breaking-change policy, and versions compared in canonical form
        (a breaking change needs a strictly HIGHER version). Returns (verdicts, error or None)."""
        # review round 14 (RV14-J01-a..c): every signature key is compared (semantic.signature_change_verdicts), not a fixed list of parts
        v = S.signature_change_verdicts(old.get("signature"), new.get("signature"), new.get("kind") if new.get("kind") == old.get("kind") else None)
        if old.get("kind") != new.get("kind"): v.append("UNKNOWN")      # round 16: a kind change is never a compatible update
        # review round 21 (RV21-J01-a..d), structural: every other part of the interface is compared too (semantic.IFACE_PART_RULES);
        # an unlisted part that differs is UNKNOWN, so nothing outside the signature counts as unchanged without being looked at
        v += [pv for _, pv in S.interface_part_verdicts(old, new)]
        v += S.domain_verdict(old, new, getattr(self, "compat_analyses", {}))[0]      # draft.6 (K06): domain analyzer or UNKNOWN
        pol = (new.get("semantics") or {}).get("breaking_change_policy", "NEW_VERSION")
        try: ov, nv = canon.version((old.get("semantics") or {}).get("version", "1.0")), canon.version((new.get("semantics") or {}).get("version", "1.0"))
        except canon.BoundaryError as e: return v, f"SR-08: {new.get('id')}: {e}"
        if "BREAKING" in v and pol == "FORBIDDEN": return v, f"SR-08: breaking change to {new['id']} under policy FORBIDDEN"
        if "BREAKING" in v and not nv > ov: return v, f"SR-08: breaking change to {new['id']} without a new (higher) interface version"
        return v, None
    def record_compat_analysis(self, interface_id, old_digest, new_digest, analyzer_class, tool, tool_version, verdict, report_ref):
        """Draft.6 (K06): the controller runs a registered domain analyzer (sandboxed tool, C13) on the old and new contracts and records its
        verdict bound to both contract digests. Agents cannot call this; an unregistered tool or class is refused."""
        if analyzer_class not in S.ANALYZER_TOOLS or tool not in S.ANALYZER_TOOLS[analyzer_class]:
            raise Rejected("semantic", [f"K06: {tool} is not a registered {analyzer_class} analyzer"])
        if verdict not in ("COMPATIBLE", "BREAKING", "UNKNOWN"): raise Rejected("semantic", ["K06: analyzer verdict must be COMPATIBLE, BREAKING or UNKNOWN"])
        self.compat_analyses = dict(getattr(self, "compat_analyses", {}))
        # review round 23 (RV23-K06-e): reports accumulate; a later report never replaces an earlier one (disagreement resolves to the worse verdict)
        k_ = (interface_id, old_digest, new_digest)
        self.compat_analyses[k_] = list(self.compat_analyses.get(k_, [])) + [{"analyzer_class": analyzer_class, "tool": tool, "tool_version": tool_version, "verdict": verdict, "report_ref": report_ref, "at": self.clock}]
        return verdict
    def commit_interface_contract_update(self, t, b):
        new = b["contract"]["interface"]; errs = S.sr08_interface(new)
        comp = self.current_compilation(); old = next((i for i in (comp["record"]["interfaces"] if comp else []) if i["id"] == new.get("id")), None)
        if old is None: old = next((i for i in getattr(self, "interface_catalogue", []) if i["id"] == new.get("id")), None)    # RV9-H10-b: brownfield interfaces too
        if old is not None:
            verdicts, verr = self.interface_change(old, new)
            if verr: errs.append(verr)
        else: verdicts = []
        self.rule("SR-08", errs)
        ev = None
        if old is not None:            # J01: compatibility evidence bound to both exact schema digests, with any witness found
            os_, ns_ = old.get("signature") or {}, new.get("signature") or {}
            ev = {"old_digest": S.digest(os_), "new_digest": S.digest(ns_), "verdicts": list(verdicts),
                  "witnesses": {k: S.schema_compat_witness(os_.get(k), ns_.get(k), d)[1] for k, d in (("payload_schema", "INPUT"), ("parameters", "INPUT"), ("returns", "OUTPUT"))
                                if isinstance(os_.get(k), (dict, bool)) and isinstance(ns_.get(k), (dict, bool))}}
        if "UNKNOWN" in verdicts or "BREAKING" in verdicts:   # reviewer 2 A16; review round 12 (RV12-J01-d): a BREAKING change, even with a higher
                                                              # version, also waits for an architect's REVIEW, as on the compilation path
            aid = self.put_artifact("interface-contract", b["contract"], status="PENDING_REVIEW")
            self.art[aid]["compat_evidence"] = ev     # J01: bound to both exact schema digests
            self.art[aid]["review"] = self.request_approval("REVIEW", ("artifact", aid), requested_by=t["id"], author=t["id"]); return aid
        aid = self.put_artifact("interface-contract", b["contract"], status="ACCEPTED"); self.art[aid]["compat_evidence"] = ev; return aid
    def commit_protected_test_submit(self, t, b):
        test = b["test"]; comp = self.current_compilation()
        ob = next((o for o in comp["record"]["test_obligations"] if o["id"] == test["obligation_id"]), None) if comp else None
        if ob is None: raise Rejected("semantic", f"SR-15: unknown obligation {test.get('obligation_id')}")
        self.rule("SR-15", S.sr15_protected_test(test, ob, self.approved_criteria()))
        aid = self.put_artifact("protected-test", test, status="PROPOSED")
        req = self.req_of_criterion(test["criterion"])
        if req and req.get("critical"): self.art[aid]["review"] = self.request_approval("TEST_REVIEW", ("artifact", aid), requested_by=t["id"], author=t["id"])
        else: self.art[aid]["status"] = "ACCEPTED"
        return aid
    def commit_claim_verdict_submit(self, t, b):
        led = self.art[b["ledger"]["artifact_id"]]
        if b["ledger"].get("digest") != led["digest"]: raise Rejected("semantic", ["SR-12: verdicts bound to a superseded ledger digest"])
        if not self.judge_calibrated("claim_check", t):          # reviewer 2, A3: an uncalibrated claim judge never sets claim status
            cid = self.put_artifact("claim-check", {"ledger": led["id"], "digest": led["digest"], "verdicts": b["verdicts"], "report_statements": b.get("report_statements"), "report_digest": b.get("report_digest"),
                                                    "relevance": b.get("relevance") or []}, status="AWAITING_HUMAN")
            self.art[cid]["job"] = t["id"]; self.rule("SR-12", []); return cid
        return self._apply_claim_verdicts(led, b["verdicts"], b.get("report_statements"), b.get("report_digest"), b.get("relevance") or [])
    def _apply_claim_check(self, a, verdict):
        if verdict != "PASS": return
        self._kind = "claim_verdict.submit"
        r = a["record"]; led = self.art[r["ledger"]]
        if led["digest"] != r["digest"]: raise Rejected("semantic", ["SR-12: ledger changed since the claim check"])
        self._apply_claim_verdicts(led, r["verdicts"], r.get("report_statements"), r.get("report_digest"), r.get("relevance") or [])
    def _apply_claim_verdicts(self, led, verdicts, report_statements, report_digest=None, relevance=()):
        rec = copy.deepcopy(led["record"]); b = {"verdicts": verdicts, "report_statements": report_statements, "report_digest": report_digest}
        # draft.5 (final audit J05): a claim answers a subtask only when the independent CLAIM_CHECK judged it relevant to THAT subtask's
        # question, bound to the digest of the subtask definition (question, type, unknowns) in the task's committed plan.
        tk = self.db["task"].get(led.get("task")) or {}
        plan = self.art[tk["plan_art"]]["record"] if tk.get("plan_art") else {"subtasks": []}
        nodes = {x["id"]: x for x in plan.get("subtasks", [])}
        for c in rec["claims"]:
            # review round 11 (RV11-J05-a): the checker also names WHICH of the subtask's unknowns the claim resolves; without that, a claim
            # resolves an unknown only when the subtask addresses exactly one unknown (one latency claim cannot settle a security unknown)
            c["answers"] = [{"subtask_id": r["subtask_id"], "subtask_digest": S.subtask_spec_digest(nodes[r["subtask_id"]]),
                             "unknowns": sorted(set(r.get("unknown_ids") or []) & set(nodes[r["subtask_id"]].get("addresses") or [])) if r.get("unknown_ids") is not None
                                         else list(nodes[r["subtask_id"]].get("addresses") or []) if len(nodes[r["subtask_id"]].get("addresses") or []) == 1 else []}
                            for r in relevance
                            if r.get("claim_id") == c["id"] and r.get("verdict") == "ANSWERS" and r.get("subtask_id") in (c.get("subtask_ids") or []) and r.get("subtask_id") in nodes]
        for c in rec["claims"]:
            c["passage_verdicts"] = [{k: v[k] for k in ("source_id", "side", "valid_quote", "entailment")} for v in b["verdicts"] if v["claim_id"] == c["id"]]
            ap = [v.get("applicability") for v in b["verdicts"] if v["claim_id"] == c["id"] and v.get("applicability")]
            if ap: c["applicability"]["match"] = ap[0]
            c["status"] = S.derive_claim(c, {s["source_id"]: s for s in rec["sources"]})["status"]     # derived, never taken from the job
        self.rule("SR-12", S.sr12_claims(rec))
        self.put_artifact("claim-ledger", rec, led["id"])
        if b.get("report_statements") is not None:
            for r in self.arts("research-report"):
                if r["status"] == "SUBMITTED":
                    rv = self.report_version_digest(r["id"])                   # audit H06: the extraction is bound to this exact report version
                    r["record"]["extracted_statements"] = b["report_statements"]; r["record"]["extraction_report_digest"] = b.get("report_digest")
                    r["audit"] = S.derive_report_audit(dict(r["record"], report_version_digest=rv), rec); r["status"] = "AUDITED"
                    r["audit_claims_digest"] = self.report_claims_digest(r["record"], rec); self.rule("SR-13", S.sr13_report(dict(r["record"], audit=r["audit"], report_version_digest=rv), rec))
        return led["id"]
    @staticmethod
    def report_claims_digest(report, ledger):
        """Review round 9 (RV9-H06-a): the audit is bound to the claim-ledger content it relied on: id, statement, materiality and sources
        of every claim the report cites or its extraction matched. A later rewrite of one of those claims invalidates the audit."""
        ids = set(report.get("cited_claims") or []) | {x.get("matched_claim") for x in report.get("extracted_statements") or [] if x.get("matched_claim")}
        return S.digest(sorted([[c["id"], c.get("statement"), c.get("materiality")] for c in ledger["claims"] if c["id"] in ids]))
    def report_version_digest(self, aid):
        rec = self.art[aid]["record"]; return S.digest({k: v for k, v in rec.items() if k not in ("extracted_statements", "extraction_report_digest", "audit")})
    def commit_trace_link_propose(self, t, b):
        self.rule("SR-11", S.sr11_trace_link(b["link"], self.edge_rules))
        l = copy.deepcopy(b["link"])
        if l.get("origin") == "INDEPENDENT_DISCOVERY" and t.get("assurance_type") != "TRACE_DISCOVERY": raise Rejected("authority", "SR-11: only a TRACE_DISCOVERY job may submit INDEPENDENT_DISCOVERY links")
        if t.get("assurance_type") == "TRACE_DISCOVERY": l["origin"] = "INDEPENDENT_DISCOVERY"; l["job"] = t["id"]
        if l["link_id"] in self.links: raise Rejected("semantic", [f"SR-11: trace link {l['link_id']} already exists; links are append-only (supersede with a new id)"])
        self.links[l["link_id"]] = l; self.put_artifact("trace-link", l, status="PROPOSED"); return l["link_id"]
    commit_trace_link_discover = commit_trace_link_propose
    def commit_artifact_register(self, t, b): return self.put_artifact("artifact", b)
    def commit_implementation_provenance_submit(self, t, b): return self.put_artifact("implementation-provenance", b["provenance"])
    DEPENDENCY_POLICY = {"registries": ["registry-proxy"], "licences": ["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "PSF-2.0"],
                         "known_hallucinated": [], "popular": ["requests", "numpy", "pandas", "express", "react", "lodash"], "approved_stack": [],
                         "module_map": {"sklearn": "scikit-learn", "yaml": "PyYAML", "cv2": "opencv-python", "PIL": "Pillow"}, "min_age_days": 30, "allow_install_scripts": False}
    def request_dependency_review(self, ecosystem, name, version, integrity_hash, requested_by, scope="PRODUCT"):
        """P17 ASK route: a REVIEW approval bound to the exact dependency (ecosystem, normalised name, version, hash) AND its scope (round 3,
        RV24-P17-a: a review for a SCRATCH experiment must not admit the package into the PRODUCT); a human grants it."""
        from . import admission as AD
        if scope not in ("PRODUCT", "SCRATCH"): raise Rejected("semantic", [f"P17: unknown dependency scope {scope!r}"])
        dep = {"ecosystem": ecosystem, "registry": "registry-proxy", "name": name, "version": version, "sha256": integrity_hash, "scope": scope}
        nn = AD.normalise(ecosystem, name); self.dependency_reviews = dict(getattr(self, "dependency_reviews", {})); self.dependency_reviews[(nn, f"{version}|{scope}")] = dep
        a = self.create("approval", kind="REVIEW", subject=("dependency", nn, f"{version}|{scope}"), binds=S.digest(dep), requested_by=requested_by, author=requested_by)
        return a["id"]
    def _admission_decision(self, b):
        """Admission over the registry facts the CONTROLLER fetched from the registry proxy NOW (never the proposal). Returns (decision, dep,
        normalised name, scope, review_ok). Used when a dependency is added and again, round 4, whenever merged code uses it."""
        from . import admission as AD
        reg = self.env.registry.get((b["name"], b["version"])) or {}
        eco = b.get("ecosystem"); nn = AD.normalise(eco, b["name"])
        name_versions = {v_: x for (n_, v_), x in self.env.registry.items() if AD.normalise(eco, n_) == nn}
        view = {"exists": True, "first_publish_age_days": reg.get("first_publish_age_days"), "malicious_history": reg.get("malicious_history"),
                "osv_ids": reg.get("osv_ids"), "security_placeholder": reg.get("security_placeholder", False),
                "versions": {v_: {"sha256": x.get("integrity"), "licence": x.get("licence"), "vulns": x.get("vulns"), "install_scripts": x.get("install_scripts")} for v_, x in name_versions.items()}}
        scope = "SCRATCH" if b.get("scope") == "SCRATCH" else "PRODUCT"
        dep = {"ecosystem": eco, "registry": "registry-proxy", "name": b["name"], "version": b["version"], "sha256": b.get("integrity_hash"), "scope": scope}
        pol = dict(self.DEPENDENCY_POLICY, **getattr(self, "dependency_policy_overrides", {}))
        d = AD.admit({k: v for k, v in dep.items() if k != "scope"}, view, pol)
        rev = any(x["kind"] == "REVIEW" and x["state"] == "GRANTED" and x["subject"] == ("dependency", nn, f"{b['version']}|{scope}")
                  and x.get("binds") == S.digest(dep) for x in self.db["approval"].values())
        return d, dep, nn, scope, rev
    def _admit_dependency(self, t, b):
        """Review round 23 (P17 wired, root cause 3): DENY refuses; ASK needs a GRANTED REVIEW approval bound to this exact dependency and
        scope (a human decides); ALLOW proceeds. Product and experiment dependencies use the same admission."""
        d, dep, nn, scope, rev = self._admission_decision(b)
        t.setdefault("admissions", []).append({"dependency": dep, "decision": d["decision"], "reasons": d["reasons"]})
        if d["decision"] == "DENY": raise Rejected("semantic", [f"P17 admission DENY: {r}" for r in d["reasons"]])
        if d["decision"] == "ASK" and not rev:
            raise Rejected("semantic", [f"P17 admission ASK (needs a REVIEW approval of this exact dependency): {r}" for r in d["reasons"]])
        return d
    def commit_experiment_dependency_add(self, t, b):
        """Reviewer 2 G03: scratch dependencies come only through the registry proxy, pinned by integrity hash, within the experiment budget."""
        reg = self.env.registry.get((b["name"], b["version"]))
        errs = [] if reg else [f"G03: {b['name']}=={b['version']} is not available from the registry proxy"]
        if reg and reg["integrity"] != b.get("integrity_hash"): errs.append(f"G03: integrity hash of {b['name']} does not match the registry")
        if b.get("scope") != "SCRATCH": errs.append("G03: experiment dependencies are installed only in the scratch workspace")
        if errs: raise Rejected("semantic", errs)
        self._admit_dependency(t, b)
        t.setdefault("scratch_deps", []).append(b["name"]); return b["name"]
    def commit_dependency_add(self, t, b):
        """Reviewer 3 AT3-07: product dependencies pass the same C19.5 admission as experiment ones: registry proxy, pinned integrity hash."""
        reg = self.env.registry.get((b["name"], b["version"]))
        errs = [] if reg else [f"C19.5: {b['name']}=={b['version']} is not available from the registry proxy"]
        if reg and reg["integrity"] != b.get("integrity_hash"): errs.append(f"C19.5: integrity hash of {b['name']} does not match the registry")
        if errs: raise Rejected("semantic", errs)
        self._admit_dependency(t, b)
        for mod in self.provided_modules(b.get("ecosystem"), b["name"]):   # round 4 (RV25-P17-d/f): keyed by the modules the package provides,
            self.admitted_dependencies[self.dep_key(b.get("ecosystem") or "pypi", mod)] = {"ecosystem": b.get("ecosystem"), "name": b["name"], "version": b["version"], "integrity_hash": b.get("integrity_hash")}
        t.setdefault("deps_added", []).append(b["name"]); return b["name"]
    PY_STDLIB = frozenset("abc argparse array asyncio base64 bisect calendar collections contextlib copy csv dataclasses datetime decimal enum functools "
                          "glob hashlib heapq hmac html http io itertools json logging math operator os pathlib pickle platform queue random re secrets "
                          "shutil signal socket sqlite3 statistics string struct subprocess sys tempfile textwrap threading time typing unittest urllib "
                          "uuid warnings weakref xml zipfile zlib fractions numbers".split())
    SOURCE_PATH_EXT = (".py", ".pyi", ".pyw", ".js", ".mjs", ".ts", ".tsx", ".c", ".cc", ".cpp", ".h", ".hpp", ".java", ".go", ".rs")
    @staticmethod
    def import_name(n): return str(n).split(".")[0].strip().lower().replace("-", "_")
    NODE_BUILTINS = frozenset("assert buffer child_process cluster crypto dgram dns events fs http http2 https net os path perf_hooks process "
                              "querystring readline stream string_decoder timers tls tty url util v8 vm worker_threads zlib".split())
    VENDOR_DIRS = ("vendor", "vendored", "third_party", "thirdparty", "third-party", "3rdparty", "node_modules", "site-packages", "_vendor",
                   "external", "extern", "deps", "bundled", "contrib")
    VENDOR_MARKERS = (".dist-info", ".egg-info")
    PY_FILE = (".py", ".pyi", ".pyw")
    JS_FILE = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte")
    JS_RESOLVE_EXT = ("", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".json", "/index.js", "/index.ts", "/index.mjs")
    NODE_BUILTIN_SUBPATHS = frozenset("fs/promises stream/web stream/promises util/types path/posix path/win32 dns/promises timers/promises "
                                      "readline/promises assert/strict".split())
    PY_SOURCE_ROOTS = ("", "src")
    JS_PATH_ALIASES = (("@/", "src/"), ("~/", "src/"))
    C_FILE = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx")      # round 5: where Python resolves the project's own top-level packages (src layout and flat layout)
    @staticmethod
    def dep_key(ecosystem, module): return f"{str(ecosystem or '').lower()}:{module}"
    def provided_modules(self, ecosystem, name):
        """The import names a package provides: the policy's module_map (import -> distribution, e.g. yaml -> PyYAML) read backwards, else the
        normalised name; npm packages are imported by their exact (possibly scoped) name."""
        if ecosystem == "npm": return [str(name)]
        mm = self.DEPENDENCY_POLICY.get("module_map", {})
        mods = [m for m, dist in mm.items() if str(dist).lower() == str(name).lower()]
        return mods or [self.import_name(name)]
    def classify_import(self, file, imp, known):
        """Round 5 (RV26-P17-a..e: round 4 matched repository modules by basename, ignored the ecosystem, treated 'util/' as core, refused the
        src layout and .mts/.vue relative imports). Imports are RESOLVED the way the language does, never matched by name:
        * Python: relative imports are internal; otherwise the top-level package must exist under a source root ('' or 'src') as a module file
          or package directory, or (for a script) as a sibling module in the importing file's own directory; else the standard library
          (the interpreter's own list); else a PyPI package keyed by its top-level name.
        * JavaScript and TypeScript (.js .mjs .cjs .jsx .ts .tsx .mts .cts .vue .svelte): relative specifiers are resolved against the
          importing file with Node's extension and index rules and must hit a repository file (else UNRESOLVED, which refuses); 'node:' and
          exact core names (and documented core subpaths) are the standard library; a trailing slash or any other bare specifier is an npm
          package keyed by its name (scoped: two segments).
        * C and C++: a header found relative to the file or under include/, src/ or the root is INTERNAL; <...> is TOOLCHAIN; any other header
          is UNMODELLED (decided from the build manifest, risk R26). Go: no dot in the first segment is the standard library, else a go module.
        * Any other language: UNMODELLED (not blocking; R26).
        Returns (kind, key) with kind INTERNAL, STDLIB, TOOLCHAIN, PACKAGE (key = ecosystem:name), UNMODELLED or UNRESOLVED."""
        import posixpath, sys as _sys
        f = str(file); fl = f.lower(); i = str(imp)
        # round 7 (RV28-P17-a): no name-equals-path shortcut; every language resolves by its own rules below
        # round 8 (RV29-P17-a): notebooks, Python build files and extension-less scripts (the edit guard treats them as Python by content)
        # resolve with the Python rules, so their imports are admitted like any Python import
        import posixpath as _pp
        base_ = _pp.basename(f); py_like = fl.endswith(".ipynb") or base_ in getattr(_aci, "PY_NAMES", ()) or ("." not in base_)
        if fl.endswith(self.PY_FILE) or py_like:
            if i.startswith("."): return ("INTERNAL", None)
            parts = i.split("."); top = parts[0]
            for r in self.PY_SOURCE_ROOTS:
                base = (r + "/" if r else "") + top
                # round 7 (RV28-P17-b): a directory is a regular package only with __init__.py; a directory without it is a namespace
                # package, which Python uses only when no installed regular package of that name exists, so it does not make the import internal
                if base + ".py" in known or base + "/__init__.py" in known: return ("INTERNAL", None)
            here = posixpath.dirname(f)
            # a sibling module counts only for a SCRIPT directory (no __init__.py): inside a package Python 3 imports absolutely (RV27-P17-b)
            if (here + "/" if here else "") + "__init__.py" not in known and (here + "/" if here else "") + top + ".py" in known: return ("INTERNAL", None)
            if top in getattr(_sys, "stdlib_module_names", self.PY_STDLIB) or top in self.PY_STDLIB: return ("STDLIB", None)
            return ("PACKAGE", self.dep_key("pypi", top))
        if fl.endswith(self.JS_FILE):
            for al, tgt_root in self.JS_PATH_ALIASES:       # round 6 (RV27-P17-c): project path aliases ('@/x' -> src/x); '@/' is not a valid npm scope
                if i.startswith(al): i = "/" + tgt_root + i[len(al):]; break
            if i.startswith(("./", "../", "/")):
                tgt = posixpath.normpath(posixpath.join(posixpath.dirname(f), i)).lstrip("/") if not i.startswith("/") else i.lstrip("/")
                return ("INTERNAL", None) if any(tgt + e in known for e in self.JS_RESOLVE_EXT) else ("UNRESOLVED", i)
            if i.startswith("node:") or (not i.endswith("/") and (i in self.NODE_BUILTINS or i in self.NODE_BUILTIN_SUBPATHS)): return ("STDLIB", None)
            parts = i.rstrip("/").split("/"); return ("PACKAGE", self.dep_key("npm", "/".join(parts[:2]) if i.startswith("@") else parts[0]))
        # round 6 (RV27-P17-d: every other language was UNRESOLVED, so the C++ and Go slices could never merge)
        if fl.endswith(self.C_FILE):
            name = i.strip().strip('<>"')
            cands = [posixpath.normpath(posixpath.join(posixpath.dirname(f), name))] + [r + name for r in ("include/", "src/", "")]
            if any(c in known for c in cands): return ("INTERNAL", None)
            if i.strip().startswith("<"): return ("TOOLCHAIN", None)      # system/toolchain headers; third-party C/C++ libraries come from the build manifest
            # round 6: a header outside the repository may be on any include path the build sets; without the build manifest the import
            # graph cannot decide it, so it is UNMODELLED (not blocking) and admission is decided from the build manifest (risk R26)
            return ("UNMODELLED", i)
        if fl.endswith(".go"):
            first = i.split("/")[0]
            if "." not in first: return ("STDLIB", None)
            return ("PACKAGE", self.dep_key("go", "/".join(i.split("/")[:3])))
        return ("UNMODELLED", i)
    def vendored_files(self, files):
        """Third-party code copied into the tree, recognised by vendoring conventions: a vendoring directory name at any depth, or packaging
        metadata directories (.dist-info, .egg-info). Copied source with no convention is indistinguishable from authored code (risk R26)."""
        out = []
        for f in files:
            seg = [x.lower() for x in str(f).split("/")[:-1]]
            if any(v in seg for v in self.VENDOR_DIRS) or any(x.endswith(self.VENDOR_MARKERS) for x in seg): out.append(f)
        return out
    def dependency_lock(self, files):
        """Round 8 (RV29-P17-b): the admitted VERSION of every package the files import, as it is when the release is composed."""
        merged = {i["merge_binding"]["commit"] for i in self.db["side_effect_intent"].values() if i.get("kind") == "MERGE" and i.get("state") == "CONFIRMED" and i.get("merge_binding")}
        known = set(files) | {f for k, c in self.code.items() if k in merged or c.get("origin") == "INDEXED" for f in (c.get("files") or [])}
        lock = {}
        for f, imps in files.items():
            for i in imps or []:
                kind, key = self.classify_import(f, i, known)
                if kind != "PACKAGE": continue
                dep = self.admitted_dependencies.get(key)
                if dep is None and key.startswith("pypi:"): dep = self.admitted_dependencies.get(self.dep_key("pypi", self.import_name(key[5:])))
                if dep is not None: lock[key] = dict(dep)
        return lock
    def dependency_problems(self, files, lock=None):
        """Round 5 (RV26-P17-g, architecture bug: admission was re-decided at merge only): ONE function decides whether a set of files may
        ship, used by the merge decision (candidate files) AND by release composition and every deploy (the composed release tree). Every
        imported package must be admitted for the importing file's ecosystem and its admission must still hold against the registry facts
        fetched now; unresolved imports and vendored code are problems too."""
        # round 6 (RV27-P17-a): the repository is the candidate plus what is MERGED (release-branch merges) or indexed, never another
        # task's unmerged candidate
        merged = {i["merge_binding"]["commit"] for i in self.db["side_effect_intent"].values() if i.get("kind") == "MERGE" and i.get("state") == "CONFIRMED" and i.get("merge_binding")}
        known = set(files) | {f for k, c in self.code.items() if k in merged or c.get("origin") == "INDEXED" for f in (c.get("files") or [])}
        out = {f"vendored:{f}" for f in self.vendored_files(files)}
        for f, imps in files.items():
            for i in imps or []:
                kind, key = self.classify_import(f, i, known)
                if kind == "UNRESOLVED": out.add(f"unresolved:{i} in {f}"); continue
                if kind == "UNMODELLED": continue        # no resolver for this language: admission is decided from its build manifest (risk R26)
                if kind != "PACKAGE": continue
                if lock is not None:      # round 8: a composed release is judged on the versions it was built with, never on later admissions
                    dep = lock.get(key)
                else:
                    dep = self.admitted_dependencies.get(key)
                    if dep is None and key.startswith("pypi:"): dep = self.admitted_dependencies.get(self.dep_key("pypi", self.import_name(key[5:])))
                if dep is None: out.add(str(i)); continue
                d, _, _, _, rev = self._admission_decision(dep)
                if d["decision"] == "DENY" or (d["decision"] == "ASK" and not rev): out.add(f"{i} (admission now {d['decision']}: {'; '.join(d['reasons'])[:80]})")
        return sorted(out)
    def undeclared_dependencies(self, task_id):
        """The candidate's dependency problems (dependency_problems over the candidate's files)."""
        cand = (self.db["task"].get(task_id) or {}).get("candidate")
        return self.dependency_problems(self.env.workspace.get(cand) or {})
    def commit_memory_propose(self, t, b): return self.put_artifact("memory", b)
    def plan_cycle(self, candidates, policy):
        """C03.6 / SR-24: the controller derives the cycle's priorities from the planner's candidates; the planner's own choice is ignored."""
        sel, E = S.derive_priorities(copy.deepcopy(candidates), self.capability_status(), policy)
        self.semantic(E)
        crit = self.approved_criteria(); ver = {c for c in crit if any(e["current"] and e["signed"] and e["outcome"] == "PASS" and c in e["criteria"] for e in self.evidence.values())}
        self.plan_history = getattr(self, "plan_history", []) + [{"verified_criteria": len(ver), "open_criteria": len(set(crit) - ver)}]
        conv = S.derive_convergence(self.plan_history)                 # reviewer 2 G07: convergence is on the planning path
        if conv == "NOT_CONVERGING": self.create_escalation("project", self.pid, "planning not converging over 3 cycles (C03.6)")
        caps = {c["objective"]: c.get("capability") for c in candidates}
        self.planning = {"candidates": candidates, "selected": sel, "policy": policy, "convergence": conv,
                         "allowed_criteria": {o: sorted(self.capability_criteria(caps.get(o))) for o in sel}}
        self.rules_applied[("planning", "SR-24")] += 1
        return sel
    def capability_criteria(self, name):
        """Criteria a selected capability may touch: its register criteria plus the criteria of APPROVED requirements that supersede a
        requirement owning one of them (a changed requirement stays within its capability)."""
        out = set()
        for cap in self.arts("capability-register"):
            if cap["record"]["name"] == name: out |= set(cap["record"]["criteria"])
        owners = {self.req_of_criterion(c)["id"] for c in out if self.req_of_criterion(c)}
        for r in self.db["requirement"].values():
            if r["state"] == "APPROVED" and r.get("supersedes") in owners: out |= set(r["criteria"])
        return out
    BUILDER_BUDGET = 2.0            # policy default per builder task (TBC in phase 0)
    def _derived_scope(self, a):
        """The write scope is derived by the controller from the capability the planning cycle selected (src/<capability>), never proposed."""
        if a["kind"] not in ("IMPLEMENTATION", "REPAIR"): return []
        caps = {c["objective"]: c.get("capability") for c in (getattr(self, "planning", None) or {}).get("candidates", [])}
        return [f"src/{caps[a['objective']]}"] if caps.get(a["objective"]) else []
    def _incident_repair(self, t, a):
        """Round 8: the open incident that a REPAIR task added by planner task t repairs, or None. The link is accepted only when t IS the
        incident's own OPERATIONS task (created by the control plane when the incident opened), so no other planner can label work a repair."""
        inc_id = a.get("repairs_incident")
        if inc_id is None: return None
        inc = next((x for x in self.open_incidents() if x["id"] == inc_id), None)
        if a["kind"] != "REPAIR" or inc is None or inc.get("repair_task") != t["id"]:
            raise Rejected("authority", [f"K10: repairs_incident {inc_id!r} is accepted only on a REPAIR task added by that open incident's own OPERATIONS task"])
        return inc
    def _incident_scope(self, inc):
        """The write scope of an incident repair: the scopes of the tasks whose merged changes are in the incident's release (the code that failed)."""
        rel = self.db["release"].get(inc.get("release")); vers = {c["version"] for c in (rel or {}).get("manifest", {}).get("contents", []) if c["type"] == "CODE_FILE"}
        return sorted({p for i in self._release_merges() if i["merge_binding"]["commit"] in vers for p in (self.db["task"].get(i["merge_binding"]["task"]) or {}).get("write_scope", [])})
    def _repair_basis(self, a, basis, inc=None):
        return dict(basis, repairs_incident=inc["id"]) if inc else basis
    def commit_task_graph_update(self, t, b):
        out = []
        sel = (getattr(self, "planning", None) or {}).get("selected")
        rep = {id(a): self._incident_repair(t, a) for a in b["add_tasks"]}     # round 8: incident repairs are planned by the incident, not the cycle
        bad = [a["objective"] for a in b["add_tasks"] if sel is not None and a["kind"] in ("IMPLEMENTATION", "REPAIR") and a["objective"] not in sel and not rep[id(a)]]
        errs = [f"SR-24: task objective {x!r} is not one of the derived priorities {sel}" for x in bad]
        if sel is None and any(a["kind"] in ("IMPLEMENTATION", "REPAIR") and not rep[id(a)] for a in b["add_tasks"]):   # reviewer 3 AT3-05: no plan, no build work
            errs.append("SR-24: IMPLEMENTATION or REPAIR tasks may be added only after the controller derived a planning cycle (plan_cycle)")
        allowed = (getattr(self, "planning", None) or {}).get("allowed_criteria", {})
        for a in b["add_tasks"]:                                   # reviewer 2 A8: the task's criteria must belong to the selected capability
            if sel is not None and a["kind"] in ("IMPLEMENTATION", "REPAIR") and a["objective"] in allowed and not rep[id(a)]:
                extra = sorted(set(a.get("acceptance_criteria_refs", [])) - set(allowed[a["objective"]]))
                if extra: errs.append(f"SR-24: task {a['objective']!r} carries criteria outside its selected capability: {extra}")
        self.rule("SR-24", errs)
        ROLE_OF = {"IMPLEMENTATION": "builder", "REPAIR": "builder", "DESIGN": "planner", "PLANNING": "planner", "ELICITATION": "planner", "DISCOVERY": "planner", "RESEARCH": "research", "OPERATIONS": "planner"}
        for a in b["add_tasks"]:
            if a["kind"] == "VERIFICATION_JOB": raise Rejected("authority", "AUTH-4: VERIFICATION_JOB is created only by the verification controller")
            if a["kind"] in ("OPERATIONS", "DISCOVERY", "PLANNING"): raise Rejected("authority", f"{a['kind']} tasks are created by the control plane (lifecycle effects, incidents, maintenance items), not by a planner (round 5)")
            if a.get("role") != ROLE_OF.get(a["kind"]): raise Rejected("authority", f"a {a['kind']} task holds role {ROLE_OF.get(a['kind'])}, not {a.get('role')} (round 4, B10: the role follows the kind)")
            n = self.create("task", kind=a["kind"], role=a["role"], project=t["project"], deps=a.get("depends_on", []), objective=a["objective"],
                            basis=self._repair_basis(a, {"kind": "APPROVED_REQUIREMENTS" if a["kind"] in ("DESIGN", "IMPLEMENTATION", "REPAIR") else "PROJECT_REQUEST", "requirement_refs": [r["id"] for r in a.get("requirement_refs", [])]}, rep[id(a)]),
                            criteria=a.get("acceptance_criteria_refs", []), created_by=t["id"], attempts=0, write_scope=self._incident_scope(rep[id(a)]) if rep[id(a)] else self._derived_scope(a), budget=self.BUILDER_BUDGET if a["kind"] in ("IMPLEMENTATION", "REPAIR") else 1.0)
            out.append(n["id"])
        return out
    def commit_rubric_score_submit(self, t, b):
        """SR-07: item verdicts are the judge's claims; the controller recomputes them against the rubric and derives the aggregates."""
        sc = b["score"]; rub = self.art.get(sc["rubric"]["artifact_id"])
        if rub is None: return self.put_artifact("rubric-score", sc, status="AWAITING_RUBRIC")
        bad = [f"{it['item']}: {e_.get('ref')}" for it in sc.get("items", []) for e_ in it.get("evidence", []) if not self.evidence_ref_ok(e_.get("ref"), e_.get("digest"), t)]
        self.rule("SR-07", [f"SR-07: evidence refs not held by the controller (fabricated, stale or unsigned): {bad}"] if bad else [])
        mis = [f"{it['item']}: {e_.get('kind')} -> {e_.get('ref')}" for it in sc.get("items", []) for e_ in it.get("evidence", []) if not self.evidence_kind_ok(e_.get("kind"), e_.get("ref"), t)]
        mis += [f"{it['item']}: scored {it.get('score')} on {e_.get('ref')} whose outcome is {self.evidence[e_['ref']]['outcome']}" for it in sc.get("items", []) for e_ in it.get("evidence", [])
                if e_.get("ref") in self.evidence and self.evidence[e_["ref"]]["outcome"] != "PASS" and (it.get("score") or 0) >= 4]   # rounds 5-6: whatever kind it is filed under
        subj = (t.get("basis") or {}).get("subject_ref")
        failing = [x["id"] for x in self.evidence.values() if x["current"] and x["outcome"] != "PASS" and subj is not None and x.get("candidate") == subj]
        if failing and any((it.get("score") or 0) >= 4 and it.get("item") in [i_["id"] for i_ in (rub["record"].get("items") or []) if i_.get("mandatory")] for it in sc.get("items", [])):
            mis.append(f"mandatory items scored passing while the judged candidate has current failing evidence {failing} (round 6)")
        self.rule("SR-07", [f"SR-07: evidence kind does not match the record it cites (reviewer 3 AT3-04): {mis}"] if mis else [])
        # review round 20 (RV20-J04-a): the qualification that authorises the score is the JOB's rubric family when the controller assigned
        # one (a scope-review job is 'derivation_scope'); a score citing a rubric of another family is refused, never judged by that family
        fam_job = self._decision_family(t); fam_rub = self.rubric_family.get(rub["id"], "semantic")
        if fam_job is not None and fam_rub != fam_job:
            self.rule("SR-07", [f"SR-07: the score cites a rubric of family {fam_rub!r}; this job is judged under {fam_job!r} (review round 20)"])
        rr = dict(rub["record"], _judge_calibrated=self.judge_calibrated(fam_job or fam_rub, t))
        self.rule("SR-07", S.sr07_rubric_score(sc, rr))
        d, _ = S.derive_rubric(sc, rr); rec = dict(sc, **{k: d[k] for k in ("mandatory_all_pass", "weighted_score", "verdict")})
        aid = self.put_artifact("rubric-score", rec, status="DERIVED" if d["verdict"] != "HUMAN_REVIEW" else "AWAITING_HUMAN")
        self.art[aid]["job"] = t["id"]
        if d["verdict"] != "HUMAN_REVIEW": self._apply_review_result(t, d["verdict"])
        return aid
    def commit_paper_contract_submit(self, t, b):
        self.rule("SR-03", S.sr03_paper_contract(b["contract"]))
        self.rule("SR-03", ["SR-03: frozen is set only by the controller's freeze step (freeze_paper_contract)"] if b["contract"].get("frozen") else [])
        return self.put_artifact("paper-contract", b["contract"])
    def commit_merge_request(self, t, b):
        """Draft.4 (audit H08): a builder may only ASK for integration. The request is recorded, bound to the task and the target branch
        revision observed now; no MERGE intent exists until the controller authorises the exact verified candidate (authorise_merge)."""
        if t["kind"] not in ("IMPLEMENTATION", "REPAIR"): raise Rejected("semantic", ["merge.request only for IMPLEMENTATION or REPAIR candidates"])
        rec = {"task": t["id"], "requested_commit": b["commit"], "source_branch": b["source_branch"], "target_branch": b["target_branch"],
               "target_revision_at_request": self.env.branches.get(b["target_branch"])}
        aid = self.put_artifact("merge-request", rec, status="AWAITING_VERIFICATION"); t["merge_request"] = aid; return aid
    def reintegrate_merge_request(self, mr_aid):
        """Integration walk-through (draft.6 r2): after another merge moved the target branch, the integration controller re-binds a pending
        request to the CURRENT head (a new version; any earlier integration verification is for another tree and no longer counts). Only for a
        SUCCEEDED task whose frozen candidate is the requested commit and whose request has not been authorised."""
        a = self.art[mr_aid]; r = copy.deepcopy(a["record"]); t = self.db["task"][r["task"]]
        if a["status"] == "AUTHORISED" or t["state"] != "SUCCEEDED" or r["requested_commit"] != t.get("candidate"):
            raise Rejected("semantic", ["re-integration only for a pending request of the frozen, verified candidate"])
        r["target_revision_at_request"] = self.env.branches.get(r["target_branch"]); r["reintegrated_from"] = a["record"]["target_revision_at_request"]
        self.put_artifact("merge-request", r, mr_aid, status="AWAITING_VERIFICATION"); return mr_aid
    def verify_integration(self, mr_aid):
        """Draft.5 (final audit J03): independent integration and regression verification of the EXACT prospective merge tree of the
        current target revision and the frozen candidate. The result is bound to the tree, both parents and the target revision; a moved
        target or a different candidate needs a new run. A verified branch is not a verified merged product."""
        a = self.art[mr_aid]; r = a["record"]; t = self.db["task"][r["task"]]
        if t["state"] != "SUCCEEDED" or r["requested_commit"] != t.get("candidate"): raise Rejected("semantic", ["J03: integration is verified only for the frozen, verified candidate"])
        head = self.env.branches.get(r["target_branch"])
        tree = self.env.prospective_tree(head, t["candidate"])
        if tree is not None: self.run_constraint_checks(t["id"], tree)     # rounds 3 and 4: constraint evidence produced on THIS exact merge tree
        if tree is None:
            return self.put_artifact("integration-verification", {"merge_request": mr_aid, "task": t["id"], "candidate": t["candidate"], "target_branch": r["target_branch"],
                                                                 "target_revision": head, "tree": None, "outcome": "CONFLICT"}, status="FAIL")
        out = self.env.integration_ci.get(tree, self.env.integration_ci_default)
        out = out if out in ("PASS", "FAIL") else "FAIL"          # anything the CI reports other than PASS is a failure (fail closed)
        return self.put_artifact("integration-verification", {"merge_request": mr_aid, "task": t["id"], "candidate": t["candidate"], "target_branch": r["target_branch"],
                                                             "target_revision": head, "parents": [head, t["candidate"]], "tree": tree, "outcome": out}, status=out)
    # ------------------------------------------------------------------------------------------------ Autonomous Product Validation (C13.23)
    def _requirements_digest(self):
        return S.digest(sorted((r["id"], str(r["version"]), r["state"]) for r in self.db["requirement"].values()))
    def _mandatory_criteria(self):
        return sorted({c for r in self.db["requirement"].values() if r.get("critical") and r["state"] == "APPROVED" for c in r["criteria"]})
    def _mandatory_prohibitions(self):
        return sorted({p["id"] for r in self.db["requirement"].values() if r.get("critical") and r["state"] == "APPROVED" for p in r.get("prohibitions") or []})
    def register_runtime_manifest(self, manifest, session=None, reason=""):
        """FR-VR-36 (draft.6, K01/K07/K08): the versioned application runtime manifest (build, install, startup, dependencies with their
        roles, readiness, interfaces, verification obligations, resource budgets, monitoring, cleanup, environment, product profile).
        Refused unless every section is present, the profile names known adapters and oracles, and every MANDATORY criterion of an
        APPROVED requirement is covered by a mandatory OBLIGATION: a user journey or a check with a requirement-derived oracle (not
        necessarily a journey). A product that keeps durable state needs a write-restart-observe obligation. A registered mandatory
        obligation is never dropped or changed silently: a new version may REPLACE it only through a listed replacement that keeps every
        still-mandatory criterion covered, decided by a human with the QA or owner role with a reason (`session`). Bound to the
        requirements digest; a requirement change makes it stale, and evidence bound to an older manifest never counts."""
        m = copy.deepcopy(manifest); E = [f"runtime manifest section {k!r} missing" for k in PV.MANIFEST_KEYS if k not in m]
        if not E:
            m.setdefault("checks", [])
            ACT, CHK = ("ui", "api", "cli", "device", "observe"), ("expect_listed", "expect_stored", "check")
            prof = m.get("profile") if isinstance(m.get("profile"), dict) else {}
            if prof.get("category") not in PV.PRODUCT_CATEGORIES: E.append(f"FR-VR-36: profile category {prof.get('category')!r} unknown")
            ad, orc = list(prof.get("adapters") or []), list(prof.get("oracles") or [])
            if not ad or any(a_ not in OR.CHANNELS for a_ in ad): E.append(f"FR-VR-36: profile adapters {ad} must be non-empty and known ({OR.CHANNELS})")
            if any(o_ not in OR.ORACLE_TYPES for o_ in orc): E.append(f"FR-VR-36: profile oracles {orc} must be known ({OR.ORACLE_TYPES})")
            for d_ in m.get("dependencies") or []:
                if isinstance(d_, dict) and d_.get("role") is not None and d_.get("role") not in PV.DEPENDENCY_ROLES: E.append(f"FR-VR-36: dependency {d_.get('name')} role {d_.get('role')!r} unknown")
            for o_ in (m.get("interfaces") or {}).get("api") or []:
                for f_, ops_ in ((o_ or {}).get("transform") or {}).items():
                    try: OR.normalise("x", ops_)
                    except OR.Unverifiable as e_: E.append(f"FR-VR-36: operation {o_.get('name')} transform of {f_}: {e_}")
            # draft.6 (P09 §2.1): the product is installed in a FRESH sandbox only from an install script committed in the frozen revision;
            # egress from the product sandbox is denied except to the declared dependencies (no development-time state, no open network)
            scr = (m.get("install") or {}).get("script") if isinstance(m.get("install"), dict) else None
            if not isinstance(scr, str) or not scr.strip() or scr.startswith("/") or ".." in scr.split("/"):
                E.append("FR-VR-39 (P09): install.script must name a setup script committed in the repository (relative path)")
            net = (m.get("environment") or {}).get("network", "DENY_EXCEPT_DECLARED") if isinstance(m.get("environment"), dict) else None
            if net != "DENY_EXCEPT_DECLARED": E.append(f"FR-VR-39 (P09): product sandbox network {net!r}; only DENY_EXCEPT_DECLARED (egress to declared dependencies only) is allowed")
            E += OR.limit_errors((m.get("environment") or {}).get("limits") if isinstance(m.get("environment"), dict) else None, "FR-VR-36 (P10): environment")
            for c_ in m["checks"]: E += OR.check_spec_errors(c_, orc)
            obl = [("journey", j) for j in m["journeys"]] + [("check", c_) for c_ in m["checks"] if isinstance(c_, dict)]
            if not obl: E.append("FR-VR-36: no verification obligation (journey or check)")
            qa_ = lambda j: j.get("source", "QA_AUTHORED") == "QA_AUTHORED" and self.obligation_digest(j) in self.qa_obligations    # RV23-K07-a
            cov = {c for _, j in obl if j.get("mandatory", True) and qa_(j) for c in j.get("criteria", [])}
            miss = [c for c in self._mandatory_criteria() if c not in cov]
            if miss: E.append(f"FR-VR-33/36: mandatory criteria with no mandatory QA-attested verification obligation: {miss} (an obligation counts only when a QA human attested it; the candidate's own test suite never covers a criterion alone)")
            # draft.6 (P10 §3.3): every prohibition of a mandatory requirement is a CRITICAL checklist item of a mandatory, QA-authored JUDGED
            # code review that inspects the frozen source (the checklist is derived from the specification, not chosen by the reviewer)
            cr = {i.get("prohibition") for _, j in obl if j.get("mandatory", True) and qa_(j)
                  and (j.get("oracle") or {}).get("type") == "JUDGED" and any(isinstance(a_, dict) and a_.get("op") == "source" for a_ in j.get("corroborate") or [])
                  for i in (j.get("oracle") or {}).get("checklist") or [] if isinstance(i, dict) and i.get("critical")}
            pmiss = [p_ for p_ in self._mandatory_prohibitions() if p_ not in cr]
            if pmiss: E.append(f"FR-VR-17 (P10): specification prohibitions with no critical item in a mandatory code review of the source: {pmiss}")
            ds = PV.design_state(self._approved_interfaces())
            if ds == "STATEFUL" and not PV.has_state_model_restart(m):
                E.append("FR-VR-36 (review round 23, K07): the approved design keeps durable state (a DATA_ENTITY or state effects), so the profile must "
                         "use the STATE_MODEL oracle with a mandatory journey that writes, restarts and compares the views with the expected state; "
                         "the manifest cannot opt out")
            elif PV.needs_restart_check(m) and not PV.has_restart_check(m):
                E.append("FR-VR-36: a product that keeps durable state needs a mandatory obligation that writes, restarts and then observes the outcome")
            for j in m["journeys"]:
                kinds = [st.get("do") for st in j.get("steps") or [] if isinstance(st, dict)]
                # review round 12 (RV12-APV-a): a mandatory journey must act on the product AND check an outcome
                if j.get("mandatory", True) and not (any(k in ACT for k in kinds) and any(k in CHK for k in kinds)):
                    E.append(f"FR-VR-36: mandatory journey {j.get('id')} has no action step or no outcome check")
                if any(k in ("expect_listed", "expect_stored") for k in kinds) and "STATE_MODEL" not in orc:
                    E.append(f"FR-VR-36: journey {j.get('id')} uses expected-state steps; declare the STATE_MODEL oracle in the profile")
                for st in j.get("steps") or []:
                    if isinstance(st, dict) and st.get("do") == "check":
                        t_ = (st.get("oracle") or {}).get("type")
                        if t_ not in OR.ORACLE_TYPES or t_ == "STATE_MODEL" or t_ not in orc: E.append(f"FR-VR-36: journey {j.get('id')} check oracle {t_!r} unknown or not in the profile")
            known = {c for r in self.db["requirement"].values() for c in r.get("criteria", [])}
            for _, j in obl:
                bad = [c for c in j.get("criteria", []) if c not in known]
                if bad: E.append(f"FR-VR-36: obligation {j.get('id')} names criteria of no known requirement: {bad}")
            ids = [j.get("id") for _, j in obl]
            if len(ids) != len(set(ids)): E.append("FR-VR-36: obligation ids must be unique across journeys and checks")
            # draft.6 (K08): versioned replacement instead of 'immutable forever'. An earlier mandatory obligation whose criteria are still
            # mandatory (or that found a still-OPEN defect) stays unchanged unless this version REPLACES it: m['replacements'] lists
            # {obligation, by: [ids], reason}; the replacing obligations are mandatory and together cover every still-mandatory criterion of
            # the old one; a human with the QA or owner role decides (session, reason). Evidence bound to the old manifest is stale anyway.
            mand = set(self._mandatory_criteria()); newo = {j.get("id"): j for _, j in obl}
            repl = {r_.get("obligation"): r_ for r_ in m.get("replacements") or [] if isinstance(r_, dict)}
            open_o = {t["record"].get("where") for t in self.arts("defect-ticket") if t["status"] == "OPEN" and t["record"].get("class") in ("JOURNEY_FAILED", "CHECK_FAILED")}
            used_repl = set()
            for prev in self.arts("application-runtime-manifest"):
                pm = prev["record"]["manifest"]
                for kind_, j in [("journey", x) for x in pm.get("journeys", [])] + [("check", x) for x in pm.get("checks", []) or []]:
                    keep = set(j.get("criteria") or []) & mand
                    if j.get("criteria") and not keep and j.get("id") not in open_o: continue          # its criteria are no longer mandatory
                    nj = newo.get(j.get("id"))
                    same = nj is not None and S.digest({k_: v_ for k_, v_ in j.items() if k_ not in ("criteria", "mandatory")}) == S.digest({k_: v_ for k_, v_ in nj.items() if k_ not in ("criteria", "mandatory")}) \
                        and not (j.get("mandatory", True) and not nj.get("mandatory", True)) and keep <= set(nj.get("criteria") or [])
                    if same: continue
                    r_ = repl.get(j.get("id"))
                    if r_ is None: E.append(f"FR-VR-36: the new manifest changes or drops {kind_} {j.get('id')} of v{prev['record']['manifest_version']} without a listed replacement"); continue
                    by = [newo.get(b_) for b_ in r_.get("by") or []]
                    if not by or any(b_ is None or not b_.get("mandatory", True) for b_ in by): E.append(f"FR-VR-36: replacement of {j.get('id')} names missing or optional obligations"); continue
                    if not keep <= {c for b_ in by for c in b_.get("criteria") or []}: E.append(f"FR-VR-36: replacement of {j.get('id')} loses coverage of {sorted(keep - {c for b_ in by for c in b_.get('criteria') or []})}"); continue
                    used_repl.add(j.get("id"))
                for what, get in (("dependency", lambda x: {d.get("name") for d in x.get("dependencies", [])}), ("page", lambda x: set((x.get("interfaces") or {}).get("pages", {}))),
                                  ("operation", lambda x: {o.get("name") for o in (x.get("interfaces") or {}).get("api", [])})):
                    if get(pm) - get(m): E.append(f"FR-VR-36: manifest drops declared {what}(s) {sorted(get(pm) - get(m))}")
            if used_repl:
                who = self.principal_of(session) if session is not None else None
                if not who or not {"qa", "owner"} & self.roles_of(who, ("qa", "owner")) or not str(reason or "").strip():
                    E.append(f"FR-VR-36 (K08): replacing obligations {sorted(used_repl)} needs a decision by a human with the QA or owner role, with a reason")
                else: m["replacement_decision"] = {"by": who, "reason": str(reason), "replaced": sorted(used_repl)}
        if E: raise Rejected("semantic", list(dict.fromkeys(E)))
        for a in self.arts("application-runtime-manifest"):
            if a["status"] == "ACTIVE": a["status"] = "SUPERSEDED"
        n = len(self.arts("application-runtime-manifest")) + 1
        # draft.6 (K04): once a runtime manifest exists the project is runnable; later increments default to RUNNABLE
        self.runnability["default"] = "RUNNABLE"
        return self.put_artifact("application-runtime-manifest", {"manifest_version": n, "manifest": m, "requirements_digest": self._requirements_digest(),
                                                                  "mandatory_criteria": self._mandatory_criteria()}, status="ACTIVE")
    @staticmethod
    def obligation_digest(o):
        return S.digest({k: v for k, v in (o or {}).items() if k not in ("source", "mandatory")})
    def attest_obligations(self, obligations, session):
        """Review round 23 (RV23-K07-a, root cause 1): QA authorship is established by WHO registered the obligation, not by a label in the
        manifest. A human with the QA role attests the exact obligations they authored (digest of the obligation, criteria included, without its source
        and mandatory flag); only attested obligations can cover a mandatory criterion. The candidate's own suite is never attested."""
        who = self.principal_of(session)
        if "qa" not in self.roles_of(who, ("qa",)): raise Rejected("authority", "K07: only a human with the QA role attests verification obligations")
        out = []
        for o in obligations or []:
            if not isinstance(o, dict) or o.get("source") == "CANDIDATE_SUITE": continue
            d = self.obligation_digest(o); self.qa_obligations[d] = {"by": who, "at": self.clock, "id": o.get("id")}; out.append(d)
        self.emit("obligations.attested", "project", self.pid, count=len(out), by=who); return out
    RUNNABILITY = ("RUNNABLE", "NON_RUNNABLE_FOUNDATION")
    def classify_increment(self, scope, classification, reason, session):
        """Draft.6 (K04): every increment is RUNNABLE unless explicitly classified. An architect may classify the project default (scope
        'PROJECT_DEFAULT', only before the first runtime manifest) or one task as NON_RUNNABLE_FOUNDATION with a reason (foundation work
        with no runnable entry point: schemas, build scaffolding, documents). Anyone may classify RUNNABLE (stricter). A RUNNABLE increment
        cannot merge without an ACTIVE runtime manifest and a current PASS integrated product validation of the exact merge tree; a
        missing manifest never bypasses it. Libraries and numerical code are RUNNABLE through a test-host adapter."""
        if classification not in self.RUNNABILITY: raise Rejected("semantic", [f"unknown classification {classification!r}"])
        who = self.principal_of(session)
        if classification == "NON_RUNNABLE_FOUNDATION":
            if "architect" not in self.roles_of(who, ("architect",)): raise Rejected("authority", "K04: only an architect classifies an increment as non-runnable")
            if not str(reason or "").strip(): raise Rejected("semantic", ["K04: a non-runnable classification needs a reason"])
            if scope == "PROJECT_DEFAULT" and self.arts("application-runtime-manifest"): raise Rejected("semantic", ["K04: the project is runnable once a runtime manifest exists"])
        if scope == "PROJECT_DEFAULT": self.runnability["default"] = classification
        elif scope in self.db["task"]: self.runnability["tasks"][scope] = {"classification": classification, "reason": str(reason), "by": who}
        else: raise Rejected("semantic", [f"unknown scope {scope!r}"])
        self.emit("increment.classified", "task" if scope in self.db["task"] else "project", scope, classification=classification, by=who); return classification
    def increment_class(self, task_id):
        """Review round 23 (RV23-K04-a, root cause 1): a task-level NON_RUNNABLE_FOUNDATION classification is a claim about content, so it is
        checked against the content: if the task's candidate (the files the controller snapshotted) contains executable source, the
        increment is RUNNABLE whatever the classification says (documents, schemas, configuration and build scaffolding only stay foundation)."""
        t = self.runnability["tasks"].get(task_id)
        c = t["classification"] if t else self.runnability["default"]
        # round 3 (RV24-K04-c): the PROJECT default is a claim about content too, so it is checked the same way as a task classification
        if c == "NON_RUNNABLE_FOUNDATION":
            cand = (self.db["task"].get(task_id) or {}).get("candidate")
            files = list((self.code.get(cand) or {}).get("files") or self.env.workspace.get(cand) or [])
            if any(S.is_executable_source(f) for f in files): return "RUNNABLE"
            # round 5 (RV26-K04-a): a documentation file the product imports or loads is product content, whatever its path
            used = {str(i) for c in self.code.values() for imps in ((c.get("files") or {}).values() if isinstance(c.get("files"), dict) else []) for i in (imps or [])}
            used |= {str(i) for ws in self.env.workspace.values() if isinstance(ws, dict) for imps in ws.values() for i in (imps or [])}
            if any(f in used for f in files): return "RUNNABLE"
        return c
    def merge_needs_product_validation(self, task_id):
        """Round 3 (RV24-K04-e, architecture bug: the authoriser let a foundation increment merge without product validation while the
        executor's I01 demanded one whenever any manifest existed). ONE predicate, used by authorise_merge and by I01: a merge needs a
        CURRENT PASS product validation of the exact merge tree iff the increment is RUNNABLE (content-checked)."""
        return self.increment_class(task_id) == "RUNNABLE"
    def _approved_interfaces(self):
        """Interfaces of the current design compilation plus the brownfield catalogue (controller records); None before any design."""
        comp = self.current_compilation()
        if comp is None and not getattr(self, "interface_catalogue", None): return None
        return list((comp or {}).get("record", {}).get("interfaces") or []) + list(getattr(self, "interface_catalogue", []) or [])
    def active_runtime_manifest(self):
        """The ACTIVE manifest, if it is still bound to the current requirements (a changed requirement makes it STALE: None)."""
        a = next((x for x in reversed(self.arts("application-runtime-manifest")) if x["status"] == "ACTIVE"), None)
        return a if a and a["record"]["requirements_digest"] == self._requirements_digest() else None
    def validate_product(self, subject, stage):
        """FR-VR-32..35, 37, 38: the verification controller builds the EXACT subject (commit, merge tree or release artifact), runs it in the
        isolated product runtime, checks launch, readiness, health and dependencies, runs the manifest's journeys and an exploratory session,
        and records a product-validation-session bound to artifact, environment, configuration, manifest, requirements and session.
        RELEASE_CANDIDATE and STAGING also run the packaged build and compare it with the development build; MERGE_CANDIDATE compares the
        candidate alone with the merged tree. Each defect becomes a defect ticket with a regression test id and a root-cause route.
        Missing, failed or unverifiable mandatory evidence makes the session FAIL or UNVERIFIABLE; both block."""
        if stage not in PV.STAGES: raise Rejected("semantic", [f"unknown validation stage {stage!r}"])
        ma = self.active_runtime_manifest()
        if ma is None and stage == "PRODUCTION_HEALTH":
            # round 8 (effect x event table, cell REQUIREMENT x ROLLBACK: after a requirement change the manifest is stale and production
            # health could not be checked at all, so a failing production release went unnoticed): the running product is checked against
            # the manifest it was released with, the latest ACTIVE one even when stale for new work
            ma = next((x for x in reversed(self.arts("application-runtime-manifest")) if x["status"] == "ACTIVE"), None)
        if ma is None: raise Rejected("semantic", ["FR-VR-36: no current application runtime manifest (missing, or stale after a requirement change)"])
        m = ma["record"]["manifest"]; subject = str(subject)
        if stage == "PRODUCTION_HEALTH" and not any(self.release_subject(r) == subject and any(x["state"] == "CONFIRMED" for k_ in ("DEPLOY_CANARY", "DEPLOY_FULL") for x in self.release_intent(r, k_))
                                                    and approval_ok_(self, "RELEASE", ("release", r)) for r in self.db["release"]):
            raise Rejected("semantic", ["FR-VR-37 (review round 12, RV12-APV-g): PRODUCTION_HEALTH checks run only on a production deployment of exactly these artifacts that a RELEASE approval authorised"])
        if stage == "STAGING" and not any(self.release_subject(r) == subject and any(x["state"] == "CONFIRMED" for x in self.release_intent(r, "DEPLOY_STAGING")) for r in self.db["release"]):
            raise Rejected("semantic", ["FR-VR-37: STAGING validation needs a CONFIRMED staging deployment of exactly these artifacts"])
        def session(subj, packaged):
            f = set(self.env.product_faults.get(subj, ())) | (set(self.env.packaged_faults.get(subj, ())) if packaged else set())
            obs = PV.validate(m, PV.SimProduct(self.env.product_spec or PV.SAMPLE_PRODUCT, f, packaged=packaged).act, judge=self._apv_judge(subj))
            return obs, PV.derive_product_verdict(obs, m)
        obs, v = session(subject, stage in ("RELEASE_CANDIDATE", "STAGING"))
        defects = PV.defects_from(obs); extra = {}; comps = set()
        if stage in ("RELEASE_CANDIDATE", "STAGING"):
            dobs, dv = session(subject, False); extra["development_build"] = dv
            defects += PV.compare_sessions(dv, v, "PACKAGING"); comps.add("packaging")
        if stage == "MERGE_CANDIDATE":
            mr = CUR.integration_for_tree(self, subject)
            base = (mr or {}).get("record", {}).get("candidate")
            if base is not None:
                bobs, bv = session(base, False); extra["candidate_alone"] = bv
                defects += PV.compare_sessions(bv, v, "INTEGRATION"); comps.add("integration")
        verdict = v["verdict"] if v["verdict"] != "PASS" or not any(d.get("mandatory", True) for d in defects) else "FAIL"
        earlier = [dict(a["record"], id=a["id"]) for a in self.arts("defect-ticket")]
        regs = PV.regressions(obs, earlier, comps)
        # draft.6 (K09): independent regression replay. Every OPEN mandatory defect that this stage can replay must be replayed on a new
        # subject (a repair candidate or any later build); a defect not re-checked leaves the session UNVERIFIABLE, never PASS
        replayable = lambda c_: c_ not in ("PACKAGING_DIFFERENCE", "REGRESSION_AFTER_INTEGRATION") or (c_ == "PACKAGING_DIFFERENCE" and "packaging" in comps) or (c_ == "REGRESSION_AFTER_INTEGRATION" and "integration" in comps)
        not_replayed = sorted(t_["regression_test"] for t_ in earlier if self.art[t_["id"]]["status"] == "OPEN" and t_.get("mandatory", True) and subject not in (t_.get("affected") or [t_.get("subject")])
                              and replayable(t_.get("class")) and regs.get(t_["regression_test"]) == "NOT_CHECKED")
        if verdict == "PASS" and not_replayed and v["verdict"] == "PASS" and obs["phases"].get("START") == "PASS":
            verdict = "UNVERIFIABLE"; v = dict(v, reasons=list(v["reasons"]) + [f"regression replay: NOT_RUN for {not_replayed[:5]}"])
        sid = f"pvs-{len(self.arts('product-validation-session')) + 1}"
        tickets = []
        for n, d in enumerate(defects, 1):
            # draft.6 (K09): a defect has a stable project-level identity (class, place, criteria), not one bound to the first artifact; a
            # recurrence on another build is added to the same ticket's affected versions, with this session's reproduction
            key = S.digest({"class": d["class"], "where": str(d.get("where") or "").replace(" (invalid input)", ""), "criteria": sorted(d.get("criteria", []))})
            same = next((a_ for a_ in self.arts("defect-ticket") if a_["status"] == "OPEN" and a_["record"].get("defect_key") == key), None)
            if same is not None:
                r_ = same["record"]
                if subject not in r_["affected"]: r_["affected"].append(subject)
                r_.setdefault("occurrences", []).append({"session": sid, "subject": subject, "stage": stage, "reproduction": d.get("reproduction")})
                tickets.append(same["id"]); continue
            tickets.append(self.put_artifact("defect-ticket", {"session": sid, "subject": subject, "stage": stage, "class": d["class"], "where": d.get("where"),
                                                               "route": d.get("route") or PV.route_defect(d["class"]), "reproduction": d.get("reproduction"),
                                                               "criteria": d.get("criteria", []), "regression_test": f"RT-{sid}-{n}", "mandatory": d.get("mandatory", True),
                                                               "defect_key": key, "affected": [subject], "verified_fixed_in": [],
                                                               "occurrences": [{"session": sid, "subject": subject, "stage": stage}]}, status="OPEN"))
        # draft.6 (K09): a PASS session of another build in which an OPEN defect was replayed and did not recur records that build as a
        # verified fix (the original evidence stays; the defective builds stay blocked)
        if verdict == "PASS":
            for t_ in earlier:
                a_ = self.art[t_["id"]]
                if a_["status"] == "OPEN" and regs.get(t_["regression_test"]) == "NOT_RECURRED" and subject not in a_["record"].get("affected", [a_["record"].get("subject")]):
                    fx = a_["record"].setdefault("verified_fixed_in", [])
                    if subject not in fx: fx.append(subject)
        rec = {"session": sid, "stage": stage, "runtime": "PRODUCT_SANDBOX", "coding_agent_access": False,
               "sandbox": {"fresh": True, "network": "DENY_EXCEPT_DECLARED", "install_script": m["install"]["script"]},
               "binding": {"artifact": subject, "environment": S.digest(self.env.app_environment), "configuration": S.digest(m.get("environment")),
                           "manifest": {"artifact_id": ma["id"], "digest": ma["digest"], "version": ma["record"]["manifest_version"]},
                           "requirements_digest": ma["record"]["requirements_digest"], "session": sid},
               "phases": obs["phases"], "journeys": [{k: j[k] for k in ("id", "criteria", "verdict", "reason")} for j in obs["journeys"]],
               "checks": [{k: c_[k] for k in ("id", "criteria", "oracle", "verdict", "reason", "white_box", "source", "weight", "failure_class") if k in c_} for c_ in obs.get("checks") or []],
               "execution_score": OR.execution_score(obs.get("checks")),
               "failure_classes": sorted({c_["failure_class"] for c_ in obs.get("checks") or [] if c_.get("failure_class")} | ({"BUILD_ERROR"} if obs["phases"].get("BUILD") == "FAIL" else set())),
               "exploration": {"completed": bool((obs.get("exploration") or {}).get("completed")), "incomplete": bool((obs.get("exploration") or {}).get("incomplete", not obs.get("exploration"))),
                               "budget": int((obs.get("exploration") or {}).get("budget") or 0), "actions": len((obs.get("exploration") or {}).get("trajectory") or []),
                               "trajectory_digest": S.digest((obs.get("exploration") or {}).get("trajectory"))},
               "evidence_digest": S.digest(obs), "verdict": verdict, "reasons": v["reasons"], "defect_tickets": tickets, "comparisons": extra, "regressions": regs,
               "claims": OR.criteria_partition(obs, m)}
        pid_ = self.put_artifact("product-validation-session", rec, status=verdict)
        if stage == "PRODUCTION_HEALTH" and verdict != "PASS": self._production_health_failure(subject, pid_, verdict)
        return pid_
    def _apv_judge(self, subject):
        """Draft.6 (P06 §3.2): the judge used by JUDGED checks is the one CURRENTLY qualified for the oracle's rubric family (C13.9,
        judge_qualification); its item verdicts come from the judge runtime (simulated here by env.apv_judge), never from the product or the
        builder. An unqualified family returns qualified=False, which makes the check UNVERIFIABLE."""
        def judge(check, observations):
            fam = (check.get("oracle") or {}).get("family")
            ok, why = self.judge_qualification(fam)
            if not ok: return {"qualified": False, "reason": why}
            fn = getattr(self.env, "apv_judge", None)
            return {"qualified": True, "items": dict(fn(check, observations, subject) or {}) if fn else {}}
        return judge
    # draft.6 (K10): what a failed production health check does, by the project's risk class. It always opens an incident with the session
    # as evidence and an escalation; during a canary or promotion it triggers the safety rollback (L12, always authorised); after full
    # deployment it records the required recovery (rollback, or suspension and an authorised repair) for the operations owner.
    PRODUCTION_HEALTH_POLICY = {"CRITICAL": "ROLLBACK", "HIGH": "ROLLBACK", "MEDIUM": "SUSPEND_AND_REPAIR", "LOW": "REPAIR"}
    def _production_health_failure(self, subject, session_aid, verdict):
        risk = str(self.db["project"].get(self.pid, {}).get("risk_class") or "HIGH").upper()
        action = self.PRODUCTION_HEALTH_POLICY.get(risk, "ROLLBACK")
        # round 8 (explorer, world B: a stale DRAFT that reused the artifact got its own production incident, which no repair could clear):
        # the incident belongs to the releases EXPOSED to production with this subject (serving, or in canary or promotion). Other releases
        # with the same artifact never ran there; suspension (and the open defect) keeps them out until a repair.
        match = [rid for rid in self.db["release"] if self.release_subject(rid) == subject]
        exposed = [rid for rid in match if rid == self.serving_release() or self.db["release"][rid]["state"] in ("CANARY", "PROMOTING")]
        for rid in (exposed or match):
            rel = self.db["release"][rid]
            inc = self._open_incident({"kind": "PRODUCTION_HEALTH_FAILURE", "release": rid, "session": session_aid, "verdict": verdict, "risk_class": risk,
                                       "required_action": action, "release_state": rel["state"]})
            self.emit("incident", "release", rid, kind="PRODUCTION_HEALTH_FAILURE", session=session_aid); self.emit("escalation", "release", rid, required_action=action)
            if rel["state"] in ("CANARY", "PROMOTING") and action in ("ROLLBACK", "SUSPEND_AND_REPAIR"):
                self.fire("release", rid, "L12"); inc["rollback"] = "L12"
            elif rel["state"] == "DEPLOYED" and action == "ROLLBACK":       # round 5 (RV26-INT-c): DEPLOYED has a rollback transition
                # round 6 (RV27-INT-e, architecture bug: rollback re-deployed the previous release with no decision): the release that a
                # rollback restores must pass the same release decision now; otherwise nothing is restored and the incident escalates
                # round 8: the rollback target is the release that served before this one (serving history), not any older DEPLOYED release
                pv = self.previous_serving() if self.serving_release() == rid else None
                prev = [self.db["release"][pv]] if pv in self.db["release"] else []
                bad = self.release_tree_decision("STAGING", rid=prev[-1]["id"])[1] if prev else []
                if bad: inc["required_action"] = "ESCALATE"; inc["no_safe_rollback"] = bad; self.emit("escalation", "release", rid, reason="no admissible rollback target")
                else: self.fire("release", rid, "L17"); inc["rollback"] = "L17"; inc["restores"] = prev[-1]["id"] if prev else None
    def current_product_validation(self, subject, stage):
        """The latest session for this exact subject and stage that is still bound to the ACTIVE manifest, the current requirements and the
        current environment; None otherwise (stale evidence never counts)."""
        ma = self.active_runtime_manifest()
        if ma is None: return None
        x = CUR.product_session(self, subject, stage)
        if x and x["record"]["binding"]["manifest"]["digest"] == ma["digest"] and x["record"]["binding"]["requirements_digest"] == self._requirements_digest() \
                and x["record"]["binding"]["environment"] == S.digest(self.env.app_environment): return x
        return None
    def product_validation_ok(self, subject, stage):
        """CURRENT PASS session for this exact subject and stage AND no OPEN mandatory defect ticket on this subject (review round 12,
        RV12-APV-b: a later passing run never overrides a discovered defect; only close_defect_ticket does)."""
        x = self.current_product_validation(subject, stage); return bool(x and x["status"] == "PASS" and not self.open_mandatory_defects(subject))
    def release_subject(self, rid):
        return "|".join(sorted(map(str, self.db["release"][rid]["manifest"].get("artifacts") or [])))
    def open_mandatory_defects(self, subject=None):
        """OPEN mandatory defects that affect this subject (draft.6, K09: a defect is tracked across every build it was found in)."""
        return [a["id"] for a in self.arts("defect-ticket") if a["status"] == "OPEN" and a["record"].get("mandatory", True)
                and (subject is None or str(subject) in (a["record"].get("affected") or [a["record"]["subject"]]))]
    def close_defect_ticket(self, aid, session=None, reason=""):
        """A defect ticket closes only when a LATER session of the same stage on the SAME subject is PASS and its regression check shows the
        defect did not recur (review round 12, RV12-APV-c). A fixed build is a different subject: its own sessions decide its gates, and the
        defective artifact keeps its open ticket, so it can never pass APV-1/APV-2 or merge. A passing test suite never closes a ticket."""
        a = self.art.get(aid)
        if not a or a["type"] != "defect-ticket" or a["status"] != "OPEN": raise Rejected("semantic", ["not an OPEN defect ticket"])
        st, subj = a["record"]["stage"], a["record"]["subject"]; order = list(self.art)
        later = [x for x in self.arts("product-validation-session") if x["record"]["stage"] == st and x["record"]["binding"]["artifact"] == subj and x["status"] == "PASS"
                 and order.index(x["id"]) > order.index(aid) and (x["record"].get("regressions") or {}).get(a["record"]["regression_test"]) == "NOT_RECURRED"]
        if not later: raise Rejected("semantic", ["FR-VR-38: a defect ticket closes only on a later PASS product validation session of the same stage and subject in which the defect did not recur"])
        # review round 16 (RV16-APV-c): the subject is the SAME artifact, so a later pass cannot show a fix (the code did not change); it can
        # only show the defect is intermittent or was environmental. Closing therefore also needs a decision by a human with the QA or owner role,
        # with a reason. The normal path is a fixed build: a different subject whose own sessions decide its gates.
        who = self.principal_of(session) if session is not None else None
        if not who or not {"qa", "owner", "reviewer"} & self.roles_of(who, ("qa", "owner", "reviewer")) or not str(reason or "").strip():
            raise Rejected("authority", "FR-VR-38 (review round 16): closing a defect ticket on the same artifact needs a QA or owner decision with a reason; a fixed build is a new subject")
        a["status"] = "CLOSED"; a["record"].update(closed_by=later[-1]["id"], closed_by_human=who, close_reason=str(reason)); return aid
    def current_integration(self, mr_aid):
        """The integration verification that is still valid for this merge request now: same candidate, same target revision, same tree."""
        r = self.art[mr_aid]["record"]; t = self.db["task"][r["task"]]; head = self.env.branches.get(r["target_branch"])
        tree = self.env.prospective_tree(head, t.get("candidate"))
        x = CUR.integration(self, mr_aid)
        if x and x["record"]["candidate"] == t.get("candidate") and x["record"]["target_revision"] == head and x["record"]["tree"] == tree and tree is not None: return x
        return None
    def merge_decision(self, mr_aid):
        """Round 4 (review round 25, architecture pattern: a rule added at one checkpoint was not carried to the component that acts later).
        The COMPLETE merge decision as one side-effect-free function, evaluated by the authoriser (authorise_merge) and again, in full, by
        the executor's pre-call check I01 (predicates._merge_authorisation_current). Every check reads the exact merge tree where it applies.
        Returns (errors, context)."""
        a = self.art[mr_aid]; r = a["record"]; t = self.db["task"][r["task"]]; E = []
        if t["state"] != "SUCCEEDED": E.append(f"candidate task {t['id']} is {t['state']}, not SUCCEEDED after independent verification")
        if r["requested_commit"] != t.get("candidate"): E.append("requested commit is not the frozen, verified candidate")
        os_ = self.obligation_set(t); d = S.derive_obligations(os_)
        if not os_["expected"] or not d["complete"] or not d["mandatory_pass"]: E.append(f"verification evidence incomplete or failing for the candidate (missing {d['missing']})")
        head = self.env.branches.get(r["target_branch"])
        if r["target_branch"] not in self.env.branches: E.append(f"target branch {r['target_branch']!r} does not exist on the repository host")
        open_v = self.trajectory_gate(t["id"])
        if open_v: E.append(f"MANDATORY trajectory constraint failed for this task and is not reviewed: {open_v} (SR-26)")
        if head != r["target_revision_at_request"]: E.append(f"target branch moved ({r['target_revision_at_request']} -> {head}); re-integrate and re-verify against the current revision")
        if ("MERGE", r["target_branch"]) in self.policy_deny: E.append("policy denies MERGE to this branch")
        iv = self.current_integration(mr_aid)
        if iv is None: E.append("J03: no integration verification of the exact merge tree (current target revision + candidate); run verify_integration")
        elif iv["status"] != "PASS": E.append(f"J03: integration verification of the merge tree is {iv['record']['outcome']}")
        und = self.undeclared_dependencies(t["id"])
        if und: E.append(f"C19.5/P17: the candidate imports packages that were never admitted as product dependencies: {und}")
        # review round 23 (P13 wired); round 4 (RV25-P13-a): evaluated on the EXACT merge tree's constraint checks, not the candidate's
        cg = self.constraint_graph(t["id"], tree=iv["record"]["tree"] if iv else None)
        if cg is not None and cg["strict_all_mandatory"] != "PASS":
            E.append(f"P13/FR-RQ-09: constraint graph not satisfied for the candidate: atoms {cg['atoms']}, relations {cg['relations']}")
        pvs = None; runnable = self.merge_needs_product_validation(t["id"])
        # draft.6 (K04): a RUNNABLE increment needs actual execution of the exact merge tree; a missing manifest never bypasses it
        if runnable and self.active_runtime_manifest() is None:
            E.append("K04/FR-VR-37: the increment is RUNNABLE and there is no current runtime manifest; register one, or have an architect classify the increment NON_RUNNABLE_FOUNDATION")
        elif iv is not None and runnable:
            if not self.product_validation_ok(iv["record"]["tree"], "MERGE_CANDIDATE"):
                E.append("FR-VR-37: no CURRENT PASS product validation (MERGE_CANDIDATE) of the exact merge tree, or an OPEN mandatory defect ticket on it")
            else: pvs = self.current_product_validation(iv["record"]["tree"], "MERGE_CANDIDATE")
        ev = sorted(e for e, v in self.evidence.items() if v["task"] == t["id"] and v["current"] and v["candidate"] == t["candidate"])
        # draft.6 r2 (integration walk, architecture bug): the authoriser binds EVERY current evidence item of the candidate, including the
        # controller's regression re-verification (C13.2), and I01 re-checks all of them PASS at execution. The authoriser must apply the same
        # rule, or it authorises a merge that the executor will always refuse (a regression failure then surfaced only as a stale authorisation).
        reg_fail = sorted(self.evidence[e]["obligation_id"] for e in ev if self.evidence[e]["outcome"] != "PASS")
        if reg_fail: E.append(f"C13.2/G22: current evidence of the candidate is not PASS (regression after change): {reg_fail}")
        return E, {"t": t, "r": r, "head": head, "iv": iv, "pvs": pvs, "ev": ev}
    def authorise_merge(self, mr_aid):
        """Trusted integration controller (C03/C11): the candidate is frozen (task SUCCEEDED after independent verification), the requested
        commit IS the verified candidate, every expected obligation has current controller-observed PASS evidence for that candidate, the
        target branch revision is the one the candidate was integrated against, and the policy allows MERGE to that branch. The MERGE intent
        binds task, commit, evidence, target revision and policy version; I01 re-evaluates the whole merge_decision just before the call."""
        a = self.art[mr_aid]; E, x = self.merge_decision(mr_aid)
        if E: a["status"] = "REFUSED"; a["refusal"] = E; raise Rejected("semantic", E)
        t, r, head, iv, pvs, ev = x["t"], x["r"], x["head"], x["iv"], x["pvs"], x["ev"]
        bind = {"task": t["id"], "commit": t["candidate"], "evidence": ev, "evidence_digest": S.digest([self.evidence[e] for e in ev]), "target_branch": r["target_branch"],
                "target_revision": head, "policy_version": self.policy_version, "tree": iv["record"]["tree"], "integration": {"artifact_id": iv["id"], "digest": iv["digest"]},
                "product_validation": {"artifact_id": pvs["id"], "digest": pvs["digest"]} if pvs else None, "increment_class": self.increment_class(t["id"])}
        iid = self.create_intent("MERGE", r["target_branch"], bind, subject=("artifact", mr_aid))
        self.db["side_effect_intent"][iid]["merge_binding"] = bind; a["status"] = "AUTHORISED"; a["intent"] = iid; return iid
    def commit_consultation_request(self, t, b):
        """Reviewer 3 (G22): an ASK approval bound to the task and an OPEN consultation record; a blocking question marks the run for T07."""
        aid = self.request_approval("ASK", ("task", t["id"]), requested_by=t["id"])
        cid = self.put_artifact("consultation", {"task": t["id"], "question": b["question"], "options": list(b["options"]), "blocking": bool(b["blocking"]),
                                                  "requirement_ref": b.get("requirement_ref"), "approval": aid, "status": "OPEN"}, status="OPEN")
        if b["blocking"]: t["suspension"] = "consultation"
        return cid
    def answer_consultation(self, cid, choice, session, changes_scope=False):
        """A human answers (authenticated session; grants the ASK approval, so separation of duties applies)."""
        c = self.art[cid]; rec = c["record"]; pid = self.principal_of(session)
        if choice not in rec["options"]: raise Rejected("semantic", [f"answer {choice!r} is not one of the options {rec['options']}"])
        self.grant(rec["approval"], session, roles=("owner", "product"))
        rec.update(status="ANSWERED", answer=choice, answered_by=pid, changes_scope=bool(changes_scope)); c["status"] = "ANSWERED"; return cid
    def commit_requirement_clarify(self, t, b):
        """Reviewer 3 (G22): a clarification must rest on an ANSWERED consultation. On a DRAFT/PROPOSED version it is recorded on the
        requirement (a PROPOSED version's SPEC approval goes stale through its digest); on an APPROVED version the controller records a
        pending change, which is what P06 (change_needed) reads."""
        con = self.art.get(b["consultation_id"]); req = self.db["requirement"].get(b["requirement_ref"]["id"])
        errs = []
        if not con or con["type"] != "consultation" or con["record"]["status"] != "ANSWERED": errs.append("requirement.clarify needs an ANSWERED consultation")
        elif (con["record"].get("requirement_ref") or {}).get("id") != b["requirement_ref"]["id"] or con["record"]["task"] != t["id"]:
            errs.append("requirement.clarify: the consultation was not asked by this task about this requirement")      # round 4, B12b
        elif con["record"].get("used"): errs.append("requirement.clarify: the consultation answer was already applied")
        if not req or req["version"] != b["requirement_ref"]["version"]: errs.append("requirement.clarify names a requirement version that is not current")
        if errs: raise Rejected("semantic", errs)
        con["record"]["used"] = True
        clar = {"consultation": b["consultation_id"], "answer": con["record"]["answer"], "text": b["clarification"], "criterion": b.get("criterion_ref"), "by_task": t["id"]}
        if req["state"] == "APPROVED": req["pending_change"] = clar
        elif req["state"] in ("DRAFT", "PROPOSED"): req.setdefault("clarifications", []).append(clar)
        else: raise Rejected("semantic", [f"requirement is {req['state']}"])
        return self.put_artifact("requirement-clarification", dict(clar, requirement=b["requirement_ref"]), status="RECORDED")
    def _constraint_conflicts(self, extra=None, statuses=("PROPOSED", "ACCEPTED")):
        """FR-RQ-09 / P13 Step 4 at authoring time (round 3, RV24-STR19-a: the conflict check was never called): THEN cycles, PRIORITY edges that
        would sacrifice a MANDATORY constraint, unknown members and atoms in two composites, over the live constraints plus `extra`."""
        cons = [dict(id=a["id"], record=a["record"]) for a in self.arts("constraint") if a["status"] in statuses] + ([extra] if extra else [])
        atoms = [{"id": c["id"], "priority": c["record"].get("priority", "MANDATORY")} for c in cons]
        rels = []
        for c in cons:
            r = c["record"].get("relation")
            if isinstance(r, dict) and r.get("type") in ("AND", "THEN", "PRIORITY"):
                rels.append({"id": c["id"] + "#relation", "type": r["type"], "members": [m.get("id") if isinstance(m, dict) else m for m in r.get("members") or []]})
        return S.constraint_graph_conflicts(atoms, rels)
    def commit_constraint_add(self, t, b):
        """A constraint proposal is stored PROPOSED and does not apply to any task until a human accepts it (round 3, RV24-P13-a). A proposal
        that would make the constraint graph conflicting (cycle, sacrificed MANDATORY, unknown member) is refused before any task starts."""
        rec = dict(b, origin_task=t["id"]); E = self._constraint_conflicts({"id": "<proposed>", "record": rec})
        if E: raise Rejected("semantic", [f"FR-RQ-09/P13: {e}" for e in E])
        return self.put_artifact("constraint", rec, status="PROPOSED")
    def accept_constraint(self, aid, session, applies_to=None):
        """HUMAN (owner or architect): a PROPOSED constraint becomes ACCEPTED and starts to apply; the conflict check is repeated over the
        ACCEPTED graph. Only ACCEPTED constraints are in constraint_graph (round 3, RV24-P13-a: an agent's proposal blocked every merge)."""
        who = self.principal_of(session)
        if not {"owner", "architect"} & self.roles_of(who, ("owner", "architect")) and who != self.owner: raise Rejected("authority", "P13: accepting a constraint needs the owner or an architect")
        a = self.art[aid]
        if a["type"] != "constraint" or a["status"] != "PROPOSED": raise Rejected("semantic", [f"P13: {aid} is not a PROPOSED constraint"])
        E = self._constraint_conflicts({"id": aid, "record": a["record"]}, statuses=("ACCEPTED",))
        if E: raise Rejected("semantic", [f"FR-RQ-09/P13: {e}" for e in E])
        if applies_to is not None:     # round 4 (RV25-P13-d): the accepting human scopes the constraint to tasks or criteria (absent: all tasks)
            a["record"] = dict(a["record"], applies_to=[str(x) for x in applies_to]); a["digest"] = S.digest(a["record"])
        a["status"] = "ACCEPTED"; a["accepted_by"] = who; self.emit("constraint.accepted", "artifact", aid)
        self.operations_review()       # round 8 (RV29-OPS-b): a constraint accepted after deployment reaches the serving release
        return aid
    AUTO_CHECK_KINDS = ("RULE", "TEST")    # round 6 (RV27-P13-c): the check_kind enum is RULE, TEST, LLM_JUDGE, MANUAL; tools run RULE and TEST
    def run_constraint_checks(self, task_id, tree=None):
        """Round 3 (RV24-P13-a): the verification controller produces the evidence the P13 gate reads. Round 4 (RV25-P13-a, architecture bug:
        the evidence was keyed to the candidate and reused after re-integration onto a new head): each result is bound to the EXACT merge
        tree it was checked on, and a new tree is always checked again. Constraints whose check kind a tool can run (RULE and TEST, the
        automated kinds of the check_kind vocabulary) are run here; the outcome and the order in which the work satisfied them are simulated tool and trajectory observations
        (env.constraint_outcomes, env.constraint_trajectory). MANUAL and LLM_JUDGE constraints get their result only from a QA human
        (record_constraint_check); until then they are UNKNOWN and block. Called by verify_integration."""
        tk = self.db["task"][task_id]; out = []
        order = list(getattr(self.env, "constraint_trajectory", None) or [])
        for a in sorted(self._applicable_constraints(task_id), key=lambda a: (order.index(a["id"]) if a["id"] in order else len(order), a["id"])):
            if str(a["record"].get("check_kind", "RULE")).upper() not in self.AUTO_CHECK_KINDS: continue
            if any(e["task"] == task_id and e["obligation_id"] == a["id"] and e["current"] and e.get("tree") == tree for e in self.evidence.values()): continue
            eid = self.record_evidence(task_id, a["id"], (getattr(self.env, "constraint_outcomes", None) or {}).get(a["id"], "PASS"), criteria=list(tk.get("criteria") or []))
            self.evidence[eid]["tree"] = tree; out.append(eid)
        return out
    def record_constraint_check(self, cid, mr_aid, outcome, session):
        """HUMAN (QA): the result of a MANUAL or LLM_JUDGE constraint for the CURRENT integration tree of a merge request (round 4, RV25-P13-c)."""
        who = self.principal_of(session)
        if not {"qa"} & self.roles_of(who, ("qa",)): raise Rejected("authority", "P13: a manual constraint result needs the QA role")
        if outcome not in ("PASS", "FAIL"): raise Rejected("semantic", ["P13: outcome must be PASS or FAIL"])
        iv = self.current_integration(mr_aid)
        if iv is None: raise Rejected("semantic", ["P13: no current integration verification of this merge request"])
        t = self.art[mr_aid]["record"]["task"]
        if cid not in {a["id"] for a in self._applicable_constraints(t)}: raise Rejected("semantic", [f"P13: {cid} does not apply to this task"])
        if str(self.art[cid]["record"].get("check_kind", "RULE")).upper() in self.AUTO_CHECK_KINDS:      # round 5 (RV26-P13-c): a tool result is never overridden by hand
            raise Rejected("semantic", [f"P13: {cid} is checked by its automated checker; a manual result cannot replace it (use a waiver)"])
        eid = self.record_evidence(t, cid, outcome, criteria=list(self.db["task"][t].get("criteria") or []))
        self.evidence[eid]["tree"] = iv["record"]["tree"]; self.evidence[eid]["by"] = who; return eid
    def _scope_current(self, applies_to):
        """Round 5 (RV26-P13-b): a scope is current only while every id it names is a live task, an APPROVED requirement or a criterion of one."""
        live = {t for t, x in self.db["task"].items() if x["state"] not in ("INVALIDATED", "CANCELLED", "FAILED_TERMINAL")} | {r for r in self.db["requirement"] if self.db["requirement"][r]["state"] == "APPROVED"} \
               | {c for r in self.db["requirement"].values() if r["state"] == "APPROVED" for c in r["criteria"]}
        return all(x in live for x in applies_to)
    def _applicable_constraints(self, task_id):
        """ACCEPTED constraints that apply to the task: unscoped ones, ones naming the task or one of its criteria, and (round 5, fail-safe)
        every constraint whose scope names a superseded requirement or criterion, until it is re-scoped and accepted again."""
        tk = self.db["task"][task_id]; crit = set(tk.get("criteria") or [])
        return [a for a in self.arts("constraint") if a["status"] == "ACCEPTED"
                and (not a["record"].get("applies_to") or task_id in a["record"]["applies_to"] or crit & set(a["record"]["applies_to"])
                     or not self._scope_current(a["record"]["applies_to"]))]
    def constraint_graph(self, task_id, tree=None):
        """Review round 23 (P13 wired, root cause 3): the constraint graph (AND, THEN, PRIORITY over constraint atoms) evaluated over the
        controller's CURRENT signed evidence for the task's candidate (an atom's result is the evidence of the obligation named by the
        constraint id; first_seq is the controller time of its first PASS). Constraints apply when applies_to is absent or names the task
        or one of its criteria. No evidence is UNKNOWN, never PASS. None when no constraint applies."""
        tk = self.db["task"][task_id]
        cons = self._applicable_constraints(task_id)        # round 3: ACCEPTED constraints only (a proposal never applies)
        if not cons: return None
        ids = {a["id"] for a in cons}
        atoms = [{"id": a["id"], "priority": a["record"].get("priority", "MANDATORY")} for a in cons]
        rels = []
        for a in cons:
            r = a["record"].get("relation")
            if isinstance(r, dict) and r.get("type") in ("AND", "THEN", "PRIORITY"):
                ms = [m.get("id") if isinstance(m, dict) else m for m in r.get("members") or []]
                rels.append({"id": a["id"] + "#relation", "type": r["type"], "members": ms if all(m in ids for m in ms) else ms + ["<unknown member>"]})
        res = {}
        for a in cons:
            ev = [e for e in self.evidence.values() if e["task"] == task_id and e["obligation_id"] == a["id"] and e["current"] and e["signed"] and e["candidate"] == tk.get("candidate")
                  and (tree is None or e.get("tree") == tree)]      # round 4: with a tree, only results checked on that exact tree count
            if ev:
                ok_ = all(e["outcome"] == "PASS" for e in ev)
                res[a["id"]] = {"verdict": "PASS" if ok_ else "FAIL", "first_seq": min(int(e.get("seq", e["t"])) for e in ev) if ok_ else None}
        return S.evaluate_constraint_graph(atoms, rels, res)

    # ---- draft.3 controller operations (reviewer findings)
    def calibrate_judge(self, family, judge, confusion, thresholds, calibration_set, valid_for=90):
        """C13.9: the controller records a calibration report; metrics and status are derived (SR-02), never taken from the judge."""
        family = self._family(family)        # review round 18 (RV18-J04-b): the rubric family is a canonical identity component
        # review round 21 (RV21-J04-a/b), structural: once the KEY of the evidence (family, judge identity) is known, every attempt is
        # recorded. A run whose data fails a precondition is recorded as INVALID_RUN (it suspends the judge: the latest record of the key
        # decides) and the call is then refused; only a call that cannot name a judge configuration is refused without a record.
        if family is None or not isinstance(judge, dict) or not isinstance(calibration_set, dict) or not isinstance(confusion, dict):
            raise Rejected("semantic", ["SR-02: a calibration names a rubric family, a judge configuration, a calibration set and confusion counts"])
        PRE = []        # (layer, reason): precondition failures found before the derivation
        if type(valid_for) is not int or not (0 < valid_for <= 90): PRE.append(("semantic", "SR-02: calibration validity must be 1..90 days (policy); review round 9"))
        lab = list(calibration_set.get("labelled_by", []) or [])
        bad = [x for x in lab if (self.principals.get(x) or {}).get("type") != "human"]
        if bad: PRE.append(("authority", f"SR-02: reference labels must come from registered human principals, not {bad} (audit H02)"))
        # review round 11 (RV11-J04-b): a revoked qualification is restored only by recalibration on a NEW calibration set; re-recording the
        # set (and counts) of a revoked report for the same judge configuration is refused
        revoked = [self.art[a["record"].get("revoked_report")] for a in self.arts("judge-calibration-report") if a["status"] == "REVOKED" and a["record"].get("revoked_report") in self.art]
        if any(self._family(r_["record"]["rubric_family"]) == family and self._judge_identity(r_["record"]["judge"]) == self._judge_identity(judge)
               and S.digest(r_["record"].get("calibration_set")) == S.digest(calibration_set) for r_ in revoked):
            PRE.append(("semantic", "SR-02: this calibration set belongs to a revoked qualification; recalibrate on a new, independent set (review round 11)"))
        # review round 12 (RV12-J04-a/b) and round 13 (RV13-J04-a): EVERY calibration is made on labelled items that humans registered in the
        # controller's item store (register_calibration_items); the report records their content digests, the labellers and the positive and
        # negative counts are derived from the sets, and the confusion counts must match the registered labels. No item (by content digest)
        # may be reused by a later calibration of the same judge configuration, and once that configuration has a FAILED or REVOKED
        # qualification, only item sets registered AFTER the latest failure or revocation count. A set label, re-recorded counts, the old set
        # or re-registered copies of earlier items never restore authority.
        ident = self._judge_identity(judge); order = list(self.art)
        mine = [a for a in self.arts("judge-calibration-report") if self._family(a["record"]["rubric_family"]) == family and self._judge_identity(a["record"]["judge"]) == ident]
        fails = [a for a in mine if a["status"] != "CALIBRATED"]
        last = max((order.index(a["id"]) for a in fails), default=-1)
        sets = list(calibration_set.get("item_sets") or []); item_digests = []; E = []; STALE = []
        if not sets: E.append("a calibration needs registered calibration item sets (register_calibration_items)")
        for sid in sets:
            st = self.art.get(sid) if isinstance(sid, str) else None
            if not st or st["type"] != "calibration-item-set": E.append(f"{sid} is not a registered calibration item set"); continue
            if order.index(sid) < last: STALE.append(f"{sid} was registered before the latest failed or revoked qualification")
            item_digests += [i["content_digest"] for i in st["record"]["items"]]
        good = [sid for sid in sets if isinstance(sid, str) and sid in self.art and self.art[sid]["type"] == "calibration-item-set"]
        used = {d_ for a in mine for d_ in a["record"].get("item_digests", [])}
        pos = sum(1 for sid in good for i in self.art[sid]["record"]["items"] if i["label"] == "POSITIVE")
        if used & set(item_digests) or len(set(item_digests)) != len(item_digests): STALE.append("calibration items reused from an earlier calibration of this judge configuration")
        # review round 19 (RV19-J04-a): abstentions are part of the run. Decided positives and negatives may not exceed the registered
        # labels, and decided + abstained must equal the number of registered items; derive_calibration then applies the abstention bound
        ab_ = confusion.get("abstain", 0) if type(confusion.get("abstain", 0)) is int else -1
        dp, dn = confusion.get("tp", 0) + confusion.get("fn", 0), confusion.get("fp", 0) + confusion.get("tn", 0)
        if ab_ < 0 or dp > pos or dn > len(item_digests) - pos or dp + dn + ab_ != len(item_digests) or (ab_ == 0 and (dp, dn) != (pos, len(item_digests) - pos)):
            E.append("confusion counts do not match the registered item labels")
        # review round 14 (RV14-J04-a): a risk-class breakdown must be backed by registered items tagged with that class; the breakdown's
        # positives and negatives must equal the tagged items' labels, and its decided + abstain count must equal the number of tagged items
        tagged = [i for sid in good for i in self.art[sid]["record"]["items"]]
        for src in (calibration_set.get("coverage_by_risk_class") or {}, ):
            for cls_, ent in (src.items() if isinstance(src, dict) else []):
                its = [i for i in tagged if str(i.get("risk_class") or "").upper() == str(cls_).upper()]
                p_, n_ = sum(1 for i in its if i["label"] == "POSITIVE"), sum(1 for i in its if i["label"] != "POSITIVE")
                conf = (ent or {}).get("confusion") if isinstance(ent, dict) else None
                if not its: E.append(f"risk-class breakdown {cls_} has no registered items tagged with that class"); continue
                if isinstance(conf, dict) and (conf.get("tp", 0) + conf.get("fn", 0), conf.get("fp", 0) + conf.get("tn", 0)) != (p_, n_):
                    E.append(f"risk-class breakdown {cls_} counts do not match its tagged items ({p_} positive, {n_} negative)")
                dec = (ent or {}).get("decided") if isinstance(ent, dict) else None
                if type(dec) is int and dec + int((ent or {}).get("abstain", 0) or 0) != len(its): E.append(f"risk-class breakdown {cls_} decided + abstain != {len(its)} tagged items")
        if E: PRE.append(("semantic", "SR-02 (review rounds 12 and 13): " + "; ".join(E)))
        if PRE:
            self._record_refused_attempt("judge-calibration-report", {"rubric_family": family, "judge": judge, "status": "INVALID_RUN", "invalid_reasons": [r_ for _, r_ in PRE],
                                                          "item_digests": item_digests, "recorded_at": self.clock,
                                                          "submitted": {"confusion": confusion, "thresholds": thresholds, "calibration_set": calibration_set, "valid_for": valid_for}},
                                         status="INVALID_RUN")
            raise Rejected(PRE[0][0], [r_ for _, r_ in PRE])
        calibration_set = dict(calibration_set, item_sets=good, labelled_by=sorted({self.art[sid]["record"]["labelled_by"] for sid in good}), positives=pos, negatives=len(item_digests) - pos)
        rep = {"rubric_family": family, "judge": judge, "confusion": confusion, "thresholds": thresholds, "calibration_set": calibration_set,
               "valid_until": self.clock + valid_for, "item_digests": item_digests}
        d = S.derive_calibration(rep, now=self.clock); rep.update(metrics=d["metrics"], status=d["status"], required_sizes=d["required_sizes"])
        # review round 18 (RV18-J04-a): reused or stale items never RESTORE or GRANT a qualification, but a result on them that does not
        # pass is still evidence against the judge: it is recorded (and suspends it, judge_qualification reads the latest report) instead of
        # being refused and leaving the older PASS current
        if STALE:
            if d["status"] == "CALIBRATED": raise Rejected("semantic", ["SR-02 (review rounds 12, 13 and 18): " + "; ".join(STALE)])
            rep["stale_items"] = list(STALE)
        return self.put_artifact("judge-calibration-report", rep, status=d["status"])
    @staticmethod
    def _family(f):
        """Review round 18 (RV18-J04-b): NFKC, case-folded, surrounding space removed; inner characters are kept."""
        return unicodedata.normalize("NFKC", str(f)).strip().casefold() if f is not None else None
    JUDGE_RISK_CLASSES_NEEDING_BREAKDOWN = ("HIGH", "CRITICAL")
    @staticmethod
    def _judge_identity(j):
        """Review round 11 (RV11-J04-c): the configuration that is qualified is (provider, model name, model version, prompt digest), in
        canonical form; extra descriptive keys do not create a separate identity that a failed requalification could be filed under."""
        m = (j or {}).get("model") if isinstance((j or {}).get("model"), dict) else {}
        # review round 17 (RV17-J04-a): provider and model name keep every character except case and surrounding space (canon.name dropped
        # punctuation, so 'Qwen2-57B' and 'Qwen2.5-7B' collided)
        nm = lambda x: unicodedata.normalize("NFKC", str(x)).strip().lower() if x else None
        return S.digest({"provider": nm(m.get("provider")), "name": nm(m.get("name")),
                         "version": canon.model_version(m.get("version")), "prompt_digest": canon.digest_id((j or {}).get("prompt_digest"))})   # round 16: canonical forms
    def judge_qualification(self, family, job=None):
        """Draft.5 (final audit J04): the CURRENT qualification decides, not any passing report. The qualification of a judge is the most
        recent calibration report (or revocation) for the same rubric family and the same judge configuration (model, version, prompt
        digest, as one digest). A newer failing calibration suspends the judge at once, even while an older pass is unexpired; a REVOKED
        report blocks; older passes are kept for audit, never as a fallback. A job of risk class HIGH or CRITICAL also needs that class in
        the report's risk-class breakdown. Returns (ok, reason)."""
        family = self._family(family)
        cur = next((v for k, v in self.judges.items() if self._family(k) == family), None)
        if self.deployed_phase < self.caps["calibrated_judge"]["available_from_phase"]: return False, "calibrated judges not available in this phase"
        if cur is None: return False, "no judge configured"
        key = self._judge_identity(cur)
        a = CUR.judge_report(self, family, key)          # structural (9 Dec): one resolver; the latest report of this key decides
        if a is None: return False, "no calibration for this judge configuration"
        r = a["record"]
        if a["status"] != "CALIBRATED": return False, f"current qualification is {a['status']}"
        if r["valid_until"] <= self.clock: return False, "current qualification expired"
        t = self.db["task"].get(job) if isinstance(job, str) else job
        risk = str((t or {}).get("risk_class") or self.db["project"].get(self.pid, {}).get("risk_class") or "").upper()
        if risk in self.JUDGE_RISK_CLASSES_NEEDING_BREAKDOWN:
            br = r.get("coverage_by_risk_class") or r["calibration_set"].get("coverage_by_risk_class") or {}
            ent = next((v for k, v in br.items() if str(k).upper() == risk), None)
            if ent is None: return False, f"calibration has no {risk} risk-class breakdown"
            # review round 11 (RV11-J04-a): the class subset must itself meet the policy thresholds with enough items, derived from its own
            # confusion counts exactly as the whole report is (SR-02); a key with a decided count and no counts proves nothing
            conf = (ent or {}).get("confusion") if isinstance(ent, dict) else None
            if not (isinstance(conf, dict) and all(type(conf.get(x)) is int and conf[x] >= 0 for x in ("tp", "fn", "fp", "tn"))):
                return False, f"{risk} risk-class breakdown has no confusion counts"
            sub = dict(r, confusion=dict(conf, abstain=int(ent.get("abstain", 0)) if type(ent.get("abstain", 0)) is int else 0))
            dsub = S.derive_calibration(sub, now=self.clock)
            if dsub["status"] != "CALIBRATED": return False, f"{risk} risk-class subset is {dsub['status']} (needs negatives>={dsub['required_sizes']['negatives']}, positives>={dsub['required_sizes']['positives']})"
        return True, ""
    def judge_calibrated(self, family, job=None):
        return self.judge_qualification(family, job)[0]
    def register_calibration_items(self, items, session):
        """A human labeller registers labelled calibration items (id, content digest, label POSITIVE or NEGATIVE) in the controller's item store.
        Requalification after a failure or revocation draws only on item sets registered after it (review round 12, RV12-J04-a/b)."""
        pid = self.principal_of(session)
        if (self.principals.get(pid) or {}).get("type") != "human": raise Rejected("authority", "calibration items are labelled by registered humans")
        RC = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
        its = [dict({"id": str(i["id"]), "content_digest": str(i["content_digest"]), "label": "POSITIVE" if i["label"] == "POSITIVE" else "NEGATIVE"},
                    **({"risk_class": str(i["risk_class"]).upper()} if str(i.get("risk_class") or "").upper() in RC else {})) for i in items]
        if any(i.get("risk_class") is not None and str(i["risk_class"]).upper() not in RC for i in items): raise Rejected("semantic", "unknown risk class on a calibration item")
        if not its: raise Rejected("semantic", "no items")
        return self.put_artifact("calibration-item-set", {"items": its, "labelled_by": pid}, status="REGISTERED")
    def revoke_judge_calibration(self, aid, reason):
        """Revocation of a calibration (for example after a detected regression): recorded as the judge's newest qualification record."""
        a = self.art[aid]
        if a["type"] != "judge-calibration-report": raise Rejected("semantic", "not a calibration report")
        rec = dict(a["record"], revoked_report=aid, reason=str(reason))
        return self.put_artifact("judge-calibration-report", rec, status="REVOKED")
    def human_review_decide(self, score_aid, verdict, session, roles=("qa",)):
        """HUMAN_REVIEW fallback (G21): the item counts as not PASS until a human with the QA role decides (authenticated session)."""
        reviewer = self.principal_of(session); a = self.art[score_aid]
        if a["status"] != "AWAITING_HUMAN": raise Rejected("state", "score is not awaiting a human decision")
        if not {"qa", "reviewer", "owner"} & self.roles_of(reviewer, roles): raise Rejected("authority", "human review needs a registered human principal with the QA role (K4 project role reviewer) or owner")
        job = self.db["task"][a["job"]]; subj = (job.get("basis") or {}).get("subject_ref")
        involved = {job.get("created_by"), job["id"]}
        if isinstance(subj, tuple) and subj[0] in self.db and subj[1] in self.db[subj[0]]:
            e = self.db[subj[0]][subj[1]]; involved |= {e.get("author"), e.get("requested_by"), e.get("created_by")}
            involved |= {self.db["task"][x].get("assigned_to") for x in [e.get("author")] if x in self.db["task"]}
        if reviewer in involved: raise Rejected("authority", "separation of duties: the reviewer authored or requested the subject")
        a["record"] = dict(a["record"], verdict=verdict, decided_by=reviewer); a["status"] = "HUMAN_DECIDED"
        if a["type"] == "claim-check": self._apply_claim_check(a, verdict); return
        self._apply_review_result(job, verdict)
    def _decision_family(self, job):
        """Structural (9 Dec, RV20-J04-a): the rubric family - and so the judge qualification and threshold - is fixed by WHAT the score
        decides (the job's assurance type and subject), never by the rubric the judge's score cites. A REQUIREMENT_REVIEW of a derived
        requirement decides Q06 and is judged under 'derivation_scope', whichever job carries it."""
        subj = ((job or {}).get("basis") or {}).get("subject_ref")
        if (job or {}).get("assurance_type") == "REQUIREMENT_REVIEW" and isinstance(subj, tuple) and subj[0] == "requirement" and subj[1] in self.db["requirement"] \
                and self.db["requirement"][subj[1]].get("derived_from"):
            return "derivation_scope"
        return (getattr(self, "rubric_family_for_job", {}) or {}).get((job or {}).get("id"))
    def _apply_review_result(self, job, verdict):
        subj = (job.get("basis") or {}).get("subject_ref")
        if job.get("assurance_type") == "REQUIREMENT_REVIEW" and isinstance(subj, tuple) and subj[0] == "requirement":
            r = self.db["requirement"][subj[1]]; df = r.get("derived_from") or {}
            if verdict == "PASS": df["scope_review"] = "PASS"; self.fire("requirement", r["id"], "Q06")
            else: df["scope_review"] = "FAIL"; df["adds_behaviour"] = True; r["needs_spec_approval"] = True
    def scope_rubric(self):
        if not getattr(self, "_scope_rubric", None):
            self._scope_rubric = self.put_artifact("verification-rubric", {"items": [{"id": "NO_ADDED_BEHAVIOUR", "mandatory": True, "weight": 1, "bands": [{"min": 4, "meaning": "PASS"}],
                                                                                   "evidence_required": ["TRACE_ANALYSIS"]}], "pass_threshold": 0.5})
            self.rubric_family[self._scope_rubric] = "derivation_scope"
        return self._scope_rubric
    def freeze_architecture_basis(self, constraints, weights=None, quality_targets=None):
        """C10.12 step 1 (draft.5, final audit J02): freeze, as ONE versioned record, the feasibility constraints (each MANDATORY or not), the
        approved criteria, the quality targets and the comparison weights. Every comparison binds this record's digest."""
        # review round 15 (RV15-J02-a): constraint ids are non-empty TEXT in one canonical form (no surrounding whitespace); other types are refused
        def _ok_id(x):
            try: return canon.code_id(x) == x
            except canon.BoundaryError: return False
        if not constraints or any(not isinstance(c, dict) or not _ok_id(c.get("id")) for c in constraints):
            raise Rejected("semantic", ["SR-25: feasibility constraint ids must be ASCII codes (review rounds 15 and 16)"])
        if len({c["id"] for c in constraints}) != len(constraints): raise Rejected("semantic", ["SR-25: duplicate constraint ids"])
        for c in constraints:
            t_ = c.get("target")
            if t_ is not None and not (isinstance(t_, dict) and t_.get("op") in ("<", "<=", ">", ">=") and type(t_.get("value")) in (int, float) and math.isfinite(t_["value"]) and isinstance(t_.get("metric"), str)):
                raise Rejected("semantic", [f"SR-25: constraint {c['id']} target must be {{metric, op, finite value[, option]}} (review rounds 17 and 19)"])
        w = weights or {d_: 1 for d_ in S.ARCH_DIMENSIONS}
        if set(w) != set(S.ARCH_DIMENSIONS) or not all(S._finite(x) and x >= 0 for x in w.values()): raise Rejected("semantic", ["SR-25: weights must cover the eight dimensions with finite non-negative numbers"])
        rec = {"constraints": [dict(c, mandatory=c.get("mandatory", True) is not False, established_by=sorted(str(x) for x in c.get("established_by") or [])) for c in constraints],
               "criteria": sorted(self.approved_criteria()),
               "quality_targets": quality_targets or {}, "weights": w}
        return self.put_artifact("architecture-basis", rec, status="FROZEN")
    def record_feasibility_check(self, constraint_id, outcome, method, compilation):
        """Controller-observed result of a feasibility check run by a verification tool (for example an encryption-at-rest probe or a load
        test) for ONE named constraint ON ONE design compilation (review rounds 11 and 12, RV11-J02-a/b, RV12-J02-a/b). The outcome is what
        the tool reports; anything but PASS is FAIL. The check is bound to the digest of the compilation it ran on."""
        comp = self.art.get(compilation) if isinstance(compilation, str) else None
        if not comp or comp["type"] != "design-compilation": raise Rejected("semantic", ["J02: a feasibility check names the design compilation it ran on"])
        try: canon.code_id(constraint_id, "constraint id")
        except canon.BoundaryError as e: raise Rejected("semantic", [f"J02: a feasibility check names a constraint by its ASCII code id (review rounds 15 and 16): {e}"])
        # review round 16 (RV16-J02-b): a check is filed only under a constraint of the current frozen basis; a misspelt id is refused, not filed apart
        bas = CUR.basis(self)
        if not bas or constraint_id not in {c["id"] for c in bas["record"]["constraints"]}:
            raise Rejected("semantic", [f"J02: constraint {constraint_id!r} is not in the current frozen architecture basis (review round 16)"])
        return self.put_artifact("feasibility-check", {"constraint_id": constraint_id, "method": str(method), "compilation": compilation, "compilation_digest": comp["digest"],
                                                       "design_fingerprint": self._design_fingerprint(comp["record"]),
                                                       # review round 20 (RV20-J02-a): bound to the constraint's DEFINITION, not only its id
                                                       "constraint_digest": S.digest(next(c for c in bas["record"]["constraints"] if c["id"] == constraint_id)),
                                                       "outcome": "PASS" if outcome == "PASS" else "FAIL"}, status="PASS" if outcome == "PASS" else "FAIL")
    DESIGN_VOLATILE = ("id", "created_at", "updated_at", "submitted_by", "created_by", "author", "session", "name", "title", "description")
    @classmethod
    def _design_fingerprint(cls, rec):
        """Review round 13 (RV13-J02-a): the design content of a compilation without its volatile metadata, so that the same design
        re-submitted with a new timestamp or name is the same design for feasibility purposes."""
        return S.digest({k: v for k, v in (rec or {}).items() if k not in cls.DESIGN_VOLATILE}) if isinstance(rec, dict) else None
    @staticmethod
    def _spike_meets(rec, target):
        import operator as _op
        ops = {"<": _op.lt, "<=": _op.le, ">": _op.gt, ">=": _op.ge}
        if not isinstance(target, dict) or target.get("op") not in ops or type(target.get("value")) not in (int, float) or not isinstance(target.get("metric"), str): return "UNKNOWN"
        if not math.isfinite(target["value"]): return "UNKNOWN"          # review round 19 (RV19-J07-a): a non-finite threshold is never met
        vals = [m_.get("value") for m_ in list(rec.get("metrics") or []) + list((rec.get("replay") or {}).get("metrics") or [])
                if isinstance(m_, dict) and m_.get("name") == target["metric"] and (target.get("option") is None or m_.get("option") == target["option"])]
        if not vals or any(type(v) not in (int, float) or not math.isfinite(v) for v in vals): return "UNKNOWN"
        return "PASS" if all(ops[target["op"]](v, target["value"]) for v in vals) else "FAIL"
    def _feasibility_verdict(self, f, c=None, comp_digest=None, comp_record=None):
        """Derived from evidence the controller holds, never from the agent's verdict (an agent FAIL is kept: it can only restrict).
        Review round 11 (RV11-J02-a/b): every cited item must be evidence FOR THIS CONSTRAINT: a feasibility-check artifact naming the
        constraint, a REPLAYED_CONSISTENT spike for a research subtask the frozen basis lists in the constraint's established_by, or a CURRENT
        controller evidence record whose obligation is the constraint. An ADR or any other ACCEPTED artifact is a decision, not evidence.
        PASS: at least one cited item and all of them PASS for this constraint. FAIL: the agent says FAIL, or a bound item failed.
        Otherwise UNKNOWN (an unrelated or unheld item never counts)."""
        ev = list((f or {}).get("evidence") or [])
        if str((f or {}).get("verdict", "")).strip().upper() == "FAIL": return "FAIL"
        cid = (c or {}).get("id", (f or {}).get("constraint_id")); by = set((c or {}).get("established_by") or [])
        try: canon.code_id(cid)                                # review rounds 15 and 16: one identifier form; anything else never passes
        except canon.BoundaryError: return "UNKNOWN"
        # review round 12 (RV12-J02-a/b): feasibility checks are bound to (constraint, compilation digest); the LATEST check of that pair decides,
        # so a newer FAIL supersedes an earlier PASS (also after selection), and a check run on another design never counts
        # review round 13 (RV13-J02-a/b): (1) a check also binds every compilation with the same design fingerprint (the same design re-submitted
        # under a new timestamp or name); (2) once ANY design-specific check exists for this constraint, design-agnostic evidence (a spike) is no
        # longer enough: this design needs its own PASS check; (3) the evidence-store route is removed: evidence records are not bound to a design
        fp = self._design_fingerprint(comp_record) if comp_record is not None else None
        # structural (9 Dec): the key of a feasibility check is (constraint id, constraint definition digest, compilation or design
        # fingerprint) and the latest check of that key decides (current.feasibility); a redefined constraint has no current check (RV20-J02-a)
        cur = CUR.feasibility(self, cid, c, comp_digest, fp)
        same = lambda a: CUR.feasibility_matches(self, a, cid, c, comp_digest, fp)
        checks = CUR.any_feasibility(self, cid); pair = [cur] if cur else []
        if cur is not None and cur["status"] != "PASS": return "FAIL"
        st = []
        for r in ev:
            if r in self.evidence:
                st.append("UNKNOWN")
            elif r in self.art:
                a = self.art[r]
                if CUR.cited_feasibility_is_current(self, a, cur) and same(a):      # round 21: only the latest check of the key counts
                    st.append("PASS" if a["status"] == "PASS" else "FAIL")
                elif a["type"] == "spike-report" and a["record"].get("subtask_id") in by:
                    if checks and not (pair and pair[-1]["status"] == "PASS"): st.append("UNKNOWN"); continue
                    # review round 17 (RV17-J02-a): a replayed spike shows the NUMBER is reproducible, not that it meets the constraint. It
                    # counts only for a constraint with a machine-checkable target {metric, op, value[, option]} that every claimed and replayed
                    # value of that metric meets; a miss is FAIL, no target or no such metric is UNKNOWN
                    if a["status"] == "REPLAY_FAILED": st.append("FAIL"); continue
                    if a["status"] != "REPLAYED_CONSISTENT": st.append("UNKNOWN"); continue
                    st.append(self._spike_meets(a["record"], (c or {}).get("target")))
                else: st.append("UNKNOWN")
            else: st.append("UNKNOWN")
        if "FAIL" in st: return "FAIL"
        return "PASS" if st and all(x == "PASS" for x in st) else "UNKNOWN"
    def compare_architectures(self, alternatives, basis, weights=None):
        """C10.12 / SR-25 as a controller operation. Draft.5 (final audit J02) follows the agreed algorithm:
        1 freeze: `basis` is a FROZEN architecture-basis record (constraints, criteria, quality targets, weights) for the CURRENT approved criteria;
        2 evaluate: per alternative the full SR-01 coverage (interfaces, test obligations, relational checks) and a derived verdict for every
          MANDATORY feasibility constraint, from controller-held evidence;
        3 filter: an alternative with incomplete coverage or any mandatory constraint not PASS is INELIGIBLE, whatever its score;
        4 compare: only eligible alternatives are scored (no eligible one gives outcome NO_ELIGIBLE_ALTERNATIVE, nothing selected);
        5 approve: estimated dimensions send the comparison to an architect's REVIEW approval, which binds this record (and so the basis,
          compilation and evidence digests in it). P07 (architecture_selected) re-checks that the basis and compilation are still current."""
        self._kind = "architecture_comparison"; crit = self.approved_criteria(); sat = {}; elig = {}; alts = []; errs = []; estimated = False
        # review round 21 (RV21-J02-b): the basis named must be the CURRENT frozen basis (current.basis), not any frozen one
        b = CUR.current_basis_is(self, basis) if isinstance(basis, str) else None
        if not b: raise Rejected("semantic", ["SR-25: the current FROZEN architecture basis is required (J02, review round 21)"])
        if b["record"]["criteria"] != sorted(crit): raise Rejected("semantic", ["SR-25: the architecture basis was frozen for other approved criteria; freeze it again (J02)"])
        if weights is not None and weights != b["record"]["weights"]: raise Rejected("semantic", ["SR-25: weights come from the frozen basis, not the caller (J02)"])
        mand = [c["id"] for c in b["record"]["constraints"] if c["mandatory"]]
        for a in alternatives:
            rec = self.art[a["compilation"]]["record"] if isinstance(a["compilation"], str) else a["compilation"]
            cdig = self.art[a["compilation"]]["digest"] if isinstance(a["compilation"], str) else S.digest(a["compilation"])
            cov = S.derive_coverage(rec, crit)
            sat[a["name"]] = round(1 - len(cov["criteria_without_interface"]) / max(len(crit), 1), 6)
            feas = []
            for c in b["record"]["constraints"]:
                f = next((x for x in a.get("feasibility") or [] if x.get("constraint_id") == c["id"]), None)
                feas.append({"constraint_id": c["id"], "mandatory": c["mandatory"], "evidence": list((f or {}).get("evidence") or []),
                             "verdict": self._feasibility_verdict(f, c, cdig, rec) if f else "MISSING", "declared_verdict": (f or {}).get("verdict")})
            reasons = ([f"coverage {cov['verdict']}: " + ", ".join(k for k, v in cov.items() if v and k != "verdict")] if cov["verdict"] != "COMPLETE" else []) \
                      + [f"mandatory constraint {x['constraint_id']} is {x['verdict']}" for x in feas if x["mandatory"] and x["verdict"] != "PASS"]
            elig[a["name"]] = not reasons
            dims = []
            for d in a["dimensions"]:
                d = dict(d)
                if d["dimension"] == "REQUIREMENT_SATISFACTION": d["value"] = sat[a["name"]]; d["method"] = "COMPUTED"; d["evidence"] = ["SR-01"]
                else:
                    held = [r for r in d.get("evidence", []) if r in self.art or r in self.evidence]
                    if len(held) != len(d.get("evidence", [])) or not held: errs.append(f"SR-25: {a['name']} {d['dimension']} cites evidence the controller does not hold: {d.get('evidence')}")
                    if d.get("method") == "MEASURED":
                        if not any(self.art.get(r, {}).get("status") == "REPLAYED_CONSISTENT" for r in held): errs.append(f"SR-25: {a['name']} {d['dimension']} MEASURED without a replayed spike")
                    else: d["method"] = "ESTIMATED"; estimated = True
                dims.append(d)
            alts.append({"name": a["name"], "compilation": {"digest": S.digest(rec)}, "coverage": cov["verdict"], "feasibility": feas,
                         "eligible": elig[a["name"]], "ineligible_reasons": reasons, "dimensions": dims})
        cmpr = {"basis": {"artifact_id": basis, "digest": b["digest"]}, "alternatives": alts, "weights": b["record"]["weights"]}
        sel, e2 = S.derive_architecture_selection(cmpr, sat, elig)
        if sel is None: e2 = [x for x in e2 if "no alternative" not in x]
        errs += e2
        self.rule("SR-25", errs)
        outcome = "NO_ELIGIBLE_ALTERNATIVE" if sel is None else ("HUMAN_TIEBREAK" if sel == "HUMAN_TIEBREAK" else "SELECTED")
        aid = self.put_artifact("architecture-comparison", dict(cmpr, selected=sel, satisfaction=sat, outcome=outcome),
                                status="NO_ELIGIBLE_ALTERNATIVE" if sel is None else "AWAITING_REVIEW")
        # review round 17 (RV17-J02-c): the frozen basis and the alternatives are caller data, so EVERY selection goes to an architect's REVIEW
        # approval bound to this record (basis, compilations, evidence); a DERIVED-only path no longer exists
        if sel is not None: self.art[aid]["review"] = self.request_approval("REVIEW", ("artifact", aid), requested_by="asmh-design-compiler")
        return aid
    # ------------------------------------------------------------------------------------------------ C09.1 depth selector (reviewer 3, AT3-06)
    def derive_depth(self):
        """C09.1, first matching rule wins, from controller-held records only (never an agent field):
        3: an APPROVED requirement is paper-based (a source locator of kind EQUATION or ALGORITHM);
        2: new product (the discovery report has no brownfield baseline), technical feasibility RISKY or UNKNOWN, or research_needed is non-empty;
        1: an APPROVED requirement depends on an approved-stack gap (not modelled in the reference kernel; reported as rule 'none');
        0: otherwise. Returns (level, rule)."""
        reqs = [r for r in self.db["requirement"].values() if r["state"] == "APPROVED"]
        if any(sr.get("kind") in ("EQUATION", "ALGORITHM") for r in reqs for sr in r.get("source_refs") or []): return 3, "paper_based_requirement"
        pj = self.db["project"].get(self.pid) or {}
        granted = [a["subject"][1] for a in self.db["approval"].values() if a["kind"] == "DISCOVERY" and a["state"] == "GRANTED" and a["subject"][1] in self.art
                   and a["binds"] == self.art[a["subject"][1]]["digest"]]       # the report the owner's DISCOVERY approval binds (round 5, N2)
        disc = [self.art[granted[-1]]] if granted else [a for a in self.arts("discovery-report") if a["record"].get("project_id") in (None, self.pid)]
        if disc:
            d = disc[-1]["record"]; f = d.get("feasibility") or {}
            bb = d.get("brownfield_baseline") or {}; idx = self.art.get((bb.get("index_ref") or {}).get("artifact_id"))
            verified = bool(idx and idx["type"] == "repository-index" and idx["record"]["commit"] == bb.get("repo_commit") in self.code)   # round 4, B06
            if not verified: return 2, "new_product"
            if f.get("technical") in ("RISKY", "UNKNOWN") or f.get("research_needed"): return 2, "feasibility"
        return 0, "otherwise"
    def depth(self):
        """The effective level: the derived level, raised by a human, or lowered only with a GRANTED REVIEW approval bound to the project."""
        lvl, rule = self.derive_depth(); ov = getattr(self, "depth_override", None)
        if not ov: return lvl, rule
        if ov["level"] > lvl: return ov["level"], f"raised by {ov['by']}"
        if ov.get("approval") and approval_ok_(self, "REVIEW", ("project", self.pid)) and self.db["approval"][ov["approval"]]["state"] == "GRANTED": return ov["level"], f"lowered by {ov['by']} with {ov['approval']}"
        return lvl, rule
    def set_depth(self, level, session):
        """A human raises the level (session required); lowering it below the rule result returns the REVIEW approval it needs (C09.1)."""
        pid = self.principal_of(session)
        if not self.roles_of(pid, ("owner", "architect", "expert")): raise Rejected("authority", f"{pid} may not change the research depth")
        lvl, _ = self.derive_depth(); ov = {"level": level, "by": pid}
        if level < lvl: ov["approval"] = self.request_approval("REVIEW", ("project", self.pid), requested_by=pid)
        self.depth_override = ov; return ov.get("approval")

    # ---- round 5: ONE release decision, re-run at composition and at every deploy step (EFFECT_TABLE in LLD C13.28)
    def _release_merges(self):
        return [i for i in self.db["side_effect_intent"].values() if i.get("kind") == "MERGE" and i.get("merge_binding")
                and i["merge_binding"].get("target_branch") == self.release_branch]
    def merge_reconciliation_state(self, iid):
        """The latest reconciliation of a merge intent: MATCH, MISMATCH or RESOLVED (a release manager recorded that the host branch again
        holds a verified tree), or None when not reconciled."""
        recs = [a for a in self.art.values() if a["type"] in ("merge-reconciliation", "mismatch-resolution") and a["record"].get("intent") == iid]
        return recs[-1]["status"] if recs else None
    def release_tree_decision(self, stage, rid=None):
        """Round 5 (RV26-P17-g, INT-a, INT-b, INT-c, architecture bugs: round 4 decided 'may ship' once, at composition). Returns (tree, errors).
        The tree is the release branch composed from CONFIRMED merges (or, with rid, the release's own contents). It may ship only when:
        no release-branch MERGE intent is unsettled (INTENDED, EXECUTING, UNKNOWN, MISMATCH), so nothing the host may hold is left out;
        no merge it contains has an unresolved MISMATCH reconciliation; every dependency it imports is admitted NOW (dependency_problems over
        the composed files); and, for PRODUCTION, no production incident that suspends releases is open."""
        E = []
        ms = self._release_merges()
        settled = [i for i in ms if i["state"] in ("CONFIRMED", "RECONCILED")]
        if rid is None:
            # round 6 (RV27-INT-b, architecture bug: an unrelated merge in flight blocked the deploy of a release already built): unsettled
            # merges matter when the tree is COMPOSED (so nothing the host may hold is left out), not for a release whose contents are fixed
            uns = [i["id"] for i in ms if i["state"] not in ("CONFIRMED", "RECONCILED", "ABORTED")]
            if uns: E.append(f"J03/FR-RL-02: release-branch merges {uns} are not settled; the host may hold a tree that was never verified")
            tree = {}
            for i in settled:
                for f in sorted((self.code.get(i["merge_binding"]["commit"]) or {}).get("files") or []): tree[f] = i["merge_binding"]["commit"]
            scope = settled
        else:
            tree = {c["id"]: c["version"] for c in self.db["release"][rid]["manifest"]["contents"] if c["type"] == "CODE_FILE"}
            scope = [i for i in settled if i["merge_binding"]["commit"] in set(tree.values())]
        # round 6 (RV27-INT-a): every merge in scope needs a tree reconciliation that is MATCH (or a resolved MISMATCH)
        # (a merge with no record of its own is covered by a LATER settled merge that reconciled MATCH: that merge's verified tree was
        # computed on the head that contained it)
        pos = {i["id"]: n for n, i in enumerate(ms)}
        ok_later = lambda i: any(pos[j["id"]] > pos[i["id"]] and self.merge_reconciliation_state(j["id"]) in ("MATCH", "RESOLVED") for j in settled)
        bad = {i["id"]: self.merge_reconciliation_state(i["id"]) for i in scope
               if self.merge_reconciliation_state(i["id"]) not in ("MATCH", "RESOLVED") and not (self.merge_reconciliation_state(i["id"]) is None and ok_later(i))}
        if bad: E.append(f"J03/FR-RL-02: merges {sorted(bad)} have no MATCH tree reconciliation ({sorted(set(map(str, bad.values())))}): the host may hold a tree that was never verified")
        files = {f: (self.env.workspace.get(c) or {}).get(f, []) for f, c in tree.items()}
        dp = self.dependency_problems(files, lock=self.db["release"][rid]["manifest"].get("dependency_lock") if rid else None)
        if dp: E.append(f"C19.5/P17: the release imports dependencies that are not admitted now: {dp}")
        # round 7 (RV28-P13-a, architecture bug: a constraint accepted after a merge was never checked on the merged tree, yet C13.29 said
        # constraints are enforced at merge AND release): every ACCEPTED mandatory constraint that applies to a task merged into this tree is
        # checked on the tree itself; automated kinds by the checker, MANUAL and LLM_JUDGE by a QA result recorded for the tree of the
        # latest merge in scope; anything else is UNKNOWN and refuses
        E += self._release_constraint_problems(scope)
        if stage == "PRODUCTION":
            # round 7 (RV28-K10-a): ESCALATE (no safe rollback) is more severe than SUSPEND_AND_REPAIR and suspends releases too
            # round 8 (RV29-INC-a, architecture bug: suspension also blocked the repair, so incidents were resolved on a staged fix): a
            # repair candidate (composed after the incident, containing a change merged after it) may go to production; nothing else may
            op = [x["id"] for x in self.open_incidents() if x.get("required_action") in self.SUSPENDING_ACTIONS and x.get("release") != rid
                  and not (rid and self.repair_candidate(rid, x))]
            if op: E.append(f"K10: production releases are suspended while incidents {op} are open")
            # round 8 (RV29-REL-a): releases reach production in composition order; a release composed before the serving one never does
            sv = self.serving_release()
            if rid and sv and sv != rid and self.db["release"][rid].get("created_at", -1) < self.db["release"][sv].get("created_at", -1):
                E.append(f"K10/FR-RL-02: release {rid} was composed before the serving release {sv}; releases reach production in composition order")
        return tree, E
    SUSPENDING_ACTIONS = ("SUSPEND_AND_REPAIR", "ROLLBACK", "ESCALATE")
    def _release_constraint_problems(self, scope):
        """Round 7 (RV28-P13-a) and round 8 (RV29-P13-a/b, architecture bugs: a scoped MANUAL constraint was asked for a result on an
        unrelated later merge's tree, and a MANUAL constraint accepted after a merge had no producer at all). For each ACCEPTED mandatory
        constraint that applies to a task merged into this tree, the result is read on the tree of the LATEST merge of a task it applies to:
        automated kinds from the checker; MANUAL and LLM_JUDGE from a QA result for that tree, recorded at merge (record_constraint_check)
        or afterwards on the merged tree (record_merged_constraint_check)."""
        if not scope: return []
        by_task = {}
        for i in scope:
            mr = (i.get("subject") or (None, None))[1]
            t = self.art[mr]["record"].get("task") if mr in self.art else None
            if t in self.db["task"]: by_task.setdefault(t, []).append(i)
        E = []; cons = {}
        for t, ms in by_task.items():
            for a in self._applicable_constraints(t):
                if str(a["record"].get("priority", "MANDATORY")).upper() not in ("MANDATORY", "P0", "0"): continue
                cons.setdefault(a["id"], (a, []))[1].extend(ms)
        pos = {i["id"]: n for n, i in enumerate(scope)}
        for cid, (a, ms) in sorted(cons.items()):
            last = max(ms, key=lambda i: pos[i["id"]]); tree_key = last["merge_binding"].get("tree")
            if str(a["record"].get("check_kind", "RULE")).upper() in self.AUTO_CHECK_KINDS:
                res = self._release_constraint_check(cid, tree_key)
            else:
                ev = [e for e in self.evidence.values() if e["obligation_id"] == cid and e["current"] and e.get("tree") == tree_key]
                rr = (getattr(self, "merged_constraint_checks", {}) or {}).get((cid, str(tree_key)))
                res = rr["outcome"] if rr else (ev[-1]["outcome"] if ev else "UNKNOWN")
            if res != "PASS": E.append(f"P13/FR-RQ-09: constraint {cid} is {res} on the tree of merge {last['id']}")
        return E
    def record_merged_constraint_check(self, cid, merge_iid, outcome, session):
        """HUMAN (QA), round 8 (RV29-P13-b): the result of a MANUAL or LLM_JUDGE constraint for the tree of a CONFIRMED release-branch merge
        (for a constraint accepted after that merge). Automated kinds are refused (their checker decides)."""
        who = self.principal_of(session)
        if not {"qa"} & self.roles_of(who, ("qa",)): raise Rejected("authority", "P13: a manual constraint result needs the QA role")
        if outcome not in ("PASS", "FAIL"): raise Rejected("semantic", ["P13: outcome must be PASS or FAIL"])
        a = self.art.get(cid)
        if not a or a["type"] != "constraint" or a["status"] != "ACCEPTED": raise Rejected("semantic", [f"P13: {cid} is not an ACCEPTED constraint"])
        if str(a["record"].get("check_kind", "RULE")).upper() in self.AUTO_CHECK_KINDS: raise Rejected("semantic", [f"P13: {cid} is checked by its automated checker"])
        it = self.db["side_effect_intent"].get(merge_iid)
        if not it or it.get("kind") != "MERGE" or it["state"] not in ("CONFIRMED", "RECONCILED") or not it.get("merge_binding"):
            raise Rejected("semantic", ["P13: not a settled merge"])
        tree = it["merge_binding"].get("tree")
        self.__dict__.setdefault("merged_constraint_checks", {})[(cid, str(tree))] = {"outcome": outcome, "by": who, "at": self.clock}
        return (cid, str(tree))
    def _release_constraint_check(self, cid, tree_key):
        """The automated checker run on the release tree (simulated tool observation, as run_constraint_checks); recorded once per tree."""
        k = (cid, str(tree_key)); rec_ = self.__dict__.setdefault("release_constraint_checks", {})
        if k not in rec_: rec_[k] = (getattr(self.env, "constraint_outcomes", None) or {}).get(cid, "PASS")
        return rec_[k]
    def open_incidents(self): return [x for x in getattr(self, "incidents", []) if x.get("status", "OPEN") == "OPEN"]
    # round 8 (operations model, RV29-SRV-a, REL-a): ONE release serves production at a time. L14 makes a release the serving release and
    # keeps the one it replaced in the serving history; L13 (rollback confirmed) of the serving release restores the previous one. A
    # DEPLOYED release that is not serving is history: it runs nowhere and gets no incident.
    def _proj(self): return self.db["project"][self.pid]
    def serving_release(self): return self._proj().get("serving_release")
    def serving_history(self): return list(self._proj().get("serving_history") or [])
    def _serving_update(self, rid, tid):
        pj = self._proj(); hist = list(pj.get("serving_history") or [])
        if tid == "L14":
            if pj.get("serving_release"): hist.append(pj["serving_release"])
            pj["serving_release"] = rid; pj["serving_history"] = hist
        elif tid == "L13" and pj.get("serving_release") == rid:
            pj["serving_release"] = hist.pop() if hist else None; pj["serving_history"] = hist
        else: return
        # round 8 (explorer, world D: a rollback restored a flagged release and no incident owned it, because the review ran when the
        # ROLLBACK intent was confirmed, one step BEFORE L13 changed what serves). The consumer hangs on the state change itself:
        # whenever the serving release changes, by any path, the operations review decides the release that now serves.
        if getattr(self, "_ops_ready", False): self.operations_review()
    def previous_serving(self): h = self.serving_history(); return h[-1] if h else None
    def operations_review(self):
        """CONTROLLER (operations, C16; round 8, RV29-OPS-a/b, DEP-c, SRV-a): the release decision re-run for the SERVING release. Runs on every
        controller clock tick, after a rollback is confirmed (executor or reconciler) and when a constraint is accepted, so a registry change,
        an admission change or a new constraint reaches the running release without anyone calling it. A refusal opens one
        DEPLOYED_RELEASE_REFUSED incident (suspends releases, owns a repair item); the incident clears only through resolve_incident."""
        rid = self.serving_release(); out = []
        if not rid or rid not in self.db["release"]: return out
        bad = self.release_tree_decision("STAGING", rid=rid)[1]
        if bad and not any(x.get("release") == rid and x["kind"] == "DEPLOYED_RELEASE_REFUSED" for x in self.open_incidents()):
            self._ops_ready = False
            try:
                inc = self._open_incident({"kind": "DEPLOYED_RELEASE_REFUSED", "release": rid, "required_action": "SUSPEND_AND_REPAIR", "reasons": bad[:5],
                                           "release_state": self.db["release"][rid]["state"]})
            finally: self._ops_ready = True
            self.emit("incident", "release", rid, kind="DEPLOYED_RELEASE_REFUSED"); out.append(inc["id"])
        return out
    def review_deployed_releases(self): return self.operations_review()
    def repair_candidate(self, rid, inc):
        """A release that may repair incident inc. A DEPLOYED_RELEASE_REFUSED incident names what the release decision refuses, so any other
        release is a candidate: the same decision (flags, admission, constraints, requirements) is run on it at every stage and refuses it
        if it carries the same problem (round 8, explorer world D: an incident detected after the fix was merged made the fix ineligible).
        A PRODUCTION_HEALTH_FAILURE has no decision that shows the defect is gone, so the candidate must be composed after the incident
        and contain a change merged after it by a task created to repair THIS incident."""
        if rid == inc.get("release"): return False
        if inc.get("kind") == "DEPLOYED_RELEASE_REFUSED": return True
        if rid in inc.get("releases_before", []): return False
        # round 8 (RV26-INT-c regression row: an UNRELATED later change counted as a repair, so suspension meant nothing): the change must
        # come from a task that names this incident (basis.repairs_incident, checked against the open incident when the task was created)
        # the release CONTAINS the repair when the repair merge is one of the settled merges its tree was composed from (a later change to
        # the same files keeps the repair in the tree; comparing file versions lost it - explorer, world B)
        mine = set(self.db["release"][rid]["manifest"].get("merges") or [])
        return any(m not in inc.get("merges_before", []) and (self.db["task"].get(self.db["side_effect_intent"][m]["merge_binding"].get("task")) or {}).get("basis", {}).get("repairs_incident") == inc["id"]
                   for m in mine if m in self.db["side_effect_intent"])
    def _open_incident(self, inc):
        inc = dict(inc, id=self.nid("inc"), status="OPEN", opened=self.clock, merges_before=[i["id"] for i in self._release_merges()], releases_before=list(self.db["release"]))
        self.incidents = getattr(self, "incidents", []) + [inc]
        if inc.get("required_action") in ("SUSPEND_AND_REPAIR", "REPAIR", "ROLLBACK", "ESCALATE") and inc["kind"] in ("PRODUCTION_HEALTH_FAILURE", "DEPLOYED_RELEASE_REFUSED"):
            # round 5 (R24 / RV26-INT-c): the incident owns a repair item: a maintenance item and an OPERATIONS task created by the control plane
            mi = self.put_artifact("maintenance-item", {"item_id": self.nid("mi"), "kind": "INCIDENT_REPAIR", "source": f"incident:{inc['id']}",
                                                         "affected_components": [self.pid], "severity": "HIGH", "state": "OPEN"}, status="OPEN")
            ot = self.create("task", kind="OPERATIONS", role="planner", project=self.pid, basis={"kind": "MAINTENANCE", "maintenance_item": mi}, deps=[],
                        objective=f"repair production incident {inc['id']}", created_by="asmh-control-plane", attempts=0)
            inc["maintenance_item"] = mi; inc["repair_task"] = ot["id"]
        return inc
    def resolve_merge_mismatch(self, iid, session):
        """HUMAN (release manager or owner), round 5 (RV26-INT-a: a MISMATCH had no exit). Allowed only when the reconciler observes NOW that
        the host branch holds exactly the tree of a later merge that reconciled MATCH (the host was repaired and a verified tree is on top)."""
        by = self.principal_of(session)
        if not {"owner", "release_manager"} & self.roles_of(by, ("owner", "release_manager")): raise Rejected("authority", "J03: a merge mismatch is resolved by the release manager or owner")
        if self.merge_reconciliation_state(iid) != "MISMATCH": raise Rejected("state", "J03: this merge has no unresolved MISMATCH")
        it = self.db["side_effect_intent"][iid]; br = it["merge_binding"]["target_branch"]
        later = [i for i in self._release_merges() if i["state"] == "CONFIRMED" and i["created"] >= it["created"] and i["id"] != iid and self.merge_reconciliation_state(i["id"]) == "MATCH"]
        now = self.env.branch_trees.get(br)
        if not later or now != later[-1]["merge_binding"].get("tree"):
            raise Rejected("observation", ["J03: the host branch does not hold the verified tree of a later MATCH merge; repair the host and merge a verified tree first"])
        aid = self.put_artifact("mismatch-resolution", {"intent": iid, "observed_tree": now, "superseded_by": later[-1]["id"], "by": by}, status="RESOLVED")
        for x in getattr(self, "incidents", []):
            if x.get("kind") == "MERGE_TREE_MISMATCH" and self.art.get(x.get("reconciliation"), {}).get("record", {}).get("intent") == iid: x["status"] = "RESOLVED"
        return aid
    def resolve_incident(self, inc_id, session):
        """HUMAN (owner or release manager), round 5 (R24): a production incident is resolved only when a release created AFTER it passed
        staging (the repair went through the normal merge and staging path)."""
        by = self.principal_of(session)
        if not {"owner", "release_manager"} & self.roles_of(by, ("owner", "release_manager")): raise Rejected("authority", "K10: an incident is resolved by the owner or release manager")
        inc = next((x for x in self.open_incidents() if x["id"] == inc_id), None)
        if inc is None: raise Rejected("state", "K10: no open incident with this id")
        # round 8 (RV29-INC-a, architecture bug: an incident was resolved on a STAGED fix that could then be abandoned): resolution reads
        # what is SERVING. A health incident needs a serving repair release (composed after it, with a change merged after it, so it went
        # through staging and production); a refused-release incident needs the serving release to pass the release decision now (a repair,
        # or the same release once the cause is gone, e.g. a QA result recorded or a registry record withdrawn).
        sv = self.serving_release()
        if inc["kind"] == "PRODUCTION_HEALTH_FAILURE":
            if not (sv and sv != inc.get("release") and self.repair_candidate(sv, inc)):
                raise Rejected("semantic", ["K10: no repair release (composed after the incident, containing a change merged after it by a task that repairs this incident) is serving production"])
        elif inc["kind"] == "DEPLOYED_RELEASE_REFUSED":
            if not sv or self.release_tree_decision("STAGING", rid=sv)[1]:
                raise Rejected("semantic", ["K10: the serving release still fails the release decision"])
        inc["status"] = "RESOLVED"; inc["resolved_by"] = by; return inc_id
    def create_release(self, build):
        """C14/C15: the release manifest is computed by the control plane: the build service's signed image (build, an input from Z5) plus
        the exact contents: every file of the candidates MERGED through a confirmed MERGE intent and every interface of the current compilation."""
        contents = []
        # Integration walk-through (draft.6 r2, architecture bug): the release ships what was MERGED, not every SUCCEEDED candidate. A
        # candidate whose merge was refused (integration, product validation, constraints) or never requested is not in the release.
        # round 3 (RV24-REL-a, architecture bug): only merges into the project's RELEASE branch; code merged into another branch was verified
        # against that branch only and never ships
        # round 5 (RV26-INT-a/b, RV26-P17-g): composition uses the same release decision that every later release step re-runs
        st0 = [i for i in self._release_merges() if i["state"] in ("CONFIRMED", "RECONCILED")]
        if st0 and self.merge_reconciliation_state(st0[-1]["id"]) is None: self._reconcile_merge(st0[-1])   # round 6: observe the latest settled merge's host tree
        tree, E = self.release_tree_decision("COMPOSE")
        # round 6 (RV27-INT-d, architecture bug: the artifact was not bound to the tree the release composes, so an old build was shipped with
        # new contents and reused the old build's product validation): the build service reports the tree it built (default: what it observed
        # on the host branch); it must be the verified tree of the latest settled release-branch merge
        st_ = [i for i in self._release_merges() if i["state"] in ("CONFIRMED", "RECONCILED")]
        built = build.get("source_tree", self.env.branch_trees.get(self.release_branch))
        want = st_[-1]["merge_binding"].get("tree") if st_ else None
        if want is not None and built != want: E.append(f"FR-RL-02: the build was made from tree {str(built)[:24]}, not from the verified tree {str(want)[:24]} of the latest merge")
        # round 6 (RV27-INT-d): an artifact identity names one build of one tree; reusing an artifact of an earlier release built from another
        # tree would carry that build's product validation over to new contents
        for r_ in self.db["release"].values():
            reused = set(r_["manifest"].get("artifacts", [])) & set(build.get("artifacts") or [])
            if reused and r_["manifest"].get("source_tree") != built:
                E.append(f"FR-RL-02: artifact(s) {sorted(reused)[:3]} were built from another tree for release {r_['id']}; a new tree needs a new build")
        if E: raise Rejected("semantic", E)
        contents += [{"type": "CODE_FILE", "id": f, "version": v} for f, v in sorted(tree.items())]
        comp = self.current_compilation()
        contents += [{"type": "INTERFACE", "id": i["id"], "version": str(i["semantics"].get("version", "1.0"))} for i in (comp["record"]["interfaces"] if comp else [])]
        for r in self.db["requirement"].values():
            if r["state"] == "APPROVED": contents += [{"type": "REQUIREMENT", "id": r["id"], "version": str(r["version"])}] + [{"type": "CRITERION", "id": c, "version": str(r["version"])} for c in r["criteria"]]
        if type(build.get("signed", False)) is not bool or not isinstance(build.get("artifacts"), list):      # structural fix (type 2): no truthy strings
            raise Rejected("boundary", ["build.signed must be a boolean and build.artifacts a list"])
        lock = self.dependency_lock({f: (self.env.workspace.get(c) or {}).get(f, []) for f, c in tree.items()})
        man = {"artifacts": list(build["artifacts"]), "signed": build.get("signed") is True, "provenance": build.get("provenance"), "contents": contents, "source_tree": built,
               "dependency_lock": lock, "merges": [i["id"] for i in st0]}     # round 8: the settled release-branch merges this tree contains
        risk = str(self.db["project"][self.pid].get("risk_class") or "CRITICAL").lower()      # reviewer 3 AT3-08: derived, never supplied
        return self.create("release", project=self.pid, manifest=man, risk=risk, created_at=self.clock)
    def run_staging_checks(self, rid):
        """Level 5 staging evidence (C14, K3 section 5) recorded by the controller (reviewer 2, G22): the DEPLOY_STAGING intent must be
        CONFIRMED with the authorised digest observed on the target; smoke, recovery and rollback-rehearsal results are observed from the
        staging environment, never set by a caller."""
        rel = self.db["release"][rid]
        its = [x for x in self.release_intent(rid, "DEPLOY_STAGING") if x["state"] == "CONFIRMED"]
        seen = its and self.env.effects.get(its[-1]["fingerprint"], {}).get("digest") == its[-1]["params_digest"] and its[-1]["params_digest"] == S.digest(rel["manifest"])
        res = dict(self.env.staging_checks)
        rel["staging_results"] = res
        rel["staging_evidence"] = "PASS" if seen and res and all(v == "PASS" for v in res.values()) else "FAIL"
        return rel["staging_evidence"]
    # ---- N-version (P03 5.6, SR-19) and harness promotion (P08, SR-23) as controller operations (reviewer 2, G08 and G10)
    def nversion_open(self, group, metrics, budget_usd, criteria):
        """Freeze the selection criteria BEFORE any candidate exists; every candidate gets the same budget. Draft.4 (audit H01): the
        mandatory obligation set (every mandatory test obligation of the current compilation covering the group's criteria) is frozen too,
        and is identical for every candidate."""
        self.nversion = getattr(self, "nversion", {})
        exp = self.obligation_set({"id": None, "criteria": list(criteria)})["expected"]
        mand = sorted(o["id"] for o in exp if o["mandatory"])
        if not mand: raise Rejected("semantic", ["SR-19: no mandatory obligations for the group's criteria; N-version selection needs a frozen obligation set"])
        self.nversion[group] = {"criteria": {"frozen_at": self.clock, "metrics": metrics, "mandatory_obligations": mand, "requirement_criteria": sorted(criteria)}, "budget": budget_usd, "tasks": []}
        self.tick(1); return group
    def nversion_add(self, group, task_id, workspace):
        g = self.nversion[group]; t = self.db["task"][task_id]
        if task_id in g["tasks"]: raise Rejected("semantic", ["SR-19: the task is already a candidate of this group"])
        # review round 10 (RV10-H01-b): a candidate joins before it has run, so every candidate is produced under the frozen criteria
        if t["state"] not in ("PENDING", "BLOCKED", "READY") or t.get("candidate") or t.get("lease_token"):
            raise Rejected("semantic", [f"SR-19: task {task_id} is {t['state']} and has already run; candidates join the group before they run"])
        if sorted(t.get("criteria", [])) != g["criteria"]["requirement_criteria"]: raise Rejected("semantic", ["SR-19: every candidate implements exactly the group's criteria"])
        if any(canon.within(workspace, w) or canon.within(w, workspace) for x in g["tasks"] for w in self.db["task"][x]["write_scope"]):
            raise Rejected("semantic", ["SR-19: candidates must use separate workspaces (no workspace inside another)"])
        t["nversion_group"] = group; t["budget"] = g["budget"]; t["write_scope"] = [workspace]; t["nv_created_at"] = self.clock; g["tasks"].append(task_id); self.tick(1)
    def nversion_select(self, group):
        """Selection record built from kernel state only: creation times, budgets and spend, workspaces, candidates and the evidence store."""
        g = self.nversion[group]; self._kind = "task_graph.update"
        cands = [{"candidate_no": n, "created_at": self.db["task"][t]["nv_created_at"], "budget_usd": self.db["task"][t]["budget"], "spent_usd": self.db["task"][t].get("spent", 0),
                  "workspace": self.db["task"][t]["write_scope"][0], "candidate_ref": self.db["task"][t].get("candidate"), "mandatory_pass": None,
                  "evidence_ids": sorted(e for e, v in self.evidence.items() if v["task"] == t), "metrics": {}} for n, t in enumerate(g["tasks"])]
        sel = {"candidates": cands, "criteria": g["criteria"]}
        win, out, E = S.derive_selection(sel, self.evidence)
        self.semantic(E); self.rules_applied[("nversion", "SR-19")] += 1
        aid = self.put_artifact("nversion-selection", dict(sel, selected=win, outcome=out), status="DERIVED" if out == "SELECTED" else "AWAITING_HUMAN")
        if out != "SELECTED": self.art[aid]["review"] = self.request_approval("REVIEW", ("artifact", aid), requested_by="asmh-scheduler")
        return aid
    def evaluate_harness_candidate(self, change_files, budget_usd, change_manifest=None):
        """SR-23 promotion as a controller operation: the matched-budget baseline runs and the candidate run are observed by the evaluation
        service (env.eval_runs), never reported by the optimiser; a PROMOTE outcome requests a HARNESS_PROMOTION approval."""
        runs = self.env.eval_runs
        res = {"baselines": {k: dict(runs[k], budget_usd=runs[k].get("budget_usd", budget_usd)) for k in runs}}
        # round 3 (RV24-P23-a, architecture bug: the changed-file list every rule relied on came from the optimiser). The evaluation service
        # builds the candidate and observes its diff against the current harness (eval_stage3.changed_files); that observation is the input
        # of SR-23, Stage 3 and P22. The optimiser's list must equal it; a missing observation refuses promotion.
        obs = (self.env.eval_stage3 or {}).get("changed_files"); E0 = []
        if obs is None: E0.append("SR-23/P23: no changed-file list observed by the evaluation service from the candidate's diff; nothing can be promoted")
        elif sorted(set(map(str, change_files))) != sorted(set(map(str, obs))):
            E0.append(f"SR-23/P23: the candidate's declared changes {sorted(set(map(str, change_files)))} differ from the observed diff {sorted(set(map(str, obs)))}")
        files = sorted(set(map(str, obs if obs is not None else change_files)))
        # round 4 (RV25-P23-a): the candidate's identity is the build digest the evaluation service observed; the record (and so the
        # HARNESS_PROMOTION approval bound to its digest) names it, and install_harness_candidate installs only that exact build
        cdig = (self.env.eval_stage3 or {}).get("candidate_digest")
        if not cdig: E0.append("SR-23/P23: the evaluation service recorded no build digest for the evaluated candidate; an approval could not bind what is installed")
        cand = {"change": {"files": files, "declared": list(change_files)}, "candidate_digest": cdig, "baseline_harness": self.installed_harness, "promotion": "PROMOTE", "results": res, "min_meaningful_improvement": 0.03}
        E = E0 + S.sr23_optimisation(cand, self.middleware_baseline); self.rules_applied[("harness_promotion", "SR-23")] += 1
        if not E: E = S.stage3_gate(self.env.eval_stage3, files, sorted((runs.get("candidate") or {}).get("per_task") or {}))
        att = None
        if not E:       # review round 23 (RV23-P22-c, root cause 3): P22 attribution and non-regression run on the promotion path itself
            E, att = S.promotion_attribution(self.env.eval_stage3, files, change_manifest)
        aid = self.put_artifact("optimisation-candidate", dict(cand, promotion="REJECT" if E else "PROMOTE", errors=E, attribution=att), status="REJECTED" if E else "AWAITING_APPROVAL")
        if not E: self.art[aid]["approval"] = self.request_approval("HARNESS_PROMOTION", ("artifact", aid), requested_by="asmh-optimiser")
        return aid
    def install_harness_candidate(self, aid, built_digest):
        """Round 4 (RV25-P23-a): installs a promoted harness candidate only when its HARNESS_PROMOTION approval is GRANTED and still bound to
        the candidate record, and the build being installed is the exact build that was evaluated (same digest)."""
        a = self.art.get(aid)
        if not a or a["type"] != "optimisation-candidate" or a["status"] != "AWAITING_APPROVAL": raise Rejected("semantic", ["SR-23: not a candidate awaiting promotion"])
        if not approval_ok_(self, "HARNESS_PROMOTION", ("artifact", aid)): raise Rejected("authority", "SR-23: no GRANTED HARNESS_PROMOTION approval bound to this candidate record")
        if built_digest != a["record"].get("candidate_digest"): raise Rejected("semantic", [f"SR-23/P23: the build to install ({built_digest}) is not the evaluated build ({a['record'].get('candidate_digest')})"])
        # round 5 (RV26-P23-a): the candidate was evaluated against one installed harness; it installs only onto that same harness
        if a["record"].get("baseline_harness") != self.installed_harness:
            raise Rejected("semantic", [f"SR-23/P23: the candidate was evaluated against harness {a['record'].get('baseline_harness')}, but {self.installed_harness} is installed now; evaluate it again"])
        self.installed_harness = S.digest({"base": self.installed_harness, "candidate": a["record"]["candidate_digest"]})
        a["status"] = "INSTALLED"; self.emit("harness.installed", "artifact", aid); return aid
    def accept_adr(self, aid):
        """ADR acceptance is a controller operation (reviewer 2, A13): SR-04 against the CURRENT claim ledger; every evidence_ref must name
        a stored artifact at that version; unresolved limitations at research level 2+ need a GRANTED RISK_ACCEPTANCE bound to the ADR.
        P05 and P07 require every ADR ACCEPTED (adrs_accepted)."""
        a = self.art[aid]; self._kind = "adr.draft"
        claims = {c["id"]: c["status"] for l in self.arts("claim-ledger") for c in l["record"]["claims"]}
        lvl = max([self.art[p]["record"].get("level", 0) for p in [x["id"] for x in self.arts("research-plan")]] or [0])
        risk = any(x["kind"] == "RISK_ACCEPTANCE" and x["state"] == "GRANTED" and x["subject"] == ("artifact", aid) and x["binds"] == a["digest"] for x in self.db["approval"].values())
        rec = dict(a["record"], status="ACCEPTED", research_level=lvl)
        errs = S.sr04_adr(rec, claims, risk)
        errs += [f"SR-04: evidence_ref {r.get('id')} v{r.get('version')} is not a stored artifact version" for r in rec.get("evidence_refs", [])
                 if r.get("id") not in self.art or self.art[r["id"]]["version"] < int(r.get("version", 0) or 0)]
        if errs: a["status"] = "ACCEPT_REJECTED"; raise Rejected("semantic", errs)
        a["status"] = "ACCEPTED"; self.emit("adr.accepted", "artifact", aid); return aid
    def freeze_paper_contract(self, aid):
        """SR-03 at the freeze step: only the controller sets frozen, and only when validate_before_freeze passes."""
        a = self.art[aid]; rec = copy.deepcopy(a["record"]); v = S.validate_before_freeze(rec)
        for u in rec.get("units", []):          # review round 8 (RV8-H05-f): descoping is a human decision, never the submitter's
            if u.get("status") == "DESCOPED":
                ap = self.db["approval"].get(u.get("descope_approval") or "")
                # structural fix (type 4): the approval names THIS unit and binds its definition, not the whole contract
                if not (ap and ap["state"] == "GRANTED" and ap["kind"] in ("REVIEW", "RISK_ACCEPTANCE") and ap["subject"] == ("unit", aid, u.get("unit_id"))
                        and ap["binds"] == S.digest(self.unit_spec(u))):
                    v = dict(v, status="FAIL", violations=v["violations"] + [{"unit_id": u["unit_id"], "rule": "DESCOPE_WITHOUT_GRANTED_APPROVAL"}])
        rec["freeze_validation"] = v
        if v["status"] != "PASS": self.put_artifact("paper-contract", rec, aid, status="FREEZE_REJECTED"); raise Rejected("semantic", [f"SR-03: {x['rule']} ({x['unit_id']})" for x in v["violations"]])
        rec["frozen"] = True; self.put_artifact("paper-contract", rec, aid, status="FROZEN"); self.rules_applied[("freeze", "SR-03")] += 1; return aid
    def derive_reproduction(self, rec, contract_aid):
        """SR-06 with the frozen contract held by the control plane (never a contract supplied with the record). rec is a stored replay
        record id; a bare dict has no expert acceptance and is never REPRODUCED. Expert acceptance = GRANTED REVIEW approval (registered expert)
        bound to the record digest."""
        a = self.art.get(contract_aid)
        c = a["record"] if a and a["status"] == "FROZEN" else None
        if isinstance(rec, str):
            ra = self.art[rec]; r = copy.deepcopy(ra["record"])
            ok = approval_ok_(self, "REVIEW", ("artifact", rec)) and "expert" in self.roles_of(self.db["approval"][ra["review"]].get("approved_by", ""))
            r["expert_review"] = {"decision": "ACCEPT", "tolerances_approved": True} if ok else {"decision": "PENDING"}
        else:
            r = copy.deepcopy(rec); r["expert_review"] = {"decision": "PENDING"}
        d = S.derive_replay(r, c)
        if isinstance(rec, str): self.art[rec]["status"] = d["verdict"]; self.art[rec]["record"]["verdict"] = d["verdict"]
        return d
    RULE_FAILURE_LABELS = {"BUILD_ERROR": "COMPILE_ERROR", "TEST_FAILED": "TEST_ASSERTION", "CRASH": "RUNTIME_EXCEPTION", "TIMEOUT": "TIMEOUT",
                           "INSTALL_FAILED": "DEPENDENCY_RESOLUTION", "POLICY_DENIED": "POLICY_DENIAL", "SANDBOX_ERROR": "SANDBOX_OR_INFRA"}
    def failure_key(self, task_id):
        """Round 3 (RV24-P25-a): the identity of the failure a diagnosis is about: task, attempt number, candidate and the failure classes the
        controller observed. A diagnosis counts only while this key is unchanged; a later failure (another attempt, another candidate or a
        newly observed class) needs a new diagnosis."""
        t = self.db["task"].get(task_id) or {}
        return S.digest({"task": task_id, "attempt": t.get("attempts", 0), "candidate": t.get("candidate"), "failures": sorted(self.env.run_failures.get(task_id, ()))})
    def current_failure_diagnosis(self, task_id):
        """The task's latest diagnosis if it is about the CURRENT failure (failure_key unchanged), else None."""
        dg = self.art.get(self.current_diagnosis.get(task_id) or "")
        return dg if dg and dg["record"].get("failure_key") == self.failure_key(task_id) else None
    def record_diagnosis(self, task_id, labels, session=None, contract_unmeetable=False):
        """Review round 23 (P25 wired, root causes 1 and 3). The SOURCE of a label is established by the controller, never read from the label:
        labels an agent or classifier submits are LLM_CLASSIFIER whatever they claim; a label submitted with the session of a human holding
        the QA or architect role is HUMAN; RULE labels are derived here from the failure classes the controller itself observed for the task
        (env.run_failures). Confidences must be finite numbers in [0, 1]. The derived recovery is stored as the task's current diagnosis and
        the recovery path reads it (admit_repair_ticket)."""
        human_ = None
        if session is not None:
            who = self.principal_of(session)
            if not {"qa", "architect"} & self.roles_of(who, ("qa", "architect")): raise Rejected("authority", "P25: a HUMAN diagnosis needs the QA or architect role")
            human_ = who
        canon_ = []
        for l in labels or []:
            if not isinstance(l, dict): continue
            canon_.append({"label": str(l.get("label")), "confidence": l.get("confidence"), "evidence": [str(x) for x in l.get("evidence") or []],
                           "source": "HUMAN" if human_ else "LLM_CLASSIFIER", "taxonomy": "MAST" if str(l.get("label")).startswith("FM-") else "ENGINEERING"})
        for fc in sorted(set(self.env.run_failures.get(task_id, ()))):
            if fc in self.RULE_FAILURE_LABELS: canon_.append({"label": self.RULE_FAILURE_LABELS[fc], "confidence": 1.0, "evidence": [f"controller:{fc}"], "source": "RULE", "taxonomy": "ENGINEERING"})
        # round 4 (RV25-P25-d): classifier labels count only while the diagnosis classifier holds a CURRENT calibration (judge family
        # "failure_diagnosis", same record as any judge); otherwise they are recorded as UNCALIBRATED and never drive recovery
        if any(l["source"] == "LLM_CLASSIFIER" for l in canon_) and not self.judge_qualification("failure_diagnosis")[0]:
            for l in canon_:
                if l["source"] == "LLM_CLASSIFIER": l["source"] = "LLM_UNCALIBRATED"
        d = S.map_diagnosis(canon_, contract_unmeetable=contract_unmeetable)
        # round 4 (RV25-P25-b): UNKNOWN allows one diagnostic re-run; the second consecutive UNKNOWN diagnosis of the task escalates
        prev = self.art.get(self.current_diagnosis.get(task_id) or "")
        if d["recovery_class"] == "UNKNOWN" and prev and prev["record"]["result"]["recovery_class"] == "UNKNOWN":
            d = dict(d, recovery_action="ESCALATE", mapping_rule="UNKNOWN_REPEATED")
        aid = self.put_artifact("diagnosis", {"task": task_id, "labels": canon_, "result": d, "by": human_, "at": self.clock, "failure_key": self.failure_key(task_id)}, status=d["recovery_action"])
        self.art[aid]["task"] = task_id; self.current_diagnosis[task_id] = aid
        self.emit("diagnosis.recorded", "task", task_id, recovery=d["recovery_action"]); return aid
    def propose_repair_ticket(self, ticket, code_ref, unit_files, task_id):
        """Reviewer 2 A9/A9b. The ticket is stored first; a protected edit gets its own REVIEW approval bound to the ticket digest. The file
        dependency graph comes from the controller's code store (imports observed in code_ref), and the passed units from CURRENT signed
        PASS evidence, never from the caller."""
        t = copy.deepcopy(ticket)
        for e in t.get("protected_region_edits", []): e.pop("approval_ref", None)
        aid = self.put_artifact("repair-ticket", dict(t, code_ref=code_ref, unit_files=unit_files, task=task_id), status="PROPOSED")
        if t.get("protected_region_edits"): self.art[aid]["review"] = self.request_approval("REVIEW", ("artifact", aid), requested_by=task_id, author=task_id)
        return aid
    def admit_repair_ticket(self, aid):
        a = self.art[aid]; t = copy.deepcopy(a["record"])
        dg = self.current_failure_diagnosis(t["task"])     # round 3 (RV24-P25-a): bound to the current failure     # review round 23 (P25 wired): repair follows the diagnosis
        if dg is None or dg["record"]["result"]["recovery_action"] != "REPAIR":
            raise Rejected("semantic", [f"P25/C13.10: repair needs a current diagnosis of task {t['task']} whose recovery is REPAIR (got {dg['record']['result']['recovery_action'] if dg else 'no diagnosis'})"])
        if t["code_ref"] not in self.code: raise Rejected("semantic", [f"SR-20: unknown code reference {t['code_ref']}"])
        ce = self.code[t["code_ref"]]       # J07 provenance and scope: an indexed repository, or a candidate of the ticket's own task
        if not (ce.get("origin") == "INDEXED" or (ce.get("origin") == "CANDIDATE" and ce.get("task") == t["task"])):
            raise Rejected("semantic", [f"SR-20: code reference {t['code_ref']} is not an indexed repository or a candidate of task {t['task']} (J07)"])
        deps = {f: list(d) for f, d in self.code[t["code_ref"]]["files"].items()}
        passed = sorted({e["obligation_id"] for e in self.evidence.values() if e["task"] == t["task"] and e["outcome"] == "PASS" and e["current"] and e["signed"] and e["obligation_id"] in t["unit_files"]})
        ap = a.get("review"); granted = [ap] if ap and approval_ok_(self, "REVIEW", ("artifact", aid)) else []
        for e in t.get("protected_region_edits", []):
            if granted: e["approval_ref"] = granted[0]
        self.semantic(S.sr20_repair(t, deps, t["unit_files"], passed, granted_approvals=granted)); self.rules_applied[("repair", "SR-20")] += 1
        a["status"] = "ADMITTED"; return aid

    def record_replay(self, rec, contract_aid, task_id):
        """Reviewer 2 A10: a scientific-replay-record is stored by the controller; the expert's acceptance is a GRANTED REVIEW approval by
        a registered expert bound to the record's digest, never a field of the record; rubric leaves are derived from observations."""
        r = copy.deepcopy(rec); r.pop("expert_review", None)
        aid = self.put_artifact("scientific-replay-record", dict(r, contract=contract_aid, task=task_id), status="AWAITING_EXPERT")
        self.art[aid]["review"] = self.request_approval("REVIEW", ("artifact", aid), requested_by=task_id, author=task_id); return aid

    def implementation_states(self):
        """Derived implementation_state per interface of the current compilation (G11); stored on the artifact, never taken from a proposal."""
        comp = self.current_compilation(); out = {}
        deployed = any(r["state"] == "DEPLOYED" for r in self.db["release"].values())
        for i in comp["record"]["interfaces"]:
            obl = [o["id"] for o in comp["record"]["test_obligations"] if i["id"] in o.get("interfaces", [])]
            busy = any(t["state"] in ("LEASED", "RUNNING", "VERIFYING") and t["kind"] in ("IMPLEMENTATION", "REPAIR") for t in self.db["task"].values())
            out[i["id"]] = S.derive_implementation_state(i["id"], i["semantics"].get("version", "1.0"), self.links, self.evidence, obl, busy, deployed)
        comp["implementation_state"] = out; self.rules_applied[("implementation_state", "SR-08")] += 1
        return out

    def regression_run(self, task_id):
        """Regression verification after a change (C13.2): the controller re-executes every protected obligation of the current
        compilation outside the task's own set against the new candidate; evidence is recorded per obligation."""
        t = self.db["task"][task_id]; own = {o["id"] for o in self.obligation_set(t)["expected"]}; comp = self.current_compilation(); out = []
        approved = set(self.approved_criteria())
        for o in comp["record"]["test_obligations"]:
            if o["id"] in own or not set(o["criteria"]) & approved: continue
            out.append(self.record_evidence(task_id, o["id"], self.env.regression.get(o["id"], "PASS"), criteria=o["criteria"]))
        return out

    def req_of_criterion(self, c):
        return next((r for r in self.db["requirement"].values() if c in r["criteria"]), None)

    # ------------------------------------------------------------------------------------------------ verification controller
    def controller_create_job(self, assurance_type, subject, criteria=(), profile=None):
        """AUTH-4: only the controller creates VERIFICATION_JOB tasks."""
        prof = {"TEST_AUTHORING": "test_author", "TRACE_DISCOVERY": "trace_discovery"}.get(assurance_type, "semantic_judge")
        j = self.create("task", kind="VERIFICATION_JOB", role="verifier", assurance_type=assurance_type, project=self.pid, deps=[], objective=f"{assurance_type} {subject}",
                        basis={"kind": "ASSURANCE_ORDER", "ordered_by": "asmh-verification-controller", "subject_ref": subject}, created_by="asmh-verification-controller",
                        criteria=list(criteria), attempts=0, profile=prof)
        j["inputs"] = {f"input:{j['id']}:subject": self._subject_digest(subject)}    # refs the controller hands the job; a judge may cite only these or signed store evidence
        return j["id"]
    # draft.6 (P09 §2.3): two static reviews with DISJOINT inputs. TEST_QUALITY_REVIEW sees the tests and the implementation (or reference),
    # never the specification; SPEC_FAIRNESS_REVIEW sees the specification and the tests, never the implementation. The controller refuses
    # to hand a job an input of a class its review type excludes.
    REVIEW_INPUT_CLASSES = {"TEST_QUALITY_REVIEW": ("TESTS", "IMPLEMENTATION", "REFERENCE"), "SPEC_FAIRNESS_REVIEW": ("SPECIFICATION", "TESTS")}
    def hand_review_input(self, job_id, input_class, ref):
        j = self.db["task"].get(job_id)
        if not j or j.get("kind") != "VERIFICATION_JOB": raise Rejected("semantic", ["not a verification job"])
        allowed = self.REVIEW_INPUT_CLASSES.get(j.get("assurance_type"))
        if allowed is not None and input_class not in allowed:
            raise Rejected("authority", f"P09: a {j['assurance_type']} job never receives {input_class!r} (allowed: {list(allowed)})")
        j.setdefault("inputs", {})[f"input:{job_id}:{input_class}:{ref}"] = self._subject_digest(ref); return f"input:{job_id}:{input_class}:{ref}"
    # draft.6 (P09 §2.3 rollout-guided review): a failed obligation is triaged as an implementation error (default) or as a defect of the
    # verification itself: SPEC_GAP (the behaviour is not stated in the specification), RIGID_CHECK (the check rejects a behaviour the
    # specification allows) or FLAKY. Anything other than IMPLEMENTATION_ERROR needs a QA or owner human with a reason and reroutes the
    # ticket (requirement clarification, or obligation repair through a versioned manifest replacement). Triage never closes a ticket.
    FAILURE_TRIAGE = {"IMPLEMENTATION_ERROR": "IMPLEMENTATION_REPAIR", "SPEC_GAP": "REQUIREMENT_CLARIFICATION", "RIGID_CHECK": "OBLIGATION_REPAIR", "FLAKY": "OBLIGATION_REPAIR"}
    def triage_failure(self, ticket_id, classification, reason, session):
        a = self.art.get(ticket_id)
        if not a or a["type"] != "defect-ticket" or a["status"] != "OPEN": raise Rejected("semantic", ["not an OPEN defect ticket"])
        if classification not in self.FAILURE_TRIAGE: raise Rejected("semantic", [f"unknown triage class {classification!r}"])
        who = self.principal_of(session)
        if classification != "IMPLEMENTATION_ERROR" and (not {"qa", "owner"} & self.roles_of(who, ("qa", "owner")) or not str(reason or "").strip()):
            raise Rejected("authority", "P09: classifying a failure as a defect of the verification needs a QA or owner human with a reason")
        a["record"]["triage"] = {"class": classification, "by": who, "reason": str(reason)}; a["record"]["route"] = self.FAILURE_TRIAGE[classification]
        self.emit("defect.triaged", "artifact", ticket_id, classification=classification, by=who); return a["record"]["route"]
    def _subject_digest(self, subject):
        try: return self.digest_of(subject) if isinstance(subject, tuple) else (self.art[subject]["digest"] if subject in self.art else S.digest(subject))
        except KeyError: return S.digest(str(subject))
    def evidence_ref_ok(self, ref, digest=None, job=None):
        """A rubric or judge evidence reference resolves only to controller-held evidence (reviewer 2, A4): a CURRENT signed evidence
        record, a job input the controller supplied (digest must match), or a validated trace link."""
        if ref in self.evidence: e = self.evidence[ref]; return e["current"] and e["signed"]
        if job and ref in (job.get("inputs") or {}): return digest is None or digest == job["inputs"][ref]
        if ref in self.links: return self.links[ref]["validation"]["status"] == "VALIDATED"
        return False

    OBSERVED_KINDS = {"TEST_RESULT", "METRIC", "LOG", "HTTP_TRACE", "SCREENSHOT"}
    def evidence_kind_ok(self, kind, ref, job=None):
        """Reviewer 3 (AT3-04): the evidence kind a judge claims is bound to the type of record it cites. Observed kinds (test results,
        metrics, logs, HTTP traces, screenshots) must cite a signed, current evidence record the controller observed; TRACE_LINK must cite a
        validated trace link; a job's own subject input supports only analytical kinds (CODE_REF, TRACE_ANALYSIS)."""
        if kind in self.OBSERVED_KINDS:
            ev = self.evidence.get(ref)
            if not (ev and ev["current"] and ev["signed"]): return False
            if job is None: return True
            subj = (job.get("basis") or {}).get("subject_ref")        # round 4 (B04): the evidence must be about the judged subject
            return ev["task"] == job["id"] or (subj is not None and ev.get("candidate") == subj) or bool(set(ev.get("criteria", [])) & set(job.get("criteria", [])))
        if kind == "TRACE_LINK": return ref in self.links
        return True
    def record_evidence(self, task_id, obligation_id, outcome, channel="CONTROLLER_OBSERVED", criteria=(), signed=True, metrics=None):
        t = self.db["task"][task_id]; eid = self.nid("evd")
        for old in self.evidence.values():          # round 6: a new observation of the same obligation on the same candidate retires the older one
            if old["task"] == task_id and old["obligation_id"] == obligation_id and old["candidate"] == t.get("candidate"): old["current"] = False
        self.evidence[eid] = {"id": eid, "task": task_id, "obligation_id": obligation_id, "outcome": outcome, "channel": channel, "candidate": t.get("candidate"),
                              "current": True, "signed": signed and channel == "CONTROLLER_OBSERVED", "criteria": list(criteria), "t": self.clock, "seq": len(self.evidence) + 1, "metrics": dict(metrics or {})}
        return eid

    def _endpoint_current(self, ep):
        t, i, v = ep["type"], ep["id"], str(ep.get("version"))
        if t == "CRITERION":
            r = self.req_of_criterion(i); return bool(r and r["state"] == "APPROVED" and str(r["version"]) == v)
        if t == "REQUIREMENT": r = self.db["requirement"].get(i); return bool(r and r["state"] == "APPROVED" and str(r["version"]) == v)
        if t == "INTERFACE":
            comp = self.current_compilation()
            return bool(comp and any(x["id"] == i and str(x.get("semantics", {}).get("version", "1.0")) == v for x in comp["record"]["interfaces"]))
        # reviewer 3 (G13): every endpoint type is checked at the stated version, not only for existence
        if t == "EVIDENCE": ev = self.evidence.get(i); return bool(ev and ev["current"] and ev["signed"] and v in (str(ev.get("candidate")), i))
        if t in ("CODE_FILE", "CODE_SYMBOL"): return v in self.code and i.split("::")[0] in self.code[v]["files"]
        if t == "COMMIT": return i in self.code and v in (i, "None")
        if t in ("TASK", "RUN"):
            x = self.db["task"].get(i) or self.db["execution_run"].get(i); return bool(x and str(x["version"]) == v)
        if t == "APPROVAL": a = self.db["approval"].get(i); return bool(a and a["state"] == "GRANTED" and str(a["version"]) == v)
        a = self.art.get(i); return bool(a and str(a["version"]) == v)
    def obligation_criteria(self, oid):
        comp = self.current_compilation()
        return next((o["criteria"] for o in (comp["record"]["test_obligations"] if comp else []) if o["id"] == oid), [])

    def validate_link(self, link_id, **caller_values):
        """Trace validator (C18.4, draft.3 reviewer G13): assurance levels are COMPUTED here, never passed in by the caller.
        structural: both endpoints exist at the stated, current versions; semantic: an independent TRACE_DISCOVERY job (or, for a derived
        criterion, the REQUIREMENT_REVIEW that approved it) found the same (from, edge, to); behavioural: CURRENT signed PASS evidence of an
        obligation that covers the criterion; release_bound: the endpoint is in a release manifest."""
        l = self.links[link_id]; key = (l["from"]["id"], l["edge"], l["to"]["id"])
        st = "PASS" if self._endpoint_current(l["from"]) and self._endpoint_current(l["to"]) else "FAIL"
        sem = "NOT_ASSESSED"
        if any(x["origin"] == "INDEPENDENT_DISCOVERY" and (x["from"]["id"], x["edge"], x["to"]["id"]) == key and x.get("job") for x in self.links.values()): sem = "PASS"
        if l["to"]["type"] == "CRITERION":
            r = self.req_of_criterion(l["to"]["id"])
            if r and (r.get("derived_from") or {}).get("scope_review") == "PASS" and l["edge"] == "realises":
                parent_c = set(r.get("criterion_trace", {}).get(l["to"]["id"], []))
                if any((l["from"]["id"], "realises", pc) in {(x["from"]["id"], x["edge"], x["to"]["id"]) for x in self.links.values() if x["validation"]["status"] == "VALIDATED"} for pc in parent_c): sem = "PASS"
        beh = "NOT_ASSESSED"
        if l["edge"] == "verifies" and l["from"]["type"] == "EVIDENCE":
            ev = self.evidence.get(l["from"]["id"]); covered = set(self.obligation_criteria(ev["obligation_id"])) if ev else set()
            if l["to"]["type"] == "CRITERION":
                r = self.req_of_criterion(l["to"]["id"]); covered |= {c for c in (r or {}).get("criterion_trace", {}) if set(r["criterion_trace"][c]) & covered}
            beh = "PASS" if ev and ev["outcome"] == "PASS" and ev["current"] and ev["signed"] and l["to"]["id"] in covered else "FAIL"
        ends = {(l["from"]["type"], l["from"]["id"], str(l["from"].get("version"))), (l["to"]["type"], l["to"]["id"], str(l["to"].get("version")))}
        rb = "PASS" if any(ends <= {(c["type"], c["id"], str(c["version"])) for c in rel["manifest"].get("contents", [])} for rel in self.db["release"].values() if rel["state"] != "FAILED") else "NOT_ASSESSED"   # both endpoints, exact membership (reviewer 2, A14)
        l["validation"].update({"status": "VALIDATED", "by": {"id": "asmh-trace-validator", "kind": "service"}, "at": "2026-12-08T00:00:00.000Z",
                                "assurance": {"structural": st, "semantic": sem, "behavioural": beh, "release_bound": rb}})
        errs = S.sr11_trace_link(l, self.edge_rules)
        if st != "PASS": errs = [f"SR-11: structural FAIL: an endpoint does not exist at that version in the controller's stores"] + errs
        if errs: l["validation"]["status"] = "REJECTED"; l["validation"]["reason"] = errs[0]
        return l["validation"]["status"]

    def controller_link_evidence(self):
        """The controller (not an agent) writes verifies links from its own signed evidence to the criteria of the evidence's obligation."""
        out = []
        for ev in self.evidence.values():
            crit = set(self.obligation_criteria(ev["obligation_id"]))
            for r in self.db["requirement"].values():                  # derived criteria verified through their parent trace
                for c, pcs in (r.get("criterion_trace") or {}).items():
                    if set(pcs) & crit and r["state"] == "APPROVED": crit.add(c)
            for c in sorted(crit):
                r = self.req_of_criterion(c)
                if not r: continue
                lid = f"L-ver-{ev['id']}-{c}-v{r['version']}"
                if lid in self.links: self.validate_link(lid); out.append(lid); continue      # append-only: an existing derived link is re-validated, never rewritten
                self.links[lid] = {"link_id": lid, "from": {"type": "EVIDENCE", "id": ev["id"], "version": str(ev.get("candidate"))}, "to": {"type": "CRITERION", "id": c, "version": str(r["version"])},
                                   "edge": "verifies", "origin": "CONTROLLER_DERIVED", "evidence": [{"method": "TEST_RESULT", "ref": ev["id"]}], "validation": {"status": "PROPOSED"}}
                self.validate_link(lid); out.append(lid)
        return out

    def replay_spike(self, aid, replay):
        a = self.art[aid]; rec = copy.deepcopy(a["record"]); rec["replay"] = replay
        if a.get("spec_digest") != self._spike_spec_digest(rec): a["status"] = "REPLAY_FAILED"; return a["status"]
        # reviewer round 7 (RV7-H07-b): the record digest above only guards against a changed stored record; the substantive check is that the
        # committed plan still defines the subtask as it was when the report was submitted.
        t = self.db["task"].get(a.get("task")) or {}
        plan = self.art[t["plan_art"]]["record"] if t.get("plan_art") else {"subtasks": []}
        node = next((x for x in plan["subtasks"] if x["id"] == rec.get("subtask_id")), None)
        if a.get("subtask_spec_digest") != self._subtask_spec_digest(node): a["status"] = "REPLAY_FAILED"; return a["status"]
        # RV10-H07-b/c: the tolerance is policy (env.spike_rel_tol_max); a replay record may only tighten it with a finite number
        a["status"] = S.derive_spike(rec, max_rel_tol=self.env.spike_rel_tol_max); a["record"] = rec; return a["status"]

    # ------------------------------------------------------------------------------------------------ run helpers
    def run_task(self, tid, outcome="complete", **ctx):
        """Drive a task from READY through lease, start and completion (couplings included)."""
        t = self.db["task"][tid]
        if t["state"] in ("PENDING", "BLOCKED"): self.fire("task", tid, "T01")
        self.fire("task", tid, "T03")
        r = t["run"]
        self.fire("execution_run", r, "R01"); self.fire("execution_run", r, "R03")
        self.fire("execution_run", r, "R04", couple=[("task", tid, "T04")], token=t["lease_token"])
        d_, ev = self.run_hook(tid, "before_context_build", {"context": t.get("context_summary", "")})   # mw.compaction_guard keeps the objective (G09)
        t["context"] = ev.get("context", "")
        return t["lease_token"]

    RETIREMENT_STEPS = ("deletion_proof", "credentials_revoked")
    def record_retirement(self, step, ref):
        """Reviewer 3 (G22): retirement steps are controller-observed evidence of the project's retirement OPERATIONS task, never project fields."""
        ops = [t for t in self.db["task"].values() if t["kind"] == "OPERATIONS" and t.get("basis", {}).get("kind") == "MAINTENANCE" and t["project"] == self.pid]
        if not ops or step not in self.RETIREMENT_STEPS: raise Rejected("semantic", [f"no retirement OPERATIONS task, or unknown step {step}"])
        op = ops[-1]
        if op["state"] not in ("RUNNING", "SUCCEEDED"): raise Rejected("state", f"retirement task {op['id']} is {op['state']}: retirement steps run inside it")   # round 4, B12
        iid = self.create_intent("TICKET", f"retire:{step}:{ref}", {"step": step, "ref": ref, "task": op["id"]}, subject=("task", op["id"]))
        if self.execute_intent(iid) != "CONFIRMED": raise Rejected("observation", f"retirement step {step} not confirmed by the executor")
        eid = self.record_evidence(op["id"], f"retire:{step}", "PASS"); self.evidence[eid]["ref"] = iid; return eid
    def checkpoint(self, tid, state, token):
        """Run checkpoint through the before_checkpoint middleware (mw.checkpoint: fencing token current, digest computed); T07 needs a
        checkpoint written at the task's current version (reviewer 3, G09: hooks run on the run path, not only in tests)."""
        t = self.db["task"][tid]
        if state is None: raise Rejected("state", "empty checkpoint state")      # token, state (RUNNING) and lease: runtime gate
        d_, ev = self.run_hook(tid, "before_checkpoint", {"token": token, "state": state})      # the runtime presents its fencing token; mw.checkpoint compares it
        if d_ == "BLOCK": raise Rejected("middleware", f"{ev} refused the checkpoint")
        t["checkpoint"] = {"task_version": t["version"], "token": t.get("lease_token"), "digest": ev.get("digest"), "seq": self.seq}; return t["checkpoint"]
    def verification_checkpoint(self, tid, state):
        """The verification job's checkpoint (T07 from VERIFYING): written by the control plane, which runs that job. Review round 10
        (RV10-H09-d): the builder's run is COMPLETED once the task is VERIFYING, so the builder's token can no longer checkpoint."""
        t = self.db["task"][tid]
        if t["state"] != "VERIFYING": raise Rejected("state", f"task {tid} is {t['state']}; the verification checkpoint needs VERIFYING")
        if state is None: raise Rejected("state", "empty checkpoint state")
        t["checkpoint"] = {"task_version": t["version"], "token": t.get("lease_token"), "digest": S.digest(state), "seq": self.seq, "by": "verification-job"}
        return t["checkpoint"]
    def index_repository(self, ref, files, interfaces=()):
        """C08 repository baseline index (brownfield): the controller indexes an existing commit."""
        if ref in self.code and self.code[ref].get("origin") != "INDEXED": raise Rejected("policy", f"J07: {ref!r} is already a {self.code[ref].get('origin')} code-store entry")
        self.code[ref] = {"files": {f: list(d) for f, d in files.items()} if isinstance(files, dict) else {f: [] for f in files}, "task": None, "origin": "INDEXED"}
        # review round 17 (RV17-J01-c): a brownfield catalogue update goes through the same comparator as any interface change. A new id is
        # added; a known id is replaced in place only when interface_change finds the change compatible under the version rule; otherwise
        # the old definition stays and the new one waits as a PENDING_REVIEW interface-contract (one definition per id, never two).
        cat = list(getattr(self, "interface_catalogue", []))
        for i in interfaces:
            new = dict(copy.deepcopy(i), origin=ref); pos = next((n for n, x in enumerate(cat) if x["id"] == new.get("id")), None)
            if pos is None: cat.append(new); continue
            verdicts, verr = self.interface_change(cat[pos], new)
            if verr or any(v != "COMPATIBLE" for v in verdicts):
                self.put_artifact("interface-contract", {"interface": new, "origin": "BROWNFIELD_REINDEX", "verdicts": verdicts, "error": verr}, status="PENDING_REVIEW")
            else: cat[pos] = new
        self.interface_catalogue = cat    # brownfield interfaces (H10)
        aid = self.put_artifact("repository-index", {"commit": ref, "files": sorted(self.code[ref]["files"])}, status="DERIVED")
        return {"artifact_id": aid, "digest": self.art[aid]["digest"]}
    def complete_run(self, tid, candidate=None, token=None):
        """Worker completion report. Reviewer round 7 (RV7-H09-c): the fencing token and the live lease are checked BEFORE any effect, and
        nothing (candidate, code snapshot, evidence currency) is changed unless the T06/R12 transition commits."""
        t = self.db["task"][tid]       # token, state and lease: runtime gate (surface._gate), before any effect
        saved = (t.get("candidate"), copy.deepcopy(self.code), {k: v["current"] for k, v in self.evidence.items()})
        try: self._complete_run(tid, t, candidate)
        except Exception:
            t["candidate"] = saved[0]; self.code = saved[1]
            for k, cur in saved[2].items(): self.evidence[k]["current"] = cur
            raise
    def _complete_run(self, tid, t, candidate):
        t["candidate"] = candidate or t.get("candidate") or S.digest(tid)[:20]
        ws = self.env.workspace.get(t["candidate"])
        if ws is not None:       # the controller snapshots the frozen candidate tree; files and imports are observed, never reported (reviewer 2, A1)
            # review round 10 (RV10-H08-a/b): paths are canonical (no '..', no absolute paths) and containment is by whole segments
            bad_p = []
            for f in ws:
                try: canon.path(f)
                except canon.BoundaryError as e: bad_p.append(str(e))
            if bad_p: raise Rejected("policy", f"candidate has invalid paths: {bad_p[:3]}")
            out_of_scope = [f for f in ws if t.get("write_scope") and not any(canon.within(f, w) for w in t["write_scope"])]
            if out_of_scope: raise Rejected("policy", f"candidate writes outside the task write scope: {out_of_scope}")
            # draft.5 (J07, store provenance): an agent-named candidate ref can never overwrite or impersonate a store entry of another
            # origin (a controller-indexed repository) or of another task; entries carry a non-forgeable origin set here, not by the agent.
            prev = self.code.get(t["candidate"])
            if prev is not None and (prev.get("origin") != "CANDIDATE" or prev.get("task") != tid):
                raise Rejected("policy", f"J07: candidate ref {t['candidate']!r} already names a {prev.get('origin', 'UNKNOWN')} code-store entry of another owner")
            self.code[t["candidate"]] = {"files": copy.deepcopy(ws), "task": tid, "origin": "CANDIDATE"}
        if t["kind"] in ("IMPLEMENTATION", "REPAIR"):            # mw.completion_gate runs on every builder completion (G09)
            d_, why = self.run_hook(tid, "before_completion", {"obligations": [o["id"] for o in self.obligation_set(t)["expected"]]})
            if d_ == "BLOCK": raise Rejected("middleware", f"{why}: completion names no obligations")
        for ev in self.evidence.values():                       # evidence of an earlier candidate is never CURRENT for the new one
            if ev["task"] == tid and ev["candidate"] != t["candidate"]: ev["current"] = False
        self.fire("execution_run", t["run"], "R12", couple=[("task", tid, "T06")], token=t["lease_token"], result={"valid": True})

    # ------------------------------------------------------------------------------------------------ gate item evidence
    def gate_item_evidence(self, gate, rid, simulated="PASS"):
        """Items the reference kernel can compute from its own state are computed; the rest (scanners, NFR measurements, staging
        smoke tests) are inputs from tools outside the control plane and are SIMULATED here (reported as such)."""
        mand = [r for r in self.db["requirement"].values() if r.get("critical")]
        tr = self.trace_report(); impl = [t for t in self.db["task"].values() if t["kind"] == "IMPLEMENTATION"]
        computed = {
            "REQ-1": all(r["state"] == "APPROVED" and not r.get("stale") for r in mand),
            "REQ-2": tr["verdict"] == "COMPLETE",
            "FUN-1": all(t["state"] == "SUCCEEDED" and t.get("obligations", {}).get("mandatory_pass") for t in impl if any(self.req_of_criterion(c) in mand for c in t.get("criteria", []))),
            # structural fix (type 4): each approval must be GRANTED and still bound to the current digest of its subject
            "CMP-1": all(approval_ok_(self, a["kind"], a["subject"]) for a in self.db["approval"].values() if a["kind"] in ("SPEC", "TEST_REVIEW") and a["subject"][0] in ("requirement", "artifact")
                         and (a["subject"][0] != "requirement" or self.db["requirement"][a["subject"][1]]["state"] == "APPROVED")),
            "SUP-1": bool(self.db["release"][rid]["manifest"].get("signed") and self.db["release"][rid]["manifest"].get("provenance")),
            "APV-1": self.product_validation_ok(self.release_subject(rid), "RELEASE_CANDIDATE"),
            "APV-2": not self.open_mandatory_defects(self.release_subject(rid)),
            "APV-3": self.product_validation_ok(self.release_subject(rid), "STAGING"),
        }
        out = {}
        for i in gate["items"]:
            if i["id"] in computed: out[i["id"]] = "PASS" if computed[i["id"]] else "FAIL"; self.gate_sources[i["id"]] = "COMPUTED"
            else: out[i["id"]] = simulated; self.gate_sources[i["id"]] = "SIMULATED_INPUT"
        return out

    # ------------------------------------------------------------------------------------------------ policy and middleware
    def policy_allow(self): return getattr(self, "_allow", set())
    def default_manifest(self):
        return {"entries": [{"id": b["id"], "hook": b["hook"], "version": b.get("version", "1.0.0"), "mode": "BLOCKING", "protected": True, "enforcement_site": "CONTROL_PLANE",
                             "scope": "ORG", "digest": b.get("digest"), "order": n, "may_mutate": b["id"] in ("mw.secret_scan", "mw.compaction_guard")}
                            for n, b in enumerate(self.middleware_baseline["mandatory"])]}

    def run_hook(self, task_id, hook, event):
        """Execute the run's middleware at one lifecycle hook (G09): mandatory entries first in baseline order, outside the worker.
        Returns (decision, event'): ALLOW, MODIFY (event rewritten) or BLOCK (reason)."""
        t = self.db["task"][task_id]; man = t.get("middleware_manifest") or self.default_manifest()
        ev = copy.deepcopy(event); decision = "ALLOW"; self.hook_log = getattr(self, "hook_log", [])
        for e in sorted([x for x in man["entries"] if x["hook"] == hook], key=lambda x: (not x["protected"], x.get("order", 99))):
            mid = e["id"]; res = "ALLOW"
            if mid == "mw.policy":      # canonical comparison on both sides (round 10 INFO: 'Evil_Pkg' vs 'evil-pkg')
                dk = {canon.deny_key(x) if not isinstance(x, tuple) else tuple(map(canon.deny_key, x)) for x in self.policy_deny}
                if canon.deny_key(ev.get("tool")) in dk or (canon.deny_key(ev.get("tool")), canon.deny_key(ev.get("target"))) in dk: res = "BLOCK"
            elif mid == "mw.budget" and t.get("spent", 0) + ev.get("estimated_cost", 0) > t.get("budget", 1.0): res = "BLOCK"
            elif mid == "mw.secret_scan" and "SECRET" in json.dumps(ev): ev = json.loads(re.sub(r"SECRET[-_A-Za-z0-9]*", "[REDACTED]", json.dumps(ev))); res = "MODIFY"
            elif mid == "mw.completion_gate" and not ev.get("obligations"): res = "BLOCK"
            elif mid == "mw.compaction_guard" and t["objective"] not in ev.get("context", ""): ev["context"] = t["objective"] + "\n" + ev.get("context", ""); res = "MODIFY"
            elif mid == "mw.checkpoint":
                if not self._token_ok(ev.get("token"), t.get("lease_token")): res = "BLOCK"
                else: ev["digest"] = S.digest(ev.get("state")); ev["fencing_token"] = t["lease_token"]
            self.hook_log.append((task_id, hook, mid, res))
            if hook == "before_tool_call" and mid == "mw.policy" and res != "BLOCK": self.emit("tool.call", "task", task_id, tool=ev.get("tool"), target=ev.get("target"))
            if res == "BLOCK": self.emit("middleware.blocked", "task", task_id, hook=hook, entry=mid); return "BLOCK", mid
            if res == "MODIFY": decision = "MODIFY"
        return decision, ev


# Draft.4 structural fix: one trust boundary for the whole kernel (surface.py). Every public method is classified; agent-reachable
# (RUNTIME) calls pass a single gate; every entry point types and canonicalises its parameters and is atomic.
from . import surface as _surface
_surface.install(Kernel, Rejected)
