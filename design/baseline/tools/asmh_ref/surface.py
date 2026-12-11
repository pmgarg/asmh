"""Trust boundary of the reference kernel (draft.4 structural fix, root-cause types 1 and 2).

Why this exists. Review rounds 7 to 9 found 47 bypasses. Most were of one kind: an operation that did not make a check that a sibling
operation made (checkpoint without the lease check that submit had; renew_lease without the length cap; complete_run changing state
before the token check; a boolean accepted as a token). The checks lived inside each operation, so every new or overlooked operation was
a new hole. This module moves them to ONE place, applied to the whole class, and makes the classification itself testable:

* SURFACE classifies EVERY public method of Kernel. `install()` refuses to start if a public method is unclassified, and the structural
  tests (STR-01) fail if one is added without a classification.
* RUNTIME methods are the only ones an agent can reach (they mirror the /v1/runs/... operations of the control-plane API, OpenAPI tag
  `runtime`; STR-01 checks the mapping both ways). Every RUNTIME call passes the same gate BEFORE its body runs: the task exists, it is
  in a state the operation allows, the token is an integer equal to the current lease token, and the lease has not expired.
* HUMAN methods are reached through the session-authenticated API; each takes a session and the principal comes from it.
* CONTROLLER and ENGINE methods run inside the control plane. Their parameters are still typed and canonicalised here, because their
  values often come from agent output or tool output (job logs, reports, workspaces).
* QUERY methods must not change state (STR-04 checks this for every one of them).
* INTERNAL methods are store primitives and handlers that are reachable only through submit (commit_*) or fire (eff_*). Calling them
  directly is equivalent to editing the controller's database and is outside the threat model.
* Every RUNTIME, HUMAN, CONTROLLER and ENGINE call is atomic: if it raises, ALL kernel state (not only the state machines) is restored,
  so a refused call can never leave a partial effect (STR-03 checks this generically).
* Every declared scalar parameter is converted by canon.py; a value of the wrong type or one that has no canonical form is refused
  (layer "boundary") before the body runs (STR-02 fuzzes every declared parameter of every entry point).
"""
import copy, functools, inspect

from . import canon

RUNTIME, HUMAN, CONTROLLER, ENGINE, QUERY, INTERNAL = "RUNTIME", "HUMAN", "CONTROLLER", "ENGINE", "QUERY", "INTERNAL"
ATOMIC = (RUNTIME, HUMAN, CONTROLLER, ENGINE)
import os as _os
_AUDIT = set() if _os.environ.get("ASMH_SURFACE_AUDIT") else None     # development aid: log type mismatches instead of refusing


# ------------------------------------------------------------------------------------------------ parameter types
class P:
    """Parameter type: `conv(K, value) -> canonical value` or raise canon.BoundaryError. `fuzz` lists wrong values STR-02 must see refused."""
    def __init__(self, name, conv, fuzz=(), sample=None):
        self.name, self.conv, self.fuzz, self.sample = name, conv, tuple(fuzz), sample
    def __repr__(self): return self.name

_BAD_SCALARS = (True, 1.5, "1", None, [], {})


def Int(lo=None, hi=None):
    return P(f"Int[{lo},{hi}]", lambda K, v: canon.strict_int(v, lo, hi), fuzz=(True, False, 1.0, "1", None, [1]) + ((lo - 1,) if lo is not None else ()) + ((hi + 1,) if hi is not None else ()))


def Num(lo=None, hi=None):
    return P(f"Num[{lo},{hi}]", lambda K, v: canon.strict_number(v, lo, hi), fuzz=(True, "1", None, float("nan"), float("inf")) + ((lo - 1,) if lo is not None else ()))


Token = P("Token", lambda K, v: canon.strict_int(v, 0, None, "fencing token"), fuzz=(True, False, 1.0, "1", None, -1, [1]))
Bool = P("Bool", lambda K, v: canon.strict_bool(v), fuzz=(1, 0, "true", None))
Text = P("Text", lambda K, v: canon.strict_text(v), fuzz=(1, None, [], {}, b"x"))
Session = P("Session", lambda K, v: canon.strict_text(v, "session"), fuzz=(1, None, [], True))
Obj = P("Obj", lambda K, v: v if isinstance(v, dict) else (_ for _ in ()).throw(canon.BoundaryError(f"expected an object, got {type(v).__name__}")), fuzz=(1, "x", None, []))
Any = P("Any", lambda K, v: v)                    # structure checked inside (schema or semantic rule); listed in ANY_JUSTIFIED


def NumMap():
    """An object whose values are finite numbers (metrics from a job log; RV10-H01-a: NaN and infinity are refused)."""
    def conv(K, v):
        if not isinstance(v, dict): raise canon.BoundaryError(f"expected an object of numbers, got {type(v).__name__}")
        for k, x in v.items():
            canon.strict_text(k, "metric name"); canon.strict_number(x, what=f"metric {k}")
        return v
    return P("NumMap", conv, fuzz=(1, "x", [], {"p95": float("nan")}, {"p95": float("inf")}, {"p95": "31"}, {"p95": True}))


def Record(required, optional=None):
    """A nested data record with a closed set of keys, each typed (RV10-H02-a: an unknown key such as 'abstained' is refused, never
    silently ignored). `required` and `optional` map key -> P."""
    optional = optional or {}
    def conv(K, v):
        if not isinstance(v, dict): raise canon.BoundaryError(f"expected a record, got {type(v).__name__}")
        extra = sorted(set(v) - set(required) - set(optional))
        if extra: raise canon.BoundaryError(f"unknown keys {extra} (allowed: {sorted(set(required) | set(optional))})")
        miss = sorted(set(required) - set(v))
        if miss: raise canon.BoundaryError(f"missing keys {miss}")
        return {k: (required.get(k) or optional.get(k)).conv(K, x) for k, x in v.items()}
    return P(f"Record{sorted(required)}", conv, fuzz=(1, "x", [], {**{k: 0 for k in required}, "unexpected": 1}))


def Opt(t):
    return P(f"Opt[{t.name}]", lambda K, v: None if v is None else t.conv(K, v), fuzz=tuple(x for x in t.fuzz if x is not None))


def Seq(t=None):
    def conv(K, v):
        if isinstance(v, (str, bytes, dict)) or not isinstance(v, (list, tuple, set, frozenset)):
            raise canon.BoundaryError(f"expected a list, got {type(v).__name__}")
        return type(v)(t.conv(K, x) for x in v) if t is not None and not isinstance(v, (set, frozenset)) else v
    return P(f"Seq[{t.name if t else ''}]", conv, fuzz=("abc", 1, None, {"a": 1}))


def Enum(*allowed):
    return P(f"Enum{list(allowed)}", lambda K, v: canon.enum(v, set(allowed)), fuzz=(1, None, "NOT_A_MEMBER", True))


def Choice(*allowed):
    """Exact-match choice (values that are stored verbatim)."""
    return P(f"Choice{list(allowed)}", lambda K, v: v if isinstance(v, str) and v in allowed else (_ for _ in ()).throw(canon.BoundaryError(f"{v!r} not in {list(allowed)}")), fuzz=(1, None, "NOT_A_MEMBER", True))


def Id(where):
    """An identifier that must name an existing record: a machine entity, an artifact ('artifact') or evidence ('evidence')."""
    def conv(K, v):
        canon.ident(v, f"{where} id")
        store = K.art if where == "artifact" else K.evidence if where == "evidence" else K.db[where]
        if v not in store: raise canon.BoundaryError(f"no {where} {v!r}")
        return v
    return P(f"Id[{where}]", conv, fuzz=(1, None, True, "", "nope_0000", " x", "x​"))


def NewId():
    return P("NewId", lambda K, v: canon.ident(v), fuzz=(1, None, "", "a b", "x​"))


Path = P("Path", lambda K, v: canon.path(v), fuzz=(1, None, "", "/etc/passwd", "a/../../b", "C:x"))
Url = P("Url", lambda K, v: (canon.url(v), v)[1], fuzz=(1, None, "", "http://", "http://[::1"))      # must be canonicalisable; body canonicalises for decisions
Machine = P("Machine", lambda K, v: v if v in K.MACHINES else (_ for _ in ()).throw(canon.BoundaryError(f"unknown machine {v!r}")), fuzz=(1, None, "nope"))
Subject = P("Subject", lambda K, v: v if (isinstance(v, tuple) and len(v) in (2, 3) and all(isinstance(x, str) for x in v)) else (_ for _ in ()).throw(canon.BoundaryError(f"subject must be a (type, id) pair, got {v!r}")), fuzz=(1, None, "artifact", ["artifact", "x"], ("artifact",)))


# ------------------------------------------------------------------------------------------------ the classification
def R(_task, _token, _states, **params):
    return {"class": RUNTIME, "task": _task, "token": _token, "states": set(_states), "params": params}


def H(**params): return {"class": HUMAN, "params": params}
def C(**params): return {"class": CONTROLLER, "params": params}
def Q(**params): return {"class": QUERY, "params": params}
def E(**params): return {"class": ENGINE, "params": params}


SURFACE = {
    # ---- RUNTIME: the only operations an agent (a run holding a lease) can call. API operation in `api`.
    "submit":        dict(R("task_id", "token", {"RUNNING"}, task_id=Id("task"), kind=Text, body=Obj, token=Token, role=Opt(Text)), api="POST /v1/runs/{runId}/proposals"),
    "renew_lease":   dict(R("tid", "token", {"RUNNING"}, tid=Id("task"), token=Token, ttl=Opt(Int(1, 50))), acts=False, api="POST /v1/runs/{runId}/heartbeat"),
    "checkpoint":    dict(R("tid", "token", {"RUNNING"}, tid=Id("task"), state=Any, token=Token), acts=False, api="POST /v1/runs/{runId}/events"),
    "tool_fetch":    dict(R("tid", "token", {"RUNNING"}, tid=Id("task"), url=Url, token=Token), api="POST /v1/runs/{runId}/permission"),
    "complete_run":  dict(R("tid", "token", {"RUNNING"}, tid=Id("task"), candidate=Opt(Text), token=Token), acts=False, api="POST /v1/runs/{runId}/result"),
    # ---- HUMAN: session-authenticated API operations; the principal and roles come from the session and the registry.
    "login":               H(pid=Text, credential=Text),
    "grant":               H(aid=Id("approval"), session=Session, roles=Seq(Text)),
    "accept_change_request": H(summary=Text, session=Session),
    "register_calibration_items": H(items=Seq(), session=Session),
    "answer_consultation": H(cid=Id("artifact"), choice=Text, session=Session, changes_scope=Bool),
    "human_review_decide": H(score_aid=Id("artifact"), verdict=Enum("PASS", "FAIL", "ABSTAIN"), session=Session, roles=Seq(Text)),
    "set_depth":           H(level=Int(0, 3), session=Session),
    "resolve_mismatch":    H(intent_id=Id("side_effect_intent"), observed=Any, observation_ref=Text, session=Session),
    # ---- ENGINE: the transition engine (human triggers are authenticated inside, see Kernel._authenticate).
    "fire":     E(m=Machine, i=Text, tid=Text, couple=Seq()),
    "try_fire": E(),
    # ---- CONTROLLER: control-plane operations. Values from agent or tool output are typed here and checked again inside.
    "register_principal": C(pid=NewId(), roles=Seq(Text), typ=Choice("human", "service")),
    "propose_requirement_version": C(old_id=Id("requirement"), statement=Text, author=Text, n_criteria=Int(1, 100)),
    "create_intent":      C(kind=Text, target=Text, params=Obj, subject=Opt(Subject)),
    "execute_intent":     C(iid=Id("side_effect_intent")),
    "reconcile":          C(iid=Id("side_effect_intent")),
    "release_intent":     C(rid=Id("release"), kind=Text),
    "request_approval":   C(kind=Text, subject=Subject, requested_by=Text, author=Opt(Text), approver_role=Opt(Text)),
    "create_escalation":  C(m=Machine, i=Text, reason=Text),
    "register_trajectory_constraint": C(c=Obj),
    "trajectory_gate":    C(task_id=Id("task")),
    "trajectory_check":   C(constraints=Seq(), task_id=Opt(Id("task"))),
    "plan_cycle":         C(candidates=Seq(), policy=Obj),
    "authorise_merge":    C(mr_aid=Id("artifact")),
    "calibrate_judge":    C(family=Text, judge=Obj, confusion=Record({k: Int(0) for k in ("tp", "fn", "fp", "tn")}, {"abstain": Int(0)}),
                            thresholds=Obj, calibration_set=Obj, valid_for=Int(1, 36500)),   # round 21: the 1..90 policy is checked in the body, so a run outside it is recorded
    "scope_rubric":       C(),
    "compare_architectures": C(alternatives=Seq(), basis=Id("artifact"), weights=Opt(Obj)),
    "freeze_architecture_basis": C(constraints=Seq(), weights=Opt(Obj), quality_targets=Opt(Obj)),
    "record_feasibility_check": C(constraint_id=Text, outcome=Enum("PASS", "FAIL"), method=Text, compilation=Id("artifact")),
    "register_runtime_manifest": C(manifest=Obj, session=Opt(Session), reason=Opt(Text)),     # draft.6 (K08): a replacement needs a human decision
    "attest_obligations": H(obligations=Seq(Obj), session=Session),     # review round 23 (K07-a): QA authorship by attestation
    "record_diagnosis": C(task_id=Text, labels=Seq(Record({"label": Text, "confidence": Num(0, 1)}, {"evidence": Seq(Text), "source": Text, "taxonomy": Text})), session=Opt(Session), contract_unmeetable=Opt(Bool)),   # review round 23 (P25)
    "reintegrate_merge_request": C(mr_aid=Text),                       # draft.6 r2 integration walk-through
    "request_dependency_review": C(ecosystem=Text, name=Text, version=Text, integrity_hash=Text, requested_by=Text, scope=Opt(Text)),   # review round 23 (P17 ASK)
    "classify_increment": H(scope=Text, classification=Enum("RUNNABLE", "NON_RUNNABLE_FOUNDATION"), reason=Text, session=Session),   # draft.6 (K04)
    "increment_class":    Q(task_id=Text),
    "merge_needs_product_validation": Q(task_id=Text),
    "undeclared_dependencies": Q(task_id=Text),
    "accept_constraint": H(aid=Text, session=Session, applies_to=Opt(Seq(Text))),
    "run_constraint_checks": C(task_id=Text, tree=Opt(Text)),
    "record_constraint_check": H(cid=Text, mr_aid=Text, outcome=Text, session=Session),
    "merge_decision": Q(mr_aid=Text),
    "classify_import": Q(file=Text, imp=Text, known=Obj),
    "provided_modules": Q(ecosystem=Opt(Text), name=Text),
    "dep_key": Q(ecosystem=Opt(Text), module=Text),
    "vendored_files": Q(files=Obj),
    "dependency_problems": Q(files=Obj, lock=Opt(Obj)),
    "release_tree_decision": Q(stage=Text, rid=Opt(Text)),
    "merge_reconciliation_state": Q(iid=Text),
    "open_incidents": Q(),
    "review_deployed_releases": C(),
    "operations_review": C(),
    "serving_release": Q(),
    "serving_history": Q(),
    "previous_serving": Q(),
    "repair_candidate": Q(rid=Text, inc=Obj),
    "dependency_lock": Q(files=Obj),
    "record_merged_constraint_check": H(cid=Text, merge_iid=Text, outcome=Text, session=Session),
    "resolve_merge_mismatch": H(iid=Text, session=Session),
    "resolve_incident": H(inc_id=Text, session=Session),
    "install_harness_candidate": C(aid=Text, built_digest=Text),
    "failure_key": Q(task_id=Text),
    "current_failure_diagnosis": Q(task_id=Text),
    "import_name": Q(n=Text),
    "obligation_digest":  Q(o=Obj),
    "constraint_graph":   Q(task_id=Text, tree=Opt(Text)),                                          # review round 23 (P13 wired)                                                 # review round 23 (K07-a)
    "triage_failure":     H(ticket_id=Id("artifact"), classification=Enum("IMPLEMENTATION_ERROR", "SPEC_GAP", "RIGID_CHECK", "FLAKY"), reason=Text, session=Session),   # draft.6 (P09)
    "hand_review_input":  C(job_id=Id("task"), input_class=Enum("TESTS", "IMPLEMENTATION", "SPECIFICATION", "REFERENCE"), ref=Text),                          # draft.6 (P09)
    "validate_product":   C(subject=Text, stage=Enum("INCREMENT", "MERGE_CANDIDATE", "RELEASE_CANDIDATE", "STAGING", "PRODUCTION_HEALTH")),
    "close_defect_ticket": H(aid=Id("artifact"), session=Session, reason=Text),      # review round 16: a human decision
    "create_release":     C(build=Obj),
    "run_staging_checks": C(rid=Id("release")),
    "nversion_open":      C(group=NewId(), metrics=Seq(), budget_usd=Num(0, None), criteria=Seq()),
    "nversion_add":       C(group=Text, task_id=Id("task"), workspace=Path),
    "nversion_select":    C(group=Text),
    "evaluate_harness_candidate": C(change_files=Seq(), budget_usd=Num(0, None), change_manifest=Opt(Seq(Obj))),
    "record_compat_analysis": E(interface_id=Text, old_digest=Text, new_digest=Text, analyzer_class=Text, tool=Text, tool_version=Text, verdict=Text, report_ref=Text),   # draft.6 (K06)
    "accept_adr":         C(aid=Id("artifact")),
    "freeze_paper_contract": C(aid=Id("artifact")),
    "derive_reproduction": C(rec=Any, contract_aid=Id("artifact")),
    "propose_repair_ticket": C(ticket=Obj, code_ref=Text, unit_files=Obj, task_id=Id("task")),
    "admit_repair_ticket": C(aid=Id("artifact")),
    "record_replay":      C(rec=Obj, contract_aid=Id("artifact"), task_id=Text),
    "regression_run":     C(task_id=Id("task")),
    "controller_create_job": C(assurance_type=Text, subject=Any, criteria=Seq(), profile=Opt(Text)),
    "record_evidence":    C(task_id=Id("task"), obligation_id=Text, outcome=Enum("PASS", "FAIL", "ERROR", "INCONCLUSIVE"), channel=Choice("CONTROLLER_OBSERVED", "CANDIDATE_REPORTED", "SYSTEM"), criteria=Seq(), signed=Bool, metrics=Opt(NumMap())),
    "validate_link":      C(link_id=Text),
    "controller_link_evidence": C(),
    "replay_spike":       C(aid=Id("artifact"), replay=Obj),
    "run_task":           C(tid=Id("task"), outcome=Text),
    "record_retirement":  C(step=Text, ref=Text),
    "index_repository":   C(ref=NewId(), files=Any, interfaces=Seq()),
    "gate_item_evidence": C(gate=Obj, rid=Id("release"), simulated=Enum("PASS", "FAIL")),
    "run_hook":           C(task_id=Id("task"), hook=Text, event=Obj),
    "implementation_states": C(),
    "interface_change": Q(old=Obj, new=Obj),         # read-only: derives the per-part verdicts (semantic.signature_change_verdicts, compat.compare); callers record them
    # ---- QUERY: read-only (STR-04).
    "active_runtime_manifest": Q(), "current_product_validation": Q(subject=Text, stage=Text), "product_validation_ok": Q(subject=Text, stage=Text),
    "release_subject": Q(rid=Id("release")), "open_mandatory_defects": Q(subject=Opt(Text)),
    "get": Q(m=Machine, i=Text), "digest_of": Q(subject=Subject), "arts": Q(typ=Text), "task_run_ok": Q(t=Obj),
    "pair_consistent": Q(m=Machine, e=Obj, pm=Machine, pe=Obj), "machine_of": Q(tid=Text), "approved_reqs": Q(), "obligation_set": Q(task=Obj),
    "current_compilation": Q(), "approved_criteria": Q(), "trace_report": Q(), "platform_constraints": Q(),
    "report_claims_digest": Q(report=Obj, ledger=Obj), "report_version_digest": Q(aid=Id("artifact")), "capability_criteria": Q(name=Opt(Text)),
    "judge_calibrated": Q(family=Text, job=Opt(Obj)), "derive_depth": Q(), "depth": Q(), "req_of_criterion": Q(c=Text),
    "evidence_ref_ok": Q(ref=Text, digest=Opt(Text), job=Opt(Obj)), "evidence_kind_ok": Q(kind=Text, ref=Text, job=Opt(Obj)), "obligation_criteria": Q(oid=Text), "policy_allow": Q(), "default_manifest": Q(),
    "principal_of": Q(session=Session), "roles_of": Q(pid=Text, asserted=Seq()), "subtask_spec": Q(), "unit_spec": Q(),
    "capability_status": C(),
    "verify_integration": C(mr_aid=Id("artifact")),
    "current_integration": Q(mr_aid=Id("artifact")),
    "judge_qualification": Q(family=Text, job=Opt(Obj)),
    "revoke_judge_calibration": C(aid=Id("artifact"), reason=Text),
    "verification_checkpoint": C(tid=Id("task"), state=Any),            # RV10: writes cap status and was_verified, so CONTROLLER, not QUERY
    # ---- INTERNAL: store primitives; commit_* (reached only through submit) and eff_* (reached only through fire) are internal by prefix.
    "nid": {"class": INTERNAL}, "tick": {"class": INTERNAL}, "create": {"class": INTERNAL}, "emit": {"class": INTERNAL},
    "put_artifact": {"class": INTERNAL}, "effect": {"class": INTERNAL}, "check": {"class": INTERNAL}, "semantic": {"class": INTERNAL},
    "rule": {"class": INTERNAL}, "derive_source": {"class": INTERNAL}, "resolve": {"class": INTERNAL}, "schema_errors": {"class": INTERNAL},
}
INTERNAL_PREFIXES = ("commit_", "eff_")

# Parameters typed Any: the value is a structure that is validated where it is used. Each needs a reason (STR-01 checks the list).
ANY_JUSTIFIED = {
    ("checkpoint", "state"): "opaque run state; only its digest is stored (mw.checkpoint)",
    ("verification_checkpoint", "state"): "opaque verification-job state; only its digest is stored",
    ("resolve_mismatch", "observed"): "observation compared with the intent's expected value by the reconciler",
    ("controller_create_job", "subject"): "a (type, id) subject or a candidate ref; resolved by _subject_digest",
    ("derive_reproduction", "rec"): "a stored replay-record id; a bare dict is accepted but never REPRODUCED (no expert acceptance)",
    ("index_repository", "files"): "file list or file -> imports map from the repository indexer",
}


def classify(name):
    if name in SURFACE: return SURFACE[name]["class"]
    if name.startswith(INTERNAL_PREFIXES): return INTERNAL
    return None


def public_methods(cls):
    return sorted(n for n, f in inspect.getmembers(cls, predicate=inspect.isfunction) if not n.startswith("_"))


# ------------------------------------------------------------------------------------------------ whole-kernel snapshot
STATIC = {"root", "C", "sm", "pk", "T", "ops", "caps", "edge_rules", "gates", "V", "reg", "gen", "deployed_phase", "middleware_baseline",
          "PRED", "P", "env", "_depth", "_surface_calls"}
APPEND_ONLY = {"log", "hook_log"}                 # truncated to their length at the snapshot
DIAGNOSTIC = {"rejections", "pred_eval", "rules_applied", "_refused_evidence"}      # kept: they record that something was refused or evaluated


def snapshot(K):
    st = {k: copy.deepcopy(v) for k, v in vars(K).items() if k not in STATIC | APPEND_ONLY | DIAGNOSTIC}
    return st, {k: len(getattr(K, k)) for k in APPEND_ONLY if hasattr(K, k)}


def restore(K, snap):
    st, lens = snap
    for k in [k for k in vars(K) if k not in STATIC | APPEND_ONLY | DIAGNOSTIC and k not in st]: delattr(K, k)
    for k, v in st.items():
        cur = getattr(K, k, None)
        if isinstance(cur, dict) and isinstance(v, dict) and k == "db":
            for m in cur: _inplace_dict(cur[m], v[m])
        elif isinstance(cur, dict) and isinstance(v, dict): _inplace_dict(cur, v)
        elif isinstance(cur, list) and isinstance(v, list): cur[:] = v
        else: setattr(K, k, v)
    for k, n in lens.items(): del getattr(K, k)[n:]


def _inplace_dict(cur, snap):
    """Restore in place so that references held by callers (task dicts) stay valid."""
    for k in list(cur):
        if k not in snap: del cur[k]
    for k, v in snap.items():
        if k in cur and isinstance(cur[k], dict) and isinstance(v, dict): _inplace_dict(cur[k], v)
        else: cur[k] = v


def state_digest(K):
    """Digest of all mutable kernel state (used by STR-03/04 and the stateful tests): a refused call must leave it unchanged."""
    import json, hashlib
    def j(x):
        if isinstance(x, dict): return {repr(k) if not isinstance(k, str) else k: j(v) for k, v in x.items()}
        if isinstance(x, (list, tuple)): return [j(v) for v in x]
        if isinstance(x, (set, frozenset)): return sorted(repr(v) for v in x)
        return x
    st, lens = snapshot(K)
    return hashlib.sha256(json.dumps(j([st, lens]), sort_keys=True, default=repr).encode()).hexdigest()


# ------------------------------------------------------------------------------------------------ the gate
def _gate(K, spec, args):
    """The single runtime gate (C02 fencing, H09 lease expiry) applied to EVERY agent-reachable call before its body runs."""
    Rejected = K._Rejected
    t = K.db["task"][args[spec["task"]]]
    # a run's authority is (task state, lease token): a task outside the allowed states holds no live lease, so both are fencing failures
    if t["state"] not in spec["states"]:
        raise Rejected("fencing", [f"task {t['id']} is {t['state']}; this runtime call needs {sorted(spec['states'])} and a live lease"])
    if not K._token_ok(args[spec["token"]], t.get("lease_token")):
        raise Rejected("fencing", [f"token {args[spec['token']]!r} is not the current lease token of {t['id']}"])
    K._lease_live(t)          # one definition of lease expiry (H09), used here and by the pre-commit recheck in submit
    # review round 10 (RV10-H09-d/g): the run must still be live. A finished run (COMPLETED, CANCELLED, ...) holds no authority even while
    # the task's lease has not been released, and a run being cancelled may only report back (checkpoint, completion), not act.
    r = K.db["execution_run"].get(t.get("run")); rs = r["state"] if r else None
    if rs in K.RUN_TERMINAL:
        raise Rejected("fencing", [f"run of {t['id']} is {rs}; a finished run holds no authority"])
    if rs == "CANCELLING" and spec.get("acts", True):
        raise Rejected("fencing", [f"run of {t['id']} is CANCELLING; only checkpoint and completion are accepted"])


def _wrap(name, spec, fn):
    sig = inspect.signature(fn)
    cls = spec["class"]

    @functools.wraps(fn)
    def w(K, *a, **kw):
        outer = getattr(K, "_depth", 0) == 0
        if not outer or cls not in ATOMIC + (QUERY,):
            return fn(K, *a, **kw)
        Rejected = K._Rejected
        try: b = sig.bind(K, *a, **kw)
        except TypeError as e: raise Rejected("boundary", [f"{name}: {e}"])
        b.apply_defaults()
        args = dict(b.arguments)
        for p, typ in ({} if globals().get("_NT_UNTYPED") else spec.get("params", {})).items():
            if p not in args: continue
            try: args[p] = typ.conv(K, args[p])
            except canon.BoundaryError as e:
                if _AUDIT is not None: _AUDIT.add((name, p, type(args[p]).__name__, repr(args[p])[:60])); continue
                K.rejections.append(("boundary", name, p, str(e))); raise Rejected("boundary", [f"{name}.{p}: {e}"])
        if cls == RUNTIME: _gate(K, spec, args)
        if cls == HUMAN and "session" in spec.get("params", {}):      # the single human gate: the session is authenticated before the body runs
            K.principal_of(args["session"])
        K._surface_calls = getattr(K, "_surface_calls", 0) + 1
        snap = snapshot(K) if cls in ATOMIC else None
        K._refusal_settlements = []
        K._depth = 1
        try:
            call = {k: v for k, v in args.items() if k != "self"}
            pos = [call.pop(p.name) for p in list(sig.parameters.values())[1:] if p.kind == p.VAR_POSITIONAL and p.name in call]
            kwx = {}
            for p in list(sig.parameters.values())[1:]:
                if p.kind == p.VAR_KEYWORD and p.name in call: kwx = call.pop(p.name)
            return fn(K, *(pos[0] if pos else ()), **call, **kwx)
        except BaseException:
            # review round 21 (RV21-J04-a/b), structural: evidence of a REFUSED attempt (Kernel._record_refused_attempt) survives the
            # rollback; everything else the call did is undone. Only records of the resolved evidence types can be kept this way.
            settle = list(getattr(K, "_refusal_settlements", []) or [])
            keep = list(getattr(K, "_refused_evidence", []) or []); ids_now = dict(getattr(K, "ids", {}) or {})
            if snap is not None: restore(K, snap)
            if keep and snap is not None:
                for a in keep: K.art[a["id"]] = a; K.emit("artifact.versioned", "artifact", a["id"], type=a["type"], refused_attempt=True)
                for k_, v_ in ids_now.items(): K.ids[k_] = max(K.ids.get(k_, 0), v_)
            K._refused_evidence = []
            # round 6 (RV27-INT-f): a refusal that settles an intent (I01 refused -> I08 ABORTED) keeps that settlement after the rollback
            K._refusal_settlements = []
            if snap is not None:
                for f_ in settle: f_()
            raise
        finally:
            K._depth = 0
    w.__surface__ = spec
    return w


def install(Kernel, Rejected):
    """Wrap every classified public method; refuse to start if any public method is unclassified (fail closed)."""
    missing = [n for n in public_methods(Kernel) if classify(n) is None]
    if missing: raise RuntimeError(f"unclassified public kernel methods (add them to surface.SURFACE): {missing}")
    stale = [n for n in SURFACE if not hasattr(Kernel, n)]
    if stale: raise RuntimeError(f"surface entries without a kernel method: {stale}")
    Kernel._Rejected = staticmethod(lambda layer, reasons: Rejected(layer, reasons))
    for n, spec in SURFACE.items():
        f = getattr(Kernel, n)
        if isinstance(inspect.getattr_static(Kernel, n), (staticmethod, classmethod)): continue      # pure functions: no kernel state
        if getattr(f, "__surface__", None) is None and spec["class"] != INTERNAL and inspect.isfunction(f):
            setattr(Kernel, n, _wrap(n, spec, f))
    return Kernel
