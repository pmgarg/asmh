"""Checkpoint 27, finding CP26-03 (FR-POL-08 / CR-0027, FR-POL-05): one common fail-closed run admission barrier.

The checkpoint 26 independent re-review found (section 4, CP26-03):

1. `RejectionLimitSuspension.bound_limit` trusted any well-formed same-run projection: the reviewer's probe with three
   denials and a binding of limit 3 answered reached=True, with a well-formed binding of 99 reached=False
   ("LIMIT [(3, 3, True), (99, 99, False)]").
2. B's PEP executed an ALLOW/MODIFY before it looked at the run's denials: with three logged denials a distinct ALLOW
   through `PolicyEnforcementPoint.enforce` returned EXECUTED ("PEP at limit EXECUTED").
3. Only the run endpoints refused a run at its limit; the plane's dependency controller (its own PEP) and the model
   gateway's budget reservation (BudgetLedger.reserve) admitted new work in the window before T07, and after a crash
   between the denial and the suspension.
4. FR-POL-05 (SRS line 780: "the action shall wait (the run SUSPENDED if it cannot continue) until the request is
   granted, denied or expires; expiry shall count as deny"): an ASK nobody answered only became a DENY at the run's
   NEXT decision; a run that could not continue was never suspended.

The correction (asmh.sched.run_admission.RunAdmission, composed by ControlPlane): every new action of a run is decided
in B's decision log, and the barrier is evaluated in the SAME transaction as the log write (PolicyEngine._log): a run
that is stopped gets no ALLOW/MODIFY/ASK logged, and the DENY that reaches the run's limit commits together with the
run's write-once stop record (record:run_admission_stop). The PEP checks the barrier before deciding and again
immediately before it executes; every model reservation checks it inside the reservation's transaction
(BudgetLedger.reserve); the run endpoints use it. Settling, releasing and cancelling in-flight work are not admissions
and are never refused. The run's limit binding (record:rejection_limit) is trusted only as a write-once first version
written by the control plane's service identity, whose event matches its own hash and the chain link after it, whose
projection equals that event, and whose run, task and project are the committed run's; anything else stops the run.
An ASK whose approval expired while the run was still waiting for it (no own decision of the run since) is turned
into the run's DENY and the run is suspended (K2 T07, cause approval.ask) by the plane's maintenance job, without any
further decision of the run.
"""
from __future__ import annotations

import json
import sqlite3
import threading

import pytest

from asmh.core.api import (Conflict, PolicyDenied, SqliteStateStore, ValidationError, new_id, record_digest, thaw)
from asmh.core.eventlog import event_hash
from asmh.policy.api import PLATFORM_DENIAL_LIMIT, platform_cause
from tests.dev.policy_fixtures import signed_answer
from tests.dev.k1_support import BUNDLE_DIGEST, POLICY_BUNDLE
from tests.dev.test_cp26_pol08_suspension import (ALLOWED, DENIED, WORK, ask, backup, denials, settle,
                                                  suspensions)
from tests.dev.test_integration_flow import (DIRECTORY, OWNER, RUN_KEYS, Clock, Platform, _b2_call, _policy_engine,
                                             run_task, to_implementation)
from tests.dev.test_run_permissions import ask_bundle  # noqa: F401  (session fixture: base bundle + shell ASK)

STOP = "record:run_admission_stop"
LIMIT = "record:rejection_limit"
SVC = {"id": "asmh-control-plane", "kind": "service"}
TASK_BUDGET = {"tokens": 60000, "cost_usd": 1.0, "wall_seconds": 36000}
SHELL = ("shell", {"command": "make"})                     # ASK under the ask bundle (security approver, 3600 s)


def _directory():
    from asmh.policy.api import Directory
    return Directory({**DIRECTORY.principals, "sam-sec": {"kind": "human", "roles": ["security_approver"]}})


def _plane(path, clock, registry, *, prj=None, **kw):
    store = SqliteStateStore(path, clock=clock.dt)
    p = Platform(store, clock, directory=_directory(), policy_engine=_policy_engine(registry, store), **kw)
    if prj is not None:
        p.prj = prj
    p.cp.run_checkpoint = lambda r: p.cp.checkpoints.write(run_id=r, context_bundle_digest=BUNDLE_DIGEST,
                                                           bundle_only=True)
    return p


def _endpoints(p, limit=None):
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    kw = {} if limit is None else {"rejection_limit": limit}
    pol = p.cp.run_permissions(confinement_of=lambda r: {"workspace_root": WORK, "outputs_root": WORK + "/outputs"},
                               **kw)
    return ids, p.cp.run_endpoints(policy=pol, policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids)


class Run:
    """A RUNNING build task leased by A's scheduler on a durable SQLite plane, with its run's composed B2 endpoints."""

    def __init__(self, tmp_path, registry, *, limit=None, db="plane.db"):
        self.tmp, self.registry, self.clock = tmp_path, registry, Clock()
        self.p = p = _plane(tmp_path / db, self.clock, registry)
        _, self.impl = to_implementation(p, budget=TASK_BUDGET)
        p.tick()
        self.tok = run_task(p, self.impl)
        self.run = p.proj("task", self.impl).data["current_run_id"]
        self.ids, self.b2 = _endpoints(p, limit)
        self.bearer = self.ids.issue(run_id=self.run, task_id=self.impl, project_id=p.prj, fencing_token=self.tok,
                                     audience="control_plane_run_api").token

    @property
    def subject(self):
        """The run as the K6 subject of its own actions (an agent role bound to its run, task and lease)."""
        return {"principal": self.run, "kind": "agent_role", "role": "builder", "run_id": self.run,
                "task_id": self.impl, "task_kind": "IMPLEMENTATION", "fencing_token": self.tok}

    def deny(self, n, *, start=0):
        """n DENY decisions of distinct parameters (each its own bundle DENY, not a retry)."""
        out = []
        for i in range(start, start + n):
            out.append(ask(self.p, self.b2, self.run, self.bearer, (DENIED[0], {"path": f"src/app{i}.py"})))
        return out

    def allow(self, i=0):
        return ask(self.p, self.b2, self.run, self.bearer, (ALLOWED[0], {"path": f"README{i}.md"}))

    def stop_records(self, store=None):
        with (store or self.p.store).read() as u:
            return [e for e in u.events.of_subject(STOP, self.run)]


# ---- the model channel: B's RoutedGateway from the plane's own builder, with an offline (unpaid) upstream ----------
class Upstream:
    """An unpaid scripted model upstream (no network): counts what reached it."""
    paid = False

    def __init__(self):
        self.calls = 0
        self.lock = threading.Lock()

    def __call__(self, path, headers, body):
        from tests.dev.provider_shapes import message_json
        with self.lock:
            self.calls += 1
        return 200, "application/json", message_json(body, {"input_tokens": 10, "output_tokens": 5,
                                                             "cache_creation_input_tokens": 0,
                                                             "cache_read_input_tokens": 0})


def _gateway(w):
    from asmh.security.model_routes import RunRequirements
    from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN, ROUTE
    up = Upstream()
    build = w.p.cp.model_gateway_for(ledger_run=LEDGER_RUN, ledger=LEDGER, routes=(ROUTE,),
                                     transports={ROUTE.name: up},
                                     requirements_of=lambda r: RunRequirements(frozenset({"SOURCE_CODE"})))
    return build({"run_id": w.run}), up


def _model_call(g, text="hello"):
    from tests.dev.test_model_routes import req
    return g.handle("/v1/messages", {}, req("claude-haiku-5-5", text))


def _reservations(store, run):
    with store.read() as u:
        return [r for r in u.projections.list("record:budget_reservation") if r.data.get("run_id") == run]


# ---- the dependency path: B's DependencyController composed by the plane (its own PEP) ------------------------------
def _dependency(w, tmp_path):
    from tests.dev.test_dep_controller import ORG, Registry, publish
    from tests.dev.test_dependency_admission import DOC
    reg = Registry(tmp_path / "registry")
    publish(reg)
    ctl = w.p.cp.dependency_controller(w.p.prj, registry=reg.pypi(clock=w.p.clock.dt), org=ORG,
                                       admission_policy=DOC, wheelhouse=tmp_path / "wheelhouse")
    return ctl, reg


def _dep_request(ctl, w):
    from tests.dev.test_dep_controller import LOCK
    return ctl.request(LOCK, root="asmhdemo", subject=w.subject)


# ================================================================================================ positive control
def test_cp27_positive_control_under_the_limit_every_path_admits(tmp_path, base_registry):
    """AT-FR-POL-08. Two denials (limit 3): a tool call is ALLOW, the run's dependency request is ADMITTED through the
    plane's dependency controller, a model call is reserved, forwarded and settled; no stop record exists."""
    w = Run(tmp_path, base_registry)
    w.deny(2)
    settle(w.p)
    r = w.allow()
    assert r.status == 200 and r.body["decision"] == "ALLOW", r.body
    ctl, reg = _dependency(w, tmp_path)
    try:
        out = _dep_request(ctl, w)
        assert out.status == "ADMITTED", out  # AT-FR-POL-08: POSITIVE under-the-limit-dependency-admitted
    finally:
        reg.close()
    g, up = _gateway(w)
    status, _, _ = _model_call(g)
    assert status == 200 and up.calls == 1  # AT-FR-POL-08: POSITIVE under-the-limit-model-call-forwarded
    assert [r.data["state"] for r in _reservations(w.p.store, w.run)] == ["SETTLED"]
    assert w.stop_records() == [] and w.p.state("task", w.impl) == "RUNNING"


# ================================================================================================ defect 1: the binding
def test_cp27_same_run_valid_rewrite_of_the_bound_limit_to_99_stops_the_run(tmp_path, base_registry):
    """AT-FR-POL-08 (CP26-03 defect 1, the reviewer's LIMIT 99 probe on the composed path). The run's first request
    binds its limit (3). A well-formed rewrite of the binding for the SAME run, task and project to 99, through the
    engine by the control plane's own service identity (record version 2), must not raise the limit: the binding is
    write-once. Pre-fix: three denials later the run was not at its limit (bound 99), an allowed call was ALLOW and the
    run stayed RUNNING."""
    from asmh.sched.rejection_limit import RejectionLimitSuspension
    w = Run(tmp_path, base_registry)
    assert w.allow(0).body["decision"] == "ALLOW"               # the first request binds the run's limit (3)
    with w.p.store.read() as u:
        b = u.projections.get(LIMIT, w.run)
    assert b is not None and b.version == 1 and b.data["limit"] == 3
    w.p.cp.engine.put_record("rejection_limit", w.run, {**thaw(b.data), "limit": 99}, project_id=w.p.prj,
                             actor=SVC, idempotency_key="rewrite-99", expected_version=1)
    w.deny(3, start=10)
    settle(w.p)
    lim = RejectionLimitSuspension(w.p.cp.engine, w.p.cp.policy_engine, limit=3)
    assert lim.reached(w.run)  # AT-FR-POL-08: NEGATIVE rewritten-limit-binding-not-trusted
    r = w.allow(1)
    assert not (r.status == 200 and r.body.get("decision") == "ALLOW"), r.body
    assert w.p.state("task", w.impl) == "SUSPENDED"  # AT-FR-POL-08: NEGATIVE rewritten-limit-binding-stops-the-run
    assert lim.bound_limit(w.run) is None and "binding" in (lim.stop_reason(w.run) or "")


def test_cp27_reviewer_probe_a_well_formed_99_binding_without_provenance_is_not_trusted(tmp_path, base_registry):
    """AT-FR-POL-08 (CP26-03 defect 1, the reviewer's isolated probe). Three denials; the binding projection of the
    same run (run, task, project, limit 99) is written straight into the store with no event behind it. Pre-fix:
    bound_limit() == 99, limit_for() == 99, reached() False. Now: the binding has no provenance, it is refused and the
    run is stopped (fail closed); the limit is never raised to 99."""
    from asmh.sched.rejection_limit import RejectionLimitSuspension
    w = Run(tmp_path, base_registry)
    w.deny(3)
    settle(w.p)
    lim3 = RejectionLimitSuspension(w.p.cp.engine, w.p.cp.policy_engine, limit=3)
    assert lim3.reached(w.run)
    other = Run(tmp_path, base_registry, db="other.db")      # a fresh run whose first binding is forged in place
    other.deny(3)
    con = sqlite3.connect(tmp_path / "other.db")
    with con:
        con.execute("DELETE FROM projections WHERE entity_type=? AND entity_id=?", (LIMIT, other.run))
        row = con.execute("SELECT * FROM projections LIMIT 1").fetchone()
        cols = [d[0] for d in con.execute("SELECT * FROM projections LIMIT 1").description]
        rec = dict(zip(cols, row))
        rec.update(entity_type=LIMIT, entity_id=other.run, state="RECORDED", version=1,
                   data=json.dumps({"run_id": other.run, "task_id": other.impl, "project_id": other.p.prj,
                                    "limit": 99}))
        con.execute(f"INSERT INTO projections ({','.join(rec)}) VALUES ({','.join('?' * len(rec))})",
                    tuple(rec.values()))
    con.close()
    q = _plane(tmp_path / "other.db", other.clock, base_registry, prj=other.p.prj)
    lim = RejectionLimitSuspension(q.cp.engine, q.cp.policy_engine, limit=3)
    assert lim.limit_for(other.run) != 99 and lim.bound_limit(other.run) is None
    assert lim.reached(other.run)  # AT-FR-POL-08: NEGATIVE binding-without-provenance-not-trusted


# ================================================================================================ defect 2: the PEP
def test_cp27_pep_at_the_limit_never_executes(tmp_path, base_registry):
    """AT-FR-POL-08 (CP26-03 defect 2, the reviewer's PEP probe). Three DENYs are logged for the run; a DISTINCT allowed
    action is then enforced through B's PEP with an execute callback. Pre-fix: the PEP decided ALLOW and executed it
    ("PEP at limit EXECUTED"). Now: refused (RejectionLimitReached) and the callback never runs: on the plane's own
    engine (the composed barrier) and on a bare PEP over a bare engine (its own count, no barrier composed)."""
    from asmh.policy.api import PolicyEngine, PolicyEnforcementPoint, RejectionLimitReached
    from asmh.policy.run_permissions import permission_input
    w = Run(tmp_path, base_registry)
    w.deny(3)
    executed = []
    run = w.b2.run_view(w.run)
    ctx = w.p.cp._run_permission_context(run)
    ctx["confinement"] = {"workspace_root": WORK, "outputs_root": WORK + "/outputs"}
    params = {"path": "docs/new.md"}
    inp = permission_input(run, {"run_id": w.run, "lease_id": run.lease_id, "fencing_token": run.fencing_token,
                                 "tool": "read_file", "params": params, "params_digest": record_digest(params)}, ctx)
    for pep in (PolicyEnforcementPoint(w.p.cp.policy_engine),
                PolicyEnforcementPoint(PolicyEngine(base_registry, w.p.store))):
        with pytest.raises(RejectionLimitReached):  # AT-FR-POL-08: NEGATIVE pep-at-limit-does-not-execute
            pep.enforce(inp, lambda a: executed.append(a) or "EXECUTED")
    assert executed == []


# ================================================================================================ defect 3: other paths
def test_cp27_dependency_path_refuses_a_run_at_its_limit_before_t07_and_after(tmp_path, base_registry):
    """AT-FR-POL-08 (CP26-03 defect 3, dependency path). The third DENY is logged while a conductor turn holds the plane
    lock, so the deferred T07 has not run (the pre-T07 window). Pre-fix: the plane's dependency controller (its own
    PEP, composition.py dependency_controller) ADMITTED the run's dep.add. Now: refused, nothing admitted, and still
    refused once T07 has committed."""
    from asmh.policy.api import RejectionLimitReached
    w = Run(tmp_path, base_registry)
    ctl, reg = _dependency(w, tmp_path)
    try:
        with w.p.cp.mutations:                       # the window before the deferred suspension
            w.deny(3)
            assert w.p.state("task", w.impl) == "RUNNING"
            with pytest.raises(PolicyDenied) as e:  # AT-FR-POL-08: NEGATIVE dependency-request-refused-before-t07
                _dep_request(ctl, w)
            assert isinstance(e.value, RejectionLimitReached)
        settle(w.p)                                  # the next plane-lock holder applies the deferred T07
        assert w.p.state("task", w.impl) == "SUSPENDED"
        with pytest.raises(PolicyDenied):  # AT-FR-POL-08: NEGATIVE dependency-request-refused-after-t07
            _dep_request(ctl, w)
        with w.p.store.read() as u:
            assert list(u.projections.list("record:dependency_admission")) == []
    finally:
        reg.close()


def test_cp27_model_channel_refuses_new_reservations_at_the_limit_and_settles_in_flight_work(tmp_path, base_registry):
    """AT-FR-POL-08 (CP26-03 defect 3, model channel, offline upstream). A reservation is open when the run reaches its
    limit (in-flight work). Pre-fix: the plane's model gateway (RoutedGateway -> BudgetControl -> BudgetLedger.reserve)
    reserved and forwarded the run's next call in the pre-T07 window. Now: refused before anything is reserved or
    forwarded; the in-flight reservation still settles (settlement is not an admission)."""
    w = Run(tmp_path, base_registry)
    g, up = _gateway(w)
    in_flight = w.p.cp.budget.reserve_or_suspend(w.run, {"tokens": 10, "cost_usd": 0.001, "wall_seconds": 1},
                                                 purpose="model", idempotency_key="in-flight")
    with w.p.cp.mutations:                           # the pre-T07 window: T07 is deferred behind this turn
        w.deny(3)
        assert w.p.state("task", w.impl) == "RUNNING"
        before = len(_reservations(w.p.store, w.run))
        refused = None
        try:
            status = _model_call(g)[0]
        except PolicyDenied as e:
            refused, status = e, None
        assert status != 200 and up.calls == 0  # AT-FR-POL-08: NEGATIVE model-call-refused-at-the-limit
        assert refused is not None and "limit" in refused.detail
        assert len(_reservations(w.p.store, w.run)) == before            # nothing reserved
        w.p.cp.budget.ledger.settle(in_flight, {"tokens": 7, "cost_usd": 0.0005, "wall_seconds": 1})
    states = {r.entity_id: r.data["state"] for r in _reservations(w.p.store, w.run)}
    assert states[in_flight] == "SETTLED"  # AT-FR-POL-08: POSITIVE in-flight-reservation-settles-after-the-stop
    with pytest.raises(PolicyDenied):
        _model_call(g)
    assert up.calls == 0


def test_cp27_crash_after_the_denial_before_the_suspension_every_path_still_refuses(tmp_path, base_registry):
    """AT-FR-POL-08 (CP26-03, process crash between the denial record and the suspension). Three denials are logged;
    the store is copied before the deferred T07 runs (the plane 'crashed'); a NEW plane on the copy (no run endpoints
    composed yet). Pre-fix: its dependency controller ADMITTED the run's dep.add and its model gateway reserved and
    forwarded a call. Now: the stop record committed with the third DENY, so every path refuses at once."""
    w = Run(tmp_path, base_registry)
    with w.p.cp.mutations:
        w.deny(3)
        assert w.p.state("task", w.impl) == "RUNNING"
        backup(tmp_path / "plane.db", tmp_path / "crashed.db")
    # CR-0029: the new plane composes the same reviewer register (the synthetic owner key of its data admission)
    q = _plane(tmp_path / "crashed.db", w.clock, base_registry, prj=w.p.prj, reviewer_trust=w.p.cp.reviewer_trust)
    assert q.state("task", w.impl) == "RUNNING"
    qw = type("Q", (), {"p": q, "run": w.run, "impl": w.impl, "tok": w.tok})()
    qw.subject = Run.subject.fget(qw)
    g, up = _gateway(qw)
    with pytest.raises(PolicyDenied):  # AT-FR-POL-08: NEGATIVE crash-before-t07-model-call-refused
        _model_call(g)
    assert up.calls == 0
    (tmp_path / "dep").mkdir()
    ctl, reg = _dependency(qw, tmp_path / "dep")
    try:
        with pytest.raises(PolicyDenied):  # AT-FR-POL-08: NEGATIVE crash-before-t07-dependency-refused
            _dep_request(ctl, qw)
    finally:
        reg.close()
    with q.store.read() as u:
        (stop,) = u.events.of_subject(STOP, w.run)
        deny3 = [e for e in u.events.since(0) if e.type == "policy.decided" and e.payload.get("run_id") == w.run
                 and e.payload["decision"] == "DENY"][2]
    assert stop.seq == deny3.seq + 1                      # the stop record committed in the third DENY's transaction


def test_cp27_a_stop_flag_write_failure_still_counts_the_denial_and_stops_the_run(tmp_path, base_registry,
                                                                                  monkeypatch):
    """AT-FR-POL-08 (CP26-03; checkpoint 27 cold review: fail CLOSED). The stop record of the third DENY cannot be
    written. Was: the whole decision-log transaction rolled back (no third DENY, no stop record) and the caller got
    Unavailable, so the run stayed BELOW its limit and its next distinct action was ALLOWED (on a protected plane,
    where the stop record was unclassified, for ever). Now: the decision log is written again WITHOUT the stop record:
    the third DENY is logged and counted, so the run is at its limit and every later decision is a logged DENY
    (rejection_limit_reached); once the record can be written, the next decision of the run writes it."""
    from asmh.core.transitions import TransitionEngine
    w = Run(tmp_path, base_registry)
    w.deny(2)
    real = TransitionEngine.put_record_in

    def crash(self, u, record_type, *a, **kw):
        if record_type == "run_admission_stop":
            raise OSError("simulated failure while the stop flag is written")
        return real(self, u, record_type, *a, **kw)
    monkeypatch.setattr(TransitionEngine, "put_record_in", crash)
    d = w.p.cp.policy_engine.decide(_deny_input(w))
    assert d["decision"] == "DENY" and len(denials(w.p, w.run)) == 3 and w.stop_records() == []  # AT-FR-POL-08: NEGATIVE unwritable-stop-flag-denial-still-counts
    pe = w.p.cp.policy_engine
    assert pe.run_admission.refusal_now(w.run) is not None                      # the barrier: the count alone stops
    a = pe.decide(_deny_input(w, path="README9.md", tool=ALLOWED[0]))              # an ALLOW-worthy action
    assert a["decision"] == "DENY" and "rejection_limit_reached" in a["reasons"], a       # was: ALLOW
    assert [x["decision"] for x in denials(w.p, w.run)][-1] == "DENY" and len(denials(w.p, w.run)) == 4
    monkeypatch.setattr(TransitionEngine, "put_record_in", real)
    d2 = pe.decide(_deny_input(w, path="src/after.py"))
    assert d2["decision"] == "DENY"
    (stop,) = w.stop_records()                                                  # written by the next decision
    assert thaw(stop.payload["projection"]["data"])["decision_id"] is None


def _deny_input(w, path="src/crash.py", tool=DENIED[0]):
    from asmh.policy.run_permissions import permission_input
    run = w.b2.run_view(w.run)
    ctx = w.p.cp._run_permission_context(run)
    params = {"path": path}
    return permission_input(run, {"run_id": w.run, "lease_id": run.lease_id, "fencing_token": run.fencing_token,
                                  "tool": tool, "params": params, "params_digest": record_digest(params)}, ctx)


def test_cp27_concurrency_at_the_threshold_admits_nothing_after_the_stop(tmp_path, base_registry):
    """AT-FR-POL-08 (CP26-03, concurrency at the threshold). Threads race denied tool calls, allowed tool calls and
    model calls on one run (limit 3). Whatever the interleaving: nothing is admitted after the transaction of the
    DENY that reached the limit (no ALLOW decision and no model reservation of the run at a later log position), the
    stop record is written once, in that transaction, and every reservation is closed (in-flight work settles).
    Pre-fix: model reservations (and the calls behind them) went on after the limit."""
    w = Run(tmp_path, base_registry)
    w.allow(99)                                               # bind the limit before the race
    g, up = _gateway(w)
    errors, barrier = [], threading.Barrier(12)

    def go(kind, i):
        barrier.wait()
        try:
            for k in range(3):
                if kind == "deny":
                    w.deny(1, start=100 * i + k)
                elif kind == "allow":
                    w.allow(100 * i + k)
                else:
                    try:
                        _model_call(g, f"call {i} {k}")
                    except PolicyDenied:
                        pass
        except Exception as e:  # noqa: BLE001 - reported below
            errors.append(e)
    threads = [threading.Thread(target=go, args=(kind, i)) for i, kind in
               enumerate(["deny"] * 4 + ["allow"] * 4 + ["model"] * 4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not errors, errors
    settle(w.p)
    with w.p.store.read() as u:
        evs = u.events.since(0)
    # checkpoint 29 (CI run 51174878613 shard 12): the threshold is the DENY whose transaction wrote the run's stop record
    # (the stop names it), and it must be a DENY that reaches a limit: the run's third COUNTED DENY, or (CR-0033) its
    # PLATFORM_DENIAL_LIMIT-th consecutive platform fail-closed DENY. A decision that misses its deadline in this race
    # is such a platform DENY (fail_closed decision_deadline): logged, not counted. Was: the third DENY of any kind,
    # which put the "threshold" before the real stop whenever a platform DENY came first, so an ALLOW admitted before
    # the stop looked late (and a stop by consecutive platform DENYs looked misplaced)
    run_log = [e for e in evs if e.type == "policy.decided" and e.payload.get("run_id") == w.run]
    stops = w.stop_records()
    assert len(stops) == 1, stops
    stop = thaw(stops[0].payload["projection"]["data"])
    (limit_deny,) = [e for e in run_log if e.payload["decision_id"] == stop["decision_id"]]
    threshold = limit_deny.seq
    counted = [e.seq for e in run_log if e.seq <= threshold and e.payload["decision"] == "DENY"
               and platform_cause(e.payload) is None]
    assert limit_deny.payload["decision"] == "DENY" and stop["denials"] == len(counted) and (
        counted[2:] == [threshold] or (len(counted) < 3 and platform_cause(limit_deny.payload) is not None
                                       and stop["platform_denials"] >= PLATFORM_DENIAL_LIMIT)), \
        (stop, [(e.seq, e.payload["decision"], e.payload["reasons"]) for e in run_log if e.seq <= threshold])
    late_allow = [e.seq for e in evs if e.type == "policy.decided" and e.payload.get("run_id") == w.run
                  and e.payload["decision"] != "DENY" and e.seq > threshold]
    late_res = [e.seq for e in evs if e.envelope["subject"]["type"] == "record:budget_reservation" and e.seq > threshold
                and thaw(e.payload["projection"]["data"]).get("run_id") == w.run
                and thaw(e.payload["projection"]["data"])["state"] == "RESERVED"]
    assert late_allow == [] and late_res == []  # AT-FR-POL-08: NEGATIVE nothing-admitted-after-the-threshold
    assert stops[0].seq == threshold + 1
    assert all(r.data["state"] != "RESERVED" for r in _reservations(w.p.store, w.run))


# ================================================================================================ trust anchor probes
def _tamper(path, sql, args=()):
    con = sqlite3.connect(path)
    with con:
        con.execute(sql, args)
    con.close()


EXPECT = {"absent": "projection is absent", "empty": "not the first and only version",
          "older_copy": "3 recorded versions", "altered_with_metadata": "next event of its project links to",
          "alternate_path": "not by the control plane"}


@pytest.mark.parametrize("probe", ["absent", "empty", "older_copy", "altered_with_metadata", "alternate_path"])
def test_cp27_limit_binding_trust_anchor_probes_fail_closed(tmp_path, base_registry, probe):
    """AT-FR-POL-08 (trust anchor of the run's limit, CP26-03). Trusted: record:rejection_limit for the run, version 1
    and only version, written by the control plane's service identity, its event matching its own hash and the next
    event's link, its projection equal to that event, its run/task/project the committed run's. Writable by: the
    control plane (in the first decision's transaction, or `bind` before it). Each probe tampers with a bound run
    (limit 5, two denials, so a raised or dropped limit would leave it admitted) and must STOP the run (fail closed):
    ABSENT (projection deleted, its event kept), EMPTY (projection data emptied), OLDER COPY (a second version that
    restores the first one's values), ALTERED WITH ITS OWN METADATA (event payload and projection rewritten to 99 with
    the event hash recomputed), ALTERNATE PATH (a first binding written through the engine by another identity, the
    run's own agent principal). ALTERNATE ROOT (another run's binding) is in the positive-control test below."""
    from asmh.sched.rejection_limit import RejectionLimitSuspension
    w = Run(tmp_path, base_registry, limit=5)
    w.allow(0)
    w.deny(2)
    eng, db = w.p.cp.engine, tmp_path / "plane.db"
    with w.p.store.read() as u:
        b = u.projections.get(LIMIT, w.run)
        (ev,) = u.events.of_subject(LIMIT, w.run)
    assert b.data["limit"] == 5 and ev.envelope["actor"] == SVC
    if probe == "absent":
        _tamper(db, "DELETE FROM projections WHERE entity_type=? AND entity_id=?", (LIMIT, w.run))
    elif probe == "empty":
        _tamper(db, "UPDATE projections SET data=? WHERE entity_type=? AND entity_id=?", ("{}", LIMIT, w.run))
    elif probe == "older_copy":
        eng.put_record("rejection_limit", w.run, {**thaw(b.data), "limit": 7}, project_id=w.p.prj, actor=SVC,
                       idempotency_key="v2", expected_version=1)
        eng.put_record("rejection_limit", w.run, thaw(b.data), project_id=w.p.prj, actor=SVC,
                       idempotency_key="v3-older-copy", expected_version=2)
    elif probe == "altered_with_metadata":
        env = thaw(ev.envelope)
        env["payload"]["projection"]["data"]["limit"] = 99
        env["payload_digest"] = record_digest(env["payload"])
        env["hash"] = event_hash(env)
        _tamper(db, "DROP TRIGGER events_no_update")         # whoever holds the file can drop the append-only rule
        _tamper(db, "UPDATE events SET payload=?, payload_digest=?, hash=? WHERE id=?",
                (json.dumps(env["payload"]), env["payload_digest"], env["hash"], env["id"]))
        _tamper(db, "UPDATE projections SET data=? WHERE entity_type=? AND entity_id=?",
                (json.dumps(env["payload"]["projection"]["data"]), LIMIT, w.run))
    elif probe == "alternate_path":
        # a run whose FIRST binding is written through the engine by another identity (here the run's own agent
        # principal), before the run decided anything: never trusted, the run is stopped
        w = Run(tmp_path, base_registry, limit=5, db="alt.db")
        db = tmp_path / "alt.db"
        w.p.cp.engine.put_record("rejection_limit", w.run, {"run_id": w.run, "task_id": w.impl, "limit": 99},
                                 project_id=w.p.prj, actor={"id": w.run, "kind": "agent_role"},
                                 idempotency_key="agent-binding")
    q = _plane(db, w.clock, base_registry, prj=w.p.prj)      # a restarted plane reads the store as it is now
    lim = RejectionLimitSuspension(q.cp.engine, q.cp.policy_engine, limit=5)
    assert lim.bound_limit(w.run) is None, probe
    assert lim.reached(w.run), probe  # AT-FR-POL-08: NEGATIVE limit-binding-tampered-stops-the-run
    why = lim.stop_reason(w.run)
    assert why.startswith("REJECTION_LIMIT_BINDING_REFUSED") and EXPECT[probe] in why, (probe, why)
    _, b2 = _endpoints(q, 5)
    r = ask(q, b2, w.run, w.bearer, (ALLOWED[0], {"path": "after.md"}))
    assert not (r.status == 200 and r.body.get("decision") == "ALLOW"), (probe, r.body)


def test_cp27_limit_binding_positive_control_and_alternate_root(tmp_path, base_registry):
    """AT-FR-POL-08 (trust anchor, positive control): an untouched binding of limit 5 is trusted (bound_limit 5, two
    denials not reached); a restart with another configured limit never changes it; another run's binding never
    applies to this run (ALTERNATE ROOT: a run with no binding of its own is judged by the instance limit)."""
    from asmh.sched.rejection_limit import RejectionLimitSuspension
    w = Run(tmp_path, base_registry, limit=5)
    w.allow(0)
    w.deny(2)
    for inst in (2, 3, 9):
        lim = RejectionLimitSuspension(w.p.cp.engine, w.p.cp.policy_engine, limit=inst)
        assert lim.bound_limit(w.run) == 5 and lim.limit_for(w.run) == 5
        assert not lim.reached(w.run)  # AT-FR-POL-08: POSITIVE untouched-binding-trusted-across-restarts
    assert lim.limit_for(new_id("run")) == 9
    with pytest.raises((Conflict, ValidationError, PolicyDenied)):
        lim.bind(new_id("run"), task_id=w.impl, project_id=w.p.prj)      # never a binding for a run not committed


# ================================================================================================ FR-POL-05
@pytest.fixture
def ask_registry(policy_trust, ask_bundle):
    from asmh.policy.api import PolicyBundleRegistry
    reg = PolicyBundleRegistry(policy_trust)
    reg.load(ask_bundle)
    yield reg
    reg.close()


PLATFORM_NO_DECISION = (["fail_closed", "endpoint_timeout"], ["fail_closed", "decision_deadline"])


def answered(w, call_, *, tries=3):
    """The run's permission request `call_`, asked until the policy's decision for it is answered (checkpoint 29, CI run
    51174878613 shard 12). The B2 endpoint answers a non-DENY only if it is final inside the request's window (200 ms
    from receipt, K1 s2); on a slow host it fails closed instead, with no decision of the policy: a CR-0033 platform
    DENY (fail_closed endpoint_timeout / decision_deadline: logged, not counted), 503 (not answerable) or 409
    REQUEST_REFUSED (final, but after its answer window). The runtime asks again with a new request, as a model does
    after the shim's fail-closed refusal; at most `tries` requests, and every refused one must be such a platform
    outcome. Was: a single request, so a slow host's correct fail-closed answer failed the FR-POL-05 setup."""
    for _ in range(tries):
        r = ask(w.p, w.b2, w.run, w.bearer, call_)
        body = r.body if isinstance(r.body, dict) else {}
        refused = r.status == 503 or (r.status == 409 and body.get("reason") == "REQUEST_REFUSED") or \
            (r.status == 200 and body.get("decision") == "DENY" and body.get("reasons") in PLATFORM_NO_DECISION)
        if not refused:
            return r
    return r


def _wait(w, seconds, *, step=120):
    """The run is alive but waiting: it heartbeats (its lease stays current) and decides nothing."""
    left = seconds
    while left > 0:
        w.clock.advance(seconds=min(step, left))
        left -= step
        w.bearer = w.ids.issue(run_id=w.run, task_id=w.impl, project_id=w.p.prj, fencing_token=w.tok,
                               audience="control_plane_run_api").token     # a fresh workload token (short-lived)
        hb = _b2_call(w.p, w.b2, "heartbeat", w.run, w.bearer, {"ts": w.p.clock.iso()})
        assert hb.status == 200 and hb.body["status"] == "OK", hb.body


def test_cp27_fr_pol_05_ask_expiry_with_no_further_decision_suspends_the_run(tmp_path, ask_registry):
    """AT-FR-POL-05 (SRS line 780; CP26-03 FR-POL-05 residual). The run's tool call is ASK (an approval request for the
    security approver, 3600 s). The run cannot continue: it heartbeats and decides nothing more. Nobody answers; the
    request expires (it asked twice for the same call while waiting: still one DENY). Pre-fix: the plane's maintenance expired the approval and nothing else happened (the expiry became
    a DENY only at the run's NEXT decision, which never came): the run stayed RUNNING, holding its lease. Now the
    plane's maintenance (job ask_expiry), with no further decision of the run: the expiry is logged as the run's DENY
    (expiry counts as deny) and the run is SUSPENDED by K2 T07 (cause approval.ask, reason ASK_EXPIRED), its lease
    released; the owner can resume it (human.resume)."""
    w = Run(tmp_path, ask_registry)
    for _ in range(2):                                        # asked, then asked again while waiting (same request)
        r = answered(w, SHELL)
        assert r.status == 200 and r.body["decision"] == "ASK", r.body
    with w.p.store.read() as u:
        (apr,) = [a for a in u.projections.list("approval") if a.data.get("kind") == "ASK"]
    _wait(w, 3700)
    w.p.cp.maintenance(w.p.prj).run_due()
    settle(w.p)
    assert w.p.cp.approvals.record(apr.entity_id)["state"] == "EXPIRED"
    t = w.p.proj("task", w.impl)
    assert t.state == "SUSPENDED"  # AT-FR-POL-05: NEGATIVE unanswered-ask-expiry-suspends-the-waiting-run
    assert t.data["suspension_reason"] == "ASK_EXPIRED" and w.p.state("execution_run", w.run) == "SUSPENDED"
    (ev,) = suspensions(w.p.store, w.impl)
    cmd = thaw(ev.payload["command"]["payload"])
    assert cmd["cause"] == "approval.ask" and cmd["approval_id"] == apr.entity_id
    d = [x for x in denials(w.p, w.run) if "ask_approval_expired" in x["reasons"]]
    assert len(d) == 1 and d[0]["action_type"] == "tool.call"  # AT-FR-POL-05: NEGATIVE expiry-counts-as-deny-without-a-next-decision
    from asmh.policy.api import HumanToken
    roles = frozenset({"owner"})
    api = w.p.cp.api(verify_token=lambda b: HumanToken(OWNER["id"], roles, {w.p.prj: roles}))
    out = api.handle("POST", f"/v1/projects/{w.p.prj}/tasks/{w.impl}:resume",
                     headers={"Authorization": "Bearer t", "Idempotency-Key": "k-resume-ask"},
                     body={"note": "owner reviewed the expired ask"})
    assert out.status == 202, out.body
    assert w.p.state("task", w.impl) == "READY"  # AT-FR-POL-05: POSITIVE owner-resumes-after-ask-expiry


def test_cp27_fr_pol_05_a_run_that_continued_is_not_suspended_but_the_expiry_still_counts(tmp_path, ask_registry):
    """AT-FR-POL-05 (positive control). After its ASK the run went on with other work (an allowed call). When the ASK
    expires the run is not suspended (it can continue), but the expiry is its DENY at once (counted toward the
    rejection limit, no retry of the same parameters), logged once however often maintenance runs."""
    w = Run(tmp_path, ask_registry)
    assert answered(w, SHELL).body["decision"] == "ASK"
    assert answered(w, (ALLOWED[0], {"path": "README0.md"})).body["decision"] == "ALLOW"
    _wait(w, 3700)
    for _ in range(2):
        w.p.cp.maintenance(w.p.prj).run_due()
        settle(w.p)
    assert w.p.state("task", w.impl) == "RUNNING"  # AT-FR-POL-05: POSITIVE run-that-continued-is-not-suspended
    d = [x for x in denials(w.p, w.run) if "ask_approval_expired" in x["reasons"]]
    assert len(d) == 1
    r = ask(w.p, w.b2, w.run, w.bearer, SHELL)
    assert r.body["decision"] == "DENY"                     # the same parameters are not retried after the deny


def test_cp27_fr_pol_05_a_granted_ask_is_not_suspended(tmp_path, ask_registry):
    """AT-FR-POL-05 (positive control): the security approver grants before expiry; the waiting run's next request is
    ALLOW and maintenance after the request's original expiry time suspends nothing."""
    w = Run(tmp_path, ask_registry)
    assert answered(w, SHELL).body["decision"] == "ASK"
    with w.p.store.read() as u:
        (apr,) = [a for a in u.projections.list("approval") if a.data.get("kind") == "ASK"]
    rec = w.p.cp.approvals.record(apr.entity_id)
    w.p.cp.approvals.grant(apr.entity_id, {"id": "sam-sec", "kind": "human"}, rec["binds_digest"],
                               decision=signed_answer(apr.entity_id, "sam-sec"))
    r = answered(w, SHELL)
    assert r.body["decision"] == "ALLOW", r.body
    _wait(w, 3700)
    w.p.cp.maintenance(w.p.prj).run_due()
    settle(w.p)
    assert w.p.state("task", w.impl) == "RUNNING"  # AT-FR-POL-05: POSITIVE granted-ask-run-continues
