"""Checkpoint 28, finding CP27-02 (P1, FR-POL-08 / CR-0027): the run admission linearization point.

The checkpoint 27 independent re-review (section 4, CP27-02) found that B's PEP checked the run admission barrier
BEFORE it called the caller's `decided(d)` callback and then called `execute` (asmh/policy/pep.py `_cite`; the ASK
grant path likewise): no single atomic step spanned the final stop check and the admission of the effect. The
reviewer's extracted-code probe let `decided` stop the run (a model of another thread's limit-reaching DENY) and the
exact PEP still executed once. The dependency controller's real effect (its admission record) even ran after the PEP
had returned (`decided=box.append`, `execute` the identity).

The correction defines the linearization point: an effect of a run is ADMITTED at the instant its final stop check
passes and it is registered as in flight, in ONE critical section with every stop writer
(PolicyEngine.admit_effect, under the decision log's lock: the limit-reaching DENY and the run's write-once stop
record are written under that lock, and the check reads the durable store under it). Work admitted before the stop
may settle (it is in flight, and the stop record lists it); no work is first admitted after the stop. The PEP takes
that step after `decided` and immediately before `execute` for ALLOW, MODIFY and a granted ASK, and holds the in-flight
registration while `execute` runs; the dependency controller admits its admission record (and its install) the same
way; a model reservation is admitted inside its own committing transaction against the durable stop record and an
exact durable denial count.

Every interleaving here is forced with real production objects on a durable SQLite plane (threads and events): the
run's other DENY is a real B2 permission request of the same run, or a real decision of a second plane on the same
database (a restart / another process).
"""
from __future__ import annotations

import ast
import threading
from pathlib import Path
from typing import Any, Callable, Mapping, TypeVar

import pytest

from asmh.core.api import PolicyDenied, ReadView, record_digest, thaw
from tests.dev.policy_fixtures import signed_answer
from tests.dev.test_cp26_pol08_suspension import settle
from tests.dev.test_cp27_run_admission import (Run, _dependency, _dep_request, _deny_input, _gateway, _model_call,
                                               _plane, _reservations)
from tests.dev.test_cp27_run_admission import ask_registry  # noqa: F401  (fixture: base bundle + shell ASK)
from tests.dev.test_run_permissions import ask_bundle  # noqa: F401  (session fixture used by ask_registry)

ROOT = Path(__file__).resolve().parents[2]
SHELL_ASK = {"command": "make"}                                # ASK under the ask bundle (security approver)
SHELL_MODIFY = {"command": "python -m pytest -q", "network": "host"}   # MODIFY (network none) under the base bundle
WAIT = 30


class Held:
    """A hook that blocks the thread that reaches it until `go` is set (the forced interleaving)."""

    def __init__(self):
        self.reached, self.go = threading.Event(), threading.Event()

    def __call__(self, *_a, **_kw):
        self.reached.set()
        assert self.go.wait(WAIT), "the interleaving was never released"


def _in_thread(fn: Callable[[], Any]):
    out: dict[str, Any] = {}

    def body():
        try:
            out["value"] = fn()
        except BaseException as e:  # noqa: BLE001 - inspected by the test
            out["error"] = e
    t = threading.Thread(target=body, daemon=True)
    t.start()
    return t, out


def _input(w, tool, params):
    """The run's own K6 input for a tool call (what its B2 permission request is decided as)."""
    from asmh.policy.run_permissions import permission_input
    run = w.b2.run_view(w.run)
    ctx = w.p.cp._run_permission_context(run)
    return permission_input(run, {"run_id": w.run, "lease_id": run.lease_id, "fencing_token": run.fencing_token,
                                  "tool": tool, "params": params, "params_digest": record_digest(params)}, ctx)


def _stop_data(w):
    (stop,) = w.stop_records()                                  # exactly one stop record (write-once)
    return thaw(stop.payload["projection"]["data"])


def _pep(w, **kw):
    from asmh.policy.api import PolicyEnforcementPoint
    return PolicyEnforcementPoint(w.p.cp.policy_engine, **kw)


def _later_actions_refused(w, pep):
    from asmh.policy.api import RejectionLimitReached
    late = []
    with pytest.raises(RejectionLimitReached):
        pep.enforce(_input(w, "read_file", {"path": "docs/later.md"}), lambda a: late.append(a))
    assert late == []
    r = w.allow(77)
    assert not (r.status == 200 and r.body.get("decision") == "ALLOW"), r.body


# ================================================================================================ the reviewer's probe
def test_cp28_reviewer_probe_decided_stops_the_run_and_the_exact_pep_executes_nothing():
    """AT-FR-POL-08 (CP27-02, the reviewer's appendix probe, section 1, run verbatim against this tree). The exact
    `_cite` and `PolicyEnforcementPoint` are extracted from asmh/policy/pep.py with a synthetic engine that allows;
    `decided` stops the run (a model of another thread's limit-reaching DENY). Pre-fix: "executed: 1". Now: the
    final check runs after `decided`, immediately before `execute`: nothing executes, the later action is refused."""
    class RejectionLimitReached(Exception):
        def __init__(self, *a, **kw):
            super().__init__(*a)

    class Engine:
        run_admission = object()
        stopped = False

        def decide(self, inp):
            return {'decision': 'ALLOW'}

        def admission_refusal(self, r):
            return 'stop' if self.stopped else None

    def extract(path, names, ns):
        p = ROOT / path
        t = ast.parse(p.read_text())
        f = [n for n in ast.walk(t) if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in names]
        exec(compile(ast.Module(body=f, type_ignores=[]), str(p), 'exec'), ns)
        return ns
    ns = dict(Mapping=Mapping, Any=Any, Callable=Callable, T=TypeVar('T'), PolicyEngine=Engine,
              DEFAULT_REJECTION_LIMIT=3, RejectionLimitReached=RejectionLimitReached)
    extract('asmh/policy/pep.py', {'_cite', 'PolicyEnforcementPoint'}, ns)
    eng = Engine()
    pep = ns['PolicyEnforcementPoint'](eng)
    executed = []
    inp = {'subject': {'run_id': 'test-run'}, 'action': {'type': 'test'}}
    refused = None
    try:
        pep.enforce(inp, lambda a: executed.append(a), decided=lambda d: setattr(eng, 'stopped', True))
    except RejectionLimitReached as e:
        refused = e
    assert eng.stopped and len(executed) == 0          # the probe's own extracted code: not mapped evidence
    assert refused is not None
    with pytest.raises(RejectionLimitReached):
        pep.enforce(inp, lambda a: executed.append(a))
    assert executed == []


# ================================================================================================ positive control
def test_cp28_positive_control_under_the_limit_allow_and_modify_execute_once_and_settle(tmp_path, base_registry):
    """AT-FR-POL-08 (positive control). Two denials (limit 3), no stop: an ALLOW executes its action once, a MODIFY
    executes the modified action once; each effect is in flight only while it runs (0 after), no stop record."""
    w = Run(tmp_path, base_registry)
    w.deny(2)
    settle(w.p)
    pe, pep, done = w.p.cp.policy_engine, _pep(w), []

    def effect(a):
        done.append((thaw(a)["params"], pe.in_flight(w.run)))
        return "EXECUTED"
    assert pep.enforce(_input(w, "read_file", {"path": "docs/ok.md"}), effect) == "EXECUTED"
    assert pep.enforce(_input(w, "shell", SHELL_MODIFY), effect) == "EXECUTED"  # AT-FR-POL-08: POSITIVE under-the-limit-allow-and-modify-execute
    assert done == [({"path": "docs/ok.md"}, 1), ({**SHELL_MODIFY, "network": "none"}, 1)]
    assert pe.in_flight(w.run) == 0 and w.stop_records() == []


# ================================================================================================ ALLOW / MODIFY / ASK
@pytest.mark.parametrize("kind", ["ALLOW", "MODIFY"])
def test_cp28_a_limit_reaching_deny_between_decide_and_execute_admits_nothing(tmp_path, base_registry, kind):
    """AT-FR-POL-08 (CP27-02, real interleaving). Two denials. Thread A enforces an ALLOW (or MODIFY) of the run
    through B's PEP on the plane's own engine; its `decided` callback (the caller binding the logged decision) is held.
    Meanwhile the run's third DENY arrives through its real B2 permission endpoint: the limit is reached and the
    stop record is written. A is released. Pre-fix: the barrier had been checked before `decided`, so A executed
    after the stop. Now: A's final check (after `decided`, atomic with the stop writer) refuses; nothing executes,
    the one stop record lists no effect in flight, and every later action is refused."""
    from asmh.policy.api import RejectionLimitReached
    w = Run(tmp_path, base_registry)
    w.deny(2)
    settle(w.p)
    pep, executed, cited, hold = _pep(w), [], [], Held()
    inp = _input(w, "read_file", {"path": "docs/a.md"}) if kind == "ALLOW" else _input(w, "shell", SHELL_MODIFY)

    def decided(d):
        cited.append(d)
        hold()
    t, out = _in_thread(lambda: pep.enforce(inp, lambda a: executed.append(a) or "EXECUTED", decided=decided))
    assert hold.reached.wait(WAIT)
    assert cited[0]["decision"] == kind
    (third,) = w.deny(1, start=10)                      # the run's limit-reaching DENY, on another path
    assert third.status == 200 and third.body["decision"] == "DENY"
    assert len(w.stop_records()) == 1
    hold.go.set()
    t.join(WAIT)
    assert not t.is_alive()
    assert executed == []  # AT-FR-POL-08: NEGATIVE stop-between-decide-and-execute-executes-nothing
    assert isinstance(out.get("error"), RejectionLimitReached), out
    assert _stop_data(w)["in_flight"] == {"effects": 0, "reservations": []}
    assert w.p.cp.policy_engine.in_flight(w.run) == 0
    _later_actions_refused(w, pep)


def test_cp28_ask_grant_a_limit_reaching_deny_between_grant_and_execute_admits_nothing(tmp_path, ask_registry):
    """AT-FR-POL-08 (CP27-02, the ASK-grant path). The run's shell call is ASK and the security approver grants it.
    The run's next enforcement of that call finds the grant; its `decided` callback (the decision plus the grant) is
    held while the run's third DENY reaches the limit. Pre-fix: `_ask` checked the barrier, then cited, then executed:
    the granted action ran after the stop. Now: refused at the final check, nothing executes."""
    from asmh.policy.api import RejectionLimitReached
    from tests.dev.test_cp26_pol08_suspension import ask
    w = Run(tmp_path, ask_registry)
    assert ask(w.p, w.b2, w.run, w.bearer, ("shell", SHELL_ASK)).body["decision"] == "ASK"
    with w.p.store.read() as u:
        (apr,) = [a for a in u.projections.list("approval") if a.data.get("kind") == "ASK"]
    rec = w.p.cp.approvals.record(apr.entity_id)
    w.p.cp.approvals.grant(apr.entity_id, {"id": "sam-sec", "kind": "human"}, rec["binds_digest"],
                               decision=signed_answer(apr.entity_id, "sam-sec"))
    w.deny(2)
    settle(w.p)
    pep, executed, cited, hold = _pep(w, approvals=w.p.cp.approvals), [], [], Held()

    def decided(d):
        cited.append(d)
        hold()
    t, out = _in_thread(lambda: pep.enforce(_input(w, "shell", SHELL_ASK), lambda a: executed.append(a),
                                            decided=decided))
    assert hold.reached.wait(WAIT)
    assert cited[0]["decision"] == "ASK" and cited[0]["approval_id"] == apr.entity_id
    w.deny(1, start=10)
    assert len(w.stop_records()) == 1
    hold.go.set()
    t.join(WAIT)
    assert executed == []  # AT-FR-POL-08: NEGATIVE ask-grant-stop-before-execute-executes-nothing
    assert isinstance(out.get("error"), RejectionLimitReached), out
    _later_actions_refused(w, pep)


# ================================================================================================ in flight before the stop
def test_cp28_work_admitted_before_the_stop_settles_and_the_stop_record_lists_it(tmp_path, base_registry):
    """AT-FR-POL-08 (CP27-02, the other side of the linearization point). An ALLOW of the run is admitted and its
    effect is running (held) and a model reservation is open, when the run's third DENY reaches the limit. Both were
    admitted before the stop: the effect completes and the reservation settles (in-flight work is not refused), and
    the run's one stop record names them (effects 1, the open reservation). Nothing is admitted afterwards: a new
    action, a model call and a dependency request are refused; the upstream sees no call."""
    w = Run(tmp_path, base_registry)
    w.deny(2)
    settle(w.p)
    g, up = _gateway(w)
    open_res = w.p.cp.budget.reserve_or_suspend(w.run, {"tokens": 10, "cost_usd": 0.001, "wall_seconds": 1},
                                                purpose="model", idempotency_key="in-flight")
    pep, executed, hold = _pep(w), [], Held()

    def effect(a):
        hold()
        executed.append(a)
        return "SETTLED"
    t, out = _in_thread(lambda: pep.enforce(_input(w, "read_file", {"path": "docs/b.md"}), effect))
    assert hold.reached.wait(WAIT)
    assert w.p.cp.policy_engine.in_flight(w.run) == 1
    w.deny(1, start=10)
    assert _stop_data(w)["in_flight"] == {"effects": 1, "reservations": [open_res]}
    hold.go.set()
    t.join(WAIT)
    assert out.get("value") == "SETTLED" and len(executed) == 1  # AT-FR-POL-08: POSITIVE in-flight-effect-settles-after-the-stop
    w.p.cp.budget.ledger.settle(open_res, {"tokens": 7, "cost_usd": 0.0005, "wall_seconds": 1})
    assert {r.entity_id: r.data["state"] for r in _reservations(w.p.store, w.run)}[open_res] == "SETTLED"
    assert w.p.cp.policy_engine.in_flight(w.run) == 0
    _later_actions_refused(w, pep)
    with pytest.raises(PolicyDenied):  # AT-FR-POL-08: NEGATIVE model-call-after-the-stop-refused
        _model_call(g)
    assert up.calls == 0 and len(w.stop_records()) == 1


# ================================================================================================ the dependency controller
def test_cp28_dependency_request_stop_between_decision_and_admission_record_admits_nothing(tmp_path, base_registry,
                                                                                          monkeypatch):
    """AT-FR-POL-08 (CP27-02, the dependency controller: its PEP callback was `box.append` and its real effect, the
    closure's admission record, ran after the PEP returned). The run's dep.add is decided ALLOW; the controller is held
    while it binds the closure; the run's third DENY reaches the limit. Pre-fix: the admission record was written
    after the stop (ADMITTED). Now: the record is admitted at the linearization point immediately before it is
    written: refused, no record:dependency_admission exists."""
    import asmh.security.dep_controller as dc
    from asmh.policy.api import RejectionLimitReached
    w = Run(tmp_path, base_registry)
    w.deny(2)
    settle(w.p)
    ctl, reg = _dependency(w, tmp_path)
    hold, real = Held(), dc.bind_closure

    def bind(*a, **kw):
        hold()
        return real(*a, **kw)
    monkeypatch.setattr(dc, "bind_closure", bind)
    try:
        t, out = _in_thread(lambda: _dep_request(ctl, w))
        assert hold.reached.wait(WAIT)
        w.deny(1, start=10)
        assert len(w.stop_records()) == 1
        hold.go.set()
        t.join(WAIT)
        assert isinstance(out.get("error"), RejectionLimitReached), out  # AT-FR-POL-08: NEGATIVE dependency-record-after-the-stop-refused
        with w.p.store.read() as u:
            assert list(u.projections.list("record:dependency_admission")) == []
        monkeypatch.setattr(dc, "bind_closure", real)
        with pytest.raises(RejectionLimitReached):
            _dep_request(ctl, w)
    finally:
        reg.close()


# ================================================================================================ the model reservation
def test_cp28_model_reservation_stop_by_another_process_without_its_record_reserves_nothing(tmp_path, base_registry,
                                                                                          monkeypatch):
    """AT-FR-POL-08 (CP27-02, model gateway reservation; the checkpoint 27 fail-closed fallback). The run's model call
    passes the gateway's pre-check and is held before its reservation transaction. A SECOND plane on the same
    database (another process, or the restarted one) logs the run's third DENY while the stop record cannot be written
    (the fallback: the DENY alone, whose count stops the run). Pre-fix: the reservation transaction read only the stop
    record and this process's stale denial index (2): RESERVED and forwarded after the stop. Now: the reservation
    counts the run's DENYs exactly in its own transaction (index up to its fold position plus the durable log after
    it): refused, nothing reserved or forwarded."""
    from asmh.core.transitions import TransitionEngine
    w = Run(tmp_path, base_registry)
    w.deny(2)
    settle(w.p)
    g, up = _gateway(w)
    adm, hold = w.p.cp.budget.admission, Held()
    real_admit = adm.admit

    def admit(run_id, what):
        real_admit(run_id, what)
        hold()
    monkeypatch.setattr(adm, "admit", admit)
    before = len(_reservations(w.p.store, w.run))
    t, out = _in_thread(lambda: _model_call(g))
    assert hold.reached.wait(WAIT)
    q = _plane(tmp_path / "plane.db", w.clock, base_registry, prj=w.p.prj, reviewer_trust=w.p.cp.reviewer_trust)
    real_put = TransitionEngine.put_record_in

    def unwritable(self, u, record_type, *a, **kw):
        if record_type == "run_admission_stop":
            raise OSError("simulated failure while the stop flag is written")
        return real_put(self, u, record_type, *a, **kw)
    monkeypatch.setattr(TransitionEngine, "put_record_in", unwritable)
    d = q.cp.policy_engine.decide(_deny_input(w, path="src/other_process.py"))
    monkeypatch.setattr(TransitionEngine, "put_record_in", real_put)
    assert d["decision"] == "DENY" and w.stop_records() == []
    hold.go.set()
    t.join(WAIT)
    assert up.calls == 0  # AT-FR-POL-08: NEGATIVE reservation-after-another-process-stop-refused
    assert isinstance(out.get("error"), PolicyDenied) or out.get("value", (None,))[0] != 200, out
    assert len(_reservations(w.p.store, w.run)) == before


# ================================================================================================ restart
def test_cp28_after_a_restart_the_durable_stop_record_still_refuses_every_path(tmp_path, base_registry):
    """AT-FR-POL-08 (CP27-02, restart). The run is stopped while an admitted effect is in flight (it settles). A NEW
    plane on the same database (the restarted process: nothing in its memory, nothing in flight) reads the durable
    stop record: its PEP executes nothing, its model gateway forwards nothing and its dependency controller records
    nothing; still exactly one stop record."""
    from asmh.policy.api import PolicyEnforcementPoint, RejectionLimitReached
    from asmh.sched.run_admission import RunAdmission
    w = Run(tmp_path, base_registry)
    w.deny(2)
    settle(w.p)
    pep, hold = _pep(w), Held()
    t, out = _in_thread(lambda: pep.enforce(_input(w, "read_file", {"path": "docs/c.md"}),
                                            lambda a: hold() or "SETTLED"))
    assert hold.reached.wait(WAIT)
    w.deny(1, start=10)
    hold.go.set()
    t.join(WAIT)
    assert out.get("value") == "SETTLED"
    settle(w.p)
    q = _plane(tmp_path / "plane.db", w.clock, base_registry, prj=w.p.prj, reviewer_trust=w.p.cp.reviewer_trust)
    assert isinstance(q.cp.run_admission, RunAdmission) and q.cp.policy_engine.in_flight(w.run) == 0
    with q.store.read() as u:
        flag = q.cp.run_admission.stop_flag(ReadView(u), w.run)
    assert flag is not None and flag.startswith("REJECTION_LIMIT_REACHED")
    executed = []
    with pytest.raises(RejectionLimitReached):  # AT-FR-POL-08: NEGATIVE restart-durable-stop-refuses-the-pep
        PolicyEnforcementPoint(q.cp.policy_engine).enforce(_input(w, "read_file", {"path": "docs/d.md"}),
                                                           lambda a: executed.append(a))
    assert executed == []
    qw = type("Q", (), {"p": q, "run": w.run, "impl": w.impl, "tok": w.tok})()
    qw.subject = Run.subject.fget(qw)
    g, up = _gateway(qw)
    with pytest.raises(PolicyDenied):
        _model_call(g)
    assert up.calls == 0
    (tmp_path / "dep").mkdir()
    ctl, reg = _dependency(qw, tmp_path / "dep")
    try:
        with pytest.raises(PolicyDenied):
            _dep_request(ctl, qw)
    finally:
        reg.close()
    with q.store.read() as u:
        assert list(u.projections.list("record:dependency_admission")) == []
        assert len(u.events.of_subject("record:run_admission_stop", w.run)) == 1


# ================================================================================================ trust anchor probes
@pytest.mark.parametrize("probe", ["absent", "empty", "older_copy", "altered_with_metadata", "alternate_path",
                                   "alternate_root"])
def test_cp28_linearization_point_trust_anchor_probes_of_the_stop_record(tmp_path, base_registry, probe):
    """AT-FR-POL-08 (CP27-02, trust anchor of the linearization point). What PolicyEngine.admit_effect trusts: the
    run's durable stop record (record:run_admission_stop, written by the control plane with the limit-reaching DENY;
    ANY record or event under the run's id stops it), the run's DENYs in the hash-chained decision log and its
    write-once limit binding; its in-flight registry is this engine's memory, written only by admit_effect /
    settle_effect under the decision log's lock, and never admits anything (it only lists). Each probe starts from a
    run with NO denials whose only stop signal is its stop record, tampers with it and restarts the plane: ABSENT
    (projection deleted, event kept), EMPTY (projection data emptied), OLDER COPY (a second version restoring an
    earlier, 'not stopped' value), ALTERED WITH ITS OWN METADATA (event rewritten with its hash recomputed), ALTERNATE
    PATH (a stop written by another identity: a forged stop only refuses more) all still refuse at the linearization
    point; ALTERNATE ROOT (another run's stop record) does not stop this run."""
    import json
    from asmh.core.eventlog import event_hash
    from asmh.policy.api import PolicyEnforcementPoint, RejectionLimitReached
    from tests.dev.test_cp27_run_admission import SVC, _tamper
    w = Run(tmp_path, base_registry)
    stop = "record:run_admission_stop"
    target = w.run if probe != "alternate_root" else Run(tmp_path, base_registry, db="other.db").run
    writer = SVC if probe != "alternate_path" else {"id": w.run, "kind": "agent_role"}
    data = {"run_id": target, "task_id": w.impl, "reason": "REJECTION_LIMIT_REACHED: probe", "denials": 3,
            "limit": 3, "decision_id": None}
    w.p.cp.engine.put_record("run_admission_stop", target, data, project_id=w.p.prj, actor=writer,
                             idempotency_key="probe-stop")
    db = tmp_path / "plane.db"
    if probe == "absent":
        _tamper(db, "DELETE FROM projections WHERE entity_type=? AND entity_id=?", (stop, w.run))
    elif probe == "empty":
        _tamper(db, "UPDATE projections SET data=? WHERE entity_type=? AND entity_id=?", ("{}", stop, w.run))
    elif probe == "older_copy":
        w.p.cp.engine.put_record("run_admission_stop", w.run, {**data, "reason": None, "denials": 0},
                                 project_id=w.p.prj, actor=SVC, idempotency_key="probe-older", expected_version=1)
    elif probe == "altered_with_metadata":
        with w.p.store.read() as u:
            (ev,) = u.events.of_subject(stop, w.run)
        env = thaw(ev.envelope)
        env["payload"]["projection"]["data"] = {"run_id": w.run, "cleared": True}
        env["payload_digest"] = record_digest(env["payload"])
        env["hash"] = event_hash(env)
        _tamper(db, "DROP TRIGGER events_no_update")
        _tamper(db, "UPDATE events SET payload=?, payload_digest=?, hash=? WHERE id=?",
                (json.dumps(env["payload"]), env["payload_digest"], env["hash"], env["id"]))
        _tamper(db, "UPDATE projections SET data=? WHERE entity_type=? AND entity_id=?",
                (json.dumps(env["payload"]["projection"]["data"]), stop, w.run))
    q = _plane(db, w.clock, base_registry, prj=w.p.prj, reviewer_trust=w.p.cp.reviewer_trust)
    pe, executed = q.cp.policy_engine, []
    why = pe.admit_effect(w.run, limit=3)
    if probe == "alternate_root":
        assert why is None and pe.in_flight(w.run) == 1  # AT-FR-POL-08: POSITIVE another-runs-stop-record-does-not-stop-this-run
        pe.settle_effect(w.run)
        assert PolicyEnforcementPoint(pe).enforce(_input(w, "read_file", {"path": "docs/e.md"}),
                                                  lambda a: executed.append(a) or "EXECUTED") == "EXECUTED"
        assert len(executed) == 1 and pe.in_flight(w.run) == 0
        return
    assert why is not None and pe.in_flight(w.run) == 0, probe  # AT-FR-POL-08: NEGATIVE tampered-stop-record-still-refuses-at-the-linearization-point
    with pytest.raises(RejectionLimitReached):
        PolicyEnforcementPoint(pe).enforce(_input(w, "read_file", {"path": "docs/e.md"}), lambda a: executed.append(a))
    assert executed == []
