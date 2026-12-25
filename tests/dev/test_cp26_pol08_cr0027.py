"""Checkpoint 26, CR-0027 (owner decision 2026-12-20 on cp26-CR-DRAFT-FR-POL-08-suspension.md: "Option A approved,
including the complete T10 fail-safe addendum. Retain the existing no-retry key. Verify actual suspension, sandbox
termination, lease handling, persistent recovery and prevention of unauthorized restart.").

Composed evidence for each owner item on the plane of tests/dev/test_cp26_pol08_suspension.py (a scheduler-leased build
run, ControlPlane.run_endpoints with B's policy engine over the signed base bundle, a durable SQLite store, B's real
SandboxManager over a recording backend, C's real AdapterManager where named, the K4 API):

* the contract: K2 T07's trigger names `policy.rejection_limit` (CR-0027 overlay applied by asmh.core.statemachines.k2();
  the baseline copy stays verbatim); T07 is applied with that cause, and never for a K2 that does not name it (T10);
* actual suspension and lease handling: task and run SUSPENDED, the lease released, the old fencing token refused by
  the lease manager, the run-token issuer and the run API;
* sandbox termination on the T10 fail-safe path: R09's runtime.cancel reaches the adapter and R11 destroys the sandbox;
  an unanswered cancel no longer leaves the run CANCELLING with its sandbox alive: at the cancel deadline the
  cancellation job destroys the sandbox and applies R11 (cancel.timeout);
* persistent recovery: the run's configured limit is recorded for the run (record:rejection_limit) before its first
  request is decided, so a reaper on a restarted plane judges it by that limit, not by the default 3 (both ways);
* prevention of unauthorized restart: a SUSPENDED or FAILED_TERMINAL task is resumed only by an authenticated human
  owner/operator (T11) or reopened by the owner on a GRANTED escalation (T17); an agent (also one with an owner role in
  the directory), a service, a human without the role and the run's own token are refused; the scheduler never leases
  it. Positive: the owner's K4 resume starts a NEW run (R08 restart) whose denial count starts at zero.

Trust anchors: (1) K2 = the packaged baseline copy plus the packaged overlay list K2_OVERLAYS (repository code, owner-
approved CR); an overlay is applied only when its `applies_to` names the K2 version and its `from` text equals the
current trigger exactly, and it may only add causes. Probes: ABSENT (no overlay: T10, never T07), EMPTY, OLDER COPY
(stale `from` / other version), ALTERED WITH ITS METADATA (a `to` that drops a cause, extra keys), ALTERNATE PATH (another
transition / machine). (2) the bound limit = record:rejection_limit written by the control plane's service actor through
the engine (hash-chained), first write wins; probes: ABSENT (instance limit), EMPTY/malformed (ignored), OLDER COPY (a
second bind never rewrites it), ALTERED (a record naming another run is ignored), ALTERNATE ROOT (another run's binding).
"""
from __future__ import annotations

import dataclasses
import sqlite3

import pytest
import yaml

from asmh.adapters.sdk import lease_lost
from asmh.core.api import (Command, Conflict, PolicyDenied, PreconditionFailed, SqliteStateStore, ValidationError,
                           new_id, thaw)
from asmh.core.statemachines import K2_OVERLAYS, apply_overlay, k2, parse
from asmh.policy.api import HumanToken, openapi
from tests.dev.test_cp26_pol08_suspension import (ALLOWED, DENIED, WORK, Backend, ask, ask_denied, backup, call, denials,
                                                  escalations, result_body, runs_of, settle, suspensions,
                                                  terminal_failures, _expire_reap_tick)
from tests.dev.k1_support import BUNDLE_DIGEST, POLICY_BUNDLE
from tests.dev.test_integration_flow import (OWNER, RUN_KEYS, Clock, Platform, _b2_call, _policy_engine, run_task,
                                             to_implementation)

ROOT = __import__("pathlib").Path(__file__).resolve().parents[2]
BASELINE = ROOT / "design/baseline/05-contracts/state-machines.yaml"
OVERLAY = ROOT / "asmh/core/overlays" / K2_OVERLAYS[0]
DIG = "sha256:" + "a" * 64
ALL = frozenset(openapi()["x-asmh-roles"])


def _baseline_doc():
    return yaml.safe_load(BASELINE.read_text(encoding="utf-8"))


def _overlay():
    return yaml.safe_load(OVERLAY.read_text(encoding="utf-8"))


class Adapter:
    """A K1 runtime adapter answering cancel with a valid cancel-result (C's AdapterManager calls it)."""

    def __init__(self):
        self.cancels = []

    def cancel(self, req):
        self.cancels.append(req["run_id"])
        return {"run_id": req["run_id"], "terminated": True}

    def declare(self):
        return {"adapter": {"digest": DIG}}


def _plane(path, clock, registry, *, prj=None, **kw):
    store = SqliteStateStore(path, clock=clock.dt)
    p = Platform(store, clock, policy_engine=_policy_engine(registry, store),
                 runtime_for=lambda d: {"name": "test-runtime", "version": "1", "adapter_digest": DIG}, **kw)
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


class World:
    def __init__(self, tmp_path, registry, *, limit=None, adapter=False):
        self.tmp, self.registry, self.clock = tmp_path, registry, Clock()
        self.p = p = _plane(tmp_path / "plane.db", self.clock, registry)
        _, self.impl = to_implementation(p)
        p.tick()
        self.tok = run_task(p, self.impl)
        self.run = p.proj("task", self.impl).data["current_run_id"]
        self.ids, self.b2 = _endpoints(p, limit)
        self.bearer = self.ids.issue(run_id=self.run, task_id=self.impl, project_id=p.prj, fencing_token=self.tok,
                                     audience="control_plane_run_api").token
        self.lease = (p.proj("task", self.impl).data["lease_id"], self.tok)
        self.backend = Backend()
        self.sandbox = p.cp.sandboxes(self.backend, state_dirs=(str(tmp_path / "state"),))
        self.adapter = None
        if adapter:
            self.adapter = Adapter()
            p.cp.runtime_path(adapters={DIG: self.adapter}, probes=None, sandbox=self.sandbox,
                              request_builder=lambda r, op, key: {"run_id": r, "op": op, "idempotency_key": key})

    def deny(self, n):
        return [ask_denied(self.p, self.b2, self.run, self.bearer, DENIED) for _ in range(n)]

    def api(self, who=OWNER["id"], roles=ALL):
        return self.p.cp.api(verify_token=lambda b: HumanToken(who, roles, {self.p.prj: roles}))

    def k4(self, app, path, body, key, bearer="t"):
        return app.handle("POST", f"/v1/projects/{self.p.prj}{path}",
                          headers={"Authorization": f"Bearer {bearer}", "Idempotency-Key": key}, body=body)


def _destroyed(w, reason):
    return (w.run, reason) in w.backend.destroyed


# ------------------------------------------------------------------------------------------------ the contract
def test_cr0027_k2_t07_names_the_rejection_limit_and_nothing_else_of_k2_changes():
    """AT-FR-POL-08 (CR-0027). The packaged K2 model names the cause; the baseline copy is verbatim; every other transition (and every other
    field of T07) equals the frozen baseline."""
    base = parse(_baseline_doc())
    assert (ROOT / "asmh/core/contracts/state-machines.yaml").read_bytes() == BASELINE.read_bytes()
    t07 = k2().transition("T07")
    assert "policy.rejection_limit" in t07.trigger  # AT-FR-POL-08: POSITIVE k2-t07-names-the-rejection-limit
    assert t07.trigger == ("suspend.requested (budget.exhausted | approval.ask | consultation | loop.detected | "
                           "policy.rejection_limit | human.pause)")
    for tid, t in k2().transitions.items():
        b = base.transition(tid)
        if tid == "T07":
            assert (t.from_states, t.to, t.pre, t.effects, t.couples, t.guard) == \
                (b.from_states, b.to, b.pre, b.effects, b.couples, b.guard)
        elif tid == "T16":       # CR-0042 (owner decision 7): only T16's guard TEXT gains the consultation clause
            assert dataclasses.replace(t, guard=b.guard) == b and t.guard.startswith(b.guard + "; "), tid
        else:
            assert t == b, tid
    assert _overlay()["cr"] == "CR-0027" and K2_OVERLAYS == ("CR-0027.k2-t07-rejection-limit.yaml",
                                                             "CR-0042.k2-t16-consultation-before-replan.json")


@pytest.mark.parametrize("probe", ["empty", "older-version", "stale-from", "drops-a-cause", "extra-key",
                                   "other-transition", "other-machine"])
def test_cr0027_overlay_trust_anchor_probes_fail_closed(probe):
    """AT-FR-POL-08 (CR-0027). EMPTY, OLDER COPY (another K2 version; a stale `from`), ALTERED WITH ITS METADATA (a `to` that drops a cause; an
    extra key that would change a guard), ALTERNATE PATH (the same text aimed at T10, or at an execution_run
    transition): the loader refuses (ValueError) instead of applying anything."""
    ov = _overlay()
    entry = ov["replace_trigger"][0]
    if probe == "empty":
        ov = {}
    elif probe == "older-version":
        ov["applies_to"] = "state-machines.yaml 1.0.0-draft.2"
    elif probe == "stale-from":
        entry["from"] = entry["from"].replace(" | human.pause", "")
    elif probe == "drops-a-cause":
        entry["to"] = "suspend.requested (budget.exhausted | policy.rejection_limit)"
    elif probe == "extra-key":
        ov["replace_guard"] = [{"machine": "task", "id": "T07", "pre": []}]
    elif probe == "other-transition":
        entry["id"] = "T10"
    elif probe == "other-machine":
        entry["machine"] = "execution_run"
    with pytest.raises(ValueError):  # AT-FR-POL-08: NEGATIVE altered-k2-overlay-refused
        apply_overlay(_baseline_doc(), ov)


def test_cr0027_t07_is_applied_with_the_named_cause(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0027)."""
    w = World(tmp_path, base_registry)
    w.deny(3)
    settle(w.p)
    (ev,) = suspensions(w.p.store, w.impl)
    cmd = thaw(ev.payload["command"])
    assert cmd["transition_id"] == "T07" and cmd["payload"]["trigger"] == "suspend.requested"
    assert cmd["payload"]["cause"] == "policy.rejection_limit"  # AT-FR-POL-08: POSITIVE t07-applied-with-the-named-cause
    assert cmd["payload"]["limit"] == 3 and cmd["payload"]["denials"] == 3
    assert w.p.state("task", w.impl) == "SUSPENDED" and w.p.state("execution_run", w.run) == "SUSPENDED"


def test_cr0027_a_k2_that_does_not_name_the_cause_never_suspends_by_t07(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0027). ABSENT overlay (the engine runs on the frozen baseline K2): the rejection limit does not use T07 for a cause K2
    does not list; the T10 fail-safe applies (FAILED_TERMINAL, owner escalation), naming why. Pre-CR-0027 the code
    applied T07 regardless of the trigger list."""
    w = World(tmp_path, base_registry)
    w.p.cp.engine.k2 = parse(_baseline_doc())
    w.deny(3)
    settle(w.p)
    assert suspensions(w.p.store, w.impl) == []  # AT-FR-POL-08: NEGATIVE unlisted-cause-never-suspends-by-t07
    (ev,) = terminal_failures(w.p.store, w.impl)
    assert "CR-0027" in thaw(ev.payload["command"]["payload"])["suspension_refused"]
    assert w.p.state("task", w.impl) == "FAILED_TERMINAL" and len(escalations(w.p.store, w.impl)) == 1


# ------------------------------------------------------------------------------------------------ suspension + lease
def test_cr0027_suspension_releases_the_lease_and_the_old_fencing_token_is_refused_everywhere(tmp_path,
                                                                                           base_registry):
    """AT-FR-POL-08 (CR-0027)."""
    w = World(tmp_path, base_registry)
    w.deny(3)
    settle(w.p)
    t = w.p.proj("task", w.impl)
    assert t.state == "SUSPENDED" and t.data.get("lease_id") is None and t.data.get("lease_expires") is None
    with pytest.raises((Conflict, PolicyDenied)):  # AT-FR-POL-08: NEGATIVE old-fencing-token-refused-by-lease-renewal
        w.p.cp.leases.renew(w.impl, w.tok)
    with pytest.raises((Conflict, PolicyDenied)):  # AT-FR-POL-08: NEGATIVE old-fencing-token-refused-by-run-identity
        w.ids.verify(w.bearer)
    with pytest.raises((Conflict, PolicyDenied)):
        w.ids.issue(run_id=w.run, task_id=w.impl, project_id=w.p.prj, fencing_token=w.tok,
                    audience="control_plane_run_api")
    res = call(w.b2, "result", w.run, w.bearer, w.lease, result_body(w.impl))
    assert res.status == 409 and lease_lost(res.status, res.body), res.body  # AT-FR-POL-08: NEGATIVE old-fencing-token-result-refused
    assert w.p.state("task", w.impl) == "SUSPENDED"


# ------------------------------------------------------------------------------------------------ sandbox termination
def test_cr0027_t07_suspension_destroys_the_sandbox_through_the_sandbox_manager(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0027)."""
    w = World(tmp_path, base_registry)
    w.deny(3)
    settle(w.p)
    w.p.cp.dispatcher.drain()
    assert _destroyed(w, "execution_run.R05")  # AT-FR-POL-08: NEGATIVE suspension-sandbox-destroyed
    with w.p.store.read() as u:
        assert u.projections.get("record:sandbox", w.run).data["status"] == "DESTROYED"


def test_cr0027_t10_fail_safe_cancel_reaches_the_adapter_and_r11_destroys_the_sandbox(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0027). T07 refused (no checkpoint port): T10 couples R09; the adapter manager delivers runtime.cancel to the run's
    adapter, its cancel-result applies R11 and R11's sandbox.destroy ends the sandbox."""
    w = World(tmp_path, base_registry, adapter=True)
    w.p.cp.run_checkpoint = None
    w.p.cp.requirements.checkpoint = None
    w.deny(3)
    settle(w.p)
    assert w.p.state("task", w.impl) == "FAILED_TERMINAL" and w.p.state("execution_run", w.run) == "CANCELLING"
    w.p.cp.dispatcher.drain()
    assert w.adapter.cancels == [w.run]
    assert w.p.state("execution_run", w.run) == "CANCELLED"
    assert _destroyed(w, "execution_run.R11")  # AT-FR-POL-08: NEGATIVE t10-fail-safe-adapter-cancel-destroys-sandbox
    assert w.p.state("task", w.impl) == "FAILED_TERMINAL"


def test_cr0027_t10_fail_safe_unanswered_cancel_is_forced_at_the_deadline(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0027). The cancel is never answered (no adapter manager composed, as after a restart without the runtime, or a
    delivery that failed): before checkpoint 26 the run stayed CANCELLING for ever and its sandbox kept running (the
    cancellation job only looked at tasks with a cancel request). Now the plane's cancellation maintenance job records
    the run's cancel deadline, and once it passed revokes the credentials, destroys the sandbox and applies R11
    cancel.timeout; also on a restarted plane."""
    w = World(tmp_path, base_registry)
    w.p.cp.run_checkpoint = None
    w.p.cp.requirements.checkpoint = None
    w.deny(3)
    settle(w.p)
    assert w.p.state("task", w.impl) == "FAILED_TERMINAL" and w.p.state("execution_run", w.run) == "CANCELLING"
    w.p.cp.run_sandbox = w.sandbox
    jobs = w.p.cp.maintenance(w.p.prj)
    jobs.run_due()
    assert w.p.state("execution_run", w.run) == "CANCELLING" and not _destroyed(w, "cancel.timeout")
    q = _plane(tmp_path / "plane.db", w.clock, base_registry, prj=w.p.prj)          # restart
    backend = Backend()
    q.cp.run_sandbox = q.cp.sandboxes(backend, state_dirs=(str(tmp_path / "state"),))
    w.clock.advance(minutes=5)
    q.cp.maintenance(q.prj).run_due()
    assert (w.run, "cancel.timeout") in backend.destroyed  # AT-FR-POL-08: NEGATIVE unanswered-cancel-sandbox-destroyed-at-deadline
    assert q.state("execution_run", w.run) == "CANCELLED" and q.state("task", w.impl) == "FAILED_TERMINAL"
    assert runs_of(q.store, w.impl) == [w.run]


def test_cr0027_positive_control_a_cancel_before_its_deadline_waits(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0027). Positive control: before the deadline nothing is forced (the adapter may still answer)."""
    w = World(tmp_path, base_registry)
    w.p.cp.run_checkpoint = None
    w.p.cp.requirements.checkpoint = None
    w.deny(3)
    settle(w.p)
    c = w.p.cp.cancellation(w.p.prj, sandbox=w.sandbox)
    assert c.tick().get("orphan_waiting") == [w.run]
    w.clock.advance(seconds=30)
    out = c.tick()
    assert out.get("orphan_waiting") == [w.run] and "orphan_forced" not in out  # AT-FR-POL-08: POSITIVE cancel-waits-until-its-deadline
    assert w.p.state("execution_run", w.run) == "CANCELLING" and w.backend.destroyed == []


# ------------------------------------------------------------------------------------------------ persistent recovery
def _crash_copy(w, n):
    """n denials while a conductor turn holds the plane lock (the deferred suspension cannot run), then a consistent
    copy of the store taken before the turn ends: the plane 'stopped' with the denials logged and nothing applied."""
    with w.p.cp.mutations:
        w.deny(n)
        assert w.p.state("task", w.impl) == "RUNNING"
        backup(w.tmp / "plane.db", w.tmp / "crashed.db")


def test_cr0027_restarted_reaper_uses_the_runs_configured_lower_limit(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0027). Configured limit 2. Two denials; the plane stops before the deferred suspension runs. The restarted plane has
    no run endpoints composed yet; at lease expiry its reaper must fail the run at ITS limit (2). Pre-fix the reaper
    used the default 3, restarted the task with R14 + T08 and leased a fresh run whose count started at zero."""
    w = World(tmp_path, base_registry, limit=2)
    _crash_copy(w, 2)
    q = _plane(tmp_path / "crashed.db", w.clock, base_registry, prj=w.p.prj)
    assert q.state("task", w.impl) == "RUNNING" and q.cp.policy_engine.run_denials(w.run) == 2
    _expire_reap_tick(q, w.clock)
    assert q.state("task", w.impl) == "FAILED_TERMINAL"  # AT-FR-POL-08: NEGATIVE restarted-reaper-uses-configured-limit
    assert runs_of(q.store, w.impl) == [w.run]
    (ev,) = terminal_failures(q.store, w.impl)
    assert thaw(ev.payload["command"]["payload"])["limit"] == 2


def test_cr0027_restarted_reaper_does_not_fail_a_run_under_its_configured_higher_limit(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0027). Configured limit 5. Three denials (under 5); restart; lease expiry: the run is restarted as any run under its
    limit (R14 + T08, a new run), not failed by the default 3 (pre-fix: FAILED_TERMINAL with an owner escalation)."""
    w = World(tmp_path, base_registry, limit=5)
    _crash_copy(w, 3)
    q = _plane(tmp_path / "crashed.db", w.clock, base_registry, prj=w.p.prj)
    w.clock.advance(hours=2)
    q.cp.leases.reap()
    assert q.state("execution_run", w.run) == "EXPIRED"
    q.tick()
    assert q.state("task", w.impl) in ("LEASED", "RUNNING")  # AT-FR-POL-08: POSITIVE restarted-reaper-keeps-higher-configured-limit
    assert terminal_failures(q.store, w.impl) == [] and q.proj("task", w.impl).data["current_run_id"] != w.run


def test_cr0027_the_suspension_and_the_refusal_survive_a_restart_with_the_configured_limit(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0027). Configured limit 2: the second denial suspends (T07) and the reopened store keeps it; a new plane's endpoints
    composed with the DEFAULT limit still refuse the run (the run's bound limit is 2)."""
    w = World(tmp_path, base_registry, limit=2)
    w.deny(2)
    settle(w.p)
    assert w.p.state("task", w.impl) == "SUSPENDED"
    q = _plane(tmp_path / "plane.db", w.clock, base_registry, prj=w.p.prj)
    assert q.state("task", w.impl) == "SUSPENDED" and q.state("execution_run", w.run) == "SUSPENDED"
    _, b2q = _endpoints(q)                                     # composed with the default (3)
    assert b2q.rejection.limit == 3 and b2q.rejection.limit_for(w.run) == 2
    r = ask(q, b2q, w.run, w.bearer, ALLOWED, w.lease)
    assert r.status == 409 and lease_lost(r.status, r.body), r.body  # AT-FR-POL-08: NEGATIVE suspension-refusal-survives-restart
    _expire_reap_tick(q, w.clock)
    assert q.state("task", w.impl) == "SUSPENDED" and runs_of(q.store, w.impl) == [w.run]


def test_cr0027_bound_limit_trust_anchor_probes(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0027). ABSENT: no binding -> the instance's limit. EMPTY/malformed: ignored. OLDER COPY: a second bind with another
    limit never rewrites the first. ALTERED: a record under this run id naming another run is ignored. ALTERNATE
    ROOT: another run's binding does not apply to this run."""
    from asmh.sched.rejection_limit import RejectionLimitSuspension
    w = World(tmp_path, base_registry)
    eng = w.p.cp.engine
    lim = RejectionLimitSuspension(eng, w.p.cp.policy_engine, limit=3)
    svc = {"id": "asmh-control-plane", "kind": "service"}
    other = new_id("run")
    assert lim.bound_limit(other) is None and lim.limit_for(other) == 3                       # ABSENT
    for i, bad in enumerate((0, -1, "2", True, None, [2])):                                     # EMPTY / malformed
        rid = new_id("run")
        eng.put_record("rejection_limit", rid, {"run_id": rid, "limit": bad}, project_id=w.p.prj, actor=svc,
                       idempotency_key=f"bad{i}")
        assert lim.bound_limit(rid) is None and lim.limit_for(rid) == 3, bad
    forged = new_id("run")
    eng.put_record("rejection_limit", forged, {"run_id": other, "limit": 99}, project_id=w.p.prj, actor=svc,
                   idempotency_key="forged")
    assert lim.limit_for(forged) == 3                                                          # ALTERED
    a = RejectionLimitSuspension(eng, w.p.cp.policy_engine, limit=2)
    b = RejectionLimitSuspension(eng, w.p.cp.policy_engine, limit=7)
    # checkpoint 27 (CP26-03): a binding is trusted only for the committed run it names (its run, task and project),
    # so the first-write-wins probe binds the World's own run (it has decided nothing yet), not a run id with no
    # committed execution run (bind refuses that now)
    with pytest.raises(ValidationError):
        a.bind(other, task_id=w.impl, project_id=w.p.prj)
    assert a.bind(w.run, task_id=w.impl, project_id=w.p.prj) == 2
    assert b.bind(w.run, task_id=w.impl, project_id=w.p.prj) == 2                             # first write wins
    assert b.limit_for(w.run) == 2 and b.limit_for(new_id("run")) == 7  # AT-FR-POL-08: NEGATIVE bound-limit-not-rewritten-or-borrowed


# ------------------------------------------------------------------------------------------------ unauthorized restart
def _task_cmd(p, impl, tid, actor, **kw):
    t = p.proj("task", impl)
    return Command("task", impl, tid, t.version, actor, new_id("evt"), p.prj, **kw)


def test_cr0027_a_suspended_task_is_not_resumed_by_an_agent_a_service_or_a_human_without_the_role(tmp_path,
                                                                                                   base_registry):
    """AT-FR-POL-08 (CR-0027)."""
    w = World(tmp_path, base_registry)
    w.deny(3)
    settle(w.p)
    assert w.p.state("task", w.impl) == "SUSPENDED"
    eng = w.p.cp.engine
    for actor in ({"id": "builder-1", "kind": "agent_role"},          # an agent, with the owner role in the directory
                  {"id": "asmh-control-plane", "kind": "service"},
                  {"id": "rita", "kind": "human"}):                     # a reviewer, not owner or operator
        with pytest.raises(PreconditionFailed) as e:  # AT-FR-POL-08: NEGATIVE suspended-task-not-resumed-by-agent-service-or-non-owner
            eng.transition(_task_cmd(w.p, w.impl, "T11", actor, guard_inputs={"session": True,
                                                                               "human_resume": True}))
        assert "suspension_resolved" in str(e.value.extensions.get("failed")), e.value.extensions
    # the K4 API: the run's own token, and a human token without owner/operator; a human whose TOKEN claims every role
    # is still checked against the directory (rita is a reviewer there)
    agent = w.p.cp.api(run_identity=w.ids, human_tokens=lambda t: None)
    r = w.k4(agent, f"/tasks/{w.impl}:resume", {"note": "agent resume"}, "k-agent-resume-1", bearer=w.bearer)
    assert r.status in (401, 403, 409), r.body  # AT-FR-POL-08: NEGATIVE run-token-cannot-resume-its-task
    r = w.k4(w.api("rita", frozenset({"reviewer"})), f"/tasks/{w.impl}:resume", {"note": "x"}, "k-rita-resume-1")
    assert r.status == 403, r.body
    r = w.k4(w.api("rita"), f"/tasks/{w.impl}:resume", {"note": "x"}, "k-rita-resume-2")
    assert r.status == 412 and "rita may not resume" in str(r.body), r.body
    w.p.tick()
    w.clock.advance(hours=2)
    w.p.cp.leases.reap()
    w.p.tick()
    assert w.p.state("task", w.impl) == "SUSPENDED" and runs_of(w.p.store, w.impl) == [w.run]  # AT-FR-POL-08: NEGATIVE suspended-task-never-re-leased


def test_cr0027_the_owners_k4_resume_restarts_the_task_with_a_fresh_run(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0027). Positive: the owner's K4 resume (T11 human.resume) makes the task READY; the scheduler leases it and the
    suspended run is superseded by a RESTART run (R08; no phase 1 adapter resumes a session) whose denial count starts
    at zero: its next call is decided on its own. Pre-fix the K4 resume never carried the human session, so T11's
    suspension_resolved refused even the owner and the task could never be resumed."""
    w = World(tmp_path, base_registry)
    w.deny(3)
    settle(w.p)
    r = w.k4(w.api(), f"/tasks/{w.impl}:resume", {"note": "owner reviewed the denials"}, "k-owner-resume-1")
    assert r.status == 202, r.body
    assert w.p.state("task", w.impl) == "READY"  # AT-FR-POL-08: POSITIVE owner-k4-resume-resolves-the-suspension
    w.p.tick()
    t = w.p.proj("task", w.impl)
    new_run = t.data["current_run_id"]
    assert t.state == "LEASED" and new_run != w.run
    assert w.p.state("execution_run", w.run) == "SUPERSEDED"
    assert thaw(w.p.proj("execution_run", new_run).data)["mode"] == "RESTART"
    assert w.p.cp.policy_engine.run_denials(new_run) == 0  # AT-FR-POL-08: POSITIVE resumed-task-runs-a-fresh-run-with-zero-denials
    hb = call(w.b2, "heartbeat", w.run, w.bearer, w.lease, {"ts": w.p.clock.iso()})
    assert lease_lost(hb.status, hb.body), hb.body                       # the old run stays refused


def test_cr0027_a_failed_terminal_task_is_reopened_only_by_the_owner_on_a_granted_escalation(tmp_path,
                                                                                             base_registry):
    """AT-FR-POL-08 (CR-0027). T10 fail-safe: FAILED_TERMINAL is left only by T17 (human.reopen) on the owner's GRANTED ESCALATION. The
    reopen before the grant, the run's own token, an agent or a service granting the escalation are refused; the
    scheduler never leases the task meanwhile. Then the owner grants and reopens: READY; once the cancelled run has
    ended (the adapter's cancel-result, R11) the scheduler leases a new run (INV-05: never beside a live run)."""
    w = World(tmp_path, base_registry, adapter=True)
    w.p.cp.run_checkpoint = None
    w.p.cp.requirements.checkpoint = None
    w.deny(3)
    settle(w.p)
    assert w.p.state("task", w.impl) == "FAILED_TERMINAL"
    (esc,) = escalations(w.p.store, w.impl)
    body = {"max_attempts": 2, "budget": {"tokens": 1000, "cost_usd": 0.1, "wall_seconds": 600},
            "reason": "owner reviewed the denials"}
    r = w.k4(w.api(), f"/tasks/{w.impl}:reopen", body, "k-owner-reopen-0")
    assert r.status == 412, r.body  # AT-FR-POL-08: NEGATIVE reopen-without-granted-escalation-refused
    agent = w.p.cp.api(run_identity=w.ids, human_tokens=lambda t: None)
    r = w.k4(agent, f"/tasks/{w.impl}:reopen", body, "k-agent-reopen-1", bearer=w.bearer)
    assert r.status in (401, 403, 409), r.body
    for actor in ({"id": "builder-1", "kind": "agent_role"}, {"id": "asmh-control-plane", "kind": "service"}):
        with pytest.raises((PolicyDenied, PreconditionFailed)):  # AT-FR-POL-08: NEGATIVE escalation-not-granted-by-agent-or-service
            w.p.cp.approvals.grant(esc.entity_id, actor, esc.data["binds_digest"])
    w.p.tick()
    assert w.p.state("task", w.impl) == "FAILED_TERMINAL" and runs_of(w.p.store, w.impl) == [w.run]
    r = w.p.cp.api(verify_token=lambda b: HumanToken(OWNER["id"], ALL, {w.p.prj: ALL})).handle(
        "POST", f"/v1/projects/{w.p.prj}/approvals/{esc.entity_id}:grant",
        headers={"Authorization": "Bearer t", "Idempotency-Key": "k-owner-grant-1"},
        body={"expected_binds_digest": esc.data["binds_digest"]})
    assert r.status in (200, 202), r.body
    r = w.k4(w.api(), f"/tasks/{w.impl}:reopen", body, "k-owner-reopen-1")
    assert r.status == 202, r.body
    assert w.p.state("task", w.impl) == "READY"  # AT-FR-POL-08: POSITIVE owner-reopens-after-granted-escalation
    w.p.tick()
    assert w.p.state("task", w.impl) == "READY"              # the old run is still CANCELLING: nothing is leased
    w.p.cp.dispatcher.drain()                                # runtime.cancel -> cancel-result -> R11 CANCELLED
    assert w.p.state("execution_run", w.run) == "CANCELLED"
    w.p.tick()
    assert w.p.state("task", w.impl) == "LEASED" and w.p.proj("task", w.impl).data["current_run_id"] != w.run
