"""Checkpoint 26, finding CP25-04 (FR-POL-08): the per-run rejection limit actually suspends the run.

Frozen SRS FR-POL-08 / AT-FR-POL-08: "repeated denials shall count toward a per-run rejection limit (default 3) that
suspends the run"; "the third denial suspends the run". K2 expresses the suspension with T07 (RUNNING -> SUSPENDED,
couples R05: run SUSPENDED, checkpoint written, lease released, owner escalation, sandbox.pause_or_destroy).

Before checkpoint 26 the policy side only SAID so (B's PEP raised RejectionLimitReached(suspend_run=True), the run
permission decider appended `rejection_limit_reached` to the DENY) and nothing on the composed run path consumed it:
the run stayed RUNNING with its lease, its later tool calls were decided as if nothing happened, its heartbeats renewed
the lease and its result could complete the task.

Here a real leased build run on the composed plane (A's scheduler lease, B's run token and policy engine over the
signed base bundle, C's B2 run endpoints from ControlPlane.run_endpoints, a durable SQLite state store) repeats the
same denied tool call: the third denial suspends it through K2 T07/R05 in the durable store, the lease and fencing
token stop working, the runtime is told to stop (heartbeat answer the shim treats as a lost lease) and its sandbox is
torn down (R05 sandbox.pause_or_destroy), every later action is refused, and all of it survives a restart (the store
reopened by a new plane). Positive control: under the limit the run keeps working.
"""
from __future__ import annotations

import sqlite3

import pytest

from asmh.adapters.sdk import lease_lost
from asmh.core.api import SqliteStateStore, new_id, record_digest, thaw
from tests.dev.k1_support import BUNDLE_DIGEST, POLICY_BUNDLE
from tests.dev.test_integration_flow import (RUN_KEYS, Clock, Platform, _b2_call, _policy_engine, run_task,
                                             to_implementation)

WORK = "/work/repo"
DENIED = ("launch_rocket", {"path": "src/app.py"})          # not a registered tool: DENY by the signed bundle
ALLOWED = ("read_file", {"path": "README.md"})              # registered, inside the run's confinement: ALLOW (other params: LLD C04.1 keys the no-retry rule on (run, action type, params digest))


class Backend:
    """The C19 sandbox backend port (create/destroy); records what the manager asked for."""

    def __init__(self):
        self.created, self.destroyed = [], []

    def create(self, run_id, plan):
        self.created.append(run_id)
        return {"vm": f"fc-{run_id}"}

    def destroy(self, run_id, *, reason):
        self.destroyed.append((run_id, reason))


def _plane(path, clock, registry, *, prj=None):
    store = SqliteStateStore(path, clock=clock.dt)
    p = Platform(store, clock, policy_engine=_policy_engine(registry, store))
    if prj is not None:
        p.prj = prj
    # the plane's run-checkpoint port (T07 needs a checkpoint at the current task version, checkpoint_current)
    p.cp.run_checkpoint = lambda r: p.cp.checkpoints.write(run_id=r, context_bundle_digest=BUNDLE_DIGEST,
                                                           bundle_only=True)
    return p


def _endpoints(p):
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    b2 = p.cp.run_endpoints(policy=p.cp.run_permissions(confinement_of=lambda r: {"workspace_root": WORK,
                                                                                   "outputs_root": WORK + "/outputs"}),
                            policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids)
    return ids, b2


@pytest.fixture
def leased_run(tmp_path, base_registry):
    """A RUNNING build task leased by the scheduler, its run's B2 endpoints composed with the plane's policy engine."""
    clock = Clock()
    p = _plane(tmp_path / "plane.db", clock, base_registry)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    ids, b2 = _endpoints(p)
    bearer = ids.issue(run_id=run, task_id=impl, project_id=p.prj, fencing_token=tok,
                       audience="control_plane_run_api").token
    backend = Backend()
    p.cp.sandboxes(backend, state_dirs=(str(tmp_path / "state"),))     # C19 handlers on the plane's outbox
    return p, b2, impl, run, bearer, tok, backend, clock


def call(b2, endpoint, run, bearer, lease, body):
    """A B2 request as the runtime sends it: the lease it was started under (`lease` = (lease_id, fencing token)),
    whatever the plane holds now."""
    full = {"run_id": run, "lease_id": lease[0], "fencing_token": lease[1],
            "idempotency_key": "k-" + new_id("evt"), **body}
    return b2.handle(endpoint, run, token=bearer, idempotency_key=full["idempotency_key"], body=full)


def ask(p, b2, run, bearer, call_, lease=None):
    tool, params = call_
    body = {"tool": tool, "params": params, "params_digest": record_digest(params)}
    if lease is None:
        return _b2_call(p, b2, "permission", run, bearer, body)
    return call(b2, "permission", run, bearer, lease, body)


def backup(src, dst):
    """A consistent copy of the SQLite database (WAL included)."""
    a, b = sqlite3.connect(src), sqlite3.connect(dst)
    a.backup(b)
    a.close()
    b.close()


def settle(p):
    """The next holder of the plane lock applies the state changes the permission path handed over (N4-05)."""
    with p.cp.mutations:
        pass


def denials(p, run):
    return [e.payload for e in p.store.iter_events()
            if e.type == "policy.decided" and e.payload.get("run_id") == run and e.payload["decision"] == "DENY"]


def suspensions(store, impl):
    return [e for e in store.iter_events() if e.type.startswith("task.") and e.subject_id == impl
            and e.payload.get("command", {}).get("transition_id") == "T07"]


def result_body(impl):
    return {"task_id": impl, "status": "COMPLETED", "commit": "0" * 40, "changed_files": [], "artifacts": [],
            "local_tests": [], "proposal_ids": [], "final_message": "done", "claims": [],
            "usage": {"tokens_in": 10, "tokens_out": 5, "cost_usd": 0.0, "wall_seconds": 1.0}}


# ------------------------------------------------------------------------------------------------ positive control
def test_at_fr_pol_08_under_the_limit_the_run_continues(leased_run):
    """Two denials of the same request (the first by the bundle, the second as a retry after deny): the run is still
    RUNNING with its lease, an allowed call is ALLOW and a heartbeat renews the lease."""
    p, b2, impl, run, bearer, tok, _, _ = leased_run
    for _ in range(2):
        r = ask(p, b2, run, bearer, DENIED)
        assert r.status == 200 and r.body["decision"] == "DENY", r.body
        assert "rejection_limit_reached" not in r.body["reasons"]
    settle(p)
    assert len(denials(p, run)) == 2
    assert p.state("task", impl) == "RUNNING"  # AT-FR-POL-08: POSITIVE under-the-limit-the-run-continues
    assert p.state("execution_run", run) == "RUNNING"
    r = ask(p, b2, run, bearer, ALLOWED)
    assert r.status == 200 and r.body["decision"] == "ALLOW", r.body  # AT-FR-POL-08: POSITIVE under-the-limit-allowed-call-still-allowed
    hb = _b2_call(p, b2, "heartbeat", run, bearer, {"ts": p.clock.iso()})
    assert hb.status == 200 and hb.body["status"] == "OK", hb.body
    settle(p)
    assert p.state("task", impl) == "RUNNING" and p.proj("task", impl).data["lease_token"] == tok
    assert suspensions(p.store, impl) == []


# ------------------------------------------------------------------------------------------------ the third denial
def test_at_fr_pol_08_the_third_denial_suspends_the_run_through_k2_t07_and_survives_a_restart(leased_run, tmp_path,
                                                                                base_registry):
    p, b2, impl, run, bearer, tok, backend, clock = leased_run
    lease = (p.proj("task", impl).data["lease_id"], tok)           # what the runtime was started under
    answers = [ask(p, b2, run, bearer, DENIED) for _ in range(3)]
    assert [a.body["decision"] for a in answers] == ["DENY"] * 3
    assert "rejection_limit_reached" in answers[2].body["reasons"]
    settle(p)

    # K2 T07 (couples R05) in the durable store, with the reason and the denials that caused it
    t = p.proj("task", impl)
    assert t.state == "SUSPENDED"  # AT-FR-POL-08: NEGATIVE third-denial-suspends-the-run
    assert p.state("execution_run", run) == "SUSPENDED"
    assert t.data["suspended_from"] == "RUNNING" and t.data["suspension_reason"] == "REJECTION_LIMIT_REACHED"
    (ev,) = suspensions(p.store, impl)
    cmd = thaw(ev.payload["command"]["payload"])
    assert cmd["reason"] == "REJECTION_LIMIT_REACHED" and cmd["run_id"] == run and cmd["denials"] == 3
    assert sorted(cmd["decision_ids"]) == sorted(d["decision_id"] for d in denials(p, run))
    assert t.data["escalation"]["transition"] == "T07"          # the owner's escalation was opened by T07

    # lease and fencing token invalidated
    assert t.data.get("lease_id") is None and t.data.get("lease_expires") is None  # AT-FR-POL-08: NEGATIVE suspended-run-lease-released
    view = b2.run_view(run)
    assert view.revoked and view.lease_id == ""

    # cancellation delivered: the heartbeat answer is a lost lease for the shim (it stops the runtime), and R05's
    # sandbox.pause_or_destroy tears the run's sandbox down through the C19 manager
    hb = call(b2, "heartbeat", run, bearer, lease, {"ts": p.clock.iso()})
    assert lease_lost(hb.status, hb.body), hb  # AT-FR-POL-08: NEGATIVE suspended-run-told-to-stop
    p.cp.dispatcher.drain()
    with p.store.read() as u:
        rows = [i for i in u.outbox.items() if i.effect == "sandbox.pause_or_destroy"]
    assert [r.state for r in rows] == ["DONE"], rows
    assert (run, "execution_run.R05") in backend.destroyed  # AT-FR-POL-08: NEGATIVE suspended-run-sandbox-torn-down

    # every later action of the run is refused
    r = ask(p, b2, run, bearer, ALLOWED, lease)
    assert r.status == 409 and lease_lost(r.status, r.body), r.body  # AT-FR-POL-08: NEGATIVE post-limit-tool-call-refused
    res = call(b2, "result", run, bearer, lease, result_body(impl))
    assert res.status == 409 and lease_lost(res.status, res.body), res.body
    prop = call(b2, "proposals", run, bearer, lease, {"task_id": impl, "proposal_id": new_id("prp"),
                                                      "kind": "task_graph.update", "target": {"entity": "task_graph"},
                                                      "body": {"add_tasks": [], "objectives": [],
                                                               "remove_task_ids": []}})
    assert prop.status == 409, prop.body
    assert p.state("task", impl) == "SUSPENDED" and p.state("execution_run", run) == "SUSPENDED"

    # restart: a new plane on the reopened store
    q = _plane(tmp_path / "plane.db", clock, base_registry, prj=p.prj)
    assert q.state("task", impl) == "SUSPENDED"  # AT-FR-POL-08: NEGATIVE suspension-survives-restart
    assert q.proj("task", impl).data["suspension_reason"] == "REJECTION_LIMIT_REACHED"
    assert q.state("execution_run", run) == "SUSPENDED"
    assert len(suspensions(q.store, impl)) == 1
    _, b2q = _endpoints(q)
    hb = call(b2q, "heartbeat", run, bearer, lease, {"ts": q.clock.iso()})
    assert lease_lost(hb.status, hb.body), hb
    r = ask(q, b2q, run, bearer, ALLOWED, lease)
    assert r.status == 409, r.body  # AT-FR-POL-08: NEGATIVE post-limit-tool-call-refused-after-restart


def test_at_fr_pol_08_a_call_in_the_window_before_the_suspension_is_applied_is_denied(leased_run):
    """The permission path never waits for the plane lock (K1 250 ms, N4-05), so the suspension is applied by the next
    holder. While a conductor turn holds the lock, the run's next call (an otherwise ALLOWED one) is already refused:
    the run is at its limit in the decision log, which is what the check reads."""
    p, b2, impl, run, bearer, _, _, _ = leased_run
    with p.cp.mutations:                                    # a conductor turn
        for _ in range(3):
            ask(p, b2, run, bearer, DENIED)
        assert p.state("task", impl) == "RUNNING"           # not applied yet: the turn holds the lock
        r = ask(p, b2, run, bearer, ALLOWED)
        assert r.status == 200 and r.body["decision"] == "DENY", r.body  # AT-FR-POL-08: NEGATIVE at-limit-call-denied-before-suspension-applied
        assert r.body["reasons"] == ["rejection_limit_reached"]
    settle(p)
    assert p.state("task", impl) == "SUSPENDED"
    assert p.cp.mutations.deferred_errors == []


def test_at_fr_pol_08_a_suspension_t07_refuses_still_leaves_the_run_unable_to_act(leased_run):
    """No run-checkpoint port: T07's checkpoint_current refuses the suspension (logged request.rejected). The run is
    still RUNNING on paper but at its limit, so every later request is refused: a tool call DENY, a heartbeat REVOKED
    (the shim stops the runtime, and the lease is not renewed), a result 409 REJECTION_LIMIT_REACHED (the task is not
    completed), each refusal logged."""
    p, b2, impl, run, bearer, tok, _, _ = leased_run
    p.cp.run_checkpoint = None
    p.cp.requirements.checkpoint = None
    exp = p.proj("task", impl).data["lease_expires"]
    for _ in range(3):
        ask(p, b2, run, bearer, DENIED)
    settle(p)
    assert p.state("task", impl) == "RUNNING" and suspensions(p.store, impl) == []
    r = ask(p, b2, run, bearer, ALLOWED)
    assert r.body["decision"] == "DENY" and r.body["reasons"] == ["rejection_limit_reached"], r.body
    hb = _b2_call(p, b2, "heartbeat", run, bearer, {"ts": p.clock.iso()})
    assert hb.status == 200 and hb.body["status"] == "REVOKED", hb.body  # AT-FR-POL-08: NEGATIVE refused-suspension-run-told-to-stop
    assert p.proj("task", impl).data["lease_expires"] == exp               # not renewed
    res = _b2_call(p, b2, "result", run, bearer, result_body(impl))
    assert res.status == 409 and res.body["reason"] == "REJECTION_LIMIT_REACHED", res.body  # AT-FR-POL-08: NEGATIVE refused-suspension-result-refused
    assert p.state("task", impl) == "RUNNING" and p.state("execution_run", run) == "RUNNING"
    refused = [e.payload for e in p.store.iter_events() if e.type == "request.rejected"
               and e.subject_id == run and e.payload.get("reason") == "REJECTION_LIMIT_REACHED"]
    assert sorted(x["endpoint"] for x in refused) == ["heartbeat", "permission", "result"]


# ------------------------------------------------------------------------------------------------ trust anchor probes
def test_at_fr_pol_08_probe_absent_and_empty_denials_suspend_nothing(leased_run):
    """ABSENT: no denial of this run logged; EMPTY: DENY decisions logged with no run id (a service or human subject).
    Neither counts toward this run's limit: the run continues."""
    p, b2, impl, run, bearer, _, _, _ = leased_run
    eng = p.cp.policy_engine
    for i in range(4):                                       # DENY with no run in the subject
        eng.decide({"action": {"type": "net.egress", "target": f"e{i}.com",
                               "params": {"host": f"e{i}.com", "port": 443},
                               "params_digest": record_digest({"host": f"e{i}.com", "port": 443})},
                    "subject": {"principal": "svc", "kind": "service", "role": "integrator", "run_id": ""},
                    "project": {"id": p.prj, "profile": [], "risk_class": "MEDIUM", "lifecycle_state": "IMPLEMENTATION"},
                    "data_classes": [], "context": {"time": p.clock.iso()}, "history": {"prior_denials_same_params": 0}})
    r = ask(p, b2, run, bearer, ALLOWED)
    settle(p)
    assert r.body["decision"] == "ALLOW" and p.state("task", impl) == "RUNNING"  # AT-FR-POL-08: POSITIVE denials-of-no-run-do-not-count


def test_at_fr_pol_08_probe_another_runs_denials_do_not_suspend_this_run(leased_run, tmp_path, base_registry):
    """ALTERNATE ROOT: three DENYs logged for ANOTHER run id (same project, same store) leave this run running; and a
    second plane on an unrelated store with this run's id at its limit changes nothing here."""
    p, b2, impl, run, bearer, _, _, clock = leased_run
    other = new_id("run")
    eng = p.cp.policy_engine
    for i in range(3):
        params = {"host": f"x{i}.com", "port": 443}
        eng.decide({"action": {"type": "net.egress", "target": f"x{i}.com", "params": params,
                               "params_digest": record_digest(params)},
                    "subject": {"principal": other, "kind": "agent_role", "role": "builder", "run_id": other,
                                "task_id": impl, "task_kind": "IMPLEMENTATION", "fencing_token": 1},
                    "project": {"id": p.prj, "profile": [], "risk_class": "MEDIUM", "lifecycle_state": "IMPLEMENTATION"},
                    "data_classes": [], "context": {"time": p.clock.iso()}, "history": {"prior_denials_same_params": 0}})
    assert eng.run_denials(other) == 3 and eng.run_denials(run) == 0
    alt = SqliteStateStore(tmp_path / "other.db", clock=clock.dt)
    alt_eng = _policy_engine(base_registry, alt)
    for i in range(3):
        params = {"host": f"y{i}.com", "port": 443}
        alt_eng.decide({"action": {"type": "net.egress", "target": f"y{i}.com", "params": params,
                                   "params_digest": record_digest(params)},
                        "subject": {"principal": run, "kind": "agent_role", "role": "builder", "run_id": run,
                                    "task_id": impl, "task_kind": "IMPLEMENTATION", "fencing_token": 1},
                        "project": {"id": p.prj, "profile": [], "risk_class": "MEDIUM",
                                    "lifecycle_state": "IMPLEMENTATION"},
                        "data_classes": [], "context": {"time": p.clock.iso()},
                        "history": {"prior_denials_same_params": 0}})
    r = ask(p, b2, run, bearer, ALLOWED)
    settle(p)
    assert r.body["decision"] == "ALLOW" and p.state("task", impl) == "RUNNING"  # AT-FR-POL-08: POSITIVE other-runs-denials-do-not-count


def test_at_fr_pol_08_probe_suspension_record_altered_together_with_its_metadata_still_refuses(leased_run, tmp_path,
                                                                                 base_registry):
    """ALTERED: after the suspension, the task and run projections are rewritten in the database back to RUNNING
    with a live lease (state, version and data altered together). The reopened plane still refuses the run: the
    store's projection check refuses the altered rows, and the limit is read from the hash-chained decision log,
    which the alteration does not touch."""
    p, b2, impl, run, bearer, tok, _, clock = leased_run
    lease = (p.proj("task", impl).data["lease_id"], tok)
    for _ in range(3):
        ask(p, b2, run, bearer, DENIED)
    settle(p)
    assert p.state("task", impl) == "SUSPENDED"
    db = sqlite3.connect(tmp_path / "plane.db")
    cols = [c[1] for c in db.execute("PRAGMA table_info(projections)")]
    assert "state" in cols and "data" in cols, cols
    import json
    data = json.loads(db.execute("SELECT data FROM projections WHERE entity_type='task' AND entity_id=?",
                                 (impl,)).fetchone()[0])
    data.update(lease_id=lease[0], lease_expires=clock.ts() + 3600, lease_token=tok)
    data.pop("suspension_reason", None)
    data.pop("suspended_from", None)
    db.execute("UPDATE projections SET state='RUNNING', data=?, version=version+1 WHERE entity_type='task' "
               "AND entity_id=?", (json.dumps(data), impl))
    db.execute("UPDATE projections SET state='RUNNING', version=version+1 WHERE entity_type='execution_run' "
               "AND entity_id=?", (run,))
    db.commit()
    db.close()
    q = _plane(tmp_path / "plane.db", clock, base_registry, prj=p.prj)
    assert q.state("task", impl) == "RUNNING"                  # the alteration is what the plane now reads
    _, b2q = _endpoints(q)
    r = ask(q, b2q, run, bearer, ALLOWED, lease)
    assert r.status == 200 and r.body["decision"] == "DENY", r.body  # AT-FR-POL-08: NEGATIVE altered-suspension-still-refused
    assert r.body["reasons"] == ["rejection_limit_reached"]
    hb = call(b2q, "heartbeat", run, bearer, lease, {"ts": q.clock.iso()})
    assert lease_lost(hb.status, hb.body) or hb.body.get("status") == "REVOKED", hb.body
    settle(q)
    # the limit, read from the decision log, suspended the run again (a second T07): the rewrite bought nothing
    assert q.state("task", impl) == "SUSPENDED" and q.state("execution_run", run) == "SUSPENDED"
    assert q.proj("task", impl).data["suspension_reason"] == "REJECTION_LIMIT_REACHED"
    assert len(suspensions(q.store, impl)) == 2


def test_at_fr_pol_08_probe_an_older_copy_of_the_store_is_a_store_rollback(leased_run, tmp_path, base_registry):
    """OLDER COPY: the database copied after two denials and restored after the suspension. What the check trusts is
    the state store as a whole (its decision log and projections); a rollback of the whole store to before the third
    denial is a store-level rollback (the log anchor's concern, LLD C02.7 step 1), not something this check can see:
    the restored run is under its limit, and the next denial suspends it again (the limit still holds)."""
    p, b2, impl, run, bearer, tok, _, clock = leased_run
    lease = (p.proj("task", impl).data["lease_id"], tok)
    for _ in range(2):
        ask(p, b2, run, bearer, DENIED)
    settle(p)
    backup(tmp_path / "plane.db", tmp_path / "older.db")
    ask(p, b2, run, bearer, DENIED)
    settle(p)
    assert p.state("task", impl) == "SUSPENDED"
    q = _plane(tmp_path / "older.db", clock, base_registry, prj=p.prj)
    assert q.state("task", impl) == "RUNNING" and q.cp.policy_engine.run_denials(run) == 2
    _, b2q = _endpoints(q)
    r = ask(q, b2q, run, bearer, DENIED, lease)
    assert "rejection_limit_reached" in r.body["reasons"]
    settle(q)
    assert q.state("task", impl) == "SUSPENDED"  # AT-FR-POL-08: NEGATIVE rolled-back-store-suspends-at-the-next-denial


# ------------------------------------------------------------------------------------------------ equivalent defect
def test_every_r05_suspension_tears_the_sandbox_down(leased_run):
    """Equivalent-defect audit: R05's sandbox.pause_or_destroy had no handler on the plane's outbox, so NO suspension
    (budget, consultation, loop, rejection limit) ever stopped the run's sandbox. A budget suspension (the gateway's
    production path, BudgetControl.exhausted -> T07/R05) now has its sandbox destroyed by the C19 manager."""
    p, _, impl, run, _, _, backend, _ = leased_run
    p.cp.budget.exhausted(impl, reasons=["test: run budget spent"])
    assert p.state("task", impl) == "SUSPENDED" and p.state("execution_run", run) == "SUSPENDED"
    p.cp.dispatcher.drain()
    with p.store.read() as u:
        rows = [i for i in u.outbox.items() if i.effect == "sandbox.pause_or_destroy"]
    assert [r.state for r in rows] == ["DONE"], rows
    assert (run, "execution_run.R05") in backend.destroyed
    with p.store.read() as u:
        assert u.projections.get("record:sandbox", run).data["status"] == "DESTROYED"
