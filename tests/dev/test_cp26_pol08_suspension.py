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


def ask_once(p, b2, run, bearer, call_, lease=None):
    """One permission request, whatever its answer (for a test of the platform's own fail-closed answers)."""
    tool, params = call_
    body = {"tool": tool, "params": params, "params_digest": record_digest(params)}
    for last in (False, True):
        r = _b2_call(p, b2, "permission", run, bearer, body) if lease is None else call(b2, "permission", run, bearer, lease, body)
        if last or r.status != 503 or "decision" in r.body:            # 503 is no answer: on a loaded machine the decision log was busy past its
            return r                                                   # bound, nothing was decided or logged, and a real run asks again


LATE = ("decision_deadline", "endpoint_timeout")


def ask(p, b2, run, bearer, call_, lease=None):
    """The policy's answer. On a loaded machine the 250 ms deadline can pass first: the answer is then a platform fail-closed DENY,
    which rightly counts for nothing (CR-0033). Asked once more, as a real run does; a second one stands."""
    r = ask_once(p, b2, run, bearer, call_, lease)
    why = r.body.get("reasons") or []
    late = r.body.get("decision") == "DENY" and why[:1] == ["fail_closed"] and len(why) > 1 and why[1] in LATE
    return ask_once(p, b2, run, bearer, call_, lease) if late else r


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
    """No run-checkpoint port: T07's checkpoint_current refuses the suspension (logged request.rejected). Cold review
    26: the run is no longer left RUNNING on paper (only starved until its lease expires, then restarted by R14 + T08
    with a fresh run whose denial count starts at zero): the rejection limit falls back to K2 T10 (policy.denied,
    class POLICY): FAILED_TERMINAL with the owner's ESCALATION, lease revoked, the live run cancelled (R09). Every
    later request of the run is refused (a lost lease for the shim: it stops the runtime), the task is not completed,
    each refusal logged."""
    p, b2, impl, run, bearer, tok, _, _ = leased_run
    lease = (p.proj("task", impl).data["lease_id"], tok)
    p.cp.run_checkpoint = None
    p.cp.requirements.checkpoint = None
    for _ in range(3):
        ask(p, b2, run, bearer, DENIED)
    settle(p)
    assert suspensions(p.store, impl) == [] and len(terminal_failures(p.store, impl)) == 1
    assert p.state("task", impl) == "FAILED_TERMINAL" and len(escalations(p.store, impl)) == 1
    assert p.state("execution_run", run) in ("CANCELLING", "CANCELLED")
    r = ask(p, b2, run, bearer, ALLOWED, lease)
    assert r.status == 409 and lease_lost(r.status, r.body), r.body
    hb = call(b2, "heartbeat", run, bearer, lease, {"ts": p.clock.iso()})
    assert lease_lost(hb.status, hb.body) or hb.body.get("status") == "REVOKED", hb.body  # AT-FR-POL-08: NEGATIVE refused-suspension-run-told-to-stop
    assert p.proj("task", impl).data.get("lease_expires") is None            # nothing to renew
    res = call(b2, "result", run, bearer, lease, result_body(impl))
    assert res.status == 409 and lease_lost(res.status, res.body), res.body  # AT-FR-POL-08: NEGATIVE refused-suspension-result-refused
    assert p.state("task", impl) == "FAILED_TERMINAL"
    refused = [e.payload for e in p.store.iter_events() if e.type == "request.rejected" and e.subject_id == run]
    assert {"heartbeat", "permission", "result"} <= {x.get("endpoint") for x in refused}, refused


def test_cp26c1_t07_and_t10_both_refused_the_run_cannot_act_and_the_reaper_does_not_restart_it(leased_run, tmp_path,
                                                                                                base_registry):
    """AT-FR-POL-08 (cold review 26).
    Last line: should T10 be refused as well (here its terminal_condition guard is made to refuse in the test's
    engine), the run is still at its limit, so every request is refused (DENY rejection_limit_reached, heartbeat
    REVOKED, result 409 REJECTION_LIMIT_REACHED) and its lease is not renewed. At lease expiry the reaper does not
    restart it (no R14 + T08): its project is held with the owner's ESCALATION (WaitBounds), durably."""
    p, b2, impl, run, bearer, tok, _, clock = leased_run
    p.cp.run_checkpoint = None
    p.cp.requirements.checkpoint = None
    p.cp.engine.guards["terminal_condition"] = lambda ctx: (False, "test: T10 refused")
    exp = p.proj("task", impl).data["lease_expires"]
    for _ in range(3):
        ask(p, b2, run, bearer, DENIED)
    settle(p)
    assert p.state("task", impl) == "RUNNING" and suspensions(p.store, impl) == []
    assert terminal_failures(p.store, impl) == []
    r = ask(p, b2, run, bearer, ALLOWED)
    assert r.body["decision"] == "DENY" and r.body["reasons"] == ["rejection_limit_reached"], r.body
    hb = _b2_call(p, b2, "heartbeat", run, bearer, {"ts": p.clock.iso()})
    assert hb.status == 200 and hb.body["status"] == "REVOKED", hb.body
    assert p.proj("task", impl).data["lease_expires"] == exp               # not renewed
    res = _b2_call(p, b2, "result", run, bearer, result_body(impl))
    assert res.status == 409 and res.body["reason"] == "REJECTION_LIMIT_REACHED", res.body
    refused = [e.payload for e in p.store.iter_events() if e.type == "request.rejected"
               and e.subject_id == run and e.payload.get("reason") == "REJECTION_LIMIT_REACHED"]
    names = [x["endpoint"] for x in refused]                            # `ask` sends a permission once more when its answer came late: each is refused
    assert sorted(set(names)) == ["heartbeat", "permission", "result"] and names.count("heartbeat") == names.count("result") == 1, names
    assert names.count("permission") <= 2, names
    _expire_reap_tick(p, clock)
    assert p.state("task", impl) == "RUNNING" and runs_of(p.store, impl) == [run]  # AT-FR-POL-08: NEGATIVE both-refused-run-not-restarted
    with p.store.read() as u:
        esc = [a for a in u.projections.list("approval") if a.data.get("kind") == "ESCALATION"
               and a.data.get("project_id") == p.prj and a.state == "REQUESTED"]
    assert len(esc) == 1, esc  # AT-FR-POL-08: NEGATIVE both-refused-owner-escalation
    assert p.cp.waits.record(p.prj, f"rejection-limit:{run}")["escalation"]["details"]["reason"] == \
        "REJECTION_LIMIT_REACHED"
    assert p.proj("project", p.prj).data.get("on_hold")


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


# ------------------------------------------------------------------------------------------------ cold review 26: T07 refused
# A run that reached its rejection limit must never be silently replaced by a fresh run whose denial count starts at
# zero. When T07 cannot be applied (the plane's production run-checkpoint port raises: no recorded start context
# bundle, no checkpointable work tree), the rejection limit falls back to K2 T10 (trigger policy.denied, failure class
# POLICY): FAILED_TERMINAL, the owner's ESCALATION (T10 escalation.create), dependants blocked, lease revoked, and the
# live run cancelled (R09). FAILED_TERMINAL is left only by an owner decision (T17 human.reopen) or a cancel.

def _production_checkpoint_port(p):
    """The plane's production run-checkpoint port (C's run_checkpointer over A's Checkpoints.write): the test run has
    no recorded start context bundle and no work tree, so it raises Conflict, as it does in production for such a run."""
    from asmh.adapters.runflow import run_checkpointer
    return run_checkpointer(p.cp.engine, p.cp.checkpoints.write, workspace_path_of=lambda r: None)


def escalations(store, impl):
    with store.read() as u:
        return [a for a in u.projections.list("approval") if a.data.get("kind") == "ESCALATION"
                and (a.data.get("subject") or {}).get("id") == impl]


def terminal_failures(store, impl):
    return [e for e in store.iter_events() if e.type.startswith("task.") and e.subject_id == impl
            and e.payload.get("command", {}).get("transition_id") == "T10"]


def runs_of(store, impl):
    with store.read() as u:
        return sorted(r.entity_id for r in u.projections.list("execution_run") if r.data.get("task_id") == impl)


def _expire_reap_tick(p, clock):
    clock.advance(hours=2)
    p.cp.leases.reap()
    p.tick()
    p.cp.leases.reap()
    p.tick()


def test_cp26c1_checkpoint_port_raises_the_limit_fails_the_task_with_an_owner_escalation_never_re_leased(
        leased_run, tmp_path, base_registry):
    """AT-FR-POL-08 (cold review 26): the plane's production checkpoint port raises, T07 is refused; the task goes
    through T10 with the owner's ESCALATION and is never leased to a new run (lease expiry, reaper, tick, restart)."""
    p, b2, impl, run, bearer, tok, _, clock = leased_run
    lease = (p.proj("task", impl).data["lease_id"], tok)           # what the runtime was started under
    p.cp.run_checkpoint = _production_checkpoint_port(p)
    with pytest.raises(Exception):
        p.cp.run_checkpoint(run)                                    # the port really refuses for this run
    for _ in range(3):
        ask(p, b2, run, bearer, DENIED)
    settle(p)
    assert suspensions(p.store, impl) == []                         # T07 refused: no checkpoint
    # the fallback: K2 T10 (policy.denied, class POLICY) with the owner's ESCALATION, durably in the store
    esc = escalations(p.store, impl)
    assert len(esc) == 1 and esc[0].state == "REQUESTED", esc  # AT-FR-POL-08: NEGATIVE refused-suspension-escalates-to-owner
    t = p.proj("task", impl)
    assert t.state == "FAILED_TERMINAL", t.state
    assert t.data["escalation"]["transition"] == "T10"
    assert t.data.get("lease_id") is None and t.data.get("lease_expires") is None
    (ev,) = terminal_failures(p.store, impl)
    cmd = thaw(ev.payload["command"]["payload"])
    assert cmd["reason"] == "REJECTION_LIMIT_REACHED" and cmd["run_id"] == run and cmd["denials"] == 3
    assert sorted(cmd["decision_ids"]) == sorted(d["decision_id"] for d in denials(p, run))
    assert "checkpoint" in cmd["suspension_refused"]
    assert t.data["last_failure_class"] == "POLICY" and t.data["last_failure"]["source"] == "rejection_limit"
    assert p.state("execution_run", run) in ("CANCELLING", "CANCELLED")
    hb = call(b2, "heartbeat", run, bearer, lease, {"ts": p.clock.iso()})
    assert lease_lost(hb.status, hb.body) or hb.body.get("status") == "REVOKED", hb.body
    res = call(b2, "result", run, bearer, lease, result_body(impl))
    assert res.status == 409, res.body

    # lease expiry, the reaper and the scheduler: the task is NOT leased to a new run with a zero count
    _expire_reap_tick(p, clock)
    assert p.state("task", impl) == "FAILED_TERMINAL"  # AT-FR-POL-08: NEGATIVE refused-suspension-task-not-re-leased
    assert runs_of(p.store, impl) == [run]
    assert p.proj("task", impl).data["current_run_id"] == run
    assert len(escalations(p.store, impl)) == 1

    # restart: a new plane on the reopened store keeps it, and its reaper and scheduler do not re-lease it
    q = _plane(tmp_path / "plane.db", clock, base_registry, prj=p.prj)
    q.cp.run_checkpoint = _production_checkpoint_port(q)
    assert q.state("task", impl) == "FAILED_TERMINAL"
    _endpoints(q)
    _expire_reap_tick(q, clock)
    assert q.state("task", impl) == "FAILED_TERMINAL"  # AT-FR-POL-08: NEGATIVE refused-suspension-survives-restart
    assert runs_of(q.store, impl) == [run]
    assert [a.state for a in escalations(q.store, impl)] == ["REQUESTED"]


def test_cp26c1_limit_reached_but_never_applied_the_reaper_fails_the_task_instead_of_restarting_it(
        leased_run, tmp_path, base_registry):
    """AT-FR-POL-08 (cold review 26).
    Equivalent defect: the run's DENYs reached the limit in the durable decision log but no suspension was applied
    (the plane stopped before the deferred suspension ran, and the runtime never called again). At lease expiry the
    reaper would apply R14 + T08 and the next tick would lease a fresh run with a zero count. The reaper reads the
    same decision log: a run at its limit is failed by T10 (owner escalation), not restarted."""
    p, b2, impl, run, bearer, tok, _, clock = leased_run
    _endpoints(p)
    eng = p.cp.policy_engine
    for i in range(3):                                      # three DENYs of this run in the plane's decision log
        params = {"host": f"z{i}.com", "port": 443}
        eng.decide({"action": {"type": "net.egress", "target": f"z{i}.com", "params": params,
                               "params_digest": record_digest(params)},
                    "subject": {"principal": run, "kind": "agent_role", "role": "builder", "run_id": run,
                                "task_id": impl, "task_kind": "IMPLEMENTATION", "fencing_token": tok},
                    "project": {"id": p.prj, "profile": [], "risk_class": "MEDIUM", "lifecycle_state": "IMPLEMENTATION"},
                    "data_classes": [], "context": {"time": p.clock.iso()}, "history": {"prior_denials_same_params": 0}})
    assert eng.run_denials(run) == 3
    assert p.state("task", impl) == "RUNNING"
    q = _plane(tmp_path / "plane.db", clock, base_registry, prj=p.prj)     # restart: nothing deferred survives
    _expire_reap_tick(q, clock)
    assert q.state("task", impl) == "FAILED_TERMINAL", q.state("task", impl)  # AT-FR-POL-08: NEGATIVE limit-reached-run-not-restarted-by-reaper
    assert runs_of(q.store, impl) == [run]
    assert [a.state for a in escalations(q.store, impl)] == ["REQUESTED"]
    (ev,) = terminal_failures(q.store, impl)
    assert thaw(ev.payload["command"]["payload"])["reason"] == "REJECTION_LIMIT_REACHED"


def test_cp26c1_positive_control_checkpoint_works_t07_suspends_and_the_reaper_leaves_it_alone(leased_run):
    """AT-FR-POL-08 (cold review 26).
    Positive control: with a working checkpoint port the third denial suspends the run by T07 as before (no T10),
    and a later reaper pass and tick neither fail nor re-lease the suspended task."""
    p, b2, impl, run, bearer, tok, _, clock = leased_run
    for _ in range(3):
        ask(p, b2, run, bearer, DENIED)
    settle(p)
    assert p.state("task", impl) == "SUSPENDED"  # AT-FR-POL-08: POSITIVE working-checkpoint-still-suspends-by-t07
    assert len(suspensions(p.store, impl)) == 1 and terminal_failures(p.store, impl) == []
    assert [a.data["kind"] for a in escalations(p.store, impl)] == ["ESCALATION"]
    _expire_reap_tick(p, clock)
    assert p.state("task", impl) == "SUSPENDED" and runs_of(p.store, impl) == [run]
    assert terminal_failures(p.store, impl) == []


def test_cp26c1_positive_control_a_run_under_its_limit_still_restarts_after_lease_expiry(leased_run):
    """AT-FR-POL-08 (cold review 26).
    Positive control for the reaper: two denials (under the limit) and an expired lease: R14 + T08 and the next
    tick leases a RESTART run as before (LLD C03.3)."""
    p, b2, impl, run, bearer, tok, _, clock = leased_run
    for _ in range(2):
        ask(p, b2, run, bearer, DENIED)
    settle(p)
    clock.advance(hours=2)
    p.cp.leases.reap()
    assert p.state("execution_run", run) == "EXPIRED"
    p.tick()
    assert p.state("task", impl) in ("LEASED", "RUNNING")  # AT-FR-POL-08: POSITIVE under-limit-run-restarts-after-expiry
    assert p.proj("task", impl).data["current_run_id"] != run and terminal_failures(p.store, impl) == []


def test_cp26c1_malformed_result_from_a_run_at_its_limit_is_not_a_retryable_failure(leased_run):
    """AT-FR-POL-08 (cold review 26).
    Equivalent defect: malformed output from the run's lease holder is R13 OUTPUT_INVALID, which couples T09
    (FAILED_RETRYABLE, then T14 READY and a fresh run whose denial count starts at zero). A run at its limit whose
    suspension was not applied (its DENYs are in the decision log; the deferred suspension never ran) sends a
    malformed result: the rejection limit decides the task (T07 here: the checkpoint port works), not R13 + T09."""
    p, b2, impl, run, bearer, tok, _, clock = leased_run
    lease = (p.proj("task", impl).data["lease_id"], tok)
    eng = p.cp.policy_engine
    for i in range(3):
        params = {"host": f"m{i}.com", "port": 443}
        eng.decide({"action": {"type": "net.egress", "target": f"m{i}.com", "params": params,
                               "params_digest": record_digest(params)},
                    "subject": {"principal": run, "kind": "agent_role", "role": "builder", "run_id": run,
                                "task_id": impl, "task_kind": "IMPLEMENTATION", "fencing_token": tok},
                    "project": {"id": p.prj, "profile": [], "risk_class": "MEDIUM", "lifecycle_state": "IMPLEMENTATION"},
                    "data_classes": [], "context": {"time": p.clock.iso()}, "history": {"prior_denials_same_params": 0}})
    assert p.state("task", impl) == "RUNNING"
    res = call(b2, "result", run, bearer, lease, {"task_id": impl, "status": "COMPLETED"})   # fails runtime/run-result
    assert res.status == 400, res.body
    assert p.state("execution_run", run) != "FAILED"
    assert p.state("task", impl) in ("SUSPENDED", "FAILED_TERMINAL"), p.state("task", impl)  # AT-FR-POL-08: NEGATIVE malformed-result-at-limit-not-retryable
    assert len(escalations(p.store, impl)) == 1
