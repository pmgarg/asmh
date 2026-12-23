"""S1.2.2: lease manager with fencing tokens, heartbeats and reaper. Stale-token writes and credential use are
rejected; authority ends at expiry even before the reaper runs (FR-SM-08, FR-CP-15, NFR-RE-02; LLD C03.3, C03.11)."""
from __future__ import annotations

import pytest

from asmh.core.api import (Command, Conflict, InMemoryStateStore, OutboxDispatcher, PreconditionFailed,
                           SqliteStateStore, TransitionEngine, new_id)
from asmh.core.statemachines import k2
from asmh.sched.leases import LeaseManager, lease_of
from tests.dev.k5_fixtures import K5_RUN_STARTED, k5_entity, k5_task

K2 = k2()
PRJ = new_id("prj")
SVC = {"id": "scheduler", "kind": "service"}
PREDICATES = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
IN_TXN = [e for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"]


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


def create_run(ctx):
    r = new_id("run")
    ctx.put_entity("execution_run", r, "REQUESTED", k5_entity("execution_run", {"task_id": ctx.entity_id, "project_id": PRJ}, "REQUESTED"), 0)
    ctx.patch(current_run_id=r)


@pytest.fixture(params=["memory", "sqlite"])
def env(request, tmp_path):
    store = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    clock = Clock()
    holder = {}
    leases = LeaseManager(None, clock=clock, ttl=300)
    guards = {p: (lambda ctx: True) for p in PREDICATES}
    guards.update(leases.guards())
    guards["terminal_condition"] = lambda ctx: lease_of(ctx.entity.data).expiries >= 3
    effects = {e: (lambda ctx: None) for e in IN_TXN}
    effects.update(leases.effects())
    effects["run.create_or_resume"] = create_run
    effects["run.create_restart"] = create_run
    eng = TransitionEngine(store, guards=guards, effects=effects)
    leases.engine = eng
    holder.update(store=store, eng=eng, leases=leases, clock=clock)
    yield holder
    store.close()


def proj(env, machine, eid):
    with env["store"].read() as u:
        return u.projections.get(machine, eid)


def fire(env, machine, eid, tid, token=None):
    p = proj(env, machine, eid)
    return env["eng"].transition(Command(machine, eid, tid, p.version, SVC, new_id("evt"), PRJ, fencing_token=token))


def leased_task(env):
    t = new_id("tsk")
    env["eng"].create("task", t, project_id=PRJ, actor=SVC, idempotency_key="c", data=k5_task())
    fire(env, "task", t, "T01")
    fire(env, "task", t, "T03")
    task = proj(env, "task", t)
    return t, task.data["current_run_id"], lease_of(task.data).token


def start_facts(env, r):
    """Owner decision 4 (CR-0039): what the runtime path records of a run's start before R04 (this engine composes
    neither the runtime path nor the plane's R04 recorder), recorded on the run with fixture values."""
    p = proj(env, "execution_run", r)
    env["eng"].record_data("execution_run", r, {k: v for k, v in K5_RUN_STARTED.items() if k not in p.data},
                           expected_version=p.version, project_id=PRJ, actor=SVC, note="runtime path stand-in")


def to_running(env, t, r, token):
    start_facts(env, r)
    fire(env, "execution_run", r, "R01")
    fire(env, "execution_run", r, "R03")
    fire(env, "task", t, "T04", token)                      # couples R04: run STARTING -> RUNNING


def test_grant_increments_the_token_and_sets_expiry(env):
    t, r, tok = leased_task(env)
    task = proj(env, "task", t)
    assert tok == 1 and task.state == "LEASED" and task.data["lease_expires"] == env["clock"].t + 300
    assert proj(env, "execution_run", r).state == "REQUESTED"


def test_stale_or_non_integer_tokens_are_rejected_by_the_transition(env):
    t, r, tok = leased_task(env)
    start_facts(env, r)
    fire(env, "execution_run", r, "R01")
    fire(env, "execution_run", r, "R03")
    for bad in (tok + 1, tok - 1, True, "1", None):
        with pytest.raises((PreconditionFailed, Conflict)):
            fire(env, "task", t, "T04", bad)
    assert proj(env, "task", t).state == "LEASED"
    fire(env, "task", t, "T04", tok)
    assert proj(env, "task", t).state == "RUNNING" and proj(env, "execution_run", r).state == "RUNNING"


def test_worker_authority_ends_at_expiry_before_the_reaper_runs(env):
    t, r, tok = leased_task(env)
    to_running(env, t, r, tok)
    lm, clock = env["leases"], env["clock"]
    clock.t += 299
    assert lm.lease_live(t, tok).token == tok                # one second before expiry
    clock.t += 1
    with pytest.raises(Conflict, match="expired"):
        lm.lease_live(t, tok)                                # at expiry: refused although nothing was reaped
    with pytest.raises(PreconditionFailed):
        fire(env, "task", t, "T06", tok)                     # a result after expiry is refused too
    with pytest.raises(Conflict):
        lm.renew(t, tok)                                     # renewal after expiry refused


def test_renewal_only_by_the_holder_and_never_beyond_the_policy_ttl(env):
    t, r, tok = leased_task(env)
    lm, clock = env["leases"], env["clock"]
    clock.t += 100
    lease = lm.renew(t, tok, ttl=10_000)
    assert lease.expires == clock.t + 300                     # capped at the policy TTL from now
    assert lm.renew(t, tok, ttl=20).expires == clock.t + 20   # may shorten
    with pytest.raises(Conflict, match="stale"):
        lm.renew(t, tok + 1)
    with pytest.raises(Conflict, match="stale"):
        lm.renew(t, True)


def test_reaper_expires_the_run_returns_the_task_and_revokes_credentials(env):
    t, r, tok = leased_task(env)
    to_running(env, t, r, tok)
    lm, clock = env["leases"], env["clock"]
    assert lm.reap() == []
    clock.t += 301
    assert lm.reap() == [t]
    task, run = proj(env, "task", t), proj(env, "execution_run", r)
    assert (task.state, run.state) == ("READY", "EXPIRED")
    assert lease_of(task.data).lease_id is None and lease_of(task.data).expiries == 1
    with env["store"].read() as u:
        effects = sorted(i.effect for i in u.outbox.items())
    assert "credentials.revoke" in effects and "sandbox.destroy" in effects
    with pytest.raises(Conflict):
        lm.lease_live(t, tok)
    # re-lease: a new token, the old holder stays locked out
    fire(env, "task", t, "T03")
    task = proj(env, "task", t)
    assert lease_of(task.data).token == tok + 1 and task.data["current_run_id"] != r
    with pytest.raises(Conflict, match="stale"):
        lm.lease_live(t, tok)


def test_expiry_limit_fails_the_task_terminally(env):
    t, r, tok = leased_task(env)
    lm, clock = env["leases"], env["clock"]
    for n in range(3):
        to_running(env, t, r, tok)
        clock.t += 301
        assert lm.reap() == [t]
        if n < 2:
            assert proj(env, "task", t).state == "READY"
            fire(env, "task", t, "T03")
            task = proj(env, "task", t)
            r, tok = task.data["current_run_id"], lease_of(task.data).token
    assert proj(env, "task", t).state == "READY" and lease_of(proj(env, "task", t).data).expiries == 3
    fire(env, "task", t, "T03")
    task = proj(env, "task", t)
    r, tok = task.data["current_run_id"], lease_of(task.data).token
    to_running(env, t, r, tok)
    clock.t += 301
    assert lm.reap() == [t]
    assert proj(env, "task", t).state == "FAILED_TERMINAL"     # T08 refused (limit), T10 applies


def test_reaper_is_idempotent(env):
    t, r, tok = leased_task(env)
    to_running(env, t, r, tok)
    env["clock"].t += 301
    assert env["leases"].reap() == [t]
    assert env["leases"].reap() == []
    d = OutboxDispatcher(env["store"], clock=lambda: 1e12)
    revoked = []
    d.register("credentials.revoke", "C19.broker", lambda item: revoked.append(item.args["entity_id"]))
    d.drain()
    d.drain()
    assert revoked == [r]
