"""S1.2.6 cancellation (FR-SM-05, AT-FR-SM-05): a non-responsive adapter is cancelled by revoking authority at the
cancel timeout; the task becomes CANCELLED only after confirmation or revocation, and its dependants become BLOCKED.

Real A parts: TransitionEngine on both stores, TaskRunEffects (run_cancelled, dependants.block), LeaseManager, the
outbox with a stand-in adapter-manager handler for `runtime.cancel` (responsive: records the K1 cancel-result as R11
the way C's EngineRuns does; non-responsive: never answers). B's WorkloadIdentityIssuer checks that run tokens die
with the lease.
"""
from __future__ import annotations

import pytest

from asmh.core.api import Command, InMemoryStateStore, OutboxDispatcher, SqliteStateStore
from asmh.sched.cancellation import CANCEL_TIMEOUT_S, CancellationController
from asmh.sched.task_effects import VERIFICATION_CONTROLLER_ACTOR
from asmh.security.identity import WorkloadIdentityIssuer
from tests.dev.test_task_run_machines import PRJ, World

T0 = 1000.0


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield s
    s.close()


class Rig:
    def __init__(self, store, *, responsive: bool, ports_ok=True):
        self.clock = Clock()
        # R09 couples T10/T20 when their guards hold; here no dependency changed and no terminal condition holds
        self.w = World(store, dependency_new_version=lambda ctx: (False, "no new version"))
        self.w.leases._clock = self.clock                    # the lease manager reads the same time
        self.revoked, self.destroyed, self.cancels = [], [], []
        self.ports_ok = ports_ok
        self.c = CancellationController(self.w.eng, PRJ, clock=self.clock, revoke_credentials=self._revoke,
                                        destroy_sandbox=self._destroy)
        self.d = OutboxDispatcher(store, clock=lambda: 10**12)
        self.d.register("runtime.cancel", "C11.adapter_manager", self._adapter_cancel if responsive else self._mute)

    def _revoke(self, run_id):
        if not self.ports_ok:
            raise RuntimeError("broker unreachable")
        self.revoked.append(run_id)

    def _destroy(self, run_id):
        self.destroyed.append(run_id)

    def _mute(self, item):
        self.cancels.append(item.args["entity_id"])          # delivered, never answered (non-responsive adapter)

    def _adapter_cancel(self, item):
        run_id = item.args["entity_id"]
        self.cancels.append(run_id)
        r = self.w.get("execution_run", run_id)
        tok = r.data.get("fencing_token")
        self.w.eng.transition(Command("execution_run", run_id, "R11", r.version,
                                      {"id": "asmh-adapter-manager", "kind": "service"}, f"runtime.cancel_ack:{tok}",
                                      PRJ, payload={"trigger": "runtime.cancel_ack", "outcome": {"status": "CANCELLED"}},
                                      fencing_token=tok))

    def live_task(self, run_state="RUNNING", task_state="RUNNING"):
        t = self.w.task(task_state, run_state, lease_token=1, lease_id="x#1", lease_expires=T0 + 300,
                        cancel_requested=True)
        r = self.w.get("task", t).data["current_run_id"]
        self.w.put("execution_run", r, run_state, {"fencing_token": 1})
        dep = self.w.task("PENDING", depends_on=[t])
        return t, r, dep


def state(rig, machine, eid):
    return rig.w.get(machine, eid).state


def test_responsive_adapter_confirms_and_the_task_is_cancelled_with_dependants_blocked(store):
    rig = Rig(store, responsive=True)
    t, r, dep = rig.live_task()
    assert rig.c.tick()["R09"] == [t] and state(rig, "execution_run", r) == "CANCELLING"
    assert state(rig, "task", t) == "RUNNING"                         # a request is not a confirmation
    rig.d.drain()
    assert rig.cancels == [r]
    assert state(rig, "execution_run", r) == "CANCELLED" and state(rig, "task", t) == "CANCELLED"
    assert state(rig, "task", dep) == "BLOCKED"
    rig.clock.t += CANCEL_TIMEOUT_S + 1
    assert rig.c.tick() == {"T19": [], "R09": [], "forced": [], "waiting": [], "blocked": []}
    assert rig.revoked == [] and rig.destroyed == []                  # nothing forced after a confirmation


def test_non_responsive_adapter_is_cancelled_by_revocation_at_the_timeout(store):
    rig = Rig(store, responsive=False)
    t, r, dep = rig.live_task()
    rig.c.tick()
    rig.d.drain()
    assert rig.cancels == [r] and state(rig, "execution_run", r) == "CANCELLING"
    rig.clock.t += CANCEL_TIMEOUT_S - 1
    assert rig.c.tick()["waiting"] == [t] and state(rig, "task", t) == "RUNNING"     # not before the deadline
    assert rig.w.get("task", t).data["lease_id"] == "x#1"
    rig.clock.t += 2
    assert rig.c.tick()["forced"] == [t]
    task = rig.w.get("task", t)
    assert task.state == "CANCELLED" and task.data["lease_id"] is None and task.data["lease_expires"] is None
    assert task.data["cancel_forced"]["run_id"] == r
    assert state(rig, "execution_run", r) == "CANCELLED" and rig.revoked == [r] and rig.destroyed == [r]
    assert state(rig, "task", dep) == "BLOCKED"
    with store.read() as u:
        ev = [e for e in u.events.since(0, limit=10**6) if e.subject_id == r and e.type != "request.rejected"]
    assert ev[-1].payload["command"]["payload"]["trigger"] == "cancel.timeout"


def test_the_lease_is_revoked_before_anything_else_and_a_failing_port_never_records_r11(store):
    rig = Rig(store, responsive=False, ports_ok=False)
    t, r, _ = rig.live_task()
    rig.c.tick()
    rig.d.drain()
    rig.clock.t += CANCEL_TIMEOUT_S + 1
    assert rig.c.tick()["blocked"] == [t]
    assert rig.w.get("task", t).data["lease_id"] is None                     # authority already gone
    assert state(rig, "execution_run", r) == "CANCELLING" and state(rig, "task", t) == "RUNNING"
    assert rig.destroyed == []                                              # order: lease, credentials, sandbox
    rig.ports_ok = True
    assert rig.c.tick()["forced"] == [t] and state(rig, "task", t) == "CANCELLED"


def test_run_tokens_die_with_the_revoked_lease(store):
    rig = Rig(store, responsive=False)
    t, r, _ = rig.live_task()
    issuer = WorkloadIdentityIssuer({"k1": b"k" * 32}, "k1", rig.w.leases, clock=rig.clock)
    tok = issuer.issue(run_id=r, task_id=t, project_id=PRJ, fencing_token=1, audience="egress_proxy").token
    assert issuer.verify_claims(tok, "egress_proxy")["run_id"] == r
    rig.c.tick()
    rig.d.drain()
    rig.clock.t += CANCEL_TIMEOUT_S + 1
    rig.c.tick()
    with pytest.raises(Exception, match="lease"):
        issuer.verify_claims(tok, "egress_proxy")


@pytest.mark.parametrize("run_state", [None, "REQUESTED", "NEGOTIATING"])
def test_a_task_whose_run_never_started_is_cancelled_at_once(store, run_state):
    rig = Rig(store, responsive=False)
    if run_state is None:
        t = rig.w.task("LEASED", None, lease_token=1, lease_id="x#1", lease_expires=T0 + 300, cancel_requested=True)
    else:
        t, r, _ = rig.live_task(run_state, "LEASED")
    assert rig.c.tick()["T19"] == [t] and state(rig, "task", t) == "CANCELLED"
    assert rig.cancels == [] and rig.destroyed == []                       # no adapter call: nothing was started
    if run_state:
        assert state(rig, "execution_run", r) == "CANCELLED"              # R16 coupled


def test_verifying_task_waits_for_the_verification_stop(store):
    rig = Rig(store, responsive=False)
    t, r, _ = rig.live_task("COMPLETED", "VERIFYING")
    assert rig.c.tick()["T19"] == [] and state(rig, "task", t) == "VERIFYING"
    stops = []

    def stop(task_id, run_id):
        stops.append((task_id, run_id))
        cur = rig.w.get("task", task_id)
        rig.w.eng.record_data("task", task_id, {"verification_stop": {"by": "asmh-verification-controller",
                                                                      "run_id": run_id, "stopped_at": "x"}},
                              expected_version=cur.version, project_id=PRJ, actor=VERIFICATION_CONTROLLER_ACTOR,
                              note="stop")             # checkpoint 30: the controller's identity writes its stop
    rig.c._stop_verification = stop
    assert rig.c.tick()["T19"] == [t] and stops == [(t, r)] and state(rig, "task", t) == "CANCELLED"
    assert state(rig, "execution_run", r) == "COMPLETED"                   # INV-01..06: the completed run stays


def test_restart_between_r09_and_the_deadline_keeps_the_deadline(store):
    rig = Rig(store, responsive=False)
    t, r, _ = rig.live_task()
    rig.c.tick()
    deadline = rig.w.get("task", t).data["cancel_deadline"]
    again = CancellationController(rig.w.eng, PRJ, clock=rig.clock, revoke_credentials=rig._revoke,
                                   destroy_sandbox=rig._destroy)       # a new process
    rig.clock.t += 10
    assert again.tick()["waiting"] == [t] and rig.w.get("task", t).data["cancel_deadline"] == deadline
    rig.clock.t = deadline
    assert again.tick()["forced"] == [t]


def test_only_cancel_requested_tasks_of_this_project_are_touched(store):
    rig = Rig(store, responsive=False)
    other = rig.w.task("RUNNING", "RUNNING", lease_token=1, lease_id="y#1", lease_expires=T0 + 300)
    assert rig.c.tick() == {"T19": [], "R09": [], "forced": [], "waiting": [], "blocked": []}
    assert state(rig, "task", other) == "RUNNING"
