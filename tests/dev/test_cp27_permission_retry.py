"""Checkpoint 27, CI run 50762964422 (shard 2, integration commit d76119c): test_pi_greenfield's host-stall test failed
at its listing assertion. Cause (reproduced here deterministically): the run's FIRST research shell permission was
stalled past the shim's 3 x 250 ms window (NO_DECISION_FAIL_CLOSED, K1 s2) and the model retried; on the loaded runner
the RETRY's decision was then not ready within the control plane's own 250 ms window (B2 RunEndpoints._decide), so the
plane stored DENY PDP_TIMEOUT for the retry's idempotency key (NFR-PF-01 "slower decisions time out to deny"), the
shim, whose own window had passed, re-sent the key and got that stored DENY, and the scripted model (which retried
only the shim's refusal) went on without the listing. Signature in the CI log: four BrokenPipeError tracebacks from
the control socket (the three abandoned deliveries of the first request plus the abandoned first delivery of the
retry); this file's injected retry delay produces exactly that.

Not the cause, checked: no policy engine is composed on this platform (the decider answers reasons ["test"]), so the
engine's whole-evaluation deadline (X07), its rejection-limit count and the run admission barrier (X03) are not on
this path; losing one delivery of the first request (the old count-based stall's weakness) still passes.

The production behaviour is pinned, not changed: a decision slower than 250 ms is DENY PDP_TIMEOUT and a re-send of
the same idempotency key replays that DENY, never the late decision.

Checkpoint 29 (cold review P1-1, K1 s2 "permission: 250 ms, fail closed"): the shim's 250 ms are the permission
OPERATION's, from its first send (no longer 3 x 250 ms, one per delivery). The scenarios are unchanged; only how this
file picks the request to slow (by arrival at the endpoint) and the delivery to lose (the first one: the only kind the
shim still re-sends) follow it."""
from __future__ import annotations

import threading
import time

from asmh.adapters.api import RunEndpoints
from asmh.core.api import InMemoryStateStore
from tests.dev import greenfield as G
from tests.dev.k1_support import Clock, Decider, Runs, Sink, permission
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)
from tests.dev.test_pi_greenfield import REQUEST, feed, gp, stall_first_permission  # noqa: F401 (fixture)


def _slow_retry_decision(monkeypatch, seen: dict, delay_s: float = 0.3):
    """The first retry's (second request's) decision takes `delay_s`, longer than the plane's 250 ms window. The
    requests are told apart by the order in which they ARRIVE at the endpoint (`seen`, from stall_first_permission).
    Checkpoint 29 (cold review P1-1): was the order in which the decider saw them, which is the arrival order only
    while the shim re-sent the stalled first request for 3 x 250 ms; with the 250 ms belonging to the permission
    operation the model's retry reaches the decider BEFORE the stalled first request does, so that order slowed the
    first request instead of the retry. Returns a function giving the requests' keys in arrival order."""
    from asmh.adapters import runflow as RF
    orig = RF.LoopCheckedDecider.decide

    def arrived() -> list:
        keys: list = []
        for k, _ in list(seen["arrivals"]):
            if k not in keys:
                keys.append(k)
        return keys

    def decide(self, run, request, **kw):
        keys = arrived()
        if len(keys) > 1 and request["idempotency_key"] == keys[1]:
            time.sleep(delay_s)
        return orig(self, run, request, **kw)
    monkeypatch.setattr(RF.LoopCheckedDecider, "decide", decide)
    return arrived


def test_a_retry_decided_after_the_plane_window_is_refused_pdp_timeout_and_retried_again(gp, monkeypatch):
    seen = stall_first_permission(monkeypatch)
    arrived = _slow_retry_decision(monkeypatch, seen)
    rep = G.flow(gp, REQUEST, before=feed, timeout=240, stages=G.STAGES[:3])
    assert "stopped" not in rep, rep
    keys = arrived()
    retries = gp.model.retries
    assert len(retries) == 2, retries
    assert "NO_DECISION_FAIL_CLOSED" in retries[0]                    # the shim's window passed (K1 s2)
    assert "PDP_TIMEOUT" in retries[1]                                # the plane's window passed (NFR-PF-01)
    # the plane's answer to the slow retry stays the fail-closed DENY on every delivery of its key (no late ALLOW)
    slow = [r for k, r in seen["replies"] if len(keys) > 1 and k == keys[1]]
    assert slow and all(r == ["PDP_TIMEOUT"] for r in slow), seen["replies"]
    assert any("/task" in r and "context-bundle" in r for r in gp.model.tool_results()), \
        (retries, gp.model.tool_results()[-3:], seen)                 # listed on the second retry


def test_the_stall_follows_the_first_request_even_when_one_of_its_deliveries_is_lost(gp, monkeypatch):
    """A delivery of the first request that never reaches the endpoint must not move the stall onto the retry.
    Checkpoint 29 (cold review P1-1, K1 s2 "permission: 250 ms, fail closed"): the shim re-sends a request only after
    a delivery that failed at once and only inside the operation's 250 ms, never after a delivery that timed out, so
    the delivery lost here is the first request's FIRST one (the shim sees a 500 at once and re-sends the same key;
    that re-send is stalled). Was: its second delivery, which the shim sent after the first had timed out."""
    from asmh.adapters import endpoints as E
    seen = stall_first_permission(monkeypatch)
    inner, lost, first, lock = E.RunEndpoints._handle, [], [], threading.Lock()

    def lose_first_delivery(self, endpoint, run_id, token, idem, body):
        if endpoint == "permission":
            with lock:
                lose = not first
                if lose:
                    first.append(idem)
            if lose:
                lost.append(idem)
                raise ConnectionResetError("delivery lost before the endpoint")    # the shim sees a 500 and re-sends
        return inner(self, endpoint, run_id, token, idem, body)
    monkeypatch.setattr(E.RunEndpoints, "_handle", lose_first_delivery)
    rep = G.flow(gp, REQUEST, before=feed, timeout=240, stages=G.STAGES[:3])
    assert "stopped" not in rep, rep
    assert lost and lost == [seen["first"]], (lost, seen)          # lost: a delivery of the request that is stalled
    assert gp.model.retries and "NO_DECISION_FAIL_CLOSED" in gp.model.retries[0]
    assert [k for k, stalled in seen["arrivals"] if stalled] and \
        all(k == seen["first"] for k, stalled in seen["arrivals"] if stalled), seen["arrivals"]
    assert any(k != seen["first"] and not stalled for k, stalled in seen["arrivals"]), seen["arrivals"]
    assert any("/task" in r and "context-bundle" in r for r in gp.model.tool_results()), \
        (gp.model.retries, gp.model.tool_results()[-3:], seen)


def test_a_resent_key_replays_the_pdp_timeout_never_the_late_decision():
    """B2 unit level: the decision arrives after 250 ms (ALLOW, too late): the first delivery is DENY PDP_TIMEOUT and
    a re-send of the same idempotency key, after the late ALLOW exists, is answered the stored DENY."""
    clock = Clock()
    runs = Runs(clock)
    v = runs.add()
    decider = Decider(delay=0.4)
    ep = RunEndpoints(store=InMemoryStateStore(), runs=runs, sink=Sink(), policy=decider, clock=clock)
    try:
        body = permission(v)
        first = ep.handle("permission", v.run_id, token=f"tok-{v.run_id}", idempotency_key=body["idempotency_key"],
                          body=body)
        assert first.status == 200 and first.body["decision"] == "DENY" and first.body["reasons"] == ["PDP_TIMEOUT"]
        time.sleep(0.3)                                               # the slow decider has answered ALLOW by now
        again = ep.handle("permission", v.run_id, token=f"tok-{v.run_id}", idempotency_key=body["idempotency_key"],
                          body=body)
        assert again.status == 200 and again.body == first.body
    finally:
        ep.close()
