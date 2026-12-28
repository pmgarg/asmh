"""Checkpoint 29 (Z03): CP27-03 R3, the permission response IS the persisted decision (body and settlement digest).

Checkpoint 28 independent re-review, section 3 R3 (P2, exit gate E03): `asmh/policy/run_permissions.py` `_labelled`
appended `rejection_limit_reached` to the reasons of the decision it RETURNED after `asmh/policy/engine.py` had logged
the decision and hashed its settlement (`settlement.decision_digest`). The reviewer's probe (run denials = 3): returned
reasons [rule_denied, rejection_limit_reached], stored [rule_denied]. A re-send of an earlier denied key after the
limit, a restarted plane and a platform fail-closed DENY settled after the run reached its limit were relabelled the
same way, so the runtime's answer was a decision that is in no log.

Required: the full body the runtime receives equals the decision the log persisted for the request and its settlement
digest (not only the id or ALLOW/DENY). K5 policy/decision has additionalProperties false and K1 defines no other part
of the B2 response, so there is no structurally distinct place for a transport label: the label is a reason of the
decision, decided BEFORE the decision is logged (asmh.policy.engine PolicyEngine._log_write, `label_limit`), or it is
not answered. A platform fail-closed DENY (CR-0033) is never relabelled (a third reason would turn it into a counted
DENY): it is answered exactly as logged.

The world is real: A's scheduler lease on a durable SQLite plane, B's policy engine over the signed base bundle (real
OPA), B's run permission decider and C's composed B2 run endpoints. Faults only at the decision point's port and the
engine's optional risk-hint port (test_cp28_cr0033_platform_denials helpers).
"""
from __future__ import annotations

import threading
import time
from typing import Any

from asmh.core.api import new_id, record_digest, thaw
from tests.dev.policy_fixtures import signed_answer
from tests.dev.test_cp26_pol08_suspension import ALLOWED, DENIED, settle
from tests.dev.test_cp27_run_admission import Run, _endpoints, _plane, ask_registry  # noqa: F401
from tests.dev.test_cp28_cr0033_platform_denials import SHELL, platform_deny
from tests.dev.test_run_permissions import ask_bundle  # noqa: F401  (session fixture: base bundle + shell ASK)
from tests.dev.timely import needs_timely_decisions

LABEL = "rejection_limit_reached"


# ------------------------------------------------------------------------------------------------ helpers
def send(p, b2, run, bearer, call_, key):
    """A B2 permission request with the runtime's own idempotency key (a re-send uses the same key)."""
    tool, params = call_
    t = p.proj("task", p.proj("execution_run", run).data["task_id"])
    body = {"run_id": run, "lease_id": t.data["lease_id"], "fencing_token": t.data["lease_token"],
            "idempotency_key": key, "tool": tool, "params": params, "params_digest": record_digest(params)}
    return b2.handle("permission", run, token=bearer, idempotency_key=key, body=body)


def persisted(p, decision_id) -> dict[str, Any]:
    """The request's ONE logged decision record (policy.decided) for `decision_id`."""
    recs = [thaw(e.payload) for e in p.store.iter_events()
            if e.type == "policy.decided" and e.payload.get("decision_id") == decision_id]
    assert len(recs) == 1, recs
    return recs[0]


def k6_of(rec: dict[str, Any]) -> dict[str, Any]:
    """The K6 decision a logged record persists (independent of the engine's own replay code)."""
    st = rec["settlement"]
    out = {"decision_id": rec["decision_id"], "decision": rec["decision"], "reasons": list(rec["reasons"]),
           "params_digest": rec["params_digest"],
           "bundle": {"version": rec["bundle_version"], "digest": rec["bundle_digest"]}}
    if "obligations" in st:
        out["obligations"] = list(st["obligations"])
    out.update(st.get("payload") or {})
    return out


def assert_answer_is_the_log(p, reply, run=None, key=None) -> dict[str, Any]:
    """The full response body equals the persisted decision and its settlement digest (and, when the endpoints kept a
    reply for the key, that stored reply too)."""
    assert reply.status == 200, (reply.status, reply.body)
    body = thaw(reply.body)
    rec = persisted(p, body["decision_id"])
    assert body["reasons"] == rec["reasons"], (body["reasons"], rec["reasons"])      # the reviewer's probe
    assert body == k6_of(rec), (body, rec)
    assert record_digest(body) == rec["settlement"]["decision_digest"], (body, rec["settlement"])
    if run is not None and key is not None:
        with p.store.read() as r:
            kept = r.idempotency.get(f"b2:{run}:permission", key)
        if kept is not None:
            assert thaw(kept.response["body"]) == body, (thaw(kept.response["body"]), body)
    return rec


def _deny_call(i):
    return (DENIED[0], {"path": f"src/app{i}.py"})


# ================================================================================================ negative (R3)
def test_cp29_the_third_policy_denial_is_answered_exactly_as_logged(tmp_path, base_registry):
    """The reviewer's probe on the composed B2 route: the third policy DENY (the run's limit) carries the label, and
    that label is IN the logged decision and its settlement digest. Pre-fix: answered [.., rejection_limit_reached],
    logged without it, digest of another body."""
    w = Run(tmp_path, base_registry)
    with w.p.cp.mutations:                                       # the queued T07 waits (the at-limit window)
        for i in range(3):
            key = "k-" + new_id("evt")
            r = send(w.p, w.b2, w.run, w.bearer, _deny_call(i), key)
            rec = assert_answer_is_the_log(w.p, r, w.run, key)  # CP27-03: NEGATIVE third-denial-response-equals-log
            assert (LABEL in rec["reasons"]) == (i == 2), (i, rec["reasons"])
    settle(w.p)
    assert w.p.state("task", w.impl) == "SUSPENDED"


def test_cp29_resends_of_the_same_keys_at_the_limit_are_answered_exactly_as_logged(tmp_path, base_registry):
    """Re-sends of the SAME idempotency keys after the run reached its limit (its suspension not yet applied): the
    endpoints refuse the run and answer each key with its settled decision, which is the logged one, byte for byte; an
    earlier key denied BEFORE the limit stays unlabelled (as logged). Pre-fix: both re-sends were relabelled."""
    w = Run(tmp_path, base_registry)
    keys = ["k-" + new_id("evt") for _ in range(3)]
    with w.p.cp.mutations:
        first = [send(w.p, w.b2, w.run, w.bearer, _deny_call(i), k) for i, k in enumerate(keys)]
        again = [send(w.p, w.b2, w.run, w.bearer, _deny_call(i), k) for i, k in enumerate(keys)]
        for a, b in zip(first, again):
            assert a.body["decision_id"] == b.body["decision_id"]
            assert_answer_is_the_log(w.p, b)  # CP27-03: NEGATIVE resend-at-limit-response-equals-log
            assert thaw(b.body) == thaw(a.body), (a.body, b.body)
        assert LABEL not in again[1].body["reasons"] and LABEL in again[2].body["reasons"]
    settle(w.p)


def test_cp29_a_restarted_plane_answers_a_resend_exactly_as_logged(tmp_path, base_registry):
    """Restart: a new engine, decider and endpoints over the same SQLite store answer the re-sent keys with the
    decisions the first plane logged (body and digest). Pre-fix: relabelled by the restarted decider."""
    w = Run(tmp_path, base_registry)
    keys = ["k-" + new_id("evt") for _ in range(3)]
    with w.p.cp.mutations:
        first = [send(w.p, w.b2, w.run, w.bearer, _deny_call(i), k) for i, k in enumerate(keys)]
        q = _plane(tmp_path / "plane.db", w.clock, base_registry, prj=w.p.prj)
        _, b2 = _endpoints(q)
        with q.cp.mutations:
            again = [send(q, b2, w.run, w.bearer, _deny_call(i), k) for i, k in enumerate(keys)]
        for a, b in zip(first, again):
            assert_answer_is_the_log(q, b)  # CP27-03: NEGATIVE restart-resend-response-equals-log
            assert thaw(b.body) == thaw(a.body), (a.body, b.body)
    settle(w.p)


def test_cp29_a_platform_deny_settled_after_the_limit_is_answered_exactly_as_logged(tmp_path, base_registry):
    """CR-0033 + R3: a request whose evaluation is slow (risk-hint port) is in flight while another request of the run
    is its third policy DENY; its window passes and the endpoints settle it DENY ["fail_closed", endpoint_timeout]
    (or the engine's decision_deadline). That platform DENY is answered exactly as logged: never relabelled (a third
    reason would make it a counted DENY). Pre-fix: answered with rejection_limit_reached appended, logged without."""
    w = Run(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    w.deny(2)
    slow_target = ALLOWED[0]
    eng.risk_hint = lambda inp: time.sleep(0.4) if inp["action"]["target"] == slow_target else None
    out: dict[str, Any] = {}
    try:
        with w.p.cp.mutations:
            t = threading.Thread(target=lambda: out.setdefault(
                "r", send(w.p, w.b2, w.run, w.bearer, (slow_target, {"path": "slow.md"}), "k-slow-request-0001")))
            t.start()
            time.sleep(0.05)                                     # the slow request is past the endpoints' limit check
            third = w.deny(1, start=2)[0]
            t.join(5)
            time.sleep(0.5)                                      # the decision thread has finished
    finally:
        eng.risk_hint = None
    r = out["r"]
    if r.status == 503:                      # the third denial's log write outlasted the 20 ms settle bound: nothing was answered, the runtime
        assert "decision" not in r.body and "log is busy" in r.body["detail"], r.body                     # sends the same key again
        r = send(w.p, w.b2, w.run, w.bearer, (slow_target, {"path": "slow.md"}), "k-slow-request-0001")
    assert r.body["decision"] == "DENY" and r.body["reasons"][0] == "fail_closed", r.body
    assert r.body["reasons"][1] in ("endpoint_timeout", "decision_deadline"), r.body
    assert_answer_is_the_log(w.p, r, w.run, "k-slow-request-0001")  # CP27-03: NEGATIVE platform-deny-at-limit-response-equals-log
    assert eng.run_denials(w.run) == 3                           # still a platform DENY: not counted (CR-0033)
    assert LABEL in third.body["reasons"]
    assert_answer_is_the_log(w.p, third)
    settle(w.p)


@needs_timely_decisions
def test_cp29_ask_closed_by_a_denied_approval_as_the_third_denial_is_answered_exactly_as_logged(tmp_path,
                                                                                               ask_registry):
    """ASK -> DENY closure: two policy DENYs, then an ASK whose approval the security approver denies; the next request
    of the scope is ONE logged DENY (ask_approval_denied_or_expired), the run's third: answered exactly as logged,
    label included. Pre-fix: the label was appended after the log."""
    w = Run(tmp_path, ask_registry)
    w.deny(2)
    a = send(w.p, w.b2, w.run, w.bearer, SHELL, "k-ask-request-0001")
    assert a.body["decision"] == "ASK", a.body
    assert_answer_is_the_log(w.p, a, w.run, "k-ask-request-0001")
    with w.p.store.read() as u:
        (apr,) = [x for x in u.projections.list("approval") if x.data.get("kind") == "ASK"]
    w.p.cp.approvals.deny(apr.entity_id, {"id": "sam-sec", "kind": "human"}, decision=signed_answer(apr.entity_id, "sam-sec", "DENY"))
    with w.p.cp.mutations:
        r = send(w.p, w.b2, w.run, w.bearer, SHELL, "k-closed-request-0001")
        assert r.body["decision"] == "DENY" and "ask_approval_denied_or_expired" in r.body["reasons"], r.body
        rec = assert_answer_is_the_log(w.p, r, w.run, "k-closed-request-0001")  # CP27-03: NEGATIVE ask-deny-closure-response-equals-log
        assert LABEL in rec["reasons"]
        again = send(w.p, w.b2, w.run, w.bearer, SHELL, "k-closed-request-0001")
        assert thaw(again.body) == thaw(r.body)
        assert_answer_is_the_log(w.p, again)
    settle(w.p)
    assert w.p.state("task", w.impl) == "SUSPENDED"


# ================================================================================================ positive controls
def test_cp29_the_fifth_platform_denial_is_answered_exactly_as_logged(tmp_path, base_registry):
    """CR-0033: five consecutive platform DENYs (decision point down / no verified bundle): each answer, the fifth
    included, is the logged decision (two reasons, unlabelled: none counts) and the run fails INFRA."""
    w = Run(tmp_path, base_registry)
    for i, mode in enumerate(["pdp", "no_bundle", "pdp", "no_bundle", "pdp"]):
        r = platform_deny(w.p, w.b2, w.run, w.bearer, (ALLOWED[0], {"path": f"README{i}.md"}), mode)
        rec = assert_answer_is_the_log(w.p, r)  # CP27-03: POSITIVE fifth-platform-denial-response-equals-log
        assert len(rec["reasons"]) == 2 and LABEL not in rec["reasons"]
    assert w.p.cp.policy_engine.run_denials(w.run) == 0
    assert w.p.state("task", w.impl) == "FAILED_TERMINAL"


@needs_timely_decisions
def test_cp29_a_granted_ask_allow_is_answered_exactly_as_logged(tmp_path, ask_registry):
    """ASK grant: the request after the approver granted the scope is ALLOW ask_approval_granted, answered exactly as
    logged (obligations included), and its re-send is the same body."""
    w = Run(tmp_path, ask_registry)
    a = send(w.p, w.b2, w.run, w.bearer, SHELL, "k-ask-request-0001")
    assert a.body["decision"] == "ASK", a.body
    with w.p.store.read() as u:
        (apr,) = [x for x in u.projections.list("approval") if x.data.get("kind") == "ASK"]
    rec = w.p.cp.approvals.record(apr.entity_id)
    w.p.cp.approvals.grant(apr.entity_id, {"id": "sam-sec", "kind": "human"}, rec["binds_digest"],
                               decision=signed_answer(apr.entity_id, "sam-sec"))
    r = send(w.p, w.b2, w.run, w.bearer, SHELL, "k-granted-request-0001")
    assert r.body["decision"] == "ALLOW" and "ask_approval_granted" in r.body["reasons"], r.body
    assert_answer_is_the_log(w.p, r, w.run, "k-granted-request-0001")  # CP27-03: POSITIVE granted-ask-allow-response-equals-log
    again = send(w.p, w.b2, w.run, w.bearer, SHELL, "k-granted-request-0001")
    assert thaw(again.body) == thaw(r.body)


@needs_timely_decisions
def test_cp29_under_the_limit_denials_and_allows_are_answered_exactly_as_logged(tmp_path, base_registry):
    """Positive control: an ALLOW and two policy DENYs under the limit, unlabelled, each answered exactly as logged."""
    w = Run(tmp_path, base_registry)
    r = w.allow(0)
    assert r.body["decision"] == "ALLOW"
    assert_answer_is_the_log(w.p, r)
    for d in w.deny(2):
        rec = assert_answer_is_the_log(w.p, d)
        assert LABEL not in rec["reasons"]
    assert w.p.state("task", w.impl) == "RUNNING"


# ================================================================================================ alternate roots
@needs_timely_decisions
def test_cp29_the_loop_monitors_refusal_as_the_third_denial_is_answered_exactly_as_logged(tmp_path, base_registry):
    """Alternate root (runflow's loop-monitor wrapper -> RunPermissionDecider.refuse): two policy DENYs, then the
    fourth identical tool call is the loop monitor's DENY LOOP_DETECTED, the run's third counted DENY: its label is in
    the logged decision and the answer is that decision. Pre-fix: appended after the log."""
    from asmh.context.api import RunLoopMonitor
    from tests.dev.k1_support import BUNDLE_DIGEST, POLICY_BUNDLE
    from tests.dev.test_cp26_pol08_suspension import WORK
    w = Run(tmp_path, base_registry)
    p = w.p
    monitor = RunLoopMonitor(p.eng, checkpoint=lambda r: p.cp.checkpoints.write(
        run_id=r, context_bundle_digest=BUNDLE_DIGEST, bundle_only=True))
    pol = p.cp.run_permissions(confinement_of=lambda r: {"workspace_root": WORK, "outputs_root": WORK + "/outputs"})
    b2 = p.cp.run_endpoints(policy=pol, policy_bundle=lambda r: POLICY_BUNDLE, run_identity=w.ids,
                            loop_monitor=monitor)
    with p.cp.mutations:
        for i in range(2):
            assert_answer_is_the_log(p, send(p, b2, w.run, w.bearer, _deny_call(i), "k-" + new_id("evt")))
        out = [send(p, b2, w.run, w.bearer, ALLOWED, "k-" + new_id("evt")) for _ in range(4)]
        assert [r.body["decision"] for r in out] == ["ALLOW", "ALLOW", "ALLOW", "DENY"], [r.body for r in out]
        assert out[3].body["reasons"][0] == "LOOP_DETECTED", out[3].body
        rec = assert_answer_is_the_log(p, out[3])  # CP27-03: NEGATIVE loop-refusal-at-limit-response-equals-log
        assert LABEL in rec["reasons"]
    settle(p)


def test_cp29_an_unkeyed_decision_of_the_decider_is_returned_exactly_as_logged(tmp_path, base_registry):
    """Alternate path: RunPermissionDecider.decide without a request key (no settlement record): the third DENY it
    returns has exactly the reasons the decision log holds for its id. Pre-fix: the label only in the answer."""
    from tests.dev.test_cp26_pol08_suspension import WORK
    w = Run(tmp_path, base_registry)
    w.deny(2)
    pol = w.p.cp.run_permissions(confinement_of=lambda r: {"workspace_root": WORK, "outputs_root": WORK + "/outputs"})
    run = w.b2._runs.view(w.run)
    tool, params = _deny_call(7)
    d = pol.decide(run, {"run_id": w.run, "lease_id": run.lease_id, "fencing_token": run.fencing_token,
                         "idempotency_key": "k-" + new_id("evt"), "tool": tool, "params": params,
                         "params_digest": record_digest(params)})
    rec = persisted(w.p, d["decision_id"])
    assert d["reasons"] == rec["reasons"], (d["reasons"], rec["reasons"])  # CP27-03: NEGATIVE unkeyed-decision-equals-log
    assert LABEL in rec["reasons"] and d["decision"] == rec["decision"] == "DENY"
    assert d["params_digest"] == rec["params_digest"] and d["bundle"]["digest"] == rec["bundle_digest"]
