"""Checkpoint 28 (Y06): CR-0033, platform fail-closed DENYs are enforced and logged but are not agent rejections.

Owner decision (2026-12-22 01:25:23 UTC, "Separate infra count"): a DENY whose only cause is the platform (K6 section 4
reason `fail_closed` with the platform cause second: `decision_deadline`, `pdp_error:*`, `no_verified_bundle`,
`endpoint_timeout`, `endpoint_error:*`) is still enforced and logged exactly once, but it is neither a denial of the
action for the FR-POL-08 no-retry rule nor counted toward the per-run rejection limit; a run that receives 5
CONSECUTIVE such DENYs (any other decision of the run resets the count) is failed through K2 T10 with failure class
INFRA (INFRA_LIMIT / INFRASTRUCTURE). Counted from the hash-chained decision log (survives a restart).

Before CR-0033 (the cp28i code) every logged DENY counted: three platform DENYs of a harmless action suspended the run
(K2 T07, REJECTION_LIMIT_REACHED) and blocked the action's retry for the rest of the run.

Also here (Y03's open items, decidable under CR-0033): every DENY the run endpoints answer for a run with a decision
log is IN that log once (the loop monitor's LOOP_DETECTED, the endpoints' own at-limit refusal), and an ASK request
whose approval outcome is known when it is decided (granted, denied, expired) is ONE logged decision equal to the
answer (ALLOW, DENY), not an ASK record plus an answer that is in no log (grant) or in a second record (denial).

The world is real: A's scheduler lease on a durable SQLite plane, B's policy engine over the signed base bundle (real
OPA), B's run permission decider, C's composed B2 run endpoints (SerializedRunEndpoints with the plane's
RejectionLimitSuspension). Faults are injected only at the decision point's port (`PdpDown`: the registry hands the
engine a decision point that fails, or no verified bundle) and at the engine's optional risk-hint port (slow).

Trust anchor of the platform classification (asmh.policy.engine `platform_cause` / PolicyEngine._trusted_platform):
trusted only as written by the policy engine into the hash-chained decision log: a `policy.decided` DENY whose reasons
are EXACTLY ["fail_closed", <platform cause>], whose `enforcement` is exactly the one the engine writes for that cause
(stage pdp_error / no_bundle / settlement), a settlement's decision id derived from its own request key, and whose
event is the ONLY event of its decision id and matches its own hash, payload digest and the next event's link.
Nothing from the runtime's request is read. Anything else is an ordinary DENY (counted, blocks the retry).
"""
from __future__ import annotations

import json
import sqlite3
import time

import pytest

from asmh.core.api import EventDraft, new_id, record_digest, thaw
from asmh.core.eventlog import event_hash
from asmh.policy.api import PdpError, PolicyEngine
from tests.dev.policy_fixtures import signed_answer
from tests.dev.test_cp26_pol08_suspension import ALLOWED, DENIED, LATE, ask, ask_once, denials, settle, suspensions
from tests.dev.test_cp27_run_admission import (Run, STOP, _endpoints, _plane, ask_registry)  # noqa: F401
from tests.dev.test_run_permissions import ask_bundle  # noqa: F401  (session fixture: base bundle + shell ASK)

SHELL = ("shell", {"command": "make"})                     # ASK under the ask bundle (security approver)


# ------------------------------------------------------------------------------------------------ fault injection
class _FailingPdp:
    """A decision point that is down: every query fails (the engine logs DENY fail_closed pdp_error:*)."""
    timeout_s = 0.25

    def query(self, inp, *, timeout_s=None):
        raise PdpError("injected: decision point unreachable")


class PdpDown:
    """The engine's bundle registry, unchanged except while `mode` is set: "pdp" -> the active bundle's decision point
    fails; "no_bundle" -> no verified bundle is active. Every other attribute is the real registry's."""

    def __init__(self, reg):
        self.reg, self.mode, self.late = reg, None, 0          # late: answers that ended at the deadline instead

    def active(self):
        a = self.reg.active()
        if self.mode is None or a is None:
            return a
        return None if self.mode == "no_bundle" else (a[0], _FailingPdp())

    def __getattr__(self, name):
        return getattr(self.reg, name)


def down(p) -> PdpDown:
    eng = p.cp.policy_engine
    if not isinstance(eng.registry, PdpDown):
        eng.registry = PdpDown(eng.registry)
    return eng.registry


def platform_deny(p, b2, run, bearer, call, mode="pdp"):
    """One permission request answered while the platform fails (`mode`): a logged DENY fail_closed <cause>. On a loaded machine the
    250 ms deadline can pass before the injected cause shows: that answer is one platform DENY too, and counts the same (CI 51734550068)."""
    d = down(p)
    d.mode = mode
    try:
        r = ask_once(p, b2, run, bearer, call)
    finally:
        d.mode = None
    settle(p)
    assert r.status == 200 and r.body["decision"] == "DENY", r.body
    assert r.body["reasons"][0] == "fail_closed", r.body
    if r.body["reasons"][1] in LATE:
        d.late += 1
        assert d.late < 3, "nearly every answer was late: the injected cause was not exercised"
        return r
    assert r.body["reasons"][1] == "no_verified_bundle" if mode == "no_bundle" \
        else r.body["reasons"][1].startswith("pdp_error:"), r.body
    return r


def task_events(store, impl, tid):
    return [e for e in store.iter_events() if e.type.startswith("task.") and e.subject_id == impl
            and e.payload.get("command", {}).get("transition_id") == tid]


def logged(p, decision_id):
    return [e.payload for e in p.store.iter_events() if e.type == "policy.decided"
            and e.payload.get("decision_id") == decision_id]


def assert_failed_infra(w):
    t = w.p.proj("task", w.impl)
    assert t.state == "FAILED_TERMINAL", t.state
    assert t.data["last_failure_class"] == "INFRASTRUCTURE", t.data.get("last_failure_class")
    assert t.data["last_failure"]["source"] == "platform_denials" and t.data["last_failure"]["platform_denials"] == 5
    (t10,) = task_events(w.p.store, w.impl, "T10")
    cmd = thaw(t10.payload["command"])
    assert cmd["payload"]["trigger"] == "infra.limit" and cmd["payload"]["reason"] == "PLATFORM_DENIAL_LIMIT", cmd
    assert suspensions(w.p.store, w.impl) == []                    # failed (INFRA), never suspended (POLICY)
    assert w.p.state("execution_run", w.run) in ("CANCELLING", "CANCELLED")
    (stop,) = w.stop_records()
    assert thaw(stop.payload["projection"]["data"])["reason"].startswith("PLATFORM_DENIAL_LIMIT")
    return t


# ================================================================================================ behaviour
def test_cr0033_three_platform_denials_of_the_same_action_neither_suspend_nor_block_its_retry(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0033 addition): the decision point fails for three requests of the same harmless action. Each
    is a logged DENY fail_closed pdp_error (enforced: nothing executes), none counts: the run is not suspended, and
    when the decision point is back the SAME action with the SAME parameters is ALLOW (no retry_after_deny).
    cp28i: the third platform DENY suspended the run (T07 REJECTION_LIMIT_REACHED) and the retry was refused."""
    w = Run(tmp_path, base_registry)
    ids = [platform_deny(w.p, w.b2, w.run, w.bearer, ALLOWED).body["decision_id"] for _ in range(3)]
    assert all(len(logged(w.p, i)) == 1 for i in ids)              # enforced and logged exactly once each
    assert w.p.state("task", w.impl) == "RUNNING"  # AT-FR-POL-08: POSITIVE platform-denials-do-not-suspend
    assert suspensions(w.p.store, w.impl) == []
    assert w.p.cp.policy_engine.run_denials(w.run) == 0
    r = ask(w.p, w.b2, w.run, w.bearer, ALLOWED)
    assert r.body["decision"] == "ALLOW", r.body  # AT-FR-POL-08: POSITIVE platform-deny-does-not-block-the-retry
    assert w.stop_records() == []


def test_cr0033_five_consecutive_platform_denials_fail_the_run_infra(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0033 addition): five consecutive platform DENYs (decision point down, no verified bundle,
    mixed) fail the run through K2 T10 with failure class INFRA (guard INFRA_LIMIT, last_failure_class
    INFRASTRUCTURE, trigger infra.limit), the live run cancelled (R09); the run's stop record names the platform limit
    and it admits nothing more. cp28i: suspended (T07, POLICY) at the third."""
    w = Run(tmp_path, base_registry)
    for i, mode in enumerate(["pdp", "no_bundle", "pdp", "no_bundle"]):
        platform_deny(w.p, w.b2, w.run, w.bearer, (ALLOWED[0], {"path": f"README{i}.md"}), mode)
        assert w.p.state("task", w.impl) == "RUNNING", i
    platform_deny(w.p, w.b2, w.run, w.bearer, ALLOWED)
    t = assert_failed_infra(w)
    assert t.data["last_failure_class"] == "INFRASTRUCTURE"  # AT-FR-POL-08: NEGATIVE five-consecutive-platform-denials-fail-the-run-infra
    r = ask(w.p, w.b2, w.run, w.bearer, (ALLOWED[0], {"path": "after.md"}))
    assert not (r.status == 200 and r.body.get("decision") == "ALLOW"), r.body


def test_cr0033_a_timed_out_decision_is_a_platform_denial(tmp_path, base_registry):
    """NFR-PF-01 + CR-0033 (AT-FR-POL-08 addition): a decision slower than its 250 ms deadline (a slow evaluation step) is a logged DENY
    fail_closed with its timeout cause (the engine's decision_deadline or the endpoint's endpoint_timeout, whoever
    settled the request first), once; three of them of the same action neither count nor block its retry."""
    w = Run(tmp_path, base_registry)
    eng = w.p.cp.policy_engine
    for _ in range(3):
        eng.risk_hint = lambda inp: time.sleep(0.32)
        try:
            r = ask_once(w.p, w.b2, w.run, w.bearer, ALLOWED)
        finally:
            eng.risk_hint = None
        time.sleep(0.15)                                           # the decision thread has finished
        settle(w.p)
        assert r.body["decision"] == "DENY" and r.body["reasons"][0] == "fail_closed", r.body
        assert r.body["reasons"][1] in ("decision_deadline", "endpoint_timeout"), r.body
        assert len(logged(w.p, r.body["decision_id"])) == 1
    assert w.p.state("task", w.impl) == "RUNNING" and eng.run_denials(w.run) == 0  # AT-FR-POL-08: POSITIVE timeout-denials-do-not-suspend
    assert ask(w.p, w.b2, w.run, w.bearer, ALLOWED).body["decision"] == "ALLOW"


def test_a_late_answer_does_not_lower_the_number_of_denials_a_test_asked_for(tmp_path, base_registry):
    """CI run 51731066098: one of three asks passed the deadline on a loaded machine, so the test that needed three counted DENYs had two."""
    w = Run(tmp_path, base_registry)
    eng, slow = w.p.cp.policy_engine, [0.32]
    eng.risk_hint = lambda inp: time.sleep(slow.pop()) if slow else None
    w.deny(3)
    settle(w.p)
    assert not slow and eng.run_platform_denials(w.run) == 1 and eng.run_denials(w.run) == 3
    assert w.p.state("task", w.impl) == "SUSPENDED"


def test_cr0033_any_other_decision_resets_the_consecutive_count(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0033): four platform DENYs, one ALLOW, four platform DENYs: never five in a row, the run keeps RUNNING; the fifth in a
    row then fails it (INFRA). cp28i: suspended at the third platform DENY."""
    w = Run(tmp_path, base_registry)
    for i in range(4):
        platform_deny(w.p, w.b2, w.run, w.bearer, (ALLOWED[0], {"path": f"a{i}.md"}))
    assert w.allow(0).body["decision"] == "ALLOW"
    for i in range(4):
        platform_deny(w.p, w.b2, w.run, w.bearer, (ALLOWED[0], {"path": f"b{i}.md"}), "no_bundle")
    assert w.p.state("task", w.impl) == "RUNNING"  # AT-FR-POL-08: POSITIVE a-non-platform-decision-resets-the-count
    assert w.p.cp.policy_engine.run_denials(w.run) == 0
    platform_deny(w.p, w.b2, w.run, w.bearer, (ALLOWED[0], {"path": "b4.md"}))
    assert_failed_infra(w)


def test_cr0033_policy_denials_still_count_to_three_and_block_their_retry(tmp_path, base_registry):
    """AT-FR-POL-08 positive control (unchanged for policy DENYs): the bundle denies an unregistered tool; its retry is
    DENY retry_after_deny; the third policy DENY suspends the run (T07, REJECTION_LIMIT_REACHED)."""
    w = Run(tmp_path, base_registry)
    r1, r2 = (ask(w.p, w.b2, w.run, w.bearer, DENIED) for _ in range(2))
    assert r1.body["decision"] == "DENY" and r2.body["reasons"][:1] == ["retry_after_deny"], (r1.body, r2.body)
    assert w.p.state("task", w.impl) == "RUNNING"
    ask(w.p, w.b2, w.run, w.bearer, (DENIED[0], {"path": "src/other.py"}))
    settle(w.p)
    assert w.p.state("task", w.impl) == "SUSPENDED"  # AT-FR-POL-08: NEGATIVE policy-denials-still-suspend-at-three
    (ev,) = suspensions(w.p.store, w.impl)
    assert thaw(ev.payload["command"]["payload"])["reason"] == "REJECTION_LIMIT_REACHED"


def test_cr0033_mixed_sequence_counts_only_policy_denials(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0033): policy, platform, platform, policy, platform, platform: two counted, the run RUNNING; the next policy DENY is the
    third counted and suspends it (POLICY, T07), naming exactly the three policy DENYs. cp28i: suspended at the third
    decision (a platform DENY)."""
    w = Run(tmp_path, base_registry)
    pol = [w.deny(1, start=0)[0].body["decision_id"]]
    platform_deny(w.p, w.b2, w.run, w.bearer, ALLOWED)
    platform_deny(w.p, w.b2, w.run, w.bearer, ALLOWED, "no_bundle")
    pol.append(w.deny(1, start=1)[0].body["decision_id"])
    platform_deny(w.p, w.b2, w.run, w.bearer, (ALLOWED[0], {"path": "x.md"}))
    platform_deny(w.p, w.b2, w.run, w.bearer, (ALLOWED[0], {"path": "y.md"}))
    assert w.p.state("task", w.impl) == "RUNNING"  # AT-FR-POL-08: POSITIVE mixed-sequence-counts-only-policy-denials
    assert w.p.cp.policy_engine.run_denials(w.run) == 2
    pol.append(w.deny(1, start=2)[0].body["decision_id"])
    settle(w.p)
    assert w.p.state("task", w.impl) == "SUSPENDED"  # AT-FR-POL-08: NEGATIVE mixed-sequence-third-policy-denial-suspends
    (ev,) = suspensions(w.p.store, w.impl)
    assert sorted(thaw(ev.payload["command"]["payload"])["decision_ids"]) == sorted(pol)


def test_cr0033_restart_keeps_both_counts_from_the_decision_log(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0033), durable: two policy DENYs and three platform DENYs of the same action, then the plane restarts (a new engine
    over the same SQLite store). The restarted plane counts two (not five), lets the platform-denied action be retried
    (ALLOW), and the third POLICY DENY suspends the run."""
    w = Run(tmp_path, base_registry)
    w.deny(2)
    for _ in range(3):
        platform_deny(w.p, w.b2, w.run, w.bearer, ALLOWED)
    assert w.p.state("task", w.impl) == "RUNNING"
    q = _plane(tmp_path / "plane.db", w.clock, base_registry, prj=w.p.prj)
    _, b2 = _endpoints(q)
    assert q.cp.policy_engine.run_denials(w.run) == 2
    assert ask(q, b2, w.run, w.bearer, ALLOWED).body["decision"] == "ALLOW"  # AT-FR-POL-08: POSITIVE restart-platform-denied-action-retried
    ask(q, b2, w.run, w.bearer, (DENIED[0], {"path": "src/third.py"}))
    settle(q)
    assert q.state("task", w.impl) == "SUSPENDED"  # AT-FR-POL-08: NEGATIVE restart-keeps-the-policy-count


def test_cr0033_restart_keeps_the_consecutive_platform_count(tmp_path, base_registry):
    """AT-FR-POL-08 (CR-0033), durable: four consecutive platform DENYs, the plane restarts, one more platform DENY on the restarted plane is
    the fifth in a row (counted from the log, not from memory): the run is failed INFRA."""
    w = Run(tmp_path, base_registry)
    for i in range(4):
        platform_deny(w.p, w.b2, w.run, w.bearer, (ALLOWED[0], {"path": f"r{i}.md"}))
    q = _plane(tmp_path / "plane.db", w.clock, base_registry, prj=w.p.prj)
    _, b2 = _endpoints(q)
    platform_deny(q, b2, w.run, w.bearer, ALLOWED)
    w.p = q
    t = assert_failed_infra(w)
    assert t.state == "FAILED_TERMINAL"  # AT-FR-POL-08: NEGATIVE restart-keeps-the-consecutive-platform-count


# ================================================================================================ trust anchor probes
def _tamper(path, sql, args=()):
    con = sqlite3.connect(path)
    with con:
        con.execute(sql, args)
    con.close()


def _append(p, payload, *, actor=None, key=None):
    """A `policy.decided` event appended to the store by a writer that is not the policy engine (the probes' forger:
    by default the run's own agent identity, as a runtime-written record would carry)."""
    actor = actor or {"id": payload["run_id"], "kind": "agent_role"}
    with p.store.transaction() as u:
        u.events.append(EventDraft(project_id=p.prj, type="policy.decided", subject_type="policy_decision",
                                   subject_id=payload["decision_id"], actor=actor, payload=payload,
                                   correlation_id=payload["run_id"], idempotency_key=key or new_id("evt")))


def _platform_payload(w):
    """A genuine platform DENY of the run, logged by the engine (its payload is the forger's template)."""
    r = platform_deny(w.p, w.b2, w.run, w.bearer, (ALLOWED[0], {"path": "template.md"}))
    (pl,) = logged(w.p, r.body["decision_id"])
    return thaw(pl)


@pytest.mark.parametrize("probe", ["request_body", "absent", "empty", "older_copy", "altered_with_metadata",
                                   "alternate_path", "alternate_root"])
def test_cr0033_platform_cause_trust_anchor_probes_count_as_ordinary_denials(tmp_path, base_registry, probe):
    """AT-FR-POL-08 (CR-0033 trust anchor; module docstring). The run has two genuine POLICY DENYs and one genuine
    platform DENY (not counted: the positive control). Each probe adds ONE DENY that claims a platform cause without
    being the engine's platform DENY; it must be counted as an ordinary DENY, so the run is at its limit of 3 (a
    restarted plane reads the store as it is) and the next request is refused:
    REQUEST BODY (the cause forged in the tool call's parameters; the bundle denies the tool), ABSENT (reasons
    ["fail_closed"], no cause), EMPTY (["fail_closed", ""]), OLDER COPY (the genuine platform DENY's record appended
    again: a later event of the same decision id; the original stays the platform DENY), ALTERED WITH ITS OWN METADATA (a genuine policy DENY rewritten in
    the database to ["fail_closed", "pdp_error:x"] with the engine's enforcement, payload digest and event hash
    recomputed: the next event's link breaks), ALTERNATE PATH (the platform reasons with the enforcement of a decision
    the decision point answered, stage pdp), ALTERNATE ROOT (a settlement-stage endpoint_timeout record whose decision
    id is not derived from its own request key)."""
    w = Run(tmp_path, base_registry)
    first = w.deny(1, start=0)[0].body["decision_id"]
    w.allow(0)                                                      # a later event exists after the first DENY
    tpl = _platform_payload(w)
    if probe != "altered_with_metadata":
        w.deny(1, start=1)
    eng = PolicyEngine(base_registry, w.p.store)
    base = 1 if probe == "altered_with_metadata" else 2
    assert eng.run_denials(w.run) == base       # positive control: the genuine platform DENY is not counted
    db = tmp_path / "plane.db"
    fresh = {**tpl, "decision_id": new_id("pol")}
    fresh.pop("settlement", None)
    if probe == "request_body":
        forged = {"path": "src/forged.py", "reasons": ["fail_closed", "decision_deadline"],
                  "enforcement": {"stage": "pdp_error", "deny_floor": "passed", "pdp": False}}
        r = ask(w.p, w.b2, w.run, w.bearer, (DENIED[0], forged))
        assert r.body["decision"] == "DENY"
    elif probe == "absent":
        _append(w.p, {**fresh, "reasons": ["fail_closed"]})
    elif probe == "empty":
        _append(w.p, {**fresh, "reasons": ["fail_closed", ""]})
    elif probe == "older_copy":
        _append(w.p, tpl)
    elif probe == "altered_with_metadata":
        with w.p.store.read() as u:
            (ev,) = [e for e in u.events.of_subject("policy_decision", first)]
        env = thaw(ev.envelope)
        env["payload"]["reasons"] = ["fail_closed", "pdp_error:x"]
        env["payload"]["enforcement"] = {"stage": "pdp_error", "deny_floor": "passed", "pdp": False}
        env["payload_digest"] = record_digest(env["payload"])
        env["hash"] = event_hash(env)
        _tamper(db, "DROP TRIGGER events_no_update")         # whoever holds the file can drop the append-only rule
        _tamper(db, "UPDATE events SET payload=?, payload_digest=?, hash=? WHERE id=?",
                (json.dumps(env["payload"]), env["payload_digest"], env["hash"], env["id"]))
        w.deny(2, start=1)                  # the live engine folded the record before it was altered: it stops here
    elif probe == "alternate_path":
        _append(w.p, {**fresh, "enforcement": {"stage": "pdp", "deny_floor": "passed", "pdp": True}})
    elif probe == "alternate_root":
        _append(w.p, {**fresh, "reasons": ["fail_closed", "endpoint_timeout"],
                      "enforcement": {"stage": "settlement", "deny_floor": "not_reached", "pdp": False},
                      "settlement": {"request_key": f"b2:{w.run}:permission:other", "decision_digest": "x"}})
    q = _plane(db, w.clock, base_registry, prj=w.p.prj)          # a restarted plane reads the store as it is now
    assert q.cp.policy_engine.run_denials(w.run) == 3, probe  # AT-FR-POL-08: NEGATIVE forged-platform-cause-counts-as-a-denial
    _, b2 = _endpoints(q)
    r = ask(q, b2, w.run, w.bearer, (ALLOWED[0], {"path": "after.md"}))
    assert not (r.status == 200 and r.body.get("decision") == "ALLOW"), (probe, r.body)


# ================================================================================================ one logged decision
def test_cr0033_the_endpoints_at_limit_refusal_is_in_the_decision_log(tmp_path, base_registry):
    """A run at its limit whose suspension is not yet applied (the permission path hands it to the plane lock): the
    endpoints' own refusal (DENY rejection_limit_reached) is the request's ONE logged decision. cp28i: answered with a
    fresh decision id that is in no log (K6 section 5)."""
    w = Run(tmp_path, base_registry)
    with w.p.cp.mutations:                    # a conductor turn holds the plane lock: the queued T07 waits for it
        w.deny(3)
        r = ask(w.p, w.b2, w.run, w.bearer, (ALLOWED[0], {"path": "late.md"}))
    assert r.body["decision"] == "DENY" and "rejection_limit_reached" in r.body["reasons"], r.body
    mine = logged(w.p, r.body["decision_id"])
    assert len(mine) == 1 and mine[0]["decision"] == "DENY", mine  # CP27-03: NEGATIVE at-limit-refusal-is-logged
    settle(w.p)
    assert w.p.state("task", w.impl) == "SUSPENDED"


def test_cr0033_the_loop_monitors_deny_is_in_the_decision_log(tmp_path, base_registry):
    """The control plane's loop monitor answers the fourth identical tool call DENY LOOP_DETECTED: that answer is the
    request's ONE logged decision. cp28i: a fresh decision id that is in no log."""
    from asmh.context.api import RunLoopMonitor
    from tests.dev.k1_support import BUNDLE_DIGEST, POLICY_BUNDLE
    from tests.dev.test_cp26_pol08_suspension import WORK

    def scenario(n):
        (tmp_path / f"try{n}").mkdir()
        w = Run(tmp_path / f"try{n}", base_registry)
        p = w.p
        monitor = RunLoopMonitor(p.eng, checkpoint=lambda r: p.cp.checkpoints.write(
            run_id=r, context_bundle_digest=BUNDLE_DIGEST, bundle_only=True))
        pol = p.cp.run_permissions(confinement_of=lambda r: {"workspace_root": WORK, "outputs_root": WORK + "/outputs"})
        b2 = p.cp.run_endpoints(policy=pol, policy_bundle=lambda r: POLICY_BUNDLE, run_identity=w.ids,
                                loop_monitor=monitor)
        # every call is one the loop monitor counts, so a late answer is never asked again here (`ask` would make it
        # a fifth identical call after the suspension, CI 51773192938): a run with a late platform answer is set up
        # again from the start instead, at most twice; any other answer is judged as it is
        return w, p, [ask_once(p, b2, w.run, w.bearer, ALLOWED) for _ in range(4)]

    def late(r):
        why = r.body.get("reasons") or []
        return r.body.get("decision") == "DENY" and why[:1] == ["fail_closed"] and len(why) > 1 and why[1] in LATE

    for n in range(3):
        w, p, out = scenario(n)
        if not any(late(r) for r in out):
            break
    assert [r.body["decision"] for r in out] == ["ALLOW", "ALLOW", "ALLOW", "DENY"], [r.body for r in out]
    assert out[3].body["reasons"][0] == "LOOP_DETECTED", out[3].body
    mine = logged(p, out[3].body["decision_id"])
    assert len(mine) == 1 and mine[0]["decision"] == "DENY"  # CP27-03: NEGATIVE loop-deny-is-logged
    settle(p)
    assert p.state("task", w.impl) == "SUSPENDED"


def test_cr0033_a_granted_ask_is_logged_as_the_allow_it_answers(tmp_path, ask_registry):
    """FR-POL-05/08 + K6 section 5: the request after the security approver granted the scope is answered ALLOW and
    that ALLOW is the request's one logged decision. cp28i: the log showed ASK for the id answered ALLOW."""
    w = Run(tmp_path, ask_registry)
    assert ask(w.p, w.b2, w.run, w.bearer, SHELL).body["decision"] == "ASK"
    with w.p.store.read() as u:
        (apr,) = [a for a in u.projections.list("approval") if a.data.get("kind") == "ASK"]
    rec = w.p.cp.approvals.record(apr.entity_id)
    w.p.cp.approvals.grant(apr.entity_id, {"id": "sam-sec", "kind": "human"}, rec["binds_digest"],
                               decision=signed_answer(apr.entity_id, "sam-sec"))
    n = len([e for e in w.p.store.iter_events() if e.type == "policy.decided"])
    r = ask(w.p, w.b2, w.run, w.bearer, SHELL)
    assert r.body["decision"] == "ALLOW" and "ask_approval_granted" in r.body["reasons"], r.body
    mine = logged(w.p, r.body["decision_id"])
    assert len(mine) == 1 and mine[0]["decision"] == "ALLOW", mine  # CP27-03: NEGATIVE granted-ask-logged-as-allow
    assert len([e for e in w.p.store.iter_events() if e.type == "policy.decided"]) == n + 1


def test_cr0033_a_denied_ask_is_one_logged_deny(tmp_path, ask_registry):
    """The request after the approver DENIED the scope is answered DENY, logged once (one record for the request,
    counted once toward the limit, blocking the retry). cp28i: two records (the ASK, then a derived DENY)."""
    w = Run(tmp_path, ask_registry)
    assert ask(w.p, w.b2, w.run, w.bearer, SHELL).body["decision"] == "ASK"
    with w.p.store.read() as u:
        (apr,) = [a for a in u.projections.list("approval") if a.data.get("kind") == "ASK"]
    w.p.cp.approvals.deny(apr.entity_id, {"id": "sam-sec", "kind": "human"}, decision=signed_answer(apr.entity_id, "sam-sec", "DENY"))
    n = len([e for e in w.p.store.iter_events() if e.type == "policy.decided"])
    r = ask(w.p, w.b2, w.run, w.bearer, SHELL)
    assert r.body["decision"] == "DENY" and "ask_approval_denied_or_expired" in r.body["reasons"], r.body
    after = [e.payload for e in w.p.store.iter_events() if e.type == "policy.decided"][n:]
    assert len(after) == 1 and after[0]["decision_id"] == r.body["decision_id"], after  # CP27-03: NEGATIVE denied-ask-is-one-record
    assert after[0]["decision"] == "DENY"
    assert w.p.cp.policy_engine.run_denials(w.run) == 1
    assert ask(w.p, w.b2, w.run, w.bearer, SHELL).body["decision"] == "DENY"
