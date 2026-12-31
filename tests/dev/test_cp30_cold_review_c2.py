"""Checkpoint 30 cold review, findings 2 and 3 (P2; CP27-03 R2a / R2b; K1 s2, K6 s4/s5, CR-0033).

Finding 2: asmh.policy.settled.released (the ONE resolver of the authority / evidence readers: observed_controls,
dep_install) checked only the release row's structure, so a released non-DENY whose timeliness is NOT established
(OPEN: past its persisted bound, no delivery record yet; DUE: no longer deliverable, not yet superseded) resolved FINAL,
although the engine (PolicyEngine._release_state) leaves it out of the run's decisions. A writer that crashed after its
release COMMIT before answering left an ALLOW that `settled_authority_refusal` accepted and observed_controls counted as
let through. Fixed: the engine's release state is one module function (asmh.policy.engine.release_state) that the engine
and the resolver both call; OPEN and DUE are UNRESOLVED (never a grant, never let through).

Finding 3: the engine's delivery evidence (`b2_delivered`) was the B2 reply cache, committed BEFORE the endpoint's last
checks (`_release_check`: 409 when the admission was revoked after the cache commit; `_in_budget_reply`: 503 past the
server's budget). A refused answer still counted as delivered: the ALLOW folded into the run's decisions, reset the
CR-0033 consecutive platform-DENY sequence and kept `_supersede_late_release` from superseding it. Fixed: the endpoints
write a separate DELIVERY record (scope `b2:<run>:permission:delivered`) only after those checks passed, as the last
step before the answer leaves (its COMMIT checked against the budget again; one that ended late is RETRACTED, scope
`b2:<run>:permission:undelivered`, and not answered); `b2_delivered` reads only that record. No record: not delivered,
superseded once DUE (crash semantics unchanged, fail closed).

The world is the composed one of checkpoint 29/30 (tests.dev.test_cp29_durable_late_settlement / test_cp30_release_timing:
a durable SQLite plane, B's engine with real OPA, the run permission decider, C's SerializedRunEndpoints) and the
resolver world of tests.dev.test_cp30_settled_decisions. Faults are injected only around the store's transactions.
"""
from __future__ import annotations

import time
from contextlib import contextmanager
from typing import Any

import pytest

from asmh.core.api import Unavailable, record_digest, thaw
from asmh.policy.api import PolicyEngine, settled_decision_id
from asmh.policy.engine import b2_delivered
from asmh.security.dep_install import EngineDependencyAdmissions, InstallRefused
from tests.dev.test_cp26_pol08_suspension import ALLOWED
from tests.dev.test_cp28_cr0033_platform_denials import platform_deny
from tests.dev.test_cp29_durable_late_settlement import LATE_S, Paced, executed, full, records, restarted, rk, send
from tests.dev.test_cp30_final_authorization import _stop_run
from tests.dev.test_cp30_release_timing import (DUE_S, assert_one_unconfirmed_supersession, history, refused,
                                                lost_reply, release_row, reply_row, sleep_until, timed_world)
from tests.dev.test_cp30_settled_decisions import (_closure, _dep_input, engine_view, floor, inp, logged,  # noqa: F401
                                                   resolver_view, rkey, world)
from tests.dev.test_observed_controls import a_run
from tests.dev.timely import needs_timely_decisions

DELIVERED, UNDELIVERED = "delivered", "undelivered"


def scope(w, kind: str, run: str | None = None) -> str:
    return f"b2:{run or w.run}:permission:{kind}"


def row(store, sc: str, key: str) -> dict[str, Any] | None:
    with store.read() as u:
        r = u.idempotency.get(sc, key)
    return None if r is None else thaw(r.response)


def delivered(store, w, key) -> bool:
    """The engine's delivery evidence for the request `key` (the port every engine path and the resolver use)."""
    (rec,) = [e for e in store.iter_events() if e.type == "policy.decided" and e.payload.get("decision") != "DENY"
              and e.payload.get("decision_id") == settled_decision_id(rk(w, key))]
    with store.read() as u:
        return b2_delivered(u, rk(w, key), rec.payload)


def settled_status(db, ev) -> tuple[str, str | None]:
    from asmh.policy.api import settle_decisions, settled_authority_refusal
    with db.read() as u:
        (d,) = settle_decisions(u, [ev])
        return d.status, settled_authority_refusal(u, ev)


# ======================================================================== finding 2: the resolver is the engine's rule
@needs_timely_decisions
def test_an_open_or_due_release_is_unresolved_for_every_reader_like_the_engine(world, tmp_path):
    """A settled request's ALLOW released in time by a writer that never answered it (no delivery record: the writer
    crashed after its release COMMIT; here the engine is asked directly, so nothing delivers it). Inside its bound
    (LIVE) it is a decision for the engine and the resolver alike. Past the bound it is OPEN, then DUE: the engine
    leaves it out of the run's decisions; the resolver must too: UNRESOLVED, no authority grant, no let-through, in
    the audit's `unresolved`. Pre-fix: the resolver answered FINAL (authority granted, let_through counted)."""
    w = world(tmp_path)
    from asmh.policy.api import RELEASE_SCOPE
    rid = a_run(w.eng)
    k = rkey(rid, "open")
    d = w.pol.decide(inp(rid), request_key=k)
    assert d["decision"] == "ALLOW" and d["decision_id"] == settled_decision_id(k)
    (ev,) = [e for e in logged(w, rid) if e.payload["decision_id"] == d["decision_id"]]
    with w.db.read() as u:
        bound = float(thaw(u.idempotency.get(RELEASE_SCOPE, d["decision_id"]).response)["deadline_at"])
    status, why = settled_status(w.db, ev)
    if time.time() <= bound:                            # LIVE (observed inside its bound): a decision for both
        assert status == "final" and why is None, (status, why)
    for label, at in (("open", bound + 0.01), ("due", bound + DUE_S)):
        sleep_until(at)
        status, why = settled_status(w.db, ev)
        eng = PolicyEngine(w.reg, w.db)                 # a fresh engine (nothing in memory; its fold only reads)
        with w.db.read() as u:
            state = eng._release_state(u, ev)[0]
        assert state == label, (label, state)
        assert status == "unresolved", (label, status)  # CP30-C2-F2: NEGATIVE open-or-due-release-is-no-final-decision
        assert why is not None and "timeliness" in why, (label, why)  # CP30-C2-F2: NEGATIVE open-or-due-release-is-no-grant
        ev_floor = floor(w, rid)["evidence"]
        assert ev_floor["let_through"] == 0 and ev_floor["decisions"] == 0, (label, ev_floor)  # CP30-C2-F2: NEGATIVE open-or-due-release-not-let-through
        assert ev_floor["unresolved"] == [d["decision_id"]], (label, ev_floor)
        assert resolver_view(w, rid) == engine_view(w, rid) == [], label


@needs_timely_decisions
def test_the_resolver_and_the_engine_share_one_release_state_function(world, tmp_path):
    """No duplicated rule: the resolver's `released` is the engine's module-level `release_state` (LIVE or FINAL), the
    function PolicyEngine._release_state delegates to with its `delivered` port; on the same record and clock they
    agree in every state (LIVE, OPEN, DUE)."""
    w = world(tmp_path)
    import asmh.policy.settled as settled
    from asmh.policy import engine as engmod
    rid = a_run(w.eng)
    d = w.pol.decide(inp(rid, params={"path": "src/s.py"}), request_key=rkey(rid, "share"))
    (ev,) = [e for e in logged(w, rid) if e.payload["decision_id"] == d["decision_id"]]
    eng = PolicyEngine(w.reg, w.db)
    with w.db.read() as u:
        bound = engmod.release_state(u, ev)[1]
        for now, want in ((bound - 0.001, engmod.LIVE), (bound + 0.001, engmod.OPEN),
                          (bound + engmod.CLASSIFY_AFTER_S + 0.001, engmod.DUE)):
            assert engmod.release_state(u, ev, now)[0] == eng._release_state(u, ev, now)[0] == want, (now, want)
            assert settled.released(u, ev, now) is (want == engmod.LIVE), (now, want)  # CP30-C2-F2: POSITIVE resolver-uses-engine-release-state


@needs_timely_decisions
def test_dep_install_never_reaches_a_settled_request_record(world, tmp_path):
    """Equivalent-defect audit (dep_install): the admission path looks a policy decision up by (decision id, decision
    id); a settled request's record is keyed by its request key, so an OPEN dep.add release is not found (refused),
    whatever its release state; its resolver status is UNRESOLVED once past its bound."""
    w = world(tmp_path)
    for n in range(5):                                    # a loaded machine may miss the 250 ms: that request is a DENY and the next one is asked
        try:
            d = w.pol.decide(_dep_input(), request_key=f"b2:run-x:permission:dep-open-req-000{n}")
        except Unavailable:
            continue
        if d["decision"] == "ALLOW":
            break
    assert d["decision"] == "ALLOW"
    time.sleep(0.3)
    adm = EngineDependencyAdmissions(w.eng, project_id=_closure(d["decision_id"]).project_id)
    with pytest.raises(InstallRefused):
        adm.record(_closure(d["decision_id"]))
    (ev,) = [e for e in logged(w) if e.payload["decision_id"] == d["decision_id"]]
    assert settled_status(w.db, ev)[0] == "unresolved"


# ================================================= finding 3: delivery evidence only for an answer that went out
def test_reply_cache_committed_past_the_budget_is_no_delivery(tmp_path, base_registry):
    """The reviewer's scenario: the decision is released in time, but the B2 reply-cache COMMIT ends past the server's
    budget: 503 (nothing answered). The cached reply is NOT delivery evidence: once no endpoint can deliver it, a
    restarted plane supersedes the ALLOW once (cause unconfirmed_release) and no index holds it. Pre-fix: b2_delivered
    read the cached reply (True), the restart folded the ALLOW into the run's history and never superseded it."""
    w, _ = timed_world(tmp_path, base_registry)
    reply_store = Paced(w.b2._store)
    w.b2._store = reply_store
    reply_store.reply_commit.append(LATE_S)
    first = send(w, "k-slow-cache")
    assert first.status == 503 and executed(first) == 0, first
    assert reply_row(w.p.store, w, "k-slow-cache")["body"]["decision"] == "ALLOW"   # the receipt was cached
    assert not delivered(w.p.store, w, "k-slow-cache")  # CP30-C2-F3: NEGATIVE late-cache-commit-is-no-delivery
    bound = release_row(w.p.store, w, "k-slow-cache")["deadline_at"]
    sleep_until(bound + DUE_S)
    q, b2q = restarted(w, base_registry)
    did = settled_decision_id(rk(w, "k-slow-cache"))
    h = history(q.cp.policy_engine, w.run)
    assert not [x for x in h if x[0] == did], h  # CP30-C2-F3: NEGATIVE refused-answer-never-history-allow
    s = assert_one_unconfirmed_supersession(q.store, w, "k-slow-cache")
    assert (s["decision_id"], "DENY", True) in h, h
    assert executed(send(w, "k-slow-cache", p=q, b2=b2q)) == 0


def test_answers_refused_past_the_budget_never_reset_the_platform_denial_sequence(tmp_path, base_registry):
    """CR-0033: two platform DENYs, an ALLOW whose reply-cache COMMIT ends past the budget (the runtime gets 503), two
    more platform DENYs. The refused ALLOW is no decision of the run: once DUE it is superseded by the run's fifth
    consecutive platform DENY in every index. Pre-fix: the cached reply counted as delivery, the ALLOW stayed in the
    run's history and the longest sequence was 2."""
    w, _ = timed_world(tmp_path, base_registry)
    for i in range(2):
        platform_deny(w.p, w.b2, w.run, w.bearer, (ALLOWED[0], {"path": f"p{i}.md"}))
    reply_store = Paced(w.b2._store)
    w.b2._store = reply_store
    reply_store.reply_commit.append(LATE_S)
    r = send(w, "k-streak")
    assert r.status == 503, r
    for i in range(2, 4):
        platform_deny(w.p, w.b2, w.run, w.bearer, (ALLOWED[0], {"path": f"p{i}.md"}))
    sleep_until(release_row(w.p.store, w, "k-streak")["deadline_at"] + DUE_S)
    q, _ = restarted(w, base_registry)
    for e in (q.cp.policy_engine, PolicyEngine(base_registry, q.store)):
        e.refresh()
        assert e.run_platform_denials(w.run) == 5, history(e, w.run)  # CP30-C2-F3: NEGATIVE refused-answer-never-resets-platform-streak
        assert e.run_denials(w.run) == 0


def test_revocation_after_the_cache_commit_is_no_delivery(tmp_path, base_registry, monkeypatch):
    """The reply cache committed the ALLOW, then the run's admission is stopped before the answer is released: 409
    REQUEST_REFUSED (R1a). No delivery record exists; once DUE the ALLOW is superseded, never a decision of the run.
    Pre-fix: b2_delivered read the cached reply (True): the refused ALLOW stayed the run's history."""
    w, _ = timed_world(tmp_path, base_registry)
    real = w.b2._once

    def committed_then_revoked(*a, **kw):
        reply = real(*a, **kw)
        _stop_run(w)
        return reply
    monkeypatch.setattr(w.b2, "_once", committed_then_revoked)
    r = send(w, "k-revoked")
    monkeypatch.setattr(w.b2, "_once", real)
    assert refused(r), r
    assert reply_row(w.p.store, w, "k-revoked")["body"]["decision"] == "ALLOW"
    assert row(w.p.store, scope(w, DELIVERED), full("k-revoked")) is None
    assert not delivered(w.p.store, w, "k-revoked")  # CP30-C2-F3: NEGATIVE revoked-after-cache-commit-is-no-delivery
    sleep_until(release_row(w.p.store, w, "k-revoked")["deadline_at"] + DUE_S)
    eng = PolicyEngine(base_registry, w.p.store)
    eng.refresh()
    did = settled_decision_id(rk(w, "k-revoked"))
    h = [(d.decision_id, d.decision) for d in eng.run_decisions(w.run)]
    assert (did, "ALLOW") not in h, h
    assert_one_unconfirmed_supersession(w.p.store, w, "k-revoked")


class _SlowDelivery:
    """The endpoints' store: the next transaction that writes a DELIVERY record holds its COMMIT `delay` seconds."""

    def __init__(self, inner: Any, w: Any):
        self._inner, self._scope, self.delay, self.hit = inner, scope(w, DELIVERED), None, False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    @contextmanager
    def transaction(self):
        outer = self

        class _Idem:
            def __init__(self, idem):
                self._idem, self.hit = idem, False

            def __getattr__(self, name):
                return getattr(self._idem, name)

            def put(self, sc, *a, **kw):
                self.hit = self.hit or sc == outer._scope
                return self._idem.put(sc, *a, **kw)

        with self._inner.transaction() as uow:
            idem = _Idem(uow.idempotency)

            class _U:
                idempotency = idem

                def __getattr__(self, name):
                    return getattr(uow, name)
            yield _U()
            self.hit = self.hit or idem.hit
            if idem.hit and self.delay is not None:
                time.sleep(self.delay)
                self.delay = None


def test_a_delivery_record_committed_past_the_budget_is_retracted_and_not_answered(tmp_path, base_registry):
    """The delivery record's own COMMIT ends past the budget: the answer is not released (503) and the record is
    retracted (scope `undelivered`), so the engine does not take it for a delivery; a re-send gets no decision and
    once DUE the ALLOW is superseded. (New mechanism: pre-fix there was no delivery record.)"""
    w, _ = timed_world(tmp_path, base_registry)
    slow = _SlowDelivery(w.b2._store, w)
    w.b2._store = slow
    # CI 51528647859 shard 5 (checkpoint 30): on a slower runner the decision itself can miss the budget, so the
    # request fails closed (503, nothing executed) BEFORE its delivery record is written and this scenario (a delivery
    # record whose own COMMIT is late) never happens. Every attempt must fail closed; the scenario's assertions are
    # made on the first attempt that reached the delivery record (at most three distinct requests).
    for key in ("k-slow-mark", "k-slow-mark-2", "k-slow-mark-3"):
        slow.delay, slow.hit = LATE_S, False
        r = send(w, key)
        assert r.status == 503 and executed(r) == 0, r
        if slow.hit:
            break
    assert slow.hit, "no attempt reached the delivery record in time: the runner cannot exercise this scenario"
    assert row(w.p.store, scope(w, DELIVERED), full(key)) is not None
    assert row(w.p.store, scope(w, UNDELIVERED), full(key)) is not None
    assert not delivered(w.p.store, w, key)  # CP30-C2-F3: NEGATIVE delivery-record-committed-late-is-retracted
    assert executed(send(w, key)) == 0
    sleep_until(release_row(w.p.store, w, key)["deadline_at"] + DUE_S)
    q, _ = restarted(w, base_registry)
    did = settled_decision_id(rk(w, key))
    assert not [x for x in history(q.cp.policy_engine, w.run) if x[0] == did]
    assert_one_unconfirmed_supersession(q.store, w, key)


def test_a_delivered_answer_has_its_delivery_record_and_stays_history(tmp_path, base_registry):
    """Positive: an answer released in time has its delivery record (exactly the logged decision), a same-key re-send
    inside the window replays it (one record, no conflict), and past its bound it stays the run's ALLOW (never
    superseded) for every engine."""
    w, _ = timed_world(tmp_path, base_registry)
    r = send(w, "k-ok")
    assert r.status == 200 and executed(r) == 1, r
    mark = row(w.p.store, scope(w, DELIVERED), full("k-ok"))
    assert mark == {"status": 200, "decision_id": r.body["decision_id"], "decision": "ALLOW",
                    "decision_digest": record_digest(r.body)}, mark
    assert delivered(w.p.store, w, "k-ok")  # CP30-C2-F3: POSITIVE answered-in-time-is-delivered
    again = send(w, "k-ok")
    assert again.status == 200 and again.body == r.body, again
    sleep_until(release_row(w.p.store, w, "k-ok")["deadline_at"] + DUE_S)
    q, _ = restarted(w, base_registry)
    for e in (q.cp.policy_engine, PolicyEngine(base_registry, q.store)):
        assert (r.body["decision_id"], "ALLOW", False) in history(e, w.run)
    assert len(records(q.store, w, "k-ok")) == 1


@pytest.mark.parametrize("probe", ["absent", "empty", "older-copy", "altered-with-metadata", "alternate-path",
                                   "retracted", "genuine"])
def test_trust_anchor_of_the_delivery_record(tmp_path, base_registry, probe):
    """What `b2_delivered` trusts: the delivery record under `b2:<run>:permission:delivered` / the request's key, as the
    run endpoints write it, bound to the request's logged decision (id, decision, settlement digest) and stored under
    its own digest, with no retraction. ABSENT, EMPTY, an OLDER COPY (another request's record), a record ALTERED
    together with its own digest, the right record on an ALTERNATE PATH (the reply cache's scope, another run's scope),
    or a RETRACTED one: no delivery. `genuine` (a store-level writer of a well-formed record: the named CP22-03
    whole-store residual) shows the probes discriminate."""
    w, _ = timed_world(tmp_path, base_registry)
    ok = send(w, "k-anchor-ok")
    assert ok.status == 200
    key = "k-anchor-" + probe
    lost = lost_reply(w)                                  # decided and released; its reply lost: nothing delivered it
    lost.fail_reply = 1
    assert send(w, key).status == 503
    w.b2._store = lost.inner
    (rec,) = records(w.p.store, w, key)
    d = PolicyEngine._settled(None, rec, rec["params_digest"], "tool.call")    # the logged decision as answered
    assert d["decision"] == "ALLOW" and record_digest(d) == rec["settlement"]["decision_digest"]
    good = {"status": 200, "decision_id": d["decision_id"], "decision": "ALLOW", "decision_digest": record_digest(d)}
    writes: list[tuple[str, dict]] = []
    if probe == "empty":
        writes = [(scope(w, DELIVERED), {})]
    elif probe == "older-copy":
        writes = [(scope(w, DELIVERED), row(w.p.store, scope(w, DELIVERED), full("k-anchor-ok")))]
    elif probe == "altered-with-metadata":
        writes = [(scope(w, DELIVERED), {**good, "decision_digest": record_digest({**d, "reasons": ["x"]})})]
    elif probe == "alternate-path":
        cached = {"status": 200, "body": d, "answer_by": round(time.time() + 1, 6)}   # the reply cache's shape
        writes = [(f"b2:{w.run}:permission", cached), (scope(w, DELIVERED, run="run-other"), good)]
    elif probe == "retracted":
        writes = [(scope(w, DELIVERED), good), (scope(w, UNDELIVERED), {"decision_id": d["decision_id"]})]
    elif probe == "genuine":
        writes = [(scope(w, DELIVERED), good)]
    with w.p.store.transaction() as u:
        for sc, resp in writes:
            u.idempotency.put(sc, full(key), record_digest(resp), resp)
    got = delivered(w.p.store, w, key)
    if probe == "genuine":
        assert got  # CP30-C2-F3: POSITIVE well-formed-delivery-record-is-delivery
    else:
        assert not got, probe  # CP30-C2-F3: NEGATIVE forged-or-misplaced-delivery-record-is-no-delivery


def test_the_endpoints_write_the_scopes_the_engine_reads():
    """One record, one name: the run endpoints write the delivery record and its retraction under exactly the scopes
    `b2_delivered` reads (the two modules may not import each other: asmh.adapters / asmh.policy)."""
    from asmh.adapters import endpoints
    from asmh.policy import engine
    assert (endpoints.DELIVERED_SCOPE, endpoints.UNDELIVERED_SCOPE) == (engine.DELIVERED_SCOPE, engine.UNDELIVERED_SCOPE)
