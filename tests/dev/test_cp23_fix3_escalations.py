"""Checkpoint 23 pass 3, escalation class (after Fcold-03, the persistent waits and P3-ER-02): an owner escalation that
lapses undecided (EXPIRED, REVOKED, STALE) must never stall the project silently. Three more sites had the defect:

1. convergence STALLED (asmh/sched/convergence.py ProjectCapabilities._stall): an ESCALATION idempotent on its payload;
   once it lapsed nothing asked again or listed it, and a DENY was not durable (the next STALLED cycle held and asked
   again).
2. integration incident (asmh/sched/composition.py integration_controller.incident): the same port; the same incident
   again returned the old (lapsed or decided) approval, so a decided ask answered a later incident.
3. test-rework escalation (asmh/verify/test_jobs.py ProtectedTestJobs._escalate): "any ESCALATION names this record"
   plus a reused idempotency key: a lapsed ask was never asked again, and nothing read the owner's decision.

Fix: each is a WaitBounds wait (convergence and incident hold the project, as before; test rework is ask-only, as
before): a lapsed ask is asked again once per lapse (held / reask_lapsed, the persistent_waits job), the decision is
used once (a later escalation is a new generation; a GRANTed spent rework bound is RELEASED once and the wait DISPOSED),
a DENY is durable (not asked again, listed by WaitBounds.denied as the owner's pending item). The bare approval port of
the test rework asks again under a new idempotency key, at most MAX_ESCALATION_ASKS times.

TRUST ANCHORS. What the checks trust: the committed wait record (record:persistent_wait, written only by the control
plane's service actor through the engine, optimistic concurrency, hash-chained events); the owner's ESCALATION
approval's K2 state (A01/A02 by a human owner; expiry/revocation by K2 transitions); its subject/target/binds (must be
THIS wait's record and escalation digest: WaitBounds._own_ask); the project's on_hold flag (K4 hold API); the rework
record (record:test_rework, controller only, expected_version). Probes:
* ABSENT: no ask (lost) -> asked again (WaitBounds REASK; bare port: no live ask -> asked again).
* EMPTY: an ask whose state is lapsed (EXPIRED/REVOKED/STALE) -> asked again once per lapse, never treated as decided.
* OLDER COPY: a GRANT of an earlier generation (or an earlier rework slot) never answers a later escalation
  (test_*_decision_is_used_once: a new ask, held again / a new REQUESTED ask after the next spent bound).
* ALTERED TOGETHER WITH ITS OWN METADATA: an ESCALATION whose subject/binds are not this wait's never counts
  (WaitBounds._own_ask; covered by test_cp23_fix3_evals.test_with_waitbounds_the_owners_decision_is_consumed_once).
* ALTERNATE ROUTE: the maintenance sweep (reask_lapsed) asks again when no controller steps the subject; the bare
  approval port without WaitBounds asks again bounded (test_the_bare_port_rework_escalation_is_asked_again_bounded).
"""
from __future__ import annotations

from dataclasses import replace

import pytest

from asmh.core.api import InMemoryStateStore, ReadView, thaw
from tests.dev import test_integration_flow as IF
from tests.dev.test_sr24_planning import sig

LAPSES = ["EXPIRED", "REVOKED", "STALE"]


# ------------------------------------------------------------------------------------------------ helpers
def _patch(p, machine, eid, state=None, **data):
    with p.store.transaction() as u:
        cur = u.projections.get(machine, eid)
        u.projections.put(replace(cur, state=state or cur.state, data={**dict(cur.data), **data}))


def _asks(p, state=None):
    with p.store.read() as u:
        return [a for a in ReadView(u).projections("approval") if a.data.get("kind") == "ESCALATION"
                and a.data.get("project_id") == p.prj and (state is None or a.state == state)]


def _release(p):
    """The owner's K4 hold release."""
    p.cp.lifecycle.release_hold(p.prj, actor=IF.SVC, expected_version=p.proj("project", p.prj).version)


def _decide(p, aid, decision):
    rec = p.approvals.record(aid)
    if decision == "GRANTED":
        p.approvals.grant(aid, IF.OWNER, rec["binds_digest"])
    else:
        p.approvals.deny(aid, IF.OWNER)


def _held(p) -> bool:
    return bool(p.proj("project", p.prj).data.get("on_hold"))


def _denied_keys(p) -> list[str]:
    return [d["key"] for d in p.cp.waits.denied(p.prj)]


# ------------------------------------------------------------------------------------------------ 1. convergence
def _stalled():
    s = InMemoryStateStore()
    p = IF.Platform(s, criterion_results=lambda view, pid, crit: {})        # nothing ever verifies
    rid, _ = IF.to_implementation(p)
    caps = p.cp.capabilities
    caps.define(p.prj, [{"id": "CAP-1", "name": "approve expense", "requirement_refs": [{"id": rid, "version": 1}]}],
                actor=IF.SVC, idempotency_key="cv-caps")
    cands = [{"objective": "build", "class": "GROWTH", "capability": "CAP-1", "signals": sig(gain=0.4)}]
    for i in (1, 2, 3):
        caps.plan_cycle(p.prj, cands, actor=IF.SVC, idempotency_key=f"cv-plan-{i}")
    assert caps.register(p.prj)["convergence"]["state"] == "STALLED" and _held(p)
    assert p.proj("project", p.prj).data["hold_reason"] == "CONVERGENCE_STALLED"     # the stall's hold, as before
    (ask,) = _asks(p, "REQUESTED")
    return p, caps, cands, ask.entity_id


@pytest.mark.parametrize("lapse", LAPSES)
def test_a_lapsed_convergence_stall_escalation_is_asked_again_once(lapse):
    p, caps, cands, first = _stalled()
    _patch(p, "approval", first, state=lapse)
    assert _asks(p, "REQUESTED") == []
    p.cp.waits.reask_lapsed(p.prj)                       # the persistent_waits job (nobody plans a held project)
    # BEFORE: the ask was a bare approval: nothing asked again, nothing listed, the project held silently
    (again,) = _asks(p, "REQUESTED")
    assert again.entity_id != first and _held(p)
    p.cp.waits.reask_lapsed(p.prj)
    assert [a.entity_id for a in _asks(p, "REQUESTED")] == [again.entity_id]        # once per lapse, not a storm


def test_a_denied_convergence_stall_escalation_is_durable_and_listed():
    p, caps, cands, first = _stalled()
    _decide(p, first, "DENIED")
    _release(p)
    caps.plan_cycle(p.prj, cands, actor=IF.SVC, idempotency_key="cv-plan-4")         # STALLED again
    assert caps.register(p.prj)["convergence"]["state"] == "STALLED"
    # BEFORE: held again and a new ask (the payload changed): the owner's DENY was never final
    assert _asks(p, "REQUESTED") == [] and not _held(p)
    assert _denied_keys(p) == ["convergence-stalled"]
    assert p.cp.waits.reask_lapsed(p.prj) == []


def test_a_granted_convergence_stall_decision_is_used_once():
    p, caps, cands, first = _stalled()
    _decide(p, first, "GRANTED")
    _release(p)
    caps.plan_cycle(p.prj, cands, actor=IF.SVC, idempotency_key="cv-plan-4")         # a later stall: a new ask
    (again,) = _asks(p, "REQUESTED")
    assert again.entity_id != first and _held(p)
    assert again.data["subject"]["type"] == "persistent_wait"      # the wait's own ask (BEFORE: a bare project ask)
    assert p.cp.waits.record(p.prj, "convergence-stalled")["generation"] == 2   # a new generation


# ------------------------------------------------------------------------------------------------ 2. incident
INCIDENT = {"kind": "MERGE_TREE_MISMATCH", "target_branch": "main", "intent": "itn_probe", "tested_tree": "t1",
            "merged_tree": "t2", "merge_commit": "c1", "problems": ["merged tree t2 is not the tested tree t1"]}


def _incident():
    s = InMemoryStateStore()
    p = IF.Platform(s)
    IF.to_implementation(p)
    checks = type("Checks", (), {"missing": lambda self: []})()     # the incident port alone is exercised
    ctl = p.cp.integration_controller(None, checks, project_id=p.prj)
    ctl.open_incident(dict(INCIDENT))
    assert _held(p)
    (ask,) = _asks(p, "REQUESTED")
    return p, ctl, ask.entity_id


@pytest.mark.parametrize("lapse", LAPSES)
def test_a_lapsed_integration_incident_escalation_is_asked_again_once(lapse):
    p, ctl, first = _incident()
    _patch(p, "approval", first, state=lapse)
    p.cp.waits.reask_lapsed(p.prj)
    # BEFORE: nothing asked again; the held project waited silently
    (again,) = _asks(p, "REQUESTED")
    assert again.entity_id != first and _held(p)
    p.cp.waits.reask_lapsed(p.prj)
    ctl.open_incident(dict(INCIDENT))                     # the same incident again while asked: no second ask
    assert [a.entity_id for a in _asks(p, "REQUESTED")] == [again.entity_id]


def test_a_denied_integration_incident_escalation_is_durable_and_listed():
    p, ctl, first = _incident()
    _decide(p, first, "DENIED")
    _release(p)
    ctl.open_incident(dict(INCIDENT))
    # BEFORE: held again with the old DENIED approval returned (idempotent payload): held, nothing asked, not listed
    assert not _held(p) and _asks(p, "REQUESTED") == []
    (key,) = _denied_keys(p)
    assert key.startswith("integration-incident:MERGE_TREE_MISMATCH:main:")


def test_a_granted_integration_incident_decision_is_used_once():
    p, ctl, first = _incident()
    _decide(p, first, "GRANTED")
    _release(p)
    ctl.open_incident(dict(INCIDENT))                     # the same incident again: a new ask, never the old grant
    # (passes on the base too: B's request made a new ask after the decision; kept as the used-once regression)
    (again,) = _asks(p, "REQUESTED")
    assert again.entity_id != first and _held(p)


# ------------------------------------------------------------------------------------------------ 3. test rework
def _rework_world(composed: bool = True):
    from tests.dev.test_test_review_rework import World
    from tests.dev.test_verify_test_jobs import BUDGET
    w = World()
    if composed:                                          # the production composition: the plane's protected_test_jobs
        w.p.cp.protected_store_of = lambda pid: w.pl.stores.get(pid)
        w.jobs = lambda: w.p.cp.protected_test_jobs(BUDGET)
    from asmh.verify.test_jobs import MAX_REWORK
    h = w.submit()
    w.deny(h)
    for _ in range(MAX_REWORK):
        acts = [a for a in w.jobs().bind_reviews(w.p.prj) if a["action"] == "REWORK_ORDERED"]
        w.end(acts[-1]["task"])
        w.deny(w.submit())
    acts = [a for a in w.jobs().bind_reviews(w.p.prj) if a["action"] == "REWORK_ESCALATED"]
    assert len(acts) == 1 and acts[0]["escalation"]
    (ask,) = _asks(w.p, "REQUESTED")
    assert ask.entity_id == acts[0]["escalation"] and ask.data["required_role"] == "owner"
    assert not _held(w.p)                                 # ask-only, as before
    return w, ask.entity_id


def _step(w):
    return w.jobs().bind_reviews(w.p.prj)


@pytest.mark.parametrize("lapse", LAPSES)
def test_a_lapsed_test_rework_escalation_is_asked_again_once(lapse):
    w, first = _rework_world()
    _patch(w.p, "approval", first, state=lapse)
    _step(w)
    # BEFORE: "an ESCALATION names this record" (the lapsed one) and the reused idempotency key: never asked again
    (again,) = _asks(w.p, "REQUESTED")
    assert again.entity_id != first
    _step(w)
    w.jobs().order_missing(w.p.prj)
    assert [a.entity_id for a in _asks(w.p, "REQUESTED")] == [again.entity_id]
    _patch(w.p, "approval", again.entity_id, state=lapse)               # the sweep, when no step runs
    assert [x["action"] for x in w.p.cp.waits.reask_lapsed(w.p.prj)] == ["ESCALATION_REASKED"]
    assert len(_asks(w.p, "REQUESTED")) == 1 and not _held(w.p)


def test_a_denied_test_rework_escalation_is_durable_and_listed():
    w, first = _rework_world()
    n_tasks = len(w.rework_tasks())
    _decide(w.p, first, "DENIED")
    acts = [a for a in _step(w) if a["action"].startswith("REWORK")]
    # BEFORE: reported REWORK_ESCALATED for ever; nothing listed the owner's DENY
    assert [a["action"] for a in acts] == ["REWORK_DENIED"]
    (key,) = _denied_keys(w.p)
    assert key.startswith("test-rework:")
    for _ in range(2):
        _step(w)
        w.jobs().order_missing(w.p.prj)
    assert _asks(w.p, "REQUESTED") == [] and len(w.rework_tasks()) == n_tasks


def test_a_granted_test_rework_escalation_is_used_once():
    from asmh.verify.test_jobs import MAX_REWORK
    w, first = _rework_world()
    _decide(w.p, first, "GRANTED")
    acts = [a for a in _step(w) if a["action"].startswith("REWORK")]
    # BEFORE: nothing read the owner's decision: REWORK_ESCALATED again, no further round, the obligation stalled
    assert [a["action"] for a in acts] == ["REWORK_RELEASED"]
    (wait,) = [k for k in ("test-rework:" + r["key"] for r in w.reworks()[:1])]
    assert w.p.cp.waits.record(w.p.prj, wait)["status"] == "DISPOSED"
    # one more bounded round of MAX_REWORK rework jobs, then a NEW ask (the grant never answers it)
    for i in range(MAX_REWORK):
        acts = [a for a in _step(w) if a["action"] == "REWORK_ORDERED"]
        assert len(acts) == 1 and acts[0]["attempt"] == MAX_REWORK + 2 + i, acts
        w.end(acts[0]["task"])
        w.deny(w.submit())
    acts = [a for a in _step(w) if a["action"].startswith("REWORK")]
    assert [a["action"] for a in acts] == ["REWORK_ESCALATED"] and acts[0]["escalation"] != first
    assert [a.entity_id for a in _asks(w.p, "REQUESTED")] == [acts[0]["escalation"]]
    assert len(w.rework_tasks()) == 2 * MAX_REWORK
    assert [r["status"] for r in sorted(w.reworks(), key=lambda r: r["attempt"])] == \
        ["REWORK_TASK"] * MAX_REWORK + ["RELEASED"] + ["REWORK_TASK"] * MAX_REWORK + ["ESCALATED"]


def test_the_bare_port_rework_escalation_is_asked_again_bounded():
    w, first = _rework_world(composed=False)              # no WaitBounds: B's approval service alone
    _patch(w.p, "approval", first, state="EXPIRED")
    _step(w)
    # BEFORE: the reused idempotency key (and the "any ESCALATION" check) swallowed the second ask
    (again,) = _asks(w.p, "REQUESTED")
    assert again.entity_id != first
    from asmh.verify.test_jobs import MAX_ESCALATION_ASKS
    for _ in range(MAX_ESCALATION_ASKS + 2):
        for a in _asks(w.p, "REQUESTED"):
            _patch(w.p, "approval", a.entity_id, state="EXPIRED")
        acts = [a for a in _step(w) if a["action"].startswith("REWORK")]
    assert len(_asks(w.p)) == MAX_ESCALATION_ASKS and _asks(w.p, "REQUESTED") == []
    assert [a["action"] for a in acts] == ["REWORK_ESCALATION_UNDECIDED"]
    assert thaw(acts[0])["asks"] == MAX_ESCALATION_ASKS
