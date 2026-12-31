"""Protected-test authoring orders for P07 (SR-15, C13.14, AUTH-4) on A's composed plane: ProtectedTestJobs.order_missing
orders one TEST_AUTHORING VERIFICATION_JOB per tier-2 obligation of the current design record that has no usable protected
test, idempotently; reports critical tests awaiting their human TEST_REVIEW; never re-orders an ended job for the same key;
a new design record or requirement version is a new key. ProtectedTestStore.obligation_status is controller only."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, thaw
from asmh.verify.api import ProtectedTestJobs, protected_test_binds, review_request_port
from asmh.verify.jobs import CONTROLLER
from asmh.verify.test_jobs import UNREVIEWED
from tests.dev import test_integration_flow as IF
from tests.dev.test_verify_protected_store import (AGENTS, ALICE, CRIT_B, REQ2, admit, obligation, ptest, review,
                                                   store as protected_store)

EXAMPLE = Path(__file__).resolve().parents[2] / "asmh/schemas/examples/artifacts/design-compilation/valid-min.json"
BUDGET = {"tokens": 1000, "cost_usd": 0.1, "wall_seconds": 600}


def compilation(pid, rid, obligations, version=1):
    c = json.loads(EXAMPLE.read_text())
    c["project_id"] = pid
    c["requirement_versions"] = [{"id": rid, "version": version}]
    tmpl = copy.deepcopy(c["test_obligations"][0])
    # CP23 (CP22-05) setup: the K5 example's obligation (an EVENT trigger on an unnamed UI_VIEW) has no verification
    # route, and task/system verification now re-route every expected obligation (as P07 and submit always did), so
    # the template is the routable shape the composed tests meant: a CALL of an HTTP operation the design defines
    crits = sorted({x for _o, _t, cs in obligations for x in cs})
    c["interfaces"][0].update(kind="API_OPERATION", name="POST /expenses", realises=crits or c["interfaces"][0]["realises"],
                              signature={"method": "POST", "path": "/expenses"})
    tmpl.update(interfaces=[c["interfaces"][0]["id"]])
    tmpl["contract"].update(trigger={"kind": "CALL", "ref": "POST /expenses"},
                            assertions=[{"subject": "status", "operator": "EQUALS", "expected": 201}])
    c["test_obligations"] = [dict(copy.deepcopy(tmpl), id=oid, tier=tier, criteria=crit) for oid, tier, crit in obligations]
    return c


class Plane:
    def __init__(self, *further):
        """``further``: criteria of the approved requirement beside its first one."""
        self.p = IF.Platform(InMemoryStateStore())
        elic = IF.to_requirements(self.p)
        self.rid, apr = IF.approved_requirement(self.p, elic, None, *further)
        self.p.grant(apr, IF.OWNER)
        self.p.fire("requirement", self.rid, "Q02")
        self.stores = {}
        self.jobs = ProtectedTestJobs(self.p.eng, self.p.clock.iso, BUDGET, lambda pid: self.stores.get(pid))

    def design(self, obligations, **kw):
        return IF.manual_design(self.p, compilation(self.p.prj, self.rid, obligations), **kw)

    def authoring_tasks(self):
        return [t for t in self.p.tasks("VERIFICATION_JOB") if t.data.get("test_order")]


@pytest.fixture
def pl():
    return Plane()


def test_one_authoring_job_per_tier2_obligation_without_a_usable_test_idempotently(pl):
    c = f"{pl.rid}.AC1"
    pl.design([("TO-APPROVE", 2, [c]), ("TO-UNIT", 1, [c])])
    pl.stores[pl.p.prj] = protected_store()
    (act,) = pl.jobs.order_missing(pl.p.prj)
    assert act["action"] == "ORDERED" and act["obligation"] == "TO-APPROVE"          # tier 1 is not P07's concern
    (t,) = pl.authoring_tasks()
    d = thaw(t.data)
    assert t.entity_id == act["task"] and t.state == "PENDING"
    assert d["kind"] == "VERIFICATION_JOB" and d["role"] == "verifier" and d["assurance_type"] == "TEST_AUTHORING"
    assert d["created_by"] == CONTROLLER and d["authorization_basis"]["kind"] == "ASSURANCE_ORDER"
    assert d["requirement_refs"] == [{"id": pl.rid, "version": 1}] and "TO-APPROVE" in d["objective"]
    assert d["completion_check"].startswith("protected_test.submit") and d["test_order"]["criteria"] == [c]
    again = pl.jobs.order_missing(pl.p.prj)
    assert again == [{"obligation": "TO-APPROVE", "task": t.entity_id, "action": "JOB_OPEN", "reason": "authoring job is PENDING"}]
    assert len(pl.authoring_tasks()) == 1


def test_a_new_design_record_is_a_new_order_key(pl):
    c = f"{pl.rid}.AC1"
    rid = pl.design([("TO-APPROVE", 2, [c])])
    pl.stores[pl.p.prj] = protected_store()
    pl.jobs.order_missing(pl.p.prj)
    pl.design([("TO-APPROVE", 2, [c]), ("TO-REJECT", 2, [c])], rid=rid, version=1)        # the design changed
    acts = {a["obligation"]: a["action"] for a in pl.jobs.order_missing(pl.p.prj)}
    assert acts == {"TO-APPROVE": "ORDERED", "TO-REJECT": "ORDERED"} and len(pl.authoring_tasks()) == 3


def test_ended_job_without_a_usable_test_is_reported_not_reordered(pl):
    pl.design([("TO-APPROVE", 2, [f"{pl.rid}.AC1"])])
    pl.stores[pl.p.prj] = protected_store()
    (act,) = pl.jobs.order_missing(pl.p.prj)
    pl.p.fire("task", act["task"], "T18", IF.SVC)                                  # cancel.request: no live lease
    assert pl.p.state("task", act["task"]) == "CANCELLED"
    (again,) = pl.jobs.order_missing(pl.p.prj)
    assert again["action"] == "JOB_ENDED_TEST_MISSING" and len(pl.authoring_tasks()) == 1


def test_usable_tests_need_no_job_and_critical_ones_wait_for_a_human_review():
    s = protected_store()
    admit(s)                                                                 # TO-SUBMIT, non-critical: usable
    h = admit(s, ptest(criterion=CRIT_B, req=REQ2, body=b"b\n", oid="TO-CRIT"), body=b"b\n",
              ob=obligation(criteria=(CRIT_B,), oid="TO-CRIT"), critical=True)
    st = s.obligation_status(CONTROLLER, purpose="P07", obligation_ids=["TO-SUBMIT", "TO-CRIT", "TO-NONE"])
    assert st == {"TO-CRIT": "AWAITING_TEST_REVIEW", "TO-NONE": "MISSING", "TO-SUBMIT": "READY"}
    s.record_review(CONTROLLER, h, review(h, body=b"b\n", req=REQ2))
    assert s.obligation_status(CONTROLLER, purpose="P07", obligation_ids=["TO-CRIT"]) == {"TO-CRIT": "READY"}
    for who in (ALICE, *AGENTS):
        with pytest.raises(PolicyDenied):
            s.obligation_status(who, purpose="P07", obligation_ids=["TO-CRIT"])


def test_awaiting_review_is_reported_and_nothing_is_ordered(pl):
    pl.design([("TO-APPROVE", 2, [f"{pl.rid}.AC1"])])

    class Waiting:
        def obligation_status(self, principal, *, purpose, obligation_ids):
            assert principal == CONTROLLER and purpose
            return {o: "AWAITING_TEST_REVIEW" for o in obligation_ids}

        def design_replaced(self, principal, obligations, configuration):
            return []
    pl.stores[pl.p.prj] = Waiting()
    (act,) = pl.jobs.order_missing(pl.p.prj)
    assert act["action"] == "AWAITING_TEST_REVIEW" and "TEST_REVIEW" in act["reason"] and pl.authoring_tasks() == []


def test_fail_closed_without_store_design_or_known_requirements(pl):
    assert pl.jobs.order_missing(pl.p.prj)[0]["action"] == "NO_COMPILATION"           # no design record yet
    pl.design([("TO-APPROVE", 2, [f"{pl.rid}.AC1"])])
    assert pl.jobs.order_missing(pl.p.prj) == [{"action": "NO_STORE", "reason":
                                                "no protected test store composed for the project (fail closed)"}]
    pl.stores[pl.p.prj] = protected_store()
    pl.design([("TO-GHOST", 2, ["req_01J00000000000000000000077.AC1"])])
    acts = pl.jobs.order_missing(pl.p.prj)
    assert [a["action"] for a in acts] == ["WAITING"] and pl.authoring_tasks() == []


def test_only_the_controller_orders_and_agents_cannot_propose_such_jobs():
    from asmh.verify.jobs import order_verification_job, refuse_job_proposal
    with pytest.raises(PolicyDenied):
        order_verification_job(ordered_by={"id": "builder", "kind": "agent_role"}, task_id="tsk_01J00000000000000000000001",
                               project_id="prj_01J00000000000000000000001", assurance_type="TEST_AUTHORING",
                               subject_ref={"artifact_id": "art_01J00000000000000000000001", "digest": "sha256:" + "0" * 64},
                               request_ref={"artifact_id": "art_01J00000000000000000000001", "digest": "sha256:" + "0" * 64},
                               objective="x", completion_check="x", requirement_refs=[], risk_class="LOW", budget=BUDGET,
                               created_at="2026-12-13T00:00:00Z")
    assert refuse_job_proposal({"id": "builder", "kind": "agent_role"}, [{"id": "t", "kind": "VERIFICATION_JOB"}])


def test_core2_07_no_test_is_ordered_reviewed_or_reworked_for_a_design_its_reviewer_has_not_accepted(pl):
    ob = [("TO-SUBMIT", 2, [f"{pl.rid}.AC1"])]
    s = protected_store()
    pl.p.cp.subject_binds["protected_test"] = protected_test_binds(lambda pid: pl.stores.get(pid))
    rid = pl.design(ob, review=False)
    pl.stores[pl.p.prj] = s
    j = _jobs(pl)
    acts = lambda: [(a["action"], a.get("reason")) for a in j.order_missing(pl.p.prj)]     # noqa: E731
    assert acts() == [("WAITING", UNREVIEWED)] and pl.authoring_tasks() == []
    record = lambda: pl.p.proj("record:design_compilation", rid)                            # noqa: E731
    IF.review_design(pl.p, record())                                         # the reviewer accepts it: now it is ordered
    assert [a["action"] for a in j.order_missing(pl.p.prj)] == ["ORDERED"] and len(pl.authoring_tasks()) == 1
    # a replaced design waits for its own review: the old job ends, no new one, and a denied test gets no rework yet
    h = admit(s, critical=True)
    (a,) = j.bind_reviews(pl.p.prj)
    assert a["action"] == "REQUESTED_NEW"
    pl.design([*ob, ("TO-UNIT", 1, [f"{pl.rid}.AC1"])], rid=rid, version=record().version, review=False)
    pl.stores[pl.p.prj] = s
    pl.p.approvals.deny(a["approval"], IF.REVIEWER)
    assert [(b["handle"], b["action"], b["reason"]) for b in j.bind_reviews(pl.p.prj)] == [(h, "DENIED", UNREVIEWED)]
    assert acts()[-1] == ("WAITING", UNREVIEWED)
    assert [t for t in pl.authoring_tasks() if t.state not in ("CANCELLED", "INVALIDATED")] == []
    IF.review_design(pl.p, record())                                         # accepted: exactly one rework, for it
    (b,) = j.bind_reviews(pl.p.prj)
    assert b["action"] == "REWORK_ORDERED" and b["attempt"] == 1


# ------------------------------------------------------------------ TEST_REVIEW: request port and binding step
def _critical(pl):
    s = protected_store()
    h = admit(s, critical=True)
    pl.design([])                                                            # reviewed; it names no obligation
    pl.stores[pl.p.prj] = s
    pl.p.cp.subject_binds["protected_test"] = protected_test_binds(lambda pid: pl.stores.get(pid))   # A composes this
    return s, h


def _jobs(pl):
    return ProtectedTestJobs(pl.p.eng, pl.p.clock.iso, BUDGET, lambda pid: pl.stores.get(pid), approvals=pl.p.approvals)


def test_review_port_requests_a_reviewer_test_review_bound_to_body_and_requirement(pl):
    from asmh.core.api import bytes_digest
    from tests.dev.test_verify_protected_store import BODY, REQ
    s, h = _critical(pl)
    test = {"requirement": {"id": REQ, "version": 1}, "body": {"content_digest": bytes_digest(BODY)}}
    rid = review_request_port(pl.p.approvals, lambda pid: pl.stores.get(pid))(pl.p.prj, h, test, {})
    rec = pl.p.approvals.record(rid)
    assert rec["kind"] == "TEST_REVIEW" and rec["state"] == "REQUESTED" and rec["required_role"] == "reviewer"
    assert rec["binds"]["artifact_digests"] == [bytes_digest(BODY)]
    assert rec["binds"]["requirement_versions"] == [{"id": REQ, "version": 1}]
    assert thaw(pl.p.proj("approval", rid).data["subject"]) == {"type": "protected_test", "id": h}
    assert _jobs(pl).bind_reviews(pl.p.prj) == [{"handle": h, "approval": rid, "action": "REQUESTED"}]
    pl.p.grant(rid, IF.REVIEWER)                                            # a human reviewer decides
    assert _jobs(pl).bind_reviews(pl.p.prj) == [{"handle": h, "approval": rid, "action": "BOUND"}]
    assert s.usable_for_pass(h) and _jobs(pl).bind_reviews(pl.p.prj) == []        # idempotent: nothing left
    assert s.obligation_status(CONTROLLER, purpose="P07", obligation_ids=["TO-SUBMIT"]) == {"TO-SUBMIT": "READY"}


def test_a_requirement_change_needs_a_new_review_and_a_denial_is_not_asked_again(pl):
    from tests.dev.test_verify_protected_store import REQ
    s, h = _critical(pl)
    j = _jobs(pl)
    (a,) = j.bind_reviews(pl.p.prj)                                        # first request lost: the worker asks
    assert a["action"] == "REQUESTED_NEW"
    pl.p.grant(a["approval"], IF.REVIEWER)
    assert j.bind_reviews(pl.p.prj)[0]["action"] == "BOUND"
    s.requirement_changed(CONTROLLER, REQ, 2)                               # the test is STALE until re-reviewed
    (b,) = j.bind_reviews(pl.p.prj)
    assert b["action"] == "REQUESTED_NEW" and b["approval"] != a["approval"]
    assert pl.p.approvals.record(b["approval"])["binds"]["requirement_versions"] == [{"id": REQ, "version": 2}]
    pl.p.approvals.deny(b["approval"], IF.REVIEWER)
    assert [x["action"] for x in j.bind_reviews(pl.p.prj)] == ["DENIED"]
    assert [x["action"] for x in j.bind_reviews(pl.p.prj)] == ["DENIED"] and not s.usable_for_pass(h)


def test_a_review_granted_by_a_non_human_is_refused_by_the_store(pl):
    s, h = _critical(pl)
    j = _jobs(pl)
    (a,) = j.bind_reviews(pl.p.prj)
    with pytest.raises(Exception):
        pl.p.grant(a["approval"], {"id": "builder-1", "kind": "agent_role"})   # B refuses an agent approver
    assert j.bind_reviews(pl.p.prj)[0]["action"] == "REQUESTED" and not s.usable_for_pass(h)
