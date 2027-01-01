"""E2E-04: no signed record for a criterion that no protected test exercised, and a correct product with several criteria
per obligation still finishes: the controller orders ONE further test for exactly the criterion no test exercises, the
suite and the build task's verification wait for it, and each criterion is then signed with its own test's result."""
from __future__ import annotations

import pytest

from asmh.core.api import bytes_digest, new_id, thaw
from asmh.core.interfaces.errors import Unavailable
from asmh.verify.jobs import CONTROLLER
from asmh.verify.test_jobs import MAX_REWORK
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_isolation as TVI
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_ir2_ver02 import file_test
from tests.dev.test_run32_criterion_evidence import records_for
from tests.dev.test_test_review_rework import World
from tests.dev.test_verify_build_jobs import b  # noqa: F401
from tests.dev.test_verify_protected_store import BODY, admit, obligation, ptest
from tests.dev.test_verify_test_jobs import Plane, compilation
from tests.dev.test_verify_service import needs_grader

OB = "TO-APPROVE"


class Two(World):
    """One tier-2 obligation that covers AC1 and AC2 (and, with ``more``, further obligations)."""

    def __init__(self, more=(), compiled=False):
        super().__init__(Plane({"given": "a manager with a pending expense of 80 EUR", "when": "the manager rejects it",
                                "then": "the expense status is REJECTED and an audit entry is recorded"}))   # both criteria are approved
        self.ac1, self.ac2 = f"{self.pl.rid}.AC1", f"{self.pl.rid}.AC2"
        obs = [(OB, 2, [self.ac1, self.ac2]), *((o, *(tier or [2]), [c.replace("RID", self.pl.rid) for c in cs]) for o, *tier, cs in more)]
        # the design alone (manual_design would also file the fixture's tests)
        IF.review_design(self.p, self.p.eng.put_record(
            "design_compilation", new_id("art"), {"project_id": self.p.prj, "content": compilation(
                self.p.prj, self.pl.rid, obs), **({"compiled": {"submission_digest": "sha256:" + "0" * 64}} if compiled else {})}, project_id=self.p.prj, actor=IF.DESIGNER, idempotency_key=new_id("evt"),
            expected_version=0))

    def file(self, crit, *, oid=OB, critical=False, criteria=None):
        self.n += 1
        body = BODY + f"# version {self.n}\n".encode()
        t = ptest(criterion=crit, req=self.pl.rid, oid=oid, body=body)
        t["body"]["content_digest"] = bytes_digest(body)
        crits = criteria or [self.ac1, self.ac2]
        return admit(self.s, t, ob=obligation(criteria=crits, oid=oid), approved=crits, critical=critical, body=body)

    def open_orders(self):
        return [thaw(t.data)["test_order"] for t in self.pl.authoring_tasks() if t.state not in ("CANCELLED", "SUCCEEDED")]

    def ready(self):
        return self.p.cp._protected_readiness(self.p.prj, [OB])


@pytest.fixture
def w():
    x = Two()
    x.p.cp.protected_store_of = lambda pid: x.pl.stores.get(pid)
    return x


def test_one_job_first_then_one_more_for_exactly_the_criterion_no_test_exercises(w):
    (a,) = w.jobs().order_missing(w.p.prj)
    assert a["action"] == "ORDERED"
    (o,) = w.open_orders()
    assert o["criteria"] == [w.ac1, w.ac2]                              # the first job: one test per obligation
    w.file(w.ac1)
    w.end(a["task"])
    assert w.ready() == {OB: False}                                     # before the fix: ready, AC2 signed untested
    (a2,) = w.jobs().order_missing(w.p.prj)
    assert a2["action"] == "ORDERED" and a2["task"] != a["task"]
    (o2,) = w.open_orders()
    assert o2["obligation_id"] == OB and o2["criteria"] == [w.ac2]
    assert w.ac2 in w.p.proj("task", a2["task"]).data["objective"]
    assert [x["action"] for x in w.jobs().order_missing(w.p.prj)] == ["JOB_OPEN"] and len(w.open_orders()) == 1
    w.file(w.ac2)
    w.end(a2["task"])
    assert w.ready() == {OB: True} and w.jobs().order_missing(w.p.prj) == [] and w.open_orders() == []


def test_another_obligation_s_test_of_a_shared_criterion_does_not_replace_its_own():
    """DEC28B-01: AC2 is exercised by TO-LIST's own test, which shows nothing about TO-APPROVE: one further test is ordered for it."""
    w = Two(more=[("TO-LIST", ["RID.AC2"])])
    w.file(w.ac1)
    acts = w.jobs().order_missing(w.p.prj)
    assert sorted((o["obligation_id"], *o["criteria"]) for o in w.open_orders()) == [(OB, w.ac2), ("TO-LIST", w.ac2)]
    w.file(w.ac2, oid="TO-LIST", criteria=[w.ac2])
    w.p.cp.protected_store_of = lambda pid: w.pl.stores.get(pid)
    both = [OB, "TO-LIST"]
    assert w.p.cp._protected_readiness(w.p.prj, both) == {OB: False, "TO-LIST": True}
    w.file(w.ac2)
    for a in acts:
        w.end(a["task"])
    assert w.p.cp._protected_readiness(w.p.prj, both) == {OB: True, "TO-LIST": True}
    assert w.jobs().order_missing(w.p.prj) == []


UNIT = "TO-U-APPROVE"


@pytest.mark.parametrize("compiled", [True, False])
def test_the_interface_s_own_obligation_gets_a_test_of_the_criterion_that_a_change_gave_it(compiled):
    """FR-VR-23, P15: a design of the phase 2 compiler names one criterion in the tier 1 obligation of an interface. A change of a finished product
    can put a new one in its place. The test there exercises the old one; before the correction nobody was asked for another, and verification
    waited for it until the change was given up. The planner's own phase 1 design has no such order."""
    w = Two(more=[(UNIT, 1, ["RID.AC2"])], compiled=compiled)
    w.p.cp.protected_store_of = lambda pid: w.pl.stores.get(pid)
    w.file(w.ac1)
    w.file(w.ac2)
    w.file(w.ac1, oid=UNIT, criteria=[w.ac1])                           # written for the design before the change
    acts = w.jobs().order_missing(w.p.prj)
    assert [(o["obligation_id"], o["criteria"]) for o in w.open_orders()] == ([(UNIT, [w.ac2])] if compiled else [])
    assert w.p.cp._protected_readiness(w.p.prj, [OB, UNIT]) == {OB: True, UNIT: not compiled}
    if compiled:
        w.file(w.ac2, oid=UNIT, criteria=[w.ac2])
        w.end(acts[0]["task"])
        assert w.p.cp._protected_readiness(w.p.prj, [OB, UNIT]) == {OB: True, UNIT: True}
        assert w.jobs().order_missing(w.p.prj) == [] and w.open_orders() == []


def test_a_further_test_awaiting_its_review_is_not_ready_and_a_denied_one_is_reworked_for_its_criterion(w):
    w.file(w.ac1)
    h = w.file(w.ac2, critical=True)
    assert w.ready() == {OB: False}
    assert [a["action"] for a in w.jobs().order_missing(w.p.prj)] == ["AWAITING_TEST_REVIEW"] and w.open_orders() == []
    for attempt in range(1, MAX_REWORK + 1):
        w.deny(h)
        (r,) = [a for a in w.jobs().bind_reviews(w.p.prj) if a["action"] == "REWORK_ORDERED"]
        (o,) = w.open_orders()
        assert r["attempt"] == attempt and o["criteria"] == [w.ac2]
        w.end(r["task"])
        h = w.file(w.ac2, critical=True)
    rid = w.review_of(h)
    w.p.approvals.grant(rid, IF.REVIEWER, w.p.approvals.record(rid)["binds_digest"])
    w.jobs().bind_reviews(w.p.prj)
    assert w.ready() == {OB: True}
    for _ in range(2):
        assert {a["action"] for a in w.jobs().bind_reviews(w.p.prj)} == {"DENIED"} and w.open_orders() == []


# ------------------------------------------------------------------ evidence
WRONG = TVI.BB_TEST + b"\n\ndef test_other():\n    assert _add(1, 1) == 3\n"


def two_criteria(b):  # noqa: F811
    ac2 = f"{b.rid}.AC2"
    b.design([("TO-ADD", 2, [b.crit, ac2])])                            # the fixture's one test is filed under AC1
    b.result = {"commit": b.sha, "claims": []}
    return ac2


@needs_grader
def test_verification_waits_for_the_untested_criterion_and_then_a_correct_product_passes(b):  # noqa: F811
    ac2 = two_criteria(b)
    (req,) = b.vc.pending(b.p.prj)
    with pytest.raises(Unavailable, match="protected tests not ready"):
        b.jobs()(req)
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "WAITING" and records_for(b, b.crit) == records_for(b, ac2) == []
    file_test(b, ac2, "TO-ADD", [b.crit, ac2], TVI.BB_TEST + b"# AC2\n")
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12" and b.p.state("task", b.task) == "SUCCEEDED", act
    for c in (b.crit, ac2):
        (rec,) = records_for(b, c)
        assert rec["result"]["outcome"] == "PASS" and rec["obligation_id"] == "TO-ADD"


@needs_grader
def test_each_criterion_is_signed_with_its_own_result_and_the_obligation_with_the_worst(b):  # noqa: F811
    ac2 = two_criteria(b)
    file_test(b, ac2, "TO-ADD", [b.crit, ac2], WRONG)
    b.vc.work(b.p.prj, build_job=b.jobs())
    assert b.p.state("task", b.task) != "SUCCEEDED"
    (r1,), (r2,) = records_for(b, b.crit), records_for(b, ac2)
    assert (r1["result"]["outcome"], r2["result"]["outcome"]) == ("PASS", "FAIL")


@needs_grader
def test_a_run_that_missed_a_criterion_never_signs_a_pass_for_it(b):  # noqa: F811
    """The publisher and level 2 on their own (a test disputed or gone stale between the job and the run)."""
    ac2 = two_criteria(b)
    h = file_test(b, ac2, "TO-ADD", [b.crit, ac2], TVI.BB_TEST + b"# AC2\n")
    (req,) = b.vc.pending(b.p.prj)
    job = b.jobs()(req)
    b.store.dispute(CONTROLLER, "TO-ADD", reason={"type": "x"}, criteria=[ac2])
    b.vc.verify_task(b.task, **job)
    assert h and [r["result"]["outcome"] for r in records_for(b, b.crit)] == ["PASS"]
    assert [r["result"]["outcome"] for r in records_for(b, ac2)] == ["UNVERIFIABLE"]
    assert b.vc.complete(b.task)["action"] != "T12"
