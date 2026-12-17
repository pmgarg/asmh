"""CR-0016 revision 2 (APPROVED 2026-12-15) on the protected-test path, review CP18-01: a DENIED TEST_REVIEW of a
protected test as it is now gets ONE rework TEST_AUTHORING job carrying the denial, at most MAX_REWORK per order key,
counted from committed records, then the owner's ESCALATION (no task). Nothing is granted and no reviewer changes.

Runs on A's composed plane (tests/dev/test_integration_flow.Platform) with B's ApprovalService and D's protected store."""
from __future__ import annotations

import threading

from asmh.core.api import bytes_digest, thaw
from asmh.verify.api import ProtectedTestJobs, protected_test_binds
from asmh.verify.jobs import CONTROLLER
from asmh.verify.test_jobs import MAX_REWORK, REWORK_RECORD
from tests.dev import test_integration_flow as IF
from tests.dev.test_verify_protected_store import BODY, admit, obligation, ptest, store as protected_store
from tests.dev.test_verify_test_jobs import BUDGET, Plane

OB = "TO-APPROVE"


class World:
    def __init__(self, plane: Plane | None = None):
        self.pl = plane or Plane()
        self.crit = f"{self.pl.rid}.AC1"
        self.pl.design([(OB, 2, [self.crit])])
        self.s = protected_store()
        self.pl.stores[self.pl.p.prj] = self.s
        self.pl.p.cp.subject_binds["protected_test"] = protected_test_binds(lambda pid: self.pl.stores.get(pid))
        self.n = 0

    @property
    def p(self):
        return self.pl.p

    def jobs(self):
        return ProtectedTestJobs(self.p.eng, self.p.clock.iso, BUDGET, lambda pid: self.pl.stores.get(pid),
                                 approvals=self.p.approvals)

    def submit(self) -> str:
        """The authoring job's agent submits a (new) critical test for the obligation (committer -> store.admit)."""
        self.n += 1
        body = BODY + f"# version {self.n}\n".encode()
        t = ptest(criterion=self.crit, req=self.pl.rid, oid=OB, body=body)
        t["body"]["content_digest"] = bytes_digest(body)
        return admit(self.s, t, ob=obligation(criteria=[self.crit], oid=OB), approved=[self.crit], critical=True,
                     body=body)

    def review_of(self, handle: str) -> str:
        """Run the binding step until the test has a REQUESTED review; return it."""
        acts = {a["handle"]: a for a in self.jobs().bind_reviews(self.p.prj) if a.get("handle") == handle}
        return acts[handle]["approval"]

    def deny(self, handle: str) -> str:
        rid = self.review_of(handle)
        self.p.approvals.deny(rid, IF.REVIEWER)
        return rid

    def end(self, task_id: str) -> None:
        self.p.fire("task", task_id, "T18", IF.SVC)                     # the rework job ended (cancel; no live lease)

    def reworks(self) -> list[dict]:
        return [thaw(r.data) for r in _projections(self.p, f"record:{REWORK_RECORD}")]

    def rework_tasks(self):
        return [t for t in self.pl.authoring_tasks() if (t.data.get("test_order") or {}).get("rework")]


def _projections(p, etype):
    with p.eng.store.read() as u:
        return list(u.projections.list(etype))


def _step(w: World):
    return w.jobs().bind_reviews(w.p.prj)


def test_a_denied_test_review_orders_one_rework_job_carrying_the_denial():
    w = World()
    h = w.submit()
    rid = w.deny(h)
    (a,) = _step(w)
    assert a["action"] == "REWORK_ORDERED" and a["attempt"] == 1 and a["approval"] == rid
    (t,) = w.rework_tasks()
    assert t.entity_id == a["task"] and t.data["kind"] == "VERIFICATION_JOB"
    assert t.data["assurance_type"] == "TEST_AUTHORING" and t.data["role"] == "verifier"
    (reason,) = thaw(t.data["reason"])
    assert reason == {"type": "REVIEW_DENIED", "id": rid, "record": h, "digest": w.s.review_binds_now(
        CONTROLLER, h, purpose="t")["artifact_digests"][0], "requirement": {"id": w.pl.rid, "version": 1},
        "findings": {}}                                                  # a human denial records no reasons
    (rec,) = w.reworks()
    assert rec["status"] == "REWORK_TASK" and rec["task"] == t.entity_id and rec["approval"] == rid
    # nothing granted or re-asked: the denial stands, the reviewer is unchanged, the test stays unusable
    assert w.p.approvals.record(rid)["state"] == "DENIED" and not w.s.usable_for_pass(h)
    assert len([x for x in _projections(w.p, "approval") if x.data.get("kind") == "TEST_REVIEW"]) == 1
    # the step is idempotent: the open rework job is reported, no second job
    for _ in range(3):
        (again,) = _step(w)
        assert again["action"] == "REWORK_ORDERED" and again["task"] == t.entity_id
    assert len(w.rework_tasks()) == 1 and len(w.reworks()) == 1


def test_the_operators_recorded_checks_travel_with_the_rework_job():
    w = World()
    h = w.submit()
    rid = w.deny(h)
    w.p.eng.put_record("operator_decision", rid, {"outcome": "DENY", "decided_by": "asmh-eval-operator",
                                                  "checks": {"criterion_coverage": ["AC1 not asserted"], "ok": []}},
                       project_id=w.p.prj, actor={"id": "asmh-eval-operator", "kind": "service"},
                       idempotency_key="od")
    (a,) = _step(w)
    (t,) = w.rework_tasks()
    assert thaw(t.data["reason"])[0]["findings"] == {"criterion_coverage": ["AC1 not asserted"]}
    assert w.reworks()[0]["findings"] == {"criterion_coverage": ["AC1 not asserted"]}


def test_the_bound_is_two_rework_jobs_then_the_owner_is_escalated_with_no_task():
    w = World()
    h = w.submit()
    w.deny(h)
    for attempt in range(1, MAX_REWORK + 1):
        acts = [a for a in _step(w) if a["action"] == "REWORK_ORDERED"]
        assert len(acts) == 1 and acts[0]["attempt"] == attempt and acts[0]["handle"] == h   # answers the latest denial
        w.end(acts[-1]["task"])
        h = w.submit()                                                  # the rework job's new test
        w.deny(h)                                                       # denied again
    acts = _step(w)
    esc = [a for a in acts if a["action"] == "REWORK_ESCALATED"]
    assert len(esc) == 1 and esc[0]["escalation"]
    e = w.p.approvals.record(esc[0]["escalation"])
    assert e["kind"] == "ESCALATION" and e["required_role"] == "owner" and e["state"] == "REQUESTED"
    assert len(w.rework_tasks()) == MAX_REWORK                          # no third job
    assert [r["status"] for r in sorted(w.reworks(), key=lambda r: r["attempt"])] == \
        ["REWORK_TASK"] * MAX_REWORK + ["ESCALATED"]
    for _ in range(2):                                                  # further steps add nothing
        _step(w)
    assert len(w.rework_tasks()) == MAX_REWORK and len(w.reworks()) == MAX_REWORK + 1
    assert len([x for x in _projections(w.p, "approval") if x.data.get("kind") == "ESCALATION"]) == 1


def test_a_restart_does_not_reset_the_bound(tmp_path):
    from asmh.core.api import SqliteStateStore
    db = tmp_path / "plane.db"

    class SqlPlane(Plane):
        def __init__(self):
            self.p = IF.Platform(SqliteStateStore(db))
            elic = IF.to_requirements(self.p)
            self.rid, apr = IF.approved_requirement(self.p, elic)
            self.p.grant(apr, IF.OWNER)
            self.p.fire("requirement", self.rid, "Q02")
            self.stores = {}
            self.jobs = ProtectedTestJobs(self.p.eng, self.p.clock.iso, BUDGET, lambda pid: self.stores.get(pid))

    w = World(SqlPlane())
    h = w.submit()
    w.deny(h)
    (a,) = _step(w)
    w.end(a["task"])
    h2 = w.submit()
    w.deny(h2)
    # restart: a new control plane over the same database (the store object stands in for the persisted one)
    p2 = IF.Platform(SqliteStateStore(db), clock=w.p.clock)
    p2.prj = w.p.prj
    w.pl.p = p2
    w2 = w.jobs()
    acts = [x for x in w2.bind_reviews(w.p.prj) if x["action"] == "REWORK_ORDERED"]
    assert [x["attempt"] for x in acts] == [2]                          # slot 2, never slot 1 again
    w.end(acts[0]["task"])
    w.deny(w.submit())
    assert [x["action"] for x in w2.bind_reviews(w.p.prj) if x["action"].startswith("REWORK")][-1] == \
        "REWORK_ESCALATED"
    assert len(w.rework_tasks()) == MAX_REWORK


def test_two_concurrent_steps_create_one_rework_job():
    w = World()
    w.deny(w.submit())
    a, b = w.jobs(), w.jobs()
    gate = threading.Barrier(2)
    out, errors = [], []

    def run(j):
        try:
            gate.wait(5)
            out.append(j.bind_reviews(w.p.prj))
        except Exception as e:                                         # noqa: BLE001 (reported below)
            errors.append(e)

    ts = [threading.Thread(target=run, args=(j,), daemon=True) for j in (a, b)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(30)
    assert not errors, errors
    assert len(w.rework_tasks()) == 1 and len(w.reworks()) == 1
    # the duplicate step's own retry of the same slot adds nothing either
    for j in (a, b):
        j.bind_reviews(w.p.prj)
    assert len(w.rework_tasks()) == 1 and len(w.reworks()) == 1


def test_a_granted_review_gets_no_rework():
    w = World()
    h = w.submit()
    rid = w.review_of(h)
    w.p.grant(rid, IF.REVIEWER)
    assert [a["action"] for a in _step(w)] == ["BOUND"]
    assert w.rework_tasks() == [] and w.reworks() == []
    assert w.s.obligation_status(CONTROLLER, purpose="P07", obligation_ids=[OB]) == {OB: "READY"}


def test_a_newer_test_under_review_waits_and_a_denial_of_an_old_binding_orders_nothing():
    w = World()
    h = w.submit()
    w.deny(h)
    (a,) = _step(w)
    w.end(a["task"])
    h2 = w.submit()                                                     # the rework's new test, review requested
    acts = {x["handle"]: x for x in _step(w)}
    assert acts[h2]["action"] in ("REQUESTED_NEW", "REQUESTED")
    assert acts[h]["action"] == "DENIED" and "newer test" in acts[h]["reason"]
    assert len(w.rework_tasks()) == 1                                   # the old denial orders nothing more
