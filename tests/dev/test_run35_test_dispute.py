"""Real-model run 35: a protected test that the same tests failed on distinct candidates of one build task is disputed
ONCE per obligation per project, never passed. The store marks the tests unusable (the obligation reads MISSING and
stays mandatory), the failure route sets the run's obligation set aside instead of sending the builder another defect
report, and the authoring orders answer the dispute with ONE rework job through the same bounded slots as a review
denial (MAX_REWORK per order key, then the owner's ESCALATION).

Negative cases: failing twice on ONE candidate never disputes; a second dispute of the same obligation takes the normal
route (defect report, T13); build errors, crashes, timeouts and unready services never dispute; only the controller may
dispute or read disputes; a dispute survives a restart of the persistent store."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, bytes_digest, thaw
from asmh.verify.failure_route import DISPUTE_RECORD, TEST_FAILURES, dispute_id
from asmh.verify.jobs import CONTROLLER
from asmh.verify.protected_persist import persistent_protected_store
from asmh.verify.test_jobs import MAX_REWORK, REWORK_RECORD
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_test_review_rework import World, _projections
from tests.dev.test_verify_build_jobs import Build
from tests.dev.test_verify_protected_store import BODY, CRIT, REQ, admit, obligation, ptest, store
from tests.dev.test_verify_service import needs_grader

REASON = {"type": "FAILED_ON_DISTINCT_CANDIDATES", "candidates": ["c1", "c2"]}


# ------------------------------------------------------------------ the store
def test_a_disputed_test_is_unusable_and_its_obligation_reads_missing():
    s = store()
    h = admit(s)
    assert s.usable_for_pass(h)
    assert s.obligation_status(CONTROLLER, purpose="t", obligation_ids=["TO-SUBMIT"]) == {"TO-SUBMIT": "READY"}
    assert s.usable_tests(CONTROLLER, "TO-SUBMIT", purpose="t") == [
        {"handle": h, "criterion": f"{REQ}.AC1", "body_digest": bytes_digest(BODY)}]
    assert s.dispute(CONTROLLER, "TO-SUBMIT", reason=REASON) == [h]
    assert not s.usable_for_pass(h) and s.status(h) == "DISPUTED"
    assert s.obligation_status(CONTROLLER, purpose="t", obligation_ids=["TO-SUBMIT"]) == {"TO-SUBMIT": "MISSING"}
    assert s.obligation_readiness(CONTROLLER, purpose="t", obligation_ids=["TO-SUBMIT"]) == {"TO-SUBMIT": False}
    assert s.criterion_subset(CONTROLLER, CRIT, purpose="t") == {}        # level 2 and 3 never run it
    assert s.usable_tests(CONTROLLER, "TO-SUBMIT", purpose="t") == []
    (d,) = s.disputes(CONTROLLER, purpose="t")
    assert d["handle"] == h and d["dispute"]["type"] == REASON["type"] and "body" not in d
    assert s.dispute(CONTROLLER, "TO-SUBMIT", reason=REASON) == []      # nothing usable left to dispute


def test_a_newly_admitted_test_of_a_disputed_obligation_is_usable_again():
    s = store()
    admit(s)
    s.dispute(CONTROLLER, "TO-SUBMIT", reason=REASON)
    body = BODY + b"# reworked\n"
    t = ptest(body=body)
    t["body"]["content_digest"] = bytes_digest(body)
    h2 = admit(s, t, body=body)
    assert s.usable_for_pass(h2)
    assert s.obligation_status(CONTROLLER, purpose="t", obligation_ids=["TO-SUBMIT"]) == {"TO-SUBMIT": "READY"}


@pytest.mark.parametrize("who", [{"id": "builder", "kind": "agent_role"}, {"id": "test_author", "kind": "agent_role"},
                                 {"id": "asmh-scheduler", "kind": "service"}, {"id": "usr_alice", "kind": "human"}])
def test_only_the_controller_may_dispute_or_read_disputes(who):
    s = store()
    h = admit(s)
    with pytest.raises(PolicyDenied):
        s.dispute(who, "TO-SUBMIT", reason=REASON)
    with pytest.raises(PolicyDenied):
        s.disputes(who, purpose="t")
    with pytest.raises(PolicyDenied):
        s.usable_tests(who, "TO-SUBMIT", purpose="t")
    assert s.usable_for_pass(h)


def test_a_dispute_survives_a_restart_of_the_persistent_store(tmp_path):
    root = tmp_path / "protected"
    mk = lambda: persistent_protected_store(root, "prj_01J00000000000000000000001", lambda: "2026-12-16T12:00:00Z",  # noqa: E731
                                            seal_key=b"k" * 32)
    s = mk()
    t = ptest()
    t["project_id"] = s.project_id
    h = s.admit(CONTROLLER, t, BODY, obligation=obligation(), approved_criteria=[CRIT], critical=False)
    s.dispute(CONTROLLER, "TO-SUBMIT", reason=REASON)
    s.close() if hasattr(s, "close") else None
    s2 = mk()
    assert s2.status(h) == "DISPUTED" and not s2.usable_for_pass(h)
    assert s2.obligation_status(CONTROLLER, purpose="t", obligation_ids=["TO-SUBMIT"]) == {"TO-SUBMIT": "MISSING"}


# ------------------------------------------------------------------ the authoring orders answer a dispute
OB = "TO-APPROVE"


def _usable(w: World) -> str:
    body = BODY + b"# first\n"
    t = ptest(criterion=w.crit, req=w.pl.rid, oid=OB, body=body)
    t["body"]["content_digest"] = bytes_digest(body)
    return admit(w.s, t, ob=obligation(criteria=[w.crit], oid=OB), approved=[w.crit], critical=False, body=body)


def _dispute(w: World, h: str) -> str:
    """What the failure route commits (store first, then the one record of the obligation)."""
    (t,) = w.s.usable_tests(CONTROLLER, OB, purpose="t")
    w.s.dispute(CONTROLLER, OB, reason=REASON)
    rid = dispute_id(w.p.prj, OB)
    w.p.eng.put_record(DISPUTE_RECORD, rid, {"id": rid, "obligation_id": OB, "task": "tsk_x", "candidates": ["c1", "c2"],
                                             "runs": ["run_1", "run_2"], "tests": [t["body_digest"]],
                                             "handles": [h], "criteria": [w.crit], "status": "DISPUTED"},
                       project_id=w.p.prj, actor=dict(CONTROLLER), idempotency_key=f"d:{rid}", expected_version=0)
    return rid


def _order(w: World):
    return [a for a in w.jobs().order_missing(w.p.prj) if a.get("obligation") == OB]


def test_a_dispute_orders_one_rework_job_and_the_obligation_stays_mandatory():
    w = World()
    h = _usable(w)
    assert _order(w) == []                                              # READY: nothing ordered
    rid = _dispute(w, h)
    (a,) = _order(w)
    assert a["action"] == "REWORK_ORDERED" and a["dispute"] == rid and a["attempt"] == 1, a
    (t,) = w.rework_tasks()
    assert t.data["assurance_type"] == "TEST_AUTHORING" and t.data["role"] == "verifier"
    (reason,) = thaw(t.data["reason"])
    assert reason["type"] == "TEST_DISPUTED" and reason["id"] == rid and reason["record"] == h
    assert "ASMH_TARGET" in t.data["objective"] and "stays mandatory" in t.data["objective"]
    assert thaw(t.data["test_order"])["rework"]["dispute"] == rid
    # idempotent: the open job is reported, never a second one
    for _ in range(3):
        (again,) = _order(w)
        assert again["action"] == "JOB_OPEN" and again["task"] == t.entity_id
    assert len(w.rework_tasks()) == 1
    # the job ended without a usable test: reported, the dispute is answered, nothing reordered (bounded)
    w.end(t.entity_id)
    (ended,) = _order(w)
    assert ended["action"] == "JOB_ENDED_TEST_MISSING" and len(w.rework_tasks()) == 1


def test_a_dispute_shares_the_rework_bound_with_review_denials():
    from asmh.arch.api import design_record_digest
    from asmh.verify.test_jobs import rework_id
    w = World()
    h2 = _usable(w)
    j = w.jobs()
    rec, reqs, _ = j._read(w.p.prj)
    oblig = {"id": OB, "criteria": [w.crit]}
    _, key = j._refs_key(oblig, reqs, design_record_digest(rec.data))
    for slot in range(1, MAX_REWORK + 1):                               # both slots already spent on review denials
        rid = rework_id(w.p.prj, key, slot)
        w.p.eng.put_record(REWORK_RECORD, rid, {"id": rid, "key": key, "obligation_id": OB, "attempt": slot,
                                                "status": "REWORK_TASK", "approval": f"apr_{slot}"},
                           project_id=w.p.prj, actor=dict(CONTROLLER), idempotency_key=f"rw{slot}", expected_version=0)
    _dispute(w, h2)
    (a,) = _order(w)
    assert a["action"] == "REWORK_ESCALATED" and a["escalation"], a
    assert w.rework_tasks() == []                                       # no third job
    e = w.p.approvals.record(a["escalation"])
    assert e["kind"] == "ESCALATION" and e["required_role"] == "owner"
    for _ in range(2):                                                  # never a fresh authoring job afterwards
        (again,) = _order(w)
        assert again["action"] == "REWORK_ESCALATED", again
    assert [t for t in w.pl.authoring_tasks()] == []
    assert len([x for x in _projections(w.p, "approval") if x.data.get("kind") == "ESCALATION"]) == 1


# ------------------------------------------------------------------ the failure route (real Docker verifier)
@pytest.fixture
def b(producer, verifier, tmp_path):  # noqa: F811
    x = Build(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def _candidate(b, tmp_path, n: int):
    """A candidate that fails the black-box test (assertion), distinct per n."""
    b.repo, b.sha = TVS.make_repo(tmp_path / f"bad{n}", TVS.GOOD, {"server.py": TVI.SERVER % {"probes": [], "skew": 1},
                                                                    "NOTE.txt": f"candidate {n}\n"})
    b.result = {"commit": b.sha, "claims": [f"{b.crit}: a manager can approve a pending expense"]}


def _retry(b):
    """FAILED_RETRYABLE -> T14 -> a new run VERIFYING -> the controller's verification request."""
    b.p.clock.advance(days=1)
    b.p.cp.dispatcher.drain()
    b.p.fire("task", b.task, "T14", IF.SVC)
    b.p.tick()
    tok = IF.run_task(b.p, b.task)
    b.p.fire("task", b.task, "T06", IF.RUNTIME, token=tok)
    b.p.clock.advance(days=1)
    b.p.cp.dispatcher.drain()
    assert b.p.state("task", b.task) == "VERIFYING"


def _records(b, rtype):
    with b.p.eng.store.read() as u:
        return [thaw(r.data) for r in u.projections.list(f"record:{rtype}")]


@needs_grader
def test_the_same_tests_failing_on_two_distinct_candidates_are_disputed_not_reported_again(b, tmp_path):
    b.design()
    _candidate(b, tmp_path, 1)
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["route"]["action"] == "T13", act                         # first failure: the normal route
    assert _records(b, DISPUTE_RECORD) == []
    _retry(b)
    _candidate(b, tmp_path, 2)
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["route"]["action"] == "TESTS_DISPUTED" and act["route"]["disputed"] == ["TO-ADD"], act
    d = thaw(b.p.proj("task", b.task).data)
    assert b.p.state("task", b.task) == "VERIFYING" and d["obligation_set"] is None
    assert d["defect_reports"]["count"] == 1                            # no second report to the builder
    assert d["superseded_obligation_sets"][-1]["disputed"] == ["TO-ADD"]
    assert len({f["candidate"] for f in d[TEST_FAILURES]}) == 2
    (rec,) = _records(b, DISPUTE_RECORD)
    assert rec["id"] == dispute_id(b.p.prj, "TO-ADD") and len(rec["candidates"]) == 2 and rec["task"] == b.task
    assert b.store.obligation_status(CONTROLLER, purpose="t", obligation_ids=["TO-ADD"]) == {"TO-ADD": "MISSING"}
    # nothing passes: the build job waits for a usable (reworked) test; the task stays VERIFYING
    b.vc.work(b.p.prj, build_job=b.jobs())
    assert b.p.state("task", b.task) == "VERIFYING"
    assert thaw(b.p.proj("task", b.task).data).get("obligation_set") is None


@needs_grader
def test_failing_twice_on_one_candidate_never_disputes(b, tmp_path):
    b.design()
    _candidate(b, tmp_path, 1)
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["route"]["action"] == "T13", act
    _retry(b)                                                           # the builder resubmits the same commit
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["route"]["action"] == "T13", act
    assert _records(b, DISPUTE_RECORD) == [] and b.store.obligation_status(
        CONTROLLER, purpose="t", obligation_ids=["TO-ADD"]) == {"TO-ADD": "READY"}
    d = thaw(b.p.proj("task", b.task).data)
    assert len(d[TEST_FAILURES]) == 2 and len({f["candidate"] for f in d[TEST_FAILURES]}) == 1


@needs_grader
def test_a_second_dispute_of_the_obligation_takes_the_normal_route(b, tmp_path):
    b.design()
    rid = dispute_id(b.p.prj, "TO-ADD")
    b.p.eng.put_record(DISPUTE_RECORD, rid, {"id": rid, "obligation_id": "TO-ADD", "task": "tsk_earlier",
                                             "candidates": ["a", "b"], "runs": ["r1", "r2"], "status": "DISPUTED"},
                       project_id=b.p.prj, actor=dict(CONTROLLER), idempotency_key="earlier", expected_version=0)
    _candidate(b, tmp_path, 1)
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["route"]["action"] == "T13", act
    _retry(b)
    _candidate(b, tmp_path, 2)
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["route"]["action"] == "T13", act                         # one dispute per obligation per project
    assert b.store.obligation_status(CONTROLLER, purpose="t", obligation_ids=["TO-ADD"]) == {"TO-ADD": "READY"}
    assert len(_records(b, DISPUTE_RECORD)) == 1
    assert thaw(b.p.proj("task", b.task).data)["defect_reports"]["count"] == 2


def test_only_assertion_failures_count_towards_a_dispute():
    from types import SimpleNamespace
    from asmh.verify.failure_route import _dispute_tests

    class Eng:
        def __init__(self):
            self.writes = []

        def record_data(self, *a, **k):
            self.writes.append(k)

    s = store()
    admit(s)
    p = SimpleNamespace(entity_id="tsk_1", version=1, data={"project_id": s.project_id, "current_run_id": "run_2",
                                                            TEST_FAILURES: [{"obligation_id": "TO-SUBMIT", "tests": [
                                                                bytes_digest(BODY)], "candidate": "c1", "run_id": "run_1"}]})
    for classes in (["BUILD_ERROR"], ["CRASH"], ["TIMEOUT"], ["SERVICE_NOT_READY"], ["TEST_FAILED", "TIMEOUT"]):
        e = Eng()
        _, out = _dispute_tests(e, p, [{"obligation_id": "TO-SUBMIT", "criteria": [CRIT], "failure_classes": classes}],
                                {"candidate": "c2"}, s, lambda: "t")
        assert out == [] and e.writes == [], classes
    assert s.obligation_status(CONTROLLER, purpose="t", obligation_ids=["TO-SUBMIT"]) == {"TO-SUBMIT": "READY"}
    # another project's store is never used
    other = SimpleNamespace(project_id="prj_other")
    assert _dispute_tests(Eng(), p, [], {"candidate": "c2"}, other, lambda: "t")[1] == []
    assert REQ
