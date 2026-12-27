"""Real-model run 19: a candidate that fails verification never stays VERIFYING (K2 T13 / T10; LLD C13.5, C13.8).

On A's composed control plane with the real verifier (Docker black-box test), B's signed evidence store and D's
controller: one worker turn verifies the failing candidate, T12 is refused by the composed guards, and the controller
then diagnoses the failure (rule labels), delivers ONE sanitized defect report (requirement, criterion, failure class;
no test text) and fires T13 to FAILED_RETRYABLE; the outbox effect defect_report.deliver records the delivery for the
next run, and the scheduler's T14 re-readies the task once its backoff elapsed (diagnosis REPAIR). At the defect cap the
task goes FAILED_TERMINAL with an escalation; a refusal that is not a failure of the candidate (unsupported claim gap)
escalates by T10 instead of stalling. Also: each IMPLEMENTATION task's expected obligation set leaves out obligations a
later task of the plan realises."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import thaw
from asmh.verify.api import DefectReportDesk, delivered_reports, task_expected
from asmh.verify.failure_route import DELIVERY_RECORD, REPORT_RECORD
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_build_jobs import Build
from tests.dev.test_verify_service import needs_grader

WHO = ("-c", "user.name=t", "-c", "user.email=t@t")


@pytest.fixture
def b(producer, verifier, tmp_path):  # noqa: F811
    x = Build(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def failing(b, tmp_path):
    b.repo, b.sha = TVS.make_repo(tmp_path / "bad", TVS.GOOD, {"server.py": TVI.SERVER % {"probes": [], "skew": 1}})
    b.result = {"commit": b.sha, "claims": [f"{b.crit}: a manager can approve a pending expense"]}


def _odd_tree(b, tmp_path, kind):
    import os
    failing(b, tmp_path)
    if kind == "link":
        (b.repo / "data").symlink_to("/etc/passwd")
    elif kind == "mark":
        (b.repo / "pay.py").write_text("CARD = '4539 1488 0343 6467'\n")
        TVS.git(b.repo, "add", "-A")
        TVS.git(b.repo, *WHO, "commit", "-qm", "a value")
        (b.repo / "pay.py").write_text("CARD = '[REDACTED_CARD]'\n")
    else:
        (b.repo / os.fsdecode(b"caf\xe9.txt")).write_text("a")
        (b.repo / "caf\\xe9.txt").write_text("b")
    TVS.git(b.repo, "add", "-A")
    TVS.git(b.repo, *WHO, "commit", "-qm", "odd")
    b.sha = TVS.git(b.repo, "rev-parse", "HEAD")
    b.result = dict(b.result, commit=b.sha)


@needs_grader
@pytest.mark.parametrize("kind,says", [("link", "keep every link inside the repository"), ("names", "are both named"),
                                       ("mark", "a value that is only hidden from you")])
def test_v_rd_04_a_candidate_whose_tree_is_refused_is_repaired_and_its_builder_is_told_why(b, tmp_path, kind, says):
    """Before: a ValidationError of the verifier, so the task waited for good and nobody told the builder."""
    b.design()
    _odd_tree(b, tmp_path, kind)
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert (act["action"], act["run_outcome"], act["route"]["action"]) == ("T12_REFUSED", "FAIL", "T13"), act
    d = thaw(b.p.proj("task", b.task).data)
    assert b.p.state("task", b.task) == "FAILED_RETRYABLE" and d["last_failure_class"] == "LOCAL_DEFECT"
    assert d["last_failure"]["observed"] == ["CANDIDATE_TREE"]
    (rep,) = records(b, REPORT_RECORD)
    assert says in str(rep) and "def test" not in str(rep), rep
    assert b.vc.work(b.p.prj, build_job=b.jobs()) == []


def records(b, rtype):
    with b.p.eng.store.read() as u:
        return [thaw(r.data) for r in u.projections.list(f"record:{rtype}")]


@needs_grader
def test_a_failing_candidate_goes_failed_retryable_with_one_defect_report_and_is_retried(b, tmp_path):
    b.design()
    failing(b, tmp_path)
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12_REFUSED" and act["run_outcome"] == "FAIL", act
    assert act["route"]["action"] == "T13" and act["route"]["failure_class"] == "LOCAL_DEFECT", act
    assert b.p.state("task", b.task) == "FAILED_RETRYABLE"
    d = thaw(b.p.proj("task", b.task).data)
    assert d["defect_reports"]["count"] == 1 and d["last_failure_class"] == "LOCAL_DEFECT"
    assert d["last_failure"]["observed"] == ["TEST_FAILED"] and d["last_failure"]["candidate"] == b.sha
    assert d["current_diagnosis"]["result"]["recovery_action"] == "REPAIR"
    (rep,) = records(b, REPORT_RECORD)
    assert rep["criterion_ref"] == b.crit and rep["failure_class"] == "LOCAL_DEFECT" and rep["failing_criteria"] == [b.crit]
    assert "observed_behaviour" not in rep and "def test" not in str(rep)           # never test text
    # nothing more happens on the next turn: one report per failure, never a second T13
    assert b.vc.work(b.p.prj, build_job=b.jobs()) == []
    assert thaw(b.p.proj("task", b.task).data)["defect_reports"]["count"] == 1
    # T13's outbox effect hands the report to the next run (C's context reads delivered_reports)
    b.p.clock.advance(days=1)
    b.p.cp.dispatcher.drain()
    (dl,) = records(b, DELIVERY_RECORD)
    assert dl["task_id"] == b.task and dl["report_id"] == rep["id"]
    with b.p.eng.store.read() as u:
        from asmh.core.api import ReadView
        assert [r["id"] for r in delivered_reports(ReadView(u), b.task)] == [rep["id"]]
    # T14 (the scheduler fires it after its backoff): the current diagnosis (REPAIR) allows the retry
    from asmh.core.api import Command
    t = b.p.proj("task", b.task)
    assert b.p.eng.check(Command("task", b.task, "T14", t.version, {"id": "asmh-scheduler", "kind": "service"}, "k",
                                 b.p.prj)) == []


@needs_grader
def test_at_the_defect_cap_the_task_is_escalated_not_left_verifying(b, tmp_path):
    b.design()
    failing(b, tmp_path)
    b.vc.defects = DefectReportDesk(b.p.eng, b.p.clock.iso, cap=1)
    p = b.p.proj("task", b.task)
    b.p.eng.record_data("task", b.task, {"defect_reports": {"count": 1, "reports": [
        {"report_no": 1, "attempt": 0, "report_id": "art_01J00000000000000000000001", "digest": "sha256:" + "0" * 64}]}},
        expected_version=p.version, project_id=b.p.prj, actor={"id": "asmh-verification-controller", "kind": "service"},
        note="an earlier attempt's report")
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["route"]["action"] == "T10", act
    assert b.p.state("task", b.task) == "FAILED_TERMINAL"
    assert thaw(b.p.proj("task", b.task).data)["defect_reports"]["cap_reached_at"]


@needs_grader
def test_a_refusal_that_is_no_candidate_failure_escalates_instead_of_stalling(b):
    b.design()
    b.result = dict(b.result, claims=["everything works"])            # passing tests, unsupported claim gap
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12_REFUSED" and act["route"]["action"] == "T10", act
    assert b.p.state("task", b.task) == "FAILED_TERMINAL"
    d = thaw(b.p.proj("task", b.task).data)
    assert "defect_reports" not in d and "no_unresolved_gap" in d["verification_refusal"]["reason"]


@needs_grader
def test_a_task_left_verifying_after_its_obligation_set_was_recorded_is_routed_on_the_next_turn(b, tmp_path):
    b.design()
    failing(b, tmp_path)
    (req,) = b.vc.pending(b.p.prj)
    b.vc.verify_task(b.task, **b.jobs()(req))                      # the controller stopped before T12
    assert b.p.state("task", b.task) == "VERIFYING" and b.vc.pending(b.p.prj) == []
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12_REFUSED" and act["route"]["action"] == "T13", act
    assert b.p.state("task", b.task) == "FAILED_RETRYABLE"


def test_defect_report_deliver_is_owned_by_the_controller(b):
    assert b.p.cp.dispatcher.owners().get("defect_report.deliver") == "C13.sanitizer"


# ------------------------------------------------------------------ C13.2 per-task expected obligations (run 19, item 2)
class View:
    def __init__(self, tasks):
        self.tasks = tasks

    def projections(self, machine):
        assert machine == "task"
        return [SimpleNamespace(entity_id=i, state=s, data=d) for i, (s, d) in self.tasks.items()]


def test_each_task_expects_only_the_obligations_of_its_own_criteria():
    pid, r = "prj_1", "req_01J00000000000000000000001"
    a1, a2, a3 = f"{r}.AC1", f"{r}.AC2", f"{r}.AC3"
    comp = {"test_obligations": [{"id": "TO-1", "criteria": [a1], "tier": 2}, {"id": "TO-2", "criteria": [a2], "tier": 2},
                                 {"id": "TO-3", "criteria": [a3], "tier": 2}, {"id": "TO-12", "criteria": [a1, a2], "tier": 2}]}
    t = lambda crit, deps=(): {"project_id": pid, "kind": "IMPLEMENTATION", "acceptance_criteria_refs": crit,  # noqa: E731
                               "depends_on": list(deps)}
    view = View({"t1": ("VERIFYING", t([a1])), "t2": ("BLOCKED", t([a2], ["t1"])), "t3": ("BLOCKED", t([a3], ["t2"]))})
    ids = lambda tid: [e["id"] for e in task_expected(view, comp, tid, view.tasks[tid][1])]  # noqa: E731
    assert ids("t1") == ["TO-1"]                    # TO-12 also needs AC2, which t2 (later) builds
    assert ids("t2") == ["TO-12", "TO-2"] and ids("t3") == ["TO-3"]
    # independent siblings: nothing is dropped (neither comes later), and a cancelled successor does not count
    view = View({"t1": ("VERIFYING", t([a1])), "t2": ("READY", t([a2]))})
    assert ids("t1") == ["TO-1", "TO-12"]
    view = View({"t1": ("VERIFYING", t([a1])), "t2": ("CANCELLED", t([a2], ["t1"]))})
    assert ids("t1") == ["TO-1", "TO-12"]
    # never empty: if every obligation of the task also needs a later task's criterion, nothing is dropped
    comp2 = {"test_obligations": [{"id": "TO-12", "criteria": [a1, a2], "tier": 2}]}
    view = View({"t1": ("VERIFYING", t([a1])), "t2": ("BLOCKED", t([a2], ["t1"]))})
    assert [e["id"] for e in task_expected(view, comp2, "t1", view.tasks["t1"][1])] == ["TO-12"]


@needs_grader
def test_a_service_bound_to_loopback_fails_service_not_ready_and_the_report_says_how_it_was_probed(b, tmp_path):
    """Run 24: the candidate listens on 127.0.0.1, so the driver never reaches candidate:8080. That is a distinct failure
    class (SERVICE_NOT_READY, diagnosed INTERFACE_MISMATCH -> LOCAL_DEFECT, REPAIR), and the defect report states how the
    service was started and probed plus the tail of the candidate's OWN output, never test text or driver output."""
    b.design()
    src = TVI.SERVER % {"probes": [], "skew": 0}
    src = src.replace('("0.0.0.0", 8080)', '("127.0.0.1", 8080)').replace(
        "http.server.ThreadingHTTPServer(", 'print("listening on 127.0.0.1:8080", flush=True)\nhttp.server.ThreadingHTTPServer(')
    assert '("127.0.0.1", 8080)' in src
    b.repo, b.sha = TVS.make_repo(tmp_path / "lo", TVS.GOOD, {"server.py": src})
    b.result = {"commit": b.sha, "claims": [f"{b.crit}: a manager can approve a pending expense"]}
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12_REFUSED" and act["route"]["action"] == "T13", act
    d = thaw(b.p.proj("task", b.task).data)
    (f,) = d["obligation_set"]["failures"]
    assert f["failure_class"] == "SERVICE_NOT_READY" and f["facts"]["port"] == 8080
    assert "listening on 127.0.0.1:8080" in f["facts"]["candidate_log"]
    assert d["last_failure"]["observed"] == ["SERVICE_NOT_READY"]
    assert d["current_diagnosis"]["result"]["recovery_action"] == "REPAIR"
    (rep,) = records(b, REPORT_RECORD)
    text = rep["observed_behaviour"]
    assert "did not accept a TCP connection on port 8080" in text and "python -I /ws/server.py" in text
    assert "0.0.0.0" in text and "listening on 127.0.0.1:8080" in text and rep["interface"] == "candidate:8080"
    assert "def test" not in text and "urllib" not in text and "pytest" not in text
