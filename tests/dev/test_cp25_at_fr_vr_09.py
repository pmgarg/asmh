"""Checkpoint 25 equivalent-defect search (validated-row audit, candidates/integration/cp25-validated-row-audit.md):
AT-FR-VR-09 "Seeded regression triggers checkpoint restore and blocks dependants".

The mapped node tests/dev/test_checkpoints.py::test_a_regression_repair_restarts_from_the_last_good_checkpoint writes
the REGRESSION diagnosis into the task as a fixture dict and checks only the restart metadata; "blocks dependants" is
not asserted. These tests add, on the same real components (A's TaskRunEffects and Checkpoints over the durable or
in-memory store, D's DiagnosisBook, A's Scheduler with its real lease guards):
(1) a SEEDED regression: the repair run breaks a test that passed at the verified checkpoint; a QA human labels the
    failure PASS_TO_PASS_BROKEN and D's DiagnosisBook diagnoses REGRESSION / REPAIR and records it on the task;
    the next lease RESTARTs from the last-good checkpoint, and the commit that restart names holds the VERIFIED work
    tree (not the regressed one, not the latest checkpoint);
(2) the dependants of the regressed task are never leased while it is FAILED_RETRYABLE, back to READY or LEASED for
    its repair; they are leased only once it SUCCEEDS again.

Residual named in the audit (not changed here: the frozen reference kernel has the same tables): no controller-observed
failure class maps to the PASS_TO_PASS_BROKEN rule label (RULE_FAILURE_LABELS), and when the controller also observes
TEST_FAILED the RULE_FIRST order of the diagnosis table picks TEST_ASSERTION (LOCAL_DEFECT, row 0) over a human
PASS_TO_PASS_BROKEN (REGRESSION, row 1). The REGRESSION path is therefore reached only from a failure whose observed
classes carry no rule label, as below (observed_failures empty, the human label decides).
"""
from __future__ import annotations

import subprocess

from asmh.verify.api import DiagnosisBook, FailureFacts
from tests.dev.test_checkpoints import CTX, repo, world  # noqa: F401 (fixtures)
from tests.dev.test_task_run_machines import store  # noqa: F401 (fixture)

QA = {"id": "quinn", "kind": "human"}
P2P = [{"label": "PASS_TO_PASS_BROKEN", "confidence": 0.95, "evidence": ["test_calc.py::test_add PASS at checkpoint 2, "
                                                                        "FAIL on the repair candidate"]}]


def _book(project_id, engine):
    return DiagnosisBook(project_id=project_id, clock=lambda: "2026-12-20T00:00:00Z", engine=engine,
                         human_roles=lambda who: ["qa"] if who == QA["id"] else [])


def test_at_fr_vr_09_a_seeded_regression_restores_the_last_good_checkpoint(store, repo):  # noqa: F811
    w, cps = world(store, repo)
    t = w.task("RUNNING", "RUNNING", lease_token=1)
    good = w.get("task", t).data["current_run_id"]
    (repo / "calc.py").write_text("def add(a, b):\n    return a + b\n")
    cps.write(run_id=good, context_bundle_digest=CTX)
    (repo / "test_calc.py").write_text("from calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n")
    verified = cps.write(run_id=good, context_bundle_digest=CTX)       # the checkpoint whose evidence was all PASS
    w.put("execution_run", good, "COMPLETED", {})
    w.put("task", t, "SUCCEEDED", {})
    cps.tag_last_good(t)

    # the repair run regresses: test_add passed at the verified checkpoint, now fails (seeded regression)
    bad = "run_" + "9" * 26
    w.put("execution_run", bad, "COMPLETED", {"task_id": t, "fencing_token": 2})
    w.put("task", t, "VERIFYING", {"current_run_id": bad})
    (repo / "calc.py").write_text("def add(a, b):\n    return a - b\n")
    book = _book(w.get("task", t).data["project_id"], w.eng)
    d = book.record(FailureFacts(t, 2, "c2" * 20, (), run_id=bad), submitted=P2P, submitter=QA)
    assert (d.recovery_class, d.action) == ("REGRESSION", "REPAIR")
    assert w.get("task", t).data["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION"
    w.put("task", t, "READY", {})                                       # T13 -> FAILED_RETRYABLE -> T14 (REPAIR)

    w.fire("task", t, "T03")
    new = w.get("execution_run", w.get("task", t).data["current_run_id"])
    assert (new.data["mode"], new.data["restart_of"], new.data["checkpoint_seq"]) == ("RESTART", good,
                                                                                       verified["seq"])
    shown = subprocess.run(["git", "-C", str(repo), "show", f"{verified['workspace_commit']}:calc.py"],
                           capture_output=True, text=True, check=True).stdout
    assert shown == "def add(a, b):\n    return a + b\n"                # the restored tree is the verified one; AT-FR-VR-09: POSITIVE seeded-regression-restores-last-good-tree


def test_at_fr_vr_09_dependants_of_a_regressed_task_stay_unleased_until_it_succeeds():
    from tests.dev.test_scheduler import World
    w = World()
    w.set("project", w.prj, "DISCOVERY")
    a = w.task("PLANNING")
    dep = w.task("PLANNING", deps=[a])
    w.sched.tick()
    assert w.state("task", a) == "LEASED" and w.state("task", dep) == "BLOCKED"
    w.set("task", a, "FAILED_RETRYABLE")
    d = _book(w.prj, w.eng).record(FailureFacts(a, 1, "c1" * 20, ()), submitted=P2P, submitter=QA)
    assert d.recovery_class == "REGRESSION"
    for state in ("FAILED_RETRYABLE", "READY"):
        w.set("task", a, state)
        for _ in range(3):
            w.sched.tick()
            assert w.state("task", dep) in ("BLOCKED", "PENDING"), state
    assert w.state("task", a) == "LEASED"                               # the repair is leased, the dependant is not; AT-FR-VR-09: NEGATIVE dependant-unleased-while-regressed-task-repairs
    w.sched.tick()
    assert w.state("task", dep) in ("BLOCKED", "PENDING")
    w.set("task", a, "SUCCEEDED")
    w.sched.tick()
    assert w.state("task", dep) == "LEASED"
