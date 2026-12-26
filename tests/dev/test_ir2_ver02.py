"""VER-02: a protected test of an obligation that is left to a LATER task (build_jobs.task_expected) is never run and
counted against the earlier task, whichever criterion the test author filed it under: not at level 2, not in the claim
check, not at level 3 and not on the task's exact merge tree. A test of an obligation the task must verify still fails a
wrong candidate, and an obligation an upstream merged task verified still runs as a regression test."""
from __future__ import annotations

from dataclasses import replace

import pytest

from asmh.core.api import ReadView, new_id, thaw
from asmh.verify.build_jobs import regression_obligations
from asmh.verify.integration import integration_status, verify_merge_tree
from asmh.verify.protected_store import CONTROLLER
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_run29_merge_and_verify_paths import host_with
from tests.dev.test_verify_build_jobs import b  # noqa: F401
from tests.dev.test_verify_service import needs_grader

LATER = TVI.BB_TEST + b"\n\ndef test_later():\n    assert False, 'needs the later task'\n"


def file_test(b, criterion, obligation, criteria, body):  # noqa: F811
    rec = TVS.ptest(criterion, body, obligation)
    rec.update(project_id=b.p.prj, requirement={"id": b.rid, "version": 1}, mode="BLACK_BOX")
    return b.store.admit(CONTROLLER, rec, body, critical=False, approved_criteria=criteria,
                         obligation={"id": obligation, "criteria": criteria, "contract": {"polarity": "POSITIVE"}})


def other_task(b, criteria, *, depends_on=(), state="BLOCKED"):  # noqa: F811
    tid = new_id("tsk")
    with b.p.store.transaction() as u:
        t = u.projections.get("task", b.task)
        d = dict(thaw(t.data), acceptance_criteria_refs=list(criteria), depends_on=list(depends_on))
        u.projections.put(replace(t, entity_id=tid, state=state, data=d))
    return tid


def two_task_plan(b, filed, body=LATER):  # noqa: F811
    """t1 (AC1) -> t2 (AC2). TO-ADD covers AC1; TO-LATER covers AC1 and AC2 and needs t2; its one test is filed under
    ``filed``."""
    ac2 = f"{b.rid}.AC2"
    b.design([("TO-ADD", 2, [b.crit]), ("TO-LATER", 2, [b.crit, ac2])])
    file_test(b, b.crit if filed == "AC1" else ac2, "TO-LATER", [b.crit, ac2], body)
    other_task(b, [ac2], depends_on=[b.task])


@needs_grader
@pytest.mark.parametrize("filed", ["AC1", "AC2"])
def test_a_later_tasks_obligation_is_not_run_against_the_first_task_or_its_merge_tree(b, tmp_path, filed):  # noqa: F811
    two_task_plan(b, filed)
    (req,) = b.vc.pending(b.p.prj)
    job = b.jobs()(req)
    assert job["plan"].obligations == ("TO-ADD",)
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())                 # the builder claims AC1, as its contract asks
    obs = thaw(b.p.proj("task", b.task).data)["obligation_set"]
    assert act["action"] == "T12" and act["run_outcome"] == "PASS" and b.p.state("task", b.task) == "SUCCEEDED", act
    assert [o["obligation_id"] for o in obs["observed"]] == ["TO-ADD"] and obs["gaps"] == []
    host = host_with(tmp_path, b)
    iv = verify_merge_tree(host, b.verifier, expected=job["expected"], project_id=b.p.prj, version=1,
                           created_at="2026-12-16T05:00:00Z", merge_request=new_id("art"), task_id=b.task, candidate=b.sha,
                           target_branch="main", plan=job["plan"], builder=job["builder"],
                           candidate_run=job["candidate_run"], verifying_run=new_id("run"))
    ok, why = integration_status(iv, host, candidate=b.sha)
    assert ok and iv.run_outcome == "PASS", why


@needs_grader
def test_level_3_does_not_run_a_later_tasks_test(b):  # noqa: F811
    two_task_plan(b, "AC1")
    (req,) = b.vc.pending(b.p.prj)
    job = b.jobs()(req)
    plan = replace(job["plan"], risk_class="HIGH", max_mutants=1)
    run = b.verifier.verify(repo=b.repo, commit=b.sha, plan=plan, builder=job["builder"],
                            candidate_run=job["candidate_run"], verifying_run=job["verifying_run"])
    (mut,) = [r for r in run.results if r.level == 3]
    assert "does not pass on the unmutated candidate" not in mut.detail and "1 black-box tests run" in mut.detail, mut
    loose = b.verifier._level3(run.candidate, b.verifier.workdir / "none", replace(plan, obligations=(), service_command=()),
                               True, set())
    assert loose[0].failure_class == "NOT_RUN"                       # nothing in the plan's scope: never a pass


@needs_grader
def test_a_failing_test_of_an_obligation_the_task_must_verify_still_fails_it(b):  # noqa: F811
    """Negative control: the same failing test, but no later task takes TO-LATER: it is the task's own."""
    b.design([("TO-ADD", 2, [b.crit]), ("TO-LATER", 2, [b.crit])])
    file_test(b, b.crit, "TO-LATER", [b.crit], LATER)
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert b.p.state("task", b.task) != "SUCCEEDED" and act.get("run_outcome") == "FAIL", act
    assert "TO-LATER" in {f["obligation_id"] for f in thaw(b.p.proj("task", b.task).data)["obligation_set"]["failures"]}


@needs_grader
def test_a_criterion_only_a_later_obligation_covers_is_left_to_that_task(b):  # noqa: F811
    """AC3 of the first task is covered only by TO-LATER: it is not looked for at level 2, a claim of it is left to the
    later task (never a gap that ends this one), and nothing is signed for it here."""
    ac2, ac3 = f"{b.rid}.AC2", f"{b.rid}.AC3"
    b.design([("TO-ADD", 2, [b.crit]), ("TO-LATER", 2, [ac3, ac2])])
    file_test(b, ac3, "TO-LATER", [ac3, ac2], LATER)
    other_task(b, [ac2], depends_on=[b.task])
    t = b.p.proj("task", b.task)
    with b.p.store.transaction() as u:
        u.projections.put(replace(t, data=dict(thaw(t.data), acceptance_criteria_refs=[b.crit, ac3])))
    b.result = dict(b.result, claims=[*b.result["claims"], f"{ac3}: done"])
    (req,) = b.vc.pending(b.p.prj)
    plan = b.jobs()(req)["plan"]
    assert plan.criteria == (b.crit,) and [c["criterion"] for c in plan.claims] == [b.crit]
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12" and b.p.state("task", b.task) == "SUCCEEDED", act


def test_the_obligations_of_merged_upstream_tasks_stay_in_the_run_as_regression(b):  # noqa: F811
    ac2, ac3 = f"{b.rid}.AC2", f"{b.rid}.AC3"
    b.design([("TO-ADD", 2, [b.crit]), ("TO-UP", 2, [ac2]), ("TO-SIDE", 2, [ac3])])
    up = other_task(b, [ac2], state="SUCCEEDED")
    side = other_task(b, [ac3], state="SUCCEEDED")                    # not a dependency: not in this task's start tree
    from asmh.arch.api import current_design_record
    from asmh.verify.test_jobs import _compilation
    task = dict(thaw(b.p.proj("task", b.task).data), depends_on=[up])

    def got():
        with b.p.store.read() as u:
            v = ReadView(u)
            return regression_obligations(v, _compilation(current_design_record(v, b.p.prj))[0], b.task, task)
    assert got() == {"TO-UP"}
    with b.p.store.transaction() as u:                                # its merge tree holds every merged task's work
        t = u.projections.get("task", b.task)
        u.projections.put(replace(t, state="SUCCEEDED"))
        mr = new_id("art")
        u.projections.put(replace(t, entity_type="record:merge_request", entity_id=mr, state="RECORDED",
                                  data={"project_id": b.p.prj, "task": side, "status": "MERGED"}))
    assert got() == {"TO-UP", "TO-SIDE"}
