"""Real-model run 29 (actions run 49712859007, ws-exit-realmodel 3fd0681), workstream D's part:

(a) a merge request whose source branch is its target (the builder committed on ``main``) was ACCEPTED and refused only
    by ``bring_candidate`` after the task SUCCEEDED. Now ``IntegrationController.request`` (the merge.request committer)
    refuses what bring_candidate would refuse deterministically, while the builder's run can still fix it;
(b) a merge request refused after its task SUCCEEDED waited forever. Now the refusal is recorded on the task and the task
    goes back to planning by K2 T20 (whose effect opens a PLANNING task), at most MAX_INTEGRATION_RETURNS per project, then
    ESCALATION_NEEDED;
(c) the packaging task expected TO-HEALTH (an obligation covering a health and a port criterion) but its protected test
    is filed under the health criterion, which the packaging task does not have: level 2 (which selects tests by
    criterion) never ran it, nothing was observed and the task ended by T10. Now the plan also runs the other criteria of
    every expected obligation; a verification job waits while an expected tier-2 obligation has no ready protected test;
    and a verification that leaves a mandatory obligation undecided is repeated on the same candidate (bounded) before T10.
"""
from __future__ import annotations

import dataclasses
import subprocess

import pytest

from asmh.core.api import PolicyDenied, new_id, thaw
from asmh.sched.integration.controller import IntegrationController
from asmh.sched.integration.githost import init_bare
from asmh.sched.integration.worker import MAX_INTEGRATION_RETURNS, RETURN_RECORD, IntegrationWorker
from asmh.verify.failure_route import MAX_REVERIFY, undecided_obligations
from asmh.verify.protected_store import CONTROLLER
from tests.dev import test_integration_controller as TIC
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_build_jobs import Build
from tests.dev.test_verify_service import needs_grader


# ------------------------------------------------------------------ (a) refused when proposed
@pytest.fixture
def world(tmp_path):
    return TIC.World(tmp_path)


def propose(w, branch, sha, target="main"):
    return w.ctl.request(new_id("tsk"), {"source_branch": branch, "target_branch": target, "commit": sha},
                         requester=TIC.BUILDER)


def test_a_request_from_the_target_branch_is_refused_when_proposed(world):
    sha = world.repo.commit("work", {"calc/x.py": "X = 1\n"})
    with pytest.raises(PolicyDenied, match="branch of its own"):
        propose(world, "main", sha)
    assert world.ctl.project_requests() == {}


def test_a_source_branch_already_on_the_host_at_another_commit_is_refused_when_proposed(world):
    other = world.repo.commit("taken", {"calc/y.py": "Y = 1\n"})
    sha = world.repo.commit("work", {"calc/x.py": "X = 1\n"})
    with pytest.raises(PolicyDenied, match="already exists"):
        propose(world, "taken", sha)
    assert world.repo.host.head("taken") == other
    assert propose(world, "work", sha)                    # the branch already at the requested commit is fine


@pytest.mark.parametrize("name", ["bad..name", "-x", "a b", "end/"])
def test_an_invalid_branch_name_is_refused_when_proposed(world, name):
    sha = world.repo.commit("work", {"calc/x.py": "X = 1\n"})
    with pytest.raises(PolicyDenied, match="not a valid git branch name"):
        propose(world, name, sha)


def test_a_commit_that_is_in_the_target_already_is_refused_when_proposed(world):
    """AT-FR-IN-01 (the path of phases 3 to 6 in containers): a builder whose writes were refused committed nothing and asked for
    a merge of the head it started from. The request was accepted, git made a merge commit with one parent, and the host's main
    and the project's copy of it named two different commits from then on. Now the builder is told while it can still commit."""
    old = world.repo.host.head("main")
    with pytest.raises(PolicyDenied, match="nothing to merge"):
        propose(world, "task/empty", old)
    sha = world.repo.commit("work", {"calc/x.py": "X = 1\n"})
    head = world.repo.commit("main", {"calc/z.py": "Z = 1\n"})
    assert head != old
    with pytest.raises(PolicyDenied, match="nothing to merge"):       # an older commit of main has nothing for it either
        propose(world, "task/old", old)
    assert world.ctl.project_requests() == {}
    assert propose(world, "task/behind", sha)                         # a change begun before main moved is merged as ever


def test_a_good_request_is_accepted(world):
    sha = world.repo.commit("work", {"calc/x.py": "X = 1\n"})
    mr = propose(world, "task/new", sha)
    assert world.ctl.requests[mr].status == "AWAITING_VERIFICATION"


# ------------------------------------------------------------------ (c) level 2 runs every expected obligation's test
CRIT2 = "AC2"


@pytest.fixture
def b(producer, verifier, tmp_path):  # noqa: F811
    x = Build(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def admit_under(b, crit, oid, obligation_criteria):
    rec = TVS.ptest(crit, TVI.BB_TEST, oid)
    rec.update(project_id=b.p.prj, requirement={"id": b.rid, "version": 1}, mode="BLACK_BOX")
    b.store.admit(CONTROLLER, rec, TVI.BB_TEST, critical=False, approved_criteria=[crit],
                  obligation={"id": oid, "criteria": list(obligation_criteria), "contract": {"polarity": "POSITIVE"}})


@needs_grader
def test_an_obligation_whose_test_is_filed_under_another_criterion_is_still_run(b):
    """Run 29's TO-HEALTH: the task has AC1; the obligation covers AC1 and AC2; one test is filed under AC2,
    which the task does not have (E2E-04: and one under AC1, so the suite is ready)."""
    other = f"{b.rid}.{CRIT2}"
    b.design([("TO-HEALTH", 2, [b.crit, other])])
    admit_under(b, other, "TO-HEALTH", [b.crit, other])
    admit_under(b, b.crit, "TO-HEALTH", [b.crit, other])
    b.result = {"commit": b.sha, "claims": []}
    (req,) = b.vc.pending(b.p.prj)
    job = b.jobs()(req)
    assert set(job["plan"].criteria) == {b.crit, other}
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12", act
    obs = thaw(b.p.proj("task", b.task).data["obligation_set"])
    assert {o["obligation_id"]: o["outcome"] for o in obs["observed"]}.get("TO-HEALTH") == "PASS"


def test_a_job_waits_while_an_expected_tier2_obligation_has_no_ready_test(b):
    b.design([("TO-ADD", 2, [b.crit]), ("TO-NEW", 2, [b.crit])])          # TO-NEW has no protected test
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "WAITING" and "TO-NEW" in act["reason"] and "MISSING" in act["reason"], act
    assert b.p.state("task", b.task) == "VERIFYING"
    assert b.p.proj("task", b.task).data.get("obligation_set") is None


def test_undecided_obligations():
    obs = {"expected": [{"id": "A", "mandatory": True}, {"id": "B", "mandatory": True}, {"id": "C", "mandatory": False},
                        {"id": "D", "mandatory": True}],
           "observed": [{"obligation_id": "A", "outcome": "PASS"}, {"obligation_id": "B", "outcome": "UNVERIFIABLE"}]}
    assert undecided_obligations(obs) == ["B", "D"]


@needs_grader
def test_an_undecided_obligation_is_verified_again_bounded_then_t10(b):
    b.design()

    def blind(req):                      # a verification that runs no protected test (as in run 29)
        job = b.jobs()(req)
        return dict(job, plan=dataclasses.replace(job["plan"], criteria=(), claims=()))
    for n in range(1, MAX_REVERIFY + 1):
        (act,) = b.vc.work(b.p.prj, build_job=blind)
        assert act["action"] == "T12_REFUSED" and act["route"]["action"] == "REVERIFY", act
        assert act["route"]["undecided"] == ["TO-ADD"] and act["route"]["attempt"] == n
        assert b.p.state("task", b.task) == "VERIFYING" and len(b.vc.pending(b.p.prj)) == 1
    d = thaw(b.p.proj("task", b.task).data)
    assert d["obligation_set"] is None and len(d["superseded_obligation_sets"]) == MAX_REVERIFY
    (act,) = b.vc.work(b.p.prj, build_job=blind)
    assert act["route"]["action"] == "T10" and b.p.state("task", b.task) == "FAILED_TERMINAL"


@needs_grader
def test_a_repeated_verification_that_decides_succeeds(b):
    b.design()

    def blind(req):
        job = b.jobs()(req)
        return dict(job, plan=dataclasses.replace(job["plan"], criteria=(), claims=()))
    (act,) = b.vc.work(b.p.prj, build_job=blind)
    assert act["route"]["action"] == "REVERIFY"
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12" and b.p.state("task", b.task) == "SUCCEEDED", act


# ------------------------------------------------------------------ (b) refused after SUCCEEDED -> back to planning
def host_with(tmp, b):
    """A repository host whose main is the verified candidate's parent history, and a builder workspace."""
    host = init_bare(tmp / "host.git")
    subprocess.run(["git", "-C", str(b.repo), "push", "-q", str(host.repo), f"{b.sha}:refs/heads/main"], check=True,
                   capture_output=True, env=TIC.ENV)
    return host


@needs_grader
def test_a_refusal_after_success_returns_the_task_to_planning_bounded(b, tmp_path):
    b.design()
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert b.p.state("task", b.task) == "SUCCEEDED", act
    host = host_with(tmp_path, b)
    ctl = IntegrationController(host, TIC.Facts().checks(), engine=b.p.eng, project_id=b.p.prj, open_incident=[].append)
    ctl.checks = dataclasses.replace(ctl.checks, task=lambda tid: {"state": b.p.state("task", tid)})
    empty = tmp_path / "empty"
    subprocess.run(["git", "init", "-q", str(empty)], check=True, capture_output=True)
    wk = IntegrationWorker(lambda pid: ctl, b.verifier, job_of=lambda tid: None, clock=b.p.clock.iso,
                           candidate_source_of=lambda tid: empty)       # the workspace lacks the requested commit
    mr = ctl.request(b.task, {"source_branch": "task/x", "target_branch": "main", "commit": "e" * 40},
                     requester=TIC.BUILDER)
    (a,) = wk.work(b.p.prj)
    assert a["action"] == "RETURNED_TO_PLANNING" and a["transition"] == "T20", a
    assert "does not provide" in a["reasons"][0]
    assert b.p.state("task", b.task) == "INVALIDATED"
    d = thaw(b.p.proj("task", b.task).data)
    assert d["integration_refusal"]["merge_request"] == mr
    planning = [t for t in b.p.tasks("PLANNING") if t.state in ("PENDING", "READY", "BLOCKED")]
    assert planning, "T20 opens a PLANNING task"
    assert wk.work(b.p.prj) == []                                       # settled: REFUSED requests produce nothing
    with b.p.eng.store.read() as u:
        assert len([r for r in u.projections.list(f"record:{RETURN_RECORD}")]) == 1


@needs_grader
def test_past_the_bound_the_refusal_is_escalated_and_the_task_left_alone(b, tmp_path):
    from asmh.sched.integration.controller import INTEGRATION_CONTROLLER
    b.design()
    b.vc.work(b.p.prj, build_job=b.jobs())
    assert b.p.state("task", b.task) == "SUCCEEDED"
    for i in range(MAX_INTEGRATION_RETURNS):                    # earlier returns of this project
        b.p.eng.put_record(RETURN_RECORD, new_id("art"), {"project_id": b.p.prj, "merge_request": f"art_{i}",
                                                           "task": "tsk_x", "reasons": []},
                           project_id=b.p.prj, actor=dict(INTEGRATION_CONTROLLER), idempotency_key=f"r{i}")
    ctl = IntegrationController(host_with(tmp_path, b), TIC.Facts().checks(), engine=b.p.eng, project_id=b.p.prj,
                                open_incident=[].append)
    ctl.checks = dataclasses.replace(ctl.checks, task=lambda tid: {"state": b.p.state("task", tid)})
    empty = tmp_path / "empty"
    subprocess.run(["git", "init", "-q", str(empty)], check=True, capture_output=True)
    wk = IntegrationWorker(lambda pid: ctl, b.verifier, job_of=lambda tid: None, clock=b.p.clock.iso,
                           candidate_source_of=lambda tid: empty)
    ctl.request(b.task, {"source_branch": "task/x", "target_branch": "main", "commit": "e" * 40}, requester=TIC.BUILDER)
    (a,) = wk.work(b.p.prj)
    assert a["action"] == "ESCALATION_NEEDED" and "owner decides" in a["reason"], a
    assert b.p.state("task", b.task) == "SUCCEEDED"
