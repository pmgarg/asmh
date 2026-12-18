"""S1.3.1 / FR-CP-04 with A (CP19-07 equivalent search): VERIFYING tasks get VERIFICATION checkpoints.

Before: nothing in production wrote the VERIFICATION scope, so a VERIFYING task never had a checkpoint and K2 T07 from
VERIFYING was refused for good by ``checkpoint_current`` ("no verification checkpoint for the task").

Now: the verification controller (port ``checkpoint`` = A's Checkpoints.write, composed by the verification plane)
writes one after each worker turn for every VERIFYING task whose latest one is missing or behind the task, with the
completed levels and evidence ids of the controller's own obligation set of the current run and the digest of the
verification job; a task whose checkpoint is current gets none."""
from __future__ import annotations

import pytest

from asmh.core.api import thaw
from asmh.core.transitions import Command
from asmh.verify.api import checkpoint_verifying, verification_checkpoint
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_build_jobs import Build

SCHED = {"id": "asmh-scheduler", "kind": "service"}
CTL = "asmh-verification-controller"


def test_the_facts_come_only_from_the_controllers_record_of_the_current_run():
    obs = {"by": CTL, "run_id": "run_1", "levels": [2, 1], "observed": [{"evidence_id": "e2"}, {"evidence_id": "e1"},
                                                                       {"obligation_id": "x"}]}
    job = {"by": CTL, "run_id": "run_1", "candidate": "c" * 40, "suite": {"suite_id": "s"}}
    ctx, f = verification_checkpoint({"id": "t", "current_run_id": "run_1", "obligation_set": obs,
                                      "verification_job": job})
    assert f == {"completed_levels": [1, 2], "evidence_ids": ["e1", "e2"]} and ctx.startswith("sha256:")
    for d in ({"current_run_id": "run_2", "obligation_set": obs}, {"current_run_id": "run_1",
                                                                  "obligation_set": dict(obs, by="builder")}):
        assert verification_checkpoint(dict(d, id="t"))[1] == {"completed_levels": [], "evidence_ids": []}
    other = verification_checkpoint({"id": "t", "current_run_id": "run_1", "verification_job": dict(job, candidate="d" * 40)})
    assert other[0] != ctx                                                       # bound to what is being verified


@pytest.fixture
def b(producer, verifier, tmp_path):  # noqa: F811
    x = Build(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def _t07(b):
    t = b.p.proj("task", b.task)
    return [str(f) for f in b.p.eng.check(Command("task", b.task, "T07", t.version, SCHED, "T07:probe", b.p.prj))]


def test_a_verifying_task_gets_a_current_checkpoint_and_t07_is_no_longer_refused_for_it(b):
    b.design()
    assert b.p.state("task", b.task) == "VERIFYING"
    (act,) = b.vc.work(b.p.prj, build_job=lambda r: None)                    # waits: the task stays VERIFYING
    assert act["action"] == "WAITING" and b.vc.checkpoint_report == []
    assert any("checkpoint" in f for f in _t07(b))                           # before: no port, no checkpoint
    b.vc.checkpoint = b.p.cp.checkpoints.write
    b.vc.work(b.p.prj, build_job=lambda r: None)
    assert b.vc.checkpoint_report == [{"task": b.task, "action": "WRITTEN", "seq": 1}]
    assert not any("checkpoint" in f for f in _t07(b))
    b.vc.work(b.p.prj, build_job=lambda r: None)                               # nothing changed: no new checkpoint
    assert b.vc.checkpoint_report == [{"task": b.task, "action": "CURRENT", "seq": 1}]
    t = b.p.proj("task", b.task)                                               # the task changes: the next turn
    b.p.eng.record_data("task", b.task, {"note_for_test": 1}, expected_version=t.version, project_id=b.p.prj,
                        actor={"id": CTL, "kind": "service"}, note="test: task changed")
    assert any("checkpoint" in f for f in _t07(b))
    assert checkpoint_verifying(b.p.eng, b.p.cp.checkpoints.write, b.p.prj) == [
        {"task": b.task, "action": "WRITTEN", "seq": 2}]
    with b.p.eng.store.read() as u:
        cps = [thaw(p.data) for p in u.projections.list("record:checkpoint") if p.data.get("key") == b.task]
    assert {c["scope"] for c in cps} == {"VERIFICATION"}
    assert all(c["verification"] == {"completed_levels": [], "evidence_ids": []} for c in cps)


def test_a_task_that_left_verifying_gets_no_verification_checkpoint(b):
    b.design()
    b.vc.checkpoint = b.p.cp.checkpoints.write
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12" and b.p.state("task", b.task) == "SUCCEEDED"
    assert b.vc.checkpoint_report == []
