"""Real-model run 36: the trace maintainer links ``implements`` for an interface only from a controller observation of
an obligation, and the CLI-only criteria (install, build) are verified by the product-validation journey, which left a
signed record but no observation, so P10 refused. A PASSing merge session now also records, per CLI-only record, a
CONTROLLER_OBSERVED PASS observation of its CLI-only obligation in the task's controller-recorded obligation set (verified
candidate, default launch; idempotent). Negative: nothing is observed when nothing was signed (FAILed journey, failed
candidate-alone comparison) or when the task has no controller-recorded obligation set; T12's expected set is untouched."""
from __future__ import annotations

import pytest

from asmh.core.api import thaw
from asmh.verify.jobs import CONTROLLER
from tests.dev import test_installer_state as IS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_run32_cli_journey_evidence import World


@pytest.fixture
def w(producer, verifier, tmp_path):  # noqa: F811
    x = World(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def _obs(w):
    return thaw(w.p.proj("task", w.task).data.get("obligation_set"))


@IS.needs_grader
def test_a_signed_cli_only_record_gets_one_controller_observation(w):
    w.register()
    snap = w.snapshot()
    w.verified(snap)
    before = _obs(w)
    s = w.session(snap)
    ids, why = w.pv.publish_cli_evidence(w.p.prj, s, candidate=snap.commit, task_id=w.task)
    assert why == [] and len(ids) == 1
    o = _obs(w)
    assert o["observed"] == [{"obligation_id": "TO-PKG", "evidence_id": ids[0], "outcome": "PASS", "current": True,
                              "channel": "CONTROLLER_OBSERVED", "candidate": snap.commit}]
    assert "launch_configuration_digest" not in o["observed"][0]                 # default launch
    assert o["expected"] == before["expected"] and o["by"] == CONTROLLER["id"]   # T12's set is untouched
    (rec,) = w.records()
    assert rec["subject"]["source_commit"] == o["observed"][0]["candidate"]
    # idempotent: read again, no second observation
    w.pv.publish_cli_evidence(w.p.prj, s, candidate=snap.commit, task_id=w.task)
    assert len(_obs(w)["observed"]) == 1


@IS.needs_grader
def test_nothing_is_observed_when_the_journey_failed(w):
    w.register()
    snap = w.snapshot("writes_nothing")
    w.verified(snap)
    s = w.session(snap)
    ids, why = w.pv.publish_cli_evidence(w.p.prj, s, candidate=snap.commit, task_id=w.task)
    assert ids == [] and why and _obs(w)["observed"] == []


@IS.needs_grader
def test_a_task_without_a_controller_obligation_set_gets_no_observation(w):
    w.register()
    snap = w.snapshot()
    w.verified(snap)
    t = w.p.proj("task", w.task)
    w.p.eng.record_data("task", w.task, {"obligation_set": dict(_obs(w), by="builder")}, expected_version=t.version,
                        project_id=w.p.prj, actor=dict(CONTROLLER), note="test: a set not recorded by the controller")
    s = w.session(snap)
    ids, why = w.pv.publish_cli_evidence(w.p.prj, s, candidate=snap.commit, task_id=w.task)
    assert len(ids) == 1 and any("no obligation set recorded by the verification controller" in x for x in why)
    assert _obs(w)["observed"] == []
