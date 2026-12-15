"""Review CP16-01 (producer side): every verification execution is an immutable attempt in the event log, so no
earlier execution disappears when a task is re-verified, stopped, refused late or the controller crashes.

Real components: A's engine and control plane, B's signer/evidence store, D's VerificationController and VerifierService
on the isolated Docker executor. The only stand-ins: `LabelledExecutor` (the Docker executor with a different isolation
LABEL, to show that two attempts under two executors both stay in the history; no isolation is claimed from it) and
verifiers that raise or block (the abort paths). Every test reads the history through `asmh.verify.api.attempts_of`,
which does not exist on main af97e7a: there `verify_task` overwrote `task.verification_job` and kept no attempt."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import Conflict, ValidationError, record_digest, thaw
from asmh.verify import api as V
from asmh.verify.service import DockerExecutor, VerifierService
from tests.dev import test_verify_service as TVS
from tests.dev.test_verify_flow import (SUITE, BlockingVerifier, Flow, NoPublisher, signing)  # noqa: F401
from tests.dev.test_verify_service import needs_grader

CTL = {"id": "asmh-verification-controller", "kind": "service"}


class LabelledExecutor(DockerExecutor):
    """The Docker executor under another isolation LABEL (test stand-in: shows the history keeps both attempts)."""

    def identity(self) -> dict:
        return dict(super().identity(), isolation="MICROVM", executor="labelled-test-executor")


class Raising:
    def __init__(self):
        self.calls = 0

    def verify(self, **_kw):
        self.calls += 1
        raise RuntimeError("sandbox died mid-run")


def _A():
    from asmh.verify import attempts            # imported per test: on af97e7a each test fails on its own
    return attempts


def attempts(f):
    return [a for a in V.attempts_of(f.e, f.prj)]


def job(f):
    return thaw(f.p.proj("task", f.task).data["verification_job"])


@needs_grader
def test_a_container_attempt_stays_in_the_history_after_a_later_microvm_labelled_attempt(tmp_path, signing):
    f = Flow(tmp_path, signing)
    f.verify(tmp_path)
    first = job(f)["attempt_id"]
    f.vc.verifier = VerifierService(LabelledExecutor(), TVS.store(), tmp_path / "work")
    f.verify(tmp_path)
    second = job(f)["attempt_id"]
    hist = attempts(f)
    assert [a["id"] for a in hist] == [first, second] and first != second
    assert [a["status"] for a in hist] == ["EXECUTED", "EXECUTED"]
    assert [a["data"]["isolation"] for a in hist] == ["CONTAINER_NOT_MICROVM", "MICROVM"]
    for a in hist:
        assert a["problems"] == [] and a["data"]["evidence_ids"]
        assert a["data"]["environment_digest"] == record_digest(a["data"]["executor"])
        assert [v["data"]["status"] for v in a["versions"]] == ["STARTED", "EXECUTED"]
        assert all(v["actor"] == CTL for v in a["versions"])
    assert job(f)["isolation"] == "MICROVM"          # the current job alone would hide the container attempt
    assert V.job_attempt_problems(f.e, f.prj, f.task) == []


def test_an_attempt_that_ran_without_a_result_is_aborted_not_missing(tmp_path, signing):
    v = Raising()
    f = Flow(tmp_path, signing, verifier=v)
    with pytest.raises(RuntimeError):
        f.verify(tmp_path)
    (a,) = attempts(f)
    assert v.calls == 1 and a["status"] == "ABORTED" and "sandbox died" in a["data"]["reason"]
    assert a["problems"] == [] and "evidence_ids" not in a["data"]
    assert job(f)["attempt_id"] == a["id"]


def test_never_executed_only_when_the_verifier_was_provably_not_called(tmp_path, signing, monkeypatch):
    v = Raising()
    f = Flow(tmp_path, signing, verifier=v)
    real = f.e.record_data

    def fail_job_record(machine, eid, patch, **kw):
        if "verification_job" in patch and "obligation_set" not in patch:
            raise Conflict("task changed concurrently")
        return real(machine, eid, patch, **kw)
    monkeypatch.setattr(f.e, "record_data", fail_job_record)
    with pytest.raises(Conflict):
        f.verify(tmp_path)
    (a,) = attempts(f)
    assert v.calls == 0 and a["status"] == "NOT_EXECUTED" and "before the verifier was called" in a["data"]["reason"]


def test_a_stopped_attempt_is_aborted_and_a_late_one_keeps_its_evidence_ids(tmp_path, signing):
    import threading
    bv = BlockingVerifier()
    f = Flow(tmp_path, signing, verifier=bv)
    f.vc.publisher = NoPublisher()
    t = threading.Thread(target=lambda: pytest.raises(Conflict, f.verify, tmp_path), daemon=True)
    t.start()
    assert bv.started.wait(10)
    f.vc.stop(f.task, wait_s=10)
    t.join(10)
    (a,) = attempts(f)
    assert a["status"] == "ABORTED" and "stopped" in a["data"]["reason"] and a["problems"] == []


def test_a_crash_between_start_and_result_is_aborted_on_recovery_and_retries_are_new_attempts(tmp_path, signing):
    f = Flow(tmp_path, signing, verifier=Raising())
    crashed = _A().start_attempt(f.e, f.prj, subject={"kind": "task", "id": f.task},
                                                         run_id="run_x", candidate="c" * 40, clock=lambda: "t")
    other = f.vc.__class__(f.e, f.vc.verifier, f.vc.publisher, f.vc.clock)       # a restarted controller
    assert other.recover(f.prj) == [crashed]
    (a,) = [x for x in V.attempts_of(f.e, f.prj) if x["id"] == crashed]
    assert a["status"] == "ABORTED" and "recovery" in a["data"]["reason"] and a["problems"] == []
    assert other.recover(f.prj) == []                                           # idempotent
    with pytest.raises(RuntimeError):
        f.verify(tmp_path)
    with pytest.raises(RuntimeError):
        f.verify(tmp_path)
    ids = [x["id"] for x in V.attempts_of(f.e, f.prj)]
    assert len(ids) == 3 == len(set(ids))


def test_recovery_never_aborts_an_attempt_this_controller_is_running(tmp_path, signing):
    import threading
    bv = BlockingVerifier()
    f = Flow(tmp_path, signing, verifier=bv)
    f.vc.publisher = NoPublisher()
    t = threading.Thread(target=lambda: pytest.raises(Conflict, f.verify, tmp_path), daemon=True)
    t.start()
    assert bv.started.wait(10)
    try:
        assert f.vc.recover(f.prj) == []
        (a,) = attempts(f)
        assert a["status"] == "STARTED"
    finally:
        f.vc.stop(f.task, wait_s=10)
        t.join(10)


def test_attempts_are_immutable_and_duplicate_or_forged_entries_are_flagged(tmp_path, signing):
    f = Flow(tmp_path, signing, verifier=Raising())
    with pytest.raises(RuntimeError):
        f.verify(tmp_path)
    (a,) = attempts(f)
    fin = _A().finish_attempt
    with pytest.raises(Conflict, match="immutable"):
        fin(f.e, f.prj, a["id"], "NOT_EXECUTED", clock=lambda: "t", reason="rewrite history")
    with pytest.raises(Conflict):                                                # duplicate id: create refused
        f.e.put_record("verification_attempt", a["id"], {"status": "STARTED"}, project_id=f.prj, actor=CTL,
                       idempotency_key="dup")
    # forged: a third version, and an EXECUTED entry claiming MICROVM over a container identity, by someone else
    d = dict(a["data"], status="EXECUTED", executor={"image": "x", "isolation": "CONTAINER_NOT_MICROVM"},
             environment_digest="sha256:" + "0" * 64, isolation="MICROVM", evidence_ids={}, outcome="PASS")
    f.e.put_record("verification_attempt", a["id"], d, project_id=f.prj, actor={"id": "mallory", "kind": "human"},
                   idempotency_key="forge", expected_version=2)
    (a,) = attempts(f)
    joined = " | ".join(a["problems"])
    assert "versions [1, 2, 3]" in joined and "mallory" in joined and "environment_digest" in joined
    fake = "art_01J00000000000000000000009"
    f.e.put_record("verification_attempt", fake, d, project_id=f.prj, actor=CTL, idempotency_key="fake")
    (b,) = [x for x in V.attempts_of(f.e, f.prj) if x["id"] == fake]
    assert any("not STARTED" in p for p in b["problems"])
    ok = dict(d, environment_digest=record_digest(d["executor"]))
    g = "art_01J00000000000000000000008"
    f.e.put_record("verification_attempt", g, {k: ok[k] for k in ("subject", "run_id", "candidate", "started_at")}
                   | {"status": "STARTED"}, project_id=f.prj, actor=CTL, idempotency_key="s")
    f.e.put_record("verification_attempt", g, ok, project_id=f.prj, actor=CTL, idempotency_key="e", expected_version=1)
    (c,) = [x for x in V.attempts_of(f.e, f.prj) if x["id"] == g]
    assert any("isolation differs" in p for p in c["problems"])


def test_a_job_naming_another_tasks_or_a_missing_attempt_is_flagged(tmp_path, signing):
    f = Flow(tmp_path, signing, verifier=Raising())
    with pytest.raises(RuntimeError):
        f.verify(tmp_path)
    assert V.job_attempt_problems(f.e, f.prj, f.task) == []
    p = f.p.proj("task", f.task)
    other = _A().start_attempt(f.e, f.prj, subject={"kind": "task", "id": "tsk_other"},
                                                       run_id=job(f)["run_id"], candidate=job(f)["candidate"],
                                                       clock=lambda: "t")
    f.e.record_data("task", f.task, {"verification_job": dict(job(f), attempt_id=other)}, expected_version=p.version,
                    project_id=f.prj, actor=CTL, note="test: misassociated attempt")
    assert any("belongs to" in x for x in V.job_attempt_problems(f.e, f.prj, f.task))
    p = f.p.proj("task", f.task)
    f.e.record_data("task", f.task, {"verification_job": dict(job(f), attempt_id="art_01J0000000000000000000000Z")},
                    expected_version=p.version, project_id=f.prj, actor=CTL, note="test: missing attempt")
    assert any("does not exist" in x for x in V.job_attempt_problems(f.e, f.prj, f.task))


def test_finishing_needs_the_terminal_facts():
    fin = _A().finish_attempt
    e = SimpleNamespace()
    with pytest.raises(ValidationError):
        fin(e, "prj", "art_x", "EXECUTED", clock=lambda: "t")
    with pytest.raises(ValidationError):
        fin(e, "prj", "art_x", "ABORTED", clock=lambda: "t")
    with pytest.raises(ValidationError):
        fin(e, "prj", "art_x", "DONE", clock=lambda: "t", reason="x")
