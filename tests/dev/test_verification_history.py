"""Checkpoint 16 review CP16-01 (resolver side): the isolation a trial claims for verification comes from the
project's COMPLETE verification execution history, never from the current task projections alone.

`asmh.evals.results.verification_history` reads D's immutable record:verification_attempt history from the event log
(every version and its writer), B's evidence store (every signed verification evidence must belong to exactly one
recorded attempt) and the current verification jobs and observation sets (each must name its own task's recorded
attempt). Real components: A's engine and control plane, B's signer and evidence store, D's VerificationController
and VerifierService on the isolated Docker executor. The one stand-in is D's `LabelledExecutor` (the Docker executor
under a MICROVM *label*): a later "MICROVM" verification that, on main af97e7a, made the trial's only visible
verification look MICROVM and hid the earlier container execution.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import NotFound, new_id, record_digest, thaw
from asmh.evals import results
from asmh.verify import api as V
from asmh.verify.attempts import RECORD, finish_attempt, recover_attempts, start_attempt
from asmh.verify.service import VerifierService
from tests.dev import test_verify_service as TVS
from tests.dev.test_verification_attempts import CTL, LabelledExecutor
from tests.dev.test_verify_flow import SUITE, Flow, signing  # noqa: F401,F811
from tests.dev.test_verify_service import needs_grader


def plane(f):
    return SimpleNamespace(engine=f.e, store=f.e.store, evidence_store_of=lambda pid: f.store)


def history(f, store="default"):
    return results.verification_history(plane(f), f.prj, f.store if store == "default" else store)


def job(f):
    return thaw(f.p.proj("task", f.task).data["verification_job"])


def container_then_microvm(tmp_path, signing):
    """Two executed attempts of one task: the isolated Docker executor, then the MICROVM-labelled one."""
    f = Flow(tmp_path, signing)
    f.verify(tmp_path)
    first = job(f)["attempt_id"]
    f.vc.verifier = VerifierService(LabelledExecutor(), TVS.store(), tmp_path / "work")
    f.verify(tmp_path)
    return f, first, job(f)["attempt_id"]


class Withholding:
    """B's evidence store with some evidence ids gone (lost or never stored)."""

    def __init__(self, store, gone):
        self.store, self.gone = store, set(gone)

    def get(self, eid):
        if eid in self.gone:
            raise NotFound(f"evidence {eid} not found")
        return self.store.get(eid)

    def all_evidence(self):
        return [r for r in self.store.all_evidence() if r["id"] not in self.gone]


@needs_grader
def test_an_earlier_container_verification_never_disappears_behind_a_later_microvm_one(tmp_path, signing):
    f, first, second = container_then_microvm(tmp_path, signing)
    # the original defect: the current job and observation set alone resolve as MICROVM
    obs = thaw(f.p.proj("task", f.task).data["obligation_set"])
    assert results._verification_isolation(plane(f), f.prj, f.store, job(f), obs, V.isolation_of) == "MICROVM"
    h = history(f)
    assert h["detail"][f"attempt:{first}"] == "CONTAINER_NOT_MICROVM"
    assert h["detail"][f"attempt:{second}"] == "MICROVM" and h["detail"][f"verification:{f.task}"] == "MICROVM"
    assert [a["id"] for a in h["attempts"]] == [first, second]
    # the resolver's trial state carries the whole history, so the trial never resolves as MICROVM
    with pytest.MonkeyPatch.context() as m:
        m.setattr(results, "_run_isolation_records", lambda u, pid: {})
        st = results.trial_state(plane(f), f.prj)
    assert "CONTAINER_NOT_MICROVM" in st["isolation"] and st["isolation"] != ["MICROVM"]
    assert st["verification_history"]["digest"] == h["digest"]


@needs_grader
def test_missing_historical_verification_evidence_is_never_compliant(tmp_path, signing):
    f, first, second = container_then_microvm(tmp_path, signing)
    a1 = next(a for a in V.attempts_of(f.e, f.prj) if a["id"] == first)
    gone = set(a1["data"]["evidence_ids"].values())
    h = history(f, Withholding(f.store, gone))
    assert h["detail"][f"attempt:{first}"].startswith("UNAUTHENTICATED:signed evidence of the attempt")
    assert h["detail"][f"attempt:{second}"] == "MICROVM"
    assert history(f, None)["detail"][f"attempt:{second}"].startswith("UNAUTHENTICATED")    # no store at all


@needs_grader
def test_a_forged_executor_identity_or_attempt_record_is_unauthenticated(tmp_path, signing):
    f = Flow(tmp_path, signing)
    f.verify(tmp_path)
    real = next(iter(V.attempts_of(f.e, f.prj)))["data"]
    # 1. an attempt written by anyone but the verification controller, claiming a MICROVM execution
    forged = {**real, "isolation": "MICROVM", "executor": {**real["executor"], "isolation": "MICROVM"}}
    forged["environment_digest"] = record_digest(forged["executor"])
    f.e.put_record(RECORD, new_id("art"), {**forged, "status": "STARTED"}, project_id=f.prj,
                   actor={"id": "builder", "kind": "agent_role"}, idempotency_key="forged")
    h = history(f)
    forged_keys = [k for k, v in h["detail"].items() if k.startswith("attempt:") and "not the verification" in v]
    assert forged_keys, h["detail"]
    # 2. a controller-written attempt whose executor identity was edited to MICROVM: its evidence binds the real
    # environment and no executor identity is registered for the edited one
    a2 = start_attempt(f.e, f.prj, subject={"kind": "task", "id": f.task}, run_id="run_a",
                         candidate=real["candidate"], clock=lambda: "2026-12-14T09:00:00Z")
    finish_attempt(f.e, f.prj, a2, "EXECUTED", clock=lambda: "2026-12-14T09:01:00Z",
                     executor=forged["executor"], evidence_ids=real["evidence_ids"], outcome="PASS")
    h = history(f)
    assert h["detail"][f"attempt:{a2}"].startswith("UNAUTHENTICATED"), h["detail"]


@needs_grader
def test_a_replaced_or_stale_observation_set_is_refused(tmp_path, signing):
    f, first, second = container_then_microvm(tmp_path, signing)
    stale = thaw(f.p.proj("task", f.task).data["obligation_set"])
    stale["attempt_id"] = first                       # the earlier attempt's observations put back as current
    f.e.record_data("task", f.task, {"obligation_set": stale}, project_id=f.prj, actor=dict(CTL),
                    expected_version=f.p.proj("task", f.task).version, note="stale observation set")
    h = history(f)
    assert "replaced or stale" in h["detail"][f"verification:{f.task}"]


@needs_grader
def test_verification_retries_after_a_restart_keep_the_interrupted_attempt(tmp_path, signing):
    f = Flow(tmp_path, signing)
    clock = lambda: "2026-12-14T09:00:00Z"                                   # noqa: E731
    # the controller crashed after committing STARTED: the launch cannot be ruled out
    crashed = start_attempt(f.e, f.prj, subject={"kind": "task", "id": f.task}, run_id="run_a",
                              candidate="c" * 40, clock=clock)
    assert "never finished" in history(f)["detail"][f"attempt:{crashed}"]
    assert crashed in recover_attempts(f.e, f.prj, kind="task", clock=clock)
    f.verify(tmp_path)                                                      # the retry succeeds
    h = history(f)
    assert "names no executor identity" in h["detail"][f"attempt:{crashed}"]
    assert h["detail"][f"verification:{f.task}"] == "CONTAINER_NOT_MICROVM"
    assert len(h["attempts"]) == 2


@needs_grader
def test_duplicate_or_wrongly_associated_attempts_and_unclaimed_evidence_are_refused(tmp_path, signing):
    f = Flow(tmp_path, signing)
    run = f.verify(tmp_path)
    clock = lambda: "2026-12-14T09:00:00Z"                                   # noqa: E731
    real = next(iter(V.attempts_of(f.e, f.prj)))
    # evidence published outside any attempt (the crash after publish and before EXECUTED)
    extra = f.vc.publisher.publish(run, requirement_versions={TVS.REQ: 1}, suite=SUITE)
    h = history(f)
    assert all("no recorded attempt" in h["detail"][f"evidence:{e}"] for e in extra.values())
    # the same evidence claimed by a second attempt
    dup = start_attempt(f.e, f.prj, subject={"kind": "task", "id": f.task}, run_id="run_a",
                          candidate=real["data"]["candidate"], clock=clock)
    finish_attempt(f.e, f.prj, dup, "EXECUTED", clock=clock, executor=real["data"]["executor"],
                     evidence_ids=real["data"]["evidence_ids"], outcome="PASS")
    h = history(f)
    assert any("claimed by attempts" in v for k, v in h["detail"].items() if k.startswith("evidence:"))
    # the job names an attempt of another subject
    other = start_attempt(f.e, f.prj, subject={"kind": "system_request", "id": "art_x"}, run_id="run_a",
                            candidate=real["data"]["candidate"], clock=clock)
    f.e.record_data("task", f.task, {"verification_job": {**job(f), "attempt_id": other}}, project_id=f.prj,
                    actor=dict(CTL), expected_version=f.p.proj("task", f.task).version, note="job re-pointed")
    assert history(f)["detail"][f"verification:{f.task}"].startswith("UNAUTHENTICATED")


@needs_grader
def test_an_attempt_that_never_executed_is_listed_but_carries_no_execution(tmp_path, signing):
    f = Flow(tmp_path, signing)
    clock = lambda: "2026-12-14T09:00:00Z"                                   # noqa: E731
    a = start_attempt(f.e, f.prj, subject={"kind": "task", "id": f.task}, run_id="run_a", candidate="c" * 40,
                        clock=clock)
    finish_attempt(f.e, f.prj, a, "NOT_EXECUTED", clock=clock, reason="before the verifier was called: Conflict")
    f.verify(tmp_path)
    h = history(f)
    assert f"attempt:{a}" not in h["detail"] and [x["status"] for x in h["attempts"]][0] == "NOT_EXECUTED"
    assert set(v for k, v in h["detail"].items()) == {"CONTAINER_NOT_MICROVM"}


@needs_grader
def test_an_aborted_attempt_declaring_microvm_without_a_registered_executor_is_unauthenticated(tmp_path, signing):
    """Checkpoint 17 review CP17-02: on main f1704c8 `_attempt_isolation` returned an ABORTED attempt's OWN declared
    isolation when no executor identity was registered for its environment (registered UNDECLARED), so an aborted
    attempt naming {"isolation": "MICROVM"} counted as MICROVM. The class now comes only from the registered identity:
    an executed or possibly executed attempt with an unregistered executor is unauthenticated, and only a proven
    NOT_EXECUTED attempt carries no isolation."""
    f = Flow(tmp_path, signing)
    clock = lambda: "2026-12-14T20:00:00Z"                                   # noqa: E731
    a = start_attempt(f.e, f.prj, subject={"kind": "task", "id": f.task}, run_id="run_a", candidate="c" * 40,
                      clock=clock)
    finish_attempt(f.e, f.prj, a, "ABORTED", clock=clock, reason="verifier raised after launch",
                   executor={"executor": "unregistered-firecracker", "isolation": "MICROVM", "kernel": "k" * 8})
    (rec,) = [x for x in V.attempts_of(f.e, f.prj) if x["id"] == a]
    assert rec["problems"] == [] and rec["data"]["isolation"] == "MICROVM"          # well-formed and declares MICROVM
    assert V.isolation_of(f.e, f.prj, rec["data"]["environment_digest"]) == "UNDECLARED"
    cls = history(f)["detail"][f"attempt:{a}"]
    assert cls.startswith("UNAUTHENTICATED") and "no registered identity" in cls, cls
    # the same declaration on an EXECUTED attempt is refused the same way (no class from the declaration alone)
    b = start_attempt(f.e, f.prj, subject={"kind": "task", "id": f.task}, run_id="run_a", candidate="c" * 40,
                      clock=clock)
    finish_attempt(f.e, f.prj, b, "EXECUTED", clock=clock, outcome="PASS", evidence_ids={},
                   executor={"executor": "unregistered-firecracker", "isolation": "MICROVM", "kernel": "k" * 8})
    assert history(f)["detail"][f"attempt:{b}"].startswith("UNAUTHENTICATED")


@needs_grader
def test_attempt_evidence_of_another_candidate_or_obligation_is_refused(tmp_path, signing):
    """CP17-02: historical signed evidence is bound to the exact attempt: its project, candidate and environment (and
    its obligation where the record names one, K5 obligation_id). A real record claimed by an attempt of ANOTHER
    candidate is unauthenticated even when the original attempt no longer claims it."""
    f = Flow(tmp_path, signing)
    f.verify(tmp_path)
    real = next(iter(V.attempts_of(f.e, f.prj)))
    clock = lambda: "2026-12-14T20:00:00Z"                                   # noqa: E731
    (ob, eid), = list(real["data"]["evidence_ids"].items())[:1]
    other = start_attempt(f.e, f.prj, subject={"kind": "task", "id": f.task}, run_id="run_b", candidate="d" * 40,
                          clock=clock)
    finish_attempt(f.e, f.prj, other, "EXECUTED", clock=clock, outcome="PASS", executor=real["data"]["executor"],
                   evidence_ids={ob: eid})
    det = history(f)["detail"]
    assert "not bound to this attempt (CP18-07)" in det[f"attempt:{other}"], det[f"attempt:{other}"]


def test_signed_evidence_binds_an_attempt_only_through_its_own_signed_obligation():
    """CP17-02 (D cp24e signs obligation_id into every evidence record): evidence naming no obligation, or another
    one, binds no attempt; so does evidence of another project, environment or candidate."""
    from asmh.evals.results import _evidence_binding_problem as bind
    rec = {"project_id": "prj_a", "environment_digest": "sha256:" + "e" * 64, "obligation_id": "obl_1",
           "subject": {"source_commit": "c" * 40}}
    kw = dict(project_id="prj_a", obligation_id="obl_1", env="sha256:" + "e" * 64, candidate="c" * 40)
    assert bind(rec, **kw) is None
    assert "names no obligation" in bind({k: v for k, v in rec.items() if k != "obligation_id"}, **kw)
    assert "obligation obl_2" in bind({**rec, "obligation_id": "obl_2"}, **kw)
    assert "project" in bind({**rec, "project_id": "prj_b"}, **kw)
    assert "environment" in bind({**rec, "environment_digest": "sha256:" + "f" * 64}, **kw)
    assert "candidate" in bind({**rec, "subject": {"source_commit": "d" * 40}}, **kw)


def test_a_per_criterion_record_binds_an_attempt_only_under_its_own_obligation_and_criterion():
    """Run 32 (D cp40): an attempt lists one record per criterion its obligation covers, the other criteria under the
    key "<obligation>#<criterion>". Such a record binds the attempt only when it is signed for that obligation AND that
    criterion; the EXIT history refused every one of them before (trial isolation detail UNAUTHENTICATED)."""
    from asmh.evals.results import _evidence_binding_problem as bind
    rec = {"project_id": "prj_a", "environment_digest": "sha256:" + "e" * 64, "obligation_id": "obl_1",
           "subject": {"source_commit": "c" * 40, "requirement": {"criterion_id": "req_x.AC2"}}}
    kw = dict(project_id="prj_a", env="sha256:" + "e" * 64, candidate="c" * 40)
    assert bind(rec, obligation_id="obl_1#req_x.AC2", **kw) is None
    assert "criterion req_x.AC3" in bind(rec, obligation_id="obl_1#req_x.AC3", **kw)
    assert "obligation obl_1, not obl_2" in bind(rec, obligation_id="obl_2#req_x.AC2", **kw)
    no_crit = {**rec, "subject": {"source_commit": "c" * 40}}
    assert "criterion req_x.AC2" in bind(no_crit, obligation_id="obl_1#req_x.AC2", **kw)
