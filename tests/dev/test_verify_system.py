"""System-level verification (K2 P10 effect verification.enqueue(system), P12 system_evidence_current, P11
system_verification_failed) on A's composed plane: after the build task SUCCEEDED, SystemVerification runs the protected
suite of every in-scope criterion against the integrated candidate in the isolated Docker verifier, signs the evidence into
B's store and records record:system_verification; system_evidence is the reader for A's system_evidence_current port:
CURRENT PASS outcomes, STALE once the suite changes. (P10 itself still waits on B's trace links, so the request-driven
path is covered by pending()'s state rule and exercised end to end at the checkpoint.)"""
from __future__ import annotations

import pytest

from asmh.core.api import Conflict, ReadView, thaw
from asmh.thread.api import evidence_status
from asmh.verify.api import SystemVerification, system_evidence, system_failed, system_jobs
from asmh.verify.protected_store import CONTROLLER
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_build_jobs import POLICY, PRODUCT, Build
from tests.dev.test_verify_service import needs_grader

REQUEST = "art_01J00000000000000000000042"


@pytest.fixture
def s(producer, verifier, tmp_path):  # noqa: F811
    b = Build(producer, verifier, tmp_path)
    b.design()
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12", act
    b.sys = SystemVerification(b.p.eng, b.verifier, b.vc.publisher, b.p.clock.iso)
    b.read = system_evidence(evidence_store_of=b.evidence.store, protected_store_of=lambda pid: b.store,
                             evidence_status=evidence_status, policy_digest_of=lambda pid: POLICY["digest"],
                             # checkpoint 23 Fverify-03 setup: the live environment (the executor's identity now)
                             environment_digest_of=b.versions_env)
    b.sjobs = system_jobs(b.p.eng, repo_of=lambda pid: b.repo, product_of=lambda pid: PRODUCT,
                          protected_store_of=lambda pid: b.store)
    yield b
    b.evidence.close()


def outcomes(b):
    with b.p.store.read() as u:
        return b.read(ReadView(u), b.p.prj)


@needs_grader
def test_the_system_plan_carries_the_security_trigger_into_its_record(s):
    """V-IB-03, VER-06: the system job asks the same trigger as a task's job, and the attempt keeps the reason either way."""
    req = {"request_id": REQUEST, "subject": {"machine": "project", "id": s.p.prj}}
    kw = s.sjobs(req)
    assert kw["plan"].security_relevant is False and "no threat model" in kw["plan"].security_reason
    rec = s.sys.verify(s.p.prj, REQUEST, **kw)
    assert rec["level_selection"] == {"levels": [2], "security_relevant": False, "reason": kw["plan"].security_reason}
    with s.p.store.read() as u:
        kept = [thaw(a.data["level_selection"]) for a in u.projections.list("record:verification_attempt") if a.data.get("level_selection")]
    assert rec["level_selection"] in kept and len(kept) == 2                                    # the task's run and the system's
    from tests.dev.test_threat_model import model
    from tests.dev.test_verify_build_jobs import _security_model
    _security_model(s, model(project_id=s.p.prj))
    plan = s.sjobs(req)["plan"]
    assert plan.security_relevant is True and plan.security_reason


@needs_grader
def test_system_run_signs_current_pass_evidence_for_every_in_scope_criterion(s):
    assert outcomes(s) == []                                           # no system verification yet: P12 refuses
    kw = s.sjobs({"request_id": REQUEST, "subject": {"machine": "project", "id": s.p.prj}})
    assert kw["candidate"] == s.sha and kw["plan"].criteria == (s.crit,) and kw["plan"].task_kind == "SYSTEM"
    rec = s.sys.verify(s.p.prj, REQUEST, **kw)
    assert rec["outcome"] == "PASS" and rec["candidate"] == s.sha and set(rec["evidence"]) == {"TO-ADD"}
    assert rec["by"] == CONTROLLER["id"] and not rec["criteria_without_evidence"]
    assert outcomes(s) == ["PASS"]                                     # system_evidence_current holds
    with s.p.store.read() as u:
        assert not system_failed(ReadView(u), s.p.prj)
    with pytest.raises(Conflict):
        s.sys.verify(s.p.prj, REQUEST, **kw)                           # one record per request
    rec2 = TVS.ptest(s.crit, b"def test_more():\n    assert True\n", "TO-ADD")
    rec2.update(project_id=s.p.prj, requirement={"id": s.rid, "version": 1})
    s.store.admit(CONTROLLER, rec2, b"def test_more():\n    assert True\n", critical=False, approved_criteria=[s.crit],
                  obligation={"id": "TO-ADD", "criteria": [s.crit], "contract": {"polarity": "POSITIVE"}})
    assert outcomes(s) == ["STALE"]                                    # the suite in force changed: no longer CURRENT


@needs_grader
def test_a_failing_integrated_candidate_is_a_failed_system_verification(s):
    repo, sha = TVS.make_repo(s.repo.parent / "bad", "def add(a, b):\n    return a - b\n",
                              {"server.py": TVI.SERVER % {"probes": [], "skew": 0}})
    kw = s.sjobs({"request_id": REQUEST, "subject": {"machine": "project", "id": s.p.prj}})
    rec = s.sys.verify(s.p.prj, REQUEST, **dict(kw, candidate=sha, repo=repo))
    # the record and its signed evidence; the record verified a commit that is not the integrated candidate (the fixture
    # passes another commit), which the P12 reader names too (cp22 Fverify-01)
    assert rec["outcome"] == "FAIL" and outcomes(s) == ["FAIL", "NOT_CURRENT_CANDIDATE", "FAIL"]
    with s.p.store.read() as u:
        assert system_failed(ReadView(u), s.p.prj)                     # P11: repairable, back to IMPLEMENTATION


def test_requests_wait_outside_verification_and_without_inputs(s):
    assert s.p.state("project", s.p.prj) != "VERIFICATION" and s.sys.pending(s.p.prj) == []
    assert s.sys.work(s.p.prj, system_job=s.sjobs) == []
    none = system_jobs(s.p.eng, repo_of=lambda pid: None, product_of=lambda pid: PRODUCT, protected_store_of=lambda pid: s.store)
    assert none({"request_id": REQUEST, "subject": {"machine": "project", "id": s.p.prj}}) is None
    with s.p.store.read() as u:
        job = thaw(s.p.proj("task", s.task).data["verification_job"])
        from asmh.verify.system import integrated_candidate
        assert integrated_candidate(ReadView(u), s.p.prj) == job["candidate"] == s.sha     # no merge yet: the build's
