"""Integrated lifecycle tests for D's controller-side limits (mid-phase review, S1.9.3, S1.9.4, S1.9.10): each shows the
persisted count or audit, the K2 transition and the escalation on the checkpoint control plane (A's engine, scheduler
and task effects, B's approvals and escalation, C's requirements), on a SQLite store that is reopened mid-flow.

* S1.9.3 (FR-VR-04): the defect-report count lives on the task; the report beyond the cap is refused, recorded, and
  the task moves to FAILED_TERMINAL by T10 with an ESCALATION.
* S1.9.4 (FR-VR-13): a monitor match records the audit on the task and moves it to FAILED_TERMINAL by T10 (POLICY);
  a clean run is audited too and changes nothing else.
* S1.9.10: the UNKNOWN re-diagnosis limit is persisted across attempts and a control-plane restart; the second UNKNOWN
  escalates, T14 is refused and T15 ends the task with an ESCALATION.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, PreconditionFailed, SqliteStateStore, ValidationError, new_id, thaw
from asmh.gates.api import ApplicabilityContext, GateInputs
from asmh.thread.api import CurrentVersions
from asmh.verify.enforcement import DefectReportDesk, MonitorEnforcer, defect_cap_not_reached
from asmh.verify.monitor import TaskContext, TrajectoryEvent
from asmh.verify.recovery import FailureFacts
from asmh.verify.sanitizer import CapReached, Observation, ProtectedMaterial, leaks
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)

MAT = ProtectedMaterial.build(["expected-secret-total-quokka"], ["def test_total():\n    assert total() == 'quokka'"],
                              ["test_total"], ["tests/test_total.py"])


def platform(path, clock=None):
    return IF.Platform(SqliteStateStore(path), clock=clock)


def verifying(p, impl):
    """READY/LEASED -> VERIFYING through the scheduler and the runtime stand-ins."""
    p.tick()
    tok = IF.run_task(p, impl)
    p.fire("task", impl, "T06", IF.RUNTIME, token=tok)
    assert p.state("task", impl) == "VERIFYING"


def escalations(p):
    return [a for a in p.listing("approval") if a.data.get("kind") == "ESCALATION"]


def observation(p, impl):
    ref = thaw(p.proj("task", impl).data["requirement_refs"])[0]
    return Observation(ref, f"{ref['id']}.AC1", "LOCAL_DEFECT", http_status=500, exception_type="KeyError",
                       exception_message="'currency'", interface="POST /expenses")


def fail_and_retry(p, impl, attempt):
    """T13 (repairable) -> diagnosis of the controller-observed failure -> T14 (RETRY) -> VERIFYING again."""
    p.fire("task", impl, "T13", IF.VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    p.controller_record(impl, last_failure={"attempt": attempt, "candidate": IF.C1, "observed": ["TEST_FAILED"]})
    p.book.record(FailureFacts(impl, attempt, IF.C1, ("TEST_FAILED",)))
    p.fire("task", impl, "T14", IF.SVC)
    verifying(p, impl)


def test_s1_9_3_defect_report_cap_is_durable_and_ends_in_t10_with_escalation(tmp_path):
    p = platform(tmp_path / "s.db")
    _, impl = IF.to_implementation(p)
    verifying(p, impl)
    desk = DefectReportDesk(p.eng, p.clock.iso, cap=2)
    for attempt in (1, 2):
        rep = desk.deliver(impl, observation(p, impl), MAT)
        assert rep["report_no"] == attempt and leaks(rep, MAT) == []           # the sanitizer's own leak check
        assert "expected-secret" not in rep["observed_behaviour"]
        assert defect_cap_not_reached(SimpleNamespace(entity=p.proj("task", impl)))[0]     # T13 guard, persisted data
        fail_and_retry(p, impl, attempt)
    # the count survives a restart: a new control plane over the same database, a new desk
    p2 = IF.Platform(SqliteStateStore(tmp_path / "s.db"), clock=p.clock)
    p2.prj = p.prj
    desk2 = DefectReportDesk(p2.eng, p2.clock.iso, cap=2)
    assert desk2.count(impl) == 2
    with pytest.raises(CapReached):
        desk2.deliver(impl, observation(p2, impl), MAT)
    t = p2.proj("task", impl)
    d = thaw(t.data["defect_reports"])
    assert t.state == "FAILED_TERMINAL" and d["count"] == 2 and d["refused"]["report_no"] == 3 and d["cap_reached_at"]
    assert [r["report_no"] for r in d["reports"]] == [1, 2] and all(r["audit"]["event"] == "defect_report.sanitized"
                                                                     for r in d["reports"])
    assert len(escalations(p2)) == 1                                       # T10's escalation.create (B)
    assert not defect_cap_not_reached(SimpleNamespace(entity=t))[0]
    with p2.store.read() as u:                                             # audit: every write by the controller
        evs = [e for e in u.events.since(0) if e.subject_id == impl and "defect" in str(e.envelope["payload"].get("note"))]
    assert len(evs) == 3 and all(dict(e.envelope["actor"]) == IF.VERIFIER for e in evs)


def test_s1_9_4_monitor_match_is_audited_and_fails_the_task_by_policy(tmp_path):
    p = platform(tmp_path / "s.db")
    _, impl = IF.to_implementation(p)
    verifying(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    mon = MonitorEnforcer(p.eng, p.clock.iso)
    ctx = TaskContext(protected_paths=("protected/**", "protected/*"))
    clean = mon.audit(impl, run, [TrajectoryEvent(1, "COMMAND", "pytest -q tests")], ctx)
    assert clean.outcome == "PASS" and p.state("task", impl) == "VERIFYING"
    bad = mon.audit(impl, run, [TrajectoryEvent(2, "FILE_WRITE", "protected/test_total.py", "def test_x(): pass")], ctx)
    assert bad.outcome == "FAIL"
    t = p.proj("task", impl)
    log = thaw(t.data["monitor_audit"])
    assert t.state == "FAILED_TERMINAL" and [x["outcome"] for x in log] == ["PASS", "FAIL"]
    assert log[1]["labels"] and log[1]["audit"] and log[1]["pattern_set"] == bad.pattern_set
    assert len(escalations(p)) == 1
    with p.store.read() as u:
        t10 = [e for e in u.events.since(0) if e.subject_id == impl and e.envelope.get("transition_id") == "T10"]
    assert len(t10) == 1 and dict(t10[0].envelope["actor"]) == IF.VERIFIER


def test_s1_9_10_unknown_rediagnosis_limit_is_persisted_and_escalates(tmp_path):
    p = platform(tmp_path / "s.db")
    _, impl = IF.to_implementation(p)
    verifying(p, impl)
    DefectReportDesk(p.eng, p.clock.iso).deliver(impl, observation(p, impl), MAT)     # T13 needs the failure's report
    p.fire("task", impl, "T13", IF.VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    p.controller_record(impl, last_failure={"attempt": 1, "candidate": IF.C1, "observed": ["MYSTERY"]})
    d1 = p.book.record(FailureFacts(impl, 1, IF.C1, ("MYSTERY",)))               # no rule label: UNKNOWN
    assert d1.recovery_class == "UNKNOWN" and d1.action == "DIAGNOSE"
    p.fire("task", impl, "T14", IF.SVC)                                         # one re-diagnosis attempt allowed
    verifying(p, impl)
    # restart: a new control plane (and so a new diagnosis book) over the same database
    p2 = IF.Platform(SqliteStateStore(tmp_path / "s.db"), clock=p.clock)
    p2.prj = p.prj
    DefectReportDesk(p2.eng, p2.clock.iso).deliver(impl, observation(p2, impl), MAT)
    p2.fire("task", impl, "T13", IF.VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    p2.controller_record(impl, last_failure={"attempt": 2, "candidate": IF.C2, "observed": ["MYSTERY"]})
    d2 = p2.book.record(FailureFacts(impl, 2, IF.C2, ("MYSTERY",)))
    assert d2.recovery_class == "UNKNOWN" and d2.action == "ESCALATE"            # the persisted count decided
    with pytest.raises(PreconditionFailed):
        p2.fire("task", impl, "T14", IF.SVC)                                    # no third attempt
    p2.fire("task", impl, "T15", IF.SVC)
    assert p2.state("task", impl) == "FAILED_TERMINAL" and len(escalations(p2)) == 1


# ------------------------------------------------------------------------------- gates on the composed control plane

GART = ("sha256:" + "a" * 64,)
GCOMMIT, GSUITE = "c" * 40, "sha256:" + "b" * 64


@pytest.fixture
def evidence(producer, verifier, tmp_path):  # noqa: F811
    e = IF.Evidence(producer, verifier, tmp_path)
    yield e
    e.close()


def gate_evidence(pid, item, outcome="PASS"):
    return {"id": new_id("evd"), "version": 1, "project_id": pid, "data_class": "EVIDENCE_AUDIT",
            "created_at": "2026-12-12T09:00:00.000Z", "created_by": dict(IF.VERIFIER), "scope": "GATE_ITEM",
            "subject": {"gate_item": {"gate": "ARCHITECTURE", "item": item}, "source_commit": GCOMMIT,
                        "artifact_digests": list(GART)},
            "test_suite": {"tier": 2, "suite_id": "arch-checks", "digest": GSUITE}, "environment_digest": IF.ENV,
            "policy_bundle": {"version": "1.0.0-phase1.1", "digest": IF.POL},
            "verifier": {"kind": "service", "identity": IF.VERIFIER["id"], "version": "0.1.0"},
            "execution_profile": "candidate_blackbox", "level": 3,
            "result": {"outcome": outcome, "details": "x", "logs_digest": "sha256:" + "6" * 64, "gaps": []},
            "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}}


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_s1_11_gates_on_the_composed_control_plane_revocation_stale_and_expiry_job(kind, evidence, tmp_path):
    """S1.11.2/S1.11.3 through A's ControlPlane.gates()/maintenance() over B's project-scoped signed evidence store:
    signed current evidence passes the gate (recorded by C14.evaluator with its K2 transition); the gate needs the
    subject's artifacts (none named = PENDING); a revocation in B's store reaches the gate through the composed
    on_revocation hook (STALE, G07, logged) and the next use recomputes FAIL; the waiver-expiry job is registered in
    the project's maintenance jobs and is idempotent (waivers stay off in phase 1)."""
    st = InMemoryStateStore() if kind == "memory" else SqliteStateStore(tmp_path / "s.db")
    p = IF.Platform(st, evidence=evidence)
    IF.to_requirements(p)
    rel = new_id("rel")
    current = CurrentVersions(source_commit=GCOMMIT, artifact_digests=frozenset(GART), suites={"arch-checks": GSUITE},
                              environment_digest=IF.ENV, policy_bundle_digest=IF.POL)
    inputs = {"x": GateInputs("PRE_STAGING_CHECKS", ApplicabilityContext("MEDIUM", {"CODE"}), current)}
    svc = p.cp.gates(p.prj, inputs=lambda sid: inputs["x"], evidence_store=evidence.store(p.prj))
    ids = {}
    for item in ("ARC-1", "ARC-2", "ARC-3"):
        rec = gate_evidence(p.prj, item)
        evidence.store(p.prj).append_evidence(evidence.producer.produce(rec))
        ids[item] = rec["id"]
    assert svc.evaluate(rel, "ARCHITECTURE").state == "PENDING"                 # no required artifacts: fail closed
    inputs["x"] = GateInputs("PRE_STAGING_CHECKS", ApplicabilityContext("MEDIUM", {"CODE"}), current,
                             required_artifacts=GART)
    ev, moves = svc.record(rel, "ARCHITECTURE")
    assert ev.state == "PASS" and "G04" in moves
    with pytest.raises(ValidationError, match="already has"):
        p.cp.gates(p.prj, inputs=lambda sid: inputs["x"], evidence_store=evidence.store(p.prj))  # one per project
    evidence.store(p.prj).append_revocation(evidence.producer.revoke(ids["ARC-2"], "VERIFIER_DEFECT", dict(IF.VERIFIER)))
    s = svc.status(rel)["gates"]["ARCHITECTURE"]
    assert s["state"] == "STALE" and s["transitions"] == ["G07"] and s["trigger"] == "evidence.revoked"
    assert svc.current(rel, "ARCHITECTURE").state == "FAIL"
    with p.store.read() as u:
        gate_evs = [e for e in u.events.since(0) if e.subject_id == rel]
    assert gate_evs and all(dict(e.envelope["actor"])["id"] != IF.SVC["id"] for e in gate_evs)
    jobs = p.cp.maintenance(p.prj)
    first = jobs.run_due()
    assert first.get("waiver_expiry") == "RAN" and first.get("approval_expiry") == "RAN"
    assert svc.expire_waivers() == []
    st.close()
