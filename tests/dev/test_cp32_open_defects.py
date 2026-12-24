"""Checkpoint 31 cold review F17 (FR-TG-08, LLD C03.6): the cycle facts' open defects are the project's tasks with a
delivered defect report whose defect is not resolved. A FAILED_TERMINAL task's defect is NOT resolved: K2 T10/T15/T21
end in FAILED_TERMINAL with an escalation and blocked dependants, and T17 (human.reopen) takes the task back to READY
when the owner grants a new attempt budget; only T18 (CANCELLED), T20 (INVALIDATED, replanned) or success end it.
Checkpoint 31 had counted FAILED_TERMINAL as closed, so a terminally failed defect dropped out of open_defects and
the cycle could read STABILISING ("open defects falling") while it was still open.

Composed plane: the verifier's FAIL evidence, T13 with the defect report the outbox delivers (defect_report.deliver),
the diagnosis of a verifier-observed POLICY_DENIED (ESCALATE) and A's scheduler firing T15 to FAILED_TERMINAL."""
from __future__ import annotations

from asmh.core.api import InMemoryStateStore, thaw
from asmh.verify.api import DELIVERY_RECORD, DefectDelivery, FailureFacts
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import OWNER, RUNTIME, VERIFIER, Platform, evidence, run_task, to_implementation, verify  # noqa: F401


def _delivered_and_failed(evidence):  # noqa: F811
    p = Platform(InMemoryStateStore(), evidence=evidence)
    # the owner of defect_report.deliver, registered on the plane's dispatcher as ControlPlane.verification does
    DefectDelivery(p.eng, p.clock.iso).register(p.cp.dispatcher)
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    p.fire("task", impl, "T06", RUNTIME, token=tok)
    verify(p, impl, "FAIL")
    p.report_defect(impl)
    p.fire("task", impl, "T13", VERIFIER, guard_inputs={"failure_class": "TEST_ASSERTION"})
    assert p.state("task", impl) == "FAILED_RETRYABLE"
    p.clock.advance(days=30)                                  # outbox rows are stamped with wall time
    p.cp.dispatcher.drain()                                   # T13's defect_report.deliver
    with p.eng.store.read() as u:
        assert [thaw(r.data)["task_id"] for r in u.projections.list(f"record:{DELIVERY_RECORD}")] == [impl]
    return p, impl


def _to_failed_terminal(p, impl):
    cand = "sha256:" + "c" * 64
    p.controller_record(impl, last_failure={"attempt": 0, "candidate": cand, "observed": ["POLICY_DENIED"]})
    d = p.book.record(FailureFacts(impl, 0, cand, ("POLICY_DENIED",)))
    assert (d.recovery_class, d.action) == ("POLICY", "ESCALATE")
    for _ in range(2):                                        # the first tick draws the backoff, the next fires T15
        p.clock.advance(days=1)
        p.cp.scheduler(p.prj).tick()
    assert p.state("task", impl) == "FAILED_TERMINAL"


def test_a_terminally_failed_task_s_defect_stays_open_in_the_cycle_facts(evidence):  # noqa: F811
    p, impl = _delivered_and_failed(evidence)
    assert p.cp._cycle_facts(p.prj)["open_defects"] == 1     # a delivered defect, task FAILED_RETRYABLE: open
    _to_failed_terminal(p, impl)
    # failed before (checkpoint 31): FAILED_TERMINAL was in _DEFECT_CLOSED, so this read 0
    assert p.cp._cycle_facts(p.prj)["open_defects"] == 1     # FAILED_TERMINAL (escalated, reopenable): still open


def test_a_cancelled_task_s_defect_is_closed(evidence):  # noqa: F811
    p, impl = _delivered_and_failed(evidence)
    _to_failed_terminal(p, impl)
    p.fire("task", impl, "T18", OWNER)                         # cancel.request from FAILED_TERMINAL (no live lease)
    assert p.state("task", impl) == "CANCELLED"
    assert p.cp._cycle_facts(p.prj)["open_defects"] == 0     # cancelled: resolved
