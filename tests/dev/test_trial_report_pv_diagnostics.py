"""Real-model runs 31 and 34: a merge was refused on a FAIL product-validation session and the report carried no
reason. The development report now lists each session's stage, verdict, reasons, phases and journey verdicts, and each
defect ticket's class, where, route and status (no reproduction steps, journey definitions or evidence bodies)."""
from __future__ import annotations

import pytest

from asmh.core.api import freeze, new_id
from asmh.core.entities import EntitySchemaViolation
from asmh.core.store import Projection
from tests.dev.kvm_real_model_trial import _product_validation
from tests.dev.test_integration_flow import Platform, store  # noqa: F401

CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}


def test_the_report_explains_a_failed_merge_session_and_its_ticket(store):  # noqa: F811
    p = Platform(store)
    p.prj = p.prj or new_id("prj")
    rec = {"session": "pvs-1", "stage": "MERGE_CANDIDATE", "verdict": "FAIL",
           "reasons": ["journey dev-install-restart: FAIL install exit 1"] + [f"r{i}" for i in range(12)],
           "phases": {"BUILD": "PASS", "INSTALL": "PASS"},
           "journeys": [{"id": "dev-install-restart", "criteria": ["c1"], "verdict": "FAIL", "reason": "x" * 900}],
           "reproduction": ["secret step"]}
    p.eng.put_record("product_validation_session", new_id("art"), {"record": rec, "order": 1, "manifest_digest": "m",
                                                                    "environment": "e"},
                     project_id=p.prj, actor=CONTROLLER, idempotency_key="pvs1")
    p.eng.put_record("defect_ticket", new_id("art"), {"ticket_id": "dt-pvs-1-1", "status": "OPEN", "order": 1,
                                                      "record": {"stage": "MERGE_CANDIDATE", "class": "JOURNEY_FAILURE",
                                                                 "where": "dev-install-restart", "route": "IMPLEMENTATION_REPAIR",
                                                                 "mandatory": True, "reproduction": ["secret step"]}},
                     project_id=p.prj, actor=CONTROLLER, idempotency_key="dt1")
    out = _product_validation(p)
    (s,) = out["sessions"]
    assert s["verdict"] == "FAIL" and s["stage"] == "MERGE_CANDIDATE" and len(s["reasons"]) == 10
    assert s["journeys"] == [{"id": "dev-install-restart", "verdict": "FAIL", "reason": "x" * 300}]
    (t,) = out["defect_tickets"]
    assert t == {"ticket": "dt-pvs-1-1", "status": "OPEN", "stage": "MERGE_CANDIDATE", "class": "JOURNEY_FAILURE",
                 "where": "dev-install-restart", "route": "IMPLEMENTATION_REPAIR", "mandatory": True}
    assert "secret step" not in str(out)


def test_run35_the_report_shows_what_each_builder_was_told_and_nothing_more(store):  # noqa: F811
    from tests.dev.kvm_real_model_trial import _defect_reports
    p = Platform(store)
    p.prj = p.prj or new_id("prj")
    def report(n):
        return {"project_id": p.prj, "task_id": "tsk-1", "attempt": n, "report_no": n,
                "criterion_ref": "req_X.AC2", "failure_class": "LOCAL_DEFECT", "error_class": "TEST_FAILED",
                "observed_behaviour": "y" * 700, "interface": "GET /health", "test_body": "secret test text"}
    # FR-DT-01: such a record (no K5 attribution, ids or requirement_ref; observed_behaviour over the K5 cap) is
    # refused by the engine and nothing is committed ...
    with pytest.raises(EntitySchemaViolation, match="defect"):
        p.eng.put_record("defect_report", new_id("art"), report(1), project_id=p.prj, actor=CONTROLLER,
                         idempotency_key="dr-refused")
    with p.store.read() as u:
        assert u.projections.list("record:defect_report") == []
    # ... so the reader is shown it as a store written before that check could hold it (it reads the store, never
    # trusting the records to be within the K5 cap)
    other = new_id("prj")
    with p.store.transaction() as u:
        for n, data in ((2, report(2)), (1, report(1)),
                        (0, {"project_id": other, "task_id": "tsk-9", "report_no": 1})):
            u.projections.put(Projection("record:defect_report", new_id("art"), "RECORDED", 1, freeze(data), 0))
    out = _defect_reports(p)
    assert [r["report_no"] for r in out] == [1, 2]
    assert out[0] == {"task_id": "tsk-1", "report_no": 1, "attempt": 1, "criterion_ref": "req_X.AC2",
                      "failure_class": "LOCAL_DEFECT", "error_class": "TEST_FAILED", "observed_behaviour": "y" * 600,
                      "interface": "GET /health"}
    assert "secret test text" not in str(out)


def test_the_report_shows_each_obligations_route_without_a_design_it_says_why(store):  # noqa: F811
    from tests.dev.kvm_real_model_trial import _design
    p = Platform(store)
    p.prj = p.prj or new_id("prj")
    assert _design(p) == {"problem": "no design compilation"}


def test_the_report_shows_the_route_of_every_obligation_of_the_current_design(store):  # noqa: F811
    from tests.dev.kvm_real_model_trial import _design
    from tests.dev.test_integration_flow import _manifest_world, crit, manual_design, to_design
    p = _manifest_world(store, criterion=crit())[0]
    to_design(p)
    p.tick()
    manual_design(p)
    d = _design(p)
    assert d["obligations"] and d["interfaces"] and d["configuration"] == []
    for o in d["obligations"]:
        assert set(o) == {"id", "tier", "level", "trigger", "operators", "interfaces", "criteria", "launch_settings",
                          "route", "unroutable"}
        assert (o["route"] is None) == bool(o["unroutable"])


def test_run37_the_report_shows_system_verification_and_the_approved_criteria(store):  # noqa: F811
    from tests.dev.kvm_real_model_trial import _criteria, _system_verification
    from tests.dev.test_integration_flow import _manifest_world, crit
    p = _manifest_world(store, criterion=crit())[0]
    p.eng.put_record("system_verification", new_id("art"), {
        "project_id": p.prj, "request_id": "sys-1", "outcome": "UNVERIFIABLE", "candidate": "c" * 40,
        "criteria": ["R.AC1", "R.AC2"], "evidence": {"x": "evd_1"}, "criteria_without_evidence": ["R.AC2"],
        "gaps": [], "verified_at": "2026-12-16T00:00:00Z"}, project_id=p.prj, actor=CONTROLLER, idempotency_key="sv1")
    (s,) = _system_verification(p)
    assert s["outcome"] == "UNVERIFIABLE" and s["criteria_without_evidence"] == ["R.AC2"] and s["evidence"] == 1
    texts = _criteria(p)
    assert texts and all(set(t) == {"id", "given", "when", "then"} for t in texts)
