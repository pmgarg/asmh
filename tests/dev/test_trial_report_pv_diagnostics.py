"""Real-model runs 31 and 34: a merge was refused on a FAIL product-validation session and the report carried no
reason. The development report now lists each session's stage, verdict, reasons, phases and journey verdicts, and each
defect ticket's class, where, route and status (no reproduction steps, journey definitions or evidence bodies)."""
from __future__ import annotations

from asmh.core.api import new_id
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
