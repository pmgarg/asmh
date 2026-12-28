"""What a later accepted request of the same project needs (K2 P15; CR-0121, "the real second-increment path"): what was approved for the earlier request
stays approved and is not judged against the new text, and no agent works on the new request before the owner signed where its data come from (CR-0029)."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import ADMISSION_RECORD, PolicyDenied, ReadView, admission_id, sign_data_statement
from asmh.req import coverage as cov
from asmh.req.api import request_ref_of
from asmh.sched.late_phases import LatePhases
from asmh.sched.scheduler import SchedulerGuards
from tests.dev import test_integration_flow as IF
from tests.dev.k5_fixtures import SYNTHETIC_DATASET, trust_synthetic_owner, typed_phrase
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p3_validation_plan import World, _later, approved_texts, world  # noqa: F401
from tests.dev.test_request_coverage import RUN37, _spec_world, proj, reqs

NEXT = "GET /half?n=<integer> answers HTTP 200 with the JSON body {\"half\": 4} for n=8."
HALF = {"id": "req_H.AC1", "given": "the service is running", "when": "a client sends GET /half?n=8", "then": 'HTTP 200 with the JSON body {"half": 4}'}


def second_round(new_state="DRAFT", **change):
    """All of the first request is approved; the owner accepted NEXT, and one requirement carries it."""
    view, pid = _spec_world({r["id"]: "APPROVED" for r in reqs()})
    first = view.by_type["record:project_request"][0]
    report = cov.approved_report(view, pid)
    assert report["findings"] == []
    for r in view.by_type["requirement"]:
        r.data = {**r.data, "review": {"coverage": report}}
    second = proj("art_NEXT", "RECORDED", {**first.data, "text": NEXT})
    view.by_type["record:project_request"].append(second)
    view.by_type["project"][0].data |= {"request_ref": request_ref_of(second), "change_request": "art_CHANGE", **change}
    view.by_type["requirement"].append(proj("req_H", new_state, {"project_id": pid, "priority": "MANDATORY", "acceptance_criteria": [HALF], "source_refs": [
        {"source_id": "request", "kind": "SECTION", "value": p["id"]} for p in cov.request_parts(NEXT)]}))
    return view, pid, report


def test_what_was_approved_for_the_earlier_request_stays_and_the_new_request_is_judged_alone():
    view, pid, report = second_round()
    assert cov.project_findings(view, pid) == []
    assert cov.report_stale(view, pid, report, of_approved=True) is None                # its SPEC approval stays current
    assert "accepted request changed" in cov.report_stale(view, pid, report)            # a draft that was reviewed for the old text does not
    assert any("req_H" in f for f in cov.approved_findings(view, pid))                  # the new part still needs its own approval
    view, pid, _ = second_round("APPROVED")
    assert cov.approved_findings(view, pid) == []


def test_only_a_request_that_a_person_accepted_before_counts_as_an_earlier_one():
    view, pid, report = second_round(change_request=None)                               # the text changed, and nobody accepted a change
    assert any(f.startswith("STALE_CITATION") for f in cov.project_findings(view, pid)) and cov.report_stale(view, pid, report, of_approved=True)
    view, pid, report = second_round()
    view.by_type["record:project_request"][0].data |= {"status": "SUBMITTED"}                      # handed in, and no person accepted it
    assert any(f.startswith("STALE_CITATION") for f in cov.project_findings(view, pid)) and cov.report_stale(view, pid, report, of_approved=True)
    view, pid, report = second_round()
    view.by_type["record:project_request"][0].data |= {"text": RUN37 + " It also sings."}          # not the text the report was made for
    assert any(f.startswith("STALE_CITATION") for f in cov.project_findings(view, pid)) and cov.report_stale(view, pid, report, of_approved=True)


def test_an_elicitation_report_about_the_earlier_request_names_no_part_of_the_new_one():
    view, pid, _ = second_round()
    first, second = view.by_type["record:project_request"]
    entry = {"conflicts": [{"id": "CON-1", "between": ["S1"], "status": "OPEN", "resolution": ""}]}
    for request, blocked in ((first, False), (second, True)):
        view.by_type["task"] = [proj("tsk_1", "SUCCEEDED", {"authorization_basis": {"kind": "PROJECT_REQUEST", "request_ref": request_ref_of(request)}})]
        view.by_type["record:elicitation_report"] = [proj("art_E", "RECORDED", {"project_id": pid, "task_id": "tsk_1", "report": entry})]
        assert any(f.startswith("UNRESOLVED") for f in cov.project_findings(view, pid)) is blocked
        assert len(cov.project_reports(view, pid, every_request=True)) == 1             # its assumptions stay readable for what cites them


# ------------------------------------------------------------------------------------------------ the owner's data statement
def _ctx(world, kind):  # noqa: F811
    """What the scheduler's guard reads of a task of this project."""
    with world.p.store.read() as u:
        ctx = SimpleNamespace(view=ReadView(u), command=SimpleNamespace(project_id=world.p.prj), arg=None,
                              entity=SimpleNamespace(entity_id="tsk_x", data={"kind": kind, "project_id": world.p.prj}))
        pj = ctx.view.projection("project", world.p.prj)
        records = {t: ctx.view.projections(t) for t in ("record:change_request", "record:" + ADMISSION_RECORD)}
    ctx.view = SimpleNamespace(projection=lambda t, i: pj if t == "project" else next((r for r in records[t] if r.entity_id == i), None))
    return ctx


def test_the_owner_signs_a_data_statement_for_the_later_request_and_nothing_runs_before(world):  # noqa: F811
    world.approved()
    cp, pid = world.p.cp, world.p.prj
    cred = trust_synthetic_owner(cp, IF.OWNER["id"])

    def signed():
        return sign_data_statement(cp.data_admission_packet(pid, provenance="SYNTHETIC_FIXTURE", dataset=SYNTHETIC_DATASET), cred, typed_phrase)
    if not cp.data_admission_recorded(pid):
        cp.admit_project_data(pid, signed())
    asked = lambda: LatePhases._data_statement(SimpleNamespace(cp=cp), pid)              # noqa: E731
    old = signed()
    before = cp.data_admission(pid)
    _later(world, "another request")
    change = world.project()["change_request"]
    assert not cp.data_admission_recorded(pid) and asked()["change_request"] == change
    with pytest.raises(PolicyDenied):
        cp.data_admission(pid)
    with pytest.raises(PolicyDenied):                                                   # signed for the earlier request
        cp.admit_project_data(pid, old)
    allows = lambda: SchedulerGuards().project_allows_kind(_ctx(world, "ELICITATION"))   # noqa: E731
    assert allows() == (False, "the owner has not signed the data statement for the accepted change request yet")
    cp.admit_project_data(pid, signed())
    assert allows()[0] and cp.data_admission(pid) != before and asked() is None
    assert {r.entity_id for r in world.p.listing("record:" + ADMISSION_RECORD)} == {pid, change}
    with pytest.raises(PolicyDenied, match="already admitted"):
        cp.admit_project_data(pid, signed())


def test_only_the_change_request_of_this_project_and_its_present_request_has_its_own_statement():
    first, second = {"artifact_id": "art_1"}, {"artifact_id": "art_2"}
    project = proj("prj_A", "REQUIREMENTS", {"change_request": "art_C", "request_ref": second})

    def covers(**change):
        view = SimpleNamespace(projection=lambda t, i: proj(i, "RECORDED", {"project_id": "prj_A", "request_ref": second, **change}))
        return admission_id(view, project)
    assert covers() == "art_C"
    assert covers(request_ref=first) == covers(project_id="prj_B") == "prj_A"            # the first statement, which this request does not fit
