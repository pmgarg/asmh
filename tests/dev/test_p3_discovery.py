"""S3.2.1 full product discovery (FR-RQ-05, AT-FR-RQ-05) on the composed plane: reports submitted to the real requirements service,
the DISCOVERY approval of the real approval service and P02.

STAND-IN: the composition's one line for phase 3 (``requirements.discovery_review = asmh.discovery.api.review_report``) is set here
by the test; it is asked of the owner of asmh/sched/composition.py."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import PreconditionFailed, SqliteStateStore, ValidationError, new_id, record_digest, thaw
from asmh.discovery import api as discovery
from tests.dev.k5_fixtures import admit_synthetic, k5_project
from tests.dev.test_integration_flow import (OWNER, PROJECT_BUDGET, SVC, Clock, Platform, accept_request, fire_project)

AGENT = {"id": "planner", "kind": "agent_role"}


def assumption(n, *, status="UNVALIDATED", risk="MEDIUM", by=None, cites=None, statement=None, affects=("manager",)):
    a = {"id": f"ASM-{n}", "statement": statement or f"assumption number {n}", "basis": "AGENT_INFERENCE", "risk_if_wrong": risk,
         "owner": "olivia", "validation_status": status, "affects": list(affects)}
    if by:
        a["validated_by"] = {"id": by, "kind": "human"}
    if cites:
        a["source_refs"] = [{"source_id": cites, "kind": "SECTION", "value": "answer"}]
    return a


class Plane:
    def __init__(self, tmp, full=True, **platform):
        self.p = p = Platform(SqliteStateStore(tmp / "s.db"), Clock(), **platform)
        if full:
            p.req.discovery_review = discovery.review_report
        p.prj = new_id("prj")
        ref = accept_request(p.eng, p.prj)
        p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c", data=k5_project(
            project_id=p.prj, request_accepted=True, request_ref=ref, owner="olivia", risk_class="LOW", budget=PROJECT_BUDGET))
        admit_synthetic(p.cp, p.prj, by=OWNER)
        fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
        p.tick()
        self.task = p.task_of("DISCOVERY").entity_id
        self.ref = ref

    def report(self, **over):
        r = {"artifact_type": "DiscoveryReport", "schema_version": "1.0.0-draft.3", "project_id": self.p.prj, "version": 1,
             "created_at": "2026-12-28T08:00:00.000Z", "produced_by": {"principal": AGENT}, "request_ref": dict(self.ref),
             "problem_statement": "Managers approve expense claims by e-mail and lose track.",
             "stakeholders": [{"id": "olivia", "role": "finance manager", "interest": "fast approvals"}],
             "users": [{"persona": "manager", "goals": ["approve quickly"], "pains": ["e-mail"]}],
             "journeys": [{"id": "J1", "persona": "manager", "steps": ["open", "approve"], "success_signal": "approved"}],
             "scope": {"in": ["Approve claims", "Audit log"], "out": ["Payments"], "mvp": ["approve  claims"]},
             "success_metrics": [{"id": "M1", "metric": "approval time", "target": "< 1 day", "measurement": "audit log"}],
             "feasibility": {"technical": "FEASIBLE", "notes": "plain records", "research_needed": []},
             "assumptions": [assumption(1), assumption(2, risk="HIGH")], "open_questions": ["Is there a limit per claim?"],
             "requirement_seeds": [{"title": "Approval", "journey_ids": ["J1"], "metric_ids": ["M1"]}]}
        return {**r, **copy.deepcopy(over)}

    def submit(self, report):
        t = self.p.proj("task", self.task)
        return self.p.req.submit_discovery({**thaw(t.data), "id": self.task}, {"report": report}, brownfield=False)

    def answered(self, choice="EUR"):
        """A question of the discovery agent and the owner's answer to it, both through the real service."""
        t = self.p.proj("task", self.task)
        cid = self.p.req.consult({**thaw(t.data), "id": self.task}, None, {
            "question": "Which currency do claims use?", "options": ["EUR", "USD"], "blocking": False}, idempotency_key="q")
        (q,) = self.p.req.open_questions(self.p.prj)
        self.p.req.answer_question(self.p.prj, {"consultation": q["consultation"], "digest": q["digest"], "choice": choice}, OWNER)
        return cid or q["consultation"]

    def project(self):
        return thaw(self.p.proj("project", self.p.prj).data)

    def must_name(self, approval):
        return list(self.p.proj("approval", approval).data["required_acknowledgements"])

    def to_requirements(self, key):
        return fire_project(self.p.eng, self.p.prj, "P02", actor=SVC, key=key)

    def grant(self, approval, *acknowledged):
        rec = self.p.approvals.record(approval)
        return self.p.approvals.grant(approval, OWNER, rec["binds_digest"], acknowledged_assumptions=acknowledged)


@pytest.fixture
def plane(tmp_path):
    return Plane(tmp_path)


def test_outputs_stay_proposed_until_the_owner_approves_naming_every_open_assumption(plane):
    report = plane.report()
    approval = plane.submit(report)
    assert plane.p.proj("approval", approval).data["kind"] == "DISCOVERY" and plane.must_name(approval) == ["ASM-1", "ASM-2"]
    with pytest.raises(PreconditionFailed):
        plane.to_requirements("early")
    for named in ((), ("ASM-1",)):
        with pytest.raises(ValidationError, match="must acknowledge every UNVALIDATED assumption"):
            plane.grant(approval, *named)
    assert plane.p.state("approval", approval) == "REQUESTED" and plane.p.state("project", plane.p.prj) == "DISCOVERY"
    plane.grant(approval, "ASM-1", "ASM-2")
    plane.to_requirements("p02")
    assert plane.p.state("project", plane.p.prj) == "REQUIREMENTS"


def test_the_owner_is_shown_what_the_report_leaves_open(plane):
    plane.submit(plane.report(
        users=[{"persona": "manager", "goals": ["g"], "pains": []}, {"persona": "clerk", "goals": ["g"], "pains": []}],
        assumptions=[assumption(1, cites="interview-7"), assumption(2, risk="HIGH")],
        feasibility={"technical": "RISKY", "notes": "n", "research_needed": ["offline signatures"]}))
    d = plane.project()
    s = d["discovery_summary"]
    assert s["report_digest"] == d["discovery_report_digest"] == record_digest(d["discovery_report"])
    assert [a["id"] for a in s["unvalidated_assumptions"]] == ["ASM-2", "ASM-1"]
    assert s["open_questions"] == ["Is there a limit per claim?"] and s["research_seeds"] == ["offline signatures"]
    assert s["sources_not_found"] == ["interview-7"] and s["personas_without_an_assumption"] == ["clerk"]


def test_an_assumption_counts_as_confirmed_only_on_that_persons_answer(plane):
    cid = plane.answered()
    for bad in (assumption(1, status="CONFIRMED", by="olivia"),                                  # nothing cited
                assumption(1, status="CONFIRMED", by="olivia", cites="cns_unknown"),
                assumption(1, status="CONFIRMED", by="peter", cites=cid),                        # another person
                assumption(1, status="REJECTED", by="olivia", cites=plane.task)):                # a record, not an answer
        with pytest.raises(ValidationError, match="ASM-1 is .* cites no question"):
            plane.submit(plane.report(assumptions=[bad]))
    assert "discovery_report" not in plane.project()
    approval = plane.submit(plane.report(assumptions=[
        assumption(1, status="CONFIRMED", by="olivia", cites=cid, statement="Claims are in euro"), assumption(2)]))
    assert plane.must_name(approval) == ["ASM-2"]
    (shown,) = plane.project()["discovery_summary"]["confirmed_assumptions"]
    assert (shown["answer"], shown["answered_by"], shown["statement"]) == ("EUR", "olivia", "Claims are in euro")


def test_an_open_question_confirms_nothing(plane):
    t = plane.p.proj("task", plane.task)
    plane.p.req.consult({**thaw(t.data), "id": plane.task}, None, {
        "question": "Which currency?", "options": ["EUR", "USD"], "blocking": False}, idempotency_key="q")
    (q,) = plane.p.req.open_questions(plane.p.prj)
    with pytest.raises(ValidationError, match="cites no question"):
        plane.submit(plane.report(assumptions=[assumption(1, status="CONFIRMED", by="olivia", cites=q["consultation"])]))


@pytest.mark.parametrize("over,why", [
    ({"scope": {"in": ["a"], "out": ["A "], "mvp": ["a"]}}, "both in and out"),
    ({"scope": {"in": ["a"], "out": [], "mvp": ["b"]}}, "MVP item 'b' is not in scope.in"),
    ({"requirement_seeds": []}, "no requirement seeds"),
    ({"feasibility": {"technical": "UNKNOWN", "notes": "", "research_needed": []}}, "needs research seeds"),
    ({"users": []}, "invalid"),
])
def test_a_report_its_author_can_correct_is_refused_and_nothing_is_recorded(plane, over, why):
    with pytest.raises(ValidationError, match=why):
        plane.submit(plane.report(**over))
    assert "discovery_report" not in plane.project()
    assert [a for a in plane.p.listing("approval") if a.data["kind"] == "DISCOVERY"] == []
    plane.submit(plane.report())


def test_a_changed_report_is_a_new_version_with_its_own_approval(plane):
    first = plane.submit(plane.report())
    plane.grant(first, "ASM-1", "ASM-2")
    changed = plane.report(problem_statement="Claims get lost and are paid twice.")
    with pytest.raises(ValidationError, match="a changed report is version 2, not 1"):
        plane.submit(changed)
    second = plane.submit({**changed, "version": 2})
    assert second != first
    with pytest.raises(PreconditionFailed):
        plane.to_requirements("old-grant")
    plane.grant(second, "ASM-1", "ASM-2")
    plane.to_requirements("p02")


def test_before_phase_3_the_minimal_path_is_unchanged(tmp_path):
    plane = Plane(tmp_path, full=False)
    approval = plane.submit(plane.report(scope={"in": ["a"], "out": [], "mvp": ["b"]}))
    assert plane.must_name(approval) == []
    assert "discovery_summary" not in plane.project()
