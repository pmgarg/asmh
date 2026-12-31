"""The pure rules of S3.2.1 and S3.3.2; on the composed plane they are tested by test_p3_discovery.py and test_p3_validation_plan.py.

S3.2.1 full discovery checks (FR-RQ-05, AT-FR-RQ-05): outputs stay PROPOSED until a human's GRANTED DISCOVERY approval
binds the exact report digest; reports are schema-valid; C07.2 structure rules; C07.4 conflicts and approval summary;
C07.3 revisions.
S3.3.2 product validation plan (FR-RQ-14, mandatory; AT-FR-RQ-14): no promotion without recorded stakeholder
acceptance of the exact increment; an accessibility obligation failure blocks; each outcome measure has a reading or
an open item.
"""
from __future__ import annotations

import copy

import pytest

from asmh.core.interfaces import ValidationError, new_id, record_digest
from asmh.discovery import report as D
from asmh.discovery import validation_plan as V
from asmh.policy.api import binds_digest

PRJ = new_id("prj")
SHA = "sha256:" + "a" * 64
HUMAN = {"id": "prateek", "kind": "human"}
AGENT = {"id": "planner", "kind": "agent_role"}


def report():
    return {
        "artifact_type": "DiscoveryReport", "schema_version": "1.0.0-draft.3", "project_id": PRJ, "version": 1,
        "created_at": "2026-12-15T00:00:00.000Z", "produced_by": {"principal": AGENT, "task_id": new_id("tsk")},
        "request_ref": {"artifact_id": new_id("art"), "digest": SHA},
        "problem_statement": "Managers approve expense claims by e-mail and lose track.",
        "stakeholders": [{"id": "S1", "role": "finance manager", "interest": "fast approvals", "influence": "HIGH",
                          "contact_ref": "prateek"},
                         {"id": "S2", "role": "employee", "interest": "get reimbursed"}],
        "users": [{"persona": "employee", "goals": ["submit a claim"], "pains": ["no status"]},
                  {"persona": "manager", "goals": ["approve quickly"], "pains": ["e-mail overload"]}],
        "journeys": [{"id": "J1", "persona": "employee", "steps": ["fill form", "submit"], "success_signal": "claim id"},
                     {"id": "J2", "persona": "manager", "steps": ["open queue", "approve"], "success_signal": "approved"}],
        "scope": {"in": ["submit", "approve", "audit log"], "out": ["payments"], "mvp": ["submit", "approve"]},
        "success_metrics": [{"id": "M1", "metric": "median approval time", "target": "< 1 day",
                             "measurement": "audit log timestamps"}],
        "feasibility": {"technical": "FEASIBLE", "notes": "plain CRUD", "research_needed": []},
        "assumptions": [{"id": "ASM-1", "statement": "Single currency", "basis": "AGENT_INFERENCE",
                         "risk_if_wrong": "MEDIUM", "owner": "finance manager", "validation_status": "UNVALIDATED",
                         "affects": ["M1"]},
                        {"id": "ASM-2", "statement": "Managers approve on mobile", "basis": "ANALOGY",
                         "risk_if_wrong": "HIGH", "owner": "finance manager", "validation_status": "UNVALIDATED",
                         "affects": ["J2"]}],
        "open_questions": ["Is there a spending limit per claim?"],
        "requirement_seeds": [{"title": "Claim submission", "journey_ids": ["J1"], "metric_ids": ["M1"]},
                              {"title": "Approval queue", "journey_ids": ["J2"], "metric_ids": ["M1"]}],
    }


NOW = "2026-12-15T12:00:00.000Z"


def approval(digests, *, kind="DISCOVERY", state="GRANTED", approver=HUMAN, project=PRJ, role=None,
             expires="2026-12-22T00:00:00.000Z"):
    a = {"kind": kind, "state": state, "project_id": project, "approver": approver,
         "binds_digest": binds_digest({"artifact_digests": digests}), "expires_at": expires}
    if role:
        a["required_role"] = role
    return a


# ------------------------------------------------------------------------------------------------ S3.2.1

def test_a_well_formed_report_has_no_problems_and_is_schema_valid():
    assert D.full_problems(report()) == []
    with pytest.raises(ValidationError):
        D.full_problems({**report(), "users": []})


@pytest.mark.parametrize("mutate,expect", [
    (lambda r: r["journeys"].append(dict(r["journeys"][0])), "duplicate journey id"),
    (lambda r: r["scope"]["mvp"].append("reporting"), "not in scope.in"),
    (lambda r: r["scope"]["out"].append("submit"), "both in and out"),
    (lambda r: r["requirement_seeds"].pop(), "J2 is reached by no requirement seed"),
    (lambda r: r.pop("requirement_seeds"), "no requirement seeds"),
    (lambda r: r["feasibility"].update(technical="RISKY"), "needs research seeds"),
    (lambda r: r["assumptions"][0].update(validation_status="CONFIRMED", validated_by=AGENT), "without a human"),
    (lambda r: r["assumptions"][0].update(validation_status="CONFIRMED"), "without a human"),
    (lambda r: r["assumptions"][0].update(basis="SOURCE_DOCUMENT"), "no source locator"),
])
def test_c07_structure_rules(mutate, expect):
    r = report()
    mutate(r)
    assert any(expect in p for p in D.full_problems(r)), D.full_problems(r)


def test_outputs_stay_proposed_until_a_human_discovery_approval_binds_the_exact_digest():
    r = report()
    d = record_digest(r)
    assert not D.effective(r, [], project_id=PRJ, now=NOW)
    for a in (approval([d], state="REQUESTED"), approval([d], state="DENIED"), approval([d], state="STALE"),
              approval([SHA]), approval([d], kind="SPEC"), approval([d], approver=AGENT),
              approval([d], project=new_id("prj")), approval([d], expires="2026-12-15T00:00:00.000Z"),
              approval([d], expires="tomorrow")):
        assert not D.effective(r, [a], project_id=PRJ, now=NOW), a
    assert D.effective(r, [approval([d])], project_id=PRJ, now=NOW)
    changed = copy.deepcopy(r)
    changed["problem_statement"] += " Also travel."
    assert not D.effective(changed, [approval([d])], project_id=PRJ, now=NOW)


def test_conflicts_and_approval_summary():
    r = report()
    said = r["assumptions"][0]["statement"] + " Also in the Hauptstraße."
    r["assumptions"].append({**r["assumptions"][0], "id": "ASM-3", "validation_status": "REJECTED",
                             "validated_by": HUMAN, "statement": said.upper()})              # the same words in another writing
    r["assumptions"][0].update(validation_status="CONFIRMED", validated_by=HUMAN, statement=said)
    r["scope"]["out"].append("approve")
    kinds = sorted(c["kind"] for c in D.conflicts(r))
    assert kinds == ["ASSUMPTION", "SCOPE", "SCOPE"]
    base = report()
    s = D.approval_summary(base)
    assert s["report_digest"] == record_digest(base) and s["approval_kind"] == "DISCOVERY"
    assert [a["id"] for a in s["unvalidated_assumptions"]] == ["ASM-2", "ASM-1"]      # HIGH risk first
    assert s["open_questions"] == ["Is there a spending limit per claim?"]


def test_a_changed_request_makes_a_new_version_that_needs_its_own_approval():
    r = report()
    new_ref = {"artifact_id": new_id("art"), "digest": "sha256:" + "b" * 64}
    rev = D.revision(r, request_ref=new_ref, created_at="2026-12-16T00:00:00.000Z",
                     produced_by={"principal": AGENT}, requirements_approved=True)
    assert rev.report["version"] == 2 and rev.needs_p06 and r["version"] == 1
    assert not D.effective(rev.report, [approval([record_digest(r)])], project_id=PRJ, now=NOW)
    with pytest.raises(ValidationError):
        D.revision(r, request_ref=r["request_ref"], created_at="2026-12-16T00:00:00.000Z",
                   produced_by={"principal": AGENT}, requirements_approved=False)


def test_stakeholder_map_rules():
    full = [{"class": c, "mark": "CONSULTED", "consulted_by": HUMAN} for c in D.STAKEHOLDER_CLASSES]
    assert D.stakeholder_map_problems(full) == []
    sim = [dict(s) for s in full]
    sim[0] = {"class": "end user", "mark": "SIMULATED"}
    assert any("without a reason" in p for p in D.stakeholder_map_problems(sim))
    fake = [dict(s) for s in full]
    fake[1] = {"class": "administrator", "mark": "CONSULTED", "consulted_by": AGENT}
    assert any("without a human consultation" in p for p in D.stakeholder_map_problems(fake))
    assert any("missing" in p for p in D.stakeholder_map_problems(full[1:]))


# ------------------------------------------------------------------------------------------------ S3.3.2

PLAN = {"acceptance_roles": ["finance manager"],
        "accessibility": [{"standard": V.WEB_SAAS_ACCESSIBILITY, "journey_ids": ["J1", "J2"]}],
        "usability": [{"criterion": "a new user does it without help", "journey_ids": ["J1", "J2"]}],
        "outcome_measures": [{"id": "O1", "metric_id": "M1", "owner": "finance manager", "baseline": "3 days",
                              "reading_window_days": 30}]}
INC = "sha256:" + "c" * 64


def plan():
    return V.parse_plan(report(), PLAN, profile=V.WEB_SAAS_PROFILE)


@pytest.mark.parametrize("bad,expect", [
    ({**PLAN, "acceptance_roles": []}, "no stakeholder role"),
    ({**PLAN, "acceptance_roles": ["cfo"]}, "not a stakeholder role"),
    ({**PLAN, "accessibility": [{"standard": V.WEB_SAAS_ACCESSIBILITY, "journey_ids": ["J1"]}]}, "J2 has no"),
    ({**PLAN, "usability": [{"criterion": "a new user does it without help", "journey_ids": ["J1"]}]}, "J2 has no usability"),
    ({**PLAN, "outcome_measures": []}, "no business-outcome"),
    ({**PLAN, "outcome_measures": [{**PLAN["outcome_measures"][0], "metric_id": "M9"}]}, "unknown success metric"),
    ({**PLAN, "outcome_measures": [{**PLAN["outcome_measures"][0], "reading_window_days": 0}]}, "positive reading"),
    ({**PLAN, "extra": 1}, "undeclared"),
])
def test_plan_declaration_rules(bad, expect):
    with pytest.raises(ValidationError, match=expect):
        V.parse_plan(report(), bad, profile=V.WEB_SAAS_PROFILE)


def test_obligations_cover_every_journey():
    obs = V.obligations(plan())
    assert sorted((o["kind"], o["journey_id"]) for o in obs) == [(k, j) for k in ("ACCESSIBILITY", "USABILITY") for j in ("J1", "J2")]


def accepted(p, **over):
    return approval([INC, p.report_digest], **{"kind": V.ACCEPTANCE_APPROVAL_KIND, **over})


def test_no_promotion_without_recorded_stakeholder_acceptance_of_this_increment():
    p = plan()
    assert V.acceptance_refusal(p, INC, [accepted(p)], now=NOW) is None
    assert "no recorded acceptance by prateek (finance manager)" in V.acceptance_refusal(p, INC, [], now=NOW)
    for bad in (approval([SHA, p.report_digest], kind=V.ACCEPTANCE_APPROVAL_KIND),                # other increment
                approval([INC, SHA], kind=V.ACCEPTANCE_APPROVAL_KIND),                            # other plan
                approval([INC], kind=V.ACCEPTANCE_APPROVAL_KIND),
                accepted(p, approver={"id": "olivia", "kind": "human"}),                          # another person
                accepted(p, approver={"id": "prateek", "kind": "service"}), accepted(p, approver=AGENT),
                accepted(p, state="STALE"), accepted(p, state="REQUESTED"), accepted(p, kind="SPEC"),
                accepted(p, project=new_id("prj")), accepted(p, expires="2026-12-01T00:00:00.000Z")):
        assert V.acceptance_refusal(p, INC, [bad], now=NOW), bad
    assert V.acceptance_refusal(p, "latest", [accepted(p)], now=NOW)


@pytest.mark.parametrize("change", [lambda s: s[0].pop("contact_ref"), lambda s: s[0].update(contact_ref=""),
                                    lambda s: s.append({**s[0], "id": "S9", "contact_ref": "olivia"})])
def test_an_acceptance_role_is_one_named_person(change):
    r = report()
    change(r["stakeholders"])
    with pytest.raises(ValidationError, match="exactly one stakeholder with a contact_ref"):
        V.parse_plan(r, PLAN, profile=V.WEB_SAAS_PROFILE)


def test_a_check_that_was_not_compiled_or_not_evaluated_blocks_promotion():
    p = plan()
    obs = V.obligations(p)
    shown = {o["id"]: approval([INC, p.report_digest, record_digest(o)], kind=V.ACCEPTANCE_APPROVAL_KIND) for o in obs}

    def refusal(approvals, compiled=tuple(shown), evaluates=lambda who: True):
        return V.promotion_refusal(p, INC, approvals, compiled=compiled, evaluates=evaluates, now=NOW)
    everything = [accepted(p), *shown.values()]
    assert refusal(everything) is None
    assert "no recorded acceptance" in refusal([*shown.values()])
    for o in obs:
        assert "was not compiled" in refusal(everything, compiled=[i for i in shown if i != o["id"]])
        assert "no passing independent evaluation" in refusal([accepted(p), *(a for i, a in shown.items() if i != o["id"])])
    assert "no passing independent evaluation" in refusal(everything, evaluates=lambda who: False)


def test_each_outcome_measure_has_a_reading_or_an_open_item():
    p = plan()
    rel = "2026-12-01T00:00:00.000Z"
    for now, overdue in (("2026-12-20T00:00:00.000Z", False), ("2026-12-31T00:00:00.000Z", True)):
        (item,) = V.open_items(p, released_at=rel, now=now, readings={})
        assert (item["measure_id"], item["owner"], item["overdue"]) == ("O1", "finance manager", overdue)
        assert V.open_items(p, released_at=rel, now=now, readings={"O1": "1.5 days"}) == []
    assert V.open_items(p, released_at=rel, now="2026-11-30T00:00:00.000Z", readings={}) == []
