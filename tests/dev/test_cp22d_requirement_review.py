"""cp22 F-runtime-02 (owner decision 2026-12-18, Option B interim, APPROVED-CONDITIONAL): FR-RQ-13 / LLD C06.7.

The independent requirement-quality review is a HUMAN-backed REQUIREMENT_REVIEW on the existing approval machinery:

* the reviewer records a verdict per requirement on each of the eight 29148 characteristics plus the set-level
  completeness and consistency (`record:requirement_review`), bound to the exact requirement-set digest (and the
  stakeholder map digest); a REVIEW approval of that record is requested and the same human grants it;
* the reviewer must be a human independent of every requirement author: agents, the evaluation operator, authors and
  simulated stakeholders are refused;
* SPEC approval (B's A01 grant of a SPEC approval and C's Q02 through approval_current(SPEC)) is refused unless a
  current, complete, all-PASS review exists: a missing verdict, FAIL or UNVERIFIABLE blocks, and so does a review of a
  set that changed since (a new requirement, a clarification, a changed stakeholder map);
* the stakeholder map (class, status CONSULTED / SIMULATED / NOT_APPLICABLE, reason) is recorded at discovery and
  validated; a malformed or missing map is refused and blocks the review.
"""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, PreconditionFailed, ValidationError, thaw
from asmh.req.review import STAKEHOLDER_CLASSES, quality_items
from tests.dev.test_integration_flow import OWNER, Platform, crit, to_requirements

AGENT = {"id": "builder-1", "kind": "agent_role"}
OPERATOR = {"id": "asmh-eval-operator", "kind": "service"}


@pytest.fixture
def p():
    s = InMemoryStateStore()
    yield Platform(s)
    s.close()


def smap(**over):
    out = []
    for c in STAKEHOLDER_CLASSES:
        e = {"class": c, "concerns": [f"{c} concerns"], "status": "NOT_APPLICABLE",
             "reason": "single-team expense tool, no such stakeholder", "stakeholder_ids": []}
        if c == "end_user":
            e = {"class": c, "concerns": ["approve expenses quickly"], "status": "CONSULTED", "stakeholder_ids": ["olivia"]}
        out.append({**e, **over.get(c, {})})
    return out


def draft(p, elic, title="Approve expense", key="d1"):
    task = {**thaw(elic.data), "id": elic.entity_id}
    return p.req.draft(task, {"title": title, "statement": f"A manager can {title.lower()}.", "kind": "FUNCTIONAL",
                              "priority": "MANDATORY", "acceptance_criteria": [crit()],
                              "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                              "assumption_ids": []}, idempotency_key=key)


def submitted(p, n=1):
    elic = to_requirements(p)
    rids = [draft(p, elic, title=f"Approve expense {i}", key=f"d{i}") for i in range(n)]
    aprs = []
    for i, rid in enumerate(rids):
        assert p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None,
                                 idempotency_key=f"s{i}") == "PROPOSED"
        aprs.append(p.proj("requirement", rid).data["pending_spec_approval"])
    return elic, rids, aprs


def all_pass(rids, **over):
    # checkpoint 23 B2: every verdict carries its evidence ({verdict, evidence}); the overrides give verdicts
    v = {i: {"verdict": "PASS", "evidence": f"checked {i}"} for i in quality_items(rids)}
    v.update({i: {"verdict": x, "evidence": f"checked {i}"} for i, x in over.items()})
    return v


def review(p, rids, reviewer=OWNER, grant=True, **over):
    rv, apr = p.req.record_quality_review(p.prj, reviewer=reviewer, verdicts=all_pass(rids, **over),
                                          idempotency_key=f"qr-{len(over)}-{reviewer['id']}")
    if grant:
        p.grant(apr, reviewer)
    return rv, apr


# ------------------------------------------------------------------------------- composed control plane: the gate

def test_spec_approval_refused_without_the_review_and_granted_with_it(p):
    _, (rid,), (apr,) = submitted(p)
    with pytest.raises((PreconditionFailed, PolicyDenied)):
        p.grant(apr, OWNER)                                        # A01 of the SPEC approval: no quality review
    assert p.approvals.record(apr)["state"] == "REQUESTED"
    with pytest.raises(PreconditionFailed):
        p.fire("requirement", rid, "Q02")
    p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, idempotency_key="map")
    rv, rapr = review(p, [rid])
    rec = p.proj("record:requirement_review", rv).data
    assert rec["assurance_type"] == "REQUIREMENT_REVIEW" and rec["reviewer"] == OWNER and rec["outcome"] == "PASS"
    assert sorted(rec["verdicts"]) == sorted(quality_items([rid]))
    assert p.approvals.record(rapr)["kind"] == "REVIEW" and p.approvals.record(rapr)["state"] == "GRANTED"
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    assert p.state("requirement", rid) == "APPROVED"


@pytest.mark.parametrize("bad", ["FAIL", "UNVERIFIABLE"])
def test_a_fail_or_unverifiable_verdict_blocks_spec_approval(p, bad):
    """Proves AT-FR-RQ-13 clause 1 (composed): FAIL/UNVERIFIABLE blocks SPEC."""
    _, (rid,), (apr,) = submitted(p)
    p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, idempotency_key="map")
    rv, _ = p.req.record_quality_review(p.prj, reviewer=OWNER, verdicts=all_pass([rid], **{f"{rid}:verifiable": bad}),
                                        idempotency_key="qr")
    assert p.proj("record:requirement_review", rv).data["outcome"] == "DEFECTS"
    assert list(thaw(p.proj("requirement", rid).data["quality_defects"])) == [f"verifiable {bad}"]
    with pytest.raises((PreconditionFailed, PolicyDenied)):
        p.grant(apr, OWNER)
    with pytest.raises(PreconditionFailed):
        p.fire("requirement", rid, "Q02")


def test_a_set_level_defect_blocks_every_requirement(p):
    _, rids, aprs = submitted(p, 2)
    p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, idempotency_key="map")
    review(p, rids, grant=False, **{"SET:consistent": "FAIL"})
    for apr in aprs:
        with pytest.raises((PreconditionFailed, PolicyDenied)):
            p.grant(apr, OWNER)


def test_missing_verdicts_are_refused_and_never_count_as_pass(p):
    _, (rid,), (apr,) = submitted(p)
    p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, idempotency_key="map")
    v = all_pass([rid])
    del v[f"{rid}:conforming"]
    with pytest.raises(ValidationError):
        p.req.record_quality_review(p.prj, reviewer=OWNER, verdicts=v, idempotency_key="qr")
    with pytest.raises(ValidationError):                            # an unknown verdict value
        p.req.record_quality_review(p.prj, reviewer=OWNER, verdicts=all_pass([rid], **{"SET:complete": "OK"}),
                                    idempotency_key="qr2")
    with pytest.raises((PreconditionFailed, PolicyDenied)):
        p.grant(apr, OWNER)


def test_a_recorded_but_ungranted_review_does_not_unlock_spec(p):
    _, (rid,), (apr,) = submitted(p)
    p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, idempotency_key="map")
    review(p, [rid], grant=False)
    with pytest.raises((PreconditionFailed, PolicyDenied)):
        p.grant(apr, OWNER)


# ------------------------------------------------------------------------------- binding and invalidation

def test_the_review_goes_stale_when_the_requirement_set_changes(p):
    elic, (rid,), (apr,) = submitted(p)
    p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, idempotency_key="map")
    rv, rapr = review(p, [rid])
    digest = p.proj("record:requirement_review", rv).data["set_digest"]
    assert quality_refusal(p, rid) is None
    rid2 = draft(p, elic, title="Reject expense", key="d-new")          # the set changed: a new requirement
    assert "stale" in quality_refusal(p, rid)
    with pytest.raises((PreconditionFailed, PolicyDenied)):
        p.grant(apr, OWNER)
    rv2, _ = review(p, [rid, rid2])                                       # a review of the new set restores it
    assert p.proj("record:requirement_review", rv2).data["set_digest"] != digest
    assert quality_refusal(p, rid) is None


def test_a_clarification_changes_the_binding_and_stales_the_review(p):
    _, (rid,), (apr,) = submitted(p)
    p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, idempotency_key="map")
    review(p, [rid])
    assert quality_refusal(p, rid) is None
    d = thaw(p.proj("requirement", rid).data)                          # content change of the PROPOSED version
    p.eng.record_data("requirement", rid, {"clarifications": [{"consultation": "c1", "answer": "A", "text": "EUR only",
                                                               "criterion": None, "by_task": "tsk-x"}]},
                      expected_version=p.proj("requirement", rid).version, project_id=p.prj,
                      actor={"id": "asmh-requirements", "kind": "service"}, note="test clarification")
    assert d["statement"] == p.proj("requirement", rid).data["statement"]
    assert "stale" in quality_refusal(p, rid)
    with pytest.raises(PreconditionFailed):
        p.fire("requirement", rid, "Q02")


def quality_refusal(p, rid):
    from asmh.core.api import ReadView
    with p.eng.store.read() as u:
        return p.cp.approval_guards.spec_quality_refusal(ReadView(u), rid)


def test_a_changed_stakeholder_map_invalidates_the_review(p):
    _, (rid,), (apr,) = submitted(p)
    p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, idempotency_key="map")
    review(p, [rid])
    p.req.record_stakeholder_map(p.prj, smap(support={"status": "SIMULATED", "reason": "persona round"}),
                                 recorded_by=OWNER, idempotency_key="map2")
    with pytest.raises((PreconditionFailed, PolicyDenied)):
        p.grant(apr, OWNER)


def test_a_review_approval_cannot_be_granted_once_its_set_changed(p):
    elic, (rid,), _ = submitted(p)
    p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, idempotency_key="map")
    _, rapr = review(p, [rid], grant=False)
    draft(p, elic, title="Reject expense", key="d-new")
    with pytest.raises((PreconditionFailed, PolicyDenied)):
        p.grant(rapr, OWNER)                                              # binds_digest_current: set changed


# ------------------------------------------------------------------------------- independence

@pytest.mark.parametrize("who", [AGENT, OPERATOR, {"id": "asmh-requirements", "kind": "service"}])
def test_agents_services_and_the_evaluation_operator_cannot_review(p, who):
    _, (rid,), _ = submitted(p)
    p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, idempotency_key="map")
    with pytest.raises(PolicyDenied):
        p.req.record_quality_review(p.prj, reviewer=who, verdicts=all_pass([rid]), idempotency_key="qr")


def test_the_author_of_a_requirement_cannot_review_it(p):
    _, (rid,), _ = submitted(p)
    p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, idempotency_key="map")
    author = thaw(p.proj("requirement", rid).data["created_by"])
    with pytest.raises(PolicyDenied):
        p.req.record_quality_review(p.prj, reviewer={"id": author["id"], "kind": "human"},
                                    verdicts=all_pass([rid]), idempotency_key="qr")


def test_a_simulated_stakeholder_cannot_review_or_grant(p):
    _, (rid,), (apr,) = submitted(p)
    p.req.record_stakeholder_map(p.prj, smap(support={"status": "SIMULATED", "reason": "persona round",
                                                      "stakeholder_ids": ["rita"]}),
                                 recorded_by=OWNER, idempotency_key="map")
    with pytest.raises(PolicyDenied):
        p.req.record_quality_review(p.prj, reviewer={"id": "rita", "kind": "human"}, verdicts=all_pass([rid]),
                                    idempotency_key="qr")


def test_another_human_cannot_grant_someone_elses_verdicts(p):
    """Checkpoint 23 pass 2 P2-RV-02 (one role rule): rita (directory role `reviewer`) cannot hold the role the REVIEW
    ask is requested for (owner), so her verdicts are refused BEFORE anything is recorded (before: recorded, then
    nobody could settle them); with no review the owner cannot grant SPEC; and the verdicts the owner did record are
    settled by nobody else."""
    _, (rid,), (apr,) = submitted(p)
    p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, idempotency_key="map")
    with pytest.raises(PolicyDenied):
        p.req.record_quality_review(p.prj, reviewer={"id": "rita", "kind": "human"}, verdicts=all_pass([rid]),
                                    idempotency_key="qr")
    assert not [r for r in p.listing("record:requirement_review") if r.data.get("status") == "DECIDED"]
    with pytest.raises((PreconditionFailed, PolicyDenied)):
        p.grant(apr, OWNER)                     # no decided review of the set: SPEC is not granted
    rv, rapr = p.req.record_quality_review(p.prj, reviewer=OWNER, verdicts=all_pass([rid]), idempotency_key="qr2")
    with pytest.raises(PolicyDenied):
        p.req.settle_quality_review(rv, rapr, p.proj("approval", rapr).data["binds_digest"], grant=True,
                                    decider={"id": "rita", "kind": "human"})


# ------------------------------------------------------------------------------- stakeholder map

@pytest.mark.parametrize("mut", [
    lambda m: m[1:],                                                         # a class missing
    lambda m: [{**m[0], "status": "MAYBE"}] + m[1:],                         # unknown status
    lambda m: m[:1] + [{**m[1], "reason": ""}] + m[2:],                     # NOT_APPLICABLE without a reason
    lambda m: m[:1] + [{**m[1], "status": "SIMULATED", "reason": " "}] + m[2:],
    lambda m: [{**m[0], "stakeholder_ids": []}] + m[1:],                    # CONSULTED with nobody
    lambda m: m + [dict(m[0])],                                              # a class twice
])
def test_a_malformed_stakeholder_map_is_refused(p, mut):
    submitted(p)
    with pytest.raises(ValidationError):
        p.req.record_stakeholder_map(p.prj, mut(smap()), recorded_by=OWNER, idempotency_key="map")


def test_a_missing_stakeholder_map_blocks_the_review(p):
    _, (rid,), _ = submitted(p)
    with pytest.raises(ValidationError):
        p.req.record_quality_review(p.prj, reviewer=OWNER, verdicts=all_pass([rid]), idempotency_key="qr")


def test_only_a_human_records_the_stakeholder_map(p):
    submitted(p)
    with pytest.raises(PolicyDenied):
        p.req.record_stakeholder_map(p.prj, smap(), recorded_by=AGENT, idempotency_key="map")


def test_the_reviewed_set_records_every_member_and_its_binding(p):
    _, rids, _ = submitted(p, 2)
    p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, idempotency_key="map")
    rv, _ = review(p, rids)
    rec = thaw(p.proj("record:requirement_review", rv).data)
    assert [e["id"] for e in rec["set"]] == sorted(rids)
    assert all(e["spec_binding"].startswith("sha256:") for e in rec["set"])
    assert set(rec["items"]) == set(quality_items(rids)) and {"SET:complete", "SET:consistent"} <= set(rec["items"])
    assert len([i for i in rec["items"] if i.startswith(rids[0])]) == 8



def test_a_simulated_stakeholder_is_refused_as_spec_approver(p):
    """Proves AT-FR-RQ-13 clause 2: a simulated persona cannot grant SPEC."""
    from asmh.core.api import ReadView
    _, (rid,), _ = submitted(p)
    p.req.record_stakeholder_map(p.prj, smap(support={"status": "SIMULATED", "reason": "persona round",
                                                      "stakeholder_ids": ["pat"]}),
                                 recorded_by=OWNER, idempotency_key="map")
    review(p, [rid])
    with p.eng.store.read() as u:
        g = p.cp.approval_guards
        assert g.spec_quality_refusal(ReadView(u), rid, "olivia") is None
        assert "simulated" in g.spec_quality_refusal(ReadView(u), rid, "pat")


def test_without_the_composed_port_spec_approval_fails_closed(p):
    from asmh.core.api import ReadView
    from asmh.policy.api import ApprovalGuards, Directory
    _, (rid,), _ = submitted(p)
    with p.eng.store.read() as u:
        assert "fail closed" in ApprovalGuards(Directory({}), {}).spec_quality_refusal(ReadView(u), rid)
