"""How the verification controller's service follows the owner's decisions about requirements (asmh/verify/controller_approved.py; external review of
2026-12-28, DEC28-02): a withdrawal, a next version under another name, a requirement that the design derives, and a service that was started again.

Trusts: the signed decision, the project's own ledger. Probes: the older decision, a decision by the wrong key, a derived requirement that adds
something, that changes or that vanishes."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, new_id
from asmh.verify.api import CONTROLLER
from tests.dev import signed_approvals as SA
from tests.dev import test_verify_service as TVS
from tests.dev.test_controller_authority import _asked, _session, opened
from tests.dev.test_controller_service import OBLIGATIONS, PRJ, _publish, verified, zone  # noqa: F401 (fixtures)
from tests.dev import zone_services as Z

R1, R2, CHILD = TVS.REQ, "req_second", "req_child"


def child(**over):
    parent = SA.requirement(R1)
    texts = [{**parent["acceptance_criteria"][0], "id": f"{CHILD}.AC1"}]
    return {**SA.requirement(CHILD, (1,)), "acceptance_criteria": texts, "derived_from": {
        "parent": {"id": R1, "version": 1}, "design_task": "tsk_2", "adds_behaviour": False,
        "criterion_trace": [{"child_criterion": f"{CHILD}.AC1", "parent_criteria": [f"{R1}.AC1"]}]}, **over}


def in_force(zone):  # noqa: F811
    return sorted(_session(zone).approved.versions.items())


def test_a_withdrawal_is_the_owners_signed_one(zone, verified):  # noqa: F811
    both = SA.packet(PRJ, SA.requirement(R1), SA.requirement(R2), proposals=())
    _asked(zone.service, both, SA.decision(both, day=1))
    assert in_force(zone) == [(R1, 1), (R2, 1)]
    without = SA.packet(PRJ, SA.requirement(R2))
    with pytest.raises(PolicyDenied, match="nobody signed that they are superseded or withdrawn"):
        _asked(zone.service, without, SA.decision(without, day=2))
    gone = SA.packet(PRJ, SA.requirement(R1), SA.requirement(R2), proposals=[{"requirement": R1, "version": 1, "reason": "not wanted"}])
    signed = SA.decision(gone, day=2, withdraw=[R1])
    tests = [t["handle"] for t in verified.store.inventory(CONTROLLER, purpose="t")]
    got = _asked(zone.service, gone, signed)
    assert sorted(got["retired"]) == sorted(tests) and in_force(zone) == [(R2, 1)]
    _asked(zone.service, without, SA.decision(without, day=3))
    with pytest.raises(PolicyDenied, match="older than the one in force"):       # the decision from before the withdrawal
        _asked(zone.service, both, SA.decision(both, day=1))


def test_a_next_version_names_what_it_replaces(zone, verified):  # noqa: F811
    after = SA.packet(PRJ, SA.requirement(R2, supersedes=R1))
    _asked(zone.service, after, SA.decision(after, day=1))
    assert in_force(zone) == [(R2, 1)] and verified.store.usable_tests(CONTROLLER, "TO-ADD", purpose="t") == []


def test_a_derived_requirement_stays_within_its_signed_parent(zone, verified):  # noqa: F811
    parent = SA.packet(PRJ, SA.requirement(R1))
    signed = SA.decision(parent)
    more = child()
    more["acceptance_criteria"] = [{**more["acceptance_criteria"][0], "then": "the result is returned within 5 seconds"}]
    for lie in (more, child(derived_from={**child()["derived_from"], "parent": {"id": R1, "version": 7}}),
                child(derived_from={**child()["derived_from"], "criterion_trace": []}), child(criteria=[f"{R1}.AC1"])):
        _asked(zone.service, parent, signed, [lie])
        assert in_force(zone) == [(R1, 1)]
    _asked(zone.service, parent, signed, [child()])
    assert in_force(zone) == sorted([(CHILD, 1), (R1, 1)])
    for later in ([], [child(statement="Something else.")]):
        with pytest.raises(PolicyDenied, match="nobody signed a change of it"):
            _asked(zone.service, parent, signed, later)
    assert in_force(zone) == sorted([(CHILD, 1), (R1, 1)])


def test_a_service_that_starts_again_knows_nothing_until_it_is_shown(zone, verified):  # noqa: F811
    run = verified.verify()
    zone.cz.close()
    zone.cz = opened(zone, PRJ, **Z.under_protocol())
    service = zone.cz.service
    assert service.ask("approved_now")["requirements"] is None
    with pytest.raises(PolicyDenied, match="no signed requirement review of this project was shown"):
        service.store().admit(CONTROLLER, {**TVS.ptest(TVS.C1, TVS.PROT1 + b"\n", "TO-ADD"), "project_id": PRJ}, TVS.PROT1 + b"\n")
    assert run.outcome == "PASS"
    SA.show(service, SA.requirement(R1), obligations=OBLIGATIONS)
    assert service.ask("approved_now")["requirements"] and [e["kind"] for e in zone.controller.entries(PRJ)].count("APPROVED") == 1      # the same decision


def test_a_project_is_shown_its_own_records_only(zone):  # noqa: F811
    other = SA.packet(new_id("prj"), SA.requirement(R1))
    with pytest.raises(PolicyDenied):
        _asked(zone.service, other, SA.decision(other))
