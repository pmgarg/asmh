"""How the verification controller's service follows the owner's decisions about requirements (asmh/verify/controller_approved.py; external review of
2026-12-28, DEC28-02): a withdrawal, a next version under another name, a requirement that the design derives, and a service that was started again.

Trusts: the signed decision, the project's own ledger. Probes: the older decision, a decision by the wrong key, a derived requirement that adds
something, that changes or that vanishes."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, ValidationError, new_id
from asmh.verify.api import CONTROLLER
from tests.dev import signed_approvals as SA
from tests.dev import test_verify_service as TVS
from tests.dev.test_controller_authority import _asked, _session, opened
from tests.dev.owner_signing import owner_key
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


# ------------------------------------------------------------------------------------ a person's yes to how each criterion is verified (1 January 2027)
TWO = {"TO-ADD": [TVS.C1], "TO-MUL": [TVS.C2]}


def _design(**over):
    return SA.design(PRJ, TWO, {R1: 1}, **over)


def _new_test(service):
    body = TVS.PROT1 + b"\n# one more\n"
    return service.store().admit(CONTROLLER, {**TVS.ptest(TVS.C1, body, "TO-ADD"), "project_id": PRJ}, body)


def _edited(table):
    table["criteria"][0]["ways"][0]["cannot"] = []


@pytest.mark.parametrize("lie, why", [
    (lambda: SA.methods(_design(), SA.requirement(R1), verdict="DENY"), "only the yes"),
    (lambda: SA.methods(_design(), SA.requirement(R1), leave_out=[TVS.C2]), "acknowledged"),
    (lambda: SA.methods(_design(), SA.requirement(R1), key=owner_key("mallory-owner")), "register|signature|key"),
    (lambda: SA.methods(_design(operation="POST /other"), SA.requirement(R1)), "another design"),
    (lambda: SA.methods(SA.design(PRJ, TWO, {R1: 2}), SA.requirement(R1, version=2)), "other requirement versions"),
    (lambda: SA.methods(_design(), SA.requirement(R1, thens=["the sum is returned as a number"])), "other requirement versions"),
    (lambda: SA.methods(_design(), SA.requirement(R1), edit=_edited), "another verifier"),
    (lambda: SA.methods(SA.design(new_id("prj"), TWO, {R1: 1}), SA.requirement(R1)), "this project"),
    (lambda: {**SA.methods(_design(), SA.requirement(R1)), "packet": SA.methods(_design(operation="POST /other"), SA.requirement(R1))["packet"]}, "another packet")],
    ids=["a no", "a criterion left out", "a stranger", "another design", "another version", "other words", "the limits struck out", "another project", "another packet"])
def test_the_service_takes_only_a_registered_persons_yes_to_exactly_its_own_table(zone, lie, why):  # noqa: F811
    """Whatever the control plane says: without that signature no test is taken. The service computes the table itself."""
    service, packet = zone.service, SA.packet(PRJ, SA.requirement(R1))
    service.before = lambda _name: None
    _asked(service, packet, SA.decision(packet, day=1))
    service.ask("approve_design", compilation=_design())
    _session(zone).approved.methods = None
    with pytest.raises((PolicyDenied, ValidationError), match=why):
        service.ask("approve_methods", **lie())
    assert service.ask("approved_now")["methods"] is None
    with pytest.raises(PolicyDenied, match="no person's signed yes"):
        _new_test(service)
    service.ask("approve_methods", **SA.methods(_design(), SA.requirement(R1)))
    assert _new_test(service) and [e["kind"] for e in zone.controller.entries(PRJ)].count("METHODS") >= 1


def test_a_run_gives_no_evidence_once_the_yes_is_for_something_older_or_its_key_is_revoked(zone, verified):  # noqa: F811
    run, kept = verified.verify(), _session(zone).approved.methods
    assert run.outcome == "PASS"
    zone.service.before = lambda _name: None
    zone.service.ask("approve_design", compilation=_design(operation="GET /sum"))                     # a later design that nobody has signed for
    with pytest.raises(PolicyDenied, match="no person's signed yes"):
        _publish(verified, run)
    zone.service.ask("approve_design", compilation=_design())
    _session(zone).approved.methods = {**kept, "key": "SHA256:gone"}                                  # no ACTIVE key of the deployment any more
    with pytest.raises(PolicyDenied, match="no person's signed yes"):
        _publish(verified, run)
    _session(zone).approved.methods = kept
    assert _publish(verified, run)


def test_no_yes_covers_a_criterion_that_the_verifier_has_no_way_for(zone):  # noqa: F811
    """The register comes first: a design whose interface the verifier cannot reach gets nothing, and nobody can sign it."""
    service, packet = zone.service, SA.packet(PRJ, SA.requirement(R1))
    service.before = lambda _name: None
    _asked(service, packet, SA.decision(packet, day=1))
    library = _design(mode="LIBRARY_API", operation="add")
    service.ask("approve_design", compilation=library)
    with pytest.raises(ValidationError, match="no person is asked"):
        SA.methods(library, SA.requirement(R1))
    with pytest.raises(PolicyDenied):
        service.ask("approve_methods", **SA.methods(_design(), SA.requirement(R1)))
    with pytest.raises(PolicyDenied, match="has no way"):
        _new_test(service)
