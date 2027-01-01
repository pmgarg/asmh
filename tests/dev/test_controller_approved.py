"""How the verification controller's service follows the owner's decisions about requirements (asmh/verify/controller_approved.py; external review of
2026-12-28, DEC28-02): a withdrawal, a next version under another name, a requirement that the design derives, and a service that was started again.

Trusts: the signed decision, the project's own ledger. Probes: the older decision, a decision by the wrong key, a derived requirement that adds
something, that changes or that vanishes."""
from __future__ import annotations

import contextlib
from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, PolicyDenied, Unavailable, ValidationError, new_id
from asmh.sched.composition import SerializedStore
from asmh.verify import approved_records
from asmh.verify.api import CONTROLLER
from asmh.verify.approved_records import Presenter
from asmh.verify.controller_reviews import time_of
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


def _new_test(service, n=0):
    body = TVS.PROT1 + b"\n# one more\n" + b"\n" * n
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


# ------------------------------------------------------------- an approval that ended authorizes nothing more (reviewer on 679751eb, finding 2)
def _ends(how, zone, plane):  # noqa: F811
    """The same design, requirements and verifier; only the approval is no longer in force."""
    if how == "run out":                                                                              # by the service's own clock, whatever the plane says
        zone.controller.clock = lambda: time_of("2999-01-01T00:00:00Z").timestamp()
    else:
        plane.states["apr_methods"] = how


class _Plane:
    """The plane's log as the Presenter reads it: the signed review, the design, and the approvals of the verification methods with their states."""

    def __init__(self, zone, requirements, design):  # noqa: F811
        packet = SA.packet(PRJ, *requirements)
        self.review, self.design = (packet, [SA.decision(packet, day=1)]), design
        self.states, self.kept, self.tests = {}, [], 0
        self.presenter = zone.service.before = Presenter(zone.service, None, PRJ, now=lambda: None)

    def new_test(self):
        """A test that comes in through the plane's store, which shows the service what is in force before the call (asmh.sched.composition)."""
        self.tests += 1
        return _new_test(SimpleNamespace(store=lambda: SerializedStore(
            self.presenter.service.store(), before=self.presenter, operator=SimpleNamespace(decide=lambda: None, clear=lambda: None))), self.tests)

    def sign(self, approval):
        self.states[approval] = "GRANTED"
        self.kept.append((approval, SA.methods(self.design, SA.requirement(R1), approval=approval)))

    def shown(self):
        live = {a for a, s in self.states.items() if s == "GRANTED"}
        last = next((m for a, m in reversed(self.kept) if a in live), None)
        return {"withdrawals": [], "review": self.review, "derived": [], "retired": [], "design": self.design, "methods_in_force": live,
                "methods": None if last is None else (last["packet"], last["signed"])}


@pytest.fixture
def plane(zone, verified, monkeypatch):  # noqa: F811
    out = _Plane(zone, [SA.requirement(R1)], _design())
    out.sign("apr_methods")
    monkeypatch.setattr(approved_records, "shown_records", lambda _view, _project, _now: out.shown())
    monkeypatch.setattr(approved_records, "ReadView", lambda u: u)
    out.presenter.read = lambda: contextlib.nullcontext(None)
    return out


@pytest.mark.parametrize("how", ["REVOKED", "STALE", "run out"])
def test_an_approval_that_ended_authorizes_no_test_no_run_and_no_evidence_of_an_earlier_run(zone, verified, plane, how):  # noqa: F811
    run, service, other = verified.verify(), zone.service, verified.verify(name="b")
    assert run.outcome == other.outcome == "PASS" and _publish(verified, run) and plane.new_test()
    _ends(how, zone, plane)
    for act in (plane.new_test, lambda: verified.verify(name="c"), lambda: _publish(verified, other)):        # `other` ran while the yes was in force
        with pytest.raises(PolicyDenied, match="no person's signed yes"):
            act()
    assert service.ask("approved_now")["methods"] is None and plane.design == _session(zone).approved.design
    service.before = lambda _name: None
    with pytest.raises(PolicyDenied, match="has ended or run out"):                                     # the same signature, shown again
        service.ask("approve_methods", **plane.kept[0][1])
    with pytest.raises(PolicyDenied, match="has ended or run out"):                                     # and the same approval, signed once more
        service.ask("approve_methods", **SA.methods(_design(), SA.requirement(R1)))
    if how != "run out":                                                                                # a new approval of the same table opens it again
        service.before = plane.presenter
        plane.sign("apr_methods_2")
        assert plane.new_test() and verified.verify(name="d").outcome == "PASS" and _publish(verified, other)


def test_an_end_is_kept_over_a_restart_and_a_service_that_cannot_take_it_gives_nothing(zone, verified, plane, monkeypatch):  # noqa: F811
    run = verified.verify()
    plane.states["apr_methods"] = "REVOKED"
    ask = zone.service.ask

    def lost(name, **kw):
        if name == "end_methods":
            raise Unavailable("the service does not answer")
        return ask(name, **kw)
    monkeypatch.setattr(zone.service, "ask", lost)
    for act in (plane.new_test, lambda: verified.verify(name="b"), lambda: _publish(verified, run)):
        with pytest.raises(AsmhError, match="does not answer"):
            act()
    monkeypatch.setattr(zone.service, "ask", ask)
    with pytest.raises(PolicyDenied, match="no person's signed yes"):
        _publish(verified, run)
    zone.cz.close()
    zone.cz = opened(zone, PRJ, **Z.under_protocol())
    service, packet = zone.cz.service, SA.packet(PRJ, SA.requirement(R1))
    service.before = lambda _name: None
    _asked(service, packet, SA.decision(packet, day=1))
    service.ask("approve_design", compilation=_design())
    with pytest.raises(PolicyDenied, match="has ended or run out"):
        service.ask("approve_methods", **plane.kept[0][1])
    with pytest.raises(PolicyDenied, match="no person's signed yes"):
        _new_test(service)


@pytest.mark.parametrize("state, expires, counts", [("GRANTED", "2026-12-20T00:00:00Z", True), ("GRANTED", "2026-12-19T09:00:00Z", False),
                                                    ("REVOKED", "2026-12-20T00:00:00Z", False), ("STALE", "2026-12-20T00:00:00Z", False),
                                                    ("REQUESTED", "2026-12-20T00:00:00Z", False)])
def test_the_plane_shows_a_signature_only_while_its_approval_is_in_force(state, expires, counts):
    now = time_of("2026-12-19T09:00:00Z")
    a = SimpleNamespace(entity_id="apr_1", state=state, data={"project_id": PRJ, "subject": {"type": "verification_methods", "id": "art_d"}, "expires_at": expires})
    signed = SimpleNamespace(entity_id="apr_1", last_seq=1, version=1, data={"project_id": PRJ, "packet": {"p": 1}, "signed": {"s": 1}})
    view = SimpleNamespace(projections=lambda kind: {"approval": [a]}.get(kind, [signed]))
    assert approved_records.methods_in_force(view, PRJ, now) == ({"apr_1"} if counts else set())
    assert approved_records.signed_methods(view, PRJ, now) == (({"p": 1}, {"s": 1}) if counts else None)
