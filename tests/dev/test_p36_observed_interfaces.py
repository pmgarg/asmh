"""CR-0111 (proposed): when an address or a command counts as implemented (ARC-2), and the two items about wished-for requirements (REQ-3, FUN-3). The rule
is one function for the control plane and for the verification service. An honest release through both: test_p36_path.py, test_release_with_service.py."""
from __future__ import annotations

from types import SimpleNamespace as NS

import pytest

from asmh.sched import release_gates as R
from asmh.verify.gate_checks import observed_interfaces

A, B = "req_1.AC1", "req_1.AC2"
DESIGN = {"interfaces": [{"id": "IF-ADD", "realises": [A, B]}, {"id": "IF-INSTALL", "realises": [B]}, {"id": "IF-NOTE", "realises": []}],
          "test_obligations": [{"id": "TO-1", "interfaces": ["IF-ADD"], "criteria": [A]}, {"id": "TO-2", "interfaces": ["IF-ADD", "IF-INSTALL"], "criteria": [B]}]}


def without(obligation, **change):
    rows = [{**o, **change} if o["id"] == obligation else o for o in DESIGN["test_obligations"]]
    return {**DESIGN, "test_obligations": [o for o in rows if change or o["id"] != obligation]}


@pytest.mark.parametrize("design, passed, lacking", [
    (DESIGN, {"TO-1", "TO-2"}, []), (DESIGN, {"TO-1"}, ["IF-ADD", "IF-INSTALL"]), (DESIGN, {"TO-2"}, ["IF-ADD"]),
    (DESIGN, {"TO-1", "TO-2", "TO-9"}, []), (without("TO-1"), {"TO-2"}, ["IF-ADD"]), (without("TO-2"), {"TO-1"}, ["IF-ADD", "IF-INSTALL"]),
    (without("TO-2", criteria=[A]), {"TO-1", "TO-2"}, ["IF-ADD", "IF-INSTALL"]), (without("TO-2", interfaces=["IF-ADD"]), {"TO-1", "TO-2"}, ["IF-INSTALL"])],
    ids=["all shown", "one test did not pass", "another did not pass", "a foreign test beside them", "a criterion without a test", "an interface without a test",
         "a passing test of another criterion", "a passing test of another interface"])
def test_an_interface_is_shown_only_by_passed_tests_of_itself_and_of_each_of_its_criteria(design, passed, lacking):
    """FR-VR-33, FR-GT-01"""
    about, got = observed_interfaces(design, passed)
    assert set(about) == {"IF-ADD", "IF-INSTALL"} and got == lacking


def arc2(monkeypatch, *, run=None, states=("PASS",), traced="UNVERIFIABLE", design=DESIGN):
    """The control plane's answer to ARC-2 of a release whose merge left the signed trace answer `traced`."""
    kept = {"evidence": {"TO-1#1": "evd_1", "TO-2#1": "evd_2"}, "outcome": "PASS", "id": "vrf_1", **(run or {})}
    monkeypatch.setattr(R, "release_run", lambda view, pid, commit: kept if commit == "c1" and run != {} else None)
    gates = R.ReleaseGates(NS(currency_ports={"p": (None, lambda view, pid, commit: {k: k for k in states})}, _compilation=lambda pid: design),
                           file=None, more=None, targets=None)
    row = {"id": "evd_t", "environment_digest": "e", "policy_bundle": "b", "test_suite": {"suite_id": "s", "digest": "d"}, "result": {"outcome": traced},
           "subject": {"source_commit": "v1", "artifact_digests": [R.tree_digest("t1")]}}
    monkeypatch.setattr(gates, "_ports", lambda pid: {"publisher": NS(store=NS(revoked_ids=set, by_subject=lambda q: [row]), bundle_in_force=lambda: "b"),
                                                      "environment": NS(current_digest=lambda: "e")})
    monkeypatch.setattr(gates, "_baseline", lambda view, man: {"verified_commit": "v1", "tree": "t1"})
    gates.cp.phase2 = NS(gates=NS(suites=lambda view, pid: {"s": "d"}))
    return gates._merged(None, "p", {"source_commit": "c1"})["ARCHITECTURE", "ARC-2"].outcome


def test_the_answer_of_the_trace_stands_and_tests_speak_only_where_it_could_not_tell(monkeypatch):
    """A contradiction or a missing implementation is a FAIL that no passing test turns; without the run of exactly this commit there is no answer."""
    assert arc2(monkeypatch) == "PASS" and arc2(monkeypatch, traced="FAIL") == "FAIL"
    for broken in ({"run": {}}, {"run": {"outcome": "FAIL"}}, {"states": ("PASS", "STALE")}, {"run": {"evidence": {"TO-1#1": "evd_1"}}},
                   {"design": {"interfaces": [], "test_obligations": []}}):
        assert arc2(monkeypatch, **broken) is None, broken


@pytest.mark.parametrize("rows, outcome", [
    ([], "PASS"), ([("req_1", "PREFERRED", "APPROVED", [A])], "PASS"), ([("req_2", "PREFERRED", "APPROVED", ["req_2.AC1"])], "FAIL"),
    ([("req_2", "PREFERRED", "APPROVED", [])], "FAIL"), ([("req_1", "PREFERRED", "APPROVED", [B])], "FAIL"), ([("req_2", "PREFERRED", "WITHDRAWN", ["req_2.AC1"])], "PASS")],
    ids=["none is wished for", "shown", "not tested", "says nothing that could be tested", "tested without evidence", "withdrawn"])
def test_a_wished_for_requirement_is_shown_like_a_mandatory_one(rows, outcome):
    """REQ-3, FUN-3"""
    view = NS(projections=lambda kind: [NS(entity_id=i, state=s, data={"project_id": "p", "priority": p, "criteria": c}) for i, p, s, c in rows])
    got = R.ReleaseGates._preferred(view, "p", {"criteria": [A, B], "criteria_without_evidence": [B]}, {})
    assert {a.outcome for a in got.values()} == {outcome} and set(got) == {("REQUIREMENTS", "REQ-3"), ("FUNCTIONALITY", "FUN-3")}
