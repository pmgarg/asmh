"""Verifier capability register (A's capability-gap review after runs 26 and 35): every test obligation of an approved
design maps to the route that verifies it, or to the missing capability, before any build task is planned."""
from __future__ import annotations

import copy

import pytest

from asmh.verify.capabilities import (BLACK_BOX_TEST, IN_PROCESS_TEST, PRODUCT_JOURNEY, obligation_route, register,
                                      route_problem_for_test, unroutable)
from tests.dev.cp23_neutral_texts import NEUTRAL_TEXTS  # CP23 setup: approved, needless criterion texts

R = "req_01J00000000000000000000001"
API = {"id": "IF-ADD", "kind": "API_OPERATION", "name": "GET /add", "signature": {"method": "GET", "path": "/add"},
       "realises": [f"{R}.AC1"]}
CLI = {"id": "IF-INSTALL", "kind": "CLI_COMMAND", "name": "install.sh", "signature": {"argv": ["sh", "install.sh"]},
       "realises": [f"{R}.AC3"]}
LIB = {"id": "IF-LIB", "kind": "LIBRARY_API", "name": "add()", "signature": {"function": "add"}, "realises": [f"{R}.AC4"]}
UI = {"id": "IF-UI", "kind": "UI_VIEW", "name": "home", "signature": {"view": "home"}, "realises": [f"{R}.AC5"]}


def ob(oid="TO-ADD", tier=2, ifs=("IF-ADD",), crit=(f"{R}.AC1",), trigger="CALL", ops=("EQUALS",), **expected):
    return {"id": oid, "level": "INTEGRATION", "interfaces": list(ifs), "criteria": list(crit), "tier": tier,
            "contract": {"preconditions": [], "inputs": {}, "trigger": {"kind": trigger, "ref": ifs[0]},
                         "expected": dict(expected), "assertions": [{"subject": "s", "operator": o, "expected": 1}
                                                                    for o in ops],
                         "polarity": "POSITIVE", "cleanup": []}}


COMP = {"interfaces": [API, CLI, LIB, UI]}


def comp(*obs):
    c = copy.deepcopy(COMP)
    c["test_obligations"] = list(obs)
    return c


def test_http_obligations_route_to_black_box_tests():
    assert obligation_route(ob(), comp(), criteria_texts=NEUTRAL_TEXTS) == (BLACK_BOX_TEST, None)


def test_cli_only_criteria_route_to_the_product_journey():
    o = ob("TO-INSTALL", ifs=("IF-INSTALL",), crit=(f"{R}.AC3",), trigger="CLI")
    assert obligation_route(o, comp(), criteria_texts=NEUTRAL_TEXTS) == (PRODUCT_JOURNEY, None)


def test_tier1_obligations_route_in_process():
    assert obligation_route(ob("TO-LIB", tier=1, ifs=("IF-LIB",), crit=(f"{R}.AC4",)), comp(), criteria_texts=NEUTRAL_TEXTS) == (IN_PROCESS_TEST, None)


@pytest.mark.parametrize("o,needle", [
    (ob("TO-LIB", ifs=("IF-LIB",), crit=(f"{R}.AC4",)), "test host for library calls"),
    (ob("TO-UI", ifs=("IF-UI",), crit=(f"{R}.AC5",), trigger="UI_ACTION"), "browser driver"),
    (ob(trigger="EVENT"), "event bus"),
    (ob(trigger="SCHEDULE"), "clock or scheduler"),
    (ob(ops=("EMITS",)), "cannot be observed"),
    (ob(events_emitted=["expense.created"]), "event bus"),
    (ob(trigger="CLI"), "CR-0018"),
])
def test_unobservable_tier2_obligations_name_the_missing_capability(o, needle):
    route, why = obligation_route(o, comp(), criteria_texts=NEUTRAL_TEXTS)
    assert route is None and needle in why, why


def test_a_restart_contract_is_refused_for_a_protected_test():
    o = ob()
    o["contract"]["sequence"] = ["create an expense", "restart the service", "list expenses"]
    route, why = obligation_route(o, comp(), criteria_texts=NEUTRAL_TEXTS)
    assert route is None and "restart" in why


def test_unroutable_lists_every_obligation_without_a_route():
    c = comp(ob(), ob("TO-LIB", ifs=("IF-LIB",), crit=(f"{R}.AC4",)), ob("TO-EV", trigger="MESSAGE"))
    why = unroutable(c, criteria_texts=NEUTRAL_TEXTS)
    assert len(why) == 2 and why[0].startswith("TO-EV") and why[1].startswith("TO-LIB")


def test_tests_are_refused_where_their_route_cannot_verify_them():
    c = comp()
    assert route_problem_for_test({"mode": "BLACK_BOX"}, ob(), c, criteria_texts=NEUTRAL_TEXTS) is None
    assert "BLACK_BOX" in route_problem_for_test({"mode": "IN_PROCESS"}, ob(), c, criteria_texts=NEUTRAL_TEXTS)
    assert "product-validation journey" in route_problem_for_test(
        {"mode": "BLACK_BOX"}, ob("TO-INSTALL", ifs=("IF-INSTALL",), crit=(f"{R}.AC3",), trigger="CLI"), c, criteria_texts=NEUTRAL_TEXTS)
    assert "no verification route" in route_problem_for_test({"mode": "BLACK_BOX"}, ob(trigger="EVENT"), c, criteria_texts=NEUTRAL_TEXTS)


def test_the_register_is_plain_data():
    reg = register()
    assert reg[BLACK_BOX_TEST]["launch_settings"] is True and reg[BLACK_BOX_TEST]["restart"] is False
    assert "EMITS" not in reg[BLACK_BOX_TEST]["operators"] and reg[IN_PROCESS_TEST]["tiers"] == (1,)
    assert "RAISES" in reg[BLACK_BOX_TEST]["operators"]
    assert reg[PRODUCT_JOURNEY]["restart"] is True and reg[PRODUCT_JOURNEY]["stored_files"] is True


def test_an_obligation_naming_no_design_interface_is_a_design_defect_not_a_test_refusal():
    o = ob(ifs=("IF-NOPE",))
    route, why = obligation_route(o, comp(), criteria_texts=NEUTRAL_TEXTS)
    assert route is None and "names no interface" in why
    assert route_problem_for_test({"mode": "BLACK_BOX"}, o, comp(), criteria_texts=NEUTRAL_TEXTS) is None


def test_interfaces_may_be_named_by_name():
    assert obligation_route(ob(ifs=("GET /add",)), comp(), criteria_texts=NEUTRAL_TEXTS) == (BLACK_BOX_TEST, None)


def test_raises_on_an_http_operation_is_an_observable_error_response():
    # run 36: TO-HEALTH-REFUSED (tier 2, CALL, RAISES on GET /health) ran and passed as a black-box test
    assert obligation_route(ob(ops=("RAISES",)), comp(), criteria_texts=NEUTRAL_TEXTS) == (BLACK_BOX_TEST, None)
    route, why = obligation_route(ob(ops=("RAISES", "EMITS")), comp(), criteria_texts=NEUTRAL_TEXTS)
    assert route is None and "EMITS" in why
