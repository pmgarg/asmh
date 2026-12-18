"""Checkpoint 20 review CP20-03 (P1, A+D): every verification route is checked against every need of an obligation.

Before: a criterion realised only by CLI_COMMAND interfaces returned PRODUCT_JOURNEY before any per-effect check, and a
tier-1 obligation with side effects returned BLACK_BOX_TEST before the trigger, operator, event and restart checks, so a
supported interface type hid an unsupported observation. Now obligation_route chooses a route and then route_needs
checks the trigger, each assertion operator, each expected-result kind, each side effect, a restart and the register's
limits, for every route. A relative path that leaves the working directory is not a working-directory effect."""
from __future__ import annotations

import copy

import pytest

from asmh.verify.capabilities import (BLACK_BOX_TEST, IN_PROCESS_TEST, PRODUCT_JOURNEY, obligation_route,
                                      route_problem_for_test, unroutable)
from asmh.verify.disk import side_effect_class
from tests.dev.cp23_neutral_texts import NEUTRAL_TEXTS  # CP23 setup: approved, needless criterion texts

R = "req_01J00000000000000000000001"
API = {"id": "IF-ADD", "kind": "API_OPERATION", "name": "GET /add", "signature": {"method": "GET", "path": "/add"},
       "realises": [f"{R}.AC1"]}
CLI = {"id": "IF-EXPORT", "kind": "CLI_COMMAND", "name": "export", "signature": {"command": "export"},
       "realises": [f"{R}.AC2"]}
WD = "creates export.csv in the working directory"


def ob(tier=2, ifs=("IF-ADD",), crit=f"{R}.AC1", trigger="CALL", ops=("EQUALS",), **contract):
    c = {"preconditions": [], "inputs": {}, "trigger": {"kind": trigger, "ref": ifs[0]}, "expected": {},
         "assertions": [{"subject": "s", "operator": o, "expected": 1} for o in ops], "polarity": "POSITIVE",
         "cleanup": []}
    c.update(contract)
    return {"id": "TO-X", "level": "END_TO_END", "interfaces": list(ifs), "criteria": [crit], "tier": tier,
            "contract": c}


def cli(trigger="CLI", **kw):
    return ob(ifs=("IF-EXPORT",), crit=f"{R}.AC2", trigger=trigger, **kw)


def comp():
    return {"interfaces": copy.deepcopy([API, CLI])}


def test_supported_shapes_still_route():
    assert obligation_route(cli(), comp(), criteria_texts=NEUTRAL_TEXTS) == (PRODUCT_JOURNEY, None)
    assert obligation_route(cli(expected={"side_effects": [WD]}), comp(), criteria_texts=NEUTRAL_TEXTS) == (PRODUCT_JOURNEY, None)
    assert obligation_route(cli(expected={"state_changes": ["the export exists"]}, ops=("CONTAINS",)),
                            comp(), criteria_texts=NEUTRAL_TEXTS) == (PRODUCT_JOURNEY, None)
    assert obligation_route(cli(sequence=["run export", "restart the product", "check export.csv"]),
                            comp(), criteria_texts=NEUTRAL_TEXTS) == (PRODUCT_JOURNEY, None)                   # journeys can restart
    assert obligation_route(ob(tier=1, expected={"side_effects": [WD]}), comp(), criteria_texts=NEUTRAL_TEXTS) == (BLACK_BOX_TEST, None)
    assert obligation_route(ob(expected={"side_effects": [WD, "removes tmp.lock from the working directory"]}),
                            comp(), criteria_texts=NEUTRAL_TEXTS)[0] is None                                   # "tmp" = TRANSIENT, still a gap
    assert obligation_route(ob(expected={"side_effects": [WD, "removes old.csv from the working directory"]}),
                            comp(), criteria_texts=NEUTRAL_TEXTS) == (BLACK_BOX_TEST, None)                    # compound, all observed
    assert obligation_route(ob(tier=1, ifs=("IF-ADD",)), comp(), criteria_texts=NEUTRAL_TEXTS) == (IN_PROCESS_TEST, None)


@pytest.mark.parametrize("o, needle", [
    # CLI-only criterion with an unsupported effect (was PRODUCT_JOURNEY before any effect check)
    (cli(expected={"side_effects": ["writes a row to the database"]}), "DATABASE"),
    (cli(expected={"side_effects": ["sends an email to the approver"]}), "NETWORK"),
    (cli(expected={"side_effects": [WD, "writes /var/log/export.log"]}), "BROAD_PERSISTENCE"),   # compound
    (cli(expected={"side_effects": ["removes old.csv from the working directory"]}), "before/after view"),
    (cli(expected={"events_emitted": ["ExportDone"]}), "events_emitted"),
    (cli(expected={"outputs": {"stdout": "3 rows"}}), "outputs"),
    (cli(expected={"errors": ["unknown format"]}, ops=("RAISES",)), "RAISES"),
    (cli(ops=("MATCHES",)), "MATCHES"),
    (cli(trigger="SCHEDULE"), "SCHEDULE"),
    (cli(timing={"max_ms": 50}), "timing"),
    # tier-1 disk effect with an unsupported event, restart, trigger or operator (was BLACK_BOX_TEST at once)
    (ob(tier=1, expected={"side_effects": [WD], "events_emitted": ["Saved"]}), "events_emitted"),
    (ob(tier=1, expected={"side_effects": [WD]}, sequence=["save", "restart the service", "read"]), "restart"),
    (ob(tier=1, expected={"side_effects": [WD]}, preconditions=["after a crash of the candidate"]), "restart"),
    (ob(tier=1, expected={"side_effects": [WD]}, trigger="EVENT"), "EVENT"),
    (ob(tier=1, expected={"side_effects": [WD]}, ops=("EQUALS", "EMITS")), "EMITS"),
    (ob(tier=1, expected={"side_effects": [WD]}, timing={"max_ms": 10}), "timing"),
    (ob(tier=1, expected={"side_effects": [WD]}, trigger="CLI"), "CLI-triggered"),
    (ob(tier=1, expected={"side_effects": [WD]}, cleanup=["restart the candidate"]), "restart"),
    # relative paths that leave the working directory
    (ob(expected={"side_effects": ["writes ../shared/out.json"]}), "BROAD_PERSISTENCE"),
    (ob(tier=1, expected={"side_effects": ["creates data/../../escape.txt"]}), "BROAD_PERSISTENCE"),
    (cli(expected={"side_effects": ["writes report.csv in the parent directory"]}), "BROAD_PERSISTENCE"),
    # tier-1 in-process: events and restarts are not observed either
    (ob(tier=1, expected={"events_emitted": ["Added"]}), "events_emitted"),
    (ob(tier=1, sequence=["add", "reboot", "read"]), "restart"),
])
def test_every_route_checks_every_need(o, needle):
    route, why = obligation_route(o, comp(), criteria_texts=NEUTRAL_TEXTS)
    assert route is None and needle in why, (route, why)
    c = dict(comp(), test_obligations=[o])
    assert unroutable(c, criteria_texts=NEUTRAL_TEXTS) == [why]
    for mode in ("BLACK_BOX", "IN_PROCESS"):
        assert "no verification route" in route_problem_for_test({"mode": mode}, o, comp(), criteria_texts=NEUTRAL_TEXTS)


@pytest.mark.parametrize("text", ["writes ../out.json", "creates data/../../x.txt", 'writes "../x.txt"',
                                  "writes ..\\x.txt", "writes a file in the parent directory"])
def test_relative_paths_outside_the_working_directory_are_not_working_directory_effects(text):
    assert side_effect_class(text) == "BROAD_PERSISTENCE"


@pytest.mark.parametrize("text", ["creates exports/report.csv", "creates out.json in the working directory",
                                  "writes report..csv in the working directory"])
def test_relative_paths_inside_stay_working_directory_effects(text):
    assert side_effect_class(text) == "WORKING_DIRECTORY"
