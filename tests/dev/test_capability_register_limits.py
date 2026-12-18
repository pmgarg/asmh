"""A's verifier capability inventory, gap G4 (2026-12-17, before further paid runs): the router enforces the capability
register's own limits. An obligation with a timing bound, concurrent requests, a dependency service in its fixtures or
preconditions, a non-Python interface binding, or a test level no executor runs (PROTOCOL_CONFORMANCE, HIL_SIMULATION)
is unroutable (escalated as a verifier capability gap), never an ordinary black-box or in-process test; a test for it is
refused when written."""
from __future__ import annotations

import copy

import pytest

from asmh.verify.capabilities import (BLACK_BOX_TEST, IN_PROCESS_TEST, obligation_route, route_problem_for_test,
                                      unroutable)
from tests.dev.cp23_neutral_texts import NEUTRAL_TEXTS  # CP23 setup: approved, needless criterion texts

R = "req_01J00000000000000000000001"
API = {"id": "IF-ADD", "kind": "API_OPERATION", "name": "GET /add", "signature": {"method": "GET", "path": "/add"},
       "realises": [f"{R}.AC1"]}
LIB = {"id": "IF-LIB", "kind": "LIBRARY_API", "name": "add()", "signature": {"function": "add"}, "realises": [f"{R}.AC4"]}


def ob(tier=2, ifs=("IF-ADD",), level="END_TO_END", **contract):
    c = {"preconditions": [], "inputs": {}, "trigger": {"kind": "CALL", "ref": ifs[0]}, "expected": {},
         "assertions": [{"subject": "s", "operator": "EQUALS", "expected": 1}], "polarity": "POSITIVE", "cleanup": []}
    c.update(contract)
    return {"id": "TO-X", "level": level, "interfaces": list(ifs), "criteria": [f"{R}.AC1"], "tier": tier, "contract": c}


def comp(*ifs):
    return {"interfaces": copy.deepcopy(list(ifs) or [API, LIB])}


def test_plain_obligations_still_route():
    assert obligation_route(ob(), comp(), criteria_texts=NEUTRAL_TEXTS) == (BLACK_BOX_TEST, None)
    assert obligation_route(ob(tier=1, ifs=("IF-LIB",)), comp(), criteria_texts=NEUTRAL_TEXTS) == (IN_PROCESS_TEST, None)
    py = dict(API, binding={"language": "PYTHON", "encoding": "JSON"})
    assert obligation_route(ob(), comp(py), criteria_texts=NEUTRAL_TEXTS) == (BLACK_BOX_TEST, None)
    # an in-process SQLite store is not a dependency service
    assert obligation_route(ob(fixtures=["an empty SQLite database file"]), comp(), criteria_texts=NEUTRAL_TEXTS)[0] == BLACK_BOX_TEST


@pytest.mark.parametrize("o,c,needle", [
    (ob(level="PROTOCOL_CONFORMANCE"), None, "protocol conformance harness"),
    (ob(level="HIL_SIMULATION"), None, "hardware-in-the-loop"),
    (ob(timing={"max_ms": 200}), None, "timing bound"),
    (ob(sequence=["send 50 concurrent requests", "count the stored items"]), None, "concurrent requests"),
    (ob(preconditions=["two clients submit at the same time"]), None, "concurrent requests"),
    (ob(fixtures=["a Postgres database with the schema"]), None, "dependency service"),
    (ob(preconditions=["Redis is running"]), None, "dependency service"),
    (ob(fixtures=["the external API returns 503"]), None, "dependency service"),
    (ob(), comp(dict(API, binding={"language": "TYPESCRIPT", "encoding": "JSON"})), "TYPESCRIPT"),
    (ob(), comp(dict(API, binding={"language": "OTHER", "encoding": "JSON"})), "OTHER"),
    (ob(tier=1, ifs=("IF-LIB",), timing={"max_ms": 5}), None, "timing bound"),
    (ob(tier=1, ifs=("IF-LIB",)), comp(dict(LIB, binding={"language": "RUST", "encoding": "BINARY"})), "RUST"),
    (ob(tier=1, ifs=("IF-LIB",), level="HIL_SIMULATION"), None, "hardware-in-the-loop"),
])
def test_register_limits_make_the_obligation_unroutable(o, c, needle):
    c = c or comp()
    route, why = obligation_route(o, c, criteria_texts=NEUTRAL_TEXTS)
    assert route is None and needle in why, why
    c["test_obligations"] = [o]
    assert unroutable(c, criteria_texts=NEUTRAL_TEXTS) == [why]
    mode = "IN_PROCESS" if o["tier"] == 1 else "BLACK_BOX"
    assert "no verification route" in route_problem_for_test({"mode": mode}, o, c, criteria_texts=NEUTRAL_TEXTS)
