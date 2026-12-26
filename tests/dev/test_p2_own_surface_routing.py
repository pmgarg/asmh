"""Paid run 51946599942, round 4: the real requirement texts of the /add service against the verifier's capability register.
"No other endpoints" was read as another service the product needs, and a client polling /health until it answers as an
open question, so criteria a black-box test observes had no route. Real needs written the same way keep being refused."""
from __future__ import annotations

import pytest

from asmh.verify import capabilities as C

RID = "req_4F6QQEHYMH9W22JQ9XTRRVW030"
SURFACE = ("No other endpoints: the service serves only GET /add and GET /health; every other path gets HTTP 404, and no "
           "method other than GET on /add or /health returns a 200 answer or a sum.")
POLL = "server.py has just been started and a client polls GET /health until it answers"


def _route(statement="The service answers GET /health.", given="server.py is running on port 8080", then="the response status is 404",
           effects=()):
    cid = f"{RID}.AC1"
    texts = {cid: C.criterion_text_entry({"id": cid, "given": given, "when": "a client sends GET /health", "then": then}, RID, 1,
                                         {"kind": "FUNCTIONAL", "statement": statement})}
    ob = {"id": "to-1", "tier": 2, "level": "SYSTEM", "criteria": [cid], "interfaces": ["if-1"], "contract": {
        "trigger": {"kind": "CALL", "ref": "if-1"}, "expected": {"outputs": ["404"], "side_effects": list(effects)},
        "assertions": [{"subject": "status", "operator": "EQUALS", "expected": 404}]}}
    comp = {"interfaces": [{"id": "if-1", "kind": "API_OPERATION", "name": "GET /health", "binding": {"language": "python"},
                            "signature": {"method": "GET", "path": "/health"}}], "test_obligations": [ob]}
    found = C.route_coverage(C.BLACK_BOX_TEST, ob, comp, criteria_texts=texts, phase=2)
    return sorted({w.code for v in found.values() for w in v} - {"NEED_CRITERION_CURRENT"})       # the pins are not under test


def test_the_real_texts_of_the_paid_run_need_nothing_a_black_box_test_lacks():
    assert _route(statement=SURFACE) == [] and _route(given=POLL) == []


def test_no_persistence_written_as_the_author_is_told_has_a_route():
    """asmh.context.task_context.TEST_SIGHT_RULE: the part a test sees is a criterion, the rest is a prohibition."""
    assert _route(statement="Answering requests leaves no file in the working directory of the service.",
                  given="server.py is running in an empty working directory", then='the JSON body is {"sum": 13} and the working directory contains 0 files',
                  effects=["no file is created in the working directory"]) == []
    assert "NEED_RESTART" in _route(then="the restarted server holds no state")


@pytest.mark.parametrize("statement", [
    "The service forwards the sum to other endpoints", "No other endpoints; it stores each sum in a database",
    "No other endpoints are used than the remote pricing service", "Another endpoint receives a copy",
    "It answers when no other services respond", "The service reads the rate from the vendor API"])
def test_a_service_the_product_needs_is_still_refused(statement):
    assert "NEED_DEPENDENCY" in _route(statement=statement)


@pytest.mark.parametrize("given", [
    "a client polls GET /jobs/1 while the job runs", "a client polls GET /health until it answers for the third time",
    "a client polls the service", "a client keeps polling GET /health", "a client polls GET /health until it is idle"])
def test_an_open_ended_poll_is_still_a_question(given):
    assert "NEED_CLARIFICATION" in _route(given=given)
