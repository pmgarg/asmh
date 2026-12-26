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


def _design(statement="The service answers GET /health.", given="server.py is running on port 8080", then="the response status is 404",
            step=None, effects=()):
    cid = f"{RID}.AC1"
    texts = {cid: C.criterion_text_entry({"id": cid, "given": given, "when": "a client sends GET /health", "then": then}, RID, 1,
                                         {"kind": "FUNCTIONAL", "statement": statement})}
    ob = {"id": "to-1", "tier": 2, "level": "SYSTEM", "criteria": [cid], "interfaces": ["if-1"], "scenario_step": step, "contract": {
        "trigger": {"kind": "CALL", "ref": "if-1"}, "expected": {"outputs": ["404"], "side_effects": list(effects)},
        "assertions": [{"subject": "status", "operator": "EQUALS", "expected": 404}]}}
    comp = {"interfaces": [{"id": "if-1", "kind": "API_OPERATION", "name": "GET /health", "binding": {"language": "python"},
                            "signature": {"method": "GET", "path": "/health"}}], "test_obligations": [ob]}
    return ob, comp, texts


def _route(**fields):
    ob, comp, texts = _design(**fields)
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


# independent review CP33-IR05: only the candidate's own served surface and the test's own readiness wait are set aside
FOREIGN = [
    "The service calls no other endpoints except /billing on port 9001 of a different process",
    "The service exposes no other endpoints except /billing on port 9001 of a different process",
    "The service calls no other endpoints", "No other endpoints are called", "It depends on no other endpoints",
    "No other endpoints except those of the billing process", "No other endpoints, except /billing on port 9001",
    "It uses the bank's rate feed, no other endpoints", "The sum is computed without using other endpoints"]
OWN = [
    "The service serves no other endpoints", "Candidate serves no other endpoints", "The service shall not expose any other endpoints.",
    "The service serves only GET /add and GET /health and no other endpoints.", "No other endpoints are served.",
    "It has no other endpoints than GET /add and GET /health.", "No authentication, no persistence, no other endpoints."]
OPEN_POLLS = [
    "the service polls GET /jobs until it responds", "the service polls GET /health until it answers", "a client polls GET /jobs until it responds",
    "the billing client polls GET /health until it answers", "a client polls GET /health until it answers with the new version",
    "a client polls GET /health of the billing process until it answers"]
READY = [POLL, "a client polls GET /health until it answers", "a test harness polls /healthz until it responds"]


def _admitted(**fields):
    """The whole admission path a design's obligations take: the pinned design, its route and the list the design gate refuses."""
    ob, comp, texts = _design(**fields)
    comp["requirement_versions"] = [{"id": RID, "version": 1}]
    route, why = C.obligation_route(ob, comp, criteria_texts=texts)
    assert (route is None) == bool(C.unroutable(comp, criteria_texts=texts)) == bool(why)
    assert C.design_routes(comp, criteria_texts=texts)["to-1"] == (route, why)
    refused = C.route_problem_for_test({"mode": "BLACK_BOX"}, ob, comp, criteria_texts=texts)      # a protected test's admission
    assert bool(refused) == bool(why) == bool(C.unrouted_obligations(comp, ["to-1"], criteria_texts=texts))
    return route, getattr(why, "code", None)


@pytest.mark.parametrize("text", FOREIGN)
def test_a_text_that_reaches_another_endpoint_has_no_route(text):
    assert _admitted(statement=text) == (None, "NEED_DEPENDENCY")
    assert _admitted(then=text) == (None, "NEED_DEPENDENCY") and _admitted(step=text) == (None, "NEED_DEPENDENCY")


@pytest.mark.parametrize("text", OWN)
def test_a_denial_of_the_candidates_own_surface_is_routed(text):
    assert _admitted(statement=text) == _admitted(then=text) == (C.BLACK_BOX_TEST, None)


@pytest.mark.parametrize("text", OPEN_POLLS)
def test_a_poll_that_is_not_the_tests_readiness_wait_has_no_route(text):
    assert _admitted(given=text) == _admitted(step=text) == (None, "NEED_CLARIFICATION")


@pytest.mark.parametrize("text", READY)
def test_the_tests_own_readiness_wait_is_routed(text):
    assert _admitted(given=text) == (C.BLACK_BOX_TEST, None)


def test_the_readiness_wait_that_is_set_aside_is_bounded_by_the_controller():
    from asmh.verify import service as S
    assert type(S.DRIVER_READY_S) is int and 0 < S.DRIVER_READY_S <= 60
    res = S.ExecResult(3, False, None, "candidate service never became ready", True)
    assert res.service_not_ready and S.SERVICE_NOT_READY


def test_one_texts_exemption_does_not_reach_into_the_next():
    """Two texts of one criterion are read each on its own: the second one's need survives the first one's denial."""
    assert _admitted(statement="No other endpoints", then="the sum is stored in a database") == (None, "NEED_DEPENDENCY")
