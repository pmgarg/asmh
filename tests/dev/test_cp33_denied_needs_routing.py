"""Found by the free rehearsal on the independent reviewer's own task (CP33-IR04): "There is no login, database, outside service, or web
page" was read as a database the product needs, and an exact answer in a field named "minutes" as a measured time, so no protected test
of that task had a route. What rules a dependency out is no need; everything else keeps being refused."""
from __future__ import annotations

import pytest

from asmh.verify import capabilities as C
from tests.dev.test_cp33_own_surface_routing import _admitted, _design

DENIED = [
    "There is no login, database, outside service, or web page.",
    "The service shall use no database and no outside service, and it shall serve no web page.",
    "The service answers GET /health without a login. It shall use no database and no outside service.",
    "The service shall not use a database, require a login, call any external service, or serve a web page.",
    "The service shall operate without any login, database or external API.", "No database, no cache, no message queue.",
    "It has no database; it needs no other services."]
NEEDED = [
    "There is no database connection", "When there is no database, the service answers 503", "It uses no database other than the billing one",
    "There is no cache; the service reads each rate from the database", "There is no database, and it calls the vendor API",
    "The service shall use no database except PostgreSQL", "The service stores no login in the database",
    "The service shall not start without a database", "No database is reachable", "The service has no queue but the shared broker",
    "It is not true that the service uses no database", "The service shall not only use a database"]


@pytest.mark.parametrize("text", DENIED)
def test_a_clause_that_rules_infrastructure_out_is_no_need(text):
    assert _admitted(statement=text) == _admitted(then=text) == (C.BLACK_BOX_TEST, None)


@pytest.mark.parametrize("text", NEEDED)
def test_a_conditional_qualified_or_real_need_has_no_route(text):
    assert _admitted(statement=text) == (None, "NEED_DEPENDENCY")
    assert _admitted(step=text) == (None, "NEED_DEPENDENCY")


def _asserting(subject, operator, expected):
    ob, comp, texts = _design(then="the response body is the converted duration")
    comp["requirement_versions"] = [{"id": next(iter(texts)).split(".")[0], "version": 1}]
    ob["contract"]["assertions"] = [{"subject": subject, "operator": operator, "expected": expected}]
    route, why = C.obligation_route(ob, comp, criteria_texts=texts)
    return route, getattr(why, "code", None)


@pytest.mark.parametrize("subject", ["body.minutes", "body.seconds", "body.result.duration"])
def test_an_exact_value_in_the_answer_is_data_whatever_the_field_is_called(subject):
    assert _asserting(subject, "EQUALS", 1) == (C.BLACK_BOX_TEST, None)


@pytest.mark.parametrize("subject,operator,expected", [
    ("body.duration_ms", "LESS_THAN", 200), ("elapsed", "EQUALS", 1), ("response time", "EQUALS", 1), ("duration", "LESS_THAN", 5),
    ("latency", "EQUALS", 0), ("body.seconds", "EQUALS", None), ("the seconds in the body", "EQUALS", 1)])
def test_a_measured_time_still_has_no_route(subject, operator, expected):
    route, why = _asserting(subject, operator, expected)
    assert route is None and why == "NEED_TIMING"
