"""V-H3-01 (internal review): a criterion that names another store, format, currency or unit in place of the request's one does
not cover it.

Trusted: the accepted request's text (bound by digest). The requirement is what the agent writes, so its statement alone does not
count where its criteria name another choice. Other contradictions in words are a stated limit (asmh/req/coverage.py)."""
from __future__ import annotations

import pytest

from tests.dev.test_sw1_12_coverage_words import _kinds

GET = ("the service runs", "a client sends GET /notes")


@pytest.mark.parametrize("request_text, given, when, then", [
    ("Notes are stored in PostgreSQL.", "note 1 was added", "a client sends GET /notes", "HTTP 200 and the note is read from the SQLite file"),
    ("The API answers in JSON.", *GET, "HTTP 200 and the answer is an XML document"),
    ("Prices are shown in USD.", *GET, "HTTP 200 and each price is in EUR"),
    ("The temperature is shown in Celsius.", *GET, "HTTP 200 and the temperature is in Fahrenheit"),
    ("The distance is shown in kilometres.", *GET, "HTTP 200 and the distance is in miles"),
    ("The user can export the list as CSV.", *GET, "HTTP 200 and the list is exported as PDF")])
def test_another_choice_in_its_place_is_a_changed_value(request_text, given, when, then):
    assert "CHANGED_VALUE" in _kinds(request_text, given, when, then)
    assert "CHANGED_VALUE" in _kinds(request_text, given, when, "HTTP 200 and the notes, list, price, distance and temperature are shown", statement=then)


@pytest.mark.parametrize("request_text, then", [
    ("Notes are stored in PostgreSQL.", "HTTP 200 and the stored notes are listed"), ("Notes are stored in Postgres.", "HTTP 200 and the notes stored in PostgreSQL are listed"),
    ("The API answers in JSON.", "HTTP 200 and the answer is a JSON list, not XML"), ("The list can be exported as CSV. The API answers in JSON.",
                                                                                     "HTTP 200, the API answers in JSON and the list is exported as CSV"),
    ("Prices are shown in USD.", "HTTP 200 and each price is shown in dollars"), ("The user can export the list as CSV or PDF.", "HTTP 200 and the list is exported as CSV or PDF")])
def test_the_same_choice_in_other_words_covers(request_text, then):
    assert _kinds(request_text, *GET, then) == []


# V-TA-01 (verifier, round 5): a criterion that shows the other one refused is the request's own rule
@pytest.mark.parametrize("request_text, when, then", [
    ("The API accepts only JSON.", "a client sends POST /notes with an XML body", "HTTP 415"),
    ("The import reads CSV files.", "a client uploads a PDF", "HTTP 400 and a message that names the wrong file type")])
def test_the_other_choice_refused_is_no_changed_value(request_text, when, then):
    assert _kinds(request_text, "the service runs", when, then) == []
    assert "CHANGED_VALUE" in _kinds(request_text, "the service runs", when, then, statement="The product takes XML and PDF.")


def test_the_other_choice_in_the_given_is_an_input():
    assert _kinds("The distance is shown in kilometres.", "the route has 5 miles", "a client sends GET /route", "HTTP 200 and the distance is 8.05") == []


def test_the_other_choice_accepted_is_still_a_changed_value():
    assert "CHANGED_VALUE" in _kinds("The API answers in JSON.", "the service runs", "a client sends POST /notes with an XML body", "HTTP 201 and the body is XML")
