"""V-VE-03 (P2): a requirement that takes in, keeps or answers another format, store or unit than the request says is a changed value,
also when the other one stands in the When, the Given or a refusal's Then. V-VE-04 (P2): "whose end is not after its start" compares,
it is no time clause.

Trust anchors: the accepted request text; the requirements are the model's and are judged against it. ABSENT/EMPTY: a request that
names no format has no changed one. Known limit: only the families in coverage.py (_FAMILIES) and the ways of saying it in _TAKEN and
_KEPT; anything else is the owner's review of the requirements."""
from __future__ import annotations

import pytest

from asmh.req.coverage import _reading
from tests.dev.test_sw1_12_coverage_words import _kinds
from tests.dev.test_vtb06_refused_input_words import _found

RUN = "the service runs"


@pytest.mark.parametrize("request_text, given, when, then", [
    ("The API accepts only JSON.", RUN, "a client sends POST /notes with an XML body", "HTTP 201"),
    ("The API accepts JSON bodies.", RUN, "a client sends POST /notes with an XML body", "HTTP 201 and the note is stored"),
    ("The import reads CSV files.", RUN, "the user imports an Excel file", "all rows are imported"),
    ("Users upload their contacts as CSV.", RUN, "the user uploads a PDF", "the contacts are stored"),
    ("The API answers in JSON.", RUN, "a client sends GET /notes/9", "HTTP 404 and the error is given as XML"),
    ("Notes are stored in PostgreSQL.", "the notes are kept in a SQLite file", "a client sends GET /notes", "HTTP 200 and the notes are listed"),
    ("The distance is entered in kilometres.", RUN, "the user enters 5 miles", "HTTP 200 and the route is stored")])
def test_another_format_in_the_requests_place_is_a_changed_value(request_text, given, when, then):
    assert "CHANGED_VALUE" in _kinds(request_text, given, when, then)


@pytest.mark.parametrize("request_text, given, when, then", [
    ("The API accepts only JSON.", RUN, "a client sends POST /notes with an XML body", "HTTP 415 and nothing is stored"),
    ("The API accepts only JSON.", RUN, "a client sends POST /notes with an XML body", "HTTP 415 and the message is \"XML is not supported\""),
    ("The API accepts only JSON.", RUN, "a client sends POST /notes with a YAML body", "the note is not stored"),
    ("The API accepts only JSON.", RUN, "a client sends POST /notes with a JSON body", "HTTP 201"),
    ("The import reads CSV files.", RUN, "the user imports an Excel file", "an error message says that only CSV is read"),
    ("The import reads CSV files.", RUN, "the user imports a PDF", "no row is imported"),
    ("The import reads CSV files.", "a file notes.json exists", "the user runs import notes.json", "exit code 2 and stderr names the file type"),
    ("The API answers in JSON.", RUN, "a client sends GET /notes/9", "HTTP 404 and the error is no XML"),
    ("The API answers in JSON.", RUN, "a client sends POST /import with a CSV file", "HTTP 201"),
    ("Notes are stored in PostgreSQL.", "an old SQLite export exists", "the owner runs the migration", "the notes are listed"),
    ("Prices are shown in EUR.", "the amount was entered as 10 USD", "a client sends GET /notes", "HTTP 200 and the price is 9.20 EUR"),
    ("The API accepts JSON and XML.", RUN, "a client sends POST /notes with an XML body", "HTTP 201")])
def test_another_format_that_is_refused_or_asked_for_is_none(request_text, given, when, then):
    assert "CHANGED_VALUE" not in _kinds(request_text, given, when, then)


@pytest.mark.parametrize("request_text, when", [
    ("A booking whose end is not after its start is refused with status 400.", "a client sends a booking with an end before its start"),
    ("A booking whose end is not after its start is refused with status 400.", "a client sends a booking whose end is not after its start"),
    ("A booking that does not end after its start is refused with status 400.", "a client sends a booking that does not end after its start"),
    ("A trip whose return is not before its limit is refused with status 400.", "a client sends a trip whose return is not before its limit"),
    ("A request whose `from` is not before `to` gets status 400.", "a client sends a request whose `from` is not before `to`"),
    ("A task that is not done before its due date is refused with status 400.", "a client sends a task that is not done before its due date"),
    ("GET /add whose `a` is missing or not a number answers with status 400.", "a client sends GET /add whose `a` is missing or not a number"),
    ("GET /calculate whose `a` is not a number answers with status 400.", "a client sends GET /calculate whose `a` is not a number")])
def test_a_comparison_with_after_or_before_can_be_carried(request_text, when):
    assert _found(request_text, when, then="the response status is 400") == []
    assert _found(request_text, when, then="the response status is 201")          # and the opposite is still found


@pytest.mark.parametrize("text, main", [
    ("The note must not be deleted before the owner confirms.", "The note must not be deleted"),
    ("After the login, the user does not see the form.", "the user does not see the form"),
    ("The report is not shown until the job ends.", "The report is not shown")])
def test_a_time_clause_is_still_one(text, main):
    assert _reading(text).main.strip(" .,") == main
