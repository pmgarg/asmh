"""V-RC-02 (round 3 of the internal review): a calendar rule is data only where the test compares dates; a date in the Given hides
no wait for time to pass.

Trusted: the approved criterion texts. A When that lets time pass in words none of the patterns knows, beside a Then with a date,
is the limit."""
from __future__ import annotations

import pytest

from tests.dev.test_sw1_06_needs_of_the_action import _route


@pytest.mark.parametrize("statement, given, when, then", [
    ("Notes in the bin are deleted after 7 days", "note 1 was put in the bin on 2026-05-01", "a week has passed", "note 1 is gone"),
    ("Notes in the bin are deleted after 7 days", "note 1 was put in the bin on 2026-05-01", "a client sends GET /notes/1", "HTTP 404"),
    ("A subscription ends after 30 days", "ann subscribed on 2026-01-01", "30 days have passed", "GET /subscriptions/ann answers HTTP 404"),
    ("The reservation is released after 3 days", "seat 1 was reserved on 2026-05-01", "3 days go by", "seat 1 is free"),
    ("Invoices become overdue after 14 days", "an invoice dated 2026-03-01", "the date becomes 2026-03-16", "the invoice is overdue since 2026-03-15"),
    ("The report is made every week", "the last report is of 2026-05-01", "a week later a client sends GET /reports",
     "HTTP 200 and the report of 2026-05-08 is listed"),
    ("The trial ends after 14 days", "ann registered on 2026-01-01", "ann sends GET /me on 2026-01-16", "HTTP 402"),
    ("Old notes are removed every night", "a note of 2026-01-01 exists", "the night job has run", "the note is gone"),
    ("Notes in the bin are removed", "note 1 was put in the bin on 2026-05-01", "a week has passed", "note 1 is gone")])
def test_a_wait_beside_a_date_is_a_need(statement, given, when, then):
    assert _route(statement, given, when, then) == "NEED_TIMING"


@pytest.mark.parametrize("statement, given, when, then", [
    ("A loan ends after 14 days", "book 1 was lent on 2026-05-01", "a client sends GET /loans/1", "HTTP 200 and the due date is 2026-05-15"),
    ("The course is held every week", "a course starting on 2026-05-01", "a client sends GET /courses/1", "HTTP 200 and the next date is 2026-05-08"),
    ("The calendar shows the next week", "an event on 2026-05-05 exists", "a client sends GET /calendar?week=2026-W19", "HTTP 200 and the event is shown"),
    ("Books can be borrowed for 14 days", "book 1 is free", "a client sends POST /loans for book 1 on 2026-05-01", "HTTP 201 and due is 2026-05-15"),
    ("The trip ends 3 days later", "a trip exists", "a client sends GET /trips/1", "HTTP 200 and the due date is 14 days later"),
    ("The page shows the days passed since the start", "a plan exists", "a client sends GET /plan", "HTTP 200")])
def test_dates_that_the_test_compares_are_data(statement, given, when, then):
    assert _route(statement, given, when, then) is None


@pytest.mark.parametrize("statement, need", [("The robot is listed and drives to the shelf", "NEED_HARDWARE"),
                                             ("Overlapping bookings sent together are refused", "NEED_CONCURRENCY")])
def test_a_need_beside_a_phrase_of_the_data(statement, need):
    assert _route(statement) == need
