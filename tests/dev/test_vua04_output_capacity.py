"""V-UA-04 (decision 26, CR-0024 amendment 1 clauses 2 and 3): which sentences put a bound on the output, and which only say when a result
holds. Trusted: the approved criterion. Known limit: "only the first 5 matches" is a value and no capacity. Whether a test sees the bound:
tests/dev/test_reference_run.py, which has the honest and the weak shapes of this finding too."""
from __future__ import annotations

import pytest

from asmh.req.api import output_capacities

CAPS = (
    "the list holds at most 20 notes",
    "HTTP 200 and at most 20 notes are returned",
    "the title is cut to 80 characters",
    "the answer never has more than 50 rows",
    "the discount is at most 50",
    "the total stays below 1000",
    "the response is limited to 100 entries",
    "the page shows at most 20 notes after a search",
    "the search shows at most 10 hits",
    "the log keeps no more than 500 lines",
    "the price is below 100",
    "the report is at most 2 MB",
    "the menu has up to 7 entries",
    "HTTP 200 with no more than 5 suggestions",
    "HTTP 200 with at most 10 results",
)
NO_CAPS = (
    "the delivery is free for orders up to 50 EUR",
    "the fee is 2 EUR for at most 3 parcels",
    "the discount is 10 % below 100 EUR",
    "the parking is free for at most 2 hours",
    "the game is won after at most 9 moves",
    "the value is rounded to at most 3 decimals",
    "HTTP 201 for at most 10 tags",
    "the price is 5 because fewer than 10 items were ordered",
    "the humidity shown is under 100",
    "HTTP 413 for a file over 2 MB",
    "the tax applies to incomes below 9000",
    "HTTP 200 and the shipping is 5 because the total is below 50 EUR",
    "the tax is 0 below 10000 EUR",
    "the discount of 5 % applies to orders below 50 EUR",
    "the result is 3.14, rounded to at most 2 decimals",
    "the game ends after at most 9 moves",
    "the temperature shown is below 100",
    "HTTP 200 and the bill is free with fewer than 3 items",
    "the result is 3 with at most 1 decimal",
)


@pytest.mark.parametrize("then", CAPS)
def test_a_bound_on_the_output_is_a_capacity(then):
    assert output_capacities(then)


@pytest.mark.parametrize("then", ["the list has at most 20 of the user's notes", "HTTP 200 and at most 20 of her notes are shown"])
def test_things_of_somebody_are_things(then):
    assert output_capacities(then)[0]["kind"] == "THINGS"


@pytest.mark.parametrize("then", NO_CAPS)
def test_when_a_result_holds_is_no_capacity(then):
    assert output_capacities(then) == []
