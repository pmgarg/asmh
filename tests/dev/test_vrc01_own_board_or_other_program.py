"""V-RC-01 (round 3 of the internal review): a product that is itself a board, a portal, an app or a system is not refused as
"another program"; a program the product hands over to or fetches from still is.

Trusted: the approved texts and the design's own names. An author can hide another program only by describing it as a person's
step at the product with no word that says whose it is: that limit is stated in asmh/verify/capabilities.py."""
from __future__ import annotations

import time

import pytest

from asmh.verify import capabilities as C
from tests.dev.test_sw1_06_needs_of_the_action import _route


@pytest.mark.parametrize("statement", [
    "A member writes a post on the message board", "A user creates a card on a project board", "Cards can be copied to another project board",
    "The user takes a card from the team's board", "A user opens a ticket in the support system", "The user reads the news on the school portal",
    "The librarian uses the lending service to lend a book", "A user saves a link in the bookmark app", "A client asks the calculator service for a sum",
    "A message is sent to another user of the board", "A photo given to the photo service gets a number", "Book 1 was given to ann by the lending app",
    "A user of the app opens a ticket in the support system", "A post is written on the message board", "The nurse writes a note in the ward system",
    "A customer sends a question to the support service", "The company directory lists every person", "The notes service on port 8080 answers",
    "The river Amazon is in the list", "The parcel is in Box 7", "The word Signal is explained", "The word Notion can be looked up in the dictionary"])
def test_a_persons_step_at_the_product_and_a_name_in_the_data_are_routed(statement):
    assert _route(statement) is None


@pytest.mark.parametrize("statement", [
    "The service hands each sum to the warehouse program", "The service adds the numbers and then hands the sum to the warehouse program",
    "The service must hand each sum to the billing system", "When a sale is made, the shop tells the billing program",
    "The app opens a ticket in the support system", "Each sum is sent to the reporting service", "Rates are loaded from the bank site",
    "Prices come from the supplier's website", "A user reads the price on the supplier's website", "The order is copied to another program",
    "The service reads the price from a different process", "The user is checked against the company directory",
    "The total comes from a tax program on port 9001", "The service asks the billing service on port 9001 for the price",
    "The service posts the sum to the finance portal", "The checkout uses the tax service", "It forwards the order to the kitchen app",
    "The user signs in through Active Directory", "The service calls Nominatim", "The service saves a page in Notion", "Files are kept in Box",
    "The service sends the text to Signal", "The service creates a Jira ticket", "The approval is given in Jira"])
def test_a_program_the_product_works_with_is_still_a_need(statement):
    assert _route(statement) == "NEED_DEPENDENCY"


def test_the_designs_own_names_are_the_product_also_with_a_port():
    text = "the total comes from the readings service on port 9001"
    assert C._other_program(text) and C._other_program(text, frozenset({"readings"})) is None


def test_a_long_text_is_read_quickly():
    t0 = time.monotonic()
    C._other_program("the member saves a card and the user takes the old card from the board " * 400)
    assert time.monotonic() - t0 < 5


# V-SAA-04 (round 4)
@pytest.mark.parametrize("statement", [
    "The system stores a new booking in the booking system", "The application registers the visitor in the visitor system",
    "The service creates an account in the member portal", "The shop saves the order in the order system", "Users submit ideas to the company's idea board",
    "The system creates a table reservation in the booking system", "The settings are loaded from the file system"])
def test_a_system_named_after_what_it_keeps_is_the_product(statement):
    assert _route(statement) is None


@pytest.mark.parametrize("statement", [
    "The page shows the temperature read from the state weather service", "The page shows the temperature fetched from the state weather service",
    "The page shows prices taken from the supplier portal", "The page shows prices loaded from the central price server",
    "The shop saves the order in the supplier's order system", "The shop sends the order to the order system", "The shop saves the order in another order system",
    "The shop saves the order in the supplier order system", "The app opens a ticket in the support system", "The service books each sum in the ledger program",
    "The service writes the invoice in the tax portal", "The shop saves the order in the order system and sends the sum to the billing system"])
def test_a_program_that_gives_or_takes_over_is_still_a_need(statement):
    assert _route(statement) == "NEED_DEPENDENCY"
