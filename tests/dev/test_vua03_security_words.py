"""V-UA-03 (decision 7, CR-0084 clause 2): ordinary sentences about signing in, access to another person's things, payment, health and
personal data, and the protection against an attack select level 3; an unrelated change does not.

Trusted: the approved requirement's words only. Known limit, also in the CR text: a fixed list of English words and phrases."""
from __future__ import annotations

import time

import pytest

from asmh.verify.security_relevance import relevance, security_topic

SECURITY = (
    "The system stores the visitor's e-mail address and phone number.",
    "The system lets a customer pay an invoice.",
    "The product takes payments by card.",
    "The system stores the home address of each customer.",
    "The system keeps the salary of every employee.",
    "The system shows a user's medical history.",
    "A user sees only their own notes.",
    "Each tenant sees only its own orders.",
    "Members cannot see the drafts of other members.",
    "The administrator can delete any account.",
    "The CLI reads the token from the environment and never prints it.",
    "The library compares two tokens in constant time.",
    "The parser refuses a path outside the project folder.",
    "The upload refuses files whose name leaves the upload folder.",
    "The app escapes HTML in every comment.",
    "The comment text is shown as text, never as markup.",
    "The service verifies the signature of each webhook.",
    "The CLI verifies the checksum and signature of the package before it installs it.",
    "The service locks an account after five failed attempts.",
    "Invitation links expire after one day.",
    "The share link can be guessed by nobody.",
    "The server keeps passwords as argon2 hashes.",
    "The service writes an audit log of every change by whom.",
    "The API needs a key in the header X-Key.",
    "The editor role may change a page; a reader may not.",
    "Only the author of a post can edit it.",
    "The system deletes all data of a customer on request (GDPR).",
    "The tool runs the user's script in a sandbox.",
    "The query builder binds every value, so input cannot change the SQL.",
    "The session ends after 30 minutes without activity.",
    "The firmware checks that the update is signed by the vendor.",
    "The cookie is HttpOnly and Secure.",
    "The service limits each address to 5 sign-in attempts per minute.",
    "The app keeps the visitors' phone numbers.",
    "Customers can pay their bill online.",
    "The export contains the postal address of every member.",
    "A teacher sees only the grades of their own class.",
    "Students can edit only their own answers.",
    "Moderators may hide a post.",
    "The settings page is for administrators only.",
    "The API key is read from the environment.",
    "The service never logs the password.",
    "User input is escaped before it is shown.",
    "A webhook with a wrong signature is ignored.",
    "The account is locked for 10 minutes after 3 wrong passwords.",
    "The invitation code works once.",
    "A payment is booked when the bank confirms it.",
    "The nurse records the diagnosis of a patient.",
    "The page shows the employee's salary.",
    "The installer refuses an unsigned package.",
    "Downloaded plugins must be signed.",
    "The search term cannot change the SQL query.",
    "The admin can remove a user.",
    "Data of one tenant is never visible to another tenant.",
    "The app asks for the user's location before it shows nearby shops and sends it encrypted.",
    "The service requires a token in each request.",
    "Every change is written to the audit trail.",
    "The user confirms their e-mail address.",
    "The file name must not point outside the upload directory.",
)

UNRELATED = (
    "The system converts Celsius to Fahrenheit.",
    "The list shows the 20 newest notes.",
    "The page shows a map of the park.",
    "The API returns the sum of two numbers.",
    "The app sorts the books by title.",
    "The token of the parser holds its line number.",
    "The tokenizer splits text into tokens.",
    "The game shows the score of each player.",
    "The system stores a booking.",
    "The board has 3 columns.",
    "The app remembers the chosen colour.",
    "The key of each entry is unique.",
    "Pressing the enter key adds a line.",
    "The CLI prints the version.",
    "The report has a header and a footer.",
    "The page loads in under 2 seconds.",
    "The user can filter the list by date.",
    "The import reads CSV files.",
    "The user adds a card to the board.",
    "The card shows its title.",
    "The compiler signs off each phase with a line.",
    "A logged-in user sees the news.",
    "The chart has a legend.",
    "The tool merges two JSON files.",
    "The app works without login.",
    "The clock shows the local time.",
    "Only one timer runs at a time.",
    "The recipe lists the secret ingredient last.",
    "The search finds other notes with the same word.",
    "The user role of a word (noun, verb) is shown.",
    "The game logs in the console every move.",
    "The footer shows the shop's e-mail address.",
    "The command checks the e-mail address format.",
    "The compiler checks the function signature of each call.",
    "The lookup runs in constant time.",
    "The player guesses the secret number.",
    "The game has a secret level.",
    "The file is saved in the output folder.",
    "The list shows the files of a folder and its subfolders.",
    "Pressing the escape key closes the dialog.",
    "The parser escapes quotes in CSV fields.",
    "The module uses only its own files.",
    "The program prints no output for an empty file.",
    "The user can share a note as a link to the clipboard.",
    "The page shows the address of the restaurant.",
    "The map shows the location of the museum.",
    "The report lists expenses by month.",
    "The user pays attention to the red marker.",
    "The checksum of each file is printed.",
    "The server listens on the address 127.0.0.1.",
    "The key of a song is shown.",
    "The game locks the level after three failed attempts.",
    "The admin page has a dark mode.",
    "The CLI writes logs in JSON format.",
    "The tool logs in UTC.",
    "The team list is sorted by points.",
    "The user sees their own score on the right.",
    "The binary search returns the index.",
    "The image is shown above the root element.",
    "The memory address is printed in hex.",
    "The app deletes an item after a confirmation.",
    "The robot leaves the room.",
    "The service requires a name for each request.",
    "Users can add a tag to a note.",
    "The tool renames a file inside a folder.",
    "The user signs the drawing with their initials.",
    "The editor shows the file name above the folder tree.",
)


def _asked(statement):
    req = {"id": "REQ-1", "title": "", "statement": statement,
           "acceptance_criteria": [{"id": "REQ-1.AC1", "given": "the app runs", "when": "the request is sent", "then": "HTTP 200"}]}
    return relevance({"REQ-1": req}, ["REQ-1.AC1"], comp=None, models=[], answers={"REQ-1": {"relevant": False, "why": "w", "by": "RULE", "who": "o"}})


@pytest.mark.parametrize("statement", SECURITY)
def test_an_ordinary_sentence_about_a_security_matter_counts(statement):
    assert _asked(statement)[0] is True


@pytest.mark.parametrize("statement", UNRELATED)
def test_an_unrelated_sentence_does_not_count(statement):
    assert _asked(statement)[0] is False, _asked(statement)[1]


@pytest.mark.parametrize("statement", ["Der Nutzer meldet sich mit Kennwort an.",
                                       "An archive is unpacked in the target folder and nowhere else."])
def test_the_known_limit_other_languages_and_other_words(statement):
    assert _asked(statement)[0] is False


@pytest.mark.parametrize("unit", ["users ", "the user stores ", "path a ", "e-mail ", "verify ", "only the ", "a an the ", "checks the token "])
def test_a_long_text_is_read_in_a_short_time(unit):
    start = time.monotonic()
    security_topic(unit * 20000)
    assert time.monotonic() - start < 10
