"""RUN-07: the criterion linter accepts clear, testable criteria: quoted text and code are data, a word that names a value is
not a vague quantifier, and any verb states an outcome. Vague words used as such and Then clauses that state nothing
observable are still refused."""
from __future__ import annotations

import pytest

from asmh.req.linter import lint_criterion
from asmh.req.review import check_set

CLEAR = [
    ("a product in size large", "GET /products/a is sent", "the response contains \"size\":\"large\""),
    ("a product", "its page is opened", "the sizes small, medium and large can be chosen"),
    ("a login form", "the user signs in", "the session cookie has the Secure and HttpOnly flags"),
    ("a plan named Simple", "the user opens Plans", "the page shows the plan \"Simple\""),
    ("the plan Simple", "the user picks it", "the Simple plan is marked as chosen"),
    ("an order", "the user opens it", "the status `easy` is shown in `mode=fast`"),
    ("an empty list", "the user opens the app", "the text \"No tasks yet\" appears"),
    ("two saved notes", "the user presses Delete on one", "the note disappears from the page"),
    ("a task", "the user ticks it", "its title gets a line through it"),
    ("a signed-out visitor", "they open /admin", "they land on the sign-in page"),
    ("a wrong password", "the user signs in", "the field turns red"),
    ("an invoice", "the user presses Export", "the file downloads as invoice.pdf"),
    ("a client over its limit", "it calls again", "the answer says Too Many Requests: too many requests"),
    ("a list of notes", "it is opened", "as many rows appear as there are notes"),
    ("a running timer", "the user presses Pause", "the timer stops"),
    ("a song", "the user presses Play", "the song plays"),
    ("a player with no lives", "they are hit", "the game ends"),
    ("a locked door", "the player uses the key", "the door opens"),
]


@pytest.mark.parametrize("c", CLEAR, ids=lambda c: c[2][:50])
def test_a_clear_criterion_passes(c):
    assert lint_criterion(dict(zip(("given", "when", "then"), c))) == []


REFUSED = [
    ("a user", "the page is opened", "the page loads fast", "vague"),
    ("a user", "the page is opened", "a large image is shown", "vague"),
    ("a user", "the page is opened", "the connection is secure", "vague"),
    ("a user", "the page is opened", "Many rows are shown", "vague"),
    ("a user", "the page is opened", "many rows are shown", "vague"),
    ("a user", "the page is opened", "the menu is simple and shows \"Home\"", "vague"),
    ("a user", "the page is opened", "the user sees the plan quickly", "vague"),
    ("a user", "the page is opened", "the plan is shown fast", "vague"),
    ("a simple page", "the page is opened", "the title is shown", "vague"),
    ("a user", "the plan is opened easily", "the title is shown", "vague"),
    ("a user", "the page is opened", "it is done ASAP", "vague"),
    ("a user", "the page is opened", "the page works", "no observable outcome"),
    ("a user", "the page is opened", "the total is computed correctly", "no observable outcome"),
    ("a user", "the page is opened", "everything proceeds", "no observable outcome"),
    ("a user", "the page is opened", "the error is handled gracefully", "no observable outcome"),
    ("a user", "the page is opened", "the user understands the page", "no observable outcome"),
    ("a user", "the page is opened", "it performs well", "no observable outcome"),
    ("a user", "the page is opened", "success", "no observable outcome"),
]


@pytest.mark.parametrize("c", REFUSED, ids=lambda c: c[2][:50])
def test_a_vague_or_empty_criterion_is_still_refused(c):
    found = lint_criterion(dict(zip(("given", "when", "then"), c)))
    assert any(c[3] in f for f in found), found


def test_the_statement_check_of_the_review_reads_words_the_same_way():
    def found(statement):
        return check_set([{"id": "r", "title": "t", "statement": statement, "acceptance_criteria": [
            {"given": "a product in size large", "when": "it is read", "then": "the size is \"large\""}]}])["findings"]
    assert not any("vague" in x for x in found("A product has a size: small , medium or large ."))
    assert any("vague term" in x for x in found("The page is simple and shows the notes."))
