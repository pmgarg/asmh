"""RUN-06 and E2E-03: everyday request sentences with their natural requirements pass the request coverage check
(CR-0021), and genuine reversals, dropped values and dropped conditions are still refused. The sentences are written as a
customer writes them; each requirement is what a careful analyst would write for it, with no wording aimed at the check."""
from __future__ import annotations

import pytest

from asmh.req.coverage import coverage_report, parts_text, request_parts
from asmh.req.constraints import semantic_findings


def report(text, criteria, prohibitions=()):
    """The coverage report of one requirement that cites every part of `text`."""
    req = {"id": "req_1", "version": 1, "priority": "MANDATORY",
           "source_refs": [{"source_id": "request", "kind": "SECTION", "value": p["id"], "excerpt_digest": p["digest"]}
                           for p in request_parts(text)],
           "acceptance_criteria": [{"id": f"req_1.AC{n}", "given": g, "when": w, "then": t}
                                   for n, (g, w, t) in enumerate(criteria, 1)],
           "prohibitions": [{"id": f"req_1.PR{n}", "rule": r} for n, r in enumerate(prohibitions, 1)]}
    return coverage_report(text, [req])


def kinds(rep):
    return sorted({f["kind"] for f in rep["findings"]})


RUN = "the service is running"
NOTE7 = "no note with id 7 exists"
NATURAL = [
    # ---- a negation inside a condition
    ("If the note does not exist, the service returns 404.", [(NOTE7, "a client sends GET /notes/7", "the response status is 404")]),
    ("The service returns 404 if the note does not exist.", [(NOTE7, "a client sends GET /notes/7", "the response status is 404")]),
    ("If the note does not exist return 404.", [(NOTE7, "a client sends GET /notes/7", "the response status is 404")]),
    ("When no items match the search, show the text \"Nothing found\".",
     [("a list where no items contain \"xyz\"", "the user searches for \"xyz\"", "the page shows the text \"Nothing found\"")]),
    ("If the user is not signed in, redirect to /login.",
     [("a visitor who is not signed in", "they open /account", "they are redirected to /login")]),
    ("Return 400 when the title is missing or is not a string.",
     [(RUN, "a client sends POST /notes with a title of 5", "the response is HTTP 400"),
      (RUN, "a client sends POST /notes without a title", "the response is HTTP 400")]),
    ("If the title, body or id is missing, return 400.", [(RUN, "a client sends a note without a title", "the response is HTTP 400")]),
    ("If the name is empty, too long, or not unique, answer with 409.",
     [("a project with the name \"a\" exists", "a client creates a project with the same name \"a\"", "the response is HTTP 409")]),
    ("GET /notes/<id> answers HTTP 200 with that note, or HTTP 404 when there is no such note.",
     [("a note with the text \"milk\" was created", "a client sends GET /notes/<id> with its id", "the response is HTTP 200 with that note"),
      ("no note has the id 9999", "a client sends GET /notes/9999", "the response is HTTP 404")]),
    ("GET /notes/{id} returns 200, or 404 if the note was deleted.",
     [("note 7 exists", "a client sends GET /notes/7", "the response is HTTP 200"),
      ("note 7 was deleted", "a client sends GET /notes/7", "the response is HTTP 404")]),
    ("Unless the user is an admin, the page /settings returns 403.",
     [("a signed-in user who is no admin", "they open /settings", "the response status is 403")]),
    ("If nothing was entered, the Save button is disabled.", [("a form with nothing entered", "it is shown", "the Save button is disabled")]),
    ("Once the timer isn't running, the display shows 00:00.",
     [("a timer that was stopped", "the display is read", "it shows 00:00")]),
    ("If a player has not moved for 30 seconds, the game pauses.",
     [("a running game", "a player has made no move for 30 seconds", "the game is paused")]),
    ("While the file is not fully uploaded, show a progress bar.", [("an upload at 40 %", "the page is shown", "a progress bar is visible")]),
    # ---- a value after "when"
    ("When a user signs up, send a confirmation e-mail within 5 minutes.",
     [("a new user", "the user signs up", "a confirmation e-mail is sent within 5 minutes")]),
    ("When a user signs up, send a confirmation e-mail within five minutes.",
     [("a new user", "the user signs up", "a confirmation e-mail is sent within 5 minutes")]),
    ("If the stock falls below 10 units, show a red badge with the text \"Low stock\".",
     [("a product with 9 units and a limit of 10 units", "the list is opened", "the row shows a red badge with the text \"Low stock\"")]),
    ("When the user clicks Export, download a file named report.csv.",
     [("a list with 3 rows", "the user clicks Export", "the browser downloads report.csv with 3 rows")]),
    ("If login fails 3 times, lock the account for 15 minutes.",
     [("an account", "its login fails 3 times", "the account is locked for 15 minutes")]),
    ("When $PORT is set, listen on it; otherwise listen on 8080.",
     [("$PORT is set to 9090", "the server is started", "it listens on port 9090"),
      ("$PORT is unset", "the server is started", "it listens on port 8080")]),
    ("Return 201 with the new id when a note is created.", [(RUN, "a client creates a note", "the response is HTTP 201 and has the new id")]),
    ("Before a note is deleted, ask \"Are you sure?\".", [("a saved note", "the user presses Delete", "the question \"Are you sure?\" is shown")]),
    ("After 30 days, archived notes are deleted.", [("a note archived 30 days ago", "the daily job runs", "the note is deleted")]),
    ("If the order total is over 50 EUR, shipping costs 0 EUR.",
     [("an order with a total of over 50 EUR", "the basket is shown", "shipping costs 0 EUR")]),
    ("The list shows 20 items by default.", [("no page size is given", "the list is opened", "20 items are shown")]),
    ("By default, the list shows 20 items.", [("no page size is given", "the list is opened", "20 items are shown")]),
    ("Use port 8080 if none is given.", [("no port is given", "the server starts", "it listens on port 8080")]),
    # ---- negative limits
    ("The password must not be shorter than 12 characters.",
     [("a sign-up form", "the user enters a password of 11 characters", "the form is rejected with the error \"too short\""),
      ("a sign-up form", "the user enters a password of 12 characters", "the account is created")]),
    ("A price never shows more than 2 decimals.",
     [("a price of 1.239 euros", "the page is opened", "the price is displayed with exactly 2 decimals: 1.24")]),
    ("Uploads must not exceed 5 MB.", [("an upload limit of 5 MB", "a user uploads a file of 6 MB", "the upload is refused with HTTP 413")]),
    ("Do not send more than 3 reminders per day.",
     [("a task that is due", "a day has passed", "at most 3 reminders were sent")]),
    ("A page may not take longer than 2 seconds to load.", [("a list of 100 notes", "the page is opened", "it is loaded within 2 seconds")]),
    ("No more than 5 people can join a room.",
     [("a room with 5 people", "a sixth person joins", "they are refused with \"Room is full\"")]),
    ("A username can't be longer than 20 characters.",
     [(RUN, "a user registers a name longer than 20 characters", "the response is HTTP 400")]),
    ("The list shows at most 10 items.", [("12 saved items", "the list is opened", "no more than 10 items are shown")]),
    ("The service refuses files over 5 MB.", [("a file larger than 5 MB", "it is uploaded", "the response is HTTP 413")]),
    ("Names longer than 50 characters are rejected.", [("a name longer than 50 characters", "it is saved", "the response is HTTP 400")]),
    ("GET /users must not return more than 50 users.",
     [("60 users", "a client sends GET /users", "the response has 50 users")]),
    # ---- very short prohibitions
    ("No ads.", [("the app is open", "any page is shown", "the page contains no ads")]),
    ("No ads.", [("a", "b", "c")], ["The app shows no ads"]),
    ("The app must not use AI.", [("a", "b", "c")], ["The app must not use AI"]),
    ("Do not send SMS.", [("a", "b", "no SMS is sent")]),
    ("No login, no ads and no cookies.", [("a new visitor", "they open the app", "the list is shown")],
     ["no login is required", "no ads are shown", "no cookies are set"]),
    # ---- a negated modifier of the subject, or of what is refused
    ("A request for a note that does not exist gets HTTP 404.", [(NOTE7, "a client sends a request for note 7", "the response is HTTP 404")]),
    ("A request without a token gets HTTP 401.", [(RUN, "a client sends a request without a token", "the response is HTTP 401")]),
    ("Without a valid token, the API answers 401.", [(RUN, "a client sends a request with no token", "the response is HTTP 401")]),
    ("Return 404 for a note that does not exist.", [(NOTE7, "a client asks for note 7", "the response is HTTP 404")]),
    ("Reject requests that are not valid JSON.", [(RUN, "a client sends a body that is not JSON", "the response is HTTP 400")]),
    ("Users not signed in see the page /welcome.", [("a user who is not signed in", "they open the site", "the page /welcome is shown")]),
    # ---- a list of cases that ends in a negated one (verifier, Dec 27)
    ("A request whose `a` is missing, empty or not an integer answers with status 400.",
     [(RUN, f"a client sends GET /add?{q}, where a is {w}", "the response status is 400")
      for q, w in (("b=2", "missing"), ("a=&b=2", "empty"), ("a=x&b=2", "not an integer"))]),
    ("GET /add with an `a` that is missing, empty or not an integer answers with status 400.",
     [(RUN, "a client sends GET /add?a=x&b=2, where a is not an integer", "the response status is 400")]),
    ("DELETE /notes/7 for a note that does not exist answers with status 404.",
     [(NOTE7, "a client sends DELETE /notes/7 for a note that does not exist", "the response status is 404")]),
    # ---- a positive result with a negated detail
    ("DELETE /notes/<id> answers 204 without a body.",
     [("note 7 exists", "a client sends DELETE /notes/7", "the response is HTTP 204 and has no body")]),
    ("GET /users returns 200 and never includes passwords.",
     [("two users", "a client sends GET /users", "the response is HTTP 200 and no password is in it")]),
    ("Answer 404, not 403, for a private note.", [("a private note", "another user opens it", "the response is HTTP 404, not HTTP 403")]),
    ("The app must work offline, without a server.",
     [("the network is off", "the user opens the app", "the saved list is shown offline")], ["The app needs no server"]),
    ("GET /health answers HTTP 200.", [(RUN, "a client sends GET /health", "the response is HTTP 200 and the body has no error")]),
    # ---- quoted text and idioms negate nothing
    ("An empty list shows \"No tasks yet\".", [("an empty list", "it is opened", "the text \"No tasks yet\" is shown")]),
    ("Show 'Not found' with status 404 on unknown pages.", [(RUN, "an unknown page is opened", "the status is 404 and the text is 'Not found'")]),
    ("Don't forget to show the total in EUR.", [("2 items", "the basket is opened", "the total is shown in EUR")]),
    ("Not only the title but also the text is searched.",
     [("a note with \"milk\" in its text", "the user searches for milk", "the note is listed by title and text")]),
    # ---- plain prohibitions and plain statements
    # ---- a second batch, written after the check
    ("If two people book the same slot, the second one gets a 409 error.",
     [("a slot booked by A", "B books the same slot", "the response is HTTP 409")]),
    ("Send a reminder 24 hours before the appointment, but not at night.",
     [("an appointment tomorrow at 14:00", "24 hours remain before it", "a reminder is sent"),
      ("an appointment at 02:00", "it is 24 hours before it", "no reminder is sent at night")]),
    ("Users who have not confirmed their e-mail can't log in.",
     [("a user who has not confirmed the e-mail address", "they log in", "the login is refused")]),
    ("It should not be possible to order more than 10 pieces.",
     [("a product", "the user orders 11 pieces with a limit of 10", "the order is refused")]),
    ("Invoices can't be changed after they are sent.", [("an invoice that was sent", "a user edits it", "the change is refused")]),
    ("If there are no results, say so.", [("no results for the search", "the user searches", "the page says that there are no results")]),
    ("The server must not crash on bad input.", [(RUN, "a client sends random bytes", "the server does not crash and answers HTTP 400")]),
    ("If the payment fails, do not ship the order.", [("an order whose payment failed", "the job runs", "the order is not shipped")]),
    ("Allow guests to order without an account.", [("a guest without an account", "they order a product", "the order is accepted")]),
    ("Don't allow bookings in the past.", [("a date in the past", "the user books it", "bookings for it are refused with an error")]),
    ("Return an empty list instead of 404 when there are no notes.",
     [("no notes exist", "a client sends GET /notes", "the response is HTTP 200 with an empty list, not 404")]),
    ("If the input is not a number, print \"NaN\" and exit with code 2.",
     [("the tool", "it is run with abc, which is not a number", "it prints \"NaN\" and exits with code 2")]),
    ("Users can only see their own notes.",
     [("users A and B", "A lists the notes", "the list has only the notes of A and does not contain the note of B")]),
    ("Users cannot delete notes of other users.", [("a note of user A", "user B deletes the note", "the response is HTTP 403")]),
    ("The title must not be empty.", [(RUN, "a client sends an empty title", "the response is HTTP 400")]),
    ("Overdue tasks are shown in red, otherwise in black.",
     [("an overdue task", "the list is opened", "the task title is displayed in red"),
      ("a task that is not overdue", "the list is opened", "the task title is displayed in black")]),
    ("Tasks can be sorted by date and/or priority.", [("3 tasks", "the user sorts by date", "the tasks are listed by date")]),
    ("Do not lose data when the app restarts.", [("three notes", "the app restarts", "no data is lost")]),
]


@pytest.mark.parametrize("case", NATURAL, ids=lambda c: c[0][:60])
def test_an_everyday_sentence_is_covered_by_its_natural_requirement(case):
    text, criteria, *pro = case
    rep = report(text, criteria, pro[0] if pro else ())
    assert rep["findings"] == [], parts_text(text)


def test_the_set_has_at_least_fifty_sentences():
    assert len({c[0] for c in NATURAL}) >= 50 and len({c[0] for c in REFUSED}) >= 20


REFUSED = [
    # ---- reversals
    ("A request whose `a` is missing, empty or not an integer must not answer with status 200.",
     [(RUN, "a client sends GET /add?a=x, where a is not an integer", "the response status is 200")], "REVERSED"),
    ("GET /add with an `a` that is missing, empty or not an integer answers with status 400.",
     [(RUN, "a client sends GET /add?a=x, where a is not an integer", "the response status is never 400")], "REVERSED"),
    ("If the note does not exist, the service returns 404.", [(NOTE7, "a client opens the note", "the response is not HTTP 404")], "REVERSED"),
    ("The password must not be shorter than 12 characters.",
     [("a sign-up form", "the user enters a password", "the password has at most 12 characters")], "REVERSED"),
    ("The password must not be shorter than 12 characters.",
     [("a sign-up form", "the user enters a password of 12 characters", "the form is rejected")], "REVERSED"),
    ("The password must not be shorter than 12 characters.",
     [("a sign-up form", "the user enters a password longer than 12 characters", "the form is rejected")], "REVERSED"),
    ("A price never shows more than 2 decimals.", [("a price", "the page is opened", "the price is shown with more than 2 decimals")], "REVERSED"),
    ("Uploads must not exceed 5 MB.", [("a file larger than 5 MB", "it is uploaded", "the upload succeeds")], "REVERSED"),
    ("Uploads must not exceed 5 MB.", [("a", "b", "c")], "REVERSED", ["uploads under 5 MB"]),
    ("The list shows at most 10 items.", [("12 items", "the list is opened", "at least 10 items are shown")], "REVERSED"),
    ("The service refuses files over 5 MB.", [("a file larger than 5 MB", "it is uploaded", "the file is stored")], "REVERSED"),
    ("Requests must not require auth.", [(RUN, "a request is sent without auth", "the response is HTTP 401 because requests need auth")], "REVERSED"),
    ("The API requires a token header.", [(RUN, "a client calls it", "the response is HTTP 200 and no token header is required")], "REVERSED"),
    ("GET /health answers HTTP 200.", [(RUN, "a client sends GET /health", "the service does not answer HTTP 200")], "REVERSED"),
    ("Answer 404, not 403, for a private note.", [("a private note", "another user opens it", "the response is HTTP 403, not HTTP 404")], "REVERSED"),
    ("The app must not use AI.", [("a text", "it is summarised", "the summary is made with AI")], "REVERSED"),
    ("Allow guests to order without an account.", [("a guest without an account", "they order", "ordering without an account is not possible")],
     "REVERSED"),
    ("If the payment fails, do not ship the order.", [("an order whose payment failed", "the job runs", "the order is shipped")], "REVERSED"),
    ("Users who have not confirmed their e-mail can't log in.",
     [("a user who has not confirmed", "they log in", "the log in succeeds")], "MISSING"),
    # ---- dropped values
    ("When a user signs up, send a confirmation e-mail within 5 minutes.",
     [("a new user", "the user signs up", "a confirmation e-mail is sent")], "MISSING"),
    ("GET /notes/<id> answers HTTP 200 with that note, or HTTP 404 when there is no such note.",
     [("a note exists", "a client sends GET /notes/7", "the response is HTTP 200 with that note")], "CHANGED_VALUE"),
    ("GET /notes/<id> answers HTTP 200.", [("a note", "a client sends GET /notes", "the response is HTTP 200")], "MISSING"),
    ("GET /notes/<id> answers HTTP 200.", [("a note", "a client sends GET /tasks/7", "the response is HTTP 200")], "MISSING"),
    ("If the note does not exist, the service returns 404.", [(NOTE7, "a client opens the note", "the response is HTTP 400")], "CHANGED_VALUE"),
    ("When a user signs up, send a confirmation e-mail within 5 minutes.",
     [("a new user", "the user signs up", "a confirmation e-mail is sent within 5 hours")], "CHANGED_VALUE"),
    ("The password must not be shorter than 12 characters.",
     [("a sign-up form", "the user enters a password of 11 characters", "the form is rejected")], "CHANGED_VALUE"),
    # ---- a dropped condition: the value holds always, or under another condition
    ("If the note does not exist, the service returns 404.", [(RUN, "a client sends any call", "the response is HTTP 404")], "MISSING"),
    ("The service returns 404 if the note does not exist.", [(RUN, "a client sends any call", "the response is HTTP 404")], "MISSING"),
    ("If the note is missing, return 404 unless it was archived.", [(RUN, "a client sends any call", "the response is HTTP 404")], "MISSING"),
    ("A request without a token gets HTTP 401.", [(RUN, "a client sends a request", "the response is HTTP 401")], "MISSING"),
    ("If the stock falls below 10 units, show \"Low stock\".",
     [("a product", "the list is opened", "\"Low stock\" is shown for 10 units")], "MISSING"),
    ("By default, the list shows 20 items.", [("a list", "the list is opened with a page size of 50", "20 items are shown")], "MISSING"),
    ("If the user is not signed in, show the start page.", [("any user", "the site is opened", "the start page is shown")], "MISSING"),
    # ---- a dropped prohibition
    ("No ads.", [("the app is open", "any page is shown", "the page is shown")], "MISSING"),
    ("Do not send SMS.", [("a", "b", "c")], "MISSING", ["The product never sends e-mail"]),
    ("No login, no ads and no cookies.", [("a", "b", "c")], "MISSING", ["no login is required", "no ads are shown"]),
    ("The app must work offline, without a server.", [("the network is off", "the app is opened", "it works offline")], "MISSING"),
    ("GET /users returns 200 and never includes passwords.", [("two users", "a client sends GET /users", "the response is HTTP 200")], "MISSING"),
    ("Do not lose data when the app restarts.", [("three notes", "the app restarts", "all three notes are returned")], "MISSING"),
    ("Users cannot delete notes of other users.", [("a note of user A", "user B deletes the note", "the note is deleted")], "REVERSED"),
]


@pytest.mark.parametrize("case", REFUSED, ids=lambda c: f"{c[0][:40]}-{c[2]}")
def test_a_reversal_a_dropped_value_and_a_dropped_condition_are_refused(case):
    text, criteria, kind, *pro = case
    rep = report(text, criteria, pro[0] if pro else ())
    assert kind in kinds(rep), rep


def test_the_finding_says_what_the_check_could_not_decide_and_which_wording_settles_it():
    (f,) = report("When a visitor registers, send an e-mail within 5 minutes.",
                  [("a new customer", "they sign up", "an e-mail is sent within 5 minutes")])["findings"]
    assert "not under its condition" in f["message"] and "one of: register, visitor" in f["message"]
    (f,) = report("Uploads must not exceed 5 MB.", [("a", "a file of 5 MB is uploaded", "the upload is refused")])["findings"]
    assert "state it in the Then as at most 5 mb" in f["message"]


def test_an_otherwise_is_left_to_the_reviewers_and_the_row_says_so():
    rep = report("Return 404 if the note is missing; otherwise return 200.",
                 [("a missing note", "it is opened", "the response is 404"), ("a note", "it is opened", "the response is 200")])
    assert rep["findings"] == [] and [r["id"] for r in rep["parts"] if "undecided" in r] == ["S2.a"]
    assert "200" in report("Return 404 if the note is missing; otherwise return 200.",
                           [("a missing note", "it is opened", "the response is 404")])["findings"][0]["message"]


def test_the_agent_is_told_which_words_are_the_condition():
    t = parts_text("If the note does not exist, the service returns 404. A request without a token gets 401.")
    assert "condition/default (If the note does not exist): it goes in the Given/When" in t and "negative" not in t
    assert "condition (without a token): it goes in the Given/When" in t


def test_the_same_reading_serves_the_rewrite_of_a_refused_constraint():
    ok = {"acceptance_criteria": [{"id": "r.AC1", "given": NOTE7, "when": "a client opens the note", "then": "the response is 404"}]}
    assert semantic_findings("If the note does not exist, the service returns 404.", ok) == []
    bad = {"acceptance_criteria": [{"id": "r.AC1", "given": "a", "when": "b", "then": "at least 10 items are shown"}]}
    assert [f["kind"] for f in semantic_findings("The list never shows more than 10 items.", bad)] == ["REVERSED"]
