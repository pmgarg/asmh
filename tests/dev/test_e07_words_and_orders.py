"""E07 on 2dc6be74 (31 Dec 2026, USD 5.31) stopped for four reasons that no free run had shown: the reader of needs took ordinary names of the design
("read from PORT", "from OPEN to DONE") for outside services; the author of the design never heard of it; ten test jobs, three runs each, were ordered
for obligations whose tests are always refused; and the words of a requirement that no test can check came up only then."""
from __future__ import annotations

import re

import pytest

from asmh.core.api import ReadView, ValidationError, thaw
from asmh.sched import design_stage as DS
from asmh.verify.capabilities import obligation_route, requirement_needs
from tests.dev.test_cp22_route_all_needs import AC, TEXTS, design, ob, text
from tests.dev.test_design_stage import _no_request_in_these_fixtures  # noqa: F401
from tests.dev.test_integration_flow import evidence, producer, signer, store, to_requirements, verifier  # noqa: F401
from tests.dev.test_proposals import errors, live_run, pipeline, proposal, wd  # noqa: F401
from tests.dev.test_req_proposals import p  # noqa: F401
from tests.dev.test_verify_service import needs_grader
from tests.dev.test_verify_test_jobs import Plane, protected_store

# what authors of small products write; none of it needs another program, a clock or two calls at once
HONEST = """
The service shall listen on the TCP port given by the PORT environment variable, or on port 8080 when PORT is not set.
Given PORT is set to 9090, when the service is started, then it accepts requests on port 9090
Given PORT is not set, when the service is started, then GET /health on port 8080 answers HTTP 200
The service reads its port from PORT at startup
The unit price is taken from the PRICES table in server.py
Given the item code is WIDGET and the quantity is 3, when a client sends POST /quote, then the total is 3 times the price of WIDGET
Every response, including errors, has the content type application/json
POST /quote with quantity 0 answers HTTP 400 with an error field
The same request always returns the same quote; no state is kept between requests
The service keeps no state: a quote never depends on earlier requests
No database, cache or file is used and nothing is stored between requests
Send POST /quote twice with the same body, and compare the two responses
Send POST /quote for STANDARD, then for EXPRESS, then for STANDARD again; the first and third response are equal
The express surcharge is 25 percent of the base price
The response contains delivery_days 2 for EXPRESS and 5 for STANDARD
The discount is computed from TIER and quantity
The shipping zone is one of A, B or C and the rate comes from ZONE_RATES
Rounds the total to two decimals, half up
An unknown path answers HTTP 404 with a JSON error body
A body that is not valid JSON answers HTTP 400 and the service keeps answering later requests
The service continues to answer after an invalid request
The error message names the missing field
Weight must be greater than 0 and at most 30 kg
The quote is valid for the currency EUR only
Converts a temperature from C to F
Given value 100, from C and to F, when GET /convert is called, then the result is 212
The conversion factor is read from FACTORS
Converts a length from KM to MI
from and to are unit codes; a unit that is not in UNITS answers HTTP 400
Converts 90 minutes to 1.5 hours
The answer has the fields value, from, to and result
Converting from K to C with value 0 gives -273.15
The result has at most 6 decimals
A client creates a note with POST /notes and gets its id
Given a stored note, when DELETE /notes/{id} is called, then GET /notes/{id} answers HTTP 404
Notes are kept in memory only and are lost when the service stops
The newest note is listed first
The list is sorted by creation time, newest first
Title is required and has at most 100 characters
Two notes with the same title get different ids
No authentication is required
A note that was deleted no longer appears in GET /notes
Given an open task, when PATCH /tasks/1 sets done to true, then GET /tasks?status=done lists it
A task moves from OPEN to DONE
Moving a task from DONE to OPEN is allowed
Moving a task from TODO to DONE answers HTTP 409
Filtering by priority HIGH returns only tasks with priority HIGH
The due date is given as YYYY-MM-DD
Overdue tasks are those whose due date is before the date given in the today parameter
The counter in GET /stats equals the number of tasks
The monthly payment is computed from principal, annual rate and term in months
The schedule has one row per month
The last payment settles the rest
The term is between 1 and 360 months
The rate is given in percent per year
Interest for the first month is principal times rate divided by 12
The first 30 minutes are free
Parking for 95 minutes costs 4.00 EUR
Each started hour costs 2.00 EUR
The daily maximum is 20.00 EUR
Given entry 10:00 and exit 11:35, when POST /fee is called, then the fee is 4.00
A lost ticket costs 25.00
The fee is computed from the entry and exit times in the request
Returns the number of words, lines and characters of the text
Words are separated by whitespace
An empty text gives 0 words
Converts a title to a slug: Hello World becomes hello-world
The longest word is returned; the first one when several have the same length
Counts letters without regard to case
The response lists the ten most frequent words
The letter grade is taken from the grade scale: A from 90, B from 80, C from 70
A score below 60 gives F
The average is computed from all scores
Scores outside 0 to 100 answer HTTP 422
The weights must add up to 100
Returns the ISO week of a date
Given date 2026-03-01, then the weekday is SUNDAY
Tells whether a year is a leap year
The number of days from 2026-01-01 to 2026-02-01 is 31
Business days leave out Saturday and Sunday
An impossible date such as 2026-02-30 answers HTTP 400
The category is NORMAL, OVER or UNDER and comes from the limits in the request
BMI is weight in kg divided by height in m squared
A height of 0 answers HTTP 400
GET /health answers HTTP 200 with status ok
The service starts with python server.py and needs nothing but the Python standard library
The server binds to 0.0.0.0 on the port in PORT
No other endpoint than POST /quote and GET /health exists
A method that is not allowed answers HTTP 405
When PORT holds text that is no number, the service exits with an error
If PORT is not set the default 8080 is used
PORT overrides the default port 8080
Requests are answered one after another
the server listens on the port read from PORT
the discount is computed from TIER and QUANTITY
the ticket moves from OPEN to DONE
a ticket in DONE stays in DONE
the response body has the field total
the rows are sorted by created_at from newest to oldest
the price is looked up in PRICES
the state changes from PENDING to PAID and the response status is 200
the amount is rounded to two decimals
the order is found by the Location header
the value of X-Request-Id comes back in the response
the text is read from the Body of the request
the user name from Alice's request is shown
the list holds Alice and Bob
the currency is changed from EUR to USD with the fixed rate 1.10
the total is given in EUR
the item is moved from Inbox to Archive
the page shows the note under Notes
the status is 404 with the code NOT_FOUND
the status is one of NEW, OPEN and CLOSED
a second request with the same Idempotency-Key gets the first answer
the count is taken from COUNT(*) of the stored rows
the last page has fewer than LIMIT entries
the answer lists the days from MONDAY to FRIDAY
the default LIMIT of 20 is used
the ids go from A1 to A9
the message says that NAME is missing
the settings are read from the environment variable APP_MODE
the role changes from VIEWER to EDITOR
the reading is stored with the unit from UNIT
the program reads the numbers from STDIN and prints their sum to STDOUT
the error goes to STDERR and the exit status is 2
the file named in INPUT is not changed
the output is written to OUT
the lines from A.txt come before the lines from B.txt
with --help the usage text starts with USAGE
the report is written in CSV
the date is printed as YYYY-MM-DD
the word count of README is printed
the columns from NAME to PRICE are kept
the log level is taken from LOG_LEVEL
the table is converted from CSV to JSON
the program exits with EX_USAGE
the lines are sorted in ASCII order
the value for KEY is replaced
parse returns an error of type INCORRECT_TYPE
the function returns SUCCESS for an empty array
the iterator moves from BEGIN to END
the element is read from DOM
the number is parsed as INT64
a value above INT64_MAX gives NUMBER_ERROR
the kernel is one of HASWELL and FALLBACK
the padding of SIMDJSON_PADDING bytes is kept
the matrix is scaled by S and squared
the norm of A is taken from THETA
the overload of At takes a JSON pointer
the function throws std::invalid_argument for a negative N
the server answers PING with PONG
after QUIT the server closes the connection
the key set by SET is returned by GET
the length comes from HEADER
a frame of type DATA is echoed
the state goes from CONNECTED to AUTHENTICATED after LOGIN
an unknown command gets ERR
the version is negotiated from V1 to V2
""".strip().splitlines()
NEEDS = [('dependency', 'the reading is stored in Cassandra'),
 ('dependency', 'the order is sent to SAP'),
 ('dependency', 'the reading is forwarded via MQTT'),
 ('dependency', 'the file is uploaded to S3'),
 ('dependency', 'the user is looked up in LDAP'),
 ('dependency', 'the payment is charged through Stripe'),
 ('dependency', 'the price is read from Bloomberg'),
 ('dependency', 'the token is checked with Keycloak'),
 ('dependency', 'the event is published to Kafka'),
 ('dependency', 'the document is read from SharePoint'),
 ('dependency', 'the ticket is copied to JIRA'),
 ('dependency', 'the message is sent by Twilio'),
 ('dependency', 'the rows are read from the ORACLE database'),
 ('dependency', 'the cache is kept in Redis'),
 ('dependency', 'the rate is read from the ECB service'),
 ('dependency', 'the mail goes out through SMTP'),
 ('time', 'the response is 201 within two seconds'),
 ('time', 'the token expires after 15 minutes'),
 ('time', 'the list is refreshed every 30 s'),
 ('concurrency', 'both of two simultaneous requests are stored'),
 ('concurrency', '100 clients send the request at once and none is lost'),
 ('hardware', 'the light is switched on by GPIO 17')]


def _why(o, texts, interfaces=None):
    d = design([o])
    if interfaces:
        d["interfaces"][0]["signature"] = {**(d["interfaces"][0].get("signature") or {}), "values": interfaces}
    return obligation_route(o, d, criteria_texts=texts)


def _places(sentence):
    """The sentence as a criterion, as a step and as a precondition of an obligation."""
    o = ob("TO-X", ["IF-API"], [AC[1]], trigger=("CALL", "POST /readings"))
    yield o, {**TEXTS, AC[1]: text(then=sentence)}
    for field in ("sequence", "preconditions"):
        yield {**o, "contract": {**o["contract"], field: [sentence]}}, TEXTS


def test_an_honest_sentence_is_taken_or_only_asked_for_the_meaning_of_its_names():
    """BEFORE: 17 of 96 and 22 of 65 of them were a verdict (no route), which only the owner could answer."""
    asked, wrong = set(), []
    for s in HONEST:
        for o, texts in _places(s):
            route, why = _why(o, texts)
            if route is None and why.code == "NEED_NAME_SAID":
                asked.add(s)
                names = [n.split()[-1] if n.split()[0].islower() else n.split()[0] for n in why.said]     # "from PORT", "PRICES table"
                route, why = _why(o, texts, names)                            # what the author is told to do
            if route is None:
                wrong.append((s, str(why)))
    assert not wrong and len(asked) < 40, (wrong, len(asked))


# an amount of time by its own form; honest sentences whose time no form of its own tells; and times that really pass, some beside a price
AMOUNTS_OF_TIME = """
the price of 2 hours 15 minutes is 6.00
a stay of 1 hour 1 minute costs 4.00
billing is per started 15 minutes
minutes=1441 answers HTTP 400
60 seconds are 1 minute
3600 seconds equal one hour
one hour is 60 minutes
1 hour = 60 minutes
a stay of 95 minutes is charged as 2 hours
a stay of 95 minutes costs 4.00
the first 30 minutes are free
the first 30 minutes cost nothing
each started hour costs 2.00
2.00 per started hour
the price is 2.00 per hour
the fee is 2.00 for each started hour
minutes are rounded up to the next full hour
95 minutes are rounded up to 2 hours
the quote for 120 minutes is 4.00
a duration of 0 minutes costs 0.00
the maximum price for one day is 18.00
minutes must be a whole number from 0 to 1440
minutes above 1440 are refused
31 minutes cost 2.00 and 91 minutes cost 4.00
the total for 3 hours is 6.00
the film lasts 120 minutes
the price of the first hour is 2.00 and of every further hour 1.50
minutes 30 is free and minutes 31 costs 2.00
a ticket for 2 hours costs 5.00
a rental of one week costs 70.00
the price per hour is 2.00
the quote is the price per started hour times the number of hours
each started hour is charged in full
the first half hour is free
parking for two hours costs 4.00
the fee per day is 18.00
every further hour costs 1.50
the hourly price is 2.00
a loan of 12 months has a rate of 5 percent
hours are charged per started hour
""".strip().splitlines()
TIMES_TO_ASK_ABOUT = """
the course takes 6 weeks
a weekly rate applies from seven days
Express delivery takes 2 days and standard delivery takes 5 days
Given principal 1200, rate 0 and 12 months, then the payment is 100.00
every started hour after the free 30 minutes costs 2.00
the response is HTTP 200 with the price for 120 minutes
a client asks for the price of 45 minutes
the daily maximum is 18.00 for 24 hours
the stay is at most 1440 minutes
up to 30 minutes the price is 0.00
between 31 and 90 minutes the price is 2.00
a parking time of 31 minutes counts as one started hour
the service adds 15 minutes to the total
an exam of 90 minutes has 3 parts
an hour has 60 minutes and a day has 24 hours
seconds=3661 gives 1 hour, 1 minute and 1 second
the answer for 3661 seconds is 1 hour, 1 minute and 1 second
45 minutes of parking are free on Sunday
after the first hour each further 30 minutes cost 1.00
one hour is charged for 45 minutes
up to one hour the price is 2.00
a rental longer than one week gets a discount of 10 percent
the daily maximum applies to a stay of more than nine hours
for less than one hour nothing is charged
at least one hour is charged
the service quotes a price for a stay of 90 minutes
an amount per night is multiplied by the number of nights
the request asks for a quote for 2 hours
the total per week is capped at 90.00
two started hours are billed for 61 minutes
the response is the price for one hour
""".strip().splitlines()
TIMES_THAT_PASS = """
the response comes within 60 seconds
the answer is sent in under 1 minute
after 30 minutes the session ends
the entry is removed 30 minutes after it was written
the token stops working after 1 hour
the service answers in 2 seconds
the cache is kept for 60 seconds
every 30 minutes the total is written again
the service waits 5 seconds and then answers
the lock is released after 10 seconds
requests are limited to 100 per minute
a reminder goes out 24 hours before the event
the report is sent every 24 hours
the first 30 minutes after the start the service answers 503
the request is stopped after 30 seconds
it takes 3 seconds to answer
the job runs for 2 hours
the price is updated every 10 minutes
the free 30 minutes begin when the request arrives and the entry is deleted when they are over
the response time for 100 requests is at most 2 seconds
the price is recalculated every hour
the quote is valid for one hour
the quote expires after 30 minutes
the price comes within one second
the price is returned in under one second
a booking is released after 10 minutes
the booking is confirmed in 3 seconds
the free trial ends after 30 days
the price is changed once per day
rates are loaded every hour
the total is sent every hour
after one hour the price is doubled
free calls are limited to 100 per hour
the rate is 100 requests per minute
a parking session ends after 2 hours
the reservation lapses 15 minutes later
the price is held for 10 minutes
the price is shown for 10 seconds
a quote is answered in 2 seconds
the booking disappears after an hour
every hour the price rises by 1.00
the quote is shown every 10 minutes
for one hour the price is held
the price is kept for one hour
the shop shows the price for ten seconds
a stay is closed 30 minutes after midnight
the fee is computed in less than 2 seconds
the fee comes back in at most 3 seconds
computing the fee must not exceed 2 seconds
at most 10 quotes per minute
the service handles 50 bookings per second
a booking not paid for 30 minutes is dropped
the booking is confirmed inside 5 seconds
the price per hour is computed in 2 seconds
a retry after 30 minutes is free
the server keeps the price for 10 minutes
the price for 10 minutes is held
the first 30 minutes are free and the answer comes within 2 seconds
the rate is 100 quotes per hour
the first 2 seconds are free
a client may ask for at most 60 prices per minute
a counter adds 1.00 each second
each second the total goes up by 0.01
the trip list is refreshed each hour
the charge is made exactly 24 hours after the order
the discount lasts 10 minutes
""".strip().splitlines()


def test_a_time_is_an_amount_by_its_own_form_only_and_every_other_time_stays_a_need():
    """BEFORE: 60 seconds are 1 minute was a time limit of the service. A price in the sentence is no reason: the fee may have to come in 2 seconds."""
    assert [(s, str(w)) for s in AMOUNTS_OF_TIME for o, texts in _places(s) for r, w in [_why(o, texts)] if r is None] == []
    assert [s for s in (*TIMES_THAT_PASS, *TIMES_TO_ASK_ABOUT) for o, texts in _places(s) if _why(o, texts)[0] is not None] == []


def test_a_real_need_is_never_taken():
    assert [(k, s) for k, s in NEEDS for o, texts in _places(s) if _why(o, texts)[0] is not None] == []


# E07-IR01: names that are no ordinary words, in the places where another program is handed something, asked, or named as one
OUTSIDE = "SAP Keycloak SharePoint ECB MQTT S3 JIRA MuleSoft PostNord Bloomberg".split()
AT_OUTSIDE = ("the order is sent to {}", "the rate is read from {}", "the rate comes from {}", "the user is looked up in {}", "the login is done through {}",
              "the rate is read from the {} service", "the order is stored in the {} system", "the order is passed on to the system {}", "the service asks {} for the rate")
AT_OUTSIDE_NOT_TITLED = ("the token is checked with {}", "the list is synchronised with {}", "the payment is approved by {}", "{} provides the rate")
DECLARED = {
    "a value of a signature": lambda d, o, n: d["interfaces"][0].update(signature={**(d["interfaces"][0].get("signature") or {}), "values": [n]}),
    "the name of an interface": lambda d, o, n: d["interfaces"][0].update(name=f"{n} service"),
    "a startup setting": lambda d, o, n: d.update(configuration=[{"name": n, "default": "x"}]),
    "a part of a setting": lambda d, o, n: d.update(configuration=[{"name": f"{n.upper()}_URL", "default": "x"}]),
    "data of the test": lambda d, o, n: o["contract"].update(inputs={"target": n}, assertions=[{"subject": "status", "operator": "EQUALS", "expected": n}]),
}


def _declared(o, texts, name, how):
    o = {**o, "contract": dict(o["contract"])}
    d = design([o])
    d["interfaces"][0] = dict(d["interfaces"][0])
    if how:
        DECLARED[how](d, o, name)
    return obligation_route(o, d, criteria_texts=texts)


@pytest.mark.parametrize("how", [None, *DECLARED])
def test_no_declaration_of_the_design_makes_another_program_its_own(how):
    """E07-IR01 (1 Jan 2027). BEFORE: SAP had no route, and with SAP declared as a value of the design it was BLACK_BOX_TEST."""
    opened = [(f.format(n), route) for f in (*AT_OUTSIDE, *AT_OUTSIDE_NOT_TITLED) for n in OUTSIDE if n not in ("Keycloak", "Bloomberg") or f in AT_OUTSIDE
              for o, texts in _places(f.format(n)) for route, why in [_declared(o, texts, n, how)] if route is not None or why.code != "NEED_DEPENDENCY"]
    assert opened == []


@pytest.mark.parametrize("how", ["a value of a signature", "a startup setting"])
def test_a_name_of_ordinary_words_is_still_said_by_the_design(how):
    for sentence, name in (("the service reads its port from PORT", "PORT"), ("the log level is taken from LOG_LEVEL", "LOG_LEVEL")):
        for o, texts in _places(sentence):
            assert _declared(o, texts, name, None)[1].code == "NEED_NAME_SAID" and _declared(o, texts, name, how)[0], sentence


def test_the_approved_words_themselves_say_what_another_name_is():
    for s in ("the file is read from the setting SAPLING", "the order is put in the state WIP", "the kernel is the constant HASWELL"):
        assert all(_why(o, texts)[0] for o, texts in _places(s)), s
    told = str(requirement_needs({"statement": "Orders are kept.", "acceptance_criteria": [{"id": "AC1", "given": "an order", "when": "it is paid", "then": "it is sent to SAP"}]}))
    assert "SAP" in told                                                         # its author is asked while it is written, not after the design


def test_the_eight_times_that_slipped_through_have_no_route_and_computed_days_keep_theirs():
    """E07-IR02 (1 Jan 2027). BEFORE: each of the first eight had a route, on 2dc6be74 too."""
    passes = ("the price goes up each hour", "an invoice is made each day at midnight", "the loan is flagged 30 days past the due date",
              "the price list is read anew each hour", "the trial is free for 14 days", "the quote dies in an hour", "the fee is charged 7 days after the due date",
              "a late fee is added 14 days after the due date",
              # their neighbours
              "each hour the price goes up", "each day at midnight an invoice is made", "the list is emptied each night", "every started hour is charged at its start",
              "a reminder is sent three days before the trip", "the account is closed a week after the last login", "the offer stands for two weeks",
              "the seat is blocked for a week", "the code is deleted in a day", "the booking is dropped 2 days following the request")
    counts = ("the due date is 30 days after the invoice date", "the end date is 2026-01-10, 9 days after the start date 2026-01-01",
              "returns the number of days from the start date to the end date", "the schedule has one row for each month", "the total of each day is shown",
              "a booking for 3 nights costs 210.00", "a pass for 7 days costs 30.00", "the number of days in a month is returned", "the number of hours in a day is 24",
              "the balance after each month is shown", "each month has the fields principal and interest")
    assert [(s, str(w)) for s in passes for o, texts in _places(s) for r, w in [_why(o, texts)] if r is not None or w.code != "NEED_TIMING"] == []
    assert [(s, str(w)) for s in counts for o, texts in _places(s) for r, w in [_why(o, texts)] if r is None] == []


def test_a_name_used_as_data_in_the_design_needs_no_question_but_a_store_does():
    moves = text(then="the ticket moves from OPEN to DONE")
    o = ob("TO-X", ["IF-API"], [AC[1]], trigger=("CALL", "POST /readings"))
    data = {**o, "contract": {**o["contract"], "inputs": {"status": "OPEN"}, "assertions": [{"subject": "status", "operator": "EQUALS", "expected": "DONE"}]}}
    assert _why(o, {**TEXTS, AC[1]: moves})[1].said == ("from OPEN", "to DONE")
    assert _why(data, {**TEXTS, AC[1]: moves})[0]
    stored = {**data, "contract": {**data["contract"], "inputs": {"target": "NAS"}}}                      # a value names it, but something is written there
    assert _why(stored, {**TEXTS, AC[1]: text(then="the file is written to the NAS")})[1].code == "NEED_DEPENDENCY"
    assert _why({**stored, "contract": {**stored["contract"], "inputs": {"target": "ARCHIVE"}}}, {**TEXTS, AC[1]: text(then="the file is written to ARCHIVE")})[1].code == "NEED_NAME_SAID"
    assert _why(o, {**TEXTS, AC[1]: text(then="the reading is stored in a DynamoDB table")})[1].code == "NEED_DEPENDENCY"


def test_the_designs_own_words_are_its_authors_question_and_a_criterions_words_the_owners():
    o = ob("TO-X", ["IF-API"], [AC[1]], trigger=("CALL", "POST /readings"), sequence=["the reading is put on the message queue"])
    (slip,) = DS.contract_slips(design([o]), criteria_texts=TEXTS)
    assert "No criterion it covers says that" in slip and "'message queue'" in slip or "'queue'" in slip, slip
    assert [e["field"] for e in DS.unsaid_words(design([o]), criteria_texts=TEXTS)] == ["words"]
    texts = {**TEXTS, AC[1]: text(then="the reading is put on the message queue")}
    assert DS.contract_slips(design([o]), criteria_texts=texts) == [] and len(DS.capability_gaps(design([o]), criteria_texts=texts)) == 1


def test_the_design_is_corrected_in_the_run_and_nobody_else_is_asked(wd):  # noqa: F811
    from tests.dev.test_ir2_e2e05_design_contract_slip import contract
    from tests.dev.test_ir2_e2e05_design_contract_slip import design as good
    run, pipe = live_run(wd), pipeline(wd)
    bad = contract(good(wd), sequence=["the service reads its port from PORT", "the order moves from OPEN to DONE"])
    said = errors(pipe.accept(run, proposal(run, "design_compilation.submit", {"compilation": bad})))
    assert "'from PORT', 'from OPEN', 'to DONE'" in said and "`configuration`" in said, said
    itf = bad["interfaces"][0]
    itf["signature"] = {**(itf.get("signature") or {}), "values": ["PORT", "OPEN", "DONE"]}
    done = pipe.accept(run, proposal(run, "design_compilation.submit", {"compilation": bad}))
    assert done["status"] == "ACCEPTED", errors(done)
    with wd.store.read() as u:
        v = ReadView(u)
        gaps = DS.capability_gaps(DS.current_design_record(v, wd.prj).data["content"], criteria_texts=DS.approved_criterion_texts(v, wd.prj))
        assert all("criterion mapping is not current" in g for g in gaps), gaps          # the fixture's own ids, no word of the design


def test_no_author_run_is_ordered_for_an_obligation_whose_test_is_always_refused(monkeypatch):
    """BEFORE: ORDERED, three paid runs, each test refused by protected_test.submit for the reason that was known already."""
    from tests.dev import test_verify_test_jobs as TJ
    pl = Plane()
    c = f"{pl.rid}.AC1"
    usual = TJ.compilation

    def with_queue(*a):
        d = usual(*a)
        d["test_obligations"][0]["contract"]["sequence"] = ["the expense is put on the message queue"]
        return d
    monkeypatch.setattr(TJ, "compilation", with_queue)
    rid = pl.design([("TO-APPROVE", 2, [c]), ("TO-REJECT", 2, [c])])
    pl.stores[pl.p.prj] = protected_store()
    (act,) = pl.jobs.order_missing(pl.p.prj)                                       # nobody can sign how this design is verified: no order at all
    assert act["action"] == "WAITING" and act["reason"] and not pl.authoring_tasks(), act
    with monkeypatch.context() as m:                                               # and by itself the route decides too, also behind a signature
        m.setattr("asmh.verify.methods.methods_problem", lambda *_a, **_kw: "")
        acts = {a["obligation"]: a for a in pl.jobs.order_missing(pl.p.prj)}
    assert acts["TO-APPROVE"]["action"] == "NO_ROUTE" and "queue" in acts["TO-APPROVE"]["reason"] and acts["TO-REJECT"]["action"] == "ORDERED", acts
    assert [thaw(t.data)["test_order"]["obligation_id"] for t in pl.authoring_tasks()] == ["TO-REJECT"]
    monkeypatch.setattr(TJ, "compilation", usual)                                 # the design says it another way: ordered now
    pl.design([("TO-APPROVE", 2, [c]), ("TO-REJECT", 2, [c])], rid=rid, version=1)
    assert {a["obligation"]: a["action"] for a in pl.jobs.order_missing(pl.p.prj) if a["obligation"] == "TO-APPROVE"} == {"TO-APPROVE": "ORDERED"}


@pytest.fixture
def elic(p):  # noqa: F811
    return to_requirements(p).entity_id


def _draft(p, elic, key, **over):  # noqa: F811
    from tests.dev.test_req_proposals import ctx, draft_body
    return p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(**over), key=key))


def test_the_requirements_author_is_asked_once_and_the_requests_own_words_stay(p, elic):  # noqa: F811
    from tests.dev.test_integration_flow import crit
    late = [dict(crit(), then="the response is 200 within 2 seconds")]
    with pytest.raises(ValidationError, match=r"within 2 seconds.*send the same draft again unchanged"):
        _draft(p, elic, "d1", acceptance_criteria=late)
    with pytest.raises(ValidationError, match="within 2 seconds"):              # the answer was lost: the same one, not a yes
        _draft(p, elic, "d1", acceptance_criteria=late)
    assert _draft(p, elic, "d2", acceptance_criteria=late)["id"]
    with pytest.raises(ValidationError, match="(?i)postgres"):                    # other words are a question of their own
        _draft(p, elic, "d3", title="Other", acceptance_criteria=[dict(crit(), given="a new expense", then="a row is added to the Postgres database")])


def test_only_words_no_test_can_check_are_asked_about():
    one = {"statement": "The service listens on the port given by PORT.", "acceptance_criteria": [
        {"id": "AC1", "given": "PORT is 9090", "when": "a client sends GET /health", "then": "the response is 200 on the port read from PORT"}]}
    assert requirement_needs(one) == []
    one["acceptance_criteria"][0]["then"] = "a row is added to the Postgres database"
    (why,) = requirement_needs(one)[:1]
    assert why.code == "NEED_DEPENDENCY"


# ------------------------------------------------------------------------------------------- the whole run, free of charge
@needs_grader
def test_a_whole_run_with_e07s_kind_of_words_ends_done_and_asks_the_owner_nothing(evidence, base_registry, tmp_path):  # noqa: F811
    """31 Dec 2026: with such words in the requirements and the design every test job of the paid run was refused three times over, and eleven
    questions waited for an owner nobody could reach. The scripted trial had no such words, so it showed nothing."""
    from tests.dev import test_integration_flow as F
    from tests.dev.test_cp23_fix2_review import _composed
    words = ["the service reads its port from PORT", "an entry moves from OPEN to DONE", "30 minutes are free, 95 minutes cost 4.00"]

    def drafts(p, t):  # noqa: F811
        return [(k, ref, {**d, "statement": f"{d['statement']} An entry moves from OPEN to DONE; no database, cache or file is used."}
                 if k == "requirement.draft" else d) for k, ref, d in F.TRIAL_SCRIPT["ELICITATION"](p, t)]

    def designs(p, t):  # noqa: F811
        ((kind, ref, body),) = F.TRIAL_SCRIPT["DESIGN"](p, t)
        comp = body["compilation"]
        for o in comp["test_obligations"]:
            o["contract"] = {**o["contract"], "sequence": list(words)}
        said = {**comp, "interfaces": [{**i, "signature": {**i["signature"], "values": ["PORT", "OPEN", "DONE"]}} for i in comp["interfaces"]]}
        return [(kind, ref, {"compilation": comp}), (kind, ref, {"compilation": said})]
    store_, (p_, rec, _op, agents) = _composed(evidence, base_registry, tmp_path, None, script={**F.TRIAL_SCRIPT, "ELICITATION": drafts, "DESIGN": designs},
                                               rounds=90)
    try:
        sent = [(status, str(why)) for kind, what, status, why in agents.acks if what == "design_compilation.submit"]
        assert [s for s, _ in sent] == ["REJECTED", "ACCEPTED"] and "from OPEN" in sent[0][1] and "`configuration`" in sent[0][1], sent
        jobs = [t for t in p_.listing("task") if t.data.get("kind") == "VERIFICATION_JOB"]
        assert jobs and {(t.state, t.data.get("attempt")) for t in jobs} == {("SUCCEEDED", 0)}, [(t.state, t.data.get("attempt")) for t in jobs]
        assert not [a for a in p_.listing("approval") if a.data["kind"] == "ESCALATION"]
        assert rec.outcome == "DONE", (rec.outcome, rec.blockers, rec.pending_human)
    finally:
        store_.close()

# the review thread's sentences on 0f74106e (1 Jan 2027) and mine: time is a need unless its own form makes it an amount or a value of the product.
# LIMIT: a time told by something that happens ("when the shop closes", "before the user counts to two") holds no word of time
TIME_LEFT = """
the price goes up each hour
an invoice is made each day at midnight
the loan is flagged 30 days past the due date
the price list is read anew each hour
the trial is free for 14 days
the quote dies in an hour
the fee is charged 7 days after the due date
a late fee is added 14 days after the due date
the price falls each night
the rent climbs each year
the balance shrinks each month without a payment
interest is put on the account each month
a reminder goes out each morning
a fine is added each week until the book is back
the discount ends at midnight
the offer is gone by tomorrow
the voucher is dead after a year
the coupon is good for 30 days
the quote holds for 2 hours
the quote is good until noon
the price stands for one hour
the offer stays open for a week
the ticket is worthless after 2 hours
the pass works for 24 hours
the seat is given away after 15 minutes
the first month is free, then the card is charged
after 14 free days the plan costs 10.00
the account is free for a year, then it is closed
the loan is overdue 30 days after it was made
the book is late on day 15
a book not back in 14 days costs 0.20 per day
the fee grows by 1.00 per day that the bill is open
the penalty is 5.00 per week of delay
the meter runs and adds 2.00 per started hour
parking that has lasted an hour costs 2.00 more
the user is warned 3 days before the plan ends
a week before the due date a letter is made
the invoice turns red 10 days late
at the end of the month the total is billed
on the first of each month the counter is zero
each Monday the list is empty
once a day the prices are copied
twice an hour the stock is counted
every other day the key is changed
the old entries are gone after 90 days
entries of more than 90 days vanish
the basket empties itself overnight
the code stops working after 5 minutes
a code is good for one login and 5 minutes
the lock opens by itself after an hour
the answer is there in the blink of an eye
the total shows up right away
the call gives up after half a minute
the last 10 minutes of a booking cannot be sold while they run
the night rate starts at 22:00
from 22:00 on the price is doubled
at weekends the price by the hour is lower
the price for an hour changes at noon
the hour price is taken as it is at the moment of booking
the parcel is collected at seven in the evening
the door stays locked between 22:00 and 06:00
the lights go off after dark
a member who has not paid by Friday is blocked
the report is made on the last day of the month
the account sleeps once it has been idle for a while
the session ends if nothing is clicked for 20 minutes
the key is replaced each quarter
the backup happens every Sunday
a second request in the same minute is refused
only 5 tries per hour are allowed
the result may be one day old at most
the cached price is up to an hour old
the fine doubles after the third day
the seat is held until the next morning
tickets older than a month are archived
the points are lost at year end
the loan must be back by the end of the week
the trial runs out two weeks after sign-up
the user gets three tries a day
the archive keeps seven years of invoices
invoices are kept ten years
the code is refreshed every thirty seconds
the discount starts tomorrow
the sale opens on 2027-03-01 at 09:00
a reminder three days ahead of the meeting is made
the stock is counted weekly
the balance is set to zero at the turn of the year
the summary is ready the next day
the price rises from Monday on
the token dies soon
the answer comes at once
the list is always up to date to the minute
the alarm rings at dawn
the shop shuts at six
the sale is over on Sunday
the sale runs from Friday to Sunday
the discount is for early birds who book the day before
a member who has not come for a year is struck off
a dormant account is closed
the offer has lapsed when it is a week old
the code has expired
a new code comes when the old one has run out
the price is frozen for now and rises later
the price rises later in the evening
the clock in the corner shows the time
the age of the member is right today
today's date is on the invoice
the invoice carries the date of the day it is made
the list shows the bookings of today
yesterday's orders are in the report
the report of last month is there
the daily report is made
the nightly job clears the table
the monthly fee is taken automatically
the subscription renews itself
the quarterly figures are sent
the timer counts down to zero
the countdown shows what is left
the page reloads on its own
the counter is set back at the turn of the year
the token lives 10 minutes
the seat is held for ten minutes
ten minutes without a click and the user is out
the user is logged out when idle
the reply is instant
the service does not keep the caller waiting
the export is ready before lunch
the day before the due date a reminder comes
the seat is unlocked the following day
the backup runs Sunday night
the voucher is good through Friday
the offer ends on 2027-01-31
the offer ends on 31 January 2027
the order is cancelled if it is not paid by then
the list is refreshed every now and then
""".strip().splitlines()
TIME_COUNTED = """
the price per hour is 2.00
the price is 2.00 per hour
each started hour costs 2.00
every further hour costs 1.50
the first 30 minutes are free
the price for 2 hours is 4.00
the price for 90 minutes is 4.00
a stay of 95 minutes costs 4.00
2 hours cost 4.00
90 minutes = 2 hours
60 seconds are 1 minute
95 minutes are rounded up to 2 hours
the fee per day is 18.00
18.00 EUR per day
the first hour is free
a booking of 3 days costs 54.00
the wage per hour is 12.50
minutes=1441 answers HTTP 400
120 minutes are 2 hours
the discount per month is 5.00
the booking is from 09:00 to 10:00 in room A
the slot 09:00 is free
the shift is on Monday
the week starts on Monday
the list shows the bookings of the day sorted by start time
the month view shows 31 days
February 2024 has 29 days
the report gives the total for each month
the total of each month is shown
the number of days between 2026-01-01 and 2026-01-10 is 9
the field days must be a whole number
minutes must be between 0 and 1440
the daily total is 18.00
the weekly report lists 7 rows
the age is given in years
GET /quote?minutes=95 answers 4.00
the start date is before the end date
a date in the past is refused with 400
the created date is stored
the price per night is 80.00
3 nights cost 240.00
the price for 3 nights is 240.00
the daily rate is 18.00
the maximum per day is 18.00
at most 18.00 is charged per day
the invoice date is 2026-01-01
the due date is 30 days after the invoice date
the opening hours are 09:00 to 17:00
the time is written as HH:MM
the timestamp is in ISO 8601
the duration is 90 minutes
the task has a due date
overdue tasks are listed first
the first day of the week is Monday
the month is a number from 1 to 12
the day is Monday
the entry of 2026-01-02 shows 8 hours
the sum of the hours of the week is 40
hours above 40 are paid at 1.5 times the rate
a month has 30 days in this calculation
interest is 1 percent per month on the balance
the interest for 12 months is 12.00
the rest period is shown in days
the tool prints the day of the week for a date
the price for a stay of 61 minutes is 4.00
61 minutes cost the same as 120 minutes
a stay of 0 minutes is refused with HTTP 400
a stay longer than 24 hours is refused with HTTP 400
the longest stay is 24 hours
the daily maximum is 18.00
the most that is charged for a day is 18.00
after the free 30 minutes each started hour costs 2.00
the 31st minute starts the first paid hour
1440 minutes cost 18.00
minutes must be a whole number from 0 to 1440
the field minutes is missing
the answer names the minutes and the price
the quote for minutes=31 is 2.00
the quote for 31 minutes is 2.00
the price of 25 hours is 20.00
the weekend rate is 1.50 per hour
the night rate is 1.00 per hour
the rate for Saturday is 3.00
the rental lasts from 2026-05-01 to 2026-05-04 and costs 54.00
the number of nights between 2026-05-01 and 2026-05-04 is 3
a year has 365 days
2024 is a leap year
the age on 2026-05-01 of somebody born on 2000-05-02 is 25
the sum of the hours of the week is 38.5
each day's hours are added up
the shift from 22:00 to 06:00 is 8 hours long
the shift from 09:00 to 17:00 counts 8 hours
the time 25:00 is refused
the duration 1:30 is read as 90 minutes
the meeting from 10:00 to 11:00 clashes with the one from 10:30 to 11:30
the late fee for 3 days is 0.60
the late fee is 0.20 for each day late
a loan of 21 days is 7 days late when 14 are allowed
the due date of a loan made on 2026-05-01 is 2026-05-15
the monthly payment for 12 months is 85.61
the interest for 30 days is 4.11
the yearly interest rate is 5 percent
the film is 120 minutes long
the calendar shows the month of May 2026
the lap time of 61 seconds is shown as 1:01
install.sh ARTIFACT TARGET installs server.py into the directory TARGET from ARTIFACT
Which server class of the Python standard library answers each request
POST /quote with minutes 61 answers 4.00
GET /quote?minutes=1441 answers HTTP 400
GET /quote?minutes=0 answers 200 and fee 0.00
the fee is 2.00 per started hour and at most 18.00 per day
the first 30 minutes are free, every started hour after that costs 2.00
minutes above 1440 are refused
a parking time of 1440 minutes costs 18.00
parking for 31 minutes costs 2.00
31 minutes cost 2.00
up to 30 minutes are free
for 90 minutes the fee is 4.00
the fee for 90 minutes is 4.00
each further started hour costs 1.50
the price of a day is at most 18.00
after the first hour each started hour costs 1.50
more than 24 hours are refused
a stay of 30 minutes or less is free
stays up to 30 minutes are free
the product answers in JSON with the key fee
started hours are rounded up
the time parked is given in minutes
the daily cap is 18.00
the hourly rate is 2.00
the rate per hour is 2.00
the rate is 2.00 per started hour
the maximum stay is one day
""".strip().splitlines()
OUTSIDE_SAID = """
the order is posted to SAP
the invoice is booked in our SAP system
stock levels come from SAP every night
the customer number is checked against Salesforce
a new lead is created in HubSpot
the login is done by Keycloak
only people known to Okta get in
the document is saved to SharePoint
the contract is filed in DocuSign and signed there
the exchange rate is taken from the ECB
today's rate is read from the ECB service
the rate of Bloomberg is used
the file is put in an S3 bucket
the picture is stored on Dropbox
the report is uploaded to Google Drive
a ticket is opened in JIRA
a ticket is opened in ServiceNow for each failure
the alert is posted to Slack
the team is told in Microsoft Teams
the sensor values arrive over MQTT
the message is put on RabbitMQ
the event goes out through NATS
the payment goes through PayPal
the card is charged by Adyen
the refund is made by the bank
the address is checked by Google Maps
the parcel label comes from DHL
the tracking number is given by UPS
the text is translated by DeepL
the answer is written by ChatGPT
a text message goes to the customer's phone
the customer gets an e-mail with the receipt
the company's directory says who is a manager
the tax number is verified with VIES
the tax office receives the yearly file
the weather comes from the national weather service
the calendar entry appears in Outlook
the search index in Elasticsearch has the new article
the page is found through Algolia
the log line arrives in Splunk
the metrics are seen in Grafana
the image is pulled from Docker Hub
the code is pushed to GitHub
the rows are written to Snowflake
the numbers are in the finance team's Excel sheet on the network drive
the secret is fetched from Vault
the time is taken from an NTP server
the price feed of the supplier is read
the other team's service answers with the stock
the old system gets a copy of each order
the order lands in Navision
the stock number is asked of Oracle
the postcode is looked up with PostNL
the seat map is obtained from Amadeus
the credit score is supplied by Experian
the identity is proven through BankID
the login goes over Auth0
the photo is scanned by Cloudinary
the file is checked for viruses by ClamAV
the map shows the tile of OpenStreetMap
the route is computed by OSRM
the video is hosted at Vimeo
the survey is taken over from Typeform
the numbers are synchronised with Zoho
the change is announced on Mattermost
the backup lands in Backblaze
the record is replicated to CouchDB
the cache lives in Memcached
the job is queued in Celery
the secret is unwrapped by CyberArk
the model answer is computed by Mistral
the rate is that of Reuters
the police are told of each theft
the landlord receives a letter
the supplier confirms the order
the warehouse is told to pack the order
the accountant gets the list by mail
the printer in the office prints the label
the customer's bank confirms the payment
the payment provider answers with a receipt
the currency rate of today is used
the browser of the user shows a push message
the phone of the driver rings
the neighbour system is asked for the stock
the same figure stands in the accounting program
the result is the same as on the company's website
the article is on the intranet
the customer is looked up in SALESFORCE
the job is started in Jenkins
the customer is read from hubspot
the constant KEYCLOAK is used for login
the setting KEYCLOAK_URL names the login server
the data is exported to DATA_LAKE
""".strip().splitlines()


def test_time_that_is_no_amount_by_its_own_form_has_no_route_and_what_is_counted_keeps_one():
    """BEFORE: 41 of the thread's 60 had a route; a longer list of patterns would have missed the next eight again."""
    assert [(s, str(w)) for s in TIME_LEFT for o, texts in _places(s) for r, w in [_why(o, texts)] if r is not None] == []
    assert [(s, str(w)) for s in TIME_COUNTED for o, texts in _places(s) for r, w in [_why(o, texts)] if r is None] == []


def test_a_length_of_days_that_something_follows_is_waited_for():
    """BEFORE: 48bfbd9f read "the loan ends 14 days later" as an amount in front of the sentence with what happens then."""
    for s in ("the pass ends 14 days later. Then the login is refused", "the loan ends 14 days later. The book is then marked overdue",
              "the lease ends 30 days later; the room is free again", "the due date is 14 days later. Once it has passed a fine is added",
              "the pass ends 14 days later and is refused", "the recording starts 3 days later", "unpaid bookings are removed 2 days later"):
        assert [str(w) for o, texts in _places(s) for r, w in [_why(o, texts)] if r is not None] == [], s


def test_somebody_elses_program_or_office_has_no_route_with_or_without_a_declaration():
    """BEFORE: 16 of 50 had a route with nothing declared ("the refund is made by the bank"), 25 more with their name declared."""
    for s in OUTSIDE_SAID:
        for o, texts in _places(s):
            for name in [None, *re.findall(r"(?<=[a-z] )[A-Z]\w+|[A-Z]{2,}\w*", s)]:
                route, why = _declared(o, texts, name, name and "a value of a signature")
                assert route is None, (s, name)
