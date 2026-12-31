"""E07 on 2dc6be74 (31 Dec 2026, USD 5.31) stopped for four reasons that no free run had shown: the reader of needs took ordinary names of the design
("read from PORT", "from OPEN to DONE") for outside services; the author of the design never heard of it; ten test jobs, three runs each, were ordered
for obligations whose tests are always refused; and the words of a requirement that no test can check came up only then."""
from __future__ import annotations

import pytest

from asmh.core.api import ReadView, ValidationError, thaw
from asmh.sched import design_stage as DS
from asmh.verify.capabilities import obligation_route, requirement_needs
from tests.dev.test_cp22_route_all_needs import AC, TEXTS, design, ob, text
from tests.dev.test_design_stage import _no_request_in_these_fixtures  # noqa: F401
from tests.dev.test_integration_flow import evidence, producer, signer, store, to_requirements, verifier  # noqa: F401
from tests.dev.test_proposals import errors, live_run, pipeline, proposal, wd  # noqa: F401
from tests.dev.test_req_proposals import p  # noqa: F401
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
Express delivery takes 2 days and standard delivery takes 5 days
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
Given principal 1200, rate 0 and 12 months, then the payment is 100.00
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
the kernel is chosen from HASWELL and FALLBACK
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
the course takes 6 weeks
the price of the first hour is 2.00 and of every further hour 1.50
minutes 30 is free and minutes 31 costs 2.00
a ticket for 2 hours costs 5.00
a rental of one week costs 70.00
the price per hour is 2.00
the quote is the price per started hour times the number of hours
each started hour is charged in full
the first half hour is free
a weekly rate applies from seven days
parking for two hours costs 4.00
the fee per day is 18.00
every further hour costs 1.50
the hourly price is 2.00
a loan of 12 months has a rate of 5 percent
hours are charged per started hour
the maximum stay is one day
""".strip().splitlines()
TIMES_TO_ASK_ABOUT = """
every started hour after the free 30 minutes costs 2.00
the response is HTTP 200 with the price for 120 minutes
a client asks for the price of 45 minutes
the daily maximum is 18.00 for 24 hours
a stay longer than 24 hours is refused with HTTP 400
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


def test_a_name_used_as_data_in_the_design_needs_no_question_but_a_store_does():
    moves = text(then="the ticket moves from OPEN to DONE")
    o = ob("TO-X", ["IF-API"], [AC[1]], trigger=("CALL", "POST /readings"))
    data = {**o, "contract": {**o["contract"], "inputs": {"status": "OPEN"}, "assertions": [{"subject": "status", "operator": "EQUALS", "expected": "DONE"}]}}
    assert _why(o, {**TEXTS, AC[1]: moves})[1].said == ("from OPEN", "to DONE")
    assert _why(data, {**TEXTS, AC[1]: moves})[0]
    stored = {**data, "contract": {**data["contract"], "inputs": {"target": "NAS"}}}                      # a value names it, but something is written there
    assert _why(stored, {**TEXTS, AC[1]: text(then="the file is written to the NAS")})[1].code == "NEED_NAME_SAID"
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
