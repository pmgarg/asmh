"""SW1-02, SW1-06, SW1-11 (internal review, Dec 2026): a need is read where a text says what the candidate must do, not in a value,
a noun of the product's data or a file's name; the same need in other words is still seen.

Trusted: the approved criterion and requirement texts and the design's obligation (from the store, bound by version). An author
can hide a need only by a wording none of the classes knows: that limit is stated in asmh/verify/capabilities.py."""
from __future__ import annotations

import pytest

from asmh.verify import capabilities as C
from asmh.verify import disk

RID = "req_4F6QQEHYMH9W22JQ9XTRRVW030"

# (statement, given, when, then) of ordinary products: each is observed by one HTTP call or two
ORDINARY = [
    ('The service lists all events of a day.', 'two events exist on 2026-05-01', 'a client sends GET /events?day=2026-05-01', 'HTTP 200 and the list contains the two events'),
    ('A user can book an event and gets the booking number.', 'event 7 has free places', 'a client sends POST /events/7/bookings', 'HTTP 201 and the body contains the booking number'),
    ('The page shows the current state of the order.', 'order 3 is open', 'a client sends GET /orders/3', 'HTTP 200 and the field state is open'),
    ('The list shows at most 20 notes per page.', '25 notes exist', 'a client sends GET /notes?page=1', 'HTTP 200 and the list has at most 20 notes'),
    ('A search returns at least one result when the title matches.', 'a note titled Milk exists', 'a client sends GET /notes?q=Milk', 'HTTP 200 and the list has at least 1 note'),
    ('Deleted notes are not listed.', 'note 5 was deleted', 'a client sends GET /notes', 'HTTP 200 and the list does not contain note 5'),
    ('The health answer has no error.', 'the service runs', 'a client sends GET /health', 'HTTP 200 and the field error is null'),
    ('The report counts failed logins.', 'three failed logins were made for bob', 'a client sends GET /report', 'HTTP 200 and the field failed is 3'),
    ('The total of 450 EUR is shown.', 'a cart with one item of 450 EUR exists', 'a client sends GET /cart', 'HTTP 200 and the total is 450'),
    ('Files are stored under /data.', 'the service runs', 'a client sends POST /files with a.txt', 'HTTP 201 and the answer names the path /data/a.txt'),
    ('Products over 100 EUR ship free.', 'a cart of 120 EUR exists', 'a client sends GET /cart', 'HTTP 200 and the shipping cost is 0 for a total over 100 EUR'),
    ('Notes can be sorted by newest first.', 'notes A and B were added in this order', 'a client sends GET /notes?sort=newest', 'HTTP 200 and B is listed before A'),
    ('Show the last 5 orders.', '8 orders exist', 'a client sends GET /orders?last=5', 'HTTP 200 and the list has the newest 5 orders'),
    ('The booking expires after 30 days.', 'a booking of 2026-01-01 exists', 'a client sends GET /bookings/1', 'HTTP 200 and expires_on is 2026-01-31'),
    ('Every invoice shows the due date, 14 days after the invoice date.', 'an invoice dated 2026-03-01', 'a client sends GET /invoices/1', 'HTTP 200 and due_date is 2026-03-15'),
    ('A timer app adds two durations in minutes.', 'the service runs', 'a client sends POST /add with 90 minutes and 15 minutes', 'HTTP 200 and the sum is 105 minutes'),
    ('The converter turns hours into seconds.', 'the service runs', 'a client sends GET /convert?hours=2', 'HTTP 200 and the answer is 7200 seconds'),
    ('Users can register for the monthly newsletter.', 'no subscriber exists', 'a client sends POST /subscribers with ann@example.com', 'HTTP 201 and GET /subscribers lists ann@example.com'),
    ('Admins can add users to a team.', 'team red exists', 'an admin sends POST /teams/red/members with bob', 'HTTP 200 and the team has the members ann and bob'),
    ('Both users see the shared note.', 'ann shared note 1 with bob', 'bob sends GET /notes/1', 'HTTP 200 and the body is the note both users can see'),
    ('The library records which books are on loan.', 'book 1 is on loan', 'a client sends GET /books/1', 'HTTP 200 and the field status is on_loan'),
    ('The race results are sorted by finish time.', 'three runners finished', 'a client sends GET /races/1', 'HTTP 200 and the runners are sorted by their finish time'),
    ('The printer list shows each room.', 'printer P1 is in room 12', 'a client sends GET /printers', 'HTTP 200 and P1 is listed with room 12'),
    ('Each camera in the shop has a price.', 'camera X100 costs 900 EUR', 'a client sends GET /products/X100', 'HTTP 200 and the price is 900'),
    ('A todo can be marked as pending or done.', 'todo 1 is pending', 'a client sends PUT /todos/1 with done', 'HTTP 200 and GET /todos/1 shows done'),
    ('The recipe says how long to wait for the dough.', 'recipe 1 says wait for 40 minutes', 'a client sends GET /recipes/1', 'HTTP 200 and the step reads wait for 40 minutes'),
    ('Notifications the user has read are marked.', 'notification 1 exists', 'a client sends POST /notifications/1/read', 'HTTP 200 and read is true'),
    ('Each account has a balance.', 'account 1 has 50 EUR', 'a client sends GET /accounts/1', 'HTTP 200 and balance is 50'),
    ('The job board lists open jobs.', 'one job is open', 'a client sends GET /jobs', 'HTTP 200 and the list has 1 job'),
    ('The queue of the ticket desk shows the waiting number.', 'ticket 4 is next in the queue', 'a client sends GET /desk', 'HTTP 200 and the next number is 4'),
    ('A message can be posted to a board.', 'board 1 is empty', 'a client sends POST /boards/1/messages with Hi', 'HTTP 201 and GET /boards/1 shows Hi'),
    ('The service answers in JSON.', 'the service runs', 'a client sends GET /health', 'the answer is HTTP 200 with a JSON object'),
    ('The price is rounded to 2 decimals.', 'an item of 1.005 EUR', 'a client sends GET /items/1', 'HTTP 200 and the price has exactly 2 decimals'),
    ('The user can enter an optional comment, if any, with a rating.', 'film 1 exists', 'a client sends POST /films/1/ratings with 5 and no comment', 'HTTP 201 and comment is empty'),
    ('The user sees the delay of each train.', 'train 9 has a delay of 12', 'a client sends GET /trains/9', 'HTTP 200 and delay is 12'),
    ('Fresh bread is marked in the shop list.', 'product 3 is marked fresh', 'a client sends GET /products/3', 'HTTP 200 and the label is fresh'),
    ('The page keeps the search text until the user clears it.', 'the service runs', 'a client sends GET /search?q=milk', 'HTTP 200 and the search field still holds milk'),
    ('A user can sign in with a name and a password.', 'user ann with a password exists', 'ann sends POST /login with the correct password', 'HTTP 200 and the answer has a session'),
    ('An invalid password is refused.', 'user ann exists', 'a client sends POST /login with a wrong password', 'HTTP 401'),
    ('If a note does not exist, the service answers 404.', 'no note 9 exists', 'a client sends GET /notes/9', 'HTTP 404'),
    ('The title may have up to 80 characters.', 'the service runs', 'a client sends POST /notes with a title of 80 characters', 'HTTP 201 and the title is kept'),
    ('A longer title than 80 characters is refused with 400.', 'the service runs', 'a client sends POST /notes with a title of 81 characters', 'HTTP 400'),
    ('Prices are shown in EUR and/or USD.', 'the service runs', 'a client sends GET /prices', 'HTTP 200 and each price has the currency EUR or USD'),
    ('The API has read/write access for editors.', 'ann is an editor', 'ann sends PUT /pages/1', 'HTTP 200 and GET /pages/1 shows the new text'),
    ('The shop is open 24/7 so orders are always accepted.', 'the service runs', 'a client sends POST /orders', 'HTTP 201'),
    ('The front end uses Node.js style module names.', 'the service runs', 'a client sends GET /modules', 'HTTP 200 and the module names are listed'),
    ('The user can upload a CSV file and see its rows.', 'the service runs', 'a client sends POST /import with a CSV file of 3 rows', 'HTTP 200 and imported is 3'),
    ('The user can download the table as CSV.', 'three rows exist', 'a client sends GET /export.csv', 'HTTP 200 and the body has 3 rows and a header'),
    ('The game is for two players.', 'game 1 waits for a second player', 'bob sends POST /games/1/join', 'HTTP 200 and players is 2'),
    ('Bookings of the same room must not overlap.', 'room 1 is booked from 10:00 to 11:00', 'a client sends POST /rooms/1/bookings from 10:30 to 11:30', 'HTTP 409'),
    ('A small and a large size are offered.', 'pizza 1 exists', 'a client sends GET /pizzas/1', 'HTTP 200 and the sizes are small and large'),
    ('The language can be switched to German.', 'the service runs', 'a client sends GET /?lang=de', 'HTTP 200 and the heading is Willkommen'),
    ('The calendar shows the events of the next week.', 'an event on 2026-05-05 exists', 'a client sends GET /calendar?week=2026-W19', 'HTTP 200 and the event is shown'),
    ('Users can vote once per poll.', 'ann voted in poll 1', 'ann sends POST /polls/1/votes', 'HTTP 409'),
    ('A receipt can be printed.', 'order 1 is paid', 'a client sends GET /orders/1/receipt', 'HTTP 200 and the receipt shows the total'),
    ('The stock level is updated after a sale.', 'product 1 has a stock of 5', 'a client sends POST /sales with product 1', 'HTTP 201 and GET /products/1 shows a stock of 4'),
    ('The user can hide finished tasks.', 'task 1 is finished', 'a client sends GET /tasks?hide=finished', 'HTTP 200 and task 1 is absent'),
    ('The table of members has a row per member.', 'two members exist', 'a client sends GET /members', 'HTTP 200 and the table has 2 rows'),
    ('The page has a dark mode.', 'the service runs', 'a client sends GET /?theme=dark', 'HTTP 200 and the body has the class dark'),
    ('Weather data shows wind speed in km/h.', 'the wind in Bonn is 20 km/h', 'a client sends GET /weather/Bonn', 'HTTP 200 and wind is 20 km/h'),
    ("A guest sees how long a film runs.", "film 3 runs 95 minutes", "a client sends GET /films/3", "HTTP 200 and the length is 95 minutes"),
    ("The gym lists its courses.", "course 2 takes place every week", "a client sends GET /courses/2", "HTTP 200 and the name is Yoga"),
    ("Parcels in the queue at the counter are counted.", "parcel 1 is second in the queue", "a client sends GET /counter", "HTTP 200 and waiting is 2"),
    ("The team can reserve a camera.", "camera C4 is listed", "a client sends POST /loans with camera C4", "HTTP 201 and the camera is reserved"),
    ("The hourly rate of a worker is shown.", "worker 5 earns 20 EUR per hour", "a client sends GET /workers/5", "HTTP 200 and rate is 20"),
    ("Holidays of one person may not overlap.", "ann is away from 2026-07-01 to 2026-07-05", "a client sends POST /holidays from 2026-07-04 to 2026-07-08",
     "HTTP 409"),
    ("The race calendar can be read.", "the race in Bonn is on 2026-05-01", "a client sends GET /races", "HTTP 200 and the list has the race in Bonn"),
]


def _route(statement, given="the service runs", when="a client sends GET /x", then="HTTP 200"):
    cid = f"{RID}.AC1"
    texts = {cid: C.criterion_text_entry({"id": cid, "given": given, "when": when, "then": then}, RID, 1,
                                         {"kind": "FUNCTIONAL", "statement": statement})}
    ob = {"id": "to-1", "tier": 2, "level": "SYSTEM", "criteria": [cid], "interfaces": ["if-1"], "scenario_step": None, "contract": {
        "trigger": {"kind": "CALL", "ref": "if-1"}, "expected": {"outputs": ["x"]},
        "assertions": [{"subject": "status", "operator": "EQUALS", "expected": 200}]}}
    comp = {"interfaces": [{"id": "if-1", "kind": "API_OPERATION", "name": "GET /x", "binding": {"language": "python"},
                            "signature": {"method": "GET", "path": "/x"}}], "test_obligations": [ob],
            "requirement_versions": [{"id": RID, "version": 1}]}
    route, why = C.obligation_route(ob, comp, criteria_texts=texts)
    return None if route else why.code


@pytest.mark.parametrize("statement, given, when, then", ORDINARY)
def test_an_ordinary_criterion_is_routed(statement, given, when, then):
    assert _route(statement, given, when, then) is None


@pytest.mark.parametrize("then", ["the answer is HTTP 204", "HTTP 201", "the status is 200"])
@pytest.mark.parametrize("statement", ["The user can delete a note", "A user can upload a file", "Users can change their name"])
def test_the_end_of_one_text_and_the_start_of_the_next_are_no_phrase(then, statement):
    assert _route(statement, then=then) is None and _route("The answer is given", then="201 users book at once") == "NEED_CONCURRENCY"


@pytest.mark.parametrize("statement, need", [
    ("Notes are kept when the server is restarted", "NEED_RESTART"), ("Notes are kept when the server is stopped and started again", "NEED_RESTART"),
    ("Notes are not lost after a power failure", "NEED_RESTART"), ("Notes are kept when the program is closed and opened again", "NEED_RESTART"),
    ("Notes are not lost when the process is killed", "NEED_RESTART"), ("Notes survive a new deployment", "NEED_RESTART"),
    ("The list is still there if the application crashes and comes back", "NEED_RESTART"), ("Orders outlive a power cut", "NEED_RESTART"),
    ("Each sum is saved in Airtable", "NEED_DEPENDENCY"), ("The rate is taken from the European Central Bank site", "NEED_DEPENDENCY"),
    ("The service looks up the address at Nominatim", "NEED_DEPENDENCY"), ("The service opens a ticket in Jira", "NEED_DEPENDENCY"),
    ("Each order is handed to the warehouse program on port 9001", "NEED_DEPENDENCY"), ("The file is written to the NAS", "NEED_DEPENDENCY"),
    ("Bookings are copied to the calendar of the owner in Outlook", "NEED_DEPENDENCY"), ("The login uses the company directory", "NEED_DEPENDENCY"),
    ("The service tells the billing program about each sale", "NEED_DEPENDENCY"), ("Prices are read from the supplier's website", "NEED_DEPENDENCY"),
    ("The page opens in a blink", "NEED_TIMING"), ("The answer comes before a person notices", "NEED_TIMING"),
    ("The answer comes in 105 minutes", "NEED_TIMING"), ("The page is shown after 3 seconds", "NEED_TIMING"),
    ("The response time is 200 ms", "NEED_TIMING"), ("The report is sent within 5 minutes", "NEED_TIMING"),
    ("Ten people book the last seat in the same second", "NEED_CONCURRENCY"), ("Overlapping requests are answered in turn", "NEED_CONCURRENCY"),
    ("The service puts each order in a queue for the workers", "NEED_DEPENDENCY"), ("The service reads the camera attached to the machine", "NEED_HARDWARE"),
    ("The camera C4 takes a picture of the visitor", "NEED_HARDWARE"), ("The backup takes place every week", "NEED_TIMING"),
    ("The import lasts 95 minutes", "NEED_TIMING"),
    ("The receipt is printed on the connected printer", "NEED_HARDWARE")])
def test_a_need_of_the_action_is_seen_in_other_words(statement, need):
    code = _route(statement)
    assert code is not None and (code == need or code in ("NEED_CLARIFICATION", "NEED_EVENTS", "NEED_NAME_SAID")), code


@pytest.mark.parametrize("effect", [
    'creates notes.json in the working directory',
    'writes export.csv with one row per note in the working directory',
    'writes report.csv with a table of totals in the working directory',
    'appends the logs of each call to logs/app.log in the working directory',
    'writes uploads/a.txt in the working directory',
    'saves the socket list to out/list.txt',
    'writes notifications.json in the working directory',
    'writes template.html to out/ in the working directory',
    'writes email.txt in the working directory',
    'keeps scratchpad.txt in the working directory',
    'creates remote-list.txt in the working directory',
    'writes published.json in the working directory',
    'writes signals.csv in the working directory',
    "writes a list of the published signals to out/list.csv", "creates session.json holding the socket address in the working directory",
])
def test_a_named_file_is_a_file_effect_whatever_it_is_called_or_holds(effect):
    assert disk.side_effect_class(effect) == "WORKING_DIRECTORY"


@pytest.mark.parametrize("effect, cls", [
    ("writes data.db in the working directory", "DATABASE"), ("writes a row to the notes table", "DATABASE"),
    ("writes report.csv and sends an email to the owner", "NETWORK"), ("writes report.csv and uploads it to the server", "NETWORK"),
    ("writes report.csv, then publishes a message", "NETWORK"), ("creates run.tmp in the working directory", "TRANSIENT"),
    ("writes /etc/passwd.txt", "BROAD_PERSISTENCE"), ("writes ../notes.json", "BROAD_PERSISTENCE"),
    ("inserts a row in the database and writes export.csv", "DATABASE")])
def test_another_effect_beside_or_instead_of_the_file_keeps_its_class(effect, cls):
    assert disk.side_effect_class(effect) == cls


# a phrase of the product's data beside work that goes on, or a device that acts: the base's rules saw each of these, and the
# places SW1-06 sets aside must not hide them
@pytest.mark.parametrize("statement, need", [
    ('The microphone in the office records the meeting', 'NEED_HARDWARE'),
    ('A robot in the warehouse moves the box', 'NEED_HARDWARE'),
    ('The motor M3 is started by the service', 'NEED_HARDWARE'),
    ('The service starts motor M3', 'NEED_HARDWARE'),
    ('Motor M3 spins for 5 seconds', 'NEED_TIMING'),
    ('The thermostat in the office is set to 20 degrees', 'NEED_HARDWARE'),
    ('The user books a camera and the camera takes a photo', 'NEED_HARDWARE'),
    ('The printer in the office prints the order', 'NEED_HARDWARE'),
    ('The order goes to printer P1', 'NEED_HARDWARE'),
    ('The service switches on the drone', 'NEED_HARDWARE'),
    ('The label appears on printer P1', 'NEED_HARDWARE'),
    ('Bookings overlap when two clients send them together', 'NEED_CONCURRENCY'),
    ('Two overlapping bookings are sent in parallel', 'NEED_CONCURRENCY'),
    ('Reservations made in overlapping transactions are kept', 'NEED_CONCURRENCY'),
    ('A booking request overlapping another request is refused', 'NEED_CONCURRENCY'),
    ('The page shows "ready" within 2 seconds', 'NEED_TIMING'),
    ('The page says ready 3 seconds after the call', 'NEED_TIMING'),
    ('The text says done, then the job runs every hour', 'NEED_TIMING'),
    ('The message reads hello and is published to Kafka', 'NEED_DEPENDENCY'),
    ('The note says hi; it is sent by email', 'NEED_DEPENDENCY'),
    ('The label is "x" and an email is sent', 'NEED_DEPENDENCY'),
    ('The message "hello" is sent to Slack', 'NEED_DEPENDENCY'),
    ('The page shows "https://api.example.com/data" content', 'NEED_DEPENDENCY'),
    ('The race between two buyers is won by one', 'NEED_CONCURRENCY'),
    ('A race of two writers never loses a note', 'NEED_CONCURRENCY'),
    ('In the race two requests write the same note', 'NEED_CONCURRENCY'),
    ('The status is delayed until the job finishes', 'NEED_CLARIFICATION'),
    ('The label is fresh within 5 seconds', 'NEED_TIMING'),
    ('The list shows fresh prices from the supplier', 'NEED_CLARIFICATION'),
    ('A fresh price is fetched from the exchange', 'NEED_CLARIFICATION'),
    ('The service waits for a person to answer for 5 minutes', 'NEED_TIMING'),
    ('The service waits for payment from Stripe', 'NEED_DEPENDENCY'),
    ('The call waits for approval at most 10 seconds', 'NEED_TIMING'),
    ('The job sits in the waiting queue of RabbitMQ', 'NEED_DEPENDENCY'),
    ('Messages wait in the queue of the shop until a worker takes them', 'NEED_DEPENDENCY'),
    ('The print queue is processed by a worker', 'NEED_DEPENDENCY'),
    ('The support queue is a Redis list', 'NEED_DEPENDENCY'),
    ('The client polls the job', 'NEED_CLARIFICATION'),
    ('The service polls a server each minute', 'NEED_CLARIFICATION'),
    ('The poll of the server runs every minute', 'NEED_TIMING'),
    ('The poll repeats until done', 'NEED_CLARIFICATION'),
    ('The value has 5 seconds to arrive', 'NEED_TIMING'),
    ('The answer has 3 seconds', 'NEED_TIMING'),
    ('Each call has 2 seconds', 'NEED_TIMING'),
    ('The page is 3 seconds late', 'NEED_TIMING'),
    ('The timer is 5 minutes', 'NEED_TIMING'),
    ('The lock lasts 30 seconds', 'NEED_TIMING'),
    ('The booking lasts 5 minutes and is then released', 'NEED_TIMING'),
    ('A meeting runs 5 minutes and then a reminder is sent', 'NEED_TIMING'),
    ('The class is held every week and a reminder goes out', 'NEED_TIMING'),
    ('Each event takes place every day at 8 and mails the owner', 'NEED_TIMING'),
    ('The page keeps polling until the user stops it', 'NEED_CLARIFICATION'),
    ('The connection is open until the user leaves', 'NEED_CLARIFICATION'),
    ('The session stays open until the user is idle for 5 minutes', 'NEED_TIMING'),
    ('The price per minute is updated every minute', 'NEED_TIMING'),
    ('The hourly price is fetched each hour', 'NEED_TIMING'),
    ('The import runs nightly', 'NEED_TIMING'),
    ("The delay is each request's waiting time", 'NEED_CLARIFICATION'),
    ('The delay of the answer is measured', 'NEED_CLARIFICATION'),
    ('The fastest route is found within 1 second', 'NEED_TIMING'),
    ('The slow team page loads fast', 'NEED_TIMING'),
    ('The answer returns 5 seconds later', 'NEED_TIMING'),
    ('The total is shown in 200 ms', 'NEED_TIMING'),
    ('The result is back in 5 seconds', 'NEED_TIMING'),
    ('The duration of the call is 5 seconds', 'NEED_TIMING'),
    ('The length of the wait is 5 minutes', 'NEED_TIMING'),
    ('The user sees the result with 5 seconds of lag', 'NEED_TIMING'),
    ('The upload of 5 minutes of video is done in 1 minute', 'NEED_TIMING'),
    ('The cache returns 5 minutes old data', 'NEED_DEPENDENCY'),
    ('The lock is released when the user confirms or 5 minutes pass', 'NEED_TIMING'),
    ('The answer arrives with a delay of 3 seconds', 'NEED_TIMING'),
    ('The total response is 200 ms', 'NEED_TIMING'),
    ('The service shows the result in 5 seconds', 'NEED_TIMING'),
    ('A booking is deleted and lasts 5 minutes in the trash', 'NEED_TIMING'),
    ('The queue of customers is stored in RabbitMQ', 'NEED_DEPENDENCY'),
    ('Each poll of the sensor is logged', 'NEED_HARDWARE'),
    ('The page polls every 5 seconds', 'NEED_TIMING'),
    ('The user waits for the approval for 10 minutes', 'NEED_TIMING'),
    ('Two bookings of the same seat at the same time: one wins', 'NEED_CONCURRENCY'),
    ('Bookings sent by overlapping requests are answered', 'NEED_CONCURRENCY'),
    ('The step says wait for 40 minutes and the timer rings after 40 minutes', 'NEED_TIMING'),
    ('The cached list expires after 60 seconds', 'NEED_TIMING'),
    ('The export runs 5 minutes after midnight', 'NEED_TIMING'),
    ('The camera records a video', 'NEED_HARDWARE'),
    ('The printer prints the receipt', 'NEED_HARDWARE'),
    ('The label is printed by printer P1', 'NEED_HARDWARE'),
    ('A camera in the shop takes a picture of each customer', 'NEED_HARDWARE'),
    ('The page reads "Done" after the email is sent', 'NEED_DEPENDENCY'),
    ('The session is valid for 30 minutes', 'NEED_TIMING'),
    ('The token expires after 30 minutes', 'NEED_TIMING'),
    ('The video lasts 5 minutes to convert', 'NEED_TIMING'),
    ('The import takes 105 minutes', 'NEED_TIMING'),
    ('The job is delayed by 10 minutes', 'NEED_TIMING'),
    ('The list is refreshed every 10 minutes', 'NEED_TIMING'),
    ('The result equals 5 seconds of waiting', 'NEED_TIMING'),
    ('Until the user confirms, a reminder is sent each hour', 'NEED_CLARIFICATION'),
    ('The server is updated without losing notes', 'NEED_RESTART'),
    ('Data is there after the machine is switched off and on', 'NEED_RESTART'),
    ('If the process dies, no note is lost', 'NEED_RESTART'),
    ('Notes are read again from disk at start up', 'NEED_RESTART'),
])
def test_a_phrase_of_the_data_hides_no_need_beside_it(statement, need):
    assert _route(statement) == need
