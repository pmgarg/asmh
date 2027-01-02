"""SW1-12 (internal review, Dec 2026): coverage of an ordinary request by a faithful criterion has no finding; a criterion that
drops, changes or reverses what the request says still has one. Trusted: the accepted request text and the committed requirements."""
import pytest

from asmh.req.coverage import coverage_report, request_statements, statement_values

RID = "req_4F6QQEHYMH9W22JQ9XTRRVW030"
FAITHFUL = [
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
    ("The invite is valid for 2 weeks.", "an invite of 2026-03-01", "a client sends GET /invites/1", "HTTP 200 and valid_until is 2026-03-15"),
    ("A slot is 30 minutes long.", "a slot starts at 10:00", "a client sends GET /slots/1", "HTTP 200 and end is 10:30"),
    ("The contract runs for 12 months.", "a contract of 2026-01-15", "a client sends GET /contracts/1", "HTTP 200 and ends_on is 2027-01-15"),
    ("Names shorter than 3 characters are refused.", "the service runs", "a client sends POST /names with a name of 2 characters", "HTTP 400"),
    ("The start/stop button has a label.", "the page is open", "a client sends GET /", "HTTP 200 and the button has the label Start"),
    ("The import shows no warnings.", "a valid file exists", "a client sends POST /import", "HTTP 200 and warnings is an empty list"),
    ("The import runs without an error.", "a valid file exists", "a client sends POST /import", "HTTP 201"),
    ("An end date must not be before the start date.", "the service runs", "a client sends POST /trips with an end date before the start date", "HTTP 422"),
]


def _kinds(req, given, when, then, statement=None):
    r = {"id": RID, "version": 1, "statement": statement or req, "acceptance_criteria": [{"id": f"{RID}.AC1", "given": given, "when": when, "then": then}],
         "source_refs": [{"source_id": "request", "kind": "SECTION", "value": s["id"], "excerpt_digest": s["digest"]}
                         for s in request_statements(req)]}
    return [f["kind"] for f in coverage_report(req, [r])["findings"]]


@pytest.mark.parametrize("req, given, when, then", FAITHFUL)
def test_a_faithful_criterion_covers_the_request(req, given, when, then):
    assert _kinds(req, given, when, then) == []


@pytest.mark.parametrize("req, given, when, then", [
    ("The booking expires after 30 days.", "a booking of 2026-01-01 exists", "a client sends GET /bookings/1", "HTTP 200 and expires_on is 2026-01-30"),
    ("The booking expires after 30 days.", "a booking exists", "a client sends GET /bookings/1", "HTTP 200 and expires_on is 2026-01-31"),
    ("The invite is valid for 2 weeks.", "an invite of 2026-03-01", "a client sends GET /invites/1", "HTTP 200 and valid_until is 2026-03-03"),
    ("A longer title than 80 characters is refused with 400.", "the service runs", "a client sends POST /notes with a title of 90 characters", "HTTP 400"),
    ("A longer title than 80 characters is refused with 400.", "the service runs", "a client sends POST /notes with a title of 81 characters", "HTTP 201"),
    ("The title may have up to 80 characters.", "the service runs", "a client sends POST /notes with a title of 81 characters", "HTTP 400"),
    ("The health answer has no error.", "the service runs", "a client sends GET /health", "HTTP 200 and the field error is set"),
    ("The health answer has no error.", "the service runs", "a client sends GET /health", "HTTP 500"),
    ("The health answer has no error.", "the service runs", "a client sends GET /health", "HTTP 200"),
    ("The import shows no warnings.", "a valid file exists", "a client sends POST /import", "HTTP 200"),
    ("Bookings of the same room must not overlap.", "room 1 is booked", "a client sends POST /rooms/1/bookings", "HTTP 201 and both bookings overlap"),
    ("Passwords must not be stored in plain text.", "the service runs", "a client sends POST /passwords", "HTTP 400"),
    ("The service must not store passwords.", "the service runs", "a client sends POST /passwords", "HTTP 400"),
    ("The bundle is written to dist/product.", "the build ran", "a client opens the bundle", "it is there"),
    ("The bundle is in the folder red/blue.", "the build ran", "a client opens the bundle", "it is there"),
    ("The code is in server.js.", "the service runs", "a client sends GET /", "HTTP 200")])
def test_a_dropped_changed_or_reversed_rule_is_still_found(req, given, when, then):
    assert _kinds(req, given, when, then)


def test_a_technology_is_carried_by_the_requirements_statement_or_a_criterion():
    c = ("the service runs", "a client sends GET /", "HTTP 200")
    assert _kinds("The front end uses Node.js.", *c) == [] and _kinds("The front end uses Node.js.", *c, statement="The front end exists")
    assert _kinds("The front end uses Node.js.", *c, statement="The front end does not use Node.js")


def test_words_with_a_slash_are_no_value_and_paths_are():
    assert statement_values("Editors have read/write access and/or a yes/no flag, speed in km/h") == []
    assert statement_values("It writes dist/product and src/a.py in the folder red/blue") == ["dist/product", "src/a.py", "red/blue"]


# V-PB-03 (verifier, Dec 2026): the Given/When must state the condition, not its opposite
OPPOSITE = [
    ('The service returns 404 if the note is missing.', 'the note 9 is not missing', 'GET /notes/9', 'HTTP 404'),
    ('If the note does not exist, the service returns 404.', 'the note 9 does exist', 'GET /notes/9', 'HTTP 404'),
    ('If the note does not exist, the service returns 404.', 'note 9 exists', 'GET /notes/9', 'HTTP 404'),
    ('If the note does not exist, the service returns 404.', 'there is an existing note 9', 'GET /notes/9', 'HTTP 404'),
    ('Requests without a token get 401.', 'the service runs', 'GET /notes with a token', 'HTTP 401'),
    ('Requests without a token get 401.', 'the service runs', 'GET /notes with a valid token', 'HTTP 401'),
    ('When the cart is empty, POST /orders answers 409.', 'the cart is not empty', 'POST /orders', 'HTTP 409'),
    ('If the user is not an admin, DELETE /notes/<id> answers 403.', 'the user is an admin', 'DELETE /notes/<id>', 'HTTP 403'),
    ('If the user is not an admin, DELETE /notes/<id> answers 403.', 'the user is an admin and signed in', 'DELETE /notes/<id>', 'HTTP 403'),
    ('DELETE /users/<id> answers 403 unless the user is an admin.', 'the user is an admin', 'DELETE /users/<id>', 'HTTP 403'),
    ('If the stock is below 10 units, GET /stock shows "Low stock".', 'the stock is 11, above 10 units', 'GET /stock', '"Low stock" is shown'),
    ('The email is sent after 5 minutes.', 'the service runs', 'signup', 'the email is sent before 5 minutes'),
    ('Orders over 100 EUR ship for 0 EUR.', 'a cart under 100 EUR', 'GET /cart', 'shipping is 0 EUR'),
    ('The server listens on 8080 when $PORT is not set.', '$PORT is set', 'start', 'it listens on 8080'),
    ('When the user is signed in, the page shows the name.', 'ann is not signed in', 'GET /', 'HTTP 200 and the name is shown'),
    ('If no title is given, the service answers 422.', 'the service runs', 'POST /notes with a title', 'HTTP 422'),
    ('If no title is given, the service answers 422.', 'the service runs', 'POST /notes, the title is given', 'HTTP 422'),
    ('If the name is already taken, the service answers 409.', 'the name Ann is not taken', 'POST /users with Ann', 'HTTP 409'),
    ('If a payment fails, the order stays open.', 'the payment does not fail', 'GET /orders/1', 'HTTP 200 and the order is open'),
    ('If the file is larger than 5 MB, the service answers 413.', 'the service runs', 'POST /files with a file smaller than 5 MB', 'HTTP 413'),
    ('If a booking does not overlap another one, it is accepted.', 'room 1 is booked 10 to 11', 'a booking that overlaps it is sent', 'HTTP 201 and it is accepted'),
]
SAME_CONDITION = [
    ('The service returns 404 if the note is missing.', 'the note 9 is missing', 'GET /notes/9', 'HTTP 404'),
    ('If the note does not exist, the service returns 404.', 'the note 9 does not exist', 'GET /notes/9', 'HTTP 404'),
    ('If the note does not exist, the service returns 404.', 'no note 9 exists', 'GET /notes/9', 'HTTP 404'),
    ('Requests without a token get 401.', 'the service runs', 'GET /notes without a token', 'HTTP 401'),
    ('Requests without a token get 401.', 'the service runs', 'GET /notes with no token', 'HTTP 401'),
    ('When the cart is empty, POST /orders answers 409.', 'the cart is empty', 'POST /orders', 'HTTP 409'),
    ('If the user is not an admin, DELETE /notes/<id> answers 403.', 'the user is not an admin', 'DELETE /notes/<id>', 'HTTP 403'),
    ('If the user is not an admin, DELETE /notes/<id> answers 403.', 'ann is an admin and bob is not an admin', 'bob sends DELETE /notes/<id>', 'HTTP 403'),
    ('DELETE /users/<id> answers 403 unless the user is an admin.', 'the user is not an admin', 'DELETE /users/<id>', 'HTTP 403'),
    ('If the stock is below 10 units, GET /stock shows "Low stock".', 'the stock is 9, below 10 units', 'GET /stock', '"Low stock" is shown'),
    ('The email is sent after 5 minutes.', 'the service runs', 'signup', 'the email is sent after 5 minutes'),
    ('Orders over 100 EUR ship for 0 EUR.', 'a cart over 100 EUR', 'GET /cart', 'shipping is 0 EUR'),
    ('The server listens on 8080 when $PORT is not set.', '$PORT is not set', 'start', 'it listens on 8080'),
    ('When the user is signed in, the page shows the name.', 'ann is signed in', 'GET /', 'HTTP 200 and the name is shown'),
    ('If no title is given, the service answers 422.', 'the service runs', 'POST /notes with no title', 'HTTP 422'),
    ('If no title is given, the service answers 422.', 'the service runs', 'POST /notes without a title', 'HTTP 422'),
    ('If the name is already taken, the service answers 409.', 'the name Ann is already taken', 'POST /users with Ann', 'HTTP 409'),
    ('If a payment fails, the order stays open.', 'a payment fails', 'GET /orders/1', 'HTTP 200 and the order is open'),
    ('If the file is larger than 5 MB, the service answers 413.', 'the service runs', 'POST /files with a file larger than 5 MB', 'HTTP 413'),
    ('If a booking does not overlap another one, it is accepted.', 'room 1 is booked 10 to 11', 'a booking that does not overlap it is sent', 'HTTP 201 and it is accepted'),
    ('If the note does not exist, the service returns 404.', 'the store is empty and no note exists', 'GET /notes/9', 'HTTP 404'),
    ('If the note does not exist, the service returns 404.', 'note 1 exists and note 9 does not exist', 'GET /notes/9', 'HTTP 404'),
    ('Requests without a token get 401.', 'a user with a token exists', 'GET /notes without a token', 'HTTP 401'),
    ('Requests without a token get 401.', 'the service runs', 'GET /notes and no token is sent', 'HTTP 401'),
    ('When the cart is empty, POST /orders answers 409.', 'an empty cart', 'POST /orders', 'HTTP 409'),
    ('When the cart is empty, POST /orders answers 409.', 'the cart is empty and the user is not an admin', 'POST /orders', 'HTTP 409'),
    ('If the user is not an admin, DELETE /notes/<id> answers 403.', 'the user bob without admin rights', 'DELETE /notes/<id>', 'HTTP 403'),
    ('DELETE /users/<id> answers 403 unless the user is an admin.', 'ann, who is no admin', 'DELETE /users/<id>', 'HTTP 403'),
    ('If the stock is below 10 units, GET /stock shows "Low stock".', 'the stock is 9 units, less than 10 units', 'GET /stock', '"Low stock" is shown'),
    ('The server listens on 8080 when $PORT is not set.', '$PORT is unset', 'start', 'it listens on 8080'),
    ('The server listens on 8080 when $PORT is not set.', 'the environment has no $PORT', 'start', 'it listens on 8080'),
    ('When the user is signed in, the page shows the name.', 'the user ann is signed in and has no notes', 'GET /', 'HTTP 200 and the name is shown'),
    ('If no title is given, the service answers 422.', 'the service runs', 'POST /notes with an empty title', 'HTTP 422'),
    ('If no title is given, the service answers 422.', 'the service runs', 'POST /notes, the title is missing', 'HTTP 422'),
    ('If the title is missing, the service answers 422.', 'the service runs', 'POST /notes without a title', 'HTTP 422'),
    ('If the title is missing, the service answers 422.', 'the service runs', 'POST /notes with a body but no title', 'HTTP 422'),
    ('If the name is already taken, the service answers 409.', 'a user with the name Ann exists', 'POST /users with the name Ann again', 'HTTP 409'),
    ('If the file is larger than 5 MB, the service answers 413.', 'the service runs', 'POST /files with a file of 6 MB, larger than 5 MB', 'HTTP 413'),
    ('If the file is not a CSV file, the service answers 415.', 'the service runs', 'POST /files with a PDF file, not a CSV file', 'HTTP 415'),
    ('If the booking is cancelled, it is not listed.', 'booking 1 is cancelled', 'GET /bookings', 'HTTP 200 and booking 1 is not listed'),
    ('If the password is wrong, the login is refused with 401.', 'user ann exists', 'POST /login with a wrong password', 'HTTP 401'),
    ('If the note exists, GET /notes/<id> answers 200.', 'note 1 exists and note 2 does not exist', 'GET /notes/<id> for note 1', 'HTTP 200'),
    ('The invoice is sent after 3 days.', 'the service runs', 'an order is made', 'the invoice is sent after 3 days and not before'),
    ('Reminders are sent 2 days before the event.', 'the service runs', 'an event on 2026-05-03', 'the reminder is sent 2 days before the event'),
    ('If the email is not confirmed, login answers 403.', 'ann has not confirmed the email', 'POST /login', 'HTTP 403'),
    ('If the list has no items, the page shows "Nothing here".', 'no items exist', 'GET /', 'the text "Nothing here" is shown'),
]


@pytest.mark.parametrize("req, given, when, then", OPPOSITE)
def test_the_opposite_condition_does_not_cover_the_request(req, given, when, then):
    assert _kinds(req, given, when, then)


@pytest.mark.parametrize("req, given, when, then", SAME_CONDITION)
def test_the_condition_in_other_words_covers_it(req, given, when, then):
    assert _kinds(req, given, when, then) == []
