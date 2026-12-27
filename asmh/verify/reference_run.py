"""CR-0024 amendment 1, clause 2: whether a protected test sees the bound that its criterion puts on an output ("the list has at most
20 notes"). Nobody reads that from the words of the test (V-XAA-01: after several rules for reading, most wrong tests still passed).
The controller runs the test against small servers of its own, REFERENCES, in the same step and sandboxes as its null candidates:

* one that keeps the bound in the ways a product usually does (the first, the last or the newest N things; a text cut to N; ...),
* and the same without the bound: PLAIN as it is; SPARING, which shows as little as an ordinary product may because of the request (it honours
  a limit, a page, an offset, keeps equal entries once, trims texts, obeys a reset); REFUSING, which refuses what goes beyond the bound; WIDE,
  which keeps the bound N + 1 instead and honours a page; and HIDDEN, which shows none of the entries that are alike.

A product may show fewer entries for another reason than the bound: drafts, other people's, archived ones, those of another day. Nobody can list
these reasons (V-SAA-06, V-QAA-01), so PLAIN says the opposite, when it is CERTAIN that there is none: more than N of the entries are ALIKE.
The comparison has NO EXCEPTIONS (V-QBA-02: every hole was one), it is of everything the product received:

* the fields, the headers and the id that the test chose have one value in all of them, or are a text of its own in each. A text is free only
  when a word that is no unit stands before its number ("note 1"); "0 pcs", "3d", "$5", "v2" and "2030-05-01" are values;
* they were sent with the same query, without a wait between them;
* every later request addressed all of them in the same way or none (reading the list addresses each entry that exists by then); one that
  could mean some of them, also one that adds an entry of another form to the same list, leaves them uncertain;
* what the request for the list names is in the same fields of each. Only a number for the size or the page, and the order, are left out.

A product then shows all of these or none, whatever its reasons are. Up to N other entries beside them may be as they like, and further such
groups. The parts of one entry (the items of an order) are compared the same way (V-QBA-01). Everything else is a question that names the first
thing to make equal; a test that cannot be made so needs a person's yes (asmh.verify.test_jobs: accepted_test).

What follows for each bound:

* SEES: the test passes with the bound, fails on every server without it, and its entries are alike. No question is left.
* BLIND: the test passes on the server without the bound although that server showed it more than the bound, or although the test never
  made more than the bound and nothing it sent could be several things. It is sent back.
* OPEN: everything else, above all a test that fails on every reference because they do not speak the product's interface (a web page, a
  command, an import, results or data that the product makes itself). That is a question for the person who reviews the test, never a pass
  and never a refusal.

What a reference speaks: every path is a collection. POST adds an entry, or each of a list of entries, and answers with it (its fields and
an ``id``), GET with the list as JSON, bare or under the name the test reads, GET/PUT/PATCH/DELETE of ``<path>/<id>`` with that entry. An
entry with a password is answered with a token, an empty entry is refused if the test speaks of a 400 or 422. A test that does not pass there
is run on the RICH reference (V-SAA-08), which also shows a list at another address, inside its parent or two levels deep, a second page, a
total (also inside "pagination"), ids that are texts, the fields the test reads and never sent, each sender its own entries, and answers a sign-in with 200. Which shape is taken cannot
make a blind test pass: with and without the bound it is the same one.

Trust: the servers and the runs are the controller's. The bound is read from the approved criterion. The test's author writes the test
only; its text chooses among the shapes above (the statuses, the name of the list), which can make a run fail and so
leave a question, and cannot make a test that is blind to the bound fail without it. A test written to tell the references from a
product (by their ids, say) is not found out here: the null candidates and the review of the test look at that. Nor is a reason that nothing
in the test shows (an entry that nobody read for a year)."""
from __future__ import annotations

import ast
import json
import re
from typing import Any, Callable, Iterable, Mapping, Sequence

__all__ = ["REFERENCE_SERVER", "SEES", "BLIND", "OPEN", "reference_runs", "server_source"]

SEES, BLIND, OPEN = "SEES", "BLIND", "OPEN"
MAX_NAMES = 200                                               # names of the test that the list may stand under

REFERENCE_SERVER = '''"""ASMH controller reference server (CR-0024 amendment 1): stores what it gets; C["caps"] says what it bounds."""
import http.server, json, re, sys, threading, time, urllib.parse
C = json.loads(%(config)r)
CAPS, OPEN_CAP = C["caps"], C["without"]
STORE, SEEN, LOCK, NEXT = {}, set(), threading.Lock(), [0]
TOKENS, LAST, GONE = {}, [""], []
TIMES, PAUSES, CHANGED = [], [], {}
SENDER, MADE, SINCE, UNSURE, FORMS, NOW = {}, {}, {}, {}, {}, {"pairs": (), "words": (), "heads": {}}   # by id(entry): how and when it was made, what addressed it since, what else may have changed it
PAGING = re.compile(r"page|offset|skip")
SIZE = re.compile(r"limit|(?:page_?)?size|per_?page")
ORDERING = re.compile(r"(?:sort|order)(?:_?(?:by|dir|direction|order))?|dir|direction")
UUID = re.compile(r"[0-9a-f]{8}-?[0-9a-f]{4}-?4[0-9a-f]{3}-?[89ab][0-9a-f]{3}-?[0-9a-f]{12}")
TIMES_OF = set(("jan feb mar apr may jun jul aug sep sept oct nov dec january february march april june july august september october november december mon "
                "tue wed thu fri sat sun monday tuesday wednesday thursday friday saturday sunday today tomorrow yesterday day days week weeks month months "
                "year years hour hours minute minutes second seconds zero one two three four five six seven eight nine ten eleven twelve").split())
# a number after one of these words, or before one of those units, is an amount, a place in an order or a version
BEFORE = TIMES_OF | set(("v ver version rev release q quarter w d h m s y usd eur gbp chf jpy inr aed rs level lvl grade prio priority stage size age rank score "
                         "price cost amount qty quantity count total sum stock weight rating stars in at on by from to since until before after "
                         "of over under left").split())
AFTER = TIMES_OF | set(("s sec secs m min mins h hr hrs d w wk mo y yr ms mm cm km mi ft inch g kg mg lb lbs oz l ml t kb mb gb tb b k x byte bytes pt pts point "
                        "points pc pcs piece pieces usd eur gbp chf jpy inr aed cent cents percent pct c f am pm star stars times items left th st nd rd").split())
NO_SENDER = re.compile(r"host|content-.*|accept.*|connection|user-agent|date|cache-control|pragma|te|expect|if-.*|range|origin|referer|idempotency.*|"
                       r"traceparent|tracestate|transfer-encoding|.*(?:request|correlation)-id|x-(?:limit|page|per-page|offset).*")
PARTS = (re.compile(r"\\s+"), re.compile(r"\\n"), re.compile(r"[,;|]"))


def say(word):
    if word not in SEEN:
        SEEN.add(word)
        print(C["nonce"], word, flush=True)


def parts(text):
    return max(len([p for p in rx.split(text) if p.strip()]) for rx in PARTS)


def inner(v, n):
    """No more than n words, lines or listed things inside one entry."""
    if isinstance(v, dict):
        return {k: x if k == "id" else inner(x, n) for k, x in v.items()}
    if isinstance(v, list):
        return v[:n]
    if isinstance(v, str):
        for rx, glue in ((PARTS[1], "\\n"), (PARTS[2], ","), (PARTS[0], " ")):
            got = [p for p in rx.split(v) if p.strip()]
            if len(got) > n:
                v = glue.join(got[:n])
    return v


def leaves(v, change):
    if isinstance(v, dict):
        return {k: x if k == "id" else leaves(x, change) for k, x in v.items()}
    if isinstance(v, list):
        return [leaves(x, change) for x in v]
    return change(v)


def number(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def bounded(v, top, without=OPEN_CAP):
    """The answer with every bound that this server keeps. A bound it does not keep and shows an excess of is told to the controller."""
    if without is not None and CAPS[without]["how"] == "inner":
        v = [other_parts(x, CAPS[without]["n"]) for x in v] if isinstance(v, list) and top else other_parts(v, CAPS[without]["n"])
    for i, c in enumerate(CAPS):
        n, how = c["n"], c["how"]
        if how in ("first", "last", "newest"):
            new = v
            if top and isinstance(v, list) and len(v) > n:
                new = v[:n] if how == "first" else v[len(v) - n:] if how == "last" else v[::-1][:n]
            elif how == "newest" and top and isinstance(v, list):
                v = new = v[::-1]
        elif how == "inner":
            new = [inner(x, n) for x in v] if isinstance(v, list) and top else inner(v, n)
        elif how in ("cut", "dots", "ellipsis"):
            tail = {"cut": "", "dots": "...", "ellipsis": "\\u2026"}[how]
            new = leaves(v, lambda x: x[:max(n - len(tail), 0)] + tail if isinstance(x, str) and len(x) > n else x)
        else:
            new = leaves(v, lambda x: n if number(x) and x > n else x)
        if i != without:
            v = new
        else:
            if new != v:
                say("EXCESS")
            if how == "newest" and top and isinstance(v, list) and len(v) > n:
                v = v[::-1]
    return v


def flat(x, under=""):
    """{path: value} of an entry; a list is one value."""
    out = {}
    for k, v in x.items():
        if under or k != "id":
            out.update(flat(v, under + str(k) + ".") if isinstance(v, dict) and v else {under + str(k): v})
    return out


def free_text(v):
    """A text of which a product can only say whether it has a word: before each number in it stands a word that is no unit ("note 1", n1,
    p1@example.com). Everything else (a date, a time, a sum, a version, a bare number) could be compared with a bound."""
    if not isinstance(v, str):
        return False
    v = UUID.sub("id", v.lower())
    for m in re.finditer(r"\\d+", v):
        before = re.search(r"([^\\W\\d_]+)(?:[ #/_.:=@]*|-)$", v[:m.start()])
        after = re.match(r"\\s*([^\\W\\d_]+)|\\s*[%%\\u20ac$\\u00a3]|[-./:,]\\d", v[m.end():])
        if not before or before[1] in BEFORE or after and (after[1] is None or after[1] in AFTER):
            return False
    return any(w not in TIMES_OF for w in re.findall(r"[^\\W\\d_]+", v))


def form(v):
    """What is left of a free text without its numbers."""
    v = UUID.sub("0", v.lower())
    return re.sub(r"\\d+", "0", v) if re.search(r"\\d", v) else "words"


def plain_text(v):
    return re.sub(r"[\\W_]+", " ", v.lower()).strip() or v


def level(word, v):
    """How a value has a word of the request: a product may look for a part of it, a whole word, or the same letters."""
    v = v if isinstance(v, str) else json.dumps(v)
    if not free_text(word):
        return [word.lower() == v.lower()]                           # a number or a date is a value, never a part of a text
    return [word.lower() in v.lower(), word.lower() in re.findall(r"\\w+", v.lower()), word in v]


def names_some(v, entries):
    """Whether a value that was sent can mean some of the entries and not others: a number, or what one of them has and another has not."""
    if v is None or isinstance(v, bool) or v == "":
        return False
    if not free_text(v):
        return True
    have = [any(v == y for y in flat(x).values()) or v == str(x["id"]) for x in entries]
    return any(have) and not all(have)


def alike(entries, n):
    """(the entries that are in groups of more than n which no product can tell apart, why that is not certain or None). Everything that the
    product received is compared, without an exception: how each was sent, every field and an id that the test chose, every request since, and
    what the request for the list says. A field has one value in all of a group, or is a free text of its own in each.
    No more than n may be left outside such groups (21 drafts beside 25 notes of which 5 are archived prove nothing)."""
    return compare([(x, {**flat(x), **MADE[id(x)]["marks"]}) for x in entries], n)


def alike_parts(parts, n, whole):
    """The same for the parts of one entry (the items of an order): they were sent together, so only their fields differ."""
    boxes = [[v] for v in parts]                                     # a box of its own, for equal texts are one object
    got, why = compare([(b, flat(b[0]) | ({"id": b[0]["id"]} if "id" in b[0] else {}) if isinstance(b[0], dict) else {"value": b[0]}) for b in boxes], n, whole)
    return {i for i, b in enumerate(boxes) if any(b is g for g in got)}, why


def compare(parts, n, whole=None):
    free = {}
    every = list(dict.fromkeys(k for _, p in parts for k in p))
    for f in every:
        texts = {plain_text(p[f]) for _, p in parts if free_text(p.get(f))}
        # a few different texts may be states; not when only a number in them differs
        if len(texts) > n and (n >= 10 or len({form(t) for t in texts} - {"words"}) == 1 and all(re.search(r"\\d", t) for t in texts)):
            free[f] = texts
    known = lambda x: MADE[id(x if whole is None else whole)]
    unsure = lambda x: UNSURE.get(id(x)) if whole is None else UNSURE.get(id(whole)) or (("LATER", whole_path(whole)) if id(whole) in CHANGED else None)
    pairs = [(k, v) for k, v in NOW["pairs"] if not (v.isdigit() and (PAGING.fullmatch(k.lower()) or SIZE.fullmatch(k.lower()))) and not (
        ORDERING.fullmatch(k.lower()) and all(w.lower() in {"asc", "desc", "ascending", "descending", *(f.lower() for f in every)} or
                                              k.lower().startswith("sort") and re.fullmatch(r"[a-z_]*", w.lower()) for w in re.split(r"[,: +-]+", v)))]
    fixed = {k: f for k, _ in pairs for f in every if f not in free and k.lower() in (f.lower(), f.rpartition(".")[2].lower())}
    wanted = [v for k, v in pairs if k not in fixed and v] + [k for k, v in pairs if k not in fixed and not v]
    # a word of the query is in all of them; a part of the path is in all or in none, for it may be the name of a route
    must = [v for k, v in pairs if k in fixed] + [w for v in wanted for w in (re.findall(r"\\w+", v) if free_text(v) else [v])]
    asked = [w for w in dict.fromkeys([*must, *wanted, *NOW["words"]]) if w not in {v for k, v in pairs if k in fixed}]

    def features(x, p):
        made, places = known(x), {**{f: v for f, v in p.items() if not f.startswith("header ")}, "query": " ".join(v for _, v in urllib.parse.parse_qsl(known(x)["query"]))}
        out = {("FIELD", f): form(p[f]) if f in free and free_text(p.get(f)) else json.dumps([p[f]], sort_keys=True) if f in p else None for f in every}
        out.update({("REQUEST", v): str(p.get(fixed[k])).lower() == v.lower() for k, v in pairs if k in fixed})
        out.update({("REQUEST", w): {f: got for f, v in places.items() if any(got := level(w, v))} for w in asked})
        out.update({("HEADER", k): made["heads"].get(k) == v for k, v in NOW["heads"].items()})
        return {**out, ("SENDER", ""): made["query"], ("WAITED", ""): made["pause"], ("SINCE", ""): SINCE.get(id(x), [])}

    seen, classes = [(x, p, features(x, p)) for x, p in parts], {}
    for one in seen:
        classes.setdefault("unsure" if unsure(one[0]) else json.dumps(list(one[2].values()), sort_keys=True), []).append(one)

    def same(c):
        """A field of a text of its own that has too few different texts in this class."""
        return next((f for f in free if free_text(c[0][1].get(f)) and len({plain_text(p[f]) for _, p, _ in c}) <= n), None)

    def asks_all(c):
        return all(c[0][2][("REQUEST", w)] for w in must) and all(c[0][2][("HEADER", k)] for k in NOW["heads"])

    def differs(some):
        split = [(-1, ("UNSURE", unsure(x)[1])) for x, _, _ in some if unsure(x) and unsure(x)[0] == "LATER"][:1]
        split += [(0, ("REQUEST", w)) for w in must if not any(b[2][("REQUEST", w)] for b in some)]
        split += [(0, ("HEADER", k)) for k in NOW["heads"] if not any(b[2][("HEADER", k)] for b in some)]
        split += [(max(sum(b[2][k] == a[2][k] for b in some) for a in some), k) for k in some[0][2] if any(b[2][k] != some[0][2][k] for b in some)]
        kinds = [json.dumps(list(b[2].values()), sort_keys=True) for b in some]
        if any(kinds.count(k) > n for k in set(kinds)):                   # enough are alike, but others came after them
            split += [(0, ("FORM", unsure(x)[1])) for x, _, _ in some if unsure(x)][:1]
        return min(split, default=(0, ("FIELD", "")), key=lambda x: x[0])[1]

    # every group that is large enough counts, for a product may hide one of them; what is left has to be too few to look like the bound
    large = [c for k, c in classes.items() if k != "unsure" and len(c) > n]
    most = [c for c in large if same(c) is None]
    left = [b for c in classes.values() if not any(c is m for m in most) for b in c]
    if not any(asks_all(c) for c in most):
        why = ("FIELD", same(large[0])) if large and not most else differs(seen) if seen else ("FIELD", "")
    else:
        why = differs(left) if len(left) > n else None
    return [x for c in most for x, _, _ in c], why


def whole_path(whole):
    return CHANGED[id(whole)]


def tell_alike(why):
    """Tells the controller whether the entries of a list longer than the bound are certain to be shown together."""
    say("ALIKE" if why is None else "UNLIKE" + why[0] + "X" + str(why[1])[:60].encode().hex().upper())


def in_parts(v, n, change):
    """The entry with ``change(list or pieces, n)`` for what is more than n inside it (as inner() finds it)."""
    if isinstance(v, dict):
        return {k: x if k == "id" else in_parts(x, n, change) for k, x in v.items()}
    if isinstance(v, list) and len(v) > n:
        return change(v)
    if isinstance(v, str):
        for rx, glue in ((PARTS[1], "\\n"), (PARTS[2], ","), (PARTS[0], " ")):
            got = [p for p in rx.split(v) if p.strip()]
            if len(got) > n:
                v = glue.join(change(got))
    return v


def other_parts(x, n):
    """An entry on the servers without a bound on its parts: PLAIN says whether they are alike, SPARING keeps equal ones once, HIDDEN shows
    none of those that are alike."""
    whole = x if id(x) in MADE else None

    def change(got):
        if C["mode"] == "sparing":
            return [p for i, p in enumerate(got) if p not in got[:i]]
        most, why = alike_parts(got, n, whole) if whole is not None else (set(), ("FIELD", ""))
        if C["mode"] == "plain":
            tell_alike(why)
        return [p for i, p in enumerate(got) if i not in most] if C["mode"] == "hidden" else got
    return in_parts(x, n, change) if isinstance(x, dict) else x


def note_sent(path, obj):
    """What the test sent, for the bound that is not kept: whether anything in it could be more things than the bound."""
    say("SENT")
    n = CAPS[OPEN_CAP]["n"] if OPEN_CAP is not None else 0
    values = list(obj.values()) if isinstance(obj, dict) else [obj, "a\\n" * (int(n) + 2)]
    if any(isinstance(x, (list, dict)) and len(x) > 0 or isinstance(x, str) and parts(x) > n for x in values):
        say("SEVERAL")


def served(v):
    """What the test reads of an entry and never sent: the rich server adds it, as a product adds the time or a state."""
    if not C["rich"] or not isinstance(v, (dict, list)):
        return v
    if isinstance(v, list):
        return [served(x) for x in v]
    if not v.keys() >= set(C["reads"]):
        say("SERVED")
    return {**{k: "2026-01-01T00:00:00Z" if re.search(r"_at$|At$|date|time", k) else False for k in C["reads"]}, **v}


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self, code, value=None):
        data = b"" if value is None else json.dumps(value).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def read(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if "urlencoded" in str(self.headers.get("Content-Type")) and "=" in raw and not raw.lstrip().startswith(("{", "[")):
            return dict(urllib.parse.parse_qsl(raw))
        try:
            return json.loads(raw)
        except ValueError:
            return raw

    def limit(self, query):
        """The smallest page size the request asks for: a product may honour one that the criterion does not speak of."""
        asked = [v for k, v in urllib.parse.parse_qsl(query) if not re.search(r"(?<!per)(?<!per_)page$|offset|skip|start|from|after|since", k.lower())]
        asked += [v for k, v in self.headers.items() if k.lower().startswith("x-")]
        got = [int(v) for v in asked if v.isdigit()]
        got += [int(v) + 1 for v in re.findall(r"\\d+-(\\d+)", str(self.headers.get("Range") or ""))]
        return min(got, default=None)

    def refused(self, here, entry):
        """An empty entry where the test speaks of its refusal; in the refusing server also what goes beyond the bound."""
        if C["blank"] and (entry in ({}, [], "") or isinstance(entry, str) or
                           isinstance(entry, dict) and any(isinstance(x, str) and not x.strip() for x in entry.values())):
            return C["blank"]
        if C["mode"] == "refusing":
            n, how = CAPS[OPEN_CAP]["n"], CAPS[OPEN_CAP]["how"]
            if how in ("first", "last", "newest") and len(here) >= n or how not in ("first", "last", "newest") and bounded(entry, False, None) != entry:
                return C["refusal"]
        return None

    def add(self, here, entry):
        fields = entry if isinstance(entry, dict) else {"text": entry}
        if C["mode"] == "sparing":
            fields = {k: v.strip() if isinstance(v, str) else v for k, v in fields.items()}
            for x in here:
                if "id" in fields and str(x["id"]) == str(fields["id"]) or {k: v for k, v in x.items() if k != "id"} == fields:
                    x.update(fields)
                    return x
        NEXT[0] += 1
        key = "00000000-0000-4000-8000-" + str(NEXT[0]).zfill(12) if C["text_ids"] else NEXT[0]
        here.append({"id": key, **(fields if C["mode"] == "sparing" else {k: v for k, v in fields.items() if k != "id"})})
        return here[-1]

    def spare(self, shown, query):
        """As little as a product may show because the request asks for less."""
        shown = self.skip(shown, query, len(shown))
        asked = self.limit(query)
        return shown if asked is None else shown[:asked]

    def skip(self, shown, query, size):
        """Without the entries before the page or the offset the request asks for; ``size``: of a page whose size it does not say."""
        asked = self.limit(query)
        for k, v in urllib.parse.parse_qsl(query):
            if v.isdigit() and re.search(r"(?<!per)(?<!per_)page$|offset|skip|start|from|after|since", k.lower()):
                n = int(v)
                shown = shown[(n - 1) * (size if asked is None else asked) if k.lower().endswith("page") and n else n:]
        return shown

    def sender(self):
        return sorted((k.lower(), v) for k, v in self.headers.items() if not NO_SENDER.fullmatch(k.lower()))

    def heads(self):
        return {k.lower(): v for k, v in self.headers.items() if k.lower() != "content-length"}

    def made(self, coll, entry, query, key=None):
        """How and when an entry was made, for alike(). One of another form than those before it may mean one of them ({"cancels": 3})."""
        now, last = time.monotonic(), TIMES[-1:]
        SENDER[id(entry)] = self.sender()
        TIMES.append(now)
        if last and C["waits"] and now - last[0] > 0.9:
            PAUSES.append(now)
        MADE[id(entry)] = {"heads": self.heads(), "query": query, "marks": {**{"header " + k: v for k, v in self.heads().items()}, **({} if key is None else {"id": key})}, "pause": len(PAUSES)}
        FORMS.setdefault(coll, {})
        mine = json.dumps({k: "text" if free_text(v) else [v] for k, v in flat(entry).items()}, sort_keys=True)
        for other in [k for k in FORMS[coll] if k != mine]:
            UNSURE.update((i, ("FORM", coll)) for i in FORMS[coll].pop(other) if i not in UNSURE)
        FORMS[coll].setdefault(mine, []).append(id(entry))

    def happens(self, path, query, body):
        """Remembers what a request may do to the entries that exist, for alike(). A read, and a change that can only mean the entry it
        addresses, is a mark on what it reads or changes. Any other request but the making of an entry may have changed some of them."""
        reads = self.command in ("GET", "HEAD", "OPTIONS")
        for coll, entries in STORE.items():
            key, _, rest = path[len(coll) + 1:].partition("/") if path.startswith(coll + "/") else ("", "", "")
            known = [x for x in entries if str(x["id"]) == key]
            creates = self.command == "POST" and path == coll or self.command == "PUT" and key and not rest and not known
            if creates or not entries:
                continue
            mark = [self.command, rest if known else path, query, json.dumps(body, sort_keys=True), sorted(self.heads().items())]
            for x in known or (entries if reads else ()):
                SINCE.setdefault(id(x), []).append(mark)
            values = flat({"": body}).values() if isinstance(body, dict) else [body]
            values = [y for v in values for y in (v if isinstance(v, list) else [v])]
            others = [x for x in entries if not any(x is y for y in known)]
            if not reads and (not known or query or re.search(r"\\d", rest) or any(names_some(v, others) for v in values)):
                UNSURE.update((id(x), ("LATER", path)) for x in others)
            if not reads:
                CHANGED.update((id(x), path) for x in known)

    def list_of(self, here, query, words=()):
        """A list as this server shows it, under the names the test reads."""
        shown, NOW["words"] = list(here), words
        say("LISTED")
        if C["rich"]:
            shown = [x for x in shown if SENDER[id(x)] == self.sender()]
            shown = self.skip(shown, query, next((c["n"] for c in CAPS if c["how"] in ("first", "last", "newest")), len(shown)))
        if OPEN_CAP is not None and CAPS[OPEN_CAP]["how"] in ("first", "last", "newest"):
            if len(here) > CAPS[OPEN_CAP]["n"]:
                say("MANY")
                if C["mode"] == "plain":
                    tell_alike(alike(here, CAPS[OPEN_CAP]["n"])[1])
            if C["mode"] == "hidden":
                most = {id(x) for x in alike(here, CAPS[OPEN_CAP]["n"])[0]}
                shown = [x for x in shown if id(x) not in most]
        if C["mode"] == "sparing":
            shown = self.spare(shown, query)
        if C["mode"] == "wide":                             # its pages are as long as its list
            shown = self.skip(shown, query, next((c["n"] for c in CAPS if c["how"] in ("first", "last", "newest")), len(shown))) if not C["rich"] else shown
        full, shown = len(shown), served(bounded(shown, True))
        if not C["names"]:
            return shown
        more = len(shown) < full
        found = {k: full if C["rich"] and re.search(r"total|count", k.lower()) else more if C["rich"] and "more" in k.lower() else
                ("/?page=2" if more else None) if C["rich"] and "next" in k.lower() else 1 if C["rich"] and k.lower() == "page" else shown
                 for k in C["names"]}
        beside = {k: v for k, v in found.items() if v is not shown}
        if C["rich"]:                                       # {"data": [...], "pagination": {"total": 21}}
            found = {k: beside if v is shown and re.search(r"pag(?:e|ing|inat)|meta|info|links", k.lower()) else v for k, v in found.items()}
        return {k: found if v is shown else v for k, v in found.items()} if C["deep"] else found

    def with_children(self, path, item):
        """An entry of the rich server with the lists that belong to it."""
        out = served(bounded(item, False))
        if C["rich"]:
            for p, entries in list(STORE.items()):
                name = p.rpartition("/")[2]
                if p == path + "/" + name:
                    out = {**out, name: self.child(entries)}
                elif own := [x for x in entries if any(k.lower().endswith("id") and k != "id" and str(v) == str(item["id"]) for k, v in x.items())]:
                    out = {**out, name: self.child(own)}
        return out

    def child(self, entries):
        got = self.list_of(entries, "")
        while isinstance(got, dict):
            got = next(iter(v for v in got.values() if isinstance(v, (list, dict))), [])
        return got

    def do(self):
        url = urllib.parse.urlsplit(self.path)
        path = url.path.rstrip("/") or "/"
        body = self.read()
        above, _, last = path.rpartition("/")
        with LOCK:
            NOW.update(pairs=urllib.parse.parse_qsl(url.query, keep_blank_values=True), words=(), heads=self.heads() if self.command == "GET" else {})
            self.happens(path, url.query, body)
            here = STORE.get(path)
            item = None if here is not None else next((x for x in STORE.get(above, ()) if str(x["id"]) == last), None)
            if self.command == "POST":
                if C["mode"] == "sparing" and re.search(r"reset|clear|purge|wipe|delete", last.lower()):
                    GONE.extend(x for xs in STORE.values() for x in xs)
                    STORE.clear()
                    return self.answer(C["created"], {"id": 0})
                if here is None:
                    here = STORE[path] = []
                note_sent(path, body)
                if isinstance(body, dict) and "password" in body:
                    del STORE[path][:]
                    token = "token-" + str(TOKENS.setdefault(json.dumps(body, sort_keys=True), len(TOKENS) + 1))
                    is_new = re.search(r"user|regist|sign-?_?up|account|member", path.lower())
                    return self.answer(C["created"] if is_new or not C["rich"] else C["signed_in"], {**{k: token for k in ("token", *C["reads"])}, "id": 0})
                LAST[0] = path
                one = list(body.values())[0] if isinstance(body, dict) and len(body) == 1 else body
                many = one if isinstance(one, list) and one and all(isinstance(x, dict) for x in one) else None
                made = []
                for entry in [body] if many is None else many:
                    why = self.refused(here, entry)
                    if why:
                        return self.answer(why, {"error": "refused"})
                    made.append(self.add(here, entry))
                    self.made(path, made[-1], url.query, entry.get("id") if isinstance(entry, dict) else None)
                shown = served(bounded(made[0], False) if many is None else made)
                return self.answer(C["created"], {**{k: shown for k in C["names"]}, **shown} if C["names"] and many is None else shown)
            if self.command in ("PUT", "PATCH"):
                if item is None and (self.command == "PATCH" or not C["put_creates"] or not isinstance(body, dict)):
                    return self.answer(404, {"error": "not found"})
                note_sent(above, body)
                if item is None:
                    why = self.refused(STORE.setdefault(above, []), body)
                    if why:
                        return self.answer(why, {"error": "refused"})
                    STORE[above].append({**body, "id": last})
                    self.made(above, STORE[above][-1], url.query, last)
                    LAST[0] = above
                    return self.answer(C["created"], bounded(STORE[above][-1], False))
                if isinstance(body, dict) and any(isinstance(v, list) or isinstance(v, str) and parts(v) > 1 for v in body.values()):
                    CHANGED.pop(id(item), None)             # its parts are new
                item.update({k: v for k, v in body.items() if k != "id"} if isinstance(body, dict) else {})
                return self.answer(200, served(bounded(item, False)))
            if self.command == "DELETE":
                if item is not None:
                    GONE.append(item)                       # kept, so that no later entry gets its id()
                    STORE[above][:] = [x for x in STORE[above] if x is not item]
                elif here is not None:
                    GONE.extend(here)
                    here.clear()
                else:
                    return self.answer(404, {"error": "not found"})
                return self.answer(204) if C["no_content"] else self.answer(200, {"deleted": True})
            if item is not None:
                return self.answer(200, self.with_children(path, item))
            words = []
            if here is None and (re.search(r"\\d", last) or above in STORE and not C["rich"]):
                return self.answer(404, {"error": "not found"})
            if here is None and C["rich"]:                  # the list at another address: below its own, or beside it
                words = re.findall(r"[^/]+", path)
                path = above if above in STORE else LAST[0]
                here = STORE.get(path)
            if here is None:
                say("OTHER")
                return self.answer(200, {k: [] for k in C["names"]} if C["names"] else [])
            return self.answer(200, self.list_of(here, url.query, words))

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = do


class Server(http.server.ThreadingHTTPServer):
    def __init__(self, *a):
        super().__init__(*a)
        say("READY")                                        # the first word: a log that lost its beginning does not have it

    def handle_error(self, *a):
        """A client that went away is no news: the log holds what the controller reads."""


if __name__ == "__main__":
    Server(("0.0.0.0", int(sys.argv[1])), H).serve_forever()
'''


def server_source(config: Mapping[str, Any]) -> str:
    return REFERENCE_SERVER % {"config": json.dumps(config)}


class _NoAnswer(Exception):
    """A run against a reference says nothing of the test: it had no end in its time, or no result (the server did not start, no report)."""


def _hows(caps: Sequence[Mapping[str, Any]]) -> list[tuple[str, ...]]:
    """The ways in which a product may keep the bounds, one per bound; [] when the references cannot keep them all."""
    things = [i for i, c in enumerate(caps) if c["kind"] == "THINGS"]
    if len(things) > 2 or not all(c["limit"] - bool(c.get("strict")) >= 1 for c in caps):
        return []
    lists = [("first",), ("last",), ("newest",), ("inner",)] if len(things) == 1 else [("first", "inner"), ("inner", "first"), ("newest", "inner")] \
        if things else [()]
    texts = ("cut", "dots", "ellipsis") if any(c["kind"] == "SIZE" for c in caps) else ("cut",)
    out = []
    for text in texts:
        for of_things in lists:
            it = iter(of_things)
            out.append(tuple(next(it) if c["kind"] == "THINGS" else text if c["kind"] == "SIZE" else "most" for c in caps))
    return out


def _shapes(tree: ast.Module) -> tuple[dict[str, Any], list[list[str]]]:
    """(the statuses the servers answer with, the names the list stands under: none first, then every name the test reads)."""
    numbers = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and type(n.value) is int}
    names = {n.slice.value for n in ast.walk(tree) if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant)}
    names |= {a.value for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("get", "pop")
              for a in n.args[:1] if isinstance(a, ast.Constant)}
    named = sorted(x for x in names if isinstance(x, str) and re.fullmatch(r"[A-Za-z_]\w{0,60}", x))[:MAX_NAMES]
    refusals = [s for s in sorted(numbers) if 400 <= s < 500 and s not in (401, 403, 404)]
    shapes = [{"names": n, "rich": rich, "deep": False, "text_ids": False} for rich in (False, True) for n in ([], named) if n or not rich or named or 200 in numbers]
    shapes += [{"names": named, "rich": True, "deep": True, "text_ids": False}] if 2 <= len(named) <= 8 else []
    if any(isinstance(n, ast.Name) and n.id in ("isinstance", "UUID") or isinstance(n, ast.Attribute) and n.attr == "UUID" for n in ast.walk(tree)):
        shapes += [{**x, "text_ids": True} for x in shapes if x["rich"] and not x["deep"]]
    return {"created": next((s for s in (201, 202) if s in numbers), 200), "blank": next((s for s in (400, 422) if s in numbers), None), "signed_in": 200,
            "refusal": refusals[0] if refusals else 400, "no_content": 204 in numbers, "put_creates": 404 not in numbers, "reads": named}, \
        [x for i, x in enumerate(shapes) if x not in shapes[:i]]


def _speaks(created: int) -> str:
    return (f"every path keeps what is sent to it, POST answers {created} with the entry and its id, GET answers 200 with all entries as a JSON list, "
            "bare or under the names the test reads. If the test also checks something that is not about the bound (a field or an order that the "
            "product adds, a page, another list), put that into a test of its own, and read the list at the address the entries were sent to")


def reference_runs(caps: Iterable[Mapping[str, Any]], tree: ast.Module | None, run: Callable[[str, Mapping[str, Any]], tuple[str, set[str], str]]) \
        -> tuple[list[dict[str, Any]], dict[str, str]]:
    """([{"text", "status": SEES | BLIND | OPEN, "detail"}] per bound of ``caps`` (asmh.req output_capacities), {run: outcome}).
    ``run(name, config)`` runs the test against the reference of that configuration: (PASS, FAIL, TIMEOUT or why there is no result, what
    the server told, where the test failed). ``tree`` None: the test cannot be run against a server (it calls functions of the product)."""
    caps = [dict(c) for c in caps]
    ways = _hows(caps) if tree is not None else []
    speech, shapes = _shapes(tree) if tree is not None else ({"created": 200}, [])
    waits = tree is not None and bool(re.search(r"sleep|(?<!date)time(?!out)|wait|select|clock|datetime", ast.unparse(tree)))
    ran: dict[str, str] = {}
    stops: list[str] = []

    def of(shape: Mapping[str, Any], how: tuple[str, ...], without: int | None, mode: str) -> tuple[bool, set[str]]:
        name = f"{'+'.join(how)}{'/named' if shape['names'] else ''}{'/deep' if shape['deep'] else '/rich' if shape['rich'] else ''}{'/text ids' if shape['text_ids'] else ''}: " \
               f"{'all bounds' if without is None else f'{"with a wide" if mode == "wide" else "without"} bound {without + 1}'}{'' if mode in ('plain', 'wide') else ', ' + mode}"
        wide = [mode == "wide" and i == without for i in range(len(caps))]       # it keeps that bound, one too many
        config = {**speech, "waits": waits, **shape, "without": None if mode == "wide" else without, "mode": mode,
                  "caps": [{"n": _whole(c["limit"], c.get("strict")) + w, "how": h} for c, h, w in zip(caps, how, wide)]}
        outcome, told, at = run(name, config)
        if outcome not in ("PASS", "FAIL", "TIMEOUT"):            # a server that came up too late, say: once more
            outcome, told, at = run(name, config)
        ran[name] = outcome
        if outcome == "TIMEOUT":                                  # each further run would take as long
            raise _NoAnswer("it does not end in its time on the controller's reference servers")
        if outcome not in ("PASS", "FAIL"):                       # only a test that ran and failed there has seen the bound
            raise _NoAnswer(f"a run on the controller's reference server {'with' if without is None else 'without'} the bound gave no result ({outcome})")
        if "READY" not in told:
            raise _NoAnswer("what the controller's reference server told of the run is not complete")
        if outcome != "PASS" and without is None:
            stops.append(at)
        return outcome == "PASS", told

    def first() -> tuple[Mapping[str, Any], tuple[str, ...]] | None:
        for shape in shapes:
            for how in ways:
                passes, told = of(shape, how, None, "plain")
                if passes:
                    return shape, how
                if not told & {"SENT", "LISTED"}:                 # it never came to what a bound could change
                    break
        return None

    out: list[dict[str, Any]] = []
    try:
        speaks = first()
        where = max(stops, key=lambda x: int((re.findall(r"\d+", x) or [0])[0]), default="")
        _judge(caps, speaks, shapes, tree, ways, of, where, _speaks(speech["created"]), out)
    except _NoAnswer as e:
        out += [{"text": str(c.get("text") or c["limit"]), "status": OPEN, "detail": f"whether the test sees the bound \"{c.get('text') or c['limit']}\" is not "
                 f"known: {e}"} for c in caps[len(out):]]
    return out, ran


def _judge(caps: list[dict[str, Any]], speaks: Any, shapes: list, tree: ast.Module | None, ways: list, of: Callable[..., tuple[bool, set[str]]],
           where: str, speech: str, out: list[dict[str, Any]]) -> None:
    """One entry of ``out`` per bound, from what the runs of ``of`` show."""
    for i, c in enumerate(caps):
        text = str(c.get("text") or c["limit"])
        n = _whole(c["limit"], c.get("strict"))
        more = f"make more than {n:g} of them, all different, read the answer without a limit of your own, and assert the size of the " \
               "whole list" if c["kind"] == "THINGS" else f"send one that is over {n:g} and assert what the answer shows of it"
        if speaks is None:
            stop = f"the test stops at {where}" if where else "the test calls functions of the product" if tree is None else \
                "they cannot keep such bounds" if not ways else "the test fails there"
            status, detail = OPEN, f"whether the test sees the bound \"{text}\" is not known: it does not pass on the controller's reference servers, not even " \
                                   f"with the bound ({stop}). There {speech}"
        else:
            plain, told = of(*speaks, i, "plain")
            if not plain and of(*speaks, i, "refusing")[0]:
                status, detail = OPEN, f"the test passes on a server without the bound \"{text}\" that refused what goes beyond it: assert after each " \
                                       f"request that it was accepted, and {more}"
            elif not plain and of(*speaks, i, "sparing")[0]:
                status, detail = OPEN, f"the test passes on a server without the bound \"{text}\" that honours a limit or a page in the request, keeps " \
                                       f"equal entries once and obeys a reset: {more}"
            elif not plain and c["kind"] == "THINGS" and (why := _unlike(told)):
                status, detail = OPEN, f"a product without the bound \"{text}\" could show only {n:g} of the entries for another reason: {why}. Make more than " \
                                       f"{n:g} entries that are alike in everything but a text of their own"
            elif not plain and c["kind"] == "THINGS" and of(*speaks, i, "hidden")[0]:
                status, detail = OPEN, f"the test passes on a server without the bound \"{text}\" that shows none of the entries that are alike: assert that the " \
                                       f"list has exactly {n:g}, or that they are in it, not only that it has no more, and make all of them before the first list is read"
            elif not plain and of(*speaks, i, "wide")[0]:
                status, detail = OPEN, f"the test passes on a server that keeps the bound {n + 1:g} in place of \"{text}\" and has pages: assert that the " \
                                       f"whole answer has exactly {n:g}, not only that it is shorter than what was made"
            elif not plain:
                status, detail = SEES, ""
            elif any(of(x, speaks[1], None, "plain")[0] and not of(x, speaks[1], i, "plain")[0] for x in shapes if x["names"] and not x["rich"] and x != speaks[0]):
                status, detail = OPEN, f"the test passes without the bound \"{text}\" when the answer is a bare list, and sees it when the list has a name: assert " \
                                       "the form of the answer and do not go on with an empty list in its place"
            elif "EXCESS" in told and "SERVED" not in told:       # else it may have read a field that only a product fills
                status, detail = BLIND, f"the test passes on a server that showed it more than the bound \"{text}\" allows: {more}"
            elif c["kind"] == "THINGS" and "SENT" in told and "LISTED" in told and not told & {"SEVERAL", "OTHER", "MANY", "SERVED"}:
                status, detail = BLIND, f"the test never makes more than the bound \"{text}\" allows, so it passes on a server without it: {more}"
            else:
                status, detail = OPEN, f"the test passes on a server without the bound \"{text}\", which showed it " + ("fields that the test did not send" if "SERVED" in told else "nothing above the bound") + \
                    ("; it sends nothing, so does the product bring that much itself?" if "SENT" not in told else "") + f": {more}"
        out.append({"text": text, "status": status, "detail": detail})


_WHY = {"FIELD": "the field \"{}\" is not the same in all of them (give it one value, or a text in which only a number differs, as \"note 1\", \"note 2\")",
        "REQUEST": "\"{}\" of the request is not in all of them in the same way (what the request names must be in each)", "HEADER": "the header \"{}\" of the request was not sent in the same way with each of them", "SENDER": "they were not all sent with the same query",
        "SINCE": "some of them, or the list with them in it, were read or changed after they were made and others were not (make all of them first)",
        "FORM": "entries with other values were sent to \"{}\" after them, and one entry may cancel or replace another (send those others first)",
        "UNSURE": "a later request to \"{}\" may have changed some of them (make it before them)", "WAITED": "the test waited while it made them"}


def _unlike(told: Iterable[str]) -> str:
    """Why it is not certain that the entries are shown together (V-QAA-01), or "" when the server said that nothing tells them apart."""
    for word in sorted(told):
        if m := re.fullmatch(r"UNLIKE([A-W]+)X([0-9A-F]*)", word):
            name = bytes.fromhex(m[2][:len(m[2]) // 2 * 2]).decode("utf-8", "replace")
            return _WHY[m[1]].format("".join(c for c in name if c.isprintable() and c not in '"\\'))
    return "" if "ALIKE" in told else "the server never had more than that in one list when the test failed"


def _whole(limit: float, strict: Any) -> float | int:
    n = limit - 1 if strict else limit
    return int(n) if float(n).is_integer() else n
