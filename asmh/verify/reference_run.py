"""CR-0024 amendment 1, clause 2: whether a protected test sees the bound that its criterion puts on an output ("the list has at most
20 notes"). Nobody reads that from the words of the test (V-XAA-01: after several rules for reading, most wrong tests still passed).
The controller runs the test against small servers of its own, REFERENCES, in the same step and sandboxes as its null candidates:

* one that keeps the bound in the ways a product usually does (the first, the last or the newest N things; a text cut to N; ...),
* and the same without the bound: PLAIN as it is; SPARING, which shows as little as an ordinary product may because of the request (it honours
  a limit, a page, an offset, keeps equal entries once, trims texts, obeys a reset); REFUSING, which refuses what goes beyond the bound; and
  HIDDEN, which shows none of the entries that are alike.

A product may show fewer entries for another reason than the bound: drafts, other people's, archived ones, those of another day. Nobody can list
these reasons (V-SAA-06, V-QAA-01), so PLAIN says the opposite, when it is CERTAIN that there is none: more than N of the entries are ALIKE.
They were sent with the same headers and query, without a wait between them; every request since then addressed all of them in the same way or
none; each field has one value in all of them, or is a text of its own in each (no number, date or version); and what the request for the list
names is in the same fields of each. A product then shows all of these or none, whatever its reasons are. Up to N other entries beside them may
be as they like, and further such groups. Everything else is a question that names the first thing to make equal.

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
product (by their ids, say) is not found out here: the null candidates and the review of the test look at that. Nor is a reason that lies in the
words of a text of its own ("[draft] note 3"): the server takes such a text as free."""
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
TIMES, PAUSES = [], []
SENDER, MADE, SINCE, UNSURE = {}, {}, {}, {}   # by id(entry): how and when it was made, what addressed it since, what else may have changed it
PAGING = re.compile(r"(?<!per)(?<!per_)page$|offset|skip|start|from|after|since")
ORDERING = re.compile(r"(?:sort|order|dir|direction|format|fields)(?:_?(?:by|dir|direction|order))?")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
AMOUNT = re.compile(r"\\d[-./:,]\\d|\\d[tT]\\d|\\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|mon|tue|wed|thu|fri|sat|sun)[a-z]*\\b.*\\d|"
                    r"\\d.*\\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|mon|tue|wed|thu|fri|sat|sun)[a-z]*\\b", re.DOTALL)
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
    """A text that is no number, date, time or version: a product can look for it but not compare it with a bound."""
    v = UUID.sub("x", v.lower()) if isinstance(v, str) else ""
    return bool(v.strip()) and not v.strip().lstrip("+-").isdigit() and not AMOUNT.search(v)


def plain_text(v):
    return re.sub(r"[\\W_]+", " ", v.lower()).strip() or v


def level(word, v):
    """How a value has a word of the request: a product may look for a part of it, a whole word, or the same letters."""
    v = v if isinstance(v, str) else json.dumps(v)
    return [word.lower() in v.lower(), word.lower() in re.findall(r"\\w+", v.lower()), word in v]


def alike(entries, n, pairs, words):
    """(the entries that are in groups of more than n which no product can tell apart, why that is not certain or None).
    Those of a group were made in the same way by the same sender,
    nothing or the same happened to each of them since, and every field has one value in all of them, or is a text of its own in each that
    the request touches in all of them in the same way or in none. So a product shows all of them or none: only the bound can cut the list.
    No more than n may be left outside such groups (21 drafts beside 25 notes of which 5 are archived prove nothing)."""
    parts, free = [(x, {**flat(x), **MADE[id(x)]["marks"]}) for x in entries], {}
    every = list(dict.fromkeys(k for _, p in parts for k in p))
    for f in every:
        texts = {plain_text(p[f]) for _, p in parts if free_text(p.get(f))}
        # a few different texts may be states; not when only a number in them differs
        if len(texts) > n and (n >= 10 or len({re.sub(r"\\w*\\d\\w*", "0", t) for t in texts}) == 1):
            free[f] = texts
    fixed = {k: f for k, _ in pairs for f in every if f not in free and k.lower() in (f.lower(), f.rpartition(".")[2].lower())}
    wanted = [v for k, v in pairs if v and k not in fixed and not ORDERING.fullmatch(k.lower())
              and not (v.isdigit() and (PAGING.search(k.lower()) or re.search(r"limit|size|per_?page", k.lower())))]
    # a word of the query is in all of them; a part of the path is in all or in none, for it may be the name of a route
    must = [v for k, v in pairs if k in fixed] + [w for v in wanted for w in (re.findall(r"\\w+", v) if free_text(v) else [v])]
    asked = [w for w in dict.fromkeys([*must, *wanted, *words]) if w not in {v for k, v in pairs if k in fixed}]

    def features(x, p):
        made, places = MADE[id(x)], {**p, "query": " ".join(v for _, v in urllib.parse.parse_qsl(MADE[id(x)]["query"]))}
        out = {("FIELD", f): free_text(p.get(f)) if f in free else json.dumps(p[f], sort_keys=True) if f in p else None for f in every}
        out.update({("REQUEST", v): str(p.get(fixed[k])).lower() == v.lower() for k, v in pairs if k in fixed})
        out.update({("REQUEST", w): {f: got for f, v in places.items() if any(got := level(w, v))} for w in asked})
        return {**out, ("SENDER", ""): [made["sender"], made["query"]], ("WAITED", ""): made["pause"], ("SINCE", ""): SINCE.get(id(x), [])}

    seen, classes = [(x, p, features(x, p)) for x, p in parts], {}
    for one in seen:
        classes.setdefault(id(one[0]) in UNSURE and "unsure" or json.dumps(list(one[2].values()), sort_keys=True), []).append(one)
    def same(c):
        """A field of a text of its own that has too few different texts in this class."""
        return next((f for f in free if c[0][2][("FIELD", f)] and len({plain_text(p[f]) for _, p, _ in c}) <= n), None)

    def differs(some):
        split = [(-1, ("UNSURE", UNSURE[id(x)])) for x, _, _ in some if id(x) in UNSURE][:1]
        split += [(0, ("REQUEST", w)) for w in must if not any(b[2][("REQUEST", w)] for b in some)]
        split += [(max(sum(b[2][k] == a[2][k] for b in some) for a in some), k) for k in some[0][2]]
        return min(split, key=lambda x: x[0])[1]

    # every group that is large enough counts, for a product may hide one of them; what is left has to be too few to look like the bound
    large = [c for k, c in classes.items() if k != "unsure" and len(c) > n]
    most = [c for c in large if same(c) is None]
    left = [b for c in classes.values() if not any(c is m for m in most) for b in c]
    if not any(all(c[0][2][("REQUEST", w)] for w in must) for c in most):
        why = ("FIELD", same(large[0])) if large and not most else differs(seen) if seen else ("FIELD", "")
    else:
        why = differs(left) if len(left) > n else None
    return [x for c in most for x, _, _ in c], why


def shows_alike(entries, n, pairs, words):
    """Tells the controller whether the entries of a list longer than the bound are certain to be shown together."""
    why = alike(entries, n, pairs, words)[1]
    say("ALIKE" if why is None else "UNLIKE" + why[0] + "X" + str(why[1])[:60].encode().hex().upper())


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
        asked = [v for k, v in urllib.parse.parse_qsl(query) if not PAGING.search(k.lower())]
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
            if v.isdigit() and PAGING.search(k.lower()):
                n = int(v)
                shown = shown[(n - 1) * (size if asked is None else asked) if k.lower().endswith("page") and n else n:]
        return shown

    def sender(self):
        return sorted((k.lower(), v) for k, v in self.headers.items() if not NO_SENDER.fullmatch(k.lower()))

    def made(self, entry, query):
        """How and when an entry was made, for alike()."""
        heads = {k.lower(): v for k, v in self.headers.items() if k.lower() != "content-length"}
        marks = {"header " + k: "key " + heads.pop(k) for k in list(heads) if re.search(r"idempotency|(?:request|correlation|trace)-?_?id|traceparent", k)}
        SENDER[id(entry)] = self.sender()
        now, last = time.monotonic(), TIMES[-1:]
        TIMES.append(now)
        MADE[id(entry)] = {"sender": sorted(heads.items()), "query": query, "marks": marks,
                           "pause": len(PAUSES) if not (last and C["waits"] and now - last[0] > 0.9) else PAUSES.append(now) or len(PAUSES)}

    def happens(self, path, query, body):
        """Remembers what a request may do to the entries that exist, for alike(): it addresses one of them, or it is no certain creation."""
        asks = self.command in ("GET", "HEAD", "OPTIONS")
        for coll, entries in STORE.items():
            key, _, rest = path[len(coll) + 1:].partition("/") if path.startswith(coll + "/") else ("", "", "")
            known = [x for x in entries if str(x["id"]) == key]
            for x in known:
                SINCE.setdefault(id(x), []).append([self.command, rest, query, json.dumps(body, sort_keys=True)])
            creates = self.command == "POST" and path == coll or self.command == "PUT" and key and not rest
            if entries and not (known or asks or creates or isinstance(body, dict) and "password" in body):
                UNSURE.update((id(x), path) for x in entries)

    def list_of(self, here, query, words=()):
        """A list as this server shows it, under the names the test reads."""
        shown, pairs = list(here), urllib.parse.parse_qsl(query)
        say("LISTED")
        if C["rich"]:
            shown = [x for x in shown if SENDER[id(x)] == self.sender()]
            shown = self.skip(shown, query, next((c["n"] for c in CAPS if c["how"] in ("first", "last", "newest")), len(shown)))
        if OPEN_CAP is not None and CAPS[OPEN_CAP]["how"] in ("first", "last", "newest"):
            if len(here) > CAPS[OPEN_CAP]["n"]:
                say("MANY")
                if C["mode"] == "plain":
                    shows_alike(here, CAPS[OPEN_CAP]["n"], pairs, words)
            if C["mode"] == "hidden":
                most = {id(x) for x in alike(here, CAPS[OPEN_CAP]["n"], pairs, words)[0]}
                shown = [x for x in shown if id(x) not in most]
        if C["mode"] == "sparing":
            shown = self.spare(shown, query)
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
                    self.made(made[-1], url.query)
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
                    self.made(STORE[above][-1], url.query)
                    LAST[0] = above
                    return self.answer(C["created"], bounded(STORE[above][-1], False))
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
    waits = tree is not None and bool(re.search(r"\bsleep\b|\btime\b|\bwait", ast.unparse(tree)))
    ran: dict[str, str] = {}
    stops: list[str] = []

    def of(shape: Mapping[str, Any], how: tuple[str, ...], without: int | None, mode: str) -> tuple[bool, set[str]]:
        name = f"{'+'.join(how)}{'/named' if shape['names'] else ''}{'/deep' if shape['deep'] else '/rich' if shape['rich'] else ''}{'/text ids' if shape['text_ids'] else ''}: " \
               f"{'all bounds' if without is None else f'without bound {without + 1}'}{'' if mode == 'plain' else ', ' + mode}"
        config = {**speech, "waits": waits, **shape, "without": without, "mode": mode,
                  "caps": [{"n": _whole(c["limit"], c.get("strict")), "how": h} for c, h in zip(caps, how)]}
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
            elif not plain and speaks[1][i] in LISTS and (why := _unlike(told)):
                status, detail = OPEN, f"a product without the bound \"{text}\" could show only {n:g} of the entries for another reason: {why}. Make more than " \
                                       f"{n:g} entries that are alike in everything but a text of their own"
            elif not plain and speaks[1][i] in LISTS and of(*speaks, i, "hidden")[0]:
                status, detail = OPEN, f"the test passes on a server without the bound \"{text}\" that shows none of the entries that are alike: assert that the " \
                                       f"list has exactly {n:g}, or that they are in it, not only that it has no more"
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


LISTS = ("first", "last", "newest")
_WHY = {"FIELD": "the field \"{}\" is not the same in all of them (give it one value, or a text in which only a number differs, as \"note 1\", \"note 2\")",
        "REQUEST": "\"{}\" of the request is not in all of them in the same way (what the request names must be in each)", "SENDER": "they were not all sent in the same way (headers, query)",
        "SINCE": "some of them were read, changed or addressed after they were made and others were not",
        "UNSURE": "the request to \"{}\" may have changed some of them (make it before them)", "WAITED": "the test waited while it made them"}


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
