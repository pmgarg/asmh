"""CR-0024 amendment 1, clause 2: whether a protected test sees the bound that its criterion puts on an output ("the list has at most
20 notes"). Nobody reads that from the words of the test (V-XAA-01: after several rules for reading, most wrong tests still passed).
The controller runs the test against small servers of its own, REFERENCES, in the same step and sandboxes as its null candidates:

* one that keeps the bound in the ways a product usually does (the first, the last or the newest N things; a text cut to N; ...),
* and the same without the bound: PLAIN as it is; SPARING, which shows as little as an ordinary product may because of the request (it honours
  a limit, a page, a search or a filter, keeps equal entries once, trims texts, obeys a reset); REFUSING, which refuses what goes beyond the
  bound; and one per GROUP of the entries made that a product may show alone and that is not more than the bound (V-SAA-06): those that match
  the request, those of its sender, those that were or were not changed since, those that share the value of a field, and all but those.
  PLAIN tells which groups there are; more than MAX_GROUPS are a question.

What follows for each bound:

* SEES: the test passes with the bound and fails on every server without it. No question is left.
* BLIND: the test passes on the server without the bound although that server showed it more than the bound, or although the test never
  made more than the bound and nothing it sent could be several things. It is sent back.
* OPEN: everything else, above all a test that fails on every reference because they do not speak the product's interface (a web page, a
  command, an import, results or data that the product makes itself). That is a question for the person who reviews the test, never a pass
  and never a refusal.

What a reference speaks: every path is a collection. POST adds an entry, or each of a list of entries, and answers with it (its fields and
an ``id``), GET with the list as JSON, bare or under the name the test reads, GET/PUT/PATCH/DELETE of ``<path>/<id>`` with that entry. An
entry with a password is answered with a token, an empty entry is refused if the test speaks of a 400 or 422. A test that does not pass there
is run on the RICH reference (V-SAA-08), which also shows a list at another address, inside its parent or two levels deep, a second page, a
total, the fields the test reads and never sent, each sender its own entries, and answers a sign-in with 200. Which shape is taken cannot
make a blind test pass: with and without the bound it is the same one.

Trust: the servers and the runs are the controller's. The bound is read from the approved criterion. The test's author writes the test
only; its text chooses among the shapes above (the statuses, the name of the list), which can make a run fail and so
leave a question, and cannot make a test that is blind to the bound fail without it. A test written to tell the references from a
product (by their ids, say) is not found out here: the null candidates and the review of the test look at that."""
from __future__ import annotations

import ast
import json
import re
from typing import Any, Callable, Iterable, Mapping, Sequence

__all__ = ["REFERENCE_SERVER", "SEES", "BLIND", "OPEN", "reference_runs", "server_source"]

SEES, BLIND, OPEN = "SEES", "BLIND", "OPEN"
MAX_GROUPS = 12                                               # groups of entries that the test is tried on
MAX_NAMES = 200                                               # names of the test that the list may stand under

REFERENCE_SERVER = '''"""ASMH controller reference server (CR-0024 amendment 1): stores what it gets; C["caps"] says what it bounds."""
import http.server, json, re, sys, threading, urllib.parse
C = json.loads(%(config)r)
CAPS, OPEN_CAP = C["caps"], C["without"]
STORE, SEEN, LOCK, NEXT = {}, set(), threading.Lock(), [0]
SENDER, TOUCHED, TOKENS, FIELDS, VALUES, LAST, GONE = {}, set(), {}, {}, {}, [""], []
PAGING = re.compile(r"(?<!per)(?<!per_)page$|offset|skip|start|from|after|since")
NO_FILTER = re.compile(r"sort|order|dir|format|fields|limit|per_?page|(?:page_?)?size$|page$|offset|skip|start")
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


def said(x):
    return (x if isinstance(x, str) else json.dumps(x)).lower()


def holds(x, v, whole):
    """Whether a value of an entry is (``whole``) or has in it what a query asks for, in capitals or not."""
    if isinstance(x, (list, dict)):
        return any(holds(y, v, whole) for y in (x.values() if isinstance(x, dict) else x))
    return said(x) == v.lower() if whole else v.lower() in said(x)


def asked_for(entries, query):
    """The entries that match the query: by the field it names, else by any text of theirs."""
    for k, v in query:
        if v and not NO_FILTER.search(k.lower()) and not (v.isdigit() and PAGING.search(k.lower())):
            if any(k in x for x in entries):
                entries = [x for x in entries if holds(x.get(k), v, True)]
            else:
                entries = [x for x in entries if holds([y for f, y in x.items() if f != "id"], v, False)]
    return entries


def comparable(x, v):
    """(x, v) as numbers or as dates, or None."""
    if number(x) and re.fullmatch(r"-?\\d+(?:\\.\\d+)?", v):
        return x, float(v)
    if isinstance(x, str) and re.match(r"\\d{4}-\\d\\d", x) and re.match(r"\\d{4}-\\d\\d", v):
        return x, v
    return None


def groups(entries, query, sender):
    """Every group of the entries that an ordinary product may show alone, {name: entries}: those that match the request, its sender's, those
    that were or were not changed since, those that share the value of a field, and all but those."""
    asked, own = asked_for(entries, query), [x for x in entries if SENDER.get(id(x)) == sender]
    both = [x for x in asked if any(x is y for y in own)]
    out = {"QUERY": asked, "SENDER": own, "BOTH": both}
    for mark, base in (("", entries), ("Q", both)):
        if mark and (not base or len(base) == len(entries)):
            continue
        out[mark + "TOUCHED"] = [x for x in base if id(x) in TOUCHED]
        out[mark + "UNTOUCHED"] = [x for x in base if id(x) not in TOUCHED]
        for f in dict.fromkeys(k for x in base for k in x if k != "id"):
            i = FIELDS.setdefault(f, len(FIELDS))
            has = {}
            for x in base:
                v = x.get(f)
                for one in dict.fromkeys(said(y) for y in v) if isinstance(v, list) else [said(v) if f in x else ""]:
                    has.setdefault(one, []).append(x)
            shared = [(one, xs) for one, xs in has.items() if len(xs) > 1 or one in ("", "null", "true", "false")]
            for one, xs in sorted(shared, key=lambda p: -len(p[1]))[:4]:      # a field with many values is a text, not a state
                j = VALUES.setdefault((f, one), len(VALUES))
                out[mark + "F" + str(i) + "V" + str(j)] = xs
                out[mark + "F" + str(i) + "N" + str(j)] = [x for x in base if not any(x is y for y in xs)]
            for k, v in query:
                pairs = [(x, comparable(x.get(f), v)) for x in base]
                if any(p for _, p in pairs):
                    for name, on in (("LE", lambda a, b: a <= b), ("LT", lambda a, b: a < b), ("GE", lambda a, b: a >= b), ("GT", lambda a, b: a > b)):
                        out[mark + name + str(i)] = [x for x, p in pairs if p and on(*p)]
    return out


def tell_groups(entries, query, sender):
    n, told = CAPS[OPEN_CAP]["n"], []
    for name, xs in groups(entries, query, sender).items():
        ids = [id(x) for x in xs]
        if len(xs) <= n and (xs or name in ("QUERY", "SENDER", "BOTH")) and ids not in told:
            told.append(ids)
            if len(SEEN) < 30:                              # more than the controller tries (MAX_GROUPS); the log it reads is short
                say("G" + name)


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
        here.append({"id": NEXT[0], **(fields if C["mode"] == "sparing" else {k: v for k, v in fields.items() if k != "id"})})
        return here[-1]

    def spare(self, shown, query):
        """As little as a product may show for a reason that the request gives and that is not the bound."""
        shown = asked_for(shown, urllib.parse.parse_qsl(query))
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

    def list_of(self, here, query):
        """A list as this server shows it, under the names the test reads."""
        shown, pairs = list(here), urllib.parse.parse_qsl(query)
        say("LISTED")
        if C["rich"]:
            shown = [x for x in shown if SENDER.get(id(x)) == self.sender()]
            shown = self.skip(shown, query, next((c["n"] for c in CAPS if c["how"] in ("first", "last", "newest")), len(shown)))
        if OPEN_CAP is not None and CAPS[OPEN_CAP]["how"] in ("first", "last", "newest"):
            if len(here) > CAPS[OPEN_CAP]["n"]:
                say("MANY")
                if C["mode"] == "plain":
                    tell_groups(shown, pairs, self.sender())
            if C["mode"].startswith("group "):
                shown = groups(shown, pairs, self.sender()).get(C["mode"][6:], shown)
        if C["mode"] == "sparing":
            shown = self.spare(shown, query)
        full, shown = len(shown), served(bounded(shown, True))
        if not C["names"]:
            return shown
        more = len(shown) < full
        flat = {k: full if C["rich"] and re.search(r"total|count", k.lower()) else more if C["rich"] and "more" in k.lower() else
                ("/?page=2" if more else None) if C["rich"] and "next" in k.lower() else shown for k in C["names"]}
        return {k: flat if v is shown else v for k, v in flat.items()} if C["deep"] else flat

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
                parent = path.rpartition("/")[0].rpartition("/")
                TOUCHED.update(id(x) for x in STORE.get(parent[0], ()) if str(x["id"]) == parent[2])
                one = list(body.values())[0] if isinstance(body, dict) and len(body) == 1 else body
                many = one if isinstance(one, list) and one and all(isinstance(x, dict) for x in one) else None
                made = []
                for entry in [body] if many is None else many:
                    why = self.refused(here, entry)
                    if why:
                        return self.answer(why, {"error": "refused"})
                    made.append(self.add(here, entry))
                    SENDER[id(made[-1])] = self.sender()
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
                    SENDER[id(STORE[above][-1])], LAST[0] = self.sender(), above
                    return self.answer(C["created"], bounded(STORE[above][-1], False))
                item.update({k: v for k, v in body.items() if k != "id"} if isinstance(body, dict) else {})
                TOUCHED.add(id(item))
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
            if here is None and (re.search(r"\\d", last) or above in STORE and not C["rich"]):
                return self.answer(404, {"error": "not found"})
            if here is None and C["rich"]:                  # the list at another address: below its own, or beside it
                here = STORE.get(above, STORE.get(LAST[0]))
            if here is None:
                say("OTHER")
                return self.answer(200, {k: [] for k in C["names"]} if C["names"] else [])
            return self.answer(200, self.list_of(here, url.query))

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
    shapes = [{"names": n, "rich": rich, "deep": False} for rich in (False, True) for n in ([], named) if n or not rich or named or 200 in numbers]
    shapes += [{"names": named, "rich": True, "deep": True}] if 2 <= len(named) <= 8 else []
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
    ran: dict[str, str] = {}
    stops: list[str] = []

    def of(shape: Mapping[str, Any], how: tuple[str, ...], without: int | None, mode: str) -> tuple[bool, set[str]]:
        name = f"{'+'.join(how)}{'/named' if shape['names'] else ''}{'/deep' if shape['deep'] else '/rich' if shape['rich'] else ''}: " \
               f"{'all bounds' if without is None else f'without bound {without + 1}'}{'' if mode == 'plain' else ', ' + mode}"
        config = {**speech, **shape, "without": without, "mode": mode,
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
                status, detail = OPEN, f"the test passes on a server without the bound \"{text}\" that honours a limit, a page, a search or a filter in the request, keeps " \
                                       f"equal entries once and obeys a reset: {more}"
            elif not plain and (hidden := _hidden(told, lambda mode: of(*speaks, i, mode)[0])):
                status, detail = OPEN, f"the test passes on a server without the bound \"{text}\" that shows only some of the entries made ({hidden}), " \
                                       f"and those are not more than {n:g}: make more than {n:g} that are alike but for their text, and shown for certain"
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


_REASONS = (("QUERY", "those that match the request"), ("SENDER", "those of the sender of the request"), ("BOTH", "those that match the request, of its sender"),
            ("UNTOUCHED", "those that were not changed or addressed after they were made"), ("TOUCHED", "those that were changed or addressed after they were made"),
            ("L", "those with a value below the one in the request"), ("G", "those with a value above the one in the request"),
            ("F", "those that share, or do not share, the value of a field"))


def _hidden(told: Iterable[str], passes: Callable[[str], bool]) -> str:
    """Why a server without the bound may show so few of the entries that the test passes, or "" (V-SAA-06)."""
    names = sorted(x[1:] for x in told if re.fullmatch(r"G[A-Z0-9]+", x))
    if len(names) > MAX_GROUPS:
        return "they differ in more ways than the controller tries"
    for name in names:
        if passes(f"group {name}"):
            return next(why for start, why in _REASONS if (name if name == start else name.removeprefix("Q")).startswith(start))
    return ""


def _whole(limit: float, strict: Any) -> float | int:
    n = limit - 1 if strict else limit
    return int(n) if float(n).is_integer() else n
