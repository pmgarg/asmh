"""SW1-01 (owner, Dec 27 2026): the test of an output capacity ("the list has at most 20 notes") creates what would exceed it.

"An output capacity need not invent a rejection response, but the boundary and conditions that would otherwise exceed it must
be tested." The bound itself is a value of the Then, so the ``values`` check demands it on the candidate's answer. This module
decides whether the test makes MORE than the bound: more things, a longer text, or a larger number. Which bounds are capacities is
asmh/req/constraints.output_capacities, from the approved criterion; the test's author writes neither the criterion nor this check.

There is ONE form whose amount is certain (V-ZD-01; the list of forms before it was wrong four times), and it is short:

    for i in range(21):                                              # one loop in the test function, its length stated in the file
        status, _ = call("POST", "/notes", {"text": f"note {i}"})    # one request, one JSON object or form
        assert status == 201                                         # a 2xx asserted every time
    status, notes = call("GET", "/notes")                            # the next request reads the same address
    assert len(notes) == 20                                          # and the bound is asserted on that answer

A command line is the same with one ``add`` command and exit code 0. A text or a number is certain in one such request, when the field is
named by the criterion or is the only text or number there. There are three answers and no estimate:

* certainly above the bound: the test passes this check;
* a file that is plain throughout and gives no more than the bound in all: the test is sent back;
* everything else is a question for the review of the test. It is never counted, in either direction.

Trusted: the approved criterion and the text of the test, read by asmh/verify/test_plain.py and never run. Known limits: that the candidate
keeps what it is given, and that a sent number leads to a result above the bound, is not visible here; the assertion on the answer (the
``values`` check) and the test's run show it."""
from __future__ import annotations

import ast
import math
import re
import urllib.parse
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from asmh.verify.test_plain import Answer, Bound, Mix, Plain, Req, Sym, Unclear, loaded, looped

_WORDS = re.compile(r"[a-z]{2,}")
_NUMBER = re.compile(r"\s*[-+]?\d{1,30}(?:\.\d{1,30})?\s*%?\s*")
_IDENTITY = re.compile(r"(?:^|_)(?:id|uuid|key|slug)$|[a-z]I[dD]$", re.I)
_ADD = frozenset({"add", "create", "new", "insert", "append"})
_SHOW = frozenset({"list", "ls", "show", "all", "search", "find"})
_PAGING = {"limit": None, "per_page": None, "page_size": None, "size": None, "sort": None, "order": None, "page": 1, "offset": 0}


def _stem(w: str) -> str:
    return re.sub(r"(?:ies|es|s|y)$", "", w)


def _means(key: str, words: set[str]) -> bool:
    """Whether the name of a field is a word of the bound's sentence: ``title`` in "each title is cut to 80 characters"."""
    return any(_stem(w) in words for w in _WORDS.findall(re.sub(r"(?<=[a-z])(?=[A-Z])", " ", key).lower()) if len(w) > 2)


def _address(r: Req) -> tuple[tuple, dict[str, Any]]:
    """An address without its query, and the query."""
    parts = r.target.parts if isinstance(r.target, Mix) else (r.target,)
    route: list[Any] = []
    query: dict[str, Any] = {}
    for i, p in enumerate(parts):
        if isinstance(p, str) and "?" in p:
            head, _q, tail = p.partition("?")
            route.append(head)
            # an unknown value stands for itself between two texts
            marks = [q if isinstance(q, str) else f"\0{n}\0" for n, q in enumerate(parts)]
            for k, v in urllib.parse.parse_qsl(tail + "".join(marks[i + 1:]), keep_blank_values=True):
                m = re.fullmatch(r"\0(\d+)\0", v)
                query[k] = parts[int(m[1])] if m else Sym(v) if "\0" in v else v
            break
        route.append(p)
    if route and isinstance(route[-1], str):
        route[-1] = route[-1].rstrip("/")
    more = r.others.get("params")
    return tuple(x for x in route if x != ""), {**query, **(more if isinstance(more, dict) else {})}


def _body(r: Req) -> Any:
    return loaded(r.body) if isinstance(r.body, str) else r.body


def _sender(r: Req) -> dict[str, Any]:
    """Who sends it: headers, sign-in, cookies, environment and working directory."""
    return {k: v for k, v in r.others.items() if k != "params"}


def _reads(made: Req, read: Req) -> bool:
    """Whether ``read`` surely shows the place where ``made`` puts its things."""
    if made.kind != read.kind or read.count != 1 or read.looped or _sender(made) != _sender(read):
        return False
    if made.kind == "cli":
        a, b = _command(made, _ADD), _command(read, _SHOW)
        return a is not None and b is not None and a[0] == b[0] and not b[1]
    (to, _), (at, query) = _address(made), _address(read)
    if read.method != "GET" or read.body is not None or to != at:
        return False
    sent = " ".join(_known(v) for v in _body(made).values()) if isinstance(_body(made), dict) else ""
    return all((_PAGING[k] is None or str(v) == str(_PAGING[k])) if k in _PAGING else isinstance(v, str) and bool(v) and v in sent for k, v in query.items())


def _known(v: Any) -> str:
    """The part of a value that every round sends."""
    return v if isinstance(v, str) else " ".join(p for p in v.parts if isinstance(p, str)) if isinstance(v, Mix) else str(v) if isinstance(v, (int, float)) else ""


def _command(r: Req, verbs: frozenset[str]) -> tuple[list[Any], list[Any]] | None:
    """(the words before the sub-command, those after it) when the command has exactly one word of ``verbs`` and no other sub-command known here."""
    at = [i for i, w in enumerate(r.target) if isinstance(w, str) and w in _ADD | _SHOW]
    return (r.target[:at[0]], r.target[at[0] + 1:]) if len(at) == 1 and r.target[at[0]] in verbs else None


def _one_object(r: Req) -> bool:
    """One request that gives one new thing: a JSON object or form sent with POST, or one add command with a text."""
    if r.kind == "cli":
        got = _command(r, _ADD)
        return got is not None and bool(got[1]) and not any(isinstance(w, str) and w.startswith("-") for w in got[1]) and "input" not in r.others
    body = _body(r)
    return (r.method == "POST" and isinstance(body, dict) and bool(body) and not looped(r.target) and not _address(r)[1]
            and not any(_IDENTITY.search(k) and not looped(v) for k, v in body.items()))


def _values(b: Bound, limit: float, strict: bool) -> bool:
    near = (limit, limit - 1) if strict else (limit,)
    return any(v in near if isinstance(v, (int, float)) else len(v) in near for v in b.values)


def _fields(r: Req, kind: Callable[[Any], bool]) -> dict[str, Any] | None:
    """The fields of the request with a value of this kind; None when it holds more than plain fields."""
    if r.kind == "cli":
        got = _command(r, _ADD)
        return {str(i): w for i, w in enumerate(got[1])} if got and _one_object(r) else None
    body, query = _body(r), _address(r)[1]
    if not isinstance(body, (dict, type(None))) or any(isinstance(v, (dict, list, tuple)) for v in (body or {}).values()):
        return None
    return {k: v for k, v in {**query, **(body or {})}.items() if kind(v) and not _IDENTITY.search(k)}


def _the(fields: dict[str, Any] | None, words: set[str]) -> Any:
    """The value the criterion means: of the one field it names, or of the only field there is."""
    named = [k for k in fields or () if _means(k, words)]
    pick = named or list(fields or ())
    return fields[pick[0]] if fields and len(pick) == 1 else None


def _size(v: Any) -> tuple[float, float]:
    """The length of a text, at least and at most."""
    if isinstance(v, str):
        return len(v), len(v)
    if isinstance(v, Mix):
        got = [_size(p) for p in v.parts]
        return sum(a for a, _b in got), sum(b for _a, b in got)
    return 0, v.most if isinstance(v, Sym) else len(str(v)) if isinstance(v, (int, float, type(None))) else math.inf


def _number(v: Any) -> float | None:
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v)
    return float(v.strip(" %")) if isinstance(v, str) and _NUMBER.fullmatch(v) else None


def _above(kind: str, events: list[Any], over: Callable[[float], bool], words: set[str], limit: float, strict: bool) -> bool:
    """Whether one test function has the certain form for this bound."""
    for i, b in enumerate(events):
        if not isinstance(b, Bound) or b.looped or len(b.reqs) != 1 or not _values(b, limit, strict):
            continue
        sent = [e for e in events[:i] if isinstance(e, Req)]
        read = b.reqs[0]
        at = sent.index(read)
        if kind == "THINGS":
            made = sent[at - 1] if at else None
            if made and made.ok and made.looped and made.direct and _one_object(made) and _reads(made, read) and over(made.count) \
                    and not (at > 1 and sent[at - 2].looped and sent[at - 2].round == made.round):
                return True
            continue
        made = read if kind == "AMOUNT" and read.method == "GET" and _address(read)[1] or read.method in ("POST", "PUT", "PATCH") else sent[at - 1] if at else None
        if made is None or not made.ok or not (made is read or _reads(made, read)):
            continue
        if kind == "SIZE":
            v = _the(_fields(made, lambda x: isinstance(x, (str, Mix, Sym, Answer))), words)
            if v is not None and over(_size(v)[0]):
                return True
        elif (n := _number(_the(_fields(made, lambda x: _number(x) is not None or isinstance(x, (Sym, Mix, Answer))), words))) is not None and over(n):
            return True
    return False


def _in_all(kind: str, events: list[Any]) -> float:
    """The most a plain test function gives the candidate for a bound of this kind; infinite when that is not certain."""
    total = 0.0
    for r in events:
        if not isinstance(r, Req):
            continue
        fields = _fields(r, lambda _x: True)
        if kind == "THINGS":
            if r.kind == "cli" and _command(r, _SHOW):
                continue
            if r.method in ("GET", "HEAD", "DELETE"):
                total = max(total, *(_number(v) or 0 for v in fields.values())) if fields else total      # "?count=25" may make 25
                continue
            if fields is None or r.kind == "http" and not fields or any(isinstance(v, str) and "\n" in v for v in fields.values()):
                return math.inf
            total = max(total + r.count, *(_number(v) or 0 for v in fields.values())) if fields else total + r.count
        elif r.kind == "cli" and _command(r, _SHOW) or r.method in ("GET", "DELETE", "HEAD") and not fields and fields is not None:
            continue
        elif fields is None or any(isinstance(v, Answer) for v in fields.values()):
            return math.inf
        elif kind == "SIZE":
            total = max(total, *(_size(v)[1] for v in fields.values())) if fields else total
        else:
            numbers = [_number(v) for v in fields.values()]
            if any(n is None and not isinstance(v, (str, bool, type(None))) for n, v in zip(numbers, fields.values())):
                return math.inf
            total += r.count * math.prod(max(abs(n), 1) for n in numbers if n is not None) if any(n is not None for n in numbers) else 0
    return total


_FORM = ("one loop in the test function with its number written there (`for i in range({n}):`), in it one POST of one JSON object with its 2xx status asserted "
         "(or one add command with exit code 0 asserted), then at once the GET of the same address (the list command) with the bound asserted on its answer")
_ONE = ("one request in the test function with {what} written there, in the field the criterion names or the only such field, its 2xx status asserted, "
        "then the bound asserted on its answer or on that of the GET of the same address right after it")
_KINDS = {
    "THINGS": ("create {n} or more of them", _FORM),
    "SIZE": ("send a text of {more} {limit}", _ONE.replace("{what}", "a text of {more} {limit} characters")),
    "AMOUNT": ("send a number whose result would be {more} {limit}", _ONE.replace("{what}", "a number whose result would be {more} {limit}")),
}


def _how(c: Mapping[str, Any]) -> tuple[str, str]:
    """(what exceeds the capacity, the form of it that leaves no question)"""
    limit, strict = c["limit"], bool(c.get("strict"))
    do, form = (x.format(n=limit if strict else limit + 1, more="at least" if strict else "more than", limit=limit)
                for x in _KINDS.get(c["kind"], _KINDS["AMOUNT"]))
    return do, form


def not_exceeded(tree: ast.Module, capacities: Iterable[Mapping[str, Any]], unread: list[str] | None = None) -> list[str]:
    """The capacities (output_capacities) whose excess the test does not create, each said as what to add. ``unread`` receives, for the
    review of the test, those for which it is not certain, each with the form that leaves no question."""
    caps = list(capacities)
    if not caps:
        return []
    said: list[list[Any]] = []
    try:
        file = Plain(tree)
        why = file.extra or file.unread or ("" if file.tests else "no test function at the top of the file")
    except (Unclear, RecursionError) as e:
        file, why = None, str(e) or "too deeply nested"
    for test in file.tests if file else ():
        try:
            said.append(file.read(test))
        except (Unclear, RecursionError) as e:
            why = why or str(e) or "too deeply nested"
    out = []
    for c in caps:
        kind = c["kind"] if c["kind"] in _KINDS else "AMOUNT"
        limit, strict = c["limit"], bool(c.get("strict"))
        words = {_stem(w) for w in _WORDS.findall(str(c["text"]).lower())}

        def over(n: float, at: float = limit, incl: bool = strict) -> bool:
            return n >= at if incl else n > at
        if file and not file.extra and any(_above(kind, events, over, words, limit, strict) for events in said):
            continue
        do, form = _how(c)
        amounts = [_in_all(kind, events) for events in said]
        if not why and not over(max(amounts, default=0) if kind == "SIZE" else sum(amounts)):
            out.append(f"\"{c['text']}\": {do}: {form}")
        elif unread is not None:
            unread.append(f"\"{c['text']}\": it is not certain that the test would exceed the bound ({why or 'its requests do not have the one plain form'}). "
                          f"Certain is only: {form}")
    return out


def not_exceeded_by(made: Mapping[str, float], capacities: Iterable[Mapping[str, Any]]) -> list[str]:
    """The same for a test that is data (asmh.verify.testhost_tests.spec_amounts): it states the most things, the longest text and the
    largest number it sends, so nothing is left to follow or to ask."""
    out = []
    for c in capacities:
        n = max(made["AMOUNT"], made["THINGS"]) if c["kind"] not in ("THINGS", "SIZE") else made[c["kind"]]
        if not (n >= c["limit"] if c.get("strict") else n > c["limit"]):
            out.append(f"\"{c['text']}\": {_how(c)[0]}, then assert the bound on the answer")
    return out


__all__ = ["not_exceeded", "not_exceeded_by"]
