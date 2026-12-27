"""SW1-01 (owner, Dec 27 2026): the test of an output capacity ("the list has at most 20 notes") creates what would exceed it.

"An output capacity need not invent a rejection response, but the boundary and conditions that would otherwise exceed it must
be tested." The bound itself is a value of the Then, so the ``values`` check demands it on the candidate's answer. This module
decides whether the test makes MORE than the bound: more things, a longer text, or a larger number. Which bounds are capacities is
asmh/req/constraints.output_capacities, from the approved criterion; the test's author writes neither the criterion nor this check.

Only what is CERTAIN counts (V-XB-01, V-XB-02): what the test gives the candidate on every way through one run of it, with amounts the file
states (asmh/verify/test_follow.py follows the test, statement by statement). There are three answers and no estimate:

* a certain amount above the bound: the test passes this check;
* nothing that could be above it: the test is sent back;
* everything else (an amount of another module, a loop that ends on an answer, a product or a sum of numbers, things that may be of the
  same kind): not read, a question for the review of the test.

Certain are: things made by the same request (method and path; the same subcommand, table or function on the same object), the entries of
a list given in one call, the lines of a text given as a whole except one (a heading), one text, one number, price times quantity of one
entry and the sum over the entries of one request. Trusted: the approved criterion and the text of the test. Known limit: that the
candidate keeps what it is given, and that a long text or large number is the one the criterion means when no name in the request says so,
is not visible here; the assertion on the answer (the ``values`` check) and the test's run show it."""
from __future__ import annotations

import ast
import json
import math
import re
import urllib.parse
from collections.abc import Iterable, Mapping
from typing import Any

from asmh.verify.test_follow import Enough, Follower, Named, Sent, Unknown, text_of

_MAKES = frozenset({"POST", "PUT", "INSERT", "RUN", "RAW", "CALL"})
_QUANTITY = re.compile(r"(?:^|_)(?:q|qty|quantity|count|units?|pieces|nights|days|hours|times|number|num|n|copies|seats|tickets)$", re.I)
_NO_AMOUNT = re.compile(r"(?:^|_)(?:id|ids|uuid|port|year|date|time|at|on|timeout|status|code|zip|postcode|phone|page|offset|version|lat|lon|seed)$", re.I)
_NUMBER = re.compile(r"\s*[-+]?\d{1,30}(?:\.\d{1,30})?\s*%?\s*")
_WORDS = re.compile(r"[a-z]{2,}")
_INF = math.inf


class _Leaf:
    """A text or number of a request, with the name of its field."""
    __slots__ = ("key", "value", "group")

    def __init__(self, key: str, value: Any, group: int):
        self.key, self.value, self.group = key, value, group


def _content(v: Any) -> Any:
    """What a serialised value holds: JSON, a form, bytes."""
    if isinstance(v, Unknown):
        return _content(v.value) if v.value is not None else v
    if isinstance(v, (bytes, bytearray)):
        v = v.decode("utf-8", "replace")
    if isinstance(v, str) and v[:1] in ("{", "[", '"'):
        try:
            return json.loads(v)
        except (ValueError, RecursionError):
            return v
    if isinstance(v, str) and "\n" not in v and re.match(r"[\w.\[\]-]{1,60}=[^=\s]*(?:&[\w.\[\]-]{1,60}=|$)", v):
        return dict(urllib.parse.parse_qsl(v, keep_blank_values=True))
    return v


def _query(path: Any) -> dict[str, str]:
    return dict(urllib.parse.parse_qsl(text_of(path).partition("?")[2], keep_blank_values=True))


def _leaves(e: Sent) -> list[_Leaf]:
    out: list[_Leaf] = []
    groups = [0]

    def walk(v: Any, key: str, group: int, deep: int = 0) -> None:
        if deep > 30 or len(out) > 50_000 or isinstance(v, Named):
            return
        if deep == 0:
            v = _content(v)
        if isinstance(v, dict):
            groups[0] += 1
            mine = groups[0]
            for k, x in v.items():
                walk(x, str(k), mine, deep + 1)
        elif isinstance(v, (list, tuple, set, frozenset, range)):
            for x in v:
                walk(x, key, group, deep + 1)
        elif v is not None and not isinstance(v, bool):
            out.append(_Leaf(key, v, group))
    for v in e.payload:
        walk(v, "", 0)
    if e.name == "http":
        walk(_query(e.path), "", 0)
        out += [_Leaf("", s, -1) for s in urllib.parse.unquote(_route(e.path)[0]).split("/") if s and "\0" not in s]
    return out


def _route(path: Any) -> tuple[str, str]:
    """A request's path without the address, once exactly (two unknown ids differ) and once as a pattern (they may be the same)."""
    def piece(p: Any, first: bool) -> str:
        if isinstance(p, str):
            return p
        return "\0" if first and isinstance(p, Unknown) and p.kind == "RUNNER" else f"\0{id(p)}\0"
    if isinstance(path, Unknown):
        text = "".join(piece(p, i == 0) for i, p in enumerate(path.parts)) if path.parts else piece(path, False)
    else:
        text = text_of(path)
    text = re.sub(r"^\0(?=/)|^[a-z]{2,6}://[^/]*", "", text).partition("?")[0].rstrip("/")
    return text, re.sub(r"\0\d*\0?|(?<=/)(?:\d+|[0-9a-f-]{32,36})(?=/|$)", "*", text)


def _entries(v: Any, words: set[str]) -> tuple[float, float, str]:
    """How many things one value given to the candidate surely holds, how many it may hold, and what is not known about it."""
    held = v.value if isinstance(v, Unknown) else None
    if isinstance(v, Unknown) and held is None:
        return 0, _INF if v.kind == "FILE" else 0, v.why
    c = _content(v)
    more = isinstance(v, Unknown) and isinstance(held, list)                  # the known entries of a longer list
    if isinstance(c, (list, tuple, set, frozenset, range)):
        return len(c), _INF if more else len(c), v.why if isinstance(v, Unknown) else ""
    if isinstance(c, dict):
        sure = may = 0.0
        for k, x in c.items():
            if isinstance(x, Unknown) and isinstance(x.value, list) or isinstance(x, (list, tuple)):
                n, m, _why = _entries(x, words)
                may = max(may, m)
                sure = max(sure, n if _means(str(k), words) else 0)
            elif isinstance(x, str) and x.count("\n"):
                may = max(may, len(x.split("\n")))
        return sure, may, ""
    if isinstance(c, str):
        n = sum(1 for x in c.splitlines() if x.strip())
        return n - 1 if n > 1 else 0, n if n > 1 else 0, ""
    return 0, 0, ""


def _stem(w: str) -> str:
    return re.sub(r"(?:ies|es|s|y)$", "", w)


def _means(key: str, words: set[str]) -> bool:
    """Whether the name of a field is a word of the bound's sentence: ``title`` in "each title is cut to 80 characters"."""
    return any(_stem(w) in words for w in _WORDS.findall(re.sub(r"(?<=[a-z])(?=[A-Z])", " ", key).lower()) if len(w) > 2)


class _Said:
    """What one run of a test says about one bound: ``ok``, or the questions it leaves (none: it stays below the bound)."""

    def __init__(self) -> None:
        self.ok = False
        self.open: list[str] = []


def _things(sent: list[Sent], over: Any, words: set[str]) -> _Said:
    out = _Said()
    live: dict[Any, float] = {}                               # surely there now, by the exact way they are made
    may: dict[Any, float] = {}                                # may be there, by the kind of way
    why: dict[Any, list[str]] = {}
    puts: set[str] = set()
    for e in sent:
        exact, loose = _route(e.path) if e.name == "http" else (str(e.path) if isinstance(e.path, str) else f"\0{id(e.path)}", "")
        what = e.payload[0].name if e.payload and isinstance(e.payload[0], Named) else ""
        if e.method == "DELETE":
            if e.certain:
                for k in list(live):
                    if k[0] == e.name and (k[2] == exact or not exact or e.name in ("run", "call")):
                        live[k] = 0 if e.name != "call" or k[2] == exact else live[k]
                    elif k[0] == "http" and exact.startswith(k[2] + "/"):
                        live[k] = max(live[k] - 1, 0)
                for k in list(may):
                    if e.name in ("http", "sql") and k[0] == e.name and k[2] == (loose or exact):
                        may[k] = 0
            continue
        entries = [_entries(v, words) for v in e.payload if not isinstance(v, Named)]
        if e.name in ("call",):                                # an object given to a function is no list of an unknown length
            entries = [(n, m if m < _INF or isinstance(v, Unknown) and v.value is not None else 0, w)
                       for (n, m, w), v in zip(entries, [v for v in e.payload if not isinstance(v, Named)])]
        n = max((x[0] for x in entries), default=0)
        m = max((x[1] for x in entries), default=0)
        asked = max((x[2] for x in entries if x[1] == m and x[2]), default="") if m > n else ""
        if e.certain and over(n):
            out.ok = True
            return out
        if e.method not in _MAKES:
            if e.method == "MAY" or m or e.name == "http" and any(_NUMBER.fullmatch(x) and over(float(x.strip(" %"))) for x in _query(e.path).values()):
                key: Any = (e.name, e.method, what or loose or exact)
                m = max(m, e.most, *(float(x.strip(" %")) for x in _query(e.path).values() if _NUMBER.fullmatch(x))) if e.method != "PATCH" else m
                may[key] = may.get(key, 0) + m if e.method == "MAY" else max(may.get(key, 0), m)
                why.setdefault(key, []).append(asked or (e.why if e.method == "MAY" else loose or exact or what))
            continue
        if e.method == "PUT":                                  # the same place twice is one thing; the place of an answer is there already
            if re.search(r"\0\d+\0$", exact) or exact in puts and not (e.most > 1 or m):
                continue
            puts.add(exact)
            exact, loose = exact.rpartition("/")[0], loose.rpartition("/")[0]
        k = (e.name, e.method, exact, what)
        if e.certain:
            live[k] = live.get(k, 0) + max(n + 1 if e.method == "RAW" and n else n, 1)
            if over(live[k] - (e.method == "RAW")):
                out.ok = True
                return out
        key = (e.name, "", (loose or exact) if e.name in ("http", "sql") else what if e.name == "call" else "")
        may[key] = may.get(key, 0) + max(e.most, m, 1)
        if not e.certain or e.most > 1 or asked:
            why.setdefault(key, []).insert(0, asked or e.why)
        else:
            why.setdefault(key, []).append(text_of(e.path).replace("\0", "...") or what or e.name)
    for key, n in may.items():
        n += sum(v for k, v in may.items() if k[0] == key[0] == "http" and k[2].startswith(key[2] + "/") and "*" not in k[2])
        if over(n):
            out.open += why.get(key, [])[:3]
    return out


def _texts(sent: list[Sent], over: Any, words: set[str]) -> _Said:
    out = _Said()
    found = [(e, x) for e in sent if e.method != "DELETE" for x in _leaves(e) if not isinstance(x.value, (int, float))]
    named = [(e, x) for e, x in found if _means(x.key, words)]
    for e, x in named or found:
        v = x.value
        size = v.least if isinstance(v, Unknown) else len(text_of(v))
        if over(size) and e.certain:
            out.ok = True
            return out
        if over(size):
            out.open.append(e.why)
        elif isinstance(v, Unknown) and (v.kind == "FILE" or any(over(len(text_of(w))) for w in v.either)):
            out.open.append(v.why)
    return out


def _amount(v: Any) -> tuple[float, float, str]:
    """A number surely, at most, and what is not known about it."""
    if isinstance(v, Unknown):
        most = _INF if v.kind == "FILE" and not v.either else max((_amount(w)[1] for w in v.either), default=v.least)
        return v.least if not v.parts and v.kind != "ANSWER" else 0, most if v.kind != "ANSWER" else 0, v.why
    if isinstance(v, str):
        n = float(v.strip(" %")) if _NUMBER.fullmatch(v) else 0
        return n, n, ""
    try:
        n = float(v)
    except (TypeError, ValueError, OverflowError):
        return 0, 0, ""
    return n, n, ""


def _numbers(sent: list[Sent], over: Any, words: set[str]) -> _Said:
    out = _Said()
    total = made = 0.0
    for e in sent:
        if e.method == "DELETE":
            continue
        made += e.most if e.method in _MAKES else 0
        groups: dict[int, list[tuple[str, float, float, str]]] = {}
        for x in _leaves(e):
            if _NO_AMOUNT.search(x.key):
                continue
            values = x.value.split() if x.key == "" and isinstance(x.value, str) and x.group == 0 and len(x.value) < 10_000 else [x.value]
            for w in values:
                got = _amount(w)
                if got[1] > 0:
                    groups.setdefault(x.group, []).append((x.key, *got))
        sure = may = 0.0
        ask = ""
        for g, numbers in groups.items():
            top = max(n for _k, n, _m, _w in numbers) if g >= 0 else 0
            if g > 0 and len(numbers) == 2 and any(_QUANTITY.search(k) for k, *_ in numbers):
                top = max(top, numbers[0][1] * numbers[1][1])                    # price times quantity
            sure = sure + top if g > 0 else max(sure, top)
            may += math.prod(max(m, 1) for _k, _n, m, _w in numbers)
            ask = ask or next((w for _k, n, m, w in numbers if m > n and w), "")
        total += max(may, sure)
        if e.certain and over(sure):
            out.ok = True
            return out
        if over(may) or over(sure):
            out.open.append(ask or (e.why if not e.certain else text_of(e.path).replace("\0", "...") or e.name))
        if e.most == _INF and may:
            total = _INF
            out.open.append(e.why)
    if not out.open and (over(total) or over(made)):
        out.open.append("the sum of what is sent")
    return out


_KINDS = {
    "THINGS": (_things, "create {n} or more of them (in a loop, for example)", "how often \"{}\" repeats"),
    "SIZE": (_texts, "send a text of {more} {limit}", "how long \"{}\" is"),
    "AMOUNT": (_numbers, "send numbers whose result would be {more} {limit}", "how large \"{}\" is"),
}


def _missing(c: Mapping[str, Any], do: str) -> str:
    more, limit = "at least" if c.get("strict") else "more than", c["limit"]
    return f"\"{c['text']}\": {do.format(n=limit if c.get('strict') else limit + 1, more=more, limit=limit)}, then assert the bound on the answer"


def not_exceeded(tree: ast.Module, capacities: Iterable[Mapping[str, Any]], unread: list[str] | None = None) -> list[str]:
    """The capacities (output_capacities) whose excess the test does not create, each said as what to add. ``unread`` receives, for the
    review of the test, what could not be read and may exceed one: such a test is not sent back by this check."""
    open_caps = {i: c for i, c in enumerate(capacities)}
    if not open_caps:
        return []
    asked: dict[int, list[str]] = {i: [] for i in open_caps}
    of = {i: (_KINDS.get(c["kind"], _KINDS["AMOUNT"]), {_stem(w) for w in _WORDS.findall(str(c["text"]).lower())},
              (lambda n, at=c["limit"]: n >= at) if c.get("strict") else (lambda n, at=c["limit"]: n > at)) for i, c in open_caps.items()}

    def judge(sent: list[Sent], last: bool = False) -> None:
        for i in list(open_caps):
            (read, _do, _ask), words, over = of[i]
            said = read(sent, over, words)
            if said.ok:
                del open_caps[i]
            elif last:
                asked[i] += said.open
        if not open_caps:
            raise Enough()
    f = Follower(tree, judge)
    try:
        for sent in f.runs():
            judge(sent, last=True)
    except Enough:
        return []
    out = []
    for i, c in open_caps.items():
        (_read, do, ask), _words, _over = of[i]
        questions = [ask.format(w) for w in dict.fromkeys(asked[i])] + (["what the test does in all: it is too long to follow"] if f.cut else [])
        if questions:
            if unread is not None:
                unread += [f"\"{c['text']}\": {q}" for q in questions[:5]]
            continue
        out.append(_missing(c, do))
    return out


def not_exceeded_by(made: Mapping[str, float], capacities: Iterable[Mapping[str, Any]]) -> list[str]:
    """The same for a test that is data (asmh.verify.testhost_tests.spec_amounts): it states the most things, the longest text and the
    largest number it sends, so nothing is left to follow or to ask."""
    out = []
    for c in capacities:
        n = max(made["AMOUNT"], made["THINGS"]) if c["kind"] not in ("THINGS", "SIZE") else made[c["kind"]]
        if not (n >= c["limit"] if c.get("strict") else n > c["limit"]):
            out.append(_missing(c, _KINDS.get(c["kind"], _KINDS["AMOUNT"])[1]))
    return out


__all__ = ["not_exceeded", "not_exceeded_by"]
