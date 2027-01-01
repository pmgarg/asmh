"""What the verifier observed of a candidate's behaviour (S2.7.5; FR-DT-07; LLD C18.6).

A protected test that passes says that its own assertions held. Whether the states, the messages or the time limit the
design's obligation names were really seen is decided here, by the controller, from what its own black-box driver
container recorded while the test drove the candidate's service: every HTTP exchange with the candidate in order (test,
method, path, status, start, duration, bounded JSON answer). The precedent is CR-0022 (the controller's own listing of
the working directory joins the test's result).

What a design states, and where (test obligation contract of the design compilation, K5):

* ``expected.state_changes`` ["DRAFT -> SUBMITTED -> APPROVED"]: a TRANSITION_SEQUENCE. States are read from the ``state``
  or ``status`` (or ``*_state`` / ``*_status``) field of successful JSON answers, per thing (:func:`observed_paths`): the
  collections and ids that lead to it, its id being ``id`` or ``uuid``, or ``order_id`` below a path that names orders;
  without one, the known thing its path names, or the one resource a GET reads. One answer gives one thing one state, so a
  transition always needs two exchanges, and the state of an object nobody can name is no observation. A test may look at several
  things; the machine's other transitions (:func:`with_machine`) say which orders of states are right for them;
* ``sequence`` of two or more steps that all read "VERB /path" (with "-> 201" for the answer's status), or that all read
  "SEND <message>" (with "-> <answer>": the product's own TCP protocol, S2.4.4): a MESSAGE_SEQUENCE. A sequence in prose
  is not executable and is no expectation. All steps are about one thing: a ``{name}`` of the paths is one value, what a create
  answers is the thing below it, and an id a request names in its query or body is one value too (:func:`_bound`); messages agree in
  every argument two of them both have (:func:`_same`). Where a protocol's messages have different arguments by design, the steps name
  them ("SEND ATTACH {ue} -> CHALLENGE", "SEND AUTH {res} -> OK"): the same name is one value. The compiler writes these names itself
  when the messages' fields differ (:func:`with_arguments`); a fixed argument stands as it is ("SEND HELLO v1 -> OK");
* both a state path and one "SEND <message> -> <answer>" per transition of it: the transitions of a machine that is driven
  over the wire. The wire shows no state: a transition is seen when its message was answered as the design says;
* ``sequence`` steps "FLOW POST /orders#amount -> GET /ledger#amount": a DATA_FLOW_ASSERTION. What the first operation was
  given (or answered) in the field is read back from the field of a later answer of the second one, in the same test, and a
  reading before the first operation did not show it;
* ``sequence`` steps "CONCURRENT 2 POST /seats/{id}/book -> 1x201 1x409": an INTERLEAVING. In every round of so many
  requests to one path that all overlap in time, exactly these answers come back. At least MIN_ROUNDS rounds must be seen, a request without an answer breaks
  its round, and a round of another size decides nothing. A
  round is one schedule as the machine happened to run it; the schedules are sampled, not enumerated;
* ``timing.max_ms``: a TIMING_BOUND over the answers of the sequence's last step that have its status, or of the operation that
  triggers the obligation when the sequence is prose. A limit whose message the design does not name is not checked. The verdict
  here is raw; the verifier replaces it by the calibrated one (:mod:`asmh.verify.http_timing`), or by UNKNOWN without a calibration.

:func:`judge` gives PASS, FAIL or UNKNOWN for each. UNKNOWN is never evidence of behaviour: no recording (an executor
without an observer, a driver that was killed, a test that talks neither HTTP nor text lines on the candidate's port), a state or a message that was never seen,
an ambiguous answer. A FAIL (a state seen before the one it must follow, a message answered otherwise, a slow answer)
turns the obligation's PASS into a FAIL.

Trust: the recorder runs in the driver container, next to the protected test (the controller's, admitted by review) and
without any candidate code; the candidate can only send answers. A candidate that lies in its answers about its own state
is outside what a black-box observation can show (a test's assertions have the same limit). In-process tests have no
recorder (they run in the candidate's process), so their obligations are never behaviourally observed.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import parse_qsl, unquote, urlencode

from asmh.core.api import record_digest
from asmh.thread.api import trace_behaviour as TB
from asmh.verify.jcs_values import encode

MAX_EXCHANGES = 2000
MAX_BODY = 65536
MAX_LATENCIES = 500
MAX_RECORD = 8 * 1024 * 1024
MAX_FRAMES = 4000                       # reads and writes on the candidate's port that are not HTTP
MAX_WIRE = 512 * 1024
RECORD_FILE = "observed.json"
KINDS = ("TRANSITION_SEQUENCE", "MESSAGE_SEQUENCE", "DATA_FLOW_ASSERTION", "INTERLEAVING", "TIMING_BOUND")
MIN_ROUNDS = 5                          # rounds of overlapping requests an INTERLEAVING needs
_STEP = re.compile(r"^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/\S*)(?:\s*->\s*(\d{3}))?\s*$")
_SEND = re.compile(r"^\s*SEND\s+(\S+(?: \S+)*?)(?:\s*->\s*(\S+(?: \S+)*))?\s*$")
_VERB = r"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)"
_FLOW = re.compile(rf"^\s*FLOW\s+{_VERB}\s+(/[^\s#]*)#([\w.-]+)\s*->\s*{_VERB}\s+(/[^\s#]*)#([\w.-]+)\s*$")
_CONCURRENT = re.compile(rf"^\s*CONCURRENT\s+(\d+)\s+{_VERB}\s+(/\S*)\s*->\s*(\d+x\d{{3}}(?:[\s,]+\d+x\d{{3}})*)\s*$")
_STATE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*\Z")

# The recorder: patches http.client in the driver (urllib.request and every stdlib client use it), only for the
# candidate's host. It writes the record after the test session ended, over whatever stands at that path.
RECORDER = r'''
import http.client as _hc, io as _io, json as _json, os as _os, threading as _th, time as _time
_ex, _t0, _host = [], _time.monotonic(), _os.environ['ASMH_TARGET_HOST']
_pr, _gr, _rq, _lock = _hc.HTTPConnection.putrequest, _hc.HTTPConnection.getresponse, _hc.HTTPConnection.request, _th.Lock()
def _request(self, method, url, body=None, *a, **k):
    self._asmh_sent = None
    if isinstance(body, (str, bytes, bytearray)) and len(body) <= %(body)d:
        try:
            self._asmh_sent = _json.loads(body)
        except ValueError:
            pass
    return _rq(self, method, url, body, *a, **k)
def _putrequest(self, method, url, *a, **k):
    self._asmh = (str(method).upper(), str(url), _time.monotonic())
    return _pr(self, method, url, *a, **k)
def _getresponse(self, *a, **k):
    m = getattr(self, '_asmh', None)
    self._asmh = None
    sent, self._asmh_sent = getattr(self, '_asmh_sent', None), None
    row = None
    if m and self.host == _host:
        path = m[1].split('://', 1)[-1] if '://' in m[1] else m[1]
        path = '/' + path.split('/', 1)[-1] if '://' in m[1] else path
        row = {'n': 0, 'test': _os.environ.get('PYTEST_CURRENT_TEST', '').split(' ')[0][-200:], 'method': m[0],
               'path': path[:2000], 'start_ms': round((m[2] - _t0) * 1000, 3), 'status': None, 'ms': None, 'body': None,
               'sent': sent}
        with _lock:                                  # a test may send from several threads
            row['n'] = len(_ex)
            if len(_ex) < %(max)d:
                _ex.append(row)
            else:
                row = None
                _over.append(1)
    r = _gr(self, *a, **k)
    if row is not None:
        row['status'] = r.status
        kind = (r.getheader('Content-Type') or '').split(';')[0].strip().lower()
        js = kind == 'application/json' or kind.endswith('+json') or not kind and r.length
        # an answer that is not read here (a stream, a large one) is measured to its headers only, and says so
        row['whole'] = r.length == 0
        if m[0] != 'HEAD' and (js or r.length) and (r.length or 0) <= %(body)d:
            data = r.read()
            row['ms'] = round((_time.monotonic() - m[2]) * 1000, 3)
            r.fp, r.length, r.chunked = _io.BytesIO(data), len(data), False
            row['whole'] = True
            if js and len(data) <= %(body)d:
                try:
                    row['body'] = _json.loads(data)
                except ValueError:
                    pass
        else:                                        # its time ends with its body: at the last byte the test takes, or when it closes
            r._asmh = (row, m[2])
            if r.isclosed():
                _whole(r)
    return r
def _whole(r):
    got = r.__dict__.pop('_asmh', None)
    if got:
        got[0]['ms'] = round((_time.monotonic() - got[1]) * 1000, 3)
_cc = _hc.HTTPResponse._close_conn
def _close_conn(self):
    _cc(self)
    _whole(self)
_hc.HTTPResponse._close_conn = _close_conn
_over = []
# the product's own TCP protocol: what was written to and read from the candidate's port, in order, per connection
import socket as _so, weakref as _wr
_wire, _conns, _lost, _size = [], _wr.WeakKeyDictionary(), [], [0]
def _frame(sock, way, data):
    data = bytes(data)
    if not data or _lost:
        return
    c = _conns.get(sock)
    if c is None:
        try:
            peer = sock.getpeername()
            on = sock.family in (_so.AF_INET, _so.AF_INET6) and str(peer[1]) == _os.environ.get('ASMH_TARGET_PORT')
        except OSError:
            on = False
        _size.append(0)                              # one entry per connection: an id that is never used twice
        c = _conns[sock] = {'id': len(_size) - 2, 'on': on, 'sent': False}
    if way == 'S' and not c['sent']:
        c['sent'] = True
        if b' HTTP/1.' in data.split(b'\r\n', 1)[0]:
            c['on'] = False                          # recorded above, as an exchange
    if not c['on']:
        return
    _size[0] += len(data)
    if len(_wire) >= %(frames)d or _size[0] > %(wire)d:
        _lost.append(1)
        return
    _wire.append({'n': len(_wire), 'test': _os.environ.get('PYTEST_CURRENT_TEST', '').split(' ')[0][-200:], 'conn': c['id'],
                  'way': way, 'text': data.decode('utf-8', 'replace')})
_K = _so.socket
_send, _sendall, _recv, _recv_into = _K.send, _K.sendall, _K.recv, _K.recv_into
def _p_send(self, data, *a):
    n = _send(self, data, *a)
    _frame(self, 'S', memoryview(data).cast('B')[:n])
    return n
def _p_sendall(self, data, *a):
    r = _sendall(self, data, *a)
    _frame(self, 'S', memoryview(data).cast('B'))
    return r
def _p_recv(self, size, flags=0):
    d = _recv(self, size, flags)
    if not flags & _so.MSG_PEEK:
        _frame(self, 'R', d)
    return d
def _p_recv_into(self, buffer, nbytes=0, flags=0):
    n = _recv_into(self, buffer, nbytes, flags)
    if not flags & _so.MSG_PEEK:
        _frame(self, 'R', memoryview(buffer).cast('B')[:n])
    return n
_K.send, _K.sendall, _K.recv, _K.recv_into = _p_send, _p_sendall, _p_recv, _p_recv_into
_hc.HTTPConnection.putrequest, _hc.HTTPConnection.getresponse, _hc.HTTPConnection.request = _putrequest, _getresponse, _request
def _asmh_write():
    p = '/out/observed.json'
    if _os.path.lexists(p):
        _os.unlink(p)
    with open(p, 'x') as f:
        _json.dump({'format': 'asmh-exchanges/1', 'complete': not _over, 'exchanges': _ex,
                    'wire': None if _lost else _wire}, f)
''' % {"max": MAX_EXCHANGES, "body": MAX_BODY, "frames": MAX_FRAMES, "wire": MAX_WIRE}


def observing_boot(boot: str) -> str:
    """The driver's boot program with the recorder around its test session (the readiness probe is not recorded)."""
    tail = "import pytest\nsys.exit(pytest.main(sys.argv[1:]))\n"
    if not boot.endswith(tail):
        raise ValueError("the driver boot program has another shape: the recorder cannot be added")
    return boot[:-len(tail)] + RECORDER + "import pytest\n_rc = pytest.main(sys.argv[1:])\n_asmh_write()\nsys.exit(_rc)\n"


OBSERVER_DIGEST = record_digest({"recorder": RECORDER})


def read_record(text: str | None) -> list[dict] | None:
    """The recorded exchanges, or None when there is no whole, well-formed record (then nothing was observed)."""
    if not text or len(text) > MAX_RECORD:
        return None
    try:
        d = json.loads(text)
    except ValueError:
        return None
    if not isinstance(d, dict) or d.get("format") != "asmh-exchanges/1" or d.get("complete") is not True \
            or not isinstance(d.get("exchanges"), list):
        return None
    for n, x in enumerate(d["exchanges"]):
        if not isinstance(x, dict) or x.get("n") != n or not all(isinstance(x.get(k), str) for k in ("test", "method", "path")):
            return None
    return d["exchanges"]


def read_wire(text: str | None) -> list[dict] | None:
    """The same record's frames on the candidate's port that are not HTTP; None when there is no whole, well-formed list."""
    if read_record(text) is None:
        return None
    rows = json.loads(text).get("wire")
    if not isinstance(rows, list) or not all(
            isinstance(x, dict) and x.get("n") == n and isinstance(x.get("conn"), int) and x.get("way") in ("S", "R")
            and isinstance(x.get("test"), str) and isinstance(x.get("text"), str) for n, x in enumerate(rows)):
        return None
    return rows


# ------------------------------------------------------------------------------------------------ what a design states
def state_path(text: Any) -> list[str] | None:
    """"A -> B -> C" as states; None for anything else."""
    parts = [p.strip() for p in str(text).split("->")]
    return parts if len(parts) >= 2 and all(_STATE_NAME.match(p) for p in parts) else None


def message_steps(sequence: Any) -> list[dict] | None:
    """Two or more executable steps; None when any step is prose (then the sequence states no order to check)."""
    steps = []
    for s in sequence if isinstance(sequence, (list, tuple)) else ():
        m = _STEP.match(str(s))
        if m is None:
            return None
        steps.append({"method": m[1], "path": m[2]} | ({"status": m[3]} if m[3] else {}))
    return steps if len(steps) >= 2 else None


def wire_steps(sequence: Any) -> list[dict] | None:
    """One or more "SEND <message> -> <answer>" steps (the answer may be left out); None when any step reads otherwise."""
    ms = [_SEND.match(str(s)) for s in sequence] if isinstance(sequence, (list, tuple)) else []
    return [{"send": m[1]} | ({"answer": m[2]} if m[2] else {}) for m in ms] if ms and all(ms) else None


def flow_steps(sequence: Any) -> list[dict]:
    """The "FLOW <operation>#<field> -> <operation>#<field>" steps."""
    ms = [_FLOW.match(str(s)) for s in sequence] if isinstance(sequence, (list, tuple)) else []
    return [{"from": {"method": m[1], "path": m[2], "field": m[3]}, "to": {"method": m[4], "path": m[5], "field": m[6]}}
            for m in ms if m]


def concurrent_steps(sequence: Any) -> list[dict]:
    """The "CONCURRENT <n> <operation> -> <k>x<status> ..." steps whose answers add up to n, of two or more requests."""
    out = []
    for s in sequence if isinstance(sequence, (list, tuple)) else ():
        if m := _CONCURRENT.match(str(s)):
            answers = sorted(st for k, st in re.findall(r"(\d+)x(\d{3})", m[4]) for _ in range(min(int(k), MAX_EXCHANGES)))
            if len(answers) == int(m[1]) >= 2:
                out.append({"method": m[2], "path": m[3], "answers": answers})
    return out


def other_steps(sequence: Any) -> list:
    """The steps that are neither a FLOW nor a CONCURRENT step in checkable form."""
    return [s for s in sequence if not flow_steps([s]) and not concurrent_steps([s])] if isinstance(sequence, (list, tuple)) else []


def expectations(contract: Mapping[str, Any] | None) -> dict[str, dict]:
    """{obligation kind: what must be seen} as the contract states it in executable form."""
    c = contract or {}
    out: dict[str, dict] = {}
    changes = list((c.get("expected") or {}).get("state_changes") or ())
    paths = [state_path(x) for x in changes]
    if paths and all(paths):
        out["TRANSITION_SEQUENCE"] = {"paths": paths}
    sequence = other_steps(c.get("sequence"))
    if flows := flow_steps(c.get("sequence")):
        out["DATA_FLOW_ASSERTION"] = {"flows": flows}
    if together := concurrent_steps(c.get("sequence")):
        out["INTERLEAVING"] = {"rounds": together, "min_rounds": MIN_ROUNDS}
    wire = wire_steps(sequence)
    if wire and "TRANSITION_SEQUENCE" in out and all("answer" in s for s in wire) and [len(p) for p in paths] == [len(wire) + 1]:
        out["TRANSITION_SEQUENCE"]["taken_on"] = wire
    steps = wire if wire and len(wire) >= 2 else message_steps(sequence)
    if steps:
        out["MESSAGE_SEQUENCE"] = {"steps": steps}
    limit = (c.get("timing") or {}).get("max_ms")
    if isinstance(limit, (int, float)) and not isinstance(limit, bool) and math.isfinite(limit) and limit > 0:
        last = [_STEP.match(str(s)) for s in sequence[-1:]]
        on = {"method": last[0][1], "path": last[0][2]} | ({"status": last[0][3]} if last[0][3] else {}) if last and last[0] else None
        if on is None and not wire:                      # a sequence in prose: the operation that triggers the obligation
            t = _STEP.match(str((c.get("trigger") or {}).get("ref") or "")) if isinstance(c.get("trigger"), Mapping) else None
            on = {"method": t[1], "path": t[2]} | ({"status": t[3]} if t[3] else {}) if t else None
        out["TIMING_BOUND"] = {"max_ms": limit, "on": on}
    return out


def expectation_digest(contract: Mapping[str, Any] | None) -> str | None:
    e = expectations(contract)
    return record_digest(e) if e else None


# ------------------------------------------------------------------------------------------------ what was seen
def _path_matches(template: str, path: str) -> bool:
    a, b = template.split("?")[0].strip("/").split("/"), path.split("?")[0].strip("/").split("/")
    return len(a) == len(b) and all(x == y or (x[:1] in "{:<" and len(x) > 1 and y) for x, y in zip(a, b))


def _matches(step: Mapping[str, Any], x: Mapping[str, Any]) -> bool:
    return x["method"] == step["method"] and _path_matches(step["path"], x["path"])


def _answered_as(step: Mapping[str, Any], x: Mapping[str, Any]) -> bool:
    """The status the step states, or a success when it states none."""
    st = x.get("status")
    return isinstance(st, int) and (str(st) == step["status"] if "status" in step else 200 <= st < 300)


def _singular(segment: str) -> str:
    w = re.sub(r"[^a-z0-9]", "", segment.lower())
    return w[:-3] + "y" if w.endswith("ies") else w[:-1] if w.endswith("s") and not w.endswith("ss") else w


def _noun(segment: str) -> str:
    """A collection's name in the singular; an id stays as it is."""
    return _singular(segment) or segment if re.fullmatch(r"[A-Za-z][A-Za-z_-]*", segment) else segment


def _entity_id(o: Mapping[str, Any], nouns: Sequence[str]) -> str | None:
    """The id of the object itself: ``id`` or ``uuid``, or ``<noun>_id`` of the last thing its path names (never another id field:
    a customer's id is not the order's)."""
    keys = {re.sub(r"[^a-z0-9]", "", str(k).lower()): v for k, v in o.items()}
    for k in ("id", "uuid", *(n + "id" for n in reversed(nouns))):
        v = keys.get(k)
        if isinstance(v, (str, int)) and not isinstance(v, bool) and v != "":
            return str(v)
    return None


_STATE_FIELD = re.compile(r"(?:.*_)?(state|status)", re.I)
_ENVELOPE = frozenset({"content", "data", "entry", "item", "payload", "record", "response", "result", "row", "value"})
# what an answer about the same thing may say otherwise the next time
_VOLATILE = re.compile(r"(?i).*(?:_at|At|_on|time|timestamp)|(?:last_?)?(?:updated|modified|changed).*|version|revision|etag|message|detail")


# a number a thing may be known by when it has no id
_NUMBERS = ("number", "no", "ref", "reference", "slug")
_WHICHEVER = re.compile(r"(?i)(?:the_?)?(?:latest|last|newest|oldest|first|next|previous|random|any)")          # /orders/latest: another one each time
# query parameters that choose how much or in what form is shown, never which things
_SHOWING = re.compile(r"(?i)page.*|per_?page|limit|offset|size|count|sort.*|order_?by|cursor|fields|include|expand|embed|format|lang|locale|.*(?:state|status)")


def _own_states(o: Mapping[str, Any]) -> list[tuple[str, str]]:
    """(field, state) of every state field of an object; each field is a history of its own."""
    return [(str(k).lower(), v) for k, v in o.items() if isinstance(v, str) and _STATE_FIELD.fullmatch(str(k))]


def _query(path: str) -> list[tuple[str, str]]:
    """The parameters of a request that say which things it is about."""
    return sorted((k, v) for k, v in parse_qsl(path.partition("?")[2], keep_blank_values=True) if not _SHOWING.fullmatch(k))


def _norm(name: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def _things(method: str, path: str, status: int, body: Any, known: Iterable[tuple[str, ...]], sure: Iterable[tuple[str, ...]] = ()
            ) -> Iterable[tuple[tuple[str, ...], str, str, dict[str, Any] | None]]:
    """(address, state field, state, None or the other scalars) of every object of a JSON answer that carries one state field and
    whose place is known. An address is the collections and ids that lead to the thing (("order", "1"), ("order", "5", "line", "1")),
    so order 1, invoice 1 and line 1 of order 5 are three things. The scalars come with an object that names no id: it is the thing the
    path names, unless they show that another one was read (:func:`observed_paths`). An id read below a query (/lines?order=5) may be a
    number within what the query chose: the query is part of the address, unless the id is one of ``sure``, the addresses that a path
    or a create of the same test named."""
    chosen = _query(path) if method == "GET" else []
    segments = [p for p in path.split("?")[0].split("/") if p]
    ids = {a[-1] for a in known}
    where = tuple(s if s in ids else _noun(s) for s in segments)

    def about(rest: Sequence[str]) -> bool:
        """What follows the thing in the path is an operation on it (/submit) or its state, not a collection below it (/invoices)."""
        return not rest or len(rest) == 1 and (_STATE_FIELD.fullmatch(rest[0]) is not None or method != "GET" and status != 201
                                               and _noun(rest[0]) == rest[0].lower())

    def place(o: Mapping[str, Any], at: tuple[str, ...], top: bool) -> tuple[tuple[str, ...] | None, bool]:
        """(the object's address, whether it names its own id)"""
        i = _entity_id(o, at)
        if i is not None:
            if top and i in segments:                # the thing the path names, or what an operation on it answers
                n = max(k for k, s in enumerate(segments) if s == i)
                if n and about(segments[n + 1:]):
                    return (*where[:n - 1], _noun(segments[n - 1]), i), True
            own = {"id", "uuid", at[-1] + "id" if at else "id"}
            if chosen and (*at, i) not in sure and not any(_norm(k) in own and v == i for k, v in chosen):
                return (*at, "?" + urlencode(chosen), i), True
            return (*at, i), True
        if not top or any(re.search(r"(?:^|_)(?:uu)?id$|I[dD]$", str(k)) for k in o):
            return None, False
        for n in range(len(where), max(len(where) - 2, 0), -1):   # an operation on a known thing: /orders/1/submit
            if where[:n] in known and status != 201 and about(segments[n:]):
                return where[:n], False
        return (where if method == "GET" and "?" not in path else None), False

    def walk(v: Any, at: tuple[str, ...] | None, top: bool, single: bool, depth: int) -> Iterable:
        if depth > 6 or at is None:
            return
        if isinstance(v, list):
            for o in v[:500]:
                yield from walk(o, at, top, False, depth + 1)
            return
        if not isinstance(v, dict):
            return
        own, (mine, named) = _own_states(v), place(v, at, top)
        if not named and not single:                 # one of several that nobody can name
            mine = None
        for field, state in own if mine else ():
            yield mine, field, state, None if named else {
                str(k): x for k, x in v.items() if isinstance(x, (str, int, float, bool)) and not _STATE_FIELD.fullmatch(str(k))
                and not _VOLATILE.fullmatch(str(k))}
        # {"data": {..}}, {"orders": [..]}, {"status": "success", "data": {..}}: an envelope, not a thing
        wraps = top and not named and (not own or any(isinstance(x, (dict, list)) and _noun(str(k)) in _ENVELOPE for k, x in v.items()))
        for k, x in v.items():
            if not isinstance(x, (dict, list)):
                continue
            noun = _noun(str(k))
            if wraps and (noun in _ENVELOPE or noun in where):
                yield from walk(x, at, True, single, depth + 1)
            else:
                yield from walk(x, (*(at if wraps else mine or ()), noun) if wraps or mine else None, False, False, depth + 1)
    yield from walk(body, where, True, True, 0)


def observed_paths(exchanges: Sequence[Mapping[str, Any]], states: Iterable[str]) -> list[list[str]]:
    """Per test, thing and state field, the states its successful answers showed, in order, without repetitions. A thing is known by the
    collections and ids that lead to it (:func:`_things`), never by a bare id. An answer counts for it only when it shows it in exactly one
    state; a thing that was deleted ends, and the next one with its address is another. An object without an id is the thing its path
    names by an id of its own (/orders/7), or keeps one number; any other one (/orders/latest) only as long as nothing in its answers
    says that it is another one."""
    return [run for _, run in _histories(exchanges, states)]


def _histories(exchanges: Sequence[Mapping[str, Any]], states: Iterable[str]) -> list[tuple[tuple[str, str], list[str]]]:
    """((the collection the thing is of, its state field), its states) of :func:`observed_paths`."""
    names = {s.upper(): s for s in states}
    runs: dict[tuple, list[str]] = {}
    known: dict[str, set[tuple[str, ...]]] = {}
    ended: dict[tuple, int] = {}                             # (test, address) -> how many things of this address were deleted
    traits: dict[tuple, dict[str, Any]] = {}
    mixed: set[tuple] = set()
    sure = _sure(exchanges)
    for x in exchanges:
        if not isinstance(x.get("status"), int) or not 200 <= x["status"] < 300:
            continue
        test, there = x["test"], known.setdefault(x["test"], set())
        shown: dict[tuple, set[str]] = {}
        segments = [p for p in x["path"].split("?")[0].split("/") if p]
        created = set() if x["method"] != "POST" or x["status"] != 201 else {(*map(_noun, segments), i) for i in _made(
            x.get("body"), _noun(segments[-1]).lower())} if segments else set()
        for at in created & {k[1] for k in runs if k[0] == test}:        # made once more: the store was reset, or it is another one
            ended[(test, at)] = ended.get((test, at), 0) + 1
        for at, field, state, scalars in list(_things(x["method"], x["path"], x["status"], x.get("body"), there, sure.get(test, ()))):
            key = (test, at, ended.get((test, at), 0))
            if scalars is not None:
                again, before = key in traits, traits.setdefault(key, {})
                numbers = {n for k in _NUMBERS for n in (k, *(_norm(a) + k for a in at))}
                both = {k: before[k] == v for k, v in scalars.items() if k in before}
                same = [ok for k, ok in both.items() if _norm(k) in numbers]
                by_path = len(at) > 1 and re.search(r"\d", at[-1]) is not None
                if again and (not all(same) or not (same or by_path or _WHICHEVER.fullmatch(at[-1]) is None and all(both.values()))):
                    mixed.add(key)
                before.update(scalars)
            else:
                there.add(at)
            shown.setdefault((*key, field), set()).add(names.get(state.upper(), state))
        for key, seen in shown.items():
            run = runs.setdefault(key, [])
            if len(seen) == 1 and run[-1:] != list(seen):
                run.append(next(iter(seen)))
        if x["method"] == "POST" and segments and re.fullmatch(r"(?i)delete|remove|destroy|purge", segments[-1]):
            segments = segments[:-1]
        elif x["method"] != "DELETE":
            segments = []
        if segments:
            for at in {k[1] for k in runs if k[0] == test}:
                if len(at) >= len(segments) > 1 and all(a in (s, _noun(s)) for a, s in zip(at, segments)):    # and what is below it
                    ended[(test, at)] = ended.get((test, at), 0) + 1
    kind = lambda at: next((a for a in reversed(at[:-1]) if a[:1] != "?"), at[-1])                             # noqa: E731
    return [((kind(k[1]), k[3]), p) for k, p in runs.items() if k[:3] not in mixed and any(s in names.values() for s in p)]


def _sure(exchanges: Sequence[Mapping[str, Any]]) -> dict[str, set[tuple[str, ...]]]:
    """Per test, the addresses that a path without a query, or the answer to a create, named."""
    out: dict[str, set[tuple[str, ...]]] = {}
    for x in exchanges:
        if not isinstance(x.get("status"), int) or not 200 <= x["status"] < 300:
            continue
        seg = [p for p in x["path"].split("?")[0].split("/") if p]
        there = out.setdefault(x["test"], set())
        there.update((*map(_noun, seg[:n - 1]), seg[n - 1]) for n in range(2, len(seg) + 1))
        if x["method"] == "POST" and seg:
            there.update((*map(_noun, seg), i) for i in _made(x.get("body"), _noun(seg[-1]).lower()))
    return out


def _subsequence(a: Sequence[str], b: Sequence[str]) -> bool:
    it = iter(b)
    return all(x in it for x in a)


def _reaches(edges: Iterable[tuple[str, str]], a: str, b: str) -> bool:
    """The machine has a way from ``a`` to ``b``."""
    seen, todo = set(), [a]
    while todo:
        at = todo.pop()
        todo += [y for x, y in edges if x == at and y not in seen]
        seen |= {y for x, y in edges if x == at}
    return b in seen


def _transitions(paths: Sequence[Sequence[str]], exchanges: Sequence[Mapping[str, Any]], edges: Iterable[Sequence[str]] = ()) -> tuple[str, str]:
    """Every expected path must be seen consecutively in one entity's states. An entity that shows the states of the paths in an order no
    path allows is wrong (FAIL) when no entity shows the path it goes against, or when it is of the same collection as one that does and
    the design's machine (``edges``, where the contract carries them) has no way at all, also not over states nobody looked at, from one
    of its states to the next; otherwise it is another
    thing of the test (a user that stays suspended while the first one is reactivated) and says nothing. States that were skipped or not
    reached: UNKNOWN (a polled state can be missed)."""
    vocabulary = {s for p in paths for s in p}
    stated = ", ".join(" -> ".join(p) for p in paths)
    allowed = {(str(a), str(b)) for a, b in edges}
    allowed |= {x for p in paths for x in zip(p, p[1:])} if allowed else set()
    machine = {s for e in allowed for s in e}
    seen = _histories(exchanges, [*sorted(machine - vocabulary), *sorted(vocabulary)])
    hit: set[int] = set()
    subject: set[tuple[str, str]] = set()
    other: list[tuple[tuple[str, str], list[str]]] = []
    for kind, run in seen:
        steps = list(zip(run, run[1:]))
        mine = {n for n, p in enumerate(paths) if TB.check_transition_sequence(p, steps)["verdict"] == "PASS"}
        hit |= mine
        subject |= {kind} if mine else set()
        ours = [s for s in run if s in vocabulary]
        if not mine and len(ours) >= 2 and not any(_subsequence(ours, p) for p in paths):
            other.append((kind, run))
    missing = [p for n, p in enumerate(paths) if n not in hit]
    for kind, run in other:
        taken = [s for s in run if s in machine]
        none = [f"{a} -> {b}" for a, b in zip(taken, taken[1:]) if a != b and not _reaches(allowed, a, b)] if kind in subject or not hit else []
        if none or not hit or any(len(set(run) & set(p)) > 1 for p in missing):
            return "FAIL", f"observed states {run}, the design states {stated}" + (f" and its machine has no way {none[0]}" if none else "")
    if missing:
        return "UNKNOWN", f"not observed: {[' -> '.join(p) for p in missing]}; observed {[run for _, run in seen[:5]] or 'no state'}"
    return "PASS", f"observed {[' -> '.join(p) for p in paths]}"


_SELF_KEYS = ("id", "uuid", "number", "no", "code", "key", "ref", "reference", "slug", "name", "token", "handle")


def _made(body: Any, noun: str) -> set[str]:
    """What the answer to a create calls the new thing: its own id, number or name (never the id of another thing)."""
    objs = [body] if isinstance(body, dict) else []
    objs += [v for o in objs[:1] for k, v in o.items() if isinstance(v, dict) and (k.lower() in _ENVELOPE or _noun(k) == noun)]
    own = {*_SELF_KEYS, *(noun + k for k in _SELF_KEYS)}
    return {str(v) for o in objs for k, v in o.items() if re.sub(r"[^a-z0-9]", "", k.lower()) in own
            and isinstance(v, (str, int)) and not isinstance(v, bool) and v != ""}


def _segments(path: str) -> list[str]:
    return [unquote(p) for p in path.split("?")[0].strip("/").split("/")]


_ID_NAME = re.compile(r"(?i)(.+?)_?(?:uuid|guid|id|number|no|ref|reference)")
# who does something, not what it is done to: two steps on one thing may name two of them
_ACTORS = frozenset({"user", "actor", "author", "approver", "reviewer", "requester", "submitter", "owner", "member", "employee", "operator", "agent",
                     "sender", "caller", "client", "session", "tenant", "device", "request", "correlation", "trace", "idempotency", "message"})
_ACTOR_ID = re.compile(r"(.+?)(?:uuid|guid|id)")               # of a normalized field name
_ANY_NAME = frozenset({"id", "uuid", "guid", "key", "name", "number", "no", "code", "ref", "slug", "n", "i"})


def _fields(x: Mapping[str, Any]) -> tuple[dict[str, frozenset[str]], dict[str, frozenset[str]], dict[str, frozenset[str]]]:
    """({thing: ids} the request's query and body name, {field: values} of its other fields, {thing: ids} the answer names)."""
    ids: dict[str, set[str]] = {}
    other: dict[str, set[str]] = {}
    answered: dict[str, set[str]] = {}
    plain = lambda v: isinstance(v, (str, int, float)) and not isinstance(v, bool) and v != ""               # noqa: E731

    def read(o: Any, into: dict[str, set[str]], rest: dict[str, set[str]] | None) -> None:
        for k, v in o.items() if isinstance(o, dict) else ():
            m = _ID_NAME.fullmatch(str(k))
            if isinstance(v, dict) and plain(v.get("id")):
                k, v, m = f"{k}_id", v["id"], _ID_NAME.fullmatch(f"{k}_id")
            if not plain(v) or _COUNTER.fullmatch(str(k)):
                continue
            if m and _norm(m[1]) and _singular(m[1]) not in _ACTORS:
                into.setdefault(_singular(m[1]), set()).add(str(v))
            elif rest is not None:
                rest.setdefault(_norm(k), set()).add(str(v))
    read(x.get("sent"), ids, other)
    for k, v in _query(x["path"]):
        read({k: v}, ids, other)
    read(x.get("body"), answered, None)
    return tuple({k: frozenset(v) for k, v in d.items()} for d in (ids, other, answered))      # type: ignore[return-value]


def _bound(step: Mapping[str, Any], x: Mapping[str, Any], subject: Mapping[Any, frozenset[str]], rows: Sequence[Mapping[str, Any]]
           ) -> dict[Any, frozenset[str]] | None:
    """``subject`` with what this exchange adds. One value over all steps have: a ``{name}`` of the design's paths (``{id}`` and other
    names that say nothing are the id of their own collection), every place under the same collection, what a create answers for the
    steps below it, and the id of a thing (``order_id``, ``?order=1``, ``{"order": {"id": 1}}``) wherever a request names it. When no id
    links two requests, but they share other fields, at least one of these must agree; a ``user_id`` also agrees or not with the user
    another step made or addressed. None when the exchange is about something else."""
    out = dict(subject)
    template, path = _segments(step["path"]), _segments(x["path"])
    param = lambda a: a[:1] in ("{", ":", "<") and len(a) > 1                                               # noqa: E731
    below = lambda n: ("at", *("{}" if param(a) else a for a in template[:n]))                              # noqa: E731
    linked = [False]

    def differs(key: Any, values: frozenset[str]) -> bool:
        if not values or key not in subject:
            return False
        linked[0] = linked[0] or bool(values & subject[key])
        return not values & subject[key]

    nouns: dict[str, set[str]] = {}
    for n, (a, b) in enumerate(zip(template, path)):
        if not param(a):
            continue
        name, noun = _norm(a), _singular(template[n - 1]) if n and not param(template[n - 1]) else ""
        for key in (below(n), *([("name", name)] if name not in _ANY_NAME else [])):
            if differs(key, frozenset({b})) or key in out and b not in out[key]:
                return None
            out[key] = frozenset({b})
        if noun:
            nouns.setdefault(noun, set()).add(b)
        if (m := _ID_NAME.fullmatch(a.strip("{}:<>"))) and _singular(m[1]) != noun:
            nouns.setdefault(_singular(m[1]), set()).add(b)
    ids, other, answered = _fields(x)
    creates = x["method"] == "POST" and isinstance(x.get("status"), int) and 200 <= x["status"] < 300 and not param(template[-1])
    own = _singular(template[-1]) if creates else ""
    ids, answered = ({k: v for k, v in d.items() if k != own} for d in (ids, answered))      # what the new thing is made from
    things = {k: frozenset(v) for k, v in nouns.items() if len(v) == 1}
    for mine, against in ((ids, ("asked", "thing", "answered")), (things, ("asked", "answered")), (answered, ("asked", "thing"))):
        for k, v in mine.items():
            if any([differs((a, k), v) for a in against]):
                return None
    # a person or a session that one step makes or addresses (POST /users, /users/5) is a thing of the test: a later user_id names it
    actors = {m[1]: v for k, v in other.items() for m in [_ACTOR_ID.fullmatch(k)] if m and m[1] in _ACTORS}
    apart = [k for k, v in other.items() if differs(("field", k), v)]
    apart += [k for k, v in actors.items() if differs(("thing", k), v)] + [k for k, v in things.items() if differs(("actor", k), v)]
    if apart and not linked[0]:
        return None
    for a, d in (("asked", ids), ("thing", things), ("answered", answered), ("field", other), ("actor", actors)):
        for k, v in d.items():
            out[(a, k)] = v
    if creates:
        made = _made(x.get("body"), _noun(path[-1]).lower())
        if not made and sum(r["method"] == "POST" and _segments(r["path"]) == path for r in rows) == 1:
            # it answers no name: with one create in the test, what is first addressed after it (and nothing addressed before)
            at = lambda r: _segments(r["path"])                                                            # noqa: E731
            new = lambda rs: {at(r)[len(path)] for r in rs if len(at(r)) > len(path) and at(r)[:len(path)] == path}   # noqa: E731
            i = next(i for i, r in enumerate(rows) if r is x)
            made = new(rows[i + 1:]) - new(rows[:i])
            made = made if len(made) == 1 else set()
        known = out.get(below(len(template)))
        out[below(len(template))] = frozenset(made) if known is None else known & made
        if made:
            out[("thing", own)] = frozenset(made)
    return out


def _messages(steps: Sequence[Mapping[str, Any]], exchanges: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    """The steps in order within one test and about the same things (:func:`_bound`). Sent in order but answered with another
    status: FAIL. Never sent in this order: UNKNOWN, as the test, not the candidate, sends them."""
    literal = sorted(steps, key=lambda s: sum(p[:1] in "{:<" for p in s["path"].split("/") if p))
    runs: dict[str, list[dict]] = {}
    for x in exchanges:
        runs.setdefault(x["test"], []).append(x)
    sent = False
    for rows in runs.values():
        # (steps taken, their things, whether each was answered as stated)
        states: list[tuple[int, dict, bool]] = [(0, {}, True)]
        for x in rows:
            s = next((s for s in literal if _matches(s, x)), None)
            if s is None or not isinstance(x.get("status"), int) or not ("status" in s or _answered_as(s, x)):
                continue                                                      # a refused message without a stated status shows nothing
            for n, things, good in list(states):
                step = steps[n]
                if (step["method"], step["path"]) != (s["method"], s["path"]):
                    continue
                if (then := _bound(step, x, things, rows)) is None:
                    continue
                state = (n + 1, then, good and _answered_as(step, x))
                if n + 1 == len(steps):
                    if state[2]:
                        return "PASS", "expected messages observed in order"
                    sent = True
                elif state not in states and len(states) < MAX_EXCHANGES:
                    states.append(state)
    if sent:
        return "FAIL", "the messages were sent in order and answered otherwise than the design states"
    return "UNKNOWN", ("no test sent the expected messages in this order about the same thing (the same {name} in the design's paths "
                       "stands for one value, and requests that name an id, in the path, query or body, must name the same one)")


_SLOT = re.compile(r"\{([A-Za-z_][\w.-]*)\}")


def _word(name: str) -> str:
    """The message of a step without its named arguments: "AUTH {res}" is AUTH."""
    return " ".join(t for t in name.split() if not _SLOT.fullmatch(t))


def _json_object(line: str) -> dict | None:
    try:
        d = json.loads(line) if line.startswith("{") else None
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


def _named(name: str, line: str) -> bool:
    """Whether a line of the wire is the message ``name``: its first word(s), or a value of a JSON object line."""
    word = _word(name)
    if line == word or line.startswith(word + " "):
        return True
    return word in [v for v in (_json_object(line) or {}).values() if isinstance(v, str)]


def _arguments(name: str, line: str) -> dict[str, str] | None:
    """{argument: value} that a line gives the ``{argument}`` s of a step; None when the line is not that message or lacks one."""
    if not _named(name, line):
        return None
    slots = _SLOT.findall(name)
    if (d := _json_object(line)) is not None:
        flat = {_norm(k): v for k, v in _flat(d).items()}
        got = [flat.get(_norm(a)) for a in slots]
    else:
        said, want = line.split(), name.split()
        got = [said[n] if n < len(said) else None for n, t in enumerate(want) if _SLOT.fullmatch(t)]
    if any(v is None for v in got):
        return None
    out: dict[str, str] = {}
    for a, v in zip(slots, got):
        text = v if isinstance(v, str) else json.dumps(v, sort_keys=True)
        if out.setdefault(_norm(a), text) != text:
            return None
    return out


def conversations(wire: Sequence[Mapping[str, Any]]) -> list[list[tuple[str, list[str] | None]]]:
    """Per test and connection, the lines the test sent in order, each with the lines the candidate answered before the
    next one (None: several lines were sent at once and the answers cannot be told apart)."""
    runs: dict[tuple[str, int], list[tuple[str, str]]] = {}
    for x in wire:
        rows = runs.setdefault((x["test"], x["conn"]), [])
        if rows and rows[-1][0] == x["way"]:
            rows[-1] = (x["way"], rows[-1][1] + x["text"])
        else:
            rows.append((x["way"], x["text"]))
    out = []
    for rows in runs.values():
        said: list[tuple[str, list[str] | None]] = []
        batch = 0
        for way, text in rows:
            lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
            if way == "S":
                batch = len(lines)
                said += [(ln, []) for ln in lines]
            elif batch == 1:
                said[-1] = (said[-1][0], lines)
            elif batch:
                said[-batch:] = [(m, [lines[k]] if len(lines) == batch else None) for k, (m, _) in enumerate(said[-batch:])]
        out.append(said)
    return out


_TYPE_KEYS = frozenset({"type", "cmd", "command", "op", "operation", "action", "event", "message", "msg", "kind", "method", "jsonrpc"})
_COUNTER = re.compile(r"seq(?:uence)?|nonce|txn|transaction|request_?id|re?qid|msg_?id|message_?id|correlation_?id|trace_?id", re.I)
_NAMING = re.compile(r"(?i).*(?:id|uuid|key|name|number|user|session|ref)")


def _flat(d: Mapping[str, Any]) -> dict[str, Any]:
    """The fields of a message and of the objects directly in it, without its type, counters and times."""
    flat = {(k, k2): v2 for k, v in d.items() for k2, v2 in (v.items() if isinstance(v, dict) else [("", v)])}
    if "jsonrpc" in d:
        flat.pop(("id", ""), None)
    return {(k2 or k): v for (k, k2), v in flat.items() if (k2 or k).lower() not in _TYPE_KEYS and not _COUNTER.fullmatch(k2 or k)
            and not _VOLATILE.fullmatch(k2 or k)}


def _subject(line: str, names: Iterable[str]) -> tuple[str, ...] | dict[str, Any] | None:
    """What a message is about: the arguments of a text line, the fields of a JSON line. None when it names nothing, or when the
    design's own step states the argument."""
    names = [n for n in names if _named(n, line)]
    if (d := _json_object(line)) is not None:
        return {k: v for k, v in _flat(d).items() if v not in names} or None
    return None if " " in max(names, key=len, default="") else tuple(line.split()[1:]) or None


def _same(a: Any, b: Any) -> bool:
    """Whether two messages are about one thing: text lines agree in every argument both have; JSON lines agree in every naming
    field both have, or, sharing none of these, in every other field both have. They share at least one."""
    if isinstance(a, tuple) and isinstance(b, tuple):
        return all(x == y for x, y in zip(a, b))
    if not isinstance(a, dict) or not isinstance(b, dict):
        return False
    both = [k for k in a if k in b]
    both = [k for k in both if _NAMING.fullmatch(k)] or both
    return bool(both) and all(a[k] == b[k] for k in both)


def _by_argument(steps: Sequence[Mapping[str, Any]], talk: Sequence[tuple[str, list[str] | None]], *, consecutive: bool) -> str:
    """PASS, FAIL or UNKNOWN of one conversation for steps that name their arguments: the same ``{name}`` is one value, another
    name may be another. For a machine, no other message with these values, and none the design's steps do not know, comes between."""
    answered = lambda s, x: "answer" not in s or bool(x[1]) and _named(s["answer"], x[1][0])                 # noqa: E731
    agree = lambda a, b: all(a.get(k, v) == v for k, v in b.items())                                          # noqa: E731
    states: list[tuple[int, dict[str, str]]] = [(0, {})]
    for x in talk:
        then = []
        for n, values in states:
            got = _arguments(steps[n]["send"], x[0])
            if got is not None and agree(values, got) and answered(steps[n], x):
                if n + 1 == len(steps):
                    return "PASS"
                then.append((n + 1, {**values, **got}))
            others = [a for s in steps if (a := _arguments(s["send"], x[0])) is not None]
            if n == 0 or not consecutive or others and not any(agree(values, a) for a in others):
                then.append((n, values))
        states = [s for k, s in enumerate(then) if s not in then[:k]][:MAX_EXCHANGES]
    values: dict[str, str] = {}
    if len(talk) != len(steps):
        return "UNKNOWN"
    for s, x in zip(steps, talk):
        got = _arguments(s["send"], x[0])
        if got is None or not agree(values, got):
            return "UNKNOWN"
        values.update(got)
    return "FAIL" if any("answer" in s and x[1] and not any(_named(s["answer"], a) for a in x[1]) for s, x in zip(steps, talk)) else "UNKNOWN"


def _wire(steps: Sequence[Mapping[str, Any]], wire: Sequence[Mapping[str, Any]] | None, *, consecutive: bool) -> tuple[str, str]:
    """The steps in order in one conversation and about one subject (:func:`_same`, or the arguments the steps name,
    :func:`_by_argument`): each message sent, and answered first with the answer the design states. For a machine they must follow
    each other directly among the messages about the same subject. A conversation of exactly these messages with another answer to
    one: FAIL. Anything else: UNKNOWN, as the test, not the candidate, decides what is sent."""
    seen, wrong = [], []
    names = [s["send"] for s in steps]
    explicit = any(_SLOT.search(n) for n in names)
    for talk in conversations(wire or ()):
        seen.append(talk)
        if explicit:
            got = _by_argument(steps, talk, consecutive=consecutive)
            if got == "PASS":
                return "PASS", "the stated messages were answered as stated, in order"
            wrong += [talk] if got == "FAIL" else []
            continue
        about = [_subject(m, names) for m, _ in talk]
        subjects = [s for n, s in enumerate(about) if s is not None and s not in about[:n]]
        one = all(_same(a, b) for a in subjects for b in subjects)
        # with and without the messages that name no subject; everything only when there is one subject
        runs = [talk] if one else []
        for s in subjects:
            runs += [[x for x, a in zip(talk, about) if a is None and free or a is not None and _same(s, a)] for free in (True, False)]
        for n, run in enumerate(runs):
            sent = lambda s, x: _named(s["send"], x[0])                                               # noqa: E731
            good = lambda s, x: sent(s, x) and ("answer" not in s or bool(x[1]) and _named(s["answer"], x[1][0]))   # noqa: E731
            starts = range(len(run) - len(steps) + 1)
            if any(all(good(s, run[i + k]) for k, s in enumerate(steps)) for i in starts):
                return "PASS", "the stated messages were answered as stated, in order"
            it = iter(run)
            if not consecutive and all(any(good(s, x) for x in it) for s in steps):
                return "PASS", "the stated messages were answered as stated, in order"
            if one and n == 0 and len(run) == len(steps) and all(sent(s, x) for s, x in zip(steps, run)) and any(
                    "answer" in s and x[1] and not any(_named(s["answer"], a) for a in x[1]) for s, x in zip(steps, run)):
                wrong.append(run)
    if wrong:
        return "FAIL", f"observed {wrong[0]}, the design states {[tuple(s.values()) for s in steps]}"
    return "UNKNOWN", (f"no conversation shows {[tuple(s.values()) for s in steps]} about one subject (every argument two messages both "
                       "have; where they differ by design, its steps name them: SEND AUTH {res} -> OK); "
                       f"observed {seen[:3] or 'none'}")


def latencies(exchanges: Sequence[Mapping[str, Any]]) -> list[float] | None:
    """The measured time of every exchange, sorted; None when one has no measured end or there are more than an attempt
    records (then nothing is measured, rather than a part)."""
    out = [x.get("ms") for x in exchanges]
    if len(out) > MAX_LATENCIES or not all(isinstance(v, (int, float)) and math.isfinite(v) and v >= 0 for v in out):
        return None
    return sorted(out)


def measured(exchanges: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """What a quality target is measured with (S2.2.3): ``latency_ms``, and ``load``: how many requests the candidate answered
    without a server error, over which time (from the first request to the last answer) and the slowest answer. No measured end
    of an exchange: neither."""
    ms = latencies(exchanges)
    good = [x for x in exchanges if type(x.get("status")) is int and x["status"] < 500]
    if ms is None or not good or not all(isinstance(x.get("start_ms"), (int, float)) for x in exchanges):
        return {"latency_ms": ms, "load": None}
    span = max(x["start_ms"] + x["ms"] for x in exchanges) - min(x["start_ms"] for x in exchanges)
    return {"latency_ms": ms, "load": {"answered": len(good), "span_ms": round(span, 3), "max_ms": ms[-1]}}


def _timing(spec: Mapping[str, Any], exchanges: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    on = spec.get("on")
    if on is None:
        return "UNKNOWN", "the design does not name the message the limit is for"
    got = answers_to(on, exchanges)
    if got is None:
        return "UNKNOWN", "an exchange has no measured end"
    samples, stated = got                                       # a slow answer counts whatever its status (CV9)
    if not stated:
        return "UNKNOWN", "no answer with the status the limit is for was observed"
    r = TB.check_timing(samples, spec["max_ms"], 1)
    return r["verdict"], r["why"]


def answers_to(on: Mapping[str, Any], exchanges: Sequence[Mapping[str, Any]]) -> tuple[list[float], int] | None:
    """(the time of every answer to the message ``on``, whatever its status; how many of them have the status ``on`` states, or a
    success when it states none). None when a request for it has no answer, or an answer was not measured to its end."""
    sent = [x for x in exchanges if _matches(on, x)]
    if not all(x.get("status") is not None and x.get("whole") is True and isinstance(x.get("ms"), (int, float))
               and math.isfinite(x["ms"]) for x in sent):
        return None
    return [x["ms"] for x in sent], sum(_answered_as(on, x) for x in sent)


def _values(body: Any, name: str, depth: int = 0) -> set[str]:
    """The digests of every value a JSON document gives the field; a value that proves nothing (true, null, "") is left out."""
    out: set[str] = set()
    if depth > 6:
        return out
    if isinstance(body, dict):
        for k, v in body.items():
            if k == name and v not in (None, "", [], {}) and not isinstance(v, bool):
                out.add(record_digest({"value": encode(v)}))
            out |= _values(v, name, depth + 1)
    elif isinstance(body, list):
        for v in body[:500]:
            out |= _values(v, name, depth + 1)
    return out


def _flows(flows: Sequence[Mapping[str, Any]], exchanges: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    """Each flow within one test: a value the second operation did not show in a reading before the first one, and shows after it.
    Anything else is UNKNOWN: the test, not the candidate, decides what is read. The reading before is an answer of the
    second operation without the value, or a 404, at the very path (and query) that shows it later; a thing that the first operation
    made has no reading of its own before, there a reading of another one counts."""
    label = lambda s: f"{s['method']} {s['path']}#{s['field']}"                                       # noqa: E731
    missing = []
    for f in flows:
        want = [{"producer": label(f["from"]), "event": f["from"]["field"], "consumer": label(f["to"])}]
        op = lambda kind, at, d: {"op": kind, "component": want[0][at], "event": want[0]["event"], "digest": d}     # noqa: E731
        tests: dict[str, list[dict]] = {}
        for x in exchanges:
            if isinstance(x.get("status"), int):
                tests.setdefault(x["test"], []).append(x)
        shown = False
        for rows in tests.values():
            ok = lambda x: 200 <= x["status"] < 300                                                  # noqa: E731
            reads = [(n, (_segments(x["path"]), _query(x["path"])), _values(x.get("body"), f["to"]["field"]) if ok(x) else None)
                     for n, x in enumerate(rows) if _matches(f["to"], x) and (ok(x) or x["status"] == 404)]
            for n, x in enumerate(rows):
                if not _matches(f["from"], x) or not ok(x):
                    continue
                before = [r for r in reads if r[0] < n]
                put = _values(x.get("sent"), f["from"]["field"]) or _values(x.get("body"), f["from"]["field"])
                put -= set().union(*(got or () for _, _, got in before))
                made = _made(x.get("body"), _noun(_segments(x["path"])[-1]).lower()) if x["method"] == "POST" else set()
                for m, at, got in reads:
                    new = bool(made & set(at[0]))
                    if m > n and any(path == at or new and b is not None for _, path, b in before):
                        ops = [op("PRODUCE", "producer", d) for d in sorted(put)] + [op("CONSUME", "consumer", d) for d in sorted(got or ())]
                        shown = shown or TB.check_data_flow(want, ops)["verdict"] == "PASS"
        if not shown:
            missing.append(f"{want[0]['producer']} -> {want[0]['consumer']}")
    return ("UNKNOWN", f"not read without the value before and with it after: {missing}") if missing else ("PASS", f"{len(flows)} flows observed")


def _rounds(step: Mapping[str, Any], exchanges: Sequence[Mapping[str, Any]]) -> list[dict]:
    """The rounds of requests to one path that all overlap in time, as interleaving results. A request the candidate never answered
    breaks its round. A round of another size than the step's, or whose overlap was not measured, is undecided; only the step's
    own number of requests, answered as stated without having overlapped, counts neither way."""
    number = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)       # noqa: E731
    size, groups, out = len(step["answers"]), {}, []
    for x in exchanges:
        if _matches(step, x):
            groups.setdefault((x["test"], x["path"]), []).append(x)
    said = lambda r: sorted(str(x.get("status")) for x in r) == step["answers"]                             # noqa: E731
    for (test, path), xs in sorted(groups.items()):
        name = lambda n: f"{test} {path} {n}"                                                        # noqa: E731
        if any(x.get("status") is None for x in xs):
            out.append({"schedule": name("unanswered"), "invariant_held": False})
            continue
        if not all(number(x.get("start_ms")) and number(x.get("ms")) for x in xs):
            out.append({"schedule": name("unmeasured"), "invariant_held": None})
            continue
        xs.sort(key=lambda x: x["start_ms"])
        rounds: list[list[dict]] = []
        for x in xs:
            if rounds and x["start_ms"] < min(y["start_ms"] + y["ms"] for y in rounds[-1]):
                rounds[-1].append(x)
            else:
                rounds.append([x])
        if len(rounds) > 1 and len(xs) == size and said(xs):
            continue
        out += [{"schedule": name(n), "invariant_held": said(r) if len(r) == size else None} for n, r in enumerate(rounds)]
    return out


def _concurrent(spec: Mapping[str, Any], exchanges: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    got = [TB.check_interleaving(_rounds(s, exchanges), spec["min_rounds"]) for s in spec["rounds"]]
    for verdict in ("FAIL", "UNKNOWN"):
        if bad := [g for g in got if g["verdict"] == verdict]:
            return verdict, bad[0]["why"]
    return "PASS", "; ".join(g["why"] for g in got)


def judge(contract: Mapping[str, Any] | None, exchanges: Sequence[Mapping[str, Any]] | None,
          wire: Sequence[Mapping[str, Any]] | None = None) -> dict[str, Any] | None:
    """{expectation: digest, observed: digest or None, checks: {kind: {verdict, why}}}; None when the contract states no
    executable behaviour. A contract :func:`with_machine` made is the same expectation: its ``transitions`` only say what else the
    design allows."""
    want = expectations(contract)
    if not want:
        return None
    checks = {}
    for kind, spec in want.items():
        steps = spec.get("taken_on") or [s for s in spec.get("steps") or () if "send" in s]
        if not (wire if steps else exchanges):
            v = ("UNKNOWN", "the controller observed no exchange with the candidate")
        elif steps:
            v = _wire(steps, wire, consecutive=kind == "TRANSITION_SEQUENCE")
        elif kind == "TRANSITION_SEQUENCE":
            v = _transitions(spec["paths"], exchanges, (contract or {}).get("transitions") or ())
        elif kind == "MESSAGE_SEQUENCE":
            v = _messages(spec["steps"], exchanges)
        elif kind == "DATA_FLOW_ASSERTION":
            v = _flows(spec["flows"], exchanges)
        elif kind == "INTERLEAVING":
            v = _concurrent(spec, exchanges)
        else:
            v = _timing(spec, exchanges)
        checks[kind] = {"verdict": v[0], "why": v[1][:500]}
    return {"expectation": record_digest(want), "checks": checks,
            "observed": record_digest(encode([*(exchanges or ()), *([{"wire": list(wire)}] if wire else [])])) if exchanges or wire
            else None}


# what may follow a state that is said OF something; another word makes it an attribute ("paid orders", "open tickets")
_ENDS = r"(?=\W*$|\s*[.,;:!)\"'`]|\s+(?:and|or|as|at|by|for|from|in|on|to|with|within|when|while|then|now|again|after|before|until|since|state|status)\b)"


# SW1-05: how an outcome plainly says that something IS in a state now. The words that take it back have no end ("can't be", "nobody has",
# "fails to become", "must be"), so only these forms say it, and every other mention of a state leaves the outcome open.
_SAID = re.compile(r"(?:(?:\b(?:is|are|was|were|becomes|became|remains|stays|gets|got)|'s)(?:\s+(?:now|then|still|already|marked|shown|set|recorded|"
                   r"listed|saved|stored|reported|displayed|returned|moved|changed|switched|put))*(?:\s+(?:as|to|in|into))?"
                   r"|\b(?:changes|moves|goes|turns|switches|transitions|passes|changed|moved|went|turned|switched)(?:\s+(?:from\s+[\w\"'`-]+\s+)?"
                   r"(?:to|into))?|\b(?:state|status)\b[\"'`]?\s*(?:=|:|of|as)?)\s*(?:the\s+(?:state|status)\s+)?[\"'`]?$", re.I)
# an answer that refuses may name a state as its reason ("HTTP 409: the order is paid"): what holds afterwards is open
_REFUSED = re.compile(r"(?<![\w.])[45]\d\d(?![\w.])|\b(?:errors?|refus\w+|reject\w+|den(?:y|ies|ied)|fail\w*|forbid\w*|forbidden|invalid|conflicts?|"
                      r"\w+n't|cannot|nobody|none|nothing|must|should|could|would|may|might)\b", re.I)


def _named_states(names: Sequence[str], text: str, outcome: bool = False) -> str | None:
    """The one state the text says something is in. "": it names none; None: it names one, or several, in words that do not surely
    say so (denied, "only", an attribute of other things), so nothing is stated from them. ``outcome``: the text is what holds
    afterwards, and a state counts only where it is plainly said (:data:`_SAID`) by a text that refuses nothing."""
    found: set[str] = set()
    if outcome:                                      # "moves from open to paid" says where it was, too
        text = re.sub(r"\bfrom\s+[\"'`]?(?:" + "|".join(map(re.escape, names)) + r")[\"'`]?(?=\s+to\b)", "", text)
    other = re.sub("|".join(rf"(?<![\w-]){re.escape(s)}(?![\w-])" for s in names) or r"(?!)", " ", text)   # a state may be called "rejected"
    unsure = outcome and _REFUSED.search(other) is not None
    for clause in re.split(r"[.;,]\s+|\s+(?:and|but)\s+", text):
        for s in names:
            for m in re.finditer(rf"(?<![\w-]){re.escape(s)}(?![\w-])", clause):
                sure = not (_UNSURE.search(clause) or re.search(r"\b(?:only|all|any|every|each|except|un\w+til)\b", clause, re.I))
                attribute = not re.match(_ENDS, clause[m.end():])
                if attribute and not outcome:        # "a pending order 7 exists" says what it is; "pending orders are listed" doesn't
                    attribute = not re.search(r"\b(?:an?|the|one)\s+$", clause[:m.start()], re.I)
                if sure and not attribute and (not outcome or _SAID.search(clause[:m.start()])):
                    found.add(s)
                else:
                    unsure = True
    return None if len(found) > 1 or unsure else next(iter(found), "")


def stated(criterion: Mapping[str, Any], interfaces: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """What the design compiler can state of a criterion's behaviour in executable form, from the design itself (no
    model): {"state_changes": [...], "max_ms": n}, each only when it is certain. A state machine interface's transitions
    give the path from the one state the given (or when) names to the one the then names, when the machine has exactly
    one shortest path; a time limit is the one "within N ms|s" of the then."""
    out: dict[str, Any] = {}
    given, when, then = (str(criterion.get(k) or "") for k in ("given", "when", "then"))
    for i in interfaces:
        if i.get("kind") != "STATE_MACHINE":
            continue
        edges = machine_transitions(i.get("signature") or {})
        names = sorted({s for e in edges for s in e})
        before, after = _named_states(names, given) or _named_states(names, when), _named_states(names, then, outcome=True)
        if before and after and None not in (before, after) and (path := _only_path(edges, before, after)):
            out.setdefault("state_changes", []).append(" -> ".join(path))
    limits = re.findall(r"\bwithin\s+(\d+(?:\.\d+)?)\s*(ms|milliseconds?|s|seconds?)\b", then, re.I)
    if len(limits) == 1:
        n = float(limits[0][0]) * (1 if limits[0][1].lower().startswith("m") else 1000)
        if n >= 1 and n == int(n):                   # K5 states whole milliseconds
            out["max_ms"] = int(n)
    return out


_ANSWERS = re.compile(r"\b(?:answers?|repl(?:y|ies)|responds?|returns?)\s+(?:back\s+)?(?:with\s+)?([A-Z][A-Z0-9_]+)\b")
# words that make the order or the number of the messages a text names uncertain
_UNSURE = re.compile(r"\b(?:not?|never|without|before|after|until|unless|once|twice|again|times|instead|either|or|if|yet)\b", re.I)


def wire_messages(interfaces: Sequence[Mapping[str, Any]]) -> dict[str, str]:
    """{id, name or message: the word a line of it starts with} of the design's text messages over TCP."""
    out: dict[str, str] = {}
    for i in interfaces:
        sig = i.get("signature") or {}
        if i.get("kind") == "PROTOCOL_MESSAGE" and sig.get("transport") == "TCP" and sig.get("message"):
            out.update({str(n): str(sig["message"]) for n in (i.get("id"), i.get("name"), sig["message"]) if n})
    return out


def message_fields(design: Sequence[Mapping[str, Any]]) -> dict[str, list[str]]:
    """{message: the names of its fields, in order} of the design's messages over TCP that state them."""
    out: dict[str, list[str]] = {}
    for i in design:
        sig = i.get("signature") or {}
        if i.get("kind") != "PROTOCOL_MESSAGE" or sig.get("transport") != "TCP" or not sig.get("message"):
            continue
        fields = sig.get("fields")
        names = [str(f.get("name") or "") if isinstance(f, Mapping) else str(f) for f in fields] if isinstance(fields, (list, tuple)) else \
            [str(k) for k in fields] if isinstance(fields, Mapping) else [""]
        names = [n for n in names if n.lower() not in _TYPE_KEYS]
        if all(_SLOT.fullmatch("{" + n + "}") for n in names):
            out[str(sig["message"])] = names
    return out


def with_arguments(sent: Sequence[str], design: Sequence[Mapping[str, Any]]) -> list[str]:
    """The messages as a step sends them. Where the design's messages do not all have the same fields, each one names its own ("AUTH
    {res}"), so that the verifier knows which arguments are one value; otherwise they stand as they are."""
    fields = message_fields(design)
    if any(m not in fields for m in sent) or len({tuple(fields[m]) for m in sent}) < 2:
        return list(sent)
    return [" ".join([m, *("{" + f + "}" for f in fields[m])]) for m in sent]


def _sent(criterion: Mapping[str, Any], words: Iterable[str]) -> list[str] | None:
    """The messages the given and then the when name, in order; None when the text leaves their order or number open."""
    alt = "|".join(re.escape(w) for w in sorted(set(words), key=len, reverse=True))
    out: list[str] = []
    for k in ("given", "when"):
        text = str(criterion.get(k) or "")
        got = re.findall(rf"(?<![\w-])(?:{alt})(?![\w-])", text) if alt else []
        if got and _UNSURE.search(text):
            return None
        out += got
    return out


def _answered(criterion: Mapping[str, Any]) -> str | None:
    """The message the then says is the answer; None when it names none, several, or says which one it is not."""
    then = str(criterion.get("then") or "")
    got = set(_ANSWERS.findall(then))
    return got.pop() if len(got) == 1 and not re.search(r"\b(?:not?|never|neither|nor|without|unless|instead|cannot|\w+n't)\b", then, re.I) else None


def _walk(machine: Mapping[str, Any], messages: Mapping[str, str], sent: Sequence[str]) -> list[tuple[int, str]] | None:
    """The run of the machine that takes ``sent`` from its initial state (``signature.initial``, else the first of its
    states): [(transition index, state after it)]; None when some message has no, or more than one, transition there."""
    sig = machine.get("signature") or {}
    ts, at = list(sig.get("transitions") or ()), _start(machine)
    out = []
    for m in sent:
        hit = [(n, str(t["to"])) for n, t in enumerate(ts) if isinstance(t, Mapping) and str(t.get("from")) == at
               and messages.get(str(t.get("on"))) == m and _STATE_NAME.match(str(t.get("to")))]
        if len(hit) != 1:
            return None
        out.append(hit[0])
        at = hit[0][1]
    return out


def _start(machine: Mapping[str, Any]) -> str:
    sig = machine.get("signature") or {}
    return str(sig.get("initial") or next(iter(sig.get("states") or ()), ""))


def stated_on_wire(criterion: Mapping[str, Any], interfaces: Sequence[Mapping[str, Any]], design: Sequence[Mapping[str, Any]],
                   criteria: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """What a criterion of a product with its own TCP protocol states in executable form (no model):
    {"sequence": ["SEND ATTACH -> ACCEPT", ...], "state_changes": ["DETACHED -> ATTACHED -> ..."]}, each only when certain.

    The messages are those the given and the when name; the last one's answer is the one word in capitals the then says
    the product answers. ``interfaces``: the obligation's own. With a state machine among them the messages must be ONE
    run of it from its initial state, and every transition's answer must be known: from the transition (``answer``), or
    from the approved criterion (of ``criteria``) whose own run ends with it. Two different answers for one transition,
    or a then that names another than the transition states: nothing is stated."""
    messages = wire_messages(design)
    sent = _sent(criterion, messages.values())
    if not sent:
        return {}
    machines = [i for i in interfaces if i.get("kind") == "STATE_MACHINE"]
    if not machines:
        last = _answered(criterion)
        if len(sent) < 2 or last is None:
            return {}
        said = with_arguments(sent, design)
        return {"sequence": [f"SEND {m}" for m in said[:-1]] + [f"SEND {said[-1]} -> {last}"]}
    if len(machines) > 1 or not (run := _walk(machines[0], messages, sent)):
        return {}
    answers: dict[int, set[str]] = {n: {str(t["answer"])} for n, t in enumerate(machines[0]["signature"]["transitions"])
                                    if isinstance(t, Mapping) and t.get("answer")}
    for c in [criterion, *criteria]:
        other = _sent(c, messages.values())
        a = _answered(c)
        if a and other and (r := _walk(machines[0], messages, other)):
            answers.setdefault(r[-1][0], set()).add(a)
    if any(len(answers.get(n, ())) != 1 for n, _ in run):
        return {}
    return {"sequence": [f"SEND {m} -> {next(iter(answers[n]))}" for m, (n, _) in zip(with_arguments(sent, design), run)],
            "state_changes": [" -> ".join([_start(machines[0]), *(s for _, s in run)])]}


def submitted_behaviour(say: Mapping[str, Any], interfaces: Sequence[Mapping[str, Any]],
                        design: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """What the design's author states where :func:`stated` or :func:`stated_on_wire` finds nothing certain: {} unless it is
    a run of the one state machine among ``interfaces``. On the wire (``design`` holds its messages): one "SEND <message>
    -> <answer>" per transition, from the initial state, with the machine's own answer where it states one."""
    machines = [i for i in interfaces if i.get("kind") == "STATE_MACHINE"]
    paths = [state_path(x) for x in say.get("state_changes") or ()]
    if len(machines) != 1 or not paths or not all(paths):
        return {}
    if not design:
        edges = set(machine_transitions(machines[0].get("signature") or {}))
        return {"state_changes": [" -> ".join(p) for p in paths]} if all(set(zip(p, p[1:])) <= edges for p in paths) else {}
    steps = wire_steps(say.get("sequence"))
    if len(paths) != 1 or not steps or not all("answer" in x for x in steps):
        return {}
    run = _walk(machines[0], wire_messages(design), [_word(x["send"]) for x in steps])
    ts = (machines[0].get("signature") or {}).get("transitions") or ()
    if not run or paths[0] != [_start(machines[0]), *(s for _, s in run)] or any(
            str(ts[n].get("answer") or x["answer"]) != x["answer"] for (n, _), x in zip(run, steps)):
        return {}
    said = [x["send"] for x in steps]
    said = said if any(map(_SLOT.search, said)) else with_arguments(said, design)
    return {"sequence": [f"SEND {m} -> {x['answer']}" for m, x in zip(said, steps)], "state_changes": [" -> ".join(paths[0])]}


def submitted_steps(say: Mapping[str, Any], interfaces: Sequence[Mapping[str, Any]]) -> list[str]:
    """The FLOW and CONCURRENT steps of the design's author that name only HTTP operations of the design, as they stand."""
    served = [(m[1], m[2]) for i in interfaces for k in ("signature", "semantics")
              for m in [_STEP.match(str((i.get(k) or {}).get("operation") or ""))] if m]
    known = lambda s: any(s["method"] == v and _path_matches(p, s["path"]) for v, p in served)             # noqa: E731
    return [str(x) for x in say.get("sequence") or () if all(known(s[k]) for s in flow_steps([x]) for k in ("from", "to"))
            and all(known(s) for s in concurrent_steps([x])) and (flow_steps([x]) or concurrent_steps([x]))]


def machine_transitions(signature: Mapping[str, Any]) -> list[tuple[str, str]]:
    """The (from, to) pairs a STATE_MACHINE signature states: "A -> B", ["A", "B"] or {from, to}."""
    out = []
    for t in signature.get("transitions") or ():
        if isinstance(t, Mapping):
            p = [str(t.get("from") or ""), str(t.get("to") or "")]
        elif isinstance(t, (list, tuple)):
            p = [str(x) for x in t[:2]]
        else:
            p = state_path(str(t).split(":")[-1].strip()) or []
        if len(p) >= 2 and all(_STATE_NAME.match(x) for x in p):
            out += list(zip(p, p[1:]))
    return out


def with_machine(obligation: Mapping[str, Any], interfaces: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """The obligation's contract with the ``transitions`` of the state machines among its own interfaces, for :func:`judge`."""
    own = set(obligation.get("interfaces") or ())
    edges = dict.fromkeys(e for i in interfaces if i.get("kind") == "STATE_MACHINE" and i.get("id") in own
                          for e in machine_transitions(i.get("signature") or {}))
    return {**(obligation.get("contract") or {}), **({"transitions": [list(e) for e in edges]} if edges else {})}


def _only_path(edges: Sequence[tuple[str, str]], src: str, dst: str) -> list[str] | None:
    level = [[src]]
    for _ in range(len({s for e in edges for s in e})):
        level = [p + [b] for p in level for a, b in dict.fromkeys(edges) if a == p[-1] and b not in p][:200]
        hits = [p for p in level if p[-1] == dst]
        if hits:
            return hits[0] if len(hits) == 1 else None
    return None


__all__ = ["KINDS", "answers_to", "concurrent_steps", "flow_steps", "other_steps", "submitted_steps", "OBSERVER_DIGEST", "RECORDER", "RECORD_FILE", "expectation_digest", "expectations", "judge", "latencies",
           "machine_transitions", "message_steps", "observed_paths", "observing_boot", "read_record", "read_wire", "state_path",
           "stated", "stated_on_wire", "submitted_behaviour",
           "wire_steps", "with_machine"]
