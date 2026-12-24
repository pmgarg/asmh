"""What the verifier observed of a candidate's behaviour (S2.7.5; FR-DT-07; LLD C18.6).

A protected test that passes says that its own assertions held. Whether the states, the messages or the time limit the
design's obligation names were really seen is decided here, by the controller, from what its own black-box driver
container recorded while the test drove the candidate's service: every HTTP exchange with the candidate in order (test,
method, path, status, start, duration, bounded JSON answer). The precedent is CR-0022 (the controller's own listing of
the working directory joins the test's result).

What a design states, and where (test obligation contract of the design compilation, K5):

* ``expected.state_changes`` ["DRAFT -> SUBMITTED -> APPROVED"]: a TRANSITION_SEQUENCE. States are read from the ``state``
  or ``status`` (or ``*_state`` / ``*_status``) fields of successful JSON answers, per entity (its ``id``, else the known
  id its path names);
* ``sequence`` of two or more steps that all read "VERB /path" (with "-> 201" for the answer's status): a
  MESSAGE_SEQUENCE. A sequence in prose is not executable and is no expectation;
* ``timing.max_ms``: a TIMING_BOUND over the exchanges of the sequence's last step (all exchanges when none is stated).

:func:`judge` gives PASS, FAIL or UNKNOWN for each. UNKNOWN is never evidence of behaviour: no recording (an executor
without an observer, a driver that was killed, a test that does not talk HTTP), a state or a message that was never seen,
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

from asmh.core.api import record_digest
from asmh.thread.api import trace_behaviour as TB

MAX_EXCHANGES = 2000
MAX_BODY = 65536
MAX_LATENCIES = 500
MAX_RECORD = 8 * 1024 * 1024
RECORD_FILE = "observed.json"
KINDS = ("TRANSITION_SEQUENCE", "MESSAGE_SEQUENCE", "TIMING_BOUND")
_STEP = re.compile(r"^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/\S*)(?:\s*->\s*(\d{3}))?\s*$")
_STATE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")

# The recorder: patches http.client in the driver (urllib.request and every stdlib client use it), only for the
# candidate's host. It writes the record after the test session ended, over whatever stands at that path.
RECORDER = r'''
import http.client as _hc, io as _io, json as _json, os as _os, time as _time
_ex, _t0, _host = [], _time.monotonic(), _os.environ['ASMH_TARGET_HOST']
_pr, _gr = _hc.HTTPConnection.putrequest, _hc.HTTPConnection.getresponse
def _putrequest(self, method, url, *a, **k):
    self._asmh = (str(method).upper(), str(url), _time.monotonic())
    return _pr(self, method, url, *a, **k)
def _getresponse(self, *a, **k):
    m = getattr(self, '_asmh', None)
    self._asmh = None
    row = None
    if m and self.host == _host:
        path = m[1].split('://', 1)[-1] if '://' in m[1] else m[1]
        path = '/' + path.split('/', 1)[-1] if '://' in m[1] else path
        row = {'n': len(_ex), 'test': _os.environ.get('PYTEST_CURRENT_TEST', '').split(' ')[0][-200:], 'method': m[0],
               'path': path[:2000], 'start_ms': round((m[2] - _t0) * 1000, 3), 'status': None, 'ms': None, 'body': None}
        if len(_ex) < %(max)d:
            _ex.append(row)
        else:
            row = None
            _over.append(1)
    r = _gr(self, *a, **k)
    if row is not None:
        row['status'] = r.status
        kind = (r.getheader('Content-Type') or '').split(';')[0].strip().lower()
        if (kind == 'application/json' or kind.endswith('+json') or not kind and r.length) and m[0] != 'HEAD' and (r.length or 0) <= %(body)d:
            data = r.read()
            row['ms'] = round((_time.monotonic() - m[2]) * 1000, 3)
            r.fp, r.length, r.chunked = _io.BytesIO(data), len(data), False
            if len(data) <= %(body)d:
                try:
                    row['body'] = _json.loads(data)
                except ValueError:
                    pass
        else:
            row['ms'] = round((_time.monotonic() - m[2]) * 1000, 3)
    return r
_over = []
_hc.HTTPConnection.putrequest, _hc.HTTPConnection.getresponse = _putrequest, _getresponse
def _asmh_write():
    p = '/out/observed.json'
    if _os.path.lexists(p):
        _os.unlink(p)
    with open(p, 'x') as f:
        _json.dump({'format': 'asmh-exchanges/1', 'complete': not _over, 'exchanges': _ex}, f)
''' % {"max": MAX_EXCHANGES, "body": MAX_BODY}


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


def expectations(contract: Mapping[str, Any] | None) -> dict[str, dict]:
    """{obligation kind: what must be seen} as the contract states it in executable form."""
    c = contract or {}
    out: dict[str, dict] = {}
    changes = list((c.get("expected") or {}).get("state_changes") or ())
    paths = [state_path(x) for x in changes]
    if paths and all(paths):
        out["TRANSITION_SEQUENCE"] = {"paths": paths}
    steps = message_steps(c.get("sequence"))
    if steps:
        out["MESSAGE_SEQUENCE"] = {"steps": steps}
    limit = (c.get("timing") or {}).get("max_ms")
    if isinstance(limit, (int, float)) and not isinstance(limit, bool) and math.isfinite(limit) and limit > 0:
        last = [_STEP.match(str(s)) for s in list(c.get("sequence") or ())[-1:]]
        on = {"method": last[0][1], "path": last[0][2]} if last and last[0] else None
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


def _entities(body: Any, depth: int = 0) -> Iterable[tuple[str | None, str]]:
    """(id or None, state) of every object of a JSON answer that carries one state field."""
    if depth > 6:
        return
    if isinstance(body, dict):
        found = {str(v) for k, v in body.items() if isinstance(v, str)
                 and re.fullmatch(r"(?:.*_)?(state|status)", str(k), re.I)}
        if len(found) == 1:                           # two different state fields: which one is meant is not known
            i = body.get("id")
            yield (str(i) if isinstance(i, (str, int)) and not isinstance(i, bool) else None), found.pop()
        for v in body.values():
            yield from _entities(v, depth + 1)
    elif isinstance(body, list):
        for v in body[:500]:
            yield from _entities(v, depth + 1)


def observed_paths(exchanges: Sequence[Mapping[str, Any]], states: Iterable[str]) -> list[list[str]]:
    """Per test and entity, the states its successful answers showed, in order, without repetitions."""
    names = {s.upper(): s for s in states}
    runs: dict[tuple[str, str], list[str]] = {}
    known: dict[str, set[str]] = {}
    for x in exchanges:
        if not isinstance(x.get("status"), int) or not 200 <= x["status"] < 300:
            continue
        for i, state in _entities(x.get("body")):
            ids = known.setdefault(x["test"], set())
            if i is None:
                i = next((s for s in reversed(x["path"].split("?")[0].split("/")) if s in ids), "")
            else:
                ids.add(i)
            seen = runs.setdefault((x["test"], i), [])
            state = names.get(state.upper(), state)
            if not seen or seen[-1] != state:
                seen.append(state)
    return [p for p in runs.values() if any(s in names.values() for s in p)]


def _subsequence(a: Sequence[str], b: Sequence[str]) -> bool:
    it = iter(b)
    return all(x in it for x in a)


def _transitions(paths: Sequence[Sequence[str]], exchanges: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    """Every expected path must be seen consecutively in one entity's states. States seen in an order no expected path
    allows: FAIL. States that were skipped or not reached: UNKNOWN (a polled state can be missed)."""
    vocabulary = {s for p in paths for s in p}
    runs = observed_paths(exchanges, vocabulary)
    hit: set[int] = set()
    for run in runs:
        steps = list(zip(run, run[1:]))
        mine = {n for n, p in enumerate(paths) if TB.check_transition_sequence(p, steps)["verdict"] == "PASS"}
        hit |= mine
        ours = [s for s in run if s in vocabulary]
        if not mine and len(ours) >= 2 and not any(_subsequence(ours, p) for p in paths):
            return "FAIL", f"observed states {run}, the design states {[' -> '.join(p) for p in paths]}"
    missing = [" -> ".join(p) for n, p in enumerate(paths) if n not in hit]
    if missing:
        return "UNKNOWN", f"not observed: {missing}; observed {runs[:5] or 'no state'}"
    return "PASS", f"observed {[' -> '.join(p) for p in paths]}"


def _messages(steps: Sequence[Mapping[str, Any]], exchanges: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    """The steps in order within one test. Sent in order but answered with another status: FAIL. Never sent in this
    order: UNKNOWN, as the test, not the candidate, sends them."""
    name = lambda s: f"{s['method']} {s['path']}"                                                # noqa: E731
    literal = sorted(steps, key=lambda s: sum(p[:1] in "{:<" for p in s["path"].split("/") if p))
    runs: dict[str, list[dict]] = {}
    for x in exchanges:
        s = next((s for s in literal if _matches(s, x)), None)
        if s is not None and isinstance(x.get("status"), int):
            runs.setdefault(x["test"], []).append({"name": name(s), "status": str(x["status"])})
    verdicts = []
    for run in runs.values():
        sent = TB.check_message_sequence([{"name": name(s)} for s in steps], run)["verdict"] == "PASS"
        full = [{"name": name(s)} | ({"status": s["status"]} if "status" in s else {}) for s in steps]
        verdicts.append(("PASS" if TB.check_message_sequence(full, run)["verdict"] == "PASS" else "FAIL") if sent else "UNKNOWN")
        if verdicts[-1] == "PASS":
            return "PASS", "expected messages observed in order"
    if "FAIL" in verdicts:
        return "FAIL", "the messages were sent in order and answered otherwise than the design states"
    return "UNKNOWN", "no test sent the expected messages in this order"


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
    samples = [x.get("ms") for x in exchanges if on is None or _matches(on, x)]
    if any(s is None for s in samples):
        return "UNKNOWN", "an exchange has no measured end"
    r = TB.check_timing(samples, spec["max_ms"], 1)
    if r["verdict"] == "FAIL" and on is None:
        return "UNKNOWN", r["why"] + "; the design does not name the message the limit is for"
    return r["verdict"], r["why"]


def judge(contract: Mapping[str, Any] | None, exchanges: Sequence[Mapping[str, Any]] | None) -> dict[str, Any] | None:
    """{expectation: digest, observed: digest or None, checks: {kind: {verdict, why}}}; None when the contract states no
    executable behaviour."""
    want = expectations(contract)
    if not want:
        return None
    checks = {}
    for kind, spec in want.items():
        if not exchanges:
            v = ("UNKNOWN", "the controller observed no exchange with the candidate")
        elif kind == "TRANSITION_SEQUENCE":
            v = _transitions(spec["paths"], exchanges)
        elif kind == "MESSAGE_SEQUENCE":
            v = _messages(spec["steps"], exchanges)
        else:
            v = _timing(spec, exchanges)
        checks[kind] = {"verdict": v[0], "why": v[1][:500]}
    return {"expectation": record_digest(want), "checks": checks,
            "observed": record_digest(list(exchanges)) if exchanges else None}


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
        names = {s for e in edges for s in e}
        named = lambda t: [s for s in names if re.search(rf"(?<![\w-]){re.escape(s)}(?![\w-])", t)]     # noqa: E731
        src, dst = named(given) or named(when), named(then)
        if len(src) == 1 and len(dst) == 1 and (path := _only_path(edges, src[0], dst[0])):
            out.setdefault("state_changes", []).append(" -> ".join(path))
    limits = re.findall(r"\bwithin\s+(\d+(?:\.\d+)?)\s*(ms|milliseconds?|s|seconds?)\b", then, re.I)
    if len(limits) == 1:
        n = float(limits[0][0]) * (1 if limits[0][1].lower().startswith("m") else 1000)
        if n >= 1 and n == int(n):                   # K5 states whole milliseconds
            out["max_ms"] = int(n)
    return out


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


def _only_path(edges: Sequence[tuple[str, str]], src: str, dst: str) -> list[str] | None:
    level = [[src]]
    for _ in range(len({s for e in edges for s in e})):
        level = [p + [b] for p in level for a, b in dict.fromkeys(edges) if a == p[-1] and b not in p][:200]
        hits = [p for p in level if p[-1] == dst]
        if hits:
            return hits[0] if len(hits) == 1 else None
    return None


__all__ = ["KINDS", "OBSERVER_DIGEST", "RECORDER", "RECORD_FILE", "expectation_digest", "expectations", "judge", "latencies",
           "machine_transitions", "message_steps", "observed_paths", "observing_boot", "read_record", "state_path", "stated"]
