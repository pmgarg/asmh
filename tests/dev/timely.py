"""Tests whose subject is a tool-call decision given IN TIME (NFR-PF-01: 250 ms and the answer grace).

A host that is slower than that window gets the engine's own fail-closed outcome instead: nothing is answered, or a DENY for the deadline.
That is as safe, and test_cp29_durable_late_settlement and test_cp28_decision_settlement test it, but it is not the path these tests are
about. `needs_timely_decisions` watches the calls that the test itself makes. A missed deadline is confirmed only by both of these:

1. The engine wrote its denial for time IN this call, for a decision of this call, and no write of the call failed for another reason.
2. What the test would see IS that denial: the answered DENY with its id, or the very error with which the engine then refused to answer
   (from `decide` the same exception object, from an endpoint its whole 503 body).

Then the try ends there, before the test looks at the answer, and the test is set up again on fresh state.

Nothing else is ever repeated (DEC28C-02): a failed assertion and every other answer or exception are final at the first try, whatever was
late in it: another 503, another `Unavailable`, a refusal of any other kind, a later call with the request key of a late one, a store that
failed. A call made while the test already handles a failure ends no try either, or it would hide that failure. A call that a test makes late
itself stands under `late_on_purpose`. A test that is too late every time fails."""
from __future__ import annotations

import functools
import sys
import threading
from collections.abc import Mapping
from concurrent.futures import Future, ThreadPoolExecutor, wait
from contextlib import contextmanager

import pytest

from asmh.adapters.endpoints import RunEndpoints
from asmh.core.api import Unavailable
from asmh.policy.engine import PolicyEngine, _PastDeadline

TRIES = 5
LATE_REASONS = {"decision_deadline", "endpoint_timeout"}        # the two platform DENYs for time, as logged
_PURPOSE = threading.local()


class TooLate(BaseException):
    """The host passed the window of the call the test just made. No Exception: neither the product nor `pytest.raises` takes it for its own."""


@contextmanager
def late_on_purpose():
    """The test's own calls in this block may be late: what comes back is the test's to judge."""
    was, _PURPOSE.on = getattr(_PURPOSE, "on", False), True
    try:
        yield
    finally:
        _PURPOSE.on = was


class _Call:
    """One call of the test, a decision asked from an endpoint or from the engine itself, and what the engine did for it, in whichever thread."""

    def __init__(self, request_key):
        self.request_key = request_key
        self.wrote: set[str] = set()                             # the decisions written in this call
        self.late: set[str] = set()                              # of these, the denials for time
        self.unanswered: set[str] = set()                        # of this call: what such a denial replaced, or what waited too long for the log
        self.refusals: list[BaseException] = []                  # what the engine raised instead of an answer
        self.fault = False                                       # a write failed, and not for time

    def is_the_denial(self, answer) -> bool:
        return (isinstance(answer, Mapping) and not self.fault and answer.get("decision") == "DENY" and _for_time(answer)
                and answer.get("decision_id") in self.late)

    def refused_for_time(self, seen) -> bool:
        """`seen`: is this refusal of the engine what the test sees?"""
        return bool(self.late) and not self.fault and any(
            type(e) is Unavailable and e.extensions.get("decision_id") in self.unanswered and seen(e) for e in self.refusals)


def _for_time(record) -> bool:
    reasons = list(record.get("reasons") or ())
    return reasons[:1] == ["fail_closed"] and bool(LATE_REASONS & set(reasons[1:2]))


class _Watch:
    """What this process' engines do from now on, each time under the call it was done for. The endpoints' decision threads work for the call that
    gave them their work, also when it has been answered: an endpoint answers when its window ends, while the late decision's own thread still
    runs. An answer without a decision waits for that thread, and so does the end of a try, whose patches it still uses."""

    def __init__(self, patches):
        self.denies: list[str] = []                              # every one, for the report of tests/dev/timely_once.py
        self.test = threading.get_ident()
        self.under_way: list[Future] = []                        # what the endpoints gave their decision threads
        self.here = threading.local()                            # .call: the call this thread works for
        submit = ThreadPoolExecutor.submit
        write, acquire, log = PolicyEngine._write, PolicyEngine._acquire, PolicyEngine._log
        decide, handle = PolicyEngine.decide, RunEndpoints.handle

        def watched_write(engine, draft, out, payload, request_key, *a, **kw):
            call = self.call()
            try:
                got = write(engine, draft, out, payload, request_key, *a, **kw)
            except _PastDeadline:                                # rolled back for time; the denial is written next
                raise
            except BaseException:
                if call is not None:
                    call.fault = True
                raise
            record = getattr(got[0], "payload", None) or {}
            if _for_time(record):
                self.denies.append(str(record.get("decision_id")))
            if call is not None and got[3] is None:              # written now; an older record that was only read is another call's
                replaced = (record.get("supersedes") or {}).get("decision_id")
                if replaced in call.wrote if replaced else request_key == call.request_key:
                    call.wrote.add(record.get("decision_id"))
                    if _for_time(record):
                        call.late.add(record.get("decision_id"))
                        call.unanswered |= {replaced} if replaced else set()
            return got

        def watched_acquire(engine, out, deadline, wait_s):
            got = acquire(engine, out, deadline, wait_s)
            if not got and wait_s is not None and self.call() is not None:      # the settlement's bounded wait for the log has ended
                self.call().unanswered.add(out.get("decision_id"))
            return got

        def watched_log(engine, *a, **kw):
            try:
                return log(engine, *a, **kw)
            except Exception as e:
                if self.call() is not None:
                    self.call().refusals.append(e)
                raise

        def watched_decide(engine, *a, **kw):
            if self.call() is not None:                          # asked by an endpoint: its answer is the call's
                return decide(engine, *a, **kw)
            failing = sys.exception() is not None
            with self.working_for(_Call(kw.get("request_key"))) as call:
                try:
                    answer = decide(engine, *a, **kw)
                except Unavailable as e:                         # the one way in which the engine answers nothing for time
                    got = e
                    self.end_if(call, failing, lambda: call.refused_for_time(lambda own: own is got), settle=True)
                    raise
            self.end_if(call, failing, lambda: call.is_the_denial(answer))
            return answer

        def watched_handle(endpoints, endpoint, run_id, **kw):
            if endpoint != "permission":
                return handle(endpoints, endpoint, run_id, **kw)
            failing = sys.exception() is not None
            with self.working_for(_Call(f"b2:{run_id}:permission:{kw.get('idempotency_key')}")) as call:
                answer = handle(endpoints, endpoint, run_id, **kw)
            if answer.status == 200:
                self.end_if(call, failing, lambda: call.is_the_denial(answer.body))
            elif answer.status == Unavailable.status:
                self.end_if(call, failing, lambda: call.refused_for_time(lambda own: own.problem() == answer.body), settle=True)
            return answer

        def watched_submit(pool, fn, *a, **kw):
            if pool._thread_name_prefix != "asmh-pdp":
                return submit(pool, fn, *a, **kw)
            call = self.call()

            def work(*args, **kwargs):
                with self.working_for(call):
                    return fn(*args, **kwargs)
            self.under_way.append(made := submit(pool, work, *a, **kw))
            return made
        patches.setattr(ThreadPoolExecutor, "submit", watched_submit)
        patches.setattr(PolicyEngine, "_write", watched_write)
        patches.setattr(PolicyEngine, "_acquire", watched_acquire)
        patches.setattr(PolicyEngine, "_log", watched_log)
        patches.setattr(PolicyEngine, "decide", watched_decide)
        patches.setattr(RunEndpoints, "handle", watched_handle)

    def call(self):
        return getattr(self.here, "call", None)

    @contextmanager
    def working_for(self, call):
        was, self.here.call = self.call(), call
        try:
            yield call
        finally:
            self.here.call = was

    def settled(self):
        wait(self.under_way, timeout=10)

    def end_if(self, call, failing, confirmed, *, settle=False):
        """Ends the try when the call just answered in the test's own thread is `confirmed` to have missed its deadline. `failing`: the test was
        handling a failure when it made the call."""
        if threading.get_ident() != self.test or getattr(_PURPOSE, "on", False) or failing:
            return
        if settle:
            self.settled()
        if confirmed():
            late = TooLate(f"the engine denied this call for time: {sorted(call.late)}, request {call.request_key}")
            late.watch = self
            raise late


def needs_timely_decisions(test):
    """Each try has its own `tmp_path` folder and its own `monkeypatch`; every other fixture must be one that a try does not change."""
    @functools.wraps(test)
    def run(**kw):
        for n in range(1, TRIES + 1):
            own = dict(kw)
            if "tmp_path" in kw:
                own["tmp_path"] = kw["tmp_path"] / f"try{n}"
                own["tmp_path"].mkdir()
            with pytest.MonkeyPatch.context() as patches:
                watch = _Watch(patches)
                if "monkeypatch" in kw:
                    own["monkeypatch"] = patches
                try:
                    return test(**own)
                except TooLate as e:
                    if n == TRIES or getattr(e, "watch", None) is not watch:
                        raise
                finally:
                    watch.settled()
    return run
