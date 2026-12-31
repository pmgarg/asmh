"""Tests whose subject is a tool-call decision given IN TIME (NFR-PF-01: 250 ms and the answer grace).

A host that is slower than that window gets the engine's own fail-closed outcome instead: nothing is answered, or a DENY for the deadline.
That is as safe, and test_cp29_durable_late_settlement and test_cp28_decision_settlement test it, but it is not the path these tests are
about. `needs_timely_decisions` watches the calls that the test itself makes. When the engine recorded that it denied exactly that call for
time, the try ends there, before the test looks at the answer, and the test is set up again on fresh state.

Nothing else is ever repeated (DEC28C-02): a failed assertion and every other exception are final at the first try, whatever was late
elsewhere in it, and so is the answer to a later call, also one that repeats the request key of a late one. A call that a test makes late itself stands under `late_on_purpose` and ends no try. A test that is too late every time
fails."""
from __future__ import annotations

import functools
import threading
from collections.abc import Mapping
from concurrent.futures import Future, ThreadPoolExecutor, wait
from contextlib import contextmanager

import pytest

from asmh.adapters.endpoints import RunEndpoints
from asmh.core.api import Unavailable
from asmh.policy.engine import PolicyEngine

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
    """One call of the test: a decision asked from an endpoint or from the engine itself. `late`: the decisions of this call's own request that
    the engine denied for time while it worked on this call, in whichever thread."""

    def __init__(self, request_key):
        self.request_key, self.late = request_key, []


class _Watch:
    """What this process' engines deny for time from now on, each under the call it was written in. The endpoints' decision threads work for the
    call that gave them their work, also when it has been answered: an endpoint answers when its window ends, while the late decision's own thread
    still runs. An answer without a decision waits for that thread, and so does the end of a try, whose patches it still uses."""

    def __init__(self, patches):
        self.denies: list[str] = []                              # every one, for the report of tests/dev/timely_once.py
        self.test = threading.get_ident()
        self.under_way: list[Future] = []                        # what the endpoints gave their decision threads
        self.here = threading.local()                            # .call: the call this thread works for
        submit = ThreadPoolExecutor.submit
        write, decide, handle = PolicyEngine._write, PolicyEngine.decide, RunEndpoints.handle

        def watched_write(engine, draft, out, payload, request_key, *a, **kw):
            got = write(engine, draft, out, payload, request_key, *a, **kw)
            call = self.call()
            for logged in (getattr(got[0], "payload", None) or {}, got[2]):     # the event in the log and the record just written
                if LATE_REASONS & set(logged.get("reasons") or ()):
                    self.denies.append(str(logged.get("decision_id")))
                    if call is not None and request_key == call.request_key:    # the engine may close another request's old record on the way
                        call.late.append(str(logged.get("decision_id")))
            return got

        def watched_decide(engine, *a, **kw):
            if self.call() is not None:                          # asked by an endpoint: its answer is the call's
                return decide(engine, *a, **kw)
            with self.working_for(_Call(kw.get("request_key"))) as call:
                try:
                    answer = decide(engine, *a, **kw)
                except Unavailable as e:                         # the one way in which the engine answers nothing for time
                    self.end_if_late(call, answered=False, failed=e)
                    raise
            self.end_if_late(call, answered=True, named=answer.get("decision_id"))
            return answer

        def watched_handle(endpoints, endpoint, run_id, **kw):
            if endpoint != "permission":
                return handle(endpoints, endpoint, run_id, **kw)
            with self.working_for(_Call(f"b2:{run_id}:permission:{kw.get('idempotency_key')}")) as call:
                answer = handle(endpoints, endpoint, run_id, **kw)
            body = answer.body if isinstance(answer.body, Mapping) else {}
            # 503 without a decision is what "nothing is answered in time" looks like; every other refusal (401, 409, ...) must name the late decision
            self.end_if_late(call, answered=bool(body.get("decision")), named=None if answer.status == 503 else body.get("decision_id", ""))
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

    def end_if_late(self, call, *, answered, named=None, failed=None):
        """Ends the try when the call just answered in the test's own thread is one that the engine recorded as denied for time. `named`: the
        decision that the answer names; None: it names none, and the call's own record decides."""
        if threading.get_ident() != self.test or getattr(_PURPOSE, "on", False):
            return
        if not answered:
            self.settled()
        if call.late if named is None else str(named) in call.late:
            raise TooLate(f"the engine denied this call for time: {named or call.request_key}") from failed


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
                except TooLate:
                    if n == TRIES:
                        raise
                finally:
                    watch.settled()
    return run
