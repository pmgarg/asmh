"""Tests whose subject is a tool-call decision given IN TIME (NFR-PF-01: 250 ms and the answer grace).

A host that is slower than that window gets the engine's own fail-closed outcome instead: nothing is answered, or a DENY for the deadline.
That is as safe, and test_cp29_durable_late_settlement and test_cp28_decision_settlement test it, but it is not the path these tests are
about. `needs_timely_decisions` watches the calls that the test itself makes. When the engine recorded that it denied exactly that call for
time, the try ends there, before the test looks at the answer, and the test is set up again on fresh state.

Nothing else is ever repeated (DEC28C-02): a failed assertion and every other exception are final at the first try, whatever was late
elsewhere in it. A call that a test makes late itself stands under `late_on_purpose` and ends no try. A test that is too late every time
fails."""
from __future__ import annotations

import functools
import threading
from concurrent.futures import Future, ThreadPoolExecutor, wait
from contextlib import contextmanager

import pytest

from asmh.adapters.endpoints import RunEndpoints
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


class _Watch:
    """What this process' engines deny for time from now on, by decision and by request. An endpoint answers when its window ends, while the
    late decision's own thread still runs: an answer without a decision waits for it, and so does the end of a try, whose patches that thread
    still uses."""

    def __init__(self, patches):
        self.denies: list[str] = []
        self.requests: set[str] = set()
        self.writers: list[int] = []                             # the thread that wrote each of `denies`
        self.test = threading.get_ident()
        self.under_way: list[Future] = []                        # what the endpoints gave their decision threads
        submit = ThreadPoolExecutor.submit
        write, decide, handle = PolicyEngine._write, PolicyEngine.decide, RunEndpoints.handle

        def watched_write(engine, draft, out, payload, request_key, *a, **kw):
            got = write(engine, draft, out, payload, request_key, *a, **kw)
            for logged in (getattr(got[0], "payload", None) or {}, got[2]):     # the event in the log and the record just written
                if LATE_REASONS & set(logged.get("reasons") or ()):
                    self.denies.append(str(logged.get("decision_id")))
                    self.writers.append(threading.get_ident())
                    if request_key is not None:
                        self.requests.add(request_key)
            return got

        def watched_decide(engine, *a, **kw):
            before = len(self.denies)
            try:
                answer, failed = decide(engine, *a, **kw), None
            except Exception as e:  # noqa: BLE001 - raised again below, as what it is
                answer, failed = None, e
            own = threading.get_ident() in self.writers[before:]                # the engine's record of this very call, written inside it
            self.end_if_late(answer, kw.get("request_key"), failed, own)
            if failed is not None:
                raise failed
            return answer

        def watched_handle(endpoints, endpoint, run_id, **kw):
            answer = handle(endpoints, endpoint, run_id, **kw)
            if endpoint == "permission":
                self.end_if_late(answer.body, f"b2:{run_id}:permission:{kw.get('idempotency_key')}")
            return answer

        def watched_submit(pool, *a, **kw):
            made = submit(pool, *a, **kw)
            if pool._thread_name_prefix == "asmh-pdp":
                self.under_way.append(made)
            return made
        patches.setattr(ThreadPoolExecutor, "submit", watched_submit)
        patches.setattr(PolicyEngine, "_write", watched_write)
        patches.setattr(PolicyEngine, "decide", watched_decide)
        patches.setattr(RunEndpoints, "handle", watched_handle)

    def settled(self):
        wait(self.under_way, timeout=10)

    def end_if_late(self, answer, request_key, failed=None, own=False):
        """Ends the try when the call just answered in the test's own thread is one that the engine recorded as denied for time."""
        if threading.get_ident() != self.test or getattr(_PURPOSE, "on", False):
            return
        given = answer.get("decision_id") if hasattr(answer, "get") and answer.get("decision") else None
        if given is None:
            self.settled()
        if str(given) in self.denies if given is not None else own or request_key in self.requests:
            raise TooLate(f"the engine denied this call for time: {given or request_key}") from failed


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
