"""Tests whose subject is a tool-call decision given IN TIME (NFR-PF-01: 250 ms and the answer grace).

A host that is slower than that window gets the engine's own fail-closed outcome instead: nothing is answered, or a DENY for the deadline.
That is as safe, and test_cp29_durable_late_settlement and test_cp28_decision_settlement test it, but it is not the path these tests are
about. `needs_timely_decisions` sees it from what the engine itself writes and sets the test up again on fresh state.

A try in which the engine wrote no such record is final, passed or failed: no failure on a host that was fast enough is repeated. A test
that fails and is too late every time fails with its own error. A failed assertion marked NEGATIVE (something that must never happen), or
that nothing was executed, is final too, however late the try was: no repetition may hide a wrong answer."""
from __future__ import annotations

import ast
import functools
import threading
from pathlib import Path

import pytest

from asmh.policy.engine import PolicyEngine

TRIES = 5
LATE_REASONS = {"decision_deadline", "endpoint_timeout"}        # the two platform DENYs for time, as logged
FINAL = (": NEGATIVE ", "not _executed(")                       # a failure of such a statement is never repeated


class TooLate(Exception):
    """A test's own finding that the host passed a window (one the engine writes no such record for)."""


class _Watch:
    """The platform DENYs for time that this process' engines write from now on. The endpoint answers when its window ends, while the late
    decision's own thread still runs, so `late` lets every decision under way finish first."""

    def __init__(self, patches):
        self.denies: list[str] = []
        self.idle, self.running = threading.Condition(), 0
        write, decide = PolicyEngine._write, PolicyEngine.decide

        def watched_write(engine, *a, **kw):
            got = write(engine, *a, **kw)
            for logged in (getattr(got[0], "payload", None) or {}, got[2]):     # the event in the log and the record just written
                if LATE_REASONS & set(logged.get("reasons") or ()):
                    self.denies.append(str(logged.get("decision_id")))
            return got

        def watched_decide(engine, *a, **kw):
            with self.idle:
                self.running += 1
            try:
                return decide(engine, *a, **kw)
            finally:
                with self.idle:
                    self.running -= 1
                    self.idle.notify_all()
        patches.setattr(PolicyEngine, "_write", watched_write)
        patches.setattr(PolicyEngine, "decide", watched_decide)

    def late(self) -> bool:
        with self.idle:
            self.idle.wait_for(lambda: not self.running, timeout=10)
        return bool(self.denies)


def _refutes(e, file) -> bool:
    """A statement of the test's own file that failed is one of `FINAL`. Unreadable: it counts as one."""
    tb, at = e.__traceback__, set()
    while tb is not None:
        if tb.tb_frame.f_code.co_filename == file:
            at.add(tb.tb_lineno)
        tb = tb.tb_next
    try:
        text = Path(file).read_text(encoding="utf-8")
        tree = ast.parse(text)
    except (OSError, ValueError, SyntaxError):
        return True
    lines = text.splitlines()
    spans = [(n.lineno, n.body[0].lineno - 1 if getattr(n, "body", None) else n.end_lineno)       # of a block, its header alone
             for n in ast.walk(tree) if isinstance(n, ast.stmt)]
    return any(any(m in line for m in FINAL) for a, b in spans if any(a <= k <= b for k in at) for line in lines[a - 1:b])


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
                except (Exception, pytest.fail.Exception) as e:  # noqa: BLE001 - judged below, never swallowed
                    if n == TRIES or _refutes(e, test.__code__.co_filename) or not (isinstance(e, TooLate) or watch.late()):
                        raise
    return run
