"""`needs_timely_decisions` repeats a try only for the engine's own record that a decision was too late, and never hides a failure."""
import time

import pytest

from asmh.core.api import new_id
from asmh.policy.engine import PolicyEngine
from tests.dev.test_cp26_pol08_suspension import ALLOWED
from tests.dev.test_cp27_run_admission import Run
from tests.dev.test_cp29_reply_cache_admission import _send
from tests.dev.timely import TRIES, TooLate, needs_timely_decisions


def _slow_release(monkeypatch, times):
    """The first `times` decisions are written after their window (what a slow disk does)."""
    real, left = PolicyEngine._finalize, [times]

    def slow(engine, *a, **kw):
        if left[0]:
            left[0] -= 1
            time.sleep(0.4)
        return real(engine, *a, **kw)
    monkeypatch.setattr(PolicyEngine, "_finalize", slow)


@pytest.mark.parametrize("late", [0, 1, TRIES])
def test_a_late_decision_is_tried_again_on_fresh_state_and_at_most_five_times(tmp_path, base_registry, monkeypatch, late):
    _slow_release(monkeypatch, late)
    tries = []

    @needs_timely_decisions
    def subject(tmp_path, base_registry):
        tries.append(tmp_path)
        w = Run(tmp_path, base_registry)
        assert _send(w, w.b2, "k-" + new_id("evt"), ALLOWED).body.get("decision") == "ALLOW", "the subject's own error"
    if late == TRIES:
        with pytest.raises(AssertionError, match="the subject's own error"):
            subject(tmp_path=tmp_path, base_registry=base_registry)
        assert len(tries) == TRIES
    else:
        subject(tmp_path=tmp_path, base_registry=base_registry)
        assert len(tries) >= late + 1                      # more only when this host is slow itself
    assert len(set(tries)) == len(tries)


def test_a_failure_with_decisions_in_time_is_final_at_the_first_try(tmp_path, base_registry):
    tries = []

    @needs_timely_decisions
    def subject(tmp_path, base_registry):
        tries.append(1)
        w = Run(tmp_path, base_registry)
        r = _send(w, w.b2, "k-" + new_id("evt"), ALLOWED)
        if "decision" not in r.body:
            raise TooLate                                  # this host was slow itself: not the case under test
        assert r.body["decision"] == "DENY", "wrong answer"
    with pytest.raises(AssertionError, match="wrong answer"):
        subject(tmp_path=tmp_path, base_registry=base_registry)


@pytest.mark.parametrize("block", [False, True])
def test_a_wrong_answer_is_final_however_late_the_try_was(tmp_path, base_registry, monkeypatch, block):
    _slow_release(monkeypatch, 1)
    tries = []

    @needs_timely_decisions
    def subject(tmp_path, base_registry):
        tries.append(1)
        w = Run(tmp_path, base_registry)
        _send(w, w.b2, "k-" + new_id("evt"), ALLOWED)
        if block:
            with pytest.raises(RuntimeError):  # an example: NEGATIVE nothing-refused-in-a-late-try
                len(tries)
        assert len(tries) > 1, "given although it must not be"  # an example: NEGATIVE wrong-answer-in-a-late-try
    with pytest.raises((AssertionError, pytest.fail.Exception), match="DID NOT RAISE" if block else "given although it must not be"):
        subject(tmp_path=tmp_path, base_registry=base_registry)
    assert tries == [1]


def test_a_failure_without_any_decision_is_final_at_the_first_try():
    tries = []

    @needs_timely_decisions
    def subject():
        tries.append(1)
        pytest.fail("no decision was asked for")
    with pytest.raises(pytest.fail.Exception, match="no decision was asked for"):
        subject()
    assert tries == [1]
