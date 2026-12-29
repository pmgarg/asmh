"""`needs_timely_decisions` repeats a try only when the engine denied the test's own call for time. Every failure is final (DEC28C-02)."""
import re
import threading
import time
from pathlib import Path

import pytest

from asmh.core.api import new_id
from asmh.policy.engine import PolicyEngine
from tests.dev import timely
from tests.dev.test_cp26_pol08_suspension import ALLOWED
from tests.dev.test_cp27_run_admission import Run
from tests.dev.test_cp29_reply_cache_admission import _send
from tests.dev.test_run_permissions import fresh, request, run_view
from tests.dev.timely import TRIES, TooLate, late_on_purpose, needs_timely_decisions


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
        assert _send(w, w.b2, "k-" + new_id("evt"), ALLOWED).body.get("decision") == "ALLOW"
    if late == TRIES:
        with pytest.raises(TooLate, match="the engine denied this call for time"):
            subject(tmp_path=tmp_path, base_registry=base_registry)
        assert len(tries) == TRIES
    else:
        subject(tmp_path=tmp_path, base_registry=base_registry)
        assert len(tries) >= late + 1                      # more only when this host is slow itself
    assert len(set(tries)) == len(tries)


def test_a_late_decision_asked_from_the_engine_itself_is_tried_again(base_registry, monkeypatch):
    """No endpoint and no request key: the engine answers its DENY for the deadline, or nothing."""
    real, left, tries = PolicyEngine._evaluate_audited, [1], []

    def slow(engine, *a, **kw):
        if left[0]:
            left[0] -= 1
            time.sleep(0.4)
        return real(engine, *a, **kw)
    monkeypatch.setattr(PolicyEngine, "_evaluate_audited", slow)

    @needs_timely_decisions
    def subject(base_registry):
        tries.append(1)
        _store, _engine, dec = fresh(base_registry)
        assert dec.decide(run_view(), request())["decision"] == "ALLOW"
    subject(base_registry=base_registry)
    assert len(tries) >= 2


@pytest.mark.parametrize("error", [AssertionError("wrong answer"), ValueError("the product's own"), pytest.fail.Exception("DID NOT RAISE")])
def test_a_failure_is_final_at_the_first_try_also_when_another_decision_was_late(tmp_path, base_registry, monkeypatch, error):
    """The reviewer's probe: something else in the try was denied for time, and then an unrelated check fails."""
    _slow_release(monkeypatch, 1)
    tries, given = [], []

    @needs_timely_decisions
    def subject(tmp_path, base_registry):
        tries.append(1)
        w = Run(tmp_path, base_registry)
        t = threading.Thread(target=lambda: given.append(_send(w, w.b2, "k-" + new_id("evt"), ALLOWED)))
        t.start()
        t.join()
        raise error
    with pytest.raises(type(error), match=str(error)):
        subject(tmp_path=tmp_path, base_registry=base_registry)
    assert tries == [1] and given[0].body.get("decision") != "ALLOW"


def test_a_failure_after_a_call_that_is_late_on_purpose_is_final(tmp_path, base_registry, monkeypatch):
    _slow_release(monkeypatch, 1)
    tries = []

    @needs_timely_decisions
    def subject(tmp_path, base_registry):
        tries.append(1)
        w = Run(tmp_path, base_registry)
        with late_on_purpose():
            r = _send(w, w.b2, "k-" + new_id("evt"), ALLOWED)
        assert r.body.get("decision") == "ALLOW", "judged by the test"
    with pytest.raises(AssertionError, match="judged by the test"):
        subject(tmp_path=tmp_path, base_registry=base_registry)
    assert tries == [1]


def test_a_failure_before_the_late_call_is_final(tmp_path, base_registry, monkeypatch):
    _slow_release(monkeypatch, 1)
    tries = []

    @needs_timely_decisions
    def subject(tmp_path, base_registry):
        tries.append(1)
        w = Run(tmp_path, base_registry)
        try:
            assert not w, "a wrong answer"
        finally:
            assert tries == [1]
        _send(w, w.b2, "k-" + new_id("evt"), ALLOWED)
    with pytest.raises(AssertionError, match="a wrong answer"):
        subject(tmp_path=tmp_path, base_registry=base_registry)
    assert tries == [1]


def test_only_the_engines_own_record_of_that_call_counts(base_registry, monkeypatch):
    """An answer that merely says "denied for time", and a late record of another request, end no try."""
    with pytest.MonkeyPatch.context() as patches:
        watch = timely._Watch(patches)
        said = {"decision": "DENY", "decision_id": "pol_other", "reasons": ["fail_closed", "endpoint_timeout"]}
        watch.denies, watch.requests = ["pol_mine"], {"b2:run:permission:mine"}
        watch.end_if_late(said, "b2:run:permission:mine")                  # another decision was given than the one denied for time
        watch.end_if_late({"status": 409}, "b2:run:permission:other")
        watch.end_if_late({"status": 409}, None)
        for answer, key in (({**said, "decision_id": "pol_mine"}, None), ({"status": 503}, "b2:run:permission:mine")):
            with pytest.raises(TooLate):
                watch.end_if_late(answer, key)


def test_a_repetition_starts_after_the_late_decisions_thread_has_ended(tmp_path, base_registry, monkeypatch):
    """That thread still uses the try's patches: ended first, it changes nothing for the next try or the next test."""
    _slow_release(monkeypatch, 1)
    ended, tries = [], []

    @needs_timely_decisions
    def subject(tmp_path, base_registry, monkeypatch):
        assert len(ended) >= len(tries)
        tries.append(1)
        w = Run(tmp_path, base_registry)
        real = w.b2._policy.decide

        def slow_to_end(*a, **kw):
            try:
                return real(*a, **kw)
            finally:
                time.sleep(0.2 if len(tries) == 1 else 0)
                ended.append(1)
        monkeypatch.setattr(w.b2._policy, "decide", slow_to_end)
        assert _send(w, w.b2, "k-" + new_id("evt"), ALLOWED).body.get("decision") == "ALLOW"
    subject(tmp_path=tmp_path, base_registry=base_registry, monkeypatch=monkeypatch)
    assert len(tries) >= 2


def test_no_comment_and_no_text_of_a_test_decides_what_is_repeated():
    """The helper reads no source: DEC28C-02 was a rule that looked for words beside a failed statement."""
    text = Path(timely.__file__).read_text()
    assert not re.search(r"\bast\b|traceback|read_text|co_filename|NEGATIVE", text)


def test_the_report_of_a_run_without_repetition_misses_no_test(tmp_path):
    """tests/dev/timely_once.py, as the workflow timely-once calls it: a test that failed, was skipped or did not run at all is named."""
    from tests.dev import timely_once
    (tmp_path / "test_a.py").write_text("@needs_timely_decisions\ndef test_one():\n    pass\n\n\n@needs_timely_decisions\ndef test_two(x):\n    pass\n\n\ndef test_other():\n    pass\n")

    def said(*cases):
        (tmp_path / "r.xml").write_text("<testsuites><testsuite>" + "".join(f'<testcase classname="tests.dev.test_a" name="{n}">{x}</testcase>' for n, x in cases) + "</testsuite></testsuites>")
        return timely_once.problems(tmp_path / "r.xml", tmp_path)
    good = [("test_one", ""), ("test_two[a]", ""), ("test_two[b]", "")]
    assert said(*good) == []
    assert said(*good[:1]) == ["did not run: tests.dev.test_a::test_two"]
    assert said(*good[:2], ("test_two[b]", "<failure/>")) == ["not passed: test_two[b]"] and said(("test_one", "<skipped/>"), *good[1:]) == ["not passed: test_one"]
    assert said(*good, ("test_other", "")) == ["not under the helper: tests.dev.test_a::test_other"]
    assert len(timely_once.decorated(timely_once.Path(timely_once.__file__).parent)) > 30
