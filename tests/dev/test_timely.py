"""`needs_timely_decisions` repeats a try only when the engine denied the test's own call for time. Every failure is final (DEC28C-02)."""
import re
import threading
import time
from pathlib import Path

import pytest

from asmh.adapters.endpoints import Reply, RunEndpoints
from asmh.core.api import Conflict, Unavailable, new_id
from asmh.core.interfaces.errors import Outage
from asmh.policy.engine import PolicyEngine
from tests.dev import timely
from tests.dev.test_cp26_pol08_suspension import ALLOWED
from tests.dev.test_cp27_run_admission import Run
from tests.dev.test_cp29_reply_cache_admission import _body, _send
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


def test_a_missed_deadline_is_confirmed_by_the_engines_denial_and_by_what_the_test_sees():
    """Both are needed. Each case takes one thing away from a confirmed one."""
    def call():
        c = timely._Call("mine")
        c.late, c.unanswered, own = {"pol_late"}, {"pol_first"}, Unavailable("not answered", decision_id="pol_first")
        c.refusals = [own]
        return c, own
    deny = {"decision": "DENY", "decision_id": "pol_late", "reasons": ["fail_closed", "decision_deadline"]}
    c, own = call()
    assert c.is_the_denial(deny) and c.refused_for_time(lambda e: e is own)
    for other in ({"decision": "ALLOW"}, {"decision_id": "pol_other"}, {"reasons": ["deny_floor", "decision_deadline"]}, {"reasons": []}):
        assert not c.is_the_denial({**deny, **other}), other
    assert not c.is_the_denial(None) and not c.refused_for_time(lambda e: e is Unavailable("not answered", decision_id="pol_first"))
    for change in ({"fault": True}, {"late": set()}, {"unanswered": set()}, {"refusals": []},
                   {"refusals": [Outage("not answered", decision_id="pol_first")]}, {"refusals": [Conflict("x", decision_id="pol_first")]}):
        c, own = call()
        vars(c).update(change)
        assert not c.refused_for_time(lambda e: True), change


def _late_on_purpose_then(tmp_path, base_registry, second):
    """One call is late, under `late_on_purpose`; then `second(w, key, body)` is the test's next step. How many tries, and how it ended."""
    tries = []

    @needs_timely_decisions
    def subject(tmp_path, base_registry):
        tries.append(1)
        w, key = Run(tmp_path, base_registry), "k-" + new_id("evt")
        body = _body(w, key, ALLOWED)
        with late_on_purpose():
            first = _send(w, w.b2, key, ALLOWED, body)
        assert first.body.get("decision") != "ALLOW"
        second(w, key, body)
    with pytest.raises(BaseException) as ended:
        subject(tmp_path=tmp_path, base_registry=base_registry)
    return len(tries), ended.value


@pytest.mark.parametrize("change", ["another token", "another body", "the same request"])
def test_a_later_call_with_the_request_key_of_a_late_one_is_judged_by_itself(tmp_path, base_registry, monkeypatch, change):
    """The reviewer's probe of 31 December: the second call was refused with 401 and counted as late, because the first one had its key."""
    _slow_release(monkeypatch, 1)

    def second(w, key, body):
        if change == "another token":
            r = w.b2.handle("permission", w.run, token="wrong", idempotency_key=key, body=body)
            assert r.status == 401
        elif change == "another body":
            r = _send(w, w.b2, key, ALLOWED, {**body, "idempotency_key": "k-other"})
            assert r.status in (400, 409, 422), r
        else:
            r = _send(w, w.b2, key, ALLOWED, body)                               # the late decision again, in time
        assert r.body.get("decision") == "ALLOW", "judged by the test"
    tries, ended = _late_on_purpose_then(tmp_path, base_registry, second)
    assert tries == 1 and isinstance(ended, AssertionError) and "judged by the test" in str(ended), ended


def test_a_late_call_after_another_late_one_is_still_tried_again(tmp_path, base_registry, monkeypatch):
    _slow_release(monkeypatch, 10 ** 6)

    def second(w, key, body):
        with w.p.cp.policy_engine._lock:                                         # the first one's thread has ended its write
            pass
        assert _send(w, w.b2, "k-" + new_id("evt"), ALLOWED).body.get("decision") == "ALLOW", "judged by the test"
    tries, ended = _late_on_purpose_then(tmp_path, base_registry, second)
    assert tries == TRIES and isinstance(ended, TooLate)


STATUSES = [400, 401, 403, 404, 409, 500, 503]


@pytest.mark.parametrize("named", [False, True], ids=["names nothing", "names the late decisions"])
@pytest.mark.parametrize("status", STATUSES)
def test_an_unrelated_refusal_of_a_call_whose_decision_was_late_is_final(tmp_path, base_registry, monkeypatch, status, named):
    """The same call: its decision was denied for time, and the endpoint then refuses it for something else (the reviewer's probe with 503)."""
    _slow_release(monkeypatch, 1)
    real, tries, first = RunEndpoints.handle, [], []

    def other_refusal(endpoints, *a, **kw):
        first.append(real(endpoints, *a, **kw))
        body = first[-1].body if named else {}
        return Reply(status, {**{k: v for k, v in body.items() if k == "decision_id"}, "title": "something else", "status": status})
    monkeypatch.setattr(RunEndpoints, "handle", other_refusal)

    @needs_timely_decisions
    def subject(tmp_path, base_registry):
        tries.append(1)
        w = Run(tmp_path, base_registry)
        assert _send(w, w.b2, "k-" + new_id("evt"), ALLOWED).status == 200, "judged by the test"
    with pytest.raises(AssertionError, match="judged by the test"):
        subject(tmp_path=tmp_path, base_registry=base_registry)
    assert tries == [1] and first[0].body.get("decision") != "ALLOW" and first[0].body.get("decision_id")


@pytest.mark.parametrize("answer", ["ALLOW", "DENY"])
def test_another_answer_than_the_denial_for_time_is_final(tmp_path, base_registry, monkeypatch, answer):
    _slow_release(monkeypatch, 1)
    real, tries = RunEndpoints.handle, []

    def other_answer(endpoints, *a, **kw):
        got = real(endpoints, *a, **kw)
        return Reply(200, {"decision": answer, "decision_id": got.body["decision_id"], "reasons": ["bundle_rule"]})
    monkeypatch.setattr(RunEndpoints, "handle", other_answer)

    @needs_timely_decisions
    def subject(tmp_path, base_registry):
        tries.append(1)
        w = Run(tmp_path, base_registry)
        assert _send(w, w.b2, "k-" + new_id("evt"), ALLOWED).status == 0, "judged by the test"
    with pytest.raises(AssertionError, match="judged by the test"):
        subject(tmp_path=tmp_path, base_registry=base_registry)
    assert tries == [1]


def _late_engine_then(base_registry, monkeypatch, error, *, late):
    """One decision asked from the engine itself is late; `error(own)` makes what the caller gets instead of the engine's own refusal."""
    real, left, tries, own = PolicyEngine.decide, [1], [], []
    slow_step = getattr(PolicyEngine, late)

    def slow(engine, *a, **kw):
        if left[0]:
            left[0] -= 1
            time.sleep(0.4)
        return slow_step(engine, *a, **kw)

    def failing(engine, *a, **kw):
        try:
            return real(engine, *a, **kw)
        except Unavailable as e:
            own.append(e)
        raise error(own[-1])
    monkeypatch.setattr(PolicyEngine, late, slow)
    monkeypatch.setattr(PolicyEngine, "decide", failing)

    @needs_timely_decisions
    def subject(base_registry):
        tries.append(1)
        _store, _engine, dec = fresh(base_registry)
        assert dec.decide(run_view(), request(), request_key="k-" + new_id("evt"))["decision"] == "ALLOW"
    try:
        subject(base_registry=base_registry)
    except Exception as e:  # noqa: BLE001 - what the test would see
        return len(tries), own, e
    return len(tries), own, None


def test_the_engines_own_refusal_for_time_is_tried_again(base_registry, monkeypatch):
    tries, own, ended = _late_engine_then(base_registry, monkeypatch, lambda e: e, late="_finalize")
    assert tries >= 2 and own and ended is None


OTHER_ERRORS = {
    "another Unavailable": lambda own: Unavailable("the artifact store does not answer"),
    "another Unavailable that names the decision": lambda own: Unavailable("the artifact store does not answer", **own.extensions),
    "an outage": lambda own: Outage("the provider does not answer", **own.extensions),
    "a conflict": lambda own: Conflict("settled for another request", **own.extensions),
    "a fault of the product": lambda own: ValueError("x"),
    "a missing key": lambda own: KeyError("decision"),
}


@pytest.mark.parametrize("error", OTHER_ERRORS.values(), ids=OTHER_ERRORS)
def test_an_unrelated_error_of_the_engine_is_final_also_when_its_decision_was_late(base_registry, monkeypatch, error):
    """The engine wrote the denial for time of this very call and then failed for another reason: that is what the test sees (the reviewer's
    probe with `Unavailable`)."""
    tries, own, ended = _late_engine_then(base_registry, monkeypatch, error, late="_finalize")
    assert tries == 1 and own and type(ended) is type(error(own[0])) and ended is not own[0]


@pytest.mark.parametrize("through", ["the endpoint", "the engine"])
def test_a_decision_that_could_not_be_released_for_a_failed_store_is_final(tmp_path, base_registry, monkeypatch, through):
    """The engine then replaces the decision by its denial "decision_deadline", although no deadline was missed."""
    real, tries, left = PolicyEngine._log_write, [], [1]

    def failing(engine, *a, **kw):
        if kw.get("release") is not None and left[0]:
            left[0] -= 1
            raise OSError("disk full")
        return real(engine, *a, **kw)
    monkeypatch.setattr(PolicyEngine, "_log_write", failing)

    @needs_timely_decisions
    def subject(tmp_path, base_registry):
        tries.append(1)
        if through == "the endpoint":
            w = Run(tmp_path, base_registry)
            assert _send(w, w.b2, "k-" + new_id("evt"), ALLOWED).body.get("decision") == "ALLOW", "judged by the test"
        else:
            _store, _engine, dec = fresh(base_registry)
            dec.decide(run_view(), request(), request_key="k-1")
    with pytest.raises((AssertionError, Unavailable), match="judged by the test|could not be released"):
        subject(tmp_path=tmp_path, base_registry=base_registry)
    assert tries == [1] and left == [0]


def test_a_late_call_made_while_the_test_handles_a_failure_does_not_hide_it(tmp_path, base_registry, monkeypatch):
    _slow_release(monkeypatch, 10 ** 6)
    tries = []

    @needs_timely_decisions
    def subject(tmp_path, base_registry):
        tries.append(1)
        w = Run(tmp_path, base_registry)
        try:
            assert not w, "a wrong answer"
        finally:
            _send(w, w.b2, "k-" + new_id("evt"), ALLOWED)
    with pytest.raises(AssertionError, match="a wrong answer"):
        subject(tmp_path=tmp_path, base_registry=base_registry)
    assert tries == [1]


def test_a_too_late_of_another_origin_is_final():
    tries = []

    @needs_timely_decisions
    def subject():
        tries.append(1)
        raise TooLate("raised by something else")
    with pytest.raises(TooLate, match="something else"):
        subject()
    assert tries == [1]


def test_only_a_denial_written_in_this_call_for_a_decision_of_this_call_counts():
    """The engine may write another request's denial for time while it works on this call, or only read an older one."""
    from types import SimpleNamespace
    given = []
    late = ["fail_closed", "decision_deadline"]

    def record(key, decision_id, reasons, *, settled=None, replaces=None):
        more = {"supersedes": {"decision_id": replaces}} if replaces else {}
        given.append((SimpleNamespace(payload={"reasons": reasons, "decision_id": decision_id, **more}), {}, {}, settled))
        PolicyEngine._write(None, None, {}, {}, key)
    with pytest.MonkeyPatch.context() as patches:
        patches.setattr(PolicyEngine, "_write", lambda *a, **kw: given[-1])
        watch, call = timely._Watch(patches), timely._Call("mine")
        with watch.working_for(call):
            record("another", "pol_x", late)
            record("mine", "pol_old", late, settled={"decision_id": "pol_old"})
            record("mine", "pol_new", late, replaces="pol_of_an_earlier_call")
            record("mine", "pol_deny", ["deny_floor", "decision_deadline"])
            assert not call.late and not call.unanswered and watch.denies == ["pol_x", "pol_old", "pol_new"]
            record("mine", "pol_allow", ["bundle_rule"])
            record("mine", "pol_mine", late, replaces="pol_allow")
        assert call.late == {"pol_mine"} and call.unanswered == {"pol_allow"}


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
    """tests/dev/timely_once.py: a test that failed, was skipped or did not run at all is named."""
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


@pytest.mark.parametrize("once", [False, True])
def test_the_control_of_a_run_without_repetition_needs_its_second_try(tmp_path, once):
    """The switch is shown on a decision that the engine really denied for time: one that the helper repeats, and that the plugin leaves failed."""
    import subprocess
    import sys
    root = Path(timely.__file__).resolve().parents[2]
    (tmp_path / "test_control.py").write_text((root / "tests/dev/timely_once.py").read_text())
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-p", "tests.dev.conftest", *(["-p", "tests.dev.timely_once"] if once else []),
                        f"--rootdir={tmp_path}", f"--basetemp={tmp_path}/t", str(tmp_path / "test_control.py")], cwd=root, capture_output=True, text=True, timeout=120)
    assert ("1 failed" if once else "1 passed") in r.stdout.splitlines()[-1], r.stdout[-3000:] + r.stderr[-2000:]
    assert not once or "ONCE ONLY limit=1 tries=1 tries_with_a_refusal_for_time=1" in r.stdout
